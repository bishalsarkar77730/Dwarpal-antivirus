pub mod apps;
#[cfg(windows)]
mod keep;
pub mod panic;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use self::keep::sync_apps;
#[cfg(windows)]
pub use self::windows::{apply, observe, remove_all, sentinel};

use crate::config::Home;
use crate::util::{read_json, write_json_atomic};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const RULE_PREFIX: &str = "Dwarpal-";
pub const LAYER_NAMES: [&str; 3] = ["Baseline", "Hardened", "Lockdown"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallConfig {
    pub enabled: bool,
    pub max_layer: u8,
    pub cooldown_minutes: u64,
    pub verify_interval_secs: u64,
    pub block_inbound_tcp: Vec<String>,
    pub block_inbound_udp: Vec<String>,
    pub block_outbound_programs: Vec<String>,
    pub hardened_block_programs: Vec<String>,
    pub lockdown_allow_programs: Vec<String>,
    pub blocked_apps: Vec<String>,
}

fn both_arches(exes: &[&str]) -> Vec<String> {
    exes.iter().flat_map(|e| [format!(r"%SystemRoot%\System32\{e}"), format!(r"%SystemRoot%\SysWOW64\{e}")]).collect()
}

impl Default for FirewallConfig {
    fn default() -> Self {
        let mut hardened = both_arches(&["WindowsPowerShell\\v1.0\\powershell.exe", "rundll32.exe", "cmstp.exe"]);
        for fw in ["Framework", "Framework64"] {
            for exe in ["MSBuild.exe", "InstallUtil.exe", "RegAsm.exe", "RegSvcs.exe"] {
                hardened.push(format!(r"%SystemRoot%\Microsoft.NET\{fw}\v4.0.30319\{exe}"));
            }
        }
        Self {
            enabled: false,
            max_layer: 1,
            cooldown_minutes: 60,
            verify_interval_secs: 120,
            block_inbound_tcp: ["23", "135", "139", "445", "3389", "5900", "5985-5986"].map(String::from).to_vec(),
            block_inbound_udp: vec!["137-138".into()],
            block_outbound_programs: both_arches(&[
                "certutil.exe",
                "mshta.exe",
                "bitsadmin.exe",
                "wscript.exe",
                "cscript.exe",
                "regsvr32.exe",
                "hh.exe",
            ]),
            hardened_block_programs: hardened,
            lockdown_allow_programs: vec![
                r"%SystemRoot%\System32\svchost.exe".into(),
                r"C:\Riot Games\Riot Client\RiotClientServices.exe".into(),
                r"C:\Riot Games\VALORANT\live\ShooterGame\Binaries\Win64\VALORANT-Win64-Shipping.exe".into(),
                r"C:\Program Files\Riot Vanguard\vgc.exe".into(),
                r"%ProgramFiles%\Google\Chrome\Application\chrome.exe".into(),
                r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe".into(),
                r"%ProgramFiles%\Mozilla Firefox\firefox.exe".into(),
            ],
            blocked_apps: vec![],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Block,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    pub name: String,
    pub dir: Direction,
    pub action: Action,
    pub protocol: Option<&'static str>,
    pub ports: Option<String>,
    pub program: Option<String>,
    pub remote: Option<String>,
}

impl RuleSpec {
    fn undo_command(&self) -> &'static str {
        if panic::owns(&self.name) {
            "dwarpal panic off"
        } else if self.name.starts_with(apps::APP_PREFIX) {
            "dwarpal net unblock"
        } else {
            "dwarpal firewall disable"
        }
    }

    pub fn netsh_add(&self) -> Vec<String> {
        let mut a: Vec<String> = ["advfirewall", "firewall", "add", "rule"].map(String::from).to_vec();
        a.push(format!("name={}", self.name));
        a.push(format!("dir={}", if self.dir == Direction::In { "in" } else { "out" }));
        a.push(format!("action={}", if self.action == Action::Block { "block" } else { "allow" }));
        a.push("enable=yes".into());
        a.push("profile=any".into());
        if let Some(p) = self.protocol {
            a.push(format!("protocol={p}"));
        }
        if let Some(p) = &self.ports {
            a.push(format!("localport={p}"));
        }
        if let Some(p) = &self.program {
            a.push(format!("program={p}"));
        }
        if let Some(r) = &self.remote {
            a.push(format!("remoteip={r}"));
        }
        a.push(format!("description=Managed by Dwarpal ({} removes it)", self.undo_command()));
        a
    }
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub layer: u8,
    pub rules: Vec<RuleSpec>,
    pub inbound_always: bool,
    pub outbound_block: bool,
}

pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let var = &after[..end];
                match std::env::var(var) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => out.push_str(&rest[start..start + end + 2]),
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn program_rules(layer: u8, action: Action, programs: &[String], extra: Option<&Path>) -> Vec<RuleSpec> {
    let verb = if action == Action::Block { "BlockOut" } else { "AllowOut" };
    let mut paths: Vec<String> = programs.iter().map(|p| expand_env(p)).filter(|p| Path::new(p).is_file()).collect();
    if let Some(e) = extra {
        paths.push(e.to_string_lossy().into_owned());
    }
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .enumerate()
        .map(|(i, path)| {
            let stem = Path::new(&path).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            RuleSpec {
                name: format!("{RULE_PREFIX}L{layer}-{verb}-{i:02}-{stem}"),
                dir: Direction::Out,
                action,
                protocol: None,
                ports: None,
                program: Some(path),
                remote: None,
            }
        })
        .collect()
}

pub fn plan(cfg: &FirewallConfig, layer: u8, self_exe: Option<&Path>) -> Plan {
    let layer = layer.min(2);
    let mut rules = Vec::new();
    for (proto, ports) in [("TCP", &cfg.block_inbound_tcp), ("UDP", &cfg.block_inbound_udp)] {
        if !ports.is_empty() {
            rules.push(RuleSpec {
                name: format!("{RULE_PREFIX}L0-BlockIn-{proto}"),
                dir: Direction::In,
                action: Action::Block,
                protocol: Some(proto),
                ports: Some(ports.join(",")),
                program: None,
                remote: None,
            });
        }
    }
    rules.extend(program_rules(0, Action::Block, &cfg.block_outbound_programs, None));
    if layer >= 1 {
        rules.extend(program_rules(1, Action::Block, &cfg.hardened_block_programs, None));
    }
    if layer >= 2 {
        rules.extend(program_rules(2, Action::Allow, &cfg.lockdown_allow_programs, self_exe));
    }
    rules.extend(apps::rules(&cfg.blocked_apps));
    Plan { layer, rules, inbound_always: layer >= 1, outbound_block: layer >= 2 }
}

#[derive(Debug, Clone, Default)]
pub struct ProfileState {
    pub name: &'static str,
    pub enabled: bool,
    pub policy_disabled: bool,
    pub shields_up: bool,
    pub outbound_block: bool,
    pub inbound_allow: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Observed {
    pub profiles: Vec<ProfileState>,
    pub rules: HashMap<String, bool>,
    pub inbound_allow: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub desc: String,
    pub tamper: bool,
}

pub fn drift(plan: &Plan, obs: &Observed) -> Vec<Problem> {
    let mut out = Vec::new();
    let mut tamper = |desc: String| out.push(Problem { desc, tamper: true });
    for p in &obs.profiles {
        if !p.enabled {
            tamper(format!("firewall switched off for the {} profile", p.name));
        }
        if p.policy_disabled {
            tamper(format!("firewall disabled through Group Policy for the {} profile", p.name));
        }
        if p.inbound_allow {
            tamper(format!("default inbound action set to allow ({} profile)", p.name));
        }
        if plan.inbound_always && !p.shields_up {
            tamper(format!("shields-up inbound blocking is off ({} profile)", p.name));
        }
        if plan.outbound_block && !p.outbound_block {
            tamper(format!("outbound lockdown is off ({} profile)", p.name));
        }
    }
    for r in &plan.rules {
        match obs.rules.get(&r.name) {
            None => tamper(format!("rule {} is missing", r.name)),
            Some(false) => tamper(format!("rule {} was disabled", r.name)),
            Some(true) => {}
        }
    }
    let wanted: HashSet<&str> = plan.rules.iter().map(|r| r.name.as_str()).collect();
    for name in obs.rules.keys().filter(|n| !wanted.contains(n.as_str()) && !panic::owns(n)) {
        out.push(Problem { desc: format!("stale rule {name}"), tamper: false });
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallState {
    pub layer: u8,
    pub last_tamper: Option<i64>,
    pub tamper_events: u64,
}

impl FirewallState {
    pub fn load(home: &Home) -> Self {
        read_json(&home.firewall_state_file()).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) {
        let _ = write_json_atomic(&home.firewall_state_file(), self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy(plan: &Plan) -> Observed {
        Observed {
            profiles: vec![ProfileState {
                name: "Public",
                enabled: true,
                shields_up: plan.inbound_always,
                outbound_block: plan.outbound_block,
                ..Default::default()
            }],
            rules: plan.rules.iter().map(|r| (r.name.clone(), true)).collect(),
            inbound_allow: HashMap::new(),
        }
    }

    #[test]
    fn layers_are_cumulative() {
        let cfg = FirewallConfig::default();
        let (l0, l1) = (plan(&cfg, 0, None), plan(&cfg, 1, None));
        assert!(l1.rules.len() >= l0.rules.len());
        assert!(!l0.inbound_always && l1.inbound_always);
        assert!(l0.rules.iter().all(|r| l1.rules.contains(r)));
    }

    #[test]
    fn healthy_state_has_no_drift() {
        let p = plan(&FirewallConfig::default(), 1, None);
        assert!(drift(&p, &healthy(&p)).is_empty());
    }

    #[test]
    fn tampering_is_detected() {
        let p = plan(&FirewallConfig::default(), 0, None);
        let mut obs = healthy(&p);
        obs.profiles[0].enabled = false;
        obs.rules.remove(&p.rules[0].name);
        obs.rules.insert("Dwarpal-L1-old".into(), true);
        let d = drift(&p, &obs);
        assert_eq!(d.iter().filter(|x| x.tamper).count(), 2);
        assert_eq!(d.iter().filter(|x| !x.tamper).count(), 1);
    }

    #[test]
    fn panic_rules_are_neither_stale_nor_tampering() {
        for layer in 0..=2 {
            let p = plan(&FirewallConfig::default(), layer, None);
            let mut obs = healthy(&p);
            obs.rules.extend(panic::rules().into_iter().map(|r| (r.name, true)));
            assert!(drift(&p, &obs).is_empty(), "layer {layer}");
        }
    }

    #[test]
    fn rule_names_have_no_spaces() {
        let p = plan(&FirewallConfig::default(), 2, None);
        assert!(p.rules.iter().all(|r| !r.name.contains(' ')));
    }

    #[test]
    fn env_expansion() {
        std::env::set_var("DWARPAL_TEST_VAR", "X");
        assert_eq!(expand_env("%DWARPAL_TEST_VAR%\\a"), "X\\a");
        assert_eq!(expand_env("%NOPE_NOT_SET%\\a"), "%NOPE_NOT_SET%\\a");
        assert_eq!(expand_env("100%"), "100%");
    }
}
