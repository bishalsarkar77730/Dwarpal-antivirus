use super::keep::AppKeeper;
use super::{drift, panic, plan, FirewallState, Observed, Plan, ProfileState, LAYER_NAMES, RULE_PREFIX};
use crate::alerts;
use crate::config::Home;
use crate::platform::is_elevated;
use crate::platform::winreg::{read_dword, string_values, RegWatch};
use anyhow::{bail, Context, Result};
use log::{error, info, warn};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const POLICY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
pub(super) const GPO: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
const GPO_PARENT: &str = r"SOFTWARE\Policies\Microsoft";
const PROFILES: [(&str, &str, &str); 3] = [
    ("Domain", "DomainProfile", "DomainProfile"),
    ("Private", "StandardProfile", "PrivateProfile"),
    ("Public", "PublicProfile", "PublicProfile"),
];
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn field<'a>(rule: &'a str, key: &str) -> Option<&'a str> {
    rule.split('|').find_map(|part| part.strip_prefix(key)?.strip_prefix('='))
}

const HNS_PREFIX: &str = "HNS Container Networking - ";

fn expected_rule(id: &str, data: &str) -> bool {
    if let Some(package) = field(data, "PFN") {
        let generated = id.strip_prefix(package).is_some_and(|rest| rest.starts_with("S-1-"));
        return generated && field(data, "LUOwn").is_some();
    }
    let ports: Vec<&str> = data.split('|').filter(|part| part.starts_with("LPort")).collect();
    if !id.starts_with(HNS_PREFIX) || field(data, "Name") != Some(id) || ports != ["LPort=53"] {
        return false;
    }
    let shared_dns = field(data, "App").is_some_and(|a| a.eq_ignore_ascii_case(r"%SystemRoot%\system32\svchost.exe"))
        && field(data, "Svc").is_some_and(|s| s.eq_ignore_ascii_case("sharedaccess"));
    let one_adapter =
        field(data, "App").is_none() && field(data, "Protocol") == Some("17") && field(data, "IF").is_some();
    shared_dns || one_adapter
}

pub fn observe() -> Observed {
    let mut obs = Observed::default();
    for (name, key, gpo_key) in PROFILES {
        let base = format!(r"{POLICY}\{key}");
        let gpo_disabled = |k: &str| read_dword(&format!(r"{GPO}\{k}"), "EnableFirewall") == Some(0);
        obs.profiles.push(ProfileState {
            name,
            enabled: read_dword(&base, "EnableFirewall").unwrap_or(1) == 1,
            policy_disabled: gpo_disabled(gpo_key) || (gpo_key == "PrivateProfile" && gpo_disabled("StandardProfile")),
            shields_up: read_dword(&base, "DoNotAllowExceptions") == Some(1),
            outbound_block: read_dword(&base, "DefaultOutboundAction") == Some(1),
            inbound_allow: read_dword(&base, "DefaultInboundAction") == Some(0),
        });
    }
    for (id, data) in string_values(&format!(r"{POLICY}\FirewallRules")) {
        let active = field(&data, "Active") == Some("TRUE");
        match field(&data, "Name") {
            Some(name) if name.starts_with(RULE_PREFIX) => {
                obs.rules.insert(name.to_string(), active);
            }
            Some(name) if active && field(&data, "Dir") == Some("In") && field(&data, "Action") == Some("Allow") => {
                if expected_rule(&id, &data) {
                    continue;
                }
                let app = field(&data, "App").unwrap_or("any program");
                let port = field(&data, "LPort").map(|p| format!(" port {p}")).unwrap_or_default();
                obs.inbound_allow.insert(id, format!("{name} ({app}{port})"));
            }
            _ => {}
        }
    }
    obs
}

pub(super) fn run_quiet(exe: &str, args: &[String]) -> Result<()> {
    let out = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("running {exe}"))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stdout).trim().to_string() + String::from_utf8_lossy(&out.stderr).trim();
        bail!("{exe} {} failed: {msg}", args.first().map(String::as_str).unwrap_or(""));
    }
    Ok(())
}

pub(super) fn netsh(args: &[&str]) -> Result<()> {
    run_quiet("netsh", &args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
}

pub(super) fn delete_rule(name: &str) {
    let _ = netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={name}")]);
}

pub fn apply(plan: &Plan, obs: &Observed, full: bool) -> Result<Vec<String>> {
    let mut done = Vec::new();
    if obs.profiles.iter().any(|p| !p.enabled) {
        netsh(&["advfirewall", "set", "allprofiles", "state", "on"])?;
        done.push("turned the firewall back on".to_string());
    }
    for (name, _, gpo_key) in PROFILES {
        for key in [gpo_key, "StandardProfile"] {
            if read_dword(&format!(r"{GPO}\{key}"), "EnableFirewall") == Some(0) {
                run_quiet(
                    "reg",
                    &["delete".into(), format!(r"HKLM\{GPO}\{key}"), "/v".into(), "EnableFirewall".into(), "/f".into()],
                )?;
                done.push(format!("removed a Group Policy override that disabled the {name} profile"));
            }
        }
    }
    let policy_wrong = obs.profiles.iter().any(|p| {
        p.inbound_allow || (plan.inbound_always && !p.shields_up) || (plan.outbound_block && !p.outbound_block)
    });
    if full || policy_wrong {
        let inbound = if plan.inbound_always { "blockinboundalways" } else { "blockinbound" };
        let outbound = if plan.outbound_block { "blockoutbound" } else { "allowoutbound" };
        netsh(&["advfirewall", "set", "allprofiles", "firewallpolicy", &format!("{inbound},{outbound}")])?;
        done.push(format!("set policy {inbound},{outbound}"));
    }
    for rule in &plan.rules {
        match obs.rules.get(&rule.name) {
            Some(true) => continue,
            Some(false) => delete_rule(&rule.name),
            None => {}
        }
        let args = rule.netsh_add();
        run_quiet("netsh", &args)?;
        done.push(format!("restored rule {}", rule.name));
    }
    let wanted: Vec<&str> = plan.rules.iter().map(|r| r.name.as_str()).collect();
    for name in obs.rules.keys().filter(|n| !wanted.contains(&n.as_str()) && !panic::owns(n)) {
        delete_rule(name);
        done.push(format!("removed stale rule {name}"));
    }
    Ok(done)
}

pub fn remove_all() -> Result<usize> {
    let obs = observe();
    for name in obs.rules.keys() {
        delete_rule(name);
    }
    netsh(&["advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])?;
    Ok(obs.rules.len())
}

fn self_exe(home: &Home) -> Option<std::path::PathBuf> {
    let installed = home.installed_exe();
    if installed.is_file() {
        Some(installed)
    } else {
        std::env::current_exe().ok()
    }
}

pub fn sentinel(home: Home) {
    let elevated = is_elevated();
    let mut watch = RegWatch::new(&[POLICY, GPO_PARENT]);
    let mut last_ok = false;
    let mut applied_layer: Option<u8> = None;
    let mut last_verify: Option<Instant> = None;
    let mut retry_after: Option<Instant> = None;
    let mut warned_unelevated = false;
    let mut known_allow: Option<std::collections::HashSet<String>> = None;
    let mut wake = true;
    let mut keeper = panic::Keeper::default();
    let mut apps = AppKeeper::default();

    loop {
        if home.stop_flag().exists() {
            return;
        }
        keeper.tend(&home, elevated);
        let cfg = home.load_config().map(|c| c.firewall).unwrap_or_default();
        if !cfg.enabled {
            last_ok = false;
            applied_layer = None;
            apps.tend(&home, &cfg.blocked_apps, elevated, wake);
            watch.arm();
            wake = watch.wait(Duration::from_secs(3));
            continue;
        }
        if apps.changed(&cfg.blocked_apps) {
            last_ok = false;
            wake = true;
        }
        let mut state = FirewallState::load(&home);
        let now = chrono::Utc::now().timestamp();

        if state.layer > 0 && now - state.last_tamper.unwrap_or(0) > (cfg.cooldown_minutes * 60) as i64 {
            state.layer -= 1;
            state.last_tamper = Some(now);
            state.save(&home);
            info!("no firewall tampering for {} min; stepping down to layer {}", cfg.cooldown_minutes, state.layer);
            wake = true;
        }
        let due = last_verify.is_none_or(|t| t.elapsed() >= Duration::from_secs(cfg.verify_interval_secs.max(10)));
        if !(wake || due || applied_layer != Some(state.layer)) {
            watch.arm();
            wake = watch.wait(Duration::from_secs(2));
            continue;
        }
        wake = false;
        watch.arm();
        thread::sleep(Duration::from_millis(150));
        last_verify = Some(Instant::now());

        let exe = self_exe(&home);
        let mut desired = plan(&cfg, state.layer, exe.as_deref());
        let obs = observe();

        let current: std::collections::HashSet<String> = obs.inbound_allow.keys().cloned().collect();
        if let Some(known) = &known_allow {
            for id in current.difference(known) {
                let desc = &obs.inbound_allow[id];
                warn!("new inbound allow rule: {desc}");
                alerts::record(&home, "warning", "firewall", "inbound allow rule added", desc);
            }
        }
        known_allow = Some(current);

        let problems = drift(&desired, &obs);
        if problems.is_empty() && applied_layer == Some(state.layer) {
            if !last_ok {
                info!("firewall verified at layer {} ({})", state.layer, LAYER_NAMES[state.layer as usize]);
            }
            last_ok = true;
            continue;
        }

        let tampered: Vec<&str> = problems.iter().filter(|p| p.tamper).map(|p| p.desc.as_str()).collect();
        if last_ok && !tampered.is_empty() && apps.outdated(&home, &cfg) {
            wake = true;
            continue;
        }
        if last_ok && !tampered.is_empty() {
            let desc = tampered.join("; ");
            error!("FIREWALL TAMPERING DETECTED: {desc}");
            state.tamper_events += 1;
            state.last_tamper = Some(now);
            let next = (state.layer + 1).min(cfg.max_layer.min(2));
            if next > state.layer {
                state.layer = next;
                warn!("raising firewall to layer {next} ({})", LAYER_NAMES[next as usize]);
                desired = plan(&cfg, next, exe.as_deref());
            }
            state.save(&home);
            alerts::record(
                &home,
                "critical",
                "firewall",
                "Windows Firewall",
                &format!("{desc}; now at layer {}", state.layer),
            );
        }

        if !elevated {
            if !warned_unelevated {
                warn!("not running as administrator: firewall problems are reported but cannot be repaired");
                warned_unelevated = true;
            }
            last_ok = false;
            applied_layer = Some(state.layer);
            continue;
        }
        if retry_after.is_some_and(|t| Instant::now() < t) {
            continue;
        }
        let full = applied_layer != Some(state.layer);
        match apply(&desired, &obs, full) {
            Ok(actions) => actions.iter().for_each(|a| info!("firewall: {a}")),
            Err(e) => error!("firewall repair failed: {e:#}"),
        }
        let remaining = drift(&desired, &observe());
        if remaining.is_empty() {
            last_ok = true;
            applied_layer = Some(state.layer);
            retry_after = None;
        } else {
            let left: Vec<&str> = remaining.iter().map(|p| p.desc.as_str()).collect();
            error!("could not fully restore the firewall: {}", left.join("; "));
            last_ok = false;
            retry_after = Some(Instant::now() + Duration::from_secs(60));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ICS: &str = "HNS Container Networking - ICS DNS (TCP-In) - 790E58B4 - 0";
    const DNS: &str = "HNS Container Networking - DNS (UDP-In) - 790E58B4 - 0";
    const HEAD: &str = "v2.27|Action=Allow|Active=TRUE|Dir=In|";

    #[test]
    fn windows_virtual_network_dns_rules_are_expected() {
        let ics =
            format!(r"{HEAD}Protocol=6|LPort=53|App=%SystemRoot%\system32\svchost.exe|Svc=sharedaccess|Name={ICS}|");
        let dns = format!("{HEAD}Protocol=17|LPort=53|IF={{D2AEF8D7}}|Name={DNS}|");
        assert!(expected_rule(ICS, &ics));
        assert!(expected_rule(DNS, &dns));
    }

    #[test]
    fn copying_the_name_is_not_enough() {
        for body in [
            r"Protocol=6|LPort=53|App=C:\Users\me\bad.exe|",
            r"Protocol=6|LPort=53|App=%SystemRoot%\system32\svchost.exe|Svc=other|",
            "Protocol=17|LPort=53|",
            "Protocol=17|LPort=4444|IF={D2AEF8D7}|",
            "Protocol=17|LPort=53|LPort=4444|IF={D2AEF8D7}|",
            "Protocol=17|LPort=53|LPort2_10=1-65535|IF={D2AEF8D7}|",
            "Protocol=17|IF={D2AEF8D7}|",
        ] {
            assert!(!expected_rule(DNS, &format!("{HEAD}{body}Name={DNS}|")), "{body}");
        }
        let renamed = format!("{HEAD}Protocol=17|LPort=53|IF={{D2AEF8D7}}|Name={DNS}|");
        assert!(!expected_rule("{AF5DEC6A}", &renamed));
    }

    #[test]
    fn store_app_rules_are_expected_only_when_tied_to_the_package() {
        let id = "B9ECED6F.ArmouryCrate_qmba6cd70vzyyS-1-5-21-1-2-3-1001-In-Allow-ServerCapability";
        let tied =
            format!("{HEAD}Name=Armoury Crate|PFN=B9ECED6F.ArmouryCrate_qmba6cd70vzyy|LUOwn=S-1-5-21-1-2-3-1001|");
        assert!(expected_rule(id, &tied));
        assert!(!expected_rule(id, &format!("{HEAD}Name=Armoury Crate|")));
        assert!(!expected_rule("{AF5DEC6A}", &tied));
    }
}
