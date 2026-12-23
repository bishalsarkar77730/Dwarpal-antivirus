use super::items::{self, Def};
use super::state::{DefenderStatus, Entry, Prefs, Snapshot, BLOCKLIST_VALUE, CI_CONFIG, NT_VERSION};
use super::WinSecConfig;
use crate::platform::checkup::{FixPlan, Hive, RegValue, Source, Status, Step};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;

use Hive::LocalMachine as HKLM;

pub const DEFENDER: &str = r"SOFTWARE\Microsoft\Windows Defender";
pub const DEFENDER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
pub const WINDEFEND: &str = r"SYSTEM\CurrentControlSet\Services\WinDefend";
pub const ASR_RULES: &str = r"Windows Defender Exploit Guard\ASR\Rules";
pub const NETWORK: &str = r"Windows Defender Exploit Guard\Network Protection";
pub const CFA: &str = r"Windows Defender Exploit Guard\Controlled Folder Access";

pub const CHECK_IDS: [&str; 5] =
    ["defender-cloud", "pua-protection", "asr-rules", "network-protection", "driver-blocklist"];

pub fn items_of(check: &str) -> Vec<&'static Def> {
    let ids: &[&str] = match check {
        "defender-cloud" => &["cloud-high", "block-first-sight"],
        "pua-protection" => &["pua"],
        "asr-rules" => &["asr-lsass", "asr-drivers", "asr-ransomware", "asr-scripts", "asr-usb"],
        "network-protection" => &["network-protection"],
        "driver-blocklist" => &["driver-blocklist"],
        _ => &[],
    };
    ids.iter().filter_map(|i| items::find(i)).collect()
}

fn number(v: &RegValue) -> Option<u32> {
    match v {
        RegValue::Dword(d) => Some(*d),
        RegValue::Qword(q) => u32::try_from(*q).ok(),
        RegValue::Sz(s) | RegValue::ExpandSz(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn pref(s: &dyn Source, sub: &str, value: &str) -> Option<u32> {
    let join = |root: &str| if sub.is_empty() { root.to_string() } else { format!(r"{root}\{sub}") };
    number(&s.reg(HKLM, &join(DEFENDER_POLICY), value)).or_else(|| number(&s.reg(HKLM, &join(DEFENDER), value)))
}

pub fn asr_readable(s: &dyn Source) -> bool {
    s.readable(HKLM, &format!(r"{DEFENDER}\{ASR_RULES}"))
}

pub fn registry_snapshot(s: &dyn Source) -> Snapshot {
    let text = |v: &str| s.reg(HKLM, NT_VERSION, v).text().map(str::to_string).unwrap_or_default();
    let mut snap = Snapshot {
        edition: text("EditionID"),
        build: text("CurrentBuildNumber").trim().parse().unwrap_or(0),
        blocklist: Some(s.reg(HKLM, CI_CONFIG, BLOCKLIST_VALUE)),
        ..Snapshot::default()
    };
    if !s.key_exists(HKLM, WINDEFEND) {
        return snap;
    }
    let mut asr = BTreeMap::new();
    for def in items::DEFS {
        if let items::Kind::Asr(g) = def.kind {
            if let Some(a) = pref(s, ASR_RULES, g) {
                asr.insert(g.to_string(), a);
            }
        }
    }
    snap.prefs = Some(Prefs {
        cfa: pref(s, CFA, "EnableControlledFolderAccess").unwrap_or(0),
        allowed_apps: None,
        asr,
        asr_exclusions: None,
        maps: pref(s, "Spynet", "SpynetReporting").unwrap_or(2),
        samples: pref(s, "Spynet", "SubmitSamplesConsent").unwrap_or(1),
        cloud: pref(s, "MpEngine", "MpCloudBlockLevel").unwrap_or(0),
        bafs_disabled: pref(s, "Spynet", "DisableBlockAtFirstSeen").unwrap_or(0) != 0,
        pua: pref(s, "", "PUAProtection").or_else(|| pref(s, "MpEngine", "MpEnablePus")).unwrap_or(0),
        network: pref(s, NETWORK, "EnableNetworkProtection").unwrap_or(0),
    });
    let dword = |key: &str, v: &str| s.reg(HKLM, key, v).dword();
    let passive = dword(DEFENDER, "PassiveMode") == Some(1);
    let off = dword(DEFENDER_POLICY, "DisableAntiSpyware") == Some(1) || dword(DEFENDER, "DisableAntiVirus") == Some(1);
    snap.status = Some(DefenderStatus {
        running_mode: if passive { "Passive Mode" } else { "Normal" }.to_string(),
        service: dword(DEFENDER, "IsServiceRunning") != Some(0),
        antivirus: !off,
        realtime: true,
        tamper: dword(&format!(r"{DEFENDER}\Features"), "TamperProtection").map(|t| t == 5),
    });
    snap
}

fn summary(check: &str) -> &'static str {
    match check {
        "defender-cloud" => "Set Defender's cloud protection to High and turn on block at first sight",
        "pua-protection" => "Turn on blocking of potentially unwanted apps",
        "asr-rules" => "Turn on the recommended attack surface reduction rules",
        "network-protection" => "Turn on Defender network protection",
        _ => "Turn on the Microsoft vulnerable driver blocklist",
    }
}

fn good_text(check: &str, snap: &Snapshot, defs: &[&'static Def]) -> String {
    match check {
        "defender-cloud" => format!("{}, with block at first sight", items::value_text(defs[0], snap)),
        "asr-rules" => format!("All {} recommended rules are on", defs.len()),
        _ => items::value_text(defs[0], snap),
    }
}

pub fn evaluate(check: &str, s: &dyn Source) -> (Status, String, Option<FixPlan>) {
    let defs = items_of(check);
    if defs.is_empty() {
        return (Status::Unknown, "Unknown check".into(), None);
    }
    let snap = registry_snapshot(s);
    if defs.iter().any(|d| d.defender()) {
        if snap.prefs.is_none() {
            return (Status::Unknown, "Microsoft Defender is not installed on this PC".into(), None);
        }
        if !snap.defender().active {
            return (Status::Unknown, "Not in use: another antivirus is in charge, or Defender is off".into(), None);
        }
    }
    if check == "asr-rules" && !asr_readable(s) && snap.prefs.as_ref().is_some_and(|p| p.asr.is_empty()) {
        return (Status::Unknown, "Only an administrator can read these rules".into(), None);
    }
    let off: Vec<&'static Def> = defs.iter().copied().filter(|d| items::is_on(d, &snap) != Some(true)).collect();
    if off.is_empty() {
        return (Status::Good, good_text(check, &snap, &defs), None);
    }
    if check == "network-protection" && snap.home_edition() {
        return (
            Status::Unknown,
            "Off. Microsoft only promises network protection on Windows Pro and Enterprise".into(),
            None,
        );
    }
    let cfg = WinSecConfig::default();
    let steps: Vec<Step> = off
        .iter()
        .map(|d| Step::WinSec { id: d.id.to_string(), on: true, values: items::targets(d, &snap, &cfg) })
        .collect();
    let value = if defs.len() == 1 {
        items::value_text(defs[0], &snap)
    } else {
        format!("Off: {}", off.iter().map(|d| d.label).collect::<Vec<_>>().join("; "))
    };
    let mut plan = FixPlan::auto(summary(check), steps);
    if off.iter().any(|d| d.needs_reboot) {
        plan = plan.reboot();
    }
    plan = match check {
        "asr-rules" => plan.with_confirm("Programs you build yourself, and portable apps run straight from a pen drive, may be stopped. You can add a project folder as an exclusion under Protection > Windows protections, and undo this.").with_link("windowsdefender://threatsettings"),
        "driver-blocklist" => plan.with_link("windowsdefender://coreisolation"),
        _ => plan.with_link("windowsdefender://threatsettings"),
    };
    (Status::Warning, value, Some(plan))
}

pub fn describe(id: &str, on: bool) -> String {
    if on {
        format!("turn on {} in Windows", super::label(id))
    } else {
        format!("put back the earlier Windows setting for {}", super::label(id))
    }
}

pub fn capture(id: &str, values: &[Entry]) -> Result<Step> {
    let def = items::find(id).with_context(|| format!("unknown Windows protection '{id}'"))?;
    let sys = super::live();
    let powershell = def.uses_powershell() || values.iter().any(|e| e.setting.uses_powershell());
    let snap = sys.snapshot(powershell)?;
    let current: Vec<Entry> = values.iter().map(|e| Entry::new(e.setting.clone(), snap.value(&e.setting))).collect();
    if let Some(e) = current.iter().find(|e| !e.value.known()) {
        bail!("couldn't read {}", e.setting.describe());
    }
    Ok(Step::WinSec { id: def.id.to_string(), on: items::is_on(def, &snap) == Some(true), values: current })
}

pub fn set(id: &str, values: &[Entry]) -> Result<()> {
    let def = items::find(id).with_context(|| format!("unknown Windows protection '{id}'"))?;
    let sys = super::live();
    if !sys.elevated() {
        return Err(crate::config::needs_admin_error("changing Windows protections needs administrator rights"));
    }
    let powershell = def.uses_powershell() || values.iter().any(|e| e.setting.uses_powershell());
    let applied = sys.apply(values, powershell);
    match applied.error {
        Some(e) => bail!("{e}"),
        None => Ok(()),
    }
}

#[cfg(test)]
pub fn healthy_registry() -> Vec<(Hive, String, String, RegValue)> {
    let mut out = vec![
        (HKLM, format!(r"{DEFENDER}\MpEngine"), "MpCloudBlockLevel".to_string(), RegValue::Dword(2)),
        (HKLM, format!(r"{DEFENDER}\Spynet"), "SpyNetReporting".to_string(), RegValue::Dword(2)),
        (HKLM, format!(r"{DEFENDER}\Spynet"), "SubmitSamplesConsent".to_string(), RegValue::Dword(1)),
        (HKLM, DEFENDER.to_string(), "PUAProtection".to_string(), RegValue::Dword(1)),
        (HKLM, format!(r"{DEFENDER}\{NETWORK}"), "EnableNetworkProtection".to_string(), RegValue::Dword(1)),
    ];
    for def in items_of("asr-rules") {
        if let items::Kind::Asr(g) = def.kind {
            out.push((HKLM, format!(r"{DEFENDER}\{ASR_RULES}"), g.to_string(), RegValue::Dword(1)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::state::{Pref, Setting, Value};
    use super::*;
    use std::collections::{HashMap, HashSet};

    #[derive(Default)]
    struct Reg {
        values: HashMap<(String, String), RegValue>,
        keys: HashSet<String>,
        locked: HashSet<String>,
    }

    impl Reg {
        fn healthy() -> Reg {
            let mut r = Reg::default();
            r.keys.insert(WINDEFEND.to_lowercase());
            r = r.set(NT_VERSION, "EditionID", RegValue::Sz("Professional".into()));
            r = r.set(NT_VERSION, "CurrentBuildNumber", RegValue::Sz("26100".into()));
            for (_, k, v, d) in healthy_registry() {
                r = r.set(&k, &v, d);
            }
            r
        }

        fn set(mut self, key: &str, value: &str, data: RegValue) -> Reg {
            self.keys.insert(key.to_lowercase());
            self.values.insert((key.to_lowercase(), value.to_lowercase()), data);
            self
        }
    }

    impl Source for Reg {
        fn reg(&self, _: Hive, key: &str, value: &str) -> RegValue {
            if self.locked.contains(&key.to_lowercase()) {
                return RegValue::Absent;
            }
            self.values.get(&(key.to_lowercase(), value.to_lowercase())).cloned().unwrap_or(RegValue::Absent)
        }
        fn key_exists(&self, _: Hive, key: &str) -> bool {
            self.keys.contains(&key.to_lowercase())
        }
        fn readable(&self, _: Hive, key: &str) -> bool {
            !self.locked.contains(&key.to_lowercase())
        }
        fn guest(&self) -> Option<crate::platform::checkup::Guest> {
            None
        }
        fn code_integrity(&self) -> Option<u32> {
            None
        }
        fn uefi(&self) -> Option<bool> {
            None
        }
        fn last_update_install(&self) -> Option<chrono::DateTime<chrono::Utc>> {
            None
        }
        fn bitlocker(&self) -> Option<i64> {
            None
        }
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::Utc::now()
        }
    }

    #[test]
    fn healthy_registry_is_good_everywhere() {
        let r = Reg::healthy();
        for id in CHECK_IDS {
            let (status, value, fix) = evaluate(id, &r);
            assert_eq!(status, Status::Good, "{id}: {value}");
            assert!(fix.is_none());
        }
        assert_eq!(evaluate("defender-cloud", &r).1, "High, with block at first sight");
        assert_eq!(evaluate("driver-blocklist", &r).1, "On (Windows default)");
    }

    #[test]
    fn cloud_fix_carries_exact_targets() {
        let r = Reg::healthy().set(&format!(r"{DEFENDER}\MpEngine"), "MpCloudBlockLevel", RegValue::Dword(0)).set(
            &format!(r"{DEFENDER}\Spynet"),
            "SpyNetReporting",
            RegValue::Dword(0),
        );
        let (status, value, fix) = evaluate("defender-cloud", &r);
        assert_eq!(status, Status::Warning);
        assert!(value.starts_with("Off: Cloud protection level: High; Block at first sight"));
        let plan = fix.unwrap();
        assert!(plan.needs_admin && plan.is_automatic());
        assert_eq!(plan.steps.len(), 2);
        match &plan.steps[0] {
            Step::WinSec { id, on, values } => {
                assert_eq!(id, "cloud-high");
                assert!(*on);
                assert_eq!(
                    values,
                    &vec![
                        Entry::new(Setting::Pref(Pref::CloudBlockLevel), Value::Number(2)),
                        Entry::new(Setting::Pref(Pref::MapsReporting), Value::Number(2)),
                    ]
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(plan.steps[0].target(), "winsec:cloud-high");
        assert_eq!(plan.steps[0].describe(), "turn on Cloud protection level: High in Windows");
    }

    #[test]
    fn policy_values_win_and_text_values_parse() {
        let r =
            Reg::healthy().set(&format!(r"{DEFENDER_POLICY}\{ASR_RULES}"), items::ASR_LSASS, RegValue::Sz("2".into()));
        let (status, _, fix) = evaluate("asr-rules", &r);
        assert_eq!(status, Status::Warning);
        let plan = fix.unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert!(plan.confirm.is_some());
    }

    #[test]
    fn asr_rules_unreadable_without_admin() {
        let mut r = Reg::healthy();
        r.locked.insert(format!(r"{DEFENDER}\{ASR_RULES}").to_lowercase());
        assert_eq!(evaluate("asr-rules", &r).0, Status::Unknown);
        assert_eq!(evaluate("pua-protection", &r).0, Status::Good);
    }

    #[test]
    fn passive_defender_and_home_edition() {
        let r = Reg::healthy().set(DEFENDER, "PassiveMode", RegValue::Dword(1));
        assert_eq!(evaluate("pua-protection", &r).0, Status::Unknown);
        assert_eq!(evaluate("driver-blocklist", &r).0, Status::Good);
        let home = Reg::healthy().set(NT_VERSION, "EditionID", RegValue::Sz("CoreSingleLanguage".into())).set(
            &format!(r"{DEFENDER}\{NETWORK}"),
            "EnableNetworkProtection",
            RegValue::Dword(0),
        );
        let (status, _, fix) = evaluate("network-protection", &home);
        assert_eq!(status, Status::Unknown);
        assert!(fix.is_none());
        let none = Reg::default();
        assert_eq!(evaluate("pua-protection", &none).0, Status::Unknown);
    }

    #[test]
    fn driver_blocklist_needs_restart() {
        let r = Reg::healthy().set(CI_CONFIG, BLOCKLIST_VALUE, RegValue::Dword(0));
        let (status, value, fix) = evaluate("driver-blocklist", &r);
        assert_eq!((status, value.as_str()), (Status::Warning, "Off"));
        let plan = fix.unwrap();
        assert!(plan.needs_reboot);
        assert_eq!(plan.link.as_deref(), Some("windowsdefender://coreisolation"));
    }
}
