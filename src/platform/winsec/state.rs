use crate::platform::checkup::RegValue;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::collections::BTreeMap;

pub const MITIGATION_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel";
pub const MITIGATION_VALUES: [&str; 2] = ["MitigationOptions", "MitigationAuditOptions"];
pub const CI_CONFIG: &str = r"SYSTEM\CurrentControlSet\Control\CI\Config";
pub const BLOCKLIST_VALUE: &str = "VulnerableDriverBlocklistEnable";
pub const NT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

pub const OPTION_NOTSET: u32 = 0;
pub const OPTION_ON: u32 = 1;
pub const OPTION_OFF: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pref {
    ControlledFolderAccess,
    CloudBlockLevel,
    MapsReporting,
    SubmitSamplesConsent,
    DisableBlockAtFirstSeen,
    PuaProtection,
    NetworkProtection,
}

impl Pref {
    pub fn name(self) -> &'static str {
        match self {
            Pref::ControlledFolderAccess => "EnableControlledFolderAccess",
            Pref::CloudBlockLevel => "CloudBlockLevel",
            Pref::MapsReporting => "MAPSReporting",
            Pref::SubmitSamplesConsent => "SubmitSamplesConsent",
            Pref::DisableBlockAtFirstSeen => "DisableBlockAtFirstSeen",
            Pref::PuaProtection => "PUAProtection",
            Pref::NetworkProtection => "EnableNetworkProtection",
        }
    }

    pub fn boolean(self) -> bool {
        matches!(self, Pref::DisableBlockAtFirstSeen)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum Setting {
    Pref(Pref),
    Asr(String),
    AllowedApp(String),
    AsrExclusion(String),
    Exploit,
    DriverBlocklist,
}

impl Setting {
    pub fn asr(guid: &str) -> Setting {
        Setting::Asr(guid.to_ascii_lowercase())
    }

    pub fn uses_powershell(&self) -> bool {
        !matches!(self, Setting::DriverBlocklist)
    }

    pub fn describe(&self) -> String {
        match self {
            Setting::Pref(p) => format!("Defender {}", p.name()),
            Setting::Asr(g) => format!("ASR rule {g}"),
            Setting::AllowedApp(p) => format!("Controlled Folder Access allowed app {p}"),
            Setting::AsrExclusion(p) => format!("ASR exclusion {p}"),
            Setting::Exploit => "Exploit protection system defaults".to_string(),
            Setting::DriverBlocklist => format!(r"HKLM\{CI_CONFIG}\{BLOCKLIST_VALUE}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Value {
    Unknown,
    Absent,
    Number(u32),
    Present(bool),
    Raw(Vec<RegValue>),
}

impl Value {
    pub fn known(&self) -> bool {
        !matches!(self, Value::Unknown)
    }

    pub fn describe(&self) -> String {
        match self {
            Value::Unknown => "unknown".to_string(),
            Value::Absent => "not set".to_string(),
            Value::Number(n) => n.to_string(),
            Value::Present(true) => "listed".to_string(),
            Value::Present(false) => "not listed".to_string(),
            Value::Raw(v) => v.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub setting: Setting,
    pub value: Value,
}

impl Entry {
    pub fn new(setting: Setting, value: Value) -> Entry {
        Entry { setting, value }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prefs {
    pub cfa: u32,
    pub allowed_apps: Option<Vec<String>>,
    pub asr: BTreeMap<String, u32>,
    pub asr_exclusions: Option<Vec<String>>,
    pub maps: u32,
    pub samples: u32,
    pub cloud: u32,
    pub bafs_disabled: bool,
    pub pua: u32,
    pub network: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderStatus {
    pub running_mode: String,
    pub service: bool,
    pub antivirus: bool,
    pub realtime: bool,
    pub tamper: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mitigation {
    pub dep: u32,
    pub cfg: u32,
    pub sehop: u32,
    pub bottom_up: u32,
}

impl Mitigation {
    pub fn parts(&self) -> [(&'static str, u32); 4] {
        [("DEP", self.dep), ("CFG", self.cfg), ("SEHOP", self.sehop), ("Bottom-up ASLR", self.bottom_up)]
    }

    pub fn none_off(&self) -> bool {
        self.parts().iter().all(|(_, v)| *v != OPTION_OFF)
    }

    pub fn off_names(&self) -> Vec<&'static str> {
        self.parts().iter().filter(|(_, v)| *v == OPTION_OFF).map(|(n, _)| *n).collect()
    }

    pub fn all_explicit(&self) -> bool {
        self.parts().iter().all(|(_, v)| *v == OPTION_ON)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub prefs: Option<Prefs>,
    pub status: Option<DefenderStatus>,
    pub mitigation: Option<Mitigation>,
    pub products: Vec<String>,
    pub exploit_raw: Vec<RegValue>,
    pub blocklist: Option<RegValue>,
    pub edition: String,
    pub build: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderState {
    pub active: bool,
    pub message: Option<String>,
    pub tamper_protection: Option<bool>,
    pub other_antivirus: Vec<String>,
}

pub fn is_defender_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("windows defender") || n.contains("microsoft defender")
}

impl Snapshot {
    pub fn home_edition(&self) -> bool {
        self.edition.to_ascii_lowercase().starts_with("core")
    }

    pub fn edition_label(&self) -> String {
        let e = self.edition.to_ascii_lowercase();
        if e.is_empty() {
            "Windows".to_string()
        } else if e.starts_with("core") {
            "Windows Home".to_string()
        } else if e.starts_with("professional") {
            "Windows Pro".to_string()
        } else if e.starts_with("enterprise") {
            "Windows Enterprise".to_string()
        } else if e.starts_with("education") {
            "Windows Education".to_string()
        } else {
            format!("Windows ({})", self.edition)
        }
    }

    pub fn defender(&self) -> DefenderState {
        let others: Vec<String> = self.products.iter().filter(|p| !is_defender_name(p)).cloned().collect();
        let tamper = self.status.as_ref().and_then(|s| s.tamper);
        if self.prefs.is_none() {
            let message = if others.is_empty() {
                "Microsoft Defender isn't available on this PC, so its settings can't be changed.".to_string()
            } else {
                format!(
                    "{} protects this PC instead of Microsoft Defender, so Defender's settings have no effect. Dwarpal leaves them alone.",
                    others.join(", ")
                )
            };
            return DefenderState {
                active: false,
                message: Some(message),
                tamper_protection: tamper,
                other_antivirus: others,
            };
        }
        let mode = self.status.as_ref().map(|s| s.running_mode.to_ascii_lowercase());
        let running =
            self.status.as_ref().is_none_or(|s| s.service && s.antivirus && mode.as_deref() == Some("normal"));
        if running {
            return DefenderState { active: true, message: None, tamper_protection: tamper, other_antivirus: others };
        }
        let message = if !others.is_empty() {
            format!(
                "{} is your antivirus, so Microsoft Defender is standing by. Defender's settings only work while it is the active antivirus, so Dwarpal leaves them alone.",
                others.join(", ")
            )
        } else if mode.as_deref().is_some_and(|m| m.contains("passive")) {
            "Microsoft Defender is in passive mode because another antivirus is in charge. Its settings have no effect until it is the active antivirus again.".to_string()
        } else {
            "Microsoft Defender's antivirus isn't running, so its settings have no effect. Turn it on in Windows Security first.".to_string()
        };
        DefenderState { active: false, message: Some(message), tamper_protection: tamper, other_antivirus: others }
    }

    pub fn value(&self, setting: &Setting) -> Value {
        match setting {
            Setting::Pref(p) => match &self.prefs {
                Some(prefs) => Value::Number(pref_number(prefs, *p)),
                None => Value::Unknown,
            },
            Setting::Asr(g) => match &self.prefs {
                Some(prefs) => prefs.asr.get(&g.to_ascii_lowercase()).map_or(Value::Absent, |a| Value::Number(*a)),
                None => Value::Unknown,
            },
            Setting::AllowedApp(p) => list_value(self.prefs.as_ref().and_then(|x| x.allowed_apps.as_deref()), p),
            Setting::AsrExclusion(p) => list_value(self.prefs.as_ref().and_then(|x| x.asr_exclusions.as_deref()), p),
            Setting::Exploit => {
                if self.exploit_raw.len() == MITIGATION_VALUES.len() {
                    Value::Raw(self.exploit_raw.clone())
                } else {
                    Value::Unknown
                }
            }
            Setting::DriverBlocklist => match &self.blocklist {
                Some(v) => Value::Raw(vec![v.clone()]),
                None => Value::Unknown,
            },
        }
    }

    pub fn blocklist_on(&self) -> Option<bool> {
        match self.blocklist.as_ref()? {
            RegValue::Absent => Some(self.build >= 22621),
            v => Some(v.dword().is_some_and(|d| d != 0)),
        }
    }
}

fn pref_number(prefs: &Prefs, p: Pref) -> u32 {
    match p {
        Pref::ControlledFolderAccess => prefs.cfa,
        Pref::CloudBlockLevel => prefs.cloud,
        Pref::MapsReporting => prefs.maps,
        Pref::SubmitSamplesConsent => prefs.samples,
        Pref::DisableBlockAtFirstSeen => u32::from(prefs.bafs_disabled),
        Pref::PuaProtection => prefs.pua,
        Pref::NetworkProtection => prefs.network,
    }
}

fn list_value(list: Option<&[String]>, item: &str) -> Value {
    match list {
        Some(list) => Value::Present(list.iter().any(|x| same_path(x, item))),
        None => Value::Unknown,
    }
}

pub fn same_path(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.trim().trim_end_matches(['\\', '/']).replace('/', "\\").to_lowercase();
    norm(a) == norm(b)
}

fn number(v: &Json) -> Option<u32> {
    match v {
        Json::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Json::Bool(b) => Some(u32::from(*b)),
        Json::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn flag(v: &Json) -> Option<bool> {
    match v {
        Json::Bool(b) => Some(*b),
        Json::Number(n) => n.as_u64().map(|n| n != 0),
        Json::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Json::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

fn hidden(s: &str) -> bool {
    s.trim_start().to_ascii_lowercase().starts_with("n/a")
}

pub fn strings(v: &Json) -> Option<Vec<String>> {
    match v {
        Json::Null => Some(Vec::new()),
        Json::String(s) if hidden(s) => None,
        Json::String(s) => Some(vec![s.clone()]),
        Json::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                match item {
                    Json::String(s) if hidden(s) => return None,
                    Json::String(s) => out.push(s.clone()),
                    Json::Null => {}
                    other => out.push(other.to_string()),
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn numbers(v: &Json) -> Vec<u32> {
    match v {
        Json::Array(items) => items.iter().filter_map(number).collect(),
        other => number(other).into_iter().collect(),
    }
}

pub fn parse_prefs(v: &Json) -> Option<Prefs> {
    let obj = v.as_object()?;
    let get = |k: &str| obj.get(k).unwrap_or(&Json::Null);
    let ids = strings(get("AttackSurfaceReductionRules_Ids")).unwrap_or_default();
    let actions = numbers(get("AttackSurfaceReductionRules_Actions"));
    let asr = ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.trim().to_ascii_lowercase(), actions.get(i).copied().unwrap_or(0)))
        .collect();
    Some(Prefs {
        cfa: number(get("EnableControlledFolderAccess")).unwrap_or(0),
        allowed_apps: strings(get("ControlledFolderAccessAllowedApplications")),
        asr,
        asr_exclusions: strings(get("AttackSurfaceReductionOnlyExclusions")),
        maps: number(get("MAPSReporting")).unwrap_or(0),
        samples: number(get("SubmitSamplesConsent")).unwrap_or(0),
        cloud: number(get("CloudBlockLevel")).unwrap_or(0),
        bafs_disabled: flag(get("DisableBlockAtFirstSeen")).unwrap_or(false),
        pua: number(get("PUAProtection")).unwrap_or(0),
        network: number(get("EnableNetworkProtection")).unwrap_or(0),
    })
}

pub fn parse_status(v: &Json) -> Option<DefenderStatus> {
    let obj = v.as_object()?;
    let get = |k: &str| obj.get(k).unwrap_or(&Json::Null);
    Some(DefenderStatus {
        running_mode: get("AMRunningMode").as_str().unwrap_or("").trim().to_string(),
        service: flag(get("AMServiceEnabled")).unwrap_or(false),
        antivirus: flag(get("AntivirusEnabled")).unwrap_or(false),
        realtime: flag(get("RealTimeProtectionEnabled")).unwrap_or(false),
        tamper: flag(get("IsTamperProtected")),
    })
}

pub fn parse_mitigation(v: &Json) -> Option<Mitigation> {
    let obj = v.as_object()?;
    let get = |k: &str| obj.get(k).and_then(number);
    Some(Mitigation { dep: get("dep")?, cfg: get("cfg")?, sehop: get("sehop")?, bottom_up: get("bottomup")? })
}

pub struct Probe {
    pub prefs: Option<Prefs>,
    pub status: Option<DefenderStatus>,
    pub mitigation: Option<Mitigation>,
    pub products: Vec<String>,
}

pub fn parse_probe(out: &str) -> Probe {
    let line = out.lines().rev().find(|l| l.trim_start().starts_with('{')).unwrap_or("{}");
    let v: Json = serde_json::from_str(line.trim()).unwrap_or(Json::Null);
    Probe {
        prefs: v.get("pref").and_then(parse_prefs),
        status: v.get("status").and_then(parse_status),
        mitigation: v.get("mit").and_then(parse_mitigation),
        products: v.get("av").and_then(strings).unwrap_or_default(),
    }
}

pub const PROBE_SCRIPT: &str = "$ErrorActionPreference='SilentlyContinue';$o=@{};\
try{$o.pref=Get-MpPreference|Select-Object EnableControlledFolderAccess,ControlledFolderAccessAllowedApplications,\
AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions,AttackSurfaceReductionOnlyExclusions,MAPSReporting,\
SubmitSamplesConsent,CloudBlockLevel,DisableBlockAtFirstSeen,PUAProtection,EnableNetworkProtection}catch{};\
try{$o.status=Get-MpComputerStatus|Select-Object AMRunningMode,AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected}catch{};\
try{$m=Get-ProcessMitigation -System;$o.mit=@{dep=[int]$m.Dep.Enable;cfg=[int]$m.Cfg.Enable;sehop=[int]$m.Sehop.Enable;bottomup=[int]$m.Aslr.BottomUp}}catch{};\
try{$o.av=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct|ForEach-Object{$_.displayName})}catch{};\
$o|ConvertTo-Json -Compress -Depth 4";

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn command(entry: &Entry) -> Option<String> {
    Some(match (&entry.setting, &entry.value) {
        (Setting::Pref(p), Value::Number(n)) if p.boolean() => {
            format!("Set-MpPreference -{} {}", p.name(), if *n != 0 { "$true" } else { "$false" })
        }
        (Setting::Pref(p), Value::Number(n)) => format!("Set-MpPreference -{} {n}", p.name()),
        (Setting::Asr(g), Value::Number(a)) => format!(
            "Add-MpPreference -AttackSurfaceReductionRules_Ids {} -AttackSurfaceReductionRules_Actions {a}",
            quote(g)
        ),
        (Setting::Asr(g), Value::Absent) => {
            format!("Remove-MpPreference -AttackSurfaceReductionRules_Ids {}", quote(g))
        }
        (Setting::AllowedApp(p), Value::Present(true)) => {
            format!("Add-MpPreference -ControlledFolderAccessAllowedApplications {}", quote(p))
        }
        (Setting::AllowedApp(p), Value::Present(false)) => {
            format!("Remove-MpPreference -ControlledFolderAccessAllowedApplications {}", quote(p))
        }
        (Setting::AsrExclusion(p), Value::Present(true)) => {
            format!("Add-MpPreference -AttackSurfaceReductionOnlyExclusions {}", quote(p))
        }
        (Setting::AsrExclusion(p), Value::Present(false)) => {
            format!("Remove-MpPreference -AttackSurfaceReductionOnlyExclusions {}", quote(p))
        }
        (Setting::Exploit, Value::Number(_)) => {
            "Set-ProcessMitigation -System -Enable DEP,CFG,SEHOP,BottomUp".to_string()
        }
        _ => return None,
    })
}

pub fn script(entries: &[&Entry]) -> String {
    let mut s = String::from("$ErrorActionPreference='Stop';$failed=0;");
    for (i, e) in entries.iter().enumerate() {
        if let Some(cmd) = command(e) {
            s.push_str(&format!(
                "try{{{cmd}}}catch{{$failed=1;[Console]::Out.WriteLine('step {i}: '+$_.Exception.Message)}};"
            ));
        }
    }
    s.push_str("exit $failed");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMIN_OUTPUT: &str = r#"{"pref":{"EnableControlledFolderAccess":1,"ControlledFolderAccessAllowedApplications":["C:\\Program Files\\Dwarpal\\dwarpal.exe","C:\\Tools\\git.exe"],"AttackSurfaceReductionRules_Ids":["9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2","56a863a9-875e-4185-98a7-b882c64b5ce5"],"AttackSurfaceReductionRules_Actions":[1,2],"AttackSurfaceReductionOnlyExclusions":"D:\\code","MAPSReporting":2,"SubmitSamplesConsent":1,"CloudBlockLevel":2,"DisableBlockAtFirstSeen":false,"PUAProtection":1,"EnableNetworkProtection":0},"status":{"AMRunningMode":"Normal","AMServiceEnabled":true,"AntivirusEnabled":true,"RealTimeProtectionEnabled":true,"IsTamperProtected":true},"mit":{"dep":0,"cfg":1,"sehop":0,"bottomup":2},"av":["Windows Defender"]}"#;

    const USER_OUTPUT: &str = r#"{"pref":{"EnableControlledFolderAccess":0,"ControlledFolderAccessAllowedApplications":["N/A: Must be an administrator to view exclusions"],"AttackSurfaceReductionRules_Ids":null,"AttackSurfaceReductionRules_Actions":null,"AttackSurfaceReductionOnlyExclusions":["N/A: Must be an administrator to view exclusions"],"MAPSReporting":2,"SubmitSamplesConsent":1,"CloudBlockLevel":0,"DisableBlockAtFirstSeen":false,"PUAProtection":1,"EnableNetworkProtection":0},"status":{"AMRunningMode":"Normal","AMServiceEnabled":true,"AntivirusEnabled":true,"RealTimeProtectionEnabled":true,"IsTamperProtected":true},"mit":{"dep":0,"cfg":0,"sehop":0,"bottomup":0},"av":"Windows Defender"}"#;

    #[test]
    fn parses_admin_preferences() {
        let p = parse_probe(&format!("WARNING: noise\n{ADMIN_OUTPUT}\n"));
        let prefs = p.prefs.unwrap();
        assert_eq!(prefs.cfa, 1);
        assert_eq!(prefs.allowed_apps.as_ref().unwrap().len(), 2);
        assert_eq!(prefs.asr.get("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"), Some(&1));
        assert_eq!(prefs.asr.get("56a863a9-875e-4185-98a7-b882c64b5ce5"), Some(&2));
        assert_eq!(prefs.asr_exclusions, Some(vec![r"D:\code".to_string()]));
        assert_eq!((prefs.maps, prefs.samples, prefs.cloud, prefs.pua, prefs.network), (2, 1, 2, 1, 0));
        assert!(!prefs.bafs_disabled);
        let status = p.status.unwrap();
        assert_eq!(status.running_mode, "Normal");
        assert_eq!(status.tamper, Some(true));
        let m = p.mitigation.unwrap();
        assert_eq!((m.dep, m.cfg, m.sehop, m.bottom_up), (0, 1, 0, 2));
        assert!(!m.none_off());
        assert_eq!(m.off_names(), vec!["Bottom-up ASLR"]);
        assert_eq!(p.products, vec!["Windows Defender".to_string()]);
    }

    #[test]
    fn hidden_lists_are_unknown_not_empty() {
        let p = parse_probe(USER_OUTPUT);
        let prefs = p.prefs.clone().unwrap();
        assert!(prefs.allowed_apps.is_none());
        assert!(prefs.asr_exclusions.is_none());
        assert!(prefs.asr.is_empty());
        let snap = Snapshot { prefs: p.prefs, status: p.status, ..Snapshot::default() };
        assert_eq!(snap.value(&Setting::AllowedApp(r"C:\x.exe".into())), Value::Unknown);
        assert_eq!(snap.value(&Setting::asr("9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2")), Value::Absent);
        assert_eq!(snap.value(&Setting::Pref(Pref::CloudBlockLevel)), Value::Number(0));
        assert_eq!(p.products, vec!["Windows Defender".to_string()]);
        assert!(p.mitigation.unwrap().none_off());
    }

    #[test]
    fn garbage_output_is_empty() {
        let p = parse_probe("Get-MpPreference : not recognized");
        assert!(p.prefs.is_none() && p.status.is_none() && p.mitigation.is_none() && p.products.is_empty());
        let p = parse_probe(r#"{"pref":{"EnableControlledFolderAccess":"2","DisableBlockAtFirstSeen":1}}"#);
        let prefs = p.prefs.unwrap();
        assert_eq!(prefs.cfa, 2);
        assert!(prefs.bafs_disabled);
    }

    #[test]
    fn defender_state_detects_another_antivirus() {
        let p = parse_probe(ADMIN_OUTPUT);
        let mut snap = Snapshot { prefs: p.prefs, status: p.status, products: p.products, ..Snapshot::default() };
        assert!(snap.defender().active);
        snap.status.as_mut().unwrap().running_mode = "Passive Mode".into();
        snap.products.push("Bitdefender Antivirus".into());
        let d = snap.defender();
        assert!(!d.active);
        assert_eq!(d.other_antivirus, vec!["Bitdefender Antivirus".to_string()]);
        assert!(d.message.unwrap().starts_with("Bitdefender Antivirus is your antivirus"));
        snap.products.pop();
        assert!(snap.defender().message.unwrap().contains("passive mode"));
        snap.prefs = None;
        assert!(!snap.defender().active);
    }

    #[test]
    fn values_for_lists_and_registry() {
        let p = parse_probe(ADMIN_OUTPUT);
        let snap = Snapshot {
            prefs: p.prefs,
            exploit_raw: vec![RegValue::Absent, RegValue::Absent],
            blocklist: Some(RegValue::Dword(1)),
            build: 26100,
            ..Snapshot::default()
        };
        assert_eq!(snap.value(&Setting::AllowedApp(r"c:\tools\GIT.exe".into())), Value::Present(true));
        assert_eq!(snap.value(&Setting::AsrExclusion(r"D:\code\".into())), Value::Present(true));
        assert_eq!(snap.value(&Setting::AsrExclusion(r"D:\other".into())), Value::Present(false));
        assert_eq!(snap.value(&Setting::Exploit), Value::Raw(vec![RegValue::Absent, RegValue::Absent]));
        assert_eq!(snap.value(&Setting::DriverBlocklist), Value::Raw(vec![RegValue::Dword(1)]));
        assert_eq!(snap.value(&Setting::Pref(Pref::DisableBlockAtFirstSeen)), Value::Number(0));
        assert_eq!(snap.blocklist_on(), Some(true));
        let absent = Snapshot { blocklist: Some(RegValue::Absent), build: 19045, ..Snapshot::default() };
        assert_eq!(absent.blocklist_on(), Some(false));
        let new = Snapshot { blocklist: Some(RegValue::Absent), build: 22621, ..Snapshot::default() };
        assert_eq!(new.blocklist_on(), Some(true));
    }

    #[test]
    fn scripts_quote_paths_and_map_values() {
        let entries = [
            Entry::new(Setting::Pref(Pref::CloudBlockLevel), Value::Number(2)),
            Entry::new(Setting::Pref(Pref::DisableBlockAtFirstSeen), Value::Number(0)),
            Entry::new(Setting::asr("C1DB55AB-C21A-4637-BB3F-A12568109D35"), Value::Number(1)),
            Entry::new(Setting::asr("c1db55ab-c21a-4637-bb3f-a12568109d35"), Value::Absent),
            Entry::new(Setting::AllowedApp(r"C:\Users\O'Neil\code.exe".into()), Value::Present(true)),
            Entry::new(Setting::AsrExclusion(r"D:\dev".into()), Value::Present(false)),
            Entry::new(Setting::Exploit, Value::Number(1)),
            Entry::new(Setting::DriverBlocklist, Value::Raw(vec![RegValue::Dword(1)])),
        ];
        let cmds: Vec<Option<String>> = entries.iter().map(command).collect();
        assert_eq!(cmds[0].as_deref(), Some("Set-MpPreference -CloudBlockLevel 2"));
        assert_eq!(cmds[1].as_deref(), Some("Set-MpPreference -DisableBlockAtFirstSeen $false"));
        assert_eq!(
            cmds[2].as_deref(),
            Some("Add-MpPreference -AttackSurfaceReductionRules_Ids 'c1db55ab-c21a-4637-bb3f-a12568109d35' -AttackSurfaceReductionRules_Actions 1")
        );
        assert!(cmds[3].as_deref().unwrap().starts_with("Remove-MpPreference -AttackSurfaceReductionRules_Ids"));
        assert_eq!(
            cmds[4].as_deref(),
            Some(r"Add-MpPreference -ControlledFolderAccessAllowedApplications 'C:\Users\O''Neil\code.exe'")
        );
        assert_eq!(cmds[5].as_deref(), Some(r"Remove-MpPreference -AttackSurfaceReductionOnlyExclusions 'D:\dev'"));
        assert_eq!(cmds[6].as_deref(), Some("Set-ProcessMitigation -System -Enable DEP,CFG,SEHOP,BottomUp"));
        assert!(cmds[7].is_none());
        let s = script(&entries.iter().collect::<Vec<_>>());
        assert!(s.starts_with("$ErrorActionPreference='Stop'"));
        assert!(s.ends_with("exit $failed"));
        assert_eq!(s.matches("try{").count(), 7);
        assert!(!s.contains('"'));
    }
}
