use super::state::{Entry, Pref, Setting, Snapshot, Value, OPTION_NOTSET};
use super::WinSecConfig;
use crate::platform::checkup::RegValue;
use serde::Serialize;

pub const ASR_LSASS: &str = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
pub const ASR_PREVALENCE: &str = "01443614-cd74-433a-b99e-2ecdc07bfc25";
pub const ASR_USB: &str = "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4";
pub const ASR_OFFICE_CHILD: &str = "d4f940ab-401b-4efc-aadc-ad5f3c50688a";
pub const ASR_SCRIPTS: &str = "d3e037e1-3eb8-44c8-a917-57927947596d";
pub const ASR_DRIVERS: &str = "56a863a9-875e-4185-98a7-b882c64b5ce5";
pub const ASR_RANSOMWARE: &str = "c1db55ab-c21a-4637-bb3f-a12568109d35";

pub const ASR_BLOCK: u32 = 1;
pub const CLOUD_HIGH: u32 = 2;
pub const MAPS_ADVANCED: u32 = 2;
pub const SAMPLES_SAFE: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Cfa,
    Asr(&'static str),
    CloudHigh,
    BlockAtFirstSight,
    Pua,
    NetworkProtection,
    Exploit,
    DriverBlocklist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    Defender,
    Asr,
    System,
}

#[derive(Debug)]
pub struct Def {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub may_affect: &'static str,
    pub group: Group,
    pub kind: Kind,
    pub recommended: bool,
    pub needs_reboot: bool,
}

impl Def {
    pub fn defender(&self) -> bool {
        !matches!(self.kind, Kind::Exploit | Kind::DriverBlocklist)
    }

    pub fn uses_powershell(&self) -> bool {
        !matches!(self.kind, Kind::DriverBlocklist)
    }
}

pub const DEFS: &[Def] = &[
    Def {
        id: "cloud-high",
        label: "Cloud protection level: High",
        description: "Defender asks Microsoft's cloud about suspicious files and blocks unknown ones more aggressively. This is Windows' own cloud check; Dwarpal sends nothing.",
        may_affect: "Rare or brand-new files are a little more likely to be blocked by mistake. You can restore them from Windows Security.",
        group: Group::Defender,
        kind: Kind::CloudHigh,
        recommended: true,
        needs_reboot: false,
    },
    Def {
        id: "block-first-sight",
        label: "Block at first sight",
        description: "When a new file looks suspicious, Defender holds it for a few seconds while the cloud checks it, so brand-new malware is stopped before it runs.",
        may_affect: "Opening a brand-new download can take a few seconds longer. Needs cloud-delivered protection and automatic sample submission, which Windows turns on by default.",
        group: Group::Defender,
        kind: Kind::BlockAtFirstSight,
        recommended: true,
        needs_reboot: false,
    },
    Def {
        id: "pua",
        label: "Block potentially unwanted apps",
        description: "Stops adware, bundled toolbars, fake optimizers and crypto miners that aren't strictly viruses.",
        may_affect: "Some free download managers, cracked software and bundled installers are blocked.",
        group: Group::Defender,
        kind: Kind::Pua,
        recommended: true,
        needs_reboot: false,
    },
    Def {
        id: "network-protection",
        label: "Network protection",
        description: "Blocks connections from any app, not only Edge, to sites Microsoft knows host phishing, scams or malware.",
        may_affect: "A site Microsoft rates badly is blocked in every browser and app. Browsers using QUIC or Encrypted Client Hello are only partly covered.",
        group: Group::Defender,
        kind: Kind::NetworkProtection,
        recommended: true,
        needs_reboot: false,
    },
    Def {
        id: "cfa",
        label: "Controlled folder access",
        description: "Only trusted apps may change files in Documents, Pictures, Videos, Music, Desktop and Favorites. Ransomware can't encrypt them.",
        may_affect: "Games saving to Documents, and dev tools, editors or scripts writing there, are blocked until you allow them. Windows shows a notice each time.",
        group: Group::Defender,
        kind: Kind::Cfa,
        recommended: false,
        needs_reboot: false,
    },
    Def {
        id: "asr-lsass",
        label: "Block password theft from Windows sign-in (LSASS)",
        description: "Stops programs from reading sign-in secrets out of the Windows security process, the way tools like Mimikatz do.",
        may_affect: "Almost nothing. Windows may log harmless blocks for apps that only look at the process list.",
        group: Group::Asr,
        kind: Kind::Asr(ASR_LSASS),
        recommended: true,
        needs_reboot: false,
    },
    Def {
        id: "asr-drivers",
        label: "Block abuse of vulnerable signed drivers",
        description: "Stops apps from saving old, signed drivers with known holes that attackers use to switch off security software.",
        may_affect: "Very old hardware tools, overclocking or RGB utilities that install such a driver.",
        group: Group::Asr,
        kind: Kind::Asr(ASR_DRIVERS),
        recommended: true,
        needs_reboot: false,
    },
    Def {
        id: "asr-ransomware",
        label: "Advanced protection against ransomware",
        description: "Uses Defender's cloud to stop programs that look and behave like ransomware before they run.",
        may_affect: "Programs nobody else has run yet, like ones you just built yourself, can be stopped until Microsoft knows them. Add your project folder as an exclusion.",
        group: Group::Asr,
        kind: Kind::Asr(ASR_RANSOMWARE),
        recommended: true,
        needs_reboot: false,
    },
    Def {
        id: "asr-scripts",
        label: "Block scripts from launching downloads",
        description: "Stops JavaScript and VBScript files from starting programs they just downloaded, a common trick in malicious email attachments.",
        may_affect: "Rare old installers or office scripts that download and run a program.",
        group: Group::Asr,
        kind: Kind::Asr(ASR_SCRIPTS),
        recommended: true,
        needs_reboot: false,
    },
    Def {
        id: "asr-usb",
        label: "Block unsigned programs on USB drives",
        description: "Unsigned or unknown programs can't run straight from pen drives and SD cards, where worms and the shortcut virus spread.",
        may_affect: "Portable apps or old installers you run directly from a pen drive won't start.",
        group: Group::Asr,
        kind: Kind::Asr(ASR_USB),
        recommended: true,
        needs_reboot: false,
    },
    Def {
        id: "asr-prevalence",
        label: "Block programs that are new or rare",
        description: "Programs can only run if many people already use them, they're old enough, or they're on a trusted list. Stops most brand-new malware.",
        may_affect: "Programs you build yourself, beta versions and niche tools are blocked. Add your project folder as an exclusion first.",
        group: Group::Asr,
        kind: Kind::Asr(ASR_PREVALENCE),
        recommended: false,
        needs_reboot: false,
    },
    Def {
        id: "asr-office-child",
        label: "Block Office apps from starting programs",
        description: "Word, Excel, PowerPoint, OneNote and Access can't start other programs, which stops most macro malware.",
        may_affect: "Add-ins, macros or mail-merge tools that open other programs, and some printing or PDF add-ins.",
        group: Group::Asr,
        kind: Kind::Asr(ASR_OFFICE_CHILD),
        recommended: false,
        needs_reboot: false,
    },
    Def {
        id: "exploit-protection",
        label: "Exploit protection defaults",
        description: "Keeps DEP, Control Flow Guard, SEHOP and bottom-up ASLR on for the whole PC. They make bugs in apps much harder to exploit.",
        may_affect: "Very old programs that break with these memory protections. Windows turns them on by default.",
        group: Group::System,
        kind: Kind::Exploit,
        recommended: true,
        needs_reboot: true,
    },
    Def {
        id: "driver-blocklist",
        label: "Microsoft vulnerable driver blocklist",
        description: "Windows refuses to load drivers Microsoft knows are vulnerable or used by malware.",
        may_affect: "A few old hardware utilities whose driver is on the list stop working.",
        group: Group::System,
        kind: Kind::DriverBlocklist,
        recommended: true,
        needs_reboot: true,
    },
];

pub fn find(id: &str) -> Option<&'static Def> {
    DEFS.iter().find(|d| d.id.eq_ignore_ascii_case(id.trim()))
}

pub fn recommended() -> Vec<&'static str> {
    DEFS.iter().filter(|d| d.recommended).map(|d| d.id).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    On,
    Off,
    Unknown,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "level", content = "reason", rename_all = "lowercase")]
pub enum Availability {
    Available,
    Unconfirmed(String),
    Unavailable(String),
}

pub const HOME_NETWORK_PROTECTION: &str = "Microsoft only lists network protection for Windows Pro and Enterprise. On Windows Home the switch can be set, but Microsoft doesn't promise it blocks anything. Dwarpal's Web Shield covers the same ground.";

pub fn availability(def: &Def, snap: &Snapshot) -> Availability {
    if def.defender() {
        let d = snap.defender();
        if !d.active {
            return Availability::Unavailable(d.message.unwrap_or_default());
        }
    }
    match def.kind {
        Kind::NetworkProtection if snap.home_edition() => Availability::Unconfirmed(HOME_NETWORK_PROTECTION.into()),
        Kind::Exploit if snap.mitigation.is_none() => {
            Availability::Unavailable("Windows didn't report its exploit protection settings.".into())
        }
        Kind::DriverBlocklist if snap.blocklist.is_none() => {
            Availability::Unavailable("The driver blocklist setting couldn't be read.".into())
        }
        _ => Availability::Available,
    }
}

fn maps_on(maps: u32) -> bool {
    maps >= 1
}

fn samples_on(samples: u32) -> bool {
    samples == 1 || samples == 3
}

pub fn is_on(def: &Def, snap: &Snapshot) -> Option<bool> {
    if let Kind::Exploit = def.kind {
        return snap.mitigation.map(|m| m.none_off());
    }
    if let Kind::DriverBlocklist = def.kind {
        return snap.blocklist_on();
    }
    let p = snap.prefs.as_ref()?;
    Some(match def.kind {
        Kind::Cfa => p.cfa == 1,
        Kind::Asr(g) => p.asr.get(g).is_some_and(|a| *a == ASR_BLOCK),
        Kind::CloudHigh => p.cloud >= CLOUD_HIGH && maps_on(p.maps),
        Kind::BlockAtFirstSight => !p.bafs_disabled && maps_on(p.maps) && samples_on(p.samples),
        Kind::Pua => p.pua == 1,
        Kind::NetworkProtection => p.network == 1,
        Kind::Exploit | Kind::DriverBlocklist => unreachable!(),
    })
}

pub fn state(def: &Def, snap: &Snapshot) -> State {
    if matches!(availability(def, snap), Availability::Unavailable(_)) {
        return State::Unavailable;
    }
    match is_on(def, snap) {
        Some(true) => State::On,
        Some(false) => State::Off,
        None => State::Unknown,
    }
}

fn level_name(n: u32) -> &'static str {
    match n {
        0 => "Default",
        1 => "Moderate",
        2 => "High",
        4 => "High+",
        6 => "Zero tolerance",
        _ => "Custom",
    }
}

fn asr_name(n: u32) -> &'static str {
    match n {
        0 => "Off",
        1 => "On (block)",
        2 => "Audit only",
        6 => "Warn",
        _ => "Other",
    }
}

pub fn value_text(def: &Def, snap: &Snapshot) -> String {
    if let Kind::Exploit = def.kind {
        return match snap.mitigation {
            None => "Unknown".into(),
            Some(m) if !m.none_off() => format!("Off: {}", m.off_names().join(", ")),
            Some(m) if m.all_explicit() => "On".into(),
            Some(m) if m.parts().iter().all(|(_, v)| *v == OPTION_NOTSET) => "On (Windows default)".into(),
            Some(_) => "On".into(),
        };
    }
    if let Kind::DriverBlocklist = def.kind {
        return match (snap.blocklist_on(), &snap.blocklist) {
            (None, _) => "Unknown".into(),
            (Some(true), Some(RegValue::Absent)) => "On (Windows default)".into(),
            (Some(true), _) => "On".into(),
            (Some(false), _) => "Off".into(),
        };
    }
    let Some(p) = snap.prefs.as_ref() else { return "Unknown".into() };
    let on_off = |b: bool| if b { "On" } else { "Off" }.to_string();
    match def.kind {
        Kind::Cfa => match p.cfa {
            0 => "Off".into(),
            1 => "On".into(),
            2 => "Audit only".into(),
            3 => "Blocks disk changes only".into(),
            4 => "Audits disk changes only".into(),
            _ => "Other".into(),
        },
        Kind::Asr(g) => p.asr.get(g).map_or("Off".into(), |a| asr_name(*a).into()),
        Kind::CloudHigh if !maps_on(p.maps) => format!("{} (cloud protection is off)", level_name(p.cloud)),
        Kind::CloudHigh => level_name(p.cloud).into(),
        Kind::BlockAtFirstSight if p.bafs_disabled => "Off".into(),
        Kind::BlockAtFirstSight if !maps_on(p.maps) => "Off (cloud protection is off)".into(),
        Kind::BlockAtFirstSight if !samples_on(p.samples) => "Off (automatic sample submission is off)".into(),
        Kind::BlockAtFirstSight => "On".into(),
        Kind::Pua if p.pua == 2 => "Audit only".into(),
        Kind::Pua => on_off(p.pua == 1),
        Kind::NetworkProtection if p.network == 2 => "Audit only".into(),
        Kind::NetworkProtection => on_off(p.network == 1),
        Kind::Exploit | Kind::DriverBlocklist => unreachable!(),
    }
}

fn want(out: &mut Vec<Entry>, snap: &Snapshot, setting: Setting, target: Value) {
    if snap.value(&setting) != target {
        out.push(Entry::new(setting, target));
    }
}

fn want_maps(out: &mut Vec<Entry>, snap: &Snapshot) {
    if snap.prefs.as_ref().is_some_and(|p| !maps_on(p.maps)) {
        out.push(Entry::new(Setting::Pref(Pref::MapsReporting), Value::Number(MAPS_ADVANCED)));
    }
}

pub fn targets(def: &Def, snap: &Snapshot, cfg: &WinSecConfig) -> Vec<Entry> {
    let mut out = Vec::new();
    let on = is_on(def, snap) == Some(true);
    match def.kind {
        Kind::Cfa => {
            if !on {
                out.push(Entry::new(Setting::Pref(Pref::ControlledFolderAccess), Value::Number(1)));
            }
            for app in &cfg.allowed_apps {
                want(&mut out, snap, Setting::AllowedApp(app.clone()), Value::Present(true));
            }
        }
        Kind::Asr(g) => {
            if !on {
                out.push(Entry::new(Setting::asr(g), Value::Number(ASR_BLOCK)));
            }
            if matches!(g, ASR_RANSOMWARE | ASR_PREVALENCE) {
                want_maps(&mut out, snap);
            }
            for path in &cfg.exclusions {
                want(&mut out, snap, Setting::AsrExclusion(path.clone()), Value::Present(true));
            }
        }
        Kind::CloudHigh => {
            if snap.prefs.as_ref().is_some_and(|p| p.cloud < CLOUD_HIGH) {
                out.push(Entry::new(Setting::Pref(Pref::CloudBlockLevel), Value::Number(CLOUD_HIGH)));
            }
            want_maps(&mut out, snap);
        }
        Kind::BlockAtFirstSight => {
            if let Some(p) = &snap.prefs {
                if p.bafs_disabled {
                    out.push(Entry::new(Setting::Pref(Pref::DisableBlockAtFirstSeen), Value::Number(0)));
                }
                if !samples_on(p.samples) {
                    out.push(Entry::new(Setting::Pref(Pref::SubmitSamplesConsent), Value::Number(SAMPLES_SAFE)));
                }
            }
            want_maps(&mut out, snap);
        }
        Kind::Pua if !on => out.push(Entry::new(Setting::Pref(Pref::PuaProtection), Value::Number(1))),
        Kind::NetworkProtection if !on => {
            out.push(Entry::new(Setting::Pref(Pref::NetworkProtection), Value::Number(1)))
        }
        Kind::Exploit if !on => out.push(Entry::new(Setting::Exploit, Value::Number(1))),
        Kind::DriverBlocklist if !on => {
            out.push(Entry::new(Setting::DriverBlocklist, Value::Raw(vec![RegValue::Dword(1)])))
        }
        _ => {}
    }
    out
}

pub fn settings_of(def: &Def, cfg: &WinSecConfig) -> Vec<Setting> {
    let mut out = match def.kind {
        Kind::Cfa => vec![Setting::Pref(Pref::ControlledFolderAccess)],
        Kind::Asr(g) => vec![Setting::asr(g)],
        Kind::CloudHigh => vec![Setting::Pref(Pref::CloudBlockLevel), Setting::Pref(Pref::MapsReporting)],
        Kind::BlockAtFirstSight => vec![
            Setting::Pref(Pref::DisableBlockAtFirstSeen),
            Setting::Pref(Pref::SubmitSamplesConsent),
            Setting::Pref(Pref::MapsReporting),
        ],
        Kind::Pua => vec![Setting::Pref(Pref::PuaProtection)],
        Kind::NetworkProtection => vec![Setting::Pref(Pref::NetworkProtection)],
        Kind::Exploit => vec![Setting::Exploit],
        Kind::DriverBlocklist => vec![Setting::DriverBlocklist],
    };
    if matches!(def.kind, Kind::Asr(ASR_RANSOMWARE | ASR_PREVALENCE)) {
        out.push(Setting::Pref(Pref::MapsReporting));
    }
    if def.kind == Kind::Cfa {
        out.extend(cfg.allowed_apps.iter().map(|a| Setting::AllowedApp(a.clone())));
    }
    if matches!(def.kind, Kind::Asr(_)) {
        out.extend(cfg.exclusions.iter().map(|p| Setting::AsrExclusion(p.clone())));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::state::{Mitigation, Prefs};
    use super::*;

    fn snap(prefs: Prefs) -> Snapshot {
        Snapshot {
            prefs: Some(prefs),
            mitigation: Some(Mitigation::default()),
            blocklist: Some(RegValue::Dword(1)),
            exploit_raw: vec![RegValue::Absent, RegValue::Absent],
            edition: "Professional".into(),
            build: 26100,
            ..Snapshot::default()
        }
    }

    fn base() -> Prefs {
        Prefs { maps: 2, samples: 1, pua: 1, ..Prefs::default() }
    }

    #[test]
    fn ids_are_unique_kebab_case_and_guids_are_lowercase() {
        let mut ids: Vec<_> = DEFS.iter().map(|d| d.id).collect();
        assert!(ids.iter().all(|i| i.chars().all(|c| c.is_ascii_lowercase() || c == '-')));
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), DEFS.len());
        for d in DEFS {
            if let Kind::Asr(g) = d.kind {
                assert_eq!(g, g.to_ascii_lowercase());
                assert_eq!(g.len(), 36);
            }
            assert!(!d.description.is_empty() && !d.may_affect.is_empty());
        }
    }

    #[test]
    fn risky_items_are_not_recommended() {
        for id in ["cfa", "asr-prevalence", "asr-office-child"] {
            assert!(!find(id).unwrap().recommended, "{id}");
        }
        for id in [
            "cloud-high",
            "block-first-sight",
            "pua",
            "asr-lsass",
            "asr-drivers",
            "asr-ransomware",
            "network-protection",
            "driver-blocklist",
        ] {
            assert!(find(id).unwrap().recommended, "{id}");
        }
        assert_eq!(find(" CFA ").unwrap().id, "cfa");
        assert!(find("nope").is_none());
    }

    #[test]
    fn cloud_high_also_turns_on_maps() {
        let s = snap(Prefs { maps: 0, ..base() });
        let def = find("cloud-high").unwrap();
        assert_eq!(state(def, &s), State::Off);
        let t = targets(def, &s, &WinSecConfig::default());
        assert_eq!(
            t,
            vec![
                Entry::new(Setting::Pref(Pref::CloudBlockLevel), Value::Number(2)),
                Entry::new(Setting::Pref(Pref::MapsReporting), Value::Number(2)),
            ]
        );
        let s = snap(Prefs { cloud: 4, ..base() });
        assert_eq!(state(def, &s), State::On);
        assert!(targets(def, &s, &WinSecConfig::default()).is_empty());
        assert_eq!(value_text(def, &s), "High+");
    }

    #[test]
    fn block_at_first_sight_needs_samples() {
        let def = find("block-first-sight").unwrap();
        let s = snap(Prefs { samples: 2, bafs_disabled: true, ..base() });
        assert_eq!(value_text(def, &s), "Off");
        let t = targets(def, &s, &WinSecConfig::default());
        assert_eq!(t.len(), 2);
        assert_eq!(t[0], Entry::new(Setting::Pref(Pref::DisableBlockAtFirstSeen), Value::Number(0)));
        assert_eq!(t[1], Entry::new(Setting::Pref(Pref::SubmitSamplesConsent), Value::Number(1)));
        let s = snap(base());
        assert_eq!(state(def, &s), State::On);
    }

    #[test]
    fn asr_rules_carry_exclusions_and_audit_becomes_block() {
        let mut prefs = base();
        prefs.asr.insert(ASR_PREVALENCE.into(), 2);
        prefs.asr_exclusions = Some(vec![r"D:\code".into()]);
        let s = snap(prefs);
        let cfg = WinSecConfig { exclusions: vec![r"d:\code\".into(), r"E:\proj".into()], ..WinSecConfig::default() };
        let def = find("asr-prevalence").unwrap();
        assert_eq!(value_text(def, &s), "Audit only");
        let t = targets(def, &s, &cfg);
        assert_eq!(
            t,
            vec![
                Entry::new(Setting::asr(ASR_PREVALENCE), Value::Number(1)),
                Entry::new(Setting::AsrExclusion(r"E:\proj".into()), Value::Present(true)),
            ]
        );
        assert!(settings_of(def, &cfg).contains(&Setting::Pref(Pref::MapsReporting)));
    }

    #[test]
    fn cfa_adds_allowed_apps_only_when_listed() {
        let s = snap(Prefs { cfa: 1, allowed_apps: Some(vec![r"C:\a.exe".into()]), ..base() });
        let def = find("cfa").unwrap();
        assert!(targets(def, &s, &WinSecConfig::default()).is_empty());
        let cfg =
            WinSecConfig { allowed_apps: vec![r"C:\a.exe".into(), r"C:\b.exe".into()], ..WinSecConfig::default() };
        assert_eq!(
            targets(def, &s, &cfg),
            vec![Entry::new(Setting::AllowedApp(r"C:\b.exe".into()), Value::Present(true))]
        );
    }

    #[test]
    fn third_party_antivirus_makes_defender_items_unavailable() {
        let mut s = snap(base());
        s.status = Some(super::super::state::DefenderStatus {
            running_mode: "Passive Mode".into(),
            service: true,
            antivirus: true,
            ..Default::default()
        });
        s.products = vec!["Windows Defender".into(), "Quick Heal Total Security".into()];
        let pua = find("pua").unwrap();
        assert_eq!(state(pua, &s), State::Unavailable);
        match availability(pua, &s) {
            Availability::Unavailable(m) => assert!(m.contains("Quick Heal Total Security")),
            other => panic!("{other:?}"),
        }
        assert_eq!(state(find("driver-blocklist").unwrap(), &s), State::On);
    }

    #[test]
    fn network_protection_is_unconfirmed_on_home() {
        let mut s = snap(base());
        let np = find("network-protection").unwrap();
        assert_eq!(availability(np, &s), Availability::Available);
        s.edition = "CoreSingleLanguage".into();
        assert!(matches!(availability(np, &s), Availability::Unconfirmed(_)));
        assert_eq!(state(np, &s), State::Off);
    }

    #[test]
    fn exploit_protection_counts_defaults_as_on() {
        let def = find("exploit-protection").unwrap();
        let mut s = snap(base());
        assert_eq!(state(def, &s), State::On);
        assert_eq!(value_text(def, &s), "On (Windows default)");
        assert!(targets(def, &s, &WinSecConfig::default()).is_empty());
        s.mitigation = Some(Mitigation { dep: 2, cfg: 1, sehop: 0, bottom_up: 2 });
        assert_eq!(state(def, &s), State::Off);
        assert_eq!(value_text(def, &s), "Off: DEP, Bottom-up ASLR");
        assert_eq!(targets(def, &s, &WinSecConfig::default()), vec![Entry::new(Setting::Exploit, Value::Number(1))]);
        s.mitigation = None;
        assert_eq!(state(def, &s), State::Unavailable);
    }

    #[test]
    fn driver_blocklist_plan_writes_the_registry_value() {
        let def = find("driver-blocklist").unwrap();
        let mut s = snap(base());
        s.blocklist = Some(RegValue::Dword(0));
        assert_eq!(state(def, &s), State::Off);
        assert_eq!(
            targets(def, &s, &WinSecConfig::default()),
            vec![Entry::new(Setting::DriverBlocklist, Value::Raw(vec![RegValue::Dword(1)]))]
        );
    }

    #[test]
    fn unknown_preferences_mean_unknown_state() {
        let mut s = snap(base());
        s.prefs = None;
        s.status = None;
        assert_eq!(state(find("asr-lsass").unwrap(), &s), State::Unavailable);
        assert_eq!(value_text(find("asr-lsass").unwrap(), &s), "Unknown");
    }
}
