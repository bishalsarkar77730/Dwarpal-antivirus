use super::targets::{path_key, wild, Category, TargetRule};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sig {
    pub signed: bool,
    pub signer: String,
}

impl Sig {
    pub fn signed_by(&self, publisher: &str) -> bool {
        self.signed && !publisher.is_empty() && self.signer.to_lowercase().contains(&publisher.to_lowercase())
    }

    pub fn describe(&self) -> String {
        match (self.signed, self.signer.is_empty()) {
            (false, _) => "unsigned".into(),
            (true, true) => "signed".into(),
            (true, false) => format!("signed by {}", self.signer),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Location {
    System,
    ProgramFiles,
    UserWritable,
    Other,
}

impl Location {
    pub fn protected(self) -> bool {
        matches!(self, Location::System | Location::ProgramFiles)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Places {
    pub trusted: Vec<String>,
    pub writable: Vec<String>,
    pub system: Vec<String>,
    pub program_files: Vec<String>,
}

fn under(key: &str, prefix: &str) -> bool {
    key.len() > prefix.len() && key.starts_with(prefix) && key.as_bytes()[prefix.len()] == b'\\'
}

fn keys<I: IntoIterator<Item = PathBuf>>(paths: I) -> Vec<String> {
    let mut v: Vec<String> =
        paths.into_iter().map(|p| path_key(&p.to_string_lossy())).filter(|k| k.len() > 3).collect();
    v.sort();
    v.dedup();
    v
}

impl Places {
    pub fn detect(profile: Option<&Path>) -> Self {
        let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let windows = env("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let program_data = env("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let mut writable: Vec<PathBuf> = vec![
            windows.join("Temp"),
            windows.join("SystemTemp"),
            windows.join(r"Tasks"),
            windows.join(r"tracing"),
            program_data.clone(),
        ];
        writable.extend(env("TEMP"));
        writable.extend(env("TMP"));
        writable.extend(env("PUBLIC"));
        let users = profile
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .or_else(|| env("SystemDrive").map(|d| PathBuf::from(format!("{}\\Users", d.to_string_lossy()))));
        writable.extend(users);
        writable.extend(profile.map(Path::to_path_buf));
        let program_files: Vec<PathBuf> =
            ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].iter().filter_map(|k| env(k)).collect();
        Self {
            trusted: keys([
                program_data.join(r"Microsoft\Windows Defender\Platform"),
                program_data.join(r"Microsoft\Windows Defender Advanced Threat Protection"),
            ]),
            writable: keys(writable),
            system: keys([windows]),
            program_files: keys(program_files),
        }
    }

    pub fn classify(&self, image: &str) -> Location {
        let key = path_key(image);
        if self.trusted.iter().any(|p| under(&key, p)) {
            return Location::System;
        }
        if self.writable.iter().any(|p| under(&key, p)) || key.contains(r"\downloads\") {
            return Location::UserWritable;
        }
        if self.system.iter().any(|p| under(&key, p)) {
            return Location::System;
        }
        if self.program_files.iter().any(|p| under(&key, p)) {
            return Location::ProgramFiles;
        }
        Location::Other
    }
}

pub const TRUSTED_READERS: &[&str] = &[
    "MsMpEng.exe",
    "MpDefenderCoreService.exe",
    "NisSrv.exe",
    "MpCmdRun.exe",
    "MsSense.exe",
    "SenseIR.exe",
    "SearchIndexer.exe",
    "SearchProtocolHost.exe",
    "SearchFilterHost.exe",
    "explorer.exe",
    "OneDrive.exe",
    "Dropbox.exe",
    "GoogleDriveFS.exe",
    "bztransmit*.exe",
    "bzfilelist.exe",
    "ReflectBin.exe",
    "TrueImageHomeService.exe",
    "Veeam.Endpoint.Service.exe",
    "wbengine.exe",
    "vssvc.exe",
    "avp.exe",
    "bdservicehost.exe",
    "ekrn.exe",
    "MBAMService.exe",
    "AvastSvc.exe",
    "AVGSvc.exe",
    "mcshield.exe",
    "SophosFileScanner.exe",
    "dwarpal.exe",
    "dwarpal-ui.exe",
];

const READER_MAKERS: &[&str] = &[
    "Microsoft",
    "Dropbox",
    "Google",
    "Backblaze",
    "Macrium",
    "Paramount Software",
    "Acronis",
    "Veeam",
    "Kaspersky",
    "Bitdefender",
    "ESET",
    "Malwarebytes",
    "Avast",
    "AVG",
    "Gen Digital",
    "McAfee",
    "Musarubra",
    "Sophos",
];

pub const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "esentutl.exe",
    "certutil.exe",
    "robocopy.exe",
    "xcopy.exe",
    "forfiles.exe",
    "msbuild.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "wmic.exe",
    "python*.exe",
    "py.exe",
    "node.exe",
    "java.exe",
    "javaw.exe",
    "AutoIt3*.exe",
    "AutoHotkey*.exe",
];

pub const PUBLISHERS: &[(&str, &str)] = &[
    ("chrome.exe", "Google LLC"),
    ("msedge.exe", "Microsoft Corporation"),
    ("firefox.exe", "Mozilla Corporation"),
    ("brave.exe", "Brave Software"),
    ("opera.exe", "Opera Norway"),
    ("vivaldi.exe", "Vivaldi Technologies"),
];

const BROWSER_HOMES: &[(&str, &str, &str)] = &[
    ("Edge ", r"\microsoft\edge\application\", "Microsoft Corporation"),
    ("Edge ", r"\microsoft\edgewebview\application\", "Microsoft Corporation"),
    ("Edge ", r"\microsoft\edgecore\", "Microsoft Corporation"),
    ("Edge ", r"\microsoft\edgeupdate\", "Microsoft Corporation"),
    ("Chrome ", r"\google\chrome\application\", "Google LLC"),
    ("Brave ", r"\bravesoftware\brave-browser\application\", "Brave Software"),
    ("Firefox ", r"\mozilla firefox\", "Mozilla Corporation"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "class")]
pub enum Class {
    Allowed { reason: String },
    Unknown,
    Risky,
    Hostile { spoof: bool, script_host: bool },
}

impl Class {
    pub fn allowed(&self) -> bool {
        matches!(self, Class::Allowed { .. })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub places: Places,
    pub trusted_readers: Vec<String>,
    pub trusted_paths: Vec<String>,
    pub script_hosts: Vec<String>,
    pub publishers: Vec<(String, String)>,
    pub self_image: String,
}

pub fn file_name(image: &str) -> &str {
    image.rsplit(['\\', '/']).next().unwrap_or(image)
}

impl Policy {
    pub fn new(places: Places, extra_readers: &[String], trusted_paths: &[PathBuf], self_image: Option<&Path>) -> Self {
        Self {
            places,
            trusted_readers: TRUSTED_READERS
                .iter()
                .map(|s| s.to_string())
                .chain(extra_readers.iter().cloned())
                .collect(),
            trusted_paths: trusted_paths
                .iter()
                .map(|p| path_key(&p.to_string_lossy()))
                .filter(|k| !k.is_empty())
                .collect(),
            script_hosts: SCRIPT_HOSTS.iter().map(|s| s.to_string()).collect(),
            publishers: PUBLISHERS.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
            self_image: self_image.map(|p| path_key(&p.to_string_lossy())).unwrap_or_default(),
        }
    }

    fn publisher_for(&self, name: &str) -> Option<&str> {
        self.publishers.iter().find(|(n, _)| wild(n, name)).map(|(_, p)| p.as_str())
    }

    pub fn is_script_host(&self, name: &str) -> bool {
        self.script_hosts.iter().any(|s| wild(s, name))
    }

    pub fn classify(&self, image: &str, rule: &TargetRule, sig: &mut dyn FnMut() -> Sig) -> Class {
        let key = path_key(image);
        let name = file_name(image);
        if !self.self_image.is_empty() && key == self.self_image {
            return Class::Allowed { reason: "Dwarpal".into() };
        }
        if self.trusted_paths.iter().any(|p| key == *p || under(&key, p)) {
            return Class::Allowed { reason: "trusted path".into() };
        }
        let location = self.places.classify(image);
        let mut cached: Option<Sig> = None;
        let mut get = |cached: &mut Option<Sig>| cached.get_or_insert_with(&mut *sig).clone();
        let script_host = self.is_script_host(name);
        if let Some(publisher) = self.publisher_for(name) {
            if !get(&mut cached).signed_by(publisher) {
                return Class::Hostile { spoof: true, script_host: false };
            }
        }
        let owner = rule.owners.iter().any(|o| wild(o, name));
        let trusted = self.trusted_readers.iter().any(|o| wild(o, name));
        if owner || trusted {
            let reason = if owner { "owner" } else { "trusted reader" };
            if self.publisher_for(name).is_some() || location.protected() {
                return Class::Allowed { reason: reason.into() };
            }
            let s = get(&mut cached);
            if !s.signed {
                return Class::Hostile { spoof: true, script_host: false };
            }
            let named_by_us = !owner && TRUSTED_READERS.iter().any(|o| wild(o, name));
            if !named_by_us || READER_MAKERS.iter().any(|m| s.signed_by(m)) {
                return Class::Allowed { reason: reason.into() };
            }
        }
        if !rule.vendor.is_empty() && !script_host && get(&mut cached).signed_by(&rule.vendor) {
            return Class::Allowed { reason: format!("signed by {}", rule.vendor) };
        }
        if script_host {
            return Class::Hostile { spoof: false, script_host: true };
        }
        if rule.category == Category::Browser && location.protected() {
            let home =
                BROWSER_HOMES.iter().find(|(browser, dir, _)| rule.name.starts_with(browser) && key.contains(dir));
            if home.is_some_and(|(_, _, maker)| get(&mut cached).signed_by(maker)) {
                return Class::Allowed { reason: "part of the browser".into() };
            }
        }
        let s = get(&mut cached);
        match (s.signed, location) {
            (_, l) if l.protected() => Class::Unknown,
            (false, _) => Class::Hostile { spoof: false, script_host: false },
            (true, _) => Class::Risky,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Ignore,
    Warn { burst: bool },
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub distinct: usize,
    pub categories: usize,
    pub new_target: bool,
}

pub fn decide(class: &Class, category: Category, seen: &Seen, burst_targets: usize) -> Action {
    let burst = seen.distinct >= burst_targets.max(1);
    match class {
        Class::Allowed { .. } => Action::Ignore,
        Class::Hostile { .. } if category.immediate() || burst => Action::Block,
        Class::Risky if burst => Action::Block,
        Class::Hostile { .. } | Class::Risky if seen.new_target => Action::Warn { burst: false },
        Class::Unknown if seen.new_target => Action::Warn { burst },
        _ => Action::Ignore,
    }
}

#[derive(Debug, Default)]
struct Hits {
    events: Vec<(u64, String, Category)>,
}

#[derive(Debug, Default)]
pub struct Tracker {
    window_ms: u64,
    procs: HashMap<(u32, String), Hits>,
}

impl Tracker {
    pub fn new(window_secs: u64) -> Self {
        Self { window_ms: window_secs.max(1) * 1000, procs: HashMap::new() }
    }

    pub fn record(&mut self, pid: u32, image: &str, target: &str, category: Category, now_ms: u64) -> Seen {
        let window = self.window_ms;
        let hits = self.procs.entry((pid, path_key(image))).or_default();
        hits.events.retain(|(t, _, _)| now_ms.saturating_sub(*t) <= window);
        let new_target = !hits.events.iter().any(|(_, n, _)| n == target);
        hits.events.push((now_ms, target.to_string(), category));
        let distinct: HashSet<&str> = hits.events.iter().map(|(_, n, _)| n.as_str()).collect();
        let categories: HashSet<Category> = hits.events.iter().map(|(_, _, c)| *c).collect();
        Seen { distinct: distinct.len(), categories: categories.len(), new_target }
    }

    pub fn touched(&self, pid: u32, image: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .procs
            .get(&(pid, path_key(image)))
            .map(|h| h.events.iter().map(|(_, n, _)| n.clone()).collect())
            .unwrap_or_default();
        names.sort();
        names.dedup();
        names
    }

    pub fn categories(&self, pid: u32, image: &str) -> Vec<Category> {
        let mut cats: Vec<Category> = self
            .procs
            .get(&(pid, path_key(image)))
            .map(|h| h.events.iter().map(|(_, _, c)| *c).collect())
            .unwrap_or_default();
        cats.sort();
        cats.dedup();
        cats
    }

    pub fn forget(&mut self, pid: u32, image: &str) {
        self.procs.remove(&(pid, path_key(image)));
    }

    pub fn prune(&mut self, now_ms: u64) {
        let window = self.window_ms;
        self.procs.retain(|_, h| {
            h.events.retain(|(t, _, _)| now_ms.saturating_sub(*t) <= window);
            !h.events.is_empty()
        });
    }

    pub fn len(&self) -> usize {
        self.procs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::super::targets::builtin;
    use super::*;

    fn places() -> Places {
        Places {
            trusted: vec![r"c:\programdata\microsoft\windows defender\platform".into()],
            writable: vec![
                r"c:\users".into(),
                r"c:\windows\temp".into(),
                r"c:\programdata".into(),
                r"c:\users\tester".into(),
            ],
            system: vec![r"c:\windows".into()],
            program_files: vec![r"c:\program files".into(), r"c:\program files (x86)".into()],
        }
    }

    fn policy() -> Policy {
        Policy::new(places(), &["MyBackup.exe".into()], &[PathBuf::from(r"D:\Tools\trusted")], None)
    }

    fn rule(name: &str) -> TargetRule {
        builtin().into_iter().find(|r| r.name == name).unwrap()
    }

    fn signed(by: &str) -> Sig {
        Sig { signed: true, signer: by.into() }
    }

    fn classify(image: &str, target: &str, sig: Sig) -> Class {
        policy().classify(image, &rule(target), &mut || sig.clone())
    }

    #[test]
    fn locations() {
        let p = places();
        assert_eq!(p.classify(r"C:\Windows\System32\svchost.exe"), Location::System);
        assert_eq!(p.classify(r"C:\Windows\Temp\x.exe"), Location::UserWritable);
        assert_eq!(p.classify(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), Location::ProgramFiles);
        assert_eq!(p.classify(r"C:\Users\tester\AppData\Local\Temp\a.exe"), Location::UserWritable);
        assert_eq!(p.classify(r"C:\ProgramData\evil\a.exe"), Location::UserWritable);
        assert_eq!(
            p.classify(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe"),
            Location::System
        );
        assert_eq!(p.classify(r"E:\Downloads\x.exe"), Location::UserWritable);
        assert_eq!(p.classify(r"E:\Games\game.exe"), Location::Other);
        assert_eq!(p.classify(r"C:\Windowsevil\x.exe"), Location::Other);
    }

    #[test]
    fn real_browser_is_allowed_by_publisher() {
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        assert!(classify(chrome, "Chrome saved passwords", signed("Google LLC")).allowed());
        let user_chrome = r"C:\Users\tester\AppData\Local\Google\Chrome\Application\chrome.exe";
        assert!(classify(user_chrome, "Chrome cookies", signed("Google LLC")).allowed());
        assert!(classify(
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            "Chrome saved passwords",
            signed("Mozilla Corporation")
        )
        .allowed());
    }

    #[test]
    fn fake_browser_name_is_a_spoof() {
        let fake = r"C:\Users\tester\AppData\Local\Temp\chrome.exe";
        assert_eq!(
            classify(fake, "Chrome saved passwords", Sig::default()),
            Class::Hostile { spoof: true, script_host: false }
        );
        assert_eq!(
            classify(fake, "Chrome saved passwords", signed("Shady Ltd")),
            Class::Hostile { spoof: true, script_host: false }
        );
        let in_pf = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        assert_eq!(
            classify(in_pf, "Chrome cookies", Sig::default()),
            Class::Hostile { spoof: true, script_host: false }
        );
    }

    #[test]
    fn vendor_signed_helpers_are_allowed() {
        let updater = r"C:\Program Files (x86)\Google\GoogleUpdater\updater.exe";
        assert!(classify(updater, "Chrome encryption key", signed("Google LLC")).allowed());
        assert!(!classify(updater, "Firefox saved passwords", signed("Google LLC")).allowed());
    }

    #[test]
    fn programs_that_ship_inside_the_browser_are_allowed() {
        let helper = r"C:\Program Files (x86)\Microsoft\Edge\Application\PlatformExperiencesHelper\platform_experiences_helper.exe";
        let maker = || signed("Microsoft Corporation");
        assert!(classify(helper, "Edge encryption key", maker()).allowed());
        assert_eq!(classify(helper, "Edge encryption key", Sig::default()), Class::Unknown);
        assert_eq!(classify(helper, "Edge encryption key", signed("Some Vendor")), Class::Unknown);
        assert!(!classify(helper, "Chrome encryption key", maker()).allowed());
        let copy = r"C:\Users\tester\AppData\Local\Microsoft\Edge\Application\platform_experiences_helper.exe";
        assert!(!classify(copy, "Edge encryption key", maker()).allowed());
        let other = r"C:\Program Files\Microsoft\Tool\reader.exe";
        assert!(!classify(other, "Edge encryption key", maker()).allowed());
    }

    #[test]
    fn owners_need_signature_or_protected_location() {
        let ssh = r"C:\Windows\System32\OpenSSH\ssh.exe";
        assert!(classify(ssh, "SSH private keys", Sig::default()).allowed());
        let git_ssh = r"C:\Program Files\Git\usr\bin\ssh.exe";
        assert!(classify(git_ssh, "SSH private keys", Sig::default()).allowed());
        let node = r"C:\Users\tester\AppData\Roaming\nvm\v20\node.exe";
        assert!(classify(node, "npm token", signed("OpenJS Foundation")).allowed());
        assert_eq!(
            classify(r"C:\Users\tester\Downloads\ssh.exe", "SSH private keys", Sig::default()),
            Class::Hostile { spoof: true, script_host: false }
        );
        let exodus = r"C:\Users\tester\AppData\Local\exodus\app-24.1.1\Exodus.exe";
        assert!(classify(exodus, "Exodus wallet", signed("Exodus Movement Inc")).allowed());
    }

    #[test]
    fn trusted_readers_and_paths() {
        let defender = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe";
        assert!(classify(defender, "Chrome saved passwords", signed("Microsoft Windows Publisher")).allowed());
        let fake_defender = r"C:\Users\tester\AppData\Roaming\MsMpEng.exe";
        assert!(!classify(fake_defender, "Chrome saved passwords", Sig::default()).allowed());
        assert_eq!(classify(fake_defender, "Chrome saved passwords", signed("Cheap Cert Ltd")), Class::Risky);
        let fake_shell = r"C:\Users\tester\Music\explorer.exe";
        assert_eq!(classify(fake_shell, "Edge saved passwords", signed("Cheap Cert Ltd")), Class::Risky);
        let onedrive = r"C:\Users\tester\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
        assert!(classify(onedrive, "Chrome saved passwords", signed("Microsoft Corporation")).allowed());
        let own_pick = r"D:\Portable\MyBackup.exe";
        assert!(classify(own_pick, "AWS credentials", signed("Backup Co")).allowed());
        assert!(classify(r"D:\Tools\trusted\reader.exe", "Chrome saved passwords", Sig::default()).allowed());
        assert!(classify(r"C:\Program Files\Backup\MyBackup.exe", "AWS credentials", signed("Backup Co")).allowed());
        let mut p = policy();
        p.self_image = path_key(r"C:\Program Files\Dwarpal\dwarpal.exe");
        let mut never = || -> Sig { panic!("signature must not be checked for Dwarpal itself") };
        assert!(p.classify(r"C:\Program Files\Dwarpal\dwarpal.exe", &rule("npm token"), &mut never).allowed());
    }

    #[test]
    fn unknown_readers() {
        let stealer = r"C:\Users\tester\AppData\Local\Temp\a1b2\build.exe";
        assert_eq!(
            classify(stealer, "Chrome saved passwords", Sig::default()),
            Class::Hostile { spoof: false, script_host: false }
        );
        assert_eq!(classify(stealer, "Chrome saved passwords", signed("Some Vendor")), Class::Risky);
        let pf = r"C:\Program Files\Some Vendor\tool.exe";
        assert_eq!(classify(pf, "Chrome saved passwords", signed("Some Vendor")), Class::Unknown);
        assert_eq!(classify(pf, "Chrome saved passwords", Sig::default()), Class::Unknown);
        assert_eq!(classify(r"C:\Windows\System32\dllhost.exe", "Chrome cookies", Sig::default()), Class::Unknown);
    }

    #[test]
    fn script_hosts_are_hostile_unless_owners() {
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        assert_eq!(
            classify(ps, "Edge saved passwords", signed("Microsoft Windows")),
            Class::Hostile { spoof: false, script_host: true }
        );
        assert!(classify(ps, "AWS credentials", signed("Microsoft Windows")).allowed());
        let py = r"C:\Users\tester\AppData\Local\Programs\Python\Python312\python.exe";
        assert_eq!(
            classify(py, "Chrome cookies", signed("Python Software Foundation")),
            Class::Hostile { spoof: false, script_host: true }
        );
        assert!(classify(py, "AWS credentials", signed("Python Software Foundation")).allowed());
        assert_eq!(
            classify(r"C:\Windows\System32\esentutl.exe", "Chrome cookies", signed("Microsoft Windows")),
            Class::Hostile { spoof: false, script_host: true }
        );
    }

    #[test]
    fn signature_is_checked_lazily_once() {
        let p = policy();
        let mut calls = 0;
        let mut sig = || {
            calls += 1;
            Sig::default()
        };
        let _ = p.classify(r"C:\Users\tester\Temp\chrome.exe", &rule("Chrome cookies"), &mut sig);
        assert_eq!(calls, 1);
        let mut calls2 = 0;
        let mut sig2 = || {
            calls2 += 1;
            Sig::default()
        };
        let _ = p.classify(r"C:\Windows\System32\cmd.exe", &rule("Chrome cookies"), &mut sig2);
        assert_eq!(calls2, 0);
    }

    fn seen(distinct: usize, new_target: bool) -> Seen {
        Seen { distinct, categories: 1, new_target }
    }

    #[test]
    fn decisions() {
        let hostile = Class::Hostile { spoof: false, script_host: false };
        assert_eq!(decide(&hostile, Category::Browser, &seen(1, true), 3), Action::Block);
        assert_eq!(decide(&hostile, Category::Wallet, &seen(1, true), 3), Action::Block);
        assert_eq!(decide(&hostile, Category::Developer, &seen(1, true), 3), Action::Warn { burst: false });
        assert_eq!(decide(&hostile, Category::Developer, &seen(1, false), 3), Action::Ignore);
        assert_eq!(decide(&hostile, Category::Developer, &seen(3, true), 3), Action::Block);
        assert_eq!(decide(&Class::Risky, Category::Browser, &seen(1, true), 3), Action::Warn { burst: false });
        assert_eq!(decide(&Class::Risky, Category::Browser, &seen(3, true), 3), Action::Block);
        assert_eq!(decide(&Class::Unknown, Category::Browser, &seen(1, true), 3), Action::Warn { burst: false });
        assert_eq!(decide(&Class::Unknown, Category::Browser, &seen(5, true), 3), Action::Warn { burst: true });
        assert_eq!(decide(&Class::Unknown, Category::Browser, &seen(5, false), 3), Action::Ignore);
        let allowed = Class::Allowed { reason: "owner".into() };
        assert_eq!(decide(&allowed, Category::Browser, &seen(9, true), 3), Action::Ignore);
    }

    #[test]
    fn tracker_windows() {
        let mut t = Tracker::new(60);
        let img = r"C:\Temp\x.exe";
        let s = t.record(10, img, "AWS credentials", Category::Developer, 0);
        assert_eq!(s, Seen { distinct: 1, categories: 1, new_target: true });
        let s = t.record(10, img, "AWS credentials", Category::Developer, 1_000);
        assert_eq!(s, Seen { distinct: 1, categories: 1, new_target: false });
        let s = t.record(10, img, "npm token", Category::Developer, 2_000);
        assert_eq!(s.distinct, 2);
        let s = t.record(11, img, "Telegram session", Category::Messenger, 3_000);
        assert_eq!(s.distinct, 1);
        let s = t.record(10, &img.to_uppercase(), "Telegram session", Category::Messenger, 4_000);
        assert_eq!(s, Seen { distinct: 3, categories: 2, new_target: true });
        assert_eq!(t.touched(10, img), vec!["AWS credentials", "Telegram session", "npm token"]);
        let s = t.record(10, img, "SSH private keys", Category::Developer, 63_500);
        assert_eq!(s.distinct, 2);
        t.prune(200_000);
        assert!(t.is_empty());
        t.record(12, img, "npm token", Category::Developer, 0);
        assert_eq!(t.len(), 1);
        t.forget(12, img);
        assert!(t.is_empty());
    }
}
