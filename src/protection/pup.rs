mod browser;
pub mod programs;
mod reg;
mod remove;
mod rules;

pub use browser::{BrowserFinding, ResetChange, Roots, BROWSERS};
pub use programs::{read_programs, uninstall_roots, Program, StartupEntry, Task};
pub use remove::{remove, RemoveReport, Runner, SystemRunner};
pub use rules::Rules;

use crate::alerts;
use crate::config::{Config, Home};
use crate::util::{read_json, sha256_bytes, write_json_atomic};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const STATE_FILE: &str = "pup-state.json";
const BACKUP_DIR: &str = "pup-backups";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PupConfig {
    pub enabled: bool,
    pub check_after_full_scan: bool,
    pub ignore: Vec<String>,
    pub uninstall_wait_secs: u64,
}

impl Default for PupConfig {
    fn default() -> Self {
        Self { enabled: true, check_after_full_scan: true, ignore: vec![], uninstall_wait_secs: 600 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Adware,
    Toolbar,
    FakeOptimizer,
    Bundleware,
    BrowserHijacker,
    Scareware,
    Unwanted,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Adware => "adware",
            Category::Toolbar => "toolbar",
            Category::FakeOptimizer => "fake optimizer",
            Category::Bundleware => "bundleware",
            Category::BrowserHijacker => "browser hijacker",
            Category::Scareware => "scareware",
            Category::Unwanted => "unwanted program",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    #[default]
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HitKind {
    Program,
    Startup,
    Task,
    Browser,
}

#[derive(Debug, Clone, Serialize)]
pub struct PupHit {
    pub id: String,
    pub kind: HitKind,
    pub name: String,
    pub family: Option<String>,
    pub category: Category,
    pub confidence: Confidence,
    pub reasons: Vec<String>,
    pub publisher: Option<String>,
    pub install_dir: Option<PathBuf>,
    pub registry_key: Option<String>,
    pub uninstall_command: Option<String>,
    #[serde(skip)]
    pub quiet_uninstall_command: Option<String>,
    pub startup: Vec<StartupEntry>,
    pub tasks: Vec<Task>,
    pub browser: Option<BrowserFinding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub rules_version: u32,
    pub programs_checked: usize,
    pub ignored: usize,
    pub hits: Vec<PupHit>,
}

#[derive(Debug, Clone, Default)]
pub struct Sources {
    pub uninstall_keys: Vec<String>,
    pub run_keys: Vec<String>,
    pub browsers: Roots,
    pub tasks: Option<Vec<Task>>,
    pub check_signatures: bool,
}

impl Sources {
    pub fn system(cfg: &Config) -> Self {
        Sources {
            uninstall_keys: programs::uninstall_roots(),
            run_keys: programs::run_roots(),
            browsers: Roots { local: cfg.service.local_app_data(), roaming: cfg.service.roaming_app_data() },
            tasks: None,
            check_signatures: true,
        }
    }
}

const HIJACK_WORDS: &[&str] =
    &["search", "new tab", "newtab", "start page", "startpage", "home page", "homepage", "toolbar", "coupon", "deals"];

fn short_hash(text: &str) -> String {
    sha256_bytes(text.to_lowercase().as_bytes())[..8].to_string()
}

fn slug(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 32 {
            break;
        }
    }
    out.trim_end_matches('-').to_string()
}

fn hijack_named(name: &str) -> bool {
    let lower = name.to_lowercase();
    HIJACK_WORDS.iter().any(|w| lower.contains(w))
}

fn generic(
    p: &programs::Program,
    dir: Option<&Path>,
    startup: &[StartupEntry],
    sources: &Sources,
) -> Option<(Confidence, Vec<String>)> {
    if !p.publisher.is_empty() {
        return None;
    }
    let dir = dir?;
    if !programs::in_appdata(dir) {
        return None;
    }
    let mut reasons = vec!["no publisher".to_string(), format!("installed in AppData ({})", dir.display())];
    let opens_browser = startup.iter().any(|s| programs::launches_browser_with_url(&s.command));
    if opens_browser {
        reasons.push("opens a web page in your browser at sign-in".into());
    }
    if hijack_named(&p.name) {
        reasons.push("named like a search, new-tab or coupon add-on".into());
    }
    let hijack = opens_browser || hijack_named(&p.name);
    let unsigned = sources.check_signatures
        && [&p.quiet_uninstall, &p.uninstall]
            .into_iter()
            .flatten()
            .filter_map(|c| programs::split_command(c))
            .map(|(exe, _)| PathBuf::from(exe))
            .find(|exe| exe.is_absolute())
            .is_some_and(|exe| exe.is_file() && !programs::is_signed(&exe));
    if unsigned {
        reasons.push("its uninstaller is not digitally signed".into());
    }
    match (hijack, unsigned) {
        (true, true) => Some((Confidence::Medium, reasons)),
        (true, false) | (false, true) => Some((Confidence::Low, reasons)),
        (false, false) => None,
    }
}

pub fn analyse(sources: &Sources, rules: &Rules, ignore: &[String]) -> Report {
    let t0 = std::time::Instant::now();
    let installed = programs::read_programs(&sources.uninstall_keys);
    let startup = programs::read_startup(&sources.run_keys);
    log::debug!("pup: {} programs, {} startup entries read in {:?}", installed.len(), startup.len(), t0.elapsed());
    let tasks = match &sources.tasks {
        Some(t) => t.clone(),
        None => programs::read_tasks(),
    };
    let mut claimed_startup: HashSet<usize> = HashSet::new();
    let mut claimed_tasks: HashSet<usize> = HashSet::new();
    let mut hits = Vec::new();

    for p in &installed {
        if rules.is_mainstream_name(&p.name) {
            continue;
        }
        let dir = programs::install_dir(p);
        let mine: Vec<usize> = match &dir {
            Some(d) => (0..startup.len()).filter(|&i| programs::points_into(&startup[i].command, d)).collect(),
            None => vec![],
        };
        let my_startup: Vec<StartupEntry> = mine.iter().map(|&i| startup[i].clone()).collect();
        let mut paths: Vec<String> = dir.iter().map(|d| d.display().to_string()).collect();
        paths.extend(p.uninstall.iter().cloned());
        let mainstream_publisher = rules.is_mainstream_publisher(&p.publisher);
        let verdict = match rules.match_program(&p.name, &p.publisher, &paths) {
            Some(hit) if hit.field == rules::Field::Name || !mainstream_publisher => {
                let why = match hit.field {
                    rules::Field::Name => format!("name matches the {} family", hit.family.name),
                    rules::Field::Publisher => {
                        format!("published by {}, a known {} vendor", p.publisher, hit.family.category.label())
                    }
                    rules::Field::Path => format!("installed in a folder used by {}", hit.family.name),
                };
                Some((Some(hit.family.name.clone()), hit.family.category, hit.family.confidence, vec![why]))
            }
            Some(_) => None,
            None if mainstream_publisher => None,
            None => generic(p, dir.as_deref(), &my_startup, sources).map(|(c, r)| (None, Category::Unwanted, c, r)),
        };
        let Some((family, category, confidence, reasons)) = verdict else { continue };
        let my_tasks: Vec<usize> = match &dir {
            Some(d) => (0..tasks.len()).filter(|&i| programs::points_into(&tasks[i].command, d)).collect(),
            None => vec![],
        };
        claimed_startup.extend(mine.iter().copied());
        claimed_tasks.extend(my_tasks.iter().copied());
        hits.push(PupHit {
            id: format!("{}-{}", slug(&p.name), &short_hash(&p.key)[..6]),
            kind: HitKind::Program,
            name: p.name.clone(),
            family,
            category,
            confidence,
            reasons,
            publisher: (!p.publisher.is_empty()).then(|| p.publisher.clone()),
            install_dir: dir,
            registry_key: Some(p.key.clone()),
            uninstall_command: p.uninstall.clone(),
            quiet_uninstall_command: p.quiet_uninstall.clone(),
            startup: my_startup,
            tasks: my_tasks.iter().map(|&i| tasks[i].clone()).collect(),
            browser: None,
        });
    }

    for (i, s) in startup.iter().enumerate() {
        if claimed_startup.contains(&i) {
            continue;
        }
        let (family, category, confidence, reason) = if let Some(f) = rules.match_command(&s.command) {
            (f.name.clone(), f.category, f.confidence, format!("starts a program from a folder used by {}", f.name))
        } else if let Some((host, f)) =
            rules.hijack_in_text(&s.command).filter(|_| programs::launches_browser_with_url(&s.command))
        {
            (f.to_string(), Category::BrowserHijacker, Confidence::High, format!("opens {host} at every sign-in"))
        } else {
            continue;
        };
        hits.push(PupHit {
            id: format!("startup-{}", short_hash(&format!("{}\\{}", s.key, s.name))),
            kind: HitKind::Startup,
            name: s.name.clone(),
            family: Some(family),
            category,
            confidence,
            reasons: vec![reason],
            publisher: None,
            install_dir: None,
            registry_key: Some(s.key.clone()),
            uninstall_command: None,
            quiet_uninstall_command: None,
            startup: vec![s.clone()],
            tasks: vec![],
            browser: None,
        });
    }

    for (i, t) in tasks.iter().enumerate() {
        if claimed_tasks.contains(&i) {
            continue;
        }
        let Some(f) = rules.match_command(&t.command) else { continue };
        hits.push(PupHit {
            id: format!("task-{}", short_hash(&t.name)),
            kind: HitKind::Task,
            name: t.name.trim_start_matches('\\').to_string(),
            family: Some(f.name.clone()),
            category: f.category,
            confidence: f.confidence,
            reasons: vec![format!("scheduled task runs a program from a folder used by {}", f.name)],
            publisher: None,
            install_dir: None,
            registry_key: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            startup: vec![],
            tasks: vec![t.clone()],
            browser: None,
        });
    }

    log::debug!("pup: programs, startup entries and {} tasks checked after {:?}", tasks.len(), t0.elapsed());
    for b in browser::scan(&sources.browsers, rules, None) {
        hits.push(PupHit {
            id: format!("browser-{}-{}", b.browser, slug(&b.profile)),
            kind: HitKind::Browser,
            name: format!("{} ({})", b.browser_name, b.profile),
            family: b.family.clone(),
            category: Category::BrowserHijacker,
            confidence: b.confidence,
            reasons: b.reasons.clone(),
            publisher: None,
            install_dir: None,
            registry_key: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            startup: vec![],
            tasks: vec![],
            browser: Some(b),
        });
    }

    log::debug!("pup: browsers checked after {:?}", t0.elapsed());
    let before = hits.len();
    hits.retain(|h| !ignore.iter().any(|i| i.eq_ignore_ascii_case(&h.id)));
    let ignored = before - hits.len();
    hits.sort_by(|a, b| {
        b.confidence.cmp(&a.confidence).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Report { rules_version: rules.version, programs_checked: installed.len(), ignored, hits }
}

pub fn scan(home: &Home) -> Result<Report> {
    let cfg = home.load_config()?;
    Ok(analyse(&Sources::system(&cfg), Rules::builtin(), &cfg.pup.ignore))
}

pub fn backup_dir(home: &Home) -> PathBuf {
    home.secure_path(BACKUP_DIR)
}

pub fn find_browser(name: &str) -> Option<&'static str> {
    browser::find(name).map(|b| b.key)
}

pub fn reset_browser(home: &Home, name: &str) -> Result<Vec<ResetChange>> {
    let Some(def) = browser::find(name) else {
        let known: Vec<&str> = BROWSERS.iter().map(|b| b.key).collect();
        bail!("unknown browser {name:?}; use one of: {}", known.join(", "));
    };
    let cfg = home.load_config()?;
    let roots = Roots { local: cfg.service.local_app_data(), roaming: cfg.service.roaming_app_data() };
    let running = crate::platform::perf::running_process_names();
    let done = browser::reset(def, &roots, Rules::builtin(), &running, &backup_dir(home))?;
    for change in &done {
        alerts::record_kind(
            home,
            "pup",
            "info",
            &format!("{} ({})", def.name, change.profile),
            &format!("{}; backup saved to {}", change.changes.join(", "), change.backup.display()),
            None,
        );
    }
    Ok(done)
}

pub fn preview_browser(home: &Home, name: &str) -> Result<Vec<BrowserFinding>> {
    let Some(def) = browser::find(name) else { bail!("unknown browser {name:?}") };
    let cfg = home.load_config()?;
    let roots = Roots { local: cfg.service.local_app_data(), roaming: cfg.service.roaming_app_data() };
    Ok(browser::scan(&roots, Rules::builtin(), Some(def)))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct PupState {
    reported: Vec<String>,
    last_check: Option<String>,
}

pub fn alert_new_findings(home: &Home) -> Result<usize> {
    let cfg = home.load_config()?;
    if !cfg.pup.enabled {
        return Ok(0);
    }
    let report = analyse(&Sources::system(&cfg), Rules::builtin(), &cfg.pup.ignore);
    Ok(record_new(home, &report))
}

fn record_new(home: &Home, report: &Report) -> usize {
    let path = home.root.join(STATE_FILE);
    let mut state: PupState = read_json(&path).unwrap_or_default();
    let mut fresh = 0;
    for hit in report.hits.iter().filter(|h| h.confidence >= Confidence::Medium) {
        if state.reported.contains(&hit.id) {
            continue;
        }
        fresh += 1;
        let action = match hit.kind {
            HitKind::Browser => format!(
                "reset it with: dwarpal pup reset-browser {}",
                hit.browser.as_ref().map(|b| b.browser.as_str()).unwrap_or("<browser>")
            ),
            _ => format!("remove it with: dwarpal pup remove {}", hit.id),
        };
        alerts::record_kind(
            home,
            "pup",
            "warning",
            &hit.name,
            &format!(
                "possible {} ({} confidence): {}; {action}",
                hit.category.label(),
                hit.confidence.label(),
                hit.reasons.join("; ")
            ),
            None,
        );
    }
    state.reported = report.hits.iter().map(|h| h.id.clone()).collect();
    state.last_check = Some(crate::util::now());
    if let Err(e) = write_json_atomic(&path, &state) {
        log::debug!("could not save {}: {e:#}", path.display());
    }
    fresh
}

pub fn set_ignored(home: &Home, id: &str, ignored: bool) -> Result<bool> {
    let mut cfg = home.load_config()?;
    let before = cfg.pup.ignore.len();
    cfg.pup.ignore.retain(|i| !i.eq_ignore_ascii_case(id));
    if ignored {
        cfg.pup.ignore.push(id.to_string());
    }
    let changed = cfg.pup.ignore.len() != before || ignored;
    home.save_config(&cfg)?;
    Ok(changed)
}

#[cfg(test)]
pub(crate) mod testkit {
    use super::reg;
    use std::path::PathBuf;

    #[derive(Debug)]
    pub struct TestKey {
        pub root: String,
    }

    impl TestKey {
        pub fn new() -> Self {
            let n: u64 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
                ^ ((std::process::id() as u64) << 32);
            TestKey { root: format!(r"HKCU\Software\DwarpalTest\{n:x}") }
        }

        pub fn uninstall(&self) -> String {
            format!(r"{}\Uninstall", self.root)
        }

        pub fn run(&self) -> String {
            format!(r"{}\Run", self.root)
        }

        pub fn add_program(&self, sub: &str, values: &[(&str, &str)]) -> String {
            let key = format!(r"{}\{sub}", self.uninstall());
            for (n, v) in values {
                reg::set_string(&key, n, v).unwrap();
            }
            key
        }

        pub fn temp_dir(&self, name: &str) -> PathBuf {
            let dir = std::env::temp_dir()
                .join(format!("dwarpal-pup-{}", self.root.rsplit('\\').next().unwrap_or("x")))
                .join(name);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = reg::delete_tree(&self.root);
            reg::delete_if_empty(r"HKCU\Software\DwarpalTest");
            let dir =
                std::env::temp_dir().join(format!("dwarpal-pup-{}", self.root.rsplit('\\').next().unwrap_or("x")));
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::testkit::TestKey;
    use super::*;

    fn sources(k: &TestKey) -> Sources {
        Sources {
            uninstall_keys: vec![k.uninstall()],
            run_keys: vec![k.run()],
            browsers: Roots::default(),
            tasks: Some(vec![]),
            check_signatures: false,
        }
    }

    #[test]
    fn finds_pups_in_fake_uninstall_keys_and_skips_mainstream() {
        let k = TestKey::new();
        let junk = k.temp_dir("Conduit");
        k.add_program(
            "SearchProtect",
            &[
                ("DisplayName", "Search Protect by Conduit"),
                ("Publisher", "Client Connect LTD"),
                ("InstallLocation", &junk.display().to_string()),
                ("UninstallString", &format!("\"{}\\uninstall.exe\"", junk.display())),
            ],
        );
        k.add_program(
            "Chrome",
            &[
                ("DisplayName", "Google Chrome"),
                ("Publisher", "Google LLC"),
                ("InstallLocation", r"C:\Program Files\Google\Chrome\Application"),
            ],
        );
        k.add_program("VLC", &[("DisplayName", "VLC media player"), ("Publisher", "VideoLAN")]);
        k.add_program("7-Zip", &[("DisplayName", "7-Zip 24.08 (x64)"), ("Publisher", "Igor Pavlov")]);
        k.add_program("Hidden", &[("DisplayName", "Reimage Repair"), ("ParentKeyName", "Something")]);
        reg::set_string(&k.run(), "SPTray", &format!("\"{}\\sptray.exe\" /tray", junk.display())).unwrap();
        reg::set_string(&k.run(), "Unrelated", r#""C:\Program Files\Other\other.exe""#).unwrap();
        reg::set_string(&k.run(), "Kuai", r#""C:\Users\x\AppData\Roaming\KuaiZip\kz.exe" -auto"#).unwrap();

        let mut src = sources(&k);
        src.tasks = Some(vec![Task {
            name: r"\SearchProtectUpdate".into(),
            command: format!("\"{}\\update.exe\"", junk.display()),
        }]);
        let report = analyse(&src, Rules::builtin(), &[]);
        assert_eq!(report.programs_checked, 4, "{report:?}");
        let names: Vec<&str> = report.hits.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(report.hits.len(), 2, "{names:?}");
        let sp = report.hits.iter().find(|h| h.kind == HitKind::Program).unwrap();
        assert_eq!(sp.name, "Search Protect by Conduit");
        assert_eq!(sp.category, Category::BrowserHijacker);
        assert_eq!(sp.confidence, Confidence::High);
        assert_eq!(sp.startup.len(), 1);
        assert_eq!(sp.startup[0].name, "SPTray");
        assert_eq!(sp.tasks.len(), 1);
        let kuai = report.hits.iter().find(|h| h.kind == HitKind::Startup).unwrap();
        assert_eq!(kuai.family.as_deref(), Some("KuaiZip"));
        assert!(!names.iter().any(|n| n.contains("Chrome") || n.contains("VLC") || n.contains("7-Zip")));

        let again = analyse(&src, Rules::builtin(), std::slice::from_ref(&sp.id));
        assert_eq!((again.hits.len(), again.ignored), (1, 1));
        assert_eq!(analyse(&src, Rules::builtin(), &[]).hits[0].id, report.hits[0].id, "ids are stable");
    }

    #[test]
    fn generic_red_flags_need_more_than_a_missing_publisher() {
        let k = TestKey::new();
        let appdata = std::env::var("LOCALAPPDATA").unwrap();
        let dir = format!(r"{appdata}\DwarpalTestNoSuchApp");
        k.add_program("Plain", &[("DisplayName", "Tiny Tool"), ("InstallLocation", &dir)]);
        k.add_program("Searchy", &[("DisplayName", "Best New Tab Search"), ("InstallLocation", &format!("{dir}2"))]);
        let report = analyse(&sources(&k), Rules::builtin(), &[]);
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert_eq!(report.hits[0].name, "Best New Tab Search");
        assert_eq!(report.hits[0].category, Category::Unwanted);
        assert_eq!(report.hits[0].confidence, Confidence::Low);
    }

    #[test]
    fn new_findings_alert_once() {
        let k = TestKey::new();
        k.add_program("Rest", &[("DisplayName", "Restoro"), ("Publisher", "Restoro")]);
        let report = analyse(&sources(&k), Rules::builtin(), &[]);
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        assert_eq!(record_new(&home, &report), 1);
        assert_eq!(record_new(&home, &report), 0);
        let alerts = crate::alerts::recent(&home, 10);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "pup");
    }
}
