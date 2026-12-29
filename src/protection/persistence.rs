pub mod cmdline;
#[cfg(windows)]
pub mod reg;
pub mod sources;
pub mod trust;
pub mod watch;

use crate::alerts;
use crate::config::{Config, Home};
use crate::detection::scanner::{Scanner, Verdict};
use crate::platform::perf::GameDetector;
use crate::platform::{is_elevated, stop_processes_running};
use crate::protection::quarantine::Quarantine;
use crate::util::{read_json, write_json_atomic};
use anyhow::{bail, Result};
use cmdline::Target;
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use sources::{Category, Collected, Entry};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use trust::Signature;

pub const ALERT_KIND: &str = "persistence";
const SETTLE: Duration = Duration::from_millis(1500);
const TICK: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistenceConfig {
    pub enabled: bool,
    pub rescan_minutes: u64,
    pub registry_keys: Vec<String>,
    pub watch_winlogon: bool,
    pub watch_ifeo: bool,
    pub watch_services: bool,
    pub watch_tasks: bool,
    pub watch_startup_folders: bool,
    pub extra_folders: Vec<PathBuf>,
    pub allow: Vec<String>,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rescan_minutes: 60,
            registry_keys: [
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            ]
            .map(String::from)
            .to_vec(),
            watch_winlogon: true,
            watch_ifeo: true,
            watch_services: true,
            watch_tasks: true,
            watch_startup_folders: true,
            extra_folders: vec![],
            allow: vec![],
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub baseline_at: Option<String>,
    pub baseline_elevated: bool,
    pub last_check: Option<String>,
    pub entries: BTreeMap<String, Entry>,
    pub unreadable: BTreeSet<Category>,
    pub reported: u64,
    pub removed: u64,
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path("persistence-state.json")
}

impl State {
    pub fn load(home: &Home) -> Self {
        read_json(&state_path(home)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        write_json_atomic(&state_path(home), self)
    }

    pub fn count(&self, c: Category) -> usize {
        self.entries.values().filter(|e| e.category == c).count()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Baselined,
    Ignored(String),
    Reported { level: &'static str },
    Removed { quarantine_id: Option<String> },
    RemovalFailed(String),
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub entry: Entry,
    pub target: Option<PathBuf>,
    pub signature: Option<Signature>,
    pub threat: Option<String>,
    pub notes: Vec<String>,
    pub action: Action,
}

#[derive(Debug, Default)]
pub struct CheckReport {
    pub baseline: bool,
    pub total: usize,
    pub outcomes: Vec<Outcome>,
}

pub fn diff<'a>(known: &BTreeMap<String, Entry>, current: &'a [Entry]) -> Vec<&'a Entry> {
    current.iter().filter(|e| known.get(&e.id()).is_none_or(|k| k.fingerprint() != e.fingerprint())).collect()
}

pub fn baseline(home: &Home) -> Result<State> {
    let cfg = home.load_config()?;
    let collected = sources::collect(&cfg.persistence, &Category::ALL);
    let mut state = State::load(home);
    state.entries = collected.entries.into_iter().map(|e| (e.id(), e)).collect();
    state.unreadable = collected.unreadable;
    state.baseline_at = Some(crate::util::now());
    state.baseline_elevated = is_elevated();
    state.last_check = state.baseline_at.clone();
    state.save(home)?;
    Ok(state)
}

pub fn check(home: &Home, cats: &[Category]) -> Result<CheckReport> {
    let cfg = home.load_config()?;
    let mut state = State::load(home);
    if state.baseline_at.is_none() {
        let state = baseline(home)?;
        info!("persistence baseline recorded: {} startup entries", state.entries.len());
        return Ok(CheckReport { baseline: true, total: state.entries.len(), outcomes: vec![] });
    }
    let Collected { entries, unreadable } = sources::collect(&cfg.persistence, cats);
    let elevated = is_elevated();
    let may_prune = elevated || !state.baseline_elevated;
    let mut silent: BTreeSet<Category> = BTreeSet::new();
    for &c in cats {
        if !unreadable.contains(&c) && state.unreadable.remove(&c) {
            silent.insert(c);
        }
    }
    for c in &unreadable {
        if state.entries.values().all(|e| e.category != *c) {
            state.unreadable.insert(*c);
        }
    }
    let scanned: BTreeSet<Category> =
        cats.iter().copied().filter(|c| sources::enabled(&cfg.persistence, *c) && !unreadable.contains(c)).collect();
    if may_prune {
        let present: BTreeSet<String> = entries.iter().map(Entry::id).collect();
        state.entries.retain(|id, e| !scanned.contains(&e.category) || present.contains(id));
    }
    let mut outcomes = Vec::new();
    let mut scanner: Option<Scanner> = None;
    let fresh: Vec<Entry> = diff(&state.entries, &entries).into_iter().cloned().collect();
    for e in fresh {
        if silent.contains(&e.category) {
            state.entries.insert(e.id(), e);
            continue;
        }
        let outcome = handle(home, &cfg, &mut scanner, &e);
        match &outcome.action {
            Action::Removed { .. } => {
                state.removed += 1;
                state.reported += 1;
                state.entries.remove(&e.id());
            }
            Action::Reported { .. } | Action::RemovalFailed(_) => {
                state.reported += 1;
                state.entries.insert(e.id(), e.clone());
            }
            _ => {
                state.entries.insert(e.id(), e.clone());
            }
        }
        outcomes.push(outcome);
    }
    state.last_check = Some(crate::util::now());
    state.save(home)?;
    Ok(CheckReport { baseline: false, total: state.entries.len(), outcomes })
}

fn lower(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

fn env_dir(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty()).map(|v| v.to_lowercase().trim_end_matches('\\').to_string())
}

pub fn user_writable(path: &Path) -> bool {
    let p = lower(path);
    let system = env_dir("SystemRoot").unwrap_or_else(|| r"c:\windows".into());
    if p.starts_with(&format!(r"{system}\temp\")) || p.starts_with(&format!(r"{system}\tasks\")) {
        return true;
    }
    let protected = [Some(system), env_dir("ProgramFiles"), env_dir("ProgramFiles(x86)"), env_dir("ProgramW6432")];
    !protected.into_iter().flatten().any(|d| p.starts_with(&format!(r"{d}\")))
}

fn in_system_root(path: &Path) -> bool {
    let system = env_dir("SystemRoot").unwrap_or_else(|| r"c:\windows".into());
    lower(path).starts_with(&format!(r"{system}\"))
}

fn own_programs(home: &Home) -> Vec<String> {
    let mut known = Vec::new();
    let dir = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf));
    for e in dir.and_then(|d| fs::read_dir(d).ok()).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if name.starts_with("dwarpal") && name.ends_with(".exe") {
            known.extend(crate::util::sha256_file(&e.path()).ok());
        }
    }
    let record: Option<serde_json::Value> = read_json(&home.self_record()).ok();
    known.extend(record.and_then(|r| r["sha256"].as_str().map(str::to_lowercase)));
    known
}

pub fn is_own(home: &Home, path: &Path) -> bool {
    is_own_among(home, path, &|| own_programs(home))
}

fn is_own_among(home: &Home, path: &Path, programs: &dyn Fn() -> Vec<String>) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if !name.starts_with("dwarpal") {
        return false;
    }
    let same_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(lower))
        .is_some_and(|d| path.parent().map(lower).is_some_and(|pd| pd == d));
    if same_dir {
        return true;
    }
    let claims = lower(path).starts_with(&lower(&home.root))
        || path.components().rev().skip(1).any(|c| c.as_os_str().eq_ignore_ascii_case("dwarpal"));
    claims && crate::util::sha256_file(path).is_ok_and(|sha| programs().iter().any(|k| k.eq_ignore_ascii_case(&sha)))
}

pub fn allowed(cfg: &Config, entry: &Entry, target: Option<&Path>) -> Option<String> {
    let haystacks =
        [entry.id(), entry.name.to_lowercase(), entry.command.to_lowercase(), target.map(lower).unwrap_or_default()];
    for a in &cfg.persistence.allow {
        let a = a.trim().to_lowercase();
        if !a.is_empty() && haystacks.iter().any(|h| h.contains(&a)) {
            return Some(format!("allowed by persistence.allow \"{a}\""));
        }
    }
    let t = target.map(lower).unwrap_or_default();
    for x in &cfg.exclude {
        let x = x.trim().to_lowercase();
        if !x.is_empty() && !t.is_empty() && t.contains(&x) {
            return Some(format!("excluded path \"{x}\""));
        }
    }
    None
}

fn targets(entry: &Entry) -> Vec<Target> {
    if let Some(file) = entry.file() {
        let is_lnk = file.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk"));
        if !is_lnk {
            return vec![Target { program: file.clone(), payload: file, host: None, note: None }];
        }
    }
    entry.commands().iter().filter_map(|c| cmdline::resolve(c)).collect()
}

fn default_winlogon(name: &str) -> Option<String> {
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    match name.to_ascii_lowercase().as_str() {
        "shell" => Some("explorer.exe".into()),
        "userinit" => Some(format!(r"{system}\system32\userinit.exe,")),
        _ => None,
    }
}

fn windows_handler(target: &Path, signature: &Signature) -> bool {
    in_system_root(target)
        && !user_writable(target)
        && matches!(signature, Signature::Signed { signer, catalog }
            if *catalog || signer.to_lowercase().starts_with("microsoft "))
}

fn handle(home: &Home, cfg: &Config, scanner: &mut Option<Scanner>, entry: &Entry) -> Outcome {
    let mut targets = targets(entry);
    let handler = sources::handler_id(&entry.command).filter(|_| targets.is_empty()).map(sources::handler);
    let mut redirected = None;
    if let Some(h) = &handler {
        redirected = h.user.clone().filter(|u| h.machine.as_ref().is_none_or(|m| !m.eq_ignore_ascii_case(u)));
        targets.extend(h.user.as_ref().or(h.machine.as_ref()).and_then(|s| cmdline::resolve(s)));
    }
    let primary = targets
        .iter()
        .find(|t| !(entry.category == Category::Winlogon && default_winlogon_matches(&entry.name, t)))
        .or(targets.first())
        .cloned();
    let mut outcome = Outcome {
        entry: entry.clone(),
        target: primary.as_ref().map(|t| t.payload.clone()),
        signature: None,
        threat: None,
        notes: vec![],
        action: Action::Baselined,
    };
    if let Some(t) = &primary {
        if is_own(home, &t.payload) || is_own(home, &t.program) {
            outcome.action = Action::Ignored("Dwarpal's own entry".into());
            return outcome;
        }
    }
    if entry.category == Category::Task && crate::firewall::panic::is_own_task(&entry.name, &entry.command) {
        outcome.action = Action::Ignored("Dwarpal's own entry".into());
        return outcome;
    }
    if let Some(why) = allowed(cfg, entry, outcome.target.as_deref()) {
        outcome.action = Action::Ignored(why);
        return outcome;
    }
    if scanner.is_none() {
        match Scanner::new(home, cfg) {
            Ok(s) => *scanner = Some(s),
            Err(e) => warn!("persistence: scanner unavailable: {e:#}"),
        }
    }
    let mut threat_file: Option<PathBuf> = None;
    if let Some(sc) = scanner.as_ref() {
        let mut files: Vec<PathBuf> = targets.iter().map(|t| t.payload.clone()).collect();
        if let Some(f) = entry.file() {
            files.push(f);
        }
        for f in files {
            if !f.is_file() {
                continue;
            }
            match sc.scan_file(&f) {
                Ok(Verdict::Malicious { threat }) => {
                    outcome.threat = Some(threat);
                    threat_file = Some(f);
                    break;
                }
                Ok(Verdict::Suspicious { score, reasons }) => {
                    outcome.notes.push(format!("suspicious file (score {score}): {}", reasons.join(", ")))
                }
                Ok(Verdict::Clean) => {}
                Err(e) => debug!("persistence: could not scan {}: {e:#}", f.display()),
            }
        }
        if outcome.threat.is_none() {
            if let Verdict::Malicious { threat } =
                sc.scan_bytes(Path::new("startup-entry.txt"), entry.command.as_bytes())
            {
                outcome.threat = Some(format!("{threat} (in the command line)"));
            }
        }
    }
    for t in &targets {
        if let Some(n) = &t.note {
            outcome.notes.push(n.clone());
        }
    }
    let signature = outcome.target.as_deref().map(trust::verify);
    outcome.signature = signature.clone();
    if let Some(to) = redirected {
        outcome.notes.push(format!(
            "higher risk: this task's handler is redirected in the user's own registry to {to}, a known way to hijack Windows tasks"
        ));
    } else if handler.is_some() && outcome.threat.is_none() && outcome.notes.is_empty() {
        let windows = outcome.target.as_deref().zip(signature.as_ref()).is_some_and(|(t, s)| windows_handler(t, s));
        if windows {
            outcome.action = Action::Ignored("a task of Windows itself".into());
            return outcome;
        }
    }
    if let Some(threat) = outcome.threat.clone() {
        respond_malicious(home, cfg, &mut outcome, &threat, threat_file.as_deref());
        return outcome;
    }
    report_new(home, &mut outcome);
    outcome
}

fn default_winlogon_matches(name: &str, t: &Target) -> bool {
    let Some(def) = default_winlogon(name) else { return false };
    let def = def.trim_end_matches(',').to_lowercase();
    let def_name = Path::new(&def).file_name().map(|n| n.to_string_lossy().to_lowercase());
    let payload_name = t.payload.file_name().map(|n| n.to_string_lossy().to_lowercase());
    in_system_root(&t.payload) && def_name == payload_name
}

fn describe_target(outcome: &Outcome) -> (String, String) {
    let path =
        outcome.target.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| outcome.entry.command.clone());
    let sig = outcome.signature.as_ref().map(Signature::describe).unwrap_or_else(|| "unknown file".into());
    (path, sig)
}

fn where_text(entry: &Entry) -> String {
    format!("{} ({}): {}", entry.category.label(), entry.location, entry.command)
}

fn report_new(home: &Home, outcome: &mut Outcome) {
    let (path, sig) = describe_target(outcome);
    let signed = outcome.signature.as_ref().is_some_and(Signature::is_signed);
    let writable = outcome.target.as_deref().is_some_and(user_writable);
    let mut notes = outcome.notes.clone();
    if !signed && writable && outcome.target.as_deref().is_some_and(Path::is_file) {
        notes.insert(0, "higher risk: unsigned program in a user-writable folder".into());
    }
    let level = if signed && notes.is_empty() { "info" } else { "warning" };
    let subject = format!("New startup program: {} ({path}, {sig})", outcome.entry.display_name());
    let mut detail = where_text(&outcome.entry);
    if !notes.is_empty() {
        detail = format!("{detail}; {}", notes.join("; "));
    }
    if level == "warning" {
        warn!("{subject}: {detail}");
    } else {
        info!("{subject}: {detail}");
    }
    alerts::record_kind(home, ALERT_KIND, level, &subject, &detail, None);
    outcome.notes = notes;
    outcome.action = Action::Reported { level };
}

fn respond_malicious(home: &Home, cfg: &Config, outcome: &mut Outcome, threat: &str, file: Option<&Path>) {
    let name = outcome.entry.display_name();
    let (path, _) = describe_target(outcome);
    if !cfg.auto_quarantine {
        let subject = format!("Malicious startup entry: {name} ({path})");
        let detail = format!("{threat}; automatic quarantine is off; {}", where_text(&outcome.entry));
        warn!("{subject}: {detail}");
        alerts::record_kind(home, ALERT_KIND, "critical", &subject, &detail, None);
        outcome.action = Action::Reported { level: "critical" };
        return;
    }
    let mut done: Vec<String> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    let mut qid = None;
    if let Some(f) = file {
        let protected = in_system_root(f) && trust::verify(f).is_signed();
        if protected {
            problems.push(format!("{} is a signed Windows file and was left in place", f.display()));
        } else {
            let killed = stop_processes_running(f);
            if !killed.is_empty() {
                done.push(format!("stopped {} running process(es)", killed.len()));
            }
            match Quarantine::new(home).isolate(f, threat) {
                Ok(q) => {
                    done.push("quarantined the file".into());
                    qid = Some(q.id);
                }
                Err(e) => problems.push(format!("quarantine failed: {e:#}")),
            }
        }
    }
    match remove_entry(home, &outcome.entry) {
        Ok(what) => done.push(what),
        Err(e) => problems.push(format!("could not remove the entry: {e:#}")),
    }
    let removed = problems.iter().all(|p| !p.starts_with("could not remove"));
    let subject = if removed {
        format!("Malicious startup entry removed: {name} ({path})")
    } else {
        format!("Malicious startup entry found: {name} ({path})")
    };
    let mut detail = format!("{threat}; {}", where_text(&outcome.entry));
    if !done.is_empty() {
        detail = format!("{detail}; {}", done.join(", "));
    }
    if !problems.is_empty() {
        detail = format!("{detail}; {}", problems.join("; "));
    }
    warn!("{subject}: {detail}");
    alerts::record_kind(home, ALERT_KIND, "critical", &subject, &detail, qid.as_deref());
    outcome.action =
        if removed { Action::Removed { quarantine_id: qid } } else { Action::RemovalFailed(problems.join("; ")) };
}

#[cfg(windows)]
pub fn remove_entry(home: &Home, entry: &Entry) -> Result<String> {
    match entry.category {
        Category::Run | Category::Ifeo => {
            if reg::delete_value(&entry.location, &entry.name) {
                Ok(format!("removed the {} value", entry.category.label()))
            } else {
                bail!("deleting {}\\{} failed (needs administrator rights for HKLM)", entry.location, entry.name)
            }
        }
        Category::Winlogon => {
            let hklm = entry.location.to_ascii_uppercase().starts_with("HKLM");
            match default_winlogon(&entry.name).filter(|_| hklm) {
                Some(def) if reg::set_string(&entry.location, &entry.name, &def) => {
                    Ok(format!("restored Winlogon {} to the Windows default", entry.name))
                }
                Some(_) => bail!("restoring Winlogon {} failed (needs administrator rights)", entry.name),
                None if reg::delete_value(&entry.location, &entry.name) => {
                    Ok(format!("removed the Winlogon {} override", entry.name))
                }
                None => bail!("removing Winlogon {} failed", entry.name),
            }
        }
        Category::Service => delete_service(&entry.name),
        Category::Task => {
            let name = entry.name.split('#').next().unwrap_or(&entry.name);
            let out = crate::platform::hidden_command("schtasks").args(["/Delete", "/TN", name, "/F"]).output()?;
            if out.status.success() {
                Ok("deleted the scheduled task".into())
            } else {
                bail!("schtasks: {}", String::from_utf8_lossy(&out.stderr).trim())
            }
        }
        Category::StartupFolder => remove_startup_file(home, entry),
    }
}

#[cfg(not(windows))]
pub fn remove_entry(home: &Home, entry: &Entry) -> Result<String> {
    match entry.category {
        Category::StartupFolder => remove_startup_file(home, entry),
        _ => bail!("not supported on this platform"),
    }
}

fn remove_startup_file(home: &Home, entry: &Entry) -> Result<String> {
    let Some(file) = entry.file() else { bail!("no file") };
    if !file.exists() {
        return Ok("removed the Startup folder item".into());
    }
    Quarantine::new(home).isolate(&file, "Startup item of a malicious program")?;
    Ok("moved the Startup folder item to quarantine".into())
}

#[cfg(windows)]
fn delete_service(name: &str) -> Result<String> {
    use reg::wide;
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
        SERVICE_CONTROL_STOP, SERVICE_STATUS, SERVICE_STOP,
    };
    let w = wide(name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            bail!("cannot open the service manager");
        }
        let svc = OpenServiceW(scm, w.as_ptr(), SERVICE_STOP | DELETE);
        if svc.is_null() {
            CloseServiceHandle(scm);
            bail!("cannot open service {name} (needs administrator rights)");
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        let ok = DeleteService(svc) != 0;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if !ok {
            bail!("deleting service {name} failed");
        }
    }
    Ok(format!("stopped and deleted service {name}"))
}

fn config_stamp(home: &Home) -> Option<SystemTime> {
    fs::metadata(home.config_path()).and_then(|m| m.modified()).ok()
}

fn sleep_unless_stopped(home: &Home, total: Duration) -> bool {
    let end = Instant::now() + total;
    while Instant::now() < end {
        if home.stop_flag().exists() {
            return false;
        }
        thread::sleep(TICK.min(end.saturating_duration_since(Instant::now())));
    }
    !home.stop_flag().exists()
}

fn log_report(report: &CheckReport) {
    if report.baseline {
        info!("persistence watch: baseline of {} startup entries recorded", report.total);
    }
    for o in &report.outcomes {
        debug!("persistence: {} -> {:?}", o.entry.id(), o.action);
    }
}

pub fn guard(home: Home) {
    let mut first = true;
    loop {
        if home.stop_flag().exists() {
            return;
        }
        let cfg = home.load_config().unwrap_or_default();
        if !cfg.persistence.enabled {
            first = true;
            if !sleep_unless_stopped(&home, Duration::from_secs(30)) {
                return;
            }
            continue;
        }
        if first {
            if !sleep_unless_stopped(&home, Duration::from_secs(10)) {
                return;
            }
            match check(&home, &Category::ALL) {
                Ok(r) => log_report(&r),
                Err(e) => warn!("persistence check failed: {e:#}"),
            }
            first = false;
        }
        let stamp = config_stamp(&home);
        let scopes = sources::user_scopes();
        let mut w = watch::Watch::new(&watch::specs(&cfg.persistence, &scopes));
        info!("persistence watch online: {} change notifications", w.len());
        let mut games = GameDetector::new(&cfg.performance);
        let rescan = Duration::from_secs(cfg.persistence.rescan_minutes.max(5) * 60);
        let mut last_full = Instant::now();
        loop {
            if home.stop_flag().exists() {
                return;
            }
            w.arm();
            let mut fired = w.wait(TICK);
            if !fired.is_empty() {
                thread::sleep(SETTLE);
                w.arm();
                for c in w.wait(Duration::ZERO) {
                    if !fired.contains(&c) {
                        fired.push(c);
                    }
                }
                let started = Instant::now();
                match check(&home, &fired) {
                    Ok(r) => log_report(&r),
                    Err(e) => warn!("persistence check failed: {e:#}"),
                }
                debug!("persistence check of {fired:?} took {:?}", started.elapsed());
            }
            if last_full.elapsed() >= rescan && !games.active() {
                last_full = Instant::now();
                match check(&home, &Category::ALL) {
                    Ok(r) => log_report(&r),
                    Err(e) => warn!("persistence rescan failed: {e:#}"),
                }
            }
            if config_stamp(&home) != stamp {
                break;
            }
        }
    }
}

#[cfg(all(test, windows))]
pub(crate) fn check_one(home: &Home, cfg: &Config, entry: &Entry) -> Outcome {
    let look_only = Config { auto_quarantine: false, ..cfg.clone() };
    handle(home, &look_only, &mut None, entry)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::alerts;

    fn entry(name: &str, cmd: &str) -> Entry {
        Entry::new(Category::Run, r"HKCU\Run", name, cmd)
    }

    #[test]
    fn diff_reports_new_and_changed_entries_only() {
        let known: BTreeMap<String, Entry> =
            [entry("a", "a.exe"), entry("b", "b.exe")].into_iter().map(|e| (e.id(), e)).collect();
        let current = vec![entry("a", "a.exe"), entry("b", "evil.exe"), entry("c", "c.exe")];
        let fresh: Vec<&str> = diff(&known, &current).into_iter().map(|e| e.name.as_str()).collect();
        assert_eq!(fresh, vec!["b", "c"]);
        assert!(diff(&known, &[entry("A", "A.EXE")]).is_empty());
    }

    #[test]
    fn classifies_paths() {
        let system = std::env::var("SystemRoot").unwrap();
        assert!(!user_writable(&Path::new(&system).join(r"System32\svchost.exe")));
        assert!(user_writable(&Path::new(&system).join(r"Temp\x.exe")));
        assert!(user_writable(&dirs::data_dir().unwrap().join("x.exe")));
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().join("Dwarpal") };
        let bin = home.root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let real = b"the real program".to_vec();
        let known = || vec![crate::util::sha256_bytes(b"the real program").to_uppercase()];
        let put = |name: &str, data: &[u8]| {
            let path = bin.join(name);
            fs::write(&path, data).unwrap();
            path
        };
        assert!(is_own_among(&home, &put("dwarpal.exe", &real), &known));
        assert!(!is_own_among(&home, &put("dwarpal-helper.exe", b"a stranger"), &known));
        assert!(!is_own_among(&home, &put("evil.exe", &real), &known));
        assert!(!is_own_among(&home, &bin.join("dwarpal-missing.exe"), &known));
        let elsewhere = dir.path().join("Roaming");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("dwarpal.exe"), &real).unwrap();
        assert!(!is_own_among(&home, &elsewhere.join("dwarpal.exe"), &known));
        let beside = std::env::current_exe().unwrap().with_file_name("dwarpal-ui.exe");
        assert!(is_own_among(&home, &beside, &Vec::new));
        assert!(!is_own_among(&home, &beside.with_file_name("evil.exe"), &Vec::new));
    }

    #[test]
    fn allowlist_matches_entry_or_target() {
        let cfg = Config {
            persistence: PersistenceConfig { allow: vec!["OneDrive".into()], ..Default::default() },
            ..Default::default()
        };
        let e = entry("OneDrive", r#""C:\Users\u\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background"#);
        assert!(allowed(&cfg, &e, None).is_some());
        assert!(allowed(&cfg, &entry("x", "x.exe"), Some(Path::new(r"C:\Riot Games\x.exe"))).is_some());
        assert!(allowed(&cfg, &entry("x", "x.exe"), Some(Path::new(r"C:\Tools\x.exe"))).is_none());
    }

    struct TestKey(String);

    impl Drop for TestKey {
        fn drop(&mut self) {
            reg::delete_tree(&self.0);
        }
    }

    #[test]
    fn end_to_end_against_a_test_registry_key() {
        let id = format!("{}-{}", std::process::id(), chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default());
        let parent = TestKey(format!(r"HKCU\Software\DwarpalTest\{id}"));
        let run = format!(r"{}\Run", parent.0);
        assert!(reg::create(&run).is_some());
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let files = dir.path().join("files");
        let startup = dir.path().join("startup");
        fs::create_dir_all(&files).unwrap();
        fs::create_dir_all(&startup).unwrap();
        let cfg = Config {
            persistence: PersistenceConfig {
                registry_keys: vec![run.clone()],
                watch_winlogon: false,
                watch_ifeo: false,
                watch_services: false,
                watch_tasks: false,
                watch_startup_folders: false,
                extra_folders: vec![startup.clone()],
                allow: vec!["trusted-helper".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        home.save_config(&cfg).unwrap();

        let existing = files.join("existing.exe");
        fs::write(&existing, b"MZ existing").unwrap();
        assert!(reg::create_string(&run, "Existing", &format!("\"{}\" --tray", existing.display())));
        let report = check(&home, &Category::ALL).unwrap();
        assert!(report.baseline);
        assert_eq!(report.total, 1);
        assert!(alerts::recent(&home, 10).is_empty());

        let tool = files.join("tool.exe");
        fs::write(&tool, b"MZ harmless test program").unwrap();
        assert!(reg::create_string(&run, "Tool", &format!("\"{}\" /autostart", tool.display())));
        assert!(reg::create_string(&run, "Helper", &format!("{}\\trusted-helper.exe", files.display())));
        let evil = files.join("evil.exe");
        fs::write(&evil, format!("MZ {}", ["DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE"].join("-"))).unwrap();
        assert!(reg::create_string(&run, "Updater", &format!("cmd /c start \"\" \"{}\"", evil.display())));
        fs::write(startup.join("note.bat"), b"echo hi").unwrap();

        let report = check(&home, &Category::ALL).unwrap();
        assert!(!report.baseline);
        let by_name = |n: &str| report.outcomes.iter().find(|o| o.entry.name == n).unwrap();
        assert_eq!(by_name("Tool").action, Action::Reported { level: "warning" });
        assert!(by_name("Tool").notes.iter().any(|n| n.contains("higher risk")));
        assert!(matches!(by_name("Helper").action, Action::Ignored(_)));
        assert!(matches!(by_name("Updater").action, Action::Removed { quarantine_id: Some(_) }));
        assert_eq!(by_name("note.bat").action, Action::Reported { level: "warning" });
        assert!(!evil.exists());
        assert!(tool.exists());

        let key = reg::open(&run, windows_sys::Win32::System::Registry::KEY_READ).unwrap();
        let names: Vec<String> = key.values().into_iter().map(|(n, _)| n).collect();
        assert!(names.contains(&"Tool".to_string()));
        assert!(!names.contains(&"Updater".to_string()));

        let alerts = alerts::recent(&home, 20);
        assert!(alerts.iter().all(|a| a.kind == ALERT_KIND));
        let critical: Vec<_> = alerts.iter().filter(|a| a.level == "critical").collect();
        assert_eq!(critical.len(), 1);
        assert!(critical[0].subject.starts_with("Malicious startup entry removed: Updater"));
        assert!(critical[0].quarantine_id.is_some());
        assert!(alerts
            .iter()
            .any(|a| a.subject.starts_with("New startup program: Tool") && a.subject.contains("unsigned")));

        let again = check(&home, &Category::ALL).unwrap();
        assert!(again.outcomes.is_empty());

        assert!(reg::create_string(&run, "Updater", &format!("\"{}\"", tool.display())));
        let again = check(&home, &[Category::Run]).unwrap();
        assert_eq!(again.outcomes.len(), 1);
        drop(key);
    }
}
