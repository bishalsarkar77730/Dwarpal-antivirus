use crate::alerts;
use crate::config::{Config, Home};
use crate::detection::defender::{self, Opinion};
use crate::detection::scanner::{Scanner, Verdict};
use crate::devguard::{self, archive, deps, DevGuard, Finding, Severity};
use crate::platform::perf::{self, GameDetector};
use crate::platform::service;
use crate::platform::{browsers, process_alive, spawn_background, stop_processes_running};
use crate::protection::quarantine::Quarantine;
use crate::protection::vault::{Heal, Manifest, Vault};
use crate::util::{normalize, read_pid, sha256_file};
use crate::web;
use anyhow::{bail, Result};
use log::{debug, error, info, warn};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const SETTLE: Duration = Duration::from_millis(600);
const TICK: Duration = Duration::from_millis(500);
const MAX_ARCHIVE: u64 = 300 * 1024 * 1024;
const DEFENDER_TIMEOUT: Duration = Duration::from_secs(120);
const DEFENDER_REPEAT: Duration = Duration::from_secs(600);
const GUARD_CHECK: Duration = Duration::from_secs(5);
const GUARD_RESPAWN: Duration = Duration::from_secs(30);
const STOP_FILE_ALERT_EVERY: Duration = Duration::from_secs(600);
const TAKEOVER_WAIT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy)]
enum Mode<'a> {
    Standalone { supervised: bool },
    Service(&'a AtomicBool),
}

type GuardFn = fn(Home);

#[derive(Debug)]
struct Guard {
    name: &'static str,
    run: GuardFn,
    handle: Option<JoinHandle<()>>,
    spawned: Instant,
}

impl Guard {
    fn spawn(name: &'static str, run: GuardFn, home: &Home) -> Self {
        let h = home.clone();
        let handle = thread::Builder::new().name(format!("guard-{name}")).spawn(move || run(h)).ok();
        Guard { name, run, handle, spawned: Instant::now() }
    }

    fn revive(&mut self, home: &Home) {
        if !self.handle.as_ref().is_some_and(JoinHandle::is_finished) || self.spawned.elapsed() < GUARD_RESPAWN {
            return;
        }
        match self.handle.take().map(JoinHandle::join) {
            Some(Err(_)) => warn!("{} guard crashed - restarting it", self.name),
            _ => debug!("{} guard returned - restarting it", self.name),
        }
        *self = Guard::spawn(self.name, self.run, home);
    }
}

fn guard_list() -> Vec<(&'static str, GuardFn)> {
    let mut list: Vec<(&'static str, GuardFn)> = Vec::new();
    #[cfg(windows)]
    {
        list.push(("firewall", crate::firewall::sentinel));
        list.push(("dns", crate::dns::guard));
        list.push(("web", web::guard));
    }
    {
        list.push(("feeds", crate::detection::feeds::guard));
        list.push(("tripwire", crate::protection::tripwire::guard));
        list.push(("persistence", crate::protection::persistence::guard));
        list.push(("usb", crate::protection::usb::guard));
        list.push(("stealer", crate::protection::stealer::guard));
        list.push(("idle-scan", crate::protection::idlescan::guard));
        list.push(("extensions", crate::protection::extensions::guard));
    }
    list
}

#[derive(Debug)]
struct Engine {
    home: Home,
    scanner: Scanner,
    vault: Vault,
    quarantine: Quarantine,
    auto_quarantine: bool,
    manifest: Manifest,
    dev: DevGuard,
    dev_projects: Vec<PathBuf>,
    gaming: Cell<bool>,
    deferred_audits: RefCell<HashSet<PathBuf>>,
    reported: RefCell<HashMap<String, (Severity, u32)>>,
    blocked_sites: HashSet<String>,
    defender: Option<Sender<PathBuf>>,
}

fn start_defender(engine: &mut Engine) -> Option<Receiver<(PathBuf, String)>> {
    let Some(exe) = defender::engine() else {
        info!("Microsoft Defender engine not found, second opinion disabled");
        return None;
    };
    info!("Defender second opinion via {}", exe.display());
    let (job_tx, job_rx) = channel::<PathBuf>();
    let (out_tx, out_rx) = channel();
    thread::spawn(move || {
        let mut seen: HashMap<PathBuf, (u64, Instant)> = HashMap::new();
        for path in job_rx {
            let Ok(meta) = fs::metadata(&path) else { continue };
            let size = meta.len();
            if seen.get(&path).is_some_and(|(s, t)| *s == size && t.elapsed() < DEFENDER_REPEAT) {
                continue;
            }
            seen.retain(|_, (_, t)| t.elapsed() < DEFENDER_REPEAT);
            seen.insert(path.clone(), (size, Instant::now()));
            match defender::scan(&exe, &path, DEFENDER_TIMEOUT) {
                Opinion::Threat(name) => {
                    if out_tx.send((path, name)).is_err() {
                        break;
                    }
                }
                Opinion::Clean => debug!("Defender: clean {}", path.display()),
                Opinion::Unavailable => debug!("Defender could not scan {}", path.display()),
            }
        }
    });
    engine.defender = Some(job_tx);
    Some(out_rx)
}

fn watch_paths_of(cfg: &Config) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = cfg.watch_paths.iter().map(|p| normalize(p)).collect();
    if cfg.web.watch_browser_downloads {
        for b in browsers::download_dirs_for(&cfg.service) {
            let p = normalize(&b.path);
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }
    paths
}

fn load_blocked(home: &Home, cfg: &Config) -> HashSet<String> {
    if cfg.web.block_downloads_from_listed_sites {
        web::load_blocklist(home).into_iter().collect()
    } else {
        HashSet::new()
    }
}

fn dev_projects_of(cfg: &Config) -> Vec<PathBuf> {
    cfg.dev.projects.iter().map(|p| normalize(p)).collect()
}

pub fn run(home: &Home, supervised: bool) -> Result<()> {
    run_mode(home, Mode::Standalone { supervised })
}

pub fn run_service(home: &Home, stop: Arc<AtomicBool>) -> Result<()> {
    service::set_service_mode(true);
    crate::migrate::ensure_at_start(home);
    if let Ok(cfg) = home.load_config() {
        crate::detection::feeds::protect_db_dir(home, &crate::detection::feeds::db_dir(home, &cfg.detection));
    }
    take_over(home, &stop);
    run_mode(home, Mode::Service(&stop))
}

fn remove_stop_flag(home: &Home) -> bool {
    crate::platform::safepath::remove_file(&home.stop_flag(), crate::platform::safepath::Area::UserData).is_ok()
}

fn take_over(home: &Home, stop: &AtomicBool) {
    let me = std::process::id();
    let alive = |p: &Path| read_pid(p).filter(|pid| *pid != me && process_alive(*pid));
    if alive(&home.guardian_pid_file()).is_none() && alive(&home.engine_pid_file()).is_none() {
        remove_stop_flag(home);
        return;
    }
    info!("protection is running outside the service; asking it to hand over");
    if let Err(e) = crate::platform::safepath::write_atomic(
        &home.stop_flag(),
        b"service",
        crate::platform::safepath::Area::UserData,
    ) {
        warn!("could not ask the running engine to stop: {e}");
        return;
    }
    let deadline = Instant::now() + TAKEOVER_WAIT;
    while Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
        if alive(&home.guardian_pid_file()).is_none() && alive(&home.engine_pid_file()).is_none() {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    remove_stop_flag(home);
}

fn ignore_stop_file(home: &Home, last_alert: &mut Option<Instant>) {
    let removed = remove_stop_flag(home);
    if !removed || last_alert.is_some_and(|t| t.elapsed() < STOP_FILE_ALERT_EVERY) {
        return;
    }
    *last_alert = Some(Instant::now());
    warn!("ignored a STOP file in the data folder; protection runs as a service and stops only through Windows");
    alerts::record_kind(
        home,
        "service",
        "warning",
        &home.stop_flag().display().to_string(),
        "Something tried to pause protection by creating a STOP file. It was ignored: protection runs as a Windows service.",
        None,
    );
}

fn scanner_inputs_of(cfg: &Config) -> String {
    serde_json::json!([cfg.detection, cfg.exclude, cfg.trusted, cfg.heuristic_threshold, cfg.max_scan_bytes])
        .to_string()
}

fn run_mode(home: &Home, mode: Mode<'_>) -> Result<()> {
    let cfg = home.load_config()?;
    if cfg.performance.background_priority {
        perf::enter_background_mode();
    }
    let my_pid = std::process::id();
    if let Mode::Standalone { .. } = mode {
        fs::write(home.engine_pid_file(), my_pid.to_string())?;
    }

    let scanner = Scanner::new(home, &cfg)?;
    let vault = Vault::new(home, &cfg);
    let manifest = vault.load()?;
    let dev = DevGuard::new(home, &cfg, false)?;
    let (h, p, x) = scanner.db().counts();
    info!("engine online: {h} hash / {p} pattern / {x} heuristic signatures, {} protected files", manifest.files.len());

    let mut engine = Engine {
        home: home.clone(),
        scanner,
        vault,
        quarantine: Quarantine::new(home),
        auto_quarantine: cfg.auto_quarantine,
        manifest,
        dev,
        dev_projects: dev_projects_of(&cfg),
        gaming: Cell::new(false),
        deferred_audits: RefCell::new(HashSet::new()),
        reported: RefCell::new(HashMap::new()),
        blocked_sites: load_blocked(home, &cfg),
        defender: None,
    };
    let defender_verdicts = if cfg.defender_check { start_defender(&mut engine) } else { None };

    perf::watch_heartbeat(home);
    let mut games = GameDetector::new(&cfg.performance);
    let mut last_sweep: Option<Instant> = None;
    if games.active() {
        engine.set_gaming(true);
    } else {
        engine.sweep();
        last_sweep = Some(Instant::now());
    }

    if let Mode::Standalone { supervised: true } = mode {
        let home = home.clone();
        thread::spawn(move || watch_guardian(home));
    }

    let mut guards: Vec<Guard> = guard_list().into_iter().map(|(name, run)| Guard::spawn(name, run, home)).collect();
    let mut last_guard_check = Instant::now();
    let mut last_stop_alert: Option<Instant> = None;

    let (tx, rx) = channel();
    let mut watcher: RecommendedWatcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })?;
    let mut watched: HashSet<PathBuf> = HashSet::new();
    let mut watch_paths = watch_paths_of(&cfg);
    engine.update_watches(&mut watcher, &mut watched, &watch_paths);

    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    let mut scanner_inputs = scanner_inputs_of(&cfg);
    let heal_interval = Duration::from_secs(cfg.heal_interval_secs.max(5));

    loop {
        match mode {
            Mode::Service(stop) => {
                if stop.load(Ordering::SeqCst) {
                    info!("service stop requested, engine shutting down");
                    break;
                }
                if home.stop_flag().exists() {
                    ignore_stop_file(home, &mut last_stop_alert);
                }
                if last_guard_check.elapsed() >= GUARD_CHECK {
                    last_guard_check = Instant::now();
                    for g in &mut guards {
                        g.revive(home);
                    }
                }
            }
            Mode::Standalone { .. } => {
                if home.stop_flag().exists() {
                    info!("stop requested, engine shutting down");
                    break;
                }
            }
        }
        match rx.recv_timeout(TICK) {
            Ok(Ok(event)) => {
                for path in event.paths {
                    if !engine.scanner.is_excluded(&path) {
                        pending.insert(path, Instant::now());
                    }
                }
            }
            Ok(Err(e)) => warn!("file watcher error: {e}"),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => bail!("file watcher stopped unexpectedly"),
        }

        let now = Instant::now();
        let ready: Vec<PathBuf> =
            pending.iter().filter(|(_, t)| now.duration_since(**t) >= SETTLE).map(|(p, _)| p.clone()).collect();
        for path in ready {
            pending.remove(&path);
            engine.handle(&path);
        }
        if let Some(rx) = &defender_verdicts {
            while let Ok((path, threat)) = rx.try_recv() {
                engine.defender_verdict(&path, &threat);
            }
        }

        let gaming = games.active();
        if gaming != engine.gaming.get() {
            engine.set_gaming(gaming);
        }

        if !gaming && last_sweep.is_none_or(|t| t.elapsed() >= heal_interval) {
            if let Ok(m) = engine.vault.load() {
                engine.manifest = m;
            }
            if let Ok(c) = home.load_config() {
                watch_paths = watch_paths_of(&c);
                engine.dev_projects = dev_projects_of(&c);
                engine.blocked_sites = load_blocked(home, &c);
                let inputs = scanner_inputs_of(&c);
                if inputs != scanner_inputs || crate::detection::feeds::version(home) != engine.scanner.db_version() {
                    match engine.reload_scanner(&c) {
                        Ok(()) => scanner_inputs = inputs,
                        Err(e) => warn!("could not reload the detection database: {e:#}"),
                    }
                }
            }
            engine.update_watches(&mut watcher, &mut watched, &watch_paths);
            engine.sweep();
            last_sweep = Some(Instant::now());
        }
    }

    if matches!(mode, Mode::Standalone { .. }) && read_pid(&home.engine_pid_file()) == Some(my_pid) {
        let _ = fs::remove_file(home.engine_pid_file());
    }
    Ok(())
}

impl Engine {
    fn set_gaming(&self, gaming: bool) {
        self.gaming.set(gaming);
        if gaming {
            info!("game detected - deferring background work");
            return;
        }
        info!("game closed - resuming background work");
        let deferred: Vec<PathBuf> = self.deferred_audits.borrow_mut().drain().collect();
        for path in deferred {
            if path.is_file() {
                self.audit_dependencies(&path);
            }
        }
    }

    fn update_watches(
        &self,
        watcher: &mut RecommendedWatcher,
        watched: &mut HashSet<PathBuf>,
        watch_paths: &[PathBuf],
    ) {
        let wanted: HashSet<&PathBuf> =
            watch_paths.iter().chain(self.dev_projects.iter()).chain(self.manifest.roots.iter()).collect();
        let stale: Vec<PathBuf> = watched.iter().filter(|p| !wanted.contains(p)).cloned().collect();
        for path in stale {
            let _ = watcher.unwatch(&path);
            watched.remove(&path);
            info!("stopped watching {}", path.display());
        }
        for target in wanted {
            if watched.contains(target) {
                continue;
            }
            match watcher.watch(target, RecursiveMode::Recursive) {
                Ok(()) => {
                    info!("watching {}", target.display());
                    watched.insert(target.clone());
                }
                Err(e) => warn!("cannot watch {}: {e}", target.display()),
            }
        }
    }

    fn sweep(&self) {
        if self.manifest.files.is_empty() {
            return;
        }
        let rep = self.vault.heal_all(&self.manifest);
        for (path, why) in &rep.restored {
            self.healed(path, why);
        }
        for (path, e) in &rep.failed {
            self.heal_failed(path, e);
        }
        debug!("integrity sweep: {} checked, {} healed", rep.checked, rep.restored.len());
    }

    fn healed(&self, path: &Path, why: &str) {
        warn!("HEALED {} (was {why})", path.display());
        alerts::record_kind(
            &self.home,
            "healed",
            "warning",
            &path.display().to_string(),
            &format!("healed (was {why})"),
            None,
        );
    }

    fn heal_failed(&self, path: &Path, e: &str) {
        error!("could not heal {}: {e}", path.display());
        alerts::record_kind(
            &self.home,
            "heal-failed",
            "critical",
            &path.display().to_string(),
            &format!("could not heal: {e}"),
            None,
        );
    }

    fn handle(&self, path: &Path) {
        if self.manifest.root_for(path).is_some() {
            let tracked: Vec<&PathBuf> = match self.manifest.files.get_key_value(path) {
                Some((k, _)) => vec![k],
                None => self.manifest.files.keys().filter(|k| k.starts_with(path)).collect(),
            };
            for t in &tracked {
                match self.vault.heal_path(&self.manifest, t) {
                    Heal::Restored(why) => self.healed(t, why),
                    Heal::Failed(e) => self.heal_failed(t, &e),
                    Heal::Intact | Heal::Untracked => {}
                }
            }
            if self.manifest.files.contains_key(path) {
                return;
            }
        }

        if let Some(project) = self.project_for(path) {
            self.handle_dev(project, path);
            return;
        }

        if !path.is_file() || browsers::is_partial_download(path) {
            return;
        }
        let subject = path.display().to_string();
        let origin = web::download_origin(path);
        match self.scanner.scan_file(path) {
            Ok(Verdict::Malicious { threat }) => {
                if self.trusted_now(path) {
                    info!("{subject} matches {threat} but the user trusts this file");
                    return;
                }
                warn!("THREAT {threat} detected in {subject}");
                self.neutralize(path, &with_origin(&threat, origin.as_deref()));
            }
            Ok(Verdict::Suspicious { score, reasons }) => {
                warn!("SUSPICIOUS (score {score}) {subject}: {}", reasons.join(", "));
                alerts::record_kind(
                    &self.home,
                    "suspicious",
                    "warning",
                    &subject,
                    &format!("suspicious (score {score}): {}", reasons.join(", ")),
                    None,
                );
            }
            Ok(Verdict::Clean) => self.after_clean(path, origin.as_deref()),
            Err(e) => debug!("could not scan {subject}: {e:#}"),
        }
    }

    fn after_clean(&self, path: &Path, origin: Option<&str>) {
        if let Some(host) = origin.and_then(web::host_of) {
            if web::is_blocked(&self.blocked_sites, &host) && !self.trusted_now(path) {
                warn!("{} was downloaded from {host}, a known malware or phishing site", path.display());
                self.neutralize(path, &format!("Web.MalwareSite (downloaded from {host})"));
                return;
            }
        }
        if let Some(tx) = &self.defender {
            if defender::is_risky(path) {
                let _ = tx.send(path.to_path_buf());
            }
        }
        if !archive::is_archive(path) || fs::metadata(path).map(|m| m.len() > MAX_ARCHIVE).unwrap_or(true) {
            debug!("clean: {}", path.display());
            return;
        }
        let mut verdict: Option<String> = None;
        let result = archive::walk_members(path, |member, data| {
            if verdict.is_some() {
                return;
            }
            let leaf = member.rsplit('/').next().unwrap_or(member);
            if let Verdict::Malicious { threat } = self.scanner.scan_bytes(Path::new(leaf), data) {
                verdict = Some(format!("{threat} inside {member}"));
            } else if let Some(f) = self.dev.scan_blob(member, None, leaf, data) {
                if f.severity == Severity::Critical {
                    let why = f.reasons.iter().take(2).cloned().collect::<Vec<_>>().join("; ");
                    verdict = Some(format!("DevGuard.Archive: {member} ({why})"));
                }
            }
        });
        match (result, verdict) {
            (Ok(_), Some(threat)) if !self.trusted_now(path) => {
                warn!("malicious content inside archive {}: {threat}", path.display());
                self.neutralize(path, &with_origin(&threat, origin));
            }
            (Err(e), _) => debug!("could not inspect archive {}: {e:#}", path.display()),
            _ => debug!("clean archive: {}", path.display()),
        }
    }

    fn reload_scanner(&mut self, cfg: &Config) -> Result<()> {
        self.scanner = Scanner::new(&self.home, cfg)?;
        self.dev = DevGuard::new(&self.home, cfg, false)?;
        let (hashes, rules) = self.scanner.feed_counts();
        info!("detection database reloaded: {hashes} feed hashes, {rules} YARA rules");
        Ok(())
    }

    fn defender_verdict(&self, path: &Path, threat: &str) {
        if !path.is_file() {
            warn!("{threat} found in {} by Microsoft Defender, file already gone", path.display());
            alerts::record_kind(
                &self.home,
                "threat",
                "critical",
                &path.display().to_string(),
                &format!("{threat} found by Microsoft Defender; the file is already gone"),
                None,
            );
            return;
        }
        if self.trusted_now(path) {
            info!("Defender flags {} as {threat} but the user trusts this file", path.display());
            return;
        }
        warn!("Defender second opinion: {threat} in {}", path.display());
        self.neutralize(path, &with_origin(threat, web::download_origin(path).as_deref()));
    }

    fn trusted_now(&self, path: &Path) -> bool {
        let Ok(cfg) = self.home.load_config() else { return false };
        if cfg.trusted.is_empty() {
            return false;
        }
        sha256_file(path).is_ok_and(|sha| cfg.trusted.iter().any(|t| t.eq_ignore_ascii_case(&sha)))
    }

    fn neutralize(&self, path: &Path, threat: &str) {
        let subject = path.display().to_string();
        if !self.auto_quarantine {
            alerts::record_kind(
                &self.home,
                "threat",
                "critical",
                &subject,
                &format!("{threat} detected; automatic quarantine is off"),
                None,
            );
            return;
        }
        let killed = stop_processes_running(path);
        if !killed.is_empty() {
            warn!("stopped {} running process(es) of {subject}: {killed:?}", killed.len());
        }
        let stopped = match killed.len() {
            0 => String::new(),
            1 => format!(", stopped its running process (pid {})", killed[0]),
            n => format!(", stopped {n} running processes"),
        };
        match self.quarantine.isolate(path, threat) {
            Ok(q) => {
                warn!("quarantined {subject} as {}", q.id);
                alerts::record_kind(
                    &self.home,
                    "threat",
                    "critical",
                    &subject,
                    &format!("{threat} quarantined{stopped}"),
                    Some(&q.id),
                );
            }
            Err(e) => {
                error!("quarantine failed: {e:#}");
                alerts::record_kind(
                    &self.home,
                    "threat",
                    "critical",
                    &subject,
                    &format!("{threat} detected but could not be quarantined{stopped}: {e:#}"),
                    None,
                );
            }
        }
    }

    fn project_for(&self, path: &Path) -> Option<&Path> {
        self.dev_projects
            .iter()
            .filter(|p| path.starts_with(p))
            .max_by_key(|p| p.components().count())
            .map(PathBuf::as_path)
    }

    fn handle_dev(&self, project: &Path, path: &Path) {
        if path.components().any(|c| matches!(c, Component::Normal(n) if n == ".git")) {
            return;
        }
        if path.ancestors().skip(1).take_while(|a| *a != project).any(|a| a.join("CACHEDIR.TAG").is_file()) {
            return;
        }
        if !path.is_file() {
            return;
        }
        if deps::is_dependency_file(&devguard::file_name(path)) && !devguard::in_dependency_dir(path) {
            if self.gaming.get() {
                debug!("deferring dependency audit of {} until the game closes", path.display());
                self.deferred_audits.borrow_mut().insert(path.to_path_buf());
            } else {
                self.audit_dependencies(path);
            }
        }
        match self.dev.scan_file(path) {
            Some(finding) => self.report(&finding),
            None => {
                self.reported.borrow_mut().remove(&path.display().to_string());
            }
        }
    }

    fn audit_dependencies(&self, path: &Path) {
        let report = self.dev.audit_files(&[path.to_path_buf()]);
        for finding in &report.findings {
            self.report(finding);
        }
        for note in &report.notes {
            debug!("dependency audit of {}: {note}", path.display());
        }
    }

    fn report(&self, finding: &Finding) {
        let key = (finding.severity, finding.score);
        if self.reported.borrow().get(&finding.subject) == Some(&key) {
            return;
        }
        self.reported.borrow_mut().insert(finding.subject.clone(), key);

        let detail = finding.reasons.join("; ");
        let level = match finding.severity {
            Severity::Critical => {
                error!("DEV THREAT {} (score {}): {detail}", finding.subject, finding.score);
                "critical"
            }
            Severity::Warning => {
                warn!("DEV WARNING {} (score {}): {detail}", finding.subject, finding.score);
                "warning"
            }
        };
        alerts::record_kind(
            &self.home,
            "dev",
            level,
            &finding.subject,
            &format!("score {}: {detail}", finding.score),
            None,
        );

        if finding.severity != Severity::Critical {
            return;
        }
        let Some(path) = finding.path.as_deref() else { return };
        if !devguard::in_dependency_dir(path) {
            return;
        }
        let threat = format!("DevGuard.SupplyChain (score {})", finding.score);
        match self.quarantine.isolate(path, &threat) {
            Ok(q) => {
                warn!("quarantined {} as {}", path.display(), q.id);
                alerts::record_kind(
                    &self.home,
                    "threat",
                    "critical",
                    &finding.subject,
                    &format!("{threat} quarantined"),
                    Some(&q.id),
                );
                self.reported.borrow_mut().remove(&finding.subject);
            }
            Err(e) => {
                error!("quarantine failed: {e:#}");
                alerts::record_kind(
                    &self.home,
                    "threat",
                    "critical",
                    &finding.subject,
                    &format!("{threat} could not be quarantined: {e:#}"),
                    None,
                );
            }
        }
    }
}

fn with_origin(threat: &str, origin: Option<&str>) -> String {
    match origin.and_then(web::host_of) {
        Some(host) => format!("{threat} (downloaded from {host})"),
        None => threat.to_string(),
    }
}

fn watch_guardian(home: Home) {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return error!("cannot locate own executable: {e}"),
    };
    let me = std::process::id().to_string();
    loop {
        thread::sleep(Duration::from_secs(2));
        if home.stop_flag().exists() {
            return;
        }
        let alive = read_pid(&home.guardian_pid_file()).is_some_and(process_alive);
        if !alive {
            warn!("guardian is gone - resurrecting it");
            let mut args = home.child_args("guardian");
            args.extend(["--adopt".into(), me.clone()]);
            match spawn_background(&exe, &args) {
                Ok(child) => info!("guardian respawned (pid {})", child.id()),
                Err(e) => error!("could not respawn guardian: {e:#}"),
            }
            thread::sleep(Duration::from_secs(5));
        }
    }
}
