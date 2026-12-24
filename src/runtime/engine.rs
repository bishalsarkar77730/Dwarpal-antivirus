use crate::alerts;
use crate::config::{Config, Home};
use crate::detection::defender::{self, Opinion};
use crate::detection::sandbox;
use crate::detection::scanner::{Scanner, Verdict};
use crate::devguard::{self, archive, deps, DevGuard, Finding, Severity};
use crate::platform::perf::{self, GameDetector};
use crate::platform::service;
use crate::platform::{browsers, process_alive, spawn_background, stop_processes_running};
use crate::protection::quarantine::Quarantine;
use crate::protection::snapshots::vaultdir;
use crate::protection::vault::{Heal, Manifest, Vault};
use crate::util::{normalize, read_pid, sha256_file};
use crate::web;
use crate::weekly;
use anyhow::{bail, Result};
use log::{debug, error, info, warn};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

mod queue;

use queue::{Backlog, ScanQueue, Urgency};

const SETTLE: Duration = Duration::from_millis(600);
const TICK: Duration = Duration::from_millis(500);
const GAMING_GAP: Duration = Duration::from_millis(50);
const BUSY_GAP: Duration = Duration::from_millis(10);
const BATCH: usize = 64;
const NOW_CAP: usize = 50_000;
const LATER_CAP: usize = 20_000;
const DEFER_CAP: usize = 500;
const REPORTED_CAP: usize = 2048;
const TRIM_AFTER: usize = 20;
const TRIM_EVERY: Duration = Duration::from_secs(60);
const DEFENDER_PAUSE_POLL: Duration = Duration::from_secs(1);
const FULL_HEAL_EVERY: Duration = Duration::from_secs(6 * 3600);
const ARCHIVE_DOUBTS: usize = 3;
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
        list.push(("dns-guard", crate::dns::resolver::guard));
        list.push(("offline-scan", crate::detection::offline::guard));
        list.push(("winsec", crate::platform::winsec::guard));
        list.push(("netwatch", crate::protection::netwatch::guard));
    }
    {
        list.push(("feeds", crate::detection::feeds::guard));
        list.push(("tripwire", crate::protection::tripwire::guard));
        list.push(("persistence", crate::protection::persistence::guard));
        list.push(("usb", crate::protection::usb::guard));
        list.push(("keyboard", crate::protection::keyboard::guard));
        list.push(("network", crate::protection::network::guard));
        list.push(("stealer", crate::protection::stealer::guard));
        list.push(("idle-scan", crate::protection::idlescan::guard));
        list.push(("extensions", crate::protection::extensions::guard));
        list.push(("snapshots", crate::protection::snapshots::guard));
        list.push(("behavior", crate::protection::behavior::guard));
        list.push(("scripts", crate::protection::scripts::guard));
        list.push(("apps", crate::platform::apps::guard));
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
    last_full_heal: Cell<Option<Instant>>,
    deferred_audits: RefCell<Backlog>,
    deep_archives: RefCell<Backlog>,
    defender_waiting: RefCell<Backlog>,
    reported: RefCell<HashMap<String, (Severity, u32)>>,
    blocked_sites: HashSet<String>,
    defender: Option<Sender<PathBuf>>,
    defender_paused: Arc<AtomicBool>,
}

fn start_defender(engine: &mut Engine) -> Option<Receiver<(PathBuf, String)>> {
    let Some(exe) = defender::engine() else {
        info!("Microsoft Defender engine not found, second opinion disabled");
        return None;
    };
    info!("Defender second opinion via {}", exe.display());
    let (job_tx, job_rx) = channel::<PathBuf>();
    let (out_tx, out_rx) = channel();
    let paused = engine.defender_paused.clone();
    let background = perf::thread_in_background();
    let spawned = thread::Builder::new().name("defender".into()).spawn(move || {
        if background {
            perf::enter_thread_background();
        }
        let mut seen: HashMap<PathBuf, (u64, Instant)> = HashMap::new();
        for path in job_rx {
            while paused.load(Ordering::SeqCst) {
                thread::sleep(DEFENDER_PAUSE_POLL);
            }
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
    if let Err(e) = spawned {
        warn!("could not start the Defender second opinion: {e}");
        return None;
    }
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

type FileStamp = Option<(u64, SystemTime)>;

fn file_stamp(path: &Path) -> FileStamp {
    let meta = fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()?))
}

fn recent(t: SystemTime) -> bool {
    SystemTime::now().duration_since(t).map_or(true, |age| age < Duration::from_secs(2))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamps {
    settings: String,
    manifest: FileStamp,
    blocklist: FileStamp,
    feeds: FileStamp,
}

impl Stamps {
    fn of(home: &Home, cfg: &Config) -> Self {
        Stamps {
            settings: serde_json::to_string(cfg).unwrap_or_default(),
            manifest: file_stamp(&vaultdir::manifest_of(&vaultdir::root(home, cfg))),
            blocklist: file_stamp(&web::blocklist_path(home)),
            feeds: file_stamp(&crate::detection::feeds::manifest_path(home)),
        }
    }
}

pub fn run(home: &Home, supervised: bool) -> Result<()> {
    run_mode(home, Mode::Standalone { supervised })
}

pub fn run_service(home: &Home, stop: Arc<AtomicBool>) -> Result<()> {
    service::set_service_mode(true);
    sandbox::watch_stop(Arc::clone(&stop));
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
    serde_json::json!([
        cfg.detection,
        cfg.exclude,
        cfg.trusted,
        cfg.heuristic_threshold,
        cfg.max_scan_bytes,
        cfg.file_checks,
        cfg.links
    ])
    .to_string()
}

fn run_mode(home: &Home, mode: Mode<'_>) -> Result<()> {
    let cfg = home.load_config()?;
    if cfg.performance.background_priority {
        perf::enter_background_mode();
        if !perf::enter_thread_background() {
            debug!("the scan thread could not enter background mode");
        }
    }
    let my_pid = std::process::id();
    if let Mode::Standalone { .. } = mode {
        fs::write(home.engine_pid_file(), my_pid.to_string())?;
    }

    sandbox::publish_to(home);
    let scanner = Scanner::new(home, &cfg)?;
    scanner.content().warm();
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
        last_full_heal: Cell::new(None),
        deferred_audits: RefCell::new(Backlog::new(DEFER_CAP)),
        deep_archives: RefCell::new(Backlog::new(DEFER_CAP)),
        defender_waiting: RefCell::new(Backlog::new(DEFER_CAP)),
        reported: RefCell::new(HashMap::new()),
        blocked_sites: load_blocked(home, &cfg),
        defender: None,
        defender_paused: Arc::new(AtomicBool::new(false)),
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
    let mut queue = ScanQueue::new(NOW_CAP, LATER_CAP);
    let mut last_scan: Option<Instant> = None;
    let mut handled = 0usize;
    let mut last_trim: Option<Instant> = None;
    let mut dropped_seen = 0u64;
    let mut scanner_inputs = scanner_inputs_of(&cfg);
    let mut stamps = Stamps::of(home, &cfg);
    let heal_interval = Duration::from_secs(cfg.heal_interval_secs.max(5));
    let mut vault_signal = vaultdir::moved_stamp(home);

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
        let signal = vaultdir::moved_stamp(home);
        if signal != vault_signal {
            vault_signal = signal;
            engine.reload_vault();
        }
        let playing = engine.gaming.get();
        let busy = queue.has_work(playing) || (!playing && !engine.deep_archives.borrow().is_empty());
        let wait = match (busy, playing) {
            (false, _) => TICK,
            (true, true) => GAMING_GAP,
            (true, false) => BUSY_GAP,
        };
        match rx.recv_timeout(wait) {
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
            let urgency = engine.urgency_of(&path);
            queue.push(path, urgency);
        }
        if engine.gaming.get() {
            if last_scan.is_none_or(|t| t.elapsed() >= GAMING_GAP) {
                if let Some(path) = queue.next(true) {
                    engine.handle(&path);
                    handled += 1;
                    last_scan = Some(Instant::now());
                }
            }
        } else {
            for _ in 0..BATCH {
                let Some(path) = queue.next(false) else { break };
                engine.handle(&path);
                handled += 1;
            }
            if !queue.has_work(false) && engine.deep_scan_next() {
                handled += 1;
            }
        }
        if queue.dropped() > dropped_seen {
            warn!("the scan queue is full: {} file events were dropped", queue.dropped() - dropped_seen);
            dropped_seen = queue.dropped();
        }
        if handled >= TRIM_AFTER
            && !queue.has_work(engine.gaming.get())
            && last_trim.is_none_or(|t| t.elapsed() >= TRIM_EVERY)
        {
            queue.shrink();
            pending.shrink_to(64);
            engine.shrink();
            perf::trim_memory();
            handled = 0;
            last_trim = Some(Instant::now());
        }
        if let Some(rx) = &defender_verdicts {
            while let Ok((path, threat)) = rx.try_recv() {
                engine.defender_verdict(&path, &threat);
            }
        }

        let gaming = games.active();
        if gaming != engine.gaming.get() {
            if !gaming && queue.waiting() > 0 {
                info!("scanning {} file(s) that waited for the game to close", queue.waiting());
            }
            engine.set_gaming(gaming);
        }

        if !gaming && last_sweep.is_none_or(|t| t.elapsed() >= heal_interval) {
            if let Ok(c) = home.load_config() {
                let mut fresh = Stamps::of(home, &c);
                let changed = fresh.settings != stamps.settings;
                if changed {
                    engine.vault = Vault::new(home, &c);
                    watch_paths = watch_paths_of(&c);
                    engine.dev_projects = dev_projects_of(&c);
                }
                if changed || fresh.manifest != stamps.manifest || fresh.manifest.is_some_and(|m| recent(m.1)) {
                    match engine.vault.load() {
                        Ok(m) => engine.manifest = m,
                        Err(e) => debug!("could not read the vault manifest: {e:#}"),
                    }
                }
                if changed || fresh.blocklist != stamps.blocklist || fresh.blocklist.is_some_and(|b| recent(b.1)) {
                    engine.blocked_sites = load_blocked(home, &c);
                }
                let inputs = scanner_inputs_of(&c);
                let db_moved = fresh.feeds != stamps.feeds || fresh.feeds.is_some_and(|f| recent(f.1));
                if inputs != scanner_inputs
                    || (db_moved && crate::detection::feeds::version(home) != engine.scanner.db_version())
                {
                    match engine.reload_scanner(&c) {
                        Ok(()) => scanner_inputs = inputs,
                        Err(e) => {
                            warn!("could not reload the detection database: {e:#}");
                            fresh.feeds = None;
                        }
                    }
                }
                stamps = fresh;
            }
            engine.update_watches(&mut watcher, &mut watched, &watch_paths);
            engine.sweep();
            engine.prune_reported();
            weekly::flush(home, weekly::Keeper::Service);
            last_sweep = Some(Instant::now());
        }
    }

    crate::firewall::panic::shutdown(home);
    crate::dns::resolver::shutdown(home);
    weekly::flush_now(home, weekly::Keeper::Service);
    if matches!(mode, Mode::Standalone { .. }) && read_pid(&home.engine_pid_file()) == Some(my_pid) {
        let _ = fs::remove_file(home.engine_pid_file());
    }
    Ok(())
}

impl Engine {
    fn reload_vault(&mut self) {
        let cfg = match self.home.load_config() {
            Ok(c) => c,
            Err(e) => {
                warn!("the vault moved but the settings could not be read: {e:#}");
                return;
            }
        };
        self.vault = Vault::new(&self.home, &cfg);
        match self.vault.load() {
            Ok(m) => {
                self.manifest = m;
                info!("vault moved - healing now uses {}", vaultdir::root(&self.home, &cfg).display());
            }
            Err(e) => warn!("the vault moved but its manifest could not be read: {e:#}"),
        }
    }

    fn set_gaming(&self, gaming: bool) {
        self.gaming.set(gaming);
        self.defender_paused.store(gaming, Ordering::SeqCst);
        if gaming {
            info!("game detected - deferring background work");
            return;
        }
        let waiting = self.defender_waiting.borrow_mut().drain();
        info!(
            "game closed - resuming background work ({} Defender check(s), {} archive(s) waiting)",
            waiting.len(),
            self.deep_archives.borrow().len()
        );
        if let Some(tx) = &self.defender {
            for path in waiting {
                if path.is_file() {
                    let _ = tx.send(path);
                }
            }
        }
        let deferred = self.deferred_audits.borrow_mut().drain();
        for path in deferred {
            if path.is_file() {
                self.audit_dependencies(&path);
            }
        }
    }

    fn urgency_of(&self, path: &Path) -> Urgency {
        let special = self.manifest.root_for(path).is_some() || self.project_for(path).is_some();
        queue::urgency(path, self.gaming.get(), special)
    }

    fn deep_scan_next(&self) -> bool {
        let Some(path) = self.deep_archives.borrow_mut().pop() else { return false };
        if path.is_file() {
            let origin = web::download_origin(&path);
            self.inspect_archive(&path, origin.as_deref());
        }
        true
    }

    fn shrink(&self) {
        self.deferred_audits.borrow_mut().shrink();
        self.deep_archives.borrow_mut().shrink();
        self.defender_waiting.borrow_mut().shrink();
        self.reported.borrow_mut().shrink_to_fit();
        self.scanner.content().trim();
    }

    fn prune_reported(&self) {
        let mut reported = self.reported.borrow_mut();
        prune_reported(&mut reported, REPORTED_CAP);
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
        let full = self.last_full_heal.get().is_none_or(|t| t.elapsed() >= FULL_HEAL_EVERY);
        let rep = if full {
            self.last_full_heal.set(Some(Instant::now()));
            self.vault.heal_all_full(&self.manifest)
        } else {
            self.vault.heal_all(&self.manifest)
        };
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
            Ok(v @ Verdict::Suspicious { .. }) => {
                let listed = v.listed_only().is_some() || v.file_check_only();
                let kind = if v.app_only() { "apk" } else { "suspicious" };
                let Verdict::Suspicious { score, reasons } = v else { return };
                warn!("SUSPICIOUS (score {score}) {subject}: {}", reasons.join(", "));
                alerts::record_kind(
                    &self.home,
                    kind,
                    "warning",
                    &subject,
                    &if kind == "apk" {
                        reasons.join(" ")
                    } else {
                        format!("suspicious (score {score}): {}", reasons.join(", "))
                    },
                    None,
                );
                if listed {
                    self.after_clean(path, origin.as_deref());
                }
            }
            Ok(Verdict::Clean) => {
                self.describe_app(path);
                self.after_clean(path, origin.as_deref());
            }
            Err(e) => debug!("could not scan {subject}: {e:#}"),
        }
    }

    fn describe_app(&self, path: &Path) {
        if !self.scanner.checks_app(path) {
            return;
        }
        let Ok(mut file) = fs::File::open(path) else { return };
        let Ok(report) = self.scanner.app_report(&mut file, "") else { return };
        let detail = report.alert();
        if !alerts::already_recorded(&self.home, &detail) {
            info!("{}: {detail}", path.display());
            alerts::record_kind(&self.home, "apk", "info", &path.display().to_string(), &detail, None);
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
                if self.gaming.get() {
                    if self.defender_waiting.borrow_mut().push(path.to_path_buf()) {
                        debug!("Defender check of {} waits until the game closes", path.display());
                    }
                } else {
                    let _ = tx.send(path.to_path_buf());
                }
            }
        }
        if !archive::is_archive(path) || fs::metadata(path).map(|m| m.len() > MAX_ARCHIVE).unwrap_or(true) {
            debug!("clean: {}", path.display());
            return;
        }
        if self.gaming.get() {
            if self.deep_archives.borrow_mut().push(path.to_path_buf()) {
                debug!("unpacking {} waits until the game closes", path.display());
            }
            return;
        }
        self.inspect_archive(path, origin);
    }

    fn inspect_archive(&self, path: &Path, origin: Option<&str>) {
        let mut verdict: Option<String> = None;
        let mut doubts: Vec<(bool, String)> = Vec::new();
        let result = archive::walk_members(self.scanner.content(), path, &mut |m| {
            let (member, data) = (m.name, m.data);
            let leaf = member.rsplit('/').next().unwrap_or(member);
            let checked = self.scanner.scan_bytes_checked(Path::new(leaf), data, &m.check);
            if let Verdict::Malicious { threat } = checked.verdict {
                verdict = Some(format!("{threat} inside {member}"));
            } else if let Some(f) = self.dev.scan_member(member, None, leaf, data, &m.check) {
                if f.severity == Severity::Critical {
                    let why = f.reasons.iter().take(2).cloned().collect::<Vec<_>>().join("; ");
                    verdict = Some(format!("DevGuard.Archive: {member} ({why})"));
                }
            }
            if verdict.is_some() {
                return ControlFlow::Break(());
            }
            if doubts.len() < ARCHIVE_DOUBTS {
                if let Some(v) = self.scanner.member_warning(leaf, data) {
                    let app = v.app_only();
                    if let Verdict::Suspicious { reasons, .. } = v {
                        doubts.push((app, format!("{} Found inside: {member}", reasons.join(", "))));
                    }
                }
            }
            ControlFlow::Continue(())
        });
        if verdict.is_none() && !doubts.is_empty() && !self.trusted_now(path) {
            for (app, detail) in &doubts {
                warn!("SUSPICIOUS {}: {detail}", path.display());
                let kind = if *app { "apk" } else { "suspicious" };
                alerts::record_kind(&self.home, kind, "warning", &path.display().to_string(), detail, None);
            }
        }
        match (result, verdict) {
            (_, Some(threat)) if !self.trusted_now(path) => {
                warn!("malicious content inside archive {}: {threat}", path.display());
                self.neutralize(path, &with_origin(&threat, origin));
            }
            (Err(e), _) => debug!("could not inspect archive {}: {e:#}", path.display()),
            (Ok(archive::Walked { problem: Some(why), .. }), None) => {
                debug!("could not inspect all of archive {}: {why}", path.display())
            }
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
        let _boost = perf::Boost::urgent();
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
                self.deferred_audits.borrow_mut().push(path.to_path_buf());
            } else {
                self.audit_dependencies(path);
            }
        }
        let found = self.dev.scan_file(path);
        crate::protection::behavior::runguard::feed(path, found.as_ref());
        match found {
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
        if finding.is_package_warning() && alerts::already_recorded(&self.home, &detail) {
            return;
        }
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

fn prune_reported(reported: &mut HashMap<String, (Severity, u32)>, cap: usize) {
    if reported.len() <= cap / 2 {
        return;
    }
    reported.retain(|subject, _| Path::new(subject).exists());
    if reported.len() > cap {
        reported.clear();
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
    let pid_file = home.guardian_pid_file();
    let mut known: Option<(FileStamp, Option<u32>)> = None;
    loop {
        thread::sleep(Duration::from_secs(2));
        if home.stop_flag().exists() {
            return;
        }
        let stamp = file_stamp(&pid_file);
        let pid = match known {
            Some((s, pid)) if s == stamp && stamp.is_some_and(|s| !recent(s.1)) => pid,
            _ => {
                let pid = read_pid(&pid_file);
                known = Some((stamp, pid));
                pid
            }
        };
        let alive = pid.is_some_and(process_alive);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reported_findings_are_pruned_to_a_bound() {
        let dir = tempfile::tempdir().unwrap();
        let kept = dir.path().join("kept.js");
        fs::write(&kept, b"x").unwrap();
        let mut reported: HashMap<String, (Severity, u32)> = HashMap::new();
        reported.insert(kept.display().to_string(), (Severity::Warning, 40));
        for i in 0..3 {
            reported.insert(dir.path().join(format!("gone{i}.js")).display().to_string(), (Severity::Warning, 40));
        }
        prune_reported(&mut reported, 10);
        assert_eq!(reported.len(), 4);
        prune_reported(&mut reported, 4);
        assert_eq!(reported.len(), 1);
        assert!(reported.contains_key(&kept.display().to_string()));
        for i in 0..20 {
            reported.insert(format!("pkg{i}@1.0"), (Severity::Critical, 90));
        }
        prune_reported(&mut reported, 8);
        assert!(reported.len() <= 8);
    }

    #[test]
    fn stamps_follow_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        let cfg = Config::default();
        let a = Stamps::of(&home, &cfg);
        assert_eq!(a, Stamps::of(&home, &cfg));
        assert!(a.blocklist.is_none());
        fs::write(web::blocklist_path(&home), "bad.example\n").unwrap();
        let b = Stamps::of(&home, &cfg);
        assert!(b.blocklist.is_some());
        assert_ne!(a, b);
        let changed = Config { heal_interval_secs: cfg.heal_interval_secs + 1, ..Config::default() };
        assert_ne!(Stamps::of(&home, &changed).settings, b.settings);
        assert!(recent(SystemTime::now()));
        assert!(!recent(SystemTime::now() - Duration::from_secs(60)));
    }
}
