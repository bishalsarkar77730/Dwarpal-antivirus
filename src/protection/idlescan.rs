mod conditions;
mod sys;
mod walk;

pub use conditions::{decide, Blocker, Inputs, Probe};

use crate::alerts;
use crate::config::{Config, Home};
use crate::detection::scanner::{Scanner, Verdict};
use crate::platform::{process_alive, service, stop_processes_running};
use crate::protection::quarantine::Quarantine;
use crate::util::{read_json, read_pid, write_json_atomic};
use anyhow::{bail, Result};
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use sys::session_idle_secs;

pub const IDLE_HEARTBEAT_FILE: &str = "user-idle";
pub const IDLE_HEARTBEAT_MAX_AGE: Duration = Duration::from_secs(60);
pub const IDLE_HEARTBEAT_EVERY: Duration = Duration::from_secs(5);
const STATE_FILE: &str = "idle-scan.json";
const LOCK_FILE: &str = "idle-scan.lock";
const WAIT_FILE: &str = "idle-scan-wait.json";
const STOPPED_BY_USER: &str = "stopped by you";
const TAKEN_OVER: &str = "another full scan is running";
const CHECK_EVERY: Duration = Duration::from_secs(60);
const GATE_EVERY: Duration = Duration::from_secs(3);
const SAVE_EVERY: Duration = Duration::from_secs(30);
const PROGRESS_EVERY: Duration = Duration::from_secs(1);
const LOCK_STALE: Duration = Duration::from_secs(300);
const MAX_SUSPICIOUS_ALERTS: u64 = 25;
const MEDIA_EXT: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v", "mpg", "mpeg", "ts", "m2ts", "mp3", "flac", "wav", "aac",
    "ogg", "m4a", "wma", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "raw", "cr2", "nef", "psd", "vhd",
    "vhdx", "vmdk", "pak", "ucas", "utoc",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IdleScanConfig {
    pub enabled: bool,
    pub interval_days: u64,
    pub idle_minutes: u64,
    pub require_ac_power: bool,
    pub max_cpu_percent: u32,
    pub max_mb_per_sec: u64,
    pub skip_media_over_mb: u64,
}

impl Default for IdleScanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_days: 7,
            idle_minutes: 10,
            require_ac_power: true,
            max_cpu_percent: 25,
            max_mb_per_sec: 25,
            skip_media_over_mb: 16,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct IdleHeartbeat {
    pub idle_secs: u64,
    pub unix: u64,
}

fn unix_of(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn idle_heartbeat_path(home: &Home) -> PathBuf {
    home.root.join(IDLE_HEARTBEAT_FILE)
}

pub fn write_idle_heartbeat(home: &Home, idle_secs: u64) -> std::io::Result<()> {
    let beat = IdleHeartbeat { idle_secs, unix: unix_of(SystemTime::now()) };
    let text = serde_json::to_string(&beat).map_err(std::io::Error::other)?;
    crate::util::write_atomic(&idle_heartbeat_path(home), text.as_bytes()).map_err(std::io::Error::other)
}

pub fn parse_idle_heartbeat(text: &str, now: SystemTime) -> Option<u64> {
    let beat: IdleHeartbeat = serde_json::from_str(text.trim()).ok()?;
    let now = unix_of(now);
    let age = now.saturating_sub(beat.unix);
    if age > IDLE_HEARTBEAT_MAX_AGE.as_secs() || beat.unix > now + IDLE_HEARTBEAT_MAX_AGE.as_secs() {
        return None;
    }
    Some(beat.idle_secs.saturating_add(age))
}

pub fn read_idle_heartbeat(home: &Home, now: SystemTime) -> Option<u64> {
    parse_idle_heartbeat(&fs::read_to_string(idle_heartbeat_path(home)).ok()?, now)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Progress {
    pub started: String,
    pub started_unix: u64,
    pub roots: Vec<PathBuf>,
    pub root_index: usize,
    pub cursor: Option<PathBuf>,
    pub files: u64,
    pub bytes: u64,
    pub skipped: u64,
    pub threats: u64,
    pub suspicious: u64,
    pub active_secs: u64,
    pub pauses: u32,
}

impl Progress {
    fn start(roots: Vec<PathBuf>) -> Self {
        Progress { started: crate::util::now(), started_unix: unix_of(SystemTime::now()), roots, ..Progress::default() }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanState {
    pub last_finished: Option<String>,
    pub last_finished_unix: u64,
    pub last_files: u64,
    pub last_threats: u64,
    pub last_active_secs: u64,
    pub current: Option<Progress>,
    pub paused_because: Option<String>,
}

fn state_path(home: &Home) -> PathBuf {
    home.root.join(STATE_FILE)
}

pub fn load_state(home: &Home) -> ScanState {
    read_json(&state_path(home)).unwrap_or_default()
}

fn save_state(home: &Home, state: &ScanState) {
    if let Err(e) = write_json_atomic(&state_path(home), state) {
        warn!("could not save full-scan progress: {e:#}");
    }
}

fn save_progress(home: &Home, state: &mut ScanState, progress: &Progress) {
    state.current = Some(progress.clone());
    save_state(home, state);
}

fn wait_path(home: &Home) -> PathBuf {
    home.root.join(WAIT_FILE)
}

fn load_wait(home: &Home) -> Option<String> {
    read_json::<Option<String>>(&wait_path(home)).ok().flatten()
}

fn record_wait(home: &Home, reason: Option<String>) {
    if load_wait(home) == reason {
        return;
    }
    if let Err(e) = write_json_atomic(&wait_path(home), &reason) {
        debug!("could not save what the full scan waits for: {e:#}");
    }
}

fn waiting_text(
    cfg: &IdleScanConfig,
    state: &ScanState,
    running: bool,
    now: u64,
    wait: Option<String>,
) -> Option<String> {
    let relevant = cfg.enabled && !running && state.current.is_none() && is_due(cfg, state, now);
    wait.filter(|_| relevant)
}

pub fn is_due(cfg: &IdleScanConfig, state: &ScanState, now_unix: u64) -> bool {
    state.current.is_some()
        || state.last_finished_unix == 0
        || now_unix >= state.last_finished_unix.saturating_add(cfg.interval_days.max(1).saturating_mul(86_400))
}

pub fn next_due_unix(cfg: &IdleScanConfig, state: &ScanState) -> Option<u64> {
    (state.current.is_none() && state.last_finished_unix != 0)
        .then(|| state.last_finished_unix.saturating_add(cfg.interval_days.max(1).saturating_mul(86_400)))
}

#[derive(Debug)]
struct Lock {
    path: PathBuf,
    pid: String,
}

impl Lock {
    fn acquire(home: &Home) -> Option<Lock> {
        let path = home.root.join(LOCK_FILE);
        let pid = std::process::id().to_string();
        let _pinned = if crate::platform::safepath::privileged() {
            Some(crate::platform::safepath::pin(&home.root, crate::platform::safepath::Area::Anywhere).ok()?)
        } else {
            None
        };
        for _ in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    let _ = f.write_all(pid.as_bytes());
                    return Some(Lock { path, pid });
                }
                Err(_) if lock_stale(&path) => {
                    let _ = crate::platform::safepath::remove_file(&path, crate::platform::safepath::Area::Anywhere);
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn renew(&self) -> bool {
        if fs::read_to_string(&self.path).is_ok_and(|p| !p.trim().is_empty() && p.trim() != self.pid) {
            return false;
        }
        let _ = crate::util::write_atomic(&self.path, self.pid.as_bytes());
        true
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        if fs::read_to_string(&self.path).is_ok_and(|p| p.trim() == self.pid) {
            let _ = crate::platform::safepath::remove_file(&self.path, crate::platform::safepath::Area::Anywhere);
        }
    }
}

fn lock_stale(path: &Path) -> bool {
    let fresh = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < LOCK_STALE);
    let alive = read_pid(path).is_some_and(|pid| pid == std::process::id() || process_alive(pid));
    !(fresh && alive)
}

pub fn scan_running(home: &Home) -> bool {
    let path = home.root.join(LOCK_FILE);
    path.exists() && !lock_stale(&path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlreadyRunning;

impl std::fmt::Display for AlreadyRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a full scan is already running")
    }
}

impl std::error::Error for AlreadyRunning {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    Continue,
    Fresh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Finished { files: u64, threats: u64 },
    Paused(String),
}

#[derive(Debug)]
struct Throttle {
    bytes_per_sec: u64,
    window: Instant,
    bytes: u64,
}

impl Throttle {
    fn new(mb_per_sec: u64) -> Self {
        Throttle { bytes_per_sec: mb_per_sec.saturating_mul(1024 * 1024), window: Instant::now(), bytes: 0 }
    }

    fn after(&mut self, bytes: u64) {
        if self.bytes_per_sec == 0 {
            return;
        }
        self.bytes += bytes;
        let target = Duration::from_secs_f64(self.bytes as f64 / self.bytes_per_sec as f64);
        let elapsed = self.window.elapsed();
        if target > elapsed {
            thread::sleep((target - elapsed).min(Duration::from_secs(2)));
        }
        if self.window.elapsed() > Duration::from_secs(10) {
            self.window = Instant::now();
            self.bytes = 0;
        }
    }
}

fn is_media(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| MEDIA_EXT.contains(&e.to_ascii_lowercase().as_str()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Skip {
    No,
    TooBig,
    Media,
    CloudOnly,
}

fn skip_file(meta: &fs::Metadata, path: &Path, max_bytes: u64, media_limit: u64) -> Skip {
    if sys::file_is_cloud_only(meta) {
        return Skip::CloudOnly;
    }
    let len = meta.len();
    if len > max_bytes && !crate::detection::scanner::runnable_name(path) {
        return Skip::TooBig;
    }
    if len > media_limit && is_media(path) {
        return Skip::Media;
    }
    Skip::No
}

struct Run<'a> {
    home: &'a Home,
    scanner: Scanner,
    quarantine: Quarantine,
    auto_quarantine: bool,
    max_bytes: u64,
    media_limit: u64,
    skip_dirs: Vec<String>,
}

impl<'a> Run<'a> {
    fn new(home: &'a Home, cfg: &Config) -> Result<Self> {
        let mut skip_dirs: Vec<String> =
            sys::system_skip_dirs().iter().map(|d| d.to_string_lossy().to_lowercase()).collect();
        skip_dirs.push(home.root.to_string_lossy().to_lowercase());
        Ok(Run {
            home,
            scanner: Scanner::new(home, cfg)?,
            quarantine: Quarantine::new(home),
            auto_quarantine: cfg.auto_quarantine,
            max_bytes: cfg.max_scan_bytes,
            media_limit: cfg.idle_scan.skip_media_over_mb.saturating_mul(1024 * 1024),
            skip_dirs,
        })
    }

    fn skip_dir(&self, path: &Path) -> bool {
        if self.scanner.is_excluded(path) {
            return true;
        }
        let lower = path.to_string_lossy().to_lowercase();
        if lower.ends_with("\\system volume information") {
            return true;
        }
        self.skip_dirs.iter().any(|d| &lower == d)
    }

    fn threat(&self, path: &Path, threat: &str, p: &mut Progress) {
        p.threats += 1;
        let subject = path.display().to_string();
        warn!("full scan: THREAT {threat} in {subject}");
        if !self.auto_quarantine {
            alerts::record_kind(
                self.home,
                "threat",
                "critical",
                &subject,
                &format!("{threat} found by the full scan; automatic quarantine is off"),
                None,
            );
            return;
        }
        let killed = stop_processes_running(path);
        let stopped =
            if killed.is_empty() { String::new() } else { format!(", stopped {} running process(es)", killed.len()) };
        match self.quarantine.isolate(path, threat) {
            Ok(q) => alerts::record_kind(
                self.home,
                "threat",
                "critical",
                &subject,
                &format!("{threat} found by the full scan and quarantined{stopped}"),
                Some(&q.id),
            ),
            Err(e) => alerts::record_kind(
                self.home,
                "threat",
                "critical",
                &subject,
                &format!("{threat} found by the full scan but could not be quarantined{stopped}: {e:#}"),
                None,
            ),
        }
    }

    fn suspicious(&self, path: &Path, score: u32, reasons: &[String], p: &mut Progress) {
        p.suspicious += 1;
        if p.suspicious > MAX_SUSPICIOUS_ALERTS {
            return;
        }
        alerts::record_kind(
            self.home,
            "suspicious",
            "warning",
            &path.display().to_string(),
            &format!("full scan: suspicious (score {score}): {}", reasons.join(", ")),
            None,
        );
    }
}

fn claim(home: &Home, start: Start) -> Result<(Lock, ScanState)> {
    let Some(lock) = Lock::acquire(home) else { return Err(AlreadyRunning.into()) };
    let mut state = load_state(home);
    if start == Start::Fresh {
        state.current = None;
    }
    Ok((lock, state))
}

fn execute(
    home: &Home,
    cfg: &Config,
    (lock, mut state): (Lock, ScanState),
    drives: Vec<PathBuf>,
    gate: &mut dyn FnMut() -> Option<String>,
    on_progress: &mut dyn FnMut(&Progress),
    gate_every: Duration,
) -> Result<Outcome> {
    let run = Run::new(home, cfg)?;
    let mut progress = state.current.take().unwrap_or_else(|| Progress::start(drives.clone()));
    if progress.roots.is_empty() {
        progress.roots = drives;
    }
    info!(
        "full scan {} at {}",
        if progress.files == 0 { "starting" } else { "resuming" },
        progress.cursor.as_deref().map(|c| c.display().to_string()).unwrap_or_else(|| "the beginning".into())
    );
    state.paused_because = None;
    save_progress(home, &mut state, &progress);
    on_progress(&progress);
    let mut throttle = Throttle::new(cfg.idle_scan.max_mb_per_sec);
    let mut last_gate = Instant::now();
    let mut last_save = Instant::now();
    let mut last_progress = Instant::now();
    let mut active_since = Instant::now();
    let mut paused: Option<String> = None;
    let mut taken_over = false;

    while progress.root_index < progress.roots.len() {
        let root = progress.roots[progress.root_index].clone();
        let cursor = progress.cursor.clone();
        let flow = walk::walk_from(
            &root,
            cursor.as_deref(),
            |d| run.skip_dir(d),
            |entry| {
                if last_gate.elapsed() >= gate_every {
                    last_gate = Instant::now();
                    if let Some(reason) = gate() {
                        paused = Some(reason);
                        return ControlFlow::Break(());
                    }
                }
                if last_progress.elapsed() >= PROGRESS_EVERY {
                    last_progress = Instant::now();
                    on_progress(&progress);
                }
                if last_save.elapsed() >= SAVE_EVERY {
                    last_save = Instant::now();
                    if !lock.renew() {
                        taken_over = true;
                        return ControlFlow::Break(());
                    }
                    progress.active_secs += active_since.elapsed().as_secs();
                    active_since = Instant::now();
                    save_progress(home, &mut state, &progress);
                }
                let path = entry.path();
                progress.cursor = Some(path.to_path_buf());
                let Ok(meta) = entry.metadata() else {
                    progress.skipped += 1;
                    return ControlFlow::Continue(());
                };
                if skip_file(&meta, path, run.max_bytes, run.media_limit) != Skip::No || run.scanner.is_excluded(path) {
                    progress.skipped += 1;
                    return ControlFlow::Continue(());
                }
                match run.scanner.scan_file(path) {
                    Ok(Verdict::Malicious { threat }) => run.threat(path, &threat, &mut progress),
                    Ok(Verdict::Suspicious { score, reasons }) => run.suspicious(path, score, &reasons, &mut progress),
                    Ok(Verdict::Clean) => {}
                    Err(e) => {
                        debug!("full scan could not read {}: {e:#}", path.display());
                        progress.skipped += 1;
                        return ControlFlow::Continue(());
                    }
                }
                progress.files += 1;
                progress.bytes += meta.len();
                throttle.after(meta.len());
                ControlFlow::Continue(())
            },
        );
        if flow.is_break() {
            break;
        }
        progress.root_index += 1;
        progress.cursor = None;
    }
    progress.active_secs += active_since.elapsed().as_secs();

    if taken_over || !lock.renew() {
        warn!("full scan stopped: {TAKEN_OVER}");
        return Ok(Outcome::Paused(TAKEN_OVER.to_string()));
    }
    if let Some(reason) = paused {
        info!("full scan paused: {reason} ({} files so far)", progress.files);
        progress.pauses += 1;
        state.paused_because = Some(reason.clone());
        save_progress(home, &mut state, &progress);
        return Ok(Outcome::Paused(reason));
    }

    let (files, threats) = (progress.files, progress.threats);
    state.current = None;
    state.last_finished = Some(crate::util::now());
    state.last_finished_unix = unix_of(SystemTime::now());
    state.last_files = files;
    state.last_threats = threats;
    state.last_active_secs = progress.active_secs;
    save_state(home, &state);
    info!("full scan finished: {files} files, {threats} threats");
    alerts::record_kind(
        home,
        "scan",
        if threats > 0 { "warning" } else { "info" },
        "Full scan",
        &format!("Full scan finished: {files} files, {threats} threats"),
        None,
    );
    drop(lock);
    if cfg.pup.enabled && cfg.pup.check_after_full_scan {
        match crate::protection::pup::alert_new_findings(home) {
            Ok(0) => {}
            Ok(n) => info!("{n} new unwanted program(s) found after the full scan"),
            Err(e) => debug!("unwanted-program check failed: {e:#}"),
        }
    }
    Ok(Outcome::Finished { files, threats })
}

pub fn guard(home: Home) {
    let mut probe: Option<Probe> = None;
    loop {
        if service::stop_requested(&home) {
            return;
        }
        thread::sleep(CHECK_EVERY);
        let Ok(cfg) = home.load_config() else { continue };
        let due = |state: &ScanState| is_due(&cfg.idle_scan, state, unix_of(SystemTime::now()));
        if !cfg.idle_scan.enabled || !due(&load_state(&home)) {
            probe = None;
            record_wait(&home, None);
            continue;
        }
        if scan_running(&home) {
            record_wait(&home, None);
            continue;
        }
        let p = probe.get_or_insert_with(|| Probe::new(&home, &cfg.performance));
        let inputs = p.inputs();
        if let Err(b) = decide(&cfg.idle_scan, &inputs, false) {
            debug!("full scan waiting: {b}");
            record_wait(&home, Some(b.to_string()));
            continue;
        }
        record_wait(&home, None);
        let Ok(claimed) = claim(&home, Start::Continue) else { continue };
        if !due(&claimed.1) {
            continue;
        }
        sys::background_thread(true);
        let gate_home = home.clone();
        let idle_cfg = cfg.idle_scan.clone();
        let mut gate = || {
            if service::stop_requested(&gate_home) {
                return Some("protection is stopping".to_string());
            }
            decide(&idle_cfg, &p.inputs(), false).err().map(|b| b.to_string())
        };
        if let Err(e) = execute(&home, &cfg, claimed, sys::fixed_drives(), &mut gate, &mut |_| {}, GATE_EVERY) {
            warn!("full scan could not run: {e:#}");
        }
        sys::background_thread(false);
    }
}

pub fn run_now(
    home: &Home,
    start: Start,
    stop: &AtomicBool,
    on_progress: &mut dyn FnMut(&Progress),
) -> Result<Outcome> {
    let cfg = home.load_config()?;
    let claimed = claim(home, start)?;
    let mut probe = Probe::new(home, &cfg.performance);
    let mut gate = || {
        if stop.load(Ordering::SeqCst) {
            return Some(STOPPED_BY_USER.to_string());
        }
        probe.gaming().then(|| Blocker::Gaming.to_string())
    };
    sys::background_thread(true);
    let out = execute(home, &cfg, claimed, sys::fixed_drives(), &mut gate, on_progress, GATE_EVERY);
    sys::background_thread(false);
    out
}

pub fn reset(home: &Home) -> Result<bool> {
    let Some(_lock) = Lock::acquire(home) else { bail!("a full scan is running right now; stop it first") };
    let _ = fs::remove_file(wait_path(home));
    let path = state_path(home);
    let existed = path.exists();
    if existed {
        fs::remove_file(&path)?;
    }
    Ok(existed)
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub require_ac_power: bool,
    pub running: bool,
    pub paused: bool,
    pub paused_because: Option<String>,
    pub last_finished: Option<String>,
    pub last_files: u64,
    pub last_threats: u64,
    pub progress: Option<Progress>,
    pub next_due: Option<String>,
    pub waiting_for: Option<String>,
    pub interval_days: u64,
}

pub fn status(home: &Home) -> Result<Status> {
    let cfg = home.load_config()?;
    let state = load_state(home);
    let running = scan_running(home);
    let waiting_for = waiting_text(&cfg.idle_scan, &state, running, unix_of(SystemTime::now()), load_wait(home));
    let paused = !running && state.current.as_ref().is_some_and(|p| p.files > 0);
    let next_due = next_due_unix(&cfg.idle_scan, &state).map(|t| {
        chrono::DateTime::from_timestamp(t as i64, 0)
            .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default()
    });
    Ok(Status {
        enabled: cfg.idle_scan.enabled,
        require_ac_power: cfg.idle_scan.require_ac_power,
        running,
        paused,
        paused_because: state.paused_because.filter(|_| paused),
        last_finished: state.last_finished,
        last_files: state.last_files,
        last_threats: state.last_threats,
        progress: state.current,
        next_due,
        waiting_for,
        interval_days: cfg.idle_scan.interval_days,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().join("home") };
        fs::create_dir_all(&home.root).unwrap();
        fs::create_dir_all(home.quarantine_dir()).unwrap();
        (dir, home)
    }

    #[test]
    fn heartbeat_round_trip_and_staleness() {
        let (_d, home) = home();
        assert_eq!(read_idle_heartbeat(&home, SystemTime::now()), None);
        write_idle_heartbeat(&home, 700).unwrap();
        let now = SystemTime::now();
        assert!(read_idle_heartbeat(&home, now).is_some_and(|s| (700..=702).contains(&s)));
        assert!(read_idle_heartbeat(&home, now + Duration::from_secs(30)).is_some_and(|s| s >= 730));
        assert_eq!(read_idle_heartbeat(&home, now + Duration::from_secs(120)), None);
        let t = UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert_eq!(parse_idle_heartbeat(r#"{"idle_secs": 5, "unix": 1000000}"#, t), Some(5));
        assert_eq!(parse_idle_heartbeat(r#"{"idle_secs": 5, "unix": 1000999}"#, t), None);
        assert_eq!(parse_idle_heartbeat("garbage", t), None);
        assert_eq!(parse_idle_heartbeat(r#"{"idle_secs": 5}"#, t), None);
    }

    #[test]
    fn due_once_per_interval_or_while_unfinished() {
        let cfg = IdleScanConfig::default();
        let mut s = ScanState::default();
        assert!(is_due(&cfg, &s, 1_000_000));
        s.last_finished_unix = 1_000_000;
        assert!(!is_due(&cfg, &s, 1_000_000 + 6 * 86_400));
        assert!(is_due(&cfg, &s, 1_000_000 + 7 * 86_400));
        assert_eq!(next_due_unix(&cfg, &s), Some(1_000_000 + 7 * 86_400));
        s.current = Some(Progress::default());
        assert!(is_due(&cfg, &s, 1_000_001));
        assert_eq!(next_due_unix(&cfg, &s), None);
    }

    #[test]
    fn skips_cloud_media_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let movie = dir.path().join("movie.mkv");
        fs::write(&movie, vec![0u8; 2048]).unwrap();
        let meta = fs::metadata(&movie).unwrap();
        assert_eq!(skip_file(&meta, &movie, 1 << 20, 1024), Skip::Media);
        assert_eq!(skip_file(&meta, &movie, 1 << 20, 1 << 20), Skip::No);
        assert_eq!(skip_file(&meta, &movie, 1000, 1 << 20), Skip::TooBig);
        let exe = dir.path().join("tool.exe");
        fs::write(&exe, vec![0u8; 2048]).unwrap();
        assert_eq!(skip_file(&fs::metadata(&exe).unwrap(), &exe, 1 << 20, 1024), Skip::No);
    }

    fn sample(n: usize) -> String {
        format!("{} sample {n}", ["DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE"].join("-"))
    }

    #[test]
    fn pauses_resumes_and_finishes_over_a_temp_tree() {
        let (dir, home) = home();
        let tree = dir.path().join("tree");
        for (i, f) in ["a/1.txt", "a/2.txt", "b/3.txt", "b/c/4.txt", "d.txt", "e/5.txt"].iter().enumerate() {
            let p = tree.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, format!("clean file {i}")).unwrap();
        }
        fs::write(tree.join("b").join("evil.txt"), sample(1)).unwrap();
        let mut cfg = Config::default();
        cfg.idle_scan.max_mb_per_sec = 0;
        cfg.pup.check_after_full_scan = false;
        cfg.auto_quarantine = true;

        let mut seen = Vec::new();
        let mut paused_runs = 0;
        loop {
            let mut n = 0;
            let mut gate = || {
                n += 1;
                (n > 3).then(|| "user came back".to_string())
            };
            let claimed = claim(&home, Start::Continue).unwrap();
            match execute(&home, &cfg, claimed, vec![tree.clone()], &mut gate, &mut |_| {}, Duration::ZERO).unwrap() {
                Outcome::Paused(r) => {
                    assert_eq!(r, "user came back");
                    paused_runs += 1;
                    let p = load_state(&home).current.unwrap();
                    seen.push(p.files);
                    assert!(paused_runs < 20, "scan never finished");
                }
                Outcome::Finished { files, threats } => {
                    assert_eq!(files, 7);
                    assert_eq!(threats, 1);
                    break;
                }
            }
        }
        assert!(paused_runs >= 1);
        assert!(seen.windows(2).all(|w| w[0] <= w[1]));
        assert!(!tree.join("b").join("evil.txt").exists(), "threat is quarantined");
        let st = load_state(&home);
        assert!(st.current.is_none());
        assert_eq!((st.last_files, st.last_threats), (7, 1));
        let alerts = alerts::recent(&home, 20);
        assert!(alerts.iter().any(|a| a.kind == "threat" && a.quarantine_id.is_some()));
        assert!(alerts.iter().any(|a| a.kind == "scan" && a.detail == "Full scan finished: 7 files, 1 threats"));
        assert!(!scan_running(&home));
    }

    #[test]
    fn lock_blocks_a_second_scan_and_releases() {
        let (_d, home) = home();
        let first = Lock::acquire(&home).unwrap();
        assert!(scan_running(&home));
        assert!(Lock::acquire(&home).is_none());
        assert!(reset(&home).is_err());
        drop(first);
        assert!(!scan_running(&home));
        fs::write(home.root.join(LOCK_FILE), "4294967").unwrap();
        assert!(Lock::acquire(&home).is_some(), "a lock left by a dead process is taken over");
    }

    fn quiet_config() -> Config {
        let mut cfg = Config::default();
        cfg.idle_scan.max_mb_per_sec = 0;
        cfg.pup.check_after_full_scan = false;
        cfg
    }

    fn clean_tree(dir: &Path, files: usize) -> PathBuf {
        let tree = dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        for i in 0..files {
            fs::write(tree.join(format!("{i}.txt")), format!("clean file {i}")).unwrap();
        }
        tree
    }

    fn scan(home: &Home, start: Start, drives: &[PathBuf], stop_after: usize) -> (Result<Outcome>, Vec<Progress>) {
        let mut seen = Vec::new();
        let mut entries = 0;
        let mut gate = || {
            entries += 1;
            (entries > stop_after).then(|| STOPPED_BY_USER.to_string())
        };
        let out = claim(home, start).and_then(|claimed| {
            execute(
                home,
                &quiet_config(),
                claimed,
                drives.to_vec(),
                &mut gate,
                &mut |p| seen.push(p.clone()),
                Duration::ZERO,
            )
        });
        (out, seen)
    }

    fn with_history() -> ScanState {
        ScanState {
            last_finished: Some("2026-12-01 10:00:00".into()),
            last_finished_unix: 1_000_000,
            last_files: 900,
            last_threats: 2,
            last_active_secs: 60,
            ..ScanState::default()
        }
    }

    #[test]
    fn continue_picks_up_after_the_cursor() {
        let (dir, home) = home();
        let tree = clean_tree(dir.path(), 6);
        let (out, _) = scan(&home, Start::Continue, std::slice::from_ref(&tree), 2);
        assert_eq!(out.unwrap(), Outcome::Paused(STOPPED_BY_USER.into()));
        let st = load_state(&home);
        let p = st.current.unwrap();
        assert_eq!((p.files, p.cursor), (2, Some(tree.join("1.txt"))));
        assert_eq!(st.paused_because.as_deref(), Some(STOPPED_BY_USER));
        let other = dir.path().join("elsewhere");
        let (out, seen) = scan(&home, Start::Continue, &[other], usize::MAX);
        assert_eq!(seen[0].files, 2);
        assert_eq!(out.unwrap(), Outcome::Finished { files: 6, threats: 0 });
    }

    #[test]
    fn fresh_start_drops_progress_and_keeps_history() {
        let (dir, home) = home();
        let tree = clean_tree(dir.path(), 6);
        let old = Progress {
            roots: vec![dir.path().join("old-a"), dir.path().join("old-b")],
            root_index: 1,
            cursor: Some(dir.path().join("old-b").join("x.txt")),
            files: 45_849,
            bytes: 7,
            threats: 3,
            pauses: 4,
            ..Progress::default()
        };
        save_state(&home, &ScanState { current: Some(old), ..with_history() });
        let (out, seen) = scan(&home, Start::Fresh, std::slice::from_ref(&tree), 1);
        assert_eq!(out.unwrap(), Outcome::Paused(STOPPED_BY_USER.into()));
        let first = &seen[0];
        assert_eq!((first.files, first.bytes, first.threats, first.pauses, first.root_index), (0, 0, 0, 0, 0));
        assert_eq!((first.cursor.clone(), first.roots.clone()), (None, vec![tree]));
        let st = load_state(&home);
        assert_eq!(st.current.unwrap().files, 1);
        assert_eq!(st.last_finished.as_deref(), Some("2026-12-01 10:00:00"));
        assert_eq!((st.last_finished_unix, st.last_files, st.last_threats), (1_000_000, 900, 2));
    }

    #[test]
    fn a_running_scan_refuses_a_fresh_start_and_keeps_progress() {
        let (dir, home) = home();
        let tree = clean_tree(dir.path(), 3);
        let old = Progress { roots: vec![tree.clone()], files: 45_849, ..Progress::default() };
        save_state(&home, &ScanState { current: Some(old), ..with_history() });
        let before = fs::read(state_path(&home)).unwrap();
        let lock = Lock::acquire(&home).unwrap();
        for start in [Start::Fresh, Start::Continue] {
            let (out, seen) = scan(&home, start, std::slice::from_ref(&tree), usize::MAX);
            assert!(out.unwrap_err().is::<AlreadyRunning>());
            assert!(seen.is_empty());
        }
        let stop = AtomicBool::new(true);
        home.save_config(&quiet_config()).unwrap();
        assert!(run_now(&home, Start::Fresh, &stop, &mut |_| {}).unwrap_err().is::<AlreadyRunning>());
        assert_eq!(fs::read(state_path(&home)).unwrap(), before);
        drop(lock);
        assert_eq!(load_state(&home).current.unwrap().files, 45_849);
    }

    #[test]
    fn a_scan_that_lost_its_lock_leaves_the_new_progress_alone() {
        let (dir, home) = home();
        let tree = clean_tree(dir.path(), 4);
        let claimed = claim(&home, Start::Continue).unwrap();
        let newer = Progress { roots: vec![tree.clone()], files: 77, ..Progress::default() };
        let mut entries = 0;
        let mut gate = || {
            entries += 1;
            if entries == 2 {
                fs::write(home.root.join(LOCK_FILE), "4").unwrap();
                save_state(&home, &ScanState { current: Some(newer.clone()), ..ScanState::default() });
            }
            None
        };
        let out = execute(&home, &quiet_config(), claimed, vec![tree], &mut gate, &mut |_| {}, Duration::ZERO);
        assert_eq!(out.unwrap(), Outcome::Paused(TAKEN_OVER.into()));
        assert_eq!(load_state(&home).current.unwrap().files, 77);
        assert_eq!(fs::read_to_string(home.root.join(LOCK_FILE)).unwrap(), "4");
    }

    #[test]
    fn the_wait_reason_never_touches_progress() {
        let (_d, home) = home();
        save_state(
            &home,
            &ScanState { current: Some(Progress { files: 9, ..Progress::default() }), ..ScanState::default() },
        );
        let before = fs::read(state_path(&home)).unwrap();
        record_wait(&home, Some("a game is running".into()));
        assert_eq!(load_wait(&home).as_deref(), Some("a game is running"));
        record_wait(&home, None);
        assert_eq!(load_wait(&home), None);
        assert_eq!(fs::read(state_path(&home)).unwrap(), before);
    }

    #[test]
    fn a_wait_reason_shows_only_for_a_due_scan_that_has_not_started() {
        let cfg = IdleScanConfig::default();
        let wait = || Some("the PC is in use".to_string());
        let now = 1_000_000 + 86_400;
        let never = ScanState::default();
        assert_eq!(waiting_text(&cfg, &never, false, now, wait()), wait());
        assert_eq!(waiting_text(&cfg, &never, false, now, None), None);
        assert_eq!(waiting_text(&cfg, &never, true, now, wait()), None);
        let off = IdleScanConfig { enabled: false, ..IdleScanConfig::default() };
        assert_eq!(waiting_text(&off, &never, false, now, wait()), None);
        assert_eq!(waiting_text(&cfg, &with_history(), false, now, wait()), None);
        assert_eq!(waiting_text(&cfg, &with_history(), false, now + 7 * 86_400, wait()), wait());
        let paused = ScanState { current: Some(Progress { files: 5, ..Progress::default() }), ..never };
        assert_eq!(waiting_text(&cfg, &paused, false, now, wait()), None);
    }

    #[test]
    fn status_reports_a_stopped_scan_as_paused_by_the_user() {
        let (dir, home) = home();
        home.save_config(&quiet_config()).unwrap();
        let tree = clean_tree(dir.path(), 4);
        scan(&home, Start::Continue, &[tree], 2).0.unwrap();
        record_wait(&home, Some("a game is running".into()));
        let s = status(&home).unwrap();
        assert!(s.paused && !s.running);
        assert_eq!(s.paused_because.as_deref(), Some(STOPPED_BY_USER));
        assert_eq!(s.waiting_for, None);
        let _lock = Lock::acquire(&home).unwrap();
        let s = status(&home).unwrap();
        assert!(s.running && !s.paused);
        assert_eq!(s.paused_because, None);
    }

    #[test]
    fn state_saved_by_an_older_version_still_loads() {
        let (_d, home) = home();
        fs::write(
            state_path(&home),
            r#"{"last_files": 3, "current": {"files": 45849}, "waiting_for": "stopped by you"}"#,
        )
        .unwrap();
        let st = load_state(&home);
        assert_eq!((st.last_files, st.current.unwrap().files), (3, 45_849));
    }
}
