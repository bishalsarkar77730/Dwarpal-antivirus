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
const CHECK_EVERY: Duration = Duration::from_secs(60);
const GATE_EVERY: Duration = Duration::from_secs(3);
const SAVE_EVERY: Duration = Duration::from_secs(30);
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanState {
    pub last_finished: Option<String>,
    pub last_finished_unix: u64,
    pub last_files: u64,
    pub last_threats: u64,
    pub last_active_secs: u64,
    pub current: Option<Progress>,
    pub waiting_for: Option<String>,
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

    fn touch(&self) {
        let _ = crate::util::write_atomic(&self.path, self.pid.as_bytes());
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
    if len > max_bytes {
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

pub fn execute(
    home: &Home,
    cfg: &Config,
    state: &mut ScanState,
    gate: &mut dyn FnMut() -> Option<String>,
    on_progress: &mut dyn FnMut(&Progress),
) -> Result<Outcome> {
    execute_inner(home, cfg, state, gate, on_progress, GATE_EVERY)
}

fn execute_inner(
    home: &Home,
    cfg: &Config,
    state: &mut ScanState,
    gate: &mut dyn FnMut() -> Option<String>,
    on_progress: &mut dyn FnMut(&Progress),
    gate_every: Duration,
) -> Result<Outcome> {
    let run = Run::new(home, cfg)?;
    let lock = Lock::acquire(home);
    if lock.is_none() {
        bail!("a full scan is already running");
    }
    let mut progress = state.current.take().unwrap_or_else(|| Progress {
        started: crate::util::now(),
        started_unix: unix_of(SystemTime::now()),
        roots: sys::fixed_drives(),
        ..Progress::default()
    });
    if progress.roots.is_empty() {
        progress.roots = sys::fixed_drives();
    }
    info!(
        "full scan {} at {}",
        if progress.files == 0 { "starting" } else { "resuming" },
        progress.cursor.as_deref().map(|c| c.display().to_string()).unwrap_or_else(|| "the beginning".into())
    );
    let mut throttle = Throttle::new(cfg.idle_scan.max_mb_per_sec);
    let mut last_gate = Instant::now();
    let mut last_save = Instant::now();
    let mut active_since = Instant::now();
    let mut paused: Option<String> = None;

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
                if last_save.elapsed() >= SAVE_EVERY {
                    last_save = Instant::now();
                    progress.active_secs += active_since.elapsed().as_secs();
                    active_since = Instant::now();
                    state.current = Some(progress.clone());
                    save_state(home, state);
                    state.current = None;
                    if let Some(l) = &lock {
                        l.touch();
                    }
                    on_progress(&progress);
                }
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

    if let Some(reason) = paused {
        info!("full scan paused: {reason} ({} files so far)", progress.files);
        progress.pauses += 1;
        state.current = Some(progress);
        state.waiting_for = Some(reason.clone());
        save_state(home, state);
        return Ok(Outcome::Paused(reason));
    }

    let (files, threats) = (progress.files, progress.threats);
    state.current = None;
    state.waiting_for = None;
    state.last_finished = Some(crate::util::now());
    state.last_finished_unix = unix_of(SystemTime::now());
    state.last_files = files;
    state.last_threats = threats;
    state.last_active_secs = progress.active_secs;
    save_state(home, state);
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

fn record_wait(home: &Home, state: &mut ScanState, reason: Option<String>) {
    if state.waiting_for != reason {
        state.waiting_for = reason;
        save_state(home, state);
    }
}

pub fn guard(home: Home) {
    let mut probe: Option<Probe> = None;
    loop {
        if service::stop_requested(&home) {
            return;
        }
        thread::sleep(CHECK_EVERY);
        let Ok(cfg) = home.load_config() else { continue };
        if !cfg.idle_scan.enabled {
            probe = None;
            continue;
        }
        let mut state = load_state(&home);
        if !is_due(&cfg.idle_scan, &state, unix_of(SystemTime::now())) {
            probe = None;
            continue;
        }
        let p = probe.get_or_insert_with(|| Probe::new(&home, &cfg.performance));
        let inputs = p.inputs();
        if let Err(b) = decide(&cfg.idle_scan, &inputs, false) {
            debug!("full scan waiting: {b}");
            record_wait(&home, &mut state, Some(b.to_string()));
            continue;
        }
        if scan_running(&home) {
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
        match execute(&home, &cfg, &mut state, &mut gate, &mut |_| {}) {
            Ok(Outcome::Finished { .. }) | Ok(Outcome::Paused(_)) => {}
            Err(e) => warn!("full scan could not run: {e:#}"),
        }
        sys::background_thread(false);
    }
}

pub fn run_now(home: &Home, stop: &AtomicBool, on_progress: &mut dyn FnMut(&Progress)) -> Result<Outcome> {
    let cfg = home.load_config()?;
    let mut state = load_state(home);
    if state.current.is_none() {
        state.current = Some(Progress {
            started: crate::util::now(),
            started_unix: unix_of(SystemTime::now()),
            roots: sys::fixed_drives(),
            ..Progress::default()
        });
    }
    let mut probe = Probe::new(home, &cfg.performance);
    let mut gate = || {
        if stop.load(Ordering::SeqCst) {
            return Some("stopped by you".to_string());
        }
        probe.gaming().then(|| Blocker::Gaming.to_string())
    };
    sys::background_thread(true);
    let out = execute(home, &cfg, &mut state, &mut gate, on_progress);
    sys::background_thread(false);
    out
}

pub fn reset(home: &Home) -> Result<bool> {
    if scan_running(home) {
        bail!("a full scan is running right now; stop it first");
    }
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
    pub running: bool,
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
    let next_due = next_due_unix(&cfg.idle_scan, &state).map(|t| {
        chrono::DateTime::from_timestamp(t as i64, 0)
            .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default()
    });
    Ok(Status {
        enabled: cfg.idle_scan.enabled,
        running: scan_running(home),
        last_finished: state.last_finished,
        last_files: state.last_files,
        last_threats: state.last_threats,
        progress: state.current,
        next_due,
        waiting_for: state.waiting_for,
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
        format!("{}-{}-{}-{} sample {n}", "DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE")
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

        let mut state = ScanState {
            current: Some(Progress { roots: vec![tree.clone()], ..Progress::default() }),
            ..ScanState::default()
        };
        let mut seen = Vec::new();
        let mut paused_runs = 0;
        loop {
            let mut n = 0;
            let mut gate = || {
                n += 1;
                (n > 3).then(|| "user came back".to_string())
            };
            match execute_inner(&home, &cfg, &mut state, &mut gate, &mut |_| {}, Duration::ZERO).unwrap() {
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
}
