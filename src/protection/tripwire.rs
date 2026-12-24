mod attrib;
mod decoy;
mod detect;
#[cfg(all(test, windows))]
pub(crate) mod labkit;
mod signs;

use crate::alerts;
use crate::config::{Config, Home};
use crate::platform::terminate;
use crate::protection::quarantine::Quarantine;
use crate::protection::vault::{Manifest, Vault};
use crate::util::{normalize, read_json, sha256_bytes, sha256_file, write_atomic, write_json_atomic};
use anyhow::{bail, Result};
use attrib::{IoBase, Policy, Proc, Scored};
use chrono::Datelike;
use detect::{Burst, Change, Evidence, Recent};
use log::{debug, error, info, warn};
use notify::event::{EventKind, ModifyKind, RenameMode};
use notify::{RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use signs::{Damage, Look, Scene, Sign, Signs, Soft};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime};

const IDLE_TICK: Duration = Duration::from_secs(1);
const BUSY_TICK: Duration = Duration::from_millis(100);
const SETTLE: Duration = Duration::from_millis(150);
const DECOY_CHECK: Duration = Duration::from_secs(60);
const IO_SAMPLE: Duration = Duration::from_secs(5);
const ACTIVE: Duration = Duration::from_secs(30);
const BASELINE_MAX_AGE: Duration = Duration::from_secs(60);
const LIVE_WINDOW: Duration = Duration::from_millis(250);
const RELOAD_CHECK: Duration = Duration::from_secs(60);
const MEMORY: Duration = Duration::from_secs(30);
const RETRY_ATTRIBUTION: Duration = Duration::from_secs(2);
const OLD_FILE: Duration = Duration::from_secs(30);
const FINISH_DELAY: Duration = Duration::from_millis(800);
const LEFTOVER_AGE: Duration = Duration::from_secs(600);
const THREAT: &str = "Ransomware.Tripwire";
const FULL_DECOY_CHECK: Duration = Duration::from_secs(6 * 3600);
const IDLE_REARM: Duration = Duration::from_secs(600);
const STAMP_SETTLE: Duration = Duration::from_secs(2);
const NOTICE_GAP: Duration = Duration::from_secs(600);
const LASTING_CHECK: usize = 32;

type DecoyStamp = (u64, Option<SystemTime>, Option<SystemTime>, u32);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TripwireConfig {
    pub enabled: bool,
    pub default_folders: bool,
    pub folders: Vec<PathBuf>,
    pub decoys_in_onedrive: bool,
    pub burst_files: usize,
    pub burst_window_secs: u64,
    pub entropy_threshold: f64,
    pub kill: bool,
    pub quarantine: bool,
    pub restore: bool,
    pub min_confidence: i32,
    pub cooldown_secs: u64,
    pub trusted_processes: Vec<String>,
    pub ignore_dirs: Vec<String>,
}

impl Default for TripwireConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_folders: true,
            folders: vec![],
            decoys_in_onedrive: false,
            burst_files: 10,
            burst_window_secs: 5,
            entropy_threshold: 7.5,
            kill: true,
            quarantine: true,
            restore: true,
            min_confidence: 60,
            cooldown_secs: 30,
            trusted_processes: vec![],
            ignore_dirs: [
                ".git",
                ".svn",
                ".hg",
                "node_modules",
                "target",
                ".vs",
                ".idea",
                "__pycache__",
                ".cache",
                ".gradle",
                ".venv",
                "venv",
                "obj",
                "$recycle.bin",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DecoyFile {
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SkippedFolder {
    pub folder: PathBuf,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TripwireState {
    pub seed: u64,
    pub decoys: Vec<DecoyFile>,
    pub skipped: Vec<SkippedFolder>,
    pub placed_at: Option<String>,
    pub triggers: u32,
    pub last_trigger: Option<String>,
    pub last_detail: Option<String>,
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path("tripwire-state.json")
}

fn backup_dir(home: &Home) -> PathBuf {
    home.secure_path("tripwire")
}

fn backup_of(home: &Home, sha: &str) -> PathBuf {
    backup_dir(home).join(format!("{sha}.bin"))
}

impl TripwireState {
    pub fn load(home: &Home) -> Self {
        let path = state_path(home);
        if !path.exists() {
            return Self::default();
        }
        read_json(&path).unwrap_or_else(|e| {
            warn!("tripwire state unreadable, starting fresh: {e:#}");
            Self::default()
        })
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        write_json_atomic(&state_path(home), self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyHealth {
    Intact,
    Visible,
    Changed,
    Missing,
}

impl DecoyHealth {
    pub fn damaged(self) -> bool {
        matches!(self, DecoyHealth::Changed | DecoyHealth::Missing)
    }

    pub fn label(self) -> &'static str {
        match self {
            DecoyHealth::Intact => "intact",
            DecoyHealth::Visible => "intact but not hidden",
            DecoyHealth::Changed => "CHANGED",
            DecoyHealth::Missing => "MISSING",
        }
    }
}

pub fn check(d: &DecoyFile) -> DecoyHealth {
    let Ok(meta) = fs::symlink_metadata(&d.path) else { return DecoyHealth::Missing };
    if !meta.is_file() || meta.len() != d.size {
        return DecoyHealth::Changed;
    }
    match sha256_file(&d.path) {
        Ok(h) if h == d.sha256 => {}
        _ => return DecoyHealth::Changed,
    }
    if decoy::is_hidden(&d.path) {
        DecoyHealth::Intact
    } else {
        DecoyHealth::Visible
    }
}

#[derive(Debug)]
pub struct DecoyStatus {
    pub path: PathBuf,
    pub kind: String,
    pub health: DecoyHealth,
}

pub fn status(home: &Home) -> (TripwireState, Vec<DecoyStatus>) {
    let state = TripwireState::load(home);
    let list = state
        .decoys
        .iter()
        .map(|d| DecoyStatus { path: d.path.clone(), kind: d.kind.clone(), health: check(d) })
        .collect();
    (state, list)
}

pub fn is_decoy(home: &Home, path: &Path) -> bool {
    TripwireState::load(home).decoys.iter().any(|d| d.path == path)
}

fn defaults_allowed(home: &Home) -> bool {
    if cfg!(test) || std::env::var_os("DWARPAL_TRIPWIRE_NO_DEFAULTS").is_some() {
        return false;
    }
    !home.root.starts_with(normalize(&std::env::temp_dir()))
}

fn under_windows_dir(path: &Path) -> bool {
    std::env::var_os("SystemRoot").is_some_and(|r| path.starts_with(normalize(Path::new(&r))))
}

pub fn target_folders(home: &Home, cfg: &Config) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        let p = normalize(&p);
        if !out.contains(&p) && !home.contains(&p) && !under_windows_dir(&p) {
            out.push(p);
        }
    };
    if let Ok(m) = Vault::new(home, cfg).load() {
        m.roots.into_iter().for_each(&mut add);
    }
    cfg.tripwire.folders.iter().cloned().for_each(&mut add);
    if cfg.tripwire.default_folders && defaults_allowed(home) {
        [dirs::document_dir(), dirs::desktop_dir(), dirs::picture_dir()].into_iter().flatten().for_each(&mut add);
    }
    out
}

#[derive(Debug, Default)]
pub struct PlaceReport {
    pub placed: usize,
    pub kept: usize,
    pub removed: usize,
    pub skipped: Vec<SkippedFolder>,
}

fn new_seed(home: &Home) -> u64 {
    let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    decoy::seed_from(&format!("{}|{nanos}|{}", home.root.display(), std::process::id())).max(1)
}

fn folder_problem(folder: &Path, cfg: &TripwireConfig, onedrive: &[PathBuf]) -> Option<String> {
    if !folder.is_dir() {
        return Some("folder does not exist".into());
    }
    if decoy::is_cloud_placeholder(folder) {
        return Some("folder is an online-only cloud placeholder".into());
    }
    if !cfg.decoys_in_onedrive && onedrive.iter().any(|r| folder.starts_with(r)) {
        return Some(
            "synced by OneDrive, so decoys would be uploaded to your other devices; bursts are still watched".into(),
        );
    }
    None
}

pub fn place(home: &Home, cfg: &Config) -> Result<PlaceReport> {
    let mut state = TripwireState::load(home);
    if state.seed == 0 {
        state.seed = new_seed(home);
    }
    let year = chrono::Local::now().year();
    let onedrive = decoy::onedrive_roots();
    let mut rep = PlaceReport::default();
    let mut wanted: Vec<(PathBuf, decoy::Kind)> = Vec::new();
    for folder in target_folders(home, cfg) {
        match folder_problem(&folder, &cfg.tripwire, &onedrive) {
            Some(reason) => rep.skipped.push(SkippedFolder { folder, reason }),
            None => wanted.extend(decoy::plan(&folder, state.seed, year)),
        }
    }
    fs::create_dir_all(backup_dir(home))?;
    let mut decoys: Vec<DecoyFile> = Vec::new();
    for (path, kind) in wanted {
        let known = state.decoys.iter().find(|d| d.path == path).cloned();
        if let Some(d) = &known {
            match check(d) {
                DecoyHealth::Intact => {
                    rep.kept += 1;
                    decoys.push(d.clone());
                    continue;
                }
                DecoyHealth::Visible => {
                    decoy::hide(&d.path);
                    rep.kept += 1;
                    decoys.push(d.clone());
                    continue;
                }
                _ => {}
            }
        } else if fs::symlink_metadata(&path).is_ok() {
            rep.skipped.push(SkippedFolder {
                folder: path.clone(),
                reason: "a file with the decoy's name already exists".into(),
            });
            continue;
        }
        let data = decoy::content(kind, state.seed ^ decoy::seed_from(&path.to_string_lossy().to_lowercase()))?;
        let sha = sha256_bytes(&data);
        write_atomic(&backup_of(home, &sha), &data)?;
        if let Err(e) = decoy::write(&path, &data) {
            rep.skipped.push(SkippedFolder { folder: path.clone(), reason: format!("could not write decoy: {e:#}") });
            continue;
        }
        rep.placed += 1;
        decoys.push(DecoyFile { path, sha256: sha, size: data.len() as u64, kind: kind.ext().into() });
    }
    let stale: Vec<DecoyFile> =
        state.decoys.iter().filter(|d| !decoys.iter().any(|n| n.path == d.path)).cloned().collect();
    state.decoys = decoys;
    state.skipped = rep.skipped.clone();
    state.placed_at = Some(crate::util::now());
    state.save(home)?;
    for d in &stale {
        if decoy::delete(&d.path).is_ok() {
            rep.removed += 1;
        }
    }
    prune_backups(home, &state);
    purge_from_vault(home, &state.decoys.iter().map(|d| d.path.clone()).collect::<Vec<_>>());
    Ok(rep)
}

pub fn remove(home: &Home) -> Result<usize> {
    let mut state = TripwireState::load(home);
    let decoys = std::mem::take(&mut state.decoys);
    state.skipped.clear();
    state.placed_at = None;
    state.save(home)?;
    let mut removed = 0;
    let mut errors = Vec::new();
    for d in &decoys {
        if fs::symlink_metadata(&d.path).is_err() {
            continue;
        }
        match decoy::delete(&d.path) {
            Ok(()) => removed += 1,
            Err(e) => errors.push(format!("{}: {e}", d.path.display())),
        }
    }
    purge_from_vault(home, &decoys.iter().map(|d| d.path.clone()).collect::<Vec<_>>());
    let _ = fs::remove_dir_all(backup_dir(home));
    if !errors.is_empty() {
        bail!("could not remove {} decoy file(s): {}", errors.len(), errors.join("; "));
    }
    Ok(removed)
}

fn prune_backups(home: &Home, state: &TripwireState) {
    let live: HashSet<String> = state.decoys.iter().map(|d| format!("{}.bin", d.sha256)).collect();
    let Ok(entries) = fs::read_dir(backup_dir(home)) else { return };
    for e in entries.flatten() {
        if !live.contains(&e.file_name().to_string_lossy().to_string()) {
            let _ = fs::remove_file(e.path());
        }
    }
}

fn purge_from_vault(home: &Home, decoys: &[PathBuf]) {
    let path = crate::protection::snapshots::vaultdir::manifest_path(home);
    if decoys.is_empty() || !path.exists() {
        return;
    }
    let Ok(mut m) = read_json::<Manifest>(&path) else { return };
    let before = m.files.len();
    m.files.retain(|p, _| !decoys.contains(p));
    if m.files.len() != before {
        if let Err(e) = write_json_atomic(&path, &m) {
            warn!("could not drop decoys from the vault manifest: {e:#}");
        }
    }
}

fn file_stamp(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn decoy_stamp(path: &Path) -> Option<DecoyStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(windows)]
    let attrs = std::os::windows::fs::MetadataExt::file_attributes(&meta);
    #[cfg(not(windows))]
    let attrs = 0;
    Some((meta.len(), meta.modified().ok(), meta.created().ok(), attrs))
}

fn settled(stamp: &DecoyStamp) -> bool {
    stamp.1.is_some_and(|m| SystemTime::now().duration_since(m).is_ok_and(|age| age >= STAMP_SETTLE))
}

fn sample(path: &Path) -> Option<Vec<u8>> {
    let mut f = fs::File::open(path).ok()?;
    let mut buf = vec![0u8; detect::SAMPLE_BYTES];
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return None,
        }
    }
    buf.truncate(n);
    Some(buf)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Exit {
    Stop,
    Reload,
}

#[derive(Debug, Clone)]
enum Trigger {
    Decoy(Vec<PathBuf>),
    Burst(usize),
    Soft(Soft),
}

#[derive(Debug, Default)]
struct Outcome {
    suspect: Option<Scored>,
    best_guess: Option<Scored>,
    killed: Vec<u32>,
    quarantine_id: Option<String>,
    quarantine_error: Option<String>,
}

#[derive(Debug)]
struct Response {
    due: Instant,
    reason: String,
    touched: Vec<PathBuf>,
    outcome: Outcome,
}

#[derive(Debug)]
struct Monitor {
    home: Home,
    cfg: TripwireConfig,
    exclude: Vec<String>,
    watch: Vec<PathBuf>,
    decoys: HashMap<PathBuf, DecoyFile>,
    state_stamp: Option<SystemTime>,
    reload_stamps: (Option<SystemTime>, Option<SystemTime>),
    burst: Burst,
    pending: HashMap<PathBuf, (Change, Instant)>,
    vanished: Recent,
    incident: Recent,
    renames: Vec<(PathBuf, PathBuf, Instant)>,
    last_from: Option<PathBuf>,
    decoy_dirty: bool,
    policy: Policy,
    skip_open: HashSet<String>,
    io_prev: Option<(Instant, IoBase)>,
    io_last: Option<(Instant, IoBase)>,
    last_response: Option<Instant>,
    last_attempt: Option<Instant>,
    restore_due: bool,
    last_activity: Option<Instant>,
    response: Option<Response>,
    candidates: Option<HashSet<u32>>,
    responses: u32,
    verified: HashMap<PathBuf, DecoyStamp>,
    last_full_check: Option<Instant>,
    signs: Signs,
    last_notice: Option<Instant>,
}

impl Monitor {
    fn new(home: &Home, cfg: &Config) -> Self {
        let mut t = cfg.tripwire.clone();
        t.ignore_dirs.iter_mut().for_each(|d| *d = d.to_lowercase());
        let watch: Vec<PathBuf> = target_folders(home, cfg).into_iter().filter(|p| p.is_dir()).collect();
        let mut own_dirs = vec![home.bin_dir()];
        if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
            own_dirs.push(dir);
        }
        let games: Vec<String> = cfg.performance.game_processes.iter().map(|g| g.to_lowercase()).collect();
        let policy = Policy::new(&own_dirs, &t.trusted_processes, &games);
        let mut mon = Self {
            home: home.clone(),
            burst: Burst::new(Duration::from_secs(t.burst_window_secs.max(1)), t.burst_files),
            signs: Signs::new(Duration::from_secs(t.burst_window_secs.max(1)), t.burst_files),
            exclude: cfg.exclude.iter().map(|e| e.to_lowercase()).collect(),
            cfg: t,
            watch,
            decoys: HashMap::new(),
            state_stamp: None,
            reload_stamps: (
                file_stamp(&home.config_path()),
                file_stamp(&crate::protection::snapshots::vaultdir::manifest_path(home)),
            ),
            pending: HashMap::new(),
            vanished: Recent::default(),
            incident: Recent::default(),
            renames: Vec::new(),
            last_from: None,
            decoy_dirty: false,
            policy,
            skip_open: games.into_iter().collect(),
            io_prev: None,
            io_last: None,
            last_response: None,
            last_attempt: None,
            restore_due: false,
            last_activity: None,
            response: None,
            candidates: None,
            responses: 0,
            verified: HashMap::new(),
            last_full_check: None,
            last_notice: None,
        };
        mon.reload_state(true);
        mon
    }

    fn settings_changed(&self) -> bool {
        let stamps = (
            file_stamp(&self.home.config_path()),
            file_stamp(&crate::protection::snapshots::vaultdir::manifest_path(&self.home)),
        );
        stamps != self.reload_stamps
    }

    fn reload_state(&mut self, force: bool) {
        let stamp = file_stamp(&state_path(&self.home));
        if !force && stamp == self.state_stamp {
            return;
        }
        self.state_stamp = stamp;
        self.decoys = TripwireState::load(&self.home).decoys.into_iter().map(|d| (d.path.clone(), d)).collect();
    }

    fn ignored(&self, path: &Path) -> bool {
        self.home.contains(path) || detect::ignored(path, &self.cfg.ignore_dirs, &self.exclude)
    }

    fn run(&mut self, stop: &dyn Fn() -> bool, reload: bool) -> Result<Exit> {
        let (tx, rx) = channel();
        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = tx.send(res);
        })?;
        for w in &self.watch {
            match watcher.watch(w, RecursiveMode::Recursive) {
                Ok(()) => debug!("tripwire watching {}", w.display()),
                Err(e) => warn!("tripwire cannot watch {}: {e}", w.display()),
            }
        }
        info!("ransomware tripwire armed: {} decoys, {} watched folders", self.decoys.len(), self.watch.len());
        let mut last_check = Instant::now();
        let mut last_sample: Option<Instant> = None;
        let mut last_reload = Instant::now();
        loop {
            if stop() {
                return Ok(Exit::Stop);
            }
            let busy = !self.pending.is_empty() || self.decoy_dirty || self.restore_due || self.response.is_some();
            match rx.recv_timeout(if busy { BUSY_TICK } else { IDLE_TICK }) {
                Ok(first) => {
                    let mut next = Some(first);
                    while let Some(res) = next {
                        match res {
                            Ok(ev) => self.on_event(ev),
                            Err(e) => {
                                debug!("tripwire watcher: {e}");
                                self.decoy_dirty = true;
                            }
                        }
                        next = rx.try_recv().ok();
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => bail!("tripwire file watcher stopped"),
            }
            let now = Instant::now();
            if self.decoy_dirty || last_check.elapsed() >= DECOY_CHECK {
                let force = self.decoy_dirty;
                self.decoy_dirty = false;
                last_check = now;
                let damaged = self.damaged_decoys(force);
                if !damaged.is_empty() {
                    self.respond(Trigger::Decoy(damaged));
                }
            }
            self.process_pending(now);
            let active = self.last_activity.is_some_and(|t| t.elapsed() < ACTIVE);
            if active && last_sample.is_none_or(|t| t.elapsed() >= IO_SAMPLE) {
                self.sample_io();
                last_sample = Some(Instant::now());
            }
            if self.response.as_ref().is_some_and(|r| r.due <= Instant::now()) {
                self.finish();
            }
            if self.restore_due && self.response.is_none() && self.cooled() {
                self.restore_due = false;
                self.last_response = Some(Instant::now());
                let (restored, cleaned, failed) = self.restore();
                let replaced = self.replace_decoys();
                info!("tripwire follow-up: {restored} restored, {cleaned} encrypted copies removed, {failed} failed, {replaced} decoys replaced");
            }
            if reload && last_reload.elapsed() >= RELOAD_CHECK {
                last_reload = Instant::now();
                if self.settings_changed() {
                    return Ok(Exit::Reload);
                }
            }
        }
    }

    fn on_event(&mut self, ev: notify::Event) {
        let now = Instant::now();
        if ev.need_rescan() {
            self.decoy_dirty = true;
        }
        for path in ev.paths {
            let is_decoy = self.decoys.contains_key(&path);
            if is_decoy || !self.ignored(&path) {
                self.last_activity = Some(now);
            }
            match ev.kind {
                EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
                    self.vanished.push(path.clone(), now);
                    self.last_from = Some(path.clone());
                }
                EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
                    if let Some(from) = self.last_from.take() {
                        self.renames.push((from.clone(), path.clone(), now));
                        if self.renames.len() > 4096 {
                            self.renames.remove(0);
                        }
                        if !is_decoy && !self.ignored(&path) {
                            self.pending.insert(path.clone(), (Change::Renamed { from }, now));
                        }
                    }
                }
                EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {}
                EventKind::Remove(_) => {
                    if !is_decoy && !self.ignored(&path) {
                        self.signs.gone(&path, now);
                    }
                    self.vanished.push(path.clone(), now);
                }
                EventKind::Create(_) if !is_decoy && !self.ignored(&path) => {
                    self.pending.entry(path.clone()).or_insert((Change::Created, now)).1 = now;
                }
                EventKind::Modify(_) if !is_decoy && !self.ignored(&path) => {
                    self.pending.entry(path.clone()).or_insert((Change::Modified, now)).1 = now;
                }
                _ => {}
            }
            if is_decoy {
                self.decoy_dirty = true;
            }
        }
    }

    fn damaged_decoys(&mut self, force: bool) -> Vec<PathBuf> {
        let mut damaged = Vec::new();
        let full = force || self.last_full_check.is_none_or(|t| t.elapsed() >= FULL_DECOY_CHECK);
        if full {
            self.last_full_check = Some(Instant::now());
        }
        for d in self.decoys.values() {
            let stamp = decoy_stamp(&d.path);
            if !full && stamp.is_some() && self.verified.get(&d.path) == stamp.as_ref() {
                continue;
            }
            match check(d) {
                DecoyHealth::Intact => match stamp {
                    Some(s) if settled(&s) => {
                        self.verified.insert(d.path.clone(), s);
                    }
                    _ => {
                        self.verified.remove(&d.path);
                    }
                },
                DecoyHealth::Visible => {
                    decoy::hide(&d.path);
                    self.verified.remove(&d.path);
                }
                _ => {
                    self.verified.remove(&d.path);
                    damaged.push(d.path.clone());
                }
            }
        }
        self.verified.retain(|p, _| self.decoys.contains_key(p));
        if damaged.is_empty() {
            return damaged;
        }
        self.reload_state(false);
        damaged.retain(|p| self.decoys.get(p).is_some_and(|d| check(d).damaged()));
        damaged
    }

    fn process_pending(&mut self, now: Instant) {
        if self.pending.is_empty() {
            self.vanished.prune(MEMORY, now);
            self.incident.prune(MEMORY, now);
            self.renames.retain(|r| now.duration_since(r.2) < MEMORY * 2);
            if let Some(trigger) = self.verdict(false, now) {
                self.respond(trigger);
            }
            return;
        }
        let ready: Vec<(PathBuf, Change)> = self
            .pending
            .iter()
            .filter(|(_, (_, t))| now.duration_since(*t) >= SETTLE)
            .map(|(p, (c, _))| (p.clone(), c.clone()))
            .collect();
        let mut fired = false;
        for (path, change) in ready {
            self.pending.remove(&path);
            fired |= self.absorb(path, &change, now);
        }
        if let Some(archive) = self.signs.unseen_archive() {
            let scene = self.scene(&archive);
            self.signs.set_scene(scene);
        }
        if let Some(trigger) = self.verdict(fired, now) {
            self.respond(trigger);
        }
    }

    fn absorb(&mut self, path: PathBuf, change: &Change, now: Instant) -> bool {
        if matches!(change, Change::Created) {
            self.signs.born(&path, now);
        }
        match self.inspect(&path, change) {
            Sign::Clean => false,
            Sign::Damage(kind) => {
                self.signs.last = Some(kind);
                self.incident.push(path.clone(), now);
                self.burst.record(path, now)
            }
            Sign::Relabel { from, to } => {
                self.signs.relabel(path, from, to, now);
                false
            }
            Sign::Archive => {
                self.signs.archive(path, now);
                false
            }
        }
    }

    fn verdict(&mut self, fired: bool, now: Instant) -> Option<Trigger> {
        if fired {
            let hit: Vec<&PathBuf> = self.burst.paths().rev().take(LASTING_CHECK).collect();
            let left = hit.iter().filter(|p| self.still_there(p)).count();
            if left * 2 >= hit.len() {
                return Some(Trigger::Burst(self.burst.count()));
            }
            let files = self.burst.paths().cloned().collect();
            return Some(Trigger::Soft(Soft::Gone { files }));
        }
        self.signs.soft(now).map(Trigger::Soft)
    }

    fn still_there(&self, path: &Path) -> bool {
        let mut at = path;
        for _ in 0..4 {
            if fs::symlink_metadata(at).is_ok() {
                return true;
            }
            match self.renames.iter().rev().find(|(from, _, _)| from == at) {
                Some((_, to, _)) => at = to,
                None => return false,
            }
        }
        false
    }

    fn scene(&self, archive: &Path) -> Scene {
        let procs = attrib::snapshot(true, &self.skip_open);
        let now_filetime = attrib::now_filetime();
        let base = self.baseline().unwrap_or_else(|| signs::quiet_base(&procs, now_filetime));
        Scene { procs, base, holders: attrib::rm_holders(&[archive.to_path_buf()]), now_filetime }
    }

    fn notice(&mut self, soft: Soft) {
        let waiting = self.last_notice.is_some_and(|t| t.elapsed() < NOTICE_GAP);
        if waiting || self.response.is_some() || !self.cooled() {
            return;
        }
        let mut parts = vec![format!("{}.", soft.describe(self.cfg.burst_window_secs))];
        if let Soft::Packed { scene, files, .. } = &soft {
            let found = signs::packer(scene, &self.policy, self.cfg.min_confidence, files.len(), &attrib::is_signed);
            let Some(s) = found else {
                debug!("files were archived and deleted, but not by a program that looks doubtful");
                return;
            };
            let path = s.proc.path.as_deref().map(|p| p.display().to_string()).unwrap_or_default();
            parts.push(format!(
                "The archive was most likely made by {} at {path}, an unsigned program. Some ransomware locks files this way.",
                s.proc.name
            ));
        }
        self.last_notice = Some(Instant::now());
        parts.push("Dwarpal did not stop anything, because people do this too.".into());
        parts.push("If it was not you, disconnect from the internet and run a full scan.".into());
        let names: Vec<String> = soft.files().iter().take(5).map(|p| p.display().to_string()).collect();
        let more = soft.files().len().saturating_sub(5);
        let tail = if more > 0 { format!(" (+{more} more)") } else { String::new() };
        parts.push(format!("Files: {}{tail}.", names.join(", ")));
        let detail = parts.join(" ");
        warn!("{detail}");
        alerts::record_kind(&self.home, "ransomware", "warning", "Many files changed at once", &detail, None);
    }

    fn inspect(&self, path: &Path, change: &Change) -> Sign {
        let Ok(meta) = fs::metadata(path) else { return Sign::Clean };
        if !meta.is_file() || meta.len() < detect::MIN_SAMPLE as u64 || decoy::is_cloud_placeholder(path) {
            return Sign::Clean;
        }
        let old = meta.created().ok().and_then(|c| c.elapsed().ok()).is_some_and(|age| age > OLD_FILE);
        let replaced = match change {
            Change::Modified => None,
            _ => self.vanished.find(|v| detect::replaces(path, v)),
        };
        let ev = Evidence {
            existed_before: !matches!(change, Change::Created) && old,
            replaces_vanished: replaced.is_some(),
        };
        let Some(head) = sample(path) else { return Sign::Clean };
        let threshold = self.cfg.entropy_threshold;
        let look = Look { path, head: &head, len: meta.len(), change, ev, replaced, threshold };
        signs::judge(&look, &|| signs::read_body(path, meta.len()))
    }

    fn sample_io(&mut self) {
        let procs = attrib::snapshot(false, &self.skip_open);
        let base = attrib::baseline_of(&procs);
        self.io_prev = self.io_last.take();
        self.io_last = Some((Instant::now(), base));
    }

    fn baseline(&self) -> Option<IoBase> {
        [&self.io_last, &self.io_prev]
            .into_iter()
            .flatten()
            .find(|(t, _)| t.elapsed() >= Duration::from_secs(1) && t.elapsed() <= BASELINE_MAX_AGE)
            .map(|(_, b)| b.clone())
    }

    fn live_snapshot(&self) -> (Vec<Proc>, IoBase) {
        let first = attrib::snapshot(true, &self.skip_open);
        if let Some(base) = self.baseline() {
            return (first, base);
        }
        std::thread::sleep(LIVE_WINDOW);
        (attrib::snapshot(true, &self.skip_open), attrib::baseline_of(&first))
    }

    fn cooled(&self) -> bool {
        self.last_response.is_none_or(|t| t.elapsed() >= Duration::from_secs(self.cfg.cooldown_secs))
    }

    fn allowed(&self, pid: u32) -> bool {
        self.candidates.as_ref().is_none_or(|c| c.contains(&pid))
    }

    fn attribute(&self, touched: &[PathBuf], procs: &[Proc], base: &IoBase) -> (Option<Scored>, Option<Scored>) {
        let procs: Vec<Proc> = procs.iter().filter(|p| self.allowed(p.pid)).cloned().collect();
        let holders = attrib::rm_holders(touched);
        let facts = attrib::Facts { now_filetime: attrib::now_filetime(), files_touched: touched.len() };
        let ranked = attrib::rank(&procs, base, &holders, &self.policy, facts, &attrib::is_signed);
        for s in ranked.iter().take(3) {
            debug!(
                "tripwire candidate {} (pid {}) score {}: {}",
                s.proc.name,
                s.proc.pid,
                s.score,
                s.reasons.join(", ")
            );
        }
        let chosen = attrib::choose(&ranked, self.cfg.min_confidence).cloned();
        (chosen, ranked.first().cloned())
    }

    fn stop_suspect(&self, s: &Scored, procs: &[Proc]) -> Vec<u32> {
        let mut killed = Vec::new();
        if self.allowed(s.proc.pid) && terminate(s.proc.pid) {
            killed.push(s.proc.pid);
        }
        for child in attrib::children_of(procs, &s.proc) {
            if self.allowed(child.pid) && self.policy.eligible(child) && terminate(child.pid) {
                killed.push(child.pid);
            }
        }
        killed
    }

    fn quarantine(&self, s: &Scored) -> (Option<String>, Option<String>) {
        let Some(path) = s.proc.path.as_deref() else { return (None, None) };
        if !self.cfg.quarantine || !self.policy.may_quarantine(&s.proc) || !path.is_file() {
            return (None, None);
        }
        let q = Quarantine::new(&self.home);
        let mut last = String::new();
        for _ in 0..10 {
            match q.isolate(path, THREAT) {
                Ok(e) => return (Some(e.id), None),
                Err(e) => last = format!("{e:#}"),
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        (None, Some(last))
    }

    fn touched(&self, trigger: &Trigger) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = match trigger {
            Trigger::Decoy(paths) => paths.clone(),
            Trigger::Burst(_) => Vec::new(),
            Trigger::Soft(soft) => return soft.files().to_vec(),
        };
        for p in self.incident.paths() {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        for (from, to, _) in self.renames.iter().rev().take(64) {
            if self.decoys.contains_key(from) && !out.contains(to) {
                out.push(to.clone());
            }
        }
        out
    }

    fn respond(&mut self, trigger: Trigger) {
        let trigger = match trigger {
            Trigger::Soft(soft) => return self.notice(soft),
            other => other,
        };
        let _boost = crate::platform::perf::Boost::urgent();
        if self.last_attempt.is_some_and(|t| t.elapsed() < RETRY_ATTRIBUTION) && !self.cooled() {
            self.restore_due = true;
            return;
        }
        self.last_attempt = Some(Instant::now());
        let touched = self.touched(&trigger);
        let reason = match &trigger {
            Trigger::Decoy(p) => format!("{} decoy file(s) were changed", p.len()),
            Trigger::Soft(soft) => soft.describe(self.cfg.burst_window_secs),
            Trigger::Burst(n) if self.signs.last == Some(Damage::Wiped) => {
                format!("{n} files were overwritten with empty data within {} seconds", self.cfg.burst_window_secs)
            }
            Trigger::Burst(n) => {
                format!("{n} files were encrypted or renamed within {} seconds", self.cfg.burst_window_secs)
            }
        };
        warn!("RANSOMWARE TRIPWIRE: {reason}");
        let (procs, base) = self.live_snapshot();
        let (suspect, best_guess) = self.attribute(&touched, &procs, &base);
        let mut out = Outcome { best_guess, ..Outcome::default() };
        if let Some(s) = &suspect {
            if self.cfg.kill {
                out.killed = self.stop_suspect(s, &procs);
                if !out.killed.is_empty() {
                    warn!(
                        "stopped {} (pid {}) and {} child process(es)",
                        s.proc.name,
                        s.proc.pid,
                        out.killed.len() - 1
                    );
                    std::thread::sleep(Duration::from_millis(300));
                }
                let (id, err) = self.quarantine(s);
                out.quarantine_id = id;
                out.quarantine_error = err;
            }
        }
        out.suspect = suspect;

        if !self.cooled() || self.response.is_some() {
            self.restore_due = true;
            if !out.killed.is_empty() {
                self.report(&reason, &touched, &out, None);
            }
            return;
        }
        self.last_response = Some(Instant::now());
        self.response = Some(Response { due: Instant::now() + FINISH_DELAY, reason, touched, outcome: out });
    }

    fn finish(&mut self) {
        let Some(r) = self.response.take() else { return };
        let healed = if self.cfg.restore { Some(self.restore()) } else { None };
        let replaced = self.replace_decoys();
        debug!("tripwire replaced {replaced} decoy(s)");
        self.report(&r.reason, &r.touched, &r.outcome, healed);
        if self.cfg.restore {
            self.offer_snapshot(&r.touched);
        }
        self.burst.clear();
        self.incident.clear();
        self.restore_due = false;
        self.last_response = Some(Instant::now());
        self.responses += 1;
    }

    fn offer_snapshot(&self, touched: &[PathBuf]) {
        let candidates: Vec<PathBuf> = touched
            .iter()
            .chain(self.renames.iter().map(|(from, _, _)| from))
            .filter(|p| !self.decoys.contains_key(*p))
            .cloned()
            .collect();
        let before = SystemTime::now().checked_sub(MEMORY * 2 + FINISH_DELAY).unwrap_or(SystemTime::UNIX_EPOCH);
        let home = self.home.clone();
        std::thread::spawn(move || crate::protection::snapshots::offer_after_incident(&home, &candidates, before));
    }

    fn is_junk(&self, path: &Path) -> bool {
        let Ok(meta) = fs::metadata(path) else { return false };
        if self.decoys.values().any(|d| d.size == meta.len())
            && sha256_file(path).is_ok_and(|h| self.decoys.values().any(|d| d.sha256 == h))
        {
            return true;
        }
        let Some(data) = sample(path) else { return false };
        if data.len() < detect::MIN_SAMPLE || detect::entropy(&data) < self.cfg.entropy_threshold {
            return false;
        }
        match detect::expected_magic(&detect::ext_of(path)) {
            Some(check) => !check(&data),
            None => !detect::has_known_magic(&data),
        }
    }

    fn leftovers(&self, m: &Manifest, restored: &[PathBuf]) -> Vec<PathBuf> {
        let originals: Vec<&PathBuf> = restored.iter().chain(self.decoys.keys()).collect();
        let keep = |p: &Path| m.files.contains_key(p) || self.decoys.contains_key(p);
        let mut out: Vec<PathBuf> = Vec::new();
        for (from, to, _) in &self.renames {
            if to != from && originals.contains(&from) && !keep(to) {
                out.push(to.clone());
            }
        }
        let mut dirs: Vec<&Path> = originals.iter().filter_map(|o| o.parent()).collect();
        dirs.sort();
        dirs.dedup();
        for dir in dirs {
            let Ok(entries) = fs::read_dir(dir) else { continue };
            for e in entries.flatten() {
                let p = e.path();
                let recent = e
                    .metadata()
                    .ok()
                    .filter(|md| md.is_file())
                    .and_then(|md| md.modified().ok())
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age < LEFTOVER_AGE);
                if recent && !keep(&p) && originals.iter().any(|o| detect::replaces(&p, o)) {
                    out.push(p);
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn restore(&mut self) -> (usize, usize, usize) {
        let cfg = self.home.load_config().unwrap_or_default();
        let vault = Vault::new(&self.home, &cfg);
        let Ok(m) = vault.load() else { return (0, 0, 0) };
        let rep = vault.heal_all_full(&m);
        for (p, why) in &rep.restored {
            warn!("tripwire restored {} (was {why})", p.display());
        }
        for (p, e) in &rep.failed {
            error!("tripwire could not restore {}: {e}", p.display());
        }
        let restored: Vec<PathBuf> = rep.restored.iter().map(|(p, _)| p.clone()).collect();
        let mut cleaned = 0;
        for p in self.leftovers(&m, &restored) {
            if self.is_junk(&p)
                && crate::platform::safepath::remove_file(&p, crate::platform::safepath::Area::UserData).is_ok()
            {
                info!("tripwire removed encrypted copy {}", p.display());
                cleaned += 1;
            }
        }
        (rep.restored.len(), cleaned, rep.failed.len())
    }

    fn replace_decoys(&mut self) -> usize {
        self.reload_state(false);
        let mut n = 0;
        for d in self.decoys.values() {
            if !check(d).damaged() {
                continue;
            }
            let data = match fs::read(backup_of(&self.home, &d.sha256)) {
                Ok(data) if sha256_bytes(&data) == d.sha256 => data,
                _ => {
                    warn!("tripwire backup of decoy {} is missing", d.path.display());
                    continue;
                }
            };
            if fs::symlink_metadata(&d.path).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            match decoy::write(&d.path, &data) {
                Ok(()) => n += 1,
                Err(e) => warn!("could not put decoy {} back: {e:#}", d.path.display()),
            }
        }
        n
    }

    fn report(&self, reason: &str, touched: &[PathBuf], out: &Outcome, healed: Option<(usize, usize, usize)>) {
        let mut parts: Vec<String> = Vec::new();
        let subject;
        match (&out.suspect, out.killed.is_empty()) {
            (Some(s), false) => {
                let path = s.proc.path.as_deref().map(|p| p.display().to_string()).unwrap_or_default();
                subject = format!("{} stopped", s.proc.name);
                parts.push(format!(
                    "Ransomware activity: {reason}. Stopped {} (pid {}) at {path}",
                    s.proc.name, s.proc.pid
                ));
                if out.killed.len() > 1 {
                    parts.push(format!("and {} child process(es)", out.killed.len() - 1));
                }
                parts.push(format!("because it {}.", s.reasons.join(", ")));
            }
            (Some(s), true) => {
                let path = s.proc.path.as_deref().map(|p| p.display().to_string()).unwrap_or_default();
                subject = format!("{} suspected", s.proc.name);
                let why = if self.cfg.kill { "but could not stop it" } else { "but stopping programs is turned off" };
                parts.push(format!(
                    "Ransomware activity: {reason}. Identified {} (pid {}) at {path} {why}.",
                    s.proc.name, s.proc.pid
                ));
            }
            (None, _) => {
                subject = "Ransomware activity".to_string();
                parts.push(format!(
                    "Ransomware activity: {reason}. Dwarpal could not identify the program with enough confidence, so nothing was stopped."
                ));
                if let Some(g) = &out.best_guess {
                    let path = g.proc.path.as_deref().map(|p| p.display().to_string()).unwrap_or_default();
                    parts.push(format!(
                        "Most likely: {} (pid {}) at {path}, confidence {}.",
                        g.proc.name, g.proc.pid, g.score
                    ));
                }
            }
        }
        if let Some(id) = &out.quarantine_id {
            parts.push(format!("Its program file was quarantined ({id})."));
        } else if let Some(e) = &out.quarantine_error {
            parts.push(format!("Its program file could not be quarantined: {e}."));
        }
        if !touched.is_empty() {
            let names: Vec<String> = touched.iter().take(5).map(|p| p.display().to_string()).collect();
            let more = touched.len().saturating_sub(5);
            let tail = if more > 0 { format!(" (+{more} more)") } else { String::new() };
            parts.push(format!("Files touched: {}{tail}.", names.join(", ")));
        }
        match healed {
            Some((r, c, f)) => {
                let mut s = format!("Restored {r} protected file(s) from the vault");
                if c > 0 {
                    s.push_str(&format!(", removed {c} encrypted copie(s)"));
                }
                if f > 0 {
                    s.push_str(&format!(", {f} could not be restored"));
                }
                s.push_str(" and put the decoys back.");
                parts.push(s);
            }
            None if !self.cfg.restore => parts.push("Automatic restore is turned off.".into()),
            None => parts.push("Files will be restored when the attack stops.".into()),
        }
        if out.killed.is_empty() {
            parts.push("Run a full scan and check recently installed programs.".into());
        }
        let detail = parts.join(" ");
        error!("{detail}");
        alerts::record_kind(&self.home, "ransomware", "critical", &subject, &detail, out.quarantine_id.as_deref());
        let mut state = TripwireState::load(&self.home);
        state.triggers += 1;
        state.last_trigger = Some(crate::util::now());
        state.last_detail = Some(detail);
        if let Err(e) = state.save(&self.home) {
            warn!("could not save tripwire state: {e:#}");
        }
    }
}

fn nap(home: &Home, total: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < total {
        if home.stop_flag().exists() {
            return false;
        }
        std::thread::sleep(Duration::from_secs(1).min(total));
    }
    !home.stop_flag().exists()
}

pub fn guard(home: Home) {
    loop {
        if home.stop_flag().exists() {
            return;
        }
        let cfg = match home.load_config() {
            Ok(c) => c,
            Err(e) => {
                warn!("tripwire: cannot read config: {e:#}");
                if !nap(&home, Duration::from_secs(30)) {
                    return;
                }
                continue;
            }
        };
        if !cfg.tripwire.enabled {
            if !TripwireState::load(&home).decoys.is_empty() {
                match remove(&home) {
                    Ok(n) => info!("tripwire off: removed {n} decoy file(s)"),
                    Err(e) => warn!("tripwire off, but {e:#}"),
                }
            }
            if !nap(&home, Duration::from_secs(60)) {
                return;
            }
            continue;
        }
        match place(&home, &cfg) {
            Ok(r) => {
                if r.placed + r.removed > 0 {
                    info!("tripwire decoys: {} placed, {} kept, {} removed", r.placed, r.kept, r.removed);
                } else {
                    debug!("tripwire decoys: {} kept", r.kept);
                }
                for s in &r.skipped {
                    debug!("tripwire skipped {}: {}", s.folder.display(), s.reason);
                }
            }
            Err(e) => warn!("could not place tripwire decoys: {e:#}"),
        }
        let mut mon = Monitor::new(&home, &cfg);
        if mon.watch.is_empty() && mon.decoys.is_empty() {
            let since = Instant::now();
            loop {
                if !nap(&home, Duration::from_secs(60)) {
                    return;
                }
                if mon.settings_changed() || since.elapsed() >= IDLE_REARM {
                    break;
                }
            }
            continue;
        }
        let h = home.clone();
        match mon.run(&move || h.stop_flag().exists(), true) {
            Ok(Exit::Stop) => return,
            Ok(Exit::Reload) => debug!("tripwire reloading settings"),
            Err(e) => {
                warn!("tripwire stopped: {e:#}");
                if !nap(&home, Duration::from_secs(30)) {
                    return;
                }
            }
        }
    }
}

pub fn describe(cfg: &TripwireConfig) -> String {
    format!(
        "burst: {} files in {}s above {:.1} bits/byte; kill {}; quarantine {}; restore {}; confidence {}",
        cfg.burst_files,
        cfg.burst_window_secs,
        cfg.entropy_threshold,
        if cfg.kill { "on" } else { "off" },
        if cfg.quarantine { "on" } else { "off" },
        if cfg.restore { "on" } else { "off" },
        cfg.min_confidence
    )
}

#[cfg(test)]
mod tests;
