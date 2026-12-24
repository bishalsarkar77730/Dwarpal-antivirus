pub mod plan;
pub mod restore;
mod sys;
pub mod vaultdir;

#[cfg(test)]
mod tests;

use crate::alerts;
use crate::config::{needs_admin_error, Config, Home};
use crate::platform::perf::{self, GameDetector};
use crate::platform::{is_elevated, service};
use crate::util::read_json;
use anyhow::{bail, Context, Result};
use log::{debug, info, warn};
use plan::{Decision, Inputs, Reason};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use restore::CopyReport;
pub use vaultdir::{MoveReport, VaultInfo};

pub const STATE_FILE: &str = "snapshots-state.json";
pub const OFFER_FILE: &str = "snapshots-offer.json";
pub const REQUEST_FILE: &str = "snapshots-request.json";
const FIRST_DELAY: Duration = Duration::from_secs(10 * 60);
const FIRST_LISTING: Duration = Duration::from_secs(2 * 60);
const TICK: Duration = Duration::from_secs(60);
const REFRESH_EVERY: u64 = 6 * 3600;
const OFFER_LIMIT: usize = 2000;

static REQUEST: Mutex<Option<(u64, String)>> = Mutex::new(None);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnapshotConfig {
    pub enabled: bool,
    pub interval_hours: u64,
    pub keep: usize,
    pub max_storage_percent: u8,
    pub manage_storage: bool,
    pub before_risky: bool,
    pub risky_gap_hours: u64,
    pub min_battery_percent: u8,
    pub restore_point_fallback: bool,
    pub extra_drives: Vec<PathBuf>,
    pub vault_dir: Option<PathBuf>,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_hours: 24,
            keep: 7,
            max_storage_percent: 10,
            manage_storage: false,
            before_risky: true,
            risky_gap_hours: 6,
            min_battery_percent: 30,
            restore_point_fallback: true,
            extra_drives: Vec::new(),
            vault_dir: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub id: String,
    pub volume: String,
    pub drive: Option<String>,
    pub device: String,
    pub created_unix: u64,
    pub client_accessible: bool,
    pub ours: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Storage {
    pub volume: String,
    pub diff_volume: String,
    pub used: u64,
    pub allocated: u64,
    pub max: u64,
    pub capacity: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VolumeInfo {
    pub id: String,
    pub letter: Option<String>,
    pub capacity: u64,
    pub free: u64,
    pub protection: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Inventory {
    pub volumes: Vec<VolumeInfo>,
    pub snapshots: Vec<Snapshot>,
    pub storage: Vec<Storage>,
    pub policy_off: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OwnedSnapshot {
    pub id: String,
    pub volume: String,
    pub drive: Option<String>,
    pub created_unix: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnapshotState {
    pub ours: Vec<OwnedSnapshot>,
    pub last_attempt_unix: u64,
    pub last_success_unix: u64,
    pub last_error: Option<String>,
    pub waiting: Option<String>,
    pub risky_unix: u64,
    pub listed_unix: u64,
    pub method: Option<String>,
    pub restore_point_note: Option<String>,
    pub inventory: Inventory,
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path(STATE_FILE)
}

impl SnapshotState {
    pub fn load(home: &Home) -> Self {
        read_json(&state_path(home)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        home.write_secure_json(&state_path(home), self)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OfferFile {
    pub path: PathBuf,
    pub size: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Offer {
    pub snapshot: Snapshot,
    pub incident_unix: u64,
    pub made_unix: u64,
    pub files: Vec<OfferFile>,
}

pub fn offer_path(home: &Home) -> PathBuf {
    home.secure_path(OFFER_FILE)
}

pub fn load_offer(home: &Home) -> Option<Offer> {
    read_json(&offer_path(home)).ok().filter(|o: &Offer| !o.files.is_empty())
}

pub fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn now_unix() -> u64 {
    unix(SystemTime::now())
}

pub fn local_time(secs: u64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn require_admin(what: &str) -> Result<()> {
    sys::ensure_windows()?;
    if !is_elevated() {
        return Err(needs_admin_error(format!("{what} needs administrator rights")));
    }
    Ok(())
}

fn mark_ours(inv: &mut Inventory, state: &SnapshotState) {
    for s in &mut inv.snapshots {
        s.ours = state.ours.iter().any(|o| plan::id_key(&o.id) == plan::id_key(&s.id));
    }
    inv.snapshots.sort_by_key(|s| std::cmp::Reverse(s.created_unix));
}

pub fn inventory(home: &Home) -> Result<Inventory> {
    require_admin("Reading restore points")?;
    let mut inv = sys::query()?;
    if let Some(e) = inv.error.clone() {
        if inv.snapshots.is_empty() && inv.volumes.is_empty() {
            bail!("Windows could not list shadow copies: {e}");
        }
    }
    mark_ours(&mut inv, &SnapshotState::load(home));
    Ok(inv)
}

pub fn refresh(home: &Home) -> Result<SnapshotState> {
    let inv = inventory(home)?;
    let mut state = SnapshotState::load(home);
    state.inventory = inv;
    state.listed_unix = now_unix();
    state.save(home)?;
    Ok(state)
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub live: bool,
    pub elevated: bool,
    pub config: SnapshotConfig,
    pub state: SnapshotState,
    pub last_snapshot: Option<Snapshot>,
    pub protection_off: Vec<String>,
    pub next_due_unix: Option<u64>,
    pub offer: Option<Offer>,
    pub vault: VaultInfo,
}

pub fn status(home: &Home, live: bool) -> Status {
    let cfg = home.load_config().unwrap_or_default();
    let mut state = SnapshotState::load(home);
    let mut fresh = false;
    if live && cfg!(windows) && is_elevated() {
        if let Ok(s) = refresh(home) {
            state = s;
            fresh = true;
        }
    }
    let system = sys::system_letter().to_string();
    let targets = target_drives(home, &cfg);
    let protection_off = state
        .inventory
        .volumes
        .iter()
        .filter(|v| !v.protection)
        .filter_map(|v| v.letter.clone())
        .filter(|l| l.starts_with(&system) || targets.iter().any(|t| l.starts_with(*t)))
        .collect();
    let next_due_unix = cfg.snapshots.enabled.then(|| {
        let every = cfg.snapshots.interval_hours.max(1) * 3600;
        state.last_success_unix.saturating_add(every).max(now_unix())
    });
    Status {
        enabled: cfg.snapshots.enabled,
        live: fresh,
        elevated: is_elevated(),
        last_snapshot: state.inventory.snapshots.iter().max_by_key(|s| s.created_unix).cloned(),
        protection_off,
        next_due_unix,
        offer: load_offer(home),
        vault: vaultdir::info(home, &cfg),
        config: cfg.snapshots,
        state,
    }
}

pub fn list(home: &Home) -> (Vec<Snapshot>, bool) {
    match inventory(home) {
        Ok(inv) => (inv.snapshots, true),
        Err(_) => (SnapshotState::load(home).inventory.snapshots, false),
    }
}

pub fn target_drives(home: &Home, cfg: &Config) -> Vec<char> {
    let mut roots: Vec<PathBuf> =
        vaultdir::load_manifest(&vaultdir::root(home, cfg)).map(|m| m.roots).unwrap_or_default();
    roots.extend(crate::protection::tripwire::target_folders(home, cfg));
    plan::target_drives(sys::system_letter(), &roots, &cfg.snapshots.extra_drives)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CreateReport {
    pub created: Vec<OwnedSnapshot>,
    pub failed: Vec<(String, String)>,
    pub restore_point: Option<String>,
    pub storage: Vec<(String, String)>,
    pub pruned: Vec<String>,
}

fn create_on(volume: &VolumeInfo) -> Result<String> {
    let target = match &volume.letter {
        Some(l) if l.len() == 2 && l.ends_with(':') && l.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) => {
            format!("{l}\\")
        }
        _ if sys::valid_volume(&volume.id) => volume.id.clone(),
        _ => bail!("{} is not a volume Dwarpal recognises", volume.id),
    };
    let answer = sys::run_answer(&sys::create_script(&target), sys::CREATE_TIMEOUT)?;
    match (answer.rc, answer.id) {
        (Some(0), Some(id)) if plan::valid_id(&id) => Ok(id),
        (Some(-1), _) => bail!("{}", answer.error.unwrap_or_else(|| "Windows refused".into())),
        (Some(rc), _) => bail!("{} (code {rc})", sys::create_rc_text(rc)),
        _ => bail!("Windows did not say whether the shadow copy was made"),
    }
}

fn adjust_storage(inv: &Inventory, volume: &VolumeInfo, percent: u8) -> Option<(String, String)> {
    let st = inv.storage.iter().find(|s| s.volume.eq_ignore_ascii_case(&volume.id))?;
    let target = plan::storage_target(volume.capacity, st.max, st.used, percent)?;
    if !sys::valid_volume(&volume.id) {
        return None;
    }
    let drive = volume.letter.clone().unwrap_or_else(|| volume.id.clone());
    let text = match sys::run_answer(&sys::storage_script(&volume.id, target), sys::QUERY_TIMEOUT) {
        Ok(a) if a.ok == Some(true) => format!("shadow storage limit set to {} MB", target / (1024 * 1024)),
        Ok(a) => format!("could not change the shadow storage limit: {}", a.error.unwrap_or_default()),
        Err(e) => format!("could not change the shadow storage limit: {e:#}"),
    };
    Some((drive, text))
}

pub fn create(home: &Home, reason: Reason) -> Result<CreateReport> {
    require_admin("Creating a restore point")?;
    let cfg = home.load_config()?;
    let mut state = SnapshotState::load(home);
    let mut inv = sys::query()?;
    if inv.volumes.is_empty() {
        bail!("Windows did not list any drives: {}", inv.error.clone().unwrap_or_default());
    }
    let drives = target_drives(home, &cfg);
    let mut report = CreateReport::default();
    state.last_attempt_unix = now_unix();
    for letter in &drives {
        let want = format!("{letter}:");
        let Some(volume) = inv.volumes.iter().find(|v| v.letter.as_deref() == Some(want.as_str())).cloned() else {
            continue;
        };
        if cfg.snapshots.manage_storage {
            if let Some(note) = adjust_storage(&inv, &volume, cfg.snapshots.max_storage_percent) {
                report.storage.push(note);
            }
        }
        match create_on(&volume) {
            Ok(id) => {
                info!("created a shadow copy of {want} ({id}, {reason})");
                report.created.push(OwnedSnapshot {
                    id,
                    volume: volume.id.clone(),
                    drive: Some(want.clone()),
                    created_unix: now_unix(),
                    reason: reason.to_string(),
                });
            }
            Err(e) => {
                warn!("could not create a shadow copy of {want}: {e:#}");
                report.failed.push((want.clone(), format!("{e:#}")));
            }
        }
    }
    let system = format!("{}:", sys::system_letter());
    let system_failed = report.failed.iter().any(|(d, _)| *d == system);
    let system_protected = inv.volumes.iter().any(|v| v.letter.as_deref() == Some(system.as_str()) && v.protection);
    if system_failed && cfg.snapshots.restore_point_fallback && system_protected {
        report.restore_point = Some(match sys::run_answer(sys::RESTORE_POINT, sys::CREATE_TIMEOUT) {
            Ok(a) if a.ok == Some(true) => "a System Restore point was created instead".to_string(),
            Ok(a) => format!("System Restore did not make a point: {}", a.error.unwrap_or_default()),
            Err(e) => format!("System Restore did not answer: {e:#}"),
        });
        state.restore_point_note = report.restore_point.clone();
    }
    state.ours.extend(report.created.iter().cloned());
    if !report.created.is_empty() || report.restore_point.as_deref().is_some_and(|r| r.starts_with("a System")) {
        state.last_success_unix = now_unix();
        state.last_error = None;
        state.method = Some(if report.created.is_empty() { "restore-point".into() } else { "shadow-copy".into() });
        if matches!(reason, Reason::Risky(_)) {
            state.risky_unix = now_unix();
        }
    }
    if !report.failed.is_empty() {
        let joined: Vec<String> = report.failed.iter().map(|(d, e)| format!("{d} {e}")).collect();
        state.last_error = Some(joined.join("; "));
    }
    if report.created.is_empty() && report.failed.is_empty() && report.restore_point.is_none() {
        state.last_error = Some("no drive to protect was found".into());
    }
    state.waiting = None;
    if let Ok(fresh) = sys::query() {
        inv = fresh;
    }
    mark_ours(&mut inv, &state);
    state.inventory = inv;
    state.listed_unix = now_unix();
    state.save(home)?;
    report.pruned = prune(home).map(|p| p.delete).unwrap_or_default();
    Ok(report)
}

pub fn last_incident(home: &Home) -> Option<u64> {
    let text = crate::protection::tripwire::TripwireState::load(home).last_trigger?;
    let naive = chrono::NaiveDateTime::parse_from_str(&text, "%Y-%m-%d %H:%M:%S").ok()?;
    naive.and_local_timezone(chrono::Local).earliest().map(|t| t.timestamp().max(0) as u64)
}

pub fn prune(home: &Home) -> Result<plan::Prune> {
    require_admin("Removing old restore points")?;
    let cfg = home.load_config()?;
    let mut state = SnapshotState::load(home);
    let mut inv = sys::query()?;
    let hold = last_incident(home).is_some_and(|t| now_unix().saturating_sub(t) < plan::INCIDENT_HOLD_SECS)
        || crate::firewall::panic::is_active(home);
    let mut p = plan::prune_plan(
        &state.ours,
        &inv.snapshots,
        &inv.storage,
        cfg.snapshots.keep,
        cfg.snapshots.max_storage_percent,
        hold,
    );
    let mut deleted = Vec::new();
    for id in &p.delete {
        if !plan::valid_id(id) || !state.ours.iter().any(|o| plan::id_key(&o.id) == plan::id_key(id)) {
            continue;
        }
        match sys::run_answer(&sys::delete_script(&plan::id_key(id)), sys::QUERY_TIMEOUT) {
            Ok(a) if a.removed.unwrap_or(-1) >= 0 => {
                info!("removed old shadow copy {id}");
                deleted.push(id.clone());
            }
            Ok(a) => warn!("could not remove shadow copy {id}: {}", a.error.unwrap_or_default()),
            Err(e) => warn!("could not remove shadow copy {id}: {e:#}"),
        }
    }
    let gone: Vec<String> = deleted.iter().chain(&p.forget).map(|i| plan::id_key(i)).collect();
    state.ours.retain(|o| !gone.contains(&plan::id_key(&o.id)));
    if !deleted.is_empty() {
        if let Ok(fresh) = sys::query() {
            inv = fresh;
        }
    }
    mark_ours(&mut inv, &state);
    state.inventory = inv;
    state.listed_unix = now_unix();
    state.save(home)?;
    p.delete = deleted;
    Ok(p)
}

pub fn enable_protection(home: &Home, letter: Option<char>) -> Result<SnapshotState> {
    require_admin("Turning on System Protection")?;
    let letter = letter.unwrap_or_else(sys::system_letter).to_ascii_uppercase();
    if !letter.is_ascii_alphabetic() {
        bail!("{letter} is not a drive letter");
    }
    let answer = sys::run_answer(&sys::enable_script(letter), sys::QUERY_TIMEOUT)?;
    if answer.ok != Some(true) {
        bail!("Windows did not turn on System Protection for {letter}: {}", answer.error.unwrap_or_default());
    }
    refresh(home)
}

pub fn request_before_risky(home: &Home, why: &str) {
    let req = (now_unix(), why.to_string());
    *REQUEST.lock().unwrap_or_else(|e| e.into_inner()) = Some(req.clone());
    if home.can_write_secure() {
        let _ = home.write_secure_json(&home.secure_path(REQUEST_FILE), &req);
    }
}

fn take_request(home: &Home) -> Option<(u64, String)> {
    let mem = REQUEST.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let path = home.secure_path(REQUEST_FILE);
    let file: Option<(u64, String)> = read_json(&path).ok();
    [mem, file].into_iter().flatten().max_by_key(|r| r.0)
}

fn clear_request(home: &Home) {
    *REQUEST.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let path = home.secure_path(REQUEST_FILE);
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
}

pub fn latest_before(home: &Home, time: SystemTime) -> Option<Snapshot> {
    let snaps = match inventory(home) {
        Ok(inv) => inv.snapshots,
        Err(_) => SnapshotState::load(home).inventory.snapshots,
    };
    plan::latest_before(&snaps, None, unix(time)).cloned()
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreReport {
    pub snapshot: Snapshot,
    pub source: PathBuf,
    pub dest: PathBuf,
    pub copy: CopyReport,
}

pub fn locate(path: &Path) -> Result<(PathBuf, String)> {
    let path = crate::platform::safepath::absolute(path);
    sys::volume_of(&path).with_context(|| format!("{} is not on a drive Windows knows", path.display()))
}

pub fn pick<'a>(
    snaps: &'a [Snapshot],
    volume: &str,
    from: Option<&str>,
    exists: impl Fn(&Snapshot) -> bool,
) -> Result<&'a Snapshot> {
    match from {
        Some(id) => {
            let s = plan::find(snaps, id).with_context(|| format!("there is no restore point {id}"))?;
            if !s.volume.eq_ignore_ascii_case(volume) {
                bail!("restore point {} is of drive {}, not this one", s.id, s.drive.as_deref().unwrap_or("?"));
            }
            Ok(s)
        }
        None => {
            let mut on: Vec<&Snapshot> = snaps.iter().filter(|s| s.volume.eq_ignore_ascii_case(volume)).collect();
            on.sort_by_key(|s| std::cmp::Reverse(s.created_unix));
            if on.is_empty() {
                bail!("there are no restore points of this drive yet");
            }
            on.into_iter().find(|s| exists(s)).context("no restore point holds that file or folder")
        }
    }
}

pub fn restore_path(home: &Home, path: &Path, from: Option<&str>, to: Option<&Path>) -> Result<RestoreReport> {
    require_admin("Restoring from a restore point")?;
    let original = crate::platform::safepath::absolute(path);
    let (mount, volume) = locate(&original)?;
    if plan::relative_to(&mount, &original).is_none_or(|r| r.as_os_str().is_empty()) {
        bail!("pick a file or folder, not a whole drive");
    }
    let inv = inventory(home)?;
    let shadow = |s: &Snapshot| plan::shadow_path(&s.device, &mount, &original);
    let snap = pick(&inv.snapshots, &volume, from, |s| shadow(s).is_some_and(|p| p.exists()))?.clone();
    let source = shadow(&snap).context("that path can't be found in the restore point")?;
    if !source.exists() {
        bail!("{} is not in the restore point of {}", original.display(), local_time(snap.created_unix));
    }
    let dest = restore::destination(&original, to)?;
    let copy = restore::copy_tree(&source, &dest)?;
    info!(
        "restored {} file(s) of {} from the restore point of {} to {}",
        copy.files,
        original.display(),
        local_time(snap.created_unix),
        dest.display()
    );
    Ok(RestoreReport { snapshot: snap, source, dest, copy })
}

pub fn restore_offer(home: &Home) -> Result<RestoreReport> {
    require_admin("Restoring from a restore point")?;
    let offer = load_offer(home).context("there is nothing waiting to be restored")?;
    let inv = inventory(home)?;
    let snap = plan::find(&inv.snapshots, &offer.snapshot.id)
        .cloned()
        .context("the restore point taken before the attack is gone")?;
    let mut total = CopyReport::default();
    let mut last_source = PathBuf::new();
    for f in &offer.files {
        let Some((mount, volume)) = sys::volume_of(&f.path) else { continue };
        if !volume.eq_ignore_ascii_case(&snap.volume) {
            continue;
        }
        let Some(source) = plan::shadow_path(&snap.device, &mount, &f.path) else { continue };
        match restore::copy_tree(&source, &f.path) {
            Ok(r) => {
                total.files += r.files;
                total.bytes += r.bytes;
                total.unchanged += r.unchanged;
                total.skipped.extend(r.skipped);
            }
            Err(e) => total.skipped.push((f.path.clone(), format!("{e:#}"))),
        }
        last_source = source;
    }
    let _ = std::fs::remove_file(offer_path(home));
    Ok(RestoreReport { snapshot: snap, source: last_source, dest: PathBuf::new(), copy: total })
}

fn damaged_or_missing(current: &Path, source: &Path, size: u64) -> bool {
    match std::fs::metadata(current) {
        Err(_) => true,
        Ok(md) if !md.is_file() => false,
        Ok(md) if md.len() != size => true,
        Ok(_) => match (crate::util::sha256_file(current), crate::util::sha256_file(source)) {
            (Ok(a), Ok(b)) => a != b,
            _ => false,
        },
    }
}

pub fn offer_after_incident(home: &Home, candidates: &[PathBuf], before: SystemTime) -> Option<Offer> {
    if !cfg!(windows) || !is_elevated() || candidates.is_empty() {
        return None;
    }
    let cfg = home.load_config().unwrap_or_default();
    let manifest = vaultdir::load_manifest(&vaultdir::root(home, &cfg)).unwrap_or_default();
    let mut paths: Vec<PathBuf> =
        candidates.iter().filter(|p| !manifest.files.contains_key(*p) && !home.contains(p)).cloned().collect();
    paths.sort();
    paths.dedup();
    paths.truncate(OFFER_LIMIT);
    if paths.is_empty() {
        return None;
    }
    let inv = inventory(home).ok()?;
    let cutoff = unix(before);
    let mut best: Option<(Snapshot, Vec<OfferFile>)> = None;
    let mut by_volume: Vec<(String, Snapshot, Vec<OfferFile>)> = Vec::new();
    for p in &paths {
        let Some((mount, volume)) = sys::volume_of(p) else { continue };
        let Some(snap) = plan::latest_before(&inv.snapshots, Some(&volume), cutoff) else { continue };
        let Some(source) = plan::shadow_path(&snap.device, &mount, p) else { continue };
        let Ok(md) = std::fs::metadata(&source) else { continue };
        if !md.is_file() || !damaged_or_missing(p, &source, md.len()) {
            continue;
        }
        let file = OfferFile { path: p.clone(), size: md.len() };
        match by_volume.iter_mut().find(|(v, _, _)| v.eq_ignore_ascii_case(&volume)) {
            Some((_, _, files)) => files.push(file),
            None => by_volume.push((volume, snap.clone(), vec![file])),
        }
    }
    for (_, snap, files) in by_volume {
        if best.as_ref().is_none_or(|(_, f)| files.len() > f.len()) {
            best = Some((snap, files));
        }
    }
    let (snapshot, files) = best?;
    let offer = Offer { snapshot, incident_unix: cutoff, made_unix: now_unix(), files };
    if let Err(e) = home.write_secure_json(&offer_path(home), &offer) {
        warn!("could not save the restore-point offer: {e:#}");
    }
    let when = local_time(offer.snapshot.created_unix);
    alerts::record_kind(
        home,
        "ransomware",
        "warning",
        "Older copies can be restored",
        &format!(
            "{} file(s) touched by the attack aren't in the vault, but the restore point of {when} has them. Open Dwarpal > Protection > Restore points to put them back, or run `dwarpal snapshots restore --incident`.",
            offer.files.len()
        ),
        None,
    );
    Some(offer)
}

fn gaming(home: &Home, games: &mut GameDetector) -> bool {
    games.active() || perf::heartbeat_fresh_at(&perf::heartbeat_path(home), SystemTime::now())
}

fn inputs(home: &Home, games: &mut GameDetector) -> Inputs {
    let (on_ac, battery) = sys::power();
    Inputs {
        now: now_unix(),
        gaming: gaming(home, games),
        on_ac,
        battery,
        requested: take_request(home),
        last_incident: last_incident(home),
    }
}

pub fn check_now(home: &Home, cfg: &Config) -> std::result::Result<(), plan::Blocker> {
    let mut forced = cfg.performance.clone();
    forced.game_mode = true;
    let mut games = GameDetector::new(&forced);
    plan::conditions(&cfg.snapshots, &inputs(home, &mut games))
}

fn nap(home: &Home, total: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < total {
        if service::stop_requested(home) {
            return false;
        }
        std::thread::sleep(Duration::from_secs(5).min(total));
    }
    !service::stop_requested(home)
}

pub fn guard(home: Home) {
    if !cfg!(windows) || !is_elevated() {
        debug!("restore points: not running with administrator rights, so the service handles them");
        return park(&home);
    }
    let started = Instant::now();
    let mut games: Option<GameDetector> = None;
    if !nap(&home, FIRST_LISTING) {
        return;
    }
    if let Err(e) = refresh(&home) {
        debug!("restore points: listing failed: {e:#}");
    }
    loop {
        if !nap(&home, TICK) {
            return;
        }
        let Ok(cfg) = home.load_config() else { continue };
        if !cfg.snapshots.enabled {
            games = None;
            continue;
        }
        let state = SnapshotState::load(&home);
        if now_unix().saturating_sub(state.listed_unix) >= REFRESH_EVERY {
            if let Err(e) = refresh(&home) {
                debug!("restore points: listing failed: {e:#}");
            }
        }
        if started.elapsed() < FIRST_DELAY {
            continue;
        }
        let det = games.get_or_insert_with(|| {
            let mut forced = cfg.performance.clone();
            forced.game_mode = true;
            GameDetector::new(&forced)
        });
        let i = inputs(&home, det);
        match plan::decide(&cfg.snapshots, &state, &i) {
            Decision::NotDue => {}
            Decision::Wait(b) => {
                let text = b.to_string();
                if state.waiting.as_deref() != Some(text.as_str()) {
                    debug!("restore point waiting: {text}");
                    let mut s = state.clone();
                    s.waiting = Some(text);
                    let _ = s.save(&home);
                }
            }
            Decision::Run(reason) => {
                clear_request(&home);
                match create(&home, reason) {
                    Ok(r) => debug!("restore points: {} created, {} failed", r.created.len(), r.failed.len()),
                    Err(e) => {
                        warn!("restore point failed: {e:#}");
                        let mut s = SnapshotState::load(&home);
                        s.last_attempt_unix = now_unix();
                        s.last_error = Some(format!("{e:#}"));
                        let _ = s.save(&home);
                    }
                }
            }
        }
    }
}

fn park(home: &Home) {
    while nap(home, Duration::from_secs(300)) {}
}
