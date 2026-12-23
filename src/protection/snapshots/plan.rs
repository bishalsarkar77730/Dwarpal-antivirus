use super::{OwnedSnapshot, Snapshot, SnapshotConfig, SnapshotState, Storage};
use crate::platform::safepath;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

pub const RETRY_SECS: u64 = 2 * 3600;
pub const REQUEST_STALE_SECS: u64 = 30 * 60;
pub const INCIDENT_HOLD_SECS: u64 = 14 * 24 * 3600;
pub const INCIDENT_QUIET_SECS: u64 = 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    Scheduled,
    Risky(String),
    Manual,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reason::Scheduled => write!(f, "scheduled"),
            Reason::Risky(why) => write!(f, "before {why}"),
            Reason::Manual => write!(f, "requested by you"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocker {
    Gaming,
    LowBattery(Option<u8>),
    RecentIncident,
}

impl fmt::Display for Blocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Blocker::Gaming => write!(f, "a game is running"),
            Blocker::LowBattery(Some(p)) => write!(f, "the battery is at {p}%"),
            Blocker::LowBattery(None) => write!(f, "running on battery"),
            Blocker::RecentIncident => write!(f, "ransomware was stopped less than an hour ago"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    NotDue,
    Wait(Blocker),
    Run(Reason),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inputs {
    pub now: u64,
    pub gaming: bool,
    pub on_ac: Option<bool>,
    pub battery: Option<u8>,
    pub requested: Option<(u64, String)>,
    pub last_incident: Option<u64>,
}

pub fn power_ok(min_percent: u8, on_ac: Option<bool>, battery: Option<u8>) -> Result<(), Blocker> {
    match (on_ac, battery) {
        (Some(true), _) => Ok(()),
        (_, Some(p)) if p >= min_percent => Ok(()),
        (Some(false), p) => Err(Blocker::LowBattery(p)),
        (None, Some(p)) => Err(Blocker::LowBattery(Some(p))),
        (None, None) => Ok(()),
    }
}

pub fn conditions(cfg: &SnapshotConfig, i: &Inputs) -> Result<(), Blocker> {
    if i.gaming {
        return Err(Blocker::Gaming);
    }
    if i.last_incident.is_some_and(|t| i.now.saturating_sub(t) < INCIDENT_QUIET_SECS) {
        return Err(Blocker::RecentIncident);
    }
    power_ok(cfg.min_battery_percent, i.on_ac, i.battery)
}

pub fn scheduled_due(cfg: &SnapshotConfig, state: &SnapshotState, now: u64) -> bool {
    let every = cfg.interval_hours.max(1).saturating_mul(3600);
    if now.saturating_sub(state.last_success_unix) < every {
        return false;
    }
    let failed = state.last_error.is_some() && state.last_attempt_unix > state.last_success_unix;
    let retry = if failed { every.min(RETRY_SECS) } else { 0 };
    now.saturating_sub(state.last_attempt_unix) >= retry
}

pub fn risky_due(cfg: &SnapshotConfig, state: &SnapshotState, i: &Inputs) -> Option<String> {
    let (at, why) = i.requested.as_ref()?;
    if !cfg.before_risky || i.now.saturating_sub(*at) > REQUEST_STALE_SECS {
        return None;
    }
    let gap = cfg.risky_gap_hours.saturating_mul(3600);
    let last = state.last_success_unix.max(state.risky_unix);
    (i.now.saturating_sub(last) >= gap).then(|| why.clone())
}

pub fn decide(cfg: &SnapshotConfig, state: &SnapshotState, i: &Inputs) -> Decision {
    if !cfg.enabled {
        return Decision::NotDue;
    }
    let reason = if scheduled_due(cfg, state, i.now) {
        Reason::Scheduled
    } else if let Some(why) = risky_due(cfg, state, i) {
        Reason::Risky(why)
    } else {
        return Decision::NotDue;
    };
    match conditions(cfg, i) {
        Ok(()) => Decision::Run(reason),
        Err(b) => Decision::Wait(b),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Prune {
    pub delete: Vec<String>,
    pub forget: Vec<String>,
}

pub fn id_key(id: &str) -> String {
    id.trim().trim_start_matches('{').trim_end_matches('}').to_ascii_lowercase()
}

pub fn prune_plan(
    ours: &[OwnedSnapshot],
    live: &[Snapshot],
    storage: &[Storage],
    keep: usize,
    cap_percent: u8,
    hold: bool,
) -> Prune {
    let live_ids: HashSet<String> = live.iter().map(|s| id_key(&s.id)).collect();
    let mut out = Prune::default();
    let mut by_volume: HashMap<String, Vec<&OwnedSnapshot>> = HashMap::new();
    for o in ours {
        if live_ids.contains(&id_key(&o.id)) {
            by_volume.entry(o.volume.to_ascii_lowercase()).or_default().push(o);
        } else {
            out.forget.push(o.id.clone());
        }
    }
    if hold {
        return out;
    }
    let keep = keep.max(1);
    let mut volumes: Vec<_> = by_volume.into_iter().collect();
    volumes.sort_by(|a, b| a.0.cmp(&b.0));
    for (volume, mut list) in volumes {
        list.sort_by(|a, b| b.created_unix.cmp(&a.created_unix).then_with(|| b.id.cmp(&a.id)));
        let mut kept: Vec<&OwnedSnapshot> = Vec::new();
        for (i, o) in list.into_iter().enumerate() {
            if i < keep {
                kept.push(o);
            } else {
                out.delete.push(o.id.clone());
            }
        }
        let Some(st) = storage.iter().find(|s| s.volume.eq_ignore_ascii_case(&volume)) else { continue };
        let cap = st.capacity / 100 * cap_percent as u64;
        if cap == 0 || st.used <= cap || kept.len() <= 1 {
            continue;
        }
        let total = live.iter().filter(|s| s.volume.eq_ignore_ascii_case(&volume)).count().max(kept.len()) as u64;
        let per = (st.used / total.max(1)).max(1);
        let need = (st.used - cap).div_ceil(per) as usize;
        let n = need.min(kept.len() - 1);
        for o in kept.iter().rev().take(n) {
            out.delete.push(o.id.clone());
        }
    }
    out
}

pub fn storage_target(capacity: u64, current_max: u64, used: u64, percent: u8) -> Option<u64> {
    if capacity == 0 || percent == 0 {
        return None;
    }
    let want = capacity / 100 * percent.min(100) as u64;
    let floor = used.saturating_add(used / 10).max(1024 * 1024 * 1024);
    let target = want.max(floor).min(capacity);
    let close = current_max.abs_diff(target) < capacity / 200;
    (!close).then_some(target)
}

pub fn shadow_path(device: &str, mount: &Path, path: &Path) -> Option<PathBuf> {
    let rel = relative_to(mount, path)?;
    let mut out = device.trim_end_matches(['\\', '/']).to_string();
    for part in rel.components() {
        out.push('\\');
        out.push_str(&part.as_os_str().to_string_lossy());
    }
    Some(PathBuf::from(out))
}

pub fn relative_to(mount: &Path, path: &Path) -> Option<PathBuf> {
    let m = safepath::key(mount);
    let p = safepath::key(path);
    if m.is_empty() {
        return None;
    }
    if p == m {
        return Some(PathBuf::new());
    }
    p.strip_prefix(&format!("{m}\\"))?;
    let text = path.to_string_lossy().replace('/', "\\");
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let rest: String = text.chars().skip(m.chars().count() + 1).collect();
    let rest = rest.trim_end_matches('\\');
    (!rest.is_empty()).then(|| PathBuf::from(rest))
}

pub fn latest_before<'a>(snaps: &'a [Snapshot], volume: Option<&str>, before: u64) -> Option<&'a Snapshot> {
    snaps
        .iter()
        .filter(|s| volume.is_none_or(|v| s.volume.eq_ignore_ascii_case(v)))
        .filter(|s| s.created_unix < before)
        .max_by_key(|s| s.created_unix)
}

pub fn find<'a>(snaps: &'a [Snapshot], from: &str) -> Option<&'a Snapshot> {
    let key = id_key(from);
    if key.is_empty() {
        return None;
    }
    snaps.iter().find(|s| id_key(&s.id) == key).or_else(|| {
        let hits: Vec<&Snapshot> = snaps.iter().filter(|s| id_key(&s.id).starts_with(&key)).collect();
        (hits.len() == 1).then(|| hits[0])
    })
}

pub fn valid_id(id: &str) -> bool {
    let k = id_key(id);
    let parts: Vec<&str> = k.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    parts.len() == 5 && parts.iter().zip(lens).all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn drive_of(path: &Path) -> Option<char> {
    let s = path.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let mut chars = s.chars();
    let letter = chars.next()?;
    (letter.is_ascii_alphabetic() && chars.next() == Some(':')).then(|| letter.to_ascii_uppercase())
}

pub fn target_drives(system: char, roots: &[PathBuf], extra: &[PathBuf]) -> Vec<char> {
    let mut out = vec![system.to_ascii_uppercase()];
    for p in roots.iter().chain(extra) {
        if let Some(d) = drive_of(p) {
            if !out.contains(&d) {
                out.push(d);
            }
        }
    }
    out
}
