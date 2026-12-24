use crate::alerts::{self, Alert};
use crate::config::{Config, Home};
use crate::detection::feeds::DbManifest;
use crate::dns::resolver;
use crate::platform::{apps, service};
use crate::protection::idlescan;
use crate::util::{read_json, write_json_atomic};
use anyhow::Result;
use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STATE_FILE: &str = "weekly-state.json";
const DAY: u64 = 86_400;
pub const WEEK: u64 = 7 * DAY;
const KEEP_SAMPLES: usize = 16;
const FLUSH_EVERY: Duration = Duration::from_secs(10 * 60);
const CLOCK_SLACK: u64 = 5 * 60;
const MIN_UPTIME: u64 = 30 * 60;
const MIN_ACTIVE: u64 = 20 * 60;
const AT_THE_PC: u64 = 120;
const OLD_DATABASE: u64 = 7 * DAY;
const OLD_SCAN: u64 = 30 * DAY;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WeeklyConfig {
    pub enabled: bool,
}

impl Default for WeeklyConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeper {
    Service,
    App,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Totals {
    files: u64,
    updated_unix: u64,
}

static FILES: AtomicU64 = AtomicU64::new(0);
static FLUSHED: Mutex<Option<Instant>> = Mutex::new(None);

pub fn count_file() {
    FILES.fetch_add(1, Ordering::Relaxed);
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn totals_path(home: &Home, keeper: Keeper) -> PathBuf {
    match keeper {
        Keeper::Service => home.secure_path("scan-totals.json"),
        Keeper::App => home.root.join("scan-totals-app.json"),
    }
}

pub fn flush(home: &Home, keeper: Keeper) {
    let due = match FLUSHED.lock() {
        Ok(mut last) if last.is_none_or(|t| t.elapsed() >= FLUSH_EVERY) => {
            *last = Some(Instant::now());
            true
        }
        _ => false,
    };
    if due {
        flush_now(home, keeper);
    }
}

pub fn flush_now(home: &Home, keeper: Keeper) {
    let new = FILES.swap(0, Ordering::Relaxed);
    if new > 0 && add_files(home, keeper, new).is_err() {
        FILES.fetch_add(new, Ordering::Relaxed);
    }
}

fn add_files(home: &Home, keeper: Keeper, new: u64) -> Result<()> {
    let path = totals_path(home, keeper);
    let mut totals: Totals = read_json(&path).unwrap_or_default();
    totals.files = totals.files.saturating_add(new);
    totals.updated_unix = unix_now();
    write_json_atomic(&path, &totals)
}

fn files_total(home: &Home) -> Option<u64> {
    let read = |k| read_json::<Totals>(&totals_path(home, k)).ok().map(|t| t.files);
    match (read(Keeper::Service), read(Keeper::App)) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0))),
    }
}

fn sites_total(home: &Home, cfg: &Config) -> Option<u64> {
    cfg.dns_guard.enabled.then(|| resolver::report(home).stats.blocked_total)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sample {
    pub unix: u64,
    pub files: Option<u64>,
    pub sites: Option<u64>,
}

impl Sample {
    pub fn take(home: &Home, cfg: &Config, now: u64) -> Self {
        Sample { unix: now, files: files_total(home), sites: sites_total(home, cfg) }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub started_unix: u64,
    pub shown_unix: u64,
    pub samples: Vec<Sample>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    pub now: u64,
    pub uptime: u64,
    pub active: u64,
    pub idle: Option<u64>,
}

impl State {
    pub fn load(home: &Home) -> Self {
        read_json(&home.root.join(STATE_FILE)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        write_json_atomic(&home.root.join(STATE_FILE), self)
    }

    pub fn begin(&mut self, now: u64) -> bool {
        let before = (self.started_unix, self.shown_unix, self.samples.len());
        if self.started_unix == 0 || self.started_unix > now {
            self.started_unix = now;
        }
        if self.shown_unix > now {
            self.shown_unix = now;
        }
        self.samples.retain(|s| s.unix <= now);
        before != (self.started_unix, self.shown_unix, self.samples.len())
    }

    pub fn clock_moved(&mut self, wall: (u64, u64), steady: (u64, u64)) -> bool {
        let real = steady.1.saturating_sub(steady.0);
        let expected = wall.0.saturating_add(real);
        if expected.abs_diff(wall.1) <= CLOCK_SLACK {
            return false;
        }
        let shift = |t: u64| {
            if t == 0 {
                0
            } else if wall.1 > expected {
                t.saturating_add(wall.1 - expected)
            } else {
                t.saturating_sub(expected - wall.1).max(1)
            }
        };
        self.started_unix = shift(self.started_unix);
        self.shown_unix = shift(self.shown_unix);
        for s in &mut self.samples {
            s.unix = shift(s.unix);
        }
        true
    }

    pub fn wants_sample(&self, now: u64) -> bool {
        self.samples.last().is_none_or(|s| now.saturating_sub(s.unix) >= DAY)
    }

    pub fn add_sample(&mut self, sample: Sample) {
        self.samples.push(sample);
        let extra = self.samples.len().saturating_sub(KEEP_SAMPLES);
        self.samples.drain(..extra);
    }

    pub fn due(&self, m: Moment) -> bool {
        let last = self.shown_unix.max(self.started_unix);
        last != 0
            && m.now.saturating_sub(last) >= WEEK
            && m.uptime >= MIN_UPTIME
            && m.active >= MIN_ACTIVE
            && m.idle.is_some_and(|i| i < AT_THE_PC)
    }

    fn window(&self, now: u64) -> &[Sample] {
        let from = now.saturating_sub(WEEK);
        let start = self.samples.iter().rposition(|s| s.unix <= from).unwrap_or(0);
        &self.samples[start.min(self.samples.len())..]
    }

    fn grown(&self, current: &Sample, pick: impl Fn(&Sample) -> Option<u64>) -> Option<u64> {
        let last = pick(current)?;
        let mut sum = 0u64;
        let mut before: Option<u64> = None;
        for value in self.window(current.unix).iter().filter_map(&pick).chain([last]) {
            sum = sum.saturating_add(match before {
                Some(b) if value >= b => value - b,
                Some(_) => value,
                None => 0,
            });
            before = Some(value);
        }
        Some(sum)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attention {
    pub id: &'static str,
    pub count: usize,
    pub route: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FullScan {
    pub when: String,
    pub files: u64,
    pub threats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub from: String,
    pub counting_since: Option<String>,
    pub files: Option<u64>,
    pub sites: Option<u64>,
    pub scripts: Option<usize>,
    pub quarantined: usize,
    pub serious: usize,
    pub repaired: usize,
    pub database: Option<String>,
    pub full_scan: Option<FullScan>,
    pub attention: Vec<Attention>,
}

fn local(unix: u64) -> String {
    i64::try_from(unix)
        .ok()
        .and_then(|s| Local.timestamp_opt(s, 0).single())
        .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    quarantined: usize,
    serious: usize,
    repaired: usize,
    scripts: usize,
}

fn count_alerts(list: &[Alert], from: &str) -> Counts {
    let mut c = Counts::default();
    for a in list.iter().filter(|a| a.time.as_str() >= from) {
        c.quarantined += usize::from(a.quarantine_id.is_some());
        c.serious += usize::from(a.level == "critical");
        c.repaired += usize::from(a.kind == "healed");
        c.scripts += usize::from(a.kind == "script" && a.level == "critical");
    }
    c
}

fn needs_attention(home: &Home, cfg: &Config, now: u64) -> Vec<Attention> {
    let mut out = Vec::new();
    let mut add = |id, count, route| out.push(Attention { id, count, route });
    if !service::protection_running(home) {
        add("off", 0, "protection");
    }
    if cfg.detection.hashes || cfg.detection.yara {
        let updated = DbManifest::load(home).updated_unix;
        if updated == 0 {
            add("db_none", 0, "protection");
        } else if now.saturating_sub(updated) > OLD_DATABASE {
            add("db_old", ((now - updated) / DAY) as usize, "protection");
        }
    }
    let scan = idlescan::load_state(home).last_finished_unix;
    if scan == 0 {
        add("scan_none", 0, "scan");
    } else if now.saturating_sub(scan) > OLD_SCAN {
        add("scan_old", ((now - scan) / DAY) as usize, "scan");
    }
    let risky = apps::last_report(home).map_or(0, |r| r.critical());
    if cfg.apps.enabled && risky > 0 {
        add("apps", risky, "scan/apps");
    }
    if cfg.dns_guard.enabled && resolver::report(home).failed.is_some() {
        add("dns", 0, "network");
    }
    out
}

pub fn summary(home: &Home, cfg: &Config, state: &State, now: u64) -> Summary {
    let current = Sample::take(home, cfg, now);
    let from_unix = now.saturating_sub(WEEK);
    let from = local(from_unix);
    let counts = count_alerts(&alerts::recent(home, usize::MAX), &from);
    let first = state.window(now).first().map(|s| s.unix);
    let scan = idlescan::load_state(home);
    Summary {
        counting_since: first.filter(|f| *f > from_unix + DAY).map(local),
        files: state.grown(&current, |s| s.files),
        sites: state.grown(&current, |s| s.sites),
        scripts: cfg.scripts.enabled.then_some(counts.scripts),
        quarantined: counts.quarantined,
        serious: counts.serious,
        repaired: counts.repaired,
        database: DbManifest::load(home).updated,
        full_scan: scan.last_finished.map(|when| FullScan { when, files: scan.last_files, threats: scan.last_threats }),
        attention: needs_attention(home, cfg, now),
        from,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000;

    fn ready(now: u64) -> Moment {
        Moment { now, uptime: 3600, active: 1500, idle: Some(5) }
    }

    fn sample(unix: u64, files: u64) -> Sample {
        Sample { unix, files: Some(files), sites: None }
    }

    #[test]
    fn shows_once_a_week_and_never_right_after_startup() {
        let mut s = State::default();
        assert!(!s.due(ready(T)));
        assert!(s.begin(T) && !s.begin(T));
        assert!(!s.due(ready(T + WEEK - 1)) && s.due(ready(T + WEEK)));
        assert!(!s.due(Moment { uptime: 60, ..ready(T + WEEK) }));
        assert!(!s.due(Moment { active: 60, ..ready(T + WEEK) }));
        assert!(!s.due(Moment { idle: Some(900), ..ready(T + WEEK) }));
        assert!(!s.due(Moment { idle: None, ..ready(T + WEEK) }));
        s.shown_unix = T + WEEK;
        assert!(!s.due(ready(T + WEEK + 60)) && s.due(ready(T + 2 * WEEK)));
    }

    #[test]
    fn a_changed_clock_does_not_bring_it_forward() {
        let mut s = State { started_unix: T, shown_unix: T, samples: vec![sample(T, 5)] };
        assert!(!s.clock_moved((T, T + 3600), (100, 3700)));
        assert!(s.clock_moved((T + 60, T + 60 + 30 * DAY), (100, 100)));
        assert_eq!((s.shown_unix, s.samples[0].unix), (T + 30 * DAY, T + 30 * DAY));
        assert!(!s.due(ready(T + 30 * DAY + 120)));
        assert!(s.clock_moved((T + 60 + 30 * DAY, T + 120), (100, 160)));
        assert_eq!(s.shown_unix, T);
        let mut s = State { started_unix: T, shown_unix: T + WEEK, samples: vec![sample(T + WEEK, 5)] };
        assert!(s.begin(T + DAY));
        assert_eq!((s.shown_unix, s.samples.len()), (T + DAY, 0));
        assert!(!s.due(ready(T + 2 * DAY)));
    }

    #[test]
    fn sleep_is_not_a_clock_change() {
        let mut s = State { started_unix: T, shown_unix: T, samples: vec![] };
        assert!(!s.clock_moved((T, T + 9 * DAY), (0, 9 * DAY)));
        assert!(s.due(ready(T + 9 * DAY)));
    }

    #[test]
    fn counts_only_the_last_week_and_survives_a_reset_counter() {
        let mut s = State::default();
        for d in 0..10 {
            s.add_sample(sample(T + d * DAY, d * 100));
        }
        let now = T + 9 * DAY + 60;
        assert_eq!(s.grown(&sample(now, 950), |x| x.files), Some(750));
        assert_eq!(s.grown(&sample(now, 40), |x| x.files), Some(740));
        assert_eq!(s.grown(&sample(now, 950), |x| x.sites), None);
        assert_eq!(State::default().grown(&sample(now, 950), |x| x.files), Some(0));
        for d in 10..40 {
            s.add_sample(sample(T + d * DAY, d * 100));
        }
        assert_eq!(s.samples.len(), KEEP_SAMPLES);
        assert!(!s.wants_sample(T + 39 * DAY + 60) && s.wants_sample(T + 40 * DAY));
    }

    #[test]
    fn alerts_before_the_week_are_left_out() {
        let alert = |time: &str, kind: &str, level: &str, id: Option<&str>| Alert {
            time: time.into(),
            kind: kind.into(),
            level: level.into(),
            quarantine_id: id.map(str::to_string),
            ..Alert::default()
        };
        let list = [
            alert("2026-12-01 10:00:00", "threat", "critical", Some("a")),
            alert("2026-12-20 10:00:00", "threat", "critical", Some("b")),
            alert("2026-12-21 10:00:00", "script", "critical", None),
            alert("2026-12-21 10:00:01", "script", "warning", None),
            alert("2026-12-22 10:00:00", "healed", "warning", None),
        ];
        let c = count_alerts(&list, "2026-12-17 09:00:00");
        assert_eq!(c, Counts { quarantined: 1, serious: 2, repaired: 1, scripts: 1 });
    }

    #[test]
    fn totals_add_up_across_the_service_and_the_app() {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        std::fs::create_dir_all(&home.root).unwrap();
        assert_eq!(files_total(&home), None);
        add_files(&home, Keeper::Service, 5).unwrap();
        add_files(&home, Keeper::Service, 6).unwrap();
        add_files(&home, Keeper::App, 1).unwrap();
        assert_eq!(files_total(&home), Some(12));
        std::fs::write(totals_path(&home, Keeper::App), b"broken").unwrap();
        assert_eq!(files_total(&home), Some(11));
        let mut s = State::default();
        s.begin(T);
        s.add_sample(sample(T, 1));
        s.save(&home).unwrap();
        assert_eq!(State::load(&home), s);
    }
}
