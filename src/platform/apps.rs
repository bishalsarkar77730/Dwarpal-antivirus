mod table;
mod version;
mod winget;

pub use table::{builtin as vulnerable_table, Entry, Table, Verdict};
pub use version::Version;
pub use winget::{
    last_message, locate as winget_path, run_timed, update_args, valid_id, Output, Row as WingetRow, UPDATE_TIMEOUT,
};

use crate::alerts;
use crate::config::{Config, Home};
use crate::platform::perf::{self, GameDetector};
use crate::util::{read_json, write_json_atomic};
use anyhow::{anyhow, bail, Result};
use log::{info, warn};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const ALERT_KIND: &str = "apps";
const STATE_FILE: &str = "apps-state.json";
const WINGET_CACHE_SECS: u64 = 3 * 24 * 3600;
const LOOP_SLEEP: Duration = Duration::from_secs(5);
const RECHECK: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppsConfig {
    pub enabled: bool,
    pub winget: bool,
    pub alert: bool,
    pub check_interval_hours: u64,
    pub ignore: Vec<String>,
}

impl Default for AppsConfig {
    fn default() -> Self {
        AppsConfig { enabled: true, winget: true, alert: true, check_interval_hours: 24, ignore: Vec::new() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installed {
    pub name: String,
    pub version: String,
    pub publisher: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub key: String,
    pub app: String,
    pub installed: String,
    pub latest: Option<String>,
    pub fixed: Option<String>,
    pub severity: Severity,
    pub cves: Vec<String>,
    pub risk: String,
    pub winget_id: Option<String>,
    pub url: Option<String>,
    #[serde(default)]
    pub explicit: bool,
}

impl Finding {
    pub fn critical(&self) -> bool {
        self.severity == Severity::Critical
    }

    pub fn target(&self) -> Option<&str> {
        self.fixed.as_deref().or(self.latest.as_deref())
    }

    pub fn method(&self) -> String {
        match (&self.winget_id, &self.url) {
            (Some(id), _) => format!("dwarpal apps update {id}"),
            (None, Some(url)) => url.clone(),
            (None, None) => "the app's own updater".to_string(),
        }
    }

    pub fn subject(&self) -> String {
        format!("Outdated app: {} {}", self.app, self.installed)
    }

    pub fn alert_detail(&self) -> String {
        let cves = if self.cves.is_empty() { String::new() } else { format!(" ({})", self.cves.join(", ")) };
        let to = self.target().map(|t| format!("Update to {t} or newer")).unwrap_or_else(|| "Update it".to_string());
        let how = match (&self.winget_id, &self.url) {
            (Some(id), _) => format!("open Dwarpal > Scan > App updates, or run `dwarpal apps update {id}`"),
            (None, Some(url)) => format!("download it from {url}"),
            (None, None) => "use the app's own updater".to_string(),
        };
        format!("{} {} has known security holes{cves}. {}\n\n{to}: {how}.", self.app, self.installed, self.risk)
    }

    pub fn ignored_by(&self, ignore: &[String]) -> bool {
        let entry = self.key.split(':').next().unwrap_or_default();
        ignore.iter().map(|i| i.trim()).filter(|i| !i.is_empty()).any(|i| {
            i.eq_ignore_ascii_case(&self.app)
                || i.eq_ignore_ascii_case(clean(&self.app))
                || i.eq_ignore_ascii_case(&self.key)
                || i.eq_ignore_ascii_case(entry)
                || self.winget_id.as_deref().is_some_and(|w| i.eq_ignore_ascii_case(w))
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WingetStatus {
    #[default]
    Skipped,
    Used,
    Cached,
    Missing,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WingetUse {
    Run,
    Cache,
    Off,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub generated: String,
    pub generated_unix: u64,
    pub programs: usize,
    pub winget: WingetStatus,
    pub winget_error: Option<String>,
    pub findings: Vec<Finding>,
    pub ignored: usize,
    pub millis: u64,
    pub table_reviewed: String,
}

impl Report {
    pub fn critical(&self) -> usize {
        self.findings.iter().filter(|f| f.critical()).count()
    }

    pub fn updates(&self) -> usize {
        self.findings.len()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub last_scan_unix: u64,
    pub last_winget_unix: u64,
    pub winget_rows_unix: u64,
    pub winget_rows: Vec<WingetRow>,
    pub alerted: BTreeMap<String, String>,
    pub report: Option<Report>,
}

impl State {
    pub fn path(home: &Home) -> PathBuf {
        home.root.join(STATE_FILE)
    }

    pub fn load(home: &Home) -> Self {
        read_json(&Self::path(home)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) {
        if let Err(e) = write_json_atomic(&Self::path(home), self) {
            warn!("could not save the app update state: {e:#}");
        }
    }

    fn cached_rows(&self, now: u64) -> Option<Vec<WingetRow>> {
        (self.winget_rows_unix > 0 && now.saturating_sub(self.winget_rows_unix) <= WINGET_CACHE_SECS)
            .then(|| self.winget_rows.clone())
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn clean(name: &str) -> &str {
    name.trim().trim_end_matches('\u{2026}').trim_end_matches("...").trim()
}

fn norm(name: &str) -> String {
    clean(name).to_lowercase()
}

fn table_finding(e: &Entry, app: &str, installed: &str, v: Verdict, winget_id: Option<String>) -> Finding {
    Finding {
        key: format!("{}:{}", e.id, norm(app)),
        app: clean(app).to_string(),
        installed: installed.trim().to_string(),
        latest: None,
        fixed: Some(v.fixed),
        severity: Severity::Critical,
        cves: v.cves,
        risk: v.risk,
        winget_id: winget_id.or_else(|| e.winget.first().cloned()),
        url: Some(e.url.clone()),
        explicit: false,
    }
}

pub fn analyze(
    programs: &[Installed],
    rows: Option<&[WingetRow]>,
    table: &Table,
    ignore: &[String],
) -> (Vec<Finding>, usize) {
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen = HashSet::new();
    for p in programs {
        if p.version.trim().is_empty() || !seen.insert((norm(&p.name), p.version.trim().to_string())) {
            continue;
        }
        let Some(e) = table.find(&p.name, None) else { continue };
        if e.browser() {
            continue;
        }
        if let Some(v) = e.check(&p.version) {
            findings.push(table_finding(e, &p.name, &p.version, v, None));
        }
    }
    for r in rows.unwrap_or_default() {
        let id = (!r.truncated_id() && valid_id(&r.id)).then(|| r.id.clone());
        let entry = table.find(r.clean_name(), Some(&r.id));
        if let Some(e) = entry {
            let prefix = format!("{}:", e.id);
            if let Some(f) = findings.iter_mut().find(|f| f.key.starts_with(&prefix) && f.latest.is_none()) {
                f.latest = Some(r.available.clone());
                if id.is_some() {
                    f.winget_id = id;
                }
                f.explicit = r.explicit;
                continue;
            }
            let verdict = if e.browser() { e.check_browser(&r.version, &r.available) } else { e.check(&r.version) };
            if let Some(v) = verdict {
                let mut f = table_finding(e, r.clean_name(), &r.version, v, id);
                f.latest = Some(r.available.clone());
                f.explicit = r.explicit;
                findings.push(f);
                continue;
            }
        }
        if findings.iter().any(|f| f.key == format!("winget:{}", r.id.to_lowercase())) {
            continue;
        }
        findings.push(Finding {
            key: format!("winget:{}", r.id.to_lowercase()),
            app: r.clean_name().to_string(),
            installed: r.version.clone(),
            latest: Some(r.available.clone()),
            fixed: None,
            severity: Severity::Info,
            cves: Vec::new(),
            risk: String::new(),
            winget_id: id,
            url: entry.map(|e| e.url.clone()),
            explicit: r.explicit,
        });
    }
    let before = findings.len();
    findings.retain(|f| !f.ignored_by(ignore));
    let ignored = before - findings.len();
    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.app.to_lowercase().cmp(&b.app.to_lowercase())));
    (findings, ignored)
}

pub fn pending_alerts<'a>(
    alerted: &BTreeMap<String, String>,
    findings: &'a [Finding],
) -> (Vec<&'a Finding>, BTreeMap<String, String>) {
    let mut next = BTreeMap::new();
    let mut fresh = Vec::new();
    for f in findings.iter().filter(|f| f.critical()) {
        if next.insert(f.key.clone(), f.installed.clone()).is_some() {
            continue;
        }
        if alerted.get(&f.key) != Some(&f.installed) {
            fresh.push(f);
        }
    }
    (fresh, next)
}

pub fn due(state: &State, cfg: &AppsConfig, now: u64, can_winget: bool) -> Option<WingetUse> {
    if !cfg.enabled {
        return None;
    }
    let every = cfg.check_interval_hours.max(1) * 3600;
    if can_winget && cfg.winget && now.saturating_sub(state.last_winget_unix) >= every {
        return Some(WingetUse::Run);
    }
    (now.saturating_sub(state.last_scan_unix) >= every).then_some(WingetUse::Cache)
}

pub fn inventory() -> Vec<Installed> {
    let roots = crate::protection::pup::uninstall_roots();
    crate::protection::pup::read_programs(&roots)
        .into_iter()
        .map(|p| Installed { name: p.name, version: p.version, publisher: p.publisher })
        .collect()
}

pub fn scan(home: &Home, cfg: &Config, winget: WingetUse) -> Report {
    let started = Instant::now();
    let now = unix_now();
    let programs = inventory();
    let mut state = State::load(home);
    let mut error = None;
    let (rows, status) = match winget {
        WingetUse::Off => (None, WingetStatus::Skipped),
        WingetUse::Cache => match state.cached_rows(now) {
            Some(r) => (Some(r), WingetStatus::Cached),
            None => (None, WingetStatus::Skipped),
        },
        WingetUse::Run if !cfg.apps.winget => (None, WingetStatus::Skipped),
        WingetUse::Run if winget::locate().is_none() => (None, WingetStatus::Missing),
        WingetUse::Run => {
            state.last_winget_unix = now;
            match winget::list_upgrades() {
                Ok(r) => {
                    state.winget_rows = r.clone();
                    state.winget_rows_unix = now;
                    (Some(r), WingetStatus::Used)
                }
                Err(e) => {
                    warn!("winget check failed: {e:#}");
                    error = Some(format!("{e:#}"));
                    (state.cached_rows(now), WingetStatus::Failed)
                }
            }
        }
    };
    state.save(home);
    let table = vulnerable_table();
    let (findings, ignored) = analyze(&programs, rows.as_deref(), table, &cfg.apps.ignore);
    Report {
        generated: crate::util::now(),
        generated_unix: now,
        programs: programs.len(),
        winget: status,
        winget_error: error,
        findings,
        ignored,
        millis: started.elapsed().as_millis() as u64,
        table_reviewed: table.reviewed.clone(),
    }
}

pub fn record(home: &Home, cfg: &AppsConfig, report: &Report) -> usize {
    let mut state = State::load(home);
    let (fresh, next) = pending_alerts(&state.alerted, &report.findings);
    let mut raised = 0;
    if cfg.alert {
        for f in &fresh {
            alerts::record_kind(home, ALERT_KIND, "warning", &f.subject(), &f.alert_detail(), None);
            raised += 1;
        }
    }
    state.alerted = next;
    state.last_scan_unix = report.generated_unix.max(1);
    state.report = Some(report.clone());
    state.save(home);
    raised
}

pub fn check_now(home: &Home, cfg: &Config, winget: WingetUse) -> Report {
    let report = scan(home, cfg, winget);
    let raised = record(home, &cfg.apps, &report);
    info!(
        "app update check: {} programs, {} updates, {} with known security holes, {} new alerts, winget {:?} in {} ms",
        report.programs,
        report.updates(),
        report.critical(),
        raised,
        report.winget,
        report.millis
    );
    report
}

pub fn last_report(home: &Home) -> Option<Report> {
    State::load(home).report
}

pub fn risky_names() -> Vec<String> {
    let table = vulnerable_table();
    let (findings, _) = analyze(&inventory(), None, table, &[]);
    findings.into_iter().filter(Finding::critical).map(|f| format!("{} {}", f.app, f.installed)).collect()
}

pub fn set_ignored(home: &Home, app: &str, ignored: bool) -> Result<()> {
    let app = app.trim();
    if app.is_empty() {
        bail!("name the app to ignore");
    }
    let mut cfg = home.load_config()?;
    cfg.apps.ignore.retain(|i| !i.eq_ignore_ascii_case(app));
    if ignored {
        cfg.apps.ignore.push(app.to_string());
    }
    home.save_config(&cfg)
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateOutcome {
    pub id: String,
    pub ok: bool,
    pub code: Option<i32>,
    pub timed_out: bool,
    pub message: String,
}

pub fn update(id: &str, on_line: impl FnMut(&str)) -> Result<UpdateOutcome> {
    let args = update_args(id)?;
    if crate::platform::service::in_service_mode() {
        bail!("app updates run in your own Windows session, not from the Dwarpal service");
    }
    let exe = winget::locate()
        .ok_or_else(|| anyhow!("winget is not installed; get App Installer from the Microsoft Store"))?;
    let out = run_timed(&exe, &args, UPDATE_TIMEOUT, on_line)?;
    let ok = out.code == Some(0) && !out.timed_out;
    let message = if out.timed_out {
        format!("winget did not finish within {} minutes", UPDATE_TIMEOUT.as_secs() / 60)
    } else {
        last_message(&out.text)
    };
    Ok(UpdateOutcome { id: id.to_string(), ok, code: out.code, timed_out: out.timed_out, message })
}

fn gaming(home: &Home, cfg: &Config, games: &mut Option<GameDetector>) -> bool {
    perf::heartbeat_fresh_at(&perf::heartbeat_path(home), SystemTime::now())
        || games.get_or_insert_with(|| GameDetector::new(&cfg.performance)).active()
}

fn background(home: Home, first: Duration, engine: bool) {
    let mut next = Instant::now() + first;
    let mut games = None;
    loop {
        if engine && crate::platform::service::stop_requested(&home) {
            return;
        }
        std::thread::sleep(LOOP_SLEEP);
        if Instant::now() < next {
            continue;
        }
        next = Instant::now() + RECHECK;
        let Ok(cfg) = home.load_config() else { continue };
        let can_winget = !crate::platform::service::in_service_mode() && winget::locate().is_some();
        let Some(mode) = due(&State::load(&home), &cfg.apps, unix_now(), can_winget) else { continue };
        if gaming(&home, &cfg, &mut games) {
            continue;
        }
        check_now(&home, &cfg, mode);
    }
}

pub fn guard(home: Home) {
    background(home, Duration::from_secs(10 * 60), true);
}

pub fn session_guard(home: Home) {
    background(home, Duration::from_secs(15 * 60), false);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str, version: &str) -> Installed {
        Installed { name: name.into(), version: version.into(), publisher: String::new() }
    }

    fn row(name: &str, id: &str, version: &str, available: &str) -> WingetRow {
        WingetRow {
            name: name.into(),
            id: id.into(),
            version: version.into(),
            available: available.into(),
            source: "winget".into(),
            explicit: false,
        }
    }

    fn sample() -> (Vec<Installed>, Vec<WingetRow>) {
        let programs = vec![
            app("WinRAR 6.22 (64-bit)", "6.22.0"),
            app("7-Zip 24.08 (x64)", "24.08"),
            app("7-Zip 24.08 (x64)", "24.08"),
            app("VLC media player", "3.0.21"),
            app("PuTTY release 0.80 (64-bit)", "0.80.0.0"),
            app("Google Chrome", "128.0.6613.120"),
            app("Some Tool", ""),
        ];
        let rows = vec![
            row("7-Zip 24.08 (x64)", "7zip.7zip", "24.08", "25.01"),
            row("Google Chrome", "Google.Chrome", "128.0.6613.120", "131.0.6778.86"),
            row("Mozilla Firefox (x64 en-US)", "Mozilla.Firefox", "133.0", "134.0.1"),
            row("Tailscale", "Tailscale.Tailscale", "1.104.7", "1.106.6"),
            row("Notepad++ (64-bit x64)", "Notepad++.Notepad++", "8.6.9", "8.8.2"),
            row(
                "Some Very Long Application Name That Gets Cut\u{2026}",
                "Vendor.SomeVeryLong\u{2026}",
                "1.2.3",
                "1.3.0",
            ),
        ];
        (programs, rows)
    }

    #[test]
    fn findings_combine_the_table_and_winget() {
        let (programs, rows) = sample();
        let (f, ignored) = analyze(&programs, Some(&rows), vulnerable_table(), &[]);
        assert_eq!(ignored, 0);
        let by = |k: &str| f.iter().find(|x| x.key.starts_with(k)).unwrap_or_else(|| panic!("{k} in {f:#?}"));
        let rar = by("winrar:");
        assert!(rar.critical());
        assert_eq!(rar.fixed.as_deref(), Some("7.13"));
        assert_eq!(rar.latest, None);
        assert_eq!(rar.winget_id.as_deref(), Some("RARLab.WinRAR"));
        let zip = by("7zip:");
        assert_eq!(zip.latest.as_deref(), Some("25.01"));
        assert_eq!(zip.winget_id.as_deref(), Some("7zip.7zip"));
        assert_eq!(f.iter().filter(|x| x.key.starts_with("7zip:")).count(), 1);
        assert!(by("putty:").critical());
        assert!(by("chrome:").critical());
        assert_eq!(by("chrome:").fixed.as_deref(), Some("131.0.6778.86"));
        assert!(by("notepad-plus-plus:").critical());
        let firefox = by("winget:mozilla.firefox");
        assert_eq!(firefox.severity, Severity::Info);
        assert!(firefox.url.as_deref().is_some_and(|u| u.contains("mozilla.org")));
        let tail = by("winget:tailscale.tailscale");
        assert_eq!((tail.installed.as_str(), tail.latest.as_deref()), ("1.104.7", Some("1.106.6")));
        assert_eq!(tail.method(), "dwarpal apps update Tailscale.Tailscale");
        let long = f.iter().find(|x| x.app.starts_with("Some Very Long")).unwrap();
        assert_eq!(long.winget_id, None);
        assert!(!f.iter().any(|x| x.app.starts_with("VLC")));
        let first_info = f.iter().position(|x| !x.critical()).unwrap();
        assert!(f[..first_info].iter().all(Finding::critical));
        assert!(f[first_info..].iter().all(|x| !x.critical()));
    }

    #[test]
    fn without_winget_the_table_still_works() {
        let (programs, _) = sample();
        let (f, _) = analyze(&programs, None, vulnerable_table(), &[]);
        let keys: Vec<&str> = f.iter().map(|x| x.key.split(':').next().unwrap()).collect();
        assert_eq!(keys, vec!["7zip", "putty", "winrar"]);
        assert!(f.iter().all(|x| x.critical() && x.url.is_some()));
        assert!(f[0].alert_detail().contains("CVE-2025-0411"));
        assert!(f[0].alert_detail().contains("dwarpal apps update 7zip.7zip"));
    }

    #[test]
    fn ignored_apps_are_counted_and_hidden() {
        let (programs, rows) = sample();
        let ignore =
            vec!["winrar".to_string(), "Tailscale.Tailscale".to_string(), "putty release 0.80 (64-bit)".into()];
        let (f, ignored) = analyze(&programs, Some(&rows), vulnerable_table(), &ignore);
        assert_eq!(ignored, 3);
        assert!(!f.iter().any(|x| x.key.starts_with("winrar:") || x.key.starts_with("putty:")));
        assert!(!f.iter().any(|x| x.app == "Tailscale"));
    }

    #[test]
    fn alerts_repeat_only_when_the_version_changes() {
        let (programs, _) = sample();
        let (f, _) = analyze(&programs, None, vulnerable_table(), &[]);
        let (fresh, state) = pending_alerts(&BTreeMap::new(), &f);
        assert_eq!(fresh.len(), 3);
        let (again, state2) = pending_alerts(&state, &f);
        assert!(again.is_empty());
        assert_eq!(state, state2);
        let mut upgraded = programs.clone();
        upgraded[0] = app("WinRAR 7.12 (64-bit)", "7.12.0");
        let (f2, _) = analyze(&upgraded, None, vulnerable_table(), &[]);
        let (fresh2, state3) = pending_alerts(&state2, &f2);
        assert_eq!(fresh2.len(), 1);
        assert!(fresh2[0].key.starts_with("winrar:"));
        assert_eq!(fresh2[0].installed, "7.12.0");
        let fixed: Vec<Finding> = f2.into_iter().filter(|x| !x.key.starts_with("putty:")).collect();
        let (_, state4) = pending_alerts(&state3, &fixed);
        assert!(!state4.keys().any(|k| k.starts_with("putty:")));
        let (back, _) = pending_alerts(&state4, &f);
        assert_eq!(back.len(), 2);
    }

    #[test]
    fn checks_run_once_per_interval() {
        let cfg = AppsConfig::default();
        let now = 10_000_000;
        let mut s = State::default();
        assert_eq!(due(&s, &cfg, now, true), Some(WingetUse::Run));
        assert_eq!(due(&s, &cfg, now, false), Some(WingetUse::Cache));
        s.last_winget_unix = now - 3600;
        s.last_scan_unix = now - 3600;
        assert_eq!(due(&s, &cfg, now, true), None);
        s.last_winget_unix = now - 25 * 3600;
        assert_eq!(due(&s, &cfg, now, true), Some(WingetUse::Run));
        assert_eq!(due(&s, &cfg, now, false), None);
        s.last_scan_unix = now - 25 * 3600;
        assert_eq!(due(&s, &cfg, now, false), Some(WingetUse::Cache));
        let off = AppsConfig { winget: false, ..AppsConfig::default() };
        assert_eq!(due(&s, &off, now, true), Some(WingetUse::Cache));
        let disabled = AppsConfig { enabled: false, ..AppsConfig::default() };
        assert_eq!(due(&s, &disabled, now, true), None);
    }

    #[test]
    fn state_and_alerts_round_trip_in_a_scratch_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().to_path_buf())).unwrap();
        let (programs, rows) = sample();
        let (findings, _) = analyze(&programs, Some(&rows), vulnerable_table(), &[]);
        let report = Report { generated_unix: 42, findings, ..Report::default() };
        let cfg = AppsConfig::default();
        assert_eq!(record(&home, &cfg, &report), report.critical());
        assert_eq!(record(&home, &cfg, &report), 0);
        let alerts = crate::alerts::recent(&home, 50);
        assert_eq!(alerts.iter().filter(|a| a.kind == ALERT_KIND && a.level == "warning").count(), report.critical());
        let st = State::load(&home);
        assert_eq!(st.last_scan_unix, 42);
        assert_eq!(st.report.unwrap().findings.len(), report.findings.len());
        let mut s = State { winget_rows: rows.clone(), winget_rows_unix: 1_000, ..State::default() };
        assert!(s.cached_rows(1_000 + WINGET_CACHE_SECS).is_some());
        assert!(s.cached_rows(1_001 + WINGET_CACHE_SECS).is_none());
        s.winget_rows_unix = 0;
        assert!(s.cached_rows(5).is_none());
    }

    #[test]
    fn defaults_are_on_and_daily() {
        let c = AppsConfig::default();
        assert!(c.enabled && c.winget && c.alert);
        assert_eq!(c.check_interval_hours, 24);
        let parsed: AppsConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed.check_interval_hours, 24);
    }

    #[test]
    fn reading_the_real_inventory_is_read_only_and_quick() {
        let started = Instant::now();
        let programs = inventory();
        assert!(started.elapsed() < Duration::from_secs(10));
        let _ = analyze(&programs, None, vulnerable_table(), &[]);
    }
}
