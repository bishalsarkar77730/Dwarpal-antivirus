pub mod enumerate;
pub mod lists;
pub mod risk;

use crate::alerts;
use crate::config::{Config, Home};
use crate::detection::Scanner;
use crate::protection::idlescan::{self, Blocker, IdleScanConfig, Inputs, Probe};
use crate::protection::Quarantine;
use crate::util::{read_json, write_json_atomic};
use anyhow::{bail, Context, Result};
use log::{debug, info, warn};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::io::Write;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use walkdir::WalkDir;

pub use enumerate::Locations;
pub use lists::KnownBad;

pub const ALERT_KIND: &str = "extension";
const STATE_FILE: &str = "extensions-state.json";
const CACHE_FILE: &str = "extensions-cache.json";
const START_DELAY: Duration = Duration::from_secs(600);
const DUE_CHECK: Duration = Duration::from_secs(1800);
const WAIT_CHECK: Duration = Duration::from_secs(60);
const PAUSE_POLL: Duration = Duration::from_secs(5);
const IDLE_MINUTES: u64 = 5;
const MIN_CPU_PERCENT: u32 = 25;
const OVERDUE_GRACE_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ExtensionsConfig {
    pub enabled: bool,
    pub scan_interval_hours: u64,
    pub update_lists: bool,
    pub list_update_hours: u64,
    pub scan_code: bool,
    pub warn_score: u32,
    pub info_score: u32,
    pub alert_warnings: bool,
    pub ignore: Vec<String>,
    pub trusted_publishers: Vec<String>,
}

impl Default for ExtensionsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            scan_interval_hours: 168,
            update_lists: true,
            list_update_hours: 168,
            scan_code: true,
            warn_score: 60,
            info_score: 35,
            alert_warnings: true,
            ignore: vec![],
            trusted_publishers: [
                "ms-python",
                "ms-vscode",
                "ms-vscode-remote",
                "ms-toolsai",
                "ms-dotnettools",
                "ms-azuretools",
                "ms-edgedevtools",
                "ms-windows-ai-studio",
                "github",
                "vscjava",
                "redhat",
                "eamodio",
                "dbaeumer",
                "esbenp",
                "golang",
                "rust-lang",
                "visualstudioexptteam",
                "vscodevim",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Chromium,
    Firefox,
    Editor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Store,
    OffStore,
    Unpacked,
    CommandLine,
    Policy,
    PolicyStore,
    External,
    Vsix,
    Builtin,
    Unknown,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Store => "store",
            Source::OffStore => "off-store",
            Source::Unpacked => "unpacked",
            Source::CommandLine => "command line",
            Source::Policy => "policy",
            Source::PolicyStore => "policy (store)",
            Source::External => "other program",
            Source::Vsix => "vsix file",
            Source::Builtin => "built-in",
            Source::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Extension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub app: String,
    pub family: Family,
    pub profile: String,
    pub path: PathBuf,
    pub enabled: Option<bool>,
    pub source: Source,
    pub permissions: Vec<String>,
    pub hosts: Vec<String>,
    pub publisher: Option<String>,
    pub developer_mode: bool,
    pub update_url: Option<String>,
    #[serde(skip)]
    pub manifest: serde_json::Value,
    #[serde(skip)]
    pub remove_path: PathBuf,
    #[serde(skip)]
    pub details: Vec<String>,
}

impl Extension {
    pub fn place(&self) -> String {
        if self.profile.is_empty() {
            self.app.clone()
        } else {
            format!("{} ({})", self.app, self.profile)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Warning,
    Critical,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Info => "review",
            Level::Warning => "warning",
            Level::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtFinding {
    pub id: String,
    pub name: String,
    pub version: String,
    pub app: String,
    pub profile: String,
    pub family: Family,
    pub source: Source,
    pub enabled: Option<bool>,
    pub level: Level,
    pub score: u32,
    pub known_bad: Option<String>,
    pub reasons: Vec<String>,
    pub path: PathBuf,
}

impl ExtFinding {
    pub fn new(ext: &Extension, level: Level, score: u32, known_bad: Option<String>, reasons: Vec<String>) -> Self {
        Self {
            id: ext.id.clone(),
            name: ext.name.clone(),
            version: ext.version.clone(),
            app: ext.app.clone(),
            profile: ext.profile.clone(),
            family: ext.family,
            source: ext.source,
            enabled: ext.enabled,
            level,
            score,
            known_bad,
            reasons,
            path: ext.path.clone(),
        }
    }

    pub fn subject(&self) -> String {
        let place = if self.profile.is_empty() { self.app.clone() } else { format!("{}, {}", self.app, self.profile) };
        format!("{} ({place})", self.name)
    }

    fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.app,
            self.profile,
            self.id.to_ascii_lowercase(),
            self.version,
            self.level.label()
        )
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ListInfo {
    pub chrome_entries: usize,
    pub vscode_entries: usize,
    pub updated: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanReport {
    pub extensions: usize,
    pub findings: Vec<ExtFinding>,
    pub lists: ListInfo,
    pub notes: Vec<String>,
    pub millis: u64,
}

impl ScanReport {
    pub fn count(&self, level: Level) -> usize {
        self.findings.iter().filter(|f| f.level == level).count()
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ScanOptions {
    pub offline: bool,
}

pub fn db_dir(home: &Home, cfg: &Config) -> PathBuf {
    crate::detection::db_dir(home, &cfg.detection)
}

fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

fn fmt_unix(secs: u64) -> Option<String> {
    (secs > 0)
        .then(|| chrono::DateTime::from_timestamp(secs as i64, 0))
        .flatten()
        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
}

pub fn load_lists(home: &Home, cfg: &Config, opts: ScanOptions, notes: &mut Vec<String>) -> KnownBad {
    let db = db_dir(home, cfg);
    if cfg.extensions.update_lists && !opts.offline && lists::stale(&db, cfg.extensions.list_update_hours) {
        match lists::refresh(&db) {
            Ok(st) => info!("extension known-bad lists updated: {} browser, {} editor entries", st.chrome, st.vscode),
            Err(e) => {
                warn!("could not update the extension known-bad lists: {e:#}");
                notes.push(format!("known-bad lists not updated ({e:#}); using the copy on disk"));
            }
        }
    }
    KnownBad::load(&db)
}

pub fn list_info(kb: &KnownBad) -> ListInfo {
    let (c, v) = kb.counts();
    ListInfo {
        chrome_entries: c,
        vscode_entries: v,
        updated: fmt_unix(kb.state.updated_unix),
        last_error: kb.state.last_error.clone(),
    }
}

fn sort_findings(findings: &mut [ExtFinding]) {
    findings.sort_by(|a, b| b.level.cmp(&a.level).then(b.score.cmp(&a.score)).then(a.name.cmp(&b.name)));
}

pub fn assess_all(exts: &[Extension], kb: &KnownBad, engine: &risk::Engine, cfg: &ExtensionsConfig) -> Vec<ExtFinding> {
    let mut findings: Vec<ExtFinding> = exts.par_iter().filter_map(|e| engine.assess(e, kb, cfg)).collect();
    sort_findings(&mut findings);
    findings
}

pub fn assess_gated(
    exts: &[Extension],
    kb: &KnownBad,
    engine: &risk::Engine,
    cfg: &ExtensionsConfig,
    gate: &mut dyn FnMut() -> ControlFlow<()>,
) -> Option<Vec<ExtFinding>> {
    let mut findings = Vec::new();
    for e in exts {
        if gate().is_break() {
            return None;
        }
        findings.extend(engine.assess(e, kb, cfg));
    }
    sort_findings(&mut findings);
    Some(findings)
}

pub fn scan_at(home: &Home, cfg: &Config, loc: &Locations, opts: ScanOptions) -> ScanReport {
    scan_with(home, cfg, loc, opts, None).unwrap_or_default()
}

pub fn scan_with(
    home: &Home,
    cfg: &Config,
    loc: &Locations,
    opts: ScanOptions,
    gate: Option<&mut dyn FnMut() -> ControlFlow<()>>,
) -> Option<ScanReport> {
    let start = Instant::now();
    let mut notes = Vec::new();
    let kb = load_lists(home, cfg, opts, &mut notes);
    let exts = enumerate::all(loc);
    let (h, c) = (home.clone(), cfg.clone());
    let cache_path = home.secure_path(CACHE_FILE);
    let cache: risk::CodeCache = read_json(&cache_path).unwrap_or_default();
    let engine = risk::Engine::new(None, cfg.extensions.scan_code)
        .with_cache(cache)
        .with_scanner_loader(move || Scanner::new(&h, &c).map_err(|e| format!("{e:#}")));
    let findings = match gate {
        Some(gate) => assess_gated(&exts, &kb, &engine, &cfg.extensions, gate),
        None => Some(assess_all(&exts, &kb, &engine, &cfg.extensions)),
    };
    let cache = if findings.is_some() { engine.cache() } else { engine.merged_cache() };
    if let Err(e) = write_json_atomic(&cache_path, &cache) {
        warn!("could not save the extension scan cache: {e:#}");
    }
    if let Some(e) = engine.scanner_error() {
        notes.push(format!("malware signatures unavailable ({e}); only extension rules were used"));
    }
    let findings = findings?;
    Some(ScanReport {
        extensions: exts.len(),
        findings,
        lists: list_info(&kb),
        notes,
        millis: start.elapsed().as_millis() as u64,
    })
}

pub fn scan(home: &Home, cfg: &Config, opts: ScanOptions) -> ScanReport {
    scan_at(home, cfg, &Locations::current(), opts)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanState {
    pub last_scan_unix: u64,
    pub extensions: usize,
    pub critical: usize,
    pub warnings: usize,
    pub alerted: BTreeSet<String>,
}

impl ScanState {
    pub fn path(home: &Home) -> PathBuf {
        home.root.join(STATE_FILE)
    }

    pub fn load(home: &Home) -> Self {
        read_json(&Self::path(home)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) {
        if let Err(e) = write_json_atomic(&Self::path(home), self) {
            warn!("could not save extension scan state: {e:#}");
        }
    }
}

pub fn record(home: &Home, cfg: &ExtensionsConfig, report: &ScanReport) -> usize {
    let mut state = ScanState::load(home);
    let mut current = BTreeSet::new();
    let mut raised = 0;
    for f in &report.findings {
        let level = match f.level {
            Level::Critical => "critical",
            Level::Warning if cfg.alert_warnings => "warning",
            _ => continue,
        };
        let key = f.key();
        current.insert(key.clone());
        if state.alerted.contains(&key) {
            continue;
        }
        let action = if f.known_bad.is_some() {
            format!(" Remove it with `dwarpal extensions remove {}` after closing {}.", f.id, f.app)
        } else {
            " Review it in the extensions page and remove it if you don't recognise it.".to_string()
        };
        let detail = format!("{}.{action}", f.reasons.join("; "));
        alerts::record_kind(home, ALERT_KIND, level, &f.subject(), &detail, None);
        raised += 1;
    }
    state.alerted = current;
    state.last_scan_unix = unix_now();
    state.extensions = report.extensions;
    state.critical = report.count(Level::Critical);
    state.warnings = report.count(Level::Warning);
    state.save(home);
    raised
}

#[derive(Debug, Clone, Serialize)]
pub struct Removed {
    pub id: String,
    pub name: String,
    pub app: String,
    pub profile: String,
    pub path: PathBuf,
    pub quarantine_id: String,
    pub note: Option<String>,
}

fn zip_folder(src: &Path) -> Result<Vec<u8>> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for e in WalkDir::new(src).follow_links(false) {
        let e = e?;
        let rel = e.path().strip_prefix(src).unwrap_or(e.path()).to_string_lossy().replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        if e.file_type().is_dir() {
            zip.add_directory(format!("{rel}/"), opts)?;
        } else if e.file_type().is_file() {
            zip.start_file(rel, opts)?;
            zip.write_all(&crate::platform::safepath::read_no_follow(e.path())?)?;
        }
    }
    Ok(zip.finish()?.into_inner())
}

fn quarantine_path(home: &Home, ext: &Extension, threat: &str) -> Result<String> {
    let target = &ext.remove_path;
    let q = Quarantine::new(home);
    if target.is_file() {
        return Ok(q.isolate(target, threat)?.id);
    }
    let name = target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| ext.id.clone());
    let zip = target.with_file_name(format!("{name}.dwarpal-removed.zip"));
    let entry = q.isolate_bytes(&zip, zip_folder(target)?, threat)?;
    crate::platform::safepath::remove_dir_all(target, crate::platform::safepath::Area::UserData).with_context(
        || format!("{} was quarantined as {} but its folder could not be deleted", target.display(), entry.id),
    )?;
    Ok(entry.id)
}

pub fn remove_at(
    home: &Home,
    cfg: &Config,
    loc: &Locations,
    id: &str,
    running: &HashSet<String>,
    opts: ScanOptions,
) -> Result<Vec<Removed>> {
    let mut notes = Vec::new();
    let kb = load_lists(home, cfg, opts, &mut notes);
    let matches: Vec<Extension> =
        enumerate::all(loc).into_iter().filter(|e| e.id.eq_ignore_ascii_case(id.trim())).collect();
    if matches.is_empty() {
        bail!("no installed browser or editor extension has the id `{id}`; see `dwarpal extensions list`");
    }
    let bad_of = |e: &Extension| match e.family {
        Family::Chromium => kb.chrome(&e.id).cloned(),
        Family::Editor => kb.vscode(&e.id).cloned(),
        Family::Firefox => None,
    };
    if matches.iter().all(|e| bad_of(e).is_none()) {
        bail!(
            "`{id}` is not on a known-bad list, so Dwarpal will not remove it. If you don't want it, remove it from \
             the browser's or editor's extensions page."
        );
    }
    let mut blocked: Vec<&str> = matches
        .iter()
        .filter(|e| bad_of(e).is_some())
        .filter(|e| enumerate::exe_for(&e.app).is_some_and(|x| running.contains(x)))
        .map(|e| e.app.as_str())
        .collect();
    blocked.dedup();
    if !blocked.is_empty() {
        bail!(
            "close {} first (every window, and any background app in the system tray), then run this again",
            blocked.join(" and ")
        );
    }
    let mut removed = Vec::new();
    for ext in &matches {
        let Some(bad) = bad_of(ext) else { continue };
        let threat = format!("Extension.{}:{} ({})", ext.app.replace(' ', ""), ext.id, bad.reason);
        let qid = quarantine_path(home, ext, &threat)?;
        let note = match ext.source {
            Source::Policy | Source::PolicyStore => Some(format!(
                "a policy forces this extension on, so {} may reinstall it; check its policy page (chrome://policy or edge://policy)",
                ext.app
            )),
            Source::External => Some("another program installed this extension; scan the PC for adware".into()),
            _ => None,
        };
        alerts::record_kind(
            home,
            ALERT_KIND,
            "critical",
            &format!("{} ({})", ext.name, ext.place()),
            &format!("known-bad extension removed and quarantined ({})", bad.reason),
            Some(&qid),
        );
        removed.push(Removed {
            id: ext.id.clone(),
            name: ext.name.clone(),
            app: ext.app.clone(),
            profile: ext.profile.clone(),
            path: ext.remove_path.clone(),
            quarantine_id: qid,
            note,
        });
    }
    Ok(removed)
}

pub fn remove(home: &Home, cfg: &Config, id: &str) -> Result<Vec<Removed>> {
    let running = crate::platform::perf::running_process_names();
    remove_at(home, cfg, &Locations::current(), id, &running, ScanOptions::default())
}

fn locations_for(cfg: &Config) -> Locations {
    if crate::platform::service::in_service_mode() {
        Locations::for_user(&cfg.service)
    } else {
        Locations::current()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    Starting,
    NotDue,
    Blocked(Blocker),
}

pub fn start_decision(
    since_start: Duration,
    uptime: Duration,
    age_secs: u64,
    interval_secs: u64,
    max_cpu: u32,
    inputs: &Inputs,
) -> Result<(), Hold> {
    if since_start < START_DELAY || uptime < START_DELAY {
        return Err(Hold::Starting);
    }
    if age_secs < interval_secs {
        return Err(Hold::NotDue);
    }
    let light = IdleScanConfig {
        idle_minutes: IDLE_MINUTES,
        require_ac_power: false,
        max_cpu_percent: max_cpu,
        ..IdleScanConfig::default()
    };
    match idlescan::decide(&light, inputs, false) {
        Ok(()) => Ok(()),
        Err(Blocker::UserActive(_)) if age_secs >= interval_secs.saturating_add(OVERDUE_GRACE_SECS) => {
            match inputs.cpu_busy {
                Some(p) if p <= max_cpu => Ok(()),
                Some(p) => Err(Hold::Blocked(Blocker::CpuBusy(p))),
                None => Err(Hold::Blocked(Blocker::CpuUnknown)),
            }
        }
        Err(b) => Err(Hold::Blocked(b)),
    }
}

fn pause_while_gaming(home: &Home, probe: &mut Probe) -> ControlFlow<()> {
    let mut paused = false;
    loop {
        if crate::platform::service::stop_requested(home) {
            return ControlFlow::Break(());
        }
        if !probe.gaming() {
            if paused {
                info!("game closed - resuming the extension scan");
            }
            return ControlFlow::Continue(());
        }
        if !paused {
            info!("game detected - pausing the extension scan");
            paused = true;
        }
        std::thread::sleep(PAUSE_POLL);
    }
}

pub fn guard(home: Home) {
    if let Ok(cfg) = home.load_config() {
        if cfg.performance.background_priority {
            crate::platform::perf::enter_thread_background();
        }
    }
    let started = Instant::now();
    let mut probe: Option<Probe> = None;
    let mut next_check = started + START_DELAY;
    let mut last_hold: Option<Hold> = None;
    loop {
        if crate::platform::service::stop_requested(&home) {
            return;
        }
        std::thread::sleep(Duration::from_secs(5));
        if Instant::now() < next_check {
            continue;
        }
        next_check = Instant::now() + DUE_CHECK;
        let Ok(cfg) = home.load_config() else { continue };
        if !cfg.extensions.enabled {
            continue;
        }
        let state = ScanState::load(&home);
        let interval = cfg.extensions.scan_interval_hours.max(1) * 3600;
        let age = unix_now().saturating_sub(state.last_scan_unix);
        if age < interval {
            continue;
        }
        let probe = probe.get_or_insert_with(|| Probe::new(&home, &cfg.performance));
        let inputs = probe.inputs();
        let max_cpu = cfg.idle_scan.max_cpu_percent.max(MIN_CPU_PERCENT);
        match start_decision(started.elapsed(), crate::platform::perf::uptime(), age, interval, max_cpu, &inputs) {
            Ok(()) => last_hold = None,
            Err(hold) => {
                if last_hold != Some(hold) {
                    debug!("extension scan is due but waits: {hold:?}");
                    last_hold = Some(hold);
                }
                next_check = Instant::now() + WAIT_CHECK;
                continue;
            }
        }
        let loc = locations_for(&cfg);
        let mut gate = || pause_while_gaming(&home, probe);
        let background = cfg.performance.background_priority;
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .thread_name(|_| "extension-scan".into())
            .start_handler(move |_| {
                if background {
                    crate::platform::perf::enter_thread_background();
                }
            })
            .build();
        let report = match pool {
            Ok(p) => p.install(|| scan_with(&home, &cfg, &loc, ScanOptions::default(), Some(&mut gate))),
            Err(_) => scan_with(&home, &cfg, &loc, ScanOptions::default(), Some(&mut gate)),
        };
        crate::platform::perf::trim_memory();
        let Some(report) = report else {
            info!("extension scan stopped before it finished; it continues from its cache next time");
            next_check = Instant::now() + WAIT_CHECK;
            continue;
        };
        let raised = record(&home, &cfg.extensions, &report);
        info!(
            "extension scan: {} extensions, {} critical, {} warnings, {} new alerts in {} ms",
            report.extensions,
            report.count(Level::Critical),
            report.count(Level::Warning),
            raised,
            report.millis
        );
    }
}

#[cfg(test)]
mod tests;
