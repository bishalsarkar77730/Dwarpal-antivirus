pub mod cmdline;
pub mod launch;
pub mod proc;
pub mod rules;
pub mod runguard;
pub mod safety;
pub mod source;
mod techniques;

use crate::alerts;
use crate::config::{Config, Home};
use crate::platform;
use crate::protection::persistence::trust;
use crate::protection::Quarantine;
use crate::util::{self, read_json, write_json_atomic};
use anyhow::{bail, Result};
use launch::{Finding, Job, LaunchGuard, Places};
use log::{debug, error, info, warn};
use proc::{Op, Outcome};
use rules::{plain_path, Action, Engine, Env, Hit, Proc, Rule, Severity};
use safety::{hands_off, Guardrails, Identity};
use serde::{Deserialize, Serialize};
use source::{flush_every, Beat, Games, Kind, Source, Start};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const ALERT_KIND: &str = "behavior";
pub const NEEDS_SERVICE: &str = "needs the Dwarpal service";
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
const RATE_WINDOW: Duration = Duration::from_secs(10 * 60);
const RELOAD_EVERY: Duration = Duration::from_secs(30);
const MAX_CMDLINE: usize = 2000;
const LOG_CMDLINE: usize = 300;
const LOG_ONLY_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
const PACE_EVERY: Duration = Duration::from_secs(3);
const LISTEN_FOR: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AllowEntry {
    pub rule: String,
    pub image: String,
}

fn file_name_of(path: &str) -> String {
    let p = plain_path(path);
    p.rsplit(['\\', '/']).next().unwrap_or(&p).to_string()
}

impl AllowEntry {
    pub fn matches(&self, rule: &str, p: &Proc) -> bool {
        let want = plain_path(self.image.trim().trim_matches('"'));
        if want.is_empty() || !(self.rule == "*" || self.rule.eq_ignore_ascii_case(rule)) {
            return false;
        }
        let hit = |path: &str| {
            let have = plain_path(path);
            !have.is_empty() && (have == want || (!want.contains('\\') && file_name_of(&have) == want))
        };
        hit(&p.image) || hit(&p.parent_image)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BehaviorConfig {
    pub enabled: bool,
    pub kill: bool,
    pub launch_guard: bool,
    pub guard_downloads: bool,
    pub guard_temp: bool,
    pub guard_usb: bool,
    pub guard_desktop: bool,
    pub scan_timeout_ms: u64,
    pub allow: Vec<AllowEntry>,
    pub disabled_rules: Vec<String>,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            kill: true,
            launch_guard: true,
            guard_downloads: true,
            guard_temp: true,
            guard_usb: true,
            guard_desktop: false,
            scan_timeout_ms: 3000,
            allow: vec![],
            disabled_rules: vec![],
        }
    }
}

impl BehaviorConfig {
    pub fn guarded_places(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (on, name) in [
            (self.guard_downloads, "Downloads"),
            (self.guard_temp, "Temp"),
            (self.guard_usb, "USB drives"),
            (self.guard_desktop, "Desktop"),
        ] {
            if on {
                out.push(name);
            }
        }
        out
    }

    pub fn is_allowed(&self, rule: &str, p: &Proc) -> bool {
        self.allow.iter().any(|a| a.matches(rule, p))
    }
}

pub fn log_path(home: &Home) -> PathBuf {
    home.secure_path("behavior-log.jsonl")
}

pub fn status_path(home: &Home) -> PathBuf {
    home.secure_path("behavior-status.json")
}

pub fn rules_path(home: &Home) -> PathBuf {
    home.secure_path("behavior-rules.json")
}

pub fn extra_rules(home: &Home) -> Vec<Rule> {
    let path = rules_path(home);
    if !path.exists() {
        return vec![];
    }
    match read_json::<Vec<Rule>>(&path) {
        Ok(list) => list,
        Err(e) => {
            warn!("behavior: ignoring {}: {e:#}", path.display());
            vec![]
        }
    }
}

pub fn all_rules(home: &Home) -> Vec<Rule> {
    let mut list = rules::builtin();
    for r in extra_rules(home) {
        list.retain(|b| !b.id.eq_ignore_ascii_case(&r.id));
        list.push(r);
    }
    list
}

pub fn engine_for(home: &Home, cfg: &Config) -> Engine {
    Engine::new(all_rules(home), &cfg.behavior.disabled_rules)
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogEntry {
    pub time: String,
    pub rule: String,
    pub title: String,
    pub explain: String,
    pub severity: String,
    pub action: String,
    pub pid: u32,
    pub image: String,
    pub parent: String,
    pub chain: String,
    pub cmdline: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cmdline_sha256: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine_id: Option<String>,
}

pub fn short_cmdline(cmdline: &str) -> String {
    let mut out: String = cmdline.chars().take(LOG_CMDLINE).collect();
    if out.len() < cmdline.len() {
        out.push('\u{2026}');
    }
    out
}

pub fn cmdline_hash(cmdline: &str) -> String {
    if cmdline.is_empty() {
        String::new()
    } else {
        util::sha256_bytes(cmdline.as_bytes())
    }
}

pub fn recent_log(home: &Home, limit: usize) -> Vec<LogEntry> {
    let Ok(text) = std::fs::read_to_string(log_path(home)) else { return vec![] };
    let all: Vec<LogEntry> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let skip = all.len().saturating_sub(limit);
    all.into_iter().skip(skip).collect()
}

fn append_log(home: &Home, entry: &LogEntry) {
    use crate::platform::safepath::{self, Area};
    let path = log_path(home);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        let rotated = path.with_extension("jsonl.1");
        if safepath::privileged() {
            let _ = safepath::rename(&path, &rotated, Area::Anywhere);
        } else {
            let _ = std::fs::rename(&path, rotated);
        }
    }
    if let Ok(line) = serde_json::to_string(entry) {
        if let Err(e) = safepath::append_line(&path, &line) {
            debug!("behavior: log not written: {e:#}");
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Runtime {
    pub active: bool,
    pub message: String,
    pub source: String,
    pub pid: u32,
    pub started: String,
    pub updated_unix: u64,
    pub events: u64,
    pub matched: u64,
    pub stopped: u64,
    pub quarantined: u64,
    pub alerts: u64,
    pub suspended: u64,
    pub checked: u64,
    pub dropped: u64,
}

impl Runtime {
    pub fn fresh(&self, now_unix: u64) -> bool {
        now_unix.saturating_sub(self.updated_unix) <= 15 * 60
    }
}

pub fn load_runtime(home: &Home) -> Option<Runtime> {
    read_json(&status_path(home)).ok()
}

fn save_runtime(home: &Home, rt: &mut Runtime) {
    rt.updated_unix = unix_now();
    if let Err(e) = write_json_atomic(&status_path(home), rt) {
        debug!("behavior status not saved: {e:#}");
    }
}

#[derive(Debug, Default)]
pub struct Stats {
    pub events: AtomicU64,
    pub matched: AtomicU64,
    pub stopped: AtomicU64,
    pub quarantined: AtomicU64,
    pub alerts: AtomicU64,
    pub suspended: AtomicU64,
    pub checked: AtomicU64,
}

impl Stats {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn copy_into(&self, rt: &mut Runtime) {
        rt.events = self.events.load(Ordering::Relaxed);
        rt.matched = self.matched.load(Ordering::Relaxed);
        rt.stopped = self.stopped.load(Ordering::Relaxed);
        rt.quarantined = self.quarantined.load(Ordering::Relaxed);
        rt.alerts = self.alerts.load(Ordering::Relaxed);
        rt.suspended = self.suspended.load(Ordering::Relaxed);
        rt.checked = self.checked.load(Ordering::Relaxed);
    }
}

#[derive(Debug, Default)]
pub struct Limiter {
    seen: HashMap<String, Instant>,
}

impl Limiter {
    pub fn allow(&mut self, key: &str, now: Instant, window: Duration) -> bool {
        if self.seen.len() > 1000 {
            self.seen.retain(|_, t| now.duration_since(*t) < window);
            if self.seen.len() > 4096 {
                self.seen.clear();
            }
        }
        match self.seen.get(key) {
            Some(t) if now.duration_since(*t) < window => false,
            _ => {
                self.seen.insert(key.to_string(), now);
                true
            }
        }
    }
}

#[derive(Debug)]
pub struct Reporter {
    home: Home,
    limiter: Mutex<Limiter>,
    logged: Mutex<Limiter>,
    pub stats: Stats,
    auto_quarantine: AtomicBool,
}

impl Reporter {
    pub fn new(home: &Home, auto_quarantine: bool) -> Self {
        Self {
            home: home.clone(),
            limiter: Mutex::new(Limiter::default()),
            logged: Mutex::new(Limiter::default()),
            stats: Stats::default(),
            auto_quarantine: AtomicBool::new(auto_quarantine),
        }
    }

    pub fn record(&self, entry: &LogEntry, level: Option<&str>) {
        let Some(level) = level else {
            let key = format!("{}|{}|{}", entry.rule, entry.parent.to_lowercase(), entry.cmdline_sha256);
            let fresh = self.logged.lock().map(|mut l| l.allow(&key, Instant::now(), LOG_ONLY_WINDOW)).unwrap_or(true);
            if fresh {
                append_log(&self.home, entry);
            } else {
                debug!("behavior: {} already logged for this command in the last 24 hours", entry.rule);
            }
            return;
        };
        append_log(&self.home, entry);
        let key = format!("{}|{}|{}", entry.rule, entry.image.to_lowercase(), entry.parent.to_lowercase());
        let fresh = self.limiter.lock().map(|mut l| l.allow(&key, Instant::now(), RATE_WINDOW)).unwrap_or(true);
        if !fresh {
            debug!("behavior: alert for {} suppressed (same alert in the last 10 minutes)", entry.rule);
            return;
        }
        Stats::bump(&self.stats.alerts);
        let subject = if entry.image.is_empty() { entry.title.clone() } else { entry.image.clone() };
        alerts::record_kind(&self.home, ALERT_KIND, level, &subject, &entry.detail, entry.quarantine_id.as_deref());
    }

    fn quarantine(&self, path: &str, threat: &str) -> Result<String> {
        let q = Quarantine::new(&self.home).isolate(Path::new(path), threat)?;
        Stats::bump(&self.stats.quarantined);
        Ok(q.id)
    }
}

impl launch::Sink for Reporter {
    fn bad(&self, f: Finding) {
        Stats::bump(&self.stats.checked);
        let image = f.job.proc.image.clone();
        let mut done = vec![kill_text(f.killed, f.was_suspended)];
        if f.killed.ok() {
            Stats::bump(&self.stats.stopped);
        }
        let mut qid = None;
        if self.auto_quarantine.load(Ordering::Relaxed) {
            match self.quarantine(&image, &f.threat) {
                Ok(id) => {
                    done.push("The file was moved to quarantine.".into());
                    qid = Some(id);
                }
                Err(e) => done.push(format!("The file could not be quarantined: {e:#}")),
            }
        } else {
            done.push("Automatic quarantine is off, so the file was left in place.".into());
        }
        let title = "A new program was stopped as soon as it started";
        let explain = format!(
            "Dwarpal paused this unsigned program from {} the moment it started, scanned it and found {}.",
            f.job.location, f.threat
        );
        warn!("behavior: launch guard stopped {image}: {}", f.threat);
        let entry = LogEntry {
            time: util::now(),
            rule: launch::RULE_ID.into(),
            title: title.into(),
            explain: explain.clone(),
            severity: Severity::Critical.label().into(),
            action: if qid.is_some() { "stopped and quarantined".into() } else { "stopped".into() },
            pid: f.job.ident.pid,
            image: image.clone(),
            parent: f.job.proc.parent_image.clone(),
            chain: f.job.chain.clone(),
            cmdline: short_cmdline(&f.job.proc.cmdline),
            cmdline_sha256: cmdline_hash(&f.job.proc.cmdline),
            detail: detail(title, &explain, &done.join(" "), &f.job.chain, &f.job.proc.cmdline, launch::RULE_ID),
            quarantine_id: qid,
        };
        self.record(&entry, Some("critical"));
    }

    fn listed(&self, job: &Job, why: &str) {
        Stats::bump(&self.stats.checked);
        let image = &job.proc.image;
        warn!("behavior: launch guard let {image} run with a warning ({why})");
        let detail = format!("suspicious (score {}): {why}", crate::detection::scanner::LISTED_SCORE);
        let known = crate::alerts::recent(&self.home, usize::MAX);
        if !known.iter().any(|a| a.subject.eq_ignore_ascii_case(image) && a.detail == detail) {
            crate::alerts::record_kind(&self.home, "suspicious", "warning", image, &detail, None);
        }
    }

    fn resumed(&self, job: &Job, why: &str) {
        Stats::bump(&self.stats.checked);
        debug!("behavior: launch guard let {} run ({why})", job.proc.image);
    }
}

fn kill_text(o: Outcome, suspended: bool) -> String {
    match o {
        Outcome::Done if suspended => "Dwarpal stopped it before it could run.".into(),
        Outcome::Done => "Dwarpal stopped it.".into(),
        Outcome::Gone => "It had already finished, so there was nothing to stop.".into(),
        Outcome::Mismatch => "Its process ID now belongs to another program, so nothing was stopped.".into(),
        Outcome::Denied => "Windows didn't let Dwarpal stop it.".into(),
    }
}

fn detail(title: &str, explain: &str, done: &str, chain: &str, cmdline: &str, rule: &str) -> String {
    let mut out = format!("{title}. {done}\n\n{explain}");
    if !chain.is_empty() {
        out.push_str(&format!("\n\nStarted by: {chain}"));
    }
    if !cmdline.is_empty() {
        out.push_str(&format!("\nCommand line: {}", short_cmdline(cmdline)));
        out.push_str(&format!("\nCommand line SHA-256: {}", cmdline_hash(cmdline)));
    }
    out.push_str(&format!("\nRule: {rule}"));
    out
}

#[derive(Debug, Default)]
pub struct RealEnv {
    sigs: HashMap<String, (u64, Option<SystemTime>, Option<String>)>,
    root: String,
}

impl RealEnv {
    pub fn new() -> Self {
        Self { sigs: HashMap::new(), root: rules::system_root_of(&std::env::var("SystemRoot").unwrap_or_default()) }
    }
}

impl Env for RealEnv {
    fn signer(&mut self, path: &str) -> Option<String> {
        let key = plain_path(path);
        let meta = std::fs::metadata(path).ok()?;
        let (len, modified) = (meta.len(), meta.modified().ok());
        if let Some((l, m, s)) = self.sigs.get(&key) {
            if *l == len && *m == modified {
                return s.clone();
            }
        }
        if self.sigs.len() > 1024 {
            self.sigs.clear();
        }
        let signer = match trust::verify(Path::new(path)) {
            trust::Signature::Signed { signer, .. } => Some(signer),
            _ => None,
        };
        self.sigs.insert(key, (len, modified, signer.clone()));
        signer
    }

    fn read_text(&mut self, path: &str) -> Option<String> {
        let p = Path::new(path);
        if !p.is_absolute() || std::fs::metadata(p).ok()?.len() > 256 * 1024 {
            return None;
        }
        std::fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    fn system_root(&self) -> String {
        self.root.clone()
    }
}

#[derive(Debug, Clone, Default)]
struct Node {
    ppid: u32,
    created: u64,
    image: String,
    cmdline: String,
    seen: Option<Instant>,
}

#[derive(Debug, Default)]
struct Tracker {
    nodes: HashMap<u32, Node>,
}

impl Tracker {
    fn node(&mut self, pid: u32) -> Option<Node> {
        if pid <= 4 {
            return None;
        }
        if let Some(n) = self.nodes.get(&pid).filter(|n| !reused(pid, n)) {
            return Some(n.clone());
        }
        if let Some(image) = untouchable(pid) {
            let node = Node { image, seen: Some(Instant::now()), ..Node::default() };
            self.nodes.insert(pid, node.clone());
            return Some(node);
        }
        let info = proc::query(pid)?;
        let node = Node {
            ppid: info.ppid,
            created: info.created,
            image: info.image,
            cmdline: info.cmdline.chars().take(MAX_CMDLINE).collect(),
            seen: Some(Instant::now()),
        };
        self.nodes.insert(pid, node.clone());
        Some(node)
    }

    fn parent_of(&mut self, child_created: u64, ppid: u32) -> Option<Node> {
        let n = self.node(ppid)?;
        (n.created == 0 || child_created == 0 || n.created <= child_created).then_some(n)
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.nodes.retain(|pid, n| {
            n.seen.is_some_and(|s| now.duration_since(s) < Duration::from_secs(120))
                || (!hands_off(&n.image) && platform::process_alive(*pid))
        });
    }
}

fn reused(pid: u32, known: &Node) -> bool {
    match proc::image_path(pid) {
        Some(now) if spared(&now, proc::removable_drive, signed_file) => plain_path(&now) != plain_path(&known.image),
        _ => proc::created_at(pid).is_some_and(|c| c != known.created),
    }
}

fn spared(path: &str, removable: impl Fn(char) -> bool, signed: impl Fn(&str) -> bool) -> bool {
    let b = path.as_bytes();
    let drive = (b.len() > 2 && b[1] == b':' && b[0].is_ascii_alphabetic()).then(|| b[0] as char);
    drive.is_some() && hands_off(path) && !rules::in_risky_dir(path) && !drive.is_some_and(removable) && signed(path)
}

const SIGNED_SLOTS: usize = 64;

fn signed_file(path: &str) -> bool {
    static KNOWN: Mutex<Vec<(String, Option<SystemTime>, bool)>> = Mutex::new(Vec::new());
    let key = plain_path(path);
    let changed = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, _, signed)) = known.iter().find(|(k, c, _)| *k == key && *c == changed) {
        return *signed;
    }
    let signed = crate::protection::persistence::trust::verify(Path::new(path)).is_signed();
    known.retain(|(k, _, _)| *k != key);
    if known.len() >= SIGNED_SLOTS {
        known.remove(0);
    }
    known.push((key, changed, signed));
    signed
}

fn untouchable(pid: u32) -> Option<String> {
    proc::image_path(pid).filter(|p| spared(p, proc::removable_drive, signed_file))
}

pub fn runs_and_exits(name: &str, cmdline: &str) -> bool {
    let words = cmdline::parse(cmdline).words;
    match name {
        "wscript" | "cscript" | "mshta" => true,
        "cmd" => cmdline::has_word(&words, "/c") || cmdline::has_word(&words, "/r"),
        "powershell" | "pwsh" => words.iter().skip(1).any(|w| {
            let flag = w.strip_prefix('/').filter(|s| !s.is_empty());
            flag.is_some_and(|f| "command".starts_with(f) || "file".starts_with(f))
                || cmdline::is_encoded_flag(w)
                || w.ends_with(".ps1")
        }),
        _ => false,
    }
}

fn exe_name(path: &str) -> String {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    if name.is_empty() {
        "unknown".into()
    } else {
        name.to_string()
    }
}

fn fingerprint(cfg: &Config) -> String {
    serde_json::to_string(&(
        &cfg.behavior,
        &cfg.exclude,
        &cfg.trusted,
        cfg.auto_quarantine,
        &cfg.service,
        &cfg.runguard,
        &cfg.performance,
    ))
    .unwrap_or_default()
}

fn launch_exempt(rails: &Guardrails, cfg: &Config, p: &Proc, env: &mut dyn Env) -> bool {
    rails.protected(p, true, env).is_some() || cfg.behavior.is_allowed(launch::RULE_ID, p)
}

fn trusted_hash(cfg: &Config, image: &str) -> bool {
    !cfg.trusted.is_empty()
        && util::sha256_file(Path::new(image)).is_ok_and(|h| cfg.trusted.iter().any(|t| t.eq_ignore_ascii_case(&h)))
}

struct Monitor {
    home: Home,
    cfg: Config,
    engine: Engine,
    rails: Guardrails,
    places: Places,
    env: RealEnv,
    tracker: Tracker,
    reporter: Arc<Reporter>,
    launch: Option<LaunchGuard>,
    removable: HashMap<char, (bool, Instant)>,
    scope: Option<u32>,
    runguard: runguard::RunGuard,
}

impl Monitor {
    fn new(home: &Home, cfg: Config, reporter: Arc<Reporter>) -> Self {
        let mut m = Self {
            home: home.clone(),
            engine: engine_for(home, &cfg),
            rails: Guardrails::current(&cfg.exclude),
            places: Places::from_config(&cfg),
            env: RealEnv::new(),
            tracker: Tracker::default(),
            reporter,
            launch: None,
            removable: HashMap::new(),
            scope: None,
            runguard: runguard::RunGuard::new(home, &cfg),
            cfg,
        };
        m.sync_launch();
        m
    }

    fn pid_in_scope(&mut self, pid: u32, created: u64) -> bool {
        let Some(root) = self.scope else { return true };
        if pid == root {
            return false;
        }
        let (mut ppid, mut child_created) = match self.tracker.nodes.get(&pid) {
            Some(n) => (n.ppid, if created != 0 { created } else { n.created }),
            None => return false,
        };
        for _ in 0..6 {
            if ppid == root {
                return true;
            }
            let Some(n) = self.tracker.parent_of(child_created, ppid) else { return false };
            (ppid, child_created) = (n.ppid, n.created);
        }
        false
    }

    fn sync_launch(&mut self) {
        let want = self.cfg.behavior.launch_guard;
        if want && self.launch.is_none() {
            let timeout = Duration::from_millis(self.cfg.behavior.scan_timeout_ms.clamp(500, 10_000));
            let sink: Arc<dyn launch::Sink> = self.reporter.clone();
            self.launch = Some(LaunchGuard::start(&self.home, timeout, sink));
        } else if !want {
            self.launch = None;
        }
    }

    fn reconfigure(&mut self, cfg: Config) {
        let timeout_changed = cfg.behavior.scan_timeout_ms != self.cfg.behavior.scan_timeout_ms;
        self.engine = engine_for(&self.home, &cfg);
        self.rails = Guardrails::current(&cfg.exclude);
        self.places = Places::from_config(&cfg);
        self.reporter.auto_quarantine.store(cfg.auto_quarantine, Ordering::Relaxed);
        self.runguard.reconfigure(&cfg);
        self.cfg = cfg;
        if timeout_changed {
            self.launch = None;
        }
        self.sync_launch();
    }

    fn removable(&mut self, letter: char) -> bool {
        let key = letter.to_ascii_uppercase();
        if let Some((v, at)) = self.removable.get(&key) {
            if at.elapsed() < Duration::from_secs(30) {
                return *v;
            }
        }
        let v = proc::removable_drive(key);
        self.removable.insert(key, (v, Instant::now()));
        v
    }

    fn resolve(&mut self, s: &Start) -> Option<Proc> {
        let spare = if hands_off(&s.image) { untouchable(s.pid) } else { None };
        let info = if spare.is_some() {
            None
        } else {
            proc::query(s.pid).filter(|i| s.created == 0 || i.created == 0 || i.created == s.created)
        };
        let (image, cmdline, created, ppid) = match &info {
            Some(i) => (
                if i.image.is_empty() { proc::dos_path(&s.image) } else { i.image.clone() },
                i.cmdline.clone(),
                if i.created != 0 { i.created } else { s.created },
                if s.ppid != 0 { s.ppid } else { i.ppid },
            ),
            None => (spare.unwrap_or_else(|| proc::dos_path(&s.image)), String::new(), s.created, s.ppid),
        };
        if image.is_empty() && cmdline.is_empty() {
            return None;
        }
        let parent = self.tracker.parent_of(created, ppid);
        let grandparent = parent.as_ref().and_then(|p| {
            let (c, pp) = (p.created, p.ppid);
            self.tracker.parent_of(c, pp)
        });
        self.tracker.nodes.insert(
            s.pid,
            Node {
                ppid,
                created,
                image: image.clone(),
                cmdline: cmdline.chars().take(MAX_CMDLINE).collect(),
                seen: Some(Instant::now()),
            },
        );
        Some(Proc {
            pid: s.pid,
            ppid,
            created,
            image,
            cmdline,
            parent_image: parent.map(|p| p.image).unwrap_or_default(),
            grandparent_image: grandparent.map(|g| g.image).unwrap_or_default(),
        })
    }

    fn chain(&mut self, p: &Proc) -> String {
        let mut parts = vec![format!("{} ({})", exe_name(&p.image), p.pid)];
        let (mut pid, mut created) = (p.ppid, p.created);
        for _ in 0..3 {
            let Some(n) = self.tracker.parent_of(created, pid) else { break };
            parts.push(format!("{} ({pid})", exe_name(&n.image)));
            (pid, created) = (n.ppid, n.created);
        }
        parts.reverse();
        parts.join(" \u{2192} ")
    }

    fn handle(&mut self, s: Start) {
        Stats::bump(&self.reporter.stats.events);
        if s.pid <= 4 || s.pid == self.rails.own_pid {
            return;
        }
        let Some(p) = self.resolve(&s) else { return };
        if !self.pid_in_scope(p.pid, p.created) {
            return;
        }
        crate::protection::keyboard::launch::note(&p);
        let tracker = &mut self.tracker;
        self.runguard.observe(&p, &self.rails, &mut self.env, &mut |created, ppid| {
            tracker.parent_of(created, ppid).map(|n| (n.ppid, n.created))
        });
        self.launch_check(&p);
        let hits = self.engine.evaluate(&p, &mut self.env);
        if !hits.is_empty() {
            self.respond(&p, &hits);
        }
    }

    fn launch_check(&mut self, p: &Proc) {
        if self.launch.is_none() || p.image.is_empty() || p.created == 0 {
            return;
        }
        let places = self.places.clone();
        let Some(location) = places.classify(&p.image, &mut |c| self.removable(c)) else { return };
        if launch_exempt(&self.rails, &self.cfg, p, &mut self.env) {
            return;
        }
        let path = Path::new(&p.image);
        let Some(guard) = self.launch.as_mut() else { return };
        if !path.is_file() || guard.known_clean(path) || !guard.ensure_running() {
            return;
        }
        let ident = Identity::of(p);
        let suspended = proc::act(&ident, Op::Suspend).ok();
        if suspended {
            Stats::bump(&self.reporter.stats.suspended);
        }
        let chain = self.chain(p);
        if let Some(guard) = self.launch.as_mut() {
            if let Err(job) = guard.submit(Job { ident, proc: p.clone(), chain, location, suspended }) {
                warn!("behavior: the launch check is not running, so {} was let run unchecked", job.proc.image);
            }
        }
    }

    fn entry(&self, p: &Proc, hit: &Hit, action: &str, chain: &str, done: &str) -> LogEntry {
        LogEntry {
            time: util::now(),
            rule: hit.id.clone(),
            title: hit.title.clone(),
            explain: hit.explain.clone(),
            severity: hit.severity.label().into(),
            action: action.into(),
            pid: p.pid,
            image: p.image.clone(),
            parent: p.parent_image.clone(),
            chain: chain.into(),
            cmdline: short_cmdline(&p.cmdline),
            cmdline_sha256: cmdline_hash(&p.cmdline),
            detail: detail(&hit.title, &hit.explain, done, chain, &p.cmdline, &hit.id),
            quarantine_id: None,
        }
    }

    fn respond(&mut self, p: &Proc, hits: &[Hit]) {
        let top = &hits[0];
        Stats::bump(&self.reporter.stats.matched);
        if let Some(why) = self.rails.protected(p, top.lolbin, &mut self.env) {
            debug!("behavior: {} matched {} but was left alone because {why}", p.image, top.id);
            return;
        }
        let chain = self.chain(p);
        if self.cfg.behavior.is_allowed(&top.id, p) {
            let e = self.entry(p, top, "allowed", &chain, "You allowed this.");
            self.reporter.record(&e, None);
            return;
        }
        if trusted_hash(&self.cfg, &p.image) {
            debug!("behavior: {} matched {} but is trusted by hash", p.image, top.id);
            return;
        }
        if top.severity == Severity::Info {
            let e = self.entry(p, top, "logged", &chain, "Logged only.");
            self.reporter.record(&e, None);
            return;
        }
        let action = if self.cfg.behavior.kill { top.action } else { Action::Alert };
        let mut done = Vec::new();
        let mut qid = None;
        let mut label = "alert";
        if action.kills() {
            let o = proc::act(&Identity::of(p), Op::Kill);
            done.push(kill_text(o, false));
            label = if o.ok() { "stopped" } else { "could not stop" };
            if o.ok() {
                Stats::bump(&self.reporter.stats.stopped);
            }
            if action == Action::KillQuarantine {
                match self.quarantine_image(&p.image, &top.title) {
                    Ok(Some(id)) => {
                        done.push("The file was moved to quarantine.".into());
                        qid = Some(id);
                        label = "stopped and quarantined";
                    }
                    Ok(None) => {}
                    Err(e) => done.push(format!("The file could not be quarantined: {e:#}")),
                }
            }
            if top.lolbin && top.severity == Severity::Critical {
                let (more, culprit_q) = self.stop_culprits(p, &top.title);
                done.extend(more);
                qid = qid.or(culprit_q);
            }
        } else if top.action.kills() {
            done.push("Stopping programs is off in the behaviour monitor settings, so it was only reported.".into());
        } else {
            done.push("Dwarpal let it run and is telling you about it.".into());
        }
        if hits.len() > 1 {
            let others: Vec<&str> = hits[1..].iter().map(|h| h.id.as_str()).collect();
            done.push(format!("Also matched: {}.", others.join(", ")));
        }
        let mut e = self.entry(p, top, label, &chain, &done.join(" "));
        e.quarantine_id = qid;
        warn!("behavior: {} matched {} ({}): {label}", p.image, top.id, top.title);
        self.reporter.record(&e, Some(top.severity.label()));
    }

    fn quarantine_image(&mut self, image: &str, threat: &str) -> Result<Option<String>> {
        if !self.cfg.auto_quarantine || image.is_empty() || !Path::new(image).is_file() {
            return Ok(None);
        }
        if self.rails.in_system_dir(image) && self.env.signer(image).is_some() {
            return Ok(None);
        }
        self.reporter.quarantine(image, &format!("Behaviour: {threat}")).map(Some)
    }

    fn stop_culprits(&mut self, p: &Proc, title: &str) -> (Vec<String>, Option<String>) {
        let mut said = Vec::new();
        let mut qid = None;
        let (mut pid, mut created) = (p.ppid, p.created);
        for _ in 0..3 {
            let Some(n) = self.tracker.parent_of(created, pid) else { break };
            let grand = self.tracker.parent_of(n.created, n.ppid).map(|g| g.image).unwrap_or_default();
            let ap = Proc {
                pid,
                ppid: n.ppid,
                created: n.created,
                image: n.image.clone(),
                cmdline: n.cmdline.clone(),
                parent_image: grand,
                grandparent_image: String::new(),
            };
            if ap.image.is_empty()
                || !self.pid_in_scope(pid, n.created)
                || self.rails.protected(&ap, true, &mut self.env).is_some()
            {
                break;
            }
            let name = ap.name();
            let ident = Identity::of(&ap);
            if rules::SHELLS.contains(&name.as_str()) || rules::SCRIPT_HOSTS.contains(&name.as_str()) {
                if !runs_and_exits(&name, &ap.cmdline) {
                    break;
                }
                if proc::act(&ident, Op::Kill).ok() {
                    Stats::bump(&self.reporter.stats.stopped);
                    said.push(format!("Also stopped {} (pid {pid}), which ran the command.", exe_name(&ap.image)));
                }
                (pid, created) = (n.ppid, n.created);
                continue;
            }
            if rules::in_risky_dir(&ap.image) && self.env.signer(&ap.image).is_none() {
                if proc::act(&ident, Op::Kill).ok() {
                    Stats::bump(&self.reporter.stats.stopped);
                    said.push(format!(
                        "Also stopped {} (pid {pid}), the unsigned program behind it.",
                        exe_name(&ap.image)
                    ));
                }
                match self.quarantine_image(&ap.image, title) {
                    Ok(Some(id)) => {
                        said.push(format!("{} was moved to quarantine.", exe_name(&ap.image)));
                        qid = Some(id);
                    }
                    Ok(None) => {}
                    Err(e) => said.push(format!("{} could not be quarantined: {e:#}", exe_name(&ap.image))),
                }
            }
            break;
        }
        (said, qid)
    }
}

fn stopping(home: &Home) -> bool {
    platform::service::stop_requested(home)
}

fn idle(home: &Home, secs: u64) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if stopping(home) {
            return false;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    !stopping(home)
}

pub fn guard(home: Home) {
    let mut rt = Runtime { pid: std::process::id(), started: util::now(), ..Runtime::default() };
    loop {
        if stopping(&home) {
            return;
        }
        let cfg = match home.load_config() {
            Ok(c) => c,
            Err(e) => {
                debug!("behavior monitor: config not readable: {e:#}");
                if !idle(&home, 60) {
                    return;
                }
                continue;
            }
        };
        if !cfg.behavior.enabled {
            rt.active = false;
            rt.message = "turned off".into();
            save_runtime(&home, &mut rt);
            if !idle(&home, 30) {
                return;
            }
            continue;
        }
        match run(&home, cfg, &mut rt, None) {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                error!("behavior monitor stopped: {e:#}");
                rt.active = false;
                rt.message = format!("not running: {e:#}");
                save_runtime(&home, &mut rt);
                if !idle(&home, 120) {
                    return;
                }
            }
        }
    }
}

fn run(home: &Home, cfg: Config, rt: &mut Runtime, scope: Option<u32>) -> Result<bool> {
    let (tx, rx) = sync_channel::<Start>(4096);
    let (source, etw_error) = Source::start(platform::is_elevated(), tx);
    match (&etw_error, source.kind()) {
        (_, Kind::Etw) => info!("behavior monitor: watching process starts with ETW"),
        (Some(e), _) => info!(
            "behavior monitor: ETW is not available ({e}); checking for new processes every 500 ms, every second while a game runs"
        ),
        (None, _) => info!("behavior monitor: checking for new processes every 500 ms, every second while a game runs"),
    }
    let reporter = Arc::new(Reporter::new(home, cfg.auto_quarantine));
    let mut print = fingerprint(&cfg);
    let mut mon = Monitor::new(home, cfg, Arc::clone(&reporter));
    mon.scope = scope;
    source.set_games(&mon.cfg.performance.game_processes);
    rt.active = true;
    rt.source = source.kind().label().into();
    rt.message = match (&etw_error, source.kind()) {
        (Some(_), Kind::Snapshot) => "watching with process snapshots (ETW needs the Dwarpal service)".into(),
        _ => String::new(),
    };
    save_runtime(home, rt);
    let etw = source.kind() == Kind::Etw;
    let watched = |names: &[String]| if etw { Games::new(names, &source::processes()) } else { Games::default() };
    let mut games = watched(&mon.cfg.performance.game_processes);
    let mut gaming = false;
    let mut beat = Beat::new(flush_every(gaming), Instant::now());
    let _boost = platform::perf::Boost::watchful();
    let mut last_tick = Instant::now();
    let mut last_reload = Instant::now();
    let mut last_pace: Option<Instant> = None;
    let heartbeat = platform::perf::heartbeat_path(home);
    loop {
        let wait = if etw { beat.wait(Instant::now()).min(LISTEN_FOR) } else { LISTEN_FOR };
        match rx.recv_timeout(wait) {
            Ok(s) => {
                if etw && games.note(s.pid, &s.image) {
                    last_pace = None;
                }
                mon.handle(s);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => bail!("the process event source stopped"),
        }
        if etw && beat.due(Instant::now()) {
            source.flush();
        }
        if last_pace.is_none_or(|t| t.elapsed() >= PACE_EVERY) {
            last_pace = Some(Instant::now());
            games.refresh(proc::image_path);
            let now_gaming = mon.cfg.performance.game_mode
                && (games.running()
                    || source.game_running()
                    || platform::perf::heartbeat_fresh_at(&heartbeat, SystemTime::now()));
            if now_gaming != gaming {
                gaming = now_gaming;
                source.set_gaming(gaming);
                beat.set(flush_every(gaming), Instant::now());
                let every = if etw { flush_every(gaming) } else { source.interval() };
                info!("behavior monitor: checking for new processes every {} ms", every.as_millis());
            }
        }
        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            if stopping(home) {
                drop(mon);
                rt.active = false;
                save_runtime(home, rt);
                return Ok(true);
            }
        }
        if last_reload.elapsed() >= RELOAD_EVERY {
            last_reload = Instant::now();
            mon.tracker.prune();
            reporter.stats.copy_into(rt);
            rt.dropped = source.dropped();
            save_runtime(home, rt);
            if let Ok(fresh) = home.load_config() {
                if !fresh.behavior.enabled {
                    drop(mon);
                    rt.active = false;
                    rt.message = "turned off".into();
                    save_runtime(home, rt);
                    return Ok(false);
                }
                let next = fingerprint(&fresh);
                if next != print {
                    print = next;
                    mon.reconfigure(fresh);
                    source.set_games(&mon.cfg.performance.game_processes);
                    games = watched(&mon.cfg.performance.game_processes);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub active: bool,
    pub kill: bool,
    pub launch_guard: bool,
    pub places: Vec<&'static str>,
    pub source: String,
    pub message: String,
    pub rules: usize,
    pub allow: Vec<AllowEntry>,
    pub runtime: Option<Runtime>,
    pub recent: Vec<LogEntry>,
}

pub fn status(home: &Home, cfg: &Config) -> Status {
    let runtime = load_runtime(home).filter(|r| r.fresh(unix_now()));
    let active = cfg.behavior.enabled && runtime.as_ref().is_some_and(|r| r.active);
    let message = if !cfg.behavior.enabled {
        "turned off".to_string()
    } else if let Some(rt) = runtime.as_ref().filter(|r| !r.message.is_empty()) {
        rt.message.clone()
    } else if active {
        "watching".into()
    } else {
        NEEDS_SERVICE.into()
    };
    let mut recent = recent_log(home, 30);
    recent.reverse();
    Status {
        enabled: cfg.behavior.enabled,
        active,
        kill: cfg.behavior.kill,
        launch_guard: cfg.behavior.launch_guard,
        places: cfg.behavior.guarded_places(),
        source: runtime.as_ref().map(|r| r.source.clone()).unwrap_or_default(),
        message,
        rules: engine_for(home, cfg).rules().count(),
        allow: cfg.behavior.allow.clone(),
        runtime,
        recent,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TestReport {
    pub process: String,
    pub image: String,
    pub parent: String,
    pub grandparent: String,
    pub decoded: Option<String>,
    pub hits: Vec<Hit>,
    pub protected: Option<String>,
    pub allowed: bool,
    pub outcome: String,
}

fn guess_image(command: &str) -> String {
    let first: String = cmdline::first_program(command.trim_start_matches('^')).replace(['^', '"'], "");
    if first.contains('\\') || first.contains('/') {
        return first;
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let stem = cmdline::stem(&first);
    if stem.is_empty() {
        return String::new();
    }
    if stem == "explorer" {
        return format!(r"{root}\explorer.exe");
    }
    format!(r"{root}\System32\{stem}.exe")
}

fn as_image(name: Option<&str>) -> String {
    match name.map(str::trim).filter(|n| !n.is_empty()) {
        None => String::new(),
        Some(n) if n.contains('\\') || n.to_lowercase().ends_with(".exe") => n.to_string(),
        Some(n) => format!("{n}.exe"),
    }
}

pub fn test_command(
    home: &Home,
    cfg: &Config,
    command: &str,
    parent: Option<&str>,
    image: Option<&str>,
    grandparent: Option<&str>,
) -> TestReport {
    let image = image.map(str::to_string).filter(|i| !i.trim().is_empty()).unwrap_or_else(|| guess_image(command));
    let p = Proc {
        pid: 0x7fff_fff0,
        ppid: 0x7fff_fff1,
        created: 1,
        image,
        cmdline: command.to_string(),
        parent_image: as_image(parent),
        grandparent_image: as_image(grandparent),
    };
    let engine = engine_for(home, cfg);
    let mut env = RealEnv::new();
    let hits = engine.evaluate(&p, &mut env);
    let ctx = rules::Ctx::new(&p);
    let rails = Guardrails::current(&cfg.exclude);
    let top = hits.first();
    let protected = top.and_then(|h| rails.protected(&p, h.lolbin, &mut env)).map(str::to_string);
    let allowed = top.is_some_and(|h| cfg.behavior.is_allowed(&h.id, &p));
    let outcome = match top {
        None => "No rule matches. Dwarpal would let it run.".to_string(),
        Some(_) if protected.is_some() => {
            format!("A rule matches, but Dwarpal would leave it alone because {}.", protected.as_deref().unwrap_or(""))
        }
        Some(_) if allowed => "A rule matches, but you allowed it, so it would only be logged.".to_string(),
        Some(h) if h.severity == Severity::Info => "Dwarpal would only write it to the behaviour log.".to_string(),
        Some(h) => {
            let action = if cfg.behavior.kill { h.action } else { Action::Alert };
            let what = match action {
                Action::Alert => "let it run and warn you",
                Action::Kill => "stop it",
                Action::KillQuarantine => "stop it and quarantine the file",
            };
            format!("Dwarpal would {what} ({} alert).", h.severity.label())
        }
    };
    TestReport {
        process: p.name(),
        image: p.image.clone(),
        parent: p.parent_image.clone(),
        grandparent: p.grandparent_image.clone(),
        decoded: ctx.decoded.clone(),
        hits,
        protected,
        allowed,
        outcome,
    }
}

pub fn allow(home: &Home, rule: &str, image: &str) -> Result<bool> {
    let mut cfg = home.load_config()?;
    let added = add_allow(home, &mut cfg, rule, image)?;
    if added {
        home.save_config(&cfg)?;
    }
    Ok(added)
}

pub fn add_allow(home: &Home, cfg: &mut Config, rule: &str, image: &str) -> Result<bool> {
    let rule = rule.trim();
    let image = image.trim().trim_matches('"');
    if image.is_empty() {
        bail!("give the program to allow, for example powershell.exe or its full path");
    }
    let known = rule == "*"
        || rule.eq_ignore_ascii_case(launch::RULE_ID)
        || all_rules(home).iter().any(|r| r.id.eq_ignore_ascii_case(rule));
    if !known {
        bail!("there is no behaviour rule called `{rule}`; see `dwarpal behavior rules`");
    }
    let entry = AllowEntry { rule: rule.to_lowercase(), image: image.to_string() };
    let exists = cfg
        .behavior
        .allow
        .iter()
        .any(|a| a.rule.eq_ignore_ascii_case(&entry.rule) && plain_path(&a.image) == plain_path(&entry.image));
    if exists {
        return Ok(false);
    }
    cfg.behavior.allow.push(entry);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().to_path_buf())).unwrap();
        (dir, home)
    }

    fn p(image: &str, parent: &str) -> Proc {
        Proc { image: image.into(), parent_image: parent.into(), ..Proc::default() }
    }

    struct Signed(Vec<(String, String)>);

    impl Env for Signed {
        fn signer(&mut self, path: &str) -> Option<String> {
            self.0.iter().find(|(p, _)| p.eq_ignore_ascii_case(path)).map(|(_, s)| s.clone())
        }
        fn read_text(&mut self, _: &str) -> Option<String> {
            None
        }
        fn system_root(&self) -> String {
            r"c:\windows".into()
        }
    }

    fn launch_rails() -> Guardrails {
        Guardrails {
            own_pid: 777,
            own_dirs: vec![r"c:\program files\dwarpal".into()],
            exclude: vec!["riot games".into(), "riot vanguard".into()],
            system_root: r"c:\windows".into(),
        }
    }

    fn launched(image: &str) -> Proc {
        Proc {
            pid: 900,
            created: 5,
            image: image.into(),
            parent_image: r"C:\Windows\explorer.exe".into(),
            ..Proc::default()
        }
    }

    #[test]
    fn launch_guard_skips_games_only_when_they_are_genuine() {
        let rails = launch_rails();
        let cfg = Config::default();
        let mut env = Signed(Vec::new());
        let setup = launched(r"C:\Users\bob\Downloads\steam_setup.exe");
        assert!(!launch_exempt(&rails, &cfg, &setup, &mut env), "an unsigned game-named file must be scanned");
        let usb_steam = r"E:\Steam\steam.exe";
        env.0.push((usb_steam.into(), "Valve Corp.".into()));
        assert!(launch_exempt(&rails, &cfg, &launched(usb_steam), &mut env));
        let vgc = launched(r"E:\Program Files\Riot Vanguard\vgc.exe");
        assert!(launch_exempt(&rails, &cfg, &vgc, &mut Signed(Vec::new())));
        let valorant = launched(r"E:\Riot Games\VALORANT\live\VALORANT.exe");
        assert!(launch_exempt(&rails, &cfg, &valorant, &mut Signed(Vec::new())));
        let own = launched(r"C:\Program Files\Dwarpal\dwarpal.exe");
        assert!(launch_exempt(&rails, &cfg, &own, &mut Signed(Vec::new())));
        let tool = launched(r"C:\Users\bob\Downloads\tool.exe");
        assert!(!launch_exempt(&rails, &cfg, &tool, &mut Signed(Vec::new())));
    }

    #[test]
    fn default_config_is_on_and_round_trips() {
        let c = BehaviorConfig::default();
        assert!(c.enabled && c.kill && c.launch_guard && c.guard_downloads && c.guard_temp && c.guard_usb);
        assert!(!c.guard_desktop);
        assert_eq!(c.scan_timeout_ms, 3000);
        assert_eq!(c.guarded_places(), vec!["Downloads", "Temp", "USB drives"]);
        let back: BehaviorConfig = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
        let partial: BehaviorConfig = serde_json::from_str(r#"{"launch_guard": false}"#).unwrap();
        assert!(partial.enabled && !partial.launch_guard);
        let full: Config = serde_json::from_str("{}").unwrap();
        assert!(full.behavior.enabled);
    }

    #[test]
    fn allow_entries_match_by_rule_and_image() {
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let a = AllowEntry { rule: "ps.download-cradle".into(), image: "powershell.exe".into() };
        assert!(a.matches("ps.download-cradle", &p(ps, r"C:\Windows\System32\cmd.exe")));
        assert!(a.matches("PS.Download-Cradle", &p(ps, "")));
        assert!(!a.matches("ps.amsi-bypass", &p(ps, "")));
        assert!(!a.matches("ps.download-cradle", &p(r"C:\x\pwsh.exe", "")));
        let full = AllowEntry { rule: "*".into(), image: format!("\"{ps}\"") };
        assert!(full.matches("anything", &p(ps, "")));
        assert!(!full.matches("anything", &p(r"C:\Other\powershell.exe", "")));
        let parent = AllowEntry { rule: "browser.child".into(), image: "chrome.exe".into() };
        assert!(parent.matches(
            "browser.child",
            &p(r"C:\Windows\System32\cmd.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe")
        ));
        let empty = AllowEntry { rule: "*".into(), image: " ".into() };
        assert!(!empty.matches("x", &p(ps, "")));
    }

    #[test]
    fn limiter_suppresses_repeats_within_the_window() {
        let mut l = Limiter::default();
        let t = Instant::now();
        assert!(l.allow("a", t, RATE_WINDOW));
        assert!(!l.allow("a", t + Duration::from_secs(60), RATE_WINDOW));
        assert!(l.allow("b", t + Duration::from_secs(60), RATE_WINDOW));
        assert!(l.allow("a", t + RATE_WINDOW + Duration::from_secs(1), RATE_WINDOW));
    }

    #[test]
    fn reporter_logs_everything_but_rate_limits_alerts() {
        let (_d, home) = home();
        let r = Reporter::new(&home, true);
        let e = LogEntry {
            rule: "browser.child".into(),
            title: "t".into(),
            image: r"C:\Windows\System32\cmd.exe".into(),
            parent: "chrome.exe".into(),
            detail: "t. x".into(),
            ..LogEntry::default()
        };
        r.record(&e, Some("warning"));
        r.record(&e, Some("warning"));
        r.record(&LogEntry { rule: "other".into(), ..e.clone() }, None);
        assert_eq!(recent_log(&home, 10).len(), 3);
        let alerts: Vec<_> = alerts::recent(&home, 10).into_iter().filter(|a| a.kind == ALERT_KIND).collect();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].level, "warning");
        assert_eq!(alerts[0].subject, e.image);
        assert_eq!(r.stats.alerts.load(Ordering::Relaxed), 1);
        assert_eq!(recent_log(&home, 1)[0].rule, "other");
    }

    #[test]
    fn log_only_hits_are_deduplicated_and_stored_short() {
        let (_d, home) = home();
        let r = Reporter::new(&home, false);
        let payload = cmdline::encode_utf16_base64(&"Write-Output 1; ".repeat(40));
        let long = format!("powershell -NoProfile -{} {payload}", ["Encoded", "Command"].concat());
        let p = Proc {
            pid: 4321,
            created: 9,
            image: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            parent_image: r"C:\Tools\devtool.exe".into(),
            cmdline: long.clone(),
            ..Proc::default()
        };
        let hit = Hit {
            id: "ps.encoded".into(),
            title: "t".into(),
            explain: "x".into(),
            severity: Severity::Info,
            action: Action::Alert,
            lolbin: true,
            risky_parent: false,
        };
        let cfg = Config {
            behavior: BehaviorConfig { launch_guard: false, ..BehaviorConfig::default() },
            ..Config::default()
        };
        let mon = Monitor::new(&home, cfg, Arc::new(Reporter::new(&home, false)));
        let e = mon.entry(&p, &hit, "logged", "a \u{2192} b", "Logged only.");
        assert!(long.chars().count() > LOG_CMDLINE + 10);
        assert_eq!(e.cmdline.chars().count(), LOG_CMDLINE + 1);
        assert_eq!(e.cmdline_sha256, util::sha256_bytes(long.as_bytes()));
        assert!(!e.detail.contains(&long));
        assert!(e.detail.contains(&e.cmdline_sha256));
        for _ in 0..3 {
            r.record(&e, None);
        }
        let other_parent = LogEntry { parent: r"C:\Other\x.exe".into(), ..e.clone() };
        r.record(&other_parent, None);
        let other_cmd = LogEntry { cmdline_sha256: cmdline_hash("powershell -enc AAAA"), ..e.clone() };
        r.record(&other_cmd, None);
        let log = recent_log(&home, 10);
        assert_eq!(log.len(), 3);
        let raw = std::fs::read_to_string(log_path(&home)).unwrap();
        assert!(!raw.contains(&payload));
        assert!(raw.lines().all(|l| l.len() < 4000));
        r.record(&e, Some("warning"));
        r.record(&e, Some("warning"));
        assert_eq!(recent_log(&home, 10).len(), 5);
        assert_eq!(short_cmdline("abc"), "abc");
        assert_eq!(cmdline_hash(""), "");
    }

    #[cfg(windows)]
    #[test]
    fn anti_cheat_processes_are_resolved_without_opening_them() {
        let (_d, home) = home();
        let cfg = Config {
            behavior: BehaviorConfig { launch_guard: false, ..BehaviorConfig::default() },
            ..Config::default()
        };
        let mut mon = Monitor::new(&home, cfg, Arc::new(Reporter::new(&home, false)));
        let me = std::process::id();
        let path = proc::image_path(me).unwrap();
        assert_eq!(plain_path(&path), plain_path(&std::env::current_exe().unwrap().to_string_lossy()));
        assert!(proc::image_path(0).is_none());
        let named = Start { pid: me, ppid: 1, image: "VALORANT-Win64-Shipping.exe".into(), created: 0 };
        assert!(!mon.resolve(&named).unwrap().cmdline.is_empty(), "a name alone must not exempt a process");
        let dir = std::env::current_exe().unwrap().parent().unwrap().join("spare-test");
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("faceit-sample.exe");
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        std::fs::copy(Path::new(&root).join(r"System32\PING.EXE"), &fake).unwrap();
        let mut child = std::process::Command::new(&fake)
            .args(["-n", "20", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let s = Start { pid: child.id(), ppid: me, image: "faceit-sample.exe".into(), created: 0 };
        let p = mon.resolve(&s).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&fake);
        assert!(p.cmdline.is_empty(), "the anti-cheat process must not be opened");
        assert_eq!(p.created, 0);
        assert_eq!(plain_path(&p.image), plain_path(&fake.to_string_lossy()));
        assert_eq!(Identity::of(&p).created, 0, "it can never be suspended or stopped");
    }

    #[cfg(windows)]
    #[test]
    fn a_reused_pid_is_not_mistaken_for_its_old_owner() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "20", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let old = Node { ppid: 1, created: 5, image: r"C:\Steam\steam.exe".into(), ..Node::default() };
        let mut t = Tracker::default();
        t.nodes.insert(pid, old.clone());
        t.nodes.insert(0x7fff_fff0, old.clone());
        let now = t.parent_of(u64::MAX, pid).unwrap();
        let started = Instant::now();
        for _ in 0..200 {
            t.parent_of(u64::MAX, pid).unwrap();
        }
        println!("a parent lookup costs {:?}", started.elapsed() / 200);
        let _ = child.kill();
        let _ = child.wait();
        assert!(now.image.to_lowercase().ends_with("ping.exe"), "{}", now.image);
        assert_eq!(now.ppid, std::process::id());
        assert_eq!(t.parent_of(u64::MAX, pid).unwrap().created, now.created, "it is remembered after it ends");
        assert_eq!(t.parent_of(9, 0x7fff_fff0).unwrap().image, old.image);
    }

    #[test]
    fn only_genuinely_placed_anti_cheat_is_spared() {
        let yes = |_: &str| true;
        let fixed = |_: char| false;
        assert!(spared(r"D:\Riot Games\VALORANT\live\VALORANT.exe", fixed, yes));
        assert!(spared(r"C:\Program Files\Riot Vanguard\vgc.exe", fixed, yes));
        assert!(!spared(r"C:\Users\bob\Downloads\vgc.exe", fixed, yes));
        assert!(!spared(r"C:\Users\bob\AppData\Local\Temp\x\BEService.exe", fixed, yes));
        assert!(!spared(r"E:\VALORANT.exe", |_| true, yes));
        assert!(!spared(r"C:\Program Files\Tool\tool.exe", fixed, yes));
        assert!(!spared("vgc.exe", fixed, yes));
        assert!(!spared(r"\Device\HarddiskVolume3\vgc.exe", fixed, yes));
        assert!(!spared(r"C:\ProgramData\x\vgc.exe", fixed, |_| false));
    }

    #[test]
    fn interactive_shells_are_not_treated_as_culprits() {
        assert!(runs_and_exits("cmd", "cmd.exe /c tool x"));
        assert!(runs_and_exits("cmd", "C:\\Windows\\system32\\cmd.exe /C x"));
        assert!(!runs_and_exits("cmd", "\"C:\\Windows\\system32\\cmd.exe\""));
        assert!(!runs_and_exits("cmd", "cmd.exe /k"));
        assert!(runs_and_exits("powershell", "powershell -nop -c x"));
        assert!(runs_and_exits("powershell", "powershell -File a.ps1"));
        assert!(runs_and_exits("powershell", "powershell -enc AAAA"));
        assert!(runs_and_exits("pwsh", "pwsh .\\x.ps1"));
        assert!(!runs_and_exits("powershell", "powershell.exe -NoLogo"));
        assert!(!runs_and_exits("pwsh", "pwsh"));
        assert!(runs_and_exits("wscript", "wscript a.js"));
        assert!(!runs_and_exits("notepad", "notepad /c"));
    }

    #[test]
    fn offline_test_reports_matches_and_outcomes() {
        let (_d, home) = home();
        let cfg = Config::default();
        let cmd = cmdline::hide!("vss·admin de·lete sha·dows /all /quiet");
        let r = test_command(&home, &cfg, &cmd, Some("update.exe"), None, None);
        assert_eq!(r.hits[0].id, "ransom.snapshot-wipe");
        assert!(r.image.to_lowercase().ends_with(&cmdline::hide!(r"\system32\vss·admin.exe")), "{}", r.image);
        assert!(r.outcome.contains("stop it"), "{}", r.outcome);
        let quiet = test_command(&home, &cfg, &cmdline::hide!("vss·admin list shadows"), None, None, None);
        assert!(quiet.hits.is_empty());
        assert!(quiet.outcome.contains("let it run"));
        let enc = cmdline::encode_utf16_base64("Get-Date");
        let d = test_command(&home, &cfg, &format!("powershell -enc {enc}"), Some("cmd"), None, None);
        assert_eq!(d.decoded.as_deref(), Some("Get-Date"));
        assert!(d.outcome.contains("log"), "{}", d.outcome);
        let game = test_command(
            &home,
            &cfg,
            "cmd /c echo",
            Some(r"D:\Riot Games\Riot Client\RiotClientServices.exe"),
            None,
            None,
        );
        assert!(game.hits.is_empty() || game.protected.is_some());
        let mut off = cfg.clone();
        off.behavior.kill = false;
        let r = test_command(&home, &off, &cmd, Some("update.exe"), None, None);
        assert!(r.outcome.contains("warn you"), "{}", r.outcome);
        assert_eq!(as_image(Some("winword")), "winword.exe");
        assert_eq!(as_image(Some(r"C:\x\a.exe")), r"C:\x\a.exe");
        assert_eq!(as_image(None), "");
        assert!(guess_image("W^M^I^C.EXE os get").to_lowercase().ends_with(r"\system32\wmic.exe"));
        assert_eq!(guess_image(r#""C:\Tools\a b\x.exe" -y"#), r"C:\Tools\a b\x.exe");
    }

    #[test]
    fn allow_validates_and_saves() {
        let (_d, home) = home();
        assert!(allow(&home, "browser.child", "cmd.exe").unwrap());
        assert!(!allow(&home, "BROWSER.CHILD", "CMD.EXE").unwrap());
        assert!(allow(&home, launch::RULE_ID, r"C:\Users\bob\Downloads\tool.exe").unwrap());
        assert!(allow(&home, "no.such-rule", "x.exe").is_err());
        assert!(allow(&home, "*", "").is_err());
        let cfg = home.load_config().unwrap();
        assert_eq!(cfg.behavior.allow.len(), 2);
        let r = test_command(&home, &cfg, "cmd.exe /c echo hi", Some("chrome"), None, None);
        assert_eq!(r.hits[0].id, "browser.child");
        assert!(r.allowed);
    }

    #[test]
    fn extra_rules_extend_and_override_builtins() {
        let (_d, home) = home();
        let custom = r#"[{"id":"custom.notepad-url","title":"Notepad opened a URL","explain":"test","severity":"warning","programs":["notepad"],"all":["http*"]},
            {"id":"browser.child","title":"x","explain":"y","programs":["nothing"]}]"#;
        std::fs::write(rules_path(&home), custom).unwrap();
        let all = all_rules(&home);
        assert!(all.iter().any(|r| r.id == "custom.notepad-url"));
        assert_eq!(all.iter().filter(|r| r.id == "browser.child").count(), 1);
        let cfg = Config::default();
        let r = test_command(&home, &cfg, "notepad http://x.test", None, None, None);
        assert_eq!(r.hits[0].id, "custom.notepad-url");
        assert!(test_command(&home, &cfg, "cmd /c echo", Some("chrome"), None, None).hits.is_empty());
        std::fs::write(rules_path(&home), "not json").unwrap();
        assert_eq!(all_rules(&home).len(), rules::builtin().len());
    }

    #[test]
    fn status_without_service_says_so() {
        let (_d, home) = home();
        let cfg = Config::default();
        let s = status(&home, &cfg);
        assert!(s.enabled && !s.active);
        assert_eq!(s.message, NEEDS_SERVICE);
        assert!(s.rules >= 25);
        let mut off = cfg.clone();
        off.behavior.enabled = false;
        assert_eq!(status(&home, &off).message, "turned off");
        let mut rt = Runtime { active: true, source: "etw".into(), ..Runtime::default() };
        save_runtime(&home, &mut rt);
        let s = status(&home, &cfg);
        assert!(s.active);
        assert_eq!(s.source, "etw");
        assert_eq!(s.message, "watching");
    }

    #[test]
    fn detail_has_explanation_chain_and_rule() {
        let d = detail("Title", "Because.", "Dwarpal stopped it.", "a.exe (1) \u{2192} b.exe (2)", "b.exe /x", "r.id");
        assert!(d.starts_with("Title. Dwarpal stopped it."));
        assert!(d.contains("Because."));
        assert!(d.contains("Started by: a.exe (1) \u{2192} b.exe (2)"));
        assert!(d.contains("Command line: b.exe /x"));
        assert!(d.ends_with("Rule: r.id"));
        assert_eq!(
            kill_text(Outcome::Mismatch, false),
            "Its process ID now belongs to another program, so nothing was stopped."
        );
    }

    #[cfg(windows)]
    #[test]
    fn monitor_resolves_and_chains_own_child() {
        use std::process::{Command, Stdio};
        let (_d, home) = home();
        let cfg = Config {
            behavior: BehaviorConfig { launch_guard: false, ..BehaviorConfig::default() },
            ..Config::default()
        };
        let reporter = Arc::new(Reporter::new(&home, false));
        let mut mon = Monitor::new(&home, cfg, reporter);
        let mut child = Command::new("ping").args(["-n", "20", "127.0.0.1"]).stdout(Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let p = mon.resolve(&Start { pid: child.id(), ..Start::default() }).unwrap();
        assert!(p.image.to_lowercase().ends_with("ping.exe"));
        assert!(p.cmdline.contains("127.0.0.1"));
        assert_eq!(p.ppid, std::process::id());
        assert_eq!(plain_path(&p.parent_image), plain_path(&std::env::current_exe().unwrap().to_string_lossy()));
        let chain = mon.chain(&p);
        assert!(
            chain.ends_with(&format!("PING.EXE ({})", child.id()))
                || chain.to_lowercase().ends_with(&format!("ping.exe ({})", child.id())),
            "{chain}"
        );
        assert!(mon.engine.evaluate(&p, &mut mon.env).is_empty());
        assert_eq!(proc::act(&Identity::of(&p), Op::Kill), Outcome::Done);
        let _ = child.wait();
    }

    #[test]
    fn scope_limits_actions_to_descendants() {
        let (_d, home) = home();
        let cfg = Config {
            behavior: BehaviorConfig { launch_guard: false, ..BehaviorConfig::default() },
            ..Config::default()
        };
        let mut mon = Monitor::new(&home, cfg, Arc::new(Reporter::new(&home, false)));
        let root = 0x7fff_fff0;
        let node = |ppid: u32, created: u64| Node { ppid, created, image: r"C:\x\a.exe".into(), ..Node::default() };
        mon.tracker.nodes.insert(0x7fff_ff00, node(root, 10));
        mon.tracker.nodes.insert(0x7fff_fe00, node(0x7fff_ff00, 20));
        mon.tracker.nodes.insert(0x7fff_fd00, node(0x7fff_0000, 30));
        assert!(mon.pid_in_scope(0x7fff_ff00, 10));
        assert!(mon.pid_in_scope(0x7fff_fe00, 20));
        assert!(mon.pid_in_scope(0x7fff_fd00, 30));
        mon.scope = Some(root);
        assert!(mon.pid_in_scope(0x7fff_ff00, 10));
        assert!(mon.pid_in_scope(0x7fff_fe00, 20));
        assert!(!mon.pid_in_scope(0x7fff_fd00, 30));
        assert!(!mon.pid_in_scope(root, 1));
        assert!(!mon.pid_in_scope(0x7fff_fc00, 40));
    }

    #[cfg(windows)]
    fn cpu_100ns() -> u64 {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut e, mut k, mut u) = (zero, zero, zero, zero);
        unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) };
        let v = |f: FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
        v(k) + v(u)
    }

    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_monitor_end_to_end() {
        use std::process::{Command, Stdio};
        let sleeper =
            PathBuf::from(std::env::var("DWARPAL_BH_SLEEPER").expect("set DWARPAL_BH_SLEEPER to a harmless test exe"));
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let drop_dir = dir.path().join("drop");
        std::fs::create_dir_all(&drop_dir).unwrap();
        assert!(launch::Places::from_config(&Config::default())
            .classify(&drop_dir.join("x.exe").to_string_lossy(), &mut |_| false)
            .is_some());
        let probe = drop_dir.join("probe.exe");
        let fake_browser = drop_dir.join("chrome.exe");
        let fake_system = drop_dir.join("svchost.exe");
        for p in [&probe, &fake_browser, &fake_system] {
            std::fs::copy(&sleeper, p).unwrap();
        }
        let h = home.clone();
        let root = std::process::id();
        let monitor = std::thread::spawn(move || {
            let mut rt = Runtime::default();
            run(&h, Config::default(), &mut rt, Some(root)).unwrap()
        });
        std::thread::sleep(Duration::from_millis(1500));
        let cpu0 = cpu_100ns();
        let wall = Instant::now();
        let mut probe_child = Command::new(&probe).arg("25").stdout(Stdio::null()).spawn().unwrap();
        let mut browser_child = Command::new(&fake_browser).args(["spawn", "6"]).stdout(Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_secs(5));
        let mut system_child = Command::new(&fake_system).arg("25").stdout(Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_secs(4));
        let system_status = system_child.try_wait().unwrap();
        let probe_alive = probe_child.try_wait().unwrap().is_none();
        std::thread::sleep(Duration::from_secs(24));
        let cpu = cpu_100ns() - cpu0;
        let secs = wall.elapsed().as_secs_f64();
        let rt = load_runtime(&home).unwrap();
        let log = recent_log(&home, 50);
        let found: Vec<_> = alerts::recent(&home, 50).into_iter().filter(|a| a.kind == ALERT_KIND).collect();
        std::fs::write(home.stop_flag(), b"stop").unwrap();
        monitor.join().unwrap();
        for c in [&mut probe_child, &mut browser_child, &mut system_child] {
            let _ = c.kill();
            let _ = c.wait();
        }
        println!("runtime: {rt:?}");
        for e in &log {
            println!("log: {} {} {} {}", e.rule, e.action, e.image, e.chain);
        }
        println!("cpu: {:.3}% of one core over {secs:.1}s", cpu as f64 / 1e7 / secs * 100.0);
        assert!(probe_alive, "the clean unsigned probe must be resumed");
        assert!(system_status.is_some(), "the fake svchost.exe must be stopped");
        assert!(log.iter().any(|e| e.rule == "masq.location" && e.action.starts_with("stopped")));
        assert!(log.iter().any(|e| e.rule == "browser.child"));
        assert!(found.iter().any(|a| a.level == "critical"));
        assert!(rt.suspended >= 2 && rt.checked >= 1, "{rt:?}");
        if !platform::is_elevated() {
            assert_eq!(rt.source, "snapshot");
        }
    }
}
