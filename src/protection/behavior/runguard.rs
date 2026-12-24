pub mod cwd;
pub mod index;
pub mod project;
pub mod tools;

use super::proc::{self, Op, Outcome};
use super::rules::{Env, Proc};
use super::safety::{Guardrails, Identity};
use super::{Limiter, RealEnv};
use crate::alerts;
use crate::config::{Config, Home};
use crate::devguard::{DevGuard, Finding};
use crate::platform::perf::GameDetector;
use crate::protection::Quarantine;
use crate::util::{self, normalize, sha256_file};
use anyhow::{bail, Result};
use index::{Allow, AllowedFile, Checked, Index, Level, OpenFinding, Scan, Summary, Verdict};
use log::{debug, info, warn};
use project::Scope;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

pub const ALERT_KIND: &str = "runguard";
pub const RULE_ID: &str = "runguard";
const LOG_FILE: &str = "runguard-log.jsonl";
const MAX_LOG_BYTES: u64 = 1024 * 1024;
const IDLE_UNLOAD: Duration = Duration::from_secs(10 * 60);
const FRESH: Duration = Duration::from_secs(3);
const MAX_COVERED: usize = 8192;
const ALERT_WINDOW: Duration = Duration::from_secs(120);
const GAMING_THREADS: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RunGuardConfig {
    pub enabled: bool,
    pub timeout_ms: u64,
    pub quarantine_files: bool,
    pub extra_tools: Vec<String>,
    pub ignore_dirs: Vec<String>,
}

impl Default for RunGuardConfig {
    fn default() -> Self {
        Self { enabled: true, timeout_ms: 5000, quarantine_files: false, extra_tools: vec![], ignore_dirs: vec![] }
    }
}

impl RunGuardConfig {
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.clamp(500, 60_000))
    }
}

#[cfg(windows)]
pub fn background_thread() {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
}

#[cfg(not(windows))]
pub fn background_thread() {}

pub fn feed(path: &Path, finding: Option<&Finding>) {
    index::feed(path, finding);
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogEntry {
    pub time: String,
    pub project: String,
    pub root: String,
    pub command: String,
    pub pid: u32,
    pub verdict: String,
    pub action: String,
    pub file: String,
    pub line: usize,
    pub reasons: Vec<String>,
    pub waited_ms: u64,
    pub scanned: usize,
    pub first: bool,
}

pub fn log_path(home: &Home) -> PathBuf {
    home.root.join(LOG_FILE)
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
            debug!("runguard: log not written: {e:#}");
        }
    }
}

pub fn recent_log(home: &Home, limit: usize) -> Vec<LogEntry> {
    let Ok(text) = std::fs::read_to_string(log_path(home)) else { return vec![] };
    let all: Vec<LogEntry> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let skip = all.len().saturating_sub(limit);
    all.into_iter().skip(skip).collect()
}

#[derive(Debug, Default)]
struct Shared {
    covered: Mutex<HashMap<u32, u64>>,
    fresh: Mutex<HashMap<String, Instant>>,
}

impl Shared {
    fn cover(&self, pid: u32, created: u64) {
        let mut c = self.covered.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() >= MAX_COVERED {
            c.retain(|pid, _| crate::platform::process_alive(*pid));
            if c.len() >= MAX_COVERED {
                c.clear();
            }
        }
        c.insert(pid, created);
    }

    fn covers_parent(&self, ppid: u32, created: u64) -> bool {
        let c = self.covered.lock().unwrap_or_else(|e| e.into_inner());
        c.get(&ppid).is_some_and(|pc| *pc != 0 && (created == 0 || *pc <= created))
    }

    fn mark_fresh(&self, root: &str) {
        let mut f = self.fresh.lock().unwrap_or_else(|e| e.into_inner());
        if f.len() > 256 {
            f.retain(|_, t| t.elapsed() < FRESH);
        }
        f.insert(root.to_string(), Instant::now());
    }

    fn is_fresh(&self, root: &str) -> bool {
        self.fresh.lock().unwrap_or_else(|e| e.into_inner()).get(root).is_some_and(|t| t.elapsed() < FRESH)
    }
}

#[derive(Debug, Default)]
pub struct Counters {
    pub seen: AtomicU64,
    pub checked: AtomicU64,
    pub blocked: AtomicU64,
    pub hot_ns: AtomicU64,
    pub hot_calls: AtomicU64,
}

#[derive(Debug, Clone)]
struct Job {
    id: u64,
    ident: Identity,
    root: PathBuf,
    command: String,
    installer: bool,
    suspended: bool,
    cfg: Arc<Config>,
    queued: Instant,
}

#[derive(Debug, Clone)]
struct Done {
    verdict: Verdict,
    alert: Vec<OpenFinding>,
    open: Vec<OpenFinding>,
    checked: Checked,
    note: String,
    allowed: bool,
}

enum Msg {
    Job(Job),
    Done(u64, Done),
    Stop,
}

#[derive(Debug)]
struct Worker {
    tx: Sender<Msg>,
    manager: Option<JoinHandle<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::Stop);
        if let Some(m) = self.manager.take() {
            let _ = m.join();
        }
    }
}

#[derive(Debug)]
pub struct RunGuard {
    home: Home,
    cfg: Arc<Config>,
    stops: Vec<PathBuf>,
    ignore: Vec<PathBuf>,
    shared: Arc<Shared>,
    worker: Option<Worker>,
    next: u64,
    pub counters: Arc<Counters>,
}

fn stop_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = dirs::home_dir().into_iter().collect();
    if let Some(p) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        out.push(PathBuf::from(p));
    }
    out
}

fn ignore_dirs(home: &Home) -> Vec<PathBuf> {
    let mut out = project::system_dirs();
    out.push(home.root.clone());
    out.push(home.secure_root());
    out
}

impl RunGuard {
    pub fn new(home: &Home, cfg: &Config) -> Self {
        Self {
            home: home.clone(),
            cfg: Arc::new(cfg.clone()),
            stops: stop_dirs(),
            ignore: ignore_dirs(home),
            shared: Arc::new(Shared::default()),
            worker: None,
            next: 0,
            counters: Arc::new(Counters::default()),
        }
    }

    pub fn reconfigure(&mut self, cfg: &Config) {
        self.cfg = Arc::new(cfg.clone());
        if !cfg.runguard.enabled {
            self.worker = None;
        }
    }

    pub fn observe(&mut self, p: &Proc, rails: &Guardrails, env: &mut dyn Env) {
        if !self.cfg.runguard.enabled {
            return;
        }
        let t0 = Instant::now();
        let tool = tools::classify(&p.image, &p.cmdline, &self.cfg.runguard.extra_tools);
        self.counters.hot_ns.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.counters.hot_calls.fetch_add(1, Ordering::Relaxed);
        let Some(tool) = tool else { return };
        self.counters.seen.fetch_add(1, Ordering::Relaxed);
        if p.pid <= 4 || p.created == 0 {
            return;
        }
        if self.shared.covers_parent(p.ppid, p.created) {
            self.shared.cover(p.pid, p.created);
            return;
        }
        if let Some(why) = rails.protected(p, true, env) {
            debug!("runguard: left {} alone because {why}", p.image);
            return;
        }
        if self.cfg.behavior.is_allowed(RULE_ID, p) {
            return;
        }
        let ident = Identity::of(p);
        let suspended = proc::act(&ident, Op::Suspend).ok();
        let resume = |why: &str| {
            if suspended {
                let o = proc::act(&ident, Op::Resume);
                if !o.ok() && o != Outcome::Gone {
                    warn!("runguard: could not resume pid {} ({o:?})", ident.pid);
                }
            }
            debug!("runguard: {} ({}) runs: {why}", tool.name, p.pid);
        };
        let Some(dir) = self.working_dir(p, &ident, rails, env) else {
            resume("no working directory");
            return;
        };
        let Some(root) = project::find_root(&dir, &self.stops) else {
            resume("not inside a project");
            return;
        };
        if project::ignored(&root, &self.ignore, &self.cfg.exclude) {
            resume("the project is in an ignored place");
            return;
        }
        let root_key = project::key(&root);
        self.shared.cover(p.pid, p.created);
        if self.shared.is_fresh(&root_key) {
            resume("checked a moment ago");
            return;
        }
        self.next += 1;
        let job = Job {
            id: self.next,
            ident: ident.clone(),
            root,
            command: tools::describe(tool, &p.cmdline),
            installer: tools::is_installer(tool, &p.cmdline),
            suspended,
            cfg: Arc::clone(&self.cfg),
            queued: Instant::now(),
        };
        self.counters.checked.fetch_add(1, Ordering::Relaxed);
        let worker = self
            .worker
            .get_or_insert_with(|| Worker::start(&self.home, Arc::clone(&self.shared), Arc::clone(&self.counters)));
        if worker.tx.send(Msg::Job(job)).is_err() {
            self.worker = None;
            resume("the run guard worker stopped");
        }
    }

    fn working_dir(&self, p: &Proc, ident: &Identity, rails: &Guardrails, env: &mut dyn Env) -> Option<PathBuf> {
        if let Some(d) = cwd::current_dir(ident).map(PathBuf::from).filter(|d| d.is_dir()) {
            return Some(d);
        }
        for a in tools::path_args(&p.cmdline) {
            let path = Path::new(a);
            if path.is_dir() {
                return Some(path.to_path_buf());
            }
            if path.is_file() {
                return path.parent().map(Path::to_path_buf);
            }
        }
        let info = proc::query(p.ppid)?;
        let parent =
            Proc { pid: info.pid, ppid: info.ppid, created: info.created, image: info.image, ..Proc::default() };
        if parent.created == 0 || parent.created > p.created || rails.protected(&parent, true, env).is_some() {
            return None;
        }
        cwd::current_dir(&Identity::of(&parent)).map(PathBuf::from).filter(|d| d.is_dir())
    }
}

struct Pending {
    job: Job,
    deadline: Instant,
    resumed: bool,
}

impl Worker {
    fn start(home: &Home, shared: Arc<Shared>, counters: Arc<Counters>) -> Self {
        let (tx, rx) = channel::<Msg>();
        let (scan_tx, scan_rx) = channel::<Job>();
        let done_tx = tx.clone();
        let h = home.clone();
        let _ = thread::Builder::new().name("runguard-check".into()).spawn(move || {
            background_thread();
            let mut state = State::new(&h);
            loop {
                let wait = if state.dirty { Duration::from_secs(2) } else { Duration::from_secs(30) };
                match scan_rx.recv_timeout(wait) {
                    Ok(job) => {
                        let id = job.id;
                        let done = state.check(&job);
                        if done_tx.send(Msg::Done(id, done)).is_err() {
                            break;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => state.tick(),
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            state.flush();
        });
        let h = home.clone();
        let manager = thread::Builder::new()
            .name("runguard".into())
            .spawn(move || manage(&h, rx, scan_tx, shared, counters))
            .ok();
        Self { tx, manager }
    }
}

fn index_stamp(home: &Home) -> Option<SystemTime> {
    std::fs::metadata(index::index_path(home)).and_then(|m| m.modified()).ok()
}

struct State {
    home: Home,
    index: Option<Index>,
    stamp: Option<SystemTime>,
    guard: Option<(String, DevGuard)>,
    games: Option<GameDetector>,
    last_job: Instant,
    last_save: Instant,
    dirty: bool,
}

fn guard_key(cfg: &Config) -> String {
    serde_json::json!([cfg.detection, cfg.exclude, cfg.trusted, cfg.heuristic_threshold, cfg.dev, cfg.typosquat])
        .to_string()
}

impl State {
    fn new(home: &Home) -> Self {
        Self {
            home: home.clone(),
            index: None,
            stamp: None,
            guard: None,
            games: None,
            last_job: Instant::now(),
            last_save: Instant::now(),
            dirty: false,
        }
    }

    fn guard(&mut self, cfg: &Config) -> Result<&DevGuard> {
        let k = guard_key(cfg);
        if self.guard.as_ref().is_none_or(|(old, _)| *old != k) {
            let started = Instant::now();
            let g = DevGuard::new(&self.home, cfg, true)?;
            info!("runguard: code checks ready in {} ms", started.elapsed().as_millis());
            self.guard = Some((k, g));
        }
        Ok(&self.guard.as_ref().expect("guard was just built").1)
    }

    fn threads(&mut self, cfg: &Config) -> usize {
        let gaming = self.games.get_or_insert_with(|| GameDetector::new(&cfg.performance)).active()
            || crate::platform::perf::heartbeat_fresh_at(
                &crate::platform::perf::heartbeat_path(&self.home),
                SystemTime::now(),
            );
        if gaming {
            GAMING_THREADS
        } else {
            thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
        }
    }

    fn check(&mut self, job: &Job) -> Done {
        self.last_job = Instant::now();
        let cfg = Arc::clone(&job.cfg);
        let threads = self.threads(&cfg);
        if let Err(e) = self.guard(&cfg) {
            return Done {
                verdict: Verdict::Clean,
                alert: vec![],
                open: vec![],
                checked: Checked::default(),
                note: format!("the code checks could not start: {e:#}"),
                allowed: false,
            };
        }
        let stamp = index_stamp(&self.home);
        if self.index.is_none() || (!self.dirty && stamp != self.stamp) {
            let started = Instant::now();
            self.index = Some(Index::load(&self.home));
            self.stamp = stamp;
            debug!("runguard: index loaded in {} ms", started.elapsed().as_millis());
        }
        let mut index = self.index.take().unwrap_or_default();
        index::drain_feed(&mut index);
        let allow = Allow::load(&self.home);
        let scope = if job.installer { Scope::Everything } else { Scope::Sources };
        let (_, guard) = self.guard.as_ref().expect("guard was built above");
        let scan = Scan { guard, threads, skip: &cfg.runguard.ignore_dirs, exclude: &cfg.exclude };
        let done = run_check(&mut index, &job.root, scope, &scan, &allow, true);
        self.index = Some(index);
        self.dirty = true;
        if self.last_save.elapsed() >= Duration::from_secs(2) {
            self.flush();
        }
        done
    }

    fn flush(&mut self) {
        if !self.dirty {
            return;
        }
        if let Some(idx) = &self.index {
            match idx.save(&self.home) {
                Ok(()) => self.stamp = index_stamp(&self.home),
                Err(e) => debug!("runguard: index not saved: {e:#}"),
            }
        }
        self.dirty = false;
        self.last_save = Instant::now();
    }

    fn tick(&mut self) {
        self.flush();
        if self.last_job.elapsed() >= IDLE_UNLOAD && (self.index.is_some() || self.guard.is_some()) {
            debug!("runguard: idle, releasing the index and code checks");
            self.index = None;
            self.guard = None;
            self.games = None;
        }
    }
}

fn run_check(index: &mut Index, root: &Path, scope: Scope, scan: &Scan<'_>, allow: &Allow, launch: bool) -> Done {
    let checked = index::verify(index, root, scope, scan);
    let k = project::key(root);
    let project = index.projects.get_mut(&k).expect("verify adds the project");
    if launch {
        project.launches += 1;
    }
    let allowed = allow.project(root);
    let (verdict, open) = index::decide(project, allow);
    let open: Vec<OpenFinding> = open.into_iter().cloned().collect();
    let fresh: Vec<String> = open.iter().filter(|f| !f.alerted).map(|f| f.file.clone()).collect();
    let alert: Vec<OpenFinding> = open.iter().filter(|f| !f.alerted).cloned().collect();
    if launch {
        for f in project.findings.iter_mut().filter(|f| fresh.contains(&f.file) && f.level == Level::Warning) {
            f.alerted = true;
        }
        if verdict == Verdict::Critical {
            project.blocked += 1;
        }
    }
    Done { verdict, alert, open, checked, note: String::new(), allowed }
}

fn manage(home: &Home, rx: Receiver<Msg>, scan_tx: Sender<Job>, shared: Arc<Shared>, counters: Arc<Counters>) {
    let mut pending: HashMap<u64, Pending> = HashMap::new();
    let mut limiter = Limiter::default();
    loop {
        let wait = pending
            .values()
            .filter(|p| !p.resumed)
            .map(|p| p.deadline.saturating_duration_since(Instant::now()))
            .min()
            .unwrap_or(Duration::from_secs(30));
        match rx.recv_timeout(wait) {
            Ok(Msg::Job(job)) => {
                let deadline = job.queued + job.cfg.runguard.timeout();
                let resumed = !job.suspended;
                pending.insert(job.id, Pending { job: job.clone(), deadline, resumed });
                if scan_tx.send(job).is_err() {
                    break;
                }
            }
            Ok(Msg::Done(id, done)) => {
                let Some(p) = pending.remove(&id) else { continue };
                finish(home, p, done, &shared, &counters, &mut limiter);
            }
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        let now = Instant::now();
        for p in pending.values_mut().filter(|p| !p.resumed && p.deadline <= now) {
            resume(&p.job.ident);
            p.resumed = true;
            info!(
                "runguard: let {} in {} continue after {} ms; the check goes on in the background",
                p.job.command,
                p.job.root.display(),
                p.job.cfg.runguard.timeout().as_millis()
            );
        }
    }
    for p in pending.values().filter(|p| !p.resumed) {
        resume(&p.job.ident);
    }
}

fn resume(id: &Identity) {
    let o = proc::act(id, Op::Resume);
    if !o.ok() && o != Outcome::Gone {
        warn!("runguard: could not resume pid {} ({o:?})", id.pid);
    }
}

fn kill_tree(root: &Identity, cfg: &Config) -> usize {
    let procs = super::source::processes();
    let rails = Guardrails::current(&cfg.exclude);
    let mut env = RealEnv::new();
    let mut queue = vec![(root.pid, root.created)];
    let mut seen = HashSet::new();
    let mut killed = 0;
    while let Some((pid, created)) = queue.pop() {
        if !seen.insert(pid) || seen.len() > 256 {
            continue;
        }
        for (child, (ppid, _)) in procs.iter().filter(|(_, (pp, _))| *pp == pid) {
            let Some(info) = proc::query(*child) else { continue };
            if info.ppid != *ppid || info.created == 0 || info.created < created {
                continue;
            }
            let p =
                Proc { pid: *child, ppid: pid, created: info.created, image: info.image.clone(), ..Proc::default() };
            if rails.protected(&p, true, &mut env).is_some() {
                continue;
            }
            queue.push((*child, info.created));
            if proc::act(&Identity::of(&p), Op::Kill).ok() {
                killed += 1;
            }
        }
    }
    killed
}

fn project_name(root: &Path) -> String {
    root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| root.display().to_string())
}

fn finish(home: &Home, p: Pending, done: Done, shared: &Shared, counters: &Counters, limiter: &mut Limiter) {
    let job = &p.job;
    let waited = job.queued.elapsed().as_millis() as u64;
    let name = project_name(&job.root);
    let root_key = project::key(&job.root);
    let top = done.open.first().cloned().unwrap_or_default();
    let mut entry = LogEntry {
        time: util::now(),
        project: name.clone(),
        root: job.root.display().to_string(),
        command: job.command.clone(),
        pid: job.ident.pid,
        verdict: match done.verdict {
            Verdict::Clean => "clean".into(),
            Verdict::Warning => "warning".into(),
            Verdict::Critical => "critical".into(),
        },
        action: String::new(),
        file: top.file.clone(),
        line: top.line,
        reasons: top.reasons.clone(),
        waited_ms: waited,
        scanned: done.checked.scanned,
        first: done.checked.first,
    };
    if !done.note.is_empty() {
        debug!("runguard: {}", done.note);
    }
    match done.verdict {
        Verdict::Critical => {
            let killed = proc::act(&job.ident, Op::Kill);
            let mut said = Vec::new();
            if !p.resumed {
                if !killed.ok() {
                    resume(&job.ident);
                }
                said.push(match killed {
                    Outcome::Done => "Dwarpal stopped it before any of the project's code ran.".to_string(),
                    Outcome::Gone => "It had already finished.".to_string(),
                    _ => "Windows didn't let Dwarpal stop it.".to_string(),
                });
            } else {
                let children = kill_tree(&job.ident, &job.cfg);
                said.push(match killed {
                    Outcome::Done => format!(
                        "The check took longer than {} s, so it had started; Dwarpal stopped it{}.",
                        job.cfg.runguard.timeout().as_secs(),
                        if children > 0 { format!(" and {children} program(s) it started") } else { String::new() }
                    ),
                    Outcome::Gone => "The check finished after it had already exited.".to_string(),
                    _ => "Windows didn't let Dwarpal stop it.".to_string(),
                });
            }
            counters.blocked.fetch_add(1, Ordering::Relaxed);
            let mut qid = None;
            if job.cfg.runguard.quarantine_files {
                for f in done.open.iter().filter(|f| f.level == Level::Critical) {
                    let path = job.root.join(&f.file);
                    match Quarantine::new(home).isolate(&path, &format!("Run guard: {}", f.reasons.join("; "))) {
                        Ok(q) => {
                            said.push(format!("{} was moved to quarantine.", f.file));
                            qid.get_or_insert(q.id);
                        }
                        Err(e) => said.push(format!("{} could not be quarantined: {e:#}", f.file)),
                    }
                }
            }
            entry.action = if killed.ok() {
                if p.resumed {
                    "stopped"
                } else {
                    "blocked"
                }
            } else {
                "could not stop"
            }
            .into();
            let verb = if p.resumed { "Stopped" } else { "Blocked" };
            let subject = format!("{verb} {} in {name}", job.command);
            let detail = alert_detail(&done.open, &said.join(" "), &job.root);
            warn!("runguard: {subject}: {}", top.place());
            let key = format!("{root_key}|{}", top.file);
            if limiter.allow(&key, Instant::now(), ALERT_WINDOW) {
                alerts::record_kind(home, ALERT_KIND, "critical", &subject, &detail, qid.as_deref());
            }
        }
        Verdict::Warning => {
            if !p.resumed {
                resume(&job.ident);
            }
            shared.mark_fresh(&root_key);
            entry.action = "allowed to run".into();
            if !done.alert.is_empty() {
                let subject = format!("Warning for {} in {name}", job.command);
                let detail = alert_detail(&done.alert, "Dwarpal let it run.", &job.root);
                alerts::record_kind(home, ALERT_KIND, "warning", &subject, &detail, None);
            }
        }
        Verdict::Clean => {
            if !p.resumed {
                resume(&job.ident);
            }
            shared.mark_fresh(&root_key);
            entry.action = if done.allowed { "allowed by you".into() } else { "allowed to run".into() };
        }
    }
    info!(
        "runguard: {} in {}: {} ({} files walked, {} checked, {} ms)",
        job.command, name, entry.verdict, done.checked.walked, done.checked.scanned, waited
    );
    if done.verdict != Verdict::Clean || done.checked.first {
        append_log(home, &entry);
    }
}

const ALERT_FINDINGS: usize = 50;

fn alert_detail(open: &[OpenFinding], done: &str, root: &Path) -> String {
    let mut out = format!("{done}\n\nProject: {}", root.display());
    for f in open.iter().take(ALERT_FINDINGS) {
        out.push_str(&format!("\n\n{} ({}, score {})", f.place(), f.level.label(), f.score));
        for r in f.reasons.iter().take(4) {
            out.push_str(&format!("\n- {r}"));
        }
    }
    if open.len() > ALERT_FINDINGS {
        out.push_str(&format!(
            "\n\n{} more finding(s). See them all with `dwarpal runguard check \"{}\"`.",
            open.len() - ALERT_FINDINGS,
            root.display()
        ));
    }
    out.push_str("\n\nIf you trust this code, allow it with `dwarpal runguard allow <file or folder>` or in Dwarpal > Developer.");
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub watching: bool,
    pub message: String,
    pub timeout_ms: u64,
    pub quarantine_files: bool,
    pub projects: Vec<Summary>,
    pub allow: Allow,
    pub recent: Vec<LogEntry>,
}

pub fn status(home: &Home, cfg: &Config) -> Status {
    let monitor = super::status(home, cfg);
    let watching = cfg.runguard.enabled && monitor.active;
    let message = if !cfg.runguard.enabled {
        "turned off".to_string()
    } else if !cfg.behavior.enabled {
        "needs the behaviour monitor".to_string()
    } else if watching {
        "watching".to_string()
    } else {
        monitor.message
    };
    let mut recent = recent_log(home, 40);
    recent.reverse();
    Status {
        enabled: cfg.runguard.enabled,
        watching,
        message,
        timeout_ms: cfg.runguard.timeout_ms,
        quarantine_files: cfg.runguard.quarantine_files,
        projects: index::load_summary(home),
        allow: Allow::load(home),
        recent,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub root: PathBuf,
    pub verdict: String,
    pub allowed: bool,
    pub findings: Vec<OpenFinding>,
    pub checked: Checked,
    pub millis: u64,
}

pub fn check_path(home: &Home, cfg: &Config, path: &Path) -> Result<CheckReport> {
    let target = normalize(path);
    if !target.is_dir() {
        bail!("{} is not a folder", target.display());
    }
    let root = project::find_root(&target, &stop_dirs()).unwrap_or_else(|| target.clone());
    let started = Instant::now();
    let guard = DevGuard::new(home, cfg, true)?;
    let mut index = Index::load(home);
    let allow = Allow::load(home);
    let threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let scan = Scan { guard: &guard, threads, skip: &cfg.runguard.ignore_dirs, exclude: &cfg.exclude };
    let done = run_check(&mut index, &root, Scope::Sources, &scan, &allow, false);
    index.save(home)?;
    Ok(CheckReport {
        root,
        verdict: match done.verdict {
            Verdict::Clean => "clean".into(),
            Verdict::Warning => "warning".into(),
            Verdict::Critical => "critical".into(),
        },
        allowed: done.allowed,
        findings: done.open,
        checked: done.checked,
        millis: started.elapsed().as_millis() as u64,
    })
}

pub fn allow(home: &Home, path: &Path) -> Result<String> {
    let target = normalize(path);
    let mut list = Allow::load(home);
    let shown = target.display().to_string();
    if target.is_dir() {
        if list.projects.iter().any(|p| project::key(Path::new(p)) == project::key(&target)) {
            return Ok(format!("{shown} was already allowed"));
        }
        list.projects.push(shown.clone());
        list.save(home)?;
        return Ok(format!("Allowed the project {shown}. Dwarpal won't block tools that run its code."));
    }
    if !target.is_file() {
        bail!("{shown} does not exist");
    }
    let sha256 = sha256_file(&target)?;
    let k = project::key(&target);
    list.files.retain(|f| project::key(Path::new(&f.path)) != k);
    list.files.push(AllowedFile { path: shown.clone(), sha256 });
    list.save(home)?;
    Ok(format!("Allowed {shown} as it is now. If the file changes, Dwarpal checks it again."))
}

pub fn forget(home: &Home, path: &Path) -> Result<(usize, usize)> {
    let target = normalize(path);
    let mut list = Allow::load(home);
    let before = list.projects.len() + list.files.len();
    list.projects.retain(|p| !project::under(Path::new(p), &target));
    list.files.retain(|f| !project::under(Path::new(&f.path), &target));
    let unallowed = before - list.projects.len() - list.files.len();
    if unallowed > 0 {
        list.save(home)?;
    }
    let mut index = Index::load(home);
    let dropped = index.forget(&target);
    if dropped > 0 {
        index.save(home)?;
    }
    Ok((unallowed, dropped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn home(dir: &Path) -> Home {
        Home::resolve(Some(dir.join("home"))).unwrap()
    }

    pub fn harmless_obfuscated() -> String {
        let mut body = String::from("(function(a,b){var c=d,e=a();");
        body.push_str(&["whi", "le(!![]){try{var f=parseInt(c(0x1f))"].concat());
        for i in 0..30 {
            body.push_str(&format!("+parseInt(0x{:x})*-parseInt(0x{:x})", 0x100 + i, 0x200 + i));
        }
        body.push_str(
            &[
                ";if(f===b)break;else e['pu",
                "sh'](e['sh",
                "ift']());}catch(g){e['pu",
                "sh'](e['sh",
                "ift']());}}}(h,0x1));",
            ]
            .concat(),
        );
        body
    }

    fn scratch_projects(base: &Path) -> (PathBuf, PathBuf) {
        let clean = base.join("clean-app");
        let dirty = base.join("dirty-app");
        for p in [&clean, &dirty] {
            fs::create_dir_all(p.join("src")).unwrap();
            fs::create_dir_all(p.join(".git")).unwrap();
            fs::write(p.join("package.json"), r#"{"name":"app","scripts":{"dev":"node src/index.js"}}"#).unwrap();
            fs::write(p.join("src").join("util.js"), "export const add = (a, b) => a + b;\n").unwrap();
        }
        fs::write(clean.join("src").join("index.js"), "console.log('hello');\n").unwrap();
        let tail = format!("console.log('hello');{}{}\n", " ".repeat(180), harmless_obfuscated());
        fs::write(dirty.join("src").join("index.js"), tail).unwrap();
        (clean, dirty)
    }

    #[test]
    fn defaults() {
        let c = RunGuardConfig::default();
        assert!(c.enabled && !c.quarantine_files);
        assert_eq!(c.timeout_ms, 5000);
        assert_eq!(c.timeout(), Duration::from_secs(5));
        let full: Config = serde_json::from_str("{}").unwrap();
        assert!(full.runguard.enabled);
        let partial: RunGuardConfig = serde_json::from_str(r#"{"timeout_ms": 10}"#).unwrap();
        assert_eq!(partial.timeout(), Duration::from_millis(500));
    }

    #[test]
    fn check_blocks_dirty_and_passes_clean_then_tracks_changes() {
        let d = tempfile::tempdir().unwrap();
        let home = home(d.path());
        let cfg = Config::default();
        let (clean, dirty) = scratch_projects(&d.path().join("code"));
        let r = check_path(&home, &cfg, &clean.join("src")).unwrap();
        assert_eq!(r.verdict, "clean", "{:?}", r.findings);
        assert!(r.checked.first);
        assert!(project::key(&r.root) == project::key(&clean));
        let again = check_path(&home, &cfg, &clean).unwrap();
        assert!(!again.checked.first);
        assert_eq!(again.checked.scanned, 0, "nothing changed, nothing is scanned");
        let bad = check_path(&home, &cfg, &dirty).unwrap();
        assert_eq!(bad.verdict, "critical", "{:?}", bad.findings);
        assert_eq!(bad.findings[0].file, "src/index.js");
        assert!(bad.findings[0].line >= 1);
        let still = check_path(&home, &cfg, &dirty).unwrap();
        assert_eq!(still.verdict, "critical");
        assert_eq!(still.checked.scanned, 0, "an open critical finding blocks without rescanning");
        std::thread::sleep(Duration::from_millis(20));
        fs::write(clean.join("src").join("new.js"), format!("x();{}{}", " ".repeat(120), harmless_obfuscated()))
            .unwrap();
        let changed = check_path(&home, &cfg, &clean).unwrap();
        assert_eq!(changed.checked.scanned, 1);
        assert_eq!(changed.verdict, "critical");
        fs::remove_file(clean.join("src").join("new.js")).unwrap();
        let fixed = check_path(&home, &cfg, &clean).unwrap();
        assert_eq!(fixed.verdict, "clean");
        assert_eq!(fixed.checked.removed, 1);
        let s = status(&home, &cfg);
        assert_eq!(s.projects.len(), 2);
    }

    #[test]
    fn alerts_list_every_finding_up_to_the_limit() {
        let make = |n: usize| -> Vec<OpenFinding> {
            (0..n).map(|i| OpenFinding { file: format!("src/f{i}.js"), score: 30, ..OpenFinding::default() }).collect()
        };
        let root = Path::new("app");
        let few = alert_detail(&make(15), "Dwarpal let it run.", root);
        assert!((0..15).all(|i| few.contains(&format!("src/f{i}.js"))));
        assert!(!few.contains("more finding"));
        let many = alert_detail(&make(ALERT_FINDINGS + 7), "Dwarpal let it run.", root);
        assert!(many.contains("7 more finding(s)") && many.contains("runguard check \"app\""));
    }

    #[test]
    fn allow_and_forget() {
        let d = tempfile::tempdir().unwrap();
        let home = home(d.path());
        let cfg = Config::default();
        let (_, dirty) = scratch_projects(&d.path().join("code"));
        let file = dirty.join("src").join("index.js");
        assert_eq!(check_path(&home, &cfg, &dirty).unwrap().verdict, "critical");
        assert!(allow(&home, &file).unwrap().contains("Allowed"));
        let r = check_path(&home, &cfg, &dirty).unwrap();
        assert_eq!(r.verdict, "clean");
        assert!(!r.allowed);
        let (unallowed, dropped) = forget(&home, &file).unwrap();
        assert_eq!((unallowed, dropped), (1, 0));
        assert_eq!(check_path(&home, &cfg, &dirty).unwrap().verdict, "critical");
        assert!(allow(&home, &dirty).unwrap().contains("project"));
        assert!(allow(&home, &dirty).unwrap().contains("already"));
        let r = check_path(&home, &cfg, &dirty).unwrap();
        assert_eq!(r.verdict, "clean");
        assert!(r.allowed);
        let (unallowed, dropped) = forget(&home, &dirty).unwrap();
        assert_eq!((unallowed, dropped), (1, 1));
        assert!(check_path(&home, &cfg, &dirty).unwrap().checked.first);
        assert!(allow(&home, &d.path().join("missing")).is_err());
    }

    #[test]
    fn finish_logs_alerts_and_respects_limits() {
        let d = tempfile::tempdir().unwrap();
        let home = home(d.path());
        let shared = Shared::default();
        let counters = Counters::default();
        let mut limiter = Limiter::default();
        let job = Job {
            id: 1,
            ident: Identity { pid: 0x7fff_fff0, created: 1, image: r"C:\x\node.exe".into() },
            root: PathBuf::from(r"C:\code\my-app"),
            command: "npm run dev".into(),
            installer: false,
            suspended: false,
            cfg: Arc::new(Config::default()),
            queued: Instant::now(),
        };
        let bad = OpenFinding {
            file: "src/index.js".into(),
            level: Level::Critical,
            score: 120,
            reasons: vec!["code hidden off-screen after a long run of spaces (+45, line 1)".into()],
            line: 1,
            alerted: false,
        };
        let done = Done {
            verdict: Verdict::Critical,
            alert: vec![bad.clone()],
            open: vec![bad],
            checked: Checked::default(),
            note: String::new(),
            allowed: false,
        };
        for _ in 0..2 {
            let p = Pending { job: job.clone(), deadline: Instant::now(), resumed: true };
            finish(&home, p, done.clone(), &shared, &counters, &mut limiter);
        }
        let found: Vec<_> = alerts::recent(&home, 10).into_iter().filter(|a| a.kind == ALERT_KIND).collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].level, "critical");
        assert_eq!(found[0].subject, "Stopped npm run dev in my-app");
        assert!(found[0].detail.contains("src/index.js:1"), "{}", found[0].detail);
        let log = recent_log(&home, 10);
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].file, "src/index.js");
        let clean = Done { verdict: Verdict::Clean, alert: vec![], open: vec![], ..done };
        finish(
            &home,
            Pending { job: job.clone(), deadline: Instant::now(), resumed: true },
            clean,
            &shared,
            &counters,
            &mut limiter,
        );
        assert!(shared.is_fresh(&project::key(&job.root)));
    }

    #[test]
    fn covered_children_and_fresh_projects() {
        let s = Shared::default();
        s.cover(100, 50);
        assert!(s.covers_parent(100, 60));
        assert!(!s.covers_parent(100, 40), "a reused parent PID is not trusted");
        assert!(!s.covers_parent(101, 60));
        s.mark_fresh("c:\\code\\app");
        assert!(s.is_fresh("c:\\code\\app"));
        assert!(!s.is_fresh("c:\\code\\other"));
    }

    #[test]
    fn event_path_is_cheap_for_ordinary_programs() {
        let images = [
            r"C:\Games\Riot Games\VALORANT\live\ShooterGame\Binaries\Win64\VALORANT-Win64-Shipping.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Windows\System32\conhost.exe",
        ];
        let rounds = 50_000;
        let started = Instant::now();
        let mut hits = 0;
        for i in 0..rounds {
            let img = images[i % images.len()];
            if tools::classify(img, "x --type=renderer", &[]).is_some() {
                hits += 1;
            }
        }
        let per = started.elapsed().as_nanos() as f64 / rounds as f64;
        println!("runguard event path: {per:.0} ns per process start");
        assert_eq!(hits, 0);
        assert!(per < 50_000.0, "{per} ns");
    }

    #[cfg(windows)]
    fn spawn_node(dir: &Path) -> (std::process::Child, Instant) {
        use std::process::{Command, Stdio};
        let child = Command::new("node")
            .args(["-e", "process.stdout.write('up\\n');setTimeout(()=>{},20000)"])
            .current_dir(dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        (child, Instant::now())
    }

    #[cfg(windows)]
    fn first_output(child: &mut std::process::Child, started: Instant) -> Option<u128> {
        use std::io::Read;
        let mut out = child.stdout.take()?;
        let mut buf = [0u8; 3];
        out.read_exact(&mut buf).ok()?;
        Some(started.elapsed().as_millis())
    }

    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_run_guard_blocks_only_the_dirty_project() {
        let base = PathBuf::from(std::env::var("DWARPAL_RG_LIVE").expect("set DWARPAL_RG_LIVE to a scratch folder"));
        let (clean, dirty) = (base.join("clean-app"), base.join("dirty-app"));
        assert!(clean.join("src").join("index.js").is_file() && dirty.join("src").join("index.js").is_file());
        let stamp = chrono::Local::now().format("%H%M%S").to_string();
        let home = Home::resolve(Some(base.join(format!("home-live-{stamp}")))).unwrap();
        let mut cfg = Config::default();
        cfg.behavior.launch_guard = false;
        home.save_config(&cfg).unwrap();
        let h = home.clone();
        let root = std::process::id();
        let monitor = std::thread::spawn(move || {
            let mut rt = super::super::Runtime::default();
            super::super::run(&h, cfg, &mut rt, Some(root)).unwrap()
        });
        std::thread::sleep(Duration::from_millis(1500));
        let mut report = Vec::new();
        for round in 0..2 {
            let (mut c, c_at) = spawn_node(&clean);
            let (mut b, b_at) = spawn_node(&dirty);
            let c_up = first_output(&mut c, c_at);
            let deadline = Instant::now() + Duration::from_secs(12);
            let mut b_status = None;
            while Instant::now() < deadline && b_status.is_none() {
                b_status = b.try_wait().unwrap();
                std::thread::sleep(Duration::from_millis(50));
            }
            let b_gone = b_at.elapsed().as_millis();
            let clean_alive = c.try_wait().unwrap().is_none();
            report.push(format!(
                "round {round}: clean pid {} printed after {:?} ms, alive {clean_alive}; dirty pid {} exited {:?} after {b_gone} ms",
                c.id(),
                c_up,
                b.id(),
                b_status
            ));
            assert!(c_up.is_some(), "the clean project's node must be resumed");
            assert!(clean_alive, "the clean project's node must keep running");
            assert!(b_status.is_some_and(|s| !s.success()), "the dirty project's node must be stopped");
            for ch in [&mut c, &mut b] {
                let _ = ch.kill();
                let _ = ch.wait();
            }
            std::thread::sleep(Duration::from_millis(3500));
        }
        std::thread::sleep(Duration::from_millis(500));
        std::fs::write(home.stop_flag(), b"stop").unwrap();
        monitor.join().unwrap();
        for line in &report {
            println!("{line}");
        }
        let log = recent_log(&home, 20);
        for e in &log {
            println!(
                "log: {} {} pid {} {} in {} waited {} ms scanned {} first {} {}:{}",
                e.verdict, e.action, e.pid, e.command, e.project, e.waited_ms, e.scanned, e.first, e.file, e.line
            );
        }
        let found: Vec<_> = alerts::recent(&home, 20).into_iter().filter(|a| a.kind == ALERT_KIND).collect();
        for a in &found {
            println!("alert: {} {}", a.level, a.subject);
        }
        assert!(log.iter().any(|e| e.verdict == "critical" && e.action == "blocked" && e.file == "src/index.js"));
        assert!(log.iter().any(|e| e.verdict == "clean" && e.project == "clean-app"));
        assert!(found.iter().any(|a| a.level == "critical" && a.subject.contains("in dirty-app")));
    }

    #[cfg(windows)]
    fn usage() -> (u64, usize) {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut e, mut k, mut u) = (zero, zero, zero, zero);
        let mut mem: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
        mem.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        unsafe {
            GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u);
            GetProcessMemoryInfo(GetCurrentProcess(), &mut mem, mem.cb);
        }
        let v = |f: FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
        (v(k) + v(u), mem.WorkingSetSize)
    }

    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_idle_cost_with_and_without_run_guard() {
        let base = PathBuf::from(std::env::var("DWARPAL_RG_LIVE").expect("set DWARPAL_RG_LIVE to a scratch folder"));
        let secs = 20;
        let mut lines = Vec::new();
        for on in [false, true, false, true] {
            let home = Home::resolve(Some(base.join(format!("home-idle-{on}")))).unwrap();
            let _ = std::fs::remove_file(home.stop_flag());
            let mut cfg = Config::default();
            cfg.behavior.launch_guard = false;
            cfg.runguard.enabled = on;
            home.save_config(&cfg).unwrap();
            let h = home.clone();
            let root = std::process::id();
            let monitor = std::thread::spawn(move || {
                let mut rt = super::super::Runtime::default();
                super::super::run(&h, cfg, &mut rt, Some(root)).unwrap()
            });
            std::thread::sleep(Duration::from_secs(3));
            let (cpu0, mem0) = usage();
            std::thread::sleep(Duration::from_secs(secs));
            let (cpu1, mem1) = usage();
            std::fs::write(home.stop_flag(), b"stop").unwrap();
            monitor.join().unwrap();
            lines.push(format!(
                "run guard {}: {:.3}% of one core, working set {:.1} MB (change {:+.1} MB)",
                if on { "on " } else { "off" },
                (cpu1 - cpu0) as f64 / 1e7 / secs as f64 * 100.0,
                mem1 as f64 / 1048576.0,
                (mem1 as f64 - mem0 as f64) / 1048576.0
            ));
        }
        for l in &lines {
            println!("{l}");
        }
    }
}
