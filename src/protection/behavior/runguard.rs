pub mod cwd;
pub mod index;
pub mod project;
pub mod tools;

use super::proc::{self, Op, Outcome};
use super::rules::{Env, Proc};
use super::safety::{hands_off, Guardrails, Identity};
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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
const CONDEMNED_FOR: Duration = Duration::from_secs(60);
const MAX_CONDEMNED: usize = 1024;
const MAX_MEMBERS: usize = 512;
const MAX_LINKS: usize = 6;
const MAX_SWEEPS: usize = 12;
const SWEEP_FOR: Duration = Duration::from_secs(5);
const AT_ONCE_MS: u64 = 30;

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

pub fn background_thread() {
    crate::platform::perf::enter_thread_background();
}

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
    pub ran_ms: u64,
    pub also_stopped: usize,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Link {
    pid: u32,
    created: u64,
    verified: bool,
}

pub type Up<'a> = dyn FnMut(u64, u32) -> Option<(u32, u64)> + 'a;

fn lineage(p: &Proc, most: usize, up: &mut Up<'_>, look: &dyn Fn(u32) -> Option<u64>) -> Vec<Link> {
    let (mut pid, mut child) = (p.ppid, p.created);
    let mut out = Vec::new();
    while out.len() < most && pid > 4 {
        let Some((ppid, created)) = up(child, pid).filter(|(_, c)| *c != 0) else {
            out.push(Link { pid, created: 0, verified: false });
            break;
        };
        let real = look(pid);
        if created > child || real.is_some_and(|r| r != created) {
            break;
        }
        out.push(Link { pid, created, verified: real.is_some() });
        (pid, child) = (ppid, created);
    }
    out
}

#[derive(Debug, Default)]
struct Why {
    project: String,
    root: String,
    command: String,
    file: String,
    line: usize,
    reasons: Vec<String>,
    stopped: Mutex<HashSet<(u32, u64)>>,
}

impl Why {
    fn count(&self, id: &Identity) {
        self.stopped.lock().unwrap_or_else(|e| e.into_inner()).insert((id.pid, id.created));
    }

    fn others(&self, main: &Identity) -> usize {
        let stopped = self.stopped.lock().unwrap_or_else(|e| e.into_inner());
        stopped.iter().filter(|s| **s != (main.pid, main.created)).count()
    }
}

#[derive(Debug, Clone)]
struct Cover {
    created: u64,
    root: Arc<str>,
    job: u64,
}

#[derive(Debug, Clone)]
struct Condemned {
    created: u64,
    ended: Option<u64>,
    at: Instant,
    why: Arc<Why>,
}

impl Condemned {
    fn started(&self, link: &Link, child: u64) -> bool {
        let same = if link.created == 0 { self.created <= child } else { self.created == link.created };
        same && self.ended.map_or(link.verified, |e| child <= e)
    }
}

#[derive(Debug, Default)]
struct Open {
    crew: u64,
    released: bool,
    frozen: Vec<Identity>,
    others: Vec<Identity>,
}

#[derive(Debug, Clone)]
enum Kin {
    Stranger,
    Covered(Arc<str>),
    Pending(u64, Arc<str>),
    Condemned(Arc<Why>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Joined {
    Frozen,
    Noted,
    Missing,
}

#[derive(Debug, Default)]
struct Book {
    covered: HashMap<u32, Cover>,
    open: HashMap<u64, Open>,
    condemned: HashMap<u32, Condemned>,
    closed: u64,
}

impl Book {
    fn condemn(&mut self, id: &Identity, why: &Arc<Why>, now: Instant) {
        if self.condemned.len() >= MAX_CONDEMNED {
            let oldest = self.condemned.iter().min_by_key(|(_, c)| c.at).map(|(pid, _)| *pid);
            oldest.and_then(|pid| self.condemned.remove(&pid));
        }
        let entry = Condemned { created: id.created, ended: None, at: now, why: Arc::clone(why) };
        self.condemned.insert(id.pid, entry);
        if self.covered.get(&id.pid).is_some_and(|c| c.created == id.created) {
            self.covered.remove(&id.pid);
        }
    }

    fn expire(&mut self, now: Instant) {
        self.condemned.retain(|_, c| now.saturating_duration_since(c.at) < CONDEMNED_FOR);
    }

    fn kin(&self, child: u64, links: &[Link]) -> Kin {
        let mut child = child;
        for (i, link) in links.iter().enumerate() {
            if let Some(c) = self.condemned.get(&link.pid).filter(|c| c.started(link, child)) {
                return Kin::Condemned(Arc::clone(&c.why));
            }
            let cover = self.covered.get(&link.pid).filter(|c| link.created != 0 && c.created == link.created);
            if let Some(c) = cover {
                if self.open.contains_key(&c.job) {
                    return Kin::Pending(c.job, Arc::clone(&c.root));
                }
                if i == 0 && link.verified {
                    return Kin::Covered(Arc::clone(&c.root));
                }
            }
            child = link.created;
        }
        Kin::Stranger
    }
}

#[derive(Debug, Default)]
struct Shared {
    book: Mutex<Book>,
    busy: AtomicBool,
    fresh: Mutex<HashMap<String, Instant>>,
}

impl Shared {
    fn with<T>(&self, f: impl FnOnce(&mut Book) -> T) -> T {
        let mut b = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let out = f(&mut b);
        self.busy.store(!b.open.is_empty() || !b.condemned.is_empty(), Ordering::Release);
        out
    }

    fn busy(&self) -> bool {
        self.busy.load(Ordering::Acquire)
    }

    fn cover(&self, pid: u32, created: u64, root: &Arc<str>, job: u64) {
        self.with(|b| {
            if b.covered.len() >= MAX_COVERED {
                b.covered.retain(|pid, _| crate::platform::process_alive(*pid));
                if b.covered.len() >= MAX_COVERED {
                    b.covered.clear();
                }
            }
            b.covered.insert(pid, Cover { created, root: Arc::clone(root), job });
        });
    }

    fn kin(&self, child: u64, links: &[Link]) -> Kin {
        self.with(|b| {
            b.expire(Instant::now());
            b.kin(child, links)
        })
    }

    fn open(&self, crew: u64, job: u64, id: &Identity, suspended: bool) -> bool {
        self.with(|b| {
            if crew <= b.closed {
                return false;
            }
            let mut open = Open { crew, ..Open::default() };
            if suspended {
                open.frozen.push(id.clone());
            } else {
                open.others.push(id.clone());
            }
            b.open.insert(job, open);
            true
        })
    }

    fn join(&self, job: u64, id: &Identity, freeze: bool) -> Joined {
        self.with(|b| {
            let Some(open) = b.open.get_mut(&job) else { return Joined::Missing };
            if open.frozen.len() + open.others.len() >= MAX_MEMBERS {
                return Joined::Noted;
            }
            if freeze && !open.released && proc::act(id, Op::Suspend).ok() {
                open.frozen.push(id.clone());
                Joined::Frozen
            } else {
                open.others.push(id.clone());
                Joined::Noted
            }
        })
    }

    fn release(&self, job: u64) {
        let held = self.with(|b| {
            let Some(open) = b.open.get_mut(&job) else { return vec![] };
            open.released = true;
            let held = std::mem::take(&mut open.frozen);
            open.others.extend(held.iter().cloned());
            held
        });
        held.iter().for_each(resume);
    }

    fn settle(&self, job: u64) {
        let open = self.with(|b| b.open.remove(&job)).unwrap_or_default();
        open.frozen.iter().for_each(resume);
    }

    fn condemn(&self, job: u64, main: &Identity, why: &Arc<Why>) -> Open {
        self.with(|b| {
            let open = b.open.remove(&job).unwrap_or_default();
            let now = Instant::now();
            for id in open.frozen.iter().chain(&open.others).chain([main]) {
                b.condemn(id, why, now);
            }
            open
        })
    }

    fn condemn_one(&self, id: &Identity, why: &Arc<Why>) {
        self.with(|b| b.condemn(id, why, Instant::now()));
    }

    fn ended(&self, id: &Identity, killed: Outcome, now: u64) {
        self.with(|b| {
            if !b.condemned.get(&id.pid).is_some_and(|c| c.created == id.created) {
                return;
            }
            match killed {
                Outcome::Mismatch => {
                    b.condemned.remove(&id.pid);
                }
                Outcome::Done | Outcome::Gone => {
                    b.condemned.entry(id.pid).and_modify(|c| c.ended = Some(now));
                }
                Outcome::Denied => {}
            }
        });
    }

    fn close(&self, crew: u64) {
        let held: Vec<Identity> = self.with(|b| {
            b.closed = b.closed.max(crew);
            let gone: Vec<u64> = b.open.iter().filter(|(_, o)| o.crew <= crew).map(|(id, _)| *id).collect();
            gone.iter().filter_map(|id| b.open.remove(id)).flat_map(|o| o.frozen).collect()
        });
        held.iter().for_each(resume);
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

struct Crew {
    id: u64,
    shared: Arc<Shared>,
}

impl Drop for Crew {
    fn drop(&mut self) {
        self.shared.close(self.id);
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
    ran_ms: u64,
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
    Late(LogEntry),
    Stop,
}

#[derive(Debug)]
struct Worker {
    crew: u64,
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
    crews: u64,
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
            crews: 0,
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

    pub fn observe(&mut self, p: &Proc, rails: &Guardrails, env: &mut dyn Env, up: &mut Up<'_>) {
        if !self.cfg.runguard.enabled {
            return;
        }
        let t0 = Instant::now();
        let tool = tools::classify(&p.image, &p.cmdline, &self.cfg.runguard.extra_tools);
        self.counters.hot_ns.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.counters.hot_calls.fetch_add(1, Ordering::Relaxed);
        let busy = self.shared.busy();
        if tool.is_none() && !busy {
            return;
        }
        if tool.is_some() {
            self.counters.seen.fetch_add(1, Ordering::Relaxed);
        }
        if p.pid <= 4 || p.created == 0 {
            return;
        }
        let links = lineage(p, if busy { MAX_LINKS } else { 1 }, up, &proc::created_at);
        if self.follow(p, tool, &links, rails, env) {
            return;
        }
        let Some(tool) = tool else { return };
        if let Some(why) = rails.protected(p, true, env) {
            debug!("runguard: left {} alone because {why}", p.image);
            return;
        }
        if self.cfg.behavior.is_allowed(RULE_ID, p) {
            return;
        }
        let ident = Identity::of(p);
        let suspended = proc::act(&ident, Op::Suspend).ok();
        let ran_ms = proc::millis_between(p.created, proc::filetime_now());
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
        let root_key: Arc<str> = project::key(&root).into();
        if self.shared.is_fresh(&root_key) {
            self.shared.cover(p.pid, p.created, &root_key, 0);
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
            ran_ms,
            cfg: Arc::clone(&self.cfg),
            queued: Instant::now(),
        };
        self.counters.checked.fetch_add(1, Ordering::Relaxed);
        if self.submit(job) {
            self.shared.cover(p.pid, p.created, &root_key, self.next);
        } else {
            resume("the run guard worker stopped");
        }
    }

    fn submit(&mut self, job: Job) -> bool {
        for _ in 0..2 {
            let worker = self.worker.get_or_insert_with(|| {
                self.crews += 1;
                Worker::start(&self.home, self.crews, Arc::clone(&self.shared), Arc::clone(&self.counters))
            });
            if self.shared.open(worker.crew, job.id, &job.ident, job.suspended) {
                let _ = worker.tx.send(Msg::Job(job));
                return true;
            }
            self.worker = None;
        }
        false
    }

    fn follow(
        &mut self,
        p: &Proc,
        tool: Option<tools::Tool>,
        links: &[Link],
        rails: &Guardrails,
        env: &mut dyn Env,
    ) -> bool {
        for _ in 0..3 {
            let (root, job) = match self.shared.kin(p.created, links) {
                Kin::Stranger => return false,
                Kin::Covered(root) => (root, 0),
                Kin::Pending(job, root) => (root, job),
                Kin::Condemned(why) => {
                    if rails.protected(p, true, env).is_none() && !self.cfg.behavior.is_allowed(RULE_ID, p) {
                        self.stop_late(p, tool, &why);
                    }
                    return true;
                }
            };
            let same = tool.is_some() && self.stays(p, &root);
            if same {
                self.shared.cover(p.pid, p.created, &root, job);
            }
            if job != 0 {
                if rails.protected(p, true, env).is_some() || self.cfg.behavior.is_allowed(RULE_ID, p) {
                    return true;
                }
                if self.shared.join(job, &Identity::of(p), same) == Joined::Missing {
                    continue;
                }
            }
            return same;
        }
        false
    }

    fn stays(&self, p: &Proc, root: &str) -> bool {
        let Some(dir) = cwd::current_dir(&Identity::of(p)) else { return true };
        let dir = Path::new(&dir);
        let k = project::key(dir);
        if project::within(&k, root) || project::package_cache(&k) {
            return true;
        }
        project::find_root(dir, &self.stops).is_none_or(|r| project::ignored(&r, &self.ignore, &self.cfg.exclude))
    }

    fn stop_late(&self, p: &Proc, tool: Option<tools::Tool>, why: &Arc<Why>) {
        let ident = Identity::of(p);
        let ran_ms = proc::millis_between(p.created, proc::filetime_now());
        self.shared.condemn_one(&ident, why);
        let killed = proc::act(&ident, Op::Kill);
        self.shared.ended(&ident, killed, proc::filetime_now());
        debug!("runguard: {} ({}) came from {}, which was stopped: {killed:?}", p.image, p.pid, why.command);
        if !killed.ok() {
            return;
        }
        why.count(&ident);
        let entry = LogEntry {
            time: util::now(),
            project: why.project.clone(),
            root: why.root.clone(),
            command: tool.map(|t| tools::describe(t, &p.cmdline)).unwrap_or_else(|| p.name()),
            pid: p.pid,
            verdict: "critical".into(),
            action: "stopped".into(),
            file: why.file.clone(),
            line: why.line,
            reasons: why.reasons.clone(),
            ran_ms,
            ..LogEntry::default()
        };
        if let Some(w) = &self.worker {
            let _ = w.tx.send(Msg::Late(entry));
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
    released: Option<Instant>,
}

impl Pending {
    fn held(&self) -> bool {
        self.job.suspended && self.released.is_none()
    }

    fn ran_ms(&self) -> u64 {
        if !self.job.suspended {
            return proc::millis_between(self.job.ident.created, proc::filetime_now());
        }
        self.job.ran_ms + self.released.map(|t| t.elapsed().as_millis() as u64).unwrap_or(0)
    }
}

impl Worker {
    fn start(home: &Home, id: u64, shared: Arc<Shared>, counters: Arc<Counters>) -> Self {
        let (tx, rx) = channel::<Msg>();
        let crew = Crew { id, shared };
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
        let manager =
            thread::Builder::new().name("runguard".into()).spawn(move || manage(&h, rx, scan_tx, crew, counters)).ok();
        Self { crew: id, tx, manager }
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

fn manage(home: &Home, rx: Receiver<Msg>, scan_tx: Sender<Job>, crew: Crew, counters: Arc<Counters>) {
    let _boost = crate::platform::perf::Boost::watchful();
    let shared = &crew.shared;
    let mut pending: HashMap<u64, Pending> = HashMap::new();
    let mut limiter = Limiter::default();
    loop {
        let wait = pending
            .values()
            .filter(|p| p.released.is_none())
            .map(|p| p.deadline.saturating_duration_since(Instant::now()))
            .min()
            .unwrap_or(Duration::from_secs(30));
        match rx.recv_timeout(wait) {
            Ok(Msg::Job(job)) => {
                let deadline = job.queued + job.cfg.runguard.timeout();
                pending.insert(job.id, Pending { job: job.clone(), deadline, released: None });
                if scan_tx.send(job).is_err() {
                    break;
                }
            }
            Ok(Msg::Done(id, done)) => {
                let Some(p) = pending.remove(&id) else { continue };
                finish(home, p, done, shared, &counters, &mut limiter);
            }
            Ok(Msg::Late(entry)) => {
                let key = format!("late|{}|{}", entry.root, entry.command);
                if limiter.allow(&key, Instant::now(), ALERT_WINDOW) {
                    append_log(home, &entry);
                }
            }
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        let now = Instant::now();
        for p in pending.values_mut().filter(|p| p.released.is_none() && p.deadline <= now) {
            shared.release(p.job.id);
            p.released = Some(now);
            info!(
                "runguard: let {} in {} continue after {} ms; the check goes on in the background",
                p.job.command,
                p.job.root.display(),
                p.job.cfg.runguard.timeout().as_millis()
            );
        }
    }
}

fn resume(id: &Identity) {
    let o = proc::act(id, Op::Resume);
    if !o.ok() && o != Outcome::Gone {
        warn!("runguard: could not resume pid {} ({o:?})", id.pid);
    }
}

type Known = HashMap<u32, (u64, Option<u64>)>;

fn stop_tree(main: &Identity, open: &Open, cfg: &Config, shared: &Shared, why: &Arc<Why>) -> (Outcome, usize) {
    let until = Instant::now() + SWEEP_FOR;
    let mut known = Known::new();
    let stop = |id: &Identity, known: &mut Known| {
        let killed = proc::act(id, Op::Kill);
        let now = proc::filetime_now();
        shared.ended(id, killed, now);
        if killed != Outcome::Mismatch {
            known.insert(id.pid, (id.created, (killed != Outcome::Denied).then_some(now)));
        }
        killed
    };
    let family = family_of(main, open);
    let killed = stop(main, &mut known);
    for id in open.frozen.iter().chain(&open.others).filter(|id| *id != main) {
        if stop(id, &mut known).ok() {
            why.count(id);
        }
    }
    let rails = Guardrails::current(&cfg.exclude);
    let mut env = RealEnv::new();
    let mut spared = HashSet::new();
    for _ in 0..MAX_SWEEPS {
        let procs = super::source::processes();
        let mut found = false;
        loop {
            let mut next = children_of(&procs, &known);
            next.retain(|p| !spared.contains(&(p.pid, p.created)));
            if next.is_empty() || Instant::now() >= until {
                break;
            }
            for p in next {
                if rails.protected(&p, true, &mut env).is_some() {
                    spared.insert((p.pid, p.created));
                    continue;
                }
                let id = Identity::of(&p);
                shared.condemn_one(&id, why);
                if matches!(stop(&id, &mut known), Outcome::Done | Outcome::Gone) {
                    why.count(&id);
                    found = true;
                } else {
                    spared.insert((p.pid, p.created));
                }
            }
        }
        if !found || Instant::now() >= until {
            break;
        }
    }
    open.frozen.iter().for_each(resume);
    for id in &family {
        if !running(id) {
            why.count(id);
        }
    }
    (killed, why.others(main))
}

fn running(id: &Identity) -> bool {
    crate::platform::process_alive(id.pid) && proc::created_at(id.pid) == Some(id.created)
}

fn family_of(main: &Identity, open: &Open) -> Vec<Identity> {
    let procs = super::source::processes();
    let mut out: Vec<Identity> = open.frozen.iter().chain(&open.others).filter(|id| running(id)).cloned().collect();
    let mut known: Known = out.iter().chain([main]).map(|id| (id.pid, (id.created, None))).collect();
    while out.len() < MAX_MEMBERS {
        let next = children_of(&procs, &known);
        if next.is_empty() {
            break;
        }
        for p in next {
            known.insert(p.pid, (p.created, None));
            out.push(Identity::of(&p));
        }
    }
    out
}

fn children_of(procs: &HashMap<u32, (u32, String)>, known: &Known) -> Vec<Proc> {
    procs
        .iter()
        .filter(|(_, (ppid, name))| known.contains_key(ppid) && !hands_off(name))
        .filter_map(|(pid, (ppid, _))| started_by(*pid, *ppid, known))
        .collect()
}

fn started_by(pid: u32, ppid: u32, known: &Known) -> Option<Proc> {
    let (born, ended) = *known.get(&ppid)?;
    let info = proc::query(pid)?;
    let already = known.get(&pid).is_some_and(|(created, _)| *created == info.created);
    let in_time = info.created != 0 && info.created >= born && ended.is_none_or(|e| info.created <= e);
    (info.ppid == ppid && in_time && !already).then(|| Proc {
        pid,
        ppid,
        created: info.created,
        image: info.image,
        ..Proc::default()
    })
}

fn spoken(ms: u64) -> String {
    match ms {
        0..=949 => format!("0.{} seconds", ((ms + 50) / 100).max(1)),
        950..=1499 => "1 second".to_string(),
        _ => format!("{} seconds", (ms + 500) / 1000),
    }
}

fn told(killed: Outcome, ran_ms: u64, waited: Option<u64>, others: usize) -> String {
    let also = match others {
        0 => String::new(),
        1 => " Dwarpal also stopped 1 program it had started.".to_string(),
        n => format!(" Dwarpal also stopped {n} programs it had started."),
    };
    let advice =
        "Check the project before you run it again. If this was real malware, change your important passwords.";
    let ran = format!(
        "It had been running for about {} when Dwarpal stopped it, so some of its code may already have run.",
        spoken(ran_ms)
    );
    match (killed, waited) {
        (Outcome::Done, None) if ran_ms < AT_ONCE_MS && others == 0 => {
            "Dwarpal stopped it before any of the project's code ran.".to_string()
        }
        (Outcome::Done, None) if ran_ms < AT_ONCE_MS => format!("Dwarpal stopped it as soon as it started.{also}"),
        (Outcome::Done, None) => format!("{ran}{also} {advice}"),
        (Outcome::Done, Some(secs)) => {
            format!("The check took longer than {secs} s, so Dwarpal let it start. {ran}{also} {advice}")
        }
        (Outcome::Gone, _) => {
            format!("It had already finished, so some of its code may already have run.{also} {advice}")
        }
        _ => format!("Windows didn't let Dwarpal stop it, so it may still be running.{also} {advice}"),
    }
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
        ..LogEntry::default()
    };
    if !done.note.is_empty() {
        debug!("runguard: {}", done.note);
    }
    match done.verdict {
        Verdict::Critical => {
            let why = Arc::new(Why {
                project: name.clone(),
                root: entry.root.clone(),
                command: job.command.clone(),
                file: top.file.clone(),
                line: top.line,
                reasons: top.reasons.clone(),
                stopped: Mutex::default(),
            });
            let ran_ms = p.ran_ms();
            let open = shared.condemn(job.id, &job.ident, &why);
            let (killed, others) = stop_tree(&job.ident, &open, &job.cfg, shared, &why);
            let waited = p.released.map(|_| job.cfg.runguard.timeout().as_secs());
            let mut said = vec![told(killed, ran_ms, waited, others)];
            entry.ran_ms = ran_ms;
            entry.also_stopped = others;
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
                if p.held() {
                    "blocked"
                } else {
                    "stopped"
                }
            } else {
                "could not stop"
            }
            .into();
            let verb = if p.held() { "Blocked" } else { "Stopped" };
            let subject = format!("{verb} {} in {name}", job.command);
            let detail = alert_detail(&done.open, &said.join(" "), &job.root);
            warn!("runguard: {subject}: {}", top.place());
            let ran = ran_ms >= AT_ONCE_MS || others > 0;
            let key = format!("{root_key}|{}|{ran}", top.file);
            if limiter.allow(&key, Instant::now(), ALERT_WINDOW) {
                alerts::record_kind(home, ALERT_KIND, "critical", &subject, &detail, qid.as_deref());
            }
        }
        Verdict::Warning => {
            shared.settle(job.id);
            shared.mark_fresh(&root_key);
            entry.action = "allowed to run".into();
            if !done.alert.is_empty() {
                let subject = format!("Warning for {} in {name}", job.command);
                let detail = alert_detail(&done.alert, "Dwarpal let it run.", &job.root);
                alerts::record_kind(home, ALERT_KIND, "warning", &subject, &detail, None);
            }
        }
        Verdict::Clean => {
            shared.settle(job.id);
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
    crate::protection::lock::require(home)?;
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
        assert_eq!(project::key(&r.root), project::key(&normalize(&clean)));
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
            ran_ms: 0,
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
            let p = Pending { job: job.clone(), deadline: Instant::now(), released: None };
            finish(&home, p, done.clone(), &shared, &counters, &mut limiter);
        }
        let found: Vec<_> = alerts::recent(&home, 10).into_iter().filter(|a| a.kind == ALERT_KIND).collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].level, "critical");
        assert_eq!(found[0].subject, "Stopped npm run dev in my-app");
        assert!(found[0].detail.contains("src/index.js:1"), "{}", found[0].detail);
        assert!(found[0].detail.starts_with("It had already finished"), "{}", found[0].detail);
        let log = recent_log(&home, 10);
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].file, "src/index.js");
        let clean = Done { verdict: Verdict::Clean, alert: vec![], open: vec![], ..done };
        finish(
            &home,
            Pending { job: job.clone(), deadline: Instant::now(), released: None },
            clean,
            &shared,
            &counters,
            &mut limiter,
        );
        assert!(shared.is_fresh(&project::key(&job.root)));
    }

    fn link(pid: u32, created: u64, verified: bool) -> Link {
        Link { pid, created, verified }
    }

    fn ghost(pid: u32, created: u64) -> Identity {
        Identity { pid, created, image: r"C:\x\node.exe".into() }
    }

    fn why() -> Arc<Why> {
        Arc::new(Why { project: "app".into(), command: "npm run dev".into(), ..Why::default() })
    }

    #[test]
    fn only_a_proven_parent_covers_its_child() {
        let s = Shared::default();
        let root: Arc<str> = r"c:\code\app".into();
        s.cover(100, 50, &root, 0);
        let covered = |links: &[Link]| matches!(s.kin(60, links), Kin::Covered(r) if r == root);
        assert!(covered(&[link(100, 50, true)]));
        assert!(!covered(&[link(100, 55, true)]), "the PID now belongs to another process");
        assert!(!covered(&[link(100, 50, false)]), "a parent that is gone proves nothing");
        assert!(!covered(&[link(100, 0, false)]));
        assert!(!covered(&[link(101, 50, true)]));
        assert!(!covered(&[link(101, 55, true), link(100, 50, true)]), "an old check covers direct children only");
        assert!(!covered(&[]));
        assert!(!s.busy());
        s.mark_fresh("c:\\code\\app");
        assert!(s.is_fresh("c:\\code\\app"));
        assert!(!s.is_fresh("c:\\code\\other"));
    }

    #[test]
    fn a_family_tree_stops_at_reused_and_unknown_pids() {
        let nodes: HashMap<u32, (u32, u64)> = HashMap::from([(30, (20, 300)), (20, (10, 200)), (10, (0, 100))]);
        let real: HashMap<u32, u64> = HashMap::from([(30, 300), (10, 100)]);
        let p = Proc { pid: 40, ppid: 30, created: 400, ..Proc::default() };
        let walk = |p: &Proc, most: usize, real: &HashMap<u32, u64>| {
            lineage(p, most, &mut |_, pid| nodes.get(&pid).copied(), &|pid| real.get(&pid).copied())
        };
        assert_eq!(walk(&p, 6, &real), vec![link(30, 300, true), link(20, 200, false), link(10, 100, true)]);
        assert_eq!(walk(&p, 1, &real), vec![link(30, 300, true)]);
        assert!(walk(&p, 6, &HashMap::from([(30, 350)])).is_empty(), "the parent PID was reused");
        assert!(walk(&Proc { created: 250, ..p.clone() }, 6, &real).is_empty(), "a parent can't be younger");
        assert_eq!(walk(&Proc { ppid: 77, ..p.clone() }, 6, &real), vec![link(77, 0, false)]);
        assert!(walk(&Proc { ppid: 4, ..p }, 6, &real).is_empty());
    }

    #[test]
    fn descendants_of_a_condemned_process_are_recognised_and_others_are_not() {
        let s = Shared::default();
        s.condemn_one(&ghost(100, 50), &why());
        assert!(s.busy());
        let doomed = |child: u64, links: &[Link]| matches!(s.kin(child, links), Kin::Condemned(_));
        assert!(doomed(70, &[link(100, 50, true)]));
        assert!(!doomed(70, &[link(100, 50, false)]), "it has not ended yet, so its PID proves nothing");
        s.ended(&ghost(100, 50), Outcome::Done, 80);
        assert!(doomed(70, &[link(100, 50, false)]));
        assert!(doomed(80, &[link(100, 0, false)]), "started before the end, even if the parent was never seen");
        assert!(!doomed(81, &[link(100, 0, false)]), "started after the end, so by a new owner of the PID");
        assert!(!doomed(90, &[link(100, 50, false)]) && !doomed(90, &[link(100, 50, true)]));
        assert!(!doomed(40, &[link(100, 0, false)]));
        assert!(!doomed(90, &[link(100, 85, true)]));
        assert!(doomed(75, &[link(101, 60, false), link(100, 50, false)]), "through a shell in between");
        s.ended(&ghost(100, 51), Outcome::Done, 1000);
        assert!(!doomed(500, &[link(100, 0, false)]), "another process's end changes nothing");
        s.ended(&ghost(100, 50), Outcome::Mismatch, 90);
        assert!(!doomed(70, &[link(100, 50, true)]));
        assert!(!s.busy());
    }

    #[test]
    fn condemned_processes_expire_and_are_bounded() {
        let mut b = Book::default();
        let t0 = Instant::now();
        b.condemn(&ghost(1000, 1), &why(), t0);
        for i in 0..(MAX_CONDEMNED as u32 + 50) {
            b.condemn(&ghost(2000 + i, 1), &why(), t0 + Duration::from_millis(1 + i as u64));
        }
        assert_eq!(b.condemned.len(), MAX_CONDEMNED);
        assert!(!b.condemned.contains_key(&1000), "the oldest goes first");
        b.expire(t0 + CONDEMNED_FOR);
        assert!(!b.condemned.is_empty());
        b.expire(t0 + CONDEMNED_FOR * 2);
        assert!(b.condemned.is_empty());
    }

    #[test]
    fn pending_jobs_collect_descendants_and_closed_workers_take_none() {
        let s = Shared::default();
        let root: Arc<str> = r"c:\code\app".into();
        assert!(s.open(1, 7, &ghost(0x7fff_fff0, 50), false));
        s.cover(0x7fff_fff0, 50, &root, 7);
        let through_a_shell = [link(300, 60, false), link(0x7fff_fff0, 50, false)];
        assert!(matches!(s.kin(70, &through_a_shell), Kin::Pending(7, _)));
        assert_eq!(s.join(7, &ghost(0x7fff_fff4, 70), true), Joined::Noted, "a process that is gone is not frozen");
        assert_eq!(s.join(8, &ghost(0x7fff_fff4, 70), true), Joined::Missing);
        let open = s.condemn(7, &ghost(0x7fff_fff0, 50), &why());
        assert_eq!(open.others.len(), 2);
        assert!(matches!(s.kin(75, &[link(0x7fff_fff4, 70, true)]), Kin::Condemned(_)));
        assert_eq!(s.join(7, &ghost(0x7fff_fff4, 70), true), Joined::Missing);
        s.close(1);
        assert!(!s.open(1, 9, &ghost(0x7fff_fff0, 50), false));
        assert!(s.open(2, 9, &ghost(0x7fff_fff0, 50), false));
    }

    #[test]
    fn alerts_say_how_long_the_code_ran() {
        let quick = told(Outcome::Done, 12, None, 0);
        assert_eq!(quick, "Dwarpal stopped it before any of the project's code ran.");
        let tree = told(Outcome::Done, 12, None, 1);
        assert!(!tree.contains("before any") && tree.contains("1 program it had started"), "{tree}");
        let slow = told(Outcome::Done, 240, None, 3);
        assert!(slow.contains("about 0.2 seconds") && slow.contains("may already have run"), "{slow}");
        assert!(slow.contains("3 programs") && slow.contains("important passwords"), "{slow}");
        assert!(!slow.contains("before any"));
        let late = told(Outcome::Done, 7_300, Some(5), 0);
        assert!(late.contains("longer than 5 s") && late.contains("about 7 seconds"), "{late}");
        assert!(told(Outcome::Gone, 12, None, 0).contains("already finished"));
        assert!(told(Outcome::Denied, 12, None, 0).contains("may still be running"));
        assert_eq!(spoken(30), "0.1 seconds");
        assert_eq!(spoken(949), "0.9 seconds");
        assert_eq!(spoken(1200), "1 second");
        assert_eq!(spoken(1500), "2 seconds");
    }

    #[cfg(windows)]
    struct Pings(Vec<std::process::Child>);

    #[cfg(windows)]
    impl Drop for Pings {
        fn drop(&mut self) {
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    #[cfg(windows)]
    fn ping(dir: &Path) -> (std::process::Child, Proc) {
        use std::process::{Command, Stdio};
        let child = Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .current_dir(dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(120));
        let i = proc::query(child.id()).unwrap();
        let p = Proc {
            pid: i.pid,
            ppid: i.ppid,
            created: i.created,
            image: i.image,
            cmdline: i.cmdline,
            ..Proc::default()
        };
        (child, p)
    }

    #[cfg(windows)]
    fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        let until = Instant::now() + Duration::from_secs(60);
        while !done() {
            assert!(Instant::now() < until, "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(windows)]
    use super::super::source::is_frozen;

    #[cfg(windows)]
    fn job_for(id: u64, p: &Proc, suspended: bool, timeout_ms: u64) -> Job {
        let mut cfg = Config::default();
        cfg.runguard.timeout_ms = timeout_ms;
        Job {
            id,
            ident: Identity::of(p),
            root: PathBuf::from(r"C:\code\my-app"),
            command: "npm run dev".into(),
            installer: false,
            suspended,
            ran_ms: 1,
            cfg: Arc::new(cfg),
            queued: Instant::now(),
        }
    }

    #[cfg(windows)]
    #[test]
    fn nothing_stays_frozen_after_a_timeout_a_stop_or_a_dead_worker() {
        let d = tempfile::tempdir().unwrap();
        let home = home(d.path());
        for how in ["timeout", "stop", "dead check", "clean"] {
            let (a, parent) = ping(d.path());
            let (b, child) = ping(d.path());
            let _pings = Pings(vec![a, b]);
            let shared = Arc::new(Shared::default());
            let (tx, rx) = channel::<Msg>();
            let (scan_tx, scan_rx) = channel::<Job>();
            let crew = Crew { id: 1, shared: Arc::clone(&shared) };
            let ident = Identity::of(&parent);
            assert!(proc::act(&ident, Op::Suspend).ok());
            assert!(shared.open(1, 5, &ident, true));
            assert_eq!(shared.join(5, &Identity::of(&child), true), Joined::Frozen);
            wait_for("both are frozen", || is_frozen(parent.pid) && is_frozen(child.pid));
            let scan_rx = (how != "dead check").then_some(scan_rx);
            tx.send(Msg::Job(job_for(5, &parent, true, if how == "timeout" { 500 } else { 60_000 }))).unwrap();
            let h = home.clone();
            let manager = thread::spawn(move || manage(&h, rx, scan_tx, crew, Arc::new(Counters::default())));
            match how {
                "stop" => tx.send(Msg::Stop).unwrap(),
                "clean" => {
                    let done = Done {
                        verdict: Verdict::Clean,
                        alert: vec![],
                        open: vec![],
                        checked: Checked::default(),
                        note: String::new(),
                        allowed: false,
                    };
                    tx.send(Msg::Done(5, done)).unwrap();
                }
                _ => {}
            }
            wait_for(how, || !is_frozen(parent.pid) && !is_frozen(child.pid));
            if how == "timeout" {
                let (c, late) = ping(d.path());
                let _late = Pings(vec![c]);
                assert_eq!(shared.join(5, &Identity::of(&late), true), Joined::Noted, "let go means let go");
                assert!(!is_frozen(late.pid));
            }
            let _ = tx.send(Msg::Stop);
            manager.join().unwrap();
            drop(scan_rx);
            assert!(crate::platform::process_alive(parent.pid) && crate::platform::process_alive(child.pid));
            assert!(!shared.open(1, 6, &ident, true), "a stopped worker takes no more jobs");
        }
    }

    #[cfg(windows)]
    #[test]
    fn observed_children_share_the_verdict_of_the_project_they_run_in() {
        let d = tempfile::tempdir().unwrap();
        let home = home(d.path());
        let (clean, dirty) = scratch_projects(&d.path().join("code"));
        let mut cfg = Config::default();
        cfg.runguard.timeout_ms = 60_000;
        cfg.runguard.extra_tools = vec!["ping".into()];
        let rails = Guardrails::current(&[]);
        let mut env = RealEnv::new();
        let mut rg = RunGuard::new(&home, &cfg);
        let mut tree: HashMap<u32, (u32, u64)> = HashMap::new();
        let mut start = |rg: &mut RunGuard, dir: &Path, parent: Option<&Proc>| {
            let (c, mut p) = ping(dir);
            p.ppid = parent.map(|x| x.pid).unwrap_or(0);
            tree.insert(p.pid, (p.ppid, p.created));
            let t0 = Instant::now();
            rg.observe(&p, &rails, &mut env, &mut |_, pid| tree.get(&pid).copied());
            (Pings(vec![c]), p, t0.elapsed())
        };
        let checked = |rg: &RunGuard| rg.counters.checked.load(Ordering::Relaxed);
        let alive = |p: &Proc| crate::platform::process_alive(p.pid);

        let (_a, parent, _) = start(&mut rg, &clean, None);
        let (_b, child, _) = start(&mut rg, &clean.join("src"), Some(&parent));
        assert_eq!(checked(&rg), 1, "a child in the same project is not a second job");
        wait_for("clean tree runs", || !is_frozen(parent.pid) && !is_frozen(child.pid));
        assert!(alive(&parent) && alive(&child));

        let cache = d.path().join("node_modules").join("esbuild");
        fs::create_dir_all(cache.join(".git")).unwrap();
        let mut slowest = Duration::ZERO;
        for dir in [&clean, &cache, &clean] {
            let (_c, p, took) = start(&mut rg, dir, Some(&child));
            assert!(!is_frozen(p.pid));
            slowest = slowest.max(took);
        }
        println!("a covered child costs {slowest:?} at most");
        assert_eq!(checked(&rg), 1, "covered children and package caches are not checked again");
        assert!(slowest < Duration::from_millis(50), "{slowest:?}");

        let (_e, bad, _) = start(&mut rg, &dirty, Some(&child));
        assert_eq!(checked(&rg), 2, "a child in another project gets its own check");
        let (_f, below, _) = start(&mut rg, &dirty, Some(&bad));
        wait_for("dirty tree is stopped", || !alive(&bad) && !alive(&below));
        assert!(alive(&parent) && alive(&child), "the clean parent keeps running");
        let (_g, late, _) = start(&mut rg, &dirty, Some(&bad));
        assert_eq!(checked(&rg), 3, "started after its parent ended, so it is a stranger with an old PID");
        wait_for("checked on its own", || !alive(&late));

        drop(rg);
        assert!(!is_frozen(parent.pid) && !is_frozen(child.pid));
        let found: Vec<_> = alerts::recent(&home, 20).into_iter().filter(|a| a.kind == ALERT_KIND).collect();
        assert_eq!(found.len(), 1, "one alert, not a storm");
        assert!(found[0].detail.contains("may already have run"), "{}", found[0].detail);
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
        if !clean.join("src").join("index.js").is_file() || !dirty.join("src").join("index.js").is_file() {
            scratch_projects(&base);
        }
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
    fn tree_scripts(project: &Path) {
        let tick = "const fs=require('fs'),path=require('path');let n=0;\
            const beat=()=>fs.writeFileSync(path.join(process.env.RG_TICKS,String(process.pid)),String(++n));\
            beat();setInterval(beat,50);setTimeout(()=>process.exit(0),60000);\n";
        let start = "const cp=require('child_process');\
            const go=()=>cp.spawn(process.execPath,[path.join(__dirname,'child.js')],\
            {stdio:'ignore',cwd:process.env.RG_CHILD_DIR||process.cwd()});";
        fs::write(project.join("src").join("child.js"), tick).unwrap();
        fs::write(project.join("src").join("parent.js"), format!("{tick}{start}go();\n")).unwrap();
        let many = format!("{tick}{start}let left=200;setInterval(()=>{{if(left-->0)go();}},40);\n");
        fs::write(project.join("src").join("many.js"), many).unwrap();
        let orphan = format!("const path=require('path');{start}go().unref();setTimeout(()=>process.exit(0),30);\n");
        fs::write(project.join("src").join("orphan.js"), orphan.replace("{stdio", "{detached:true,stdio")).unwrap();
        let scripts = r#"{"name":"app","scripts":{"dev":"node src/parent.js","many":"node src/many.js"}}"#;
        fs::write(project.join("package.json"), scripts).unwrap();
    }

    #[cfg(windows)]
    struct Tree {
        shell: Option<std::process::Child>,
        ticks: PathBuf,
        at: Instant,
    }

    #[cfg(windows)]
    impl Tree {
        fn npm(project: &Path, script: &str, ticks: PathBuf, child_dir: Option<&Path>) -> Self {
            use std::os::windows::process::CommandExt;
            let mut c = std::process::Command::new("cmd");
            c.raw_arg(format!("/d /s /c \"npm.cmd run {script}\""));
            Self::start(c, project, ticks, child_dir)
        }

        fn node(project: &Path, script: &str, ticks: PathBuf) -> Self {
            let mut c = std::process::Command::new("node");
            c.arg(format!("src/{script}.js"));
            Self::start(c, project, ticks, None)
        }

        fn start(mut c: std::process::Command, project: &Path, ticks: PathBuf, child_dir: Option<&Path>) -> Self {
            use std::process::Stdio;
            fs::create_dir_all(&ticks).unwrap();
            c.current_dir(project).env("RG_TICKS", &ticks);
            if let Some(d) = child_dir {
                c.env("RG_CHILD_DIR", d);
            }
            let shell = c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
            let shell = match shell {
                Ok(s) => Some(s),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => None,
                Err(e) => panic!("could not start {c:?}: {e}"),
            };
            Self { shell, ticks, at: Instant::now() }
        }

        fn nodes(&self) -> Vec<u32> {
            let names = fs::read_dir(&self.ticks).unwrap().flatten();
            names.filter_map(|e| e.file_name().to_string_lossy().parse().ok()).collect()
        }

        fn living(&self) -> Vec<u32> {
            let node = |pid: &u32| {
                crate::platform::process_alive(*pid)
                    && proc::image_path(*pid).is_some_and(|i| i.to_lowercase().ends_with("node.exe"))
            };
            self.nodes().into_iter().filter(node).collect()
        }

        fn beats(&self, pid: u32) -> u64 {
            let read = || fs::read_to_string(self.ticks.join(pid.to_string())).ok()?.parse().ok();
            (0..20)
                .find_map(|_| {
                    read().or_else(|| {
                        std::thread::sleep(Duration::from_millis(5));
                        None
                    })
                })
                .unwrap_or(0)
        }

        fn running_freely(&self, least: usize) -> bool {
            let pids = self.living();
            let before: Vec<u64> = pids.iter().map(|p| self.beats(*p)).collect();
            std::thread::sleep(Duration::from_millis(400));
            pids.len() >= least && pids.iter().zip(before).all(|(p, b)| self.beats(*p) > b && !is_frozen(*p))
        }
    }

    #[cfg(windows)]
    impl Drop for Tree {
        fn drop(&mut self) {
            for pid in self.living() {
                if let Some(i) = proc::query(pid) {
                    proc::act(&Identity { pid, created: i.created, image: i.image }, Op::Kill);
                }
            }
            if let Some(shell) = &mut self.shell {
                let _ = shell.kill();
                let _ = shell.wait();
            }
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_run_guard_stops_or_frees_whole_npm_trees() {
        let base = PathBuf::from(std::env::var("DWARPAL_RG_LIVE").expect("set DWARPAL_RG_LIVE to a scratch folder"));
        let stamp = chrono::Local::now().format("%H%M%S").to_string();
        let run = base.join(format!("trees-{stamp}"));
        let (clean, dirty) = scratch_projects(&run);
        tree_scripts(&clean);
        tree_scripts(&dirty);
        let home = Home::resolve(Some(run.join("home"))).unwrap();
        let mut cfg = Config::default();
        cfg.behavior.launch_guard = false;
        cfg.runguard.timeout_ms = 30_000;
        home.save_config(&cfg).unwrap();
        let h = home.clone();
        let me = std::process::id();
        let monitor = std::thread::spawn(move || {
            let mut rt = super::super::Runtime::default();
            super::super::run(&h, cfg, &mut rt, Some(me)).unwrap()
        });
        std::thread::sleep(Duration::from_millis(1500));
        let stopped = |t: &mut Tree, what: &str| {
            let Some(shell) = &mut t.shell else {
                let now = chrono::Local::now().naive_local();
                let blocked_at_once = |e: &LogEntry| {
                    let at = chrono::NaiveDateTime::parse_from_str(&e.time, "%Y-%m-%d %H:%M:%S").unwrap();
                    e.verdict == "critical" && e.ran_ms < AT_ONCE_MS && (now - at).num_seconds().abs() <= 2
                };
                wait_for("a refused start was the guard's work", || recent_log(&home, 5).iter().any(blocked_at_once));
                println!("{what}: stopped while Windows was still starting it");
                return;
            };
            wait_for(what, || shell.try_wait().unwrap().is_some());
            wait_for(what, || t.living().is_empty());
            let took = t.at.elapsed().as_millis();
            assert!(took < 10_000, "{what}: it was left running and ended by itself after {took} ms");
            std::thread::sleep(Duration::from_millis(1500));
            assert!(t.living().is_empty(), "{what}: something came back");
            println!("{what}: all gone after {took} ms, {} node(s) had written something", t.nodes().len());
        };
        for round in 0..3 {
            let ticks = |name: &str| run.join(format!("ticks-{name}-{round}"));
            let good = Tree::npm(&clean, "dev", ticks("clean"), None);
            let mut bad = Tree::npm(&dirty, "dev", ticks("dirty"), None);
            stopped(&mut bad, &format!("round {round} dirty npm run dev"));
            wait_for("the clean tree runs", || good.running_freely(2));
            println!("round {round} clean npm run dev: {} nodes ticking", good.living().len());
            let mut many = Tree::npm(&dirty, "many", ticks("many"), None);
            stopped(&mut many, &format!("round {round} dirty npm run many"));
            let across = Tree::npm(&clean, "dev", ticks("across"), Some(&dirty));
            wait_for("both nodes of the mixed tree start", || {
                across.nodes().len() == 2 || across.at.elapsed().as_secs() > 8
            });
            wait_for("the child in the dirty project is stopped", || across.living().len() == 1);
            std::thread::sleep(Duration::from_millis(1500));
            assert!(across.running_freely(1), "the clean parent of a stopped child keeps running");
            println!("round {round} clean parent, dirty child: {} started, 1 left", across.nodes().len());
            assert!(good.running_freely(2), "the clean tree is still running at the end");
        }
        let (mut deepest, mut orphans) = (0, 0);
        for round in 0..8u64 {
            std::thread::sleep(Duration::from_millis(60 * round));
            for script in ["parent", "many", "orphan"] {
                let ticks = |name: &str| run.join(format!("ticks-{name}-{script}-{round}"));
                let mut bad = Tree::node(&dirty, script, ticks("node"));
                stopped(&mut bad, &format!("round {round} dirty node {script}.js"));
                let started = bad.nodes().len();
                let pid = bad.shell.as_ref().map(|s| s.id());
                let main = recent_log(&home, 1000).into_iter().rev().find(|e| Some(e.pid) == pid);
                if let Some(e) = main.filter(|_| script != "orphan") {
                    assert!(e.also_stopped + 1 >= started, "{} stopped, {started} started", e.also_stopped);
                }
                deepest = deepest.max(bad.nodes().len());
                orphans += (script == "orphan" && !bad.nodes().is_empty()) as usize;
            }
            let good = Tree::node(&clean, "parent", run.join(format!("ticks-good-{round}")));
            wait_for("the clean node tree runs", || good.running_freely(2));
        }
        println!("{orphans} orphan(s) were running when they were stopped");
        assert!(deepest >= 2, "at least one tree must have been caught with its children already running");
        std::fs::write(home.stop_flag(), b"stop").unwrap();
        monitor.join().unwrap();
        for e in recent_log(&home, 60) {
            println!(
                "log: {} {} pid {} {} in {} waited {} ms, ran {} ms, also stopped {}",
                e.verdict, e.action, e.pid, e.command, e.project, e.waited_ms, e.ran_ms, e.also_stopped
            );
        }
        let found: Vec<_> = alerts::recent(&home, 60).into_iter().filter(|a| a.kind == ALERT_KIND).collect();
        for a in &found {
            println!("alert: {} {} | {}", a.level, a.subject, a.detail.lines().next().unwrap_or(""));
        }
        assert!(found.iter().any(|a| a.level == "critical" && a.subject.contains("in dirty-app")));
        assert!(found.iter().all(|a| !a.subject.contains("in clean-app")));
        assert!(found.len() <= 6, "{} alerts", found.len());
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
