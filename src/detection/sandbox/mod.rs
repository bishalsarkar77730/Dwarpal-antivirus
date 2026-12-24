mod facts;
mod host;
mod link;
#[cfg(debug_assertions)]
pub mod probe;
mod proto;
mod status;
#[cfg(windows)]
mod win;
mod worker;

pub use facts::Unread;
pub use status::{publish_to, status, Mode, Status};

use crate::config::Home;
use crate::detection::unpack::{self, Plan, Walked};
use crate::detection::yara::{Match, YaraRules};
use crate::platform::perf;
use anyhow::Result;
use host::{Fault, Settings, StartError, Trouble, Worker};
use std::collections::{HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

pub const COMMAND: &str = "scan-worker";

const STACK: usize = 16 * 1024 * 1024;
const POLL: Duration = Duration::from_millis(100);
const RETRY_SANDBOX: Duration = Duration::from_secs(600);
const RESTART_BURST: f64 = 8.0;
const RESTART_EVERY: f64 = 10.0;
const REMEMBERED: usize = 1024;
const MAX_ROUNDS: usize = 1000;
const ALERTS_PER_HOUR: usize = 10;
const KNOWN_TROUBLE: &str = "the scan process already failed on this file twice";

static WORKER_EXE: Mutex<Option<PathBuf>> = Mutex::new(None);
static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static ALERTS: Mutex<Option<Alerts>> = Mutex::new(None);

pub fn use_worker(exe: PathBuf) {
    *WORKER_EXE.lock().unwrap_or_else(|e| e.into_inner()) = Some(exe);
}

fn worker_exe() -> Option<PathBuf> {
    WORKER_EXE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn watch_stop(stop: Arc<AtomicBool>) {
    let _ = STOP.set(stop);
}

fn stopping() -> bool {
    STOP.get().is_some_and(|s| s.load(Ordering::SeqCst))
}

pub fn worker_main(args: impl Iterator<Item = String>) -> i32 {
    worker::main(args)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Skipped,
    Clear,
    Found(String),
    Doubtful(String),
    Incomplete(String),
}

impl From<Match> for Check {
    fn from(m: Match) -> Self {
        if m.sure {
            Check::Found(m.threat)
        } else {
            Check::Doubtful(m.threat)
        }
    }
}

#[derive(Debug)]
pub struct Member<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
    pub check: Check,
}

struct Alerts {
    since: Instant,
    sent: usize,
    subjects: HashSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub sandbox: bool,
    pub max_bytes: u64,
    pub timeout: Duration,
}

#[derive(Debug)]
struct Local {
    rules: Option<Arc<YaraRules>>,
    since: Instant,
    retry: bool,
}

#[derive(Debug)]
enum State {
    Idle,
    Starting,
    Ready(Arc<Worker>),
    Local(Local),
}

#[derive(Debug)]
enum Backend {
    Worker(Arc<Worker>),
    Local(Option<Arc<YaraRules>>),
}

#[derive(Debug)]
struct Restarts {
    left: f64,
    counted: Instant,
}

pub struct Content {
    home: Home,
    sources: Vec<Vec<u8>>,
    options: Options,
    state: Mutex<State>,
    changed: Condvar,
    standby: Mutex<Option<Arc<Content>>>,
    restarts: Mutex<Restarts>,
    started: AtomicBool,
    refused: Mutex<VecDeque<String>>,
}

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Content")
            .field("options", &self.options)
            .field("sources", &self.sources.len())
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn pack(text: &str) -> Vec<u8> {
    let mut w = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    w.write_all(text.as_bytes()).and_then(|()| w.finish()).unwrap_or_default()
}

fn unpack_text(data: &[u8]) -> Option<String> {
    let mut text = String::new();
    flate2::read::DeflateDecoder::new(data).read_to_string(&mut text).ok()?;
    Some(text)
}

impl Content {
    pub fn new(home: &Home, sources: &[String], options: Options, standby: Option<Arc<Content>>) -> Arc<Self> {
        Arc::new(Self {
            home: home.clone(),
            sources: sources.iter().map(|s| pack(s)).collect(),
            options,
            state: Mutex::new(State::Idle),
            changed: Condvar::new(),
            standby: Mutex::new(standby),
            restarts: Mutex::new(Restarts { left: RESTART_BURST, counted: Instant::now() }),
            started: AtomicBool::new(false),
            refused: Mutex::new(VecDeque::new()),
        })
    }

    pub fn has_rules(&self) -> bool {
        !self.sources.is_empty()
    }

    fn texts(&self) -> Vec<String> {
        self.sources.iter().filter_map(|s| unpack_text(s)).collect()
    }

    pub fn warm(self: &Arc<Self>) {
        let mut state = lock(&self.state);
        if self.has_rules() && matches!(*state, State::Idle) {
            *state = State::Starting;
            drop(state);
            self.launch();
        }
    }

    pub fn rule_count(self: &Arc<Self>) -> usize {
        if !self.has_rules() {
            return 0;
        }
        self.warm();
        let mut state = lock(&self.state);
        loop {
            match &*state {
                State::Ready(w) => return w.rules(),
                State::Local(l) => return l.rules.as_ref().map_or(0, |r| r.count()),
                State::Idle => return 0,
                State::Starting if stopping() => return 0,
                State::Starting => {
                    state = self.changed.wait_timeout(state, POLL).unwrap_or_else(|e| e.into_inner()).0;
                }
            }
        }
    }

    pub fn trim(&self) {
        let worker = match &*lock(&self.state) {
            State::Ready(w) => Arc::clone(w),
            _ => return,
        };
        worker.trim();
    }

    fn launch(self: &Arc<Self>) {
        let background = perf::thread_in_background();
        let me = Arc::clone(self);
        let body = move || {
            if background {
                perf::enter_thread_background();
            }
            me.prepare();
        };
        if let Err(e) = thread::Builder::new().name("scan-sandbox".into()).stack_size(STACK).spawn(body) {
            log::warn!("could not prepare the scan process: {e}");
            self.become_local("Windows could not start a thread", true);
        }
    }

    fn prepare(&self) {
        if self.started.swap(true, Ordering::SeqCst) {
            self.wait_turn();
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.start_worker()));
        match outcome.unwrap_or_else(|_| Err(Some("the scan process could not be prepared".into()))) {
            Ok(worker) => {
                let (pid, reduced) = (worker.pid(), worker.reduced());
                let mode = if reduced { Mode::Reduced } else { Mode::On };
                status::update(mode, None, Some(pid));
                self.settle(State::Ready(Arc::new(worker)));
            }
            Err(Some(why)) => {
                log::warn!("files are checked without the separate scan process: {why}");
                self.become_local(&why, true);
            }
            Err(None) => self.become_local("", false),
        }
    }

    fn start_worker(&self) -> Result<Worker, Option<String>> {
        if !self.options.sandbox {
            return Err(None);
        }
        let Some(exe) = worker_exe() else {
            log::debug!("this program has no scan process");
            return Err(None);
        };
        let settings = Settings {
            max_bytes: self.options.max_bytes,
            timeout: self.options.timeout,
            background: perf::thread_in_background(),
        };
        let mut texts = self.texts();
        if texts.is_empty() {
            texts.push(String::new());
        }
        match host::start(&exe, &texts, settings) {
            Ok(worker) => Ok(worker),
            Err(StartError::Rules(_)) => match host::start(&exe, &[String::new()], settings) {
                Ok(worker) => Ok(worker),
                Err(StartError::Rules(e) | StartError::Sandbox(e)) => Err(Some(e)),
            },
            Err(StartError::Sandbox(e)) => Err(Some(e)),
        }
    }

    fn become_local(&self, why: &str, retry: bool) {
        if retry {
            status::update(Mode::Fallback, Some(why.to_string()), None);
        } else if !self.options.sandbox {
            status::update(Mode::Off, None, None);
        }
        let keep = matches!(&*lock(&self.state), State::Local(l) if l.rules.is_some() || !self.has_rules());
        if !keep {
            let compiled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.compile())).unwrap_or(None);
            self.settle(State::Local(Local { rules: compiled.map(Arc::new), since: Instant::now(), retry }));
        }
    }

    fn compile(&self) -> Option<YaraRules> {
        let mut texts = self.texts().into_iter().peekable();
        while let Some(text) = texts.next() {
            match YaraRules::compile(&text) {
                Ok(rules) if rules.count() > 0 => {
                    return Some(rules.with_limits(self.options.max_bytes, self.options.timeout));
                }
                Ok(_) => return None,
                Err(e) if texts.peek().is_some() => {
                    log::warn!("YARA rules failed to compile without the disabled rules ({e:#}); loading all of them")
                }
                Err(e) => log::warn!("YARA rules failed to compile: {e:#}"),
            }
        }
        None
    }

    fn settle(&self, next: State) {
        *lock(&self.state) = next;
        *lock(&self.standby) = None;
        self.changed.notify_all();
    }

    fn wait_turn(&self) {
        while !stopping() {
            {
                let mut r = lock(&self.restarts);
                r.left = (r.left + r.counted.elapsed().as_secs_f64() / RESTART_EVERY).min(RESTART_BURST);
                r.counted = Instant::now();
                if r.left >= 1.0 {
                    r.left -= 1.0;
                    return;
                }
            }
            thread::sleep(POLL);
        }
    }

    fn standby_backend(&self) -> Option<Backend> {
        let old = lock(&self.standby).clone()?;
        let state = lock(&old.state);
        match &*state {
            State::Ready(w) if !w.dead() => Some(Backend::Worker(Arc::clone(w))),
            State::Local(l) => Some(Backend::Local(l.rules.clone())),
            _ => None,
        }
    }

    fn backend(self: &Arc<Self>) -> Option<Backend> {
        loop {
            if stopping() {
                return None;
            }
            let mut state = lock(&self.state);
            match &mut *state {
                State::Ready(w) if !w.dead() => return Some(Backend::Worker(Arc::clone(w))),
                State::Local(l) => {
                    let rules = l.rules.clone();
                    let again = l.retry && l.since.elapsed() >= RETRY_SANDBOX;
                    if again {
                        l.since = Instant::now();
                    }
                    drop(state);
                    if again {
                        self.launch();
                    }
                    return Some(Backend::Local(rules));
                }
                State::Starting => {
                    drop(state);
                    if let Some(old) = self.standby_backend() {
                        return Some(old);
                    }
                    let state = lock(&self.state);
                    if matches!(*state, State::Starting) {
                        drop(self.changed.wait_timeout(state, POLL));
                    }
                }
                State::Idle | State::Ready(_) => {
                    if matches!(*state, State::Ready(_)) {
                        status::restarted();
                    }
                    *state = State::Starting;
                    drop(state);
                    self.launch();
                }
            }
        }
    }

    fn remember(&self, sha: &str) {
        let mut list = lock(&self.refused);
        if !sha.is_empty() && !list.iter().any(|s| s == sha) {
            if list.len() >= REMEMBERED {
                list.pop_front();
            }
            list.push_back(sha.to_string());
        }
    }

    pub fn scan(self: &Arc<Self>, path: &Path, sha: &str, data: &[u8]) -> Check {
        if !self.has_rules() || data.is_empty() || data.len() as u64 > self.options.max_bytes {
            return Check::Clear;
        }
        if lock(&self.refused).iter().any(|s| s == sha) {
            return Check::Incomplete(KNOWN_TROUBLE.into());
        }
        let name = path.file_name().map(|n| unpack::tidy_name(&n.to_string_lossy())).unwrap_or_default();
        let mut last: Option<Fault> = None;
        for _ in 0..MAX_ROUNDS {
            match self.backend() {
                None => break,
                Some(Backend::Local(_)) if last.is_some() => break,
                Some(Backend::Local(rules)) => {
                    return rules.and_then(|r| r.scan_file_data(path, data)).map_or(Check::Clear, Check::from);
                }
                Some(Backend::Worker(w)) => match w.scan(&name, data, last.is_some()) {
                    Ok(check) => return check,
                    Err(f) if f.trouble == Trouble::Gone => {}
                    Err(f) if last.is_some() || matches!(f.trouble, Trouble::Stopping | Trouble::Busy) => {
                        if f.alone {
                            self.remember(sha);
                        }
                        last = Some(f);
                        break;
                    }
                    Err(f) => last = Some(f),
                },
            }
        }
        Check::Incomplete(last.map_or("the scan process is not available", Fault::text).into())
    }

    pub fn walk(
        self: &Arc<Self>,
        path: &Path,
        plan: &Plan,
        scan: bool,
        visit: &mut dyn FnMut(Member<'_>) -> ControlFlow<()>,
    ) -> Result<Walked> {
        let scan = scan && self.has_rules();
        let mut seen = 0usize;
        let mut last: Option<Fault> = None;
        for _ in 0..MAX_ROUNDS {
            match self.backend() {
                None => break,
                Some(Backend::Local(_)) if last.is_some() => break,
                Some(Backend::Local(_)) => return walk_here(path, plan, visit),
                Some(Backend::Worker(w)) => {
                    let mut file = File::open(path)?;
                    let size = file.metadata()?.len();
                    let mut index = 0;
                    let mut fresh = |m: Member<'_>| {
                        index += 1;
                        if index <= seen {
                            return ControlFlow::Continue(());
                        }
                        seen = index;
                        visit(m)
                    };
                    match w.unpack(&mut file, size, plan, scan, last.is_some(), &mut fresh) {
                        Ok(done) => {
                            if let Some(why) = done.problem.as_deref().filter(|_| done.failed) {
                                self.report(&path.display().to_string(), why);
                            }
                            return Ok(done);
                        }
                        Err(f) if f.trouble == Trouble::Gone => {}
                        Err(f) if last.is_some() || matches!(f.trouble, Trouble::Stopping | Trouble::Busy) => {
                            last = Some(f);
                            break;
                        }
                        Err(f) => last = Some(f),
                    }
                }
            }
        }
        let why = last.map_or("the scan process is not available", Fault::text);
        self.report(&path.display().to_string(), why);
        let problem = Some(format!("the archive could not be fully checked: {why}"));
        Ok(Walked { members: seen, problem, failed: true })
    }

    pub fn report(&self, subject: &str, why: &str) {
        if stopping() {
            return;
        }
        let tell = {
            let mut guard = lock(&ALERTS);
            let fresh = || Alerts { since: Instant::now(), sent: 0, subjects: HashSet::new() };
            let a = guard.get_or_insert_with(fresh);
            if a.since.elapsed() >= Duration::from_secs(3600) {
                *a = fresh();
            }
            if a.subjects.len() >= REMEMBERED || !a.subjects.insert(subject.to_string()) {
                None
            } else {
                a.sent += 1;
                Some(a.sent <= ALERTS_PER_HOUR)
            }
        };
        let Some(alert) = tell else {
            log::debug!("{subject} could not be fully checked: {why}");
            return;
        };
        log::warn!("{subject} could not be fully checked: {why}");
        status::unchecked(subject);
        if alert {
            crate::alerts::record_kind(
                &self.home,
                "scan-incomplete",
                "warning",
                subject,
                &format!("This file could not be fully checked: {why}. Open it only if you trust where it came from."),
                None,
            );
        }
    }
}

pub fn walk_here(path: &Path, plan: &Plan, visit: &mut dyn FnMut(Member<'_>) -> ControlFlow<()>) -> Result<Walked> {
    let file = File::open(path)?;
    Ok(unpack::unpack(file, plan, &mut |name, data| visit(Member { name, data, check: Check::Skipped })))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = "rule Demo { strings: $a = \"SANDBOX-UNIT-MARKER\" condition: $a }";

    fn content(sources: &[String], sandbox: bool) -> (tempfile::TempDir, Arc<Content>) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        let options = Options { sandbox, max_bytes: 1 << 20, timeout: Duration::from_secs(5) };
        (dir, Content::new(&home, sources, options, None))
    }

    #[test]
    fn rule_text_is_kept_small_and_intact() {
        let text = RULE.repeat(500);
        let packed = pack(&text);
        assert!(packed.len() < text.len() / 5);
        assert_eq!(unpack_text(&packed).as_deref(), Some(text.as_str()));
    }

    #[test]
    fn switched_off_scans_in_the_same_process() {
        let (_d, c) = content(&[RULE.to_string()], false);
        assert_eq!(c.rule_count(), 1);
        assert_eq!(c.scan(Path::new("a"), "1", b"x SANDBOX-UNIT-MARKER"), Check::Found("YARA.Demo".into()));
        assert_eq!(c.scan(Path::new("a"), "2", b"harmless"), Check::Clear);
    }

    #[test]
    fn broken_rules_fall_back_to_the_full_text() {
        let (_d, c) = content(&["rule Broken { condition: nosuch.x }".into(), RULE.into()], false);
        assert_eq!(c.rule_count(), 1);
        let (_d, none) = content(&[], true);
        assert_eq!(none.rule_count(), 0);
        assert_eq!(none.scan(Path::new("a"), "1", b"SANDBOX-UNIT-MARKER"), Check::Clear);
    }

    #[test]
    fn restarts_are_limited() {
        let (_d, c) = content(&[], true);
        let started = Instant::now();
        for _ in 0..RESTART_BURST as usize {
            c.wait_turn();
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(lock(&c.restarts).left < 1.0);
    }

    #[test]
    fn a_file_that_failed_twice_is_not_tried_again() {
        let (_d, c) = content(&[RULE.to_string()], false);
        c.remember("abc");
        assert_eq!(c.scan(Path::new("a"), "abc", b"data"), Check::Incomplete(KNOWN_TROUBLE.into()));
        for i in 0..REMEMBERED {
            c.remember(&format!("s{i}"));
        }
        assert_eq!(c.scan(Path::new("a"), "abc", b"data"), Check::Clear);
    }
}
