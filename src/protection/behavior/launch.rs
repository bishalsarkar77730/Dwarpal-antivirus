use super::proc::{self, Op, Outcome};
use super::rules::{plain_path, Proc};
use super::safety::Identity;
use crate::config::{Config, Home};
use crate::detection::scanner::{Scanner, Verdict};
use crate::protection::persistence::trust;
use crate::util::{read_json, sha256_file, write_json_atomic};
use log::{debug, warn};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, SendError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

pub const RULE_ID: &str = "launch.guard";
const MAX_SEEN: usize = 5000;
pub const WATCHDOG_GRACE: Duration = Duration::from_secs(2);
const RESTART_GAP: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Places {
    pub downloads: bool,
    pub temp: bool,
    pub usb: bool,
    pub desktop: bool,
    pub download_dirs: Vec<String>,
    pub temp_dirs: Vec<String>,
    pub desktop_dirs: Vec<String>,
}

fn dir_key(p: &Path) -> String {
    let s = plain_path(&p.to_string_lossy());
    format!("{}\\", s.trim_end_matches('\\'))
}

impl Places {
    pub fn from_config(cfg: &Config) -> Self {
        let b = &cfg.behavior;
        let svc = &cfg.service;
        Self {
            downloads: b.guard_downloads,
            temp: b.guard_temp,
            usb: b.guard_usb,
            desktop: b.guard_desktop,
            download_dirs: svc.downloads().iter().map(|p| dir_key(p)).collect(),
            temp_dirs: svc.local_app_data().iter().map(|p| dir_key(&p.join("Temp"))).collect(),
            desktop_dirs: svc.desktop().iter().map(|p| dir_key(p)).collect(),
        }
    }

    pub fn classify(&self, image: &str, removable: &mut dyn FnMut(char) -> bool) -> Option<&'static str> {
        let p = plain_path(image);
        let under = |dirs: &[String]| dirs.iter().any(|d| p.starts_with(d.as_str()));
        let in_users = p.contains(r"\users\");
        if self.downloads && (under(&self.download_dirs) || (in_users && p.contains(r"\downloads\"))) {
            return Some("Downloads");
        }
        if self.temp && (under(&self.temp_dirs) || p.contains(r"\appdata\local\temp\")) {
            return Some("Temp");
        }
        if self.desktop && (under(&self.desktop_dirs) || (in_users && p.contains(r"\desktop\"))) {
            return Some("Desktop");
        }
        let b = p.as_bytes();
        if self.usb && b.len() > 3 && b[1] == b':' && b[2] == b'\\' && removable(b[0] as char) {
            return Some("USB drive");
        }
        None
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Seen {
    pub clean: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Cache {
    files: HashMap<String, (u64, Option<SystemTime>, String)>,
    clean: HashSet<String>,
    order: Vec<String>,
    dirty: bool,
}

fn file_key(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

impl Cache {
    pub fn load(path: &Path) -> Self {
        let seen: Seen = read_json(path).unwrap_or_default();
        let mut c = Cache::default();
        for h in seen.clean {
            c.mark_clean(&h);
        }
        c.dirty = false;
        c
    }

    pub fn save(&mut self, path: &Path) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        if let Err(e) = write_json_atomic(path, &Seen { clean: self.order.clone() }) {
            debug!("behavior: launch cache not saved: {e:#}");
        }
    }

    pub fn mark_clean(&mut self, sha: &str) {
        if self.clean.insert(sha.to_string()) {
            self.order.push(sha.to_string());
            if self.order.len() > MAX_SEEN {
                let old = self.order.remove(0);
                self.clean.remove(&old);
            }
            self.dirty = true;
        }
    }

    pub fn remember(&mut self, path: &Path, sha: &str) {
        if let Some((len, modified)) = file_key(path) {
            if self.files.len() > 4096 {
                self.files.clear();
            }
            self.files.insert(plain_path(&path.to_string_lossy()), (len, modified, sha.to_string()));
        }
    }

    pub fn known_clean(&self, path: &Path) -> bool {
        let Some((len, modified)) = file_key(path) else { return false };
        self.files
            .get(&plain_path(&path.to_string_lossy()))
            .is_some_and(|(l, m, sha)| *l == len && *m == modified && self.clean.contains(sha))
    }

    pub fn is_clean_hash(&self, sha: &str) -> bool {
        self.clean.contains(sha)
    }
}

#[derive(Debug, Clone)]
pub struct Job {
    pub ident: Identity,
    pub proc: Proc,
    pub chain: String,
    pub location: &'static str,
    pub suspended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scan {
    Clean(String),
    Listed(String),
    Bad(String),
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub job: Job,
    pub threat: String,
    pub was_suspended: bool,
    pub killed: Outcome,
}

pub trait Sink: Send + Sync {
    fn bad(&self, finding: Finding);
    fn listed(&self, job: &Job, why: &str);
    fn resumed(&self, job: &Job, why: &str);
}

#[derive(Debug)]
enum Msg {
    Job(u64, Job),
    Done(u64, Scan),
    Stop,
}

#[derive(Debug)]
enum Hold {
    Add(u64, Identity, Instant),
    Release(u64),
    Stop,
}

pub struct LaunchGuard {
    tx: Sender<Msg>,
    holds: Sender<Hold>,
    cache: Arc<Mutex<Cache>>,
    next: u64,
    manager: Option<JoinHandle<()>>,
    watchdog: Option<JoinHandle<()>>,
    home: Home,
    timeout: Duration,
    sink: Arc<dyn Sink>,
    last_restart: Option<Instant>,
    warned: bool,
}

impl std::fmt::Debug for LaunchGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchGuard")
            .field("next", &self.next)
            .field("timeout", &self.timeout)
            .field("running", &self.running())
            .finish_non_exhaustive()
    }
}

struct Pending {
    job: Job,
    deadline: Instant,
    resumed: bool,
}

pub fn verdict_of(v: &Verdict) -> Option<String> {
    match v {
        Verdict::Clean => None,
        Verdict::Malicious { threat } => Some(threat.clone()),
        Verdict::Suspicious { score, reasons } => Some(format!("suspicious (score {score}: {})", reasons.join(", "))),
    }
}

struct Scanning {
    home: Home,
    scanner: Option<(u64, Scanner)>,
    cache: Arc<Mutex<Cache>>,
    trusted: HashSet<String>,
}

impl Scanning {
    fn scanner(&mut self) -> anyhow::Result<&Scanner> {
        let version = crate::detection::feeds::version(&self.home);
        if self.scanner.as_ref().is_none_or(|(v, _)| *v != version) {
            let cfg = self.home.load_config().unwrap_or_default();
            self.trusted = cfg.trusted.iter().map(|t| t.to_lowercase()).collect();
            self.scanner = Some((version, Scanner::new(&self.home, &cfg)?));
        }
        Ok(&self.scanner.as_ref().expect("scanner was just built").1)
    }

    fn check(&mut self, path: &Path) -> Scan {
        if let trust::Signature::Signed { signer, .. } = trust::verify(path) {
            return Scan::Clean(format!("signed by {signer}"));
        }
        let sha = match sha256_file(path) {
            Ok(s) => s,
            Err(e) => return Scan::Failed(format!("{e:#}")),
        };
        if self.trusted.contains(&sha) {
            return Scan::Clean("trusted by you".into());
        }
        if self.cache.lock().map(|c| c.is_clean_hash(&sha)).unwrap_or(false) {
            if let Ok(mut c) = self.cache.lock() {
                c.remember(path, &sha);
            }
            return Scan::Clean("seen before".into());
        }
        let verdict = match self.scanner() {
            Ok(s) => s.scan_file_checked(path),
            Err(e) => return Scan::Failed(format!("{e:#}")),
        };
        match verdict {
            Ok(checked) => {
                let v = checked.verdict;
                let listed = v.listed_only().map(str::to_string);
                match verdict_of(&v).filter(|_| listed.is_none()) {
                    None => {
                        if let Some(why) = checked.unchecked {
                            return listed.map_or(Scan::Failed(why), Scan::Listed);
                        }
                        if let Ok(mut c) = self.cache.lock() {
                            c.mark_clean(&sha);
                            c.remember(path, &sha);
                        }
                        listed.map_or_else(|| Scan::Clean("scanned clean".into()), Scan::Listed)
                    }
                    Some(threat) => Scan::Bad(threat),
                }
            }
            Err(e) => Scan::Failed(format!("{e:#}")),
        }
    }
}

impl LaunchGuard {
    pub fn start(home: &Home, timeout: Duration, sink: Arc<dyn Sink>) -> Self {
        let cache = Arc::new(Mutex::new(Cache::load(&seen_path(home))));
        Self::launch(home, timeout, sink, cache)
    }

    fn launch(home: &Home, timeout: Duration, sink: Arc<dyn Sink>, cache: Arc<Mutex<Cache>>) -> Self {
        let (tx, rx) = channel::<Msg>();
        let (holds, holds_rx) = channel::<Hold>();
        let watchdog =
            thread::Builder::new().name("behavior-watchdog".into()).spawn(move || watch(holds_rx, resume_ident)).ok();
        let (scan_tx, scan_rx) = channel::<(u64, PathBuf)>();
        let done_tx = tx.clone();
        let mut scanning =
            Scanning { home: home.clone(), scanner: None, cache: Arc::clone(&cache), trusted: HashSet::new() };
        let _ = thread::Builder::new().name("behavior-scan".into()).spawn(move || {
            for (id, path) in scan_rx {
                let outcome = scanning.check(&path);
                if done_tx.send(Msg::Done(id, outcome)).is_err() {
                    break;
                }
            }
        });
        let seen = seen_path(home);
        let c = Arc::clone(&cache);
        let s = Arc::clone(&sink);
        let release = holds.clone();
        let manager = thread::Builder::new()
            .name("behavior-launch".into())
            .spawn(move || manage(rx, scan_tx, release, timeout, s, c, seen))
            .ok();
        Self {
            tx,
            holds,
            cache,
            next: 0,
            manager,
            watchdog,
            home: home.clone(),
            timeout,
            sink,
            last_restart: None,
            warned: false,
        }
    }

    pub fn running(&self) -> bool {
        [&self.manager, &self.watchdog].iter().all(|h| h.as_ref().is_some_and(|h| !h.is_finished()))
    }

    pub fn ensure_running(&mut self) -> bool {
        if self.running() {
            return true;
        }
        if self.last_restart.is_some_and(|t| t.elapsed() < RESTART_GAP) {
            if !self.warned {
                self.warned = true;
                warn!("behavior: the launch check is not running, so new programs are not held for a scan");
            }
            return false;
        }
        warn!("behavior: the launch check stopped unexpectedly and is being restarted");
        let cache = if self.cache.is_poisoned() {
            Arc::new(Mutex::new(Cache::load(&seen_path(&self.home))))
        } else {
            Arc::clone(&self.cache)
        };
        let fresh = Self::launch(&self.home, self.timeout, Arc::clone(&self.sink), cache);
        let warned = self.warned;
        drop(std::mem::replace(self, fresh));
        self.last_restart = Some(Instant::now());
        self.warned = warned;
        self.running()
    }

    pub fn known_clean(&self, path: &Path) -> bool {
        self.cache.lock().map(|c| c.known_clean(path)).unwrap_or(false)
    }

    pub fn submit(&mut self, job: Job) -> Result<(), Box<Job>> {
        self.next += 1;
        let id = self.next;
        if job.suspended {
            let _ = self.holds.send(Hold::Add(id, job.ident.clone(), Instant::now() + self.timeout + WATCHDOG_GRACE));
        }
        let Err(SendError(Msg::Job(_, mut job))) = self.tx.send(Msg::Job(id, job)) else { return Ok(()) };
        let _ = self.holds.send(Hold::Release(id));
        if job.suspended {
            resume(&job);
            job.suspended = false;
        }
        Err(Box::new(job))
    }
}

impl Drop for LaunchGuard {
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::Stop);
        if let Some(m) = self.manager.take() {
            let _ = m.join();
        }
        let _ = self.holds.send(Hold::Stop);
        if let Some(w) = self.watchdog.take() {
            let _ = w.join();
        }
    }
}

pub fn seen_path(home: &Home) -> PathBuf {
    home.secure_path("behavior-seen.json")
}

fn resume_ident(ident: &Identity) {
    let o = proc::act(ident, Op::Resume);
    if !o.ok() && o != Outcome::Gone {
        warn!("behavior: could not resume pid {} ({:?})", ident.pid, o);
    }
}

fn resume(job: &Job) {
    resume_ident(&job.ident);
}

fn due(holds: &mut HashMap<u64, (Identity, Instant)>, now: Instant) -> Vec<Identity> {
    let mut out = Vec::new();
    holds.retain(|_, (ident, at)| {
        if *at <= now {
            out.push(ident.clone());
            false
        } else {
            true
        }
    });
    out
}

fn watch(rx: Receiver<Hold>, release: impl Fn(&Identity)) {
    let mut holds: HashMap<u64, (Identity, Instant)> = HashMap::new();
    loop {
        let msg = match holds.values().map(|(_, at)| *at).min() {
            Some(at) => rx.recv_timeout(at.saturating_duration_since(Instant::now())),
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match msg {
            Ok(Hold::Add(id, ident, at)) => {
                holds.insert(id, (ident, at));
            }
            Ok(Hold::Release(id)) => {
                holds.remove(&id);
            }
            Ok(Hold::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        for ident in due(&mut holds, Instant::now()) {
            warn!("behavior: pid {} was still held past the scan deadline, so it was resumed", ident.pid);
            release(&ident);
        }
    }
    for (ident, _) in holds.into_values() {
        release(&ident);
    }
}

fn manage(
    rx: Receiver<Msg>,
    scan_tx: Sender<(u64, PathBuf)>,
    holds: Sender<Hold>,
    timeout: Duration,
    sink: Arc<dyn Sink>,
    cache: Arc<Mutex<Cache>>,
    seen: PathBuf,
) {
    let mut pending: HashMap<u64, Pending> = HashMap::new();
    let mut last_save = Instant::now();
    loop {
        let wait = pending
            .values()
            .filter(|p| !p.resumed)
            .map(|p| p.deadline.saturating_duration_since(Instant::now()))
            .min()
            .unwrap_or(Duration::from_secs(5));
        match rx.recv_timeout(wait) {
            Ok(Msg::Job(id, job)) => {
                let path = PathBuf::from(&job.proc.image);
                let resumed = !job.suspended;
                pending.insert(id, Pending { job, deadline: Instant::now() + timeout, resumed });
                if scan_tx.send((id, path)).is_err() {
                    break;
                }
            }
            Ok(Msg::Done(id, outcome)) => {
                let Some(p) = pending.remove(&id) else { continue };
                let release = |held: bool| {
                    if held {
                        let _ = holds.send(Hold::Release(id));
                    }
                };
                match outcome {
                    Scan::Clean(why) => {
                        if !p.resumed {
                            resume(&p.job);
                        }
                        release(!p.resumed);
                        sink.resumed(&p.job, &why);
                    }
                    Scan::Listed(why) => {
                        if !p.resumed {
                            resume(&p.job);
                        }
                        release(!p.resumed);
                        sink.listed(&p.job, &why);
                    }
                    Scan::Failed(why) => {
                        if !p.resumed {
                            resume(&p.job);
                        }
                        release(!p.resumed);
                        debug!("behavior: launch check of {} failed: {why}", p.job.proc.image);
                    }
                    Scan::Bad(threat) => {
                        let killed = proc::act(&p.job.ident, Op::Kill);
                        if !p.resumed && !killed.ok() {
                            resume(&p.job);
                        }
                        release(!p.resumed);
                        sink.bad(Finding { job: p.job, threat, was_suspended: !p.resumed, killed });
                    }
                }
            }
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        let now = Instant::now();
        for (id, p) in pending.iter_mut().filter(|(_, p)| !p.resumed && p.deadline <= now) {
            resume(&p.job);
            p.resumed = true;
            let _ = holds.send(Hold::Release(*id));
            debug!("behavior: resumed {} after the scan timeout; the scan continues", p.job.proc.image);
        }
        if last_save.elapsed() >= Duration::from_secs(60) {
            last_save = Instant::now();
            if let Ok(mut c) = cache.lock() {
                c.save(&seen);
            }
        }
    }
    for (id, p) in pending.iter().filter(|(_, p)| !p.resumed) {
        resume(&p.job);
        let _ = holds.send(Hold::Release(*id));
    }
    if let Ok(mut c) = cache.lock() {
        c.save(&seen);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places() -> Places {
        Places {
            downloads: true,
            temp: true,
            usb: true,
            desktop: false,
            download_dirs: vec![r"d:\dl\".into()],
            temp_dirs: vec![r"c:\users\bob\appdata\local\temp\".into()],
            desktop_dirs: vec![r"c:\users\bob\onedrive\desktop\".into()],
        }
    }

    fn classify(p: &Places, path: &str) -> Option<&'static str> {
        p.classify(path, &mut |c| c.eq_ignore_ascii_case(&'e'))
    }

    #[test]
    fn classifies_guarded_places() {
        let p = places();
        assert_eq!(classify(&p, r"C:\Users\bob\Downloads\setup.exe"), Some("Downloads"));
        assert_eq!(classify(&p, r"D:\DL\tool.exe"), Some("Downloads"));
        assert_eq!(classify(&p, r"C:\Users\bob\AppData\Local\Temp\is-123\setup.tmp"), Some("Temp"));
        assert_eq!(classify(&p, r"\\?\C:\Users\alice\AppData\Local\Temp\x.exe"), Some("Temp"));
        assert_eq!(classify(&p, r"E:\autorun.exe"), Some("USB drive"));
        assert_eq!(classify(&p, r"C:\Users\bob\Desktop\game.exe"), None);
        assert_eq!(classify(&p, r"C:\Program Files\App\app.exe"), None);
        assert_eq!(classify(&p, r"C:\Downloads\x.exe"), None);
        assert_eq!(classify(&p, r"F:\x.exe"), None);
        let mut d = places();
        d.desktop = true;
        assert_eq!(classify(&d, r"C:\Users\bob\Desktop\game.exe"), Some("Desktop"));
        assert_eq!(classify(&d, r"C:\Users\bob\OneDrive\Desktop\x.exe"), Some("Desktop"));
        let off = Places::default();
        assert_eq!(classify(&off, r"C:\Users\bob\Downloads\setup.exe"), None);
        assert_eq!(classify(&off, r"E:\autorun.exe"), None);
    }

    #[test]
    fn cache_tracks_hashes_and_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("a.exe");
        std::fs::write(&exe, b"MZ one").unwrap();
        let mut c = Cache::default();
        assert!(!c.known_clean(&exe));
        c.mark_clean("abc");
        c.remember(&exe, "abc");
        assert!(c.known_clean(&exe));
        std::fs::write(&exe, b"MZ two, longer").unwrap();
        assert!(!c.known_clean(&exe));
        let seen = dir.path().join("seen.json");
        c.save(&seen);
        let back = Cache::load(&seen);
        assert!(back.is_clean_hash("abc"));
        assert!(!back.is_clean_hash("def"));
    }

    #[test]
    fn cache_is_bounded() {
        let mut c = Cache::default();
        for i in 0..(MAX_SEEN + 10) {
            c.mark_clean(&format!("h{i}"));
        }
        assert_eq!(c.order.len(), MAX_SEEN);
        assert!(!c.is_clean_hash("h0"));
        assert!(c.is_clean_hash(&format!("h{}", MAX_SEEN + 9)));
    }

    #[test]
    fn verdicts() {
        assert_eq!(verdict_of(&Verdict::Clean), None);
        assert_eq!(verdict_of(&Verdict::Malicious { threat: "EICAR".into() }).as_deref(), Some("EICAR"));
        let s = verdict_of(&Verdict::Suspicious { score: 70, reasons: vec!["x (+70)".into()] }).unwrap();
        assert!(s.contains("70"));
    }

    fn ident(pid: u32) -> Identity {
        Identity { pid, created: 7, image: format!(r"C:\Users\bob\Downloads\p{pid}.exe") }
    }

    #[test]
    fn a_program_known_only_to_virusshare_is_warned_about_but_not_stopped() {
        use crate::detection::{feeds, md5list};
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        std::fs::create_dir_all(&home.root).unwrap();
        let mut cfg = home.load_config().unwrap_or_default();
        cfg.detection.location_confirmed = true;
        home.save_config(&cfg).unwrap();
        let program = d.path().join("tool.exe");
        let body = [b"MZ".as_slice(), &[7u8; 4096]].concat();
        std::fs::write(&program, &body).unwrap();
        let list = d.path().join("VirusShare_00001.md5");
        std::fs::write(&list, hex::encode(md5list::md5_bytes(&body))).unwrap();
        feeds::import_virusshare(&home, &[list], &mut |_| {}).unwrap();
        let cache = Arc::new(Mutex::new(Cache::default()));
        let mut scanning = Scanning { home: home.clone(), scanner: None, cache, trusted: HashSet::new() };
        assert!(matches!(scanning.check(&program), Scan::Listed(why) if why.contains("VirusShare")));
        assert!(matches!(scanning.check(&program), Scan::Clean(_)));
    }

    struct Quiet;
    impl Sink for Quiet {
        fn bad(&self, _: Finding) {}
        fn listed(&self, _: &Job, _: &str) {}
        fn resumed(&self, _: &Job, _: &str) {}
    }

    fn dead_guard(home: &Home) -> LaunchGuard {
        let mut guard = LaunchGuard::start(home, Duration::from_millis(300), Arc::new(Quiet));
        let (tx, rx) = channel::<Msg>();
        drop(rx);
        let _ = guard.tx.send(Msg::Stop);
        if let Some(m) = guard.manager.take() {
            let _ = m.join();
        }
        guard.tx = tx;
        guard
    }

    #[test]
    fn deadline_list_always_releases_expired_holds() {
        let now = Instant::now();
        let mut holds = HashMap::new();
        holds.insert(1, (ident(101), now - Duration::from_millis(1)));
        holds.insert(2, (ident(102), now));
        holds.insert(3, (ident(103), now + Duration::from_secs(60)));
        let mut freed: Vec<u32> = due(&mut holds, now).into_iter().map(|i| i.pid).collect();
        freed.sort_unstable();
        assert_eq!(freed, vec![101, 102]);
        assert_eq!(holds.len(), 1);
        assert!(due(&mut holds, now).is_empty());
        assert_eq!(due(&mut holds, now + Duration::from_secs(61)).len(), 1);
        assert!(holds.is_empty());
    }

    #[test]
    fn watchdog_resumes_holds_that_nobody_released() {
        let freed = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = channel::<Hold>();
        let f = Arc::clone(&freed);
        let w = thread::spawn(move || watch(rx, move |i: &Identity| f.lock().unwrap().push(i.pid)));
        let soon = Instant::now() + Duration::from_millis(500);
        tx.send(Hold::Add(1, ident(201), soon)).unwrap();
        tx.send(Hold::Add(2, ident(202), soon)).unwrap();
        tx.send(Hold::Release(2)).unwrap();
        tx.send(Hold::Add(3, ident(203), Instant::now() + Duration::from_secs(600))).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while freed.lock().unwrap().is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(*freed.lock().unwrap(), vec![201]);
        tx.send(Hold::Stop).unwrap();
        w.join().unwrap();
        assert_eq!(*freed.lock().unwrap(), vec![201, 203], "every hold left at shutdown is resumed");
    }

    #[test]
    fn dead_manager_is_detected_and_restarted() {
        let home_dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(home_dir.path().to_path_buf())).unwrap();
        let mut guard = dead_guard(&home);
        assert!(!guard.running());
        let job = Job {
            ident: ident(4_000_000),
            proc: Proc::default(),
            chain: String::new(),
            location: "Temp",
            suspended: false,
        };
        assert!(guard.submit(job.clone()).is_err(), "a dead manager must make submit fail");
        assert!(guard.ensure_running());
        assert!(guard.running());
        assert!(guard.submit(job).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn failed_submit_resumes_the_suspended_program() {
        use std::process::{Command, Stdio};
        let home_dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(home_dir.path().to_path_buf())).unwrap();
        let mut guard = dead_guard(&home);
        let mut child = Command::new("ping")
            .args(["-n", "2", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(150));
        let info = proc::query(child.id()).unwrap();
        let id = Identity { pid: info.pid, created: info.created, image: info.image.clone() };
        assert_eq!(proc::act(&id, Op::Suspend), Outcome::Done);
        let p = Proc { pid: info.pid, created: info.created, image: info.image.clone(), ..Proc::default() };
        let back =
            guard.submit(Job { ident: id.clone(), proc: p, chain: String::new(), location: "Temp", suspended: true });
        assert!(back.is_err_and(|j| !j.suspended));
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut exited = false;
        while Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() {
                exited = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        if !exited {
            let _ = proc::act(&id, Op::Kill);
        }
        let _ = child.wait();
        assert!(exited, "the program must be resumed when the manager is gone");
    }

    #[cfg(windows)]
    #[test]
    fn suspended_child_is_resumed_after_the_timeout() {
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Count(AtomicUsize, AtomicUsize);
        impl Sink for Count {
            fn bad(&self, _: Finding) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn listed(&self, _: &Job, _: &str) {}
            fn resumed(&self, _: &Job, _: &str) {
                self.1.fetch_add(1, Ordering::SeqCst);
            }
        }
        let home_dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(home_dir.path().to_path_buf())).unwrap();
        let sink = Arc::new(Count(AtomicUsize::new(0), AtomicUsize::new(0)));
        let mut guard = LaunchGuard::start(&home, Duration::from_millis(300), sink.clone());
        let mut child = Command::new("ping")
            .args(["-n", "20", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let info = proc::query(child.id()).unwrap();
        let ident = Identity { pid: info.pid, created: info.created, image: info.image.clone() };
        assert_eq!(proc::act(&ident, Op::Suspend), Outcome::Done);
        let p = Proc { pid: info.pid, created: info.created, image: info.image.clone(), ..Proc::default() };
        let sent = guard.submit(Job {
            ident: ident.clone(),
            proc: p,
            chain: String::new(),
            location: "Temp",
            suspended: true,
        });
        assert!(sent.is_ok());
        let deadline = Instant::now() + Duration::from_secs(20);
        while sink.1.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(sink.1.load(Ordering::SeqCst), 1, "ping.exe is signed, so it must be resumed as clean");
        assert_eq!(sink.0.load(Ordering::SeqCst), 0);
        drop(guard);
        assert!(child.try_wait().unwrap().is_none());
        assert_eq!(proc::act(&ident, Op::Kill), Outcome::Done);
        let _ = child.wait();
    }
}
