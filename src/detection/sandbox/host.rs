use super::link::{garbled, Keeper, Link, Patience, Wire};
use super::proto::{self, Reader, Writer};
use super::{Check, Member};
use crate::detection::inspect::{Kind, Source};
use crate::detection::unpack::{Plan, Walked, MAX_ENTRIES, MAX_NAME};
use crate::platform::perf;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub type Lane = Wire<Box<dyn Link>>;

const POLL: Duration = Duration::from_millis(100);
const ALONE_WAIT: Duration = Duration::from_secs(15);
const NESTED_WAIT: Duration = Duration::from_secs(30);
const UNPACK_LIMIT: Duration = Duration::from_secs(30 * 60);
const INSPECT_LIMIT: Duration = Duration::from_secs(120);
const SCAN_GRACE: Duration = Duration::from_secs(5);
const UNPACK_GRACE: Duration = Duration::from_secs(15);
#[cfg(windows)]
const MIB: u64 = 1024 * 1024;

thread_local! {
    static VISITING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    Gone,
    Busy,
    Stopping,
    Died,
    Hung,
    Garbled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub trouble: Trouble,
    pub alone: bool,
}

impl Fault {
    pub fn text(self) -> &'static str {
        match self.trouble {
            Trouble::Hung => "the scan process stopped answering",
            Trouble::Garbled => "the scan process sent an invalid answer",
            Trouble::Busy => "the scan process was too busy",
            Trouble::Stopping => "Dwarpal is stopping",
            Trouble::Gone | Trouble::Died => "the scan process crashed",
        }
    }
}

#[derive(Debug)]
pub enum StartError {
    Rules(String),
    Sandbox(String),
}

#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub max_bytes: u64,
    pub timeout: Duration,
    pub background: bool,
}

struct Lanes {
    idle: Vec<Lane>,
    alone_waiting: usize,
}

pub struct Worker {
    lanes: Mutex<Lanes>,
    freed: Condvar,
    total: usize,
    dead: AtomicBool,
    keeper: Box<dyn Keeper>,
    rules: usize,
    timeout: Duration,
    reduced: bool,
}

impl std::fmt::Debug for Worker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Worker")
            .field("pid", &self.keeper.pid())
            .field("lanes", &self.total)
            .field("rules", &self.rules)
            .field("reduced", &self.reduced)
            .finish_non_exhaustive()
    }
}

struct Held<'a> {
    worker: &'a Worker,
    lanes: Vec<Lane>,
    alone: bool,
    settled: bool,
}

impl Held<'_> {
    fn lane(&mut self) -> &mut Lane {
        &mut self.lanes[0]
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.worker.bury("a request was abandoned");
        }
        if !self.worker.dead() {
            self.worker.lock().idle.append(&mut self.lanes);
        }
        self.worker.freed.notify_all();
    }
}

pub fn greet(
    mut lanes: Vec<Lane>,
    keeper: Box<dyn Keeper>,
    sources: &[String],
    settings: Settings,
    reduced: bool,
) -> Result<Worker, StartError> {
    let broken = |e: io::Error| StartError::Sandbox(format!("the scan process did not start: {e}"));
    let Some(first) = lanes.first_mut() else { return Err(StartError::Sandbox("no connection".into())) };
    first.be_patient(Patience { soft: Duration::from_secs(10), hard: Duration::from_secs(30) });
    let (kind, body) = first.receive(proto::MAX_SMALL).map_err(broken)?;
    let version = Reader::new(&body).text(64).map_err(broken)?;
    if kind != proto::HELLO || version != proto::VERSION {
        return Err(StartError::Sandbox("dwarpal.exe is a different version".into()));
    }
    let mut rejected = String::new();
    for source in sources {
        first.be_patient(Patience { soft: Duration::from_secs(90), hard: Duration::from_secs(600) });
        let head = Writer::default()
            .flag(settings.background)
            .u64(settings.max_bytes)
            .u64(settings.timeout.as_millis() as u64);
        first.send(proto::LOAD, &head.0, source.as_bytes()).map_err(broken)?;
        let (kind, body) = first.receive(proto::MAX_SMALL).map_err(broken)?;
        let mut r = Reader::new(&body);
        match kind {
            proto::READY => {
                let rules = r.u32().map_err(broken)? as usize;
                let total = lanes.len();
                return Ok(Worker {
                    lanes: Mutex::new(Lanes { idle: lanes, alone_waiting: 0 }),
                    freed: Condvar::new(),
                    total,
                    dead: AtomicBool::new(false),
                    keeper,
                    rules,
                    timeout: settings.timeout,
                    reduced,
                });
            }
            proto::REJECTED => {
                rejected = proto::plain(r.text(proto::MAX_SMALL).map_err(broken)?, 400);
                log::warn!("YARA rules failed to compile: {rejected}");
            }
            _ => return Err(broken(garbled("unexpected answer"))),
        }
    }
    Err(StartError::Rules(rejected))
}

#[cfg(windows)]
pub fn start(exe: &Path, sources: &[String], settings: Settings) -> Result<Worker, StartError> {
    use super::win::{self, CAGES};
    let lanes = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(2, 16);
    let per_lane = settings.max_bytes.saturating_add(24 * MIB);
    let memory = (512 * MIB).saturating_add(per_lane.saturating_mul(lanes as u64));
    let mut error = StartError::Sandbox("no protection level works".into());
    for cage in CAGES {
        let (child, links) = match win::spawn(exe, lanes, memory, *cage) {
            Ok(started) => started,
            Err(e) => {
                log::debug!("the scan process did not start with {cage:?} protection: {e}");
                error = StartError::Sandbox(e.to_string());
                continue;
            }
        };
        let wires = links.into_iter().map(|l| Wire::new(Box::new(l) as Box<dyn Link>)).collect();
        match greet(wires, Box::new(child), sources, settings, !cage.contained()) {
            Ok(worker) => {
                log::debug!("the scan process runs with {cage:?} protection");
                return Ok(worker);
            }
            Err(StartError::Rules(e)) => return Err(StartError::Rules(e)),
            Err(StartError::Sandbox(e)) => {
                log::debug!("the scan process did not start with {cage:?} protection: {e}");
                error = StartError::Sandbox(e);
            }
        }
    }
    Err(error)
}

#[cfg(not(windows))]
pub fn start(_exe: &Path, _sources: &[String], _settings: Settings) -> Result<Worker, StartError> {
    Err(StartError::Sandbox("not available on this system".into()))
}

impl Worker {
    pub fn dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    pub fn pid(&self) -> u32 {
        self.keeper.pid()
    }

    pub fn rules(&self) -> usize {
        self.rules
    }

    pub fn reduced(&self) -> bool {
        self.reduced
    }

    fn lock(&self) -> MutexGuard<'_, Lanes> {
        self.lanes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn bury(&self, why: &str) {
        if self.dead.swap(true, Ordering::SeqCst) {
            return;
        }
        self.keeper.kill();
        if !super::stopping() {
            let code = self.keeper.exit_code().map(|c| format!(" (code 0x{c:08x})")).unwrap_or_default();
            log::warn!("the scan process will be restarted: {why}{code}");
        }
        self.lock().idle.clear();
        self.freed.notify_all();
    }

    fn hold(&self, alone: bool) -> Result<Held<'_>, Fault> {
        let fault = |trouble| Fault { trouble, alone: false };
        let nested = VISITING.with(std::cell::Cell::get);
        let alone = alone && !nested;
        let since = Instant::now();
        let mut lanes = self.lock();
        if alone {
            lanes.alone_waiting += 1;
        }
        let outcome = loop {
            if self.dead() {
                break Err(fault(Trouble::Gone));
            }
            if super::stopping() {
                break Err(fault(Trouble::Stopping));
            }
            if alone && lanes.idle.len() == self.total {
                break Ok((std::mem::take(&mut lanes.idle), true));
            }
            let may_share = if alone { since.elapsed() >= ALONE_WAIT } else { nested || lanes.alone_waiting == 0 };
            if may_share {
                if let Some(lane) = lanes.idle.pop() {
                    break Ok((vec![lane], false));
                }
            }
            if nested && since.elapsed() >= NESTED_WAIT {
                break Err(fault(Trouble::Busy));
            }
            lanes = self.freed.wait_timeout(lanes, POLL).unwrap_or_else(|e| e.into_inner()).0;
        };
        if alone {
            lanes.alone_waiting -= 1;
        }
        drop(lanes);
        if alone {
            self.freed.notify_all();
        }
        outcome.map(|(lanes, alone)| Held { worker: self, lanes, alone, settled: true })
    }

    fn failed(&self, e: &io::Error, alone: bool) -> Fault {
        let trouble = if super::stopping() {
            Trouble::Stopping
        } else {
            match e.kind() {
                io::ErrorKind::TimedOut => Trouble::Hung,
                io::ErrorKind::InvalidData => Trouble::Garbled,
                _ => Trouble::Died,
            }
        };
        let fault = Fault { trouble, alone };
        self.bury(fault.text());
        fault
    }

    pub fn scan(&self, name: &str, data: &[u8], alone: bool) -> Result<Check, Fault> {
        let mut held = self.hold(alone)?;
        held.settled = false;
        let answer = ask(held.lane(), name, data, Patience::new(self.timeout + SCAN_GRACE));
        held.settled = true;
        let (check, partial) = answer.map_err(|e| self.failed(&e, held.alone))?;
        if partial {
            log::debug!("YARA scan of {name} stopped early");
        }
        Ok(check)
    }

    pub fn trim(&self) {
        let lane = {
            let mut lanes = self.lock();
            if self.dead() || lanes.idle.len() != self.total {
                return;
            }
            lanes.idle.pop()
        };
        let Some(lane) = lane else { return };
        let mut held = Held { worker: self, lanes: vec![lane], alone: false, settled: true };
        held.lane().be_patient(Patience::default());
        let done = held.lane().send(proto::TRIM, &[], &[]).and_then(|()| held.lane().receive(0));
        match done {
            Ok((proto::TRIMMED, _)) => {}
            Ok(_) => {
                self.failed(&garbled("unexpected answer"), false);
            }
            Err(e) => {
                self.failed(&e, false);
            }
        }
    }

    pub fn unpack(
        &self,
        file: &mut File,
        size: u64,
        plan: &Plan,
        scan: bool,
        alone: bool,
        visit: &mut dyn FnMut(Member<'_>) -> ControlFlow<()>,
    ) -> Result<Walked, Fault> {
        let mut held = self.hold(alone)?;
        held.settled = false;
        let patience = Patience::new(self.timeout + UNPACK_GRACE);
        let answer = walk(held.lane(), file, size, plan, scan, patience, visit);
        held.settled = true;
        answer.map_err(|e| self.failed(&e, held.alone))
    }

    pub fn inspect(
        &self,
        kind: Kind,
        source: &mut dyn Source,
        size: u64,
        alone: bool,
    ) -> Result<Result<Vec<u8>, String>, Fault> {
        let mut held = self.hold(alone)?;
        held.settled = false;
        let answer = look(held.lane(), kind, source, size, Patience::new(self.timeout + UNPACK_GRACE));
        held.settled = true;
        answer.map_err(|e| self.failed(&e, held.alone))
    }
}

fn look(
    lane: &mut Lane,
    kind: Kind,
    source: &mut dyn Source,
    size: u64,
    patience: Patience,
) -> io::Result<Result<Vec<u8>, String>> {
    let started = Instant::now();
    lane.be_patient(patience);
    let head = Writer::default().flag(perf::thread_in_background()).u8(kind.code()).u64(size);
    lane.send(proto::INSPECT, &head.0, &[])?;
    loop {
        lane.be_patient(patience);
        let (kind, body) = lane.receive(proto::MAX_SMALL + 1)?;
        if started.elapsed() > INSPECT_LIMIT {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut r = Reader::new(&body);
        match kind {
            proto::FETCH => supply(lane, source, size, r)?,
            proto::FACTS => {
                let good = r.flag()?;
                let rest = r.rest();
                return Ok(if good {
                    Ok(rest.to_vec())
                } else {
                    Err(proto::plain(&String::from_utf8_lossy(rest), 200))
                });
            }
            _ => return Err(garbled("unexpected answer")),
        }
    }
}

fn supply<S: Read + Seek + ?Sized>(lane: &mut Lane, source: &mut S, size: u64, mut r: Reader<'_>) -> io::Result<()> {
    let (offset, len) = (r.u64()?, r.u32()? as usize);
    r.end()?;
    if offset >= size || len == 0 || len > proto::MAX_FETCH {
        return Err(garbled("bad file position"));
    }
    match read_at(source, offset, len) {
        Ok(data) => lane.send(proto::CHUNK, &[1], &data),
        Err(_) => lane.send(proto::CHUNK, &[0], &[]),
    }
}

fn ask(lane: &mut Lane, name: &str, data: &[u8], patience: Patience) -> io::Result<(Check, bool)> {
    lane.be_patient(patience);
    let head = Writer::default().flag(perf::thread_in_background()).text(name);
    lane.send(proto::SCAN, &head.0, data)?;
    let (kind, body) = lane.receive(proto::MAX_SMALL)?;
    if kind != proto::VERDICT {
        return Err(garbled("verdict expected"));
    }
    let mut r = Reader::new(&body);
    let (check, partial) = proto::get_check(&mut r)?;
    r.end()?;
    if check == Check::Skipped {
        return Err(garbled("verdict missing"));
    }
    Ok((check, partial))
}

struct Visiting(bool);

impl Visiting {
    fn begin() -> Self {
        Self(VISITING.with(|v| v.replace(true)))
    }
}

impl Drop for Visiting {
    fn drop(&mut self) {
        VISITING.with(|v| v.set(self.0));
    }
}

fn read_at<S: Read + Seek + ?Sized>(file: &mut S, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut data = Vec::with_capacity(len);
    file.take(len as u64).read_to_end(&mut data)?;
    Ok(data)
}

fn walk(
    lane: &mut Lane,
    file: &mut File,
    size: u64,
    plan: &Plan,
    scan: bool,
    patience: Patience,
    visit: &mut dyn FnMut(Member<'_>) -> ControlFlow<()>,
) -> io::Result<Walked> {
    let started = Instant::now();
    let member_max = usize::try_from(plan.member_max).unwrap_or(usize::MAX);
    let limit = member_max.saturating_add(proto::MAX_SMALL + MAX_NAME * 4);
    let (mut members, mut total) = (0usize, 0u64);
    lane.be_patient(patience);
    let head = proto::put_plan(Writer::default().flag(perf::thread_in_background()).flag(scan).u64(size), plan);
    lane.send(proto::UNPACK, &head.0, &[])?;
    loop {
        lane.be_patient(patience);
        let (kind, body) = lane.receive(limit)?;
        if started.elapsed() > UNPACK_LIMIT {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut r = Reader::new(&body);
        match kind {
            proto::FETCH => supply(lane, file, size, r)?,
            proto::MEMBER => {
                let (check, partial) = proto::get_check(&mut r)?;
                let name = r.text(MAX_NAME * 4)?;
                let data = r.rest();
                members += 1;
                total = total.saturating_add(data.len() as u64);
                let expected = scan != (check == Check::Skipped);
                let bound = plan.total_max.saturating_add(plan.member_max);
                if !expected || data.len() > member_max || total > bound || members > MAX_ENTRIES {
                    return Err(garbled("bad archive member"));
                }
                if name.chars().any(char::is_control) {
                    return Err(garbled("bad archive member name"));
                }
                if partial {
                    log::debug!("YARA scan of {name} stopped early");
                }
                let go = {
                    let _visiting = Visiting::begin();
                    visit(Member { name, data, check })
                };
                lane.be_patient(patience);
                lane.send(proto::NEXT, &[u8::from(go.is_continue())], &[])?;
            }
            proto::DONE => {
                let count = usize::try_from(r.u64()?).map_err(|_| garbled("bad count"))?;
                let bad = r.flag()?;
                let failed = r.flag()?;
                let text = proto::plain(r.text(proto::MAX_SMALL)?, 400);
                r.end()?;
                if !failed && count != members {
                    return Err(garbled("bad count"));
                }
                return Ok(Walked { members, problem: (bad || failed).then_some(text), failed });
            }
            _ => return Err(garbled("unexpected answer")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::worker;
    use super::*;
    use crate::detection::unpack::Format;
    use std::io::Write;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::Arc;

    struct Pipe {
        to: Sender<Vec<u8>>,
        from: Receiver<Vec<u8>>,
        left: Vec<u8>,
        wait: Duration,
    }

    impl Pipe {
        fn pair() -> (Self, Self) {
            let ((a, b), (c, d)) = (channel(), channel());
            let wait = Duration::from_secs(60);
            (Self { to: a, from: d, left: vec![], wait }, Self { to: c, from: b, left: vec![], wait })
        }
    }

    impl Read for Pipe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            use std::sync::mpsc::RecvTimeoutError::{Disconnected, Timeout};
            if self.left.is_empty() {
                self.left = self.from.recv_timeout(self.wait).map_err(|e| match e {
                    Timeout => io::Error::from(io::ErrorKind::TimedOut),
                    Disconnected => io::Error::from(io::ErrorKind::BrokenPipe),
                })?;
            }
            let n = buf.len().min(self.left.len());
            buf[..n].copy_from_slice(&self.left[..n]);
            self.left.drain(..n);
            Ok(n)
        }
    }

    impl Write for Pipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.to.send(buf.to_vec()).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Link for Pipe {
        fn be_patient(&mut self, _: Patience) {}
    }

    #[derive(Clone, Default)]
    struct Fake(Arc<AtomicBool>);

    impl Keeper for Fake {
        fn kill(&self) {
            self.0.store(true, Ordering::SeqCst);
        }
        fn exit_code(&self) -> Option<u32> {
            None
        }
        fn pid(&self) -> u32 {
            1
        }
    }

    const RULES: &str = "rule Demo { meta: author = \"Ana\" strings: $a = \"SANDBOX-UNIT-MARKER\" condition: $a }";

    fn settings() -> Settings {
        Settings { max_bytes: 1 << 20, timeout: Duration::from_secs(5), background: false }
    }

    fn wire(p: Pipe) -> Lane {
        Wire::new(Box::new(p) as Box<dyn Link>)
    }

    fn honest(count: usize) -> Worker {
        let (near, far): (Vec<Pipe>, Vec<Pipe>) = (0..count).map(|_| Pipe::pair()).unzip();
        std::thread::spawn(move || worker::run(far));
        let near = near.into_iter().map(wire).collect();
        greet(near, Box::new(Fake::default()), &[RULES.to_string()], settings(), false).unwrap()
    }

    fn scripted(answers: impl FnOnce(&mut Wire<Pipe>) + Send + 'static) -> (Worker, Fake) {
        let (mut near, far) = Pipe::pair();
        near.wait = Duration::from_millis(300);
        std::thread::spawn(move || {
            let mut far = Wire::new(far);
            far.send(proto::HELLO, &Writer::default().text(proto::VERSION).0, &[]).unwrap();
            far.receive(proto::MAX_RULES).unwrap();
            far.send(proto::READY, &Writer::default().u32(1).0, &[]).unwrap();
            far.receive(1 << 20).unwrap();
            answers(&mut far);
            std::thread::sleep(Duration::from_millis(600));
        });
        let keeper = Fake::default();
        let w = greet(vec![wire(near)], Box::new(keeper.clone()), &[RULES.into()], settings(), false).unwrap();
        (w, keeper)
    }

    fn verdict(check: &Check) -> Vec<u8> {
        proto::put_check(Writer::default(), check, false).0
    }

    #[test]
    fn answers_match_and_lanes_come_back() {
        let w = honest(3);
        assert_eq!(w.rules(), 1);
        for _ in 0..5 {
            assert_eq!(
                w.scan("a.bin", b"x SANDBOX-UNIT-MARKER", false).unwrap(),
                Check::Found("YARA.Demo (rule by Ana)".into())
            );
            assert_eq!(w.scan("a.bin", b"harmless", true).unwrap(), Check::Clear);
        }
        assert_eq!(w.lock().idle.len(), 3);
        w.trim();
        assert_eq!(w.lock().idle.len(), 3);
        assert!(!w.dead());
    }

    #[test]
    fn invalid_answers_end_the_worker() {
        type Script = Box<dyn FnOnce(&mut Wire<Pipe>) + Send>;
        let scripts: Vec<(Script, Trouble)> = vec![
            (Box::new(|f| f.send(200, &[], &[]).unwrap()), Trouble::Garbled),
            (Box::new(|f| f.send(proto::VERDICT, &[1], &[]).unwrap()), Trouble::Garbled),
            (Box::new(|f| f.send(proto::VERDICT, &verdict(&Check::Skipped), &[]).unwrap()), Trouble::Garbled),
            (
                Box::new(|f| f.send(proto::VERDICT, &verdict(&Check::Found("evil\nline".into())), &[]).unwrap()),
                Trouble::Garbled,
            ),
            (Box::new(|f| f.send(proto::VERDICT, &verdict(&Check::Clear), b"extra").unwrap()), Trouble::Garbled),
            (Box::new(|f| f.send(proto::VERDICT, &[0; proto::MAX_SMALL + 1], &[]).unwrap()), Trouble::Garbled),
            (Box::new(|_| {}), Trouble::Hung),
        ];
        for (i, (script, trouble)) in scripts.into_iter().enumerate() {
            let (w, keeper) = scripted(script);
            assert_eq!(w.scan("a", b"data", true).unwrap_err(), Fault { trouble, alone: true }, "script {i}");
            assert!(w.dead() && keeper.0.load(Ordering::SeqCst), "script {i}");
            assert_eq!(w.scan("a", b"data", false).unwrap_err().trouble, Trouble::Gone);
        }
    }

    #[test]
    fn invalid_archive_answers_end_the_worker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.zip");
        std::fs::write(&path, [0u8; 100]).unwrap();
        let plan =
            Plan { format: Format::Zip, partial: false, member_max: 10, total_max: 20, files_max: 9, exts: vec![] };
        let member = |name: &str| Writer(verdict(&Check::Clear)).text(name).0;
        let (good, newline) = (member("a"), member("a\nb"));
        type Script = Box<dyn FnOnce(&mut Wire<Pipe>) + Send>;
        let scripts: Vec<Script> = vec![
            Box::new(|f| f.send(proto::FETCH, &Writer::default().u64(100).u32(1).0, &[]).unwrap()),
            Box::new(|f| f.send(proto::FETCH, &Writer::default().u64(0).u32(u32::MAX).0, &[]).unwrap()),
            Box::new(move |f| f.send(proto::MEMBER, &good, &[0; 11]).unwrap()),
            Box::new(move |f| f.send(proto::MEMBER, &newline, &[0; 1]).unwrap()),
            Box::new(|f| {
                f.send(proto::DONE, &Writer::default().u64(7).flag(false).flag(false).text("").0, &[]).unwrap()
            }),
        ];
        for (i, script) in scripts.into_iter().enumerate() {
            let (w, _) = scripted(script);
            let mut file = File::open(&path).unwrap();
            let mut seen = 0;
            let r = w.unpack(&mut file, 100, &plan, true, false, &mut |_| {
                seen += 1;
                ControlFlow::Continue(())
            });
            assert_eq!(r.unwrap_err().trouble, Trouble::Garbled, "script {i}");
            assert_eq!(seen, 0);
        }
    }

    #[test]
    fn file_checks_give_the_same_answer_as_here() {
        use crate::detection::inspect::{facts_json, samples};
        let code = samples::vba::file("", "Sub A()\r\nEnd Sub");
        let file = samples::zipped(&[("word/vbaProject.bin", code), ("word/pad.xml", vec![b'x'; 200_000])]);
        let w = honest(2);
        for _ in 0..3 {
            let mut source = io::Cursor::new(file.clone());
            let far = w.inspect(Kind::Office, &mut source, file.len() as u64, false).unwrap().unwrap();
            assert_eq!(far, facts_json(Kind::Office, io::Cursor::new(&file)).unwrap());
        }
        let mut broken = io::Cursor::new(b"PK but not a zip file".to_vec());
        assert!(w.inspect(Kind::Android, &mut broken, 21, true).unwrap().is_err());
        assert_eq!(w.lock().idle.len(), 2);
        assert!(!w.dead());
    }

    #[test]
    fn invalid_file_check_answers_end_the_worker() {
        type Script = Box<dyn FnOnce(&mut Wire<Pipe>) + Send>;
        let scripts: Vec<Script> = vec![
            Box::new(|f| f.send(proto::FETCH, &Writer::default().u64(100).u32(1).0, &[]).unwrap()),
            Box::new(|f| f.send(proto::FACTS, &[9], &[]).unwrap()),
            Box::new(|f| f.send(proto::FACTS, &[1], &[0; proto::MAX_SMALL + 1]).unwrap()),
            Box::new(|f| f.send(proto::VERDICT, &verdict(&Check::Clear), &[]).unwrap()),
        ];
        for (i, script) in scripts.into_iter().enumerate() {
            let (w, _) = scripted(script);
            let e = w.inspect(Kind::Picture, &mut io::Cursor::new(vec![0; 100]), 100, false).unwrap_err();
            assert_eq!(e.trouble, Trouble::Garbled, "script {i}");
            assert!(w.dead());
        }
    }

    #[test]
    fn an_abandoned_request_ends_the_worker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.zip");
        let mut z = zip::ZipWriter::new(File::create(&path).unwrap());
        z.start_file("a.txt", zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(b"hello").unwrap();
        z.finish().unwrap();
        let w = honest(2);
        let plan =
            Plan { format: Format::Zip, partial: false, member_max: 99, total_max: 99, files_max: 9, exts: vec![] };
        let size = std::fs::metadata(&path).unwrap().len();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut file = File::open(&path).unwrap();
            let _ = w.unpack(&mut file, size, &plan, true, false, &mut |_| panic!("visitor"));
        }));
        assert!(outcome.is_err());
        assert!(w.dead());
    }

    #[test]
    fn a_different_version_is_refused() {
        let (near, far) = Pipe::pair();
        let mut far = Wire::new(far);
        far.send(proto::HELLO, &Writer::default().text("0.0.1/1").0, &[]).unwrap();
        let e = greet(vec![wire(near)], Box::new(Fake::default()), &[RULES.into()], settings(), false).unwrap_err();
        assert!(matches!(e, StartError::Sandbox(why) if why.contains("version")));
    }
}
