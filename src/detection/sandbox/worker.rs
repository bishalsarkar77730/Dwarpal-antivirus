use super::link::{garbled, Wire};
use super::proto::{self, Reader, Writer};
use super::Check;
use crate::detection::inspect::{self, Kind};
use crate::detection::unpack::{self, Walked, MAX_NAME};
use crate::detection::yara::YaraRules;
use crate::platform::perf;
use std::cell::RefCell;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const STACK: usize = 8 * 1024 * 1024;
const FIRST_FETCH: usize = 16 * 1024;
const LARGEST_FETCH: usize = 512 * 1024;
const FAILED: &str = "the scan engine failed on this file";

#[cfg(windows)]
pub fn main(args: impl Iterator<Item = String>) -> i32 {
    super::win::quiet_crashes();
    std::panic::set_hook(Box::new(|_| {}));
    let Some(files) = super::win::inherited(args) else { return 1 };
    let body = move || run(files);
    match thread::Builder::new().name("scan-worker".into()).stack_size(STACK).spawn(body).map(|t| t.join()) {
        Ok(Ok(Ok(()))) => 0,
        _ => 1,
    }
}

#[cfg(not(windows))]
pub fn main(_args: impl Iterator<Item = String>) -> i32 {
    1
}

pub fn run<T: Read + Write + Send + 'static>(lanes: Vec<T>) -> io::Result<()> {
    let mut lanes = lanes.into_iter().map(Wire::new);
    let mut first = lanes.next().ok_or_else(|| garbled("no connection"))?;
    first.send(proto::HELLO, &Writer::default().text(proto::VERSION).0, &[])?;
    let rules = Arc::new(load(&mut first)?);
    for lane in lanes {
        let rules = Arc::clone(&rules);
        thread::Builder::new().name("scan-lane".into()).stack_size(STACK).spawn(move || serve(lane, &rules))?;
    }
    serve(first, &rules)
}

fn load<T: Read + Write>(lane: &mut Wire<T>) -> io::Result<YaraRules> {
    loop {
        let (kind, body) = lane.receive(proto::MAX_RULES)?;
        if kind != proto::LOAD {
            return Err(garbled("rules expected"));
        }
        let mut r = Reader::new(&body);
        let background = r.flag()?;
        let max_bytes = r.u64()?;
        let timeout = Duration::from_millis(r.u64()?);
        let text = std::str::from_utf8(r.rest()).map_err(|_| garbled("rules are not UTF-8"))?;
        prioritise(background);
        let compiled = catch_unwind(AssertUnwindSafe(|| YaraRules::compile(text)));
        prioritise(false);
        match compiled {
            Ok(Ok(rules)) => {
                let rules = rules.with_limits(max_bytes, timeout);
                lane.send(proto::READY, &Writer::default().u32(rules.count() as u32).0, &[])?;
                return Ok(rules);
            }
            Ok(Err(e)) => reject(lane, &format!("{e:#}"))?,
            Err(_) => reject(lane, "the rule compiler failed")?,
        }
    }
}

fn reject<T: Read + Write>(lane: &mut Wire<T>, why: &str) -> io::Result<()> {
    lane.send(proto::REJECTED, &Writer::default().text(&proto::plain(why, 400)).0, &[])
}

fn prioritise(background: bool) {
    if background {
        perf::enter_thread_background();
    } else {
        perf::leave_thread_background();
    }
}

fn serve<T: Read + Write>(lane: Wire<T>, rules: &YaraRules) -> io::Result<()> {
    let lane = RefCell::new(lane);
    let limit = usize::try_from(rules.max_bytes()).unwrap_or(usize::MAX).saturating_add(proto::MAX_SMALL);
    loop {
        let (kind, body) = lane.borrow_mut().receive(limit)?;
        match kind {
            proto::SCAN => {
                let mut r = Reader::new(&body);
                prioritise(r.flag()?);
                let name = r.text(MAX_NAME * 4)?;
                let (check, partial) = examine(rules, name, r.rest());
                lane.borrow_mut().send(proto::VERDICT, &proto::put_check(Writer::default(), &check, partial).0, &[])?;
            }
            proto::UNPACK => open(&lane, rules, &body)?,
            proto::INSPECT => look(&lane, &body)?,
            proto::TRIM => {
                perf::trim_memory();
                lane.borrow_mut().send(proto::TRIMMED, &[], &[])?;
            }
            _ => return Err(garbled("unknown request")),
        }
    }
}

fn examine(rules: &YaraRules, name: &str, data: &[u8]) -> (Check, bool) {
    let run = || {
        #[cfg(debug_assertions)]
        {
            if let Some(check) = super::probe::answer(data) {
                return (check, false);
            }
        }
        let (hit, partial) = rules.examine(Path::new(name), data);
        (hit.map_or(Check::Clear, Check::Found), partial)
    };
    catch_unwind(AssertUnwindSafe(run)).unwrap_or_else(|_| (Check::Incomplete(FAILED.into()), false))
}

fn open<T: Read + Write>(lane: &RefCell<Wire<T>>, rules: &YaraRules, body: &[u8]) -> io::Result<()> {
    let mut r = Reader::new(body);
    prioritise(r.flag()?);
    let scan = r.flag()?;
    let size = r.u64()?;
    let plan = proto::get_plan(&mut r)?;
    r.end()?;
    let mut lost: Option<io::Error> = None;
    let mut visit = |name: &str, data: &[u8]| {
        let (check, partial) =
            if scan { examine(rules, name.rsplit('/').next().unwrap_or(name), data) } else { (Check::Skipped, false) };
        match offer(lane, name, data, &check, partial) {
            Ok(true) => ControlFlow::Continue(()),
            Ok(false) => ControlFlow::Break(()),
            Err(e) => {
                lost = Some(e);
                ControlFlow::Break(())
            }
        }
    };
    let remote = Remote { lane, size, at: 0, start: 0, window: Vec::new(), step: FIRST_FETCH };
    let outcome = catch_unwind(AssertUnwindSafe(|| unpack::unpack(remote, &plan, &mut visit)));
    if let Some(e) = lost {
        return Err(e);
    }
    let done = outcome.unwrap_or_else(|_| Walked {
        members: 0,
        problem: Some("the archive reader failed on this file".into()),
        failed: true,
    });
    let text = proto::plain(done.problem.as_deref().unwrap_or(""), 400);
    let w = Writer::default().u64(done.members as u64).flag(done.problem.is_some()).flag(done.failed).text(&text);
    lane.borrow_mut().send(proto::DONE, &w.0, &[])
}

fn look<T: Read + Write>(lane: &RefCell<Wire<T>>, body: &[u8]) -> io::Result<()> {
    let mut r = Reader::new(body);
    prioritise(r.flag()?);
    let kind = Kind::from_code(r.u8()?).ok_or_else(|| garbled("unknown file check"))?;
    let size = r.u64()?;
    r.end()?;
    let remote = Remote { lane, size, at: 0, start: 0, window: Vec::new(), step: FIRST_FETCH };
    let (ok, answer) = match catch_unwind(AssertUnwindSafe(|| inspect::facts_json(kind, remote))) {
        Ok(Ok(facts)) if facts.len() < proto::MAX_SMALL => (true, facts),
        Ok(Ok(_)) => (false, b"the file has too much to report".to_vec()),
        Ok(Err(e)) => (false, proto::plain(&format!("{e:#}"), 200).into_bytes()),
        Err(_) => (false, b"the file reader failed on this file".to_vec()),
    };
    lane.borrow_mut().send(proto::FACTS, &[u8::from(ok)], &answer)
}

fn offer<T: Read + Write>(
    lane: &RefCell<Wire<T>>,
    name: &str,
    data: &[u8],
    check: &Check,
    partial: bool,
) -> io::Result<bool> {
    let head = proto::put_check(Writer::default(), check, partial).text(name);
    let mut lane = lane.borrow_mut();
    lane.send(proto::MEMBER, &head.0, data)?;
    let (kind, body) = lane.receive(proto::MAX_SMALL)?;
    if kind != proto::NEXT {
        return Err(garbled("answer expected"));
    }
    Reader::new(&body).flag()
}

struct Remote<'a, T: Read + Write> {
    lane: &'a RefCell<Wire<T>>,
    size: u64,
    at: u64,
    start: u64,
    window: Vec<u8>,
    step: usize,
}

impl<T: Read + Write> Remote<'_, T> {
    fn fetch(&mut self) -> io::Result<()> {
        let follows = self.at == self.start + self.window.len() as u64 && !self.window.is_empty();
        self.step = if follows { (self.step * 2).min(LARGEST_FETCH) } else { FIRST_FETCH };
        let len = (self.size - self.at).min(self.step as u64) as u32;
        let mut lane = self.lane.borrow_mut();
        lane.send(proto::FETCH, &Writer::default().u64(self.at).u32(len).0, &[])?;
        let (kind, mut body) = lane.receive(proto::MAX_FETCH + 16)?;
        if kind != proto::CHUNK || body.is_empty() {
            return Err(garbled("file data expected"));
        }
        if body.remove(0) != 1 || body.is_empty() {
            return Err(io::Error::other("the archive could not be read"));
        }
        self.start = self.at;
        self.window = body;
        Ok(())
    }
}

impl<T: Read + Write> Read for Remote<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.at >= self.size {
            return Ok(0);
        }
        if self.at < self.start || self.at >= self.start + self.window.len() as u64 {
            self.fetch()?;
        }
        let from = (self.at - self.start) as usize;
        let n = buf.len().min(self.window.len() - from);
        buf[..n].copy_from_slice(&self.window[from..from + n]);
        self.at += n as u64;
        Ok(n)
    }
}

impl<T: Read + Write> Seek for Remote<'_, T> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.size.checked_add_signed(n),
            SeekFrom::Current(n) => self.at.checked_add_signed(n),
        };
        self.at = target.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before the start"))?;
        Ok(self.at)
    }
}
