use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Start {
    pub pid: u32,
    pub ppid: u32,
    pub image: String,
    pub created: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Etw,
    Snapshot,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Etw => "etw",
            Kind::Snapshot => "snapshot",
        }
    }
}

pub const SNAPSHOT_EVERY: Duration = Duration::from_millis(500);
pub const SNAPSHOT_GAMING: Duration = Duration::from_millis(1000);
pub const FLUSH_EVERY: Duration = Duration::from_millis(45);
pub const FLUSH_GAMING: Duration = Duration::from_millis(250);

pub fn flush_every(gaming: bool) -> Duration {
    if gaming {
        FLUSH_GAMING
    } else {
        FLUSH_EVERY
    }
}

#[derive(Debug)]
pub struct Beat {
    every: Duration,
    next: Instant,
}

impl Beat {
    pub fn new(every: Duration, now: Instant) -> Self {
        Self { every, next: now + every }
    }

    pub fn set(&mut self, every: Duration, now: Instant) {
        if self.every != every {
            *self = Self::new(every, now);
        }
    }

    pub fn wait(&self, now: Instant) -> Duration {
        self.next.saturating_duration_since(now)
    }

    pub fn due(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next += self.every;
        if self.next <= now {
            self.next = now + self.every;
        }
        true
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[derive(Debug, Default)]
pub struct Games {
    names: Vec<String>,
    running: Vec<(u32, String)>,
}

impl Games {
    pub fn new(names: &[String], processes: &HashMap<u32, (u32, String)>) -> Self {
        let names = names.iter().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect();
        let mut games = Self { names, running: Vec::new() };
        for (pid, (_, image)) in processes {
            games.note(*pid, image);
        }
        games
    }

    pub fn note(&mut self, pid: u32, image: &str) -> bool {
        let file = file_name(image);
        let Some(name) = self.names.iter().find(|n| n.eq_ignore_ascii_case(file)) else { return false };
        self.running.push((pid, name.clone()));
        true
    }

    pub fn refresh(&mut self, image_of: impl Fn(u32) -> Option<String>) {
        self.running.retain(|(pid, name)| image_of(*pid).is_some_and(|i| file_name(&i).eq_ignore_ascii_case(name)));
    }

    pub fn running(&self) -> bool {
        !self.running.is_empty()
    }
}

#[derive(Debug, Default)]
struct Pace {
    gaming: AtomicBool,
    game_running: AtomicBool,
    rescan: AtomicBool,
    games: Mutex<Vec<String>>,
}

#[derive(Debug)]
pub struct Source {
    kind: Kind,
    stop: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    pace: Arc<Pace>,
    thread: Option<JoinHandle<()>>,
    #[cfg(windows)]
    etw: Option<etw::Session>,
}

pub fn send(tx: &SyncSender<Start>, start: Start, dropped: &AtomicU64) {
    if let Err(TrySendError::Full(_)) = tx.try_send(start) {
        dropped.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Seen {
    pub pid: u32,
    pub stamp: u64,
    pub at: usize,
}

impl Seen {
    fn key(&self) -> (u32, u64) {
        (self.pid, self.stamp)
    }
}

pub fn diff(prev: &[Seen], now: &[Seen], fresh: &mut Vec<usize>) {
    fresh.clear();
    let mut i = 0;
    for (j, s) in now.iter().enumerate() {
        let key = s.key();
        while i < prev.len() && prev[i].key() < key {
            i += 1;
        }
        if i < prev.len() && prev[i].key() == key {
            i += 1;
        } else {
            fresh.push(j);
        }
    }
}

pub fn same_name(units: &[u16], name: &str) -> bool {
    let lower = |u: u16| if (b'A' as u16..=b'Z' as u16).contains(&u) { u + 32 } else { u };
    let mut want = name.encode_utf16();
    units.iter().all(|&u| want.next().is_some_and(|w| lower(w) == lower(u))) && want.next().is_none()
}

impl Source {
    pub fn start(prefer_etw: bool, tx: SyncSender<Start>) -> (Self, Option<String>) {
        let stop = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicU64::new(0));
        let pace = Arc::new(Pace::default());
        let mut etw_error = None;
        #[cfg(windows)]
        if prefer_etw {
            match etw::Session::start(tx.clone(), Arc::clone(&dropped)) {
                Ok(session) => {
                    return (Self { kind: Kind::Etw, stop, dropped, pace, thread: None, etw: Some(session) }, None);
                }
                Err(e) => etw_error = Some(format!("{e:#}")),
            }
        }
        #[cfg(not(windows))]
        if prefer_etw {
            etw_error = Some("ETW is only available on Windows".to_string());
        }
        let s = Arc::clone(&stop);
        let d = Arc::clone(&dropped);
        let pc = Arc::clone(&pace);
        let thread =
            thread::Builder::new().name("behavior-snapshot".into()).spawn(move || snapshot_loop(tx, s, d, pc)).ok();
        (
            Self {
                kind: Kind::Snapshot,
                stop,
                dropped,
                pace,
                thread,
                #[cfg(windows)]
                etw: None,
            },
            etw_error,
        )
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn set_games(&self, names: &[String]) {
        let fresh: Vec<String> = names.iter().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect();
        if let Ok(mut g) = self.pace.games.lock() {
            if *g != fresh {
                *g = fresh;
                self.pace.rescan.store(true, Ordering::Relaxed);
            }
        }
    }

    pub fn game_running(&self) -> bool {
        self.pace.game_running.load(Ordering::Relaxed)
    }

    pub fn set_gaming(&self, on: bool) {
        self.pace.gaming.store(on, Ordering::Relaxed);
    }

    pub fn interval(&self) -> Duration {
        if self.pace.gaming.load(Ordering::Relaxed) {
            SNAPSHOT_GAMING
        } else {
            SNAPSHOT_EVERY
        }
    }

    pub fn flush(&self) {
        #[cfg(windows)]
        if let Some(s) = &self.etw {
            s.flush();
        }
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        drop(self.etw.take());
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}

fn track_games(snap: &Snapshot, fresh: &[usize], running: &mut Vec<(u32, u64)>, pace: &Pace) {
    let rescan = pace.rescan.swap(false, Ordering::Relaxed);
    if rescan {
        running.clear();
    }
    if rescan || !fresh.is_empty() {
        let games = pace.games.lock().map(|g| g.clone()).unwrap_or_default();
        let mut check = |s: &Seen| {
            let name = snap.name_units(s);
            if !name.is_empty() && games.iter().any(|g| same_name(name, g)) {
                running.push(s.key());
            }
        };
        if rescan {
            snap.seen.iter().for_each(&mut check);
        } else {
            fresh.iter().for_each(|&i| check(&snap.seen[i]));
        }
    }
    if !running.is_empty() {
        running.retain(|k| snap.seen.binary_search_by_key(k, Seen::key).is_ok());
    }
    pace.game_running.store(!running.is_empty(), Ordering::Relaxed);
}

fn snapshot_loop(tx: SyncSender<Start>, stop: Arc<AtomicBool>, dropped: Arc<AtomicU64>, pace: Arc<Pace>) {
    let mut snap = Snapshot::default();
    let mut prev: Vec<Seen> = Vec::new();
    let mut fresh: Vec<usize> = Vec::new();
    let mut running: Vec<(u32, u64)> = Vec::new();
    let mut primed = false;
    let mut first = true;
    let mut times = false;
    while !stop.load(Ordering::SeqCst) {
        if !first {
            let every = if pace.gaming.load(Ordering::Relaxed) { SNAPSHOT_GAMING } else { SNAPSHOT_EVERY };
            let until = Instant::now() + every;
            loop {
                let now = Instant::now();
                if now >= until || stop.load(Ordering::SeqCst) {
                    break;
                }
                thread::park_timeout(until - now);
            }
            if stop.load(Ordering::SeqCst) {
                break;
            }
        }
        first = false;
        if !snap.refresh() {
            continue;
        }
        if primed && times == snap.create_times() {
            diff(&prev, &snap.seen, &mut fresh);
            fresh.sort_unstable_by_key(|&i| snap.seen[i].stamp);
            for &i in &fresh {
                let s = &snap.seen[i];
                let created = if times { s.stamp } else { 0 };
                send(&tx, Start { pid: s.pid, ppid: snap.ppid(s), image: snap.name(s), created }, &dropped);
            }
        } else {
            fresh.clear();
            pace.rescan.store(true, Ordering::Relaxed);
            primed = true;
            times = snap.create_times();
        }
        track_games(&snap, &fresh, &mut running, &pace);
        prev.clear();
        prev.extend_from_slice(&snap.seen);
    }
}

pub fn processes() -> HashMap<u32, (u32, String)> {
    let mut snap = Snapshot::default();
    if !snap.refresh() {
        return HashMap::new();
    }
    snap.seen.iter().map(|s| (s.pid, (snap.ppid(s), snap.name(s)))).collect()
}

#[derive(Debug)]
struct Shape {
    class: u32,
    pid: usize,
    parent: usize,
    stamp: usize,
    name_len: usize,
    name_ptr: usize,
    entry: usize,
}

const BASIC: Shape = Shape { class: 252, pid: 8, parent: 16, stamp: 24, name_len: 32, name_ptr: 40, entry: 48 };
const FULL: Shape = Shape { class: 5, pid: 80, parent: 88, stamp: 32, name_len: 56, name_ptr: 64, entry: 256 };

#[derive(Debug, Default)]
pub struct Snapshot {
    buf: Vec<u64>,
    len: usize,
    checked: bool,
    full: bool,
    pub seen: Vec<Seen>,
}

impl Snapshot {
    fn shape(&self) -> &'static Shape {
        if self.full {
            &FULL
        } else {
            &BASIC
        }
    }

    pub fn create_times(&self) -> bool {
        self.full
    }

    fn valid(&self) -> bool {
        let me = std::process::id();
        let Some(own) = self.seen.iter().find(|s| s.pid == me) else { return false };
        let named = self.seen.iter().filter(|s| !self.name_units(s).is_empty()).count();
        let exe = std::env::current_exe().ok().and_then(|e| e.file_name().map(|n| n.to_string_lossy().into_owned()));
        own.stamp != 0
            && self.seen.len() > 2
            && named * 2 > self.seen.len()
            && exe.is_none_or(|n| same_name(self.name_units(own), &n))
    }

    pub fn refresh(&mut self) -> bool {
        if !self.checked {
            self.checked = true;
            self.full = false;
            if self.query() && self.valid() {
                return true;
            }
            self.full = true;
        }
        if !self.full {
            if self.query() {
                return true;
            }
            self.full = true;
        }
        self.query()
    }
    fn bytes(&self) -> &[u8] {
        let all = unsafe { std::slice::from_raw_parts(self.buf.as_ptr() as *const u8, self.buf.len() * 8) };
        &all[..self.len.min(all.len())]
    }

    fn u32_at(&self, off: usize) -> u32 {
        self.bytes().get(off..off + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0)
    }

    fn u64_at(&self, off: usize) -> u64 {
        self.bytes()
            .get(off..off + 8)
            .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            .unwrap_or(0)
    }

    pub fn ppid(&self, s: &Seen) -> u32 {
        self.u64_at(s.at + self.shape().parent) as u32
    }

    pub fn name_units(&self, s: &Seen) -> &[u16] {
        let len = (self.u32_at(s.at + self.shape().name_len) & 0xffff) as usize & !1;
        let ptr = self.u64_at(s.at + self.shape().name_ptr) as usize;
        let base = self.buf.as_ptr() as usize;
        if len == 0 || ptr < base || ptr & 1 != 0 || ptr + len > base + self.len {
            return &[];
        }
        unsafe { std::slice::from_raw_parts(ptr as *const u16, len / 2) }
    }

    pub fn name(&self, s: &Seen) -> String {
        String::from_utf16_lossy(self.name_units(s))
    }

    fn parse(&mut self) {
        self.seen.clear();
        let shape = self.shape();
        let mut off = 0usize;
        while off + shape.entry <= self.len {
            let pid = self.u64_at(off + shape.pid) as u32;
            let stamp = self.u64_at(off + shape.stamp);
            if pid != 0 {
                self.seen.push(Seen { pid, stamp, at: off });
            }
            let next = self.u32_at(off) as usize;
            if next == 0 {
                break;
            }
            off += next;
        }
        self.seen.sort_unstable_by_key(Seen::key);
    }

    #[cfg(all(windows, target_pointer_width = "64"))]
    fn query(&mut self) -> bool {
        const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
        #[link(name = "ntdll")]
        extern "system" {
            fn NtQuerySystemInformation(
                class: u32,
                info: *mut std::ffi::c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
        }
        if self.buf.is_empty() {
            self.buf = vec![0u64; 64 * 1024 / 8];
        }
        self.len = 0;
        for _ in 0..5 {
            let bytes = self.buf.len() * 8;
            let mut needed = 0u32;
            let status = unsafe {
                NtQuerySystemInformation(
                    self.shape().class,
                    self.buf.as_mut_ptr() as *mut std::ffi::c_void,
                    bytes as u32,
                    &mut needed,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH {
                let want = (needed as usize).max(bytes) + bytes.max(needed as usize) / 8;
                self.buf = vec![0u64; want.div_ceil(8)];
                continue;
            }
            if status < 0 {
                self.seen.clear();
                return false;
            }
            self.len = if needed > 0 { (needed as usize).min(bytes) } else { bytes };
            self.parse();
            return !self.seen.is_empty();
        }
        self.seen.clear();
        false
    }

    #[cfg(not(all(windows, target_pointer_width = "64")))]
    fn query(&mut self) -> bool {
        self.len = 0;
        self.seen.clear();
        false
    }
}

#[cfg(windows)]
mod etw {
    use super::{send, Start};
    use anyhow::{bail, Result};
    use std::ffi::c_void;
    use std::sync::atomic::AtomicU64;
    use std::sync::mpsc::SyncSender;
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use windows_sys::core::GUID;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, FlushTraceW, OpenTraceW, ProcessTrace, StartTraceW, TdhGetProperty,
        TdhGetPropertySize, CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
        EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
        PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR,
        WNODE_FLAG_TRACED_GUID,
    };

    const PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
    const KEYWORD_PROCESS: u64 = 0x10;
    const LEVEL_INFORMATION: u8 = 4;
    const SESSION: &str = "Dwarpal Behaviour Monitor";
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const NAME_SPACE: usize = 1024;

    struct Ctx {
        tx: SyncSender<Start>,
        dropped: Arc<AtomicU64>,
    }

    #[derive(Debug)]
    pub struct Session {
        control: u64,
        trace: u64,
        ctx: *mut c_void,
        thread: Option<JoinHandle<()>>,
        name: Vec<u16>,
    }

    unsafe impl Send for Session {}

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn props() -> Vec<u64> {
        let bytes = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + NAME_SPACE * 2;
        let mut buf = vec![0u64; bytes.div_ceil(8)];
        let p = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        unsafe {
            (*p).Wnode.BufferSize = bytes as u32;
            (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*p).Wnode.ClientContext = 1;
            (*p).BufferSize = 16;
            (*p).MinimumBuffers = 2;
            (*p).MaximumBuffers = 16;
            (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*p).FlushTimer = 1;
            (*p).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        }
        buf
    }

    fn control(handle: u64, name: &[u16], code: u32) -> u32 {
        let mut buf = props();
        unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: handle },
                if handle == 0 { name.as_ptr() } else { std::ptr::null() },
                buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                code,
            )
        }
    }

    fn property(rec: *const EVENT_RECORD, name: &str) -> Option<Vec<u8>> {
        let w = wide(name);
        let desc = PROPERTY_DATA_DESCRIPTOR { PropertyName: w.as_ptr() as u64, ArrayIndex: u32::MAX, Reserved: 0 };
        let mut size = 0u32;
        if unsafe { TdhGetPropertySize(rec, 0, std::ptr::null(), 1, &desc, &mut size) } != 0
            || size == 0
            || size > 65536
        {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        (unsafe { TdhGetProperty(rec, 0, std::ptr::null(), 1, &desc, size, buf.as_mut_ptr()) } == 0).then_some(buf)
    }

    fn u32_of(b: &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
    }

    fn u64_of(b: &[u8]) -> Option<u64> {
        Some(u64::from_le_bytes(b.get(..8)?.try_into().ok()?))
    }

    fn text_of(b: &[u8]) -> String {
        let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        String::from_utf16_lossy(&units[..end])
    }

    fn same_guid(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
        if rec.is_null() {
            return;
        }
        let r = unsafe { &*rec };
        if r.UserContext.is_null()
            || !same_guid(&r.EventHeader.ProviderId, &PROVIDER)
            || r.EventHeader.EventDescriptor.Id != 1
            || r.UserDataLength < 4
            || r.UserData.is_null()
        {
            return;
        }
        let ctx = unsafe { &*(r.UserContext as *const Ctx) };
        let head = unsafe { std::slice::from_raw_parts(r.UserData as *const u8, 4) };
        let Some(pid) = u32_of(head) else { return };
        let start = Start {
            pid,
            ppid: property(rec, "ParentProcessID").as_deref().and_then(u32_of).unwrap_or(0),
            image: property(rec, "ImageName").map(|b| text_of(&b)).unwrap_or_default(),
            created: property(rec, "CreateTime").as_deref().and_then(u64_of).unwrap_or(0),
        };
        send(&ctx.tx, start, &ctx.dropped);
    }

    impl Session {
        pub fn start(tx: SyncSender<Start>, dropped: Arc<AtomicU64>) -> Result<Self> {
            let mut name = wide(SESSION);
            let mut buf = props();
            let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
            let mut rc =
                unsafe { StartTraceW(&mut handle, name.as_ptr(), buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
            if rc == ERROR_ALREADY_EXISTS {
                control(0, &name, EVENT_TRACE_CONTROL_STOP);
                buf = props();
                rc =
                    unsafe { StartTraceW(&mut handle, name.as_ptr(), buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
            }
            if rc == ERROR_ACCESS_DENIED {
                bail!("starting an ETW session needs administrator rights");
            }
            if rc != 0 {
                bail!("StartTrace failed: {}", std::io::Error::from_raw_os_error(rc as i32));
            }
            let rc = unsafe {
                EnableTraceEx2(
                    handle,
                    &PROVIDER,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    LEVEL_INFORMATION,
                    KEYWORD_PROCESS,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                control(handle.Value, &name, EVENT_TRACE_CONTROL_STOP);
                bail!("EnableTraceEx2 failed: {}", std::io::Error::from_raw_os_error(rc as i32));
            }
            let ctx = Box::into_raw(Box::new(Ctx { tx, dropped })) as *mut c_void;
            let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
            logfile.LoggerName = name.as_mut_ptr();
            logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(on_event);
            logfile.Context = ctx;
            let trace = unsafe { OpenTraceW(&mut logfile) };
            if trace.Value == u64::MAX {
                let err = std::io::Error::last_os_error();
                control(handle.Value, &name, EVENT_TRACE_CONTROL_STOP);
                drop(unsafe { Box::from_raw(ctx as *mut Ctx) });
                bail!("OpenTrace failed: {err}");
            }
            let value = trace.Value;
            let thread = std::thread::Builder::new()
                .name("behavior-etw".into())
                .spawn(move || {
                    let _boost = crate::platform::perf::Boost::watchful();
                    let h = PROCESSTRACE_HANDLE { Value: value };
                    unsafe { ProcessTrace(&h, 1, std::ptr::null(), std::ptr::null()) };
                })
                .ok();
            Ok(Self { control: handle.Value, trace: value, ctx, thread, name })
        }

        pub fn flush(&self) {
            let mut buf = props();
            unsafe {
                FlushTraceW(
                    CONTROLTRACE_HANDLE { Value: self.control },
                    std::ptr::null(),
                    buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                )
            };
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            control(self.control, &self.name, EVENT_TRACE_CONTROL_STOP);
            unsafe { CloseTrace(PROCESSTRACE_HANDLE { Value: self.trace }) };
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            drop(unsafe { Box::from_raw(self.ctx as *mut Ctx) });
        }
    }
}

#[cfg(all(test, windows, target_pointer_width = "64"))]
pub fn is_frozen(pid: u32) -> bool {
    const THREAD: usize = 80;
    const WAITING: u32 = 5;
    const SUSPENDED: u32 = 5;
    let mut snap = Snapshot { checked: true, full: true, ..Snapshot::default() };
    assert!(snap.refresh());
    let Some(s) = snap.seen.iter().find(|s| s.pid == pid) else { return false };
    let threads = snap.u32_at(s.at + 4) as usize;
    let held = |i: usize| {
        let at = s.at + FULL.entry + i * THREAD;
        snap.u32_at(at + 68) == WAITING && snap.u32_at(at + 72) == SUSPENDED
    };
    threads > 0 && (0..threads).all(held)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    fn seen(items: &[(u32, u64)]) -> Vec<Seen> {
        let mut v: Vec<Seen> = items.iter().enumerate().map(|(i, (p, c))| Seen { pid: *p, stamp: *c, at: i }).collect();
        v.sort_unstable_by_key(Seen::key);
        v
    }

    #[test]
    fn diff_reports_new_and_reused_pids() {
        let prev = seen(&[(10, 100), (20, 200), (40, 400)]);
        let now = seen(&[(30, 300), (10, 100), (20, 250), (5, 50)]);
        let mut fresh = vec![99];
        diff(&prev, &now, &mut fresh);
        let pids: Vec<(u32, u64)> = fresh.iter().map(|&i| now[i].key()).collect();
        assert_eq!(pids, vec![(5, 50), (20, 250), (30, 300)]);
        diff(&now, &now, &mut fresh);
        assert!(fresh.is_empty());
        diff(&[], &now, &mut fresh);
        assert_eq!(fresh.len(), 4);
        diff(&now, &[], &mut fresh);
        assert!(fresh.is_empty());
    }

    #[test]
    fn flush_rhythm_holds_when_idle_and_when_busy() {
        assert_eq!(flush_every(false), FLUSH_EVERY);
        assert_eq!(flush_every(true), Duration::from_millis(250));
        assert!((40..=50).contains(&FLUSH_EVERY.as_millis()));
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut idle = Beat::new(FLUSH_EVERY, t0);
        let (mut now, mut flushes) = (t0, 0);
        while now < at(900) {
            now += idle.wait(now);
            flushes += idle.due(now) as u32;
        }
        assert_eq!(flushes, 20);
        let mut busy = Beat::new(FLUSH_EVERY, t0);
        let flushes = (0..900).filter(|ms| busy.due(at(*ms))).count();
        assert_eq!(flushes, 19);
        let mut late = Beat::new(FLUSH_EVERY, t0);
        assert!(late.due(at(2000)), "one flush after a long pause");
        assert!(!late.due(at(2001)), "no burst to catch up");
        assert!(late.due(at(2045)));
        late.set(FLUSH_EVERY, at(2046));
        assert_eq!(late.wait(at(2045)), FLUSH_EVERY, "the same pace does not restart the beat");
        late.set(FLUSH_GAMING, at(2050));
        assert!(!late.due(at(2299)) && late.due(at(2300)));
    }

    #[test]
    fn games_slow_the_flush_until_they_exit() {
        let names = ["cs2.exe".to_string(), " ".to_string()];
        let before = HashMap::from([(7, (1, "CS2.exe".to_string())), (8, (1, "explorer.exe".to_string()))]);
        let mut games = Games::new(&names, &before);
        assert!(games.running());
        games.refresh(|pid| (pid == 7).then(|| r"D:\Steam\cs2.exe".to_string()));
        assert!(games.running());
        games.refresh(|_| Some(r"C:\x\node.exe".to_string()));
        assert!(!games.running(), "the PID now belongs to another program");
        assert!(!games.note(9, r"\Device\HarddiskVolume3\x\node.exe"));
        assert!(!games.note(9, ""));
        assert!(games.note(9, r"\Device\HarddiskVolume3\Steam\cs2.exe") && games.running());
        games.refresh(|_| None);
        assert!(!games.running());
    }

    #[test]
    fn names_compare_without_case_or_allocation() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        assert!(same_name(&w("VALORANT-Win64-Shipping.exe"), "valorant-win64-shipping.exe"));
        assert!(same_name(&w("cs2.exe"), "CS2.EXE"));
        assert!(!same_name(&w("cs2.exe"), "cs2.ex"));
        assert!(!same_name(&w("cs2.ex"), "cs2.exe"));
        assert!(!same_name(&[], "cs2.exe"));
    }

    #[cfg(all(windows, target_pointer_width = "64"))]
    #[test]
    fn snapshot_lists_this_process_with_its_parent_and_name() {
        let mut snap = Snapshot::default();
        assert!(snap.refresh());
        assert!(snap.seen.len() > 10);
        assert!(snap.seen.windows(2).all(|w| w[0].key() <= w[1].key()));
        let me = snap.seen.iter().find(|s| s.pid == std::process::id()).expect("own pid is listed");
        assert!(me.stamp > 0);
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().to_string();
        assert!(same_name(snap.name_units(me), &name), "{}", snap.name(me));
        let all = processes();
        assert_eq!(all.get(&std::process::id()).map(|(_, n)| n.to_lowercase()), Some(name.to_lowercase()));
        let ppid = snap.ppid(me);
        assert!(ppid == 0 || all.contains_key(&ppid) || !crate::platform::process_alive(ppid));
        let first = snap.seen.clone();
        assert!(snap.refresh());
        let mut fresh = Vec::new();
        diff(&first, &snap.seen, &mut fresh);
        assert!(fresh.len() < first.len() / 2);
        let mut full = Snapshot { checked: true, full: true, ..Snapshot::default() };
        assert!(full.refresh() && full.create_times());
        let own = full.seen.iter().find(|s| s.pid == std::process::id()).copied().unwrap();
        assert!(same_name(full.name_units(&own), &name));
        assert_eq!(full.ppid(&own), ppid);
        let info = crate::protection::behavior::proc::query(own.pid).unwrap();
        assert_eq!(own.stamp, info.created);
        if !snap.create_times() {
            assert!(snap.len * 4 < full.len, "the basic list should be much smaller: {} vs {}", snap.len, full.len);
        }
    }

    #[cfg(all(windows, target_pointer_width = "64"))]
    #[test]
    fn games_are_tracked_by_name_until_they_exit() {
        let mut snap = Snapshot::default();
        assert!(snap.refresh());
        let me = snap.seen.iter().find(|s| s.pid == std::process::id()).copied().unwrap();
        let pace = Pace::default();
        let exe = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().to_uppercase();
        *pace.games.lock().unwrap() = vec!["nothing.exe".into(), exe];
        let mut running = Vec::new();
        track_games(&snap, &[], &mut running, &pace);
        assert!(!pace.game_running.load(Ordering::Relaxed));
        pace.rescan.store(true, Ordering::Relaxed);
        track_games(&snap, &[], &mut running, &pace);
        assert!(pace.game_running.load(Ordering::Relaxed));
        assert_eq!(running, vec![me.key()]);
        snap.seen.retain(|s| s.pid != me.pid);
        track_games(&snap, &[], &mut running, &pace);
        assert!(!pace.game_running.load(Ordering::Relaxed));
    }

    #[test]
    fn gaming_slows_the_snapshot_down() {
        let (tx, _rx) = sync_channel(16);
        let (source, _) = Source::start(false, tx);
        assert_eq!(source.interval(), SNAPSHOT_EVERY);
        source.set_gaming(true);
        assert_eq!(source.interval(), SNAPSHOT_GAMING);
        source.set_games(&["a.exe".into()]);
        let started = std::time::Instant::now();
        drop(source);
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[test]
    fn full_queue_counts_drops() {
        let (tx, rx) = sync_channel(1);
        let dropped = AtomicU64::new(0);
        send(&tx, Start { pid: 1, ..Start::default() }, &dropped);
        send(&tx, Start { pid: 2, ..Start::default() }, &dropped);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        assert_eq!(rx.try_recv().unwrap().pid, 1);
    }

    #[cfg(windows)]
    #[test]
    fn source_sees_a_child_start() {
        use std::process::{Command, Stdio};
        let (tx, rx) = sync_channel(256);
        let (source, err) = Source::start(true, tx);
        if crate::platform::is_elevated() {
            assert_eq!(source.kind(), Kind::Etw, "{err:?}");
        } else {
            assert_eq!(source.kind(), Kind::Snapshot);
            assert!(err.is_some());
        }
        std::thread::sleep(Duration::from_millis(700));
        let mut child = Command::new("ping")
            .args(["-n", "5", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut seen = false;
        while std::time::Instant::now() < deadline && !seen {
            source.flush();
            if let Ok(s) = rx.recv_timeout(Duration::from_millis(250)) {
                seen = s.pid == pid;
                if seen {
                    assert_eq!(s.ppid, std::process::id());
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        drop(source);
        assert!(seen, "the new process was not reported");
    }
}
