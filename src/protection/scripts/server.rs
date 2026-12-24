use super::{describe, save_runtime, Judge, Ruling, Runtime, ALERT_KIND};
use crate::alerts;
use crate::config::{Config, Home};
use crate::detection::feeds;
use crate::platform;
use crate::protection::behavior::{source, Limiter};
use anyhow::{bail, Result};
use dwarpal_amsi::wire::{self, Answer, Request};
use dwarpal_amsi::PIPE_NAME;
use log::{debug, info, warn};
use std::io::{self, Read, Write};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

pub const SERVICE_SDDL: &str = "O:SYG:SYD:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12008b;;;AU)(A;;0x12008b;;;AC)";
const WORKERS: usize = 6;
const BUFFER: u32 = 64 * 1024;
const TALK: Duration = Duration::from_millis(1500);
const POLL: Duration = Duration::from_secs(1);
const RELOAD: Duration = Duration::from_secs(15);
const SAVE: Duration = Duration::from_secs(120);
const SQUAT_WAIT: Duration = Duration::from_secs(30);
const ALERT_EVERY: Duration = Duration::from_secs(10 * 60);
const NOTE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

struct Owned(HANDLE);

unsafe impl Send for Owned {}

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

struct Channel<'a> {
    pipe: &'a Owned,
    event: &'a Owned,
    deadline: Instant,
}

impl Channel<'_> {
    fn finish(&self, started: i32, op: &mut OVERLAPPED) -> io::Result<usize> {
        let mut moved = 0u32;
        unsafe {
            if started == 0 && GetLastError() != ERROR_IO_PENDING {
                return Err(io::Error::last_os_error());
            }
            let left = self.deadline.saturating_duration_since(Instant::now()).as_millis() as u32;
            if WaitForSingleObject(self.event.0, left) != WAIT_OBJECT_0 {
                CancelIoEx(self.pipe.0, op);
                GetOverlappedResult(self.pipe.0, op, &mut moved, 1);
                return Err(io::ErrorKind::TimedOut.into());
            }
            if GetOverlappedResult(self.pipe.0, op, &mut moved, 1) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(moved as usize)
    }

    fn op(&self) -> OVERLAPPED {
        let mut op: OVERLAPPED = unsafe { std::mem::zeroed() };
        op.hEvent = self.event.0;
        op
    }
}

impl Read for Channel<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut op = self.op();
        let len = buf.len().min(BUFFER as usize * 4) as u32;
        let rc = unsafe { ReadFile(self.pipe.0, buf.as_mut_ptr(), len, ptr::null_mut(), &mut op) };
        self.finish(rc, &mut op)
    }
}

impl Write for Channel<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut op = self.op();
        let rc = unsafe { WriteFile(self.pipe.0, buf.as_ptr(), buf.len() as u32, ptr::null_mut(), &mut op) };
        self.finish(rc, &mut op)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn create_pipe(name: &str, sddl: Option<&str>, first: bool) -> Result<Owned> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    if let Some(text) = sddl {
        let text: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            bail!("invalid pipe permissions: {}", io::Error::last_os_error());
        }
    }
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 },
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            WORKERS as u32,
            BUFFER,
            BUFFER,
            0,
            &attrs,
        )
    };
    let error = io::Error::last_os_error();
    if !sd.is_null() {
        unsafe { LocalFree(sd as _) };
    }
    if handle == INVALID_HANDLE_VALUE {
        bail!("opening the script scanning channel: {error}");
    }
    Ok(Owned(handle))
}

fn event() -> Result<Owned> {
    let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if h.is_null() {
        bail!("{}", io::Error::last_os_error());
    }
    Ok(Owned(h))
}

pub trait Handler: Send + Sync + 'static {
    fn answer(&self, request: &Request, client: u32) -> Answer;
}

fn accept(pipe: &Owned, event: &Owned, stop: &AtomicBool) -> bool {
    let mut op: OVERLAPPED = unsafe { std::mem::zeroed() };
    op.hEvent = event.0;
    unsafe {
        ResetEvent(event.0);
        if ConnectNamedPipe(pipe.0, &mut op) == 0 {
            match GetLastError() {
                ERROR_PIPE_CONNECTED => return true,
                ERROR_IO_PENDING => {}
                _ => {
                    DisconnectNamedPipe(pipe.0);
                    thread::sleep(Duration::from_millis(50));
                    return false;
                }
            }
        }
        let mut moved = 0;
        loop {
            if WaitForSingleObject(event.0, POLL.as_millis() as u32) == WAIT_OBJECT_0 {
                return GetOverlappedResult(pipe.0, &op, &mut moved, 1) != 0;
            }
            if stop.load(Ordering::SeqCst) {
                CancelIoEx(pipe.0, &op);
                GetOverlappedResult(pipe.0, &op, &mut moved, 1);
                return false;
            }
        }
    }
}

fn talk(pipe: &Owned, event: &Owned, handler: &dyn Handler) -> io::Result<()> {
    let mut client = 0u32;
    unsafe { GetNamedPipeClientProcessId(pipe.0, &mut client) };
    let mut channel = Channel { pipe, event, deadline: Instant::now() + TALK };
    let request = wire::read_request(&mut channel)?;
    let answer = handler.answer(&request, client);
    channel.deadline = Instant::now() + TALK;
    wire::write_answer(&mut channel, answer)?;
    let _ = channel.read(&mut [0u8; 1]);
    Ok(())
}

#[derive(Debug)]
pub struct Server {
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Server {
    pub fn start(name: &str, sddl: Option<&str>, handler: Arc<dyn Handler>) -> Result<Self> {
        let mut pipes = Vec::with_capacity(WORKERS);
        for i in 0..WORKERS {
            pipes.push((create_pipe(name, sddl, i == 0)?, event()?));
        }
        let mut server = Server { stop: Arc::new(AtomicBool::new(false)), threads: Vec::with_capacity(WORKERS) };
        for (pipe, event) in pipes {
            let (stop, handler) = (server.stop.clone(), handler.clone());
            let thread = thread::Builder::new().name("script-scan".into()).spawn(move || {
                let (pipe, event) = (pipe, event);
                while !stop.load(Ordering::SeqCst) {
                    if accept(&pipe, &event, &stop) {
                        if let Err(e) = talk(&pipe, &event, handler.as_ref()) {
                            debug!("script scanning: a request ended early: {e}");
                        }
                        unsafe { DisconnectNamedPipe(pipe.0) };
                    }
                }
            })?;
            server.threads.push(thread);
        }
        Ok(server)
    }

    pub fn healthy(&self) -> bool {
        self.threads.iter().all(|t| !t.is_finished())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

struct Desk {
    home: Home,
    judge: RwLock<Arc<Judge>>,
    block: AtomicBool,
    limiter: Mutex<Limiter>,
    checked: AtomicU64,
    blocked: AtomicU64,
    warned: AtomicU64,
}

fn started_by_dwarpal(client: u32) -> bool {
    let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) else {
        return false;
    };
    let parent = source::processes().get(&client).map(|(ppid, _)| *ppid);
    parent.and_then(platform::image_path).is_some_and(|p| platform::safepath::under(&p, &dir))
}

impl Desk {
    fn first_time(&self, key: &str, window: Duration) -> bool {
        self.limiter.lock().unwrap_or_else(|e| e.into_inner()).allow(key, Instant::now(), window)
    }

    fn report(&self, level: &str, subject: &str, detail: &str) {
        if self.first_time(&format!("{level}|{subject}|{detail}"), ALERT_EVERY) {
            alerts::record_kind(&self.home, ALERT_KIND, level, subject, detail, None);
        }
    }
}

impl Handler for Desk {
    fn answer(&self, request: &Request, client: u32) -> Answer {
        self.checked.fetch_add(1, Ordering::Relaxed);
        let judge = self.judge.read().unwrap_or_else(|e| e.into_inner()).clone();
        let subject = describe(request);
        match judge.rule(&request.name, &request.content) {
            Ruling::Clean => Answer::Allow,
            Ruling::Note(why) => {
                if self.first_time(&format!("note|{subject}"), NOTE_EVERY) {
                    info!("script scanning: allowed {subject}: {why}");
                }
                Answer::Allow
            }
            Ruling::Warn(why) => {
                if !started_by_dwarpal(client) {
                    self.warned.fetch_add(1, Ordering::Relaxed);
                    warn!("script scanning: warned about {subject}: {why}");
                    self.report("warning", &subject, &format!("A script was allowed to run, but look at it. {why}."));
                }
                Answer::Allow
            }
            Ruling::Bad(threat) if self.block.load(Ordering::Relaxed) => {
                self.blocked.fetch_add(1, Ordering::Relaxed);
                warn!("script scanning: blocked {subject}: {threat}");
                self.report("critical", &subject, &format!("A script was blocked before it could run: {threat}."));
                Answer::Block
            }
            Ruling::Bad(threat) => {
                self.warned.fetch_add(1, Ordering::Relaxed);
                self.report(
                    "warning",
                    &subject,
                    &format!("A dangerous script ran, because blocking is off: {threat}."),
                );
                Answer::Allow
            }
        }
    }
}

fn inputs(cfg: &Config) -> String {
    serde_json::json!([cfg.detection, cfg.exclude, cfg.trusted, cfg.heuristic_threshold, cfg.max_scan_bytes])
        .to_string()
}

fn wait(home: &Home, time: Duration) -> bool {
    let until = Instant::now() + time;
    while Instant::now() < until {
        if platform::service::stop_requested(home) {
            return false;
        }
        thread::sleep(POLL);
    }
    true
}

pub fn run(home: &Home) {
    if !platform::service::in_service_mode() {
        while wait(home, RELOAD) {}
        return;
    }
    while !home.load_config().unwrap_or_default().scripts.enabled {
        if !wait(home, RELOAD) {
            return;
        }
    }
    if let Err(e) = serve(home) {
        warn!("script scanning could not start: {e:#}");
        let mut rt = Runtime { message: format!("{e:#}"), ..Runtime::default() };
        save_runtime(home, &mut rt);
        wait(home, SQUAT_WAIT);
    }
}

fn serve(home: &Home) -> Result<()> {
    let mut cfg = home.load_config().unwrap_or_default();
    let desk = Arc::new(Desk {
        home: home.clone(),
        judge: RwLock::new(Arc::new(Judge::new(home, &cfg)?)),
        block: AtomicBool::new(cfg.scripts.block),
        limiter: Mutex::new(Limiter::default()),
        checked: AtomicU64::new(0),
        blocked: AtomicU64::new(0),
        warned: AtomicU64::new(0),
    });
    let server = Server::start(PIPE_NAME, Some(SERVICE_SDDL), desk.clone())?;
    info!("script scanning is ready");
    let mut known = inputs(&cfg);
    let mut rt = Runtime { active: true, message: "Checking scripts before they run".into(), ..Runtime::default() };
    save_runtime(home, &mut rt);
    let mut saved = Instant::now();
    while wait(home, RELOAD) && server.healthy() {
        cfg = home.load_config().unwrap_or(cfg);
        if !cfg.scripts.enabled {
            break;
        }
        desk.block.store(cfg.scripts.block, Ordering::Relaxed);
        let now = inputs(&cfg);
        let version = desk.judge.read().unwrap_or_else(|e| e.into_inner()).db_version();
        if now != known || feeds::version(home) != version {
            match Judge::new(home, &cfg) {
                Ok(j) => {
                    *desk.judge.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(j);
                    known = now;
                }
                Err(e) => warn!("script scanning keeps the previous detection data: {e:#}"),
            }
        }
        if saved.elapsed() >= SAVE {
            saved = Instant::now();
            rt.checked = desk.checked.load(Ordering::Relaxed);
            rt.blocked = desk.blocked.load(Ordering::Relaxed);
            rt.warned = desk.warned.load(Ordering::Relaxed);
            save_runtime(home, &mut rt);
        }
    }
    drop(server);
    rt.active = false;
    rt.message = "Stopped".into();
    save_runtime(home, &mut rt);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dwarpal_amsi::client::{ask, Breaker, Trust};
    use std::fs::OpenOptions;

    struct Marker(Duration);

    impl Handler for Marker {
        fn answer(&self, r: &Request, client: u32) -> Answer {
            assert_eq!(client, std::process::id());
            thread::sleep(self.0);
            if r.content.ends_with(b"bad") {
                Answer::Block
            } else {
                Answer::Allow
            }
        }
    }

    fn name(tag: &str) -> String {
        format!(r"\\.\pipe\DwarpalScriptTest-{tag}-{}", std::process::id())
    }

    fn server(tag: &str, delay: Duration) -> (String, Server) {
        let n = name(tag);
        let s = Server::start(&n, None, Arc::new(Marker(delay))).unwrap();
        (n, s)
    }

    #[test]
    fn scripts_are_answered_in_parallel_at_any_size() {
        let (n, s) = server("parallel", Duration::ZERO);
        let answered = AtomicU64::new(0);
        thread::scope(|scope| {
            for t in 0..8 {
                let (n, answered) = (&n, &answered);
                scope.spawn(move || {
                    let breaker = Breaker::new();
                    for i in 0..40 {
                        let mut body = vec![b'x'; [1, 100, 70_000, 3_000_000][(t + i) % 4]];
                        if i % 2 == 0 {
                            body.extend_from_slice(b"bad");
                        }
                        let got = ask(n, Trust::Anyone, &breaker, "PowerShell", r"C:\a.ps1", &body);
                        let want = if i % 2 == 0 { Answer::Block } else { Answer::Allow };
                        assert!(got.is_none() || got == Some(want));
                        answered.fetch_add(u64::from(got.is_some()), Ordering::SeqCst);
                    }
                });
            }
        });
        assert!(answered.load(Ordering::SeqCst) > 300, "{answered:?}");
        assert!(s.healthy());
    }

    #[test]
    fn a_channel_from_another_program_is_not_trusted() {
        let (n, _s) = server("owner", Duration::ZERO);
        assert_eq!(ask(&n, Trust::Anyone, &Breaker::new(), "a", "", b"bad"), Some(Answer::Block));
        if !platform::is_elevated() {
            assert_eq!(ask(&n, Trust::ServiceOnly, &Breaker::new(), "a", "", b"bad"), None);
        }
        assert!(Server::start(&n, None, Arc::new(Marker(Duration::ZERO))).is_err());
    }

    #[test]
    fn a_missing_or_stuck_service_never_holds_up_scripts() {
        let breaker = Breaker::new();
        let started = Instant::now();
        for _ in 0..100 {
            assert_eq!(ask(&name("missing"), Trust::Anyone, &breaker, "a", "", b"bad"), None);
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        let (n, _s) = server("stuck", Duration::from_millis(2500));
        let started = Instant::now();
        for _ in 0..20 {
            assert_eq!(ask(&n, Trust::Anyone, &breaker, "a", "", b"bad"), None);
        }
        assert!(started.elapsed() < Duration::from_secs(8), "{:?}", started.elapsed());
    }

    #[test]
    fn garbage_and_silent_clients_do_not_block_others() {
        let (n, s) = server("garbage", Duration::ZERO);
        let silent = OpenOptions::new().read(true).write(true).open(&n).unwrap();
        for i in 0..30u8 {
            if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(&n) {
                let _ = f.write_all(&vec![i.wrapping_mul(37); usize::from(i) * 50]);
            }
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(TALK);
        assert_eq!(ask(&n, Trust::Anyone, &Breaker::new(), "a", "", b"bad"), Some(Answer::Block));
        assert!(s.healthy());
        drop(silent);
    }

    #[test]
    fn stopping_the_server_closes_the_channel() {
        let (n, s) = server("stop", Duration::ZERO);
        drop(s);
        assert!(OpenOptions::new().read(true).open(&n).is_err());
        drop(Server::start(&n, None, Arc::new(Marker(Duration::ZERO))).unwrap());
    }

    #[test]
    fn the_service_permissions_are_valid() {
        let e = create_pipe(&name("sddl"), Some(SERVICE_SDDL), true).err().map(|e| e.to_string());
        assert!(e.as_deref().is_none_or(|e| !e.contains("invalid pipe permissions")), "{e:?}");
        let mine = SERVICE_SDDL.trim_start_matches("O:SYG:SY");
        let n = name("client-rights");
        let s = Server::start(&n, None, Arc::new(Marker(Duration::ZERO))).unwrap();
        drop(s);
        assert!(create_pipe(&n, Some(mine), true).is_ok());
    }

    #[test]
    fn dangerous_scripts_are_blocked_and_reported_once() {
        let t = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(t.path().join("home"))).unwrap();
        let desk = Arc::new(Desk {
            home: home.clone(),
            judge: RwLock::new(Arc::new(Judge::new(&home, &Config::default()).unwrap())),
            block: AtomicBool::new(true),
            limiter: Mutex::new(Limiter::default()),
            checked: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            warned: AtomicU64::new(0),
        });
        let n = name("desk");
        let _s = Server::start(&n, None, desk.clone()).unwrap();
        let marker = ["DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE"].join("-");
        let send = |text: &str| ask(&n, Trust::Anyone, &Breaker::new(), "PowerShell_x_10.0", "", text.as_bytes());
        assert_eq!(send(&marker), Some(Answer::Block));
        assert_eq!(send(&marker), Some(Answer::Block));
        assert_eq!(send("Get-Date"), Some(Answer::Allow));
        desk.block.store(false, Ordering::SeqCst);
        assert_eq!(send(&marker), Some(Answer::Allow));
        let alerts = alerts::recent(&home, 10);
        assert_eq!(alerts.iter().filter(|a| a.level == "critical").count(), 1);
        assert_eq!(alerts[0].subject, "Commands typed or generated in PowerShell");
        assert!(alerts.iter().all(|a| !a.detail.contains(&marker)));
        assert_eq!(desk.blocked.load(Ordering::SeqCst), 2);
    }
}
