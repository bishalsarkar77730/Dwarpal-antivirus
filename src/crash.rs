use crate::config::Home;
use crate::platform::safepath::{self, Area};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_FILE: u64 = 256 * 1024;
const MAX_PER_RUN: usize = 20;
const MAX_TEXT: usize = 500;

static WRITTEN: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Crash {
    pub time: String,
    pub version: String,
    pub role: String,
    pub thread: String,
    pub what: String,
    pub place: String,
}

pub fn path(home: &Home) -> PathBuf {
    home.logs_dir().join("crashes.jsonl")
}

fn older(home: &Home) -> PathBuf {
    home.logs_dir().join("crashes.1.jsonl")
}

fn rotate(home: &Home) {
    let current = path(home);
    if !fs::metadata(&current).is_ok_and(|m| m.len() > MAX_FILE) {
        return;
    }
    if safepath::privileged() {
        let _ = safepath::rename(&current, &older(home), Area::Anywhere);
    } else {
        let _ = fs::rename(&current, older(home));
    }
}

fn short(text: &str) -> String {
    text.chars().take(MAX_TEXT).map(|c| if c.is_control() { ' ' } else { c }).collect()
}

pub fn record(home: &Home, crash: &Crash) {
    let Ok(line) = serde_json::to_string(crash) else { return };
    let file = path(home);
    if !home.logs_dir().is_dir() && fs::create_dir_all(home.logs_dir()).is_err() {
        return;
    }
    let _ = safepath::append_line(&file, &line);
}

pub fn watch(home: &Home, role: &'static str) {
    rotate(home);
    let before = std::panic::take_hook();
    let place_home = home.clone();
    std::panic::set_hook(Box::new(move |info| {
        before(info);
        if WRITTEN.fetch_add(1, Ordering::Relaxed) >= MAX_PER_RUN {
            return;
        }
        let what = match (info.payload().downcast_ref::<&str>(), info.payload().downcast_ref::<String>()) {
            (Some(s), _) => short(s),
            (_, Some(s)) => short(s),
            _ => "unknown error".into(),
        };
        let place = info.location().map(|l| format!("{}:{}", l.file().replace('\\', "/"), l.line()));
        let crash = Crash {
            time: crate::util::now(),
            version: env!("CARGO_PKG_VERSION").into(),
            role: role.into(),
            thread: std::thread::current().name().unwrap_or("unnamed").into(),
            what,
            place: place.unwrap_or_default(),
        };
        record(&place_home, &crash);
    }));
    #[cfg(windows)]
    if role != "cli" {
        fatal::watch(home, role);
    }
}

pub fn recent(home: &Home, count: usize) -> Vec<Crash> {
    let mut all: Vec<Crash> = Vec::new();
    for file in [older(home), path(home)] {
        let small = fs::metadata(&file).is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE * 4);
        let Some(data) = small.then(|| fs::read(&file).ok()).flatten() else { continue };
        let text = String::from_utf8_lossy(&data);
        all.extend(text.lines().filter_map(|l| serde_json::from_str::<Crash>(l).ok()));
    }
    let extra = all.len().saturating_sub(count);
    all.drain(..extra);
    all.reverse();
    all
}

#[cfg(windows)]
mod fatal {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::{Cursor, Write};
    use std::sync::atomic::AtomicBool;
    use std::sync::OnceLock;
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetUnhandledExceptionFilter, EXCEPTION_POINTERS, LPTOP_LEVEL_EXCEPTION_FILTER,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::ProcessStatus::{K32GetModuleInformation, MODULEINFO};
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const LIBRARIES: &[&str] = &[
        "ntdll.dll",
        "kernel32.dll",
        "kernelbase.dll",
        "ucrtbase.dll",
        "vcruntime140.dll",
        "combase.dll",
        "user32.dll",
        "wintrust.dll",
        "crypt32.dll",
    ];

    struct Module {
        name: String,
        start: usize,
        size: usize,
    }

    struct Ready {
        file: File,
        version: &'static str,
        role: &'static str,
        modules: Vec<Module>,
        before: LPTOP_LEVEL_EXCEPTION_FILTER,
    }

    static READY: OnceLock<Ready> = OnceLock::new();
    static DONE: AtomicBool = AtomicBool::new(false);

    fn module(name: Option<&str>) -> Option<Module> {
        let wide: Option<Vec<u16>> = name.map(|n| n.encode_utf16().chain([0]).collect());
        let mut info =
            MODULEINFO { lpBaseOfDll: std::ptr::null_mut(), SizeOfImage: 0, EntryPoint: std::ptr::null_mut() };
        let found = unsafe {
            let handle = GetModuleHandleW(wide.as_ref().map_or(std::ptr::null(), |w| w.as_ptr()));
            !handle.is_null()
                && K32GetModuleInformation(
                    GetCurrentProcess(),
                    handle,
                    &mut info,
                    std::mem::size_of::<MODULEINFO>() as u32,
                ) != 0
        };
        let own = || {
            let exe = std::env::current_exe().ok()?;
            Some(exe.file_name()?.to_string_lossy().replace(['"', '\\'], ""))
        };
        found.then(|| Module {
            name: name.map(str::to_string).or_else(own).unwrap_or_else(|| "program".into()),
            start: info.lpBaseOfDll as usize,
            size: info.SizeOfImage as usize,
        })
    }

    pub fn watch(home: &Home, role: &'static str) {
        if READY.get().is_some() || fs::create_dir_all(home.logs_dir()).is_err() {
            return;
        }
        let file = path(home);
        let file = if safepath::privileged() {
            safepath::open_append(&file, Area::Anywhere).ok()
        } else {
            OpenOptions::new().create(true).append(true).open(&file).ok()
        };
        let Some(file) = file else { return };
        let mut modules: Vec<Module> = module(None).into_iter().collect();
        modules.extend(LIBRARIES.iter().filter_map(|n| module(Some(n))));
        let before = unsafe { SetUnhandledExceptionFilter(Some(filter)) };
        let _ = READY.set(Ready { file, version: env!("CARGO_PKG_VERSION"), role, modules, before });
    }

    fn meaning(code: u32) -> &'static str {
        match code {
            0xC000_0005 => "memory that may not be used",
            0xC000_0006 => "a file could not be read from the disk",
            0xC000_001D => "unknown processor instruction",
            0xC000_0094 => "division by zero",
            0xC000_00FD => "the stack is full",
            0xC000_0374 => "damaged memory",
            0xE06D_7363 => "error in a C++ library",
            _ => "Windows error",
        }
    }

    unsafe extern "system" fn filter(info: *const EXCEPTION_POINTERS) -> i32 {
        const CONTINUE_SEARCH: i32 = 0;
        let Some(ready) = READY.get() else { return CONTINUE_SEARCH };
        if !DONE.swap(true, Ordering::SeqCst) {
            let (code, address) = unsafe {
                match info.as_ref().and_then(|i| i.ExceptionRecord.as_ref()) {
                    Some(r) => (r.ExceptionCode as u32, r.ExceptionAddress as usize),
                    None => (0, 0),
                }
            };
            let t = unsafe {
                let mut t = std::mem::zeroed();
                GetLocalTime(&mut t);
                t
            };
            let owner = ready.modules.iter().find(|m| address >= m.start && address - m.start < m.size);
            let (name, offset) = owner.map_or(("another library", 0), |m| (m.name.as_str(), address - m.start));
            let mut line = [0u8; 700];
            let mut out = Cursor::new(&mut line[..]);
            let written = writeln!(
                out,
                "{{\"time\":\"{:04}-{:02}-{:02} {:02}:{:02}:{:02}\",\"version\":\"{}\",\"role\":\"{}\",\"thread\":\"\",\"what\":\"{} (0x{:08X})\",\"place\":\"{}+0x{:X}\"}}",
                t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, ready.version, ready.role, meaning(code), code, name, offset
            );
            if written.is_ok() {
                let end = out.position() as usize;
                let _ = (&ready.file).write_all(&line[..end]);
            }
        }
        match ready.before {
            Some(next) => unsafe { next(info) },
            None => CONTINUE_SEARCH,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        (dir, home)
    }

    #[test]
    fn keeps_the_newest_first_and_skips_damaged_lines() {
        let (_dir, home) = temp();
        assert!(recent(&home, 5).is_empty());
        for i in 0..8 {
            record(&home, &Crash { what: format!("error {i}"), ..Default::default() });
        }
        safepath::append_line(&path(&home), "{ not json").unwrap();
        let found: Vec<String> = recent(&home, 3).into_iter().map(|c| c.what).collect();
        assert_eq!(found, ["error 7", "error 6", "error 5"]);
    }

    #[test]
    fn a_big_file_is_moved_aside() {
        let (_dir, home) = temp();
        record(&home, &Crash { what: "old".into(), ..Default::default() });
        let filler = " ".repeat(MAX_FILE as usize + 1);
        safepath::append_line(&path(&home), &filler).unwrap();
        rotate(&home);
        assert!(!path(&home).exists());
        record(&home, &Crash { what: "new".into(), ..Default::default() });
        let found: Vec<String> = recent(&home, 9).into_iter().map(|c| c.what).collect();
        assert_eq!(found, ["new", "old"]);
    }

    #[cfg(windows)]
    const CHILD: &str = "DWARPAL_CRASH_TEST";

    #[cfg(windows)]
    #[test]
    fn crash_child() {
        let Some(value) = std::env::var_os(CHILD) else { return };
        let value = value.to_string_lossy().into_owned();
        let (kind, dir) = value.split_once('|').unwrap();
        unsafe {
            use windows_sys::Win32::System::Diagnostics::Debug::{
                SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
            };
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        }
        let home = Home::resolve(Some(PathBuf::from(dir))).unwrap();
        watch(&home, "engine");
        if kind == "panic" {
            let _ = std::thread::Builder::new()
                .name("worker".into())
                .spawn(|| panic!("the \"list\" was\nempty"))
                .unwrap()
                .join();
            std::process::exit(3);
        }
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::RaiseException(0xC000_0005, 1, 0, std::ptr::null());
        }
    }

    #[cfg(windows)]
    #[test]
    fn records_panics_and_fatal_errors() {
        for kind in ["panic", "fatal"] {
            let (dir, home) = temp();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["crash::tests::crash_child", "--exact", "--test-threads=1"])
                .env(CHILD, format!("{kind}|{}", dir.path().join("home").display()))
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(!status.success());
            let found = recent(&home, 5);
            assert_eq!(found.len(), 1, "{kind}: {found:?}");
            let c = &found[0];
            assert_eq!((c.role.as_str(), c.version.as_str()), ("engine", env!("CARGO_PKG_VERSION")));
            assert_eq!(c.time.len(), crate::util::now().len());
            if kind == "panic" {
                assert_eq!((c.what.as_str(), c.thread.as_str()), ("the \"list\" was empty", "worker"));
                assert!(c.place.contains("crash.rs:"), "{}", c.place);
            } else {
                assert!(c.what.contains("0xC0000005"), "{}", c.what);
                assert!(c.place.starts_with("kernelbase.dll+0x"), "{}", c.place);
            }
        }
    }
}
