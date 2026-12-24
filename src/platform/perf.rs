use crate::config::{Home, PerformanceConfig};
use std::cell::Cell;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

const RECHECK: Duration = Duration::from_secs(10);
#[cfg(windows)]
const SERVICES_SESSION: u32 = 0;
pub const HEARTBEAT_FILE: &str = "gaming.heartbeat";
pub const HEARTBEAT_FRESH: Duration = Duration::from_secs(10);
pub const HEARTBEAT_EVERY: Duration = Duration::from_secs(4);

static HEARTBEAT: OnceLock<PathBuf> = OnceLock::new();

pub fn heartbeat_path(home: &Home) -> PathBuf {
    home.root.join(HEARTBEAT_FILE)
}

pub fn watch_heartbeat(home: &Home) {
    let _ = HEARTBEAT.set(heartbeat_path(home));
}

pub fn write_heartbeat(home: &Home) -> std::io::Result<()> {
    fs::write(heartbeat_path(home), crate::util::now())
}

pub fn clear_heartbeat(home: &Home) {
    let _ = fs::remove_file(heartbeat_path(home));
}

pub fn heartbeat_fresh_at(path: &Path, now: SystemTime) -> bool {
    let Ok(modified) = fs::metadata(path).and_then(|m| m.modified()) else { return false };
    match now.duration_since(modified) {
        Ok(age) => age < HEARTBEAT_FRESH,
        Err(e) => e.duration() < HEARTBEAT_FRESH,
    }
}

fn heartbeat_fresh() -> bool {
    HEARTBEAT.get().is_some_and(|p| heartbeat_fresh_at(p, SystemTime::now()))
}

thread_local! {
    static THREAD_BACKGROUND: Cell<u8> = const { Cell::new(0) };
}

#[cfg(windows)]
pub fn enter_background_mode() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, SetPriorityClass, BELOW_NORMAL_PRIORITY_CLASS, PROCESS_MODE_BACKGROUND_BEGIN,
    };
    unsafe {
        let me = GetCurrentProcess();
        SetPriorityClass(me, PROCESS_MODE_BACKGROUND_BEGIN);
        SetPriorityClass(me, BELOW_NORMAL_PRIORITY_CLASS);
    }
}

#[cfg(unix)]
pub fn enter_background_mode() {
    unsafe {
        libc::nice(10);
    }
}

const THREAD_NORMAL: u8 = 0;
const THREAD_MODE: u8 = 1;
const THREAD_LOWERED: u8 = 2;
const ERROR_PROCESS_MODE_ALREADY_BACKGROUND: u32 = 402;

#[cfg(windows)]
pub fn enter_thread_background() -> bool {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_PRIORITY_LOWEST,
    };
    if THREAD_BACKGROUND.with(Cell::get) != THREAD_NORMAL {
        return true;
    }
    unsafe {
        let me = GetCurrentThread();
        if SetThreadPriority(me, THREAD_MODE_BACKGROUND_BEGIN) != 0 {
            THREAD_BACKGROUND.with(|b| b.set(THREAD_MODE));
            return true;
        }
        if GetLastError() == ERROR_PROCESS_MODE_ALREADY_BACKGROUND && SetThreadPriority(me, THREAD_PRIORITY_LOWEST) != 0
        {
            THREAD_BACKGROUND.with(|b| b.set(THREAD_LOWERED));
            return true;
        }
    }
    false
}

#[cfg(unix)]
pub fn enter_thread_background() -> bool {
    let _ = (THREAD_MODE, THREAD_LOWERED, ERROR_PROCESS_MODE_ALREADY_BACKGROUND);
    false
}

#[cfg(windows)]
pub fn leave_thread_background() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_END, THREAD_PRIORITY_NORMAL,
    };
    let how = match THREAD_BACKGROUND.with(|b| b.replace(THREAD_NORMAL)) {
        THREAD_MODE => THREAD_MODE_BACKGROUND_END,
        THREAD_LOWERED => THREAD_PRIORITY_NORMAL,
        _ => return,
    };
    unsafe {
        SetThreadPriority(GetCurrentThread(), how);
    }
}

#[cfg(unix)]
pub fn leave_thread_background() {}

pub fn thread_in_background() -> bool {
    THREAD_BACKGROUND.with(Cell::get) != THREAD_NORMAL
}

#[cfg(windows)]
fn watchful_level(class: u32) -> i32 {
    use windows_sys::Win32::System::Threading::{
        BELOW_NORMAL_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, THREAD_PRIORITY_ABOVE_NORMAL, THREAD_PRIORITY_HIGHEST,
    };
    if class == BELOW_NORMAL_PRIORITY_CLASS || class == IDLE_PRIORITY_CLASS {
        THREAD_PRIORITY_HIGHEST
    } else {
        THREAD_PRIORITY_ABOVE_NORMAL
    }
}

#[derive(Debug)]
pub struct Boost {
    previous: i32,
    state: u8,
}

impl Boost {
    #[cfg(windows)]
    pub fn urgent() -> Self {
        Self::raise(windows_sys::Win32::System::Threading::THREAD_PRIORITY_HIGHEST)
    }

    #[cfg(windows)]
    pub fn watchful() -> Self {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetPriorityClass};
        Self::raise(watchful_level(unsafe { GetPriorityClass(GetCurrentProcess()) }))
    }

    #[cfg(windows)]
    fn raise(level: i32) -> Self {
        use windows_sys::Win32::System::Threading::{
            GetCurrentThread, GetThreadPriority, SetThreadPriority, THREAD_MODE_BACKGROUND_END,
        };
        let state = THREAD_BACKGROUND.with(|b| b.replace(THREAD_NORMAL));
        unsafe {
            let me = GetCurrentThread();
            if state == THREAD_MODE {
                SetThreadPriority(me, THREAD_MODE_BACKGROUND_END);
            }
            let previous = GetThreadPriority(me);
            SetThreadPriority(me, level);
            Boost { previous, state }
        }
    }

    #[cfg(unix)]
    pub fn urgent() -> Self {
        Boost { previous: 0, state: THREAD_NORMAL }
    }

    #[cfg(unix)]
    pub fn watchful() -> Self {
        Self::urgent()
    }
}

impl Drop for Boost {
    #[cfg(windows)]
    fn drop(&mut self) {
        use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority};
        if self.previous != i32::MAX {
            unsafe {
                SetThreadPriority(GetCurrentThread(), self.previous);
            }
        }
        match self.state {
            THREAD_MODE => {
                enter_thread_background();
            }
            THREAD_LOWERED => THREAD_BACKGROUND.with(|b| b.set(THREAD_LOWERED)),
            _ => {}
        }
    }

    #[cfg(unix)]
    fn drop(&mut self) {
        let _ = (self.previous, self.state);
    }
}

#[cfg(windows)]
pub fn uptime() -> Duration {
    Duration::from_millis(unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() })
}

#[cfg(unix)]
pub fn uptime() -> Duration {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|t| t.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()))
        .map(Duration::from_secs_f64)
        .unwrap_or(Duration::MAX)
}

#[cfg(windows)]
pub fn trim_memory() {
    use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapCompact};
    unsafe {
        HeapCompact(GetProcessHeap(), 0);
    }
}

#[cfg(unix)]
pub fn trim_memory() {}

#[cfg(windows)]
pub fn fullscreen_app_active() -> bool {
    use windows_sys::Win32::UI::Shell::SHQueryUserNotificationState;
    if !has_screen(own_session()) {
        return false;
    }
    let mut state = 0;
    let hr = unsafe { SHQueryUserNotificationState(&mut state) };
    hr == 0 && matches!(state, 2..=4)
}

#[cfg(windows)]
fn has_screen(session: Option<u32>) -> bool {
    session.is_some_and(|s| s != SERVICES_SESSION)
}

#[cfg(windows)]
fn own_session() -> Option<u32> {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let mut session = 0;
    (unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } != 0).then_some(session)
}

#[cfg(unix)]
pub fn fullscreen_app_active() -> bool {
    false
}

#[cfg(windows)]
pub fn running_process_names() -> HashSet<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    let mut names = HashSet::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return names;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut entry);
        while ok != 0 {
            let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            names.insert(String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase());
            ok = Process32NextW(snap, &mut entry);
        }
        CloseHandle(snap);
    }
    names
}

#[cfg(unix)]
pub fn running_process_names() -> HashSet<String> {
    let mut names = HashSet::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for e in entries.flatten() {
            if let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) {
                names.insert(comm.trim().to_lowercase());
            }
        }
    }
    names
}

#[derive(Debug)]
pub struct GameDetector {
    enabled: bool,
    games: HashSet<String>,
    checked: Option<Instant>,
    active: bool,
}

impl GameDetector {
    pub fn new(cfg: &PerformanceConfig) -> Self {
        Self {
            enabled: cfg.game_mode,
            games: cfg.game_processes.iter().map(|g| g.to_lowercase()).collect(),
            checked: None,
            active: false,
        }
    }

    pub fn active(&mut self) -> bool {
        if !self.enabled {
            return false;
        }
        if self.checked.is_some_and(|t| t.elapsed() < RECHECK) {
            return self.active;
        }
        self.checked = Some(Instant::now());
        self.active = heartbeat_fresh() || fullscreen_app_active() || !running_process_names().is_disjoint(&self.games);
        self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_counts_only_while_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        let path = heartbeat_path(&home);
        assert!(!heartbeat_fresh_at(&path, SystemTime::now()));
        write_heartbeat(&home).unwrap();
        assert!(heartbeat_fresh_at(&path, SystemTime::now()));
        assert!(!heartbeat_fresh_at(&path, SystemTime::now() + Duration::from_secs(11)));
        assert!(!heartbeat_fresh_at(&path, SystemTime::now() - Duration::from_secs(60)));
        clear_heartbeat(&home);
        assert!(!path.exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_service_never_takes_its_hidden_session_for_a_game() {
        assert!(!has_screen(Some(SERVICES_SESSION)));
        assert!(!has_screen(None));
        assert!(has_screen(Some(1)));
        assert!(own_session().is_some());
    }

    #[cfg(windows)]
    #[test]
    fn boost_raises_only_while_held_and_restores_background() {
        use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadPriority, THREAD_PRIORITY_HIGHEST};
        std::thread::spawn(|| {
            let current = || unsafe { GetThreadPriority(GetCurrentThread()) };
            assert!(enter_thread_background());
            assert!(thread_in_background());
            let before = current();
            assert_ne!(before, THREAD_PRIORITY_HIGHEST);
            {
                let _boost = Boost::urgent();
                assert_eq!(current(), THREAD_PRIORITY_HIGHEST);
                assert!(!thread_in_background());
            }
            assert!(thread_in_background());
            assert_eq!(current(), before);
        })
        .join()
        .unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn watching_threads_never_rise_above_ordinary_programs_in_the_service() {
        use windows_sys::Win32::System::Threading::{
            GetCurrentThread, GetThreadPriority, BELOW_NORMAL_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
            THREAD_PRIORITY_ABOVE_NORMAL, THREAD_PRIORITY_HIGHEST, THREAD_PRIORITY_NORMAL,
        };
        assert_eq!(watchful_level(BELOW_NORMAL_PRIORITY_CLASS), THREAD_PRIORITY_HIGHEST);
        assert_eq!(watchful_level(NORMAL_PRIORITY_CLASS), THREAD_PRIORITY_ABOVE_NORMAL);
        std::thread::spawn(|| {
            let current = || unsafe { GetThreadPriority(GetCurrentThread()) };
            {
                let _boost = Boost::watchful();
                assert!(current() > THREAD_PRIORITY_NORMAL);
            }
            assert_eq!(current(), THREAD_PRIORITY_NORMAL);
        })
        .join()
        .unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_thread_can_leave_the_background_again() {
        std::thread::spawn(|| {
            leave_thread_background();
            assert!(!thread_in_background());
            assert!(enter_thread_background());
            leave_thread_background();
            assert!(!thread_in_background());
            assert!(enter_thread_background());
            assert!(thread_in_background());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn uptime_is_positive() {
        assert!(uptime() > Duration::ZERO);
    }
}
