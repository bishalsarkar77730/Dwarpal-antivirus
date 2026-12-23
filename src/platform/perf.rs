use crate::config::PerformanceConfig;
use std::collections::HashSet;
use std::time::{Duration, Instant};

const RECHECK: Duration = Duration::from_secs(10);

#[cfg(windows)]
pub fn enter_background_mode() {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetPriorityClass, PROCESS_MODE_BACKGROUND_BEGIN};
    unsafe {
        SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN);
    }
}

#[cfg(unix)]
pub fn enter_background_mode() {
    unsafe {
        libc::nice(10);
    }
}

#[cfg(windows)]
pub fn fullscreen_app_active() -> bool {
    use windows_sys::Win32::UI::Shell::SHQueryUserNotificationState;
    let mut state = 0;
    let hr = unsafe { SHQueryUserNotificationState(&mut state) };
    hr == 0 && matches!(state, 2..=4)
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
        self.active = fullscreen_app_active() || !running_process_names().is_disjoint(&self.games);
        self.active
    }
}
