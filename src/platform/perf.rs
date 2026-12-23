use crate::config::{Home, PerformanceConfig};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

const RECHECK: Duration = Duration::from_secs(10);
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
}
