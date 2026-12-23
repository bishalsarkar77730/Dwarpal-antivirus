use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuSample {
    pub idle: u64,
    pub total: u64,
    pub own: u64,
}

pub fn cpu_busy_percent(prev: CpuSample, now: CpuSample) -> Option<u32> {
    let total = now.total.checked_sub(prev.total)?;
    if total == 0 {
        return None;
    }
    let idle = now.idle.saturating_sub(prev.idle).min(total);
    let own = now.own.saturating_sub(prev.own);
    let busy = (total - idle).saturating_sub(own);
    Some(((busy as u128 * 100) / total as u128) as u32)
}

#[cfg(windows)]
mod imp {
    use super::CpuSample;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, GetProcessTimes, GetSystemTimes, SetThreadPriority,
        THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
    };

    const DRIVE_FIXED: u32 = 3;

    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }

    #[repr(C)]
    struct LastInputInfo {
        cb_size: u32,
        dw_time: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetLastInputInfo(info: *mut LastInputInfo) -> i32;
    }

    fn ft(t: &FILETIME) -> u64 {
        ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64
    }

    pub fn on_ac_power() -> Option<bool> {
        let mut s = SystemPowerStatus {
            ac_line_status: 255,
            battery_flag: 255,
            battery_life_percent: 255,
            system_status_flag: 0,
            battery_life_time: 0,
            battery_full_life_time: 0,
        };
        if unsafe { GetSystemPowerStatus(&mut s) } == 0 {
            return None;
        }
        super::classify_power(s.ac_line_status, s.battery_flag)
    }

    pub fn session_idle_secs() -> Option<u64> {
        let mut info = LastInputInfo { cb_size: std::mem::size_of::<LastInputInfo>() as u32, dw_time: 0 };
        if unsafe { GetLastInputInfo(&mut info) } == 0 {
            return None;
        }
        let now = unsafe { GetTickCount64() };
        let now32 = now as u32;
        Some(now32.wrapping_sub(info.dw_time) as u64 / 1000)
    }

    pub fn cpu_sample() -> Option<CpuSample> {
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut idle, mut kernel, mut user) = (zero, zero, zero);
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return None;
        }
        let (mut c, mut e, mut pk, mut pu) = (zero, zero, zero, zero);
        let own = if unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut pk, &mut pu) } != 0 {
            ft(&pk) + ft(&pu)
        } else {
            0
        };
        Some(CpuSample { idle: ft(&idle), total: ft(&kernel) + ft(&user), own })
    }

    pub fn fixed_drives() -> Vec<PathBuf> {
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let root = format!("{}:\\", (b'A' + i as u8) as char);
            let w: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
            if unsafe { GetDriveTypeW(w.as_ptr()) } == DRIVE_FIXED {
                out.push(PathBuf::from(root));
            }
        }
        out
    }

    pub fn background_thread(on: bool) {
        let mode = if on { THREAD_MODE_BACKGROUND_BEGIN } else { THREAD_MODE_BACKGROUND_END };
        unsafe { SetThreadPriority(GetCurrentThread(), mode) };
    }

    pub fn file_is_cloud_only(meta: &std::fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        const OFFLINE: u32 = 0x1000;
        const RECALL_ON_OPEN: u32 = 0x4_0000;
        const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
        meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
    }
}

#[cfg(not(windows))]
mod imp {
    use super::CpuSample;
    use std::path::PathBuf;

    pub fn on_ac_power() -> Option<bool> {
        Some(true)
    }
    pub fn session_idle_secs() -> Option<u64> {
        None
    }
    pub fn cpu_sample() -> Option<CpuSample> {
        None
    }
    pub fn fixed_drives() -> Vec<PathBuf> {
        vec![PathBuf::from("/")]
    }
    pub fn background_thread(_on: bool) {}
    pub fn file_is_cloud_only(_meta: &std::fs::Metadata) -> bool {
        false
    }
}

pub use imp::{background_thread, cpu_sample, file_is_cloud_only, fixed_drives, on_ac_power, session_idle_secs};

pub fn classify_power(ac_line_status: u8, battery_flag: u8) -> Option<bool> {
    match (ac_line_status, battery_flag) {
        (1, _) => Some(true),
        (_, 128) => Some(true),
        (0, _) => Some(false),
        _ => None,
    }
}

pub fn system_skip_dirs() -> Vec<PathBuf> {
    let windir =
        std::env::var("SystemRoot").or_else(|_| std::env::var("windir")).unwrap_or_else(|_| r"C:\Windows".into());
    let windir = PathBuf::from(windir);
    vec![windir.join("WinSxS"), windir.join("Installer").join("$PatchCache$"), windir.join("servicing").join("LCU")]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_states() {
        assert_eq!(classify_power(1, 0), Some(true));
        assert_eq!(classify_power(255, 128), Some(true));
        assert_eq!(classify_power(0, 1), Some(false));
        assert_eq!(classify_power(255, 255), None);
    }

    #[test]
    fn cpu_busy_excludes_our_own_work() {
        let a = CpuSample { idle: 0, total: 0, own: 0 };
        let b = CpuSample { idle: 600, total: 1000, own: 100 };
        assert_eq!(cpu_busy_percent(a, b), Some(30));
        assert_eq!(cpu_busy_percent(b, b), None);
        let c = CpuSample { idle: 1000, total: 1000, own: 0 };
        assert_eq!(cpu_busy_percent(a, c), Some(0));
    }

    #[cfg(windows)]
    #[test]
    fn live_probes_answer() {
        assert!(!fixed_drives().is_empty());
        assert!(cpu_sample().is_some());
        let _ = on_ac_power();
    }
}
