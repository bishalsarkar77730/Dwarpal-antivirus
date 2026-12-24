use super::safety::{same_process, Identity};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Info {
    pub pid: u32,
    pub ppid: u32,
    pub created: u64,
    pub image: String,
    pub cmdline: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Done,
    Gone,
    Mismatch,
    Denied,
}

impl Outcome {
    pub fn ok(self) -> bool {
        self == Outcome::Done
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Suspend,
    Resume,
    Kill,
}

pub fn verify_then(id: &Identity, observed: Option<(u64, String)>, own_pid: u32) -> Result<(), Outcome> {
    if id.pid <= 4 || id.pid == own_pid {
        return Err(Outcome::Denied);
    }
    match observed {
        None => Err(Outcome::Gone),
        Some((created, image)) if same_process(id, created, &image) => Ok(()),
        Some(_) => Err(Outcome::Mismatch),
    }
}

const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;

pub fn filetime_now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    UNIX_EPOCH_AS_FILETIME + (since.as_nanos() / 100) as u64
}

pub fn millis_between(created: u64, now: u64) -> u64 {
    now.saturating_sub(created) / 10_000
}

#[cfg(windows)]
pub use win::*;

#[cfg(not(windows))]
pub fn query(_pid: u32) -> Option<Info> {
    None
}

#[cfg(not(windows))]
pub fn created_at(_pid: u32) -> Option<u64> {
    None
}

#[cfg(not(windows))]
pub fn image_path(_pid: u32) -> Option<String> {
    None
}

#[cfg(not(windows))]
pub fn act(_id: &Identity, _op: Op) -> Outcome {
    Outcome::Gone
}

#[cfg(not(windows))]
pub fn removable_drive(_letter: char) -> bool {
    false
}

#[cfg(not(windows))]
pub fn dos_path(nt: &str) -> String {
    nt.to_string()
}

#[cfg(windows)]
mod win {
    use super::{verify_then, Identity, Info, Op, Outcome};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStringExt;
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, STILL_ACTIVE};
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, QueryDosDeviceW};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const DRIVE_REMOVABLE: u32 = 2;

    #[repr(C)]
    struct BasicInfo {
        exit_status: i32,
        peb: *mut c_void,
        affinity: usize,
        priority: i32,
        pid: usize,
        parent: usize,
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum: u16,
        buffer: *const u16,
    }

    #[repr(C)]
    struct IdInfo {
        pid: usize,
        name: UnicodeString,
    }

    const SYSTEM_PROCESS_ID_INFORMATION: u32 = 88;

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
        fn NtQueryInformationProcess(process: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
        fn NtSuspendProcess(process: HANDLE) -> i32;
        fn NtResumeProcess(process: HANDLE) -> i32;
    }

    struct Handle(HANDLE);

    impl Handle {
        fn open(pid: u32, access: u32) -> Option<Self> {
            let h = unsafe { OpenProcess(access, 0, pid) };
            (!h.is_null()).then_some(Self(h))
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn alive(h: &Handle) -> bool {
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(h.0, &mut code) != 0 && code == STILL_ACTIVE as u32 }
    }

    fn created(h: &Handle) -> Option<u64> {
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut e, mut k, mut u) = (zero, zero, zero, zero);
        let ok = unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) } != 0;
        ok.then_some(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
    }

    fn image(h: &Handle) -> Option<String> {
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) } != 0;
        ok.then(|| std::ffi::OsString::from_wide(&buf[..len as usize]).to_string_lossy().into_owned())
    }

    fn parent(h: &Handle) -> Option<u32> {
        let mut info: BasicInfo = unsafe { std::mem::zeroed() };
        let mut ret = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                h.0,
                PROCESS_BASIC_INFORMATION_CLASS,
                &mut info as *mut BasicInfo as *mut c_void,
                std::mem::size_of::<BasicInfo>() as u32,
                &mut ret,
            )
        };
        (status >= 0).then_some(info.parent as u32)
    }

    fn cmdline(h: &Handle) -> Option<String> {
        let mut buf: Vec<u64> = vec![0; 512];
        for _ in 0..3 {
            let mut ret = 0u32;
            let bytes = (buf.len() * 8) as u32;
            let status = unsafe {
                NtQueryInformationProcess(
                    h.0,
                    PROCESS_COMMAND_LINE_INFORMATION,
                    buf.as_mut_ptr() as *mut c_void,
                    bytes,
                    &mut ret,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH && ret > bytes && ret < 1 << 20 {
                buf = vec![0; (ret as usize).div_ceil(8) + 1];
                continue;
            }
            if status < 0 {
                return None;
            }
            let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
            if us.buffer.is_null() || us.length == 0 {
                return Some(String::new());
            }
            let base = buf.as_ptr() as usize;
            let start = us.buffer as usize;
            let len = us.length as usize;
            if start < base || start + len > base + buf.len() * 8 {
                return None;
            }
            let chars = unsafe { std::slice::from_raw_parts(us.buffer, len / 2) };
            return Some(String::from_utf16_lossy(chars));
        }
        None
    }

    pub fn query(pid: u32) -> Option<Info> {
        let h = Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        Some(Info {
            pid,
            ppid: parent(&h).unwrap_or(0),
            created: created(&h).unwrap_or(0),
            image: image(&h).unwrap_or_default(),
            cmdline: cmdline(&h).unwrap_or_default(),
        })
    }

    pub fn created_at(pid: u32) -> Option<u64> {
        if pid <= 4 {
            return None;
        }
        Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION).and_then(|h| created(&h)).filter(|c| *c != 0)
    }

    pub fn image_path(pid: u32) -> Option<String> {
        if pid <= 4 {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        for _ in 0..2 {
            let mut info = IdInfo {
                pid: pid as usize,
                name: UnicodeString { length: 0, maximum: (buf.len() * 2) as u16, buffer: buf.as_mut_ptr() },
            };
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PROCESS_ID_INFORMATION,
                    &mut info as *mut IdInfo as *mut c_void,
                    std::mem::size_of::<IdInfo>() as u32,
                    std::ptr::null_mut(),
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH && info.name.maximum as usize > buf.len() * 2 {
                buf = vec![0u16; (info.name.maximum as usize).div_ceil(2).min(32767)];
                continue;
            }
            if status < 0 {
                return None;
            }
            let len = (info.name.length as usize / 2).min(buf.len());
            if len == 0 {
                return None;
            }
            return Some(dos_path(&String::from_utf16_lossy(&buf[..len])));
        }
        None
    }

    pub fn act(id: &Identity, op: Op) -> Outcome {
        let access = PROCESS_QUERY_LIMITED_INFORMATION
            | match op {
                Op::Kill => PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                Op::Suspend | Op::Resume => PROCESS_SUSPEND_RESUME,
            };
        let Some(h) = Handle::open(id.pid, access) else {
            return if Handle::open(id.pid, PROCESS_QUERY_LIMITED_INFORMATION).is_some() {
                Outcome::Denied
            } else {
                Outcome::Gone
            };
        };
        let observed = if alive(&h) { created(&h).zip(image(&h)) } else { None };
        if let Err(o) = verify_then(id, observed, std::process::id()) {
            return o;
        }
        let ok = unsafe {
            match op {
                Op::Kill => {
                    let ok = TerminateProcess(h.0, 1) != 0;
                    if ok {
                        WaitForSingleObject(h.0, 2000);
                    }
                    ok
                }
                Op::Suspend => NtSuspendProcess(h.0) >= 0,
                Op::Resume => NtResumeProcess(h.0) >= 0,
            }
        };
        if ok {
            Outcome::Done
        } else {
            Outcome::Denied
        }
    }

    pub fn removable_drive(letter: char) -> bool {
        if !letter.is_ascii_alphabetic() {
            return false;
        }
        let root: Vec<u16> = format!("{}:\\", letter.to_ascii_uppercase()).encode_utf16().chain(Some(0)).collect();
        unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_REMOVABLE }
    }

    static DEVICES: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

    fn devices() -> Vec<(String, String)> {
        let mut out = Vec::new();
        for letter in b'A'..=b'Z' {
            let name: Vec<u16> = format!("{}:", letter as char).encode_utf16().chain(Some(0)).collect();
            let mut buf = vec![0u16; 512];
            let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if n > 0 {
                let target = String::from_utf16_lossy(&buf[..n as usize]);
                let first = target.split('\0').next().unwrap_or_default().to_lowercase();
                if !first.is_empty() {
                    out.push((first, format!("{}:", letter as char)));
                }
            }
        }
        out
    }

    pub fn dos_path(nt: &str) -> String {
        let lower = nt.to_lowercase();
        if !lower.starts_with(r"\device\") {
            return nt.to_string();
        }
        let mut map = DEVICES.lock().unwrap_or_else(|e| e.into_inner());
        for attempt in 0..2 {
            if map.is_empty() || attempt == 1 {
                *map = devices();
            }
            for (device, drive) in map.iter() {
                if lower.starts_with(device.as_str()) && lower[device.len()..].starts_with('\\') {
                    return format!("{drive}{}", &nt[device.len()..]);
                }
            }
        }
        nt.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> Identity {
        Identity { pid: 5000, created: 42, image: r"C:\x\a.exe".into() }
    }

    #[test]
    fn verification_rules() {
        assert_eq!(verify_then(&id(), Some((42, r"c:\x\A.exe".into())), 1), Ok(()));
        assert_eq!(verify_then(&id(), Some((43, r"C:\x\a.exe".into())), 1), Err(Outcome::Mismatch));
        assert_eq!(verify_then(&id(), Some((42, r"C:\x\b.exe".into())), 1), Err(Outcome::Mismatch));
        assert_eq!(verify_then(&id(), None, 1), Err(Outcome::Gone));
        assert_eq!(verify_then(&id(), Some((42, r"C:\x\a.exe".into())), 5000), Err(Outcome::Denied));
        let sys = Identity { pid: 4, ..id() };
        assert_eq!(verify_then(&sys, Some((42, r"C:\x\a.exe".into())), 1), Err(Outcome::Denied));
    }

    #[test]
    fn ages_never_go_below_zero() {
        assert_eq!(millis_between(1_000_000, 1_300_000), 30);
        assert_eq!(millis_between(1_300_000, 1_000_000), 0);
        assert!(created_at(0).is_none() && created_at(4).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn suspend_resume_and_kill_own_child() {
        use std::process::{Command, Stdio};
        use std::time::Duration;
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        std::thread::sleep(Duration::from_millis(200));
        let info = query(pid).unwrap();
        assert_eq!(info.pid, pid);
        assert_eq!(info.ppid, std::process::id());
        assert!(info.created > 0);
        assert_eq!(created_at(pid), Some(info.created));
        let age = millis_between(info.created, filetime_now());
        assert!((150..30_000).contains(&age), "{age}");
        assert!(info.image.to_lowercase().ends_with("ping.exe"), "{}", info.image);
        assert!(info.cmdline.contains("127.0.0.1"), "{}", info.cmdline);
        let ident = Identity { pid, created: info.created, image: info.image.clone() };
        let stale = Identity { created: info.created + 1, ..ident.clone() };
        assert_eq!(act(&stale, Op::Suspend), Outcome::Mismatch);
        assert_eq!(act(&stale, Op::Kill), Outcome::Mismatch);
        let other = Identity { image: r"C:\Windows\System32\notepad.exe".into(), ..ident.clone() };
        assert_eq!(act(&other, Op::Kill), Outcome::Mismatch);
        assert_eq!(act(&ident, Op::Suspend), Outcome::Done);
        assert_eq!(act(&ident, Op::Resume), Outcome::Done);
        assert!(child.try_wait().unwrap().is_none());
        assert_eq!(act(&ident, Op::Kill), Outcome::Done);
        let status = child.wait().unwrap();
        assert!(!status.success());
        assert_eq!(act(&ident, Op::Kill), Outcome::Gone);
    }

    #[cfg(windows)]
    #[test]
    fn device_paths_map_to_drive_letters() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert_eq!(dos_path(r"C:\Windows\x.exe"), r"C:\Windows\x.exe");
        let me = query(std::process::id()).unwrap();
        assert!(!me.cmdline.is_empty());
        let drive = &root[..2];
        let name: Vec<u16> = drive.encode_utf16().chain(Some(0)).collect();
        let mut buf = vec![0u16; 512];
        let n =
            unsafe { windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), 512) };
        assert!(n > 0);
        let device = String::from_utf16_lossy(&buf[..n as usize]).split('\0').next().unwrap().to_string();
        let nt = format!(r"{device}\Windows\System32\cmd.exe");
        assert_eq!(dos_path(&nt).to_lowercase(), format!(r"{drive}\windows\system32\cmd.exe").to_lowercase());
        assert!(!removable_drive('1'));
    }
}
