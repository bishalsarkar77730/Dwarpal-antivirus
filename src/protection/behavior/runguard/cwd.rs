use super::super::safety::Identity;

#[cfg(not(windows))]
pub fn current_dir(_id: &Identity) -> Option<String> {
    None
}

#[cfg(windows)]
pub fn current_dir(id: &Identity) -> Option<String> {
    win::current_dir(id)
}

#[cfg(windows)]
mod win {
    use super::Identity;
    use crate::protection::behavior::safety::same_process;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };

    #[cfg(target_pointer_width = "64")]
    const PARAMS_AT: usize = 0x20;
    #[cfg(target_pointer_width = "64")]
    const CWD_AT: usize = 0x38;
    #[cfg(target_pointer_width = "32")]
    const PARAMS_AT: usize = 0x10;
    #[cfg(target_pointer_width = "32")]
    const CWD_AT: usize = 0x24;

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
    #[derive(Default)]
    struct UnicodeString {
        length: u16,
        maximum: u16,
        buffer: usize,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(process: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
    }

    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn read<T>(h: &Handle, at: usize, out: &mut T) -> bool {
        let mut got = 0usize;
        let size = std::mem::size_of::<T>();
        let ok = unsafe { ReadProcessMemory(h.0, at as *const c_void, out as *mut T as *mut c_void, size, &mut got) };
        ok != 0 && got == size
    }

    fn identity_holds(h: &Handle, id: &Identity) -> bool {
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut e, mut k, mut u) = (zero, zero, zero, zero);
        if unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) } == 0 {
            return false;
        }
        let created = ((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) } == 0 {
            return false;
        }
        same_process(id, created, &String::from_utf16_lossy(&buf[..len as usize]))
    }

    pub fn current_dir(id: &Identity) -> Option<String> {
        if id.pid <= 4 || id.pid == std::process::id() {
            return None;
        }
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, id.pid) };
        if raw.is_null() {
            return None;
        }
        let h = Handle(raw);
        if !identity_holds(&h, id) {
            return None;
        }
        let mut info: BasicInfo = unsafe { std::mem::zeroed() };
        let mut ret = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                h.0,
                0,
                &mut info as *mut BasicInfo as *mut c_void,
                std::mem::size_of::<BasicInfo>() as u32,
                &mut ret,
            )
        };
        if status < 0 || info.peb.is_null() {
            return None;
        }
        let mut params = 0usize;
        if !read(&h, info.peb as usize + PARAMS_AT, &mut params) || params == 0 {
            return None;
        }
        let mut dir = UnicodeString::default();
        if !read(&h, params + CWD_AT, &mut dir) || dir.buffer == 0 || dir.length == 0 || dir.length > 32766 {
            return None;
        }
        let mut chars = vec![0u16; dir.length as usize / 2];
        let mut got = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                h.0,
                dir.buffer as *const c_void,
                chars.as_mut_ptr() as *mut c_void,
                dir.length as usize,
                &mut got,
            )
        };
        if ok == 0 || got != dir.length as usize {
            return None;
        }
        let text = String::from_utf16_lossy(&chars);
        let trimmed = text.trim_end_matches('\\');
        Some(if trimmed.len() == 2 && trimmed.ends_with(':') { format!("{trimmed}\\") } else { trimmed.to_string() })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::process::{Command, Stdio};
        use std::time::Duration;

        #[test]
        fn reads_the_working_directory_of_own_child() {
            let dir = tempfile::tempdir().unwrap();
            let mut child = Command::new("ping")
                .args(["-n", "20", "127.0.0.1"])
                .current_dir(dir.path())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            std::thread::sleep(Duration::from_millis(150));
            let info = crate::protection::behavior::proc::query(child.id()).unwrap();
            let id = Identity { pid: info.pid, created: info.created, image: info.image.clone() };
            let cwd = current_dir(&id).expect("cwd");
            let want = dunce::canonicalize(dir.path()).unwrap();
            assert_eq!(
                dunce::canonicalize(&cwd).unwrap().to_string_lossy().to_lowercase(),
                want.to_string_lossy().to_lowercase()
            );
            let stale = Identity { created: id.created + 1, ..id.clone() };
            assert!(current_dir(&stale).is_none());
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
