use anyhow::Result;

pub const SUCCESS: u32 = 0x1;
pub const FAILURE: u32 = 0x2;
pub const NONE: u32 = 0x4;

pub trait AuditStore {
    fn query(&mut self) -> Result<u32>;
    fn set(&mut self, value: u32) -> Result<()>;
}

pub fn audits_success(value: u32) -> bool {
    value & SUCCESS != 0
}

pub fn armed_value(previous: u32) -> u32 {
    (previous & (SUCCESS | FAILURE)) | SUCCESS
}

pub fn restore_value(previous: u32) -> u32 {
    match previous & (SUCCESS | FAILURE) {
        0 => NONE,
        v => v,
    }
}

pub fn enable(store: &mut dyn AuditStore) -> Result<Option<u32>> {
    let previous = store.query()?;
    if audits_success(previous) {
        return Ok(None);
    }
    store.set(armed_value(previous))?;
    Ok(Some(previous))
}

pub fn restore(store: &mut dyn AuditStore, previous: u32) -> Result<()> {
    store.set(restore_value(previous))
}

#[cfg(windows)]
#[derive(Debug)]
pub struct WinAudit;

#[cfg(windows)]
impl AuditStore for WinAudit {
    fn query(&mut self) -> Result<u32> {
        win::query()
    }
    fn set(&mut self, value: u32) -> Result<()> {
        win::set(value)
    }
}

#[cfg(windows)]
pub fn enable_security_privilege() -> Result<()> {
    win::enable_privilege("SeSecurityPrivilege")
}

#[cfg(windows)]
pub fn enable_privilege(name: &str) -> Result<()> {
    win::enable_privilege(name)
}

#[cfg(not(windows))]
pub fn enable_security_privilege() -> Result<()> {
    anyhow::bail!("object-access auditing is only available on Windows")
}

#[cfg(windows)]
mod win {
    use anyhow::{bail, Result};
    use std::ptr;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const FILE_SYSTEM: GUID = GUID::from_u128(0x0cce921d_69ae_11d9_bed3_505054503030);

    #[repr(C)]
    struct AuditPolicyInformation {
        subcategory: GUID,
        auditing: u32,
        category: GUID,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn AuditQuerySystemPolicy(guids: *const GUID, count: u32, out: *mut *mut AuditPolicyInformation) -> u8;
        fn AuditSetSystemPolicy(policy: *const AuditPolicyInformation, count: u32) -> u8;
        fn AuditFree(buffer: *mut core::ffi::c_void);
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn enable_privilege(name: &str) -> Result<()> {
        let mut token: HANDLE = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) } == 0 {
            bail!("cannot open the process token: {}", std::io::Error::last_os_error());
        }
        let mut luid = LUID { LowPart: 0, HighPart: 0 };
        let w = wide(name);
        let result = (|| {
            if unsafe { LookupPrivilegeValueW(ptr::null(), w.as_ptr(), &mut luid) } == 0 {
                bail!("unknown privilege {name}");
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
            };
            let ok = unsafe { AdjustTokenPrivileges(token, 0, &tp, 0, ptr::null_mut(), ptr::null_mut()) };
            if ok == 0 || unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
                bail!("{name} is not held: run as administrator or through the Dwarpal service");
            }
            Ok(())
        })();
        unsafe { CloseHandle(token) };
        result
    }

    pub fn query() -> Result<u32> {
        let mut out: *mut AuditPolicyInformation = ptr::null_mut();
        if unsafe { AuditQuerySystemPolicy(&FILE_SYSTEM, 1, &mut out) } == 0 || out.is_null() {
            bail!("cannot read the File System audit policy: {}", std::io::Error::last_os_error());
        }
        let value = unsafe { (*out).auditing };
        unsafe { AuditFree(out as _) };
        Ok(value)
    }

    pub fn set(value: u32) -> Result<()> {
        let info = AuditPolicyInformation { subcategory: FILE_SYSTEM, auditing: value, category: GUID::from_u128(0) };
        if unsafe { AuditSetSystemPolicy(&info, 1) } == 0 {
            bail!("cannot change the File System audit policy: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        value: u32,
        sets: Vec<u32>,
    }

    impl AuditStore for Fake {
        fn query(&mut self) -> Result<u32> {
            Ok(self.value)
        }
        fn set(&mut self, value: u32) -> Result<()> {
            self.sets.push(value);
            self.value = if value == NONE { 0 } else { value };
            Ok(())
        }
    }

    #[test]
    fn enable_from_off_and_restore() {
        let mut f = Fake { value: 0, sets: vec![] };
        assert_eq!(enable(&mut f).unwrap(), Some(0));
        assert_eq!(f.value, SUCCESS);
        restore(&mut f, 0).unwrap();
        assert_eq!(f.sets, vec![SUCCESS, NONE]);
        assert_eq!(f.value, 0);
    }

    #[test]
    fn enable_keeps_failure_auditing() {
        let mut f = Fake { value: FAILURE, sets: vec![] };
        assert_eq!(enable(&mut f).unwrap(), Some(FAILURE));
        assert_eq!(f.value, SUCCESS | FAILURE);
        restore(&mut f, FAILURE).unwrap();
        assert_eq!(f.value, FAILURE);
    }

    #[test]
    fn already_enabled_is_left_alone() {
        let mut f = Fake { value: SUCCESS | FAILURE, sets: vec![] };
        assert_eq!(enable(&mut f).unwrap(), None);
        assert!(f.sets.is_empty());
    }

    #[test]
    fn values() {
        assert_eq!(armed_value(0), SUCCESS);
        assert_eq!(restore_value(0), NONE);
        assert_eq!(restore_value(SUCCESS | FAILURE), SUCCESS | FAILURE);
        assert!(audits_success(3));
        assert!(!audits_success(2));
    }
}
