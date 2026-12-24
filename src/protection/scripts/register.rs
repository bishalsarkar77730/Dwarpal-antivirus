use crate::config::needs_admin_error;
use anyhow::{bail, Result};
use dwarpal_amsi::CLSID_TEXT;
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegGetValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE, REG_OPTION_NON_VOLATILE,
    REG_SZ, RRF_RT_REG_SZ,
};

pub const DLL: &str = "dwarpal-amsi.dll";
pub const DLL_32: &str = "dwarpal-amsi32.dll";
const CLASSES: &str = r"SOFTWARE\Classes\CLSID";
const PROVIDERS: &str = r"SOFTWARE\Microsoft\AMSI\Providers";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Native,
    X86,
}

impl View {
    fn flag(self) -> u32 {
        match self {
            View::Native => KEY_WOW64_64KEY,
            View::X86 => KEY_WOW64_32KEY,
        }
    }

    fn dll(self) -> &'static str {
        match self {
            View::Native => DLL,
            View::X86 => DLL_32,
        }
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn check(rc: u32, what: &str) -> Result<()> {
    match rc {
        ERROR_SUCCESS => Ok(()),
        ERROR_ACCESS_DENIED => Err(needs_admin_error(what)),
        code => bail!("{what}: {}", std::io::Error::from_raw_os_error(code as i32)),
    }
}

fn open(path: &str, access: u32) -> Option<Key> {
    let mut key: HKEY = ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, access, &mut key) };
    (rc == ERROR_SUCCESS).then_some(Key(key))
}

fn set(view: View, path: &str, values: &[(&str, &str)]) -> Result<()> {
    const WHAT: &str = "connecting the script scanner to Windows";
    let mut raw: HKEY = ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(path).as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | view.flag(),
            ptr::null(),
            &mut raw,
            ptr::null_mut(),
        )
    };
    check(rc, WHAT)?;
    let key = Key(raw);
    for (name, value) in values {
        let data = wide(value);
        let rc = unsafe {
            RegSetValueExW(key.0, wide(name).as_ptr(), 0, REG_SZ, data.as_ptr() as *const u8, (data.len() * 2) as u32)
        };
        check(rc, WHAT)?;
    }
    Ok(())
}

fn remove(view: View, parent: &str) -> Result<bool> {
    if open(&format!("{parent}\\{CLSID_TEXT}"), KEY_READ | view.flag()).is_none() {
        return Ok(false);
    }
    let Some(key) = open(parent, KEY_ALL_ACCESS | view.flag()) else {
        return Err(needs_admin_error("disconnecting the script scanner"));
    };
    match unsafe { RegDeleteTreeW(key.0, wide(CLSID_TEXT).as_ptr()) } {
        ERROR_FILE_NOT_FOUND => Ok(false),
        rc => check(rc, "disconnecting the script scanner").map(|()| true),
    }
}

fn server_path(view: View) -> Option<PathBuf> {
    let key = open(&format!("{CLASSES}\\{CLSID_TEXT}\\InprocServer32"), KEY_READ | view.flag())?;
    let mut buf = vec![0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            key.0,
            ptr::null(),
            ptr::null(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buf.as_mut_ptr() as *mut _,
            &mut size,
        )
    };
    let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    (rc == ERROR_SUCCESS && len > 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

pub fn registered(view: View) -> bool {
    open(&format!("{PROVIDERS}\\{CLSID_TEXT}"), KEY_READ | view.flag()).is_some()
        && server_path(view).is_some_and(|p| p.is_file())
}

fn protected(dir: &Path) -> bool {
    let Some(windows) = std::env::var_os("SystemRoot").map(PathBuf::from) else { return false };
    let dir = crate::platform::safepath::absolute(dir);
    crate::platform::safepath::is_system_location(&dir) && !crate::platform::safepath::under(&dir, &windows)
}

pub fn register(dir: &Path) -> Result<Vec<&'static str>> {
    if !protected(dir) {
        bail!("the script scanner can only be connected from Program Files, where other programs can't replace it");
    }
    if !dir.join(DLL).is_file() {
        bail!("{} is missing", dir.join(DLL).display());
    }
    let mut done = Vec::new();
    for (view, label) in [(View::Native, "64-bit"), (View::X86, "32-bit")] {
        let dll = dir.join(view.dll());
        if !dll.is_file() {
            let _ = remove(view, PROVIDERS);
            continue;
        }
        let class = format!("{CLASSES}\\{CLSID_TEXT}");
        let path = dll.display().to_string();
        set(view, &class, &[("", "Dwarpal script scanner")])?;
        set(view, &format!("{class}\\InprocServer32"), &[("", path.as_str()), ("ThreadingModel", "Both")])?;
        set(view, &format!("{PROVIDERS}\\{CLSID_TEXT}"), &[("", "Dwarpal")])?;
        done.push(label);
    }
    Ok(done)
}

pub fn unregister() -> Result<bool> {
    let mut any = false;
    for parent in [PROVIDERS, CLASSES] {
        for view in [View::Native, View::X86] {
            any |= remove(view, parent)?;
        }
    }
    Ok(any)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_program_files_is_accepted() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join(DLL), b"x").unwrap();
        assert!(register(t.path()).unwrap_err().to_string().contains("Program Files"));
        assert!(protected(Path::new(r"C:\Program Files\Dwarpal")));
        assert!(!protected(Path::new(r"C:\Program Files\..\Users\Public")));
        assert!(!protected(Path::new(r"C:\Windows\Temp")));
        assert!(!protected(Path::new(r"C:\Users\Public")));
    }
}
