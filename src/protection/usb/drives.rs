use std::path::{Path, PathBuf};

pub const HIDDEN: u32 = 0x2;
pub const SYSTEM: u32 = 0x4;
pub const READONLY: u32 = 0x1;
const SETTABLE: u32 = 0x1 | 0x2 | 0x4 | 0x20 | 0x100 | 0x1000 | 0x2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    pub letter: char,
    pub root: PathBuf,
    pub external: bool,
}

impl Drive {
    pub fn name(&self) -> String {
        format!("{}:", self.letter)
    }
}

pub fn root_of(letter: char) -> PathBuf {
    PathBuf::from(format!("{}:\\", letter.to_ascii_uppercase()))
}

pub fn letters(mask: u32) -> Vec<char> {
    (0..26u8).filter(|i| mask & (1 << i) != 0).map(|i| (b'A' + i) as char).collect()
}

pub fn system_letter() -> char {
    std::env::var("SystemDrive").ok().and_then(|s| s.chars().next()).unwrap_or('C').to_ascii_uppercase()
}

#[cfg(windows)]
pub fn attributes(path: &Path) -> u32 {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(path).map(|m| m.file_attributes()).unwrap_or(0)
}

#[cfg(not(windows))]
pub fn attributes(_path: &Path) -> u32 {
    0
}

#[cfg(windows)]
pub fn set_attributes(path: &Path, attrs: u32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_ATTRIBUTE_NORMAL};
    let w = crate::protection::persistence::reg::wide(&path.to_string_lossy());
    let attrs = attrs & SETTABLE;
    let value = if attrs == 0 { FILE_ATTRIBUTE_NORMAL } else { attrs };
    unsafe { SetFileAttributesW(w.as_ptr(), value) != 0 }
}

#[cfg(not(windows))]
pub fn set_attributes(_path: &Path, _attrs: u32) -> bool {
    false
}

pub fn clear_hidden(path: &Path) -> bool {
    use crate::platform::safepath::{self, Area};
    let a = attributes(path);
    let wanted = a & !(HIDDEN | SYSTEM | READONLY) & SETTABLE;
    if cfg!(not(windows)) {
        return set_attributes(path, wanted);
    }
    safepath::set_attributes(path, wanted, Area::UserData).is_ok()
}

#[cfg(windows)]
mod win {
    use super::{root_of, Drive};
    use crate::protection::persistence::reg::wide;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{SetThreadErrorMode, SEM_FAILCRITICALERRORS};
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const BUS_TYPE_USB: u32 = 7;
    const BUS_TYPE_SD: u32 = 0xC;
    const BUS_TYPE_MMC: u32 = 0xD;

    pub fn quiet_errors() {
        unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, ptr::null_mut()) };
    }

    pub fn logical_mask() -> u32 {
        unsafe { GetLogicalDrives() }
    }

    fn bus_type(letter: char) -> Option<u32> {
        let dev = wide(&format!(r"\\.\{}:", letter));
        let h = unsafe {
            CreateFileW(
                dev.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return None;
        }
        let query = [0u32; 3];
        let mut out = [0u8; 1024];
        let mut got = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                query.as_ptr() as *const core::ffi::c_void,
                std::mem::size_of_val(&query) as u32,
                out.as_mut_ptr() as *mut core::ffi::c_void,
                out.len() as u32,
                &mut got,
                ptr::null_mut(),
            )
        };
        unsafe { CloseHandle(h) };
        (ok != 0 && got >= 32).then(|| u32::from_le_bytes([out[28], out[29], out[30], out[31]]))
    }

    pub fn classify(letter: char, include_external: bool) -> Option<Drive> {
        if letter.to_ascii_uppercase() == super::system_letter() {
            return None;
        }
        let root = root_of(letter);
        let w = wide(&root.to_string_lossy());
        let kind = unsafe { GetDriveTypeW(w.as_ptr()) };
        let external = match kind {
            DRIVE_REMOVABLE => false,
            DRIVE_FIXED if include_external => {
                matches!(bus_type(letter), Some(BUS_TYPE_USB) | Some(BUS_TYPE_SD) | Some(BUS_TYPE_MMC))
                    .then_some(true)?
            }
            _ => return None,
        };
        if !external && matches!(letter, 'A' | 'B') {
            return None;
        }
        Some(Drive { letter: letter.to_ascii_uppercase(), root, external })
    }

    pub fn volume(letter: char) -> Option<(u32, String)> {
        let root = wide(&root_of(letter).to_string_lossy());
        let mut label = vec![0u16; 261];
        let mut serial = 0u32;
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                &mut serial,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
            )
        };
        if ok == 0 {
            return None;
        }
        let n = label.iter().position(|&u| u == 0).unwrap_or(label.len());
        Some((serial, String::from_utf16_lossy(&label[..n])))
    }

    pub fn background(on: bool) {
        let mode = if on { THREAD_MODE_BACKGROUND_BEGIN } else { THREAD_MODE_BACKGROUND_END };
        unsafe { SetThreadPriority(GetCurrentThread(), mode) };
    }
}

#[cfg(windows)]
pub use win::{background, classify, logical_mask, quiet_errors, volume};

#[cfg(not(windows))]
pub fn quiet_errors() {}
#[cfg(not(windows))]
pub fn logical_mask() -> u32 {
    0
}
#[cfg(not(windows))]
pub fn classify(_letter: char, _include_external: bool) -> Option<Drive> {
    None
}
#[cfg(not(windows))]
pub fn volume(_letter: char) -> Option<(u32, String)> {
    None
}
#[cfg(not(windows))]
pub fn background(_on: bool) {}

pub fn connected(include_external: bool) -> Vec<Drive> {
    letters(logical_mask()).into_iter().filter_map(|l| classify(l, include_external)).collect()
}

pub fn parse_drive(arg: &str) -> Option<char> {
    let t = arg.trim().trim_end_matches(['\\', '/']);
    let mut chars = t.chars();
    let c = chars.next()?.to_ascii_uppercase();
    let rest: String = chars.collect();
    (c.is_ascii_alphabetic() && (rest.is_empty() || rest == ":")).then_some(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_and_drive_arguments() {
        assert_eq!(letters(0b10101), vec!['A', 'C', 'E']);
        assert_eq!(parse_drive("e"), Some('E'));
        assert_eq!(parse_drive("E:"), Some('E'));
        assert_eq!(parse_drive(r"e:\"), Some('E'));
        assert_eq!(parse_drive(r"E:\folder"), None);
        assert_eq!(parse_drive("folder"), None);
        assert_eq!(root_of('f'), PathBuf::from(r"F:\"));
    }

    #[cfg(windows)]
    #[test]
    fn never_treats_the_system_drive_as_usb() {
        assert!(classify(system_letter(), true).is_none());
        let mask = logical_mask();
        assert!(letters(mask).contains(&system_letter()));
    }

    #[cfg(windows)]
    #[test]
    fn hides_and_unhides_folders() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("Photos");
        std::fs::create_dir(&f).unwrap();
        assert!(set_attributes(&f, attributes(&f) | HIDDEN | SYSTEM));
        assert_ne!(attributes(&f) & HIDDEN, 0);
        assert!(clear_hidden(&f));
        assert_eq!(attributes(&f) & (HIDDEN | SYSTEM), 0);
        assert!(f.is_dir());
    }
}
