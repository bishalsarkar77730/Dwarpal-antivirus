use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const STEADY_BYTES: u64 = 64 * 1024 * 1024;
pub const NEEDED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationInfo {
    pub path: PathBuf,
    pub free_bytes: u64,
    pub needed_bytes: u64,
    pub steady_bytes: u64,
    pub drive_type: String,
    pub created: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveKind {
    Fixed,
    Removable,
    Network,
    CdRom,
    RamDisk,
    Unknown,
}

impl DriveKind {
    pub fn label(self) -> &'static str {
        match self {
            DriveKind::Fixed => "fixed",
            DriveKind::Removable => "removable",
            DriveKind::Network => "network",
            DriveKind::CdRom => "cd-rom",
            DriveKind::RamDisk => "ram disk",
            DriveKind::Unknown => "unknown",
        }
    }

    fn from_code(code: u32) -> Self {
        match code {
            2 => DriveKind::Removable,
            3 => DriveKind::Fixed,
            4 => DriveKind::Network,
            5 => DriveKind::CdRom,
            6 => DriveKind::RamDisk,
            _ => DriveKind::Unknown,
        }
    }
}

fn root_of(path: &Path) -> Option<PathBuf> {
    let mut root = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Prefix(_) | Component::RootDir => root.push(c.as_os_str()),
            _ => break,
        }
    }
    if root.as_os_str().is_empty() {
        None
    } else {
        if !root.to_string_lossy().ends_with(['\\', '/']) {
            root.push(std::path::MAIN_SEPARATOR_STR);
        }
        Some(root)
    }
}

pub fn is_drive_root(path: &Path) -> bool {
    !path.components().any(|c| matches!(c, Component::Normal(_)))
}

pub fn is_network_path(path: &Path) -> bool {
    match path.components().next() {
        Some(Component::Prefix(p)) => {
            matches!(p.kind(), std::path::Prefix::UNC(..) | std::path::Prefix::VerbatimUNC(..))
        }
        _ => {
            let s = path.to_string_lossy();
            s.starts_with(r"\\") && !s.starts_with(r"\\?\") && !s.starts_with(r"\\.\")
        }
    }
}

fn lower(p: &Path) -> PathBuf {
    PathBuf::from(p.to_string_lossy().to_lowercase().replace('/', "\\"))
}

pub fn protected_roots() -> Vec<PathBuf> {
    ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .chain(
            cfg!(windows)
                .then(|| [r"C:\Windows", r"C:\Program Files", r"C:\Program Files (x86)"].map(PathBuf::from))
                .into_iter()
                .flatten(),
        )
        .collect()
}

pub fn inside_protected(path: &Path, roots: &[PathBuf]) -> bool {
    let p = lower(path);
    roots.iter().any(|r| p.starts_with(lower(r)))
}

pub fn suggestion(path: &Path) -> PathBuf {
    root_of(path).unwrap_or_default().join("Dwarpal")
}

#[cfg(windows)]
fn wide(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub fn drive_kind(path: &Path) -> DriveKind {
    if is_network_path(path) {
        return DriveKind::Network;
    }
    let Some(root) = root_of(path) else { return DriveKind::Unknown };
    let w = wide(&root);
    DriveKind::from_code(unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(w.as_ptr()) })
}

#[cfg(not(windows))]
pub fn drive_kind(path: &Path) -> DriveKind {
    let _ = DriveKind::from_code;
    if is_network_path(path) {
        DriveKind::Network
    } else {
        DriveKind::Fixed
    }
}

#[cfg(windows)]
pub fn free_bytes(path: &Path) -> Option<u64> {
    let w = wide(path);
    let mut free = 0u64;
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            w.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

#[cfg(not(windows))]
pub fn free_bytes(_path: &Path) -> Option<u64> {
    None
}

pub fn dir_size(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .map(|rd| rd.flatten().filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum())
        .unwrap_or(0)
}

pub fn check_location(path: &Path) -> Result<LocationInfo> {
    check_location_for(path, NEEDED_BYTES)
}

pub fn check_location_for(path: &Path, needed: u64) -> Result<LocationInfo> {
    if !path.is_absolute() {
        bail!("{} is not a full path; pick a folder such as D:\\Dwarpal", path.display());
    }
    if is_network_path(path) {
        bail!("{} is on a network share; pick a folder on a drive inside this PC", path.display());
    }
    if is_drive_root(path) {
        bail!(
            "{} is the top of a drive; use a dedicated folder such as {} instead",
            path.display(),
            suggestion(path).display()
        );
    }
    if inside_protected(path, &protected_roots()) {
        bail!("{} is inside a Windows system folder; pick a folder such as D:\\Dwarpal", path.display());
    }
    let kind = drive_kind(path);
    match kind {
        DriveKind::Fixed => {}
        DriveKind::Removable => {
            bail!("{} is on a removable or USB drive; pick a drive that is always connected", path.display())
        }
        DriveKind::Network => bail!("{} is on a network drive; pick a drive inside this PC", path.display()),
        DriveKind::CdRom => bail!("{} is on a CD or DVD drive", path.display()),
        DriveKind::RamDisk => bail!("{} is on a RAM disk, which is erased at every restart", path.display()),
        DriveKind::Unknown => bail!("{} is not on a drive Windows recognises", path.display()),
    }
    let created = !path.exists();
    fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    if !path.is_dir() {
        bail!("{} is not a folder", path.display());
    }
    let probe = path.join(".dwarpal-write-test");
    fs::write(&probe, b"ok").with_context(|| format!("{} is not writable", path.display()))?;
    let _ = fs::remove_file(&probe);
    let free = free_bytes(path);
    if let Some(f) = free {
        if f < needed.saturating_mul(2) {
            bail!(
                "{} has {} MB free; Dwarpal needs about {} MB there, so keep at least {} MB free",
                path.display(),
                f / (1024 * 1024),
                needed / (1024 * 1024),
                needed.saturating_mul(2) / (1024 * 1024)
            );
        }
    }
    Ok(LocationInfo {
        path: path.to_path_buf(),
        free_bytes: free.unwrap_or(0),
        needed_bytes: needed,
        steady_bytes: STEADY_BYTES,
        drive_type: kind.label().to_string(),
        created,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_roots_and_relative_paths() {
        assert!(check_location(Path::new("relative\\db")).is_err());
        if cfg!(windows) {
            let err = check_location(Path::new(r"D:\")).unwrap_err().to_string();
            assert!(err.contains(r"D:\Dwarpal"), "{err}");
            assert!(is_drive_root(Path::new(r"C:\")));
            assert!(!is_drive_root(Path::new(r"C:\Dwarpal")));
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_network_and_system_folders() {
        assert!(is_network_path(Path::new(r"\\server\share\db")));
        assert!(!is_network_path(Path::new(r"D:\Dwarpal")));
        let roots = vec![PathBuf::from(r"C:\Windows"), PathBuf::from(r"C:\Program Files")];
        assert!(inside_protected(Path::new(r"c:\windows\system32\db"), &roots));
        assert!(inside_protected(Path::new(r"C:\Program Files\Dwarpal\db"), &roots));
        assert!(!inside_protected(Path::new(r"C:\Program Files Data\db"), &roots));
        assert!(!inside_protected(Path::new(r"D:\Dwarpal"), &roots));
    }

    #[test]
    fn accepts_a_temp_folder() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("Dwarpal");
        let info = check_location_for(&target, 1024).unwrap();
        assert!(info.created);
        assert!(target.is_dir());
        assert_eq!(info.drive_type, "fixed");
        assert!(!target.join(".dwarpal-write-test").exists());
    }
}
