use crate::plan::{
    check_db_dir_within, configured_db_dir, default_db_dir, drive_letter, human_size, is_under, same_path, Drive,
    DriveKind, FolderFacts, Layout, DB_MARKER, DB_NEEDED, DB_SIZE,
};
use anyhow::{bail, Context, Result};
use dwarpal::platform::secure;
use dwarpal_ui::win::wide;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub fn list() -> Vec<Drive> {
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives};
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| {
            let letter = (b'A' + i) as char;
            let root = wide(&format!("{letter}:\\"));
            let kind = DriveKind::from_raw(unsafe { GetDriveTypeW(root.as_ptr()) });
            let mut free = 0u64;
            if kind == DriveKind::Fixed {
                unsafe {
                    GetDiskFreeSpaceExW(root.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut());
                }
            }
            Drive { letter, kind, free }
        })
        .collect()
}

pub fn system_letter() -> char {
    std::env::var_os("SystemDrive")
        .and_then(|d| drive_letter(Path::new(&d)))
        .or_else(|| std::env::var_os("SystemRoot").and_then(|d| drive_letter(Path::new(&d))))
        .unwrap_or('C')
}

pub fn protected_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = ["SystemRoot", "ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"]
        .iter()
        .filter_map(std::env::var_os)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .collect();
    out.push(PathBuf::from(format!("{}:\\Windows", system_letter())));
    out
}

pub fn folder_facts(dir: &Path, current: Option<&Path>) -> FolderFacts {
    let exists = dir.is_dir();
    let empty = !exists || fs::read_dir(dir).map(|mut e| e.next().is_none()).unwrap_or(false);
    let same = current.is_some_and(|c| same_path(c, dir));
    FolderFacts { exists, empty, ours: exists && (same || dir.join(DB_MARKER).is_file()) }
}

pub fn existing(layout: &Layout) -> Option<PathBuf> {
    let cfg = crate::install::read_config(layout);
    let confirmed = cfg["detection"]["location_confirmed"].as_bool().unwrap_or(false);
    configured_db_dir(&cfg).filter(|_| confirmed)
}

pub fn default_dir(layout: &Layout) -> PathBuf {
    existing(layout).unwrap_or_else(|| default_db_dir(&list(), system_letter(), &layout.db_fallback()))
}

pub fn describe(dir: &Path, layout: &Layout) -> Value {
    let drives = list();
    let drive = drive_letter(dir).and_then(|l| drives.iter().find(|d| d.letter == l).copied());
    let current = existing(layout);
    let facts = folder_facts(dir, current.as_deref());
    let result = check_db_dir_within(dir, drive.as_ref(), facts, &protected_dirs(), Some(&layout.secure));
    let mut v = json!({
        "type": "db",
        "dir": dir.display().to_string(),
        "drive": drive.map(|d| format!("{}:", d.letter)),
        "free": drive.map(|d| d.free),
        "freeText": drive.map(|d| human_size(d.free)),
        "needed": DB_NEEDED,
        "neededText": human_size(DB_SIZE),
        "ok": result.is_ok(),
    });
    if let Err(issue) = result {
        v["error"] = json!(issue.message);
        v["suggestion"] = json!(issue.suggestion.map(|p| p.display().to_string()));
    }
    v
}

pub fn pick_folder(owner: isize, start: Option<&Path>) -> Option<PathBuf> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName, FOS_FORCEFILESYSTEM,
        FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
    };
    unsafe {
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None::<&windows::core::IUnknown>, CLSCTX_INPROC_SERVER).ok()?;
        let options = dialog.GetOptions().ok()?;
        dialog.SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST).ok()?;
        let title = HSTRING::from("Choose where Dwarpal keeps its detection database");
        let _ = dialog.SetTitle(PCWSTR(title.as_ptr()));
        let label = HSTRING::from("Use this folder");
        let _ = dialog.SetOkButtonLabel(PCWSTR(label.as_ptr()));
        let begin = start.and_then(|p| p.ancestors().find(|a| a.is_dir()).map(Path::to_path_buf));
        if let Some(dir) = begin {
            let path = HSTRING::from(dir.as_os_str());
            if let Ok(item) = SHCreateItemFromParsingName::<_, _, IShellItem>(
                PCWSTR(path.as_ptr()),
                None::<&windows::Win32::System::Com::IBindCtx>,
            ) {
                let _ = dialog.SetFolder(&item);
            }
        }
        dialog.Show(Some(HWND(owner as *mut _))).ok()?;
        let item = dialog.GetResult().ok()?;
        let raw = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let text = raw.to_string().ok();
        CoTaskMemFree(Some(raw.0 as *const _));
        text.map(PathBuf::from)
    }
}

pub fn prepare(dir: &Path, layout: &Layout) -> Result<()> {
    if is_under(dir, &layout.secure) && !layout.secure.is_dir() {
        bail!("the protected Dwarpal folder {} is missing", layout.secure.display());
    }
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let marker = dir.join(DB_MARKER);
    if !marker.exists() {
        fs::write(&marker, b"Dwarpal detection database folder\r\n")
            .with_context(|| format!("writing {}", marker.display()))?;
    }
    secure::protect_tree(dir, secure::PROTECTED_SDDL).context("locking the database folder")?;
    if let Some(parent) = owned_parent(dir, layout) {
        secure::apply(&parent, secure::PROTECTED_SDDL).context("locking the database folder")?;
    }
    Ok(())
}

fn owned_parent(dir: &Path, layout: &Layout) -> Option<PathBuf> {
    let parent = dir.parent()?;
    let named = parent.file_name().is_some_and(|n| n.eq_ignore_ascii_case("Dwarpal"));
    let deep = parent.components().count() > 1 && parent.parent().is_some();
    let ours = !same_path(parent, &layout.secure) && !same_path(parent, &layout.home);
    let only_db = fs::read_dir(parent).is_ok_and(|entries| {
        entries.flatten().all(|e| same_path(&e.path(), dir) || e.file_name().eq_ignore_ascii_case(DB_MARKER))
    });
    (named && deep && ours && only_db && !protected_dirs().iter().any(|p| is_under(parent, p))).then(|| parent.into())
}

pub fn remove(dir: &Path) -> Result<String> {
    if !dir.exists() {
        return Ok("The detection database was already gone".into());
    }
    if !crate::plan::db_removable(dir, dir.join(DB_MARKER).is_file()) {
        bail!("{} was left in place because it doesn't look like a Dwarpal folder", dir.display());
    }
    fs::remove_dir_all(dir).with_context(|| format!("deleting {}", dir.display()))?;
    if let Some(parent) = dir.parent().filter(|p| {
        p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("Dwarpal"))
            && fs::read_dir(p).is_ok_and(|mut e| e.next().is_none())
    }) {
        let _ = fs::remove_dir(parent);
    }
    Ok(format!("Deleted {}", dir.display()))
}
