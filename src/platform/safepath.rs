use anyhow::{Context, Result};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    UserData,
    Anywhere,
}

#[derive(Debug)]
pub struct Refused {
    pub path: PathBuf,
    pub reason: String,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused to change {}: {}", self.path.display(), self.reason)
    }
}

impl std::error::Error for Refused {}

fn refuse(path: &Path, reason: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Refused { path: path.to_path_buf(), reason: reason.into() })
}

pub fn is_refused(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<Refused>())
}

pub fn key(path: &Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let text = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        text.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(text)
    };
    text.trim_end_matches('\\').to_lowercase()
}

pub fn under(path: &Path, dir: &Path) -> bool {
    let (p, d) = (key(path), key(dir));
    !d.is_empty() && (p == d || p.starts_with(&format!("{d}\\")))
}

pub fn system_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .iter()
        .filter_map(std::env::var_os)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn is_system_location(path: &Path) -> bool {
    let long = long_path(&absolute(path));
    system_dirs().iter().any(|d| under(&long, d) || under(path, d))
}

pub fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn ancestors_of(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut current = PathBuf::new();
    for c in dir.components() {
        current.push(c.as_os_str());
        if matches!(c, Component::Normal(_)) {
            out.push(current.clone());
        }
    }
    out
}

pub fn check_chain(dir: &Path) -> Result<()> {
    for a in ancestors_of(&absolute(dir)) {
        match sys::link_kind(&a) {
            Link::Missing => break,
            Link::Plain => {}
            Link::Surrogate => return Err(refuse(&a, "it is a junction, symbolic link or mount point")),
        }
    }
    Ok(())
}

fn check_area(path: &Path, area: Area) -> Result<()> {
    if area == Area::UserData && is_system_location(path) {
        return Err(refuse(path, "it is inside the Windows or Program Files folder"));
    }
    Ok(())
}

#[derive(Debug)]
pub struct Pinned {
    _handle: File,
    pub dir: PathBuf,
}

pub fn pin(dir: &Path, area: Area) -> Result<Pinned> {
    let dir = absolute(dir);
    check_area(&dir, area)?;
    check_chain(&dir)?;
    let handle = sys::open_dir_pinned(&dir).with_context(|| format!("opening {}", dir.display()))?;
    if sys::handle_is_surrogate(&handle) {
        return Err(refuse(&dir, "it became a junction or link"));
    }
    let final_path = sys::final_path(&handle).with_context(|| format!("resolving {}", dir.display()))?;
    let expected = long_path(&dir);
    if key(&final_path) != key(&expected) {
        return Err(refuse(&dir, format!("it resolves to {}", final_path.display())));
    }
    Ok(Pinned { _handle: handle, dir })
}

fn split(path: &Path) -> Result<(PathBuf, std::ffi::OsString)> {
    let path = absolute(path);
    let parent = path.parent().map(Path::to_path_buf).filter(|p| !p.as_os_str().is_empty());
    let name = path.file_name().map(|n| n.to_os_string());
    match (parent, name) {
        (Some(p), Some(n)) => Ok((p, n)),
        _ => Err(refuse(&path, "it has no parent folder")),
    }
}

fn prepare_parent(path: &Path, area: Area) -> Result<(Pinned, PathBuf)> {
    let (parent, name) = split(path)?;
    check_area(&parent.join(&name), area)?;
    check_chain(&parent)?;
    fs::create_dir_all(&parent).with_context(|| format!("creating {}", parent.display()))?;
    let pinned = pin(&parent, area)?;
    Ok((pinned, parent.join(name)))
}

fn clear_readonly_no_follow(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_symlink() && sys::link_kind(path) != Link::Surrogate {
            crate::util::clear_readonly(path);
        }
    }
}

pub fn write_atomic(dest: &Path, data: &[u8], area: Area) -> Result<()> {
    let (_pin, dest) = prepare_parent(dest, area)?;
    if sys::link_kind(&dest) == Link::Surrogate && fs::symlink_metadata(&dest).is_ok_and(|m| m.is_dir()) {
        return Err(refuse(&dest, "a junction or link is in its place"));
    }
    let name = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = dest.with_file_name(format!(".{name}.dwarpal-tmp"));
    let _ = fs::remove_file(&tmp);
    {
        let mut f = sys::create_new_no_follow(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(data).with_context(|| format!("writing {}", tmp.display()))?;
        f.sync_all()?;
    }
    clear_readonly_no_follow(&dest);
    if let Err(e) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("replacing {}", dest.display()));
    }
    Ok(())
}

pub fn remove_file(path: &Path, area: Area) -> Result<()> {
    let (_pin, path) = prepare_existing(path, area)?;
    clear_readonly_no_follow(&path);
    fs::remove_file(&path).with_context(|| format!("deleting {}", path.display()))
}

fn prepare_existing(path: &Path, area: Area) -> Result<(Pinned, PathBuf)> {
    let (parent, name) = split(path)?;
    check_area(&parent.join(&name), area)?;
    let pinned = pin(&parent, area)?;
    Ok((pinned, parent.join(name)))
}

pub fn remove_dir_all(path: &Path, area: Area) -> Result<()> {
    let (_pin, path) = prepare_existing(path, area)?;
    let meta = fs::symlink_metadata(&path).with_context(|| format!("reading {}", path.display()))?;
    if sys::link_kind(&path) == Link::Surrogate || meta.file_type().is_symlink() {
        let removed = if is_dir_entry(&meta) { fs::remove_dir(&path) } else { fs::remove_file(&path) };
        return removed.with_context(|| format!("deleting the link {}", path.display()));
    }
    if !meta.is_dir() {
        clear_readonly_no_follow(&path);
        return fs::remove_file(&path).with_context(|| format!("deleting {}", path.display()));
    }
    fs::remove_dir_all(&path).with_context(|| format!("deleting {}", path.display()))
}

#[cfg(windows)]
fn is_dir_entry(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x10 != 0
}

#[cfg(not(windows))]
fn is_dir_entry(meta: &fs::Metadata) -> bool {
    meta.is_dir()
}

pub fn rename(from: &Path, to: &Path, area: Area) -> Result<()> {
    let (_from_pin, from) = prepare_existing(from, area)?;
    let (_to_pin, to) = prepare_parent(to, area)?;
    fs::rename(&from, &to).with_context(|| format!("moving {} to {}", from.display(), to.display()))
}

pub fn open_append(path: &Path, area: Area) -> Result<File> {
    let (_pin, path) = prepare_parent(path, area)?;
    let file = sys::open_append_no_follow(&path).with_context(|| format!("opening {}", path.display()))?;
    verify_plain_file(&file, &path)?;
    Ok(file)
}

fn verify_plain_file(file: &File, path: &Path) -> Result<()> {
    if sys::handle_is_surrogate(file) {
        return Err(refuse(path, "it is a link"));
    }
    if sys::link_count(file).unwrap_or(1) > 1 {
        return Err(refuse(path, "it is a hard link to another file"));
    }
    let final_path = sys::final_path(file).with_context(|| format!("resolving {}", path.display()))?;
    if key(&final_path) != key(&long_path(path)) {
        return Err(refuse(path, format!("it resolves to {}", final_path.display())));
    }
    Ok(())
}

pub fn open_read_no_follow(path: &Path) -> Result<File> {
    let file = sys::open_read_no_follow(path).with_context(|| format!("reading {}", path.display()))?;
    if sys::handle_is_surrogate(&file) {
        return Err(refuse(path, "it is a link to another file"));
    }
    Ok(file)
}

pub fn read_no_follow(path: &Path) -> Result<Vec<u8>> {
    let mut file = open_read_no_follow(path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data).with_context(|| format!("reading {}", path.display()))?;
    Ok(data)
}

pub fn set_attributes(path: &Path, attrs: u32, area: Area) -> Result<()> {
    let (_pin, path) = prepare_existing(path, area)?;
    if sys::link_kind(&path) == Link::Surrogate {
        return Err(refuse(&path, "it is a junction or link"));
    }
    if !sys::set_attributes(&path, attrs) {
        anyhow::bail!("could not change the attributes of {}", path.display());
    }
    Ok(())
}

pub fn long_path(path: &Path) -> PathBuf {
    sys::long_path(path).unwrap_or_else(|| path.to_path_buf())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Missing,
    Plain,
    Surrogate,
}

pub fn link_kind(path: &Path) -> Link {
    sys::link_kind(path)
}

#[cfg(windows)]
mod sys {
    use super::Link;
    use std::ffi::OsString;
    use std::fs::{File, OpenOptions};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, GetFileAttributesW, GetFileInformationByHandle, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, GetLongPathNameW, SetFileAttributesW, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES, SYNCHRONIZE, VOLUME_NAME_DOS,
    };

    const NAME_SURROGATE: u32 = 0x2000_0000;

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    fn tag_of(file: &File) -> Option<(u32, u32)> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO { FileAttributes: 0, ReparseTag: 0 };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle() as _,
                FileAttributeTagInfo,
                &mut info as *mut FILE_ATTRIBUTE_TAG_INFO as *mut std::ffi::c_void,
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        (ok != 0).then_some((info.FileAttributes, info.ReparseTag))
    }

    pub fn handle_is_surrogate(file: &File) -> bool {
        match tag_of(file) {
            Some((attrs, tag)) => attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && tag & NAME_SURROGATE != 0,
            None => true,
        }
    }

    pub fn link_kind(path: &Path) -> Link {
        let attrs = unsafe { GetFileAttributesW(wide(path).as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Link::Missing;
        }
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
            return Link::Plain;
        }
        let opened = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path);
        match opened {
            Ok(f) if !handle_is_surrogate(&f) => Link::Plain,
            _ => Link::Surrogate,
        }
    }

    pub fn open_dir_pinned(dir: &Path) -> std::io::Result<File> {
        let mut last = None;
        for _ in 0..5 {
            match OpenOptions::new()
                .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(dir)
            {
                Ok(f) => {
                    if !f.metadata().is_ok_and(|m| m.is_dir()) {
                        return Err(std::io::Error::other("not a folder"));
                    }
                    return Ok(f);
                }
                Err(e) if e.raw_os_error() == Some(32) => {
                    last = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::other("the folder is in use")))
    }

    pub fn create_new_no_follow(path: &Path) -> std::io::Result<File> {
        OpenOptions::new().write(true).create_new(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)
    }

    pub fn open_append_no_follow(path: &Path) -> std::io::Result<File> {
        OpenOptions::new().append(true).create(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)
    }

    pub fn open_read_no_follow(path: &Path) -> std::io::Result<File> {
        OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)
    }

    pub fn link_count(file: &File) -> Option<u32> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
        (ok != 0).then_some(info.nNumberOfLinks)
    }

    pub fn final_path(file: &File) -> std::io::Result<PathBuf> {
        let mut buf = vec![0u16; 1024];
        loop {
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    file.as_raw_handle() as _,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    VOLUME_NAME_DOS,
                )
            } as usize;
            if n == 0 {
                return Err(std::io::Error::last_os_error());
            }
            if n < buf.len() {
                return Ok(PathBuf::from(OsString::from_wide(&buf[..n])));
            }
            buf.resize(n + 1, 0);
        }
    }

    pub fn long_path(path: &Path) -> Option<PathBuf> {
        let w = wide(path);
        let mut buf = vec![0u16; 1024];
        loop {
            let n = unsafe { GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
            if n == 0 {
                return None;
            }
            if n < buf.len() {
                return Some(PathBuf::from(OsString::from_wide(&buf[..n])));
            }
            buf.resize(n + 1, 0);
        }
    }

    pub fn set_attributes(path: &Path, attrs: u32) -> bool {
        let value = if attrs == 0 { FILE_ATTRIBUTE_NORMAL } else { attrs };
        unsafe { SetFileAttributesW(wide(path).as_ptr(), value) != 0 }
    }
}

#[cfg(not(windows))]
mod sys {
    use super::Link;
    use std::fs::{File, OpenOptions};
    use std::path::{Path, PathBuf};

    pub fn handle_is_surrogate(_file: &File) -> bool {
        false
    }

    pub fn link_kind(path: &Path) -> Link {
        match std::fs::symlink_metadata(path) {
            Err(_) => Link::Missing,
            Ok(m) if m.file_type().is_symlink() => Link::Surrogate,
            Ok(_) => Link::Plain,
        }
    }

    pub fn open_dir_pinned(dir: &Path) -> std::io::Result<File> {
        File::open(dir)
    }

    pub fn create_new_no_follow(path: &Path) -> std::io::Result<File> {
        OpenOptions::new().write(true).create_new(true).open(path)
    }

    pub fn open_append_no_follow(path: &Path) -> std::io::Result<File> {
        if link_kind(path) == Link::Surrogate {
            return Err(std::io::Error::other("the file is a link"));
        }
        OpenOptions::new().append(true).create(true).open(path)
    }

    pub fn open_read_no_follow(path: &Path) -> std::io::Result<File> {
        if link_kind(path) == Link::Surrogate {
            return Err(std::io::Error::other("the file is a link"));
        }
        File::open(path)
    }

    pub fn link_count(_file: &File) -> Option<u32> {
        None
    }

    pub fn final_path(file: &File) -> std::io::Result<PathBuf> {
        let _ = file;
        Err(std::io::Error::other("unsupported"))
    }

    pub fn long_path(path: &Path) -> Option<PathBuf> {
        std::fs::canonicalize(path).ok()
    }

    pub fn set_attributes(_path: &Path, _attrs: u32) -> bool {
        true
    }
}

pub fn privileged() -> bool {
    use std::sync::OnceLock;
    static ELEVATED: OnceLock<bool> = OnceLock::new();
    crate::platform::service::in_service_mode() || *ELEVATED.get_or_init(crate::platform::is_elevated)
}

pub fn append_line(path: &Path, line: &str) -> Result<()> {
    let mut f = if privileged() {
        open_append(path, Area::Anywhere)?
    } else {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening {}", path.display()))?
    };
    writeln!(f, "{line}")?;
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::process::Command;

    fn junction(link: &Path, target: &Path) {
        let ok = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "mklink /J failed");
    }

    #[test]
    fn writes_and_removes_in_a_plain_folder() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a").join("b").join("x.txt");
        write_atomic(&f, b"one", Area::UserData).unwrap();
        write_atomic(&f, b"two", Area::UserData).unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two");
        let leftovers: Vec<_> = fs::read_dir(f.parent().unwrap()).unwrap().flatten().collect();
        assert_eq!(leftovers.len(), 1);
        remove_file(&f, Area::UserData).unwrap();
        assert!(!f.exists());
    }

    #[test]
    fn refuses_to_write_or_delete_through_a_junction() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("keep.txt"), b"precious").unwrap();
        let user = dir.path().join("user");
        fs::create_dir_all(&user).unwrap();
        junction(&user.join("docs"), &victim);
        let through = user.join("docs").join("keep.txt");
        let e = write_atomic(&through, b"evil", Area::UserData).unwrap_err();
        assert!(is_refused(&e), "{e:#}");
        let e = remove_file(&through, Area::UserData).unwrap_err();
        assert!(is_refused(&e), "{e:#}");
        let e = write_atomic(&user.join("docs").join("new").join("n.txt"), b"x", Area::Anywhere).unwrap_err();
        assert!(is_refused(&e), "{e:#}");
        assert!(!victim.join("new").exists());
        assert_eq!(fs::read(victim.join("keep.txt")).unwrap(), b"precious");
        assert!(open_append(&through, Area::Anywhere).is_err());
        remove_dir_all(&user.join("docs"), Area::UserData).unwrap();
        assert!(!user.join("docs").exists());
        assert_eq!(fs::read(victim.join("keep.txt")).unwrap(), b"precious");
    }

    #[test]
    fn refuses_user_data_writes_into_windows() {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap();
        let target = root.join("dwarpal-should-never-exist").join("x.txt");
        let e = write_atomic(&target, b"x", Area::UserData).unwrap_err();
        assert!(is_refused(&e));
        assert!(!target.parent().unwrap().exists());
        assert!(is_system_location(&root.join("System32").join("drivers")));
        assert!(!is_system_location(&std::env::temp_dir()));
    }

    #[test]
    fn a_pinned_folder_cannot_be_swapped() {
        let dir = tempfile::tempdir().unwrap();
        let outer = dir.path().join("outer");
        let inner = outer.join("inner");
        fs::create_dir_all(&inner).unwrap();
        let pinned = pin(&inner, Area::UserData).unwrap();
        assert!(fs::rename(&outer, dir.path().join("moved")).is_err());
        assert!(fs::rename(&inner, outer.join("moved")).is_err());
        drop(pinned);
        fs::rename(&outer, dir.path().join("moved")).unwrap();
    }

    #[test]
    fn append_refuses_hard_links_and_reading_refuses_junctions() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.log");
        fs::write(&real, b"x").unwrap();
        let link = dir.path().join("alerts.jsonl");
        fs::hard_link(&real, &link).unwrap();
        let e = open_append(&link, Area::Anywhere).unwrap_err();
        assert!(is_refused(&e), "{e:#}");
        let plain = dir.path().join("plain.log");
        append_line(&plain, "hello").unwrap();
        open_append(&plain, Area::Anywhere).unwrap();
        let target = dir.path().join("t");
        fs::create_dir_all(&target).unwrap();
        junction(&dir.path().join("j"), &target);
        assert!(read_no_follow(&dir.path().join("j")).is_err());
        assert_eq!(link_kind(&dir.path().join("j")), Link::Surrogate);
        assert_eq!(link_kind(&target), Link::Plain);
        assert_eq!(link_kind(&dir.path().join("none")), Link::Missing);
    }

    #[test]
    fn keys_ignore_case_prefix_and_separators() {
        assert_eq!(key(Path::new(r"\\?\C:\Users\A\")), r"c:\users\a");
        assert_eq!(key(Path::new("C:/Users/A")), r"c:\users\a");
        assert_eq!(key(Path::new(r"\\?\UNC\srv\share\x")), r"\\srv\share\x");
        assert!(under(Path::new(r"C:\Windows\System32"), Path::new(r"c:\windows")));
        assert!(!under(Path::new(r"C:\WindowsApps"), Path::new(r"c:\windows")));
    }
}
