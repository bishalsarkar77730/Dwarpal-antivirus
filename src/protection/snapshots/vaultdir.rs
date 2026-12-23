use crate::config::{Config, Home};
use crate::detection::location::{self, DriveKind};
use crate::platform::safepath::{self, Area};
use crate::platform::secure;
use crate::protection::vault::Manifest;
use crate::util::{read_json, sha256_bytes};
use anyhow::{bail, Context, Result};
use log::{info, warn};
use serde::Serialize;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const MARKER: &str = ".dwarpal-vault";
pub const VAULT_ENTRIES: &[&str] = &["objects", "manifest.json", MARKER, "self", "self.json"];
pub const NEEDED_BYTES: u64 = 512 * 1024 * 1024;
const OWNED_PARENT_ENTRIES: &[&str] = &["vault", "db", ".dwarpal-db", MARKER];

pub fn default_root(home: &Home) -> PathBuf {
    home.vault_dir()
}

pub fn root(home: &Home, cfg: &Config) -> PathBuf {
    cfg.snapshots.vault_dir.clone().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| default_root(home))
}

pub fn objects_of(root: &Path) -> PathBuf {
    root.join("objects")
}

pub fn manifest_of(root: &Path) -> PathBuf {
    root.join("manifest.json")
}

pub fn is_vault_entry(name: &str) -> bool {
    let known = |n: &str| VAULT_ENTRIES.iter().any(|a| a.eq_ignore_ascii_case(n));
    if known(name) || name.eq_ignore_ascii_case("manifest.json.tmp") {
        return true;
    }
    name.strip_prefix('.').and_then(|n| n.strip_suffix(".dwarpal-tmp")).is_some_and(known)
}

pub fn moved_flag(home: &Home) -> PathBuf {
    home.secure_path("vault.moved")
}

pub fn moved_stamp(home: &Home) -> Option<SystemTime> {
    fs::metadata(moved_flag(home)).and_then(|m| m.modified()).ok()
}

fn signal_engine(home: &Home, dir: &Path) {
    if let Err(e) = crate::util::write_atomic(&moved_flag(home), dir.display().to_string().as_bytes()) {
        warn!("could not tell the engine the vault moved to {}: {e:#}", dir.display());
    }
}

pub fn manifest_path(home: &Home) -> PathBuf {
    let cfg = home.load_config().unwrap_or_default();
    manifest_of(&root(home, &cfg))
}

fn same(a: &Path, b: &Path) -> bool {
    safepath::key(&safepath::absolute(a)) == safepath::key(&safepath::absolute(b))
}

fn is_object_name(name: &str) -> bool {
    name.len() == 64 && name.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn load_manifest(root: &Path) -> Result<Manifest> {
    let path = manifest_of(root);
    if path.exists() {
        read_json(&path)
    } else {
        Ok(Manifest::default())
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DriveInfo {
    pub root: PathBuf,
    pub letter: char,
    pub kind: String,
    pub free: Option<u64>,
    pub total: Option<u64>,
    pub system: bool,
    pub vault: bool,
    pub suggested: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultInfo {
    pub dir: PathBuf,
    pub default_dir: PathBuf,
    pub custom: bool,
    pub exists: bool,
    pub files: usize,
    pub objects: usize,
    pub size: u64,
    pub free: Option<u64>,
    pub drive: Option<char>,
    pub protected_acl: bool,
    pub suggested: Option<PathBuf>,
    pub drives: Vec<DriveInfo>,
}

#[cfg(windows)]
fn space(root: &Path) -> (Option<u64>, Option<u64>) {
    use std::os::windows::ffi::OsStrExt;
    let w: Vec<u16> = root.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let (mut free, mut total) = (0u64, 0u64);
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            w.as_ptr(),
            &mut free,
            &mut total,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        (Some(free), Some(total))
    } else {
        (None, None)
    }
}

#[cfg(not(windows))]
fn space(_root: &Path) -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(windows)]
fn letters() -> Vec<char> {
    let mask = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
    (0..26u8).filter(|i| mask & (1 << i) != 0).map(|i| (b'A' + i) as char).collect()
}

#[cfg(not(windows))]
fn letters() -> Vec<char> {
    Vec::new()
}

pub fn suggested_for(letter: char) -> PathBuf {
    PathBuf::from(format!("{letter}:\\Dwarpal\\vault"))
}

pub fn drives(current: &Path) -> Vec<DriveInfo> {
    let system = super::sys::system_letter();
    let current = super::plan::drive_of(current);
    letters()
        .into_iter()
        .filter_map(|letter| {
            let root = super::sys::drive_root(letter);
            let kind = location::drive_kind(&root);
            if kind != DriveKind::Fixed {
                return None;
            }
            let (free, total) = space(&root);
            Some(DriveInfo {
                suggested: suggested_for(letter),
                root,
                letter,
                kind: kind.label().to_string(),
                free,
                total,
                system: letter == system,
                vault: current == Some(letter),
            })
        })
        .collect()
}

pub fn suggestion(drives: &[DriveInfo], needed: u64) -> Option<PathBuf> {
    drives
        .iter()
        .filter(|d| !d.system && d.free.is_some_and(|f| f >= needed.saturating_mul(2)))
        .max_by_key(|d| d.free.unwrap_or(0))
        .map(|d| d.suggested.clone())
}

fn count(root: &Path) -> (usize, u64) {
    let Ok(rd) = fs::read_dir(objects_of(root)) else { return (0, 0) };
    rd.flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .fold((0, 0), |(n, s), m| (n + 1, s + m.len()))
}

pub fn info(home: &Home, cfg: &Config) -> VaultInfo {
    let dir = root(home, cfg);
    let (objects, size) = count(&dir);
    let files = load_manifest(&dir).map(|m| m.files.len()).unwrap_or(0);
    let existing = dir.ancestors().find(|a| a.is_dir()).map(Path::to_path_buf).unwrap_or_else(|| dir.clone());
    let list = drives(&dir);
    VaultInfo {
        default_dir: default_root(home),
        custom: cfg.snapshots.vault_dir.as_ref().is_some_and(|d| !same(d, &default_root(home))),
        exists: dir.is_dir(),
        files,
        objects,
        size,
        free: location::free_bytes(&existing),
        drive: super::plan::drive_of(&dir),
        protected_acl: dir.is_dir() && secure::is_trusted(&dir),
        suggested: suggestion(&list, needed_for(size)),
        drives: list,
        dir,
    }
}

pub fn needed_for(current: u64) -> u64 {
    NEEDED_BYTES.max(current.saturating_mul(2))
}

fn inside_protected_folder(home: &Home, cfg: &Config, dir: &Path) -> Option<PathBuf> {
    let m = load_manifest(&root(home, cfg)).unwrap_or_default();
    m.roots.into_iter().find(|r| safepath::under(dir, r) || safepath::under(r, dir))
}

pub fn parent_problem(dir: &Path, hardened: bool) -> Option<String> {
    if !hardened {
        return None;
    }
    let parent = dir.parent()?;
    if location::is_drive_root(parent) {
        return None;
    }
    let named = parent.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("Dwarpal"));
    let grand_is_root = parent.parent().is_some_and(location::is_drive_root);
    if named && grand_is_root {
        return None;
    }
    Some(format!(
        "{} must sit directly on a drive or in a folder named Dwarpal at the top of a drive, such as {}, so other programs can't swap it",
        dir.display(),
        super::plan::drive_of(dir).map(suggested_for).unwrap_or_else(|| PathBuf::from(r"D:\Dwarpal\vault")).display()
    ))
}

pub fn check(home: &Home, cfg: &Config, dir: &Path) -> Result<location::LocationInfo> {
    if !dir.is_absolute() {
        bail!("{} is not a full path; pick a folder such as D:\\Dwarpal\\vault", dir.display());
    }
    let dir = safepath::absolute(dir);
    let current = root(home, cfg);
    if !same(&dir, &current) && (safepath::under(&dir, &current) || safepath::under(&current, &dir)) {
        bail!("{} overlaps the current vault folder {}", dir.display(), current.display());
    }
    if let Some(r) = inside_protected_folder(home, cfg, &dir) {
        bail!("{} overlaps the self-healing folder {}; pick a folder outside it", dir.display(), r.display());
    }
    if home.contains(&dir) && !same(&dir, &default_root(home)) {
        bail!("{} is inside Dwarpal's own data folder; pick another folder", dir.display());
    }
    if !same(&dir, &default_root(home)) {
        if let Some(p) = parent_problem(&dir, home.is_hardened()) {
            bail!("{p}");
        }
    }
    let (_, size) = count(&current);
    location::check_location_for(&dir, needed_for(size))
}

fn ensure_empty_or_ours(dir: &Path) -> Result<()> {
    let Ok(rd) = fs::read_dir(dir) else { return Ok(()) };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !VAULT_ENTRIES.iter().any(|a| a.eq_ignore_ascii_case(&name)) && !name.starts_with('.') {
            bail!("{} already holds other files; pick an empty folder", dir.display());
        }
    }
    if dir.join("manifest.json").exists() && !dir.join(MARKER).exists() {
        bail!("{} already holds a vault Dwarpal did not make; pick an empty folder", dir.display());
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MoveReport {
    pub from: PathBuf,
    pub to: PathBuf,
    pub objects: usize,
    pub bytes: u64,
    pub dropped: Vec<PathBuf>,
    pub protected_acl: bool,
    pub old_removed: bool,
}

#[derive(Debug, Default)]
struct Created {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

impl Created {
    fn undo(&self) {
        for f in self.files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        for d in self.dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
}

fn copy_object(src_root: &Path, dst_root: &Path, sha: &str, created: &mut Created) -> Result<Option<u64>> {
    let src = objects_of(src_root).join(sha);
    let data = match safepath::read_no_follow(&src) {
        Ok(d) if sha256_bytes(&d) == sha => d,
        _ => return Ok(None),
    };
    let dst = objects_of(dst_root).join(sha);
    if !dst.exists() {
        created.files.push(dst.clone());
    }
    safepath::write_atomic(&dst, &data, Area::UserData).with_context(|| format!("copying {}", src.display()))?;
    verify_object(dst_root, sha)?;
    Ok(Some(data.len() as u64))
}

fn verify_object(root: &Path, sha: &str) -> Result<()> {
    let path = objects_of(root).join(sha);
    let back = safepath::read_no_follow(&path).with_context(|| format!("reading back {}", path.display()))?;
    if sha256_bytes(&back) != sha {
        bail!("the copy {} does not match; nothing was moved", path.display());
    }
    Ok(())
}

fn live(m: &Manifest) -> BTreeSet<String> {
    m.files.values().map(|r| r.sha256.to_ascii_lowercase()).collect()
}

type Stamp = Option<(SystemTime, u64)>;

struct Copied {
    objects: HashSet<String>,
    stamp: Stamp,
}

fn stamp(root: &Path) -> Stamp {
    let md = fs::metadata(manifest_of(root)).ok()?;
    Some((md.modified().ok()?, md.len()))
}

pub trait Switch {
    fn protect(&self, dir: &Path) -> Result<bool>;
    fn commit(&self, dir: &Path) -> Result<()>;
}

struct HomeSwitch<'a> {
    home: &'a Home,
}

impl Switch for HomeSwitch<'_> {
    fn protect(&self, dir: &Path) -> Result<bool> {
        if !self.home.is_hardened() {
            return Ok(false);
        }
        protect_dir(dir, &self.home.secure_root())?;
        Ok(true)
    }

    fn commit(&self, dir: &Path) -> Result<()> {
        let mut cfg = self.home.load_config()?;
        cfg.snapshots.vault_dir = if same(dir, &default_root(self.home)) { None } else { Some(dir.to_path_buf()) };
        self.home.save_config(&cfg)?;
        signal_engine(self.home, dir);
        Ok(())
    }
}

pub fn apply_acl(dir: &Path, sddl: &str) -> Result<usize> {
    let n = secure::protect_tree(dir, sddl).context("locking the vault folder")?;
    if let Some(parent) = owned_parent(dir) {
        secure::apply(&parent, sddl).context("locking the folder that holds the vault")?;
    }
    Ok(n)
}

pub fn protect_dir(dir: &Path, secure_root: &Path) -> Result<()> {
    let parent_safe = dir.parent().is_some_and(location::is_drive_root)
        || safepath::under(dir, secure_root)
        || owned_parent(dir).is_some();
    if !parent_safe {
        bail!(
            "{} sits in a folder that also holds other files, so other programs could swap it; pick an empty folder such as {}",
            dir.display(),
            super::plan::drive_of(dir).map(suggested_for).unwrap_or_else(|| PathBuf::from(r"D:\Dwarpal\vault")).display()
        );
    }
    apply_acl(dir, secure::PROTECTED_SDDL)?;
    if !secure::is_trusted(dir) {
        bail!("{} is not protected after setting its permissions", dir.display());
    }
    Ok(())
}

pub fn owned_parent(dir: &Path) -> Option<PathBuf> {
    let parent = dir.parent()?;
    let named = parent.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("Dwarpal"));
    let top = parent.parent().is_some_and(location::is_drive_root);
    let only_ours = fs::read_dir(parent).is_ok_and(|entries| {
        entries.flatten().all(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            same(&e.path(), dir) || OWNED_PARENT_ENTRIES.iter().any(|o| o.eq_ignore_ascii_case(&name))
        })
    });
    let system = location::inside_protected(parent, &location::protected_roots());
    (named && top && only_ours && !system).then(|| parent.to_path_buf())
}

pub fn relocate(home: &Home, new_dir: &Path) -> Result<MoveReport> {
    home.require_secure_write("Moving the vault")?;
    let cfg = home.load_config()?;
    let from = root(home, &cfg);
    if !new_dir.is_absolute() {
        bail!("{} is not a full path; pick a folder such as D:\\Dwarpal\\vault", new_dir.display());
    }
    let to = safepath::absolute(new_dir);
    if same(&from, &to) {
        HomeSwitch { home }.commit(&to)?;
        return Ok(MoveReport { from: from.clone(), to, ..MoveReport::default() });
    }
    let info = check(home, &cfg, &to)?;
    move_vault(&from, &to, info.created, &HomeSwitch { home })
}

pub fn move_vault(from: &Path, to: &Path, created_dir: bool, switch: &dyn Switch) -> Result<MoveReport> {
    if safepath::under(to, from) || safepath::under(from, to) {
        bail!("{} and {} overlap", from.display(), to.display());
    }
    ensure_empty_or_ours(to)?;
    let mut created = Created::default();
    if created_dir {
        created.dirs.push(to.to_path_buf());
    }
    match copy_all(from, to, &mut created, switch) {
        Ok((mut report, copied)) => {
            report.old_removed = remove_old(from, to, copied);
            Ok(report)
        }
        Err(e) => {
            created.undo();
            Err(e)
        }
    }
}

fn copy_all(from: &Path, to: &Path, created: &mut Created, switch: &dyn Switch) -> Result<(MoveReport, Copied)> {
    safepath::check_chain(to)?;
    let objects = objects_of(to);
    if !objects.exists() {
        fs::create_dir_all(&objects).with_context(|| format!("creating {}", objects.display()))?;
        created.dirs.push(objects.clone());
    }
    let marker = to.join(MARKER);
    if !marker.exists() {
        created.files.push(marker.clone());
    }
    safepath::write_atomic(&marker, b"Dwarpal vault folder\r\n", Area::UserData)?;
    let protected_acl = switch.protect(to)?;
    let mut copied: HashSet<String> = HashSet::new();
    let mut damaged: HashSet<String> = HashSet::new();
    let mut bytes = 0u64;
    let mut final_manifest = Manifest::default();
    let mut seen: Stamp = None;
    for _ in 0..4 {
        let before = stamp(from);
        let m = load_manifest(from).context("reading the current vault")?;
        for sha in live(&m) {
            if copied.contains(&sha) || damaged.contains(&sha) {
                continue;
            }
            match copy_object(from, to, &sha, created)? {
                Some(n) => {
                    bytes += n;
                    copied.insert(sha);
                }
                None => {
                    damaged.insert(sha);
                }
            }
        }
        final_manifest = m;
        seen = before;
        if stamp(from) == before {
            break;
        }
    }
    let dropped: Vec<PathBuf> = final_manifest
        .files
        .iter()
        .filter(|(_, r)| damaged.contains(&r.sha256.to_ascii_lowercase()))
        .map(|(p, _)| p.clone())
        .collect();
    final_manifest.files.retain(|_, r| !damaged.contains(&r.sha256.to_ascii_lowercase()));
    let manifest = manifest_of(to);
    if !manifest.exists() {
        created.files.push(manifest.clone());
    }
    let text = serde_json::to_vec_pretty(&final_manifest)?;
    safepath::write_atomic(&manifest, &text, Area::UserData)?;
    for sha in live(&final_manifest) {
        verify_object(to, &sha)?;
    }
    let reread: Manifest = read_json(&manifest)?;
    if reread.files.len() != final_manifest.files.len() {
        bail!("the new vault manifest could not be read back; nothing was moved");
    }
    switch.commit(to)?;
    let report = MoveReport {
        from: from.to_path_buf(),
        to: to.to_path_buf(),
        objects: copied.len(),
        bytes,
        dropped,
        protected_acl,
        old_removed: false,
    };
    Ok((report, Copied { objects: copied, stamp: seen }))
}

fn object_names(root: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(objects_of(root)) else { return Vec::new() };
    rd.flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.file_name().to_string_lossy().to_ascii_lowercase())
        .filter(|n| is_object_name(n))
        .collect()
}

fn copy_late(from: &Path, to: &Path, safe: &mut HashSet<String>) -> usize {
    let mut late = 0;
    let mut tried: HashSet<String> = HashSet::new();
    for _ in 0..4 {
        let fresh: Vec<String> =
            object_names(from).into_iter().filter(|n| !safe.contains(n) && !tried.contains(n)).collect();
        if fresh.is_empty() {
            break;
        }
        for sha in fresh {
            let mut created = Created::default();
            match copy_object(from, to, &sha, &mut created) {
                Ok(Some(_)) => {
                    safe.insert(sha);
                    late += 1;
                }
                Ok(None) => {
                    tried.insert(sha);
                }
                Err(e) => {
                    warn!("could not carry a late backup copy {sha} over to {}: {e:#}", to.display());
                    created.undo();
                    tried.insert(sha);
                }
            }
        }
    }
    late
}

fn merge_late(from: &Path, to: &Path, safe: &HashSet<String>, seen: Stamp) -> bool {
    if stamp(from) == seen {
        return true;
    }
    let (old, mut new) = match (load_manifest(from), load_manifest(to)) {
        (Ok(o), Ok(n)) => (o, n),
        (Err(e), _) | (_, Err(e)) => {
            warn!("could not merge vault changes made during the move: {e:#}");
            return false;
        }
    };
    let mut added = 0;
    for (path, rec) in old.files {
        if new.files.contains_key(&path) || !safe.contains(&rec.sha256.to_ascii_lowercase()) {
            continue;
        }
        if let Some(r) = old.roots.iter().find(|r| path.starts_with(r)) {
            if !new.roots.contains(r) {
                new.roots.push(r.clone());
            }
        }
        new.files.insert(path, rec);
        added += 1;
    }
    if added == 0 {
        return true;
    }
    let written = serde_json::to_vec_pretty(&new)
        .map_err(anyhow::Error::from)
        .and_then(|t| safepath::write_atomic(&manifest_of(to), &t, Area::UserData));
    match written {
        Ok(()) => {
            info!("added {added} file(s) protected during the vault move to {}", to.display());
            true
        }
        Err(e) => {
            warn!("could not merge vault changes made during the move: {e:#}");
            false
        }
    }
}

fn leftovers(from: &Path) -> Vec<PathBuf> {
    let mut left = Vec::new();
    if let Ok(rd) = fs::read_dir(from) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !["objects", "self", "self.json"].iter().any(|k| k.eq_ignore_ascii_case(&name)) {
                left.push(e.path());
            }
        }
    }
    if let Ok(rd) = fs::read_dir(objects_of(from)) {
        left.extend(rd.flatten().map(|e| e.path()));
    }
    left
}

fn remove_old(from: &Path, to: &Path, copied: Copied) -> bool {
    let mut safe = copied.objects;
    let late = copy_late(from, to, &mut safe);
    if late > 0 {
        info!("carried {late} backup copies added during the move over to {}", to.display());
    }
    let merged = merge_late(from, to, &safe, copied.stamp);
    let objects = objects_of(from);
    for name in object_names(from) {
        if safe.contains(&name) {
            let _ = safepath::remove_file(&objects.join(&name), Area::Anywhere);
        }
    }
    if merged {
        for name in ["manifest.json", MARKER] {
            let p = from.join(name);
            if p.is_file() {
                let _ = safepath::remove_file(&p, Area::Anywhere);
            }
        }
    }
    let _ = fs::remove_dir(&objects);
    let gone = !objects.exists();
    let _ = fs::remove_dir(from);
    let left = leftovers(from);
    if !left.is_empty() {
        let names: Vec<String> = left.iter().map(|p| p.display().to_string()).collect();
        warn!("left {} item(s) in the old vault folder untouched: {}", left.len(), names.join(", "));
    }
    gone
}
