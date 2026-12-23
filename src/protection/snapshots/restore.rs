use crate::platform::safepath::{self, Area, Link};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const IN_MEMORY: u64 = 64 * 1024 * 1024;
pub const MAX_FILES: usize = 200_000;

#[derive(Debug, Clone, Default, Serialize)]
pub struct CopyReport {
    pub files: usize,
    pub bytes: u64,
    pub unchanged: usize,
    pub skipped: Vec<(PathBuf, String)>,
}

fn same_content(src: &Path, dest: &Path, len: u64) -> bool {
    let Ok(md) = fs::symlink_metadata(dest) else { return false };
    if !md.is_file() || md.len() != len {
        return false;
    }
    match (crate::util::sha256_file(src), crate::util::sha256_file(dest)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

pub fn copy_file(src: &Path, dest: &Path) -> Result<u64> {
    let md = fs::metadata(src).with_context(|| format!("reading {}", src.display()))?;
    if !md.is_file() {
        bail!("{} is not a file", src.display());
    }
    if fs::symlink_metadata(dest).is_ok_and(|m| m.is_dir()) {
        bail!("{} is a folder now", dest.display());
    }
    if md.len() <= IN_MEMORY {
        let data = fs::read(src).with_context(|| format!("reading {}", src.display()))?;
        safepath::write_atomic(dest, &data, Area::UserData)?;
        return Ok(data.len() as u64);
    }
    let parent = dest.parent().filter(|p| !p.as_os_str().is_empty()).context("the destination has no folder")?;
    safepath::check_chain(parent)?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let _pin = safepath::pin(parent, Area::UserData)?;
    if safepath::link_kind(dest) == Link::Surrogate {
        bail!("{} is a link; it was left alone", dest.display());
    }
    let name = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = parent.join(format!(".{name}.dwarpal-restore"));
    let _ = fs::remove_file(&tmp);
    let copied = (|| -> Result<u64> {
        let mut input = fs::File::open(src).with_context(|| format!("reading {}", src.display()))?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        let n = std::io::copy(&mut input, &mut out).with_context(|| format!("copying {}", src.display()))?;
        out.flush()?;
        out.sync_all()?;
        Ok(n)
    })();
    let n = match copied {
        Ok(n) => n,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    if fs::symlink_metadata(dest).is_ok_and(|m| m.is_file()) {
        crate::util::clear_readonly(dest);
    }
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("replacing {}", dest.display()));
    }
    Ok(n)
}

pub fn copy_tree(src: &Path, dest: &Path) -> Result<CopyReport> {
    let mut rep = CopyReport::default();
    let md = fs::symlink_metadata(src).with_context(|| format!("{} is not in the restore point", src.display()))?;
    if md.file_type().is_symlink() {
        bail!("{} is a link in the restore point; it was not restored", src.display());
    }
    if md.is_file() {
        if same_content(src, dest, md.len()) {
            rep.unchanged = 1;
            return Ok(rep);
        }
        rep.bytes = copy_file(src, dest)?;
        rep.files = 1;
        return Ok(rep);
    }
    safepath::check_chain(dest)?;
    for entry in WalkDir::new(src).min_depth(1).follow_links(false) {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                rep.skipped.push((e.path().map(Path::to_path_buf).unwrap_or_default(), e.to_string()));
                continue;
            }
        };
        if rep.files + rep.unchanged >= MAX_FILES {
            rep.skipped.push((entry.path().to_path_buf(), "too many files in one restore".into()));
            break;
        }
        let Ok(rel) = entry.path().strip_prefix(src) else { continue };
        let target = dest.join(rel);
        let ft = entry.file_type();
        if ft.is_symlink() {
            rep.skipped.push((target, "it is a link".into()));
            continue;
        }
        if ft.is_dir() {
            continue;
        }
        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if same_content(entry.path(), &target, len) {
            rep.unchanged += 1;
            continue;
        }
        match copy_file(entry.path(), &target) {
            Ok(n) => {
                rep.files += 1;
                rep.bytes += n;
            }
            Err(e) => rep.skipped.push((target, format!("{e:#}"))),
        }
    }
    Ok(rep)
}

pub fn destination(original: &Path, to: Option<&Path>) -> Result<PathBuf> {
    match to {
        None => Ok(original.to_path_buf()),
        Some(dir) => {
            let name = original.file_name().context("pick a file or folder, not a whole drive")?;
            Ok(safepath::absolute(dir).join(name))
        }
    }
}
