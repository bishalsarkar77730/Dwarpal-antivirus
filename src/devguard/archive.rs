use super::{file_name, DevGuard, Finding};
use anyhow::{bail, Result};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_MEMBER: u64 = 16 * 1024 * 1024;
const MAX_TOTAL: u64 = 1024 * 1024 * 1024;

pub fn is_archive(path: &Path) -> bool {
    let name = file_name(path).to_ascii_lowercase();
    [".tar.gz", ".tgz", ".crate", ".whl", ".zip", ".egg"].iter().any(|ext| name.ends_with(ext))
}

pub fn scan_archive(guard: &DevGuard, path: &Path) -> Result<(usize, Vec<Finding>)> {
    let label = path.display().to_string();
    let mut findings = Vec::new();
    let count = walk_members(path, |member, data| {
        let leaf = member.rsplit('/').next().unwrap_or(member);
        if let Some(f) = guard.scan_blob(&format!("{label}!{member}"), None, leaf, data) {
            findings.push(f);
        }
    })?;
    Ok((count, findings))
}

pub fn walk_members(path: &Path, mut visit: impl FnMut(&str, &[u8])) -> Result<usize> {
    let name = file_name(path).to_ascii_lowercase();
    let mut count = 0;
    let mut total = 0u64;
    let mut visit = |member: &str, data: &[u8]| {
        count += 1;
        visit(member, data);
    };

    if name.ends_with(".tar.gz") || name.ends_with(".tgz") || name.ends_with(".crate") {
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(File::open(path)?));
        for entry in archive.entries()? {
            let entry = entry?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let size = entry.header().size()?;
            if size > MAX_MEMBER {
                continue;
            }
            total += size;
            if total > MAX_TOTAL {
                bail!("archive expands beyond 1 GiB (possible decompression bomb)");
            }
            let member = entry.path()?.to_string_lossy().into_owned();
            let mut data = Vec::with_capacity(size as usize);
            entry.take(MAX_MEMBER).read_to_end(&mut data)?;
            visit(&member, &data);
        }
    } else if name.ends_with(".whl") || name.ends_with(".zip") || name.ends_with(".egg") {
        let mut zip = zip::ZipArchive::new(File::open(path)?)?;
        for i in 0..zip.len() {
            let file = zip.by_index(i)?;
            if file.is_dir() || file.size() > MAX_MEMBER {
                continue;
            }
            total += file.size();
            if total > MAX_TOTAL {
                bail!("archive expands beyond 1 GiB (possible decompression bomb)");
            }
            let member = file.name().to_string();
            let mut data = Vec::new();
            file.take(MAX_MEMBER).read_to_end(&mut data)?;
            visit(&member, &data);
        }
    } else {
        let data = std::fs::read(path)?;
        visit(&file_name(path), &data);
    }
    Ok(count)
}
