use super::{file_name, DevGuard, Finding};
use crate::detection::sandbox::{Check, Content, Member};
use crate::detection::unpack::{format_of, Format, Plan};
use anyhow::Result;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

pub use crate::detection::unpack::Walked;

const MAX_MEMBER: u64 = 16 * 1024 * 1024;
const MAX_TOTAL: u64 = 1024 * 1024 * 1024;

pub fn is_archive(path: &Path) -> bool {
    format_of(&file_name(path)).is_some()
}

fn plan(format: Format) -> Plan {
    Plan { format, partial: false, member_max: MAX_MEMBER, total_max: MAX_TOTAL, files_max: usize::MAX, exts: vec![] }
}

#[derive(Debug)]
pub struct Scanned {
    pub members: usize,
    pub findings: Vec<Finding>,
    pub problem: Option<String>,
}

pub fn scan_archive(guard: &DevGuard, path: &Path) -> Result<Scanned> {
    let label = path.display().to_string();
    let mut findings = Vec::new();
    let walked = walk_members(guard.content(), path, &mut |m| {
        let leaf = m.name.rsplit('/').next().unwrap_or(m.name);
        if let Some(f) = guard.scan_member(&format!("{label}!{}", m.name), None, leaf, m.data, &m.check) {
            findings.push(f);
        }
        ControlFlow::Continue(())
    })?;
    Ok(Scanned { members: walked.members, findings, problem: walked.problem })
}

pub fn walk_members(
    content: &Arc<Content>,
    path: &Path,
    visit: &mut dyn FnMut(Member<'_>) -> ControlFlow<()>,
) -> Result<Walked> {
    let name = file_name(path);
    let Some(format) = format_of(&name) else {
        let data = std::fs::read(path)?;
        let _ = visit(Member { name: &name, data: &data, check: Check::Skipped });
        return Ok(Walked { members: 1, ..Walked::default() });
    };
    content.walk(path, &plan(format), true, &mut |m| {
        if let Check::Incomplete(why) = &m.check {
            content.report(&format!("{} ({})", path.display(), m.name), why);
        }
        visit(m)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Home;
    use crate::detection::sandbox::Options;
    use std::fs::File;
    use std::io::Write;

    fn header(kind: tar::EntryType, name: &str, size: u64) -> Vec<u8> {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_path(name).unwrap();
        h.set_size(size);
        h.set_mode(0o644);
        h.set_cksum();
        h.as_bytes().to_vec()
    }

    fn member(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = header(tar::EntryType::Regular, name, data.len() as u64);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(512), 0);
        out
    }

    fn gz(dir: &Path, raw: &[u8]) -> std::path::PathBuf {
        let path = dir.join("a.tgz");
        let mut z = flate2::write::GzEncoder::new(File::create(&path).unwrap(), flate2::Compression::fast());
        z.write_all(raw).unwrap();
        z.finish().unwrap();
        path
    }

    fn seen(path: &Path) -> (Vec<(String, usize)>, Option<String>) {
        let mut list = Vec::new();
        let home = Home { root: path.parent().unwrap().to_path_buf() };
        let content = Content::new(&home, &[], Options::default(), None);
        let w = walk_members(&content, path, &mut |m| {
            list.push((m.name.to_string(), m.data.len()));
            ControlFlow::Continue(())
        })
        .unwrap();
        (list, w.problem)
    }

    #[test]
    fn a_damaged_end_does_not_hide_what_came_before() {
        let t = tempfile::tempdir().unwrap();
        let mut raw = member("package/a.js", b"one");
        raw.extend(vec![0x41; 512]);
        let (list, problem) = seen(&gz(t.path(), &raw));
        assert_eq!(list, vec![("package/a.js".to_string(), 3)]);
        assert!(problem.is_some());
    }

    #[test]
    fn an_endless_long_name_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let mut raw = member("package/a.js", b"one");
        raw.extend(header(tar::EntryType::GNULongName, "x", 64 * 1024 * 1024));
        raw.extend(vec![b'n'; 8 * 1024 * 1024]);
        let (list, problem) = seen(&gz(t.path(), &raw));
        assert_eq!(list.len(), 1);
        assert!(problem.unwrap().contains("larger than allowed"));
    }

    #[test]
    fn the_start_of_a_huge_file_is_still_checked() {
        let t = tempfile::tempdir().unwrap();
        let mut raw = member("package/big.js", &vec![b' '; MAX_MEMBER as usize + 4096]);
        raw.extend(member("package/after.js", b"two"));
        let (list, problem) = seen(&gz(t.path(), &raw));
        assert_eq!(list, vec![("package/big.js".into(), MAX_MEMBER as usize), ("package/after.js".into(), 3)]);
        assert_eq!(problem, None);
    }

    #[test]
    fn one_broken_zip_member_does_not_stop_the_rest() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("a.zip");
        let mut z = zip::ZipWriter::new(File::create(&path).unwrap());
        let plain = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (n, d) in [("bad.js", "broken-content"), ("good.js", "good")] {
            z.start_file(n, plain).unwrap();
            z.write_all(d.as_bytes()).unwrap();
        }
        z.finish().unwrap();
        let mut raw = std::fs::read(&path).unwrap();
        let at = raw.windows(6).position(|w| w == b"broken").unwrap();
        raw[at] ^= 1;
        std::fs::write(&path, raw).unwrap();
        let (list, problem) = seen(&path);
        assert!(list.iter().any(|(n, l)| n == "good.js" && *l == 4), "{list:?}");
        assert!(problem.unwrap().starts_with("1 file(s)"));
    }
}
