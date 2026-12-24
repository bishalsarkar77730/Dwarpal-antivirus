use anyhow::{bail, Result};
use flate2::read::MultiGzDecoder;
use std::cell::Cell;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::rc::Rc;

pub const MAX_ENTRIES: usize = 1_000_000;
pub const MAX_NAME: usize = 64 * 1024;
const HEADER_BUDGET: u64 = 1024 * 1024;
const OPEN_BUDGET: u64 = 16 * 1024 * 1024;
const TOO_MANY: &str = "archive has more than a million entries (possible decompression bomb)";
const TOO_BIG: &str = "archive expands beyond the size limit (possible decompression bomb)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Tar,
    Zip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub format: Format,
    pub partial: bool,
    pub member_max: u64,
    pub total_max: u64,
    pub files_max: usize,
    pub exts: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub member_max: u64,
    pub total_max: u64,
    pub files_max: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Walked {
    pub members: usize,
    pub problem: Option<String>,
    pub failed: bool,
}

pub fn format_of(name: &str) -> Option<Format> {
    let name = name.to_ascii_lowercase();
    let ends = |list: &[&str]| list.iter().any(|e| name.ends_with(e));
    if ends(&[".tar.gz", ".tgz", ".crate"]) {
        Some(Format::Tar)
    } else if ends(&[".whl", ".zip", ".egg"]) {
        Some(Format::Zip)
    } else {
        None
    }
}

struct Budget<R> {
    inner: R,
    left: Rc<Cell<u64>>,
}

impl<R: Read> Read for Budget<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left.get();
        if left == 0 && !buf.is_empty() {
            return Err(io::Error::other("a header or file inside is larger than allowed"));
        }
        let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.left.set(left - n as u64);
        Ok(n)
    }
}

pub fn tidy_name(name: &str) -> String {
    let mut start = name.len().saturating_sub(MAX_NAME);
    while !name.is_char_boundary(start) {
        start += 1;
    }
    name[start..].chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

impl<R: Seek> Seek for Budget<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

struct Walk<'a> {
    plan: &'a Plan,
    only: Option<&'a dyn Fn(&str) -> bool>,
    visit: &'a mut dyn FnMut(&str, &[u8]) -> ControlFlow<()>,
    members: usize,
    total: u64,
}

impl Walk<'_> {
    fn full(&self) -> bool {
        self.plan.partial && (self.members >= self.plan.files_max || self.total >= self.plan.total_max)
    }

    fn wanted(&self, name: &str) -> bool {
        self.plan.exts.is_empty()
            || name.rsplit_once('.').is_some_and(|(_, e)| self.plan.exts.iter().any(|x| x.eq_ignore_ascii_case(e)))
    }

    fn grow(&mut self, more: u64) -> Result<()> {
        self.total = self.total.saturating_add(more);
        if !self.plan.partial && self.total > self.plan.total_max {
            bail!(TOO_BIG);
        }
        Ok(())
    }

    fn member(&mut self, name: &str, file: &mut dyn Read) -> Result<(ControlFlow<()>, Option<io::Error>)> {
        let mut data = Vec::new();
        let broken = file.take(self.plan.member_max).read_to_end(&mut data).err();
        self.grow(data.len() as u64)?;
        self.members += 1;
        Ok(((self.visit)(&tidy_name(name), &data), broken))
    }
}

pub fn unpack<R: Read + Seek>(reader: R, plan: &Plan, visit: &mut dyn FnMut(&str, &[u8]) -> ControlFlow<()>) -> Walked {
    let mut walk = Walk { plan, only: None, visit, members: 0, total: 0 };
    let outcome = match plan.format {
        Format::Tar => tar_members(reader, &mut walk),
        Format::Zip => zip_members(reader, &mut walk),
    };
    Walked { members: walk.members, problem: outcome.err().map(|e| format!("{e:#}")), failed: false }
}

pub fn pick<R: Read + Seek>(
    reader: R,
    limits: Limits,
    wanted: &dyn Fn(&str) -> bool,
    visit: &mut dyn FnMut(&str, &[u8]) -> ControlFlow<()>,
) -> Walked {
    let plan = Plan {
        format: Format::Zip,
        partial: true,
        member_max: limits.member_max,
        total_max: limits.total_max,
        files_max: limits.files_max,
        exts: vec![],
    };
    let mut walk = Walk { plan: &plan, only: Some(wanted), visit, members: 0, total: 0 };
    let problem = zip_members(reader, &mut walk).err().map(|e| format!("{e:#}"));
    Walked { members: walk.members, problem, failed: false }
}

fn tar_members<R: Read>(reader: R, walk: &mut Walk<'_>) -> Result<()> {
    let left = Rc::new(Cell::new(HEADER_BUDGET));
    let raw = Budget { inner: MultiGzDecoder::new(BufReader::new(reader)), left: Rc::clone(&left) };
    let mut archive = tar::Archive::new(raw);
    let mut entries = archive.entries()?;
    for _ in 0..MAX_ENTRIES {
        if walk.full() {
            return Ok(());
        }
        left.set(HEADER_BUDGET);
        let Some(entry) = entries.next() else { return Ok(()) };
        let mut entry = entry?;
        left.set(walk.plan.total_max);
        if entry.header().entry_type().is_file() {
            let name = entry.path()?.to_string_lossy().into_owned();
            if walk.wanted(&name) {
                let (flow, broken) = walk.member(&name, &mut entry)?;
                if flow.is_break() {
                    return Ok(());
                }
                if let Some(e) = broken {
                    return Err(e.into());
                }
            }
        }
        let skipped = io::copy(&mut entry.by_ref().take(walk.plan.total_max), &mut io::sink())?;
        walk.grow(skipped)?;
    }
    bail!(TOO_MANY)
}

fn zip_members<R: Read + Seek>(mut reader: R, walk: &mut Walk<'_>) -> Result<()> {
    let size = reader.seek(SeekFrom::End(0))?;
    reader.rewind()?;
    let left = Rc::new(Cell::new(size.saturating_mul(4).saturating_add(OPEN_BUDGET)));
    let mut zip = zip::ZipArchive::new(Budget { inner: reader, left: Rc::clone(&left) })?;
    left.set(u64::MAX);
    let mut unread = 0usize;
    let mut first = String::new();
    let mut note = |why: String| {
        if unread == 0 {
            first = why;
        }
        unread += 1;
    };
    for i in 0..zip.len().min(MAX_ENTRIES) {
        if walk.full() {
            return Ok(());
        }
        if walk.only.is_some_and(|wanted| !zip.name_for_index(i).is_some_and(wanted)) {
            continue;
        }
        let mut file = match zip.by_index(i) {
            Ok(f) => f,
            Err(e) => {
                note(e.to_string());
                continue;
            }
        };
        if file.is_dir() || (walk.plan.partial && !file.is_file()) {
            continue;
        }
        let name = file.name().to_string();
        if !walk.wanted(&name) {
            continue;
        }
        let (flow, broken) = walk.member(&name, &mut file)?;
        if flow.is_break() {
            return Ok(());
        }
        if let Some(e) = broken {
            note(e.to_string());
        }
    }
    if zip.len() > MAX_ENTRIES {
        bail!(TOO_MANY);
    }
    if unread > 0 {
        bail!("{unread} file(s) inside could not be read: {first}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    fn zip_of(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in files {
            z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(data).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    fn plan(format: Format) -> Plan {
        Plan { format, partial: false, member_max: 1000, total_max: 5000, files_max: usize::MAX, exts: vec![] }
    }

    fn names(data: &[u8], plan: &Plan) -> (Vec<String>, Walked) {
        let mut out = Vec::new();
        let walked = unpack(Cursor::new(data), plan, &mut |n, d| {
            out.push(format!("{n}:{}", d.len()));
            ControlFlow::Continue(())
        });
        (out, walked)
    }

    #[test]
    fn limits_stop_archive_bombs() {
        let zip = zip_of(&[("a", vec![0; 1000]), ("big", vec![0; 1001]), ("b", vec![0; 900])]);
        let (seen, walked) = names(&zip, &plan(Format::Zip));
        assert_eq!(seen, ["a:1000", "big:1000", "b:900"]);
        assert_eq!(walked, Walked { members: 3, problem: None, failed: false });
        let parts: Vec<(&str, Vec<u8>)> = ["a", "b", "c", "d", "e", "f"].map(|n| (n, vec![0; 1000])).to_vec();
        let (seen, walked) = names(&zip_of(&parts), &plan(Format::Zip));
        assert_eq!(seen.len(), 5);
        assert_eq!(walked.problem.as_deref(), Some(TOO_BIG));
    }

    #[test]
    fn partial_plans_cut_and_filter() {
        let files = [("a.js", vec![1; 3000]), ("b.txt", vec![1; 10]), ("c.JS", vec![1; 10]), ("d.js", vec![1; 10])];
        let p = Plan { partial: true, files_max: 2, exts: vec!["js".into()], ..plan(Format::Zip) };
        let (seen, walked) = names(&zip_of(&files), &p);
        assert_eq!(seen, ["a.js:1000", "c.JS:10"]);
        assert_eq!((walked.members, walked.problem), (2, None));
    }

    #[test]
    fn picking_reads_only_the_wanted_files() {
        let zip = zip_of(&[("a/1.xml", vec![1; 10]), ("b.bin", vec![1; 10]), ("a/2.xml", vec![1; 3000])]);
        let limits = Limits { member_max: 100, total_max: 1000, files_max: 5 };
        let mut seen = Vec::new();
        let walked = pick(Cursor::new(&zip), limits, &|n| n.starts_with("a/"), &mut |n, d| {
            seen.push((n.to_string(), d.len()));
            ControlFlow::Continue(())
        });
        assert_eq!(seen, [("a/1.xml".to_string(), 10), ("a/2.xml".to_string(), 100)]);
        assert_eq!((walked.members, walked.problem), (2, None));
    }

    #[test]
    fn a_visitor_can_stop_early() {
        let zip = zip_of(&[("a", vec![0; 10]), ("b", vec![0; 10])]);
        let walked = unpack(Cursor::new(zip), &plan(Format::Zip), &mut |_, _| ControlFlow::Break(()));
        assert_eq!(walked, Walked { members: 1, problem: None, failed: false });
    }

    #[test]
    fn names_are_made_safe_for_logs() {
        assert_eq!(tidy_name("a\nb.js"), "a?b.js");
        let long = format!("{}é.js", "x".repeat(MAX_NAME));
        assert!(tidy_name(&long).ends_with("é.js"));
        assert!(tidy_name(&long).len() <= MAX_NAME);
    }

    #[test]
    fn a_zip_full_of_endings_is_given_up_quickly() {
        let data: Vec<u8> = b"PK\x05\x06\0\0\0".iter().copied().cycle().take(512 * 1024).collect();
        let started = std::time::Instant::now();
        let plan = Plan {
            format: Format::Zip,
            partial: false,
            member_max: 1 << 20,
            total_max: 1 << 22,
            files_max: 9,
            exts: vec![],
        };
        let walked = unpack(io::Cursor::new(&data), &plan, &mut |_, _| ControlFlow::Continue(()));
        assert!(walked.problem.is_some());
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    }
}
