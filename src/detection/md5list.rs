use crate::util::next_line;
use anyhow::{bail, Context, Result};
use md5::{Digest, Md5};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"DWMD5L01";
const BUCKETS: usize = 1 << 16;
const INDEX_BYTES: usize = (BUCKETS + 1) * 4;
const HEADER: u64 = 16 + INDEX_BYTES as u64;
const REC: usize = 8;
const PARTS: usize = 16;
const PER_PART: usize = BUCKETS / PARTS;
const PART_REC: usize = 10;
const MAX_LINE: usize = 4096;

pub const BYTES_PER_HASH: u64 = REC as u64;
pub const WORK_BYTES_PER_HASH: u64 = (REC + PART_REC) as u64;

pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

pub fn sha256_and_md5(path: &Path) -> Result<(String, [u8; 16])> {
    let mut f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut sha = Sha256::new();
    let mut md5 = Md5::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        md5.update(&buf[..n]);
    }
    Ok((hex::encode(sha.finalize()), md5.finalize().into()))
}

pub fn parse_md5(text: &str) -> Option<[u8; 16]> {
    let t = text.trim();
    if t.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    hex::decode_to_slice(t, &mut out).ok()?;
    Some(out)
}

fn split(md5: &[u8; 16]) -> (usize, [u8; REC]) {
    let mut rec = [0u8; REC];
    rec.copy_from_slice(&md5[2..2 + REC]);
    (usize::from(u16::from_be_bytes([md5[0], md5[1]])), rec)
}

#[derive(Debug)]
pub struct Md5List {
    path: PathBuf,
    index: Vec<u32>,
}

impl Md5List {
    pub fn open(path: &Path) -> Result<Self> {
        let mut f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut head = vec![0u8; HEADER as usize];
        f.read_exact(&mut head).context("the MD5 list is truncated")?;
        if &head[..8] != MAGIC {
            bail!("not a Dwarpal MD5 list");
        }
        let count = u64::from_le_bytes(head[8..16].try_into()?);
        let index: Vec<u32> = head[16..].as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
        let sorted = index.windows(2).all(|w| w[0] <= w[1]);
        if !sorted || index[0] != 0 || u64::from(index[BUCKETS]) != count {
            bail!("the MD5 list is damaged");
        }
        if f.metadata()?.len() != HEADER + count * REC as u64 {
            bail!("the MD5 list has the wrong size");
        }
        Ok(Self { path: path.to_path_buf(), index })
    }

    pub fn len(&self) -> usize {
        self.index[BUCKETS] as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn memory_bytes(&self) -> usize {
        self.index.capacity() * 4
    }

    fn read_range(&self, f: &mut File, from: usize, to: usize) -> Result<Vec<u8>> {
        let (a, b) = (self.index[from] as usize, self.index[to] as usize);
        let mut buf = vec![0u8; (b - a) * REC];
        f.seek(SeekFrom::Start(HEADER + (a * REC) as u64))?;
        f.read_exact(&mut buf)?;
        Ok(buf)
    }

    pub fn contains(&self, md5: &[u8; 16]) -> bool {
        let (bucket, rec) = split(md5);
        if self.index[bucket] == self.index[bucket + 1] {
            return false;
        }
        File::open(&self.path)
            .map_err(anyhow::Error::from)
            .and_then(|mut f| self.read_range(&mut f, bucket, bucket + 1))
            .is_ok_and(|b| b.as_chunks::<REC>().0.binary_search(&rec).is_ok())
    }
}

#[derive(Debug)]
pub struct Builder {
    dir: PathBuf,
    parts: Vec<BufWriter<File>>,
    pub read: u64,
}

fn part_path(dir: &Path, i: usize) -> PathBuf {
    dir.join(format!(".md5list-{i:02}.part"))
}

pub fn remove_leftovers(dir: &Path) {
    for i in 0..PARTS {
        let _ = fs::remove_file(part_path(dir, i));
    }
}

impl Drop for Builder {
    fn drop(&mut self) {
        self.parts.clear();
        remove_leftovers(&self.dir);
    }
}

impl Builder {
    pub fn new(dir: &Path) -> Result<Self> {
        let mut b = Self { dir: dir.to_path_buf(), parts: Vec::with_capacity(PARTS), read: 0 };
        for i in 0..PARTS {
            let p = part_path(dir, i);
            let f = File::create(&p).with_context(|| format!("creating {}", p.display()))?;
            b.parts.push(BufWriter::with_capacity(256 * 1024, f));
        }
        Ok(b)
    }

    pub fn add_text<R: Read>(&mut self, reader: R) -> Result<u64> {
        let mut added = 0;
        let mut reader = BufReader::with_capacity(256 * 1024, reader);
        let mut line = Vec::new();
        loop {
            if !next_line(&mut reader, &mut line, MAX_LINE)? {
                break;
            }
            let Some(md5) = std::str::from_utf8(&line).ok().and_then(parse_md5) else { continue };
            self.parts[usize::from(md5[0] >> 4)].write_all(&md5[..PART_REC])?;
            added += 1;
        }
        self.read += added;
        Ok(added)
    }

    pub fn finish(mut self, existing: Option<&Md5List>, dest: &Path) -> Result<u64> {
        for p in &mut self.parts {
            p.flush()?;
        }
        self.parts.clear();
        let mut old = existing.map(|e| File::open(&e.path).map(|f| (e, f))).transpose()?;
        let mut out = BufWriter::with_capacity(1024 * 1024, File::create(dest)?);
        out.write_all(&vec![0u8; HEADER as usize])?;
        let mut index = Vec::with_capacity(BUCKETS + 1);
        index.push(0u32);
        let mut total = 0u64;
        for part in 0..PARTS {
            let raw = fs::read(part_path(&self.dir, part))?;
            let mut recs: Vec<[u8; PART_REC]> = raw.as_chunks::<PART_REC>().0.to_vec();
            drop(raw);
            if let Some((list, f)) = &mut old {
                let first = part * PER_PART;
                let bytes = list.read_range(f, first, first + PER_PART)?;
                let mut kept = bytes.as_chunks::<REC>().0.iter();
                for bucket in first..first + PER_PART {
                    let n = (list.index[bucket + 1] - list.index[bucket]) as usize;
                    for tail in kept.by_ref().take(n) {
                        let mut r = [0u8; PART_REC];
                        r[..2].copy_from_slice(&(bucket as u16).to_be_bytes());
                        r[2..].copy_from_slice(tail);
                        recs.push(r);
                    }
                }
            }
            recs.sort_unstable();
            recs.dedup();
            let mut at = 0;
            for bucket in part * PER_PART..(part + 1) * PER_PART {
                let tag = (bucket as u16).to_be_bytes();
                while at < recs.len() && recs[at][..2] == tag {
                    out.write_all(&recs[at][2..])?;
                    at += 1;
                    total += 1;
                }
                index.push(u32::try_from(total).context("the MD5 list is too large")?);
            }
        }
        let mut f = out.into_inner().map_err(|e| e.into_error())?;
        f.seek(SeekFrom::Start(0))?;
        let mut head = Vec::with_capacity(HEADER as usize);
        head.extend_from_slice(MAGIC);
        head.extend_from_slice(&total.to_le_bytes());
        for i in &index {
            head.extend_from_slice(&i.to_le_bytes());
        }
        f.write_all(&head)?;
        f.sync_all()?;
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(range: std::ops::Range<u32>) -> String {
        range.map(|i| format!("{}\r\n", hex::encode(md5_bytes(&i.to_le_bytes())))).collect()
    }

    fn has(list: &Md5List, i: u32) -> bool {
        list.contains(&md5_bytes(&i.to_le_bytes()))
    }

    #[test]
    fn builds_finds_and_merges() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a.bin"), d.path().join("b.bin"));
        let mut first = Builder::new(d.path()).unwrap();
        let body = format!("# VirusShare list\n{}not a hash\n", text(0..5000));
        assert_eq!(first.add_text(body.as_bytes()).unwrap(), 5000);
        assert_eq!(first.add_text(text(0..10).as_bytes()).unwrap(), 10);
        assert_eq!(first.finish(None, &a).unwrap(), 5000);
        let list = Md5List::open(&a).unwrap();
        assert_eq!(list.len(), 5000);
        assert!((0..5000).all(|i| has(&list, i)));
        assert!((5000..10_000).all(|i| !has(&list, i)));
        assert!(list.memory_bytes() < 300 * 1024);

        let mut second = Builder::new(d.path()).unwrap();
        second.add_text(text(4000..7000).as_bytes()).unwrap();
        assert_eq!(second.finish(Some(&list), &b).unwrap(), 7000);
        let merged = Md5List::open(&b).unwrap();
        assert!((0..7000).all(|i| has(&merged, i)));
        assert!(!has(&merged, 7000));
        let left: Vec<_> = fs::read_dir(d.path()).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left.len(), 2, "{left:?}");
    }

    #[test]
    fn rejects_damaged_files() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.bin");
        let mut b = Builder::new(d.path()).unwrap();
        b.add_text(text(0..100).as_bytes()).unwrap();
        b.finish(None, &p).unwrap();
        let good = fs::read(&p).unwrap();
        fs::write(&p, &good[..good.len() - 1]).unwrap();
        assert!(Md5List::open(&p).is_err());
        fs::write(&p, b"DWMD5L01").unwrap();
        assert!(Md5List::open(&p).is_err());
        let mut bad = good.clone();
        bad[20] = 0xff;
        fs::write(&p, &bad).unwrap();
        assert!(Md5List::open(&p).is_err());
    }

    #[test]
    fn hashes_a_file_once_for_both() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, b"hello").unwrap();
        let (sha, md5) = sha256_and_md5(&p).unwrap();
        assert_eq!(sha, crate::util::sha256_bytes(b"hello"));
        assert_eq!(hex::encode(md5), "5d41402abc4b2a76b9719d911017c592");
    }

    #[test]
    #[ignore = "timing"]
    fn full_size_timing() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("big.bin");
        let t = std::time::Instant::now();
        let mut b = Builder::new(d.path()).unwrap();
        for i in 0..80u32 {
            b.add_text(text(i * 550_000..(i + 1) * 550_000).as_bytes()).unwrap();
        }
        let read = t.elapsed();
        let n = b.finish(None, &p).unwrap();
        println!("{n} hashes read {read:?} total {:?} size {}", t.elapsed(), fs::metadata(&p).unwrap().len());
        let t = std::time::Instant::now();
        let list = Md5List::open(&p).unwrap();
        println!("open {:?} ram {}", t.elapsed(), list.memory_bytes());
        let t = std::time::Instant::now();
        let hits = (0..10_000u32).filter(|i| has(&list, i * 4001)).count();
        println!("{hits} hits, {:?} per lookup", t.elapsed() / 10_000);
        let data = vec![7u8; 32 << 20];
        let t = std::time::Instant::now();
        std::hint::black_box(md5_bytes(&data));
        println!("md5 of 32 MB {:?}", t.elapsed());
    }
}
