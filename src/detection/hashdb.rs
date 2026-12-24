use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAGIC: &[u8; 8] = b"DWHASH01";
const HEADER: usize = 20;

pub const THREATFOX: &str = "ThreatFox.";
pub const URLHAUS: &str = "URLhaus.";
const SOURCES: &[&str] = &[THREATFOX, URLHAUS];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub sha256: [u8; 32],
    pub family: Arc<str>,
}

#[derive(Debug)]
pub struct HashDb {
    path: PathBuf,
    prefixes: Vec<u64>,
    families: Vec<u16>,
    names: Vec<String>,
    full_offset: u64,
}

pub fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    let t = text.trim();
    if t.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(t, &mut out).ok()?;
    Some(out)
}

fn prefix(sha: &[u8; 32]) -> u64 {
    u64::from_be_bytes(sha[..8].try_into().unwrap_or_default())
}

pub fn clean_family(raw: &str) -> String {
    let t = raw.trim().trim_matches('"').trim();
    if t.is_empty() || t.eq_ignore_ascii_case("n/a") || t.eq_ignore_ascii_case("null") {
        return String::new();
    }
    t.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')).take(48).collect()
}

pub fn count_in(encoded: &[u8]) -> usize {
    layout(encoded).map(|l| l.n).unwrap_or(0)
}

pub fn encode(mut sorted: Vec<Entry>) -> Vec<u8> {
    sorted.sort_by_key(|a| a.sha256);
    sorted.dedup_by(|a, b| a.sha256 == b.sha256);
    let mut names: Vec<String> = vec![String::new()];
    let mut index: HashMap<&str, u16> = HashMap::new();
    let mut fams = Vec::with_capacity(sorted.len());
    for e in &sorted {
        let id = if e.family.is_empty() {
            0
        } else if let Some(id) = index.get(&*e.family) {
            *id
        } else if names.len() < u16::MAX as usize {
            let id = names.len() as u16;
            names.push(e.family.to_string());
            index.insert(&e.family, id);
            id
        } else {
            0
        };
        fams.push(id);
    }
    let n = sorted.len();
    let mut out = Vec::with_capacity(HEADER + n * 42 + names.len() * 16);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(n as u64).to_le_bytes());
    out.extend_from_slice(&(names.len() as u32).to_le_bytes());
    for e in &sorted {
        out.extend_from_slice(&prefix(&e.sha256).to_le_bytes());
    }
    for f in &fams {
        out.extend_from_slice(&f.to_le_bytes());
    }
    for e in &sorted {
        out.extend_from_slice(&e.sha256);
    }
    for name in &names {
        let b = name.as_bytes();
        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
        out.extend_from_slice(b);
    }
    out
}

struct Layout {
    n: usize,
    name_count: usize,
}

fn layout(data: &[u8]) -> Result<Layout> {
    if data.len() < HEADER || &data[..8] != MAGIC {
        bail!("not a Dwarpal hash database");
    }
    let n = u64::from_le_bytes(data[8..16].try_into()?) as usize;
    let name_count = u32::from_le_bytes(data[16..20].try_into()?) as usize;
    let need = n.checked_mul(42).and_then(|v| v.checked_add(HEADER)).context("hash database too large")?;
    if data.len() < need {
        bail!("hash database is truncated");
    }
    Ok(Layout { n, name_count })
}

fn read_names(data: &[u8], mut pos: usize, count: usize) -> Result<Vec<String>> {
    let mut names = Vec::with_capacity(count.min(data.len() / 2));
    for _ in 0..count {
        let len = u16::from_le_bytes(data.get(pos..pos + 2).context("bad family table")?.try_into()?) as usize;
        pos += 2;
        let raw = data.get(pos..pos + len).context("bad family table")?;
        names.push(String::from_utf8_lossy(raw).into_owned());
        pos += len;
    }
    Ok(names)
}

pub fn decode_entries(data: &[u8]) -> Result<Vec<Entry>> {
    let l = layout(data)?;
    let fam_at = HEADER + l.n * 8;
    let full_at = fam_at + l.n * 2;
    let names: Vec<Arc<str>> = read_names(data, full_at + l.n * 32, l.name_count)?.into_iter().map(Arc::from).collect();
    let empty: Arc<str> = Arc::from("");
    let mut out = Vec::with_capacity(l.n);
    for i in 0..l.n {
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&data[full_at + i * 32..full_at + i * 32 + 32]);
        let f = u16::from_le_bytes([data[fam_at + i * 2], data[fam_at + i * 2 + 1]]) as usize;
        out.push(Entry { sha256: sha, family: names.get(f).cloned().unwrap_or_else(|| empty.clone()) });
    }
    Ok(out)
}

impl HashDb {
    pub fn from_bytes(path: &Path, data: &[u8]) -> Result<Self> {
        let l = layout(data)?;
        let fam_at = HEADER + l.n * 8;
        let full_at = fam_at + l.n * 2;
        let prefixes: Vec<u64> =
            data[HEADER..fam_at].as_chunks::<8>().0.iter().map(|c| u64::from_le_bytes(*c)).collect();
        if prefixes.windows(2).any(|w| w[0] > w[1]) {
            bail!("hash database is not sorted");
        }
        let families: Vec<u16> =
            data[fam_at..full_at].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        let names = read_names(data, full_at + l.n * 32, l.name_count)?;
        Ok(Self { path: path.to_path_buf(), prefixes, families, names, full_offset: full_at as u64 })
    }

    pub fn len(&self) -> usize {
        self.prefixes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    pub fn memory_bytes(&self) -> usize {
        self.prefixes.capacity() * 8
            + self.families.capacity() * 2
            + self.names.iter().map(|n| n.len() + 24).sum::<usize>()
    }

    fn full_hash(&self, i: usize) -> Option<[u8; 32]> {
        let mut f = File::open(&self.path).ok()?;
        f.seek(SeekFrom::Start(self.full_offset + i as u64 * 32)).ok()?;
        let mut buf = [0u8; 32];
        f.read_exact(&mut buf).ok()?;
        Some(buf)
    }

    pub fn lookup(&self, sha256_hex: &str) -> Option<String> {
        let sha = parse_sha256(sha256_hex)?;
        let p = prefix(&sha);
        let start = self.prefixes.partition_point(|x| *x < p);
        let mut i = start;
        let mut verified_any = false;
        while i < self.prefixes.len() && self.prefixes[i] == p {
            match self.full_hash(i) {
                Some(full) if full == sha => return Some(self.name_for(i, &sha)),
                Some(_) => verified_any = true,
                None => {}
            }
            i += 1;
        }
        if i > start && !verified_any {
            return Some(self.name_for(start, &sha));
        }
        None
    }

    fn name_for(&self, i: usize, sha: &[u8; 32]) -> String {
        let fam = self.families.get(i).and_then(|f| self.names.get(*f as usize)).filter(|n| !n.is_empty());
        match fam {
            Some(f) if SOURCES.iter().any(|s| f.starts_with(s)) => f.clone(),
            Some(f) => format!("MalwareBazaar.{f}"),
            None => format!("MalwareBazaar.{}", hex::encode(&sha[..6])),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(b: u8) -> [u8; 32] {
        let mut s = [b; 32];
        s[31] = b.wrapping_add(1);
        s
    }

    #[test]
    fn round_trips_and_finds_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hashes.bin");
        let entries = vec![
            Entry { sha256: sha(9), family: "AgentTesla".into() },
            Entry { sha256: sha(1), family: "".into() },
            Entry { sha256: sha(5), family: "AgentTesla".into() },
            Entry { sha256: sha(5), family: "Dup".into() },
        ];
        let bytes = encode(entries);
        std::fs::write(&path, &bytes).unwrap();
        let db = HashDb::from_bytes(&path, &bytes).unwrap();
        assert_eq!(db.len(), 3);
        assert_eq!(db.lookup(&hex::encode(sha(9))).as_deref(), Some("MalwareBazaar.AgentTesla"));
        assert_eq!(db.lookup(&hex::encode(sha(1))).unwrap(), format!("MalwareBazaar.{}", hex::encode(&sha(1)[..6])));
        assert_eq!(db.lookup(&hex::encode(sha(2))), None);
        assert_eq!(db.lookup("not-a-hash"), None);
        assert_eq!(decode_entries(&bytes).unwrap().len(), 3);
        assert_eq!(count_in(&bytes), 3);
    }

    #[test]
    fn same_prefix_needs_full_match() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hashes.bin");
        let a = sha(7);
        let mut b = a;
        b[20] ^= 0xff;
        let bytes = encode(vec![Entry { sha256: a, family: "X".into() }]);
        std::fs::write(&path, &bytes).unwrap();
        let db = HashDb::from_bytes(&path, &bytes).unwrap();
        assert!(db.lookup(&hex::encode(a)).is_some());
        assert!(db.lookup(&hex::encode(b)).is_none());
    }

    #[test]
    fn rejects_garbage() {
        assert!(HashDb::from_bytes(Path::new("x"), b"hello").is_err());
        let mut bytes = encode(vec![Entry { sha256: sha(1), family: "".into() }]);
        bytes.truncate(30);
        assert!(HashDb::from_bytes(Path::new("x"), &bytes).is_err());
    }

    #[test]
    fn cleans_family_names() {
        assert_eq!(clean_family(" \"n/a\" "), "");
        assert_eq!(clean_family("\"Agent Tesla<script>\""), "AgentTeslascript");
        assert_eq!(clean_family("RedLineStealer"), "RedLineStealer");
    }
}
