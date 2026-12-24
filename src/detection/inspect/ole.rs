use super::{u16_at, u32_at, u64_at, utf16};
use anyhow::{bail, Result};
use std::cell::Cell;

pub const MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

const SPECIAL: u32 = 0xffff_fffa;
const MAX_ENTRIES: usize = 20_000;
const MAX_DEPTH: usize = 12;
const ENTRY: usize = 128;
const MINI_SHIFT: u32 = 6;
const SPARE_BUDGET: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub name: String,
    pub storage: bool,
    pub size: u64,
    start: u32,
}

impl Entry {
    pub fn parent(&self) -> &str {
        self.path.rsplit_once('/').map_or("", |(p, _)| p)
    }

    pub fn is(&self, name: &str) -> bool {
        !self.storage && self.name.eq_ignore_ascii_case(name)
    }
}

#[derive(Debug)]
pub struct Ole<'a> {
    data: &'a [u8],
    shift: u32,
    cutoff: u64,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    mini: Vec<u8>,
    budget: Cell<u64>,
    pub entries: Vec<Entry>,
}

struct Slot {
    name: String,
    kind: u8,
    left: u32,
    right: u32,
    child: u32,
    start: u32,
    size: u64,
}

impl<'a> Ole<'a> {
    pub fn open(data: &'a [u8]) -> Result<Self> {
        if data.len() < 512 || !data.starts_with(&MAGIC) {
            bail!("not a compound file");
        }
        let shift = u32::from(u16_at(data, 30).unwrap_or(0));
        if !matches!(shift, 9 | 12) || u16_at(data, 32) != Some(MINI_SHIFT as u16) {
            bail!("the compound file has an unknown layout");
        }
        let head = |at| u32_at(data, at).unwrap_or(u32::MAX);
        let mut ole = Self {
            data,
            shift,
            cutoff: u64::from(head(56)).min(1 << 20),
            fat: Vec::new(),
            mini_fat: Vec::new(),
            mini: Vec::new(),
            budget: Cell::new((data.len() as u64).saturating_mul(4).saturating_add(SPARE_BUDGET)),
            entries: Vec::new(),
        };
        ole.fat = ole.read_fat();
        let slots = ole.slots(head(48));
        if slots.is_empty() {
            bail!("the compound file has no contents list");
        }
        let mini = ole.chain(head(60), data.len());
        ole.mini_fat = mini.as_chunks::<4>().0.iter().map(|b| u32::from_le_bytes(*b)).collect();
        if let Some(root) = slots.first() {
            let size = usize::try_from(root.size).unwrap_or(usize::MAX).min(data.len());
            ole.mini = ole.chain(root.start, size);
        }
        ole.entries = tree(&slots);
        Ok(ole)
    }

    fn sector(&self, n: u32) -> Option<&'a [u8]> {
        let size = 1usize << self.shift;
        let start = (n as usize).checked_add(1)?.checked_mul(size)?;
        if start >= self.data.len() {
            return None;
        }
        Some(&self.data[start..self.data.len().min(start + size)])
    }

    fn sectors(&self) -> usize {
        self.data.len() >> self.shift
    }

    fn read_fat(&self) -> Vec<u32> {
        let per = (1usize << self.shift) / 4;
        let most = self.sectors() + per;
        let mut fat = Vec::new();
        let mut add = |n: u32| {
            if n < SPECIAL && fat.len() < most {
                if let Some(s) = self.sector(n) {
                    fat.extend(s.as_chunks::<4>().0.iter().map(|b| u32::from_le_bytes(*b)));
                }
            }
        };
        for i in 0..109 {
            add(u32_at(self.data, 76 + i * 4).unwrap_or(u32::MAX));
        }
        let mut next = u32_at(self.data, 68).unwrap_or(u32::MAX);
        for _ in 0..self.sectors().div_ceil(per) + 1 {
            if next >= SPECIAL {
                break;
            }
            let Some(s) = self.sector(next) else { break };
            for i in 0..per - 1 {
                add(u32_at(s, i * 4).unwrap_or(u32::MAX));
            }
            next = u32_at(s, (per - 1) * 4).unwrap_or(u32::MAX);
        }
        fat
    }

    fn spend(&self, n: usize) -> bool {
        let left = self.budget.get();
        self.budget.set(left.saturating_sub(n as u64));
        left > 0
    }

    fn chain(&self, start: u32, max: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut at = start;
        for _ in 0..=self.sectors() {
            if at >= SPECIAL || out.len() >= max {
                break;
            }
            let Some(s) = self.sector(at) else { break };
            if !self.spend(s.len()) {
                break;
            }
            out.extend_from_slice(s);
            at = self.fat.get(at as usize).copied().unwrap_or(u32::MAX);
        }
        out.truncate(max);
        out
    }

    fn mini_chain(&self, start: u32, max: usize) -> Vec<u8> {
        let size = 1usize << MINI_SHIFT;
        let mut out = Vec::new();
        let mut at = start;
        for _ in 0..=self.mini.len() / size {
            if at >= SPECIAL || out.len() >= max {
                break;
            }
            let from = (at as usize).saturating_mul(size);
            if from >= self.mini.len() || !self.spend(size) {
                break;
            }
            out.extend_from_slice(&self.mini[from..self.mini.len().min(from + size)]);
            at = self.mini_fat.get(at as usize).copied().unwrap_or(u32::MAX);
        }
        out.truncate(max);
        out
    }

    fn slots(&self, first: u32) -> Vec<Slot> {
        let table = self.chain(first, MAX_ENTRIES * ENTRY);
        table
            .as_chunks::<ENTRY>()
            .0
            .iter()
            .map(|e| {
                let len = usize::from(u16_at(e, 64).unwrap_or(0)).clamp(2, 64) - 2;
                let low = u64_at(e, 120).unwrap_or(0);
                let word = |at| u32_at(e, at).unwrap_or(u32::MAX);
                Slot {
                    name: utf16(&e[..len], 32).replace('/', "_"),
                    kind: e[66],
                    left: word(68),
                    right: word(72),
                    child: word(76),
                    start: word(116),
                    size: if self.shift == 9 { low & 0xffff_ffff } else { low },
                }
            })
            .collect()
    }

    pub fn read(&self, entry: &Entry, max: usize) -> Vec<u8> {
        if entry.storage {
            return Vec::new();
        }
        let want = usize::try_from(entry.size).unwrap_or(usize::MAX).min(max);
        if entry.size < self.cutoff {
            self.mini_chain(entry.start, want)
        } else {
            self.chain(entry.start, want)
        }
    }

    pub fn stream(&self, name: &str, max: usize) -> Option<Vec<u8>> {
        self.entries.iter().find(|e| e.is(name)).map(|e| self.read(e, max))
    }

    pub fn has(&self, name: &str) -> bool {
        self.entries.iter().any(|e| e.is(name))
    }
}

fn tree(slots: &[Slot]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut seen = vec![false; slots.len()];
    if let Some(s) = seen.first_mut() {
        *s = true;
    }
    let mut todo: Vec<(u32, String, usize)> = vec![(slots[0].child, String::new(), 0)];
    let mut spare = 1usize;
    loop {
        let Some((index, parent, depth)) = todo.pop() else {
            while spare < slots.len() && (seen[spare] || !matches!(slots[spare].kind, 1 | 2)) {
                spare += 1;
            }
            if spare >= slots.len() {
                return out;
            }
            todo.push((spare as u32, String::new(), 0));
            continue;
        };
        let i = index as usize;
        let Some(slot) = slots.get(i) else { continue };
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        let path = if parent.is_empty() { slot.name.clone() } else { format!("{parent}/{}", slot.name) };
        for side in [slot.left, slot.right] {
            if side < SPECIAL {
                todo.push((side, parent.clone(), depth));
            }
        }
        if matches!(slot.kind, 1 | 2) {
            if slot.kind == 1 && slot.child < SPECIAL && depth < MAX_DEPTH {
                todo.push((slot.child, path.clone(), depth + 1));
            }
            out.push(Entry {
                path,
                name: slot.name.clone(),
                storage: slot.kind == 1,
                size: slot.size,
                start: slot.start,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::inspect::samples::ole;

    #[test]
    fn streams_are_found_and_read() {
        let big = vec![7u8; 5000];
        let file = ole(&[
            ("WordDocument", big.clone()),
            ("Macros/VBA/dir", b"list".to_vec()),
            ("Macros/VBA/Module1", b"code".to_vec()),
        ]);
        let ole = Ole::open(&file).unwrap();
        let paths: Vec<&str> = ole.entries.iter().filter(|e| !e.storage).map(|e| e.path.as_str()).collect();
        assert_eq!(paths.len(), 3, "{paths:?}");
        assert!(paths.contains(&"Macros/VBA/dir") && paths.contains(&"Macros/VBA/Module1"));
        assert_eq!(ole.stream("worddocument", 1 << 20).unwrap(), big);
        assert_eq!(ole.stream("WordDocument", 10).unwrap().len(), 10);
        assert_eq!(ole.stream("dir", 100).unwrap(), b"list");
        assert!(ole.stream("absent", 100).is_none());
        assert_eq!(ole.entries.iter().find(|e| e.is("dir")).unwrap().parent(), "Macros/VBA");
    }

    #[test]
    fn small_streams_come_from_the_mini_stream() {
        let mut file = ole(&[("a", vec![9; 100])]);
        file[56..60].copy_from_slice(&4096u32.to_le_bytes());
        let ole = Ole::open(&file).unwrap();
        assert!(ole.stream("a", 100).unwrap().is_empty());
    }

    #[test]
    fn loops_and_damage_end_quickly() {
        let mut file = ole(&[("a", vec![1; 4000]), ("b/c", vec![2; 600])]);
        let fat = file.len() - 1024;
        for at in (fat..file.len()).step_by(4) {
            file[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        }
        if let Ok(ole) = Ole::open(&file) {
            for e in &ole.entries {
                assert!(ole.read(e, usize::MAX).len() <= file.len() * 2);
            }
        }
        for cut in (0..file.len()).step_by(37) {
            let _ = Ole::open(&file[..cut]);
        }
        assert!(Ole::open(b"PK").is_err());
    }
}
