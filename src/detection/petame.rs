use std::borrow::Cow;

const MAX_WORK: usize = 4_000_000;
const SUBDIR: u32 = 0x8000_0000;
const VERSION_TYPE: u32 = 16;
const HEADER: usize = 6;

fn u16_at(d: &[u8], at: usize) -> Option<usize> {
    let b = d.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_le_bytes([b[0], b[1]])))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    let b = d.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn align(n: usize) -> usize {
    (n + 3) & !3
}

struct Program<'a> {
    data: &'a [u8],
    sections: Vec<[u32; 4]>,
    realign: bool,
    directory: usize,
}

impl<'a> Program<'a> {
    fn open(data: &'a [u8]) -> Option<Self> {
        if !data.starts_with(b"MZ") {
            return None;
        }
        let pe = u32_at(data, 0x3c)? as usize;
        if data.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let options = pe + 24;
        let (count_at, directories) = match u16_at(data, options)? {
            0x10b => (options + 92, options + 96),
            0x20b => (options + 108, options + 112),
            _ => return None,
        };
        if u32_at(data, count_at)? < 3 {
            return None;
        }
        let table = options + u16_at(data, pe + 20)?;
        let sections = (0..u16_at(data, pe + 6)?)
            .map_while(|i| {
                let at = table + i * 40;
                Some([u32_at(data, at + 8)?, u32_at(data, at + 12)?, u32_at(data, at + 16)?, u32_at(data, at + 20)?])
            })
            .collect();
        Some(Self { data, sections, realign: u32_at(data, options + 36)? >= 0x200, directory: directories + 16 })
    }

    fn file_offset(&self, va: u32) -> Option<usize> {
        let mapped = self.sections.iter().find_map(|&[_, start, size, raw]| {
            let offset = va.checked_sub(start)?;
            let raw = if self.realign { raw - raw % 0x200 } else { raw };
            if offset < size {
                raw.checked_add(offset)
            } else {
                None
            }
        });
        let first = self.sections.iter().map(|s| s[1]).min();
        let offset = mapped.or_else(|| first.filter(|&f| va < f).map(|_| va))? as usize;
        (offset < self.data.len()).then_some(offset)
    }
}

struct Walk<'a> {
    program: &'a Program<'a>,
    tree: &'a [u8],
    left: usize,
}

impl Walk<'_> {
    fn spend(&mut self, work: usize) -> Option<()> {
        self.left = self.left.checked_sub(work)?;
        Some(())
    }

    fn entries(&self, table: usize) -> Vec<(u32, u32)> {
        let count = u16_at(self.tree, table + 12).unwrap_or(0) + u16_at(self.tree, table + 14).unwrap_or(0);
        let Some(all) = self.tree.get(table + 16..table + 16 + count * 8) else { return vec![] };
        all.as_chunks::<8>()
            .0
            .iter()
            .map(|e| (u32::from_le_bytes([e[0], e[1], e[2], e[3]]), u32::from_le_bytes([e[4], e[5], e[6], e[7]])))
            .collect()
    }

    fn name_cost(&self, name: u32) -> usize {
        if name & SUBDIR == 0 {
            return 0;
        }
        u16_at(self.tree, (name & !SUBDIR) as usize).unwrap_or(0) / 8
    }

    fn resources(&mut self) -> Option<()> {
        for (kind, types) in self.entries(0) {
            self.spend(1)?;
            if types & SUBDIR == 0 {
                continue;
            }
            for (name, ids) in self.entries((types & !SUBDIR) as usize) {
                self.spend(1)?;
                if ids & SUBDIR == 0 {
                    continue;
                }
                let leaves = self.entries((ids & !SUBDIR) as usize);
                self.spend(leaves.len())?;
                let names = self.name_cost(kind) + self.name_cost(name);
                for (language, leaf) in leaves {
                    if leaf & SUBDIR != 0 {
                        continue;
                    }
                    let Some(va) = u32_at(self.tree, leaf as usize) else { continue };
                    let cost = 1 + self.program.sections.len() + names + self.name_cost(language);
                    self.spend(cost)?;
                    if kind == VERSION_TYPE {
                        if let Some(at) = self.program.file_offset(va) {
                            self.version(at)?;
                        }
                    }
                }
            }
        }
        Some(())
    }

    fn block(&self, at: usize, key: &str) -> Option<usize> {
        let data = self.program.data;
        let length = u16_at(data, at)?;
        let mut wanted = key.encode_utf16().chain([0]).enumerate();
        wanted.all(|(i, c)| u16_at(data, at + HEADER + i * 2) == Some(usize::from(c))).then_some(length)
    }

    fn version(&mut self, start: usize) -> Option<()> {
        self.spend(16)?;
        let Some(length) = self.block(start, "VS_VERSION_INFO") else { return Some(()) };
        let end = start + length;
        let mut at = start + align(HEADER + 86);
        while let Some(length) = self.block(at, "VarFileInfo") {
            self.spend(if length == 0 { usize::MAX } else { 1 })?;
            at += align(length);
        }
        while at < end {
            let Some(length) = self.block(at, "StringFileInfo") else { break };
            self.spend(if length == 0 { usize::MAX } else { 1 })?;
            self.tables(at, align(length))?;
            at += align(length);
        }
        Some(())
    }

    fn tables(&mut self, start: usize, length: usize) -> Option<()> {
        let mut at = start + align(HEADER + 30);
        while at < start + length {
            let Some(length) = u16_at(self.program.data, at) else { break };
            let Some(text) = self.program.data.get(at + HEADER..) else { break };
            self.spend(if length == 0 { usize::MAX } else { 1 })?;
            let pairs = text.as_chunks::<2>().0;
            let key = pairs.iter().take(self.left).position(|p| *p == [0, 0]).unwrap_or(pairs.len());
            self.spend(key + length / 4)?;
            at += align(length);
        }
        Some(())
    }
}

fn hostile(program: &Program<'_>) -> Option<bool> {
    let start = program.file_offset(u32_at(program.data, program.directory)?)?;
    let size = u32_at(program.data, program.directory + 4)? as usize;
    let tree = program.data.get(start..start.checked_add(size)?)?;
    Some(Walk { program, tree, left: MAX_WORK }.resources().is_none())
}

pub fn tame(data: &[u8]) -> Cow<'_, [u8]> {
    let Some(program) = Program::open(data).filter(|p| hostile(p) == Some(true)) else {
        return Cow::Borrowed(data);
    };
    let mut copy = data.to_vec();
    copy[program.directory..program.directory + 8].fill(0);
    Cow::Owned(copy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::yara::YaraRules;
    use std::time::{Duration, Instant};

    const TREE: usize = 0x400;

    fn program(tree: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; TREE];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c] = 0x80;
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d[0x84..0x88].copy_from_slice(&[0x64, 0x86, 1, 0]);
        d[0x94] = 240;
        let options = 0x98;
        d[options..options + 2].copy_from_slice(&[0x0b, 2]);
        d[options + 36..options + 40].copy_from_slice(&0x200u32.to_le_bytes());
        d[options + 108] = 16;
        let size = tree.len() as u32;
        for (at, value) in [(128, 0x1000), (132, size), (248, size), (252, 0x1000), (256, size), (260, TREE as u32)] {
            d[options + at..options + at + 4].copy_from_slice(&u32::to_le_bytes(value));
        }
        d.extend_from_slice(tree);
        d
    }

    fn table(entries: &[(u32, u32)]) -> Vec<u8> {
        let mut t = vec![0; 14];
        t.extend((entries.len() as u16).to_le_bytes());
        t.extend(entries.iter().flat_map(|(a, b)| [a.to_le_bytes(), b.to_le_bytes()].concat()));
        t
    }

    fn version(length: u16) -> Vec<u8> {
        let mut tree = [table(&[(16, SUBDIR | 24)]), table(&[(1, SUBDIR | 48)]), table(&[(9, 72)])].concat();
        tree.extend([0x1058u32, 0x200, 0, 0].iter().flat_map(|n| n.to_le_bytes()));
        let text = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let mut info = [&[0, 2, 0, 0, 0, 0][..], &text("VS_VERSION_INFO")].concat();
        info.resize(92, 0);
        info.extend(length.to_le_bytes());
        info.extend([0; 4]);
        info.extend(text("VarFileInfo"));
        tree.extend(info);
        tree.resize(0x400, 0);
        tree
    }

    fn check(tree: &[u8], bad: bool) {
        let data = program(tree);
        assert_eq!(matches!(tame(&data), Cow::Owned(_)), bad);
        let rules =
            "import \"pe\"\nrule A { condition: pe.number_of_sections == 1 and pe.number_of_resources < 99999 }";
        let set = YaraRules::compile(rules).unwrap();
        let started = Instant::now();
        assert!(set.scan(&data).is_some(), "the rest of the program is still checked");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn resource_tables_that_point_at_themselves_are_hidden() {
        check(&table(&vec![(1, SUBDIR); 2000]), true);
        check(
            &[table(&[(1, SUBDIR | 24)]), table(&[(1, SUBDIR | 48)]), table(&[(9, 72)]), vec![0; 64]].concat(),
            false,
        );
    }

    #[test]
    fn version_blocks_without_a_length_are_hidden() {
        check(&version(0), true);
        check(&version(40), false);
    }

    #[cfg(windows)]
    #[test]
    fn real_programs_are_left_alone() {
        for name in ["notepad.exe", "shell32.dll", "imageres.dll", "kernel32.dll", "mshtml.dll", "cmd.exe"] {
            let Ok(data) = std::fs::read(std::path::Path::new(r"C:\Windows\System32").join(name)) else { continue };
            assert!(matches!(tame(&data), Cow::Borrowed(_)), "{name}");
        }
    }
}
