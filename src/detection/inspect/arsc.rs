use super::axml::Pool;
use super::{u16_at, u32_at};

const POOL: u16 = 0x0001;
const TABLE: u16 = 0x0002;
const PACKAGE: u16 = 0x0200;
const TYPE: u16 = 0x0201;
const MAX_HOPS: usize = 5;
const MAX_CHUNKS: usize = 200_000;

struct Chunks<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Iterator for Chunks<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let kind = u16_at(self.data, self.at)?;
        let size = u32_at(self.data, self.at + 4)? as usize;
        if size < 8 {
            return None;
        }
        let chunk = &self.data[self.at..self.data.len().min(self.at.saturating_add(size))];
        self.at += chunk.len();
        Some((kind, chunk))
    }
}

fn inside(chunk: &[u8]) -> Chunks<'_> {
    Chunks { data: chunk, at: usize::from(u16_at(chunk, 2).unwrap_or(8)).max(8) }
}

pub fn text(table: &[u8], id: u32) -> Option<String> {
    if u16_at(table, 0)? != TABLE {
        return None;
    }
    let pool = inside(table).find(|(k, _)| *k == POOL).and_then(|(_, c)| Pool::new(c))?;
    let mut id = id;
    for _ in 0..MAX_HOPS {
        match value(table, id)? {
            (0x03, index) => return pool.get(index),
            (0x01 | 0x07, next) => id = next,
            _ => return None,
        }
    }
    None
}

fn value(table: &[u8], id: u32) -> Option<(u8, u32)> {
    let mut other = None;
    let packages = inside(table).filter(|(k, c)| *k == PACKAGE && u32_at(c, 8) == Some(id >> 24));
    let types = packages.flat_map(|(_, c)| inside(c)).take(MAX_CHUNKS);
    for (_, c) in types.filter(|(k, c)| *k == TYPE && c.get(8).copied() == Some((id >> 16) as u8)) {
        let Some(found) = entry(c, (id & 0xffff) as usize) else { continue };
        if c.get(28..32).is_some_and(|language| language.iter().all(|b| *b == 0)) {
            return Some(found);
        }
        other = other.or(Some(found));
    }
    other
}

fn entry(chunk: &[u8], index: usize) -> Option<(u8, u32)> {
    let flags = *chunk.get(9)?;
    let count = u32_at(chunk, 12)? as usize;
    let table = usize::from(u16_at(chunk, 2)?);
    let offset = if flags & 1 != 0 {
        let slots = chunk.get(table..)?.as_chunks::<4>().0.iter().take(count);
        let slot = slots.into_iter().find(|s| usize::from(u16::from_le_bytes([s[0], s[1]])) == index)?;
        usize::from(u16::from_le_bytes([slot[2], slot[3]])) * 4
    } else if index >= count {
        return None;
    } else if flags & 2 != 0 {
        match u16_at(chunk, table + index * 2)? {
            u16::MAX => return None,
            n => usize::from(n) * 4,
        }
    } else {
        match u32_at(chunk, table + index * 4)? {
            u32::MAX => return None,
            n => n as usize,
        }
    };
    let at = (u32_at(chunk, 16)? as usize).checked_add(offset)?;
    let size = usize::from(u16_at(chunk, at)?);
    let kind = u16_at(chunk, at.checked_add(2)?)?;
    if kind & 8 != 0 {
        return Some(((kind >> 8) as u8, u32_at(chunk, at + 4)?));
    }
    if kind & 1 != 0 {
        return None;
    }
    let at = at + size.max(8);
    Some((*chunk.get(at + 3)?, u32_at(chunk, at + 4)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::inspect::samples::arsc as build;

    #[test]
    fn labels_come_from_the_default_language() {
        let table = build::table(&["Bank app", "Second"]);
        assert_eq!(text(&table, 0x7f01_0000).as_deref(), Some("Bank app"));
        assert_eq!(text(&table, 0x7f01_0001).as_deref(), Some("Second"));
        assert_eq!(text(&table, 0x7f01_0002), None);
        assert_eq!(text(&table, 0x7f02_0000), None);
        assert_eq!(text(&table, 0x0101_0000), None);
    }

    #[test]
    fn damaged_tables_do_not_crash() {
        let table = build::table(&["a", "b"]);
        for i in 0..table.len() {
            let _ = text(&table[..i], 0x7f01_0000);
            let mut bad = table.clone();
            bad[i] ^= 0xff;
            let _ = text(&bad, 0x7f01_0001);
        }
    }
}
