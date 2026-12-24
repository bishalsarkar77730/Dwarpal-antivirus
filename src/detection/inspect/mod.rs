pub mod apk;
pub mod app;
pub mod arsc;
pub mod axml;
pub mod cert;
pub mod office;
pub mod ole;
pub mod picture;
#[cfg(test)]
pub mod samples;
pub mod vba;

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Office,
    Android,
    Picture,
}

impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Kind::Office => 1,
            Kind::Android => 2,
            Kind::Picture => 3,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        [Kind::Office, Kind::Android, Kind::Picture].into_iter().find(|k| k.code() == code)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileChecksConfig {
    pub office: bool,
    pub android: bool,
}

impl Default for FileChecksConfig {
    fn default() -> Self {
        Self { office: true, android: true }
    }
}

pub trait Source: Read + Seek {}

impl<T: Read + Seek> Source for T {}

pub trait Facts: Serialize + DeserializeOwned {
    const KIND: Kind;

    fn read<R: Read + Seek>(input: R) -> Result<Self>;

    fn tidy(&mut self);
}

fn pack<F: Facts, R: Read + Seek>(input: R) -> Result<Vec<u8>> {
    let mut facts = F::read(input)?;
    facts.tidy();
    Ok(serde_json::to_vec(&facts)?)
}

pub fn facts_json<R: Read + Seek>(kind: Kind, input: R) -> Result<Vec<u8>> {
    match kind {
        Kind::Office => pack::<office::Document, R>(input),
        Kind::Android => pack::<apk::App, R>(input),
        Kind::Picture => pack::<picture::Codes, R>(input),
    }
}

pub fn extension(name: &str) -> String {
    let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
    leaf.rsplit_once('.').map(|(_, e)| e.trim().to_ascii_lowercase()).unwrap_or_default()
}

pub fn clean(text: &str, limit: usize) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    let shown: String = text.chars().filter(|c| !hidden(*c) || c.is_whitespace()).take(limit).collect();
    shown.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

pub(crate) fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u32_at(data, at)?) | (u64::from(u32_at(data, at.checked_add(4)?)?) << 32))
}

pub(crate) fn utf16(data: &[u8], limit: usize) -> String {
    let units = data.as_chunks::<2>().0.iter().take(limit).map(|b| u16::from_le_bytes([b[0], b[1]]));
    char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).collect()
}

pub(crate) fn has(data: &[u8], what: &[u8]) -> bool {
    find(data, what, 0).is_some()
}

pub(crate) fn find(data: &[u8], what: &[u8], from: usize) -> Option<usize> {
    if what.is_empty() || from >= data.len() {
        return None;
    }
    let first = what[0];
    let mut at = from;
    while at + what.len() <= data.len() {
        let next = data[at..].iter().position(|b| *b == first)? + at;
        if data[next..].starts_with(what) {
            return Some(next);
        }
        at = next + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_have_stable_codes() {
        for k in [Kind::Office, Kind::Android, Kind::Picture] {
            assert_eq!(Kind::from_code(k.code()), Some(k));
        }
        assert_eq!(Kind::from_code(0), None);
        assert_eq!(Kind::from_code(9), None);
    }

    #[test]
    fn text_from_files_is_made_plain() {
        assert_eq!(clean("  SBI\n\u{202e}KYC\u{200b}  app ", 50), "SBI KYC app");
        assert_eq!(clean("abcdef", 3), "abc");
        assert_eq!(extension("C:\\x\\Bill.PDF.ApK"), "apk");
        assert_eq!(extension("none"), "");
    }

    #[test]
    fn reads_outside_the_data_give_nothing() {
        assert_eq!(u16_at(&[1, 2], 0), Some(0x0201));
        assert_eq!(u16_at(&[1, 2], 1), None);
        assert_eq!(u32_at(&[1, 2, 3, 4], usize::MAX), None);
        assert_eq!(u64_at(&[1, 0, 0, 0, 1, 0, 0, 0], 0), Some(0x1_0000_0001));
        assert_eq!(find(b"aabab", b"bab", 0), Some(2));
        assert_eq!(find(b"aabab", b"bab", 3), None);
        assert_eq!(find(b"", b"a", 0), None);
    }
}
