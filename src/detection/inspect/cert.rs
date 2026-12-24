use super::{u32_at, u64_at};
use std::io::{Read, Seek, SeekFrom};

const MAX_BLOCK: u64 = 4 * 1024 * 1024;
const BLOCK_NAME: &[u8] = b"APK Sig Block 42";
const V2: u32 = 0x7109_871a;
const V3: u32 = 0xf053_68c0;
const V31: u32 = 0x1b93_ad61;
const NAME_PARTS: [[u8; 3]; 3] = [[0x55, 4, 3], [0x55, 4, 10], [0x55, 4, 6]];

fn next<'a>(data: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let tag = *data.first()?;
    let first = usize::from(*data.get(1)?);
    let (len, from) = if first < 0x80 {
        (first, 2)
    } else {
        let count = first & 0x7f;
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = data.get(2..2 + count)?;
        (bytes.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b)), 2 + count)
    };
    let end = from.checked_add(len)?;
    let body = data.get(from..end)?;
    *data = &data[end..];
    Some((tag, body))
}

fn expect<'a>(data: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    next(data).filter(|(t, _)| *t == tag).map(|(_, body)| body)
}

pub fn signer_in_pkcs7(data: &[u8]) -> Option<String> {
    let mut all = data;
    let mut info = expect(&mut all, 0x30)?;
    expect(&mut info, 0x06)?;
    let mut wrapped = expect(&mut info, 0xa0)?;
    let mut signed = expect(&mut wrapped, 0x30)?;
    expect(&mut signed, 0x02)?;
    expect(&mut signed, 0x31)?;
    expect(&mut signed, 0x30)?;
    subject(expect(&mut signed, 0xa0)?)
}

pub fn subject(certificate: &[u8]) -> Option<String> {
    let mut all = certificate;
    let mut outer = expect(&mut all, 0x30)?;
    let mut body = expect(&mut outer, 0x30)?;
    let (tag, _) = next(&mut body)?;
    if tag == 0xa0 {
        expect(&mut body, 0x02)?;
    }
    for _ in 0..3 {
        expect(&mut body, 0x30)?;
    }
    name(expect(&mut body, 0x30)?)
}

fn name(mut parts: &[u8]) -> Option<String> {
    let mut out: Vec<(usize, String)> = Vec::new();
    for _ in 0..40 {
        let Some((0x31, mut set)) = next(&mut parts) else { break };
        let Some(mut pair) = expect(&mut set, 0x30) else { continue };
        let (Some(id), Some((kind, text))) = (expect(&mut pair, 0x06), next(&mut pair)) else { continue };
        let Some(rank) = NAME_PARTS.iter().position(|k| id == k.as_slice()) else { continue };
        let text = &text[..text.len().min(200)];
        let text = if kind == 0x1e {
            let swapped: Vec<u8> = text.as_chunks::<2>().0.iter().flat_map(|b| [b[1], b[0]]).collect();
            super::utf16(&swapped, 100)
        } else {
            String::from_utf8_lossy(text).into_owned()
        };
        out.push((rank, super::clean(&text, 100)));
    }
    out.retain(|(_, t)| !t.is_empty());
    out.sort_by_key(|(rank, _)| *rank);
    out.dedup_by(|a, b| a.1 == b.1);
    let list: Vec<String> = out.into_iter().map(|(_, t)| t).collect();
    (!list.is_empty()).then(|| list.join(", "))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Block {
    pub present: bool,
    pub signer: Option<String>,
}

pub fn block<R: Read + Seek>(input: &mut R) -> Block {
    match raw_block(input) {
        Some(data) => Block { present: true, signer: signer_in_block(&data) },
        None => Block::default(),
    }
}

fn raw_block<R: Read + Seek>(input: &mut R) -> Option<Vec<u8>> {
    let size = input.seek(SeekFrom::End(0)).ok()?;
    let tail_from = size.saturating_sub(66_000);
    let tail = read(input, tail_from, size - tail_from)?;
    let mut end = tail.len().checked_sub(22)?;
    while !tail[end..].starts_with(b"PK\x05\x06") {
        end = end.checked_sub(1)?;
    }
    let directory = u64::from(u32_at(&tail, end + 16)?);
    let foot = read(input, directory.checked_sub(24)?, 24)?;
    if &foot[8..] != BLOCK_NAME {
        return None;
    }
    let len = u64_at(&foot, 0)?;
    if !(24..=MAX_BLOCK).contains(&len) {
        return Some(Vec::new());
    }
    read(input, directory.checked_sub(len)?, len - 24)
}

fn read<R: Read + Seek>(input: &mut R, from: u64, len: u64) -> Option<Vec<u8>> {
    input.seek(SeekFrom::Start(from)).ok()?;
    let mut out = Vec::new();
    input.take(len).read_to_end(&mut out).ok()?;
    (out.len() as u64 == len).then_some(out)
}

fn signer_in_block(data: &[u8]) -> Option<String> {
    let mut at = 0;
    for _ in 0..64 {
        let len = usize::try_from(u64_at(data, at)?).ok()?;
        let id = u32_at(data, at + 8)?;
        let end = at.checked_add(8)?.checked_add(len)?;
        if matches!(id, V2 | V3 | V31) {
            let mut signers = part(data.get(at + 12..end)?)?;
            let mut signed = shift(&mut signers).and_then(part)?;
            shift(&mut signed)?;
            let mut certificates = shift(&mut signed)?;
            return subject(shift(&mut certificates)?);
        }
        at = end;
    }
    None
}

fn part(data: &[u8]) -> Option<&[u8]> {
    let mut data = data;
    shift(&mut data)
}

fn shift<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let end = (u32_at(data, 0)? as usize).checked_add(4)?;
    let body = data.get(4..end)?;
    *data = &data[end..];
    Some(body)
}

pub fn is_debug(signer: &str) -> bool {
    signer.to_lowercase().contains("android debug")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::inspect::samples::{cert as build, zipped};
    use std::io::Cursor;

    #[test]
    fn signer_names_are_read() {
        assert_eq!(signer_in_pkcs7(&build::pkcs7("Android Debug")).as_deref(), Some("Android Debug, IN"));
        assert!(is_debug("Android Debug, IN"));
        let zip = zipped(&[("a", vec![1; 50])]);
        assert_eq!(block(&mut Cursor::new(&zip)), Block::default());
        let signed = build::add_block(&zip, "Example Bank");
        let found = block(&mut Cursor::new(&signed));
        assert_eq!(found, Block { present: true, signer: Some("Example Bank, IN".into()) });
        assert!(zip::ZipArchive::new(Cursor::new(&signed)).unwrap().by_name("a").is_ok());
    }

    #[test]
    fn damaged_signatures_do_not_crash() {
        let data = build::pkcs7("Example");
        for i in 0..data.len() {
            let _ = signer_in_pkcs7(&data[..i]);
            let mut bad = data.clone();
            bad[i] ^= 0xff;
            let _ = signer_in_pkcs7(&bad);
        }
        let zip = zipped(&[("a", vec![1; 50])]);
        let signed = build::add_block(&zip, "Example");
        for i in 0..signed.len() {
            let mut bad = signed.clone();
            bad[i] ^= 0xff;
            let _ = block(&mut Cursor::new(&bad));
        }
    }
}
