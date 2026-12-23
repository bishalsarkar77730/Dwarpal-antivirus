use crate::detection::hashdb::{clean_family, parse_sha256, Entry};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Seek};
use std::sync::Arc;

fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

#[derive(Debug, Default)]
struct Columns {
    sha: Option<usize>,
    family: Option<usize>,
}

fn header(line: &str) -> Option<Columns> {
    let cols = split_csv(line.trim_start_matches('#').trim());
    let find = |names: &[&str]| cols.iter().position(|c| names.iter().any(|n| c.eq_ignore_ascii_case(n)));
    let sha = find(&["sha256_hash", "sha256"])?;
    Some(Columns { sha: Some(sha), family: find(&["signature", "malware_family", "family"]) })
}

fn any_sha(line: &str) -> Option<[u8; 32]> {
    line.split(|c: char| !c.is_ascii_hexdigit()).find(|t| t.len() == 64).and_then(parse_sha256)
}

pub fn parse_reader<R: Read>(reader: R, out: &mut Vec<Entry>, limit: usize) -> Result<usize> {
    let mut cols = Columns::default();
    let mut added = 0;
    let empty: Arc<str> = Arc::from("");
    let mut interned: HashMap<String, Arc<str>> = HashMap::new();
    let mut intern = |raw: &str| -> Arc<str> {
        let name = clean_family(raw);
        if name.is_empty() {
            return empty.clone();
        }
        if let Some(a) = interned.get(&name) {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(name.as_str());
        if interned.len() < 100_000 {
            interned.insert(name, a.clone());
        }
        a
    };
    for line in BufReader::new(reader).split(b'\n') {
        let line = line?;
        let line = String::from_utf8_lossy(&line);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || cols.sha.is_none() && line.to_ascii_lowercase().contains("sha256") {
            if let Some(h) = header(line) {
                cols = h;
            }
            continue;
        }
        let entry = match cols.sha {
            Some(i) => {
                let f = split_csv(line);
                f.get(i).and_then(|s| parse_sha256(s)).map(|sha| Entry {
                    sha256: sha,
                    family: intern(cols.family.and_then(|j| f.get(j)).map(String::as_str).unwrap_or("")),
                })
            }
            None => any_sha(line).map(|sha| Entry { sha256: sha, family: intern("") }),
        };
        if let Some(e) = entry {
            out.push(e);
            added += 1;
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(added)
}

pub fn parse_any<R: Read + Seek>(mut reader: R, out: &mut Vec<Entry>, limit: usize) -> Result<usize> {
    let mut magic = [0u8; 4];
    let n = reader.read(&mut magic)?;
    reader.rewind()?;
    if n == 4 && &magic == b"PK\x03\x04" {
        let mut zip = zip::ZipArchive::new(reader).context("opening hash feed zip")?;
        let mut added = 0;
        for i in 0..zip.len() {
            let file = zip.by_index(i)?;
            if file.is_file() {
                added += parse_reader(file, out, limit)?;
            }
        }
        Ok(added)
    } else {
        parse_reader(reader, out, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    const SHA_A: &str = "0000000000000000000000000000000000000000000000000000000000000abc";
    const SHA_B: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn parses_malwarebazaar_csv() {
        let csv = format!(
            "################\n# MalwareBazaar recent\n# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\",\"file_type_guess\",\"mime_type\",\"signature\",\"clamav\"\n\"2026-12-20 10:00:00\", \"{SHA_A}\", \"m\", \"s\", \"r\", \"a,b.exe\", \"exe\", \"application/x\", \"AgentTesla\", \"n/a\"\n\"2026-12-20 10:00:01\", \"{SHA_B}\", \"m\", \"s\", \"r\", \"c.exe\", \"exe\", \"application/x\", \"n/a\", \"n/a\"\n"
        );
        let mut out = vec![];
        assert_eq!(parse_any(Cursor::new(csv.into_bytes()), &mut out, 100).unwrap(), 2);
        assert_eq!(&*out[0].family, "AgentTesla");
        assert_eq!(hex::encode(out[0].sha256), SHA_A);
        assert_eq!(&*out[1].family, "");
    }

    #[test]
    fn parses_plain_lists_and_zips() {
        let txt = format!("# sha256 list\n{SHA_A}\n\nnot a hash\n{SHA_B}\n");
        let mut buf = Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            z.start_file("full_sha256.txt", zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(txt.as_bytes()).unwrap();
            z.finish().unwrap();
        }
        buf.set_position(0);
        let mut out = vec![];
        assert_eq!(parse_any(buf, &mut out, 100).unwrap(), 2);
        let mut out = vec![];
        assert_eq!(parse_any(Cursor::new(txt.into_bytes()), &mut out, 1).unwrap(), 1);
    }
}
