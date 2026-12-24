use crate::detection::hashdb::{clean_family, parse_sha256, Entry, THREATFOX, URLHAUS};
use crate::util::next_line;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::io::{BufReader, Read, Seek};
use std::sync::Arc;

const MAX_LINE: usize = 64 * 1024;
const CONFIRMED: u32 = 75;
const TEXT_TYPES: &[&str] = &["html", "txt", "unknown"];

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
    let mut reader = BufReader::new(reader);
    let mut raw = Vec::new();
    while next_line(&mut reader, &mut raw, MAX_LINE)? {
        let line = String::from_utf8_lossy(&raw);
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

#[derive(Debug, Default)]
pub struct ThreatFox {
    pub confirmed: Vec<Entry>,
    pub unsure: Vec<Entry>,
}

fn named(source: &str, raw: &str, sha: &[u8; 32]) -> Arc<str> {
    let name = clean_family(raw);
    if name.is_empty() {
        Arc::from(format!("{source}{}", hex::encode(&sha[..6])))
    } else {
        Arc::from(format!("{source}{name}"))
    }
}

fn threatfox_csv<R: Read>(reader: R, out: &mut ThreatFox) -> Result<bool> {
    let mut cols: Option<(usize, usize, Option<usize>, Option<usize>)> = None;
    let mut reader = BufReader::new(reader);
    let mut raw = Vec::new();
    while next_line(&mut reader, &mut raw, MAX_LINE)? {
        let line = String::from_utf8_lossy(&raw);
        let line = line.trim();
        let Some((value, kind, family, confidence)) = cols else {
            if line.contains("ioc_value") {
                let f = split_csv(line.trim_start_matches('#').trim());
                let find = |name: &str| f.iter().position(|c| c.eq_ignore_ascii_case(name));
                if let (Some(v), Some(k)) = (find("ioc_value"), find("ioc_type")) {
                    cols = Some((v, k, find("malware_printable"), find("confidence_level")));
                }
            }
            continue;
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f = split_csv(line);
        if !f.get(kind).is_some_and(|k| k.eq_ignore_ascii_case("sha256_hash")) {
            continue;
        }
        let Some(sha) = f.get(value).and_then(|v| parse_sha256(v)) else { continue };
        let text = |i: Option<usize>| i.and_then(|i| f.get(i)).map(String::as_str).unwrap_or("");
        let entry = Entry { sha256: sha, family: named(THREATFOX, text(family), &sha) };
        if text(confidence).parse::<u32>().is_ok_and(|c| c >= CONFIRMED) {
            out.confirmed.push(entry);
        } else {
            out.unsure.push(entry);
        }
    }
    Ok(cols.is_some())
}

pub fn parse_threatfox(data: &[u8]) -> Result<ThreatFox> {
    let mut out = ThreatFox::default();
    let mut known = false;
    if data.starts_with(b"PK\x03\x04") {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(data)).context("opening the ThreatFox zip")?;
        for i in 0..zip.len() {
            let file = zip.by_index(i)?;
            if file.is_file() {
                known |= threatfox_csv(file, &mut out)?;
            }
        }
    } else {
        known = threatfox_csv(data, &mut out)?;
    }
    anyhow::ensure!(known, "the ThreatFox list has an unknown layout");
    Ok(out)
}

#[derive(serde::Deserialize)]
struct Payloads {
    query_status: String,
    #[serde(default)]
    payloads: Option<Vec<Payload>>,
}

#[derive(serde::Deserialize)]
struct Payload {
    sha256_hash: Option<String>,
    file_type: Option<String>,
    signature: Option<String>,
}

pub fn parse_urlhaus(data: &[u8]) -> Result<Vec<Entry>> {
    let parsed: Payloads = serde_json::from_slice(data).context("reading the URLhaus list")?;
    match parsed.query_status.as_str() {
        "ok" => {}
        "no_results" => return Ok(vec![]),
        other => anyhow::bail!("URLhaus answered {other}"),
    }
    Ok(parsed
        .payloads
        .unwrap_or_default()
        .iter()
        .filter(|p| !p.file_type.as_deref().is_some_and(|t| TEXT_TYPES.iter().any(|x| t.eq_ignore_ascii_case(x))))
        .filter_map(|p| {
            let sha = parse_sha256(p.sha256_hash.as_deref()?)?;
            Some(Entry { sha256: sha, family: named(URLHAUS, p.signature.as_deref().unwrap_or(""), &sha) })
        })
        .collect())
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
    fn reads_only_file_hashes_from_threatfox() {
        let csv = format!(
            "################\n# ThreatFox IOCs\n# \"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\"threat_type\",\"fk_malware\",\"malware_alias\",\"malware_printable\",\"last_seen_utc\",\"confidence_level\"\n\"2026-12-20\", \"1\", \"{SHA_A}\", \"sha256_hash\", \"payload\", \"win.x\", \"None\", \"Lumma Stealer\", \"\", \"100\"\n\"2026-12-20\", \"2\", \"{SHA_B}\", \"sha256_hash\", \"payload\", \"win.y\", \"None\", \"Remcos\", \"\", \"50\"\n\"2026-12-20\", \"3\", \"http://a.test/{SHA_B}\", \"url\", \"payload\", \"win.y\", \"None\", \"Remcos\", \"\", \"100\"\n# Number of entries: 3\n"
        );
        let t = parse_threatfox(csv.as_bytes()).unwrap();
        assert_eq!((t.confirmed.len(), t.unsure.len()), (1, 1));
        assert_eq!(&*t.confirmed[0].family, "ThreatFox.LummaStealer");
        assert_eq!(&*t.unsure[0].family, "ThreatFox.Remcos");
        assert!(parse_threatfox(b"<html>login</html>").is_err());
    }

    #[test]
    fn reads_urlhaus_payloads_and_skips_web_pages() {
        let json = format!(
            r#"{{"query_status":"ok","payloads":[{{"sha256_hash":"{SHA_A}","file_type":"exe","signature":null}},{{"sha256_hash":"{SHA_B}","file_type":"html","signature":"Mozi"}}]}}"#
        );
        let e = parse_urlhaus(json.as_bytes()).unwrap();
        assert_eq!(e.len(), 1);
        assert!(e[0].family.starts_with("URLhaus."));
        assert!(parse_urlhaus(br#"{"query_status":"no_results"}"#).unwrap().is_empty());
        assert!(parse_urlhaus(br#"{"query_status":"unknown_auth_key"}"#).is_err());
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
