use crate::util::{read_json, write_atomic, write_json_atomic};
use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CHROME_SEED: &[u8] = include_bytes!("chrome-seed.tsv.gz");
const VSCODE_SEED: &[u8] = include_bytes!("vscode-seed.tsv.gz");

pub const CHROME_URL: &str =
    "https://raw.githubusercontent.com/toborrm9/malicious_extension_sentry/main/malicious_extensions_detailed.csv";
pub const VSCODE_URL: &str = "https://raw.githubusercontent.com/microsoft/vsmarketplace/main/RemovedPackages.md";

const CHROME_FILE: &str = "chrome-known-bad.tsv";
const VSCODE_FILE: &str = "vscode-known-bad.tsv";
const STATE_FILE: &str = "lists.json";
const MAX_DOWNLOAD: u64 = 32 * 1024 * 1024;
const MIN_ENTRIES: usize = 100;

const CHROME_CRITICAL: &[&str] =
    &["malware", "spyware", "search hijacking", "adware", "bundling unwanted software", "data exfiltration"];
const VSCODE_KEEP: &[&str] = &[
    "malware",
    "untrustworthy",
    "impersonation",
    "typo-squatting",
    "potentially malicious",
    "spam / malware",
    "impersonation, malware",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bad {
    pub reason: String,
    pub name: String,
    pub critical: bool,
    pub list: &'static str,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ListState {
    pub updated_unix: u64,
    pub chrome: usize,
    pub vscode: usize,
    pub last_error: Option<String>,
}

#[derive(Debug, Default)]
pub struct KnownBad {
    chrome: HashMap<String, Bad>,
    vscode: HashMap<String, Bad>,
    pub state: ListState,
}

pub const CHROME_LIST: &str = "MalExt Sentry";
pub const VSCODE_LIST: &str = "VS Marketplace removed packages";

fn gunzip(data: &[u8]) -> String {
    let mut out = String::new();
    let _ = GzDecoder::new(data).read_to_string(&mut out);
    out
}

pub fn chrome_critical(reason: &str) -> bool {
    CHROME_CRITICAL.contains(&reason.trim().to_ascii_lowercase().as_str())
}

fn parse_tsv(text: &str, list: &'static str, critical: fn(&str) -> bool) -> HashMap<String, Bad> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split('\t');
        let (Some(id), Some(reason)) = (parts.next(), parts.next()) else { continue };
        let id = id.trim().to_ascii_lowercase();
        if id.is_empty() {
            continue;
        }
        let name = parts.next().unwrap_or("").trim().to_string();
        let reason = reason.trim().to_string();
        out.insert(id, Bad { critical: critical(&reason), reason, name, list });
    }
    out
}

fn always(_: &str) -> bool {
    true
}

pub fn dir(db: &Path) -> PathBuf {
    db.join("extensions")
}

impl KnownBad {
    pub fn seed() -> Self {
        Self {
            chrome: parse_tsv(&gunzip(CHROME_SEED), CHROME_LIST, chrome_critical),
            vscode: parse_tsv(&gunzip(VSCODE_SEED), VSCODE_LIST, always),
            state: ListState::default(),
        }
    }

    pub fn load(db: &Path) -> Self {
        let mut kb = Self::seed();
        let d = dir(db);
        if let Ok(text) = std::fs::read_to_string(d.join(CHROME_FILE)) {
            kb.chrome.extend(parse_tsv(&text, CHROME_LIST, chrome_critical));
        }
        if let Ok(text) = std::fs::read_to_string(d.join(VSCODE_FILE)) {
            kb.vscode.extend(parse_tsv(&text, VSCODE_LIST, always));
        }
        kb.state = read_json(&d.join(STATE_FILE)).unwrap_or_default();
        kb
    }

    pub fn chrome(&self, id: &str) -> Option<&Bad> {
        self.chrome.get(&id.to_ascii_lowercase())
    }

    pub fn vscode(&self, id: &str) -> Option<&Bad> {
        self.vscode.get(&id.to_ascii_lowercase())
    }

    pub fn counts(&self) -> (usize, usize) {
        (self.chrome.len(), self.vscode.len())
    }

    #[cfg(test)]
    pub fn insert_chrome(&mut self, id: &str, reason: &str) {
        self.chrome.insert(
            id.to_string(),
            Bad { reason: reason.into(), name: String::new(), critical: chrome_critical(reason), list: CHROME_LIST },
        );
    }

    #[cfg(test)]
    pub fn insert_vscode(&mut self, id: &str, reason: &str) {
        self.vscode.insert(
            id.to_ascii_lowercase(),
            Bad { reason: reason.into(), name: String::new(), critical: true, list: VSCODE_LIST },
        );
    }
}

pub fn stale(db: &Path, hours: u64) -> bool {
    let d = dir(db);
    if !d.join(CHROME_FILE).is_file() || !d.join(VSCODE_FILE).is_file() {
        return true;
    }
    let st: ListState = read_json(&d.join(STATE_FILE)).unwrap_or_default();
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    now.saturating_sub(st.updated_unix) >= hours.max(1) * 3600
}

pub fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c == '\t' || c == '\r' || c == '\n' { ' ' } else { c }).collect::<String>().trim().to_string()
}

pub fn parse_chrome_csv(text: &str) -> Vec<(String, String, String)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines();
    let Some(header) = lines.next() else { return vec![] };
    let cols: Vec<String> = split_csv(header).into_iter().map(|c| c.trim().to_ascii_lowercase()).collect();
    let col = |name: &str| cols.iter().position(|c| c == name);
    let (Some(id_col), Some(reason_col)) = (col("extension_id"), col("reason")) else { return vec![] };
    let name_col = col("name");
    let mut out = Vec::new();
    for line in lines {
        let fields = split_csv(line);
        let Some(id) = fields.get(id_col).map(|s| s.trim().to_ascii_lowercase()) else { continue };
        if !super::enumerate::is_chrome_id(&id) {
            continue;
        }
        let reason = fields.get(reason_col).map(|s| clean(s)).filter(|s| !s.is_empty());
        let name = name_col.and_then(|i| fields.get(i)).map(|s| clean(s)).unwrap_or_default();
        out.push((id, reason.unwrap_or_else(|| "Listed as malicious".into()), name));
    }
    out
}

pub fn parse_removed_packages(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cells: Vec<&str> = line.trim().trim_matches('|').split('|').map(str::trim).collect();
        if cells.len() < 3 {
            continue;
        }
        let (id, kind) = (cells[0], cells[2]);
        if !id.contains('.') || id.contains(' ') || id.starts_with('-') {
            continue;
        }
        if VSCODE_KEEP.contains(&kind.to_ascii_lowercase().as_str()) {
            out.push((id.to_ascii_lowercase(), kind.to_string()));
        }
    }
    out
}

fn fetch(agent: &ureq::Agent, url: &str) -> Result<String> {
    let resp = agent.get(url).call().with_context(|| format!("downloading {url}"))?;
    let mut body = String::new();
    resp.into_reader().take(MAX_DOWNLOAD).read_to_string(&mut body)?;
    Ok(body)
}

pub fn refresh(db: &Path) -> Result<ListState> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(60)).build();
    let d = dir(db);
    std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    let mut st: ListState = read_json(&d.join(STATE_FILE)).unwrap_or_default();
    let result = (|| -> Result<(usize, usize)> {
        let chrome = parse_chrome_csv(&fetch(&agent, CHROME_URL)?);
        let vscode = parse_removed_packages(&fetch(&agent, VSCODE_URL)?);
        if chrome.len() < MIN_ENTRIES || vscode.len() < MIN_ENTRIES {
            bail!(
                "the downloaded lists look incomplete ({} and {} entries); keeping the old ones",
                chrome.len(),
                vscode.len()
            );
        }
        let chrome_text: String = chrome.iter().map(|(id, r, n)| format!("{id}\t{r}\t{n}\n")).collect();
        let vscode_text: String = vscode.iter().map(|(id, r)| format!("{id}\t{r}\n")).collect();
        write_atomic(&d.join(CHROME_FILE), chrome_text.as_bytes())?;
        write_atomic(&d.join(VSCODE_FILE), vscode_text.as_bytes())?;
        Ok((chrome.len(), vscode.len()))
    })();
    match result {
        Ok((c, v)) => {
            st = ListState {
                updated_unix: chrono::Utc::now().timestamp().max(0) as u64,
                chrome: c,
                vscode: v,
                last_error: None,
            };
            write_json_atomic(&d.join(STATE_FILE), &st)?;
            Ok(st)
        }
        Err(e) => {
            st.last_error = Some(format!("{e:#}"));
            let _ = write_json_atomic(&d.join(STATE_FILE), &st);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_lists_load() {
        let kb = KnownBad::seed();
        let (c, v) = kb.counts();
        assert!(c >= 1000, "{c}");
        assert!(v >= 1000, "{v}");
    }

    #[test]
    fn parses_the_malext_csv() {
        let csv = "\u{feff}extension_id,name,reason,source,insert_date_fmt\n\
                   aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,\"Free VPN, fast\",Malware,Store,2026-01-01\n\
                   bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,\"Say \"\"hi\"\"\",Policy Violation,Store,2026-01-02\n\
                   not-an-id,x,Malware,y,z\n";
        let rows = parse_chrome_csv(csv);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], ("a".repeat(32), "Malware".to_string(), "Free VPN, fast".to_string()));
        assert_eq!(rows[1].2, "Say \"hi\"");
        assert!(chrome_critical(&rows[0].1));
        assert!(!chrome_critical(&rows[1].1));
    }

    #[test]
    fn parses_removed_packages() {
        let md = "| Extension Identifier | Removal Date | Type |\n|---|---|---|\n\
                  | Evil.Theme | 1/1/2026 | Malware |\n| some.spam | 1/1/2026 | Spam |\n\
                  | fake.python | 2/2/2026 |  Impersonation |\n";
        let rows = parse_removed_packages(md);
        assert_eq!(rows, vec![("evil.theme".into(), "Malware".into()), ("fake.python".into(), "Impersonation".into())]);
    }

    #[test]
    fn cached_lists_extend_the_seed() {
        let db = tempfile::tempdir().unwrap();
        let d = dir(db.path());
        std::fs::create_dir_all(&d).unwrap();
        let id = "c".repeat(32);
        std::fs::write(d.join(CHROME_FILE), format!("{id}\tSpyware\tSneaky\n")).unwrap();
        std::fs::write(d.join(VSCODE_FILE), "bad.ext\tMalware\n").unwrap();
        let kb = KnownBad::load(db.path());
        let bad = kb.chrome(&id.to_ascii_uppercase()).unwrap();
        assert!(bad.critical);
        assert_eq!(bad.name, "Sneaky");
        assert!(kb.vscode("Bad.Ext").is_some());
        assert!(stale(db.path(), 168));
    }
}
