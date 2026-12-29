#[cfg(windows)]
pub mod register;
#[cfg(windows)]
pub mod server;

use crate::config::{Config, Home};
use crate::detection::scanner::{Scanner, Verdict};
use crate::protection::behavior::cmdline;
use crate::protection::behavior::rules;
use crate::util::{read_json, sha256_bytes, write_json_atomic};
use anyhow::Result;
use dwarpal_amsi::wire::Request;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ALERT_KIND: &str = "script";
const MAX_RULE_TEXT: usize = 1024 * 1024;
const CACHE_SLOTS: usize = 4096;
const FRESH_SECS: u64 = 5 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScriptsConfig {
    pub enabled: bool,
    pub block: bool,
}

impl Default for ScriptsConfig {
    fn default() -> Self {
        Self { enabled: true, block: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ruling {
    Clean,
    Note(String),
    Warn(String),
    Bad(String),
}

#[derive(Debug)]
pub struct Judge {
    scanner: Scanner,
    trusted: Vec<String>,
    cache: Mutex<HashMap<String, Ruling>>,
}

fn looks_wide(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(512) & !1];
    sample.len() >= 4 && {
        let pairs = sample.as_chunks::<2>().0;
        let ascii = pairs.iter().filter(|c| c[1] == 0 && c[0] != 0).count();
        ascii * 10 >= pairs.len() * 7
    }
}

pub fn plain(data: &[u8]) -> Cow<'_, [u8]> {
    let body = data.strip_prefix(&[0xff, 0xfe]).unwrap_or(data);
    if body.starts_with(b"MZ") || !(body.len() < data.len() || looks_wide(body)) {
        return Cow::Borrowed(data);
    }
    let units: Vec<u16> = body.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    Cow::Owned(String::from_utf16_lossy(&units).into_bytes())
}

fn shipped_with_windows(name: &str) -> bool {
    let path = Path::new(name);
    path.is_absolute() && !name.contains("..") && crate::platform::safepath::is_system_location(path)
}

fn rate(text: &str) -> Ruling {
    let parsed = cmdline::parse(text);
    let tamper = rules::defender_tamper(&parsed.dense);
    let cradle = rules::cradle(&parsed.words, &parsed.dense);
    if rules::snapshot_wipe(&parsed.words, &parsed.dense) {
        return Ruling::Bad("Script.DeletesRestorePoints".into());
    }
    if rules::script_scan_bypass(&parsed.dense) {
        return Ruling::Bad("Script.TurnsOffScriptScanning".into());
    }
    if cradle && tamper {
        return Ruling::Bad("Script.WeakensDefenderAndRunsDownload".into());
    }
    if tamper {
        return Ruling::Warn("It changes Microsoft Defender so that it protects less".into());
    }
    if cradle {
        return Ruling::Note("It downloads code and runs it".into());
    }
    Ruling::Clean
}

impl Judge {
    pub fn new(home: &Home, cfg: &Config) -> Result<Self> {
        Ok(Self {
            scanner: Scanner::new(home, cfg)?,
            trusted: cfg.trusted.iter().map(|t| t.to_lowercase()).collect(),
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn db_version(&self) -> u64 {
        self.scanner.db_version()
    }

    pub fn rule(&self, name: &str, content: &[u8]) -> Ruling {
        let sha = sha256_bytes(content);
        let shipped = shipped_with_windows(name);
        let excluded = Path::new(name).is_absolute() && self.scanner.is_user_excluded(Path::new(name));
        if excluded || self.trusted.contains(&sha) {
            return Ruling::Clean;
        }
        let key = format!("{sha}{}", u8::from(shipped));
        if let Some(r) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return r.clone();
        }
        let ruling = self.decide(name, content, shipped);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= CACHE_SLOTS {
            cache.clear();
        }
        cache.insert(key, ruling.clone());
        ruling
    }

    fn decide(&self, name: &str, content: &[u8], shipped: bool) -> Ruling {
        let text = plain(content);
        let label = Path::new(name).file_name().map_or_else(|| PathBuf::from("script"), PathBuf::from);
        let scanned = match self.scanner.scan_bytes(&label, &text) {
            Verdict::Malicious { threat } => return Ruling::Bad(threat),
            Verdict::Suspicious { score, reasons } if !shipped => {
                Ruling::Warn(format!("suspicious (score {score}): {}", reasons.join("; ")))
            }
            _ => Ruling::Clean,
        };
        if shipped || text.starts_with(b"MZ") {
            return scanned;
        }
        match rate(&String::from_utf8_lossy(&text[..text.len().min(MAX_RULE_TEXT)])) {
            Ruling::Clean => scanned,
            Ruling::Note(_) if scanned != Ruling::Clean => scanned,
            other => other,
        }
    }
}

pub fn describe(r: &Request) -> String {
    let app = r.app.split('_').next().unwrap_or_default().trim();
    let app = if app.is_empty() { "a program" } else { app };
    if r.name.trim().is_empty() {
        format!("Commands typed or generated in {app}")
    } else {
        r.name.clone()
    }
}

pub fn status_path(home: &Home) -> PathBuf {
    home.secure_path("scripts-status.json")
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Runtime {
    pub active: bool,
    pub message: String,
    pub updated_unix: u64,
    pub checked: u64,
    pub blocked: u64,
    pub warned: u64,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn save_runtime(home: &Home, rt: &mut Runtime) {
    rt.updated_unix = unix_now();
    if let Err(e) = write_json_atomic(&status_path(home), rt) {
        log::debug!("script scanning status not saved: {e:#}");
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub block: bool,
    pub registered: bool,
    pub registered_32: bool,
    pub active: bool,
    pub message: String,
    pub checked: u64,
    pub blocked: u64,
    pub warned: u64,
}

#[cfg(windows)]
fn connected() -> (bool, bool) {
    (register::registered(register::View::Native), register::registered(register::View::X86))
}

#[cfg(not(windows))]
fn connected() -> (bool, bool) {
    (false, false)
}

pub fn status(home: &Home, cfg: &Config) -> Status {
    let rt: Runtime = read_json(&status_path(home)).unwrap_or_default();
    let fresh = unix_now().saturating_sub(rt.updated_unix) <= FRESH_SECS;
    let (registered, registered_32) = connected();
    let message = if !cfg.scripts.enabled {
        "Off".to_string()
    } else if !registered {
        "Not connected to Windows. Run the Dwarpal installer again.".to_string()
    } else if !fresh {
        "Needs the Dwarpal service".to_string()
    } else {
        rt.message.clone()
    };
    Status {
        enabled: cfg.scripts.enabled,
        block: cfg.scripts.block,
        registered,
        registered_32,
        active: cfg.scripts.enabled && registered && fresh && rt.active,
        message,
        checked: rt.checked,
        blocked: rt.blocked,
        warned: rt.warned,
    }
}

pub fn guard(home: Home) {
    #[cfg(windows)]
    server::run(&home);
    #[cfg(not(windows))]
    let _ = home;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection::behavior::cmdline::hide;

    fn judge() -> (tempfile::TempDir, Judge) {
        let t = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(t.path().join("home"))).unwrap();
        let j = Judge::new(&home, &Config::default()).unwrap();
        (t, j)
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn wide_text_is_decoded_and_programs_are_left_alone() {
        assert_eq!(plain(&wide("Get-Date")).as_ref(), b"Get-Date");
        let mut bom = vec![0xff, 0xfe];
        bom.extend(wide("héllo"));
        assert_eq!(plain(&bom).as_ref(), "héllo".as_bytes());
        assert_eq!(plain(b"Get-Date; Get-Item").as_ref(), b"Get-Date; Get-Item");
        assert_eq!(plain(b"MZ\0\0\x01\0\x02\0").as_ref(), b"MZ\0\0\x01\0\x02\0");
        assert_eq!(plain(b"").as_ref(), b"");
        assert_eq!(plain(&[0xff, 0xfe, 0x41]).as_ref(), b"");
    }

    #[test]
    fn attacks_are_blocked_in_plain_and_wide_form() {
        let (_t, j) = judge();
        let wipe = hide!("vs·sad·min.exe De·lete Sha·dows /all /qu·iet");
        let bypass = hide!("$t.GetFi·eld('am·si'+'Init'+'Fai·led','NonPub·lic').Set·Value($null,$tr·ue)");
        let both =
            hide!("Set-Mp·Pref·erence -Dis·able·Real 1; I·E·X (New-Obj·ect Net.We·bCl·ient).Down·load·String('x')");
        for text in [&wipe, &bypass, &both] {
            assert!(matches!(j.rule("", text.as_bytes()), Ruling::Bad(_)), "{text}");
            assert!(matches!(j.rule(r"C:\Users\a\x.ps1", &wide(text)), Ruling::Bad(_)), "{text}");
        }
        let marker = ["DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE"].join("-");
        assert_eq!(j.rule("", &wide(&marker)), Ruling::Bad("Dwarpal.SelfTest".into()));
    }

    #[test]
    fn everyday_scripts_run() {
        let (_t, j) = judge();
        for text in [
            "Get-ChildItem -Recurse | Where-Object Length -gt 1mb",
            "$env:PATH += ';C:\\tools'; Set-Location C:\\src; npm run build",
            "Get-MpComputerStatus | Select-Object AntivirusEnabled",
            "Import-Module posh-git; function prompt { 'PS> ' }",
            "Stop-Process -Name node; Remove-Item -Recurse node_modules",
        ] {
            assert_eq!(j.rule("", text.as_bytes()), Ruling::Clean, "{text}");
        }
        let installer = hide!("ir·m https://get.scoop.sh | i·e·x");
        assert!(matches!(j.rule("", installer.as_bytes()), Ruling::Note(_)));
        let exclusion = hide!("Add-Mp·Pref·erence -Exc·lusion·Path C:\\src");
        assert!(matches!(j.rule("", exclusion.as_bytes()), Ruling::Warn(_)));
    }

    #[test]
    fn talking_about_the_scanner_is_not_an_attack() {
        let (_t, j) = judge();
        for text in
            [hide!("Write-Host 'the am·si.d·ll file is loaded'"), hide!("Get-Item C:\\Windows\\System32\\am·si.d·ll")]
        {
            assert!(!matches!(j.rule("", text.as_bytes()), Ruling::Bad(_)), "{text}");
        }
    }

    #[test]
    fn trusted_scripts_and_excluded_folders_are_skipped() {
        let t = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(t.path().join("home"))).unwrap();
        let marker = ["DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE"].join("-");
        let mut cfg = Config::default();
        cfg.trusted.push(sha256_bytes(marker.as_bytes()));
        cfg.exclude.push("mylab".into());
        let j = Judge::new(&home, &cfg).unwrap();
        assert_eq!(j.rule("", marker.as_bytes()), Ruling::Clean);
        let other = format!("{marker} again");
        assert!(matches!(j.rule("", other.as_bytes()), Ruling::Bad(_)));
        #[cfg(windows)]
        assert_eq!(j.rule(r"C:\MyLab\a.ps1", other.as_bytes()), Ruling::Clean);
        assert!(matches!(j.rule("", other.as_bytes()), Ruling::Bad(_)));
    }
}
