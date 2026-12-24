pub mod links;
pub mod pwned;

use crate::alerts;
use crate::config::Home;
use crate::util::{clear_readonly, read_json, write_atomic, write_json_atomic};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

pub const BEGIN: &str = "# >>> dwarpal web shield >>>";
pub const END: &str = "# <<< dwarpal web shield <<<";
const MAX_FEED_BYTES: u64 = 32 * 1024 * 1024;

const GUARDED: &[&str] = &[
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "youtube.com",
    "microsoft.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "live.com",
    "office.com",
    "microsoftonline.com",
    "windows.com",
    "apple.com",
    "icloud.com",
    "paypal.com",
    "amazon.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "github.com",
    "githubusercontent.com",
    "npmjs.org",
    "npmjs.com",
    "pypi.org",
    "pythonhosted.org",
    "crates.io",
    "virustotal.com",
    "malwarebytes.com",
    "kaspersky.com",
    "eset.com",
    "avast.com",
    "avg.com",
    "bitdefender.com",
    "norton.com",
    "mcafee.com",
    "sophos.com",
    "trendmicro.com",
    "adguard.com",
    "adguard-dns.com",
    "cloudflare.com",
    "discord.com",
    "steampowered.com",
    "steamcommunity.com",
    "riotgames.com",
    "epicgames.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "hdfcbank.com",
    "icicibank.com",
    "onlinesbi.sbi",
    "axisbank.com",
    "paytm.com",
    "phonepe.com",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebConfig {
    pub enabled: bool,
    pub feeds: Vec<String>,
    pub update_hours: u64,
    pub max_domains: usize,
    pub allow: Vec<String>,
    pub repair_hosts: bool,
    pub watch_browser_downloads: bool,
    pub block_downloads_from_listed_sites: bool,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            feeds: vec![
                "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt".into(),
                "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt".into(),
            ],
            update_hours: 24,
            max_domains: 150_000,
            allow: vec![],
            repair_hosts: true,
            watch_browser_downloads: true,
            block_downloads_from_listed_sites: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WebState {
    pub updated: Option<String>,
    pub updated_unix: u64,
    pub domains: usize,
    pub sources: Vec<String>,
    pub repairs: u64,
}

impl WebState {
    pub fn load(home: &Home) -> Self {
        read_json(&state_path(home)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) {
        let _ = write_json_atomic(&state_path(home), self);
    }
}

fn state_path(home: &Home) -> PathBuf {
    home.secure_path("web-state.json")
}

pub fn blocklist_path(home: &Home) -> PathBuf {
    home.secure_path("web-blocklist.txt")
}

pub fn hosts_path() -> PathBuf {
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32").join("drivers").join("etc").join("hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

pub fn valid_domain(d: &str) -> bool {
    d.len() >= 4
        && d.len() <= 253
        && d.contains('.')
        && !d.starts_with(['.', '-'])
        && !d.ends_with(['.', '-'])
        && d.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_')
        && !d.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && !matches!(d, "localhost.localdomain" | "local" | "broadcasthost")
}

fn is_address(token: &str) -> bool {
    token.parse::<std::net::IpAddr>().is_ok()
}

pub fn parse_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let first = tokens.next().unwrap_or("");
        let candidate = if is_address(first) {
            match tokens.next() {
                Some(t) => t,
                None => continue,
            }
        } else if let Some(rest) = first.strip_prefix("||") {
            rest.trim_end_matches('^')
        } else {
            first
        };
        let d = candidate.trim_end_matches('.').to_ascii_lowercase();
        if valid_domain(&d) {
            out.push(d);
        }
    }
    out
}

pub fn strip_block(text: &str) -> String {
    match (text.find(BEGIN), text.find(END)) {
        (Some(s), Some(e)) if e > s => {
            let mut end = e + END.len();
            if text[end..].starts_with("\r\n") {
                end += 2;
            } else if text[end..].starts_with('\n') {
                end += 1;
            }
            let mut before = text[..s].to_string();
            while before.ends_with("\n\n") || before.ends_with("\r\n\r\n") {
                before.pop();
                if before.ends_with('\r') {
                    before.pop();
                }
            }
            before + &text[end..]
        }
        _ => text.to_string(),
    }
}

pub fn render_block(domains: &[String]) -> String {
    let mut block = String::with_capacity(domains.len() * 32 + 64);
    block.push_str(BEGIN);
    block.push_str("\r\n");
    for d in domains {
        block.push_str("0.0.0.0 ");
        block.push_str(d);
        block.push_str("\r\n");
    }
    block.push_str(END);
    block.push_str("\r\n");
    block
}

pub fn compose(existing: &str, domains: &[String]) -> String {
    let mut base = strip_block(existing);
    if domains.is_empty() {
        return base;
    }
    while base.ends_with('\n') || base.ends_with('\r') {
        base.pop();
    }
    if !base.is_empty() {
        base.push_str("\r\n\r\n");
    }
    base + &render_block(domains)
}

pub fn block_section(text: &str) -> Option<&str> {
    let s = text.find(BEGIN)?;
    let e = text[s..].find(END)? + s + END.len();
    Some(&text[s..e])
}

pub fn guarded(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    GUARDED.iter().any(|g| n == *g || n.ends_with(&format!(".{g}")))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hijack {
    pub line: usize,
    pub address: String,
    pub domain: String,
}

pub fn hijacks(text: &str) -> Vec<Hijack> {
    let outside = strip_block(text);
    let mut found = Vec::new();
    for (i, line) in outside.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut tokens = line.split_whitespace();
        let Some(addr) = tokens.next().filter(|t| is_address(t)) else { continue };
        for name in tokens {
            if guarded(name) {
                found.push(Hijack { line: i + 1, address: addr.to_string(), domain: name.to_ascii_lowercase() });
            }
        }
    }
    found
}

pub fn remove_hijacks(text: &str) -> String {
    let crlf = text.contains("\r\n");
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            let body = line.split('#').next().unwrap_or("").trim();
            let mut tokens = body.split_whitespace();
            match tokens.next() {
                Some(addr) if is_address(addr) => !tokens.any(guarded),
                _ => true,
            }
        })
        .collect();
    let mut out = kept.join(if crlf { "\r\n" } else { "\n" });
    if text.ends_with('\n') {
        out.push_str(if crlf { "\r\n" } else { "\n" });
    }
    out
}

fn fetch(url: &str) -> Result<String> {
    let resp = ureq::get(url).timeout(Duration::from_secs(40)).set("User-Agent", "Dwarpal-WebShield").call()?;
    let mut text = String::new();
    resp.into_reader().take(MAX_FEED_BYTES).read_to_string(&mut text)?;
    Ok(text)
}

pub fn load_blocklist(home: &Home) -> Vec<String> {
    fs::read_to_string(blocklist_path(home))
        .map(|t| t.lines().map(str::trim).filter(|l| valid_domain(l)).map(str::to_string).collect())
        .unwrap_or_default()
}

pub fn update(home: &Home, cfg: &WebConfig) -> Result<WebState> {
    let allow: HashSet<String> = cfg.allow.iter().map(|a| a.to_ascii_lowercase()).collect();
    let mut set: BTreeSet<String> = BTreeSet::new();
    let mut sources = Vec::new();
    let mut ok = 0;
    for url in &cfg.feeds {
        match fetch(url) {
            Ok(text) => {
                let list = parse_list(&text);
                sources.push(format!("{url}: {} domains", list.len()));
                set.extend(list);
                ok += 1;
            }
            Err(e) => sources.push(format!("{url}: failed ({e})")),
        }
    }
    if ok == 0 && !cfg.feeds.is_empty() {
        bail!("could not download any blocklist ({}); the previous list is kept", sources.join("; "));
    }
    let domains: Vec<String> =
        set.into_iter().filter(|d| !allow.contains(d) && !guarded(d)).take(cfg.max_domains).collect();
    let mut body = domains.join("\n");
    body.push('\n');
    write_atomic(&blocklist_path(home), body.as_bytes())?;
    let mut state = WebState::load(home);
    state.updated = Some(crate::util::now());
    state.updated_unix = unix_now();
    state.domains = domains.len();
    state.sources = sources;
    state.save(home);
    Ok(state)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn read_hosts() -> Result<String> {
    let bytes = fs::read(hosts_path()).with_context(|| format!("reading {}", hosts_path().display()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn write_hosts(text: &str) -> Result<()> {
    let path = hosts_path();
    clear_readonly(&path);
    fs::write(&path, text.as_bytes())
        .with_context(|| format!("writing {} (administrator rights needed)", path.display()))?;
    flush_dns();
    Ok(())
}

fn flush_dns() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("ipconfig").arg("/flushdns").creation_flags(0x0800_0000).output();
    }
}

pub fn apply(home: &Home) -> Result<usize> {
    let domains = load_blocklist(home);
    let current = read_hosts()?;
    let wanted = compose(&current, &domains);
    if wanted != current {
        write_hosts(&wanted)?;
    }
    Ok(domains.len())
}

pub fn remove() -> Result<bool> {
    let current = read_hosts()?;
    let stripped = strip_block(&current);
    if stripped == current {
        return Ok(false);
    }
    write_hosts(&stripped)?;
    Ok(true)
}

pub fn is_blocked(set: &HashSet<String>, host: &str) -> bool {
    let mut h = host.trim_end_matches('.').to_ascii_lowercase();
    loop {
        if set.contains(&h) {
            return true;
        }
        match h.find('.') {
            Some(i) if h[i + 1..].contains('.') => h = h[i + 1..].to_string(),
            _ => return false,
        }
    }
}

pub fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if host.starts_with('[') { host } else { host.split(':').next()? };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

pub fn download_origin(path: &Path) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let stream = format!("{}:Zone.Identifier", path.display());
    let text = fs::read_to_string(stream).ok()?;
    let mut referrer = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("HostUrl=") {
            if v.starts_with("http") {
                return Some(v.trim().to_string());
            }
        }
        if let Some(v) = line.strip_prefix("ReferrerUrl=") {
            referrer = Some(v.trim().to_string());
        }
    }
    referrer
}

pub fn guard(home: Home) {
    let elevated = crate::platform::is_elevated();
    let hosts = hosts_path();
    let mut last_seen: Option<SystemTime> = None;
    let mut last_update_check = Instant::now() - Duration::from_secs(3600);
    let mut warned = false;
    loop {
        if home.stop_flag().exists() {
            return;
        }
        std::thread::sleep(Duration::from_secs(4));
        let Ok(cfg) = home.load_config().map(|c| c.web) else { continue };
        let modified = fs::metadata(&hosts).and_then(|m| m.modified()).ok();
        if modified != last_seen {
            last_seen = modified;
            if let Ok(text) = read_hosts() {
                if inspect(&home, &cfg, &text, elevated, &mut warned) {
                    last_seen = fs::metadata(&hosts).and_then(|m| m.modified()).ok();
                }
            }
        }
        if cfg.enabled && elevated && last_update_check.elapsed() >= Duration::from_secs(1800) {
            last_update_check = Instant::now();
            let state = WebState::load(&home);
            if unix_now().saturating_sub(state.updated_unix) >= cfg.update_hours.max(1) * 3600 {
                match update(&home, &cfg).and_then(|_| apply(&home)) {
                    Ok(n) => log::info!("web shield updated: {n} domains blocked"),
                    Err(e) => log::warn!("web shield update failed: {e:#}"),
                }
                last_seen = fs::metadata(&hosts).and_then(|m| m.modified()).ok();
            }
        }
    }
}

fn inspect(home: &Home, cfg: &WebConfig, text: &str, elevated: bool, warned: &mut bool) -> bool {
    let mut wrote = false;
    let mut text = text.to_string();
    if cfg.repair_hosts {
        let found = hijacks(&text);
        if !found.is_empty() {
            let detail = found.iter().map(|h| format!("{} -> {}", h.domain, h.address)).collect::<Vec<_>>().join(", ");
            if elevated {
                let backup =
                    home.secure_path(&format!("hosts-backup-{}.txt", chrono::Local::now().format("%Y%m%d-%H%M%S")));
                let _ = fs::write(&backup, text.as_bytes());
                let cleaned = remove_hijacks(&text);
                match write_hosts(&cleaned) {
                    Ok(()) => {
                        let mut st = WebState::load(home);
                        st.repairs += 1;
                        st.save(home);
                        log::warn!("removed hosts file hijack: {detail}");
                        alerts::record(
                            home,
                            "critical",
                            "web",
                            &hosts_path().display().to_string(),
                            &format!("hosts file hijack removed: {detail}"),
                        );
                        text = cleaned;
                        wrote = true;
                    }
                    Err(e) => {
                        alerts::record(
                            home,
                            "critical",
                            "web",
                            &hosts_path().display().to_string(),
                            &format!("hosts file hijack found ({detail}) but could not be removed: {e:#}"),
                        );
                    }
                }
            } else {
                alerts::record(
                    home,
                    "critical",
                    "web",
                    &hosts_path().display().to_string(),
                    &format!("hosts file hijack found: {detail}; run Dwarpal as administrator to remove it"),
                );
            }
        }
    }
    if cfg.enabled {
        let domains = load_blocklist(home);
        let expected = render_block(&domains);
        let intact = block_section(&text).is_some_and(|s| expected.trim_end() == s.trim_end());
        if !intact && !domains.is_empty() {
            if elevated {
                if write_hosts(&compose(&text, &domains)).is_ok() {
                    wrote = true;
                    alerts::record(
                        home,
                        "warning",
                        "web",
                        &hosts_path().display().to_string(),
                        "Web Shield entries were removed or changed and have been restored",
                    );
                }
            } else if !*warned {
                *warned = true;
                log::warn!("web shield entries are missing but Dwarpal is not elevated; cannot restore them");
            }
        }
    }
    wrote
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_list_formats() {
        let text = "# comment\n0.0.0.0 evil.example.com\n127.0.0.1 bad.test.org # x\n||phish.example.net^\nplain.example.io\n0.0.0.0 localhost\n0.0.0.0 1.2.3.4\n! adblock comment\n";
        assert_eq!(parse_list(text), vec!["evil.example.com", "bad.test.org", "phish.example.net", "plain.example.io"]);
    }

    #[test]
    fn block_round_trips_without_touching_user_entries() {
        let original = "127.0.0.1 localhost\r\n192.168.1.5 nas.home\r\n";
        let with = compose(original, &["evil.example.com".into(), "bad.example.org".into()]);
        assert!(with.starts_with(original.trim_end()));
        assert!(with.contains("0.0.0.0 evil.example.com\r\n"));
        assert_eq!(block_section(&with).unwrap().lines().count(), 4);
        assert_eq!(strip_block(&with).trim_end(), original.trim_end());
        assert_eq!(compose(&with, &["x.example.com".into()]).matches(BEGIN).count(), 1);
    }

    #[test]
    fn detects_and_removes_hijacks() {
        let text = "127.0.0.1 localhost\n6.6.6.6 www.paypal.com paypal.com\n127.0.0.1 update.microsoft.com\n10.0.0.2 printer.lan\n";
        let found = hijacks(text);
        assert_eq!(found.len(), 3);
        assert!(found.iter().any(|h| h.domain == "update.microsoft.com"));
        let cleaned = remove_hijacks(text);
        assert_eq!(cleaned, "127.0.0.1 localhost\n10.0.0.2 printer.lan\n");
        assert!(hijacks(&compose(&cleaned, &["evil.example.com".into()])).is_empty());
    }

    #[test]
    fn blocklist_matches_subdomains() {
        let set: HashSet<String> = ["evil.example.com".to_string()].into_iter().collect();
        assert!(is_blocked(&set, "evil.example.com"));
        assert!(is_blocked(&set, "cdn.evil.example.com"));
        assert!(!is_blocked(&set, "example.com"));
        assert!(!is_blocked(&set, "notevil.example.com"));
    }

    #[test]
    fn host_parsing() {
        assert_eq!(host_of("https://user@Files.Example.com:8443/a?b").as_deref(), Some("files.example.com"));
        assert_eq!(host_of("http://x.org").as_deref(), Some("x.org"));
        assert!(guarded("login.microsoftonline.com"));
        assert!(!guarded("microsoft.com.evil.net"));
    }
}
