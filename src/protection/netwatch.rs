pub mod judge;
pub mod table;

use crate::alerts;
use crate::config::{needs_admin_error, Config, Home};
use crate::firewall::apps;
use crate::platform::perf::{self, GameDetector};
use crate::platform::{is_elevated, service};
use crate::protection::behavior::proc::image_path;
use crate::protection::behavior::rules::plain_path;
use crate::protection::behavior::safety::Guardrails;
use crate::protection::persistence::trust;
use crate::util::{read_json, sha256_file};
use anyhow::{bail, Result};
use judge::Facts;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use table::{is_public, port_text, Conn};

pub const KIND: &str = "net";
pub const STATE_FILE: &str = "netwatch.json";
const FIRST_DELAY: Duration = Duration::from_secs(180);
const LOOP_SLEEP: Duration = Duration::from_secs(5);
const MIN_SAMPLE_SECS: u64 = 30;
const MAX_APPS: usize = 1000;
const MAX_WARNED: usize = 500;
const MAX_REMOTES: usize = 8;
const MAX_SIGNERS: usize = 500;
const MAX_WARNINGS_PER_PASS: usize = 3;
const MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;
const TOUCH_EVERY_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetWatchConfig {
    pub enabled: bool,
    pub sample_secs: u64,
    pub recent_days: u64,
    pub allow: Vec<String>,
}

impl Default for NetWatchConfig {
    fn default() -> Self {
        Self { enabled: true, sample_secs: 60, recent_days: 7, allow: vec![] }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Seen {
    pub first: u64,
    pub last: u64,
    pub len: u64,
    pub modified: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Warned {
    pub path: String,
    pub sha256: String,
    pub at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Store {
    pub apps: BTreeMap<String, Seen>,
    pub warned: Vec<Warned>,
}

impl Store {
    pub fn load(home: &Home) -> Self {
        read_json(&home.secure_path(STATE_FILE)).unwrap_or_default()
    }

    fn save(&self, home: &Home) -> Result<()> {
        home.write_secure_json(&home.secure_path(STATE_FILE), self)
    }

    pub fn known(&self, key: &str, stamp: Stamp) -> bool {
        self.apps.get(key).is_some_and(|s| s.len == stamp.len && s.modified == stamp.modified)
    }

    pub fn remember(&mut self, key: &str, stamp: Stamp, now: u64) {
        let seen = self.apps.entry(key.to_string()).or_insert_with(|| Seen { first: now, ..Seen::default() });
        seen.last = now;
        seen.len = stamp.len;
        seen.modified = stamp.modified;
        while self.apps.len() > MAX_APPS {
            let oldest =
                self.apps.iter().filter(|(k, _)| *k != key).min_by_key(|(_, s)| s.last).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => self.apps.remove(&k),
                None => break,
            };
        }
    }

    pub fn touch(&mut self, key: &str, now: u64) -> bool {
        match self.apps.get_mut(key) {
            Some(s) if now.saturating_sub(s.last) >= TOUCH_EVERY_SECS => {
                s.last = now;
                true
            }
            _ => false,
        }
    }

    pub fn was_warned(&self, key: &str, sha256: &str) -> bool {
        self.warned.iter().any(|w| w.path == key || (!sha256.is_empty() && w.sha256 == sha256))
    }

    pub fn add_warned(&mut self, key: &str, sha256: &str, now: u64) {
        self.warned.push(Warned { path: key.into(), sha256: sha256.into(), at: now });
        let extra = self.warned.len().saturating_sub(MAX_WARNED);
        self.warned.drain(..extra);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stamp {
    pub len: u64,
    pub modified: u64,
    pub created: Option<u64>,
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn now_unix() -> u64 {
    unix(SystemTime::now())
}

fn stamp_of(path: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    Some(Stamp { len: m.len(), modified: m.modified().map(unix).unwrap_or(0), created: m.created().ok().map(unix) })
}

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

fn allowed(cfg: &NetWatchConfig, path: &str) -> bool {
    apps::blocked(&cfg.allow, path)
}

struct Usage {
    path: String,
    pid: u32,
    conns: Vec<Conn>,
    udp: usize,
}

fn gather(with_udp: bool, cfg: &Config, rails: &Guardrails) -> (BTreeMap<String, Usage>, usize) {
    let tables = table::read(with_udp);
    let mut images: HashMap<u32, Option<String>> = HashMap::new();
    let mut out: BTreeMap<String, Usage> = BTreeMap::new();
    let mut skipped = std::collections::HashSet::new();
    let games = &cfg.performance.game_processes;
    let mut slot = |pid: u32, conn: Option<Conn>, out: &mut BTreeMap<String, Usage>| {
        let image = images.entry(pid).or_insert_with(|| image_path(pid));
        let Some(path) = image.as_ref() else { return };
        if judge::hands_off(path, rails, games) {
            skipped.insert(plain_path(path));
            return;
        }
        let u = out.entry(plain_path(path)).or_insert_with(|| Usage {
            path: apps::clean(path),
            pid,
            conns: vec![],
            udp: 0,
        });
        match conn {
            Some(c) => u.conns.push(c),
            None => u.udp += 1,
        }
    };
    for c in tables.tcp.into_iter().filter(|c| is_public(c.remote)) {
        slot(c.pid, Some(c), &mut out);
    }
    for pid in tables.udp {
        slot(pid, None, &mut out);
    }
    (out, skipped.len())
}

fn rails_for(cfg: &Config) -> Guardrails {
    Guardrails::current(&cfg.exclude)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Remote {
    pub address: String,
    pub port: u16,
    pub what: String,
    pub count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AppRow {
    pub name: String,
    pub path: String,
    pub signer: String,
    pub signed: bool,
    pub connections: usize,
    pub udp: usize,
    pub remotes: Vec<Remote>,
    pub more: usize,
    pub first_seen: String,
    pub blocked: bool,
    pub allowed: bool,
    pub warned: bool,
    pub refusal: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BlockedApp {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub enabled: bool,
    pub apps: Vec<AppRow>,
    pub blocked: Vec<BlockedApp>,
    pub allowed: Vec<String>,
    pub games_skipped: usize,
    pub firewall_on: bool,
}

pub fn remotes(conns: &[Conn]) -> (Vec<Remote>, usize) {
    let mut by: BTreeMap<(std::net::IpAddr, u16), usize> = BTreeMap::new();
    for c in conns {
        *by.entry((c.remote.to_canonical(), c.port)).or_default() += 1;
    }
    let mut all: Vec<Remote> = by
        .into_iter()
        .map(|((ip, port), count)| Remote { address: ip.to_string(), port, what: port_text(port).into(), count })
        .collect();
    all.sort_by_key(|r| std::cmp::Reverse(r.count));
    let more = all.len().saturating_sub(MAX_REMOTES);
    all.truncate(MAX_REMOTES);
    (all, more)
}

type SignerCache = HashMap<String, (u64, u64, bool, String)>;
static SIGNERS: Mutex<Option<SignerCache>> = Mutex::new(None);

fn signer(path: &str) -> (bool, String) {
    let Some(stamp) = stamp_of(Path::new(path)) else { return (false, "file not found".into()) };
    let key = plain_path(path);
    let mut guard = SIGNERS.lock().unwrap_or_else(|e| e.into_inner());
    let cache = guard.get_or_insert_with(HashMap::new);
    if let Some((len, modified, signed, text)) = cache.get(&key) {
        if (*len, *modified) == (stamp.len, stamp.modified) {
            return (*signed, text.clone());
        }
    }
    let sig = trust::verify(Path::new(path));
    let found = (sig.is_signed(), sig.describe());
    if cache.len() >= MAX_SIGNERS {
        cache.clear();
    }
    cache.insert(key, (stamp.len, stamp.modified, found.0, found.1.clone()));
    found
}

#[cfg(windows)]
fn firewall_on() -> bool {
    let obs = crate::firewall::observe();
    obs.profiles.iter().all(|p| p.enabled && !p.policy_disabled)
}

#[cfg(not(windows))]
fn firewall_on() -> bool {
    false
}

pub fn report(home: &Home) -> Result<Report> {
    let cfg = home.load_config()?;
    let rails = rails_for(&cfg);
    let store = Store::load(home);
    let games = &cfg.performance.game_processes;
    let (usage, games_skipped) = gather(true, &cfg, &rails);
    let mut rows: Vec<AppRow> = usage
        .into_iter()
        .filter(|(_, u)| !u.conns.is_empty() || !judge::in_windows(&u.path, &rails))
        .map(|(key, u)| {
            let (signed, signer) = signer(&u.path);
            let (remotes, more) = remotes(&u.conns);
            let oldest = u.conns.iter().filter_map(|c| crate::firewall::panic::report::unix_of(c.created)).min();
            let first = store.apps.get(&key).map(|s| s.first).or(oldest).unwrap_or(0);
            AppRow {
                name: file_name(&u.path),
                signer,
                signed,
                connections: u.conns.len(),
                udp: u.udp,
                remotes,
                more,
                first_seen: if first == 0 { String::new() } else { crate::firewall::panic::local_text(first) },
                blocked: apps::blocked(&cfg.firewall.blocked_apps, &u.path),
                allowed: allowed(&cfg.netwatch, &u.path),
                warned: store.warned.iter().any(|w| w.path == key),
                refusal: judge::refusal(&u.path, &rails, games).map(str::to_string),
                path: u.path,
            }
        })
        .collect();
    rows.sort_by_key(|r| {
        let flagged = r.warned && !r.allowed && !r.blocked;
        (!flagged, r.connections == 0, r.signed, r.name.to_lowercase())
    });
    let mut blocked: Vec<BlockedApp> =
        cfg.firewall.blocked_apps.iter().map(|p| BlockedApp { name: file_name(p), path: p.clone() }).collect();
    blocked.sort_by_key(|b| b.name.to_lowercase());
    Ok(Report {
        enabled: cfg.netwatch.enabled,
        apps: rows,
        blocked,
        allowed: cfg.netwatch.allow.clone(),
        games_skipped,
        firewall_on: firewall_on(),
    })
}

#[cfg(windows)]
fn apply_blocks(list: &[String]) -> Result<()> {
    crate::firewall::sync_apps(list).map(|_| ())
}

#[cfg(not(windows))]
fn apply_blocks(_list: &[String]) -> Result<()> {
    bail!("blocking programs only works on Windows")
}

fn require_admin(what: &str) -> Result<()> {
    if is_elevated() {
        return Ok(());
    }
    Err(needs_admin_error(format!("{what} needs administrator rights")))
}

pub fn block(home: &Home, path: &str) -> Result<String> {
    let mut cfg = home.load_config()?;
    let path = apps::clean(path);
    if let Some(why) = judge::refusal(&path, &rails_for(&cfg), &cfg.performance.game_processes) {
        bail!("Dwarpal won't block {}: {why}", if path.is_empty() { "that" } else { path.as_str() });
    }
    if !Path::new(&path).is_file() {
        bail!("{path} was not found");
    }
    require_admin("Blocking a program")?;
    if !apps::blocked(&cfg.firewall.blocked_apps, &path) {
        if cfg.firewall.blocked_apps.len() >= apps::MAX_APPS {
            bail!("{} programs are blocked already; unblock one first", apps::MAX_APPS);
        }
        cfg.firewall.blocked_apps.push(path.clone());
        let key = apps::key(&path);
        cfg.netwatch.allow.retain(|a| apps::key(a) != key);
        home.save_config(&cfg)?;
    }
    apply_blocks(&cfg.firewall.blocked_apps)?;
    info!("netwatch: blocked {path}");
    Ok(path)
}

pub fn matches(entry: &str, wanted: &str) -> bool {
    let w = apps::clean(wanted);
    !w.is_empty()
        && (apps::key(entry) == apps::key(&w)
            || (!w.contains(['\\', '/']) && file_name(entry).eq_ignore_ascii_case(&w)))
}

pub fn unblock(home: &Home, wanted: Option<&str>) -> Result<Vec<String>> {
    let mut cfg = home.load_config()?;
    let (gone, kept): (Vec<String>, Vec<String>) =
        cfg.firewall.blocked_apps.iter().cloned().partition(|a| wanted.is_none_or(|w| matches(a, w)));
    if gone.is_empty() {
        return Ok(gone);
    }
    require_admin("Unblocking a program")?;
    cfg.firewall.blocked_apps = kept;
    home.save_config(&cfg)?;
    apply_blocks(&cfg.firewall.blocked_apps)?;
    info!("netwatch: unblocked {}", gone.join(", "));
    Ok(gone)
}

pub fn allow(home: &Home, path: &str) -> Result<String> {
    let path = apps::clean(path);
    if apps::key(&path).is_empty() {
        bail!("give the full path of the program");
    }
    let mut cfg = home.load_config()?;
    if !allowed(&cfg.netwatch, &path) {
        cfg.netwatch.allow.push(path.clone());
        home.save_config(&cfg)?;
    }
    Ok(path)
}

pub fn forget(home: &Home, wanted: &str) -> Result<bool> {
    let mut cfg = home.load_config()?;
    let before = cfg.netwatch.allow.len();
    cfg.netwatch.allow.retain(|a| !matches(a, wanted));
    let changed = cfg.netwatch.allow.len() != before;
    if changed {
        home.save_config(&cfg)?;
    }
    Ok(changed)
}

#[cfg(windows)]
fn parent_name(pid: u32) -> String {
    use crate::protection::remote::probe;
    let list = probe::processes(&mut probe::Buffers::default());
    let Some(me) = list.iter().find(|p| p.pid == pid) else { return String::new() };
    list.iter().find(|p| p.pid == me.parent && p.created <= me.created).map(|p| p.name.clone()).unwrap_or_default()
}

#[cfg(not(windows))]
fn parent_name(_pid: u32) -> String {
    String::new()
}

fn alert_text(path: &str, conn: Option<&Conn>) -> (String, String) {
    let name = file_name(path);
    let to = conn.map(|c| format!(" ({}, {})", c.remote.to_canonical(), port_text(c.port))).unwrap_or_default();
    (
        format!("Unknown program online: {name} ({path})"),
        format!(
            "{name} is new on this PC, has no publisher signature and started using the internet{to}. \
             If you don't know it, open Web & Network in Dwarpal and choose Block. If you trust it, choose Allow."
        ),
    )
}

fn check(home: &Home, cfg: &Config, store: &mut Store, u: &Usage, key: &str, stamp: Stamp, now: u64) -> bool {
    if !judge::placed_like_malware(&u.path) || apps::blocked(&cfg.firewall.blocked_apps, &u.path) {
        return false;
    }
    let path = PathBuf::from(&u.path);
    let mut facts = Facts {
        signed: false,
        age_secs: stamp.created.map(|c| now.saturating_sub(c)),
        parent: String::new(),
        project: judge::in_project(&path, &cfg.dev.projects),
        allowed: allowed(&cfg.netwatch, &u.path),
    };
    let days = cfg.netwatch.recent_days;
    if !judge::suspicious(&u.path, &facts, days) || store.was_warned(key, "") {
        return false;
    }
    facts.parent = parent_name(u.pid);
    facts.signed = signer(&u.path).0;
    if !judge::suspicious(&u.path, &facts, days) {
        return false;
    }
    let sha = if stamp.len <= MAX_HASH_BYTES { sha256_file(&path).unwrap_or_default() } else { String::new() };
    if store.was_warned(key, &sha) || (!sha.is_empty() && cfg.trusted.iter().any(|t| t.eq_ignore_ascii_case(&sha))) {
        return false;
    }
    store.add_warned(key, &sha, now);
    let (subject, detail) = alert_text(&u.path, u.conns.first());
    warn!("netwatch: {subject}");
    alerts::record_kind(home, KIND, "warning", &subject, &detail, None);
    true
}

fn sample(home: &Home, cfg: &Config, store: &mut Store) -> bool {
    let rails = rails_for(cfg);
    let now = now_unix();
    let mut changed = false;
    let mut warnings = 0;
    for (key, u) in gather(false, cfg, &rails).0 {
        let Some(stamp) = stamp_of(Path::new(&u.path)) else { continue };
        if store.known(&key, stamp) {
            changed |= store.touch(&key, now);
            continue;
        }
        if warnings >= MAX_WARNINGS_PER_PASS {
            continue;
        }
        warnings += usize::from(check(home, cfg, store, &u, &key, stamp, now));
        store.remember(&key, stamp, now);
        changed = true;
    }
    changed
}

pub fn guard(home: Home) {
    perf::enter_thread_background();
    let mut store: Option<Store> = None;
    let mut games: Option<GameDetector> = None;
    let mut next = Instant::now() + FIRST_DELAY;
    let mut complained = false;
    loop {
        if service::stop_requested(&home) {
            return;
        }
        thread::sleep(LOOP_SLEEP);
        if Instant::now() < next {
            continue;
        }
        let Ok(cfg) = home.load_config() else {
            next = Instant::now() + Duration::from_secs(MIN_SAMPLE_SECS);
            continue;
        };
        next = Instant::now() + Duration::from_secs(cfg.netwatch.sample_secs.clamp(MIN_SAMPLE_SECS, 3600));
        if !cfg.netwatch.enabled || games.get_or_insert_with(|| GameDetector::new(&cfg.performance)).active() {
            continue;
        }
        let store = store.get_or_insert_with(|| Store::load(&home));
        if sample(&home, &cfg, store) {
            match store.save(&home) {
                Ok(()) => complained = false,
                Err(e) if !complained => {
                    warn!("netwatch: could not remember the programs seen online: {e:#}");
                    complained = true;
                }
                Err(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(n: u64) -> Stamp {
        Stamp { len: n, modified: n, created: Some(n) }
    }

    #[test]
    fn first_seen_is_kept_and_a_changed_file_is_looked_at_again() {
        let mut s = Store::default();
        s.remember("a", stamp(1), 100);
        assert!(s.known("a", stamp(1)));
        assert!(!s.known("a", stamp(2)));
        assert!(!s.known("b", stamp(1)));
        s.remember("a", stamp(2), 200);
        assert_eq!((s.apps["a"].first, s.apps["a"].last), (100, 200));
        assert!(!s.touch("a", 300));
        assert!(s.touch("a", 200 + TOUCH_EVERY_SECS));
    }

    #[test]
    fn the_memory_is_bounded_and_drops_the_oldest() {
        let mut s = Store::default();
        for i in 0..MAX_APPS as u64 + 50 {
            s.remember(&format!("app{i}"), stamp(i), 1000 + i);
            s.add_warned(&format!("app{i}"), "", i);
        }
        assert_eq!(s.apps.len(), MAX_APPS);
        assert!(!s.apps.contains_key("app0") && s.apps.contains_key("app1049"));
        assert_eq!(s.warned.len(), MAX_WARNED);
    }

    #[test]
    fn a_program_is_warned_about_once_by_path_or_content() {
        let mut s = Store::default();
        s.add_warned("p1", "aa", 1);
        assert!(s.was_warned("p1", "bb"));
        assert!(s.was_warned("p2", "aa"));
        assert!(!s.was_warned("p2", "bb"));
        assert!(!s.was_warned("p2", ""));
        s.add_warned("p3", "", 1);
        assert!(!s.was_warned("p4", ""));
    }

    #[test]
    fn a_new_unsigned_download_warns_exactly_once() {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        let cfg = Config::default();
        let mut store = Store::default();
        let u = Usage {
            path: r"C:\Users\nobody\Downloads\dwarpal-test-viewer.exe".into(),
            pid: 0,
            conns: vec![Conn { pid: 0, remote: "8.8.8.8".parse().unwrap(), port: 443, created: 0 }],
            udp: 0,
        };
        let key = plain_path(&u.path);
        let fresh = Stamp { len: 1, modified: 5, created: Some(1000) };
        assert!(check(&home, &cfg, &mut store, &u, &key, fresh, 1060));
        assert!(!check(&home, &cfg, &mut store, &u, &key, fresh, 1060));
        let list = alerts::recent(&home, 10);
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].kind.as_str(), list[0].level.as_str()), (KIND, "warning"));
        assert!(list[0].detail.contains("8.8.8.8, secure web"));

        let mut quiet = Config::default();
        quiet.netwatch.allow.push(u.path.to_uppercase());
        assert!(!check(&home, &quiet, &mut Store::default(), &u, &key, fresh, 1060));
        let mut blocked = Config::default();
        blocked.firewall.blocked_apps.push(u.path.clone());
        assert!(!check(&home, &blocked, &mut Store::default(), &u, &key, fresh, 1060));
        assert!(!check(&home, &cfg, &mut Store::default(), &u, &key, fresh, 1000 + 30 * 86_400));
    }

    #[test]
    fn remote_addresses_are_grouped_and_cut() {
        let c = |last: u8| Conn { pid: 1, remote: std::net::IpAddr::from([8, 8, 8, last]), port: 443, created: 0 };
        let mut list: Vec<Conn> = (0..12).map(c).collect();
        list.push(c(11));
        let (r, more) = remotes(&list);
        assert_eq!((r.len(), more), (MAX_REMOTES, 4));
        assert_eq!((r[0].address.as_str(), r[0].count, r[0].what.as_str()), ("8.8.8.11", 2, "secure web"));
    }

    #[test]
    fn names_and_paths_both_find_an_entry() {
        let e = r"C:\Tools\My App.exe";
        assert!(matches(e, "my app.exe"));
        assert!(matches(e, r"c:\tools\MY APP.EXE"));
        assert!(!matches(e, r"C:\Other\My App.exe"));
        assert!(!matches(e, ""));
    }

    #[test]
    fn allowing_and_forgetting_round_trips() {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        let p = r"C:\Tools\a.exe";
        allow(&home, p).unwrap();
        allow(&home, &p.to_uppercase()).unwrap();
        assert_eq!(home.load_config().unwrap().netwatch.allow, vec![p.to_string()]);
        assert!(forget(&home, "a.exe").unwrap());
        assert!(!forget(&home, "a.exe").unwrap());
        assert!(block(&home, r"C:\Windows\System32\svchost.exe").is_err());
        assert!(unblock(&home, None).unwrap().is_empty());
        assert_eq!(NetWatchConfig::default().sample_secs, 60);
    }
}
