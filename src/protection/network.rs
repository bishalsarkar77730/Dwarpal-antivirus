pub mod judge;
#[cfg(windows)]
mod sys;

use crate::alerts;
use crate::config::{Config, Home};
use crate::platform::perf::GameDetector;
use crate::protection::pulse::{self, Pulse};
use crate::util::{self, read_json, write_json_atomic};
use anyhow::Result;
use judge::{DnsChange, Mac, Security};
use log::{info, warn};
use serde::{Deserialize, Serialize};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const ALERT_KIND: &str = "network";
const START_DELAY: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(4);
const SETTLE_MAX: Duration = Duration::from_secs(20);
const WAIT: Duration = Duration::from_secs(60);
const GAME_WAIT: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(300);
const STEADY_SECS: u64 = 24 * 60 * 60;
const MAX_NETWORKS: usize = 64;
const MAX_DNS: usize = 32;
const MAX_GATEWAYS: usize = 8;
const MANY_GATEWAYS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub enabled: bool,
    pub alert_weak_wifi: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self { enabled: true, alert_weak_wifi: true }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Wifi {
    #[default]
    Wired,
    Denied,
    Unavailable {
        why: String,
    },
    Connected {
        security: Security,
        company: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Public,
    Private,
    Company,
}

#[derive(Debug, Clone, Default)]
pub struct Link {
    pub adapter: String,
    pub wifi: Wifi,
    pub names: Vec<Vec<u8>>,
    pub category: Option<Category>,
    pub gateways: Vec<IpAddr>,
    pub seen: Vec<(IpAddr, Mac)>,
    pub router_dns: Vec<IpAddr>,
    pub manual_dns: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub links: Vec<Link>,
    pub sign_in: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub ids: Vec<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub dns: Vec<IpAddr>,
    pub strange_dns: Vec<IpAddr>,
    pub told_dns: Vec<IpAddr>,
    pub gateways: Vec<String>,
    pub gateway_unix: u64,
    pub gateway_made_up: bool,
    pub router_changed: String,
    pub told_wifi: Option<Security>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tone {
    Ok,
    Info,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub tone: Tone,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkReport {
    pub adapter: String,
    pub network: Option<String>,
    pub wifi: Wifi,
    pub category: Option<Category>,
    pub router_dns: Vec<IpAddr>,
    pub manual_dns: bool,
    pub can_accept: bool,
    pub lines: Vec<Line>,
}

impl LinkReport {
    pub fn tone(&self) -> Tone {
        self.lines.iter().map(|l| l.tone).max().unwrap_or(Tone::Ok)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub checked_at: String,
    pub sign_in: bool,
    pub links: Vec<LinkReport>,
}

impl Report {
    pub fn tone(&self) -> Tone {
        self.links.iter().map(LinkReport::tone).max().unwrap_or(Tone::Info)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub salt: String,
    pub networks: Vec<Record>,
    pub last: Report,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub level: &'static str,
    pub subject: &'static str,
    pub detail: String,
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path("network-state.json")
}

pub fn status_path(home: &Home) -> PathBuf {
    home.secure_path("network-status.json")
}

fn new_salt() -> String {
    let parts: Vec<String> = (0..4u64).map(|i| format!("{:016x}", RandomState::new().hash_one(i))).collect();
    util::sha256_bytes(parts.concat().as_bytes())
}

impl State {
    pub fn load(home: &Home) -> Self {
        read_json(&state_path(home)).unwrap_or_default()
    }

    fn hash(&self, label: &str, data: &[u8]) -> String {
        let mut text = format!("{}|{label}|", self.salt).into_bytes();
        text.extend_from_slice(data);
        util::sha256_bytes(&text)[..24].to_string()
    }

    fn record(&mut self, ids: &[String], now: &str) -> Option<usize> {
        if ids.is_empty() {
            return None;
        }
        if let Some(i) = self.networks.iter().position(|r| r.ids.iter().any(|x| ids.contains(x))) {
            let r = &mut self.networks[i];
            for id in ids {
                if !r.ids.contains(id) && r.ids.len() < 8 {
                    r.ids.push(id.clone());
                }
            }
            if r.last_seen.get(..10) != now.get(..10) {
                r.last_seen = now.into();
            }
            return Some(i);
        }
        if self.networks.len() >= MAX_NETWORKS {
            let oldest = (0..self.networks.len()).min_by_key(|&i| self.networks[i].last_seen.clone());
            if let Some(i) = oldest {
                self.networks.remove(i);
            }
        }
        self.networks.push(Record {
            ids: ids.to_vec(),
            first_seen: now.into(),
            last_seen: now.into(),
            ..Record::default()
        });
        Some(self.networks.len() - 1)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Clock<'a> {
    pub text: &'a str,
    pub unix: u64,
}

fn wifi_line(wifi: &Wifi, category: Option<Category>) -> Option<Line> {
    let (tone, text) = match wifi {
        Wifi::Wired => return None,
        Wifi::Denied => (
            Tone::Info,
            "Windows didn't allow Dwarpal to read the Wi-Fi details, so it can't tell how well this Wi-Fi is protected. You can allow it in Windows Settings > Privacy & security > Location.".to_string(),
        ),
        Wifi::Unavailable { why } => (Tone::Info, format!("The Wi-Fi details could not be read ({why}).")),
        Wifi::Connected { security, .. } => match security {
            Security::Open => (
                Tone::Warn,
                "This Wi-Fi has no password, so people nearby can watch what isn't encrypted. Use mobile data for banking and payments.".into(),
            ),
            Security::EnhancedOpen => (
                Tone::Info,
                "This Wi-Fi has no password, but the connection is encrypted. Anyone can still join it.".into(),
            ),
            Security::Wep => (
                Tone::Warn,
                "This Wi-Fi uses WEP, which can be broken in minutes. Choose WPA2 or WPA3 in the router's settings.".into(),
            ),
            Security::Wpa | Security::Wpa2Tkip => (
                Tone::Warn,
                format!("This Wi-Fi uses {}, which is out of date. Choose WPA2 (AES) or WPA3 in the router's settings.", security.label()),
            ),
            Security::Wpa2 | Security::Wpa3 => (Tone::Ok, format!("The Wi-Fi is protected with {}.", security.label())),
            Security::Unknown => (Tone::Info, "Dwarpal doesn't know the kind of protection this Wi-Fi uses.".into()),
        },
    };
    let open = matches!(wifi, Wifi::Connected { security, .. } if security.shared_by_anyone());
    let text = if open && category == Some(Category::Private) {
        format!("{text} Windows also treats it as a private network: set it to Public in Windows Settings > Network & internet.")
    } else {
        text
    };
    Some(Line { tone, text })
}

struct Router {
    changed: bool,
    line: Option<Line>,
    notice: Option<Notice>,
}

fn router_check(r: &mut Record, hashed: &str, mac: &Mac, link: &Link, twins: &[IpAddr], clock: Clock<'_>) -> Router {
    let known = r.gateways.iter().any(|g| g == hashed);
    let made_up = judge::made_up(mac);
    let shared = match &link.wifi {
        Wifi::Connected { security, company } => security.shared_by_anyone() || *company,
        _ => false,
    };
    let steady = clock.unix.saturating_sub(r.gateway_unix) >= STEADY_SECS;
    let first = r.gateways.is_empty();
    let changed = !first && !known;
    let calm = shared
        || link.category == Some(Category::Company)
        || (made_up && r.gateway_made_up)
        || r.gateways.len() >= MANY_GATEWAYS
        || !steady;
    if !known {
        if r.gateways.len() >= MAX_GATEWAYS {
            r.gateways.remove(0);
        }
        r.gateways.push(hashed.to_string());
        r.gateway_unix = clock.unix;
    }
    r.gateway_made_up = made_up;
    let mut out = Router { changed, line: None, notice: None };
    if changed && !calm {
        r.router_changed = clock.text.into();
        let (level, text) = if twins.is_empty() {
            ("info", "The router on this network is a different device than before. That's normal after getting a new router. If nobody changed it, don't use banking sites here and restart the router.".to_string())
        } else {
            ("warning", format!("The router's hardware address changed, and another device on this network ({}) now has the same one. Someone may be placing themselves between you and the router. Leave this network until you know why.", judge::list(twins)))
        };
        out.line = Some(Line { tone: if twins.is_empty() { Tone::Info } else { Tone::Warn }, text: text.clone() });
        let subject = if twins.is_empty() { "The router changed" } else { "Someone may be posing as the router" };
        out.notice = Some(Notice { level, subject, detail: text });
        return out;
    }
    out.line = if !twins.is_empty() {
        Some(Line {
            tone: Tone::Info,
            text: format!("Another address on this network ({}) belongs to the same device as the router. Many routers have two addresses, so this is usually fine.", judge::list(twins)),
        })
    } else if first {
        Some(Line { tone: Tone::Info, text: "First check of this router. Dwarpal compares it from now on.".into() })
    } else if !r.router_changed.is_empty() {
        let day = r.router_changed.get(..10).unwrap_or_default();
        Some(Line { tone: Tone::Info, text: format!("The router on this network changed on {day}.") })
    } else {
        Some(Line { tone: Tone::Ok, text: "The router is the same device as before.".into() })
    };
    out
}

fn dns_check(r: &mut Record, link: &Link, chosen: &[IpAddr], new_router: bool) -> (Option<Line>, Option<Notice>) {
    if link.router_dns.is_empty() {
        return (None, None);
    }
    let servers = judge::list(&link.router_dns);
    let first = r.dns.is_empty();
    let change = judge::dns_change(&r.dns, &link.router_dns, chosen, new_router);
    let mut notice = None;
    let strange = match &change {
        DnsChange::Strange(list) => list.clone(),
        _ => vec![],
    };
    let line = if !strange.is_empty() {
        let list = judge::list(&strange);
        let text = format!("The router now sends this PC to a DNS server Dwarpal doesn't know: {list}. A changed DNS server can lead you to fake bank and shopping sites. If you or your internet provider didn't change it, reset the router and set a new admin password.");
        if strange.iter().any(|ip| !r.told_dns.contains(ip)) {
            for ip in &strange {
                if !r.told_dns.contains(ip) && r.told_dns.len() < MAX_DNS {
                    r.told_dns.push(*ip);
                }
            }
            notice =
                Some(Notice { level: "warning", subject: "The router's DNS server changed", detail: text.clone() });
        }
        Line { tone: Tone::Warn, text }
    } else if let DnsChange::Provider(list) = &change {
        let text = format!(
            "The DNS servers of this network changed to {}. This looks like your internet provider's.",
            judge::list(list)
        );
        Line { tone: Tone::Info, text }
    } else if first {
        Line {
            tone: Tone::Info,
            text: format!("DNS servers from the router: {servers}. Dwarpal compares them from now on."),
        }
    } else {
        Line { tone: Tone::Ok, text: format!("The router's DNS servers are as expected: {servers}.") }
    };
    for ip in link.router_dns.iter().filter(|ip| !strange.contains(ip)) {
        if !r.dns.contains(ip) {
            if r.dns.len() >= MAX_DNS {
                r.dns.remove(0);
            }
            r.dns.push(*ip);
        }
    }
    r.strange_dns = strange;
    (Some(line), notice)
}

fn wifi_notice(r: &mut Record, wifi: &Wifi) -> Option<Notice> {
    let Wifi::Connected { security, .. } = wifi else { return None };
    if !security.weak() || r.told_wifi == Some(*security) {
        return None;
    }
    r.told_wifi = Some(*security);
    let line = wifi_line(wifi, None)?;
    Some(Notice { level: "info", subject: "This Wi-Fi is not well protected", detail: line.text })
}

pub fn assess(
    state: &mut State,
    facts: &Facts,
    chosen: &[IpAddr],
    cfg: &NetworkConfig,
    clock: Clock<'_>,
) -> (Report, Vec<Notice>) {
    if state.salt.is_empty() {
        state.salt = new_salt();
    }
    let mut report = Report { checked_at: clock.text.into(), sign_in: facts.sign_in, links: vec![] };
    let mut notices = Vec::new();
    for link in &facts.links {
        let ids: Vec<String> = link.names.iter().map(|n| state.hash("network", n)).collect();
        let at = state.record(&ids, clock.text);
        let mut wifi = link.wifi.clone();
        if wifi == Wifi::Denied {
            let earlier = state.last.links.iter().find(|l| l.network.as_ref().is_some_and(|n| ids.contains(n)));
            if let Some(Wifi::Connected { security, company }) = earlier.map(|l| &l.wifi) {
                wifi = Wifi::Connected { security: *security, company: *company };
            }
        }
        let link = Link { wifi: wifi.clone(), ..link.clone() };
        let mut lines: Vec<Line> = wifi_line(&wifi, link.category).into_iter().collect();
        let mut can_accept = false;
        let mac = link.gateways.iter().find_map(|g| link.seen.iter().find(|(ip, _)| ip == g).map(|(_, m)| *m));
        let hashed = mac.map(|m| state.hash("router", &m));
        if let Some(i) = at {
            let r = &mut state.networks[i];
            let mut new_router = false;
            if let (Some(mac), Some(hashed)) = (&mac, &hashed) {
                let twins = judge::twins(&link.gateways, mac, &link.seen);
                let router = router_check(r, hashed, mac, &link, &twins, clock);
                new_router = router.changed;
                lines.extend(router.line);
                notices.extend(router.notice);
            }
            let (line, notice) = dns_check(r, &link, chosen, new_router);
            lines.extend(line);
            notices.extend(notice);
            can_accept = !r.strange_dns.is_empty();
            if cfg.alert_weak_wifi {
                notices.extend(wifi_notice(r, &wifi));
            }
        } else {
            lines.push(Line {
                tone: Tone::Info,
                text: "Windows didn't say which network this is, so the router and its DNS servers can't be compared with last time.".into(),
            });
        }
        if link.manual_dns {
            lines.push(Line {
                tone: Tone::Info,
                text: "The DNS servers in use were set on this PC, not by the router.".into(),
            });
        }
        report.links.push(LinkReport {
            adapter: link.adapter.clone(),
            network: at.and_then(|i| state.networks[i].ids.first().cloned()),
            wifi,
            category: link.category,
            router_dns: link.router_dns.clone(),
            manual_dns: link.manual_dns,
            can_accept,
            lines,
        });
    }
    (report, notices)
}

fn chosen_dns(cfg: &Config) -> Vec<IpAddr> {
    cfg.dns.v4.iter().chain(&cfg.dns.v6).filter_map(|s| s.parse().ok()).collect()
}

#[cfg(windows)]
use sys::{facts, Changes};

#[cfg(not(windows))]
fn facts() -> Facts {
    Facts::default()
}

#[cfg(not(windows))]
#[derive(Debug)]
struct Changes;

#[cfg(not(windows))]
impl Changes {
    fn new() -> Result<Self> {
        anyhow::bail!("the Wi-Fi and router check is only available on Windows")
    }

    fn wait(&mut self, _timeout: Duration) -> bool {
        false
    }
}

fn same_result(a: &Report, b: &Report) -> bool {
    a.sign_in == b.sign_in && a.links == b.links
}

fn learn(home: &Home, cfg: &Config) -> Result<Report> {
    let facts = facts();
    let mut state = State::load(home);
    if state.salt.is_empty() && state_path(home).exists() {
        warn!("network: the known networks could not be read, so they are learned again");
    }
    let before = state.clone();
    let now = util::now();
    let clock = Clock { text: &now, unix: pulse::unix_now() };
    let (report, notices) = assess(&mut state, &facts, &chosen_dns(cfg), &cfg.network, clock);
    let quiet = state.networks == before.networks && state.salt == before.salt && same_result(&report, &before.last);
    let saved = if quiet {
        Ok(())
    } else {
        state.last = report.clone();
        write_json_atomic(&state_path(home), &state)
    };
    for n in &notices {
        info!("network: {} ({})", n.subject, n.level);
        alerts::record_kind(home, ALERT_KIND, n.level, n.subject, &n.detail, None);
    }
    saved?;
    Ok(report)
}

pub fn check(home: &Home, cfg: &Config) -> Result<Report> {
    let watching = pulse::read(home, &status_path(home)).is_some_and(|b| b.active);
    if cfg.network.enabled && !watching && home.can_write_secure() {
        return learn(home, cfg);
    }
    let mut state = State::load(home);
    let now = util::now();
    let clock = Clock { text: &now, unix: pulse::unix_now() };
    Ok(assess(&mut state, &facts(), &chosen_dns(cfg), &cfg.network, clock).0)
}

pub fn accept(home: &Home) -> Result<usize> {
    home.require_secure_write("Accepting the DNS servers of this network")?;
    let mut state = State::load(home);
    let current: Vec<String> = state.last.links.iter().filter_map(|l| l.network.clone()).collect();
    let mut accepted = 0;
    for r in state.networks.iter_mut().filter(|r| r.ids.iter().any(|i| current.contains(i))) {
        for ip in std::mem::take(&mut r.strange_dns) {
            if !r.dns.contains(&ip) {
                r.dns.push(ip);
                accepted += 1;
            }
        }
        r.router_changed.clear();
    }
    if accepted > 0 {
        for l in &mut state.last.links {
            l.can_accept = false;
            l.lines.retain(|line| line.tone != Tone::Warn);
        }
    }
    home.write_secure_json(&state_path(home), &state)?;
    Ok(accepted)
}

pub fn forget(home: &Home) -> Result<usize> {
    home.require_secure_write("Forgetting the known networks")?;
    let state = State::load(home);
    home.write_secure_json(&state_path(home), &State::default())?;
    Ok(state.networks.len())
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub active: bool,
    pub message: String,
    pub networks: usize,
}

pub fn status(home: &Home, cfg: &Config) -> Status {
    let beat = pulse::read(home, &status_path(home));
    let message = if !cfg.network.enabled {
        "turned off".to_string()
    } else {
        beat.as_ref().map(|b| b.message.clone()).unwrap_or_else(|| "protection is not running".into())
    };
    Status {
        enabled: cfg.network.enabled,
        active: cfg.network.enabled && beat.is_some_and(|b| b.active),
        message,
        networks: State::load(home).networks.len(),
    }
}

fn watch(home: &Home, pulse: &mut Pulse) -> Result<bool> {
    let mut changes = Changes::new()?;
    let cfg = home.load_config()?;
    let mut games = GameDetector::new(&cfg.performance);
    let mut due = true;
    pulse.set(true, "watching");
    loop {
        if pulse::stopping(home) {
            return Ok(false);
        }
        let cfg = home.load_config()?;
        if !cfg.network.enabled {
            return Ok(true);
        }
        if due && !games.active() {
            due = false;
            learn(home, &cfg)?;
            pulse.set(true, "watching");
        } else {
            pulse.keep();
        }
        if changes.wait(if due { GAME_WAIT } else { WAIT }) {
            due = true;
            let start = Instant::now();
            while start.elapsed() < SETTLE_MAX && changes.wait(SETTLE) {}
        }
    }
}

pub fn guard(home: Home) {
    if !pulse::idle(&home, START_DELAY) {
        return;
    }
    let mut pulse = Pulse::new(status_path(&home));
    loop {
        let enabled = home.load_config().map(|c| c.network.enabled).unwrap_or(true);
        let wait = if !enabled {
            pulse.set(false, "turned off");
            GAME_WAIT
        } else {
            match watch(&home, &mut pulse) {
                Ok(true) => Duration::ZERO,
                Ok(false) => return,
                Err(e) => {
                    warn!("network: not watching: {e:#}");
                    pulse.set(false, &format!("{e:#}"));
                    RETRY
                }
            }
        };
        if !pulse::idle(&home, wait) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY1: Clock<'static> = Clock { text: "2026-12-20 10:00:00", unix: 1_000_000 };
    const DAY3: Clock<'static> = Clock { text: "2026-12-22 10:00:00", unix: 1_000_000 + 2 * STEADY_SECS };
    const HOME_MAC: Mac = [0x10, 1, 1, 1, 1, 1];
    const OTHER_MAC: Mac = [0x20, 2, 2, 2, 2, 2];

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn wifi(security: Security) -> Wifi {
        Wifi::Connected { security, company: false }
    }

    fn home_link(mac: Mac, dns: &str) -> Link {
        Link {
            adapter: "Wi-Fi".into(),
            wifi: wifi(Security::Wpa2),
            names: vec![b"network-one".to_vec()],
            category: Some(Category::Private),
            gateways: vec![ip("192.168.1.1")],
            seen: vec![(ip("192.168.1.1"), mac)],
            router_dns: judge::parse_servers(dns),
            manual_dns: false,
        }
    }

    fn run(state: &mut State, link: Link, clock: Clock<'_>) -> (Report, Vec<Notice>) {
        let facts = Facts { links: vec![link], sign_in: false };
        let (report, notices) = assess(state, &facts, &[], &NetworkConfig::default(), clock);
        state.last = report.clone();
        (report, notices)
    }

    #[test]
    fn a_normal_home_network_is_quiet() {
        let mut s = State::default();
        let (r, n) = run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY1);
        assert!(n.is_empty());
        assert_eq!(r.tone(), Tone::Info);
        let (r, n) = run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY3);
        assert!(n.is_empty());
        assert_eq!(r.tone(), Tone::Ok);
        let (_, n) = run(&mut s, home_link(HOME_MAC, "192.168.1.1 8.8.8.8"), DAY3);
        assert!(n.is_empty());
        assert_eq!(s.networks.len(), 1);
    }

    #[test]
    fn a_strange_dns_server_is_reported_once_and_stays_visible() {
        let mut s = State::default();
        run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY1);
        let (r, n) = run(&mut s, home_link(HOME_MAC, "203.0.113.9"), DAY3);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].level, "warning");
        assert_eq!(r.tone(), Tone::Warn);
        assert!(r.links[0].can_accept);
        let (r, n) = run(&mut s, home_link(HOME_MAC, "203.0.113.9"), DAY3);
        assert!(n.is_empty());
        assert_eq!(r.tone(), Tone::Warn);
        let (r, n) = run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY3);
        assert!(n.is_empty() && !r.links[0].can_accept);
    }

    #[test]
    fn accepted_servers_are_known_from_then_on() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        let mut s = State::default();
        run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY1);
        run(&mut s, home_link(HOME_MAC, "203.0.113.9"), DAY3);
        write_json_atomic(&state_path(&home), &s).unwrap();
        assert_eq!(accept(&home).unwrap(), 1);
        let mut s = State::load(&home);
        let (r, n) = run(&mut s, home_link(HOME_MAC, "203.0.113.9"), DAY3);
        assert!(n.is_empty());
        assert_eq!(r.tone(), Tone::Ok);
        assert_eq!(forget(&home).unwrap(), 1);
        assert!(State::load(&home).networks.is_empty());
    }

    #[test]
    fn a_new_router_is_a_calm_note_even_with_new_dns() {
        let mut s = State::default();
        run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY1);
        let (r, n) = run(&mut s, home_link(OTHER_MAC, "203.0.113.9"), DAY3);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].level, "info");
        assert_eq!(r.tone(), Tone::Info);
        let (_, n) = run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY3);
        assert!(n.is_empty());
    }

    #[test]
    fn a_router_address_taken_by_another_device_is_a_warning() {
        let mut s = State::default();
        run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY1);
        let mut link = home_link(OTHER_MAC, "192.168.1.1");
        link.seen.push((ip("192.168.1.66"), OTHER_MAC));
        let (r, n) = run(&mut s, link, DAY3);
        assert_eq!(n[0].level, "warning");
        assert!(n[0].detail.contains("192.168.1.66"));
        assert_eq!(r.tone(), Tone::Warn);
        let mut twin = home_link(HOME_MAC, "192.168.1.1");
        twin.names = vec![b"network-two".to_vec()];
        twin.seen.push((ip("192.168.1.254"), HOME_MAC));
        let (r, n) = run(&mut s, twin, DAY3);
        assert!(n.is_empty());
        assert_eq!(r.tone(), Tone::Info);
    }

    #[test]
    fn cafes_offices_and_hotspots_may_change_routers() {
        for change in [
            |l: &mut Link| l.wifi = Wifi::Connected { security: Security::Wpa2, company: true },
            |l: &mut Link| l.wifi = Wifi::Connected { security: Security::EnhancedOpen, company: false },
            |l: &mut Link| l.category = Some(Category::Company),
        ] {
            let mut s = State::default();
            let mut a = home_link(HOME_MAC, "192.168.1.1");
            change(&mut a);
            let mut b = home_link(OTHER_MAC, "192.168.1.1");
            change(&mut b);
            run(&mut s, a, DAY1);
            assert!(run(&mut s, b, DAY3).1.is_empty());
        }
        let mut s = State::default();
        run(&mut s, home_link([0x02, 1, 1, 1, 1, 1], "192.168.1.1"), DAY1);
        assert!(run(&mut s, home_link([0x06, 2, 2, 2, 2, 2], "192.168.1.1"), DAY3).1.is_empty());
    }

    #[test]
    fn weak_wifi_is_mentioned_once() {
        let mut s = State::default();
        let open = || Link { wifi: wifi(Security::Open), ..home_link(HOME_MAC, "192.168.1.1") };
        let (r, n) = run(&mut s, open(), DAY1);
        assert_eq!((n.len(), n[0].level), (1, "info"));
        assert_eq!(r.tone(), Tone::Warn);
        assert!(r.links[0].lines[0].text.contains("set it to Public"));
        assert!(run(&mut s, open(), DAY3).1.is_empty());
    }

    #[test]
    fn denied_wifi_details_are_admitted_or_taken_from_the_last_check() {
        let mut s = State::default();
        let denied = || Link { wifi: Wifi::Denied, ..home_link(HOME_MAC, "192.168.1.1") };
        let (r, _) = run(&mut s, denied(), DAY1);
        assert!(r.links[0].lines[0].text.starts_with("Windows didn't allow Dwarpal to read the Wi-Fi details"));
        run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY1);
        let (r, _) = run(&mut s, denied(), DAY1);
        assert_eq!(r.links[0].wifi, wifi(Security::Wpa2));
    }

    #[test]
    fn unknown_networks_are_not_compared_or_stored() {
        let mut s = State::default();
        let nameless = || Link { names: vec![], ..home_link(HOME_MAC, "203.0.113.9") };
        let (r, n) = run(&mut s, nameless(), DAY1);
        assert!(n.is_empty() && s.networks.is_empty());
        assert!(r.links[0].network.is_none());
        assert_eq!(r.links[0].lines.last().unwrap().tone, Tone::Info);
    }

    #[test]
    fn names_and_addresses_are_never_saved_in_the_clear() {
        let mut s = State::default();
        run(&mut s, home_link(HOME_MAC, "192.168.1.1"), DAY1);
        let text = serde_json::to_string(&s).unwrap();
        assert!(!text.contains("network-one"));
        assert!(!text.contains("[16,1,1,1,1,1]"));
        let back: State = serde_json::from_str(&text).unwrap();
        assert_eq!(back, s);
        let mut other = State::default();
        run(&mut other, home_link(HOME_MAC, "192.168.1.1"), DAY1);
        assert_ne!(other.networks[0].ids, s.networks[0].ids);
    }

    #[test]
    fn the_list_of_networks_is_bounded() {
        let mut s = State::default();
        for i in 0..200 {
            let mut l = home_link(HOME_MAC, "192.168.1.1");
            l.names = vec![format!("n{i}").into_bytes()];
            run(&mut s, l, DAY1);
        }
        assert_eq!(s.networks.len(), MAX_NETWORKS);
    }
}
