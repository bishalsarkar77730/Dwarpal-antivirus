mod cache;
mod health;
pub mod packet;
mod policy;
mod server;
mod stats;
mod system;
#[cfg(test)]
mod tests;
mod upstream;

use crate::alerts;
use crate::config::{Config, Home};
use crate::dns::{find_provider, provider_for, Target};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use cache::{Cache, Fresh, Key};
pub use policy::{lookalike, safe, Decision, Kind, Policy, SAFE};
pub use server::{log_limited, probe, Blocked, Server, ServerConfig, Snapshot, PROBE_NAME};
pub use stats::{Stats, TopEntry};
pub use system::{GuardState, Saved};
pub use upstream::{Forwarder, Upstream};

const TICK: Duration = Duration::from_secs(1);
const CONFIG_EVERY: Duration = Duration::from_secs(5);
const HEALTH_EVERY: Duration = Duration::from_secs(30);
const STATS_EVERY: Duration = Duration::from_secs(60);
const RETRY_AFTER: Duration = Duration::from_secs(15 * 60);
const REPAIR_GAP: Duration = Duration::from_secs(60);
const ALERT_WINDOW: Duration = Duration::from_secs(3600);
const ALERTS_PER_HOUR: u32 = 30;
const PROBE_TIMEOUT: Duration = Duration::from_millis(1000);
const LIST_RETRY: Duration = Duration::from_secs(3600);
const UPSTREAM_EVERY: Duration = Duration::from_secs(5);
const UPSTREAM_PROBE: &str = "www.msftconnecttest.com";
const UPSTREAM_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockMode {
    #[default]
    Null,
    Nxdomain,
}

impl BlockMode {
    pub fn label(self) -> &'static str {
        match self {
            BlockMode::Null => "0.0.0.0 / ::",
            BlockMode::Nxdomain => "NXDOMAIN (no such site)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResolverConfig {
    pub enabled: bool,
    pub upstream: String,
    pub doh: bool,
    pub port: u16,
    pub ipv6: bool,
    pub block_mode: BlockMode,
    pub block_ttl: u32,
    pub block_lookalikes: bool,
    pub allow: Vec<String>,
    pub block: Vec<String>,
    pub cache_size: usize,
    pub max_ttl: u32,
    pub workers: usize,
    pub alerts: bool,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            upstream: "auto".into(),
            doh: true,
            port: 53,
            ipv6: true,
            block_mode: BlockMode::Null,
            block_ttl: 60,
            block_lookalikes: true,
            allow: vec![],
            block: vec![],
            cache_size: 10_000,
            max_ttl: 86_400,
            workers: 3,
            alerts: true,
        }
    }
}

static STOPPING: AtomicBool = AtomicBool::new(false);

pub fn stopping() -> bool {
    STOPPING.load(Ordering::SeqCst)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn today() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

pub fn upstream_for(cfg: &Config) -> Upstream {
    let dg = &cfg.dns_guard;
    let spec = dg.upstream.trim();
    let adguard = || Target::from_provider(find_provider("adguard").unwrap_or(&crate::dns::PROVIDERS[0]));
    let mut target = if spec.is_empty() || spec.eq_ignore_ascii_case("auto") {
        if cfg.dns.v4.is_empty() && cfg.dns.v6.is_empty() {
            adguard()
        } else {
            Target::from_config(&cfg.dns)
        }
    } else {
        let parts: Vec<String> = spec.split([',', ' ']).filter(|s| !s.is_empty()).map(str::to_string).collect();
        Target::parse(&parts).unwrap_or_else(|_| adguard())
    };
    target.v4.retain(|ip| !ip.is_loopback() && !ip.is_unspecified());
    target.v6.retain(|ip| !ip.is_loopback() && !ip.is_unspecified());
    if target.v4.is_empty() && target.v6.is_empty() {
        target = adguard();
    }
    let servers: Vec<IpAddr> = target.servers().copied().collect();
    if target.doh.is_none() {
        target.doh = provider_for(&servers).map(|p| p.doh.to_string());
    }
    Upstream {
        label: target.label.clone(),
        servers: servers.into_iter().map(|ip| SocketAddr::new(ip, 53)).collect(),
        doh: if dg.doh { target.doh } else { None },
    }
}

pub fn load_policy(home: &Home, cfg: &Config) -> Policy {
    let list: HashSet<String> = crate::web::load_blocklist(home).into_iter().collect();
    Policy::from_config(cfg, list)
}

pub fn normalize_input(input: &str) -> String {
    let host = crate::web::host_of(input.trim()).unwrap_or_else(|| input.trim().to_ascii_lowercase());
    host.trim_end_matches('.').to_string()
}

pub fn test_domain(home: &Home, domain: &str) -> Result<(String, Decision)> {
    let cfg = home.load_config()?;
    let name = normalize_input(domain);
    if name.is_empty() {
        anyhow::bail!("give a website name, for example example.com");
    }
    let decision = load_policy(home, &cfg).decide(&name);
    Ok((name, decision))
}

pub fn active(home: &Home) -> bool {
    GuardState::load(home).active
}

pub fn system_active() -> Option<bool> {
    system::system_active()
}

pub fn release(home: &Home, cfg: &Config) -> Result<usize> {
    system::release(home, cfg)
}

pub fn set_enabled(home: &Home, on: bool) -> Result<Config> {
    let mut cfg = home.load_config()?;
    cfg.dns_guard.enabled = on;
    home.save_config(&cfg)?;
    Ok(cfg)
}

pub fn shutdown(home: &Home) {
    STOPPING.store(true, Ordering::SeqCst);
    if !active(home) {
        return;
    }
    let cfg = home.load_config().unwrap_or_default();
    match release(home, &cfg) {
        Ok(n) => log::info!("DNS guard: normal DNS restored on {n} adapter(s) while protection stops"),
        Err(e) => log::error!("DNS guard: could not restore normal DNS: {e:#}"),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub enabled: bool,
    pub active: bool,
    pub running: bool,
    pub port: u16,
    pub upstream: String,
    pub transport: String,
    pub block_mode: BlockMode,
    pub adapters: Vec<String>,
    pub since: Option<String>,
    pub failed: Option<String>,
    pub error: Option<String>,
    pub stats: Stats,
}

pub fn report(home: &Home) -> Report {
    let cfg = home.load_config().unwrap_or_default();
    let st = GuardState::load(home);
    let stats = Stats::load(home);
    let up = upstream_for(&cfg);
    let fresh = unix_now().saturating_sub(stats.updated_unix) <= STATS_EVERY.as_secs() * 2 + 30;
    Report {
        enabled: cfg.dns_guard.enabled,
        active: st.active,
        running: stats.running && fresh,
        port: cfg.dns_guard.port,
        upstream: up.label.clone(),
        transport: up.transport().to_string(),
        block_mode: cfg.dns_guard.block_mode,
        adapters: st.adapters.iter().map(|a| a.name.clone()).collect(),
        since: st.since,
        failed: st.failed,
        error: st.error,
        stats,
    }
}

fn listen_addrs(dg: &ResolverConfig) -> Vec<IpAddr> {
    let mut list = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    if dg.ipv6 {
        list.push(IpAddr::V6(Ipv6Addr::LOCALHOST));
    }
    list
}

pub fn server_config(cfg: &Config, port: u16) -> ServerConfig {
    let dg = &cfg.dns_guard;
    ServerConfig {
        listen: listen_addrs(dg),
        port,
        upstream: upstream_for(cfg),
        block_mode: dg.block_mode,
        block_ttl: dg.block_ttl.clamp(1, 3600),
        max_ttl: dg.max_ttl.max(1),
        cache_size: dg.cache_size.clamp(100, 200_000),
        workers: dg.workers.clamp(1, 8),
    }
}

fn blocklist_stamp(home: &Home) -> String {
    let meta = std::fs::metadata(crate::web::blocklist_path(home)).ok();
    format!("{:?}/{:?}", meta.as_ref().and_then(|m| m.modified().ok()), meta.map(|m| m.len()))
}

fn policy_key(home: &Home, cfg: &Config) -> String {
    let dg = &cfg.dns_guard;
    format!(
        "{:?}|{:?}|{}|{:?}|{:?}|{}",
        dg.allow,
        dg.block,
        dg.block_lookalikes,
        cfg.web.allow,
        cfg.links,
        blocklist_stamp(home)
    )
}

fn server_key(sc: &ServerConfig) -> String {
    format!("{sc:?}")
}

struct Supervisor {
    home: Home,
    server: Option<Server>,
    server_key: String,
    policy_key: String,
    last: Snapshot,
    stats: Stats,
    fails: u32,
    retry_at: Option<Instant>,
    alerted: HashMap<String, Instant>,
    budget: (Instant, u32),
    alerts_on: bool,
    last_repair: Option<Instant>,
    list_job: Option<JoinHandle<()>>,
    list_tried: Option<Instant>,
    watch: health::Watch,
    net_print: Option<String>,
    net_changed: Option<Instant>,
    print_at: Option<Instant>,
    upstream_suspect: bool,
    alerted_why: Option<String>,
}

impl Supervisor {
    fn new(home: Home) -> Supervisor {
        let stats = Stats::load(&home);
        Supervisor {
            home,
            server: None,
            server_key: String::new(),
            policy_key: String::new(),
            last: Snapshot::default(),
            stats,
            fails: 0,
            retry_at: None,
            alerted: HashMap::new(),
            budget: (Instant::now(), 0),
            alerts_on: true,
            last_repair: None,
            list_job: None,
            list_tried: None,
            watch: health::Watch::default(),
            net_print: None,
            net_changed: None,
            print_at: None,
            upstream_suspect: false,
            alerted_why: None,
        }
    }

    fn alert(&self, detail: &str) {
        alerts::record_kind(&self.home, "dns", "warning", "DNS guard", detail, None);
    }

    fn stop_server(&mut self) {
        if let Some(s) = self.server.take() {
            self.flush_from(&s);
            s.stop();
            self.server_key.clear();
            self.policy_key.clear();
            self.flush();
        }
        self.watch.clear();
    }

    fn start_server(&mut self, cfg: &Config, sc: ServerConfig) -> std::io::Result<()> {
        if let Some(s) = self.server.take() {
            self.flush_from(&s);
            s.stop();
        }
        let key = server_key(&sc);
        let s = Server::start(sc, load_policy(&self.home, cfg))?;
        log::info!(
            "DNS guard: answering on port {} using {} ({})",
            s.port(),
            s.upstream().label,
            s.upstream().transport()
        );
        self.server = Some(s);
        self.server_key = key;
        self.policy_key = policy_key(&self.home, cfg);
        self.last = Snapshot::default();
        self.watch.clear();
        Ok(())
    }

    fn upstream_answers(&self) -> bool {
        self.server.as_ref().is_some_and(|s| {
            let q = packet::Question { name: UPSTREAM_PROBE.into(), qtype: packet::TYPE_A, qclass: packet::CLASS_IN };
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), s.port());
            upstream::udp_exchange(addr, &q, UPSTREAM_PROBE_TIMEOUT).is_ok_and(|resp| {
                packet::Header::parse(&resp).is_some_and(|h| h.rcode() == packet::NOERROR)
                    && !packet::addresses(&resp).is_empty()
            })
        })
    }

    fn network_changed(&mut self, now: Instant) {
        let print = system::network_print();
        self.print_at = Some(now);
        if self.net_print.as_ref().is_some_and(|p| *p != print) {
            self.net_changed = Some(now);
            self.watch.clear();
            self.alerted_why = None;
        }
        self.net_print = Some(print);
    }

    fn upstream_check(&mut self) {
        let Some((snap, port, label)) =
            self.server.as_ref().map(|s| (s.snapshot(), s.port(), s.upstream().label.clone()))
        else {
            return;
        };
        if port != 53 || !active(&self.home) || crate::firewall::panic::is_active(&self.home) {
            self.watch.clear();
            return;
        }
        let now = Instant::now();
        self.watch.push(health::Sample { at: now, ok: snap.forwarded, failed: snap.failed });
        let due = self.print_at.is_none_or(|t| now.duration_since(t) >= HEALTH_EVERY);
        if due || self.watch.failing_now() {
            self.network_changed(now);
        }
        let fresh = self.net_changed.is_some_and(|t| now.duration_since(t) < health::FRESH_FOR);
        match health::judge(self.watch.window(), fresh) {
            health::Upstream::Healthy => {
                self.upstream_suspect = false;
                self.alerted_why = None;
            }
            health::Upstream::Unknown => {}
            health::Upstream::Dead if self.net_print.as_deref().is_some_and(str::is_empty) => {}
            health::Upstream::Dead => {
                let Ok(cfg) = self.home.load_config() else { return };
                self.upstream_suspect = true;
                let why = if fresh {
                    "this network seems to need a sign-in page first, and outside DNS is not reachable yet".to_string()
                } else {
                    format!("the internet DNS server it uses ({label}) cannot be reached from this network")
                };
                self.give_up(&cfg, &why);
            }
        }
    }

    fn probe_ok(&self) -> bool {
        self.server.as_ref().is_some_and(|s| {
            s.alive() && probe(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), s.port()), PROBE_TIMEOUT)
        })
    }

    fn give_up(&mut self, cfg: &Config, why: &str) {
        let restored = if active(&self.home) { release(&self.home, cfg) } else { Ok(0) };
        self.stop_server();
        self.retry_at = Some(Instant::now() + RETRY_AFTER);
        self.fails = 0;
        let mut st = GuardState::load(&self.home);
        let repeated = st.error.as_deref() == Some(why) || self.alerted_why.as_deref() == Some(why);
        self.alerted_why = Some(why.to_string());
        st.failed = Some(crate::util::now());
        st.error = Some(why.to_string());
        let _ = st.save(&self.home);
        let tail = match restored {
            Ok(_) => {
                "Normal DNS has been restored, so the internet keeps working. Dwarpal will try again in 15 minutes."
            }
            Err(_) => {
                "Dwarpal could not put the normal DNS back by itself; Windows falls back to the backup DNS server."
            }
        };
        log::error!("DNS guard: {why}");
        if repeated {
            return;
        }
        self.alert(&format!("The DNS guard stopped working ({why}). {tail}"));
    }

    fn engage(&mut self, cfg: &Config, only: Option<Vec<system::Adapter>>) {
        let Some(s) = &self.server else { return };
        if cfg.dns_guard.port != 53 {
            return;
        }
        let (up, v6) = (s.upstream().clone(), s.listens_v6());
        match system::engage(&self.home, &up, v6, only) {
            Ok(0) => {}
            Ok(n) => log::info!("DNS guard: {n} adapter(s) now use 127.0.0.1 with {} as the backup", up.label),
            Err(e) => log_limited("engage", || format!("DNS guard: could not point DNS at the guard: {e:#}")),
        }
    }

    fn refresh_list(&mut self, cfg: &Config) {
        if cfg.web.enabled || self.list_job.as_ref().is_some_and(|j| !j.is_finished()) {
            return;
        }
        if self.list_tried.is_some_and(|t| t.elapsed() < LIST_RETRY) {
            return;
        }
        let state = crate::web::WebState::load(&self.home);
        if unix_now().saturating_sub(state.updated_unix) < cfg.web.update_hours.max(1) * 3600 {
            return;
        }
        self.list_tried = Some(Instant::now());
        let (home, web) = (self.home.clone(), cfg.web.clone());
        self.list_job = thread::Builder::new()
            .name("dns-guard-list".into())
            .spawn(move || match crate::web::update(&home, &web) {
                Ok(st) => log::info!("DNS guard: blocklist refreshed ({} sites)", st.domains),
                Err(e) => log::warn!("DNS guard: blocklist refresh failed: {e:#}"),
            })
            .ok();
    }

    fn tick_config(&mut self) {
        let Ok(cfg) = self.home.load_config() else { return };
        self.alerts_on = cfg.dns_guard.alerts;
        if !cfg.dns_guard.enabled {
            if active(&self.home) {
                match release(&self.home, &cfg) {
                    Ok(n) => log::info!("DNS guard off: normal DNS restored on {n} adapter(s)"),
                    Err(e) => log_limited("release", || format!("DNS guard: could not restore DNS: {e:#}")),
                }
            }
            self.stop_server();
            self.retry_at = None;
            self.fails = 0;
            return;
        }
        if self.retry_at.is_some_and(|t| Instant::now() < t) {
            return;
        }
        self.retry_at = None;
        let sc = server_config(&cfg, cfg.dns_guard.port);
        let changed = self.server.is_none() || server_key(&sc) != self.server_key;
        if changed {
            if let Err(e) = self.start_server(&cfg, sc) {
                let why = if e.kind() == std::io::ErrorKind::AddrInUse || e.raw_os_error() == Some(10048) {
                    format!("port {} is already used by another program", cfg.dns_guard.port)
                } else {
                    format!("it could not start: {e}")
                };
                self.give_up(&cfg, &why);
                return;
            }
            if active(&self.home) {
                self.engage(&cfg, None);
            }
        }
        let pk = policy_key(&self.home, &cfg);
        if pk != self.policy_key {
            if let Some(s) = &self.server {
                s.set_policy(load_policy(&self.home, &cfg));
            }
            self.policy_key = pk;
        }
        self.refresh_list(&cfg);
        if !active(&self.home) && self.probe_ok() {
            if self.upstream_suspect && !self.upstream_answers() {
                let why =
                    self.alerted_why.clone().unwrap_or_else(|| "outside DNS is not reachable from this network".into());
                self.give_up(&cfg, &why);
                return;
            }
            if let Ok(fresh) = self.home.load_config() {
                if fresh.dns_guard.enabled {
                    self.engage(&fresh, None);
                }
            }
        }
    }

    fn restore_pending(&self) {
        if active(&self.home) {
            return;
        }
        let cfg = self.home.load_config().unwrap_or_default();
        match system::restore_pending(&self.home, &cfg) {
            Ok(0) => {}
            Ok(n) => log::info!("DNS guard: normal DNS restored on {n} adapter(s) that were unplugged earlier"),
            Err(e) => log_limited("pending", || format!("DNS guard: could not restore DNS: {e:#}")),
        }
    }

    fn health(&mut self) {
        self.restore_pending();
        if self.server.is_none() {
            return;
        }
        let Ok(cfg) = self.home.load_config() else { return };
        if self.probe_ok() {
            self.fails = 0;
        } else {
            self.fails += 1;
            log_limited("health", || format!("DNS guard: health check failed ({} in a row)", self.fails));
        }
        if self.fails >= 2 {
            let sc = server_config(&cfg, cfg.dns_guard.port);
            let restarted = self.start_server(&cfg, sc).is_ok() && self.probe_ok();
            if restarted {
                log::warn!("DNS guard: restarted after it stopped answering");
                self.fails = 0;
            } else {
                self.give_up(&cfg, "it stopped answering and did not recover after a restart");
                return;
            }
        }
        self.repair(&cfg);
    }

    fn repair(&mut self, cfg: &Config) {
        let st = GuardState::load(&self.home);
        let Some(s) = &self.server else { return };
        if !st.active || cfg.dns_guard.port != 53 {
            return;
        }
        let drifted = system::drifted(&st, s.upstream());
        if drifted.is_empty() || self.last_repair.is_some_and(|t| t.elapsed() < REPAIR_GAP) {
            return;
        }
        self.last_repair = Some(Instant::now());
        let changed: Vec<String> = system::changed_names(&st, &drifted);
        self.engage(cfg, Some(drifted));
        if !changed.is_empty() {
            self.alert(&format!(
                "Another program changed the DNS on {}. The DNS guard put it back.",
                changed.join(", ")
            ));
        }
    }

    fn drain_events(&mut self) {
        let Some(s) = &self.server else { return };
        let events = s.take_events();
        if events.is_empty() || !self.alerts_on {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.budget.0) >= ALERT_WINDOW {
            self.budget = (now, 0);
        }
        if self.alerted.len() > 5000 {
            self.alerted.retain(|_, t| now.duration_since(*t) < ALERT_WINDOW);
        }
        for ev in events {
            if self.alerted.get(&ev.domain).is_some_and(|t| now.duration_since(*t) < ALERT_WINDOW) {
                continue;
            }
            if self.budget.1 >= ALERTS_PER_HOUR {
                break;
            }
            self.budget.1 += 1;
            self.alerted.insert(ev.domain.clone(), now);
            alerts::record_kind(
                &self.home,
                "dns",
                "warning",
                &ev.domain,
                &format!("Blocked a lookup of {}: it is {}. No app on this PC could reach it.", ev.domain, ev.reason),
                None,
            );
        }
    }

    fn flush_from(&mut self, s: &Server) {
        let snap = s.snapshot();
        let d = stats::delta(snap, self.last);
        self.last = snap;
        self.stats.absorb(d, s.take_top(), &today());
        self.stats.averages(snap);
        self.stats.running = true;
        self.stats.upstream = s.upstream().label.clone();
        self.stats.transport = s.upstream().transport().to_string();
        self.stats.port = s.port();
    }

    fn flush(&mut self) {
        if let Some(s) = self.server.take() {
            self.flush_from(&s);
            self.server = Some(s);
        } else {
            self.stats.roll(&today());
            self.stats.running = false;
        }
        self.stats.updated = crate::util::now();
        self.stats.updated_unix = unix_now();
        self.stats.save(&self.home);
    }

    fn finish(&mut self) {
        if active(&self.home) {
            let cfg = self.home.load_config().unwrap_or_default();
            let _ = release(&self.home, &cfg);
        }
        if let Some(s) = self.server.take() {
            self.flush_from(&s);
            s.stop();
        }
        self.stats.running = false;
        self.stats.updated = crate::util::now();
        self.stats.updated_unix = unix_now();
        self.stats.save(&self.home);
    }
}

fn should_stop(home: &Home) -> bool {
    stopping() || crate::platform::service::stop_requested(home)
}

pub fn guard(home: Home) {
    if !crate::platform::is_elevated() {
        let mut warned = false;
        while !should_stop(&home) {
            if !warned && home.load_config().is_ok_and(|c| c.dns_guard.enabled) {
                log::warn!("DNS guard is on but protection is not running as administrator, so it stays idle");
                warned = true;
            }
            thread::sleep(CONFIG_EVERY);
        }
        return;
    }
    let mut sup = Supervisor::new(home);
    let start = Instant::now();
    let (mut next_config, mut next_health, mut next_stats) = (start, start + HEALTH_EVERY, start + STATS_EVERY);
    let mut next_upstream = start + UPSTREAM_EVERY;
    loop {
        if should_stop(&sup.home) {
            sup.finish();
            return;
        }
        let now = Instant::now();
        if now >= next_config {
            sup.tick_config();
            next_config = now + CONFIG_EVERY;
        }
        if now >= next_health {
            sup.health();
            next_health = now + HEALTH_EVERY;
        }
        if now >= next_upstream {
            sup.upstream_check();
            next_upstream = now + UPSTREAM_EVERY;
        }
        sup.drain_events();
        if now >= next_stats {
            if sup.server.is_some() || sup.stats.running {
                sup.flush();
            }
            next_stats = now + STATS_EVERY;
        }
        thread::sleep(TICK);
    }
}
