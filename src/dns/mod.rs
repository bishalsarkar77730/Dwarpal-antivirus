pub mod resolver;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use self::windows::{adapters, apply, guard, reset};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub v4: [&'static str; 2],
    pub v6: [&'static str; 2],
    pub doh: &'static str,
}

pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "adguard",
        name: "AdGuard DNS",
        description: "blocks ads, trackers and phishing",
        v4: ["94.140.14.14", "94.140.15.15"],
        v6: ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        doh: "https://dns.adguard-dns.com/dns-query",
    },
    Provider {
        id: "adguard-family",
        name: "AdGuard DNS Family",
        description: "AdGuard blocking plus adult content and safe search",
        v4: ["94.140.14.15", "94.140.15.16"],
        v6: ["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
        doh: "https://family.adguard-dns.com/dns-query",
    },
    Provider {
        id: "adguard-unfiltered",
        name: "AdGuard DNS Unfiltered",
        description: "no blocking, privacy-focused",
        v4: ["94.140.14.140", "94.140.14.141"],
        v6: ["2a10:50c0::1:ff", "2a10:50c0::2:ff"],
        doh: "https://unfiltered.adguard-dns.com/dns-query",
    },
    Provider {
        id: "cloudflare",
        name: "Cloudflare",
        description: "fast, no blocking",
        v4: ["1.1.1.1", "1.0.0.1"],
        v6: ["2606:4700:4700::1111", "2606:4700:4700::1001"],
        doh: "https://cloudflare-dns.com/dns-query",
    },
    Provider {
        id: "cloudflare-security",
        name: "Cloudflare for Families (malware)",
        description: "blocks malware domains",
        v4: ["1.1.1.2", "1.0.0.2"],
        v6: ["2606:4700:4700::1112", "2606:4700:4700::1002"],
        doh: "https://security.cloudflare-dns.com/dns-query",
    },
    Provider {
        id: "cloudflare-family",
        name: "Cloudflare for Families (malware + adult)",
        description: "blocks malware and adult content",
        v4: ["1.1.1.3", "1.0.0.3"],
        v6: ["2606:4700:4700::1113", "2606:4700:4700::1003"],
        doh: "https://family.cloudflare-dns.com/dns-query",
    },
    Provider {
        id: "google",
        name: "Google Public DNS",
        description: "fast, no blocking",
        v4: ["8.8.8.8", "8.8.4.4"],
        v6: ["2001:4860:4860::8888", "2001:4860:4860::8844"],
        doh: "https://dns.google/dns-query",
    },
    Provider {
        id: "quad9",
        name: "Quad9",
        description: "blocks malware domains, privacy-focused",
        v4: ["9.9.9.9", "149.112.112.112"],
        v6: ["2620:fe::fe", "2620:fe::9"],
        doh: "https://dns.quad9.net/dns-query",
    },
    Provider {
        id: "opendns",
        name: "OpenDNS",
        description: "Cisco, blocks phishing",
        v4: ["208.67.222.222", "208.67.220.220"],
        v6: ["2620:119:35::35", "2620:119:53::53"],
        doh: "https://doh.opendns.com/dns-query",
    },
];

const ALIASES: &[(&str, &str)] = &[
    ("dns.adguard.com", "adguard"),
    ("dns.adguard-dns.com", "adguard"),
    ("dns.adsguard.com", "adguard"),
    ("adsguard", "adguard"),
    ("family.adguard-dns.com", "adguard-family"),
    ("unfiltered.adguard-dns.com", "adguard-unfiltered"),
    ("one.one.one.one", "cloudflare"),
    ("dns.google", "google"),
    ("dns.quad9.net", "quad9"),
];

pub fn find_provider(name: &str) -> Option<&'static Provider> {
    let n = name.trim().to_ascii_lowercase();
    let id = ALIASES.iter().find(|(alias, _)| *alias == n).map(|(_, id)| *id).unwrap_or(n.as_str());
    PROVIDERS.iter().find(|p| p.id == id)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub locked: bool,
    pub label: String,
    pub v4: Vec<String>,
    pub v6: Vec<String>,
    pub doh: Option<String>,
    pub interfaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub label: String,
    pub v4: Vec<IpAddr>,
    pub v6: Vec<IpAddr>,
    pub doh: Option<String>,
}

impl Target {
    pub fn from_provider(p: &Provider) -> Self {
        Self {
            label: p.name.to_string(),
            v4: p.v4.iter().filter_map(|s| s.parse().ok()).collect(),
            v6: p.v6.iter().filter_map(|s| s.parse().ok()).collect(),
            doh: Some(p.doh.to_string()),
        }
    }

    pub fn parse(spec: &[String]) -> Result<Self> {
        if let [one] = spec {
            if let Some(p) = find_provider(one) {
                return Ok(Self::from_provider(p));
            }
        }
        let mut target = Target { label: "Custom".into(), v4: vec![], v6: vec![], doh: None };
        for s in spec {
            match s.parse::<IpAddr>() {
                Ok(ip @ IpAddr::V4(_)) => target.v4.push(ip),
                Ok(ip @ IpAddr::V6(_)) => target.v6.push(ip),
                Err(_) => bail!("unknown DNS provider or address `{s}`; run `dwarpal dns list` to see the presets"),
            }
        }
        if target.v4.is_empty() && target.v6.is_empty() {
            bail!("give a provider name (e.g. adguard) or one or more DNS server addresses");
        }
        Ok(target)
    }

    pub fn from_config(cfg: &DnsConfig) -> Self {
        Self {
            label: cfg.label.clone(),
            v4: cfg.v4.iter().filter_map(|s| s.parse().ok()).collect(),
            v6: cfg.v6.iter().filter_map(|s| s.parse().ok()).collect(),
            doh: cfg.doh.clone(),
        }
    }

    pub fn to_config(&self, locked: bool, interfaces: Vec<String>) -> DnsConfig {
        DnsConfig {
            locked,
            label: self.label.clone(),
            v4: self.v4.iter().map(IpAddr::to_string).collect(),
            v6: self.v6.iter().map(IpAddr::to_string).collect(),
            doh: self.doh.clone(),
            interfaces,
        }
    }

    pub fn servers(&self) -> impl Iterator<Item = &IpAddr> {
        self.v4.iter().chain(self.v6.iter())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    pub guid: String,
    pub name: String,
    pub description: String,
    pub if_index: u32,
    pub ipv6_index: u32,
    pub up: bool,
    pub physical: bool,
    pub has_gateway: bool,
    pub dns: Vec<IpAddr>,
}

impl Adapter {
    pub fn is_internet(&self) -> bool {
        self.up && self.physical && self.has_gateway
    }

    pub fn dns_v4(&self) -> Vec<IpAddr> {
        self.dns.iter().copied().filter(IpAddr::is_ipv4).collect()
    }
}

pub fn provider_for(servers: &[IpAddr]) -> Option<&'static Provider> {
    let first = servers.first()?.to_string();
    PROVIDERS.iter().find(|p| p.v4.contains(&first.as_str()) || p.v6.contains(&first.as_str()))
}

pub fn drifted(cfg: &DnsConfig, adapter: &Adapter) -> bool {
    let want: Vec<IpAddr> = cfg.v4.iter().filter_map(|s| s.parse().ok()).collect();
    !want.is_empty() && adapter.dns_v4() != want
}

fn query_packet(id: u16, name: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(32);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    p
}

pub fn measure(server: IpAddr, timeout: Duration) -> Option<Duration> {
    let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().ok()?;
    let socket = UdpSocket::bind(bind).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    let id = (Instant::now().elapsed().subsec_nanos() ^ std::process::id()) as u16;
    let start = Instant::now();
    socket.send_to(&query_packet(id, "example.com"), SocketAddr::new(server, 53)).ok()?;
    let mut buf = [0u8; 512];
    while start.elapsed() < timeout {
        let (n, from) = socket.recv_from(&mut buf).ok()?;
        if n >= 12 && buf[..2] == id.to_be_bytes() && from.ip() == server {
            return Some(start.elapsed());
        }
    }
    None
}

pub fn best_latency(server: IpAddr, tries: usize) -> Option<Duration> {
    (0..tries).filter_map(|_| measure(server, Duration::from_millis(1500))).min()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_resolve() {
        assert_eq!(find_provider("dns.adsguard.com").unwrap().id, "adguard");
        assert_eq!(find_provider("AdGuard").unwrap().id, "adguard");
        assert_eq!(find_provider("dns.adguard-dns.com").unwrap().id, "adguard");
        assert!(find_provider("nope").is_none());
    }

    #[test]
    fn presets_are_valid_addresses() {
        for p in PROVIDERS {
            let t = Target::from_provider(p);
            assert_eq!(t.v4.len(), 2, "{}", p.id);
            assert_eq!(t.v6.len(), 2, "{}", p.id);
            assert!(t.v4.iter().all(IpAddr::is_ipv4) && t.v6.iter().all(IpAddr::is_ipv6));
            assert!(p.doh.starts_with("https://"));
        }
    }

    #[test]
    fn custom_targets() {
        let t = Target::parse(&["9.9.9.9".into(), "2620:fe::fe".into()]).unwrap();
        assert_eq!((t.v4.len(), t.v6.len()), (1, 1));
        assert!(Target::parse(&["not-a-dns".into()]).is_err());
        let cfg = t.to_config(true, vec!["{x}".into()]);
        assert_eq!(Target::from_config(&cfg), Target { label: "Custom".into(), ..t });
    }

    #[test]
    fn drift_detection() {
        let cfg = Target::from_provider(find_provider("adguard").unwrap()).to_config(true, vec![]);
        let mut a = Adapter {
            guid: "{g}".into(),
            name: "Wi-Fi".into(),
            description: String::new(),
            if_index: 1,
            ipv6_index: 1,
            up: true,
            physical: true,
            has_gateway: true,
            dns: vec!["94.140.14.14".parse().unwrap(), "94.140.15.15".parse().unwrap()],
        };
        assert!(!drifted(&cfg, &a));
        a.dns = vec!["6.6.6.6".parse().unwrap()];
        assert!(drifted(&cfg, &a));
    }

    #[test]
    fn query_packet_shape() {
        let p = query_packet(0xabcd, "example.com");
        assert_eq!(&p[..2], &[0xab, 0xcd]);
        assert_eq!(p.len(), 12 + 13 + 4);
    }
}
