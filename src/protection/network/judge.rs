use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const RESOLVERS: &[&str] = &[
    "4.2.2.1",
    "4.2.2.2",
    "4.2.2.3",
    "4.2.2.4",
    "8.26.56.26",
    "8.20.247.20",
    "64.6.64.6",
    "64.6.65.6",
    "74.82.42.42",
    "76.76.2.0",
    "76.76.10.0",
    "76.76.19.19",
    "77.88.8.8",
    "77.88.8.1",
    "80.80.80.80",
    "80.80.81.81",
    "114.114.114.114",
    "114.114.115.115",
    "119.29.29.29",
    "149.112.112.9",
    "149.112.112.10",
    "185.222.222.222",
    "185.228.168.9",
    "185.228.169.9",
    "185.228.168.168",
    "185.228.169.168",
    "194.242.2.2",
    "194.242.2.3",
    "208.67.222.123",
    "208.67.220.123",
    "223.5.5.5",
    "223.6.6.6",
    "2620:74:1b::1:1",
    "2001:470:20::2",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Security {
    Open,
    EnhancedOpen,
    Wep,
    Wpa,
    Wpa2Tkip,
    Wpa2,
    Wpa3,
    #[default]
    Unknown,
}

impl Security {
    pub fn label(self) -> &'static str {
        match self {
            Security::Open => "no password",
            Security::EnhancedOpen => "no password, but encrypted",
            Security::Wep => "WEP",
            Security::Wpa => "WPA",
            Security::Wpa2Tkip => "WPA2 with old TKIP encryption",
            Security::Wpa2 => "WPA2",
            Security::Wpa3 => "WPA3",
            Security::Unknown => "a type Dwarpal doesn't know",
        }
    }

    pub fn weak(self) -> bool {
        matches!(self, Security::Open | Security::Wep | Security::Wpa | Security::Wpa2Tkip)
    }

    pub fn shared_by_anyone(self) -> bool {
        matches!(self, Security::Open | Security::EnhancedOpen)
    }
}

pub fn security_of(auth: i32, cipher: i32) -> (Security, bool) {
    let wep = matches!(cipher, 1 | 5 | 257);
    let security = match auth {
        2 => Security::Wep,
        1 if wep => Security::Wep,
        1 if cipher == 0 => Security::Open,
        10 => Security::EnhancedOpen,
        3 | 4 => Security::Wpa,
        6 | 7 if wep => Security::Wep,
        6 | 7 if cipher == 2 => Security::Wpa2Tkip,
        6 | 7 => Security::Wpa2,
        8 | 9 | 11 => Security::Wpa3,
        _ => Security::Unknown,
    };
    (security, matches!(auth, 3 | 6 | 8 | 11))
}

fn local_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || (a == 100 && b & 0xC0 == 64)
}

fn local_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || first & 0xFFC0 == 0xFE80
        || first & 0xFFC0 == 0xFEC0
        || first & 0xFE00 == 0xFC00
}

pub fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => local_v4(*v),
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or_else(|| local_v6(*v), local_v4),
    }
}

pub fn well_known(ip: &IpAddr) -> bool {
    let is = |s: &&str| s.parse::<IpAddr>().is_ok_and(|k| k == *ip);
    RESOLVERS.iter().any(&is) || crate::dns::PROVIDERS.iter().any(|p| p.v4.iter().chain(&p.v6).any(&is))
}

fn neighbours(a: &IpAddr, b: &IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..2] == b.octets()[..2],
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..2] == b.segments()[..2],
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsChange {
    None,
    Ordinary,
    Provider(Vec<IpAddr>),
    Strange(Vec<IpAddr>),
}

pub fn dns_change(known: &[IpAddr], now: &[IpAddr], chosen: &[IpAddr], new_router: bool) -> DnsChange {
    if known.is_empty() || now.iter().all(|ip| known.contains(ip)) {
        return DnsChange::None;
    }
    let had_v6 = known.iter().any(|k| k.is_ipv6() && !is_local(k));
    let strange: Vec<IpAddr> = now
        .iter()
        .filter(|ip| !known.contains(ip) && !chosen.contains(ip) && !is_local(ip) && !well_known(ip))
        .filter(|ip| ip.is_ipv4() || had_v6)
        .filter(|ip| !known.iter().any(|k| !is_local(k) && neighbours(k, ip)))
        .copied()
        .collect();
    if strange.is_empty() {
        return DnsChange::Ordinary;
    }
    let provider_before = known.iter().any(|k| !is_local(k) && !well_known(k));
    if new_router || provider_before {
        DnsChange::Provider(strange)
    } else {
        DnsChange::Strange(strange)
    }
}

pub fn parse_servers(text: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for part in text.split([',', ' ', ';']).take(64) {
        if let Ok(ip) = part.trim().parse::<IpAddr>() {
            if !ip.is_unspecified() && !out.contains(&ip) && out.len() < 8 {
                out.push(ip);
            }
        }
    }
    out
}

pub type Mac = [u8; 6];

pub fn made_up(mac: &Mac) -> bool {
    mac[0] & 0x02 != 0
}

pub fn usable(mac: &Mac) -> bool {
    *mac != [0; 6] && mac[0] & 0x01 == 0
}

pub fn twins(gateways: &[IpAddr], mac: &Mac, seen: &[(IpAddr, Mac)]) -> Vec<IpAddr> {
    let others: Vec<IpAddr> =
        seen.iter().filter(|(ip, m)| m == mac && !gateways.contains(ip)).map(|(ip, _)| *ip).collect();
    if others.len() > 2 {
        return vec![];
    }
    others
}

pub fn list(ips: &[IpAddr]) -> String {
    ips.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn wifi_security_is_named_correctly() {
        for (auth, cipher, want, company) in [
            (1, 0, Security::Open, false),
            (1, 1, Security::Wep, false),
            (1, 257, Security::Wep, false),
            (2, 5, Security::Wep, false),
            (4, 2, Security::Wpa, false),
            (4, 4, Security::Wpa, false),
            (7, 2, Security::Wpa2Tkip, false),
            (7, 4, Security::Wpa2, false),
            (6, 4, Security::Wpa2, true),
            (9, 4, Security::Wpa3, false),
            (8, 9, Security::Wpa3, true),
            (10, 4, Security::EnhancedOpen, false),
            (99, 99, Security::Unknown, false),
            (1, 4, Security::Unknown, false),
        ] {
            assert_eq!(security_of(auth, cipher), (want, company), "{auth} {cipher}");
        }
        assert!(Security::Open.weak() && Security::Wpa.weak());
        assert!(!Security::Wpa2.weak() && !Security::Unknown.weak() && !Security::EnhancedOpen.weak());
    }

    #[test]
    fn resolver_lists_are_valid() {
        assert!(RESOLVERS.iter().all(|s| s.parse::<IpAddr>().is_ok()));
        assert!(ips(&["8.8.8.8", "2606:4700:4700::1111", "223.5.5.5"]).iter().all(well_known));
        assert!(!ips(&["203.0.113.9"]).iter().any(well_known));
        assert!(ips(&[
            "192.168.1.1",
            "10.0.0.1",
            "100.64.0.1",
            "fe80::1",
            "fd00::1",
            "fec0:0:0:ffff::1",
            "::ffff:10.0.0.1"
        ])
        .iter()
        .all(is_local));
        assert!(!ips(&["100.128.0.1", "8.8.8.8", "2001:db8::1"]).iter().any(is_local));
    }

    #[test]
    fn only_an_unknown_public_server_is_strange() {
        let router = ips(&["192.168.1.1"]);
        let bad = ips(&["203.0.113.9"]);
        assert_eq!(dns_change(&[], &bad, &[], false), DnsChange::None);
        assert_eq!(dns_change(&router, &router, &[], false), DnsChange::None);
        assert_eq!(dns_change(&router, &ips(&["192.168.0.1"]), &[], false), DnsChange::Ordinary);
        assert_eq!(dns_change(&router, &ips(&["1.1.1.1", "8.8.8.8"]), &[], false), DnsChange::Ordinary);
        assert_eq!(dns_change(&router, &bad, &bad, false), DnsChange::Ordinary);
        assert_eq!(dns_change(&router, &bad, &[], false), DnsChange::Strange(bad.clone()));
        assert_eq!(dns_change(&ips(&["8.8.8.8"]), &bad, &[], false), DnsChange::Strange(bad.clone()));
        assert_eq!(dns_change(&router, &bad, &[], true), DnsChange::Provider(bad.clone()));
        assert_eq!(dns_change(&ips(&["203.0.44.1"]), &bad, &[], false), DnsChange::Ordinary);
        assert_eq!(dns_change(&ips(&["198.51.100.1"]), &bad, &[], false), DnsChange::Provider(bad.clone()));
        assert_eq!(dns_change(&router, &ips(&["192.168.1.1", "2405:201::1"]), &[], false), DnsChange::Ordinary);
        let mixed = ips(&["192.168.1.1", "203.0.113.9"]);
        assert_eq!(dns_change(&router, &mixed, &[], false), DnsChange::Strange(bad));
    }

    #[test]
    fn server_lists_from_the_registry_are_bounded() {
        assert_eq!(parse_servers("192.168.1.1 8.8.8.8,8.8.8.8;junk 0.0.0.0"), ips(&["192.168.1.1", "8.8.8.8"]));
        assert!(parse_servers("").is_empty());
        let many: Vec<String> = (0..10_000).map(|i| format!("10.0.{}.{}", i / 256, i % 256)).collect();
        assert_eq!(parse_servers(&many.join(" ")).len(), 8);
    }

    #[test]
    fn twins_ignore_extenders() {
        let gw = ips(&["192.168.1.1"]);
        let m: Mac = [0x10, 2, 3, 4, 5, 6];
        let ip = |n: u8| IpAddr::V4(Ipv4Addr::new(192, 168, 1, n));
        assert_eq!(twins(&gw, &m, &[(ip(1), m), (ip(7), m), (ip(8), [0x20; 6])]), vec![ip(7)]);
        assert!(twins(&gw, &m, &[(ip(1), m)]).is_empty());
        assert!(twins(&gw, &m, &[(ip(1), m), (ip(2), m), (ip(3), m), (ip(4), m)]).is_empty());
        assert!(!usable(&[0xFF; 6]) && !usable(&[0; 6]) && usable(&m));
        assert!(made_up(&[0x02, 0, 0, 0, 0, 1]) && !made_up(&m));
    }
}
