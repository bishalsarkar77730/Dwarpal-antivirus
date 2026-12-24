use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_ROWS: usize = 20_000;
const TCP4_ROW: usize = 160;
const TCP6_ROW: usize = 192;
const TCP_START: usize = 8;
const UDP4_ROW: usize = 12;
const UDP6_ROW: usize = 28;
const UDP_START: usize = 4;
const STATE_ESTABLISHED: u32 = 5;
const STATE_CLOSE_WAIT: u32 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conn {
    pub pid: u32,
    pub remote: IpAddr,
    pub port: u16,
    pub created: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Tables {
    pub tcp: Vec<Conn>,
    pub udp: Vec<u32>,
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap_or_default())).unwrap_or(0)
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    b.get(off..off + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap_or_default())).unwrap_or(0)
}

fn port_at(b: &[u8], off: usize) -> u16 {
    b.get(off..off + 2).map(|s| u16::from_be_bytes(s.try_into().unwrap_or_default())).unwrap_or(0)
}

fn v4_at(b: &[u8], off: usize) -> Ipv4Addr {
    b.get(off..off + 4).and_then(|s| <[u8; 4]>::try_from(s).ok()).map(Ipv4Addr::from).unwrap_or(Ipv4Addr::UNSPECIFIED)
}

fn v6_at(b: &[u8], off: usize) -> Ipv6Addr {
    b.get(off..off + 16).and_then(|s| <[u8; 16]>::try_from(s).ok()).map(Ipv6Addr::from).unwrap_or(Ipv6Addr::UNSPECIFIED)
}

fn rows(buf: &[u8], start: usize, size: usize) -> impl Iterator<Item = &[u8]> {
    let count = (u32_at(buf, 0) as usize).min(MAX_ROWS);
    buf.get(start..).unwrap_or_default().chunks_exact(size).take(count)
}

fn talking(state: u32) -> bool {
    matches!(state, STATE_ESTABLISHED | STATE_CLOSE_WAIT)
}

pub fn parse_tcp4(buf: &[u8]) -> Vec<Conn> {
    rows(buf, TCP_START, TCP4_ROW)
        .filter(|r| talking(u32_at(r, 0)))
        .map(|r| Conn {
            pid: u32_at(r, 20),
            remote: IpAddr::V4(v4_at(r, 12)),
            port: port_at(r, 16),
            created: u64_at(r, 24),
        })
        .collect()
}

pub fn parse_tcp6(buf: &[u8]) -> Vec<Conn> {
    rows(buf, TCP_START, TCP6_ROW)
        .filter(|r| talking(u32_at(r, 48)))
        .map(|r| Conn {
            pid: u32_at(r, 52),
            remote: IpAddr::V6(v6_at(r, 24)),
            port: port_at(r, 44),
            created: u64_at(r, 56),
        })
        .collect()
}

pub fn parse_udp4(buf: &[u8]) -> Vec<u32> {
    rows(buf, UDP_START, UDP4_ROW).filter(|r| !v4_at(r, 0).is_loopback()).map(|r| u32_at(r, 8)).collect()
}

pub fn parse_udp6(buf: &[u8]) -> Vec<u32> {
    rows(buf, UDP_START, UDP6_ROW).filter(|r| !v6_at(r, 0).is_loopback()).map(|r| u32_at(r, 24)).collect()
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && (64..128).contains(&o[1])))
}

pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public_v4(v4),
            None => {
                let first = v6.segments()[0];
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || first & 0xffc0 == 0xfe80
                    || first & 0xfe00 == 0xfc00)
            }
        },
    }
}

pub fn port_text(port: u16) -> &'static str {
    match port {
        443 | 8443 => "secure web",
        80 | 8080 => "web",
        53 | 853 => "name lookup",
        25 | 465 | 587 => "sending email",
        110 | 143 | 993 | 995 => "reading email",
        20 | 21 => "file transfer",
        22 => "remote terminal",
        3389 => "remote desktop",
        5222 | 5228 => "messages",
        _ => "other",
    }
}

#[cfg(windows)]
mod win {
    use super::{parse_tcp4, parse_tcp6, parse_udp4, parse_udp6, Tables, TCP4_ROW, TCP6_ROW, UDP4_ROW, UDP6_ROW};
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_MODULE_CONNECTIONS, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    const _: () = assert!(size_of::<MIB_TCPROW_OWNER_MODULE>() == TCP4_ROW);
    const _: () = assert!(size_of::<MIB_TCP6ROW_OWNER_MODULE>() == TCP6_ROW);
    const _: () = assert!(size_of::<MIB_UDPROW_OWNER_PID>() == UDP4_ROW);
    const _: () = assert!(size_of::<MIB_UDP6ROW_OWNER_PID>() == UDP6_ROW);

    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const MAX_BYTES: usize = 8 * 1024 * 1024;

    fn fetch(buf: &mut Vec<u64>, call: impl Fn(*mut c_void, *mut u32) -> u32) -> &[u8] {
        if buf.is_empty() {
            buf.resize(8 * 1024, 0);
        }
        for _ in 0..4 {
            let mut size = (buf.len() * 8) as u32;
            match call(buf.as_mut_ptr() as *mut c_void, &mut size) {
                0 => {
                    let len = (size as usize).min(buf.len() * 8);
                    return unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, len) };
                }
                ERROR_INSUFFICIENT_BUFFER if (size as usize) < MAX_BYTES => {
                    buf.resize((size as usize + 8192).div_ceil(8), 0);
                }
                _ => break,
            }
        }
        &[]
    }

    fn tcp(family: u16) -> impl Fn(*mut c_void, *mut u32) -> u32 {
        move |p, n| unsafe { GetExtendedTcpTable(p, n, 0, family as u32, TCP_TABLE_OWNER_MODULE_CONNECTIONS, 0) }
    }

    fn udp(family: u16) -> impl Fn(*mut c_void, *mut u32) -> u32 {
        move |p, n| unsafe { GetExtendedUdpTable(p, n, 0, family as u32, UDP_TABLE_OWNER_PID, 0) }
    }

    pub fn read(with_udp: bool) -> Tables {
        let mut buf = Vec::new();
        let mut out = Tables { tcp: parse_tcp4(fetch(&mut buf, tcp(AF_INET))), udp: vec![] };
        out.tcp.extend(parse_tcp6(fetch(&mut buf, tcp(AF_INET6))));
        if with_udp {
            out.udp = parse_udp4(fetch(&mut buf, udp(AF_INET)));
            out.udp.extend(parse_udp6(fetch(&mut buf, udp(AF_INET6))));
        }
        out
    }
}

#[cfg(windows)]
pub use win::read;

#[cfg(not(windows))]
pub fn read(_with_udp: bool) -> Tables {
    Tables::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp4(state: u32, ip: [u8; 4], port: u16, pid: u32, created: u64) -> Vec<u8> {
        let mut r = vec![0u8; TCP4_ROW];
        r[0..4].copy_from_slice(&state.to_le_bytes());
        r[12..16].copy_from_slice(&ip);
        r[16..18].copy_from_slice(&port.to_be_bytes());
        r[20..24].copy_from_slice(&pid.to_le_bytes());
        r[24..32].copy_from_slice(&created.to_le_bytes());
        r
    }

    fn table(count: u32, start: usize, rows: &[Vec<u8>]) -> Vec<u8> {
        let mut b = count.to_le_bytes().to_vec();
        b.resize(start, 0);
        rows.iter().for_each(|r| b.extend(r));
        b
    }

    #[test]
    fn reads_established_rows_only() {
        let t = table(2, TCP_START, &[tcp4(5, [8, 8, 4, 4], 443, 900, 77), tcp4(3, [1, 1, 1, 1], 80, 901, 1)]);
        let c = parse_tcp4(&t);
        assert_eq!(c, vec![Conn { pid: 900, remote: "8.8.4.4".parse().unwrap(), port: 443, created: 77 }]);
    }

    #[test]
    fn reads_ipv6_and_udp_rows() {
        let mut r = vec![0u8; TCP6_ROW];
        r[24..40].copy_from_slice(&"2606:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        r[44..46].copy_from_slice(&853u16.to_be_bytes());
        r[48..52].copy_from_slice(&5u32.to_le_bytes());
        r[52..56].copy_from_slice(&42u32.to_le_bytes());
        let c = parse_tcp6(&table(1, TCP_START, &[r]));
        assert_eq!((c.len(), c[0].pid, c[0].port), (1, 42, 853));
        assert!(is_public(c[0].remote));
        let mut any = vec![0u8; UDP4_ROW];
        any[8..12].copy_from_slice(&7u32.to_le_bytes());
        let mut local = any.clone();
        local[0..4].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(parse_udp4(&table(2, UDP_START, &[any, local])), vec![7]);
    }

    #[test]
    fn hostile_lengths_never_read_past_the_end() {
        let row = tcp4(5, [8, 8, 8, 8], 443, 1, 0);
        assert_eq!(parse_tcp4(&table(u32::MAX, TCP_START, std::slice::from_ref(&row))).len(), 1);
        for n in 0..TCP_START + TCP4_ROW {
            let t = table(u32::MAX, TCP_START, std::slice::from_ref(&row));
            assert!(parse_tcp4(&t[..n]).is_empty());
            let _ = (parse_tcp6(&t[..n]), parse_udp4(&t[..n]), parse_udp6(&t[..n]));
        }
        assert!(parse_tcp4(&[]).is_empty());
    }

    #[test]
    fn home_and_local_addresses_are_not_the_internet() {
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "172.20.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.251"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["::1", "fe80::1", "fd00::1", "ff02::fb", "::ffff:192.168.1.1", "::"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
