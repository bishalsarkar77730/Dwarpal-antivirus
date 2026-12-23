use super::packet::{self, Header, Question, CLASS_IN, EDNS_SIZE, TYPE_A};
use anyhow::{anyhow, bail, Context, Result};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const UDP_TIMEOUT: Duration = Duration::from_millis(1500);
const TCP_TIMEOUT: Duration = Duration::from_secs(3);
const DOH_TIMEOUT: Duration = Duration::from_secs(3);
const DOH_COOLDOWN: Duration = Duration::from_secs(60);
const PIN_TTL: Duration = Duration::from_secs(3600);
const MAX_MESSAGE: u64 = 65_535;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Upstream {
    pub label: String,
    pub servers: Vec<SocketAddr>,
    pub doh: Option<String>,
}

impl Upstream {
    pub fn first_v4(&self) -> Option<IpAddr> {
        self.servers.iter().map(SocketAddr::ip).find(IpAddr::is_ipv4)
    }

    pub fn first_v6(&self) -> Option<IpAddr> {
        self.servers.iter().map(SocketAddr::ip).find(IpAddr::is_ipv6)
    }

    pub fn transport(&self) -> &'static str {
        if self.doh.is_some() {
            "DNS over HTTPS"
        } else {
            "classic DNS"
        }
    }
}

pub fn random_id() -> u16 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    RandomState::new().hash_one(COUNTER.fetch_add(1, Ordering::Relaxed)) as u16
}

fn unspecified(server: &SocketAddr) -> SocketAddr {
    match server {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

pub fn udp_exchange(server: SocketAddr, q: &Question, timeout: Duration) -> io::Result<Vec<u8>> {
    let id = random_id();
    let query = packet::build_query(id, q, Some(EDNS_SIZE)).ok_or_else(|| io::Error::other("bad name"))?;
    let socket = UdpSocket::bind(unspecified(&server))?;
    socket.connect(server)?;
    socket.send(&query)?;
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        socket.set_read_timeout(Some(left))?;
        let n = socket.recv(&mut buf)?;
        if packet::response_matches(&buf[..n], id, q) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

pub fn tcp_exchange(server: SocketAddr, q: &Question, timeout: Duration) -> io::Result<Vec<u8>> {
    let id = random_id();
    let query = packet::build_query(id, q, None).ok_or_else(|| io::Error::other("bad name"))?;
    let mut stream = TcpStream::connect_timeout(&server, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true)?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(&query);
    stream.write_all(&framed)?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut buf)?;
    if !packet::response_matches(&buf, id, q) {
        return Err(io::Error::other("mismatched answer"));
    }
    Ok(buf)
}

#[derive(Debug, Default)]
struct Pins {
    host: String,
    addrs: Vec<SocketAddr>,
    until: Option<Instant>,
}

pub struct Forwarder {
    up: Upstream,
    agent: Option<ureq::Agent>,
    doh_down_until: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarder").field("up", &self.up).finish()
    }
}

fn bootstrap(servers: &[SocketAddr], host: &str) -> Vec<SocketAddr> {
    let q = Question { name: host.to_ascii_lowercase(), qtype: TYPE_A, qclass: CLASS_IN };
    for server in servers.iter().filter(|s| s.is_ipv4()) {
        if let Ok(resp) = udp_exchange(*server, &q, UDP_TIMEOUT) {
            let found: Vec<SocketAddr> = packet::addresses(&resp)
                .into_iter()
                .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
                .map(|ip| SocketAddr::new(ip, 443))
                .collect();
            if !found.is_empty() {
                return found;
            }
        }
    }
    servers.iter().map(|s| SocketAddr::new(s.ip(), 443)).collect()
}

fn doh_agent(up: &Upstream, workers: usize) -> ureq::Agent {
    let pins = Arc::new(Mutex::new(Pins::default()));
    let servers = up.servers.clone();
    let resolver = move |netloc: &str| -> io::Result<Vec<SocketAddr>> {
        if let Ok(addr) = netloc.parse::<SocketAddr>() {
            return Ok(vec![addr]);
        }
        let (host, port) = netloc.rsplit_once(':').unwrap_or((netloc, "443"));
        let port: u16 = port.parse().unwrap_or(443);
        let mut p = pins.lock().unwrap_or_else(|e| e.into_inner());
        if p.host != host || p.until.is_none_or(|t| Instant::now() >= t) || p.addrs.is_empty() {
            p.host = host.to_string();
            p.addrs = bootstrap(&servers, host);
            p.until = Some(Instant::now() + PIN_TTL);
        }
        Ok(p.addrs.iter().map(|a| SocketAddr::new(a.ip(), port)).collect())
    };
    ureq::AgentBuilder::new()
        .resolver(resolver)
        .timeout_connect(Duration::from_secs(2))
        .timeout(DOH_TIMEOUT)
        .max_idle_connections_per_host(workers.max(1))
        .user_agent("Dwarpal-DNS")
        .build()
}

impl Forwarder {
    pub fn new(up: Upstream, workers: usize) -> Forwarder {
        let agent = up.doh.as_ref().map(|_| doh_agent(&up, workers));
        Forwarder { up, agent, doh_down_until: Mutex::new(None) }
    }

    pub fn upstream(&self) -> &Upstream {
        &self.up
    }

    fn doh_ready(&self) -> bool {
        let down = self.doh_down_until.lock().unwrap_or_else(|e| e.into_inner());
        down.is_none_or(|t| Instant::now() >= t)
    }

    fn doh(&self, url: &str, agent: &ureq::Agent, q: &Question) -> Result<Vec<u8>> {
        let query = packet::build_query(0, q, None).context("bad name")?;
        let resp = agent
            .post(url)
            .set("Content-Type", "application/dns-message")
            .set("Accept", "application/dns-message")
            .send_bytes(&query)
            .map_err(|e| anyhow!("{e}"))?;
        let mut body = Vec::with_capacity(512);
        resp.into_reader().take(MAX_MESSAGE).read_to_end(&mut body)?;
        if !packet::response_matches(&body, 0, q) {
            bail!("DNS over HTTPS answer did not match the question");
        }
        Ok(body)
    }

    pub fn resolve(&self, q: &Question) -> Result<Vec<u8>> {
        if let (Some(url), Some(agent)) = (&self.up.doh, &self.agent) {
            if self.doh_ready() {
                match self.doh(url, agent, q) {
                    Ok(body) => return Ok(body),
                    Err(e) => {
                        *self.doh_down_until.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(Instant::now() + DOH_COOLDOWN);
                        super::server::log_limited("doh", || {
                            format!("DNS guard: DNS over HTTPS failed ({e:#}); using classic DNS for a minute")
                        });
                    }
                }
            }
        }
        let mut last: Option<io::Error> = None;
        for server in &self.up.servers {
            match udp_exchange(*server, q, UDP_TIMEOUT) {
                Ok(resp) if Header::parse(&resp).is_some_and(|h| h.truncated()) => {
                    match tcp_exchange(*server, q, TCP_TIMEOUT) {
                        Ok(full) => return Ok(full),
                        Err(_) => return Ok(resp),
                    }
                }
                Ok(resp) => return Ok(resp),
                Err(e) => last = Some(e),
            }
        }
        match last {
            Some(e) => Err(anyhow!("no upstream DNS server answered ({e})")),
            None => Err(anyhow!("no upstream DNS server is configured")),
        }
    }
}
