use super::cache::{Cache, Fresh, Key};
use super::packet::{self, Query, Reject, NOERROR, NXDOMAIN, SERVFAIL, TYPE_A, TYPE_AAAA};
use super::policy::{Decision, Policy};
use super::upstream::{Forwarder, Upstream};
use super::BlockMode;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const PROBE_NAME: &str = "probe.dwarpal-guard.invalid";
const QUEUE: usize = 512;
const MAX_EVENTS: usize = 256;
const MAX_TOP: usize = 2000;
const MAX_DECISIONS: usize = 20_000;
const NEGATIVE_MAX: u32 = 600;
const LOG_WINDOW: Duration = Duration::from_secs(600);
const LOG_PER_WINDOW: u32 = 5;

pub fn log_limited(key: &'static str, msg: impl FnOnce() -> String) {
    static SEEN: OnceLock<Mutex<HashMap<&'static str, (Instant, u32)>>> = OnceLock::new();
    let mut seen = SEEN.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let slot = seen.entry(key).or_insert((now, 0));
    if now.duration_since(slot.0) >= LOG_WINDOW {
        *slot = (now, 0);
    }
    slot.1 += 1;
    if slot.1 <= LOG_PER_WINDOW {
        log::warn!("{}", msg());
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen: Vec<IpAddr>,
    pub port: u16,
    pub upstream: Upstream,
    pub block_mode: BlockMode,
    pub block_ttl: u32,
    pub max_ttl: u32,
    pub cache_size: usize,
    pub workers: usize,
}

#[derive(Debug, Default)]
pub struct Counters {
    pub queries: AtomicU64,
    pub blocked: AtomicU64,
    pub cached: AtomicU64,
    pub forwarded: AtomicU64,
    pub failed: AtomicU64,
    pub cached_ns: AtomicU64,
    pub upstream_us: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub queries: u64,
    pub blocked: u64,
    pub cached: u64,
    pub forwarded: u64,
    pub failed: u64,
    pub cached_ns: u64,
    pub upstream_us: u64,
}

impl Counters {
    fn snapshot(&self) -> Snapshot {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        Snapshot {
            queries: l(&self.queries),
            blocked: l(&self.blocked),
            cached: l(&self.cached),
            forwarded: l(&self.forwarded),
            failed: l(&self.failed),
            cached_ns: l(&self.cached_ns),
            upstream_us: l(&self.upstream_us),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    pub domain: String,
    pub reason: String,
}

#[derive(Debug)]
struct Core {
    cfg: ServerConfig,
    policy: RwLock<Arc<Policy>>,
    cache: Mutex<Cache>,
    forwarder: Forwarder,
    counters: Counters,
    top: Mutex<HashMap<String, u64>>,
    events: Mutex<Vec<Blocked>>,
    decisions: Mutex<HashMap<String, Decision>>,
    stop: AtomicBool,
}

enum Reply {
    Udp(Arc<UdpSocket>, SocketAddr),
}

struct Job {
    raw: Vec<u8>,
    query: Query,
    reply: Reply,
}

#[derive(Debug)]
pub struct Server {
    core: Arc<Core>,
    threads: Vec<JoinHandle<()>>,
    udp: Vec<SocketAddr>,
    tcp: Vec<SocketAddr>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Core {
    fn policy(&self) -> Arc<Policy> {
        self.policy.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn decide(&self, name: &str) -> Decision {
        if let Some(d) = lock(&self.decisions).get(name) {
            return d.clone();
        }
        let d = self.policy().decide(name);
        let mut cache = lock(&self.decisions);
        if cache.len() >= MAX_DECISIONS {
            cache.clear();
        }
        cache.insert(name.to_string(), d.clone());
        d
    }

    fn note_blocked(&self, domain: &str, reason: &str) {
        self.counters.blocked.fetch_add(1, Ordering::Relaxed);
        {
            let mut top = lock(&self.top);
            if top.len() >= MAX_TOP && !top.contains_key(domain) {
                top.retain(|_, n| *n > 1);
            }
            if top.len() < MAX_TOP || top.contains_key(domain) {
                *top.entry(domain.to_string()).or_insert(0) += 1;
            }
        }
        let mut ev = lock(&self.events);
        if ev.len() < MAX_EVENTS && !ev.iter().any(|e| e.domain == domain) {
            ev.push(Blocked { domain: domain.to_string(), reason: reason.to_string() });
        }
    }

    fn local(&self, q: &Query, raw: &[u8]) -> Option<Vec<u8>> {
        if q.question.name != PROBE_NAME {
            return None;
        }
        let loopback = [127u8, 0, 0, 1];
        let records: Vec<(u16, u32, &[u8])> =
            if q.question.qtype == TYPE_A { vec![(TYPE_A, 0, &loopback[..])] } else { vec![] };
        Some(packet::answer(q, raw, NOERROR, &records))
    }

    fn cached(&self, q: &Query, raw: &[u8]) -> Option<Vec<u8>> {
        let hit = lock(&self.cache).get(&Key::of(q), q, raw, Instant::now())?;
        self.counters.cached.fetch_add(1, Ordering::Relaxed);
        if hit.blocked {
            self.note_blocked(&q.question.name, "blocked earlier");
        }
        Some(hit.packet)
    }

    fn blocked_answer(&self, q: &Query, raw: &[u8]) -> Vec<u8> {
        let ttl = self.cfg.block_ttl;
        match (self.cfg.block_mode, q.question.qtype) {
            (BlockMode::Nxdomain, _) => packet::answer(q, raw, NXDOMAIN, &[]),
            (BlockMode::Null, TYPE_A) => packet::answer(q, raw, NOERROR, &[(TYPE_A, ttl, &[0u8; 4][..])]),
            (BlockMode::Null, TYPE_AAAA) => packet::answer(q, raw, NOERROR, &[(TYPE_AAAA, ttl, &[0u8; 16][..])]),
            (BlockMode::Null, _) => packet::answer(q, raw, NOERROR, &[]),
        }
    }

    fn store(&self, q: &Query, packet: Vec<u8>, ttl: u32, offsets: &[usize], qend: usize, blocked: bool) {
        let fresh = Fresh { packet, question_end: qend, ttl_offsets: offsets, ttl, blocked };
        lock(&self.cache).insert(Key::of(q), fresh, Instant::now());
    }

    fn slow(&self, q: &Query, raw: &[u8]) -> Vec<u8> {
        let decision = self.decide(&q.question.name);
        if decision.blocked {
            let resp = self.blocked_answer(q, raw);
            if let Some(l) = packet::layout(&resp) {
                self.store(q, resp.clone(), self.cfg.block_ttl, &l.ttl_offsets, l.question_end, true);
            }
            self.note_blocked(&q.question.name, &decision.reason);
            return resp;
        }
        let started = Instant::now();
        match self.forwarder.resolve(&q.question) {
            Ok(resp) => {
                self.counters.forwarded.fetch_add(1, Ordering::Relaxed);
                self.counters.upstream_us.fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
                self.adopt(q, raw, resp)
            }
            Err(e) => {
                self.counters.failed.fetch_add(1, Ordering::Relaxed);
                log_limited("upstream", || format!("DNS guard: {e:#}"));
                packet::answer(q, raw, SERVFAIL, &[])
            }
        }
    }

    fn adopt(&self, q: &Query, raw: &[u8], resp: Vec<u8>) -> Vec<u8> {
        let Some((mut resp, l)) = packet::strip_opt(resp) else { return packet::answer(q, raw, SERVFAIL, &[]) };
        if l.question_end != q.question_end || resp.len() < 12 {
            return packet::answer(q, raw, SERVFAIL, &[]);
        }
        resp[..2].copy_from_slice(&q.id.to_be_bytes());
        resp[2] = (resp[2] & !0x01) | u8::from(q.rd);
        resp[12..q.question_end].copy_from_slice(&raw[12..q.question_end]);
        let rcode = resp[3] & 0x0f;
        let ttl = match (rcode, l.answer_ttl) {
            (NOERROR, Some(t)) => t.min(self.cfg.max_ttl),
            (NOERROR | NXDOMAIN, None) => l.negative_ttl.unwrap_or(60).min(NEGATIVE_MAX),
            _ => 0,
        };
        let truncated = resp[2] & 0x02 != 0;
        if ttl > 0 && !truncated {
            self.store(q, resp.clone(), ttl, &l.ttl_offsets, l.question_end, false);
        }
        resp
    }

    fn handle(&self, q: &Query, raw: &[u8]) -> Vec<u8> {
        if let Some(resp) = self.local(q, raw) {
            return resp;
        }
        self.counters.queries.fetch_add(1, Ordering::Relaxed);
        self.cached(q, raw).unwrap_or_else(|| self.slow(q, raw))
    }
}

fn udp_loop(core: Arc<Core>, socket: Arc<UdpSocket>, jobs: SyncSender<Job>) {
    let mut buf = vec![0u8; 4096];
    while !core.stop.load(Ordering::Relaxed) {
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(e) => {
                log_limited("udp-recv", || format!("DNS guard: receive failed: {e}"));
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let started = Instant::now();
        let raw = &buf[..n];
        let q = match packet::parse_query(raw) {
            Ok(q) => q,
            Err(Reject::Respond(resp)) => {
                let _ = socket.send_to(&resp, from);
                continue;
            }
            Err(Reject::Drop) => continue,
        };
        if let Some(resp) = core.local(&q, raw) {
            let _ = socket.send_to(&packet::finalize(resp, &q, true), from);
            continue;
        }
        core.counters.queries.fetch_add(1, Ordering::Relaxed);
        if let Some(resp) = core.cached(&q, raw) {
            let _ = socket.send_to(&packet::finalize(resp, &q, true), from);
            core.counters.cached_ns.fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
            continue;
        }
        let job = Job { raw: raw.to_vec(), query: q, reply: Reply::Udp(socket.clone(), from) };
        match jobs.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) => {
                let Reply::Udp(sock, to) = &job.reply;
                let resp = packet::answer(&job.query, &job.raw, SERVFAIL, &[]);
                let _ = sock.send_to(&packet::finalize(resp, &job.query, true), *to);
                log_limited("queue", || "DNS guard: too many lookups at once; some were refused".to_string());
            }
        }
    }
}

fn worker_loop(core: Arc<Core>, jobs: Arc<Mutex<Receiver<Job>>>) {
    while !core.stop.load(Ordering::Relaxed) {
        let job = match lock(&jobs).recv_timeout(Duration::from_millis(500)) {
            Ok(j) => j,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let resp = core.slow(&job.query, &job.raw);
        let Reply::Udp(sock, to) = &job.reply;
        let _ = sock.send_to(&packet::finalize(resp, &job.query, true), *to);
    }
}

fn tcp_conn(core: &Core, mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.set_nodelay(true)?;
    for _ in 0..32 {
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).is_err() {
            return Ok(());
        }
        let mut raw = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut raw)?;
        let resp = match packet::parse_query(&raw) {
            Ok(q) => packet::finalize(core.handle(&q, &raw), &q, false),
            Err(Reject::Respond(resp)) => resp,
            Err(Reject::Drop) => return Ok(()),
        };
        let mut framed = Vec::with_capacity(resp.len() + 2);
        framed.extend_from_slice(&(resp.len().min(u16::MAX as usize) as u16).to_be_bytes());
        framed.extend_from_slice(&resp[..resp.len().min(u16::MAX as usize)]);
        stream.write_all(&framed)?;
    }
    Ok(())
}

fn tcp_loop(core: Arc<Core>, listener: TcpListener) {
    for conn in listener.incoming() {
        if core.stop.load(Ordering::Relaxed) {
            return;
        }
        match conn {
            Ok(stream) => {
                let _ = tcp_conn(&core, stream);
            }
            Err(e) => {
                log_limited("tcp-accept", || format!("DNS guard: TCP accept failed: {e}"));
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn bind_pair(ip: IpAddr, port: u16) -> io::Result<(UdpSocket, TcpListener)> {
    let mut last = None;
    for _ in 0..8 {
        let udp = UdpSocket::bind(SocketAddr::new(ip, port))?;
        let actual = udp.local_addr()?;
        match TcpListener::bind(actual) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) if port == 0 => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::ErrorKind::AddrInUse.into()))
}

impl Server {
    pub fn start(cfg: ServerConfig, policy: Policy) -> io::Result<Server> {
        let Some((&first, rest)) = cfg.listen.split_first() else {
            return Err(io::Error::other("nothing to listen on"));
        };
        let mut sockets = vec![bind_pair(first, cfg.port)?];
        let port = sockets[0].0.local_addr()?.port();
        for ip in rest {
            match bind_pair(*ip, port) {
                Ok(pair) => sockets.push(pair),
                Err(e) => log::info!("DNS guard: not listening on {ip}: {e}"),
            }
        }
        let workers = cfg.workers.clamp(1, 8);
        let forwarder = Forwarder::new(cfg.upstream.clone(), workers);
        let core = Arc::new(Core {
            cache: Mutex::new(Cache::new(cfg.cache_size)),
            cfg,
            policy: RwLock::new(Arc::new(policy)),
            forwarder,
            counters: Counters::default(),
            top: Mutex::new(HashMap::new()),
            events: Mutex::new(Vec::new()),
            decisions: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
        });
        let (tx, rx) = sync_channel::<Job>(QUEUE);
        let rx = Arc::new(Mutex::new(rx));
        let mut threads = Vec::new();
        let (mut udp_addrs, mut tcp_addrs) = (Vec::new(), Vec::new());
        let spawn = |name: String, f: Box<dyn FnOnce() + Send>| thread::Builder::new().name(name).spawn(f);
        for i in 0..workers {
            let (c, r) = (core.clone(), rx.clone());
            threads.push(spawn(format!("dns-worker-{i}"), Box::new(move || worker_loop(c, r)))?);
        }
        for (udp, tcp) in sockets {
            udp.set_read_timeout(Some(Duration::from_millis(1000)))?;
            udp_addrs.push(udp.local_addr()?);
            tcp_addrs.push(tcp.local_addr()?);
            let (c, s, t) = (core.clone(), Arc::new(udp), tx.clone());
            threads.push(spawn("dns-udp".into(), Box::new(move || udp_loop(c, s, t)))?);
            let c = core.clone();
            threads.push(spawn("dns-tcp".into(), Box::new(move || tcp_loop(c, tcp)))?);
        }
        Ok(Server { core, threads, udp: udp_addrs, tcp: tcp_addrs })
    }

    pub fn udp_addrs(&self) -> &[SocketAddr] {
        &self.udp
    }

    pub fn port(&self) -> u16 {
        self.udp.first().map_or(0, SocketAddr::port)
    }

    pub fn listens_v6(&self) -> bool {
        self.udp.iter().any(SocketAddr::is_ipv6)
    }

    pub fn upstream(&self) -> &Upstream {
        self.core.forwarder.upstream()
    }

    pub fn set_policy(&self, policy: Policy) {
        *self.core.policy.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(policy);
        lock(&self.core.decisions).clear();
        lock(&self.core.cache).clear();
    }

    pub fn alive(&self) -> bool {
        !self.threads.iter().any(JoinHandle::is_finished)
    }

    pub fn snapshot(&self) -> Snapshot {
        self.core.counters.snapshot()
    }

    pub fn cache_len(&self) -> usize {
        lock(&self.core.cache).len()
    }

    pub fn take_top(&self) -> HashMap<String, u64> {
        std::mem::take(&mut *lock(&self.core.top))
    }

    pub fn take_events(&self) -> Vec<Blocked> {
        std::mem::take(&mut *lock(&self.core.events))
    }

    pub fn stop(self) {
        self.core.stop.store(true, Ordering::SeqCst);
        for addr in &self.tcp {
            let target = if addr.ip().is_unspecified() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
            } else {
                *addr
            };
            let _ = TcpStream::connect_timeout(&target, Duration::from_millis(300));
        }
        for t in self.threads {
            let _ = t.join();
        }
    }
}

pub fn probe(addr: SocketAddr, timeout: Duration) -> bool {
    let q = packet::Question { name: PROBE_NAME.into(), qtype: TYPE_A, qclass: packet::CLASS_IN };
    super::upstream::udp_exchange(addr, &q, timeout)
        .is_ok_and(|resp| packet::addresses(&resp).contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)))
}
