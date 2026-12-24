use super::cache::{Cache, Fresh, Key};
use super::packet::{
    self, Header, Message, Question, Record, Reject, CLASS_IN, NOERROR, NXDOMAIN, SERVFAIL, TYPE_A, TYPE_AAAA,
};
use super::policy::{Kind, Policy};
use super::server::{probe, Server, ServerConfig};
use super::stats::{self, Stats};
use super::upstream::{tcp_exchange, udp_exchange, Upstream};
use super::*;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const ANSWER_IP: [u8; 4] = [93, 184, 216, 34];

fn q(name: &str, qtype: u16) -> Question {
    Question { name: name.into(), qtype, qclass: CLASS_IN }
}

fn query_bytes(id: u16, name: &str, qtype: u16, edns: Option<u16>) -> Vec<u8> {
    packet::build_query(id, &q(name, qtype), edns).unwrap()
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn rec(name: &str, rtype: u16, ttl: u32, data: Vec<u8>) -> Record {
    Record { name: name.into(), rtype, class: CLASS_IN, ttl, data }
}

fn sample_message() -> Message {
    Message {
        header: Header { id: 0x1234, flags: 0x8180, ..Default::default() },
        questions: vec![q("www.example.com", TYPE_A)],
        answers: vec![
            rec("www.example.com", TYPE_A, 300, ANSWER_IP.to_vec()),
            rec("www.example.com", TYPE_AAAA, 120, vec![0x20; 16]),
        ],
        authority: vec![],
        additional: vec![rec("ns.example.com", TYPE_A, 60, vec![1, 2, 3, 4])],
    }
}

fn fresh<'a>(packet: Vec<u8>, l: &'a packet::Layout, ttl: u32) -> Fresh<'a> {
    Fresh { packet, question_end: l.question_end, ttl_offsets: &l.ttl_offsets, ttl, blocked: false }
}

#[test]
fn message_round_trips() {
    let m = sample_message();
    let wire = packet::build_message(&m).unwrap();
    let back = packet::parse_message(&wire).unwrap();
    assert_eq!(back.questions, m.questions);
    assert_eq!(back.answers, m.answers);
    assert_eq!(back.additional, m.additional);
    assert_eq!(back.header.an, 2);
    assert_eq!(packet::build_message(&back).unwrap(), wire);
    assert_eq!(packet::addresses(&wire), vec![IpAddr::from(ANSWER_IP), IpAddr::from([0x20u8; 16])]);
}

#[test]
fn names_are_lowercased_and_escaped_round_trip() {
    let mut out = Vec::new();
    packet::encode_name("WWW.Example.COM.", &mut out).unwrap();
    assert_eq!(packet::read_name(&out, 0).unwrap(), ("www.example.com".to_string(), out.len()));
    let odd = "a\\.b.c\\092d.\\000x.test";
    let mut wire = Vec::new();
    packet::encode_name(odd, &mut wire).unwrap();
    let (name, end) = packet::read_name(&wire, 0).unwrap();
    assert_eq!(end, wire.len());
    let mut again = Vec::new();
    packet::encode_name(&name, &mut again).unwrap();
    assert_eq!(again, wire);
    assert!(packet::encode_name("a..b", &mut Vec::new()).is_none());
    assert!(packet::encode_name(&"x".repeat(64), &mut Vec::new()).is_none());
    let long = ["abcdefghij"; 30].join(".");
    assert!(packet::encode_name(&long, &mut Vec::new()).is_none());
    let mut root = Vec::new();
    packet::encode_name("", &mut root).unwrap();
    assert_eq!(root, vec![0]);
}

#[test]
fn compressed_names_are_followed_safely() {
    let mut wire = query_bytes(7, "www.example.com", TYPE_A, None);
    wire[2] |= 0x80;
    wire[7] = 2;
    let cname_at = wire.len() + 12;
    wire.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'c', b'd', b'n', 0xc0, 0x10]);
    wire.extend_from_slice(&[0xc0, cname_at as u8, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 0, 0, 1]);
    let m = packet::parse_message(&wire).unwrap();
    assert_eq!(m.answers[0].name, "www.example.com");
    let (target, _) = packet::read_name(&wire, cname_at).unwrap();
    assert_eq!(target, "cdn.example.com");
    assert_eq!(m.answers[1].name, "cdn.example.com");
    assert_eq!(packet::addresses(&wire), vec![IpAddr::from([10u8, 0, 0, 1])]);
    let l = packet::layout(&wire).unwrap();
    assert_eq!(l.answer_ttl, Some(30));
    assert_eq!(l.ttl_offsets.len(), 2);
    let looped = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 12];
    assert!(packet::read_name(&looped, 12).is_none());
    let forward = [0xc0u8, 4, 0, 0, 1, b'a', 0];
    assert!(packet::read_name(&forward, 0).is_none());
    let mut chain = vec![1u8, b'a', 0];
    let mut prev = 0usize;
    for _ in 0..100 {
        let at = chain.len();
        chain.extend_from_slice(&[1, b'b', 0xc0 | (prev >> 8) as u8, prev as u8]);
        prev = at;
    }
    assert!(packet::read_name(&chain, prev).is_none());
    let mut hops = vec![1u8, b'a', 0];
    let mut last = 0usize;
    for _ in 0..80 {
        let at = hops.len();
        hops.extend_from_slice(&[0xc0 | (last >> 8) as u8, last as u8]);
        last = at;
    }
    assert!(packet::read_name(&hops, last).is_none());
}

#[test]
fn queries_are_parsed_and_bad_ones_rejected() {
    let raw = query_bytes(0xbeef, "Mail.Example.org", TYPE_AAAA, Some(4096));
    let parsed = packet::parse_query(&raw).unwrap();
    assert_eq!(parsed.id, 0xbeef);
    assert!(parsed.rd);
    assert_eq!(parsed.question, q("mail.example.org", TYPE_AAAA));
    assert_eq!(parsed.edns, Some(4096));
    assert_eq!(parsed.udp_limit(), 1232);
    assert_eq!(packet::parse_query(&raw[..5]), Err(Reject::Drop));
    let mut resp = raw.clone();
    resp[2] |= 0x80;
    assert_eq!(packet::parse_query(&resp), Err(Reject::Drop));
    let rcode_of = |r: Result<packet::Query, Reject>| match r {
        Err(Reject::Respond(r)) => {
            let h = Header::parse(&r).unwrap();
            assert!(h.is_response());
            assert_eq!(h.id, 0xbeef);
            h.rcode()
        }
        other => panic!("{other:?}"),
    };
    let mut two = raw.clone();
    two[5] = 2;
    assert_eq!(rcode_of(packet::parse_query(&two)), packet::FORMERR);
    let mut notify = raw.clone();
    notify[2] |= 0x20;
    assert_eq!(rcode_of(packet::parse_query(&notify)), packet::NOTIMP);
    assert_eq!(rcode_of(packet::parse_query(&raw[..raw.len() - 13])), packet::FORMERR);
}

#[test]
fn big_answers_are_truncated_for_udp() {
    let raw = query_bytes(9, "big.example.com", TYPE_A, None);
    let parsed = packet::parse_query(&raw).unwrap();
    let ip = [10u8, 0, 0, 1];
    let records: Vec<(u16, u32, &[u8])> = (0..60).map(|_| (TYPE_A, 60, &ip[..])).collect();
    let full = packet::answer(&parsed, &raw, NOERROR, &records);
    assert!(full.len() > 512);
    let udp = packet::finalize(full.clone(), &parsed, true);
    let h = Header::parse(&udp).unwrap();
    assert!(h.truncated());
    assert_eq!((h.an, udp.len()), (0, parsed.question_end));
    assert_eq!(packet::finalize(full.clone(), &parsed, false), full);
    let with_edns = packet::parse_query(&query_bytes(9, "big.example.com", TYPE_A, Some(1232))).unwrap();
    let ok = packet::finalize(full, &with_edns, true);
    let h = Header::parse(&ok).unwrap();
    assert!(!h.truncated());
    assert_eq!(h.ar, 1);
}

#[test]
fn opt_records_are_stripped_before_caching() {
    let mut m = sample_message();
    m.additional.push(Record { name: String::new(), rtype: packet::TYPE_OPT, class: 1232, ttl: 0, data: vec![] });
    let wire = packet::build_message(&m).unwrap();
    assert!(packet::layout(&wire).unwrap().opt.is_some());
    let (stripped, l) = packet::strip_opt(wire).unwrap();
    assert!(l.opt.is_none());
    assert_eq!(Header::parse(&stripped).unwrap().ar, 1);
    assert_eq!(packet::parse_message(&stripped).unwrap().additional.len(), 1);
}

#[test]
fn negative_answers_use_the_soa_minimum() {
    let mut soa = Vec::new();
    packet::encode_name("ns.example.com", &mut soa).unwrap();
    packet::encode_name("admin.example.com", &mut soa).unwrap();
    for v in [1u32, 2, 3, 4, 120] {
        soa.extend_from_slice(&v.to_be_bytes());
    }
    let m = Message {
        header: Header { id: 1, flags: 0x8183, ..Default::default() },
        questions: vec![q("gone.example.com", TYPE_A)],
        authority: vec![rec("example.com", packet::TYPE_SOA, 900, soa)],
        ..Default::default()
    };
    let l = packet::layout(&packet::build_message(&m).unwrap()).unwrap();
    assert_eq!((l.answer_ttl, l.negative_ttl), (None, Some(120)));
}

#[test]
fn malformed_input_never_panics() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let seeds = [
        packet::build_message(&sample_message()).unwrap(),
        query_bytes(1, "a.b.c.example.net", TYPE_A, Some(1232)),
        query_bytes(2, "x.y", TYPE_AAAA, None),
    ];
    let mut cache = Cache::new(64);
    let now = Instant::now();
    for round in 0..20_000 {
        let mut buf = if round % 4 == 0 {
            (0..rng.below(80)).map(|_| rng.byte()).collect::<Vec<u8>>()
        } else {
            let mut b = seeds[rng.below(seeds.len())].clone();
            for _ in 0..1 + rng.below(6) {
                let i = rng.below(b.len());
                b[i] = match rng.below(4) {
                    0 => 0xc0,
                    1 => 0,
                    2 => 0xff,
                    _ => rng.byte(),
                };
            }
            if rng.below(5) == 0 {
                let cut = rng.below(b.len());
                b.truncate(cut);
            }
            b
        };
        let _ = packet::parse_message(&buf);
        let _ = packet::layout(&buf);
        let _ = packet::strip_opt(buf.clone());
        let _ = packet::addresses(&buf);
        let _ = packet::response_matches(&buf, 1, &q("a.b.c.example.net", TYPE_A));
        let _ = packet::read_name(&buf, rng.below(buf.len() + 2));
        if let Ok(parsed) = packet::parse_query(&buf) {
            let resp = packet::answer(&parsed, &buf, NOERROR, &[(TYPE_A, 5, &ANSWER_IP[..])]);
            let _ = packet::finalize(resp.clone(), &parsed, true);
            let l = packet::layout(&resp).unwrap();
            cache.insert(Key::of(&parsed), fresh(resp, &l, 5), now);
            let _ = cache.get(&Key::of(&parsed), &parsed, &buf, now);
            buf.truncate(parsed.question_end / 2);
            let _ = cache.get(&Key::of(&parsed), &parsed, &buf, now);
        }
    }
}

fn cached_answer(raw: &[u8], ttl: u32) -> (packet::Query, Vec<u8>, packet::Layout) {
    let parsed = packet::parse_query(raw).unwrap();
    let resp = packet::answer(&parsed, raw, NOERROR, &[(TYPE_A, ttl, &ANSWER_IP[..])]);
    let l = packet::layout(&resp).unwrap();
    (parsed, resp, l)
}

#[test]
fn cache_respects_ttl_and_rewrites_ids() {
    let raw = query_bytes(1, "ttl.example.com", TYPE_A, None);
    let (parsed, resp, l) = cached_answer(&raw, 300);
    let mut cache = Cache::new(100);
    let t0 = Instant::now();
    cache.insert(Key::of(&parsed), fresh(resp, &l, 5), t0);
    let mut other = query_bytes(0x4242, "TTL.Example.COM", TYPE_A, None);
    other[2] &= !0x01;
    let p2 = packet::parse_query(&other).unwrap();
    let hit = cache.get(&Key::of(&p2), &p2, &other, t0 + Duration::from_secs(2)).unwrap();
    let m = packet::parse_message(&hit.packet).unwrap();
    assert_eq!(m.header.id, 0x4242);
    assert!(!m.header.rd());
    assert_eq!(m.answers[0].ttl, 298);
    assert_eq!(&hit.packet[12..p2.question_end], &other[12..p2.question_end]);
    assert!(cache.get(&Key::of(&p2), &p2, &other, t0 + Duration::from_secs(5)).is_none());
    assert!(cache.is_empty());
    let zero = Fresh { packet: vec![0; 40], question_end: 20, ttl_offsets: &[], ttl: 0, blocked: false };
    cache.insert(Key::of(&parsed), zero, t0);
    assert!(cache.is_empty());
}

#[test]
fn cache_stays_bounded_and_keeps_recent_entries() {
    let mut cache = Cache::new(100);
    let t0 = Instant::now();
    let hot = query_bytes(1, "hot.example.com", TYPE_A, None);
    let (hp, hresp, hl) = cached_answer(&hot, 600);
    cache.insert(Key::of(&hp), fresh(hresp, &hl, 600), t0);
    for i in 0..1000 {
        let raw = query_bytes(1, &format!("n{i}.example.com"), TYPE_A, None);
        let (p, resp, l) = cached_answer(&raw, 600);
        cache.insert(Key::of(&p), fresh(resp, &l, 600), t0);
        let _ = cache.get(&Key::of(&hp), &hp, &hot, t0);
        assert!(cache.len() <= 100);
    }
    assert!(cache.get(&Key::of(&hp), &hp, &hot, t0).is_some());
}

fn test_policy() -> Policy {
    Policy {
        blocklist: ["evil.example.com", "riotgames.com", "allowed-by-me.example.net"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        allow: vec!["allowed-by-me.example.net".into()],
        block: vec!["playvalorant.com".into(), "*.custom-bad.example".into()],
        links: Default::default(),
        lookalikes: true,
    }
}

#[test]
fn block_decisions() {
    let p = test_policy();
    let d = p.decide("cdn.EVIL.example.com.");
    assert!(d.blocked);
    assert_eq!(d.kind, Kind::Blocklist);
    assert_eq!(p.decide("x.custom-bad.example").kind, Kind::Custom);
    assert!(!p.decide("notevil.example.com").blocked);
    assert!(!p.decide("example.com").blocked);
    assert!(!p.decide("1.168.192.in-addr.arpa").blocked);
    assert!(!p.decide("localhost").blocked);
    let fake = p.decide("icicibamk.com");
    assert!(fake.blocked, "{fake:?}");
    assert_eq!(fake.kind, Kind::Lookalike);
    assert!(p.decide("sbi-kyc-update.in").reason.contains("SBI"));
    assert!(!p.decide("random-site.xyz").blocked);
    let off = Policy { lookalikes: false, ..test_policy() };
    assert!(!off.decide("icicibamk.com").blocked);
}

#[test]
fn safe_list_wins_over_every_block() {
    let p = test_policy();
    for name in [
        "riotgames.com",
        "auth.riotgames.com",
        "playvalorant.com",
        "shared.pvp.net",
        "valorant.secure.dyn.riotcdn.net",
        "update.microsoft.com",
        "fe2.update.microsoft.com",
        "download.windowsupdate.com",
        "activation-v2.sls.microsoft.com",
        "www.msftconnecttest.com",
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "malware-filter.gitlab.io",
        "mb-api.abuse.ch",
    ] {
        let d = p.decide(name);
        assert!(!d.blocked, "{name}: {d:?}");
        assert_eq!(d.kind, Kind::SafeList, "{name}");
    }
    let d = p.decide("allowed-by-me.example.net");
    assert_eq!((d.blocked, d.kind), (false, Kind::Allowlist));
    assert!(!super::policy::safe("riotgames.com.evil.net"));
    assert!(!super::policy::safe("notgithub.com"));
}

#[test]
fn upstream_follows_the_users_dns_choice() {
    let mut cfg = Config::default();
    let up = upstream_for(&cfg);
    assert_eq!(up.label, "AdGuard DNS");
    assert!(up.doh.as_deref().is_some_and(|u| u.starts_with("https://")));
    assert_eq!(up.first_v4(), Some("94.140.14.14".parse().unwrap()));
    cfg.dns = Target::from_provider(find_provider("quad9").unwrap()).to_config(true, vec![]);
    let up = upstream_for(&cfg);
    assert_eq!(up.first_v4(), Some("9.9.9.9".parse().unwrap()));
    assert_eq!(up.doh.as_deref(), Some("https://dns.quad9.net/dns-query"));
    cfg.dns_guard.doh = false;
    assert_eq!(upstream_for(&cfg).doh, None);
    cfg.dns_guard.upstream = "127.0.0.1, 192.168.1.1".into();
    let up = upstream_for(&cfg);
    assert_eq!(up.servers, vec!["192.168.1.1:53".parse::<SocketAddr>().unwrap()]);
    cfg.dns_guard.upstream = "127.0.0.1".into();
    assert_eq!(upstream_for(&cfg).label, "AdGuard DNS");
}

#[test]
fn guard_dns_keeps_the_real_upstream_as_backup() {
    let up = Upstream {
        label: "x".into(),
        servers: vec!["9.9.9.9:53".parse().unwrap(), "[2620:fe::fe]:53".parse().unwrap()],
        doh: None,
    };
    let (v4, v6) = super::system::wanted_with(up.first_v4(), up.first_v6(), true);
    assert_eq!(v4, vec![IpAddr::V4(Ipv4Addr::LOCALHOST), "9.9.9.9".parse().unwrap()]);
    assert_eq!(v6, vec![IpAddr::V6(Ipv6Addr::LOCALHOST), "2620:fe::fe".parse().unwrap()]);
    assert!(super::system::wanted_with(up.first_v4(), up.first_v6(), false).1.is_empty());
    assert_eq!(super::system::clean_servers("127.0.0.1,8.8.8.8 1.1.1.1;bad"), vec!["8.8.8.8", "1.1.1.1"]);
}

#[test]
fn stats_roll_over_and_merge_top_domains() {
    let mut s = Stats::default();
    let snap = |queries, blocked| Snapshot { queries, blocked, ..Default::default() };
    s.absorb(snap(10, 2), [("a.test".to_string(), 2)].into_iter().collect(), "2026-12-22");
    s.absorb(snap(5, 3), [("b.test".to_string(), 3)].into_iter().collect(), "2026-12-22");
    assert_eq!((s.queries_today, s.blocked_today), (15, 5));
    assert_eq!(s.top_today[0].domain, "b.test");
    assert_eq!(s.top_today.len(), 2);
    s.absorb(snap(1, 0), Default::default(), "2026-12-23");
    assert_eq!((s.queries_today, s.queries_total, s.blocked_total), (1, 16, 5));
    assert!(s.top_today.is_empty());
    let d = stats::delta(snap(7, 1), snap(10, 2));
    assert_eq!((d.queries, d.blocked), (0, 0));
}

struct FakeUpstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

fn fake_answer(parsed: &packet::Query, raw: &[u8]) -> Vec<u8> {
    if parsed.question.name.starts_with("missing.") {
        return packet::answer(parsed, raw, NXDOMAIN, &[]);
    }
    match parsed.question.qtype {
        TYPE_A => packet::answer(parsed, raw, NOERROR, &[(TYPE_A, 300, &ANSWER_IP[..])]),
        _ => packet::answer(parsed, raw, NOERROR, &[]),
    }
}

fn serve_tcp(tcp: TcpListener, hits: Arc<AtomicUsize>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        let Ok((mut c, _)) = tcp.accept() else {
            thread::sleep(Duration::from_millis(10));
            continue;
        };
        let _ = c.set_nonblocking(false);
        let mut len = [0u8; 2];
        if c.read_exact(&mut len).is_err() {
            continue;
        }
        let mut raw = vec![0u8; u16::from_be_bytes(len) as usize];
        if c.read_exact(&mut raw).is_err() {
            continue;
        }
        let Ok(parsed) = packet::parse_query(&raw) else { continue };
        hits.fetch_add(1, Ordering::SeqCst);
        let resp = fake_answer(&parsed, &raw);
        let mut framed = (resp.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&resp);
        let _ = c.write_all(&framed);
    }
}

impl FakeUpstream {
    fn start(truncate_udp: bool) -> FakeUpstream {
        let (udp, tcp) = (0..50)
            .find_map(|_| {
                let udp = UdpSocket::bind("127.0.0.1:0").ok()?;
                let tcp = TcpListener::bind(udp.local_addr().ok()?).ok()?;
                Some((udp, tcp))
            })
            .expect("no free port");
        let addr = udp.local_addr().unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        let (h, s) = (hits.clone(), stop.clone());
        threads.push(thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !s.load(Ordering::SeqCst) {
                let Ok((n, from)) = udp.recv_from(&mut buf) else { continue };
                let Ok(parsed) = packet::parse_query(&buf[..n]) else { continue };
                h.fetch_add(1, Ordering::SeqCst);
                let mut resp = fake_answer(&parsed, &buf[..n]);
                if truncate_udp {
                    resp.truncate(parsed.question_end);
                    resp[2] |= 0x02;
                    resp[6..8].copy_from_slice(&[0, 0]);
                }
                let _ = udp.send_to(&resp, from);
            }
        }));
        if truncate_udp {
            tcp.set_nonblocking(true).unwrap();
            let (h, s) = (hits.clone(), stop.clone());
            threads.push(thread::spawn(move || serve_tcp(tcp, h, s)));
        }
        FakeUpstream { addr, hits, stop, threads }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads {
            let _ = t.join();
        }
    }
}

fn start_guard(upstream: SocketAddr, mode: BlockMode) -> Server {
    let start = || {
        let cfg = ServerConfig {
            listen: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port: 0,
            upstream: Upstream { label: "fake".into(), servers: vec![upstream], doh: None },
            block_mode: mode,
            block_ttl: 60,
            max_ttl: 86_400,
            cache_size: 1000,
            workers: 2,
        };
        Server::start(cfg, test_policy())
    };
    (0..20).find_map(|_| start().ok()).unwrap_or_else(|| start().unwrap())
}

fn ask(server: SocketAddr, name: &str, qtype: u16) -> Vec<u8> {
    udp_exchange(server, &q(name, qtype), Duration::from_secs(5)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn end_to_end_blocks_forwards_and_caches() {
    let fake = FakeUpstream::start(false);
    let guard = start_guard(fake.addr, BlockMode::Null);
    let addr = guard.udp_addrs()[0];
    assert_ne!(addr.port(), 53);
    assert!(probe(addr, Duration::from_secs(2)));

    let first = ask(addr, "www.example.com", TYPE_A);
    assert_eq!(packet::addresses(&first), vec![IpAddr::from(ANSWER_IP)]);
    assert_eq!(fake.hits(), 1);
    let again = ask(addr, "WWW.example.COM", TYPE_A);
    assert_eq!(packet::addresses(&again), vec![IpAddr::from(ANSWER_IP)]);
    assert_eq!(fake.hits(), 1);
    assert!(packet::parse_message(&again).unwrap().answers[0].ttl <= 300);

    let blocked = ask(addr, "cdn.evil.example.com", TYPE_A);
    assert_eq!(packet::addresses(&blocked), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
    let blocked6 = ask(addr, "evil.example.com", TYPE_AAAA);
    assert_eq!(packet::addresses(&blocked6), vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)]);
    let fake_bank = ask(addr, "icicibamk.com", TYPE_A);
    assert_eq!(packet::addresses(&fake_bank), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
    let _ = ask(addr, "cdn.evil.example.com", TYPE_A);
    let riot = ask(addr, "auth.riotgames.com", TYPE_A);
    assert_eq!(packet::addresses(&riot), vec![IpAddr::from(ANSWER_IP)]);
    assert_eq!(fake.hits(), 2);

    let missing = ask(addr, "missing.example.org", TYPE_A);
    assert_eq!(Header::parse(&missing).unwrap().rcode(), NXDOMAIN);
    let _ = ask(addr, "missing.example.org", TYPE_A);
    assert_eq!(fake.hits(), 3);

    let junk = UdpSocket::bind("127.0.0.1:0").unwrap();
    let cut = query_bytes(5, "x.example.com", TYPE_A, None);
    for bad in [&b"\x00"[..], &[0xffu8; 40][..], &cut[..20], &[0u8; 12][..]] {
        junk.send_to(bad, addr).unwrap();
    }
    assert!(probe(addr, Duration::from_secs(2)));

    let over_tcp = tcp_exchange(addr, &q("tcp.example.com", TYPE_A), Duration::from_secs(5)).unwrap();
    assert_eq!(packet::addresses(&over_tcp), vec![IpAddr::from(ANSWER_IP)]);

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(addr).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let raw = query_bytes(77, "www.example.com", TYPE_A, None);
    let mut buf = [0u8; 1024];
    let before = guard.snapshot();
    let rounds = 2000u32;
    let started = Instant::now();
    for _ in 0..rounds {
        client.send(&raw).unwrap();
        let n = client.recv(&mut buf).unwrap();
        assert!(n > 12 && buf[..2] == 77u16.to_be_bytes());
    }
    let rtt = started.elapsed() / rounds;
    let after = guard.snapshot();
    let served = after.cached - before.cached;
    let inside = Duration::from_nanos((after.cached_ns - before.cached_ns) / served.max(1));
    eprintln!("cached lookups: {rtt:?} round trip, {inside:?} inside the resolver ({served} answers)");
    assert_eq!(served, rounds as u64);
    assert!(inside < Duration::from_millis(1), "{inside:?}");
    assert!(rtt < Duration::from_millis(5), "{rtt:?}");

    let snap = guard.snapshot();
    assert!(snap.blocked >= 4, "{snap:?}");
    assert!(guard.cache_len() >= 3);
    let events = guard.take_events();
    assert!(events.iter().any(|e| e.domain == "cdn.evil.example.com"));
    assert!(events.iter().any(|e| e.domain == "icicibamk.com"), "{events:?}");
    let top = guard.take_top();
    assert_eq!(top.get("cdn.evil.example.com"), Some(&2));
    assert!(guard.alive());
    guard.stop();
    fake.stop();
}

#[test]
fn end_to_end_nxdomain_mode_and_new_policy() {
    let fake = FakeUpstream::start(false);
    let guard = start_guard(fake.addr, BlockMode::Nxdomain);
    let addr = guard.udp_addrs()[0];
    let r = ask(addr, "evil.example.com", TYPE_A);
    assert_eq!(Header::parse(&r).unwrap().rcode(), NXDOMAIN);
    let ok = ask(addr, "later.example.com", TYPE_A);
    assert_eq!(packet::addresses(&ok), vec![IpAddr::from(ANSWER_IP)]);
    guard.set_policy(Policy { block: vec!["later.example.com".into()], ..test_policy() });
    let now_blocked = ask(addr, "later.example.com", TYPE_A);
    assert_eq!(Header::parse(&now_blocked).unwrap().rcode(), NXDOMAIN);
    guard.stop();
    fake.stop();
}

#[test]
fn truncated_upstream_answers_are_retried_over_tcp() {
    let fake = FakeUpstream::start(true);
    let guard = start_guard(fake.addr, BlockMode::Null);
    let r = ask(guard.udp_addrs()[0], "tc.example.com", TYPE_A);
    assert_eq!(packet::addresses(&r), vec![IpAddr::from(ANSWER_IP)]);
    assert_eq!(fake.hits(), 2);
    guard.stop();
    fake.stop();
}

#[test]
fn dead_upstream_gives_servfail_without_hanging() {
    let dead = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let guard = start_guard(dead, BlockMode::Null);
    let started = Instant::now();
    let r = ask(guard.udp_addrs()[0], "down.example.com", TYPE_A);
    assert_eq!(Header::parse(&r).unwrap().rcode(), SERVFAIL);
    assert!(started.elapsed() < Duration::from_secs(4));
    let blocked = ask(guard.udp_addrs()[0], "evil.example.com", TYPE_A);
    assert_eq!(packet::addresses(&blocked), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
    assert!(guard.snapshot().failed >= 1);
    guard.stop();
}

#[test]
fn config_defaults_keep_the_guard_off() {
    let d = ResolverConfig::default();
    assert!(!d.enabled);
    assert_eq!((d.port, d.cache_size, d.block_mode), (53, 10_000, BlockMode::Null));
    let parsed: ResolverConfig = serde_json::from_str(r#"{"enabled":true,"block_mode":"nxdomain"}"#).unwrap();
    assert!(parsed.enabled);
    assert_eq!(parsed.block_mode, BlockMode::Nxdomain);
    assert!(parsed.doh);
    assert_eq!(normalize_input("https://Login.Example.com/path?x=1"), "login.example.com");
    assert_eq!(normalize_input("Example.org."), "example.org");
}

fn default_policy() -> Policy {
    Policy { lookalikes: true, ..Policy::default() }
}

#[test]
fn official_tenants_on_hosting_services_are_allowed() {
    let p = default_policy();
    for name in [
        "microsoft.github.io",
        "google.github.io",
        "facebook.github.io",
        "apple.github.io",
        "amazon.github.io",
        "microsoftedge.github.io",
        "microsoftdocs.github.io",
        "microsoft.sharepoint.com",
        "microsoft-my.sharepoint.com",
        "learn.microsoft.github.io",
    ] {
        let d = p.decide(name);
        assert!(!d.blocked, "{name}: {d:?}");
    }
}

#[test]
fn known_scams_are_still_blocked() {
    let p = default_policy();
    for name in [
        "icicibamk.com",
        "sbi-kyc-update.in",
        "onlinesbi.co.in.kyc-verify.xyz",
        "hdfcbank.secure-login.top",
        "hdfcbank-reward.top",
        "paytm-refund.online",
        "axisbank-kyc-update.com",
        "sbi-kyc.web.app",
        "xn--80ak6aa92e.com",
    ] {
        let d = p.decide(name);
        assert!(d.blocked, "{name}: {d:?}");
    }
}

#[test]
fn major_legitimate_sites_stay_allowed() {
    let p = default_policy();
    for name in [
        "onlinesbi.sbi",
        "sbi.co.in",
        "netbanking.hdfcbank.com",
        "icicibank.com",
        "infinity.icicibank.com",
        "axisbank.com",
        "kotak.com",
        "pnbindia.in",
        "bankofbaroda.in",
        "canarabank.com",
        "unionbankofindia.co.in",
        "idfcfirstbank.com",
        "yesbank.in",
        "indusind.com",
        "paytm.com",
        "phonepe.com",
        "pay.google.com",
        "npci.org.in",
        "bhimupi.org.in",
        "amazonpay.in",
        "mobikwik.com",
        "cred.club",
        "google.com",
        "accounts.google.com",
        "mail.google.com",
        "youtube.com",
        "fonts.googleapis.com",
        "www.gstatic.com",
        "play.google.com",
        "login.microsoftonline.com",
        "outlook.office365.com",
        "teams.microsoft.com",
        "onedrive.live.com",
        "xbox.com",
        "learn.microsoft.com",
        "apple.com",
        "icloud.com",
        "appleid.apple.com",
        "amazon.in",
        "aws.amazon.com",
        "m.media-amazon.com",
        "primevideo.com",
        "riotgames.com",
        "playvalorant.com",
        "auth.riotgames.com",
        "store.steampowered.com",
        "steamcommunity.com",
        "discord.com",
        "discord.gg",
        "cdn.discordapp.com",
        "github.com",
        "docs.github.com",
        "raw.githubusercontent.com",
        "registry.npmjs.org",
        "www.npmjs.com",
        "pypi.org",
        "files.pythonhosted.org",
        "crates.io",
        "static.crates.io",
        "docs.rs",
        "doc.rust-lang.org",
        "docs.python.org",
        "developer.mozilla.org",
        "stackoverflow.com",
        "en.wikipedia.org",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "cdnjs.cloudflare.com",
        "www.cloudflare.com",
        "web.whatsapp.com",
        "instagram.com",
        "facebook.com",
        "irctc.co.in",
        "incometax.gov.in",
        "uidai.gov.in",
        "flipkart.com",
        "jio.com",
        "airtel.in",
    ] {
        let d = p.decide(name);
        assert!(!d.blocked, "{name}: {d:?}");
    }
}

fn win(ok: u64, failed: u64, secs: u64, recent_ok: u64) -> super::health::Window {
    super::health::Window { ok, failed, span: Duration::from_secs(secs), recent_ok }
}

#[test]
fn upstream_is_dead_only_when_nearly_every_lookup_fails() {
    use super::health::{judge, Upstream as U};
    assert_eq!(judge(win(0, 30, 55, 0), false), U::Dead);
    assert_eq!(judge(win(1, 12, 50, 0), false), U::Dead);
    assert_eq!(judge(win(0, 9, 55, 0), false), U::Unknown);
    assert_eq!(judge(win(0, 40, 20, 0), false), U::Unknown);
    assert_eq!(judge(win(5, 15, 55, 0), false), U::Unknown);
    assert_eq!(judge(win(0, 30, 55, 1), false), U::Unknown);
    assert_eq!(judge(win(50, 2, 55, 3), false), U::Healthy);
    assert_eq!(judge(win(0, 0, 55, 0), false), U::Unknown);
    assert_eq!(judge(win(0, 5, 20, 0), true), U::Dead);
    assert_eq!(judge(win(1, 5, 20, 0), true), U::Dead);
    assert_eq!(judge(win(0, 5, 10, 0), true), U::Unknown);
    assert_eq!(judge(win(0, 3, 20, 0), true), U::Unknown);
    assert_eq!(judge(win(0, 5, 20, 0), false), U::Unknown);
}

#[test]
fn upstream_watch_keeps_a_recent_window() {
    use super::health::{Sample, Watch, WINDOW};
    let t0 = Instant::now();
    let mut w = Watch::default();
    for i in 0..30u64 {
        w.push(Sample { at: t0 + Duration::from_secs(i * 5), ok: 100, failed: i * 2 });
    }
    let win = w.window();
    assert!(win.span <= WINDOW);
    assert_eq!(win.ok, 0);
    assert_eq!(win.failed, (win.span.as_secs() / 5) * 2);
    assert!(w.failing_now());
    w.push(Sample { at: t0 + Duration::from_secs(200), ok: 0, failed: 0 });
    assert_eq!(w.window(), super::health::Window::default());
    assert!(!w.failing_now());
}

#[test]
fn dhcp_dns_is_the_backup_for_automatic_adapters() {
    use super::system::secondary;
    let up: Option<IpAddr> = Some("94.140.14.14".parse().unwrap());
    let dhcp = vec!["192.168.1.1".to_string(), "192.168.1.2".to_string()];
    assert_eq!(secondary(&[], &dhcp, up), Some("192.168.1.1".parse().unwrap()));
    assert_eq!(secondary(&["8.8.8.8".to_string()], &dhcp, up), up);
    assert_eq!(secondary(&[], &[], up), up);
    assert_eq!(secondary(&[], &["127.0.0.1".to_string(), "0.0.0.0".to_string()], up), up);
    assert_eq!(secondary(&[], &["fe80::1".to_string(), "10.0.0.1".to_string()], up), Some("10.0.0.1".parse().unwrap()));
    let (v4, _) = super::system::wanted_with(secondary(&[], &dhcp, up), None, false);
    assert_eq!(v4, vec![IpAddr::V4(Ipv4Addr::LOCALHOST), "192.168.1.1".parse().unwrap()]);
}

#[test]
fn capture_never_records_the_guards_own_dns() {
    use super::system::previous_servers;
    assert!(previous_servers("127.0.0.1,94.140.14.14").is_empty());
    assert!(previous_servers("127.0.0.1 192.168.1.1").is_empty());
    assert!(previous_servers("::1,2a10:50c0::ad1:ff").is_empty());
    assert!(previous_servers("").is_empty());
    assert_eq!(previous_servers("8.8.8.8,1.1.1.1"), vec!["8.8.8.8", "1.1.1.1"]);
}

fn saved(guid: &str, v4: &[&str]) -> Saved {
    Saved {
        guid: guid.into(),
        name: format!("adapter {guid}"),
        static_v4: v4.iter().map(|s| s.to_string()).collect(),
        static_v6: vec![],
    }
}

#[test]
fn unplugged_adapters_stay_pending_until_they_return() {
    let root = std::env::temp_dir().join(format!("dwarpal-dns-pending-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let home = crate::config::Home { root: root.clone() };
    let mut st = GuardState {
        active: true,
        adapters: vec![saved("{wifi}", &[]), saved("{usb}", &["8.8.8.8"]), saved("{dock}", &[])],
        ..GuardState::default()
    };
    let (now, later) = st.plan_release(&["{wifi}".to_string()]);
    assert_eq!(now.iter().map(|s| s.guid.as_str()).collect::<Vec<_>>(), vec!["{wifi}"]);
    assert_eq!(later.iter().map(|s| s.guid.as_str()).collect::<Vec<_>>(), vec!["{usb}", "{dock}"]);
    st.released(later);
    assert!(!st.active && st.adapters.is_empty());
    assert_eq!(st.pending.len(), 2);
    st.save(&home).unwrap();
    let mut st = GuardState::load(&home);
    assert_eq!(st.pending.len(), 2);
    let (now, later) = st.plan_release(&["{usb}".to_string(), "{wifi}".to_string()]);
    assert_eq!(now, vec![saved("{usb}", &["8.8.8.8"])]);
    assert_eq!(later, vec![saved("{dock}", &[])]);
    let back = st.take_pending("{dock}").unwrap();
    assert_eq!(back, saved("{dock}", &[]));
    assert!(st.take_pending("{dock}").is_none());
    st.adapters.push(saved("{usb}", &["8.8.8.8"]));
    st.pending.push(saved("{usb}", &["1.1.1.1"]));
    let (now, _) = st.plan_release(&["{usb}".to_string()]);
    assert_eq!(now, vec![saved("{usb}", &["8.8.8.8"])]);
    let old: GuardState = serde_json::from_str(r#"{"active":true,"adapters":[]}"#).unwrap();
    assert!(old.pending.is_empty());
    let _ = std::fs::remove_dir_all(&root);
}
