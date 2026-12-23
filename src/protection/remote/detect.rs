use super::tools::{any_matches, Tool, RDP, RDP_NAME, TOOLS};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const VIEWER_COVER: u8 = 60;
pub const MIN_SAMPLES: u32 = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
    pub session: u32,
    pub cpu: u64,
    pub created: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conn {
    pub pid: u32,
    pub local_port: u16,
    pub remote_port: u16,
    pub remote: IpAddr,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Window {
    pub hwnd: isize,
    pub pid: u32,
    pub class: String,
    pub title: String,
    pub minimized: bool,
    pub cover: u8,
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub session: u32,
    pub procs: Vec<Proc>,
    pub conns: Vec<Conn>,
    pub windows: Vec<Window>,
    pub rdp: bool,
    pub shadowed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Evidence {
    pub tool: &'static str,
    pub name: &'static str,
    pub pids: Vec<u32>,
    pub user_processes: usize,
    pub service_processes: usize,
    pub conns: usize,
    pub extra: usize,
    pub incoming: Option<u16>,
    pub relay: bool,
    pub session_process: bool,
    pub session_window: Option<isize>,
    pub viewer: bool,
    pub logged: bool,
    pub remote_session: bool,
    pub cpu: u64,
}

impl Evidence {
    pub fn running(&self) -> bool {
        self.remote_session || self.user_processes + self.service_processes > 0
    }

    pub fn strong(&self) -> bool {
        self.remote_session
            || self.incoming.is_some()
            || self.session_process
            || self.session_window.is_some()
            || (self.logged && self.conns > 0)
    }

    pub fn medium(&self) -> bool {
        self.extra > 0 || self.relay
    }

    pub fn reasons(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.remote_session {
            out.push("this Windows session is being used over Remote Desktop".to_string());
        }
        if let Some(port) = self.incoming {
            out.push(format!("a direct incoming connection on port {port}"));
        }
        if self.session_process {
            out.push("its session process is running".to_string());
        }
        if self.session_window.is_some() {
            out.push("its session window is open".to_string());
        }
        if self.logged && self.conns > 0 {
            out.push("it logged an incoming connection".to_string());
        }
        if self.relay {
            out.push("a connection to its relay servers".to_string());
        }
        if self.extra > 0 {
            out.push(format!(
                "{} connection{} beyond what it keeps open when idle",
                self.extra,
                if self.extra == 1 { "" } else { "s" }
            ));
        }
        out
    }
}

pub fn external(ip: &IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
        other => *other,
    };
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast())
}

fn tool_pids(tool: &Tool, procs: &[&Proc]) -> Vec<u32> {
    let own: Vec<&Proc> = procs.iter().copied().filter(|p| tool.owns(&p.name)).collect();
    let mut pids: Vec<u32> = own.iter().map(|p| p.pid).collect();
    if !tool.child_exes.is_empty() {
        for p in procs {
            if any_matches(tool.child_exes, &p.name)
                && own.iter().any(|o| o.pid == p.parent && o.created <= p.created)
                && !pids.contains(&p.pid)
            {
                pids.push(p.pid);
            }
        }
    }
    pids
}

pub fn gather(snap: &Snapshot, logged: &[&str]) -> Vec<Evidence> {
    let procs: Vec<&Proc> = snap.procs.iter().filter(|p| p.session == snap.session || p.session == 0).collect();
    let mut out = Vec::new();
    if snap.rdp || snap.shadowed {
        out.push(Evidence { tool: RDP, name: RDP_NAME, remote_session: true, ..Default::default() });
    }
    for tool in TOOLS {
        let pids = tool_pids(tool, &procs);
        if pids.is_empty() {
            continue;
        }
        let mine: Vec<&&Proc> = procs.iter().filter(|p| pids.contains(&p.pid)).collect();
        let mut per_pid: HashMap<u32, usize> = HashMap::new();
        let mut ev = Evidence { tool: tool.id, name: tool.name, ..Default::default() };
        for c in snap.conns.iter().filter(|c| pids.contains(&c.pid) && external(&c.remote)) {
            if tool.incoming_ports.contains(&c.local_port) {
                ev.incoming = Some(c.local_port);
            }
            if tool.relay_ports.contains(&c.remote_port) {
                ev.relay = true;
            }
            if tool.counts(c.remote_port, c.local_port) {
                *per_pid.entry(c.pid).or_default() += 1;
            }
        }
        ev.conns = per_pid.values().sum();
        ev.extra = per_pid.values().map(|n| n.saturating_sub(tool.idle_conns)).sum();
        for p in &mine {
            if p.session == 0 && snap.session != 0 {
                ev.service_processes += 1;
            } else {
                ev.user_processes += 1;
            }
            ev.cpu += p.cpu;
            if any_matches(tool.session_exes, &p.name) {
                ev.session_process = true;
            }
        }
        for w in snap.windows.iter().filter(|w| pids.contains(&w.pid)) {
            if tool.session_titles.iter().any(|t| w.title.contains(t)) {
                ev.session_window = Some(w.hwnd);
            }
            if tool.viewer_classes.iter().any(|c| w.class == *c) || (!w.minimized && w.cover >= VIEWER_COVER) {
                ev.viewer = true;
            }
        }
        ev.logged = logged.contains(&tool.id);
        ev.pids = pids;
        out.push(ev);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub confirm_ms: u64,
    pub end_ms: u64,
    pub rejoin_ms: u64,
    pub cpu_permille: u64,
}

impl Default for Params {
    fn default() -> Self {
        Self { confirm_ms: 10_000, end_ms: 12_000, rejoin_ms: 300_000, cpu_permille: 5 }
    }
}

#[derive(Debug, Clone)]
struct Candidate {
    since_ms: u64,
    first_cpu: u64,
    samples: u32,
    outgoing: bool,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub tool: &'static str,
    pub name: &'static str,
    pub started_ms: u64,
    pub last_ms: u64,
    pub ended_ms: Option<u64>,
    pub reasons: Vec<String>,
    pub alerted: bool,
    pub banks: HashSet<String>,
}

impl Session {
    pub fn active(&self) -> bool {
        self.ended_ms.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Started(&'static str),
    Resumed(&'static str),
    Ended(&'static str),
}

#[derive(Debug, Default)]
pub struct Tracker {
    candidates: HashMap<&'static str, Candidate>,
    sessions: Vec<Session>,
}

fn cpu_permille(delta_100ns: u64, elapsed_ms: u64) -> u64 {
    if elapsed_ms == 0 {
        return 0;
    }
    delta_100ns / (elapsed_ms * 10)
}

impl Tracker {
    pub fn sessions(&self) -> impl Iterator<Item = &Session> {
        self.sessions.iter().filter(|s| s.active())
    }

    pub fn sessions_mut(&mut self) -> impl Iterator<Item = &mut Session> {
        self.sessions.iter_mut().filter(|s| s.active())
    }

    pub fn any_active(&self) -> bool {
        self.sessions.iter().any(Session::active)
    }

    fn confirmed_by_activity(&mut self, ev: &Evidence, now_ms: u64, p: &Params) -> bool {
        if !(ev.medium() && ev.running()) {
            self.candidates.remove(ev.tool);
            return false;
        }
        let c = self.candidates.entry(ev.tool).or_insert(Candidate {
            since_ms: now_ms,
            first_cpu: ev.cpu,
            samples: 0,
            outgoing: false,
        });
        if ev.cpu < c.first_cpu {
            *c = Candidate { since_ms: now_ms, first_cpu: ev.cpu, samples: 0, outgoing: c.outgoing };
        }
        c.samples += 1;
        let elapsed = now_ms.saturating_sub(c.since_ms);
        if ev.viewer && elapsed <= p.confirm_ms {
            c.outgoing = true;
        }
        !c.outgoing
            && c.samples >= MIN_SAMPLES
            && elapsed >= p.confirm_ms
            && cpu_permille(ev.cpu - c.first_cpu, elapsed) >= p.cpu_permille
    }

    pub fn update(&mut self, now_ms: u64, evidence: &[Evidence], p: &Params) -> Vec<Change> {
        let mut changes = Vec::new();
        let mut seen: HashSet<&'static str> = HashSet::new();
        for ev in evidence {
            seen.insert(ev.tool);
            let strong = ev.strong();
            let idx = self.sessions.iter().position(|s| s.tool == ev.tool);
            let active = idx.is_some_and(|i| self.sessions[i].active());
            if active {
                let s = &mut self.sessions[idx.unwrap_or_default()];
                if strong || ev.medium() {
                    s.last_ms = now_ms;
                    let r = ev.reasons();
                    if !r.is_empty() {
                        s.reasons = r;
                    }
                } else if now_ms.saturating_sub(s.last_ms) >= p.end_ms {
                    s.ended_ms = Some(now_ms);
                    changes.push(Change::Ended(ev.tool));
                }
                continue;
            }
            let confirmed = strong || self.confirmed_by_activity(ev, now_ms, p);
            if !confirmed {
                continue;
            }
            self.candidates.remove(ev.tool);
            let reasons = if strong {
                ev.reasons()
            } else {
                let mut r = ev.reasons();
                r.push("steady screen activity".to_string());
                r
            };
            match idx {
                Some(i) => {
                    let s = &mut self.sessions[i];
                    s.ended_ms = None;
                    s.last_ms = now_ms;
                    s.reasons = reasons;
                    changes.push(Change::Resumed(ev.tool));
                }
                None => {
                    self.sessions.push(Session {
                        tool: ev.tool,
                        name: ev.name,
                        started_ms: now_ms,
                        last_ms: now_ms,
                        ended_ms: None,
                        reasons,
                        alerted: false,
                        banks: HashSet::new(),
                    });
                    changes.push(Change::Started(ev.tool));
                }
            }
        }
        self.candidates.retain(|k, _| seen.contains(k));
        for s in self.sessions.iter_mut().filter(|s| s.active() && !seen.contains(s.tool)) {
            if now_ms.saturating_sub(s.last_ms) >= p.end_ms {
                s.ended_ms = Some(now_ms);
                changes.push(Change::Ended(s.tool));
            }
        }
        self.sessions.retain(|s| s.ended_ms.is_none_or(|e| now_ms.saturating_sub(e) < p.rejoin_ms));
        changes
    }
}

#[derive(Debug, Default)]
pub struct LogWatch {
    seen: HashMap<PathBuf, u64>,
    incoming: HashMap<&'static str, u64>,
}

pub const LOG_TAIL: u64 = 64 * 1024;

pub fn decode_log(bytes: &[u8]) -> String {
    let zeros = bytes.iter().filter(|b| **b == 0).count();
    if bytes.len() >= 4 && zeros * 4 >= bytes.len() {
        let skip = usize::from(bytes.len() % 2 == 1 && bytes[0] == 0);
        let units: Vec<u16> =
            bytes[skip..].chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

impl LogWatch {
    pub fn observe(
        &mut self,
        tool: &'static str,
        path: &Path,
        len: u64,
        now_ms: u64,
        read_from: &mut dyn FnMut(u64) -> Option<String>,
    ) {
        let Some(prev) = self.seen.insert(path.to_path_buf(), len) else { return };
        if len <= prev {
            return;
        }
        let from = prev.max(len.saturating_sub(LOG_TAIL));
        if read_from(from).is_some_and(|t| t.to_ascii_lowercase().contains("incoming")) {
            self.incoming.insert(tool, now_ms);
        }
    }

    pub fn recent(&self, now_ms: u64, window_ms: u64) -> Vec<&'static str> {
        self.incoming.iter().filter(|(_, at)| now_ms.saturating_sub(**at) < window_ms).map(|(t, _)| *t).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const USER: u32 = 1;

    fn proc(pid: u32, name: &str, session: u32, cpu: u64) -> Proc {
        Proc { pid, parent: 4, name: name.into(), session, cpu, created: 10 }
    }

    fn conn(pid: u32, local: u16, remote: u16) -> Conn {
        Conn { pid, local_port: local, remote_port: remote, remote: IpAddr::V4(Ipv4Addr::new(51, 91, 1, 2)) }
    }

    fn snap(procs: Vec<Proc>, conns: Vec<Conn>, windows: Vec<Window>) -> Snapshot {
        Snapshot { session: USER, procs, conns, windows, rdp: false, shadowed: false }
    }

    fn one(s: &Snapshot, tool: &str) -> Evidence {
        gather(s, &[]).into_iter().find(|e| e.tool == tool).unwrap()
    }

    const CORE_MS: u64 = 10_000;

    #[test]
    fn idle_anydesk_service_is_not_a_session() {
        let p = Params::default();
        let mut t = Tracker::default();
        for i in 0..20u64 {
            let s = snap(
                vec![proc(100, "anydesk.exe", 0, i * 50), proc(200, "anydesk.exe", USER, 0)],
                vec![conn(100, 50000, 443)],
                vec![],
            );
            let ev = gather(&s, &[]);
            assert_eq!(ev.len(), 1);
            assert!(ev[0].running() && !ev[0].medium() && !ev[0].strong());
            assert_eq!(ev[0].service_processes, 1);
            assert!(t.update(i * 2500, &ev, &p).is_empty());
        }
        assert!(!t.any_active());
    }

    #[test]
    fn anydesk_relay_session_is_confirmed_after_steady_activity() {
        let p = Params::default();
        let mut t = Tracker::default();
        let mut started = None;
        for i in 0..8u64 {
            let s = snap(
                vec![proc(100, "anydesk.exe", 0, i * 2500 * 30 * 10)],
                vec![conn(100, 50000, 443), conn(100, 50001, 443)],
                vec![],
            );
            let ev = gather(&s, &[]);
            assert_eq!(ev[0].extra, 1);
            if t.update(i * 2500, &ev, &p) == vec![Change::Started("anydesk")] {
                started = Some(i);
            }
        }
        assert_eq!(started, Some(4), "needs {} ms of evidence", p.confirm_ms);
        let s = t.sessions().next().unwrap();
        assert!(s.reasons.iter().any(|r| r.contains("beyond what it keeps open")));
    }

    #[test]
    fn extra_connection_without_activity_is_ignored() {
        let p = Params::default();
        let mut t = Tracker::default();
        for i in 0..20u64 {
            let s = snap(
                vec![proc(100, "anydesk.exe", 0, 1000)],
                vec![conn(100, 50000, 443), conn(100, 50001, 443)],
                vec![],
            );
            assert!(t.update(i * 2500, &gather(&s, &[]), &p).is_empty());
        }
    }

    #[test]
    fn outgoing_viewer_window_is_not_reported() {
        let p = Params::default();
        let mut t = Tracker::default();
        for i in 0..20u64 {
            let viewer = Window { hwnd: 7, pid: 200, cover: 95, ..Default::default() };
            let s = snap(
                vec![proc(100, "anydesk.exe", 0, 0), proc(200, "anydesk.exe", USER, i * 2500 * 50 * 10)],
                vec![conn(100, 50000, 443), conn(200, 50002, 443), conn(200, 50003, 443)],
                if i < 6 { vec![viewer] } else { vec![] },
            );
            assert!(t.update(i * 2500, &gather(&s, &[]), &p).is_empty(), "poll {i}");
        }
    }

    #[test]
    fn strong_signals_start_a_session_at_once() {
        let p = Params::default();
        let direct = snap(vec![proc(100, "anydesk.exe", 0, 0)], vec![conn(100, 7070, 61000)], vec![]);
        let e = one(&direct, "anydesk");
        assert_eq!(e.incoming, Some(7070));
        let mut t = Tracker::default();
        assert_eq!(t.update(0, &[e], &p), vec![Change::Started("anydesk")]);

        let outgoing_direct = snap(vec![proc(100, "anydesk.exe", 0, 0)], vec![conn(100, 61000, 7070)], vec![]);
        assert!(!one(&outgoing_direct, "anydesk").strong());

        let logged = snap(vec![proc(100, "anydesk.exe", 0, 0)], vec![conn(100, 50000, 443)], vec![]);
        assert!(gather(&logged, &["anydesk"])[0].strong());
        let no_net = snap(vec![proc(100, "anydesk.exe", 0, 0)], vec![], vec![]);
        assert!(!gather(&no_net, &["anydesk"])[0].strong());

        let panel = Window { hwnd: 9, pid: 300, title: "teamviewer panel".into(), cover: 5, ..Default::default() };
        let tv = snap(vec![proc(300, "teamviewer.exe", USER, 0)], vec![], vec![panel]);
        assert_eq!(one(&tv, "teamviewer").session_window, Some(9));

        let crd =
            snap(vec![proc(5, "remoting_host.exe", 0, 0), proc(6, "remoting_desktop.exe", USER, 0)], vec![], vec![]);
        assert!(one(&crd, "chromeremote").session_process);
    }

    #[test]
    fn rdp_session_is_reported() {
        let p = Params::default();
        let s = Snapshot { session: 2, rdp: true, ..Default::default() };
        let ev = gather(&s, &[]);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].tool, RDP);
        assert!(ev[0].strong());
        let mut t = Tracker::default();
        assert_eq!(t.update(0, &ev, &p), vec![Change::Started(RDP)]);
        assert!(t.sessions().next().unwrap().reasons[0].contains("Remote Desktop"));
        assert!(t.update(5_000, &gather(&Snapshot { session: 2, ..Default::default() }, &[]), &p).is_empty());
        assert_eq!(t.update(13_000, &[], &p), vec![Change::Ended(RDP)]);
        assert!(!t.any_active());
    }

    #[test]
    fn quick_assist_counts_its_webview_children() {
        let p = Params::default();
        let mut t = Tracker::default();
        let mut started = false;
        for i in 0..8u64 {
            let qa = proc(40, "quickassist.exe", USER, i * 2500 * 20 * 10);
            let wv =
                Proc { pid: 41, parent: 40, name: "msedgewebview2.exe".into(), session: USER, cpu: 0, created: 11 };
            let stray =
                Proc { pid: 42, parent: 999, name: "msedgewebview2.exe".into(), session: USER, cpu: 0, created: 11 };
            let s = snap(
                vec![qa, wv, stray],
                vec![conn(41, 50000, 443), conn(41, 50001, 443), conn(42, 50002, 443)],
                vec![],
            );
            let ev = one(&s, "quickassist");
            assert_eq!(ev.pids, vec![40, 41]);
            assert_eq!(ev.conns, 2);
            started |= t.update(i * 2500, &[ev], &p).contains(&Change::Started("quickassist"));
        }
        assert!(started);
        for i in 8..14u64 {
            t.update(i * 2500, &[], &p);
        }
        assert!(!t.any_active());
    }

    #[test]
    fn other_users_sessions_and_loopback_are_ignored() {
        let s = snap(vec![proc(100, "anydesk.exe", 5, 0)], vec![conn(100, 7070, 1)], vec![]);
        assert!(gather(&s, &[]).is_empty());
        let local = Snapshot {
            session: USER,
            procs: vec![proc(100, "anydesk.exe", USER, 0)],
            conns: vec![
                Conn { pid: 100, local_port: 7070, remote_port: 5, remote: IpAddr::V4(Ipv4Addr::LOCALHOST) },
                Conn { pid: 100, local_port: 7070, remote_port: 5, remote: IpAddr::V6(Ipv6Addr::LOCALHOST) },
            ],
            ..Default::default()
        };
        assert!(!one(&local, "anydesk").strong());
        assert!(external(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))));
        assert!(!external(&"::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn short_gaps_keep_the_session_and_rejoin_does_not_restart_it() {
        let p = Params::default();
        let mut t = Tracker::default();
        let live = snap(vec![proc(100, "anydesk.exe", 0, 0)], vec![conn(100, 7070, 61000)], vec![]);
        let idle = snap(vec![proc(100, "anydesk.exe", 0, 0)], vec![conn(100, 50000, 443)], vec![]);
        assert_eq!(t.update(0, &gather(&live, &[]), &p), vec![Change::Started("anydesk")]);
        assert!(t.update(5_000, &gather(&idle, &[]), &p).is_empty());
        assert!(t.update(7_000, &gather(&live, &[]), &p).is_empty());
        assert_eq!(t.update(20_000, &gather(&idle, &[]), &p), vec![Change::Ended("anydesk")]);
        assert_eq!(t.update(60_000, &gather(&live, &[]), &p), vec![Change::Resumed("anydesk")]);
        assert_eq!(t.update(80_000, &gather(&idle, &[]), &p), vec![Change::Ended("anydesk")]);
        assert!(t.update(80_000 + p.rejoin_ms, &gather(&idle, &[]), &p).is_empty());
        assert_eq!(t.update(90_000 + p.rejoin_ms, &gather(&live, &[]), &p), vec![Change::Started("anydesk")]);
    }

    #[test]
    fn cpu_rate() {
        assert_eq!(cpu_permille(CORE_MS * 10_000, 10_000), 1000);
        assert_eq!(cpu_permille(5 * 100_000, 10_000), 5);
        assert_eq!(cpu_permille(1, 0), 0);
    }

    #[test]
    fn decodes_utf16_and_utf8_logs() {
        let wide: Vec<u8> = "\u{feff}Incoming  2026-12-23\r\n".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert!(decode_log(&wide).contains("Incoming"));
        assert!(decode_log(&wide[2..]).starts_with("Incoming"));
        assert_eq!(decode_log(b"Outgoing 2026"), "Outgoing 2026");
        assert_eq!(decode_log(b""), "");
    }

    #[test]
    fn log_watch_reports_new_incoming_lines_only() {
        let mut w = LogWatch::default();
        let path = PathBuf::from(r"C:\ProgramData\AnyDesk\connection_trace.txt");
        let mut reads = 0;
        let mut text = |_: u64| -> Option<String> {
            reads += 1;
            Some("Incoming    2026-12-23, 10:00    User    123456789    123456789\n".into())
        };
        w.observe("anydesk", &path, 100, 0, &mut text);
        assert!(w.recent(0, 1000).is_empty());
        w.observe("anydesk", &path, 100, 1000, &mut text);
        assert!(w.recent(1000, 1000).is_empty());
        w.observe("anydesk", &path, 160, 2000, &mut text);
        assert_eq!(w.recent(2500, 1000), vec!["anydesk"]);
        assert!(w.recent(3500, 1000).is_empty());
        w.observe("anydesk", &path, 10, 4000, &mut text);
        assert_eq!(reads, 1);
    }
}
