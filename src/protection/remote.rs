pub mod detect;
#[cfg(windows)]
pub(crate) mod probe;
pub mod sites;
pub mod tools;

use crate::config::Home;
use crate::util::{read_json, write_json_atomic};
use anyhow::{bail, Result};
use detect::{Evidence, Params, Tracker};
use serde::{Deserialize, Serialize};
use sites::Site;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub use detect::{Change, Session};

pub const KIND: &str = "remote";
pub const LOG_WINDOW_MS: u64 = 300_000;
pub const STATE_FRESH_SECS: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuietHours {
    pub from: u8,
    pub to: u8,
}

impl Default for QuietHours {
    fn default() -> Self {
        Self { from: 23, to: 7 }
    }
}

impl QuietHours {
    pub fn contains(&self, hour: u8) -> bool {
        match self.from.cmp(&self.to) {
            std::cmp::Ordering::Equal => false,
            std::cmp::Ordering::Less => hour >= self.from && hour < self.to,
            std::cmp::Ordering::Greater => hour >= self.from || hour < self.to,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Allow {
    pub tool: String,
    pub until: u64,
}

impl Allow {
    pub fn active(&self, now: u64) -> bool {
        self.until == 0 || self.until > now
    }

    pub fn id(&self) -> String {
        tools::canonical(&self.tool).map(|(id, _)| id.to_string()).unwrap_or_else(|| self.tool.to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteConfig {
    pub enabled: bool,
    pub alert_on_session: bool,
    pub banking_alert: bool,
    pub banking_alert_when_trusted: bool,
    pub phone_link: bool,
    pub trust_hours: u64,
    pub confirm_secs: u64,
    pub end_secs: u64,
    pub banks: Vec<Site>,
    pub not_banking: Vec<String>,
    pub browsers: Vec<String>,
    pub allow: Vec<Allow>,
    pub quiet_hours: Option<QuietHours>,
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            alert_on_session: true,
            banking_alert: true,
            banking_alert_when_trusted: true,
            phone_link: true,
            trust_hours: 8,
            confirm_secs: 10,
            end_secs: 12,
            banks: sites::default_sites(),
            not_banking: sites::default_not_banking(),
            browsers: sites::default_browsers(),
            allow: vec![],
            quiet_hours: None,
        }
    }
}

impl RemoteConfig {
    pub fn params(&self) -> Params {
        Params {
            confirm_ms: self.confirm_secs.clamp(3, 300) * 1000,
            end_ms: self.end_secs.clamp(4, 300) * 1000,
            ..Params::default()
        }
    }

    pub fn site_for(&self, exe: &str, title: &str) -> Option<String> {
        let exe = exe.to_ascii_lowercase();
        if self.phone_link && sites::is_phone_link(&exe, title) {
            return Some(sites::PHONE_LINK.to_string());
        }
        if !self.browsers.iter().any(|b| b.eq_ignore_ascii_case(&exe)) {
            return None;
        }
        sites::match_title(title, &self.banks, &self.not_banking).map(str::to_string)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionInfo {
    pub tool: String,
    pub name: String,
    pub since: String,
    pub reasons: Vec<String>,
    pub trusted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteState {
    pub updated: String,
    pub updated_unix: u64,
    pub sessions: Vec<SessionInfo>,
    pub running: Vec<String>,
    pub warnings: u64,
    pub last_warning: Option<String>,
    pub last_detail: Option<String>,
}

impl RemoteState {
    pub fn fresh(&self, now: u64) -> bool {
        self.updated_unix > 0 && now.saturating_sub(self.updated_unix) <= STATE_FRESH_SECS
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustFile {
    pub trusted: Vec<Allow>,
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn local_time(unix: u64) -> String {
    chrono::DateTime::from_timestamp(unix as i64, 0)
        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

pub fn state_path(home: &Home) -> PathBuf {
    home.root.join("remote.json")
}

pub fn trust_path(home: &Home) -> PathBuf {
    home.root.join("remote-trust.json")
}

pub fn load_state(home: &Home) -> RemoteState {
    read_json(&state_path(home)).unwrap_or_default()
}

fn save_state(home: &Home, state: &RemoteState) {
    if let Err(e) = write_json_atomic(&state_path(home), state) {
        log::warn!("remote: could not save state: {e:#}");
    }
}

pub fn load_trust(home: &Home) -> TrustFile {
    read_json(&trust_path(home)).unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Trusted {
    pub tool: String,
    pub name: String,
    pub until: u64,
    pub until_text: String,
    pub source: &'static str,
}

pub fn trusted_list(cfg: &RemoteConfig, trust: &TrustFile, now: u64) -> Vec<Trusted> {
    let mut out: Vec<Trusted> = Vec::new();
    let entries = cfg.allow.iter().map(|a| (a, "settings")).chain(trust.trusted.iter().map(|a| (a, "you")));
    for (a, source) in entries.filter(|(a, _)| a.active(now)) {
        let id = a.id();
        if let Some(existing) = out.iter_mut().find(|t| t.tool == id) {
            if existing.until != 0 && (a.until == 0 || a.until > existing.until) {
                existing.until = a.until;
                existing.until_text = if a.until == 0 { String::new() } else { local_time(a.until) };
            }
            continue;
        }
        out.push(Trusted {
            name: tools::display_name(&id),
            tool: id,
            until: a.until,
            until_text: if a.until == 0 { String::new() } else { local_time(a.until) },
            source,
        });
    }
    out
}

pub fn trusted_ids(cfg: &RemoteConfig, trust: &TrustFile, now: u64) -> HashSet<String> {
    trusted_list(cfg, trust, now).into_iter().map(|t| t.tool).collect()
}

pub fn allow_entry(trust: &mut TrustFile, tool: &str, hours: u64, now: u64) -> Result<Allow> {
    let Some((id, _)) = tools::canonical(tool) else {
        bail!("unknown remote access tool `{tool}`; run `dwarpal remote status` to see the names Dwarpal knows")
    };
    let until = if hours == 0 { 0 } else { now + hours.min(24 * 365) * 3600 };
    trust.trusted.retain(|a| a.active(now) && a.id() != id);
    let entry = Allow { tool: id.to_string(), until };
    trust.trusted.push(entry.clone());
    Ok(entry)
}

pub fn trust(home: &Home, tool: &str, hours: u64) -> Result<Allow> {
    crate::protection::lock::require(home)?;
    let mut file = load_trust(home);
    let entry = allow_entry(&mut file, tool, hours, unix_now())?;
    write_json_atomic(&trust_path(home), &file)?;
    Ok(entry)
}

pub fn forget_entry(trust: &mut TrustFile, cfg: &mut RemoteConfig, tool: &str) -> (bool, bool) {
    let id = tools::canonical(tool).map(|(id, _)| id.to_string()).unwrap_or_else(|| tool.to_ascii_lowercase());
    let before = (trust.trusted.len(), cfg.allow.len());
    trust.trusted.retain(|a| a.id() != id);
    cfg.allow.retain(|a| a.id() != id);
    (trust.trusted.len() != before.0, cfg.allow.len() != before.1)
}

pub fn forget_trust(home: &Home, tool: &str) -> Result<bool> {
    let mut file = load_trust(home);
    let mut scratch = RemoteConfig { allow: vec![], ..RemoteConfig::default() };
    let (removed, _) = forget_entry(&mut file, &mut scratch, tool);
    if removed {
        write_json_atomic(&trust_path(home), &file)?;
    }
    Ok(removed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    Session { tool: &'static str, name: &'static str },
    Banking { tool: &'static str, name: &'static str, site: String },
}

impl Notice {
    pub fn tool(&self) -> &'static str {
        match self {
            Notice::Session { tool, .. } | Notice::Banking { tool, .. } => tool,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Notice::Session { name, .. } | Notice::Banking { name, .. } => name,
        }
    }

    pub fn critical(&self) -> bool {
        matches!(self, Notice::Banking { .. })
    }

    pub fn level(&self) -> &'static str {
        if self.critical() {
            "critical"
        } else {
            "warning"
        }
    }

    pub fn text(&self) -> String {
        match self {
            Notice::Session { name, .. } => format!(
                "{name} is letting someone see or control this PC. If someone called you and asked you to install this, it is a scam. Disconnect now. Banks, UPI apps and government offices never ask for this."
            ),
            Notice::Banking { name, site, .. } => {
                format!("Someone may be watching while you open {site}. Close {name} before you log in or enter an OTP.")
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct Monitor {
    pub tracker: Tracker,
}

impl Monitor {
    pub fn decide(
        &mut self,
        cfg: &RemoteConfig,
        trusted: &HashSet<String>,
        hold_session_alerts: bool,
        site: Option<&str>,
    ) -> Vec<Notice> {
        let mut out = Vec::new();
        for s in self.tracker.sessions_mut() {
            if s.alerted {
                continue;
            }
            if !cfg.alert_on_session || trusted.contains(s.tool) {
                s.alerted = true;
                continue;
            }
            if hold_session_alerts {
                continue;
            }
            s.alerted = true;
            out.push(Notice::Session { tool: s.tool, name: s.name });
        }
        let Some(site) = site.filter(|_| cfg.banking_alert) else { return out };
        let mut pick: Option<(&'static str, &'static str, u64)> = None;
        for s in self.tracker.sessions() {
            if s.banks.contains(site) {
                continue;
            }
            if trusted.contains(s.tool) && !cfg.banking_alert_when_trusted {
                continue;
            }
            if pick.is_none_or(|(_, _, at)| s.started_ms < at) {
                pick = Some((s.tool, s.name, s.started_ms));
            }
        }
        if let Some((tool, name, _)) = pick {
            for s in self.tracker.sessions_mut() {
                s.banks.insert(site.to_string());
            }
            out.push(Notice::Banking { tool, name, site: site.to_string() });
        }
        out
    }

    pub fn infos(&self, trusted: &HashSet<String>, started: &dyn Fn(u64) -> String) -> Vec<SessionInfo> {
        let mut v: Vec<SessionInfo> = self
            .tracker
            .sessions()
            .map(|s| SessionInfo {
                tool: s.tool.into(),
                name: s.name.into(),
                since: started(s.started_ms),
                reasons: s.reasons.clone(),
                trusted: trusted.contains(s.tool),
            })
            .collect();
        v.sort_by(|a, b| a.tool.cmp(&b.tool));
        v
    }
}

#[derive(Debug, Clone)]
pub struct Prompt {
    pub tool: String,
    pub name: String,
    pub site: Option<String>,
    pub detail: String,
    pub trusted: bool,
    pub trust_hours: u64,
}

pub type PromptFn = fn(&Home, Prompt);

pub type SampleFn<'a> = dyn FnMut(u64, &[Evidence], &[Session]) + 'a;

static PROMPT: OnceLock<PromptFn> = OnceLock::new();

pub fn set_prompt(f: PromptFn) {
    let _ = PROMPT.set(f);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disconnect {
    Closed(usize),
    Rdp,
    Manual,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ToolStatus {
    pub id: String,
    pub name: String,
    pub installed: Vec<PathBuf>,
    pub downloaded: Vec<PathBuf>,
    pub processes: usize,
    pub service_processes: usize,
    pub connections: usize,
    pub connected: bool,
    pub evidence: Vec<String>,
    pub trusted: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub enabled: bool,
    pub guard_running: bool,
    pub tools: Vec<ToolStatus>,
    pub sessions: Vec<SessionInfo>,
    pub trusted: Vec<Trusted>,
}

pub fn evidence_lines(e: &Evidence) -> Vec<String> {
    let mut v = e.reasons();
    if e.remote_session {
        return v;
    }
    if e.conns > 0 && e.extra == 0 {
        v.push(format!(
            "{} connection{} to its own servers, normal when idle",
            e.conns,
            if e.conns == 1 { "" } else { "s" }
        ));
    }
    if e.conns == 0 {
        v.push("no internet connections".to_string());
    }
    if e.viewer {
        v.push("a large window is open, which looks like you are viewing another PC".to_string());
    }
    v
}

pub fn build_report(
    cfg: &RemoteConfig,
    state: &RemoteState,
    trust: &TrustFile,
    evidence: &[Evidence],
    roots: &tools::Roots,
    now: u64,
) -> Report {
    let trusted = trusted_list(cfg, trust, now);
    let ids: HashSet<String> = trusted.iter().map(|t| t.tool.clone()).collect();
    let fresh = state.fresh(now);
    let sessions = if fresh { state.sessions.clone() } else { vec![] };
    let mut out = Vec::new();
    for e in evidence.iter().filter(|e| e.tool == tools::RDP) {
        out.push(ToolStatus {
            id: e.tool.into(),
            name: e.name.into(),
            connected: true,
            evidence: evidence_lines(e),
            trusted: ids.contains(e.tool),
            ..Default::default()
        });
    }
    for t in tools::TOOLS {
        let e = evidence.iter().find(|e| e.tool == t.id);
        let installed = if t.builtin { vec![] } else { tools::installed(t, roots) };
        let downloaded = tools::downloaded(t, roots);
        if e.is_none() && installed.is_empty() && downloaded.is_empty() {
            continue;
        }
        out.push(ToolStatus {
            id: t.id.into(),
            name: t.name.into(),
            installed,
            downloaded,
            processes: e.map(|e| e.user_processes + e.service_processes).unwrap_or(0),
            service_processes: e.map(|e| e.service_processes).unwrap_or(0),
            connections: e.map(|e| e.conns).unwrap_or(0),
            connected: sessions.iter().any(|s| s.tool == t.id) || e.is_some_and(|e| e.strong()),
            evidence: e.map(evidence_lines).unwrap_or_default(),
            trusted: ids.contains(t.id),
        });
    }
    Report { enabled: cfg.enabled, guard_running: fresh, tools: out, sessions, trusted }
}

pub fn summary(home: &Home) -> serde_json::Value {
    let state = load_state(home);
    let fresh = state.fresh(unix_now());
    let live: Vec<&SessionInfo> = if fresh { state.sessions.iter().collect() } else { vec![] };
    let names: Vec<&str> = live.iter().map(|s| s.name.as_str()).collect();
    let sessions: Vec<serde_json::Value> = live
        .iter()
        .map(|s| serde_json::json!({ "tool": s.tool, "name": s.name, "since": s.since, "trusted": s.trusted }))
        .collect();
    serde_json::json!({ "watching": fresh, "connected": names, "sessions": sessions })
}

#[cfg(windows)]
pub use live::{disconnect, report, sample};

#[cfg(not(windows))]
pub fn report(home: &Home) -> Result<Report> {
    let cfg = home.load_config()?.remote;
    Ok(build_report(&cfg, &load_state(home), &load_trust(home), &[], &tools::Roots::from_env(), unix_now()))
}

#[cfg(not(windows))]
pub fn sample(_home: &Home, _secs: u64, _each: &mut SampleFn<'_>) -> Result<()> {
    Ok(())
}

#[cfg(not(windows))]
pub fn disconnect(_tool: &str) -> Disconnect {
    Disconnect::Manual
}

pub fn guard(home: Home) {
    #[cfg(windows)]
    live::run(home);
    #[cfg(not(windows))]
    let _ = home;
}

#[cfg(windows)]
mod live {
    use super::detect::{self, LogWatch, Session, Snapshot};
    use super::probe::{self, Buffers};
    use super::tools::{self, any_matches, Roots};
    use super::*;
    use crate::alerts;
    use crate::platform::perf::GameDetector;
    use chrono::Timelike;
    use log::{debug, info, warn};
    use std::thread;
    use std::time::{Duration, Instant};

    const ACTIVE_POLL: Duration = Duration::from_millis(2000);
    const IDLE_POLL: Duration = Duration::from_millis(3000);
    const GAMING_POLL: Duration = Duration::from_millis(5000);
    const OFF_POLL: Duration = Duration::from_secs(10);
    const STATE_EVERY: Duration = Duration::from_secs(60);

    pub struct Prober {
        bufs: Buffers,
        logs: LogWatch,
        roots: Roots,
        pid: u32,
    }

    impl Prober {
        pub fn new() -> Self {
            Self {
                bufs: Buffers::default(),
                logs: LogWatch::default(),
                roots: Roots::from_env(),
                pid: std::process::id(),
            }
        }

        pub fn snapshot(&mut self, now_ms: u64) -> Snapshot {
            let procs = probe::processes(&mut self.bufs);
            let session = procs.iter().find(|p| p.pid == self.pid).map(|p| p.session).unwrap_or(1);
            let (rdp, shadowed) = probe::remote_session();
            let mut snap = Snapshot { session, procs, rdp, shadowed, ..Default::default() };
            let relevant: Vec<&detect::Proc> =
                snap.procs.iter().filter(|p| p.session == session || p.session == 0).collect();
            let mut pids: HashSet<u32> = HashSet::new();
            let mut user_pids: HashSet<u32> = HashSet::new();
            let mut running: Vec<&'static tools::Tool> = Vec::new();
            for p in &relevant {
                if let Some(t) = tools::tool_for_exe(&p.name) {
                    pids.insert(p.pid);
                    if p.session == session {
                        user_pids.insert(p.pid);
                    }
                    if !running.iter().any(|r| r.id == t.id) {
                        running.push(t);
                    }
                }
            }
            for t in running.iter().filter(|t| !t.child_exes.is_empty()) {
                for p in relevant.iter().filter(|p| any_matches(t.child_exes, &p.name)) {
                    if relevant.iter().any(|o| o.pid == p.parent && t.owns(&o.name)) {
                        pids.insert(p.pid);
                        user_pids.insert(p.pid);
                    }
                }
            }
            if !pids.is_empty() {
                snap.conns = probe::connections(&mut self.bufs, &pids);
                snap.windows = probe::windows(&user_pids);
            }
            for t in running {
                for spec in t.logs {
                    for path in self.roots.expand(spec) {
                        let Ok(meta) = std::fs::metadata(&path) else { continue };
                        let mut read = |from: u64| read_tail(&path, from);
                        self.logs.observe(t.id, &path, meta.len(), now_ms, &mut read);
                    }
                }
            }
            snap
        }

        pub fn logged(&self, now_ms: u64) -> Vec<&'static str> {
            self.logs.recent(now_ms, LOG_WINDOW_MS)
        }
    }

    fn read_tail(path: &std::path::Path, from: u64) -> Option<String> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path).ok()?;
        f.seek(SeekFrom::Start(from)).ok()?;
        let mut buf = Vec::new();
        f.take(detect::LOG_TAIL).read_to_end(&mut buf).ok()?;
        Some(detect::decode_log(&buf))
    }

    fn foreground_site(cfg: &RemoteConfig, snap: &Snapshot) -> Option<String> {
        let (pid, title) = probe::foreground()?;
        let exe = snap.procs.iter().find(|p| p.pid == pid).map(|p| p.name.as_str())?;
        cfg.site_for(exe, &title)
    }

    fn hour_now() -> u8 {
        chrono::Local::now().hour() as u8
    }

    pub fn report(home: &Home) -> Result<Report> {
        let cfg = home.load_config()?.remote;
        let mut prober = Prober::new();
        let snap = prober.snapshot(0);
        let ev = detect::gather(&snap, &[]);
        Ok(build_report(&cfg, &load_state(home), &load_trust(home), &ev, &prober.roots, unix_now()))
    }

    pub fn sample(home: &Home, secs: u64, each: &mut SampleFn<'_>) -> Result<()> {
        let cfg = home.load_config()?.remote;
        let mut params = cfg.params();
        params.confirm_ms = params.confirm_ms.min(secs.saturating_sub(2).max(2) * 1000);
        let mut prober = Prober::new();
        let mut tracker = detect::Tracker::default();
        let start = Instant::now();
        loop {
            let now_ms = start.elapsed().as_millis() as u64;
            let snap = prober.snapshot(now_ms);
            let ev = detect::gather(&snap, &prober.logged(now_ms));
            tracker.update(now_ms, &ev, &params);
            let sessions: Vec<Session> = tracker.sessions().cloned().collect();
            each(now_ms, &ev, &sessions);
            if start.elapsed() >= Duration::from_secs(secs) {
                return Ok(());
            }
            thread::sleep(ACTIVE_POLL);
        }
    }

    pub fn disconnect(tool: &str) -> Disconnect {
        let Some((id, _)) = tools::canonical(tool) else { return Disconnect::Manual };
        if id == tools::RDP {
            return if probe::disconnect_rdp() { Disconnect::Rdp } else { Disconnect::Manual };
        }
        let Some(t) = tools::find(id) else { return Disconnect::Manual };
        let mut prober = Prober::new();
        let snap = prober.snapshot(0);
        let ev = detect::gather(&snap, &[]);
        let Some(e) = ev.iter().find(|e| e.tool == id) else { return Disconnect::Manual };
        let mut targets: Vec<isize> = Vec::new();
        if let Some(h) = e.session_window {
            targets.push(h);
        }
        if targets.is_empty() && !t.closable.is_empty() {
            for w in &snap.windows {
                let name = snap.procs.iter().find(|p| p.pid == w.pid).map(|p| p.name.as_str()).unwrap_or("");
                if e.pids.contains(&w.pid) && any_matches(t.closable, name) {
                    targets.push(w.hwnd);
                }
            }
        }
        let closed = targets.into_iter().filter(|h| probe::close(*h)).count();
        if closed > 0 {
            info!("remote: asked {} to close {closed} session window(s)", t.name);
            Disconnect::Closed(closed)
        } else {
            Disconnect::Manual
        }
    }

    struct Loaded {
        cfg: RemoteConfig,
        perf: crate::config::PerformanceConfig,
        stamp: Option<std::time::SystemTime>,
    }

    fn load(home: &Home, prev: Option<Loaded>) -> (Loaded, bool) {
        let stamp = std::fs::metadata(home.config_path()).and_then(|m| m.modified()).ok();
        if let Some(p) = prev {
            if p.stamp == stamp {
                return (p, false);
            }
        }
        let full = home.load_config().unwrap_or_default();
        (Loaded { cfg: full.remote, perf: full.performance, stamp }, true)
    }

    fn raise(home: &Home, cfg: &RemoteConfig, notice: &Notice, trusted: &HashSet<String>, state: &mut RemoteState) {
        let detail = notice.text();
        match notice {
            Notice::Session { name, .. } => warn!("remote: {name} session started"),
            Notice::Banking { name, site, .. } => warn!("remote: {site} opened during a {name} session"),
        }
        alerts::record_kind(home, KIND, notice.level(), notice.name(), &detail, None);
        state.warnings += 1;
        state.last_warning = Some(crate::util::now());
        state.last_detail = Some(detail.clone());
        if let Some(f) = PROMPT.get() {
            f(
                home,
                Prompt {
                    tool: notice.tool().to_string(),
                    name: notice.name().to_string(),
                    site: match notice {
                        Notice::Banking { site, .. } => Some(site.clone()),
                        Notice::Session { .. } => None,
                    },
                    detail,
                    trusted: trusted.contains(notice.tool()),
                    trust_hours: cfg.trust_hours.max(1),
                },
            );
        }
    }

    pub fn run(home: Home) {
        let (mut loaded, _) = load(&home, None);
        let mut games = GameDetector::new(&loaded.perf);
        let mut off_written = false;
        let mut prober = Prober::new();
        let mut monitor = Monitor::default();
        let start = Instant::now();
        let started_unix = unix_now();
        let mut state = load_state(&home);
        state.sessions.clear();
        state.running.clear();
        let mut saved_at: Option<Instant> = None;
        info!("remote: watching for remote-control sessions");
        loop {
            let (next, changed) = load(&home, Some(loaded));
            loaded = next;
            if changed {
                games = GameDetector::new(&loaded.perf);
            }
            let cfg = &loaded.cfg;
            if !cfg.enabled {
                if !off_written {
                    state.sessions.clear();
                    state.running.clear();
                    state.updated_unix = 0;
                    save_state(&home, &state);
                    off_written = true;
                    saved_at = None;
                }
                monitor = Monitor::default();
                thread::sleep(OFF_POLL);
                continue;
            }
            off_written = false;
            let now_ms = start.elapsed().as_millis() as u64;
            let snap = prober.snapshot(now_ms);
            let ev = detect::gather(&snap, &prober.logged(now_ms));
            for c in monitor.tracker.update(now_ms, &ev, &cfg.params()) {
                match c {
                    Change::Started(t) => info!("remote: {} session detected", tools::display_name(t)),
                    Change::Resumed(t) => debug!("remote: {} session resumed", tools::display_name(t)),
                    Change::Ended(t) => info!("remote: {} session ended", tools::display_name(t)),
                }
            }
            let active = monitor.tracker.any_active();
            let gaming = games.active();
            let mut trusted = HashSet::new();
            if active {
                trusted = trusted_ids(cfg, &load_trust(&home), unix_now());
                let hold = gaming || cfg.quiet_hours.is_some_and(|q| q.contains(hour_now()));
                let site = if cfg.banking_alert { foreground_site(cfg, &snap) } else { None };
                for n in monitor.decide(cfg, &trusted, hold, site.as_deref()) {
                    raise(&home, cfg, &n, &trusted, &mut state);
                }
            }
            let sessions = monitor.infos(&trusted, &|ms| local_time(started_unix + ms / 1000));
            let mut running: Vec<String> = ev.iter().filter(|e| e.running()).map(|e| e.name.to_string()).collect();
            running.sort();
            let changed = sessions != state.sessions || running != state.running;
            if changed || saved_at.is_none_or(|t| t.elapsed() >= STATE_EVERY) {
                state.sessions = sessions;
                state.running = running;
                state.updated = crate::util::now();
                state.updated_unix = unix_now();
                save_state(&home, &state);
                saved_at = Some(Instant::now());
            }
            let pause = if gaming && !active {
                GAMING_POLL
            } else if active || ev.iter().any(|e| e.medium() || e.user_processes > 0) {
                ACTIVE_POLL
            } else {
                IDLE_POLL
            };
            thread::sleep(pause);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::detect::{Conn, Proc, Snapshot};
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn anydesk_session(direct: bool) -> Snapshot {
        Snapshot {
            session: 1,
            procs: vec![Proc { pid: 10, name: "anydesk.exe".into(), session: 1, ..Default::default() }],
            conns: vec![Conn {
                pid: 10,
                local_port: if direct { 7070 } else { 50000 },
                remote_port: 443,
                remote: IpAddr::V4(Ipv4Addr::new(80, 1, 2, 3)),
            }],
            ..Default::default()
        }
    }

    fn step(m: &mut Monitor, cfg: &RemoteConfig, at: u64, direct: bool) -> Vec<Change> {
        m.tracker.update(at, &detect::gather(&anydesk_session(direct), &[]), &cfg.params())
    }

    #[test]
    fn one_session_alert_and_one_banking_alert_per_bank() {
        let cfg = RemoteConfig::default();
        let none = HashSet::new();
        let mut m = Monitor::default();
        assert_eq!(step(&mut m, &cfg, 0, true), vec![Change::Started("anydesk")]);
        let n = m.decide(&cfg, &none, false, None);
        assert_eq!(n, vec![Notice::Session { tool: "anydesk", name: "AnyDesk" }]);
        assert!(n[0].text().starts_with("AnyDesk is letting someone see or control this PC."));
        assert_eq!(n[0].level(), "warning");
        assert!(m.decide(&cfg, &none, false, None).is_empty());

        let n = m.decide(&cfg, &none, false, Some("HDFC Bank"));
        assert_eq!(n.len(), 1);
        assert!(n[0].critical());
        assert_eq!(
            n[0].text(),
            "Someone may be watching while you open HDFC Bank. Close AnyDesk before you log in or enter an OTP."
        );
        assert!(m.decide(&cfg, &none, false, Some("HDFC Bank")).is_empty());
        assert_eq!(m.decide(&cfg, &none, false, Some("SBI")).len(), 1);

        step(&mut m, &cfg, 20_000, false);
        let ended = step(&mut m, &cfg, 40_000, false);
        assert!(ended.is_empty() || ended == vec![Change::Ended("anydesk")]);
        assert!(!m.tracker.any_active());
        assert_eq!(step(&mut m, &cfg, 60_000, true), vec![Change::Resumed("anydesk")]);
        assert!(m.decide(&cfg, &none, false, Some("HDFC Bank")).is_empty(), "same session after a short drop");

        let later = 60_000 + cfg.params().rejoin_ms + 30_000;
        step(&mut m, &cfg, 80_000, false);
        step(&mut m, &cfg, 100_000, false);
        step(&mut m, &cfg, later, false);
        assert_eq!(step(&mut m, &cfg, later + 1000, true), vec![Change::Started("anydesk")]);
        assert_eq!(m.decide(&cfg, &none, false, Some("HDFC Bank")).len(), 2);
    }

    #[test]
    fn gaming_holds_the_session_alert_but_not_banking() {
        let cfg = RemoteConfig::default();
        let none = HashSet::new();
        let mut m = Monitor::default();
        step(&mut m, &cfg, 0, true);
        assert!(m.decide(&cfg, &none, true, None).is_empty());
        let n = m.decide(&cfg, &none, true, Some("Paytm"));
        assert_eq!(n.len(), 1);
        assert!(n[0].critical());
        let n = m.decide(&cfg, &none, false, None);
        assert_eq!(n, vec![Notice::Session { tool: "anydesk", name: "AnyDesk" }]);
    }

    #[test]
    fn trusted_tools_skip_the_session_alert() {
        let none = HashSet::new();
        let trusted: HashSet<String> = ["anydesk".to_string()].into();
        let cfg = RemoteConfig::default();
        let mut m = Monitor::default();
        step(&mut m, &cfg, 0, true);
        assert!(m.decide(&cfg, &trusted, false, None).is_empty());
        assert!(m.decide(&cfg, &none, false, None).is_empty(), "never alerts later in the same session");
        assert_eq!(m.decide(&cfg, &trusted, false, Some("ICICI Bank")).len(), 1);

        let quiet = RemoteConfig { banking_alert_when_trusted: false, ..RemoteConfig::default() };
        let mut m = Monitor::default();
        step(&mut m, &quiet, 0, true);
        assert!(m.decide(&quiet, &trusted, false, Some("ICICI Bank")).is_empty());

        let off = RemoteConfig { alert_on_session: false, banking_alert: false, ..RemoteConfig::default() };
        let mut m = Monitor::default();
        step(&mut m, &off, 0, true);
        assert!(m.decide(&off, &none, false, Some("ICICI Bank")).is_empty());
    }

    #[test]
    fn trust_expires_and_can_be_forgotten() {
        let now = 1_800_000_000;
        let mut file = TrustFile::default();
        let e = allow_entry(&mut file, "AnyDesk", 8, now).unwrap();
        assert_eq!(e, Allow { tool: "anydesk".into(), until: now + 8 * 3600 });
        allow_entry(&mut file, "rdp", 0, now).unwrap();
        assert!(allow_entry(&mut file, "notepad", 1, now).is_err());
        let cfg = RemoteConfig {
            allow: vec![
                Allow { tool: "TeamViewer".into(), until: now - 1 },
                Allow { tool: "Quick Assist".into(), until: 0 },
            ],
            ..RemoteConfig::default()
        };
        let ids = trusted_ids(&cfg, &file, now);
        assert_eq!(ids, ["anydesk", "rdp", "quickassist"].iter().map(|s| s.to_string()).collect());
        assert!(!trusted_ids(&cfg, &file, now + 8 * 3600).contains("anydesk"));
        let list = trusted_list(&cfg, &file, now);
        assert_eq!(list.iter().find(|t| t.tool == "rdp").unwrap().until, 0);
        assert_eq!(list.iter().find(|t| t.tool == "quickassist").unwrap().source, "settings");

        allow_entry(&mut file, "anydesk", 2, now).unwrap();
        assert_eq!(file.trusted.iter().filter(|a| a.id() == "anydesk").count(), 1);
        let mut cfg = cfg;
        assert_eq!(forget_entry(&mut file, &mut cfg, "Quick Assist"), (false, true));
        assert_eq!(forget_entry(&mut file, &mut cfg, "AnyDesk"), (true, false));
        assert!(!trusted_ids(&cfg, &file, now).contains("anydesk"));
    }

    #[test]
    fn trust_round_trips_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        let e = trust(&home, "teamviewer", 4).unwrap();
        assert_eq!(e.tool, "teamviewer");
        assert!(e.until > unix_now());
        assert!(load_trust(&home).trusted.iter().any(|a| a.tool == "teamviewer"));
        assert!(forget_trust(&home, "TeamViewer").unwrap());
        assert!(!forget_trust(&home, "TeamViewer").unwrap());
    }

    #[test]
    fn quiet_hours_wrap_midnight() {
        let q = QuietHours { from: 23, to: 7 };
        assert!(q.contains(23) && q.contains(2) && !q.contains(7) && !q.contains(12));
        let day = QuietHours { from: 9, to: 17 };
        assert!(day.contains(9) && !day.contains(17));
        assert!(!QuietHours { from: 5, to: 5 }.contains(5));
    }

    #[test]
    fn foreground_site_needs_a_browser() {
        let cfg = RemoteConfig::default();
        assert_eq!(cfg.site_for("chrome.exe", "OnlineSBI - Google Chrome").as_deref(), Some("SBI"));
        assert_eq!(cfg.site_for("MSEDGE.EXE", "HDFC Bank NetBanking").as_deref(), Some("HDFC Bank"));
        assert_eq!(cfg.site_for("winword.exe", "HDFC Bank NetBanking notes.docx"), None);
        assert_eq!(cfg.site_for("phoneexperiencehost.exe", "Phone Link").as_deref(), Some("Phone Link"));
        let no_phone = RemoteConfig { phone_link: false, ..RemoteConfig::default() };
        assert_eq!(no_phone.site_for("phoneexperiencehost.exe", "Phone Link"), None);
    }

    #[test]
    fn config_defaults_and_partial_json() {
        let cfg: RemoteConfig = serde_json::from_str(r#"{"trust_hours": 2, "banks": [{"name": "X Bank"}]}"#).unwrap();
        assert!(cfg.enabled && cfg.alert_on_session && cfg.banking_alert);
        assert_eq!(cfg.trust_hours, 2);
        assert_eq!(cfg.banks, vec![Site { name: "X Bank".into(), keywords: vec![] }]);
        assert!(cfg.quiet_hours.is_none());
        let d = RemoteConfig::default();
        assert!(d.banks.iter().any(|b| b.name == "SBI"));
        assert_eq!(d.params().confirm_ms, 10_000);
    }

    #[test]
    fn report_lists_installed_tools_and_fresh_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let pf = dir.path().join("pf");
        std::fs::create_dir_all(pf.join("TeamViewer")).unwrap();
        std::fs::write(pf.join("TeamViewer").join("TeamViewer.exe"), b"x").unwrap();
        let roots = tools::Roots { program_files: vec![pf], ..Default::default() };
        let now = 1_800_000_000;
        let state = RemoteState {
            updated_unix: now - 5,
            sessions: vec![SessionInfo { tool: "anydesk".into(), name: "AnyDesk".into(), ..Default::default() }],
            ..Default::default()
        };
        let ev = detect::gather(&anydesk_session(false), &[]);
        let r = build_report(&RemoteConfig::default(), &state, &TrustFile::default(), &ev, &roots, now);
        assert!(r.guard_running);
        let any = r.tools.iter().find(|t| t.id == "anydesk").unwrap();
        assert!(any.connected && any.processes == 1);
        assert!(any.evidence.iter().any(|l| l.contains("normal when idle")));
        let tv = r.tools.iter().find(|t| t.id == "teamviewer").unwrap();
        assert!(!tv.connected && tv.installed.len() == 1);
        let stale = RemoteState { updated_unix: now - 600, ..state };
        let r = build_report(&RemoteConfig::default(), &stale, &TrustFile::default(), &ev, &roots, now);
        assert!(!r.guard_running && r.sessions.is_empty());
        assert!(!r.tools.iter().find(|t| t.id == "anydesk").unwrap().connected);
    }
}
