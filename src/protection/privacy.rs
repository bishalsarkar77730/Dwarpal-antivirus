#[cfg(windows)]
mod reg;
pub mod sign;

#[cfg(windows)]
use crate::alerts;
use crate::config::Home;
use crate::util::{read_json, write_json_atomic};
use anyhow::Result;
use log::warn;
#[cfg(windows)]
use log::{debug, info};
use serde::{Deserialize, Serialize};
use sign::Signer;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const KNOWN_APPS: &[&str] = &[
    "ms-teams.exe",
    "msteams.exe",
    "teams.exe",
    "zoom.exe",
    "cpthost.exe",
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "discord.exe",
    "discordptb.exe",
    "discordcanary.exe",
    "obs64.exe",
    "obs32.exe",
    "streamlabs obs.exe",
    "slack.exe",
    "skype.exe",
    "lync.exe",
    "webex.exe",
    "ciscowebexstart.exe",
    "atmgr.exe",
    "whatsapp.exe",
    "telegram.exe",
    "signal.exe",
    "gotomeeting.exe",
    "g2mcomm.exe",
    "nvidia broadcast.exe",
    "voicemeeter.exe",
    "audacity.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "riotclientservices.exe",
    "valorant-win64-shipping.exe",
];

const ALERT_COOLDOWN: Duration = Duration::from_secs(10 * 60);
const WAIT: Duration = Duration::from_secs(300);
const DEBOUNCE: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertOn {
    #[default]
    Unknown,
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyConfig {
    pub enabled: bool,
    pub alert_on: AlertOn,
    pub allow: Vec<String>,
    pub history: usize,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self { enabled: true, alert_on: AlertOn::Unknown, allow: vec![], history: 50 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Device {
    Camera,
    Microphone,
}

impl Device {
    pub const ALL: [Device; 2] = [Device::Camera, Device::Microphone];

    pub fn key(self) -> &'static str {
        match self {
            Device::Camera => "webcam",
            Device::Microphone => "microphone",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Device::Camera => "camera",
            Device::Microphone => "microphone",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Device::Camera => "Camera",
            Device::Microphone => "Microphone",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    pub device: Device,
    pub app: String,
    pub path: Option<PathBuf>,
    pub start: u64,
    pub stop: u64,
    pub machine: bool,
}

impl Usage {
    pub fn in_use(&self) -> bool {
        self.start > self.stop
    }

    pub fn packaged(&self) -> bool {
        self.path.is_none()
    }

    pub fn name(&self) -> String {
        match &self.path {
            Some(p) => p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| self.app.clone()),
            None => package_name(&self.app),
        }
    }
}

pub fn package_name(family: &str) -> String {
    let base = family.split('_').next().unwrap_or(family);
    base.rsplit('.').next().filter(|s| !s.is_empty()).unwrap_or(base).to_string()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageRecord {
    pub app: String,
    pub name: String,
    pub device: String,
    pub start: String,
    pub stop: Option<String>,
    pub start_ft: u64,
    pub verdict: String,
    pub alerted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyState {
    pub recent: Vec<UsageRecord>,
    pub known_signers: Vec<String>,
    pub last_start_ft: u64,
}

pub fn state_path(home: &Home) -> PathBuf {
    home.root.join("privacy.json")
}

pub fn load_state(home: &Home) -> Option<PrivacyState> {
    read_json(&state_path(home)).ok()
}

fn save_state(home: &Home, state: &PrivacyState) {
    if let Err(e) = write_json_atomic(&state_path(home), state) {
        warn!("privacy: could not save state: {e:#}");
    }
}

pub fn filetime_to_local(ft: u64) -> String {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    if ft == 0 {
        return String::new();
    }
    let secs = (ft / 10_000_000) as i64 - EPOCH_DIFF_SECS;
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Known(String),
    Unknown(String),
}

impl Verdict {
    fn summary(&self) -> String {
        match self {
            Verdict::Allowed => "allowed by you".into(),
            Verdict::Known(why) => why.clone(),
            Verdict::Unknown(why) => format!("unknown: {why}"),
        }
    }
}

pub fn is_allowed(cfg: &PrivacyConfig, usage: &Usage) -> bool {
    let app = usage.app.to_ascii_lowercase();
    let name = usage.name().to_ascii_lowercase();
    cfg.allow.iter().map(|a| a.trim().to_ascii_lowercase()).filter(|a| !a.is_empty()).any(|a| {
        let a = a.replace('/', "\\");
        app == a || (usage.packaged() && app.starts_with(&a)) || (!a.contains('\\') && a == name)
    })
}

fn short_path(path: &Path) -> String {
    let parts: Vec<String> = path.iter().map(|c| c.to_string_lossy().into_owned()).collect();
    if parts.len() <= 5 {
        return path.display().to_string();
    }
    let head: PathBuf = path.iter().take(3).collect();
    format!("{}\\..\\{}\\{}", head.display(), parts[parts.len() - 2], parts[parts.len() - 1])
}

pub fn assess(
    cfg: &PrivacyConfig,
    usage: &Usage,
    known_signers: &[String],
    signer: &dyn Fn(&Path) -> Signer,
) -> Verdict {
    if is_allowed(cfg, usage) {
        return Verdict::Allowed;
    }
    let Some(path) = usage.path.as_deref() else {
        return match cfg.alert_on {
            AlertOn::All => Verdict::Unknown("Microsoft Store app".into()),
            AlertOn::Unknown => Verdict::Known("Microsoft Store app".into()),
        };
    };
    let sig = signer(path);
    let writable = sign::user_writable(path);
    let place = short_path(path);
    if cfg.alert_on == AlertOn::All {
        return Verdict::Unknown(format!("{}, {place}", sig.describe()));
    }
    match &sig {
        Signer::Unsigned => Verdict::Unknown(format!("unsigned, {place}")),
        Signer::Os => Verdict::Known("part of Windows".into()),
        Signer::Signed(by) => {
            let name = usage.name().to_ascii_lowercase();
            if KNOWN_APPS.contains(&name.as_str()) {
                Verdict::Known(format!("known app, {}", sig.describe()))
            } else if !writable {
                Verdict::Known(format!("installed program, {}", sig.describe()))
            } else if known_signers.iter().any(|k| k.eq_ignore_ascii_case(by)) {
                Verdict::Known(format!("{}, publisher seen before", sig.describe()))
            } else {
                Verdict::Unknown(format!("{}, new publisher, {place}", sig.describe()))
            }
        }
    }
}

#[derive(Debug)]
pub struct Monitor {
    state: PrivacyState,
    cooldown: HashMap<(String, Device), Instant>,
}

#[derive(Debug)]
pub struct Event {
    pub usage: Usage,
    pub verdict: Verdict,
    pub signer: Option<String>,
}

impl Monitor {
    pub fn new(state: Option<PrivacyState>, current: &[Usage], history: usize) -> Self {
        let state = match state {
            Some(s) => s,
            None => {
                let mut s = PrivacyState {
                    last_start_ft: current.iter().map(|u| u.start).max().unwrap_or(0),
                    ..Default::default()
                };
                let mut past: Vec<&Usage> = current.iter().filter(|u| !u.in_use()).collect();
                past.sort_by_key(|u| std::cmp::Reverse(u.start));
                s.recent = past
                    .into_iter()
                    .take(history)
                    .map(|u| UsageRecord {
                        app: u.app.clone(),
                        name: u.name(),
                        device: u.device.label().into(),
                        start: filetime_to_local(u.start),
                        stop: Some(filetime_to_local(u.stop)),
                        start_ft: u.start,
                        verdict: "before Dwarpal was watching".into(),
                        alerted: false,
                    })
                    .collect();
                s
            }
        };
        Monitor { state, cooldown: HashMap::new() }
    }

    pub fn state(&self) -> &PrivacyState {
        &self.state
    }

    pub fn sweep(
        &mut self,
        cfg: &PrivacyConfig,
        current: &[Usage],
        signer: &dyn Fn(&Path) -> Signer,
        now: Instant,
    ) -> (Vec<Event>, bool) {
        let mut changed = false;
        let mut events = Vec::new();
        let mut seen: Vec<(String, Device, u64)> = Vec::new();
        for u in current {
            let key = (u.app.to_ascii_lowercase(), u.device, u.start);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let label = u.device.label();
            if let Some(rec) =
                self.state.recent.iter_mut().find(|r| r.start_ft == u.start && r.device == label && r.app == u.app)
            {
                if !u.in_use() && rec.stop.is_none() {
                    rec.stop = Some(filetime_to_local(u.stop));
                    changed = true;
                }
                continue;
            }
            if !(u.in_use() || u.start > self.state.last_start_ft) {
                continue;
            }
            let sig_cache = std::cell::RefCell::new(None);
            let caching = |p: &Path| -> Signer {
                let s = signer(p);
                *sig_cache.borrow_mut() = Some(s.clone());
                s
            };
            let verdict = assess(cfg, u, &self.state.known_signers, &caching);
            let signed_by = sig_cache.into_inner().and_then(|s| s.name().map(str::to_string));
            let mut alerted = false;
            if let Verdict::Unknown(_) = verdict {
                let ck = (u.app.to_ascii_lowercase(), u.device);
                let quiet = self.cooldown.get(&ck).is_some_and(|t| now.duration_since(*t) < ALERT_COOLDOWN);
                if !quiet {
                    self.cooldown.insert(ck, now);
                    alerted = true;
                }
            }
            if let Some(s) = &signed_by {
                if !self.state.known_signers.iter().any(|k| k.eq_ignore_ascii_case(s)) {
                    self.state.known_signers.push(s.clone());
                }
            }
            self.state.recent.insert(
                0,
                UsageRecord {
                    app: u.app.clone(),
                    name: u.name(),
                    device: label.into(),
                    start: filetime_to_local(u.start),
                    stop: (!u.in_use()).then(|| filetime_to_local(u.stop)),
                    start_ft: u.start,
                    verdict: verdict.summary(),
                    alerted,
                },
            );
            changed = true;
            if alerted {
                events.push(Event { usage: u.clone(), verdict, signer: signed_by });
            }
        }
        let newest = current.iter().map(|u| u.start).max().unwrap_or(0);
        if newest > self.state.last_start_ft {
            self.state.last_start_ft = newest;
            changed = true;
        }
        self.state.recent.sort_by_key(|r| std::cmp::Reverse(r.start_ft));
        if self.state.recent.len() > cfg.history.max(1) {
            self.state.recent.truncate(cfg.history.max(1));
            changed = true;
        }
        (events, changed)
    }
}

pub fn alert_text(event: &Event) -> (String, String) {
    let u = &event.usage;
    let why = match &event.verdict {
        Verdict::Unknown(w) => w.clone(),
        other => other.summary(),
    };
    let verb = if u.in_use() { "turned on" } else { "was used" };
    (u.app.clone(), format!("{} {verb} by {} ({why})", u.device.title(), u.name()))
}

#[cfg(windows)]
pub fn current() -> Vec<Usage> {
    reg::read_all()
}

#[cfg(not(windows))]
pub fn current() -> Vec<Usage> {
    Vec::new()
}

pub fn allow(home: &Home, entry: &str) -> Result<bool> {
    let entry = entry.trim().trim_matches('"').to_string();
    anyhow::ensure!(!entry.is_empty(), "nothing to allow");
    let mut cfg = home.load_config()?;
    if cfg.privacy.allow.iter().any(|a| a.eq_ignore_ascii_case(&entry)) {
        return Ok(false);
    }
    cfg.privacy.allow.push(entry);
    home.save_config(&cfg)?;
    Ok(true)
}

pub fn forget(home: &Home, entry: &str) -> Result<(bool, usize)> {
    let entry = entry.trim().trim_matches('"');
    let mut cfg = home.load_config()?;
    let before = cfg.privacy.allow.len();
    cfg.privacy.allow.retain(|a| !a.eq_ignore_ascii_case(entry));
    let removed = cfg.privacy.allow.len() != before;
    if removed {
        home.save_config(&cfg)?;
    }
    let mut dropped = 0;
    if let Some(mut state) = load_state(home) {
        let n = state.recent.len();
        state.recent.retain(|r| !r.app.eq_ignore_ascii_case(entry) && !r.name.eq_ignore_ascii_case(entry));
        dropped = n - state.recent.len();
        if dropped > 0 {
            save_state(home, &state);
        }
    }
    Ok((removed, dropped))
}

pub fn guard(home: Home) {
    #[cfg(windows)]
    run(home);
    #[cfg(not(windows))]
    let _ = home;
}

#[cfg(windows)]
fn run(home: Home) {
    let mut watch = reg::Watch::new();
    let cfg = home.load_config().map(|c| c.privacy).unwrap_or_default();
    let mut monitor = Monitor::new(load_state(&home), &current(), cfg.history);
    info!("privacy: watching camera and microphone use");
    let mut first = true;
    loop {
        let cfg = home.load_config().map(|c| c.privacy).unwrap_or_default();
        if cfg.enabled {
            let now = current();
            let (events, changed) = monitor.sweep(&cfg, &now, &sign::check, Instant::now());
            for e in &events {
                let (subject, detail) = alert_text(e);
                warn!("privacy: {detail}");
                alerts::record_kind(&home, "privacy", "warning", &subject, &detail, None);
            }
            if changed || first {
                save_state(&home, monitor.state());
            }
            first = false;
        }
        if watch.wait(WAIT) {
            debug!("privacy: consent store changed");
            std::thread::sleep(DEBOUNCE);
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    const FT: u64 = 133_800_000_000_000_000;

    fn desk(device: Device, path: &str, start: u64, stop: u64) -> Usage {
        Usage { device, app: path.into(), path: Some(PathBuf::from(path)), start, stop, machine: false }
    }

    fn unsigned(_: &Path) -> Signer {
        Signer::Unsigned
    }

    fn signed_by(name: &'static str) -> impl Fn(&Path) -> Signer {
        move |_| Signer::Signed(name.into())
    }

    #[test]
    fn filetime_conversion() {
        assert!(filetime_to_local(FT).starts_with("2024-12-"));
        assert_eq!(filetime_to_local(0), "");
    }

    #[test]
    fn names_and_packages() {
        let u = desk(Device::Camera, r"C:\Users\x\AppData\Roaming\spy\svc.exe", 2, 1);
        assert!(u.in_use());
        assert_eq!(u.name(), "svc.exe");
        assert_eq!(package_name("Microsoft.WindowsCamera_8wekyb3d8bbwe"), "WindowsCamera");
        assert_eq!(package_name("MSTeams_8wekyb3d8bbwe"), "MSTeams");
    }

    #[test]
    fn verdicts() {
        let cfg = PrivacyConfig::default();
        let spy = desk(Device::Camera, r"C:\Users\x\AppData\Roaming\spy\svc.exe", 2, 1);
        assert!(matches!(assess(&cfg, &spy, &[], &unsigned), Verdict::Unknown(w) if w.starts_with("unsigned")));
        let chrome = desk(Device::Microphone, r"C:\Program Files\Google\Chrome\Application\chrome.exe", 2, 1);
        assert!(matches!(assess(&cfg, &chrome, &[], &signed_by("Google LLC")), Verdict::Known(_)));
        let fake_chrome = desk(Device::Microphone, r"C:\Users\x\AppData\Local\Temp\chrome.exe", 2, 1);
        assert!(matches!(assess(&cfg, &fake_chrome, &[], &unsigned), Verdict::Unknown(_)));
        let tool = desk(Device::Camera, r"C:\Users\x\Downloads\cam.exe", 2, 1);
        assert!(
            matches!(assess(&cfg, &tool, &[], &signed_by("Acme")), Verdict::Unknown(w) if w.contains("new publisher"))
        );
        assert!(matches!(assess(&cfg, &tool, &["acme".into()], &signed_by("Acme")), Verdict::Known(_)));
        let installed = desk(Device::Camera, r"C:\Program Files\Acme\cam.exe", 2, 1);
        assert!(matches!(assess(&cfg, &installed, &[], &signed_by("Acme")), Verdict::Known(_)));
        let store = Usage {
            device: Device::Camera,
            app: "Microsoft.WindowsCamera_8wekyb3d8bbwe".into(),
            path: None,
            start: 2,
            stop: 1,
            machine: false,
        };
        assert!(matches!(assess(&cfg, &store, &[], &unsigned), Verdict::Known(_)));

        let all = PrivacyConfig { alert_on: AlertOn::All, ..Default::default() };
        assert!(matches!(assess(&all, &chrome, &[], &signed_by("Google LLC")), Verdict::Unknown(_)));
        assert!(matches!(assess(&all, &store, &[], &unsigned), Verdict::Unknown(_)));

        let allowed = PrivacyConfig {
            allow: vec![r"c:/users/x/appdata/roaming/spy/svc.exe".into(), "Microsoft.WindowsCamera".into()],
            alert_on: AlertOn::All,
            ..Default::default()
        };
        assert_eq!(assess(&allowed, &spy, &[], &unsigned), Verdict::Allowed);
        assert_eq!(assess(&allowed, &store, &[], &unsigned), Verdict::Allowed);
        let by_name = PrivacyConfig { allow: vec!["svc.exe".into()], ..Default::default() };
        assert_eq!(assess(&by_name, &spy, &[], &unsigned), Verdict::Allowed);
    }

    #[test]
    fn monitor_alerts_once_per_session_and_records_stop() {
        let cfg = PrivacyConfig::default();
        let old = desk(Device::Microphone, r"C:\Users\x\AppData\Local\old\rec.exe", FT, FT + 10);
        let mut m = Monitor::new(None, std::slice::from_ref(&old), 50);
        assert_eq!(m.state().recent.len(), 1);
        let t0 = Instant::now();

        let (ev, changed) = m.sweep(&cfg, std::slice::from_ref(&old), &unsigned, t0);
        assert!(ev.is_empty());
        assert!(!changed);

        let spy = desk(Device::Camera, r"C:\Users\x\AppData\Roaming\spy\svc.exe", FT + 100, FT + 50);
        let (ev, _) = m.sweep(&cfg, &[old.clone(), spy.clone()], &unsigned, t0);
        assert_eq!(ev.len(), 1);
        let (subject, detail) = alert_text(&ev[0]);
        assert_eq!(subject, spy.app);
        assert!(detail.starts_with("Camera turned on by svc.exe (unsigned, C:\\Users\\..\\spy\\svc.exe)"), "{detail}");

        let (ev, _) = m.sweep(&cfg, &[old.clone(), spy.clone()], &unsigned, t0);
        assert!(ev.is_empty());

        let stopped = Usage { stop: FT + 200, ..spy.clone() };
        let (ev, changed) = m.sweep(&cfg, &[old.clone(), stopped], &unsigned, t0);
        assert!(ev.is_empty());
        assert!(changed);
        assert!(m.state().recent[0].stop.is_some());

        let again = Usage { start: FT + 300, stop: FT + 250, ..spy.clone() };
        let (ev, _) = m.sweep(&cfg, &[old.clone(), again.clone()], &unsigned, t0 + Duration::from_secs(60));
        assert!(ev.is_empty(), "cooldown holds repeat alerts");
        let later = Usage { start: FT + 400, stop: FT + 350, ..spy };
        let (ev, _) = m.sweep(&cfg, &[old, later], &unsigned, t0 + ALERT_COOLDOWN + Duration::from_secs(1));
        assert_eq!(ev.len(), 1);
    }

    #[test]
    fn brief_use_between_sweeps_is_still_caught() {
        let cfg = PrivacyConfig::default();
        let mut m = Monitor::new(Some(PrivacyState { last_start_ft: FT, ..Default::default() }), &[], 50);
        let snap = desk(Device::Camera, r"C:\Users\x\AppData\Local\Temp\snap.exe", FT + 5, FT + 6);
        let (ev, _) = m.sweep(&cfg, &[snap], &unsigned, Instant::now());
        assert_eq!(ev.len(), 1);
        assert!(alert_text(&ev[0]).1.starts_with("Camera was used by snap.exe"));
    }

    #[test]
    fn signers_are_remembered() {
        let cfg = PrivacyConfig::default();
        let mut m = Monitor::new(Some(PrivacyState::default()), &[], 50);
        let a = desk(Device::Camera, r"C:\Users\x\AppData\Local\acme\a.exe", FT + 5, FT);
        let (ev, _) = m.sweep(&cfg, &[a], &signed_by("Acme"), Instant::now());
        assert_eq!(ev.len(), 1);
        let b = desk(Device::Camera, r"C:\Users\x\AppData\Local\acme\b.exe", FT + 9, FT);
        let (ev, _) = m.sweep(&cfg, &[b], &signed_by("Acme"), Instant::now());
        assert!(ev.is_empty());
        assert_eq!(m.state().known_signers, vec!["Acme".to_string()]);
    }

    #[test]
    fn allow_and_forget_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().to_path_buf())).unwrap();
        assert!(allow(&home, r"C:\Tools\cam.exe").unwrap());
        assert!(!allow(&home, r"c:\tools\CAM.exe").unwrap());
        assert_eq!(home.load_config().unwrap().privacy.allow, vec![r"C:\Tools\cam.exe".to_string()]);
        let state = PrivacyState {
            recent: vec![UsageRecord { app: r"C:\Tools\cam.exe".into(), ..Default::default() }],
            ..Default::default()
        };
        save_state(&home, &state);
        assert_eq!(forget(&home, r"C:\Tools\cam.exe").unwrap(), (true, 1));
        assert!(home.load_config().unwrap().privacy.allow.is_empty());
    }
}
