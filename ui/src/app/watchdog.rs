use super::commands;
use super::{AppEvent, Shared};
use dwarpal::alerts;
use dwarpal::config::Home;
use dwarpal::platform::apps::run_timed;
use dwarpal::platform::{perf, service};
use dwarpal::util::{read_json, write_json_atomic};
use dwarpal_ui::text::t;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

const CHECK: Duration = Duration::from_secs(5);
pub const GRACE: Duration = Duration::from_secs(45);
pub const STARTUP_GRACE: Duration = Duration::from_secs(5 * 60);
pub const ALERT_EVERY: Duration = Duration::from_secs(10 * 60);
const RESTART_WAIT: Duration = Duration::from_secs(30);
const DEFENDER_FIRST: Duration = Duration::from_secs(2 * 60);
const DEFENDER_EVERY: Duration = Duration::from_secs(10 * 60);
const DEFENDER_TIMEOUT: Duration = Duration::from_secs(30);
const DEFENDER_STATE: &str = "defender-watch.json";
const PRODUCT_ON: u32 = 0x1000;

const DEFENDER_SCRIPT: &str = "$ErrorActionPreference='SilentlyContinue'; \
$s = Get-MpComputerStatus; \
$p = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { @{ name = [string]$_.displayName; state = [uint32]$_.productState } }); \
@{ rtp = $s.RealTimeProtectionEnabled; tamper = $s.IsTamperProtected; mode = [string]$s.AMRunningMode; products = $p } | ConvertTo-Json -Compress -Depth 3";

#[derive(Debug, Default)]
pub struct Watch {
    seen_running: bool,
    down_since: Option<Instant>,
    last_alert: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Quiet,
    Restart,
}

impl Watch {
    pub fn decide(&mut self, now: Instant, running: bool, user_stopped: bool, expected: bool) -> Decision {
        if running {
            self.seen_running = true;
            self.down_since = None;
            return Decision::Quiet;
        }
        if user_stopped {
            self.seen_running = false;
            self.down_since = None;
            return Decision::Quiet;
        }
        if !self.seen_running && !expected {
            self.down_since = None;
            return Decision::Quiet;
        }
        let since = *self.down_since.get_or_insert(now);
        let grace = if self.seen_running { GRACE } else { STARTUP_GRACE };
        if now.duration_since(since) < grace {
            return Decision::Quiet;
        }
        if self.last_alert.is_some_and(|t| now.duration_since(t) < ALERT_EVERY) {
            return Decision::Quiet;
        }
        self.last_alert = Some(now);
        Decision::Restart
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Product {
    pub name: String,
    pub state: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DefenderStatus {
    pub rtp: Option<bool>,
    pub tamper: Option<bool>,
    pub mode: String,
    pub products: Vec<Product>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Problem {
    RealTimeOff,
    TamperOff,
}

impl DefenderStatus {
    pub fn other_antivirus(&self) -> bool {
        self.products.iter().any(|p| {
            let name = p.name.to_lowercase();
            !name.contains("defender") && !name.is_empty() && p.state & PRODUCT_ON != 0
        })
    }

    pub fn problems(&self) -> Vec<Problem> {
        let mode = self.mode.to_lowercase();
        if self.other_antivirus() || mode.contains("passive") || mode.contains("edr") {
            return Vec::new();
        }
        let mut out = Vec::new();
        if self.rtp == Some(false) {
            out.push(Problem::RealTimeOff);
        }
        if self.tamper == Some(false) {
            out.push(Problem::TamperOff);
        }
        out
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DefenderWatch {
    alerted: Vec<Problem>,
    #[serde(skip)]
    last_alert: Option<Instant>,
}

impl DefenderWatch {
    pub fn decide(&mut self, now: Instant, problems: &[Problem]) -> Vec<Problem> {
        self.alerted.retain(|p| problems.contains(p));
        let fresh: Vec<Problem> = problems.iter().copied().filter(|p| !self.alerted.contains(p)).collect();
        if fresh.is_empty() || self.last_alert.is_some_and(|t| now.duration_since(t) < ALERT_EVERY) {
            return Vec::new();
        }
        self.alerted.extend(fresh.iter().copied());
        self.alerted.sort();
        self.last_alert = Some(now);
        fresh
    }

    fn path(home: &Home) -> PathBuf {
        home.root.join(DEFENDER_STATE)
    }

    fn load(home: &Home) -> Self {
        read_json(&Self::path(home)).unwrap_or_default()
    }

    fn save(&self, home: &Home) {
        let _ = write_json_atomic(&Self::path(home), self);
    }
}

pub fn parse_defender(text: &str) -> Option<DefenderStatus> {
    let start = text.find('{')?;
    serde_json::from_str(text[start..].trim()).ok()
}

fn powershell() -> PathBuf {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

fn read_defender() -> Option<DefenderStatus> {
    let args: Vec<String> =
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", DEFENDER_SCRIPT]
            .iter()
            .map(|s| s.to_string())
            .collect();
    let out = run_timed(&powershell(), &args, DEFENDER_TIMEOUT, |_| {}).ok()?;
    if out.timed_out {
        return None;
    }
    parse_defender(&out.text)
}

pub fn defender_alert(problems: &[Problem]) -> (String, String) {
    let rtp = problems.contains(&Problem::RealTimeOff);
    let tamper = problems.contains(&Problem::TamperOff);
    let subject = match (rtp, tamper) {
        (true, true) => "Microsoft Defender real-time protection and Tamper Protection are off",
        (true, false) => "Microsoft Defender real-time protection is off",
        _ => "Microsoft Defender Tamper Protection is off",
    };
    let detail = "No other antivirus is registered with Windows, so Microsoft Defender is the main shield on this PC. \
                  Malware often switches it off to hide.\n\nOpen Windows Security > Virus & threat protection > \
                  Manage settings and turn it back on. If you switched it off yourself, turn it on again when you're done.";
    (subject.to_string(), detail.to_string())
}

fn user_stopped(home: &Home) -> bool {
    let Ok(modified) = std::fs::metadata(home.stop_flag()).and_then(|m| m.modified()) else { return false };
    stopped_since_boot(modified, SystemTime::now(), uptime())
}

pub fn stopped_since_boot(flag: SystemTime, now: SystemTime, uptime: Duration) -> bool {
    match now.checked_sub(uptime) {
        Some(boot) => flag >= boot,
        None => true,
    }
}

#[cfg(windows)]
fn uptime() -> Duration {
    Duration::from_millis(unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() })
}

#[cfg(not(windows))]
fn uptime() -> Duration {
    Duration::MAX
}

fn expected() -> bool {
    service::query().is_some_and(|s| s.automatic == Some(true))
}

fn wait_running(home: &Home) -> bool {
    let end = Instant::now() + RESTART_WAIT;
    while Instant::now() < end {
        if service::protection_running(home) {
            return true;
        }
        thread::sleep(Duration::from_secs(1));
    }
    service::protection_running(home)
}

fn restart(shared: &Shared) -> bool {
    let home = &shared.home;
    let started = if service::query().is_some() {
        match service::start() {
            Ok(_) => true,
            Err(e) => {
                log::warn!("watchdog: could not start the Dwarpal service: {e:#}");
                false
            }
        }
    } else {
        match commands::run_cli_code(shared, &["start", "--background"]) {
            Ok((0, _)) => true,
            Ok((code, out)) => {
                log::warn!("watchdog: `dwarpal start` exited with {code}: {}", commands::clean_error(&out));
                false
            }
            Err(e) => {
                log::warn!("watchdog: could not run `dwarpal start`: {e:#}");
                false
            }
        }
    };
    started && wait_running(home)
}

fn protection_stopped(shared: &Shared) {
    log::warn!("watchdog: protection stopped unexpectedly, restarting it");
    let back = restart(shared);
    let body = t(if back { "watch.stopped.restarted" } else { "watch.stopped.failed" });
    alerts::record_kind(
        &shared.home,
        "watchdog",
        "warning",
        t("watch.stopped"),
        &format!("{body}\n\nThis was not a pause you asked for: no STOP request was found."),
        None,
    );
    shared.send(AppEvent::Notify { title: t("watch.stopped").into(), body: body.into(), alert: true });
}

fn check_defender(home: &Home, watch: &mut DefenderWatch) {
    let Some(status) = read_defender() else { return };
    let fresh = watch.decide(Instant::now(), &status.problems());
    watch.save(home);
    if fresh.is_empty() {
        return;
    }
    let (subject, detail) = defender_alert(&fresh);
    alerts::record_kind(home, "defender", "critical", &subject, &detail, None);
}

pub fn start(shared: Arc<Shared>, delay: Duration) {
    let spawned = thread::Builder::new().name("dwarpal-watchdog".into()).spawn(move || {
        thread::sleep(delay);
        run(&shared);
    });
    if let Err(e) = spawned {
        log::warn!("could not start the protection watchdog: {e}");
    }
}

fn run(shared: &Arc<Shared>) {
    let home = shared.home.clone();
    let mut watch = Watch::default();
    let mut defender = DefenderWatch::load(&home);
    let mut next_defender = Instant::now() + DEFENDER_FIRST;
    loop {
        let running = service::protection_running(&home);
        let stopped_by_user = !running && user_stopped(&home);
        let expect = !running && !stopped_by_user && expected();
        if watch.decide(Instant::now(), running, stopped_by_user, expect) == Decision::Restart {
            protection_stopped(shared);
        }
        if Instant::now() >= next_defender {
            next_defender = Instant::now() + DEFENDER_EVERY;
            if !perf::heartbeat_fresh_at(&perf::heartbeat_path(&home), SystemTime::now()) {
                check_defender(&home, &mut defender);
            }
        }
        thread::sleep(CHECK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_flag_from_before_the_last_restart_is_stale() {
        let now = SystemTime::now();
        let uptime = Duration::from_secs(600);
        assert!(stopped_since_boot(now - Duration::from_secs(60), now, uptime));
        assert!(!stopped_since_boot(now - Duration::from_secs(3600), now, uptime));
    }

    #[test]
    fn a_crash_is_reported_once_per_ten_minutes_after_a_grace_period() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        assert_eq!(w.decide(t0, true, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(5), false, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(30), false, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(51), false, false, false), Decision::Restart);
        assert_eq!(w.decide(t0 + Duration::from_secs(60), false, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(500), false, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(52 + 600), false, false, false), Decision::Restart);
    }

    #[test]
    fn a_short_restart_blip_is_not_an_alarm() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        w.decide(t0, true, false, false);
        assert_eq!(w.decide(t0 + Duration::from_secs(5), false, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(20), true, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(60), false, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(100), false, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(106), false, false, false), Decision::Restart);
    }

    #[test]
    fn a_user_stop_never_triggers_it() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        w.decide(t0, true, false, true);
        for s in [5, 60, 600, 3600] {
            assert_eq!(w.decide(t0 + Duration::from_secs(s), false, true, false), Decision::Quiet);
        }
        assert_eq!(w.decide(t0 + Duration::from_secs(4000), false, false, false), Decision::Quiet);
    }

    #[test]
    fn never_running_only_alarms_when_windows_should_have_started_it() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        assert_eq!(w.decide(t0, false, false, false), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(3600), false, false, false), Decision::Quiet);
        let mut w = Watch::default();
        assert_eq!(w.decide(t0, false, false, true), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(120), false, false, true), Decision::Quiet);
        assert_eq!(w.decide(t0 + Duration::from_secs(301), false, false, true), Decision::Restart);
    }

    fn status(rtp: Option<bool>, tamper: Option<bool>, mode: &str, products: &[(&str, u32)]) -> DefenderStatus {
        DefenderStatus {
            rtp,
            tamper,
            mode: mode.into(),
            products: products.iter().map(|(n, s)| Product { name: n.to_string(), state: *s }).collect(),
        }
    }

    #[test]
    fn defender_problems_ignore_pcs_with_another_antivirus() {
        let ok = status(Some(true), Some(true), "Normal", &[("Windows Defender", 397568)]);
        assert!(ok.problems().is_empty());
        let off = status(Some(false), Some(true), "Normal", &[("Windows Defender", 393472)]);
        assert_eq!(off.problems(), vec![Problem::RealTimeOff]);
        let both = status(Some(false), Some(false), "Normal", &[]);
        assert_eq!(both.problems(), vec![Problem::RealTimeOff, Problem::TamperOff]);
        let other = status(Some(false), Some(false), "Normal", &[("Windows Defender", 393472), ("Kaspersky", 266240)]);
        assert!(other.other_antivirus());
        assert!(other.problems().is_empty());
        let other_off = status(Some(false), Some(true), "Normal", &[("Kaspersky", 262144)]);
        assert!(!other_off.other_antivirus());
        assert_eq!(other_off.problems(), vec![Problem::RealTimeOff]);
        assert!(status(Some(false), Some(false), "Passive Mode", &[]).problems().is_empty());
        assert!(status(None, None, "", &[]).problems().is_empty());
    }

    #[test]
    fn parses_the_powershell_answer() {
        let s = parse_defender(
            "\r\n{\"rtp\":false,\"tamper\":true,\"mode\":\"Normal\",\"products\":[{\"name\":\"Windows Defender\",\"state\":397568}]}\r\n",
        )
        .unwrap();
        assert_eq!((s.rtp, s.tamper), (Some(false), Some(true)));
        assert_eq!(s.products.len(), 1);
        let none = parse_defender("{\"rtp\":null,\"tamper\":null,\"mode\":\"\",\"products\":[]}").unwrap();
        assert_eq!(none.rtp, None);
        assert!(parse_defender("Get-MpComputerStatus : not recognised").is_none());
    }

    #[test]
    fn defender_alerts_are_deduplicated_and_throttled() {
        let t0 = Instant::now();
        let mut w = DefenderWatch::default();
        assert!(w.decide(t0, &[]).is_empty());
        assert_eq!(w.decide(t0, &[Problem::RealTimeOff]), vec![Problem::RealTimeOff]);
        assert!(w.decide(t0 + Duration::from_secs(600), &[Problem::RealTimeOff]).is_empty());
        assert!(w.decide(t0 + Duration::from_secs(60), &[Problem::RealTimeOff, Problem::TamperOff]).is_empty());
        assert_eq!(
            w.decide(t0 + Duration::from_secs(700), &[Problem::RealTimeOff, Problem::TamperOff]),
            vec![Problem::TamperOff]
        );
        assert!(w.decide(t0 + Duration::from_secs(1400), &[]).is_empty());
        assert_eq!(w.decide(t0 + Duration::from_secs(2100), &[Problem::RealTimeOff]), vec![Problem::RealTimeOff]);
        let (subject, detail) = defender_alert(&[Problem::RealTimeOff]);
        assert_eq!(subject, "Microsoft Defender real-time protection is off");
        assert!(detail.contains("Windows Security"));
    }
}
