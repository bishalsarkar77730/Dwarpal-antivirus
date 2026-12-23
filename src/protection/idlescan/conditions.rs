use super::sys::{self, CpuSample};
use super::{read_idle_heartbeat, IdleScanConfig};
use crate::config::{Home, PerformanceConfig};
use crate::platform::perf::{self, GameDetector};
use crate::platform::service;
use std::fmt;
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Inputs {
    pub idle_secs: Option<u64>,
    pub on_ac: Option<bool>,
    pub gaming: bool,
    pub cpu_busy: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocker {
    UserActive(Option<u64>),
    OnBattery,
    PowerUnknown,
    Gaming,
    CpuBusy(u32),
    CpuUnknown,
}

impl fmt::Display for Blocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Blocker::UserActive(Some(_)) => write!(f, "the PC is in use"),
            Blocker::UserActive(None) => write!(f, "waiting for the tray app to report idle time"),
            Blocker::OnBattery => write!(f, "running on battery"),
            Blocker::PowerUnknown => write!(f, "power state unknown"),
            Blocker::Gaming => write!(f, "a game is running"),
            Blocker::CpuBusy(_) => write!(f, "the CPU is busy"),
            Blocker::CpuUnknown => write!(f, "measuring CPU load"),
        }
    }
}

pub fn decide(cfg: &IdleScanConfig, i: &Inputs, manual: bool) -> Result<(), Blocker> {
    if i.gaming {
        return Err(Blocker::Gaming);
    }
    if manual {
        return Ok(());
    }
    match i.idle_secs {
        Some(s) if s >= cfg.idle_minutes.saturating_mul(60) => {}
        other => return Err(Blocker::UserActive(other)),
    }
    if cfg.require_ac_power {
        match i.on_ac {
            Some(true) => {}
            Some(false) => return Err(Blocker::OnBattery),
            None => return Err(Blocker::PowerUnknown),
        }
    }
    match i.cpu_busy {
        Some(p) if p > cfg.max_cpu_percent => Err(Blocker::CpuBusy(p)),
        Some(_) => Ok(()),
        None => Err(Blocker::CpuUnknown),
    }
}

pub fn combine_idle(heartbeat: Option<u64>, session: Option<u64>) -> Option<u64> {
    match (heartbeat, session) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[derive(Debug)]
pub struct Probe {
    home: Home,
    games: GameDetector,
    cpu: Option<CpuSample>,
}

impl Probe {
    pub fn new(home: &Home, perf_cfg: &PerformanceConfig) -> Self {
        let mut forced = perf_cfg.clone();
        forced.game_mode = true;
        Probe { home: home.clone(), games: GameDetector::new(&forced), cpu: sys::cpu_sample() }
    }

    pub fn idle_secs(&self) -> Option<u64> {
        let heartbeat = read_idle_heartbeat(&self.home, SystemTime::now());
        let session = if service::in_service_mode() { None } else { sys::session_idle_secs() };
        combine_idle(heartbeat, session)
    }

    pub fn gaming(&mut self) -> bool {
        self.games.active() || perf::heartbeat_fresh_at(&perf::heartbeat_path(&self.home), SystemTime::now())
    }

    pub fn cpu_busy(&mut self) -> Option<u32> {
        let now = sys::cpu_sample()?;
        let busy = self.cpu.and_then(|prev| sys::cpu_busy_percent(prev, now));
        self.cpu = Some(now);
        busy
    }

    pub fn inputs(&mut self) -> Inputs {
        Inputs {
            idle_secs: self.idle_secs(),
            on_ac: sys::on_ac_power(),
            gaming: self.gaming(),
            cpu_busy: self.cpu_busy(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> Inputs {
        Inputs { idle_secs: Some(3600), on_ac: Some(true), gaming: false, cpu_busy: Some(5) }
    }

    #[test]
    fn runs_only_when_every_condition_holds() {
        let cfg = IdleScanConfig::default();
        assert_eq!(decide(&cfg, &ready(), false), Ok(()));
        assert_eq!(
            decide(&cfg, &Inputs { idle_secs: Some(120), ..ready() }, false),
            Err(Blocker::UserActive(Some(120)))
        );
        assert_eq!(decide(&cfg, &Inputs { idle_secs: None, ..ready() }, false), Err(Blocker::UserActive(None)));
        assert_eq!(decide(&cfg, &Inputs { on_ac: Some(false), ..ready() }, false), Err(Blocker::OnBattery));
        assert_eq!(decide(&cfg, &Inputs { on_ac: None, ..ready() }, false), Err(Blocker::PowerUnknown));
        assert_eq!(decide(&cfg, &Inputs { gaming: true, ..ready() }, false), Err(Blocker::Gaming));
        assert_eq!(decide(&cfg, &Inputs { cpu_busy: Some(80), ..ready() }, false), Err(Blocker::CpuBusy(80)));
        assert_eq!(decide(&cfg, &Inputs { cpu_busy: None, ..ready() }, false), Err(Blocker::CpuUnknown));
        assert_eq!(decide(&cfg, &Inputs { idle_secs: Some(600), ..ready() }, false), Ok(()));
    }

    #[test]
    fn battery_rule_can_be_relaxed_but_gaming_never() {
        let cfg = IdleScanConfig { require_ac_power: false, ..IdleScanConfig::default() };
        assert_eq!(decide(&cfg, &Inputs { on_ac: Some(false), ..ready() }, false), Ok(()));
        let busy_user = Inputs { idle_secs: Some(0), on_ac: Some(false), gaming: false, cpu_busy: None };
        assert_eq!(decide(&cfg, &busy_user, true), Ok(()));
        assert_eq!(decide(&cfg, &Inputs { gaming: true, ..busy_user }, true), Err(Blocker::Gaming));
    }

    #[test]
    fn the_most_recent_input_wins() {
        assert_eq!(combine_idle(Some(900), Some(4)), Some(4));
        assert_eq!(combine_idle(None, Some(700)), Some(700));
        assert_eq!(combine_idle(Some(700), None), Some(700));
        assert_eq!(combine_idle(None, None), None);
    }
}
