pub mod report;
#[cfg(windows)]
mod system;

#[cfg(test)]
mod tests;

use super::{Action, Direction, RuleSpec};
use crate::config::Home;
use crate::util::read_json;
use anyhow::{anyhow, bail, Context, Result};
use log::{error, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const PREFIX: &str = "Dwarpal-Panic-";
pub const TASK: &str = "Dwarpal Panic Restore";
pub const STATE_FILE: &str = "panic.json";
pub const KIND: &str = "panic";
pub const MIN_MINUTES: u64 = 5;
pub const MAX_MINUTES: u64 = 24 * 60;
pub const GRACE_SECS: u64 = 60;
const STUCK_SECS: u64 = 120;
const CLOCK_SLACK_SECS: u64 = 300;
const MEND_EVERY: Duration = Duration::from_secs(10);
const RETRY_EVERY: Duration = Duration::from_secs(20);

const V4: &str = "1.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255";
const V6: &str = "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PanicConfig {
    pub minutes: u64,
    pub restore_point: bool,
}

impl Default for PanicConfig {
    fn default() -> Self {
        Self { minutes: 60, restore_point: true }
    }
}

pub fn clamp_minutes(minutes: u64) -> u64 {
    minutes.clamp(MIN_MINUTES, MAX_MINUTES)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    #[default]
    Applying,
    Active,
    Restoring,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PanicState {
    pub phase: Phase,
    pub started: u64,
    pub until: u64,
    pub profiles_off: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded {
    None,
    Broken,
    State(PanicState),
}

pub trait Backend {
    fn refusal(&mut self) -> Option<String>;
    fn profiles_off(&mut self) -> Vec<String>;
    fn set_profile(&mut self, profile: &str, on: bool) -> Result<()>;
    fn rules(&mut self) -> HashMap<String, bool>;
    fn add(&mut self, rule: &RuleSpec) -> Result<()>;
    fn delete(&mut self, name: &str);
    fn arm(&mut self, at: u64) -> Result<()>;
    fn disarm(&mut self) -> Result<()>;
}

pub fn owns(name: &str) -> bool {
    name.starts_with(PREFIX)
}

pub fn rules() -> Vec<RuleSpec> {
    let mut out = Vec::new();
    for (dir, way) in [(Direction::Out, "Out"), (Direction::In, "In")] {
        for (family, remote) in [("IPv4", V4), ("IPv6", V6)] {
            out.push(RuleSpec {
                name: format!("{PREFIX}{way}-{family}"),
                dir,
                action: Action::Block,
                protocol: None,
                ports: None,
                program: None,
                remote: Some(remote.to_string()),
            });
        }
    }
    out
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path(STATE_FILE)
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn local_text(secs: u64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0)
        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

pub fn read(home: &Home) -> Loaded {
    let path = state_path(home);
    if !path.exists() {
        return Loaded::None;
    }
    match read_json::<PanicState>(&path) {
        Ok(s) => Loaded::State(s),
        Err(_) if !path.exists() => Loaded::None,
        Err(_) => Loaded::Broken,
    }
}

fn save(home: &Home, state: &PanicState) -> Result<()> {
    home.write_secure_json(&state_path(home), state).context("saving the panic button state")
}

fn clear(home: &Home) -> Result<()> {
    use crate::platform::safepath::{self, Area};
    let path = state_path(home);
    let gone = if safepath::privileged() {
        safepath::remove_file(&path, Area::Anywhere)
    } else {
        std::fs::remove_file(&path).with_context(|| format!("deleting {}", path.display()))
    };
    match gone {
        Err(e) if path.exists() => Err(e),
        _ => Ok(()),
    }
}

pub fn is_active(home: &Home) -> bool {
    match read(home) {
        Loaded::State(s) => s.phase != Phase::Restoring && unix_now() < s.until,
        _ => false,
    }
}

fn missing(have: &HashMap<String, bool>) -> Vec<RuleSpec> {
    rules().into_iter().filter(|r| have.get(&r.name) != Some(&true)).collect()
}

fn cut(fw: &mut dyn Backend, off: &[String]) -> Result<()> {
    for p in off {
        fw.set_profile(p, true)?;
    }
    for r in rules() {
        fw.add(&r)?;
    }
    let left = missing(&fw.rules());
    if !left.is_empty() {
        let names: Vec<&str> = left.iter().map(|r| r.name.as_str()).collect();
        bail!("Windows Firewall did not keep {}", names.join(", "));
    }
    if !fw.profiles_off().is_empty() {
        bail!("Windows Firewall did not switch on");
    }
    Ok(())
}

pub fn restore(home: &Home, fw: &mut dyn Backend) -> Result<bool> {
    let mut state = match read(home) {
        Loaded::State(s) => Some(s),
        _ => None,
    };
    let had_file = state_path(home).exists();
    if let Some(s) = state.as_mut().filter(|s| s.phase != Phase::Restoring) {
        s.phase = Phase::Restoring;
        if let Err(e) = save(home, s) {
            warn!("panic: {e:#}");
        }
    }
    let present = fw.rules();
    let fixed: Vec<String> = rules().into_iter().map(|r| r.name).collect();
    for name in &fixed {
        fw.delete(name);
    }
    for name in present.keys().filter(|n| owns(n) && !fixed.contains(n)) {
        fw.delete(name);
    }
    let left = fw.rules();
    if !left.is_empty() {
        let mut names: Vec<&str> = left.keys().map(String::as_str).collect();
        names.sort_unstable();
        bail!("these firewall rules could not be removed: {}", names.join(", "));
    }
    if let Some(s) = &state {
        for p in &s.profiles_off {
            fw.set_profile(p, false).context("the internet is back, but a firewall setting could not be put back")?;
        }
    }
    if let Err(e) = fw.disarm() {
        warn!("panic: the restore task could not be removed: {e:#}");
    }
    clear(home)?;
    Ok(had_file || !present.is_empty())
}

pub fn turn_on(home: &Home, fw: &mut dyn Backend, minutes: u64, now: u64, managed: bool) -> Result<(PanicState, bool)> {
    match read(home) {
        Loaded::State(s)
            if s.phase == Phase::Active
                && now < s.until
                && now + CLOCK_SLACK_SECS >= s.started
                && missing(&fw.rules()).is_empty() =>
        {
            return Ok((s, false));
        }
        Loaded::State(s) if s.phase == Phase::Applying && now.abs_diff(s.started) < STUCK_SECS => {
            bail!("the internet is already being cut off; try again in a moment");
        }
        Loaded::None if fw.rules().is_empty() => {}
        _ => {
            restore(home, fw)?;
        }
    }
    if let Some(why) = fw.refusal() {
        bail!("{why}");
    }
    let off = fw.profiles_off();
    let mut state = PanicState {
        phase: Phase::Applying,
        started: now,
        until: now + clamp_minutes(minutes) * 60,
        profiles_off: if managed { vec![] } else { off.clone() },
    };
    save(home, &state)?;
    if let Err(e) = fw.arm(state.until + GRACE_SECS) {
        let _ = fw.disarm();
        clear(home)?;
        return Err(e.context("the timer that turns the internet back on could not be set, so nothing was changed"));
    }
    let done = cut(fw, &off).and_then(|()| {
        state.phase = Phase::Active;
        save(home, &state)
    });
    let Err(e) = done else { return Ok((state, true)) };
    match restore(home, fw) {
        Ok(_) => Err(e.context("the internet was not cut off and everything was put back")),
        Err(r) => Err(anyhow!("{e:#}; putting it back also failed: {r:#}. Dwarpal and Windows keep trying")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Idle,
    Wait,
    Mend,
    Restore(&'static str),
}

pub fn decide(loaded: &Loaded, now: u64, running: Duration) -> Step {
    let s = match loaded {
        Loaded::None => return Step::Idle,
        Loaded::Broken => return Step::Restore("its saved state was damaged"),
        Loaded::State(s) => s,
    };
    let span = s.until.saturating_sub(s.started);
    match s.phase {
        Phase::Restoring => Step::Restore("turning it back on was interrupted earlier"),
        Phase::Applying if now.abs_diff(s.started) >= STUCK_SECS || running.as_secs() >= STUCK_SECS => {
            Step::Restore("cutting it off was interrupted")
        }
        Phase::Applying => Step::Wait,
        Phase::Active if span > MAX_MINUTES * 60 => Step::Restore("its saved state was damaged"),
        Phase::Active if now >= s.until || running.as_secs() >= span => Step::Restore("the time limit passed"),
        Phase::Active if now + CLOCK_SLACK_SECS < s.started => Step::Restore("the clock of this PC was moved back"),
        Phase::Active => Step::Mend,
    }
}

#[derive(Debug, Default)]
pub struct Keeper {
    seen: Option<(u64, Instant)>,
    checked: Option<Instant>,
    failed: Option<Instant>,
    looked: bool,
    told: Option<u64>,
}

impl Keeper {
    fn running(&mut self, loaded: &Loaded) -> Duration {
        let Loaded::State(s) = loaded else {
            self.seen = None;
            return Duration::ZERO;
        };
        match self.seen {
            Some((id, at)) if id == s.started => at.elapsed(),
            _ => {
                self.seen = Some((s.started, Instant::now()));
                Duration::ZERO
            }
        }
    }

    pub fn tend_with(&mut self, home: &Home, fw: &mut dyn Backend, now: u64) -> Option<String> {
        let loaded = read(home);
        let running = self.running(&loaded);
        match decide(&loaded, now, running) {
            Step::Idle => {
                if !std::mem::replace(&mut self.looked, true) && !fw.rules().is_empty() {
                    return self.put_back(home, fw, "rules were left behind");
                }
                None
            }
            Step::Wait => None,
            Step::Mend => {
                self.looked = true;
                self.mend(home, fw, &loaded)
            }
            Step::Restore(why) => self.put_back(home, fw, why),
        }
    }

    fn put_back(&mut self, home: &Home, fw: &mut dyn Backend, why: &str) -> Option<String> {
        if self.failed.is_some_and(|t| t.elapsed() < RETRY_EVERY) {
            return None;
        }
        match restore(home, fw) {
            Ok(_) => {
                self.failed = None;
                Some(format!("The internet is back on: {why}."))
            }
            Err(e) => {
                self.failed = Some(Instant::now());
                error!("panic: could not turn the internet back on: {e:#}");
                None
            }
        }
    }

    fn mend(&mut self, home: &Home, fw: &mut dyn Backend, loaded: &Loaded) -> Option<String> {
        let Loaded::State(state) = loaded else { return None };
        if self.checked.is_some_and(|t| t.elapsed() < MEND_EVERY) {
            return None;
        }
        self.checked = Some(Instant::now());
        let gone = missing(&fw.rules());
        let off = fw.profiles_off();
        if gone.is_empty() && off.is_empty() {
            return None;
        }
        if read(home) != *loaded {
            return None;
        }
        for p in &off {
            if let Err(e) = fw.set_profile(p, true) {
                warn!("panic: {e:#}");
            }
        }
        for r in &gone {
            fw.delete(&r.name);
            if let Err(e) = fw.add(r) {
                warn!("panic: {e:#}");
            }
        }
        if read(home) != *loaded {
            return self.put_back(home, fw, "you turned it back on");
        }
        if self.told.replace(state.started) == Some(state.started) {
            return None;
        }
        Some("Something removed the panic button's internet block. Dwarpal put it back.".into())
    }

    #[cfg(windows)]
    pub fn tend(&mut self, home: &Home, elevated: bool) {
        if !elevated {
            return;
        }
        if self.looked && self.seen.is_none() && !state_path(home).exists() {
            return;
        }
        if let Some(text) = self.tend_with(home, &mut system::System, unix_now()) {
            log::info!("panic: {text}");
            crate::alerts::record_kind(home, KIND, "info", "Panic button", &text, None);
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub active: bool,
    pub phase: Option<Phase>,
    pub started: u64,
    pub until: u64,
    pub left_secs: u64,
    pub started_text: String,
    pub until_text: String,
    pub rules: usize,
    pub problem: Option<String>,
    pub minutes: u64,
}

pub fn describe(loaded: &Loaded, rules: usize, minutes: u64, now: u64) -> Status {
    let mut st = Status { active: rules > 0, rules, minutes: clamp_minutes(minutes), ..Status::default() };
    let expected = self::rules().len();
    match loaded {
        Loaded::None if rules > 0 => st.problem = Some("internet block rules were left behind".into()),
        Loaded::None => {}
        Loaded::Broken => st.problem = Some("the saved state is damaged".into()),
        Loaded::State(s) => {
            st.phase = Some(s.phase);
            st.started = s.started;
            st.until = s.until;
            st.left_secs = s.until.saturating_sub(now);
            st.started_text = local_text(s.started);
            st.until_text = local_text(s.until);
            if s.phase == Phase::Active && now < s.until && rules < expected {
                st.problem = Some(format!("only {rules} of {expected} block rules are in place"));
            } else if now >= s.until.saturating_add(GRACE_SECS) && rules > 0 {
                st.problem = Some("the time limit passed but the block is still in place".into());
            }
        }
    }
    st
}

#[cfg(windows)]
fn live_rules() -> usize {
    system::System.rules().values().filter(|on| **on).count()
}

#[cfg(not(windows))]
fn live_rules() -> usize {
    0
}

pub fn status(home: &Home, minutes: u64) -> Status {
    describe(&read(home), live_rules(), minutes, unix_now())
}

pub fn summary(home: &Home, minutes: u64) -> Status {
    let loaded = read(home);
    let rules = if loaded == Loaded::None { 0 } else { live_rules() };
    describe(&loaded, rules, minutes, unix_now())
}

pub fn expected_commands(system32: &str) -> Vec<(String, String)> {
    let netsh = format!(r"{}\netsh.exe", system32.trim_end_matches('\\'));
    rules().into_iter().map(|r| (netsh.clone(), format!("advfirewall firewall delete rule name={}", r.name))).collect()
}

pub fn task_xml(at: u64, system32: &str) -> String {
    let start = chrono::DateTime::from_timestamp(at as i64, 0)
        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default();
    let actions: String = expected_commands(system32)
        .into_iter()
        .map(|(cmd, args)| format!("<Exec><Command>{cmd}</Command><Arguments>{args}</Arguments></Exec>"))
        .collect();
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n",
            "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">",
            "<RegistrationInfo><Description>Turns the internet back on if Dwarpal cannot.</Description>",
            "</RegistrationInfo>",
            "<Triggers><TimeTrigger><Repetition><Interval>PT5M</Interval><Duration>PT1H</Duration>",
            "<StopAtDurationEnd>false</StopAtDurationEnd></Repetition>",
            "<StartBoundary>{start}</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>",
            "<Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId>",
            "<RunLevel>HighestAvailable</RunLevel></Principal></Principals>",
            "<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
            "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
            "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
            "<StartWhenAvailable>true</StartWhenAvailable>",
            "<RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>",
            "<Enabled>true</Enabled><Hidden>false</Hidden>",
            "<RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun>",
            "<ExecutionTimeLimit>PT5M</ExecutionTimeLimit><Priority>5</Priority></Settings>",
            "<Actions Context=\"Author\">{actions}</Actions></Task>",
        ),
        start = start,
        actions = actions
    )
}

pub fn own_task(name: &str, command: &str, system32: &str) -> bool {
    let task = name.trim_start_matches('\\');
    let task = task.split_once('#').map_or(task, |(t, _)| t);
    task.eq_ignore_ascii_case(TASK)
        && expected_commands(system32).iter().any(|(c, a)| {
            command.eq_ignore_ascii_case(&format!("{c} {a}")) || command.eq_ignore_ascii_case(&format!("\"{c}\" {a}"))
        })
}

#[cfg(windows)]
pub fn is_own_task(name: &str, command: &str) -> bool {
    own_task(name, command, &system::system32().to_string_lossy())
}

#[cfg(not(windows))]
pub fn is_own_task(_name: &str, _command: &str) -> bool {
    false
}

#[cfg(windows)]
pub fn press(home: &Home, minutes: u64) -> Result<(PanicState, bool)> {
    if !crate::platform::is_elevated() {
        return Err(crate::config::needs_admin_error("the panic button needs administrator rights"));
    }
    let managed = home.load_config().map(|c| c.firewall.enabled).unwrap_or(false);
    let (state, fresh) = turn_on(home, &mut system::System, minutes, unix_now(), managed)?;
    if fresh {
        let text = format!("The internet is cut off until {} at the latest.", local_text(state.until));
        log::info!("panic: {text}");
        crate::alerts::record_kind(home, KIND, "info", "Panic button", &text, None);
    }
    Ok((state, fresh))
}

#[cfg(windows)]
pub fn release(home: &Home) -> Result<bool> {
    if !crate::platform::is_elevated() {
        if read(home) == Loaded::None && live_rules() == 0 {
            return Ok(false);
        }
        return Err(crate::config::needs_admin_error("turning the internet back on needs administrator rights"));
    }
    let was = restore(home, &mut system::System)?;
    if was {
        log::info!("panic: the internet is back on");
        crate::alerts::record_kind(home, KIND, "info", "Panic button", "The internet is back on.", None);
    }
    Ok(was)
}

#[cfg(windows)]
pub fn shutdown(home: &Home) {
    if !crate::platform::is_elevated() || (read(home) == Loaded::None && live_rules() == 0) {
        return;
    }
    match restore(home, &mut system::System) {
        Ok(_) => {
            let text = "The internet is back on because Dwarpal protection stopped.";
            log::info!("panic: {text}");
            crate::alerts::record_kind(home, KIND, "info", "Panic button", text, None);
        }
        Err(e) => error!("panic: could not turn the internet back on: {e:#}"),
    }
}

#[cfg(not(windows))]
pub fn press(_home: &Home, _minutes: u64) -> Result<(PanicState, bool)> {
    bail!("the panic button only works on Windows")
}

#[cfg(not(windows))]
pub fn release(_home: &Home) -> Result<bool> {
    bail!("the panic button only works on Windows")
}

#[cfg(not(windows))]
pub fn shutdown(_home: &Home) {}
