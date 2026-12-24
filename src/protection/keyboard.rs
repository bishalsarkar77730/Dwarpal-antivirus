pub mod device;
pub mod launch;
#[cfg(windows)]
mod sys;

use crate::alerts;
use crate::config::{Config, Home};
use crate::protection::pulse::{self, Pulse};
use crate::util::{read_json, write_json_atomic};
use anyhow::{bail, Result};
use device::{Bus, Device, Sign};
use launch::{Event, Launch, Route};
use log::{info, warn};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

pub const ALERT_KIND: &str = "keyboard";
const SETTLE: Duration = Duration::from_millis(1200);
const SETTLE_MAX: Duration = Duration::from_secs(4);
const FIRST_LOOK: Duration = Duration::from_secs(20);
const QUIET_WAIT: Duration = Duration::from_secs(30);
const WATCH_WAIT: Duration = Duration::from_secs(1);
const LATE_EVENTS_MS: u64 = 3_000;
const RETRY: Duration = Duration::from_secs(300);
const MAX_KNOWN: usize = 400;
const MAX_PATHS: usize = 8;
const MAX_WATCHED: usize = 16;
const MAX_LAUNCHES: usize = 16;
const MAX_REPORTED_PER_MODEL: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyboardConfig {
    pub enabled: bool,
    pub notify_new: bool,
    pub watch_secs: u64,
}

impl Default for KeyboardConfig {
    fn default() -> Self {
        Self { enabled: true, notify_new: true, watch_secs: 10 }
    }
}

impl KeyboardConfig {
    fn window_ms(&self) -> u64 {
        self.watch_secs.clamp(3, 60) * 1000
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Known {
    pub id: String,
    pub key: String,
    pub vendor: u16,
    pub product: u16,
    pub name: String,
    pub bus: Bus,
    pub first_seen: String,
    pub last_seen: String,
    pub paths: Vec<String>,
    pub signs: Vec<Sign>,
    pub reported: bool,
    pub typed_commands: bool,
    pub mine: bool,
}

impl Known {
    fn new(d: &Device, signs: Vec<Sign>, now: &str) -> Self {
        let key = d.key();
        Self {
            id: device::id_of(&key),
            key,
            vendor: d.vendor,
            product: d.product,
            name: d.name.clone(),
            bus: d.bus,
            first_seen: now.into(),
            last_seen: now.into(),
            paths: vec![d.path.clone()],
            signs,
            ..Self::default()
        }
    }

    pub fn needs_review(&self) -> bool {
        self.reported && !self.mine
    }

    pub fn suspicious(&self) -> bool {
        self.typed_commands || device::score(&self.signs) >= device::SUSPICIOUS
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub baseline_at: String,
    pub known: Vec<Known>,
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path("keyboard-state.json")
}

pub fn status_path(home: &Home) -> PathBuf {
    home.secure_path("keyboard-status.json")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    New,
    SameModel,
    NewPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub id: String,
    pub name: String,
    pub bus: Bus,
    pub mouse: bool,
    pub standing: Standing,
    pub signs: Vec<Sign>,
    pub reported_before: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Silent,
    Notice,
    Warning,
}

impl State {
    pub fn load(home: &Home) -> Self {
        read_json(&state_path(home)).unwrap_or_default()
    }

    fn save(&self, home: &Home) -> Result<()> {
        write_json_atomic(&state_path(home), self)
    }

    pub fn learned(&self) -> bool {
        !self.baseline_at.is_empty()
    }

    fn signs_of(d: &Device, others: usize) -> Vec<Sign> {
        let mut signs = Vec::new();
        if d.bus == Bus::Usb {
            if d.storage {
                signs.push(Sign::Storage);
            }
            if device::programmable(d.vendor, d.product) {
                signs.push(Sign::Board);
            }
            if others > 0 {
                signs.push(Sign::SecondKeyboard);
            }
        }
        signs
    }

    pub fn review(&mut self, present: &[Device], now: &str) -> Vec<Found> {
        let mut found = Vec::new();
        let day = |t: &str| t.chars().take(10).collect::<String>();
        for d in present {
            let others = present.iter().filter(|o| o.path != d.path && o.bus != Bus::Virtual).count();
            let signs = Self::signs_of(d, others);
            let key = d.key();
            let reported_before = self
                .known
                .iter()
                .filter(|k| k.bus == Bus::Usb && d.same_model(k.vendor, k.product) && k.reported)
                .count();
            let model_known =
                self.known.iter().any(|k| k.bus == Bus::Usb && k.key != key && d.same_model(k.vendor, k.product));
            let standing = match self.known.iter().position(|k| k.key == key) {
                Some(i) => {
                    let k = &mut self.known[i];
                    if day(&k.last_seen) != day(now) {
                        k.last_seen = now.into();
                    }
                    let new_port = !k.paths.contains(&d.path);
                    if new_port {
                        if k.paths.len() >= MAX_PATHS {
                            k.paths.remove(0);
                        }
                        k.paths.push(d.path.clone());
                    }
                    if d.storage && !k.signs.contains(&Sign::Storage) {
                        k.signs.push(Sign::Storage);
                        k.mine = false;
                        Standing::New
                    } else if new_port {
                        Standing::NewPort
                    } else {
                        continue;
                    }
                }
                None => {
                    if self.known.len() >= MAX_KNOWN {
                        let oldest = (0..self.known.len()).min_by_key(|&i| self.known[i].last_seen.clone());
                        if let Some(i) = oldest {
                            self.known.remove(i);
                        }
                    }
                    self.known.push(Known::new(d, signs.clone(), now));
                    if model_known {
                        Standing::SameModel
                    } else {
                        Standing::New
                    }
                }
            };
            found.push(Found {
                id: device::id_of(&key),
                name: d.name.clone(),
                bus: d.bus,
                mouse: d.mouse,
                standing,
                signs,
                reported_before,
            });
        }
        found
    }

    fn mark(&mut self, id: &str, change: impl FnOnce(&mut Known)) -> bool {
        match self.known.iter_mut().find(|k| k.id == id) {
            Some(k) => {
                change(k);
                true
            }
            None => false,
        }
    }
}

pub fn judge(cfg: &KeyboardConfig, f: &Found) -> Verdict {
    if f.bus != Bus::Usb || f.standing == Standing::NewPort {
        return Verdict::Silent;
    }
    if device::score(&f.signs) >= device::SUSPICIOUS {
        return if f.standing == Standing::SameModel && f.reported_before >= MAX_REPORTED_PER_MODEL {
            Verdict::Silent
        } else {
            Verdict::Warning
        };
    }
    if f.standing == Standing::New && !f.mouse && cfg.notify_new {
        Verdict::Notice
    } else {
        Verdict::Silent
    }
}

const PLAIN: &str = "New keyboard connected. If you didn't plug one in, unplug it.";

pub fn describe(f: &Found) -> String {
    let reasons: Vec<&str> = f.signs.iter().filter(|s| s.weight() >= device::SUSPICIOUS).map(|s| s.text()).collect();
    if reasons.is_empty() {
        return PLAIN.into();
    }
    format!(
        "A device that can type commands was connected. If you don't know it, unplug it now.\n\n{}\n\nIf it is yours, open Dwarpal > Protection and choose It's mine.",
        reasons.join("\n")
    )
}

pub fn describe_launch(name: &str, l: &Launch, since: u64) -> String {
    let secs = (l.at.saturating_sub(since) / 1000).max(1);
    let unit = if secs == 1 { "second" } else { "seconds" };
    format!(
        "{} opened {secs} {unit} after a new keyboard was connected. If you didn't open it, unplug \"{name}\" now.\n\nA fake keyboard types commands on its own. After you unplug it, run a scan.",
        capital(launch::friendly(&l.program))
    )
}

fn capital(text: &str) -> String {
    let mut c = text.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

#[cfg(windows)]
use sys::{present, Subscription};

#[cfg(not(windows))]
fn present() -> Result<Vec<Device>> {
    Ok(vec![])
}

#[cfg(not(windows))]
#[derive(Debug)]
struct Subscription;

#[cfg(not(windows))]
impl Subscription {
    fn new(_tx: std::sync::mpsc::SyncSender<Event>) -> Result<Self> {
        bail!("the fake keyboard alert is only available on Windows")
    }
}

#[derive(Debug, Clone)]
struct Watched {
    id: String,
    name: String,
    since: u64,
    until: u64,
    told: bool,
}

fn blame(watched: &mut [Watched], l: &Launch) -> Option<Watched> {
    let w = watched.iter_mut().filter(|w| !w.told && l.at >= w.since && l.at <= w.until).max_by_key(|w| w.since)?;
    w.told = true;
    Some(w.clone())
}

fn look(home: &Home, cfg: &KeyboardConfig) -> Result<(Vec<Found>, Result<()>)> {
    let devices = present()?;
    let mut state = State::load(home);
    let before = state.clone();
    let now = crate::util::now();
    let mut found = state.review(&devices, &now);
    if !state.learned() {
        if state_path(home).exists() {
            warn!("keyboard: the list of known keyboards could not be read, so it was learned again");
        }
        info!("keyboard: learned {} connected keyboard(s)", state.known.len());
        state.baseline_at = now;
        found.clear();
    }
    let verdicts: Vec<Verdict> = found.iter().map(|f| judge(cfg, f)).collect();
    for (f, _) in found.iter().zip(&verdicts).filter(|(_, v)| **v != Verdict::Silent) {
        state.mark(&f.id, |k| k.reported = true);
    }
    let saved = if state == before { Ok(()) } else { state.save(home) };
    for (f, v) in found.iter().zip(&verdicts) {
        let level = match v {
            Verdict::Silent => continue,
            Verdict::Notice => "info",
            Verdict::Warning => "warning",
        };
        info!("keyboard: new keyboard {:?} ({level})", f.name);
        alerts::record_kind(home, ALERT_KIND, level, &f.name, &describe(f), None);
    }
    found.retain(|f| f.bus == Bus::Usb);
    Ok((found, saved))
}

fn settle(rx: &Receiver<Event>, launches: &mut Vec<Launch>) {
    let start = Instant::now();
    let mut quiet = Instant::now();
    while quiet.elapsed() < SETTLE && start.elapsed() < SETTLE_MAX {
        match rx.recv_timeout(SETTLE.saturating_sub(quiet.elapsed())) {
            Ok(Event::Arrived(_)) => quiet = Instant::now(),
            Ok(Event::Launch(l)) if launches.len() < MAX_LAUNCHES => launches.push(l),
            Ok(Event::Launch(_)) => {}
            Err(_) => return,
        }
    }
}

fn report_launch(home: &Home, watched: &mut [Watched], l: &Launch) {
    let Some(w) = blame(watched, l) else { return };
    warn!("keyboard: {} opened right after {:?} was connected", l.program, w.name);
    let mut state = State::load(home);
    let marked = state.mark(&w.id, |k| {
        k.reported = true;
        k.typed_commands = true;
        k.mine = false;
    });
    if marked {
        if let Err(e) = state.save(home) {
            warn!("keyboard: could not save state: {e:#}");
        }
    }
    alerts::record_kind(home, ALERT_KIND, "warning", &w.name, &describe_launch(&w.name, l, w.since), None);
}

#[derive(Debug, PartialEq, Eq)]
enum Exit {
    Stop,
    Off,
}

fn watch(home: &Home, first: &KeyboardConfig, pulse: &mut Pulse) -> Result<Exit> {
    let mut cfg = first.clone();
    let (tx, rx) = sync_channel::<Event>(256);
    let _route = Route::open(tx.clone(), cfg.window_ms());
    let _subscription = Subscription::new(tx)?;
    let mut first_look = Some(Instant::now() + if State::load(home).learned() { FIRST_LOOK } else { Duration::ZERO });
    let mut watched: Vec<Watched> = Vec::new();
    let mut problem = String::new();
    loop {
        let mut wait = if watched.is_empty() { QUIET_WAIT } else { WATCH_WAIT };
        if let Some(t) = first_look {
            wait = wait.min(t.saturating_duration_since(Instant::now()));
        }
        let mut launches = Vec::new();
        let mut arrived = None;
        match rx.recv_timeout(wait) {
            Ok(Event::Arrived(at)) => arrived = Some(at),
            Ok(Event::Launch(l)) => launches.push(l),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => bail!("the keyboard notifications stopped"),
        }
        if pulse::stopping(home) {
            return Ok(Exit::Stop);
        }
        let fresh = home.load_config().map(|c| c.keyboard).unwrap_or_else(|_| cfg.clone());
        if !fresh.enabled {
            return Ok(Exit::Off);
        }
        if fresh != cfg {
            launch::set_window(fresh.window_ms());
            cfg = fresh;
        }
        let armed = launch::armed_until();
        if arrived.is_some() {
            settle(&rx, &mut launches);
        }
        if arrived.is_some() || first_look.is_some_and(|t| t <= Instant::now()) {
            first_look = None;
            match look(home, &cfg) {
                Ok((found, saved)) => {
                    problem = saved
                        .err()
                        .map(|e| format!("the known keyboards could not be saved: {e:#}"))
                        .unwrap_or_default();
                    if let Some(since) = arrived {
                        for f in found.into_iter().take(MAX_WATCHED.saturating_sub(watched.len())) {
                            let until = since + cfg.window_ms();
                            watched.push(Watched { id: f.id, name: f.name, since, until, told: false });
                        }
                    }
                }
                Err(e) => {
                    warn!("keyboard: {e:#}");
                    problem = format!("{e:#}");
                }
            }
        }
        for l in &launches {
            report_launch(home, &mut watched, l);
        }
        let now = launch::now_ms();
        watched.retain(|w| !w.told && now <= w.until + LATE_EVENTS_MS);
        if watched.is_empty() && armed != 0 {
            launch::disarm(armed);
        }
        pulse.set(problem.is_empty(), if problem.is_empty() { "watching" } else { &problem });
    }
}

pub fn guard(home: Home) {
    let mut pulse = Pulse::new(status_path(&home));
    loop {
        if pulse::stopping(&home) {
            return;
        }
        let wait = match home.load_config() {
            Err(e) => {
                pulse.set(false, &format!("the settings could not be read: {e:#}"));
                QUIET_WAIT
            }
            Ok(cfg) if !cfg.keyboard.enabled => {
                pulse.set(false, "turned off");
                QUIET_WAIT
            }
            Ok(cfg) => match watch(&home, &cfg.keyboard, &mut pulse) {
                Ok(Exit::Stop) => return,
                Ok(Exit::Off) => Duration::ZERO,
                Err(e) => {
                    warn!("keyboard: not watching: {e:#}");
                    pulse.set(false, &format!("{e:#}"));
                    RETRY
                }
            },
        };
        if !pulse::idle(&home, wait) {
            return;
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub active: bool,
    pub message: String,
    pub commands: bool,
    pub learned: bool,
    pub review: Vec<Known>,
    pub known: Vec<Known>,
}

fn commands_seen(home: &Home, cfg: &Config) -> bool {
    use crate::protection::behavior;
    cfg.behavior.enabled && behavior::load_runtime(home).is_some_and(|r| r.active && r.fresh(pulse::unix_now()))
}

pub fn status(home: &Home, cfg: &Config) -> Status {
    let beat = pulse::read(home, &status_path(home));
    let state = State::load(home);
    let active = cfg.keyboard.enabled && beat.as_ref().is_some_and(|b| b.active);
    let message = if !cfg.keyboard.enabled {
        "turned off".to_string()
    } else {
        beat.map(|b| b.message).unwrap_or_else(|| "protection is not running".into())
    };
    let mut review: Vec<Known> = state.known.iter().filter(|k| k.needs_review()).cloned().collect();
    review.sort_by(|a, b| b.first_seen.cmp(&a.first_seen));
    Status {
        enabled: cfg.keyboard.enabled,
        active,
        message,
        commands: active && commands_seen(home, cfg),
        learned: state.learned(),
        review,
        known: state.known,
    }
}

fn change(home: &Home, id: &str, what: &str, edit: impl FnOnce(&mut State) -> bool) -> Result<()> {
    home.require_secure_write(what)?;
    let mut state = State::load(home);
    if !edit(&mut state) {
        bail!("there is no keyboard with the ID `{id}`; see `dwarpal keyboard list`");
    }
    home.write_secure_json(&state_path(home), &state)
}

pub fn trust(home: &Home, id: &str) -> Result<()> {
    change(home, id, "Marking a keyboard as yours", |s| {
        s.mark(id, |k| {
            k.mine = true;
            k.typed_commands = false;
        })
    })
}

pub fn forget(home: &Home, id: &str) -> Result<()> {
    change(home, id, "Forgetting a keyboard", |s| {
        let before = s.known.len();
        s.known.retain(|k| k.id != id);
        s.known.len() != before
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-24 10:00:00";

    fn usb(vendor: u16, product: u16, serial: &str, port: &str) -> Device {
        let last = if serial.is_empty() { port } else { serial };
        Device {
            vendor,
            product,
            serial: serial.into(),
            path: format!(r"USB\VID_{vendor:04X}&PID_{product:04X}\{last}"),
            name: "Test keyboard".into(),
            bus: Bus::Usb,
            storage: false,
            mouse: false,
        }
    }

    fn internal() -> Device {
        Device { path: r"ACPI\MSFT0001\4&1".into(), bus: Bus::Internal, name: "Keyboard".into(), ..Device::default() }
    }

    fn learned(devices: &[Device]) -> State {
        let mut s = State { baseline_at: NOW.into(), ..State::default() };
        s.review(devices, NOW);
        s
    }

    fn only(state: &mut State, devices: &[Device]) -> (Verdict, Found) {
        let found = state.review(devices, NOW);
        assert_eq!(found.len(), 1, "{found:?}");
        (judge(&KeyboardConfig::default(), &found[0]), found[0].clone())
    }

    #[test]
    fn a_plain_keyboard_gets_one_notice() {
        let mut s = learned(&[internal()]);
        let k = usb(0x413C, 0x2107, "", "6&1&0&1");
        let (v, f) = only(&mut s, &[internal(), k.clone()]);
        assert_eq!((v, f.standing), (Verdict::Notice, Standing::New));
        assert_eq!(f.signs, [Sign::SecondKeyboard]);
        assert_eq!(describe(&f), PLAIN);
        assert!(s.review(&[internal(), k], NOW).is_empty());
    }

    #[test]
    fn storage_boards_and_changed_devices_are_warned_about() {
        let mut s = learned(&[internal()]);
        let mut both = usb(0x1234, 1, "A1", "");
        both.storage = true;
        both.mouse = true;
        assert_eq!(only(&mut s, &[both]).0, Verdict::Warning);
        let (v, f) = only(&mut s, &[usb(0x2341, 0x8036, "", "5&1")]);
        assert_eq!(v, Verdict::Warning);
        assert!(describe(&f).starts_with("A device that can type commands"));
        let mut s = learned(&[usb(0x1234, 2, "B1", "")]);
        let mut grown = usb(0x1234, 2, "B1", "");
        grown.storage = true;
        assert_eq!(only(&mut s, std::slice::from_ref(&grown)).0, Verdict::Warning);
        assert!(s.review(&[grown], NOW).is_empty());
    }

    #[test]
    fn everyday_devices_do_not_nag() {
        let mut s = learned(&[usb(0x413C, 0x2107, "", "6&1")]);
        let (v, f) = only(&mut s, &[usb(0x413C, 0x2107, "", "6&2")]);
        assert_eq!((v, f.standing), (Verdict::Silent, Standing::NewPort));
        let mut s = learned(&[usb(0x413C, 0x2107, "S1", "")]);
        let (v, f) = only(&mut s, &[usb(0x413C, 0x2107, "S2", "")]);
        assert_eq!((v, f.standing), (Verdict::Silent, Standing::SameModel));
        let mouse = Device { mouse: true, ..usb(0x046D, 0xC52B, "", "6&3") };
        assert_eq!(only(&mut s, &[mouse]).0, Verdict::Silent);
        for bus in [Bus::Bluetooth, Bus::Virtual, Bus::Internal] {
            let d = Device { bus, path: format!("X-{bus:?}"), storage: true, ..Device::default() };
            let (v, f) = only(&mut s, &[d]);
            assert_eq!(v, Verdict::Silent);
            assert!(f.signs.is_empty());
        }
    }

    #[test]
    fn a_device_that_changes_its_serial_cannot_flood_alerts() {
        let mut s = learned(&[]);
        let mut warnings = 0;
        for i in 0..1000 {
            let d = Device { storage: true, ..usb(0x1234, 9, &format!("R{i}"), "") };
            let (v, f) = only(&mut s, &[d]);
            if v == Verdict::Warning {
                warnings += 1;
                s.mark(&f.id, |k| k.reported = true);
            }
        }
        assert!((1..=10).contains(&warnings), "{warnings}");
        assert!(s.known.len() <= MAX_KNOWN);
    }

    #[test]
    fn commands_are_blamed_on_the_newest_keyboard_once() {
        let w = |id: &str, since: u64| Watched {
            id: id.into(),
            name: id.into(),
            since,
            until: since + 10_000,
            told: false,
        };
        let mut list = vec![w("a", 1_000), w("b", 4_000)];
        let l = |at| Launch { program: "powershell".into(), at };
        assert!(blame(&mut list, &l(500)).is_none());
        assert_eq!(blame(&mut list, &l(6_000)).unwrap().id, "b");
        assert_eq!(blame(&mut list, &l(6_100)).unwrap().id, "a");
        assert!(blame(&mut list, &l(6_200)).is_none());
        let text = describe_launch("Pad", &l(6_000), 4_000);
        assert!(text.starts_with("PowerShell opened 2 seconds after"), "{text}");
        assert!(describe_launch("Pad", &l(4_000), 4_000).contains("1 second after"));
        assert!(describe_launch("Pad", &Launch { program: "mshta".into(), at: 0 }, 0).starts_with("A script"));
    }

    #[test]
    fn trust_and_forget_change_the_saved_list() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        let mut s = learned(&[usb(0x1234, 5, "K", "")]);
        let id = s.known[0].id.clone();
        s.mark(&id, |k| {
            k.reported = true;
            k.typed_commands = true;
        });
        s.save(&home).unwrap();
        assert!(State::load(&home).known[0].needs_review());
        trust(&home, &id).unwrap();
        let k = &State::load(&home).known[0];
        assert!(k.mine && !k.needs_review() && !k.suspicious());
        assert!(trust(&home, "nope").is_err());
        forget(&home, &id).unwrap();
        assert!(State::load(&home).known.is_empty());
        assert!(State::load(&home).learned());
    }
}
