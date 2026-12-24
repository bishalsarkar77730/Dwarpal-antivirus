pub mod pass;
pub mod rules;

use crate::alerts;
use crate::config::{needs_admin_error, permission_denied, Config, Home};
use crate::platform::secure;
use crate::util::{now, read_json, write_json_atomic};
use anyhow::{bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

pub type Hidden = Zeroizing<String>;
pub type Asker = fn(bool) -> Result<Option<Hidden>>;

pub const ALERT_KIND: &str = "lock";
pub const STATE_FILE: &str = "lock.json";
pub const SECRET_DIR: &str = "lock";
const SECRET_FILE: &str = "pin.json";
const TURN_FILE: &str = "turn";
const SECRET_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const MIN_DIGITS: usize = 6;
const MIN_PASSWORD: usize = 8;
const MAX_BYTES: usize = 128;
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_PASSES: u32 = 10;
const FREE_TRIES: u32 = 4;
const DELAYS: [u64; 5] = [30, 60, 300, 900, 3600];
const PAUSE_SECS: u64 = 15 * 60;
const TURN_WAIT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub enabled: bool,
    pub since: String,
    pub paused_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Stored {
    salt: String,
    hash: String,
    memory_kib: u32,
    passes: u32,
    #[serde(default)]
    failures: u32,
    #[serde(default)]
    last_failure_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    PinNeeded,
    Wrong { wait: u64 },
    Wait { wait: u64 },
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::PinNeeded => f.write_str("Dwarpal's settings are locked, and this needs the PIN"),
            LockError::Wrong { wait: 0 } => f.write_str("That PIN is not right"),
            LockError::Wrong { wait } => {
                write!(f, "That PIN is not right. You can try again in {}", wait_text(*wait))
            }
            LockError::Wait { wait } => {
                write!(f, "Too many wrong tries. You can try again in {}", wait_text(*wait))
            }
        }
    }
}

impl std::error::Error for LockError {}

pub fn refusal(e: &anyhow::Error) -> Option<LockError> {
    e.downcast_ref::<LockError>().or_else(|| e.chain().find_map(|c| c.downcast_ref::<LockError>())).cloned()
}

fn wait_text(secs: u64) -> String {
    let unit = |n: u64, one: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") };
    match secs {
        0..=89 => unit(secs, "second"),
        90..=3599 => unit(secs.div_ceil(60), "minute"),
        _ => unit(secs.div_ceil(3600), "hour"),
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

thread_local! {
    static PIN: RefCell<Option<Hidden>> = const { RefCell::new(None) };
    static NEW_PIN: RefCell<Option<Hidden>> = const { RefCell::new(None) };
    static APPROVED: Cell<bool> = const { Cell::new(false) };
}

static EXEMPT: AtomicBool = AtomicBool::new(false);
static ASK: OnceLock<Asker> = OnceLock::new();

pub fn exempt_process() {
    EXEMPT.store(true, Ordering::SeqCst);
}

pub fn set_asker(ask: Asker) {
    let _ = ASK.set(ask);
}

pub fn approve_thread() {
    APPROVED.with(|a| a.set(true));
}

pub fn supply(pin: Option<Hidden>, new: Option<Hidden>) {
    PIN.with(|p| *p.borrow_mut() = pin.filter(|v| !v.is_empty()));
    NEW_PIN.with(|p| *p.borrow_mut() = new.filter(|v| !v.is_empty()));
}

pub fn has_pin() -> bool {
    PIN.with(|p| p.borrow().is_some())
}

pub fn hide(text: String) -> Hidden {
    Zeroizing::new(text)
}

pub fn wipe(text: &mut String) {
    text.zeroize();
}

pub fn new_pin_problem() -> Option<&'static str> {
    NEW_PIN.with(|p| match p.borrow().as_ref() {
        Some(pin) => pin_problem(pin),
        None => Some("Type a new PIN first"),
    })
}

pub fn take_new_pin() -> Option<Hidden> {
    NEW_PIN.with(|p| p.borrow_mut().take())
}

pub fn clear_thread() {
    supply(None, None);
    APPROVED.with(|a| a.set(false));
}

pub fn payload() -> Option<Hidden> {
    let pin = PIN.with(|p| p.borrow().clone());
    let new = NEW_PIN.with(|p| p.borrow().clone());
    if pin.is_none() && new.is_none() {
        return None;
    }
    let mut out = Zeroizing::new(String::with_capacity(2 * MAX_BYTES + 2));
    for part in [pin, new] {
        if let Some(p) = part {
            out.push_str(&p);
        }
        out.push('\n');
    }
    Some(out)
}

pub fn supply_payload(data: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(data).ok().context("the PIN could not be read")?;
    let mut lines = text.lines().map(|l| Zeroizing::new(l.trim_end_matches('\r').to_string()));
    let (pin, new) = (lines.next(), lines.next());
    supply(pin, new);
    Ok(())
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path(STATE_FILE)
}

fn secret_dir(home: &Home) -> PathBuf {
    home.secure_path(SECRET_DIR)
}

fn secret_path(home: &Home) -> PathBuf {
    secret_dir(home).join(SECRET_FILE)
}

pub fn state(home: &Home) -> State {
    let path = state_path(home);
    match fs::metadata(&path) {
        Ok(_) => read_json(&path).unwrap_or(State { enabled: true, ..State::default() }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            State { enabled: secret_path(home).is_file(), ..State::default() }
        }
        Err(_) => State { enabled: true, ..State::default() },
    }
}

pub fn enabled(home: &Home) -> bool {
    state(home).enabled
}

fn paused(state: &State, now: u64) -> bool {
    state.paused_unix != 0 && now >= state.paused_unix && now - state.paused_unix < PAUSE_SECS
}

pub fn applies(home: &Home) -> bool {
    if EXEMPT.load(Ordering::SeqCst) || crate::platform::service::in_service_mode() || APPROVED.with(Cell::get) {
        return false;
    }
    let state = state(home);
    state.enabled && !paused(&state, unix_now())
}

pub fn require(home: &Home) -> Result<()> {
    if !applies(home) {
        return Ok(());
    }
    let given = PIN.with(|p| p.borrow().clone());
    let pin = match given {
        Some(p) => p,
        None => {
            let asked = match ASK.get() {
                Some(ask) => ask(can_check(home))?,
                None => None,
            };
            asked.ok_or(LockError::PinNeeded)?
        }
    };
    verify(home, &pin)?;
    approve_thread();
    Ok(())
}

pub fn can_check(home: &Home) -> bool {
    File::open(secret_path(home)).map_or_else(|e| e.kind() != std::io::ErrorKind::PermissionDenied, |_| true)
}

pub fn check_config(home: &Home, new: &Config) -> Result<()> {
    if !applies(home) {
        return Ok(());
    }
    let old = home.load_config().unwrap_or_default();
    let weaker = rules::weaker(&old, new);
    if weaker.is_empty() {
        return Ok(());
    }
    require(home).with_context(|| format!("Changing {}", weaker.join(", ")))
}

pub fn pin_problem(pin: &str) -> Option<&'static str> {
    if pin.len() > MAX_BYTES || pin.chars().any(char::is_control) {
        return Some("Use a shorter PIN or password, without line breaks");
    }
    let digits = pin.chars().all(|c| c.is_ascii_digit());
    let length = pin.chars().count();
    if digits && length < MIN_DIGITS {
        return Some("Use at least 6 digits, or a password with at least 8 characters");
    }
    if !digits && length < MIN_PASSWORD {
        return Some("Use at least 8 characters for a password, or 6 digits for a PIN");
    }
    (digits && easy_digits(pin.as_bytes())).then_some("That PIN is too easy to guess. Pick another one")
}

fn easy_digits(pin: &[u8]) -> bool {
    let steps = |by: i16| pin.windows(2).all(|w| i16::from(w[1]) - i16::from(w[0]) == by);
    steps(0) || steps(1) || steps(-1)
}

fn digest(pin: &str, salt: &[u8], memory_kib: u32, passes: u32) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(memory_kib, passes, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("the settings lock is damaged: {e}"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pin.as_bytes(), salt, out.as_mut_slice())
        .map_err(|e| anyhow::anyhow!("the PIN could not be checked: {e}"))?;
    Ok(out)
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

impl Stored {
    fn new(pin: &str, memory_kib: u32, passes: u32) -> Result<Self> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| anyhow::anyhow!("Windows could not provide random numbers: {e}"))?;
        let hash = digest(pin, &salt, memory_kib, passes)?;
        Ok(Stored {
            salt: hex::encode(salt),
            hash: hex::encode(hash.as_slice()),
            memory_kib,
            passes,
            failures: 0,
            last_failure_unix: 0,
        })
    }

    fn matches(&self, pin: &str) -> Result<bool> {
        const DAMAGED: &str = "the settings lock is damaged; an administrator can remove it with `dwarpal lock reset`";
        if self.memory_kib > MAX_MEMORY_KIB || self.passes > MAX_PASSES || self.salt.len() > 128 {
            bail!(DAMAGED);
        }
        let salt = hex::decode(&self.salt).ok().context(DAMAGED)?;
        let want = hex::decode(&self.hash).ok().context(DAMAGED)?;
        let got = digest(pin, &salt, self.memory_kib, self.passes)?;
        Ok(want.len() == 32 && same(got.as_slice(), &want))
    }
}

pub fn delay_after(failures: u32) -> u64 {
    match failures.checked_sub(FREE_TRIES + 1) {
        None => 0,
        Some(i) => DELAYS[(i as usize).min(DELAYS.len() - 1)],
    }
}

fn wait_left(stored: &mut Stored, now: u64) -> u64 {
    let full = delay_after(stored.failures);
    if full == 0 {
        return 0;
    }
    if now < stored.last_failure_unix {
        stored.last_failure_unix = now;
        return full;
    }
    full.saturating_sub(now - stored.last_failure_unix)
}

fn admin_or(home: &Home, e: anyhow::Error) -> anyhow::Error {
    if home.is_hardened() && permission_denied(&e) {
        return needs_admin_error("Checking the PIN");
    }
    e
}

fn save_secret(home: &Home, stored: &Stored) -> Result<()> {
    write_json_atomic(&secret_path(home), stored).map_err(|e| admin_or(home, e))
}

#[cfg(windows)]
fn open_alone(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    File::options().write(true).create(true).truncate(false).share_mode(0).open(path)
}

#[cfg(not(windows))]
fn open_alone(path: &Path) -> std::io::Result<File> {
    File::options().write(true).create(true).truncate(false).open(path)
}

fn take_turn(home: &Home) -> Result<File> {
    let path = secret_dir(home).join(TURN_FILE);
    let until = Instant::now() + TURN_WAIT;
    loop {
        match open_alone(&path) {
            Ok(f) => return Ok(f),
            Err(e) if e.raw_os_error() == Some(32) && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(60));
            }
            Err(e) => return Err(admin_or(home, anyhow::Error::new(e).context("waiting to check the PIN"))),
        }
    }
}

pub fn verify(home: &Home, pin: &str) -> Result<()> {
    verify_at(home, pin, unix_now())
}

fn verify_at(home: &Home, pin: &str, now: u64) -> Result<()> {
    let _turn = take_turn(home)?;
    let mut stored: Stored = read_json(&secret_path(home)).map_err(|e| admin_or(home, e)).map_err(|e| {
        if crate::config::needs_admin(&e) {
            e
        } else {
            e.context("the settings lock is damaged; an administrator can remove it with `dwarpal lock reset`")
        }
    })?;
    let clock = stored.last_failure_unix;
    let wait = wait_left(&mut stored, now);
    if wait > 0 {
        if stored.last_failure_unix != clock {
            save_secret(home, &stored)?;
        }
        return Err(LockError::Wait { wait }.into());
    }
    stored.failures = stored.failures.saturating_add(1);
    stored.last_failure_unix = now;
    save_secret(home, &stored)?;
    if pin.len() <= MAX_BYTES && stored.matches(pin)? {
        stored.failures = 0;
        stored.last_failure_unix = 0;
        return save_secret(home, &stored);
    }
    let wait = delay_after(stored.failures);
    log::warn!("settings lock: wrong PIN, try {}", stored.failures);
    if stored.failures == FREE_TRIES + 1 {
        alerts::record_kind(
            home,
            ALERT_KIND,
            "warning",
            "Wrong PIN entered several times",
            "Someone entered the wrong settings PIN 5 times. Dwarpal now makes each new try wait longer.",
            None,
        );
    }
    Err(LockError::Wrong { wait }.into())
}

fn prepare_secret_dir(home: &Home) -> Result<()> {
    let dir = secret_dir(home);
    if !home.is_hardened() {
        return fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()));
    }
    if dir.is_dir() {
        return secure::apply(&dir, SECRET_SDDL);
    }
    secure::create_dir_with(&dir, SECRET_SDDL)
}

pub fn tighten(secure_root: &Path) {
    let dir = secure_root.join(SECRET_DIR);
    if dir.is_dir() {
        if let Err(e) = secure::apply(&dir, SECRET_SDDL) {
            log::warn!("settings lock: could not restrict {}: {e:#}", dir.display());
        }
    }
}

pub fn set(home: &Home, pin: &str) -> Result<()> {
    set_with(home, pin, MEMORY_KIB, PASSES)
}

fn set_with(home: &Home, pin: &str, memory_kib: u32, passes: u32) -> Result<()> {
    if let Some(problem) = pin_problem(pin) {
        bail!("{problem}");
    }
    home.require_secure_write("Setting the PIN")?;
    require(home)?;
    let stored = Stored::new(pin, memory_kib, passes)?;
    prepare_secret_dir(home)?;
    save_secret(home, &stored)?;
    home.write_secure_json(&state_path(home), &State { enabled: true, since: now(), paused_unix: 0 })?;
    verify(home, pin).context("the new PIN did not work, so check the settings lock before you rely on it")?;
    log::info!("settings lock: a PIN was set");
    Ok(())
}

pub fn turn_off(home: &Home) -> Result<()> {
    home.require_secure_write("Turning the settings lock off")?;
    require(home)?;
    remove(home)
}

pub fn reset(home: &Home) -> Result<bool> {
    if !crate::platform::is_elevated() {
        return Err(needs_admin_error("Removing the settings lock without the PIN"));
    }
    let was = enabled(home);
    remove(home)?;
    if was {
        alerts::record_kind(
            home,
            ALERT_KIND,
            "warning",
            "Settings lock removed without the PIN",
            "An administrator removed the settings lock without the PIN. If this wasn't you, someone else can use \
             an administrator account on this PC. Check Dwarpal's settings, then set a new PIN.",
            None,
        );
    }
    Ok(was)
}

pub fn remove(home: &Home) -> Result<()> {
    let path = state_path(home);
    if path.exists() || secret_dir(home).exists() {
        home.write_secure_json(&path, &State::default())?;
    }
    for file in [secret_path(home), secret_dir(home).join(TURN_FILE)] {
        if let Err(e) = fs::remove_file(&file) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(admin_or(home, anyhow::Error::new(e).context(format!("deleting {}", file.display()))));
            }
        }
    }
    let _ = fs::remove_dir(secret_dir(home));
    log::info!("settings lock: removed");
    Ok(())
}

pub fn pause_for_setup(home: &Home) -> Result<()> {
    set_pause(home, unix_now())
}

pub fn resume_after_setup(home: &Home) -> Result<()> {
    set_pause(home, 0)
}

fn set_pause(home: &Home, at: u64) -> Result<()> {
    let state = state(home);
    if !state.enabled || state.paused_unix == at {
        return Ok(());
    }
    home.write_secure_json(&state_path(home), &State { paused_unix: at, ..state })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN_A: &str = "204817";
    const PIN_B: &str = "773102";

    fn temp() -> (tempfile::TempDir, Home) {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        fs::create_dir_all(&home.root).unwrap();
        (d, home)
    }

    fn quick(home: &Home, pin: &str) -> Result<()> {
        set_with(home, pin, 64, 1)
    }

    fn give(pin: &str) {
        clear_thread();
        supply(Some(Zeroizing::new(pin.to_string())), None);
    }

    #[test]
    fn nothing_is_asked_while_the_lock_is_off() {
        clear_thread();
        let (_d, home) = temp();
        assert!(!enabled(&home) && !applies(&home));
        require(&home).unwrap();
        let mut cfg = Config::default();
        home.save_config(&cfg).unwrap();
        cfg.auto_quarantine = false;
        home.save_config(&cfg).unwrap();
        assert!(!state_path(&home).exists());
    }

    #[test]
    fn a_weaker_setting_needs_the_pin_and_a_stronger_one_does_not() {
        clear_thread();
        let (_d, home) = temp();
        let mut cfg = Config { defender_check: false, ..Config::default() };
        home.save_config(&cfg).unwrap();
        quick(&home, PIN_A).unwrap();
        clear_thread();
        cfg.defender_check = true;
        home.save_config(&cfg).unwrap();
        cfg.auto_quarantine = false;
        let e = home.save_config(&cfg).unwrap_err();
        assert_eq!(refusal(&e), Some(LockError::PinNeeded));
        assert!(home.load_config().unwrap().auto_quarantine);
        give(PIN_B);
        let e = home.save_config(&cfg).unwrap_err();
        assert_eq!(refusal(&e), Some(LockError::Wrong { wait: 0 }));
        give(PIN_A);
        home.save_config(&cfg).unwrap();
        clear_thread();
    }

    #[test]
    fn files_never_hold_the_pin() {
        clear_thread();
        let (_d, home) = temp();
        quick(&home, PIN_A).unwrap();
        for entry in walkdir::WalkDir::new(&home.root).into_iter().flatten().filter(|e| e.file_type().is_file()) {
            let data = fs::read(entry.path()).unwrap();
            assert!(!data.windows(PIN_A.len()).any(|w| w == PIN_A.as_bytes()), "{}", entry.path().display());
        }
        clear_thread();
    }

    #[test]
    fn wrong_tries_wait_longer_and_survive_a_restart() {
        clear_thread();
        let (_d, home) = temp();
        quick(&home, PIN_A).unwrap();
        let t = 1_000_000;
        for _ in 0..FREE_TRIES {
            assert_eq!(refusal(&verify_at(&home, PIN_B, t).unwrap_err()), Some(LockError::Wrong { wait: 0 }));
        }
        assert_eq!(refusal(&verify_at(&home, PIN_B, t).unwrap_err()), Some(LockError::Wrong { wait: 30 }));
        assert_eq!(refusal(&verify_at(&home, PIN_A, t + 10).unwrap_err()), Some(LockError::Wait { wait: 20 }));
        assert_eq!(refusal(&verify_at(&home, PIN_B, t + 30).unwrap_err()), Some(LockError::Wrong { wait: 60 }));
        assert_eq!(refusal(&verify_at(&home, PIN_A, 500).unwrap_err()), Some(LockError::Wait { wait: 60 }));
        assert_eq!(refusal(&verify_at(&home, PIN_A, 530).unwrap_err()), Some(LockError::Wait { wait: 30 }));
        verify_at(&home, PIN_A, 560).unwrap();
        assert_eq!(refusal(&verify_at(&home, PIN_B, 561).unwrap_err()), Some(LockError::Wrong { wait: 0 }));
        assert!(alerts::recent(&home, 10).iter().any(|a| a.kind == ALERT_KIND));
        clear_thread();
    }

    #[test]
    fn delays_grow_and_stop_growing() {
        assert_eq!((delay_after(0), delay_after(4), delay_after(5), delay_after(6)), (0, 0, 30, 60));
        assert_eq!((delay_after(9), delay_after(1000), delay_after(u32::MAX)), (3600, 3600, 3600));
    }

    #[test]
    fn changing_and_removing_the_lock_needs_the_pin() {
        clear_thread();
        let (_d, home) = temp();
        quick(&home, PIN_A).unwrap();
        clear_thread();
        assert_eq!(refusal(&quick(&home, PIN_B).unwrap_err()), Some(LockError::PinNeeded));
        assert_eq!(refusal(&turn_off(&home).unwrap_err()), Some(LockError::PinNeeded));
        give(PIN_A);
        quick(&home, PIN_B).unwrap();
        give(PIN_B);
        turn_off(&home).unwrap();
        clear_thread();
        assert!(!enabled(&home) && !secret_dir(&home).exists());
        quick(&home, PIN_A).unwrap();
        clear_thread();
    }

    #[test]
    fn a_damaged_lock_stays_locked() {
        clear_thread();
        let (_d, home) = temp();
        quick(&home, PIN_A).unwrap();
        clear_thread();
        fs::write(state_path(&home), b"{ not json").unwrap();
        assert!(applies(&home));
        fs::remove_file(state_path(&home)).unwrap();
        assert!(applies(&home));
        fs::write(secret_path(&home), b"{}").unwrap();
        give(PIN_A);
        assert!(require(&home).is_err());
        clear_thread();
        remove(&home).unwrap();
        assert!(!applies(&home));
    }

    #[test]
    fn setup_can_pause_the_lock_for_a_short_time_only() {
        clear_thread();
        let (_d, home) = temp();
        quick(&home, PIN_A).unwrap();
        clear_thread();
        pause_for_setup(&home).unwrap();
        assert!(!applies(&home) && enabled(&home));
        resume_after_setup(&home).unwrap();
        assert!(applies(&home));
        let s = State { enabled: true, since: String::new(), paused_unix: 1000 };
        assert!(paused(&s, 1000) && paused(&s, 1000 + PAUSE_SECS - 1));
        assert!(!paused(&s, 1000 + PAUSE_SECS) && !paused(&s, 999));
    }

    #[test]
    fn weak_pins_are_refused() {
        for bad in ["", "12345", "123456", "654321", "000000", "short", "abc12", "a\nb-longer-text"] {
            assert!(pin_problem(bad).is_some(), "{bad:?}");
        }
        assert!(pin_problem(&"7".repeat(200)).is_some());
        for good in [PIN_A, PIN_B, "correct horse", "12345678a"] {
            assert!(pin_problem(good).is_none(), "{good}");
        }
    }

    #[test]
    fn a_payload_carries_both_pins() {
        clear_thread();
        assert!(payload().is_none());
        supply(None, Some(Zeroizing::new(PIN_B.into())));
        let p = payload().unwrap();
        assert_eq!(p.as_str(), "\n773102\n");
        clear_thread();
        supply_payload(p.as_bytes()).unwrap();
        assert!(!has_pin() && new_pin_problem().is_none());
        assert_eq!(take_new_pin().unwrap().as_str(), PIN_B);
        assert!(new_pin_problem().is_some());
        supply_payload(b"204817\r\n").unwrap();
        assert!(has_pin() && take_new_pin().is_none());
        assert!(supply_payload(&[0xff, 0xfe]).is_err());
        clear_thread();
    }

    #[test]
    fn waits_read_naturally() {
        assert_eq!(wait_text(1), "1 second");
        assert_eq!(wait_text(30), "30 seconds");
        assert_eq!(wait_text(300), "5 minutes");
        assert_eq!(wait_text(3600), "1 hour");
        assert!(LockError::Wait { wait: 60 }.to_string().contains("60 seconds"));
    }
}
