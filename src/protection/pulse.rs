use crate::config::Home;
use crate::platform::service;
use crate::util::{read_json, write_json_atomic};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FRESH_SECS: u64 = 25 * 60;
const SAVE_EVERY: Duration = Duration::from_secs(10 * 60);
const IDLE_STEP: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Beat {
    pub active: bool,
    pub message: String,
    pub updated_unix: u64,
}

impl Beat {
    pub fn fresh(&self, now: u64) -> bool {
        now.saturating_sub(self.updated_unix) <= FRESH_SECS
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn read(home: &Home, path: &Path) -> Option<Beat> {
    let beat: Beat = read_json(path).ok()?;
    (beat.fresh(unix_now()) && service::protection_running(home)).then_some(beat)
}

#[derive(Debug)]
pub struct Pulse {
    path: PathBuf,
    beat: Beat,
    saved: Option<Instant>,
}

impl Pulse {
    pub fn new(path: PathBuf) -> Self {
        Self { path, beat: Beat::default(), saved: None }
    }

    pub fn set(&mut self, active: bool, message: &str) {
        let same = self.beat.active == active && self.beat.message == message;
        if same && self.saved.is_some_and(|t| t.elapsed() < SAVE_EVERY) {
            return;
        }
        self.beat = Beat { active, message: message.to_string(), updated_unix: unix_now() };
        self.save();
    }

    pub fn keep(&mut self) {
        if self.saved.is_some_and(|t| t.elapsed() >= SAVE_EVERY) {
            self.beat.updated_unix = unix_now();
            self.save();
        }
    }

    fn save(&mut self) {
        self.saved = Some(Instant::now());
        if let Err(e) = write_json_atomic(&self.path, &self.beat) {
            log::debug!("could not save {}: {e:#}", self.path.display());
        }
    }
}

pub fn stopping(home: &Home) -> bool {
    service::stop_requested(home)
}

pub fn idle(home: &Home, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    loop {
        if stopping(home) {
            return false;
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(IDLE_STEP));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_beat_is_only_trusted_while_it_is_recent() {
        let b = Beat { active: true, message: String::new(), updated_unix: 1_000_000 };
        assert!(b.fresh(1_000_000));
        assert!(b.fresh(1_000_000 + FRESH_SECS));
        assert!(!b.fresh(1_000_001 + FRESH_SECS));
    }

    #[test]
    fn changes_are_saved_at_once_and_repeats_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("beat.json");
        let mut p = Pulse::new(path.clone());
        p.set(true, "watching");
        let first: Beat = read_json(&path).unwrap();
        assert!(first.active);
        std::fs::remove_file(&path).unwrap();
        p.set(true, "watching");
        assert!(!path.exists());
        p.set(false, "stopped");
        let second: Beat = read_json(&path).unwrap();
        assert_eq!((second.active, second.message.as_str()), (false, "stopped"));
    }
}
