use crate::config::Home;
use crate::util::{now, read_json};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

const FILE: &str = "sandbox.json";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Off,
    #[default]
    Idle,
    On,
    Reduced,
    Fallback,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub mode: Mode,
    pub reason: Option<String>,
    pub worker_pid: Option<u32>,
    pub owner_pid: u32,
    pub since: String,
    pub restarts: u64,
    pub unchecked: u64,
    pub last_unchecked: Option<String>,
}

impl Status {
    pub fn line(&self) -> String {
        let mut text = match self.mode {
            Mode::Off => "off, files are checked inside Dwarpal itself".to_string(),
            Mode::Idle => "ready, starts when it is needed".into(),
            Mode::On => "on".into(),
            Mode::Reduced => "on, with less isolation than usual".into(),
            Mode::Fallback => {
                let why = self.reason.as_deref().unwrap_or("unknown reason");
                format!("NOT WORKING, files are checked inside Dwarpal itself ({why})")
            }
        };
        if self.restarts > 0 {
            text.push_str(&format!(", restarted {} time(s)", self.restarts));
        }
        if self.unchecked > 0 {
            text.push_str(&format!(", {} file(s) not fully checked", self.unchecked));
        }
        text
    }
}

static CURRENT: Mutex<Option<(Home, Status)>> = Mutex::new(None);

fn path(home: &Home) -> PathBuf {
    home.secure_path(FILE)
}

pub fn publish_to(home: &Home) {
    let first = Status { owner_pid: std::process::id(), since: now(), ..Status::default() };
    save(home, &first);
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some((home.clone(), first));
}

fn save(home: &Home, status: &Status) {
    if let Err(e) = home.write_secure_json(&path(home), status) {
        log::debug!("could not save the scan process status: {e:#}");
    }
}

fn change(edit: impl FnOnce(&mut Status)) {
    let mut guard = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    let Some((home, status)) = guard.as_mut() else { return };
    let before = status.clone();
    edit(status);
    if *status != before {
        status.since = now();
        save(home, status);
    }
}

pub fn update(mode: Mode, reason: Option<String>, worker_pid: Option<u32>) {
    change(|s| (s.mode, s.reason, s.worker_pid) = (mode, reason, worker_pid));
}

pub fn restarted() {
    change(|s| s.restarts += 1);
}

pub fn unchecked(subject: &str) {
    change(|s| {
        s.unchecked += 1;
        s.last_unchecked = Some(subject.to_string());
    });
}

pub fn status(home: &Home, wanted: bool) -> Status {
    if !wanted {
        return Status { mode: Mode::Off, ..Status::default() };
    }
    read_json::<Status>(&path(home))
        .ok()
        .filter(|s| s.owner_pid != 0 && crate::platform::process_alive(s.owner_pid))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finished_program_leaves_no_stale_status() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        assert_eq!(status(&home, true).mode, Mode::Idle);
        let live = Status {
            mode: Mode::Fallback,
            reason: Some("access denied".into()),
            owner_pid: std::process::id(),
            ..Status::default()
        };
        save(&home, &live);
        assert_eq!(status(&home, true), live);
        assert!(live.line().contains("NOT WORKING") && live.line().contains("access denied"));
        assert_eq!(status(&home, false).mode, Mode::Off);
        save(&home, &Status { owner_pid: 0, ..live });
        assert_eq!(status(&home, true).mode, Mode::Idle);
    }

    #[test]
    fn modes_have_stable_names_for_the_app() {
        let v = serde_json::to_value(Status { mode: Mode::Reduced, ..Status::default() }).unwrap();
        assert_eq!(v["mode"], "reduced");
    }
}
