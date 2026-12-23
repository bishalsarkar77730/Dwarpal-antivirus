pub mod classify;
pub mod crypto;
pub mod tracker;
#[cfg(windows)]
mod win;

use crate::config::Home;
use crate::protection::privacy::sign::{self, Signer};
use crate::util::read_json;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tracker::Swap;

pub use classify::{classify, Check, Ident, Kind};

pub const DEFAULT_ALLOW: &[&str] = &[
    "ditto.exe",
    "1password.exe",
    "bitwarden.exe",
    "keepass.exe",
    "keepassxc.exe",
    "lastpass.exe",
    "dashlane.exe",
    "enpass.exe",
    "roboform.exe",
    "proton pass.exe",
    "copyq.exe",
    "clipboardfusion.exe",
    "clipclip.exe",
    "clipx.exe",
    "powertoys.advancedpaste.exe",
    "textinputhost.exe",
    "svchost.exe",
    "rdpclip.exe",
    "msrdc.exe",
    "mstsc.exe",
    "vmtoolsd.exe",
    "vboxtray.exe",
    "phoneexperiencehost.exe",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClipboardConfig {
    pub enabled: bool,
    pub kill: bool,
    pub window_ms: u64,
    pub background_window_ms: u64,
    pub allow: Vec<String>,
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            kill: true,
            window_ms: 2000,
            background_window_ms: 15_000,
            allow: DEFAULT_ALLOW.iter().map(|s| s.to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClipboardState {
    pub active_since: String,
    pub swaps_blocked: u64,
    pub processes_stopped: u64,
    pub last_blocked: Option<String>,
    pub last_detail: Option<String>,
}

pub fn state_path(home: &Home) -> PathBuf {
    home.root.join("clipboard.json")
}

pub fn load_state(home: &Home) -> Option<ClipboardState> {
    read_json(&state_path(home)).ok()
}

pub fn is_allowed(cfg: &ClipboardConfig, exe: &Path, signer: &mut dyn FnMut(&Path) -> Signer) -> bool {
    let full = exe.to_string_lossy().to_ascii_lowercase();
    let name = exe.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let mut by_name = false;
    for a in &cfg.allow {
        let a = a.trim().to_ascii_lowercase().replace('/', "\\");
        if a.contains('\\') {
            if a == full {
                return true;
            }
        } else if !a.is_empty() && a == name {
            by_name = true;
        }
    }
    by_name && !(sign::user_writable(exe) && !signer(exe).trusted())
}

pub fn process_label(exe: Option<&Path>) -> String {
    exe.and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "an unknown program".into())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub restored: bool,
    pub stopped: bool,
    pub quarantine_id: Option<String>,
}

pub fn alert_text(swap: &Swap, outcome: &Outcome) -> String {
    let what = swap.original.kind.with_article();
    let who = process_label(swap.owner.as_ref().and_then(|o| o.exe.as_deref()));
    let mut s = if swap.gave_up {
        format!(
            "{who} keeps replacing {what} you copied. Dwarpal restored your original several times and has stopped; close {who} and run a scan before you paste."
        )
    } else if outcome.restored {
        format!("Blocked clipboard swap: {what} you copied was replaced by {who}. Your original was restored.")
    } else {
        format!(
            "Clipboard swap detected: {what} you copied was replaced by {who}. Dwarpal could not restore it; copy it again and check before you paste."
        )
    };
    s.push_str(&format!(" ({} was changed to {}.)", swap.original.redacted(), swap.replacement.redacted()));
    if outcome.stopped {
        s.push_str(&format!(" {who} was stopped"));
        s.push_str(if outcome.quarantine_id.is_some() { " and quarantined." } else { "." });
    }
    s
}

pub fn guard(home: Home) {
    #[cfg(windows)]
    {
        if let Err(e) = live::run(home) {
            log::error!("clipboard: guard could not start: {e:#}");
        }
    }
    #[cfg(not(windows))]
    let _ = home;
}

#[cfg(windows)]
mod live {
    use super::tracker::{strong_evidence, Change, Swap, Tracker};
    use super::{
        alert_text, classify, is_allowed, process_label, state_path, win, ClipboardConfig, ClipboardState, Outcome,
    };
    use crate::alerts;
    use crate::config::Home;
    use crate::platform::{process_alive, terminate};
    use crate::protection::privacy::sign::{self, Signer};
    use crate::protection::Quarantine;
    use crate::util::write_json_atomic;
    use anyhow::Result;
    use log::{info, warn};
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};
    use windows_sys::Win32::Foundation::HWND;

    struct Guard {
        home: Home,
        hwnd: HWND,
        cfg: ClipboardConfig,
        cfg_stamp: Option<SystemTime>,
        tracker: Tracker,
        start: Instant,
        last_seq: u32,
        our_seq: u32,
        signers: HashMap<PathBuf, (Option<SystemTime>, Signer)>,
        state: ClipboardState,
        full_cfg: crate::config::Config,
        links: crate::web::links::clip::ClipWatch,
    }

    thread_local! {
        static GUARD: RefCell<Option<Guard>> = const { RefCell::new(None) };
    }

    pub fn run(home: Home) -> Result<()> {
        let hwnd = win::listen(on_update)?;
        let cfg = home.load_config().map(|c| c.clipboard).unwrap_or_default();
        let stamp = std::fs::metadata(home.config_path()).and_then(|m| m.modified()).ok();
        let mut tracker = Tracker::new(cfg.window_ms, cfg.background_window_ms);
        tracker.set_windows(cfg.window_ms, cfg.background_window_ms);
        let mut state = super::load_state(&home).unwrap_or_default();
        state.active_since = crate::util::now();
        let _ = write_json_atomic(&state_path(&home), &state);
        let full_cfg = home.load_config().unwrap_or_default();
        GUARD.with(|g| {
            *g.borrow_mut() = Some(Guard {
                home,
                hwnd,
                cfg,
                cfg_stamp: stamp,
                tracker,
                start: Instant::now(),
                last_seq: win::sequence(),
                our_seq: 0,
                signers: HashMap::new(),
                state,
                full_cfg,
                links: crate::web::links::clip::ClipWatch::new(),
            })
        });
        info!("clipboard: guard listening");
        win::pump();
        Ok(())
    }

    fn on_update() {
        GUARD.with(|g| {
            if let Ok(mut g) = g.try_borrow_mut() {
                if let Some(guard) = g.as_mut() {
                    guard.update();
                }
            }
        });
    }

    impl Guard {
        fn now_ms(&self) -> u64 {
            self.start.elapsed().as_millis() as u64
        }

        fn reload(&mut self) {
            let stamp = std::fs::metadata(self.home.config_path()).and_then(|m| m.modified()).ok();
            if stamp != self.cfg_stamp {
                self.cfg_stamp = stamp;
                if let Ok(c) = self.home.load_config() {
                    self.cfg = c.clipboard.clone();
                    self.full_cfg = c;
                    self.tracker.set_windows(self.cfg.window_ms, self.cfg.background_window_ms);
                }
            }
        }

        fn signer(&mut self, exe: &Path) -> Signer {
            let modified = std::fs::metadata(exe).and_then(|m| m.modified()).ok();
            if let Some((m, s)) = self.signers.get(exe) {
                if *m == modified {
                    return s.clone();
                }
            }
            let s = sign::check(exe);
            if self.signers.len() > 256 {
                self.signers.clear();
            }
            self.signers.insert(exe.to_path_buf(), (modified, s.clone()));
            s
        }

        fn update(&mut self) {
            self.reload();
            if !self.cfg.enabled {
                return;
            }
            let seq = win::sequence();
            if seq == self.last_seq {
                return;
            }
            self.last_seq = seq;
            let at = self.now_ms();
            let owner_pid = win::owner_pid();
            if seq == self.our_seq || owner_pid == Some(std::process::id()) {
                self.tracker.observe(Change { at_ms: at, ours: true, ..Default::default() });
                return;
            }
            let read = win::read_text(self.hwnd, crate::web::links::clip::MAX_CHARS);
            if let win::Text::Short(s) = &read {
                self.links.observe(&self.home, &self.full_cfg, s);
            }
            let text = match read {
                win::Text::Short(s) if s.chars().count() <= classify::MAX_TEXT_CHARS => Some(s),
                _ => None,
            };
            let interesting = text.as_deref().and_then(classify).is_some_and(|i| i.valid());
            let owner = owner_pid.filter(|_| interesting).map(win::owner);
            let allowed = match owner.as_ref().and_then(|o| o.exe.clone()) {
                Some(exe) => {
                    let cfg = self.cfg.clone();
                    is_allowed(&cfg, &exe, &mut |p: &Path| self.signer(p))
                }
                None => false,
            };
            let last_input_ms = win::input_age_ms().map(|age| at.saturating_sub(age));
            let change = Change {
                at_ms: at,
                text,
                owner,
                foreground_pid: if interesting { win::foreground_pid() } else { None },
                last_input_ms,
                allowed,
                ours: false,
            };
            if let Some(swap) = self.tracker.observe(change) {
                self.respond(swap);
            }
        }

        fn respond(&mut self, swap: Swap) {
            let owner = swap.owner.clone();
            let exe = owner.as_ref().and_then(|o| o.exe.clone());
            let strong = match (&owner, &exe) {
                (Some(o), Some(p)) => {
                    let signed = self.signer(p).trusted();
                    strong_evidence(sign::user_writable(p), signed, o.visible_window)
                }
                _ => false,
            };
            let mut outcome = Outcome::default();
            if strong && self.cfg.kill {
                if let Some(o) = &owner {
                    outcome.stopped = terminate(o.pid);
                    if outcome.stopped {
                        for _ in 0..20 {
                            if !process_alive(o.pid) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            }
            if let Some(text) = &swap.restore_text {
                outcome.restored = win::write_text(self.hwnd, text);
                if outcome.restored {
                    self.our_seq = win::sequence();
                    self.last_seq = self.our_seq;
                    let at = self.now_ms();
                    self.tracker.note_restored(at);
                }
            }
            if outcome.stopped {
                if let Some(p) = &exe {
                    let threat = format!("Clipboard hijacker (swapped {})", swap.original.kind.with_article());
                    outcome.quarantine_id = quarantine(&self.home, p, &threat);
                }
            }
            let detail = alert_text(&swap, &outcome);
            warn!("clipboard: {detail} [{}]", swap.reason);
            if swap.alert || outcome.stopped {
                let subject = exe.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| process_label(None));
                alerts::record_kind(
                    &self.home,
                    "clipboard",
                    "critical",
                    &subject,
                    &detail,
                    outcome.quarantine_id.as_deref(),
                );
            }
            if outcome.restored {
                self.state.swaps_blocked += 1;
            }
            if outcome.stopped {
                self.state.processes_stopped += 1;
            }
            self.state.last_blocked = Some(crate::util::now());
            self.state.last_detail = Some(detail);
            let _ = write_json_atomic(&state_path(&self.home), &self.state);
        }
    }

    fn quarantine(home: &Home, exe: &Path, threat: &str) -> Option<String> {
        let q = Quarantine::new(home);
        for _ in 0..10 {
            match q.isolate(exe, threat) {
                Ok(entry) => return Some(entry.id),
                Err(e) => {
                    log::debug!("clipboard: quarantine retry: {e:#}");
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
        warn!("clipboard: could not quarantine {}", exe.display());
        None
    }
}

#[cfg(test)]
mod tests {
    use super::tracker::{Change, Owner, Tracker};
    use super::*;

    fn signed(_: &Path) -> Signer {
        Signer::Signed("Vendor".into())
    }

    fn unsigned(_: &Path) -> Signer {
        Signer::Unsigned
    }

    #[cfg(windows)]
    #[test]
    fn allowlist_respects_impersonation() {
        let cfg = ClipboardConfig::default();
        let ditto = Path::new(r"C:\Program Files\Ditto\Ditto.exe");
        assert!(is_allowed(&cfg, ditto, &mut unsigned));
        let bw = Path::new(r"C:\Users\x\AppData\Local\Programs\Bitwarden\Bitwarden.exe");
        assert!(is_allowed(&cfg, bw, &mut signed));
        let fake = Path::new(r"C:\Users\x\AppData\Roaming\svchost.exe");
        assert!(!is_allowed(&cfg, fake, &mut unsigned));
        let other = Path::new(r"C:\Program Files\Thing\thing.exe");
        assert!(!is_allowed(&cfg, other, &mut signed));
        let custom = ClipboardConfig { allow: vec![r"C:/Users/x/Tools/clip.exe".into()], ..Default::default() };
        assert!(is_allowed(&custom, Path::new(r"C:\Users\x\Tools\clip.exe"), &mut unsigned));
    }

    #[test]
    fn alert_wording() {
        let mut t = Tracker::new(2000, 15_000);
        let user = Owner { pid: 1, exe: None, visible_window: true };
        let clipper = Owner { pid: 2, exe: Some(PathBuf::from("evil.exe")), visible_window: false };
        t.observe(Change {
            at_ms: 10,
            text: Some("ravikumar@oksbi".into()),
            owner: Some(user),
            foreground_pid: Some(1),
            ..Default::default()
        });
        let swap = t
            .observe(Change {
                at_ms: 20,
                text: Some("thief@ybl".into()),
                owner: Some(clipper),
                foreground_pid: Some(1),
                ..Default::default()
            })
            .unwrap();
        let text = alert_text(&swap, &Outcome { restored: true, stopped: true, quarantine_id: Some("q1".into()) });
        assert!(text.starts_with(
            "Blocked clipboard swap: a UPI ID you copied was replaced by evil.exe. Your original was restored."
        ));
        assert!(text.contains("UPI ID ra…@oksbi was changed to UPI ID th…@ybl"));
        assert!(text.ends_with("evil.exe was stopped and quarantined."));
        assert!(!text.contains("ravikumar"));
        let failed = alert_text(&swap, &Outcome::default());
        assert!(failed.starts_with("Clipboard swap detected"));
    }

    #[test]
    fn config_defaults() {
        let c = ClipboardConfig::default();
        assert!(c.enabled && c.kill);
        assert_eq!(c.window_ms, 2000);
        let parsed: ClipboardConfig = serde_json::from_str(r#"{"kill": false}"#).unwrap();
        assert!(!parsed.kill);
        assert!(parsed.allow.iter().any(|a| a == "keepass.exe"));
    }
}
