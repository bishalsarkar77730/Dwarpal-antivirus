use super::classify::{classify, Ident};
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;

pub const INPUT_GRACE_MS: u64 = 300;
pub const ALERT_COOLDOWN_MS: u64 = 10 * 60 * 1000;
pub const RESTORE_BURST: usize = 3;
pub const RESTORE_BURST_MS: u64 = 30_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub pid: u32,
    pub exe: Option<PathBuf>,
    pub visible_window: bool,
}

#[derive(Clone, Default)]
pub struct Change {
    pub at_ms: u64,
    pub text: Option<String>,
    pub owner: Option<Owner>,
    pub foreground_pid: Option<u32>,
    pub last_input_ms: Option<u64>,
    pub allowed: bool,
    pub ours: bool,
}

impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Change")
            .field("at_ms", &self.at_ms)
            .field("text_len", &self.text.as_ref().map(|t| t.chars().count()))
            .field("owner", &self.owner)
            .field("foreground_pid", &self.foreground_pid)
            .field("allowed", &self.allowed)
            .field("ours", &self.ours)
            .finish()
    }
}

struct Copied {
    ident: Ident,
    raw: String,
    owner_pid: Option<u32>,
    at_ms: u64,
}

pub struct Swap {
    pub original: Ident,
    pub replacement: Ident,
    pub restore_text: Option<String>,
    pub owner: Option<Owner>,
    pub alert: bool,
    pub gave_up: bool,
    pub reason: &'static str,
}

impl fmt::Debug for Swap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Swap")
            .field("original", &self.original)
            .field("replacement", &self.replacement)
            .field("restore", &self.restore_text.is_some())
            .field("owner", &self.owner)
            .field("alert", &self.alert)
            .field("gave_up", &self.gave_up)
            .field("reason", &self.reason)
            .finish()
    }
}

#[derive(Debug, Default)]
struct Offender {
    last_alert: Option<u64>,
    restores: Vec<u64>,
    gave_up: bool,
}

pub struct Tracker {
    window_ms: u64,
    background_window_ms: u64,
    last: Option<Copied>,
    offenders: HashMap<u32, Offender>,
}

impl fmt::Debug for Tracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tracker")
            .field("window_ms", &self.window_ms)
            .field("background_window_ms", &self.background_window_ms)
            .field("holding", &self.last.as_ref().map(|c| c.ident.redacted()))
            .field("offenders", &self.offenders.len())
            .finish()
    }
}

pub fn strong_evidence(user_writable: bool, signed: bool, visible_window: bool) -> bool {
    user_writable && !signed && !visible_window
}

impl Tracker {
    pub fn new(window_ms: u64, background_window_ms: u64) -> Self {
        Tracker { window_ms, background_window_ms, last: None, offenders: HashMap::new() }
    }

    pub fn set_windows(&mut self, window_ms: u64, background_window_ms: u64) {
        self.window_ms = window_ms;
        self.background_window_ms = background_window_ms.max(window_ms);
    }

    pub fn holding(&self) -> Option<String> {
        self.last.as_ref().map(|c| c.ident.redacted())
    }

    pub fn note_restored(&mut self, at_ms: u64) {
        if let Some(last) = self.last.as_mut() {
            last.at_ms = at_ms;
        }
    }

    pub fn observe(&mut self, change: Change) -> Option<Swap> {
        if change.ours {
            self.note_restored(change.at_ms);
            return None;
        }
        let owner_pid = change.owner.as_ref().map(|o| o.pid);
        let next = change.text.as_deref().and_then(classify).filter(Ident::valid).map(|ident| Copied {
            ident,
            raw: change.text.clone().unwrap_or_default(),
            owner_pid,
            at_ms: change.at_ms,
        });
        let Some(prev) = self.last.take() else {
            self.last = next;
            return None;
        };
        let reason = next.as_ref().and_then(|n| self.suspicious(&prev, n, &change));
        let (Some(reason), Some(next)) = (reason, next.as_ref()) else {
            self.last = next;
            return None;
        };
        let swap = self.respond(&prev, next, change, reason);
        self.last = Some(prev);
        Some(swap)
    }

    fn suspicious(&self, prev: &Copied, next: &Copied, c: &Change) -> Option<&'static str> {
        if c.allowed || prev.ident.kind != next.ident.kind || prev.ident.value == next.ident.value {
            return None;
        }
        let dt = c.at_ms.saturating_sub(prev.at_ms);
        let user_input = c.last_input_ms.is_some_and(|t| t > prev.at_ms + INPUT_GRACE_MS);
        let in_background = next.owner_pid.is_some() && next.owner_pid != c.foreground_pid;
        let new_writer = next.owner_pid.is_some() && next.owner_pid != prev.owner_pid;
        if dt <= self.window_ms && !user_input {
            return Some("replaced moments after you copied it, with no keyboard or mouse use in between");
        }
        if dt <= self.background_window_ms.max(self.window_ms) && new_writer && in_background {
            return Some("replaced by a background program you were not using");
        }
        None
    }

    fn respond(&mut self, prev: &Copied, next: &Copied, change: Change, reason: &'static str) -> Swap {
        let at = change.at_ms;
        let off = self.offenders.entry(next.owner_pid.unwrap_or(0)).or_default();
        off.restores.retain(|&t| at.saturating_sub(t) <= RESTORE_BURST_MS);
        if off.restores.is_empty() {
            off.gave_up = false;
        }
        let restore = !off.gave_up && off.restores.len() < RESTORE_BURST;
        let mut gave_up = false;
        if restore {
            off.restores.push(at);
        } else if !off.gave_up {
            off.gave_up = true;
            gave_up = true;
        }
        let cooled = off.last_alert.is_none_or(|t| at.saturating_sub(t) >= ALERT_COOLDOWN_MS);
        let alert = cooled || gave_up;
        if alert {
            off.last_alert = Some(at);
        }
        Swap {
            original: prev.ident.clone(),
            replacement: next.ident.clone(),
            restore_text: restore.then(|| prev.raw.clone()),
            owner: change.owner,
            alert,
            gave_up,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const X: &str = "ravi.kumar@okhdfcbank";
    const Y: &str = "attacker99@ybl";
    const USER_APP: u32 = 100;
    const CLIPPER: u32 = 666;

    fn owner(pid: u32) -> Option<Owner> {
        Some(Owner { pid, exe: Some(PathBuf::from(format!(r"C:\p\{pid}.exe"))), visible_window: pid == USER_APP })
    }

    fn copy(at: u64, text: &str, pid: u32, fg: u32, input: u64) -> Change {
        Change {
            at_ms: at,
            text: Some(text.to_string()),
            owner: owner(pid),
            foreground_pid: Some(fg),
            last_input_ms: Some(input),
            ..Default::default()
        }
    }

    #[test]
    fn instant_swap_is_caught_and_original_restored() {
        let mut t = Tracker::new(2000, 15_000);
        assert!(t.observe(copy(1000, X, USER_APP, USER_APP, 990)).is_none());
        let swap = t.observe(copy(1040, Y, CLIPPER, USER_APP, 1100)).expect("swap");
        assert_eq!(swap.restore_text.as_deref(), Some(X));
        assert!(swap.alert);
        assert_eq!(swap.owner.unwrap().pid, CLIPPER);
        assert_eq!(swap.original.redacted(), "UPI ID ra…@okhdfcbank");
        assert_eq!(swap.replacement.redacted(), "UPI ID at…@ybl");
        assert_eq!(t.holding().unwrap(), "UPI ID ra…@okhdfcbank");
    }

    #[test]
    fn user_copying_a_second_id_is_not_a_swap() {
        let mut t = Tracker::new(2000, 15_000);
        t.observe(copy(1000, X, USER_APP, USER_APP, 990));
        assert!(t.observe(copy(1800, Y, USER_APP, USER_APP, 1790)).is_none());
        let other = 200;
        assert!(t.observe(copy(2500, X, other, other, 2490)).is_none());
    }

    #[test]
    fn delayed_background_writer_is_caught() {
        let mut t = Tracker::new(2000, 15_000);
        t.observe(copy(1000, X, USER_APP, USER_APP, 990));
        let swap = t.observe(copy(9000, Y, CLIPPER, USER_APP, 8500)).expect("background swap");
        assert_eq!(swap.reason, "replaced by a background program you were not using");
        assert!(t.observe(copy(40_000, Y, CLIPPER, USER_APP, 39_000)).is_none());
    }

    #[test]
    fn different_types_and_plain_text_are_ignored() {
        let mut t = Tracker::new(2000, 15_000);
        t.observe(copy(1000, X, USER_APP, USER_APP, 990));
        assert!(t.observe(copy(1010, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", CLIPPER, USER_APP, 990)).is_none());
        t.observe(copy(2000, X, USER_APP, USER_APP, 1990));
        assert!(t.observe(copy(2010, "hello there", CLIPPER, USER_APP, 1990)).is_none());
        assert!(t.holding().is_none());
        assert!(t.observe(copy(2020, Y, CLIPPER, USER_APP, 1990)).is_none());
    }

    #[test]
    fn same_value_and_allowed_apps_are_ignored() {
        let mut t = Tracker::new(2000, 15_000);
        t.observe(copy(1000, X, USER_APP, USER_APP, 990));
        assert!(t.observe(copy(1010, &format!(" {X}\n"), CLIPPER, USER_APP, 990)).is_none());
        let mut allowed = copy(1020, Y, 300, USER_APP, 990);
        allowed.allowed = true;
        assert!(t.observe(allowed).is_none());
    }

    #[test]
    fn our_own_restore_refreshes_the_window() {
        let mut t = Tracker::new(2000, 15_000);
        t.observe(copy(1000, X, USER_APP, USER_APP, 990));
        t.observe(copy(1010, Y, CLIPPER, USER_APP, 990)).expect("swap");
        t.observe(Change { at_ms: 5000, ours: true, ..Default::default() });
        let again = t.observe(copy(5005, Y, CLIPPER, USER_APP, 990)).expect("second swap");
        assert!(again.restore_text.is_some());
        assert!(!again.alert, "repeat swaps by the same process are not re-alerted");
    }

    #[test]
    fn ping_pong_with_a_clipper_stops_after_a_burst() {
        let mut t = Tracker::new(2000, 15_000);
        t.observe(copy(1000, X, USER_APP, USER_APP, 990));
        let mut restored = 0;
        let mut gave_up = 0;
        for i in 0..10u64 {
            let at = 1010 + i * 20;
            let s = t.observe(copy(at, Y, CLIPPER, USER_APP, 990)).expect("swap");
            if s.restore_text.is_some() {
                restored += 1;
                t.observe(Change { at_ms: at + 5, ours: true, ..Default::default() });
            }
            if s.gave_up {
                gave_up += 1;
                assert!(s.alert);
            }
        }
        assert_eq!(restored, RESTORE_BURST);
        assert_eq!(gave_up, 1);
        let later = 1010 + RESTORE_BURST_MS + 5000;
        t.observe(Change { at_ms: later, ours: true, ..Default::default() });
        assert!(t.observe(copy(later + 5, Y, CLIPPER, USER_APP, 990)).unwrap().restore_text.is_some());
    }

    #[test]
    fn unknown_owner_still_counts_when_no_input() {
        let mut t = Tracker::new(2000, 15_000);
        t.observe(copy(1000, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", USER_APP, USER_APP, 990));
        let mut c = copy(1100, "BC1QRP33G0Q5C5TXSP9ARYSRX4K6ZDKFS4NCE4XJ0GDCCCEFVPYSXF3QCCFMV3", 0, USER_APP, 990);
        c.owner = None;
        let s = t.observe(c).expect("swap");
        assert!(s.owner.is_none());
        assert!(s.restore_text.is_some());
    }

    #[test]
    fn evidence_strength() {
        assert!(strong_evidence(true, false, false));
        assert!(!strong_evidence(true, true, false));
        assert!(!strong_evidence(true, false, true));
        assert!(!strong_evidence(false, false, false));
    }

    #[test]
    fn debug_output_never_contains_clipboard_text() {
        let c = copy(1, X, USER_APP, USER_APP, 0);
        assert!(!format!("{c:?}").contains("kumar"));
        let mut t = Tracker::new(2000, 15_000);
        t.observe(c);
        assert!(!format!("{t:?}").contains("kumar"));
    }
}
