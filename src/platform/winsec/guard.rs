use super::items::{self, Availability, Def};
use super::{apply_planned, live, undo_path, System, WinSecConfig};
use crate::alerts;
use crate::config::Home;
use crate::platform::perf::GameDetector;
use crate::platform::service;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

pub const TICK: Duration = Duration::from_secs(20);
pub const FIRST_CHECK: Duration = Duration::from_secs(120);
pub const MAX_FAILURES: u32 = 3;
pub const PAUSE: Duration = Duration::from_secs(3600);

#[derive(Debug, Default)]
pub struct GuardState {
    fails: HashMap<String, u32>,
    paused_until: HashMap<String, Instant>,
    noticed: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Restored { id: String, label: String },
    Failed { id: String, label: String, error: String },
    GaveUp { id: String, label: String, error: String },
    NoticedOff { id: String, label: String },
}

pub fn cycle(sys: &dyn System, undo_file: &Path, cfg: &WinSecConfig, st: &mut GuardState, now: Instant) -> Vec<Event> {
    let chosen = cfg.chosen();
    if chosen.is_empty() {
        return Vec::new();
    }
    st.paused_until.retain(|_, until| *until > now);
    let powershell = chosen.iter().any(|d| d.uses_powershell());
    let snap = match sys.snapshot(powershell) {
        Ok(s) => s,
        Err(e) => {
            log::debug!("winsec: reading Windows protections failed: {e:#}");
            return Vec::new();
        }
    };
    let mut off: Vec<&'static Def> = Vec::new();
    for def in chosen {
        if matches!(items::availability(def, &snap), Availability::Unavailable(_)) {
            continue;
        }
        match items::is_on(def, &snap) {
            Some(true) => {
                st.fails.remove(def.id);
                st.noticed.remove(def.id);
            }
            Some(false) => off.push(def),
            None => {}
        }
    }
    let mut events = Vec::new();
    if !sys.elevated() {
        for def in off {
            if st.noticed.insert(def.id.to_string()) {
                events.push(Event::NoticedOff { id: def.id.into(), label: def.label.into() });
            }
        }
        return events;
    }
    let todo: Vec<&'static Def> = off.into_iter().filter(|d| !st.paused_until.contains_key(d.id)).collect();
    if todo.is_empty() {
        return events;
    }
    let report = match apply_planned(sys, undo_file, cfg, &todo, &snap, false) {
        Ok(r) => r,
        Err(e) => {
            log::warn!("winsec: turning protections back on failed: {e:#}");
            return events;
        }
    };
    for out in report.items {
        if out.skipped.is_some() {
            continue;
        }
        if out.verified {
            st.fails.remove(&out.id);
            st.noticed.remove(&out.id);
            events.push(Event::Restored { id: out.id, label: out.label });
            continue;
        }
        let error = out.error.unwrap_or_else(|| "Windows didn't keep the change".into());
        let n = st.fails.entry(out.id.clone()).or_insert(0);
        *n += 1;
        if *n >= MAX_FAILURES {
            st.fails.remove(&out.id);
            st.paused_until.insert(out.id.clone(), now + PAUSE);
            events.push(Event::GaveUp { id: out.id, label: out.label, error });
        } else {
            events.push(Event::Failed { id: out.id, label: out.label, error });
        }
    }
    events
}

pub fn record(home: &Home, events: &[Event]) {
    for e in events {
        match e {
            Event::Restored { label, .. } => {
                log::warn!("winsec: {label} was turned off; turned it back on");
                alerts::record_kind(
                    home,
                    "winsec",
                    "warning",
                    &format!("{label} was turned off"),
                    "Something switched this Windows protection off. Dwarpal turned it back on.",
                    None,
                );
            }
            Event::Failed { label, error, .. } => log::warn!("winsec: couldn't turn {label} back on: {error}"),
            Event::GaveUp { label, error, .. } => {
                log::warn!("winsec: giving up on {label} for an hour: {error}");
                alerts::record_kind(
                    home,
                    "winsec",
                    "warning",
                    &format!("Couldn't keep {label} on"),
                    &format!(
                        "Windows refused to turn it back on {MAX_FAILURES} times in a row ({error}). Dwarpal will try again in an hour."
                    ),
                    None,
                );
            }
            Event::NoticedOff { label, .. } => {
                alerts::record_kind(
                    home,
                    "winsec",
                    "warning",
                    &format!("{label} was turned off"),
                    "Something switched this Windows protection off. Open Dwarpal and turn it on again under Protection > Windows protections.",
                    None,
                );
            }
        }
    }
}

pub fn guard(home: Home) {
    let sys = live();
    let undo_file = undo_path(&home);
    let mut st = GuardState::default();
    let mut next = Instant::now() + FIRST_CHECK;
    loop {
        if service::stop_requested(&home) {
            return;
        }
        thread::sleep(TICK);
        let now = Instant::now();
        if now < next {
            continue;
        }
        let Ok(cfg) = home.load_config() else { continue };
        let ws = &cfg.winsec;
        if !ws.enabled || ws.chosen().is_empty() {
            next = now + ws.interval();
            continue;
        }
        if GameDetector::new(&cfg.performance).active() {
            continue;
        }
        next = now + ws.interval();
        let events = cycle(sys.as_ref(), &undo_file, ws, &mut st, now);
        record(&home, &events);
    }
}

#[cfg(test)]
mod tests {
    use super::super::fake::Fake;
    use super::super::state::{Pref, Setting};
    use super::super::{UndoFile, UNDO_FILE};
    use super::*;

    fn cfg(ids: &[&str]) -> WinSecConfig {
        WinSecConfig { items: ids.iter().map(|s| s.to_string()).collect(), ..WinSecConfig::default() }
    }

    #[test]
    fn nothing_chosen_means_no_reads() {
        let dir = tempfile::tempdir().unwrap();
        let sys = Fake::fresh();
        let mut st = GuardState::default();
        assert!(cycle(&sys, &dir.path().join(UNDO_FILE), &cfg(&[]), &mut st, Instant::now()).is_empty());
        assert_eq!(sys.reads(), 0);
    }

    #[test]
    fn turns_a_switched_off_item_back_on_once() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh();
        let c = cfg(&["pua", "cloud-high"]);
        let mut st = GuardState::default();
        let ev = cycle(&sys, &undo, &c, &mut st, Instant::now());
        assert_eq!(ev.len(), 2);
        assert!(ev.iter().all(|e| matches!(e, Event::Restored { .. })));
        assert_eq!(sys.applies(), 1);
        assert!(cycle(&sys, &undo, &c, &mut st, Instant::now()).is_empty());
        assert_eq!(sys.applies(), 1);
        sys.set(|s| s.prefs.as_mut().unwrap().pua = 0);
        let ev = cycle(&sys, &undo, &c, &mut st, Instant::now());
        assert_eq!(ev, vec![Event::Restored { id: "pua".into(), label: items::find("pua").unwrap().label.into() }]);
        let rec = &UndoFile::load(&undo).unwrap().records["pua"];
        assert_eq!(rec.changes[0].before, super::super::Value::Number(0));
    }

    #[test]
    fn gives_up_for_an_hour_after_three_failures() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().refuse(Setting::Pref(Pref::PuaProtection));
        let c = cfg(&["pua"]);
        let mut st = GuardState::default();
        let t0 = Instant::now();
        for i in 0..2 {
            let ev = cycle(&sys, &undo, &c, &mut st, t0 + Duration::from_secs(300 * i));
            assert!(matches!(ev.as_slice(), [Event::Failed { .. }]), "{ev:?}");
        }
        let ev = cycle(&sys, &undo, &c, &mut st, t0 + Duration::from_secs(600));
        assert!(matches!(ev.as_slice(), [Event::GaveUp { .. }]), "{ev:?}");
        let applies = sys.applies();
        for i in 1..=11 {
            assert!(cycle(&sys, &undo, &c, &mut st, t0 + Duration::from_secs(600 + 300 * i)).is_empty());
        }
        assert_eq!(sys.applies(), applies);
        let ev = cycle(&sys, &undo, &c, &mut st, t0 + Duration::from_secs(600) + PAUSE + Duration::from_secs(1));
        assert!(matches!(ev.as_slice(), [Event::Failed { .. }]));
    }

    #[test]
    fn without_admin_it_only_reports_once() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().not_elevated();
        let c = cfg(&["pua"]);
        let mut st = GuardState::default();
        let ev = cycle(&sys, &undo, &c, &mut st, Instant::now());
        assert!(matches!(ev.as_slice(), [Event::NoticedOff { .. }]));
        assert!(cycle(&sys, &undo, &c, &mut st, Instant::now()).is_empty());
        assert_eq!(sys.applies(), 0);
        sys.set(|s| s.prefs.as_mut().unwrap().pua = 1);
        assert!(cycle(&sys, &undo, &c, &mut st, Instant::now()).is_empty());
        sys.set(|s| s.prefs.as_mut().unwrap().pua = 0);
        assert_eq!(cycle(&sys, &undo, &c, &mut st, Instant::now()).len(), 1);
    }

    #[test]
    fn skips_defender_items_behind_another_antivirus() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().third_party("ESET Security");
        let mut st = GuardState::default();
        let ev = cycle(&sys, &undo, &cfg(&["pua", "driver-blocklist"]), &mut st, Instant::now());
        assert_eq!(ev.len(), 1);
        assert!(matches!(&ev[0], Event::Restored { id, .. } if id == "driver-blocklist"));
    }

    #[test]
    fn registry_only_items_read_without_powershell() {
        let c = cfg(&["driver-blocklist"]);
        assert!(!c.chosen().iter().any(|d| d.uses_powershell()));
        assert!(cfg(&["pua"]).chosen().iter().all(|d| d.uses_powershell()));
    }
}
