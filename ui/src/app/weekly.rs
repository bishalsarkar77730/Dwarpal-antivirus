use super::commands::background_thread;
use super::{updater, AppEvent, Shared};
use anyhow::{bail, Result};
use dwarpal::config::{Config, PerformanceConfig};
use dwarpal::platform::perf::{fullscreen_app_active, uptime, GameDetector};
use dwarpal::protection::idlescan::session_idle_secs;
use dwarpal::weekly::{self, Keeper, Moment, Sample, State, Summary};
use dwarpal_ui::text::{t, tf, tn};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const FIRST_LOOK: Duration = Duration::from_secs(10 * 60);
const TICK: Duration = Duration::from_secs(120);
const IN_USE: u64 = 300;

static STATE: Mutex<()> = Mutex::new(());

pub fn start(shared: Arc<Shared>) {
    let spawned = thread::Builder::new().name("dwarpal-weekly".into()).spawn(move || {
        background_thread();
        thread::sleep(FIRST_LOOK);
        run(&shared);
    });
    if let Err(e) = spawned {
        log::warn!("could not start the weekly summary: {e}");
    }
}

fn clock() -> (u64, u64) {
    (weekly::unix_now(), uptime().as_secs())
}

fn active_after(active: u64, passed: u64, idle: Option<u64>) -> u64 {
    if passed > 3 * TICK.as_secs() {
        return 0;
    }
    match idle {
        Some(i) if i < IN_USE => active.saturating_add(passed),
        _ => active,
    }
}

fn run(shared: &Shared) {
    let mut before = clock();
    let mut active = 0;
    loop {
        thread::sleep(TICK);
        let now = clock();
        let idle = session_idle_secs();
        active = active_after(active, now.1.saturating_sub(before.1), idle);
        if let Err(e) = tick(shared, before, now, active, idle) {
            log::warn!("weekly summary: {e:#}");
        }
        before = now;
    }
}

fn tick(shared: &Shared, before: (u64, u64), now: (u64, u64), active: u64, idle: Option<u64>) -> Result<()> {
    let home = &shared.home;
    weekly::flush(home, Keeper::App);
    let _guard = STATE.lock();
    let mut state = State::load(home);
    let moved = state.clock_moved((before.0, now.0), (before.1, now.1));
    let mut changed = state.begin(now.0) || moved;
    let due = state.due(Moment { now: now.0, uptime: now.1, active, idle });
    if !changed && !due && !state.wants_sample(now.0) {
        return Ok(());
    }
    let cfg = home.load_config()?;
    if state.wants_sample(now.0) {
        state.add_sample(Sample::take(home, &cfg, now.0));
        changed = true;
    }
    let show = due && cfg.weekly.enabled && !busy(shared, &cfg);
    if show {
        state.shown_unix = now.0;
    }
    if changed || show {
        state.save(home)?;
    }
    if show {
        let summary = weekly::summary(home, &cfg, &state, now.0);
        let body = note(&summary, extra(shared).len());
        shared.send(AppEvent::NotifyRoute { title: t("weekly.title").into(), body, route: "activity".into() });
    }
    Ok(())
}

fn busy(shared: &Shared, cfg: &Config) -> bool {
    if shared.state.lock().map(|s| s.gaming).unwrap_or(true) || fullscreen_app_active() {
        return true;
    }
    GameDetector::new(&PerformanceConfig { game_mode: true, ..cfg.performance.clone() }).active()
}

fn note(s: &Summary, more: usize) -> String {
    let mut parts = Vec::new();
    if let Some(n) = s.files.filter(|n| *n > 0) {
        parts.push(tn("weekly.files", usize::try_from(n).unwrap_or(usize::MAX)));
    }
    parts.push(tn("weekly.quarantined", s.quarantined));
    let attention = s.attention.len() + more;
    let end = if attention == 0 { t("weekly.fine").to_string() } else { tn("weekly.attention", attention) };
    tf("weekly.body", &[("parts", &parts.join(", ")), ("end", &end)])
}

fn extra(shared: &Shared) -> Vec<Value> {
    let update = updater::status(shared);
    if update["available"].as_bool().unwrap_or(false) {
        return vec![json!({ "id": "update", "count": 0, "route": "settings" })];
    }
    Vec::new()
}

pub fn handle(shared: &Shared, cmd: &str) -> Result<Value> {
    match cmd {
        "weekly.summary" => {
            let home = &shared.home;
            weekly::flush_now(home, Keeper::App);
            let cfg = home.load_config()?;
            let now = weekly::unix_now();
            let state = {
                let _guard = STATE.lock();
                let mut state = State::load(home);
                state.begin(now);
                state
            };
            let mut v = serde_json::to_value(weekly::summary(home, &cfg, &state, now))?;
            if let Some(list) = v["attention"].as_array_mut() {
                list.extend(extra(shared));
            }
            Ok(v)
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dwarpal::weekly::Attention;

    fn summary(files: Option<u64>, quarantined: usize, attention: Vec<Attention>) -> Summary {
        Summary {
            from: "2026-12-17 09:00:00".into(),
            counting_since: None,
            files,
            sites: None,
            scripts: None,
            quarantined,
            serious: 0,
            repaired: 0,
            database: None,
            full_scan: None,
            attention,
        }
    }

    #[test]
    fn the_note_is_short_and_leaves_out_what_is_unknown() {
        assert_eq!(
            note(&summary(None, 0, vec![]), 0),
            "This week: 0 items moved to quarantine. Nothing needs your attention."
        );
        let attention = vec![Attention { id: "scan_none", count: 0, route: "scan" }];
        assert_eq!(
            note(&summary(Some(1200), 1, attention), 1),
            "This week: 1200 files checked, 1 item moved to quarantine. 2 things need your attention."
        );
    }

    #[test]
    fn time_away_from_the_pc_does_not_count_as_use() {
        assert_eq!(active_after(100, 120, Some(5)), 220);
        assert_eq!(active_after(100, 120, Some(900)), 100);
        assert_eq!(active_after(100, 120, None), 100);
        assert_eq!(active_after(5000, 8 * 3600, Some(5)), 0);
    }
}
