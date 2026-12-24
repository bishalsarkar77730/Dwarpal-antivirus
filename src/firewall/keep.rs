use super::windows::{delete_rule, observe, run_quiet};
use super::{apps, FirewallConfig};
use crate::alerts;
use crate::config::Home;
use anyhow::Result;
use log::{info, warn};
use std::time::{Duration, Instant};

const CHECK_EVERY: Duration = Duration::from_secs(120);
const RETRY_EVERY: Duration = Duration::from_secs(60);

pub fn sync_apps(list: &[String]) -> Result<(usize, usize)> {
    let have = observe().rules;
    let (missing, stale) = apps::diff(&apps::rules(list), &have);
    for name in &stale {
        delete_rule(name);
    }
    for rule in &missing {
        if have.contains_key(&rule.name) {
            delete_rule(&rule.name);
        }
        run_quiet("netsh", &rule.netsh_add())?;
    }
    Ok((missing.len(), stale.len()))
}

#[derive(Debug, Default)]
pub(super) struct AppKeeper {
    known: Option<Vec<String>>,
    settled: bool,
    checked: Option<Instant>,
    failed: Option<Instant>,
}

impl AppKeeper {
    pub(super) fn changed(&mut self, list: &[String]) -> bool {
        if self.known.as_deref() == Some(list) {
            return false;
        }
        self.known = Some(list.to_vec());
        self.settled = false;
        true
    }

    pub(super) fn outdated(&self, home: &Home, cfg: &FirewallConfig) -> bool {
        home.load_config()
            .is_ok_and(|c| c.firewall.blocked_apps != cfg.blocked_apps || c.firewall.enabled != cfg.enabled)
    }

    pub(super) fn tend(&mut self, home: &Home, list: &[String], elevated: bool, wake: bool) {
        if !elevated {
            return;
        }
        let changed = self.changed(list);
        let due = self.checked.is_none_or(|t| t.elapsed() >= CHECK_EVERY);
        if !changed && self.settled && (list.is_empty() || !(wake || due)) {
            return;
        }
        if !changed && self.failed.is_some_and(|t| t.elapsed() < RETRY_EVERY) {
            return;
        }
        self.checked = Some(Instant::now());
        let wanted = apps::rules(list);
        let (missing, stale) = apps::diff(&wanted, &observe().rules);
        if missing.is_empty() && stale.is_empty() {
            self.settled = true;
            self.failed = None;
            return;
        }
        if home.load_config().is_ok_and(|c| c.firewall.blocked_apps != list) {
            return;
        }
        match sync_apps(list) {
            Ok((added, removed)) => {
                info!("firewall: app blocks brought up to date ({added} added, {removed} removed)");
                if self.settled && added > 0 {
                    alerts::record(
                        home,
                        "warning",
                        "firewall",
                        "Blocked apps",
                        "Something removed the block on an app you keep offline. Dwarpal put it back.",
                    );
                }
                self.settled = true;
                self.failed = None;
            }
            Err(e) => {
                warn!("firewall: could not block an app: {e:#}");
                self.failed = Some(Instant::now());
            }
        }
    }
}
