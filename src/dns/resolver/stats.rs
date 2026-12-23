use super::server::Snapshot;
use crate::config::Home;
use crate::util::{read_json, write_json_atomic};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

const KEEP_TOP: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopEntry {
    pub domain: String,
    pub count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stats {
    pub day: String,
    pub queries_today: u64,
    pub blocked_today: u64,
    pub cached_today: u64,
    pub failed_today: u64,
    pub queries_total: u64,
    pub blocked_total: u64,
    pub top_today: Vec<TopEntry>,
    pub cached_us_avg: f64,
    pub upstream_ms_avg: f64,
    pub updated: String,
    pub updated_unix: u64,
    pub running: bool,
    pub upstream: String,
    pub transport: String,
    pub port: u16,
}

pub fn path(home: &Home) -> PathBuf {
    home.secure_path("dns-guard-stats.json")
}

impl Stats {
    pub fn load(home: &Home) -> Stats {
        read_json(&path(home)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) {
        if let Err(e) = write_json_atomic(&path(home), self) {
            super::server::log_limited("stats", || format!("DNS guard: could not save statistics: {e:#}"));
        }
    }

    pub fn roll(&mut self, today: &str) {
        if self.day != today {
            self.day = today.to_string();
            self.queries_today = 0;
            self.blocked_today = 0;
            self.cached_today = 0;
            self.failed_today = 0;
            self.top_today.clear();
        }
    }

    pub fn absorb(&mut self, delta: Snapshot, top: HashMap<String, u64>, today: &str) {
        self.roll(today);
        self.queries_today += delta.queries;
        self.blocked_today += delta.blocked;
        self.cached_today += delta.cached;
        self.failed_today += delta.failed;
        self.queries_total += delta.queries;
        self.blocked_total += delta.blocked;
        if top.is_empty() {
            return;
        }
        let mut merged: HashMap<String, u64> = self.top_today.drain(..).map(|t| (t.domain, t.count)).collect();
        for (domain, n) in top {
            *merged.entry(domain).or_insert(0) += n;
        }
        let mut list: Vec<TopEntry> = merged.into_iter().map(|(domain, count)| TopEntry { domain, count }).collect();
        list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
        list.truncate(KEEP_TOP);
        self.top_today = list;
    }

    pub fn averages(&mut self, total: Snapshot) {
        self.cached_us_avg = if total.cached > 0 { total.cached_ns as f64 / total.cached as f64 / 1000.0 } else { 0.0 };
        self.upstream_ms_avg =
            if total.forwarded > 0 { total.upstream_us as f64 / total.forwarded as f64 / 1000.0 } else { 0.0 };
    }
}

pub fn delta(now: Snapshot, before: Snapshot) -> Snapshot {
    Snapshot {
        queries: now.queries.saturating_sub(before.queries),
        blocked: now.blocked.saturating_sub(before.blocked),
        cached: now.cached.saturating_sub(before.cached),
        forwarded: now.forwarded.saturating_sub(before.forwarded),
        failed: now.failed.saturating_sub(before.failed),
        cached_ns: now.cached_ns.saturating_sub(before.cached_ns),
        upstream_us: now.upstream_us.saturating_sub(before.upstream_us),
    }
}
