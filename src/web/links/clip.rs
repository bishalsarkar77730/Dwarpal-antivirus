use super::{check, LinkReport, Verdict};
use crate::alerts;
use crate::config::{Config, Home};
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const MAX_CHARS: usize = 4000;
pub const QUIET_FOR: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScamAlert {
    pub key: String,
    pub host: String,
    pub detail: String,
}

pub fn might_contain_link(text: &str) -> bool {
    text.chars().count() <= MAX_CHARS && (text.contains('.') || text.contains('\u{3002}') || text.contains('\u{FF0E}'))
}

pub fn scam_alerts(report: &LinkReport) -> Vec<ScamAlert> {
    report
        .links
        .iter()
        .filter(|r| r.verdict == Verdict::Dangerous)
        .map(|r| {
            let detail = match &r.imitates {
                Some(site) => format!("That link looks like a scam: {} imitates {}.", r.host, site.brand),
                None => format!("That link looks like a scam: {}. Don't open it.", r.host),
            };
            ScamAlert { key: r.domain.clone(), host: r.host.clone(), detail }
        })
        .collect()
}

#[derive(Debug, Default)]
pub struct ClipWatch {
    seen: HashMap<String, Instant>,
}

impl ClipWatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pick(&mut self, alerts: Vec<ScamAlert>, now: Instant) -> Option<ScamAlert> {
        self.seen.retain(|_, at| now.saturating_duration_since(*at) < QUIET_FOR);
        let fresh = alerts.into_iter().find(|a| !self.seen.contains_key(&a.key))?;
        self.seen.insert(fresh.key.clone(), now);
        Some(fresh)
    }

    pub fn observe(&mut self, home: &Home, cfg: &Config, text: &str) -> Option<ScamAlert> {
        if !cfg.links.check_clipboard || !might_contain_link(text) {
            return None;
        }
        let report = check(home, cfg, text);
        let alert = self.pick(scam_alerts(&report), Instant::now())?;
        log::warn!("links: scam link copied to the clipboard: {}", alert.host);
        alerts::record_kind(home, "link", "warning", &alert.host, &alert.detail, None);
        Some(alert)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{check_text, LinkCheckConfig};
    use super::*;

    #[test]
    fn only_dangerous_links_raise_alerts() {
        let cfg = LinkCheckConfig::default();
        let report = check_text(&cfg, "see bit.ly/abc and sbi-kyc-update.in and github.com", None);
        let alerts = scam_alerts(&report);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].detail, "That link looks like a scam: sbi-kyc-update.in imitates SBI.");
        assert_eq!(alerts[0].key, "sbi-kyc-update.in");
    }

    #[test]
    fn once_per_domain_per_hour() {
        let cfg = LinkCheckConfig::default();
        let alerts = || scam_alerts(&check_text(&cfg, "http://sbi-kyc-update.in/a", None));
        let mut w = ClipWatch::new();
        let t0 = Instant::now();
        assert!(w.pick(alerts(), t0).is_some());
        assert!(w.pick(alerts(), t0 + Duration::from_secs(60)).is_none());
        assert!(w.pick(alerts(), t0 + Duration::from_secs(3599)).is_none());
        assert!(w.pick(alerts(), t0 + Duration::from_secs(3601)).is_some());
    }

    #[test]
    fn skips_text_without_links_cheaply() {
        assert!(!might_contain_link("ravikumar@oksbi"));
        assert!(might_contain_link("sbi-kyc.in"));
        assert!(!might_contain_link(&"a.".repeat(MAX_CHARS)));
    }

    #[test]
    fn respects_the_switch() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::with_secure_root(dir.path().to_path_buf(), dir.path().to_path_buf());
        let mut cfg = Config::default();
        cfg.links.check_clipboard = false;
        let mut w = ClipWatch::new();
        assert!(w.observe(&home, &cfg, "sbi-kyc-update.in").is_none());
        cfg.links.check_clipboard = true;
        let a = w.observe(&home, &cfg, "Your KYC expires: sbi-kyc-update.in").unwrap();
        assert!(a.detail.contains("imitates SBI"));
        let text = std::fs::read_to_string(home.alerts_file()).unwrap();
        assert!(text.contains("\"kind\":\"link\""));
        assert!(!text.contains("Your KYC expires"));
    }
}
