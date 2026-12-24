use crate::config::Home;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;

const MAX_ALERT_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Alert {
    pub time: String,
    pub level: String,
    pub source: String,
    pub subject: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_id: Option<String>,
}

fn kind_of(source: &str) -> &'static str {
    match source {
        "dns" => "dns",
        "firewall" => "firewall",
        "web" => "web",
        "git-hook" => "dev",
        _ => "",
    }
}

pub fn record(home: &Home, level: &str, source: &str, subject: &str, detail: &str) {
    write(
        home,
        Alert {
            time: crate::util::now(),
            level: level.into(),
            source: source.into(),
            subject: subject.into(),
            detail: detail.into(),
            kind: kind_of(source).into(),
            quarantine_id: None,
        },
    );
}

pub fn record_kind(home: &Home, kind: &str, level: &str, subject: &str, detail: &str, quarantine_id: Option<&str>) {
    write(
        home,
        Alert {
            time: crate::util::now(),
            level: level.into(),
            source: "engine".into(),
            subject: subject.into(),
            detail: detail.into(),
            kind: kind.into(),
            quarantine_id: quarantine_id.map(str::to_string),
        },
    );
}

fn write(home: &Home, alert: Alert) {
    use crate::platform::safepath::{self, Area};
    let path = home.alerts_file();
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_ALERT_BYTES) {
        let rotated = path.with_extension("jsonl.1");
        if safepath::privileged() {
            let _ = safepath::rename(&path, &rotated, Area::Anywhere);
        } else {
            let _ = fs::rename(&path, rotated);
        }
    }
    if let Ok(line) = serde_json::to_string(&alert) {
        if let Err(e) = safepath::append_line(&path, &line) {
            log::warn!("could not record an alert in {}: {e:#}", path.display());
        }
    }
}

pub fn recent(home: &Home, limit: usize) -> Vec<Alert> {
    let Ok(text) = fs::read_to_string(home.alerts_file()) else { return vec![] };
    let all: Vec<Alert> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let skip = all.len().saturating_sub(limit);
    all.into_iter().skip(skip).collect()
}

pub fn already_recorded(home: &Home, detail: &str) -> bool {
    recent(home, usize::MAX).iter().any(|a| a.detail.ends_with(detail))
}

pub fn clear(home: &Home) -> Result<()> {
    let path = home.alerts_file();
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recorded_detail_is_found_with_or_without_its_score() {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        std::fs::create_dir_all(&home.root).unwrap();
        assert!(!already_recorded(&home, "possible typosquat: x"));
        record_kind(&home, "dev", "warning", "npm:x", "score 40: possible typosquat: x", None);
        assert!(already_recorded(&home, "possible typosquat: x"));
        assert!(!already_recorded(&home, "possible typosquat: y"));
        clear(&home).unwrap();
        assert!(!already_recorded(&home, "possible typosquat: x"));
    }
}
