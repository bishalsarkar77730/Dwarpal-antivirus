use crate::config::Config;
use serde_json::{Number, Value};
use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    Free,
    LessIsWeaker,
    MoreIsWeaker,
    AnyChange,
}

const FREE: &[&str] = &[
    "/performance/background_priority",
    "/performance/game_mode",
    "/dev/osv_cache_hours",
    "/detection/location_confirmed",
    "/detection/abuse_ch_auth_key",
    "/dns/label",
    "/dns_guard/cache_size",
    "/dns_guard/ipv6",
    "/dns_guard/block_mode",
    "/idle_scan/require_ac_power",
    "/idle_scan/max_cpu_percent",
    "/idle_scan/max_mb_per_sec",
    "/pup/uninstall_wait_secs",
    "/privacy/history",
    "/remote/confirm_secs",
    "/remote/end_secs",
    "/snapshots/manage_storage",
    "/snapshots/min_battery_percent",
    "/runguard/quarantine_files",
    "/weekly",
];

const MORE_IS_WEAKER: &[&str] = &[
    "/exclude",
    "/trusted",
    "/heuristic_threshold",
    "/heal_interval_secs",
    "/dev/block_score",
    "/dev/warn_score",
    "/detection/update_hours",
    "/detection/full_refresh_days",
    "/detection/yara_disabled_rules",
    "/firewall/verify_interval_secs",
    "/firewall/lockdown_allow_programs",
    "/apps/check_interval_hours",
    "/checkup/stale_update_days",
    "/winsec/interval_minutes",
    "/winsec/exclusions",
    "/winsec/allow_dwarpal_apps",
    "/winsec/allow_dev_tools",
    "/winsec/allowed_apps",
    "/runguard/ignore_dirs",
    "/behavior/disabled_rules",
    "/extensions/scan_interval_hours",
    "/extensions/list_update_hours",
    "/extensions/warn_score",
    "/extensions/info_score",
    "/extensions/trusted_publishers",
    "/idle_scan/interval_days",
    "/idle_scan/idle_minutes",
    "/persistence/rescan_minutes",
    "/performance/game_processes",
    "/remote/trust_hours",
    "/remote/not_banking",
    "/secrets/allow_paths",
    "/snapshots/interval_hours",
    "/snapshots/risky_gap_hours",
    "/stealer/burst_targets",
    "/stealer/rearm_minutes",
    "/stealer/disabled_targets",
    "/stealer/trusted_readers",
    "/stealer/trusted_paths",
    "/tripwire/burst_files",
    "/tripwire/entropy_threshold",
    "/tripwire/min_confidence",
    "/tripwire/cooldown_secs",
    "/tripwire/trusted_processes",
    "/tripwire/ignore_dirs",
    "/usb/poll_secs",
    "/usb/rescan_hours",
    "/web/update_hours",
];

const LESS_IS_WEAKER: &[&str] = &[
    "/max_scan_bytes",
    "/max_protect_bytes",
    "/detection/max_hashes",
    "/detection/yara_max_bytes",
    "/detection/yara_timeout_ms",
    "/dns_guard/block_ttl",
    "/firewall/max_layer",
    "/firewall/cooldown_minutes",
    "/behavior/scan_timeout_ms",
    "/runguard/timeout_ms",
    "/clipboard/window_ms",
    "/clipboard/background_window_ms",
    "/idle_scan/skip_media_over_mb",
    "/snapshots/keep",
    "/snapshots/max_storage_percent",
    "/stealer/window_secs",
    "/tripwire/burst_window_secs",
    "/typosquat/max_distance",
    "/typosquat/targets",
    "/usb/max_files",
    "/usb/max_total_mb",
    "/usb/max_depth",
    "/web/max_domains",
];

const PERMISSIVE_NAMES: &[&str] = &["allow", "ignore", "exclu", "trust", "disabled", "skip"];

fn last(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn rule_for(path: &str, value: &Value) -> Rule {
    let listed = |list: &[&str]| list.contains(&path);
    if FREE.iter().any(|f| path == *f || path.strip_prefix(f).is_some_and(|r| r.starts_with('/'))) {
        return Rule::Free;
    }
    if listed(MORE_IS_WEAKER) {
        return Rule::MoreIsWeaker;
    }
    if listed(LESS_IS_WEAKER) {
        return Rule::LessIsWeaker;
    }
    let permissive = PERMISSIVE_NAMES.iter().any(|n| last(path).contains(n));
    match value {
        Value::Bool(_) | Value::Array(_) | Value::Object(_) if permissive => Rule::MoreIsWeaker,
        Value::Bool(_) | Value::Array(_) | Value::Object(_) => Rule::LessIsWeaker,
        _ => Rule::AnyChange,
    }
}

fn compare_numbers(a: &Number, b: &Number) -> Ordering {
    match (a.as_i128(), b.as_i128()) {
        (Some(x), Some(y)) => x.cmp(&y),
        _ => a.as_f64().partial_cmp(&b.as_f64()).unwrap_or(Ordering::Equal),
    }
}

fn changed_to(rule: Rule, less: bool, more: bool) -> bool {
    match rule {
        Rule::Free => false,
        Rule::LessIsWeaker => less,
        Rule::MoreIsWeaker => more,
        Rule::AnyChange => less || more,
    }
}

fn weaker_value(path: &str, old: &Value, new: &Value) -> bool {
    if old == new {
        return false;
    }
    let shape = if old.is_null() { new } else { old };
    let rule = rule_for(path, shape);
    match (path, old, new) {
        ("/privacy/alert_on", _, _) => new.as_str() != Some("all"),
        ("/dns_guard/block_lookalikes" | "/dns_guard/doh", _, _) => *new != Value::Bool(true),
        (_, Value::Bool(o), Value::Bool(n)) => changed_to(rule, *o && !*n, !*o && *n),
        (_, Value::Number(o), Value::Number(n)) => {
            let order = compare_numbers(n, o);
            changed_to(rule, order == Ordering::Less, order == Ordering::Greater)
        }
        (_, Value::Array(o), Value::Array(n)) => {
            let removed = o.iter().any(|v| !n.contains(v));
            let added = n.iter().any(|v| !o.contains(v));
            changed_to(rule, removed, added)
        }
        _ => rule != Rule::Free,
    }
}

fn walk(path: &str, old: &Value, new: &Value, out: &mut Vec<String>) {
    if old == new {
        return;
    }
    if let (Value::Object(o), Value::Object(n)) = (old, new) {
        let null = Value::Null;
        for (key, before) in o {
            walk(&format!("{path}/{key}"), before, n.get(key).unwrap_or(&null), out);
        }
        for (key, after) in n.iter().filter(|(k, _)| !o.contains_key(*k)) {
            walk(&format!("{path}/{key}"), &null, after, out);
        }
        return;
    }
    if weaker_value(path, old, new) {
        out.push(path.trim_start_matches('/').replace('/', "."));
    }
}

pub fn weaker(old: &Config, new: &Config) -> Vec<String> {
    let (Ok(old), Ok(new)) = (serde_json::to_value(old), serde_json::to_value(new)) else {
        return vec!["the settings".into()];
    };
    let mut out = Vec::new();
    walk("", &old, &new, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn change(edit: impl FnOnce(&mut Config)) -> Vec<String> {
        let old = Config::default();
        let mut new = old.clone();
        edit(&mut new);
        weaker(&old, &new)
    }

    fn back(edit: impl FnOnce(&mut Config)) -> Vec<String> {
        let new = Config::default();
        let mut old = new.clone();
        edit(&mut old);
        weaker(&old, &new)
    }

    #[test]
    fn turning_shields_off_is_weaker_and_on_is_not() {
        assert_eq!(change(|c| c.stealer.enabled = false), ["stealer.enabled"]);
        assert!(back(|c| c.stealer.enabled = false).is_empty());
        assert_eq!(change(|c| c.tripwire.kill = !c.tripwire.kill).len() + back(|c| c.tripwire.kill ^= true).len(), 1);
        assert!(change(|c| c.performance.game_mode ^= true).is_empty());
        assert!(change(|c| c.idle_scan.require_ac_power ^= true).is_empty());
    }

    #[test]
    fn allow_lists_may_shrink_and_watch_lists_may_grow() {
        assert_eq!(change(|c| c.exclude.push("games".into())), ["exclude"]);
        assert!(change(|c| c.exclude.clear()).is_empty());
        assert_eq!(change(|c| c.trusted.push("ab".into())), ["trusted"]);
        assert_eq!(change(|c| c.privacy.allow.push("x.exe".into())), ["privacy.allow"]);
        assert!(change(|c| c.watch_paths.push("D:\\in".into())).is_empty());
        assert_eq!(back(|c| c.watch_paths.push("D:\\in".into())), ["watch_paths"]);
        assert_eq!(back(|c| c.dev.projects.push("D:\\p".into())), ["dev.projects"]);
        assert!(change(|c| c.dns_guard.block.push("bad.example".into())).is_empty());
        assert_eq!(change(|c| c.dns_guard.allow.push("bad.example".into())), ["dns_guard.allow"]);
    }

    #[test]
    fn numbers_know_their_direction() {
        assert_eq!(change(|c| c.heuristic_threshold += 10), ["heuristic_threshold"]);
        assert!(change(|c| c.heuristic_threshold -= 10).is_empty());
        assert_eq!(change(|c| c.max_scan_bytes = 1), ["max_scan_bytes"]);
        assert!(change(|c| c.max_scan_bytes *= 2).is_empty());
        assert_eq!(change(|c| c.snapshots.keep = 0), ["snapshots.keep"]);
    }

    #[test]
    fn words_and_addresses_ask_when_they_change() {
        use crate::protection::privacy::AlertOn;
        assert!(change(|c| c.privacy.alert_on = AlertOn::All).is_empty());
        assert_eq!(back(|c| c.privacy.alert_on = AlertOn::All), ["privacy.alert_on"]);
        assert_eq!(change(|c| c.detection.yara_url = "https://example.invalid/".into()), ["detection.yara_url"]);
        assert!(change(|c| c.dns.locked = false).len() + back(|c| c.dns.locked = false).len() <= 1);
    }

    #[test]
    fn settings_nobody_listed_are_covered_by_their_shape() {
        let check = |path: &str, old: Value, new: Value| weaker_value(path, &old, &new);
        assert!(check("/panic/enabled", json!(true), json!(false)));
        assert!(!check("/panic/enabled", json!(false), json!(true)));
        assert!(check("/keyboard/allowed_devices", json!([]), json!(["a"])));
        assert!(!check("/keyboard/allowed_devices", json!(["a"]), json!([])));
        assert!(check("/traps/items", json!(["a"]), json!([])));
        assert!(check("/new/level", json!(1), json!(2)) && check("/new/level", json!(2), json!(1)));
        assert!(check("/new/mode", json!("a"), json!("b")));
        assert!(check("/remote/quiet_hours", Value::Null, json!({ "from": 22 })));
    }

    #[test]
    fn every_listed_setting_exists() {
        let cfg = serde_json::to_value(Config::default()).unwrap();
        for path in FREE.iter().chain(MORE_IS_WEAKER).chain(LESS_IS_WEAKER) {
            assert!(cfg.pointer(path).is_some(), "{path} is not a setting");
        }
    }
}
