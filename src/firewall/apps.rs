use super::{Action, Direction, RuleSpec};
use crate::platform::safepath;
use crate::util::sha256_bytes;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const APP_PREFIX: &str = "Dwarpal-App-";
pub const MAX_APPS: usize = 100;
const STEM_CHARS: usize = 24;

pub fn clean(path: &str) -> String {
    let p = path.trim().trim_matches('"');
    match p.strip_prefix(r"\\?\") {
        Some(rest) if !rest.to_lowercase().starts_with(r"unc\") => rest.to_string(),
        _ => p.to_string(),
    }
}

pub fn key(path: &str) -> String {
    safepath::key(Path::new(&clean(path)))
}

pub fn blocked(apps: &[String], path: &str) -> bool {
    let k = key(path);
    !k.is_empty() && apps.iter().any(|a| key(a) == k)
}

fn safe_stem(path: &str) -> String {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
    let out: String = stem.chars().filter(|c| c.is_ascii_alphanumeric()).take(STEM_CHARS).collect();
    if out.is_empty() {
        "app".into()
    } else {
        out
    }
}

pub fn rule_name(dir: Direction, path: &str) -> String {
    let hash = sha256_bytes(key(path).as_bytes());
    let way = if dir == Direction::In { "In" } else { "Out" };
    format!("{APP_PREFIX}{way}-{}-{}", &hash[..12], safe_stem(path))
}

pub fn rules(apps: &[String]) -> Vec<RuleSpec> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for app in apps {
        let path = clean(app);
        if path.is_empty() || !seen.insert(key(&path)) {
            continue;
        }
        if seen.len() > MAX_APPS {
            break;
        }
        for dir in [Direction::Out, Direction::In] {
            out.push(RuleSpec {
                name: rule_name(dir, &path),
                dir,
                action: Action::Block,
                protocol: None,
                ports: None,
                program: Some(path.clone()),
                remote: None,
            });
        }
    }
    out
}

pub fn diff(wanted: &[RuleSpec], have: &HashMap<String, bool>) -> (Vec<RuleSpec>, Vec<String>) {
    let missing = wanted.iter().filter(|r| have.get(&r.name) != Some(&true)).cloned().collect();
    let names: HashSet<&str> = wanted.iter().map(|r| r.name.as_str()).collect();
    let mut stale: Vec<String> =
        have.keys().filter(|n| n.starts_with(APP_PREFIX) && !names.contains(n.as_str())).cloned().collect();
    stale.sort();
    (missing, stale)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{drift, plan, FirewallConfig, Observed};

    const APP: &str = r"C:\Users\bob\Downloads\My Tool (1).exe";

    #[test]
    fn every_blocked_app_gets_one_rule_per_direction() {
        let list = vec![APP.to_string(), APP.to_uppercase(), format!(r"\\?\{APP}"), String::new()];
        let r = rules(&list);
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|x| x.action == Action::Block && x.program.as_deref() == Some(APP)));
        assert!(r.iter().all(|x| !x.name.contains(' ') && x.name.starts_with(APP_PREFIX)));
        assert_ne!(r[0].dir, r[1].dir);
        assert_ne!(r[0].name, r[1].name);
        assert!(blocked(&list, &APP.to_lowercase()));
        assert!(!blocked(&list, r"C:\other.exe"));
        assert!(!blocked(&list, ""));
    }

    #[test]
    fn same_name_in_another_folder_is_another_rule() {
        let a = rule_name(Direction::Out, r"C:\a\tool.exe");
        let b = rule_name(Direction::Out, r"C:\b\tool.exe");
        assert_ne!(a, b);
        assert!(rule_name(Direction::In, "C:\\\u{0939}\u{093f}.exe").ends_with("-app"));
    }

    #[test]
    fn the_list_is_bounded() {
        let many: Vec<String> = (0..500).map(|i| format!(r"C:\x\{i}.exe")).collect();
        assert_eq!(rules(&many).len(), MAX_APPS * 2);
    }

    #[test]
    fn app_blocks_are_in_every_layer_and_repaired() {
        let cfg = FirewallConfig { blocked_apps: vec![APP.into()], ..FirewallConfig::default() };
        for layer in 0..=2 {
            let p = plan(&cfg, layer, None);
            let mine: Vec<_> = p.rules.iter().filter(|r| r.name.starts_with(APP_PREFIX)).collect();
            assert_eq!(mine.len(), 2, "layer {layer}");
            let mut obs =
                Observed { rules: p.rules.iter().map(|r| (r.name.clone(), true)).collect(), ..Observed::default() };
            assert!(drift(&p, &obs).is_empty());
            obs.rules.remove(&mine[0].name);
            assert_eq!(drift(&p, &obs).iter().filter(|x| x.tamper).count(), 1);
        }
    }

    #[test]
    fn unblocking_leaves_only_stale_app_rules_to_remove() {
        let wanted = rules(&[APP.to_string()]);
        let mut have: HashMap<String, bool> = HashMap::new();
        have.insert(wanted[0].name.clone(), false);
        have.insert("Dwarpal-App-Out-000000000000-old".into(), true);
        have.insert("Dwarpal-L0-BlockIn-TCP".into(), true);
        let (missing, stale) = diff(&wanted, &have);
        assert_eq!(missing.len(), 2);
        assert_eq!(stale, vec!["Dwarpal-App-Out-000000000000-old".to_string()]);
    }
}
