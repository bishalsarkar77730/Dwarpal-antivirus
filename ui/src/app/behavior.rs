use super::commands::{save_config, str_arg};
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::config::Home;
use dwarpal::protection::behavior;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    match cmd {
        "behavior.status" => status(&shared.home),
        "behavior.allow" => allow(shared, str_arg(args, "rule")?, str_arg(args, "image")?),
        "behavior.forget" => forget(shared, str_arg(args, "rule")?, str_arg(args, "image")?),
        _ => bail!("unknown command `{cmd}`"),
    }
}

fn status(home: &Home) -> Result<Value> {
    let cfg = home.load_config()?;
    let s = behavior::status(home, &cfg);
    let recent: Vec<Value> =
        s.recent
            .iter()
            .filter(|e| e.action != "logged" && e.action != "allowed")
            .take(12)
            .map(|e| {
                let allowed = cfg.behavior.allow.iter().any(|a| {
                    (a.rule == "*" || a.rule.eq_ignore_ascii_case(&e.rule)) && same_program(&a.image, &e.image)
                });
                json!({
                    "time": e.time,
                    "rule": e.rule,
                    "title": e.title,
                    "explain": e.explain,
                    "severity": e.severity,
                    "action": e.action,
                    "image": e.image,
                    "name": file_name(&e.image),
                    "chain": e.chain,
                    "allowed": allowed,
                })
            })
            .collect();
    let rt = s.runtime.clone().unwrap_or_default();
    Ok(json!({
        "enabled": s.enabled,
        "active": s.active,
        "kill": s.kill,
        "launch_guard": s.launch_guard,
        "places": s.places,
        "source": s.source,
        "message": s.message,
        "rules": s.rules,
        "allow": s.allow,
        "stopped": rt.stopped,
        "alerts": rt.alerts,
        "checked": rt.checked,
        "recent": recent,
    }))
}

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

fn same_program(allowed: &str, image: &str) -> bool {
    let a = allowed.trim().trim_matches('"').to_lowercase();
    let i = image.to_lowercase();
    !a.is_empty() && (a == i || (!a.contains('\\') && file_name(&i) == a))
}

fn allow(shared: &Shared, rule: &str, image: &str) -> Result<Value> {
    let mut cfg = shared.home.load_config()?;
    if behavior::add_allow(&shared.home, &mut cfg, rule, image)? {
        save_config(shared, &cfg)?;
    }
    Ok(Value::Null)
}

fn forget(shared: &Shared, rule: &str, image: &str) -> Result<Value> {
    let mut cfg = shared.home.load_config()?;
    let before = cfg.behavior.allow.len();
    cfg.behavior.allow.retain(|a| !(a.rule.eq_ignore_ascii_case(rule.trim()) && same_program(&a.image, image)));
    if cfg.behavior.allow.len() != before {
        save_config(shared, &cfg)?;
    }
    Ok(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_matching() {
        assert!(same_program("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        assert!(same_program(r"C:\x\A.exe", r"c:\x\a.exe"));
        assert!(!same_program(r"C:\x\a.exe", r"C:\y\a.exe"));
        assert!(!same_program("", r"C:\x\a.exe"));
        assert_eq!(file_name(r"C:\x\tool.exe"), "tool.exe");
    }
}
