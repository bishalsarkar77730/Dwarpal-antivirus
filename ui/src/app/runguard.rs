use super::commands::str_arg;
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::config::Home;
use dwarpal::protection::behavior::runguard;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    match cmd {
        "runguard.status" => status(&shared.home),
        "runguard.allow" => {
            super::lock::confirm(shared)?;
            let message = runguard::allow(&shared.home, Path::new(str_arg(args, "path")?))?;
            Ok(json!(message))
        }
        "runguard.forget" => {
            runguard::forget(&shared.home, Path::new(str_arg(args, "path")?))?;
            Ok(Value::Null)
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}

fn status(home: &Home) -> Result<Value> {
    let cfg = home.load_config()?;
    let s = runguard::status(home, &cfg);
    let allowed_file = |p: &Path| {
        let k = p.to_string_lossy().to_lowercase();
        s.allow.files.iter().any(|f| f.path.to_lowercase() == k)
            || s.allow.projects.iter().any(|d| k.starts_with(&format!("{}\\", d.to_lowercase().trim_end_matches('\\'))))
    };
    let recent: Vec<Value> = s
        .recent
        .iter()
        .filter(|e| e.verdict != "clean")
        .take(10)
        .map(|e| {
            let file =
                if e.file.is_empty() { PathBuf::new() } else { Path::new(&e.root).join(e.file.replace('/', "\\")) };
            json!({
                "time": e.time,
                "project": e.project,
                "root": e.root,
                "command": e.command,
                "verdict": e.verdict,
                "action": e.action,
                "file": e.file,
                "line": e.line,
                "path": file.display().to_string(),
                "reason": e.reasons.first().map(|r| clean_reason(r)).unwrap_or_default(),
                "allowed": !e.file.is_empty() && allowed_file(&file),
            })
        })
        .collect();
    Ok(json!({
        "enabled": s.enabled,
        "watching": s.watching,
        "message": s.message,
        "projects": s.projects.len(),
        "blocked": s.recent.iter().filter(|e| e.verdict == "critical").count(),
        "recent": recent,
    }))
}

fn clean_reason(reason: &str) -> String {
    match reason.rfind(" (+") {
        Some(i) if reason.ends_with(')') => reason[..i].to_string(),
        _ => reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_lose_their_score() {
        assert_eq!(clean_reason("code hidden off-screen (+45, line 2)"), "code hidden off-screen");
        assert_eq!(clean_reason("plain"), "plain");
    }
}
