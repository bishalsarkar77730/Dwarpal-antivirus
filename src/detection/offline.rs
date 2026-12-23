use crate::alerts;
use crate::config::{needs_admin_error, Home};
use crate::util::{read_json, write_json_atomic};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MARKER: &str = "offline-scan.json";
const ALERT_KIND: &str = "offline-scan";
const FIRST_CHECK: Duration = Duration::from_secs(90);
const RECHECK: Duration = Duration::from_secs(600);
const GIVE_UP_SECS: u64 = 3 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub requested: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Detection {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Wait,
    Report,
    Drop,
}

pub fn marker_path(home: &Home) -> PathBuf {
    home.secure_path(MARKER)
}

pub fn pending(home: &Home) -> Option<Pending> {
    read_json(&marker_path(home)).ok()
}

pub fn available() -> bool {
    cfg!(windows) && super::defender::engine().is_some()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn decide(requested: u64, booted: u64, now: u64) -> Step {
    if booted > requested {
        Step::Report
    } else if now.saturating_sub(requested) > GIVE_UP_SECS {
        Step::Drop
    } else {
        Step::Wait
    }
}

pub fn start(home: &Home) -> Result<()> {
    if !available() {
        bail!("Microsoft Defender is not available on this PC, so a scan at restart can't run");
    }
    if !crate::platform::is_elevated() {
        return Err(needs_admin_error("a scan at restart needs administrator rights"));
    }
    let path = marker_path(home);
    write_json_atomic(&path, &Pending { requested: now() })?;
    let out = powershell("Start-MpWDOScan")?;
    if !out.0 {
        let _ = fs::remove_file(&path);
        bail!("Windows refused to start the scan at restart: {}", out.1.trim());
    }
    Ok(())
}

fn powershell(script: &str) -> Result<(bool, String)> {
    let out = crate::platform::hidden_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .stdin(Stdio::null())
        .output()
        .context("could not run PowerShell")?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    Ok((out.status.success(), text))
}

pub fn results_script(since: u64) -> String {
    format!(
        "$t=[DateTimeOffset]::FromUnixTimeSeconds({since}).LocalDateTime;$n=@{{}};Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object {{ $n[[string]$_.ThreatID]=[string]$_.ThreatName }};$d=@(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object {{ $_.InitialDetectionTime -ge $t }} | ForEach-Object {{ @{{name=[string]$n[[string]$_.ThreatID];files=@($_.Resources | ForEach-Object {{ [string]$_ }});ok=[bool]$_.ActionSuccess}} }});ConvertTo-Json -InputObject $d -Compress -Depth 4"
    )
}

pub fn parse_results(text: &str) -> Vec<Detection> {
    let Some(start) = text.find(['[', '{']) else { return Vec::new() };
    match serde_json::from_str::<Value>(text[start..].trim()) {
        Ok(Value::Array(items)) => items.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect(),
        Ok(v @ Value::Object(_)) => serde_json::from_value(v).ok().into_iter().collect(),
        _ => Vec::new(),
    }
}

fn clean_file(raw: &str) -> String {
    raw.split_once(":_").map(|(_, p)| p).unwrap_or(raw).to_string()
}

pub fn summary(found: &[Detection]) -> (&'static str, String, String) {
    if found.is_empty() {
        return (
            "info",
            "Scan at restart finished: no threats found".to_string(),
            "Microsoft Defender scanned this PC before Windows started and found nothing.".to_string(),
        );
    }
    let failed = found.iter().filter(|d| !d.ok).count();
    let lines: Vec<String> = found
        .iter()
        .take(8)
        .map(|d| {
            let file = d.files.first().map(|f| clean_file(f)).unwrap_or_default();
            let name = if d.name.is_empty() { "unknown threat" } else { d.name.as_str() };
            format!(
                "{name}{}{}",
                if file.is_empty() { String::new() } else { format!(" in {file}") },
                if d.ok { "" } else { " (not removed)" }
            )
        })
        .collect();
    let subject = if failed > 0 {
        format!("Scan at restart found {} threat(s); {failed} could not be removed", found.len())
    } else {
        format!("Scan at restart found and removed {} threat(s)", found.len())
    };
    (if failed > 0 { "critical" } else { "warning" }, subject, lines.join("; "))
}

#[cfg(windows)]
fn boot_time() -> u64 {
    let up = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() } / 1000;
    now().saturating_sub(up)
}

#[cfg(not(windows))]
fn boot_time() -> u64 {
    0
}

fn check_once(home: &Home) {
    let Some(p) = pending(home) else { return };
    match decide(p.requested, boot_time(), now()) {
        Step::Wait => {}
        Step::Drop => {
            let _ = fs::remove_file(marker_path(home));
        }
        Step::Report => {
            let Ok((_, text)) = powershell(&results_script(p.requested)) else { return };
            let (level, subject, detail) = summary(&parse_results(&text));
            alerts::record_kind(home, ALERT_KIND, level, &subject, &detail, None);
            let _ = fs::remove_file(marker_path(home));
        }
    }
}

pub fn guard(home: Home) {
    thread::sleep(FIRST_CHECK);
    loop {
        if pending(&home).is_some() {
            let cfg = home.load_config().unwrap_or_default();
            if !crate::platform::perf::GameDetector::new(&cfg.performance).active() {
                check_once(&home);
            }
        }
        thread::sleep(RECHECK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_for_a_restart_then_reports() {
        assert_eq!(decide(1000, 900, 1100), Step::Wait);
        assert_eq!(decide(1000, 1200, 1300), Step::Report);
        assert_eq!(decide(1000, 900, 1000 + GIVE_UP_SECS + 1), Step::Drop);
    }

    #[test]
    fn reads_one_many_or_no_detections() {
        assert!(parse_results("").is_empty());
        assert!(parse_results("[]").is_empty());
        let one = parse_results(r#"{"name":"Trojan:Win32/Test","files":["file:_C:\\x\\a.exe"],"ok":true}"#);
        assert_eq!(one.len(), 1);
        let many = parse_results(r#"[{"name":"A","files":[],"ok":true},{"name":"B","files":[],"ok":false}]"#);
        assert_eq!(many.len(), 2);
        let (level, subject, _) = summary(&many);
        assert_eq!(level, "critical");
        assert!(subject.contains("1 could not be removed"));
    }

    #[test]
    fn clean_result_is_reported_plainly() {
        let (level, subject, _) = summary(&[]);
        assert_eq!(level, "info");
        assert!(subject.contains("no threats"));
        let (_, _, detail) = summary(&parse_results(r#"[{"name":"X","files":["file:_C:\\a.exe"],"ok":true}]"#));
        assert_eq!(detail, r"X in C:\a.exe");
    }

    #[test]
    fn the_script_only_carries_a_number() {
        assert!(results_script(1234).contains("FromUnixTimeSeconds(1234)"));
    }
}
