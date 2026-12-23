use super::commands::{run_cli_admin, str_arg};
use super::{AppEvent, Shared};
use anyhow::{bail, Context, Result};
use dwarpal::platform::apps::{self, Report, WingetUse};
use dwarpal_ui::text::{t, tf};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

static SCANNING: AtomicBool = AtomicBool::new(false);
static JOB: Mutex<Option<Job>> = Mutex::new(None);
const LINE_EVERY: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Default)]
struct Job {
    queue: VecDeque<String>,
    current: Option<String>,
    line: String,
    results: Vec<Value>,
    running: bool,
}

impl Job {
    fn view(&self) -> Value {
        json!({
            "running": self.running,
            "current": self.current,
            "queue": self.queue,
            "line": self.line,
            "results": self.results,
        })
    }
}

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    match cmd {
        "apps.status" => Ok(status(shared)),
        "apps.scan" => scan(shared),
        "apps.update" => start(shared, vec![str_arg(args, "id")?.to_string()]),
        "apps.updateAll" => {
            let ids = risky_ids(apps::last_report(&shared.home).as_ref());
            if ids.is_empty() {
                bail!("{}", t("apps.none_risky"));
            }
            start(shared, ids)
        }
        "apps.ignore" => {
            let app = str_arg(args, "app")?.to_string();
            run_cli_admin(shared, &["apps", "ignore", app.as_str()])?;
            Ok(status(shared))
        }
        "apps.download" => {
            open_download(str_arg(args, "url")?)?;
            Ok(Value::Null)
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}

pub fn start_session(home: &dwarpal::config::Home) {
    let home = home.clone();
    let spawned = thread::Builder::new().name("dwarpal-apps".into()).spawn(move || apps::session_guard(home));
    if let Err(e) = spawned {
        log::warn!("could not start the app update check: {e}");
    }
}

pub fn risky_ids(report: Option<&Report>) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for f in report.map(|r| r.findings.as_slice()).unwrap_or_default().iter().filter(|f| f.critical()) {
        if let Some(id) = f.winget_id.as_ref().filter(|id| apps::valid_id(id)) {
            if !ids.iter().any(|x| x.eq_ignore_ascii_case(id)) {
                ids.push(id.clone());
            }
        }
    }
    ids
}

fn status(shared: &Shared) -> Value {
    let cfg = shared.home.load_config().unwrap_or_default();
    let job = JOB.lock().ok().and_then(|j| j.as_ref().map(Job::view));
    json!({
        "enabled": cfg.apps.enabled,
        "winget": apps::winget_path().is_some(),
        "scanning": SCANNING.load(Ordering::SeqCst),
        "report": apps::last_report(&shared.home),
        "job": job,
        "ignore": cfg.apps.ignore,
    })
}

fn scan(shared: &Shared) -> Result<Value> {
    if SCANNING.swap(true, Ordering::SeqCst) {
        bail!("{}", t("apps.busy"));
    }
    let result = shared.home.load_config().map(|cfg| apps::check_now(&shared.home, &cfg, WingetUse::Run));
    SCANNING.store(false, Ordering::SeqCst);
    result?;
    Ok(status(shared))
}

fn allowed_download(url: &str) -> bool {
    let url = url.trim();
    url.starts_with("https://") && apps::vulnerable_table().apps.iter().any(|e| e.url == url)
}

fn open_download(url: &str) -> Result<()> {
    if !allowed_download(url) {
        bail!("{}", t("uri.blocked"));
    }
    std::process::Command::new("explorer.exe").arg(url.trim()).spawn().context("opening the download page")?;
    Ok(())
}

fn edit(change: impl FnOnce(&mut Job)) {
    if let Ok(mut j) = JOB.lock() {
        let job = j.get_or_insert_with(Job::default);
        change(job);
    }
}

fn push(shared: &Shared, phase: &str) {
    let job = JOB.lock().ok().and_then(|j| j.as_ref().map(Job::view)).unwrap_or(Value::Null);
    shared.push(json!({ "type": "apps", "phase": phase, "job": job }));
}

fn start(shared: &Arc<Shared>, ids: Vec<String>) -> Result<Value> {
    for id in &ids {
        apps::update_args(id)?;
    }
    let mut busy = false;
    edit(|job| {
        if job.running {
            for id in &ids {
                if job.current.as_deref() != Some(id.as_str()) && !job.queue.contains(id) {
                    job.queue.push_back(id.clone());
                }
            }
            busy = true;
        } else {
            *job = Job { queue: ids.iter().cloned().collect(), running: true, ..Job::default() };
        }
    });
    if !busy {
        let shared = Arc::clone(shared);
        thread::spawn(move || run_queue(&shared));
    }
    push(shared, "queued");
    Ok(status(shared))
}

fn next_id() -> Option<String> {
    let mut next = None;
    edit(|job| {
        next = job.queue.pop_front();
        job.current = next.clone();
        job.line.clear();
        if next.is_none() {
            job.running = false;
        }
    });
    next
}

fn run_queue(shared: &Arc<Shared>) {
    let mut ok = 0;
    let mut failed = 0;
    while let Some(id) = next_id() {
        push(shared, "updating");
        let mut last = Instant::now() - LINE_EVERY;
        let outcome = apps::update(&id, |line| {
            edit(|job| job.line = line.to_string());
            if last.elapsed() >= LINE_EVERY {
                last = Instant::now();
                push(shared, "progress");
            }
        });
        let result = match outcome {
            Ok(o) => {
                if o.ok {
                    ok += 1;
                } else {
                    failed += 1;
                }
                json!({ "id": id, "ok": o.ok, "message": o.message })
            }
            Err(e) => {
                failed += 1;
                json!({ "id": id, "ok": false, "message": format!("{e:#}") })
            }
        };
        edit(|job| job.results.push(result));
        push(shared, "result");
    }
    if let Ok(cfg) = shared.home.load_config() {
        SCANNING.store(true, Ordering::SeqCst);
        push(shared, "rescanning");
        apps::check_now(&shared.home, &cfg, WingetUse::Run);
        SCANNING.store(false, Ordering::SeqCst);
    }
    push(shared, "done");
    if !shared.window_open.load(Ordering::SeqCst) {
        let body = tf("apps.done.body", &[("ok", &ok.to_string()), ("failed", &failed.to_string())]);
        shared.send(AppEvent::Notify { title: t("apps.done").into(), body, alert: failed > 0 });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dwarpal::platform::apps::{Finding, Severity};

    fn finding(id: Option<&str>, severity: Severity) -> Finding {
        Finding {
            key: format!("x:{}", id.unwrap_or("none")),
            app: "WinRAR".into(),
            installed: "6.22".into(),
            latest: Some("7.30".into()),
            fixed: Some("7.13".into()),
            severity,
            cves: vec![],
            risk: String::new(),
            winget_id: id.map(str::to_string),
            url: None,
            explicit: false,
        }
    }

    #[test]
    fn update_all_takes_only_risky_apps_with_a_winget_id() {
        let report = Report {
            findings: vec![
                finding(Some("RARLab.WinRAR"), Severity::Critical),
                finding(Some("rarlab.winrar"), Severity::Critical),
                finding(None, Severity::Critical),
                finding(Some("Vendor.Cut\u{2026}"), Severity::Critical),
                finding(Some("Tailscale.Tailscale"), Severity::Info),
            ],
            ..Report::default()
        };
        assert_eq!(risky_ids(Some(&report)), vec!["RARLab.WinRAR"]);
        assert!(risky_ids(None).is_empty());
    }

    #[test]
    fn only_vendor_pages_from_the_table_can_be_opened() {
        assert!(allowed_download("https://www.7-zip.org/download.html"));
        assert!(!allowed_download("https://evil.example/download.html"));
        assert!(!allowed_download("file:///C:/Windows/System32/calc.exe"));
    }
}
