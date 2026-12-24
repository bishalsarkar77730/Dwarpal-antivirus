use super::commands::{
    background_thread, clean_error, run_admin_code, run_cli_admin, run_cli_code, save_config, str_arg, EXIT_NEEDS_ADMIN,
};
use super::{AppEvent, Shared};
use anyhow::{bail, Context, Result};
use dwarpal::config::{Config, Home};
use dwarpal::detection::feeds;
use dwarpal::devguard::{git, secrets};
use dwarpal::platform::checkup;
use dwarpal::protection::extensions::{self, ScanOptions};
use dwarpal::protection::idlescan::{self, AlreadyRunning, Outcome, Start};
use dwarpal::protection::tripwire::{self, TripwireState};
use dwarpal::protection::usb::{self, drives};
use dwarpal::protection::{clipboard, persistence, privacy, pup, scripts, stealer};
use dwarpal_ui::text::{t, tf};
use dwarpal_ui::win::open_uri;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static DB_UPDATING: AtomicBool = AtomicBool::new(false);

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    let home = &shared.home;
    match cmd {
        "open.uri" => {
            open_uri(str_arg(args, "uri")?)?;
            Ok(Value::Null)
        }
        "scan.restart" => {
            run_cli_admin(shared, &["scan", "--at-restart", "--yes"])?;
            Ok(Value::Null)
        }
        "checkup.run" => checkup_run(home),
        "checkup.fix" => checkup_action(shared, "fix", str_arg(args, "id")?),
        "checkup.undo" => checkup_action(shared, "undo", str_arg(args, "id")?),
        "checkup.ignore" => checkup_ignore(shared, str_arg(args, "id")?, args["on"].as_bool().unwrap_or(true)),
        "protection.details" => protection_details(home),
        "persistence.list" => persistence_list(shared),
        "persistence.accept" => {
            run_cli_admin(shared, &["persistence", "reset-baseline"])?;
            Ok(Value::Null)
        }
        "privacy.status" => privacy_status(home),
        "privacy.allow" => privacy_allow(shared, str_arg(args, "app")?),
        "privacy.forget" => privacy_forget(shared, str_arg(args, "app")?),
        "usb.status" => usb_status(shared),
        "usb.scan" => usb_scan(shared, str_arg(args, "drive")?),
        "usb.cancel" => {
            shared.usb_cancel.store(true, Ordering::SeqCst);
            Ok(Value::Null)
        }
        "full.status" => full_status(shared),
        "full.run" => full_run(shared, args["fresh"].as_bool().unwrap_or(false)),
        "full.stop" => {
            shared.full_cancel.store(true, Ordering::SeqCst);
            Ok(Value::Null)
        }
        "extensions.scan" => {
            let cfg = home.load_config()?;
            let report = extensions::scan(home, &cfg, ScanOptions { offline: false });
            extensions::record(home, &cfg.extensions, &report);
            Ok(serde_json::to_value(report)?)
        }
        "extensions.remove" => {
            let cfg = home.load_config()?;
            Ok(serde_json::to_value(extensions::remove(home, &cfg, str_arg(args, "id")?)?)?)
        }
        "pup.scan" => Ok(serde_json::to_value(pup::scan(home)?)?),
        "pup.remove" => Ok(json!(run_cli_admin(shared, &["pup", "remove", str_arg(args, "id")?])?.trim())),
        "pup.reset" => Ok(serde_json::to_value(pup::reset_browser(home, str_arg(args, "browser")?)?)?),
        "pup.ignore" => {
            run_cli_admin(shared, &["pup", "ignore", str_arg(args, "id")?])?;
            Ok(Value::Null)
        }
        "dev.status" => dev_status(home),
        "db.status" => {
            let cfg = home.load_config()?;
            let mut v = serde_json::to_value(feeds::status(home, &cfg.detection, false))?;
            let running = v["updating"].as_bool().unwrap_or(false);
            v["updating"] = json!(running || DB_UPDATING.load(Ordering::SeqCst));
            Ok(v)
        }
        "db.update" => db_update(shared),
        "db.importLists" => db_import(shared),
        "db.removeLists" => {
            run_cli_admin(shared, &["db", "import", "--remove"])?;
            Ok(Value::Null)
        }
        "db.authKey" => {
            let key = args["key"].as_str().unwrap_or_default().trim().to_string();
            if key.is_empty() {
                run_cli_admin(shared, &["db", "auth-key", "--clear"])?;
            } else {
                run_cli_admin(shared, &["db", "auth-key", key.as_str()])?;
            }
            Ok(Value::Null)
        }
        c if c.starts_with("snapshots.") => super::snapshots::handle(shared, c, args),
        c if c.starts_with("apps.") => super::apps::handle(shared, c, args),
        c if c.starts_with("dnsguard.") => super::dnsguard::handle(shared, c, args),
        c if c.starts_with("winsec.") => super::winsec::handle(shared, c, args),
        c if c.starts_with("behavior.") => super::behavior::handle(shared, c, args),
        c if c.starts_with("runguard.") => super::runguard::handle(shared, c, args),
        c if c.starts_with("keyboard.") || c.starts_with("network.") => super::devices::handle(shared, c, args),
        _ => bail!("unknown command `{cmd}`"),
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn shields(home: &Home, cfg: &Config) -> Value {
    let (trip, decoys) = tripwire::status(home);
    let intact = decoys.iter().filter(|d| !d.health.damaged()).count();
    let runtime = stealer::load_runtime(home).filter(|r| r.fresh(unix_now()));
    let persist = persistence::State::load(home);
    let usb_state = usb::State::load(home);
    let clip = clipboard::load_state(home).unwrap_or_default();
    let priv_state = privacy::load_state(home).unwrap_or_default();
    let idle = idlescan::load_state(home);
    json!({
        "tripwire": { "decoys": trip.decoys.len(), "intact": intact, "triggers": trip.triggers, "last": trip.last_trigger },
        "stealer": {
            "active": cfg.stealer.enabled && runtime.as_ref().is_some_and(|r| r.active),
            "blocked": runtime.as_ref().map(|r| r.blocked).unwrap_or(0),
            "armed": runtime.as_ref().map(|r| r.armed).unwrap_or(0),
            "targets": runtime.as_ref().map(|r| r.targets).unwrap_or(0),
        },
        "persistence": {
            "entries": persist.entries.len(),
            "baseline": persist.baseline_at,
            "last": persist.last_check,
            "reported": persist.reported,
            "removed": persist.removed,
        },
        "usb": { "scans": usb_state.scans.len(), "last": usb_state.scans.last() },
        "privacy": { "recent": priv_state.recent.len(), "last": priv_state.recent.first() },
        "clipboard": { "blocked": clip.swaps_blocked, "last": clip.last_blocked, "since": clip.active_since },
        "idle": { "last": idle.last_finished, "running": idlescan::scan_running(home) },
    })
}

fn checkup_run(home: &Home) -> Result<Value> {
    let cfg = home.load_config()?;
    let report = checkup::run(&cfg.checkup, home);
    Ok(serde_json::to_value(report)?)
}

pub fn first_json(out: &str) -> Option<Value> {
    let start = out.find(['{', '['])?;
    serde_json::Deserializer::from_str(&out[start..]).into_iter::<Value>().next()?.ok()
}

fn checkup_action(shared: &Shared, verb: &str, id: &str) -> Result<Value> {
    let args = ["checkup", verb, id, "--json"];
    let (mut code, mut out) = run_cli_code(shared, &args)?;
    if code == EXIT_NEEDS_ADMIN {
        (code, out) = run_admin_code(shared, &args)?;
    }
    let report = first_json(&out).unwrap_or(Value::Null);
    match code {
        0 | 3 | 4 => Ok(json!({ "code": code, "report": report })),
        EXIT_NEEDS_ADMIN => bail!("{}", t("admin.needed")),
        _ => {
            let msg = report["error"].as_str().map(str::to_string).unwrap_or_else(|| clean_error(&out));
            if msg.is_empty() {
                bail!("{}", tf("cli.failed", &[("code", &code.to_string())]));
            }
            bail!("{msg}")
        }
    }
}

fn checkup_ignore(shared: &Shared, id: &str, on: bool) -> Result<Value> {
    let Some((id, _)) = checkup::ids().into_iter().find(|(i, _)| i.eq_ignore_ascii_case(id)) else {
        bail!("{}", t("checkup.unknown"));
    };
    let mut cfg = shared.home.load_config()?;
    let has = cfg.checkup.ignore.iter().any(|i| i.eq_ignore_ascii_case(id));
    if on && !has {
        cfg.checkup.ignore.push(id.to_string());
    } else if !on && has {
        cfg.checkup.ignore.retain(|i| !i.eq_ignore_ascii_case(id));
    } else {
        return Ok(Value::Null);
    }
    save_config(shared, &cfg)?;
    Ok(Value::Null)
}

fn protection_details(home: &Home) -> Result<Value> {
    let cfg = home.load_config()?;
    let persist = persistence::State::load(home);
    let trip = TripwireState::load(home);
    let theft = stealer::status(home, &cfg);
    Ok(json!({
        "traps": stealer::traps::status(home, &cfg, &theft),
        "stealer": theft,
        "scripts": scripts::status(home, &cfg),
        "idle": idlescan::status(home).ok(),
        "tripwire": {
            "decoys": trip.decoys.len(),
            "folders": trip.decoys.iter().filter_map(|d| d.path.parent()).collect::<std::collections::BTreeSet<_>>().len(),
            "triggers": trip.triggers,
            "last": trip.last_trigger,
            "detail": trip.last_detail,
            "placed": trip.placed_at,
        },
        "persistence": {
            "entries": persist.entries.len(),
            "baseline": persist.baseline_at,
            "last": persist.last_check,
            "reported": persist.reported,
            "removed": persist.removed,
        },
    }))
}

fn persistence_list(shared: &Shared) -> Result<Value> {
    let (code, out) = run_cli_code(shared, &["persistence", "list", "--json", "--verify"])?;
    if code != 0 {
        bail!("{}", clean_error(&out));
    }
    first_json(&out).context("the startup list could not be read")
}

fn privacy_status(home: &Home) -> Result<Value> {
    let cfg = home.load_config()?;
    let now: Vec<Value> = privacy::current()
        .into_iter()
        .filter(|u| u.in_use())
        .map(|u| {
            json!({
                "device": u.device.label(),
                "name": u.name(),
                "app": u.path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| u.app.clone()),
                "allowed": privacy::is_allowed(&cfg.privacy, &u),
            })
        })
        .collect();
    let mut state = privacy::load_state(home).unwrap_or_default();
    state.recent.sort_by_key(|r| std::cmp::Reverse(r.start_ft));
    let recent: Vec<_> = state.recent.into_iter().take(40).collect();
    Ok(json!({
        "allow": cfg.privacy.allow,
        "now": now,
        "recent": recent,
        "clipboard": clipboard::load_state(home).unwrap_or_default(),
    }))
}

fn privacy_allow(shared: &Shared, app: &str) -> Result<Value> {
    let entry = app.trim().trim_matches('"').to_string();
    if entry.is_empty() {
        bail!("{}", t("privacy.empty"));
    }
    let mut cfg = shared.home.load_config()?;
    if !cfg.privacy.allow.iter().any(|a| a.eq_ignore_ascii_case(&entry)) {
        cfg.privacy.allow.push(entry);
        save_config(shared, &cfg)?;
    }
    Ok(Value::Null)
}

fn privacy_forget(shared: &Shared, app: &str) -> Result<Value> {
    let entry = app.trim().trim_matches('"');
    let mut cfg = shared.home.load_config()?;
    let before = cfg.privacy.allow.len();
    cfg.privacy.allow.retain(|a| !a.eq_ignore_ascii_case(entry));
    if cfg.privacy.allow.len() != before {
        save_config(shared, &cfg)?;
    }
    privacy::forget(&shared.home, entry)?;
    Ok(Value::Null)
}

fn usb_status(shared: &Shared) -> Result<Value> {
    let home = &shared.home;
    let cfg = home.load_config()?;
    let list: Vec<Value> = drives::connected(cfg.usb.include_external_disks)
        .into_iter()
        .map(|d| {
            let vol = drives::volume(d.letter);
            json!({
                "letter": d.letter.to_string(),
                "name": d.name(),
                "label": vol.as_ref().map(|v| v.1.clone()).unwrap_or_default(),
                "external": d.external,
                "media": vol.is_some(),
            })
        })
        .collect();
    let mut scans = usb::State::load(home).scans;
    scans.reverse();
    scans.truncate(30);
    Ok(json!({ "drives": list, "scans": scans, "running": shared.usb_running.load(Ordering::SeqCst) }))
}

fn usb_scan(shared: &Arc<Shared>, drive: &str) -> Result<Value> {
    let letter = drives::parse_drive(drive).with_context(|| tf("usb.not_drive", &[("drive", drive)]))?;
    let root = drives::root_of(letter);
    if !root.is_dir() {
        bail!("{}", tf("usb.not_drive", &[("drive", drive)]));
    }
    if shared.usb_running.swap(true, Ordering::SeqCst) {
        bail!("{}", t("scan.busy"));
    }
    shared.usb_cancel.store(false, Ordering::SeqCst);
    let name = format!("{letter}:");
    let s = Arc::clone(shared);
    let label = name.clone();
    thread::spawn(move || {
        background_thread();
        s.push(json!({ "type": "usb", "phase": "scanning", "drive": label }));
        let result = s.home.load_config().and_then(|cfg| {
            let opts = usb::Options { quarantine: cfg.auto_quarantine, repair: cfg.usb.repair };
            usb::scan(&s.home, &cfg, &root, opts, &mut || !s.usb_cancel.load(Ordering::SeqCst))
        });
        match result {
            Ok(report) => {
                if !report.aborted {
                    let vol = drives::volume(letter);
                    let volume = vol.as_ref().map(|v| v.1.clone()).unwrap_or_default();
                    usb::alert(&s.home, &report, &volume);
                    usb::State::record(&s.home, &report, vol.map(|v| v.0), &volume);
                }
                s.push(json!({
                    "type": "usb",
                    "phase": if report.aborted { "cancelled" } else { "done" },
                    "drive": label,
                    "summary": report.summary(),
                    "threats": report.threats(),
                    "report": report,
                }));
            }
            Err(e) => s.push(json!({ "type": "usb", "phase": "error", "drive": label, "error": format!("{e:#}") })),
        }
        s.usb_running.store(false, Ordering::SeqCst);
    });
    Ok(json!({ "drive": name }))
}

fn full_status(shared: &Shared) -> Result<Value> {
    let mut v = serde_json::to_value(idlescan::status(&shared.home)?)?;
    v["here"] = json!(shared.full_running.load(Ordering::SeqCst));
    Ok(v)
}

fn full_run(shared: &Arc<Shared>, fresh: bool) -> Result<Value> {
    if idlescan::scan_running(&shared.home) || shared.full_running.swap(true, Ordering::SeqCst) {
        bail!("{}", t("full.busy"));
    }
    shared.full_cancel.store(false, Ordering::SeqCst);
    let start = if fresh { Start::Fresh } else { Start::Continue };
    let s = Arc::clone(shared);
    thread::spawn(move || {
        background_thread();
        s.push(json!({ "type": "full", "phase": "running" }));
        let mut last = Instant::now() - Duration::from_secs(1);
        let stop = Arc::clone(&s.full_cancel);
        let result = idlescan::run_now(&s.home, start, &stop, &mut |p| {
            if last.elapsed() >= Duration::from_millis(400) {
                last = Instant::now();
                s.push(json!({ "type": "full", "phase": "running", "progress": p }));
            }
        });
        let event = match result {
            Ok(Outcome::Finished { files, threats }) => {
                json!({ "type": "full", "phase": "done", "files": files, "threats": threats })
            }
            Ok(Outcome::Paused(reason)) => json!({ "type": "full", "phase": "paused", "reason": reason }),
            Err(e) => {
                let error = if e.is::<AlreadyRunning>() { t("full.busy").to_string() } else { format!("{e:#}") };
                json!({ "type": "full", "phase": "error", "error": error })
            }
        };
        s.full_running.store(false, Ordering::SeqCst);
        s.push(event);
    });
    Ok(Value::Null)
}

fn dev_status(home: &Home) -> Result<Value> {
    let cfg = home.load_config()?;
    Ok(json!({
        "secrets": {
            "rules": secrets::builtin_rule_count(),
            "commit_hook": git::global_commit_hook_installed(),
            "allow_paths": cfg.secrets.allow_paths,
        },
        "typosquat": { "allow": cfg.typosquat.allow },
    }))
}

fn db_update(shared: &Arc<Shared>) -> Result<Value> {
    if DB_UPDATING.swap(true, Ordering::SeqCst) {
        return Ok(Value::Null);
    }
    run_db(shared, vec!["db".into(), "update".into()], "db.updated.body", "db.failed.body");
    Ok(Value::Null)
}

fn db_import(shared: &Arc<Shared>) -> Result<Value> {
    let mut dialog = rfd::FileDialog::new().set_title(t("pick.lists"));
    if let Some(d) =
        std::env::var_os("USERPROFILE").map(|p| std::path::PathBuf::from(p).join("Downloads")).filter(|d| d.is_dir())
    {
        dialog = dialog.set_directory(d);
    }
    let Some(folder) = dialog.pick_folder() else { return Ok(Value::Null) };
    if DB_UPDATING.swap(true, Ordering::SeqCst) {
        return Ok(Value::Null);
    }
    let args = vec!["db".into(), "import".into(), folder.display().to_string()];
    run_db(shared, args, "db.lists.done", "db.lists.failed");
    Ok(json!(true))
}

fn run_db(shared: &Arc<Shared>, args: Vec<String>, done: &'static str, failed: &'static str) {
    let s = Arc::clone(shared);
    thread::spawn(move || {
        background_thread();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let result = run_cli_admin(&s, &args);
        DB_UPDATING.store(false, Ordering::SeqCst);
        let (ok, text) = match result {
            Ok(_) => (true, t(done).to_string()),
            Err(e) => (false, tf(failed, &[("error", &format!("{e:#}"))])),
        };
        s.push(json!({ "type": "db", "ok": ok, "text": text }));
        if !s.window_open.load(Ordering::SeqCst) && !ok {
            s.send(AppEvent::Notify { title: t("db.failed").into(), body: text, alert: true });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_json_after_other_output() {
        assert_eq!(first_json("note: x\n{\"a\": 1}\ntrailing"), Some(json!({ "a": 1 })));
        assert_eq!(first_json("[1, 2]"), Some(json!([1, 2])));
        assert_eq!(first_json("no json here"), None);
    }
}
