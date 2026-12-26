use super::{features, updater, AppEvent, Shared};
use anyhow::{bail, Context, Result};
use dwarpal::alerts;
use dwarpal::config::{Config, Home};
use dwarpal::detection::feeds::{self, DetectionConfig};
use dwarpal::detection::location::NEEDED_BYTES;
use dwarpal::detection::scanner::{Scanner, Verdict};
use dwarpal::devguard::{git, DevGuard};
use dwarpal::dns::{self, PROVIDERS};
use dwarpal::firewall::{FirewallState, LAYER_NAMES};
use dwarpal::platform::{autostart, browsers, process_alive, service, stop_processes_running, terminate};
use dwarpal::protection::lock;
use dwarpal::protection::quarantine::Quarantine;
use dwarpal::protection::vault::Vault;
use dwarpal::report;
use dwarpal::util::{normalize, read_pid};
use dwarpal::web::WebState;
use dwarpal_ui::text::{t, tf};
use dwarpal_ui::win::{
    quote, reveal, run_elevated, run_entry, run_hidden, run_hidden_with_input, set_run_entry, sibling,
};
use rayon::prelude::*;
use serde_json::{json, Value};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const RUN_ENTRY: &str = "Dwarpal";
pub const EXIT_NEEDS_ADMIN: i32 = 5;
const CLOUD_ONLY: u32 = 0x0040_0000 | 0x0004_0000 | 0x0000_1000;

pub const SETTINGS: &[(&str, &str)] = &[
    ("auto_quarantine", "/auto_quarantine"),
    ("defender_check", "/defender_check"),
    ("game_mode", "/performance/game_mode"),
    ("background_priority", "/performance/background_priority"),
    ("osv_lookup", "/dev/osv_lookup"),
    ("tripwire.enabled", "/tripwire/enabled"),
    ("stealer.enabled", "/stealer/enabled"),
    ("stealer.kill", "/stealer/kill"),
    ("traps.enabled", "/traps/enabled"),
    ("behavior.enabled", "/behavior/enabled"),
    ("scripts.enabled", "/scripts/enabled"),
    ("behavior.launch_guard", "/behavior/launch_guard"),
    ("runguard.enabled", "/runguard/enabled"),
    ("persistence.enabled", "/persistence/enabled"),
    ("usb.enabled", "/usb/enabled"),
    ("usb.scan_on_insert", "/usb/scan_on_insert"),
    ("usb.repair", "/usb/repair"),
    ("keyboard.enabled", "/keyboard/enabled"),
    ("network.enabled", "/network/enabled"),
    ("privacy.enabled", "/privacy/enabled"),
    ("privacy.alert_on", "/privacy/alert_on"),
    ("clipboard.enabled", "/clipboard/enabled"),
    ("clipboard.kill", "/clipboard/kill"),
    ("remote.enabled", "/remote/enabled"),
    ("remote.alert_on_session", "/remote/alert_on_session"),
    ("remote.banking_alert", "/remote/banking_alert"),
    ("extensions.enabled", "/extensions/enabled"),
    ("pup.enabled", "/pup/enabled"),
    ("idle_scan.enabled", "/idle_scan/enabled"),
    ("idle_scan.require_ac_power", "/idle_scan/require_ac_power"),
    ("snapshots.enabled", "/snapshots/enabled"),
    ("secrets.enabled", "/secrets/enabled"),
    ("secrets.block_commits", "/secrets/block_commits"),
    ("typosquat.enabled", "/typosquat/enabled"),
    ("detection.hashes", "/detection/hashes"),
    ("detection.yara", "/detection/yara"),
    ("detection.virusshare", "/detection/virusshare"),
    ("links.check_clipboard", "/links/check_clipboard"),
    ("netwatch.enabled", "/netwatch/enabled"),
    ("panic.minutes", "/panic/minutes"),
    ("weekly.enabled", "/weekly/enabled"),
    ("file_checks.office", "/file_checks/office"),
    ("file_checks.android", "/file_checks/android"),
];

const ENGINE_SETTINGS: &[&str] = &["auto_quarantine", "defender_check", "game_mode", "background_priority"];

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    let home = &shared.home;
    match cmd {
        "status" => Ok(status(shared, true)),
        "alerts.list" => {
            let mut list = alerts::recent(home, 400);
            list.reverse();
            Ok(json!(list))
        }
        "alerts.seen" => {
            shared.mark_seen();
            Ok(Value::Null)
        }
        "alerts.clear" => {
            alerts::clear(home)?;
            shared.reset_counts();
            Ok(Value::Null)
        }
        "quarantine.list" => quarantine_list(home),
        "quarantine.delete" => quarantine_delete(shared, str_arg(args, "id")?),
        "quarantine.deleteAll" => {
            let ids: Vec<String> =
                quarantine_entries(home)?.iter().filter_map(|e| e["id"].as_str().map(str::to_string)).collect();
            for id in &ids {
                quarantine_delete(shared, id)?;
            }
            Ok(json!(ids.len()))
        }
        "quarantine.restore" => restore(shared, str_arg(args, "id")?, args["trust"].as_bool().unwrap_or(false)),
        "report.falseAlarm" => {
            let id = str_arg(args, "id")?;
            let entry = Quarantine::new(home)
                .list()?
                .into_iter()
                .find(|e| e.id == id)
                .with_context(|| t("quarantine.gone").to_string())?;
            Ok(json!(report::false_alarm(home, &entry)))
        }
        "report.problem" => Ok(json!(report::problem(home))),
        "report.open" => {
            let form = match str_arg(args, "kind")? {
                "false-alarm" => report::FALSE_ALARM_FORM,
                _ => report::PROBLEM_FORM,
            };
            dwarpal_ui::win::open_uri(&format!("{}{form}", report::NEW_ISSUE))?;
            Ok(Value::Null)
        }
        "trusted.remove" => {
            let sha = str_arg(args, "sha")?;
            let mut cfg = home.load_config()?;
            let before = cfg.trusted.len();
            cfg.trusted.retain(|h| !h.eq_ignore_ascii_case(sha));
            let changed = cfg.trusted.len() != before;
            if changed {
                save_config(shared, &cfg)?;
            }
            Ok(json!(changed))
        }
        "scan.start" => scan_start(shared, args),
        "scan.cancel" => {
            shared.cancel.store(true, Ordering::SeqCst);
            Ok(Value::Null)
        }
        "scan.quarantine" => {
            let path = PathBuf::from(str_arg(args, "path")?);
            let threat = args["threat"].as_str().unwrap_or("Suspicious file").to_string();
            Ok(json!(neutralize(home, &path, &threat)))
        }
        "protection.start" => start_protection(shared),
        "protection.stop" => {
            run_cli_admin(shared, &["stop"])?;
            Ok(Value::Null)
        }
        "settings.set" => set_setting(shared, str_arg(args, "key")?, &args["value"]),
        "folders.add" => folders_add(shared, str_arg(args, "kind")?),
        "folders.remove" => folders_remove(shared, str_arg(args, "kind")?, str_arg(args, "path")?),
        "autostart.set" => set_autostart(shared, args["on"].as_bool().unwrap_or(false)),
        "firewall.set" => {
            let on = args["on"].as_bool().unwrap_or(false);
            let out = run_admin(shared, &["firewall", if on { "enable" } else { "disable" }])?;
            Ok(json!(out.trim()))
        }
        "dns.overview" => Ok(dns_overview(home)),
        "dns.set" => {
            let target = str_arg(args, "target")?.to_string();
            let mut cli = vec!["dns", "set", target.as_str()];
            if args["doh"].as_bool().unwrap_or(false) {
                cli.push("--doh");
            }
            let out = run_admin(shared, &cli)?;
            Ok(json!(out.trim()))
        }
        "dns.reset" => Ok(json!(run_admin(shared, &["dns", "reset"])?.trim())),
        "dns.unlock" => Ok(json!(run_cli_admin(shared, &["dns", "unlock"])?.trim())),
        "dns.test" => Ok(dns_test()),
        "web.set" => {
            let on = args["on"].as_bool().unwrap_or(false);
            Ok(json!(run_admin(shared, &["web", if on { "enable" } else { "disable" }])?.trim()))
        }
        "web.update" => Ok(json!(run_admin(shared, &["web", "update"])?.trim())),
        "dev.globalHooks" => {
            let on = args["on"].as_bool().unwrap_or(false);
            let verb = if on { "install" } else { "uninstall" };
            let out = run_cli(shared, &["dev", "hooks", verb, "--global"])?;
            slow_status_changed();
            if let Ok(mut st) = shared.state.lock() {
                st.global_hooks = Some(on);
            }
            Ok(json!(out.trim()))
        }
        "dev.add" => {
            let Some(dir) = pick_folder(t("pick.project")) else { return Ok(Value::Null) };
            let dir = dir.display().to_string();
            Ok(json!(run_cli_admin(shared, &["dev", "project", "add", dir.as_str()])?.trim()))
        }
        "dev.remove" => {
            let dir = str_arg(args, "path")?.to_string();
            Ok(json!(run_cli_admin(shared, &["dev", "project", "remove", dir.as_str()])?.trim()))
        }
        "dev.scan" => dev_scan(home, Path::new(str_arg(args, "path")?)),
        "pickFolder" => Ok(json!(pick_folder(t("pick.scan")).map(|p| p.display().to_string()))),
        "reveal" => {
            reveal(Path::new(str_arg(args, "path")?));
            Ok(Value::Null)
        }
        "update.status" => Ok(updater::status(shared)),
        "update.check" => updater::check(shared, true),
        "update.install" => updater::install(shared),
        "update.setAuto" => {
            let on = args["on"].as_bool().unwrap_or(true);
            if !on {
                super::lock::confirm(shared)?;
            }
            Ok(updater::set_auto(shared, on))
        }
        "db.location" => Ok(db_location(home)),
        "db.pick" => Ok(db_pick(home)),
        "db.setLocation" => db_set_location(shared, Path::new(str_arg(args, "path")?)),
        "db.confirm" => db_confirm(shared, args["path"].as_str().map(PathBuf::from)),
        c if c.starts_with("remote.") => super::remote::handle(shared, c, args),
        c if c.starts_with("net.") || c.starts_with("panic.") => super::net::handle(shared, c, args),
        c if c.starts_with("links.") => super::links::handle(shared, c, args),
        c if c.starts_with("lock.") => super::lock::handle(shared, c),
        c if c.starts_with("weekly.") => super::weekly::handle(shared, c),
        c if c.starts_with("pwned.") => super::pwned::handle(shared, c, args),
        _ => features::handle(shared, cmd, args),
    }
}

pub fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args[key].as_str().with_context(|| format!("missing `{key}`"))
}

fn quarantine_count(home: &Home) -> usize {
    Quarantine::new(home)
        .dirs()
        .into_iter()
        .map(|(_, dir)| {
            fs::read_dir(dir)
                .map(|d| d.filter_map(|e| e.ok()).filter(|e| e.path().extension().is_some_and(|x| x == "json")).count())
                .unwrap_or(0)
        })
        .sum()
}

pub fn autostart_on() -> bool {
    autostart::is_enabled() && run_entry(RUN_ENTRY).is_some()
}

pub fn settings_of(cfg: &Config) -> Value {
    let v = serde_json::to_value(cfg).unwrap_or_default();
    let map: serde_json::Map<String, Value> = SETTINGS
        .iter()
        .map(|(key, pointer)| (key.to_string(), v.pointer(pointer).cloned().unwrap_or(Value::Null)))
        .collect();
    Value::Object(map)
}

static SLOW_GENERATION: AtomicUsize = AtomicUsize::new(0);
static SLOW_REFRESH: AtomicBool = AtomicBool::new(false);

pub fn slow_status_changed() {
    SLOW_GENERATION.fetch_add(1, Ordering::AcqRel);
}

fn store_slow_status(shared: &Shared) {
    let generation = SLOW_GENERATION.load(Ordering::Acquire);
    let (on, hooks) = thread::scope(|scope| {
        let hooks = scope.spawn(git::global_hooks_installed);
        (autostart_on(), hooks.join().unwrap_or(false))
    });
    if SLOW_GENERATION.load(Ordering::Acquire) != generation {
        return;
    }
    if let Ok(mut st) = shared.state.lock() {
        st.autostart = Some(on);
        st.global_hooks = Some(hooks);
    }
}

struct RefreshDone;

impl Drop for RefreshDone {
    fn drop(&mut self) {
        SLOW_REFRESH.store(false, Ordering::Release);
    }
}

fn refresh_slow_status(shared: &Arc<Shared>) {
    if SLOW_REFRESH.swap(true, Ordering::AcqRel) {
        return;
    }
    let shared = Arc::clone(shared);
    let spawned = thread::Builder::new().spawn(move || {
        let _done = RefreshDone;
        background_thread();
        store_slow_status(&shared);
    });
    if spawned.is_err() {
        SLOW_REFRESH.store(false, Ordering::Release);
    }
}

pub fn warm_status(shared: &Arc<Shared>, delay: Duration) {
    let shared = Arc::clone(shared);
    thread::spawn(move || {
        if !delay.is_zero() {
            background_thread();
            thread::sleep(delay);
        }
        store_slow_status(&shared);
    });
}

pub fn service_info() -> Value {
    match service::query() {
        Some(s) => json!({
            "installed": true,
            "state": s.state.label(),
            "running": s.state == service::State::Running,
            "automatic": s.automatic,
            "hardened": s.hardened.unwrap_or(false),
        }),
        None => {
            json!({ "installed": false, "state": Value::Null, "running": false, "automatic": Value::Null, "hardened": false })
        }
    }
}

pub fn status(shared: &Arc<Shared>, full: bool) -> Value {
    let home = &shared.home;
    let cfg = home.load_config().unwrap_or_default();
    let running = service::protection_running(home);
    let svc = service_info();
    let fw = FirewallState::load(home);
    if full {
        let cached = shared.state.lock().map(|s| s.autostart.is_some() && s.global_hooks.is_some()).unwrap_or(false);
        if cached {
            refresh_slow_status(shared);
        } else {
            store_slow_status(shared);
        }
    }
    let (unseen, threats, healed, gaming, autostart, global_hooks) = shared
        .state
        .lock()
        .map(|s| (s.unseen, s.threats, s.healed, s.gaming, s.autostart, s.global_hooks.unwrap_or(false)))
        .unwrap_or_default();
    let web_state = WebState::load(home);
    let mut v = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "running": running,
        "service": svc,
        "hardened": home.is_hardened() || svc["hardened"].as_bool().unwrap_or(false),
        "gaming": gaming,
        "unseen": unseen,
        "threats": threats,
        "healed": healed,
        "quarantined": quarantine_count(home),
        "autostart": autostart,
        "settings": settings_of(&cfg),
        "watch": cfg.watch_paths,
        "projects": cfg.dev.projects,
        "trusted": cfg.trusted,
        "firewall": {
            "enabled": cfg.firewall.enabled,
            "layer": fw.layer,
            "layerName": LAYER_NAMES.get(fw.layer as usize).copied().unwrap_or("Unknown"),
            "maxLayer": cfg.firewall.max_layer,
            "tamperEvents": fw.tamper_events,
        },
        "dns": {
            "label": cfg.dns.label,
            "servers": cfg.dns.v4,
            "locked": cfg.dns.locked,
            "doh": cfg.dns.doh.is_some(),
        },
        "home": home.root,
        "globalHooks": global_hooks,
        "web": {
            "enabled": cfg.web.enabled,
            "domains": web_state.domains,
            "updated": web_state.updated,
            "repairs": web_state.repairs,
        },
    });
    v["remote"] = dwarpal::protection::remote::summary(home);
    v["panic"] = json!(dwarpal::firewall::panic::summary(home, cfg.panic.minutes));
    v["lock"] = super::lock::status(home);
    if full {
        let (roots, files) = Vault::new(home, &cfg).load().map(|m| (m.roots, m.files.len())).unwrap_or_default();
        v["protected"] = json!({ "roots": roots, "files": files });
        v["browsers"] = json!(if cfg.web.watch_browser_downloads { browsers::download_dirs() } else { vec![] });
        v["shields"] = features::shields(home, &cfg);
    }
    v
}

fn cli_exe(home: &Home) -> Result<PathBuf> {
    if let Some(p) = sibling("dwarpal.exe") {
        return Ok(p);
    }
    let installed = home.installed_exe();
    if installed.is_file() {
        return Ok(installed);
    }
    bail!("{}", t("cli.missing"))
}

fn full_args(home: &Home, args: &[&str]) -> Vec<String> {
    let mut v = home.cli_args();
    v.extend(args.iter().map(|s| s.to_string()));
    v
}

pub fn clean_error(out: &str) -> String {
    let text = out.trim();
    let line = text.lines().rev().find(|l| l.trim_start().starts_with("error:")).unwrap_or(text);
    line.trim_start().trim_start_matches("error:").trim().to_string()
}

fn failure(code: i32, out: &str) -> anyhow::Error {
    let msg = clean_error(out);
    if msg.is_empty() {
        anyhow::anyhow!("{}", tf("cli.failed", &[("code", &code.to_string())]))
    } else {
        anyhow::anyhow!("{msg}")
    }
}

pub fn run_cli_code(shared: &Shared, args: &[&str]) -> Result<(i32, String)> {
    let exe = cli_exe(&shared.home)?;
    let done = match lock::payload() {
        Some(pin) => {
            let mut with_pin = vec!["--pin-stdin"];
            with_pin.extend(args);
            run_hidden_with_input(&exe, &full_args(&shared.home, &with_pin), pin.as_bytes())?
        }
        None => run_hidden(&exe, &full_args(&shared.home, args))?,
    };
    super::lock::answer(done)
}

pub fn run_admin_code(shared: &Shared, args: &[&str]) -> Result<(i32, String)> {
    let exe = cli_exe(&shared.home)?;
    let owner = shared.hwnd.load(Ordering::SeqCst);
    super::lock::before_admin(shared, args)?;
    let handoff = match lock::payload() {
        Some(pin) => Some(lock::pass::Handoff::start(&pin)?),
        None => None,
    };
    let mut with_pin: Vec<&str> = Vec::new();
    if let Some(h) = &handoff {
        with_pin.extend(["--pin-token", h.token()]);
    }
    with_pin.extend(args);
    super::lock::answer(run_elevated(&exe, &full_args(&shared.home, &with_pin), owner)?)
}

pub fn run_cli(shared: &Shared, args: &[&str]) -> Result<String> {
    let (code, out) = run_cli_code(shared, args)?;
    if code != 0 {
        return Err(failure(code, &out));
    }
    Ok(out)
}

pub fn run_admin(shared: &Shared, args: &[&str]) -> Result<String> {
    let (code, out) = run_admin_code(shared, args)?;
    if code != 0 {
        return Err(failure(code, &out));
    }
    Ok(out)
}

pub fn run_cli_admin(shared: &Shared, args: &[&str]) -> Result<String> {
    let (code, out) = run_cli_code(shared, args)?;
    match code {
        0 => Ok(out),
        EXIT_NEEDS_ADMIN => run_admin(shared, args),
        _ => Err(failure(code, &out)),
    }
}

pub fn config_needs_admin(e: &anyhow::Error) -> bool {
    dwarpal::config::needs_admin(e) || dwarpal::config::permission_denied(e) || access_denied(&format!("{e:#}"))
}

pub fn save_config(shared: &Shared, cfg: &Config) -> Result<()> {
    match lock::check_config(&shared.home, cfg) {
        Err(e) if lock::refusal(&e).is_none() && config_needs_admin(&e) => return apply_config_elevated(shared, cfg),
        checked => checked?,
    }
    if !shared.home.can_write_secure() {
        return apply_config_elevated(shared, cfg);
    }
    match shared.home.save_config(cfg) {
        Ok(()) => Ok(()),
        Err(e) if config_needs_admin(&e) => apply_config_elevated(shared, cfg),
        Err(e) => Err(e),
    }
}

fn apply_config_elevated(shared: &Shared, cfg: &Config) -> Result<()> {
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let file = std::env::temp_dir().join(format!("dwarpal-config-{}-{stamp}.json", std::process::id()));
    let data = serde_json::to_vec_pretty(cfg)?;
    let hash = dwarpal::util::sha256_bytes(&data);
    fs::write(&file, &data)?;
    let target = file.display().to_string();
    let result = run_admin_code(shared, &["config", "apply", target.as_str(), "--sha256", hash.as_str(), "--json"]);
    let _ = fs::remove_file(&file);
    let (code, out) = result?;
    applied(code, &out)
}

fn applied(code: i32, out: &str) -> Result<()> {
    let reply = features::first_json(out).unwrap_or(Value::Null);
    if code == 0 && reply["applied"].as_bool().unwrap_or(true) {
        return Ok(());
    }
    if code == EXIT_NEEDS_ADMIN {
        bail!("{}", t("admin.needed"));
    }
    match reply["error"].as_str() {
        Some(e) if !e.is_empty() => bail!("{e}"),
        _ => Err(failure(code, out)),
    }
}

fn start_protection(shared: &Shared) -> Result<Value> {
    let cfg = shared.home.load_config().unwrap_or_default();
    if service::query().is_none() && (cfg.firewall.enabled || cfg.dns.locked) {
        run_admin(shared, &["start", "--background"])?;
    } else {
        run_cli_admin(shared, &["start", "--background"])?;
    }
    Ok(Value::Null)
}

fn restart_engine(home: &Home) {
    if home.is_hardened() || service::query().is_some() {
        return;
    }
    if let Some(pid) = read_pid(&home.engine_pid_file()).filter(|p| process_alive(*p)) {
        terminate(pid);
    }
}

pub fn apply_setting(cfg: &Config, key: &str, value: &Value) -> Result<Config> {
    let pointer = SETTINGS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, p)| *p)
        .with_context(|| format!("unknown setting `{key}`"))?;
    let mut v = serde_json::to_value(cfg)?;
    let slot = v.pointer_mut(pointer).with_context(|| format!("unknown setting `{key}`"))?;
    let same_kind = matches!(
        (&*slot, value),
        (Value::Bool(_), Value::Bool(_)) | (Value::String(_), Value::String(_)) | (Value::Number(_), Value::Number(_))
    );
    if !same_kind {
        bail!("wrong value for `{key}`");
    }
    *slot = value.clone();
    serde_json::from_value(v).with_context(|| format!("wrong value for `{key}`"))
}

fn set_setting(shared: &Shared, key: &str, value: &Value) -> Result<Value> {
    let home = &shared.home;
    let cfg = apply_setting(&home.load_config()?, key, value)?;
    save_config(shared, &cfg)?;
    if ENGINE_SETTINGS.contains(&key) && service::query().is_none() {
        restart_engine(home);
    }
    Ok(settings_of(&cfg))
}

fn pick_folder(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_folder()
}

fn folders_add(shared: &Shared, kind: &str) -> Result<Value> {
    let home = &shared.home;
    let title = if kind == "protect" { t("pick.protect") } else { t("pick.watch") };
    let Some(dir) = pick_folder(title) else { return Ok(Value::Null) };
    let dir = normalize(&dir);
    let mut cfg = home.load_config()?;
    match kind {
        "watch" => {
            if !cfg.watch_paths.iter().any(|p| normalize(p) == dir) {
                cfg.watch_paths.push(dir.clone());
                save_config(shared, &cfg)?;
            }
            Ok(json!({ "path": dir }))
        }
        "protect" => {
            if home.contains(&dir) {
                bail!("{}", t("location.own"));
            }
            let vault = Vault::new(home, &cfg);
            if vault.load().is_ok_and(|m| m.roots.contains(&dir)) {
                super::lock::confirm(shared)?;
            }
            let scanner = Scanner::new(home, &cfg)?;
            let report = vault.protect(&dir, &scanner)?;
            Ok(json!({
                "path": dir,
                "files": report.files,
                "bytes": report.bytes,
                "refused": report.refused.iter().map(|(p, why)| json!({ "path": p, "why": why })).collect::<Vec<_>>(),
            }))
        }
        _ => bail!("unknown folder kind `{kind}`"),
    }
}

fn folders_remove(shared: &Shared, kind: &str, path: &str) -> Result<Value> {
    let home = &shared.home;
    let target = normalize(Path::new(path));
    let mut cfg = home.load_config()?;
    match kind {
        "watch" => {
            cfg.watch_paths.retain(|p| normalize(p) != target && p.as_path() != Path::new(path));
            save_config(shared, &cfg)?;
            Ok(Value::Null)
        }
        "protect" => {
            super::lock::confirm(shared)?;
            Ok(json!(Vault::new(home, &cfg).unprotect(Path::new(path))?))
        }
        _ => bail!("unknown folder kind `{kind}`"),
    }
}

fn set_autostart(shared: &Shared, on: bool) -> Result<Value> {
    if on {
        let ui = std::env::current_exe()?;
        run_admin(shared, &["autostart", "enable"])?;
        set_run_entry(RUN_ENTRY, Some(&format!("{} --tray", quote(&ui.display().to_string()))))?;
    } else {
        if autostart::is_enabled() {
            run_admin(shared, &["autostart", "disable"])?;
        } else {
            super::lock::confirm(shared)?;
        }
        set_run_entry(RUN_ENTRY, None)?;
    }
    slow_status_changed();
    if let Ok(mut st) = shared.state.lock() {
        st.autostart = Some(on);
    }
    Ok(json!(on))
}

fn quarantine_entries(home: &Home) -> Result<Vec<Value>> {
    let list = Quarantine::new(home).list()?;
    Ok(list.into_iter().rev().map(|e| serde_json::to_value(e).unwrap_or_default()).collect())
}

fn quarantine_list(home: &Home) -> Result<Value> {
    Ok(json!(quarantine_entries(home)?))
}

fn find_entry(home: &Home, id: &str) -> Result<Value> {
    quarantine_entries(home)?
        .into_iter()
        .find(|e| e["id"].as_str() == Some(id))
        .with_context(|| t("quarantine.gone").to_string())
}

fn secure_store(entry: &Value) -> bool {
    entry["needs_admin"].as_bool().unwrap_or(false)
        || entry["store"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("protected") || s.eq_ignore_ascii_case("secure"))
}

fn quarantine_delete(shared: &Shared, id: &str) -> Result<Value> {
    let entry = find_entry(&shared.home, id)?;
    if secure_store(&entry) {
        run_admin(shared, &["quarantine", "delete", id])?;
        return Ok(Value::Null);
    }
    match Quarantine::new(&shared.home).delete(id) {
        Ok(_) => Ok(Value::Null),
        Err(e) if !config_needs_admin(&e) => Err(e),
        Err(_) => {
            run_cli_admin(shared, &["quarantine", "delete", id])?;
            Ok(Value::Null)
        }
    }
}

fn restore(shared: &Shared, id: &str, trust: bool) -> Result<Value> {
    let home = &shared.home;
    let entry = find_entry(home, id)?;
    let original = PathBuf::from(entry["original_path"].as_str().unwrap_or_default());
    if original.exists() {
        bail!("{}", tf("quarantine.exists", &[("path", &original.display().to_string())]));
    }
    let via_cli = |shared: &Shared, elevated: bool| -> Result<Value> {
        let mut args = vec!["quarantine", "restore", id];
        if trust {
            args.push("--trust");
        }
        if elevated {
            run_admin(shared, &args)?;
        } else {
            run_cli_admin(shared, &args)?;
        }
        Ok(json!({ "path": original, "trusted": trust }))
    };
    if secure_store(&entry) {
        return via_cli(shared, true);
    }
    if lock::applies(home) {
        return via_cli(shared, false);
    }
    if trust {
        let mut cfg = home.load_config()?;
        let sha = entry["sha256"].as_str().unwrap_or_default().to_lowercase();
        if !sha.is_empty() && !cfg.trusted.contains(&sha) {
            cfg.trusted.push(sha);
            save_config(shared, &cfg)?;
        }
    }
    match Quarantine::new(home).restore(id, false) {
        Ok(restored) => Ok(json!({ "path": restored.original_path, "trusted": trust })),
        Err(e) if config_needs_admin(&e) => via_cli(shared, false),
        Err(e) => Err(e),
    }
}

pub fn neutralize(home: &Home, path: &Path, threat: &str) -> Value {
    let killed = stop_processes_running(path);
    match Quarantine::new(home).isolate(path, threat) {
        Ok(q) => {
            let mut detail = format!("{threat} quarantined");
            if !killed.is_empty() {
                detail.push_str(&format!(", stopped {} running process(es)", killed.len()));
            }
            alerts::record_kind(home, "threat", "critical", &path.display().to_string(), &detail, Some(&q.id));
            json!({ "action": "quarantined", "id": q.id, "killed": killed.len() })
        }
        Err(e) => json!({ "action": "failed", "error": format!("{e:#}") }),
    }
}

fn scan_targets(args: &Value) -> Result<Vec<PathBuf>> {
    match args["kind"].as_str().unwrap_or("quick") {
        "custom" => {
            let p = PathBuf::from(str_arg(args, "path")?);
            if !p.exists() {
                bail!("{}", tf("scan.missing", &[("path", &p.display().to_string())]));
            }
            Ok(vec![p])
        }
        _ => {
            let mut v: Vec<PathBuf> =
                [dirs::download_dir(), dirs::desktop_dir(), Some(std::env::temp_dir())].into_iter().flatten().collect();
            v.extend(browsers::download_dirs().into_iter().map(|b| b.path));
            if let Some(roaming) = dirs::config_dir() {
                v.push(roaming.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
            }
            v.retain(|p| p.is_dir());
            v.dedup();
            Ok(v)
        }
    }
}

pub fn background_thread() {
    dwarpal::platform::perf::enter_thread_background();
}

fn scan_start(shared: &Arc<Shared>, args: &Value) -> Result<Value> {
    if shared.scanning.swap(true, Ordering::SeqCst) {
        bail!("{}", t("scan.busy"));
    }
    let targets = match scan_targets(args) {
        Ok(t) => t,
        Err(e) => {
            shared.scanning.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    shared.cancel.store(false, Ordering::SeqCst);
    let shared = Arc::clone(shared);
    let label: Vec<String> = targets.iter().map(|p| p.display().to_string()).collect();
    thread::spawn(move || {
        background_thread();
        let result = run_scan(&shared, &targets);
        shared.scanning.store(false, Ordering::SeqCst);
        if let Err(e) = result {
            shared.push(json!({ "type": "scan", "phase": "error", "error": format!("{e:#}") }));
        }
    });
    Ok(json!({ "targets": label }))
}

fn run_scan(shared: &Shared, targets: &[PathBuf]) -> Result<()> {
    let home = &shared.home;
    let cfg: Config = home.load_config()?;
    let scanner = Scanner::new(home, &cfg)?;
    scanner.content().warm();
    let started = Instant::now();
    shared.push(json!({ "type": "scan", "phase": "walking" }));
    let mut files: Vec<PathBuf> = Vec::new();
    for t in targets {
        if shared.cancel.load(Ordering::SeqCst) {
            break;
        }
        files.extend(
            scanner
                .files_under(t)
                .into_iter()
                .filter(|p| fs::metadata(p).map(|m| m.file_attributes() & CLOUD_ONLY == 0).unwrap_or(false)),
        );
    }
    let total = files.len();
    let done = AtomicUsize::new(0);
    let found: Mutex<Vec<Value>> = Mutex::new(Vec::new());
    let last_push = Mutex::new(Instant::now() - Duration::from_secs(1));
    let threads = (thread::available_parallelism().map(|n| n.get()).unwrap_or(2) / 2).max(1);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).start_handler(|_| background_thread()).build()?;
    pool.install(|| {
        files.par_iter().for_each(|path| {
            if shared.cancel.load(Ordering::SeqCst) {
                return;
            }
            let verdict = scanner.scan_file(path);
            let n = done.fetch_add(1, Ordering::Relaxed) + 1;
            let hit = match verdict {
                Ok(Verdict::Malicious { threat }) => {
                    let outcome = if cfg.auto_quarantine {
                        neutralize(home, path, &threat)
                    } else {
                        alerts::record_kind(
                            home,
                            "threat",
                            "critical",
                            &path.display().to_string(),
                            &format!("{threat} found by a manual scan"),
                            None,
                        );
                        json!({ "action": "detected" })
                    };
                    Some(json!({ "path": path, "kind": "malicious", "threat": threat, "outcome": outcome }))
                }
                Ok(Verdict::Suspicious { score, reasons }) => Some(json!({
                    "path": path, "kind": "suspicious", "score": score, "reasons": reasons,
                    "outcome": { "action": "detected" }
                })),
                _ => None,
            };
            if let Some(h) = hit {
                if let Ok(mut f) = found.lock() {
                    f.push(h);
                }
            }
            if let Ok(mut last) = last_push.try_lock() {
                if last.elapsed() >= Duration::from_millis(120) {
                    *last = Instant::now();
                    let count = found.lock().map(|f| f.len()).unwrap_or(0);
                    shared.push(json!({
                        "type": "scan", "phase": "scanning", "done": n, "total": total,
                        "current": path, "found": count
                    }));
                }
            }
        });
    });
    let results = found.into_inner().unwrap_or_default();
    let cancelled = shared.cancel.load(Ordering::SeqCst);
    shared.push(json!({
        "type": "scan",
        "phase": if cancelled { "cancelled" } else { "done" },
        "done": done.load(Ordering::Relaxed),
        "total": total,
        "found": results.len(),
        "results": results,
        "seconds": started.elapsed().as_secs_f32(),
    }));
    Ok(())
}

fn dns_overview(home: &Home) -> Value {
    let cfg = home.load_config().unwrap_or_default();
    let providers: Vec<Value> = PROVIDERS
        .iter()
        .map(|p| json!({ "id": p.id, "name": p.name, "description": p.description, "v4": p.v4, "v6": p.v6 }))
        .collect();
    let adapters: Vec<Value> = dns::adapters()
        .into_iter()
        .filter(|a| a.is_internet())
        .map(|a| {
            let current = dns::provider_for(&a.dns).map(|p| p.id);
            json!({ "name": a.name, "description": a.description, "dns": a.dns, "provider": current })
        })
        .collect();
    json!({
        "providers": providers,
        "adapters": adapters,
        "managed": { "label": cfg.dns.label, "servers": cfg.dns.v4, "locked": cfg.dns.locked, "doh": cfg.dns.doh.is_some() },
    })
}

fn dns_test() -> Value {
    let handles: Vec<_> = PROVIDERS
        .iter()
        .filter_map(|p| p.v4[0].parse().ok().map(|ip| (p.id, ip)))
        .map(|(id, ip)| thread::spawn(move || (id, dns::best_latency(ip, 2).map(|d| d.as_millis() as u64))))
        .collect();
    let mut out = serde_json::Map::new();
    for h in handles {
        if let Ok((id, ms)) = h.join() {
            out.insert(id.to_string(), json!(ms));
        }
    }
    Value::Object(out)
}

fn dev_scan(home: &Home, path: &Path) -> Result<Value> {
    let cfg = home.load_config()?;
    let guard = DevGuard::new(home, &cfg, !cfg.dev.osv_lookup)?;
    let started = Instant::now();
    let mut report = guard.scan_project(path);
    report.sort();
    let mut v = serde_json::to_value(&report)?;
    v["seconds"] = json!(started.elapsed().as_secs_f32());
    v["critical"] = json!(report.critical());
    v["warnings"] = json!(report.warnings());
    Ok(v)
}

pub fn quick_toggle(shared: &Arc<Shared>) {
    let shared = Arc::clone(shared);
    thread::spawn(move || {
        let running = service::protection_running(&shared.home);
        if running && lock::applies(&shared.home) {
            shared.send(AppEvent::Open(Some("protection".into())));
            let (title, body) = (t("toggle.locked").into(), t("toggle.locked.body").into());
            shared.send(AppEvent::Notify { title, body, alert: false });
            return;
        }
        let result =
            if running { run_cli_admin(&shared, &["stop"]).map(|_| Value::Null) } else { start_protection(&shared) };
        let (title, body) = match (&result, running) {
            (Ok(_), true) => (t("toggle.paused"), t("toggle.paused.body")),
            (Ok(_), false) => (t("toggle.on"), t("toggle.on.body")),
            (Err(_), _) => (t("toggle.failed"), t("toggle.failed.body")),
        };
        shared.send(AppEvent::Notify { title: title.into(), body: body.into(), alert: result.is_err() });
    });
}

const PREFERRED_FREE: u64 = 2 * 1024 * 1024 * 1024;
const DRIVE_FIXED: u32 = 3;

fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn drive_letter(p: &Path) -> Option<char> {
    let s = p.to_str()?;
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    let mut chars = s.chars();
    let letter = chars.next()?;
    (letter.is_ascii_alphabetic() && chars.next() == Some(':')).then(|| letter.to_ascii_uppercase())
}

fn drive_type(letter: char) -> u32 {
    let root = wide_path(Path::new(&format!("{letter}:\\")));
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) }
}

fn free_bytes(p: &Path) -> Option<u64> {
    let existing = p.ancestors().find(|a| a.is_dir())?;
    let w = wide_path(existing);
    let mut free = 0u64;
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            w.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

fn fixed_drives() -> Vec<(char, u64)> {
    let mask = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| (b'A' + i) as char)
        .filter(|&c| drive_type(c) == DRIVE_FIXED)
        .filter_map(|c| free_bytes(Path::new(&format!("{c}:\\"))).map(|f| (c, f)))
        .collect()
}

pub fn suggest_drive(drives: &[(char, u64)]) -> Option<char> {
    let most =
        |it: &mut dyn Iterator<Item = &(char, u64)>| it.max_by_key(|(c, f)| (*f, std::cmp::Reverse(*c))).map(|d| d.0);
    most(&mut drives.iter().filter(|(c, f)| !c.eq_ignore_ascii_case(&'C') && *f >= PREFERRED_FREE))
        .or_else(|| most(&mut drives.iter()))
}

fn suggested_db_dir(home: &Home) -> PathBuf {
    match suggest_drive(&fixed_drives()) {
        Some(c) => PathBuf::from(format!("{c}:\\Dwarpal\\db")),
        None => home.root.join("db"),
    }
}

fn with_db_folder(p: &Path) -> PathBuf {
    if p.parent().is_none() || p.as_os_str().len() <= 3 {
        p.join("Dwarpal").join("db")
    } else {
        p.to_path_buf()
    }
}

pub fn location_problem(path: &Path, kind: u32, free: Option<u64>, needed: u64) -> Option<String> {
    let text = path.to_string_lossy();
    if text.starts_with(r"\\") && !text.starts_with(r"\\?\") {
        return Some(t("location.network").into());
    }
    let Some(letter) = drive_letter(path) else {
        return Some(t("location.letter").into());
    };
    if kind != DRIVE_FIXED {
        return Some(tf("location.removable", &[("drive", &letter.to_string())]));
    }
    let lower = text.to_ascii_lowercase();
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_ascii_lowercase();
    if lower == windir || lower.starts_with(&format!("{windir}\\")) {
        return Some(t("location.windows").into());
    }
    match free {
        Some(f) if f < needed.saturating_mul(2) => Some(tf(
            "location.space",
            &[
                ("drive", &letter.to_string()),
                ("free", &human_bytes(f)),
                ("needed", &human_bytes(needed)),
                ("twice", &human_bytes(needed.saturating_mul(2))),
            ],
        )),
        None => Some(tf("location.unknown", &[("drive", &letter.to_string())])),
        _ => None,
    }
}

fn human_bytes(n: u64) -> String {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if n as f64 >= GB {
        format!("{:.1} GB", n as f64 / GB)
    } else {
        format!("{} MB", n / (1024 * 1024))
    }
}

fn dir_size(dir: &Path, depth: usize) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else { return 0 };
    rd.filter_map(|e| e.ok())
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() && depth < 8 => dir_size(&e.path(), depth + 1),
            Ok(t) if t.is_file() => e.metadata().map(|m| m.len()).unwrap_or(0),
            _ => 0,
        })
        .sum()
}

fn detection(home: &Home) -> DetectionConfig {
    home.load_config().map(|c| c.detection).unwrap_or_default()
}

fn location_check(path: &Path) -> Value {
    let free = free_bytes(path);
    let kind = drive_letter(path).map(drive_type).unwrap_or(0);
    let problem = location_problem(path, kind, free, NEEDED_BYTES);
    json!({ "path": path, "free": free, "needed": NEEDED_BYTES, "ok": problem.is_none(), "problem": problem })
}

fn db_location(home: &Home) -> Value {
    let det = detection(home);
    let dir = feeds::db_dir(home, &det);
    let suggested = if det.location_confirmed || det.data_dir.is_some() { dir.clone() } else { suggested_db_dir(home) };
    json!({
        "dir": dir,
        "exists": dir.is_dir(),
        "size": dir_size(&dir, 0),
        "free": free_bytes(&dir),
        "needed": NEEDED_BYTES,
        "confirmed": det.location_confirmed,
        "suggested": location_check(&suggested),
    })
}

fn db_pick(home: &Home) -> Value {
    let start = feeds::db_dir(home, &detection(home));
    let start = start.ancestors().find(|a| a.is_dir()).map(Path::to_path_buf);
    let mut dialog = rfd::FileDialog::new().set_title(t("pick.db"));
    if let Some(s) = start {
        dialog = dialog.set_directory(s);
    }
    match dialog.pick_folder() {
        Some(p) => location_check(&with_db_folder(&p)),
        None => Value::Null,
    }
}

fn access_denied(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("access is denied")
        || m.contains("access denied")
        || m.contains("os error 5)")
        || m.contains("permission denied")
        || m.contains("administrator")
}

fn apply_location(shared: &Shared, dir: &Path) -> Result<()> {
    let target = dir.display().to_string();
    if lock::applies(&shared.home) {
        feeds::check_location(dir)?;
        return run_cli_admin(shared, &["db", "location", "--set", target.as_str()]).map(|_| ());
    }
    let local = feeds::check_location(dir).and_then(|_| feeds::relocate(&shared.home, dir));
    match local {
        Ok(()) => Ok(()),
        Err(e) if config_needs_admin(&e) => {
            run_cli_admin(shared, &["db", "location", "--set", target.as_str()])?;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn db_set_location(shared: &Shared, path: &Path) -> Result<Value> {
    let dir = with_db_folder(path);
    if let Some(problem) = location_check(&dir)["problem"].as_str() {
        bail!("{problem}");
    }
    apply_location(shared, &dir)?;
    Ok(db_location(&shared.home))
}

fn db_confirm(shared: &Arc<Shared>, path: Option<PathBuf>) -> Result<Value> {
    let home = &shared.home;
    let dir = match path {
        Some(p) => with_db_folder(&p),
        None => db_location(home)["suggested"]["path"].as_str().map(PathBuf::from).context("no folder chosen")?,
    };
    if let Some(problem) = location_check(&dir)["problem"].as_str() {
        bail!("{problem}");
    }
    apply_location(shared, &dir)?;
    let s = Arc::clone(shared);
    thread::spawn(move || {
        background_thread();
        let result = if !s.home.is_hardened() {
            let det = detection(&s.home);
            feeds::update(&s.home, &det, &mut |_| {}).map(|_| t("db.ready.body"))
        } else if service::query().is_some_and(|q| q.state == service::State::Running) {
            Ok(t("db.service.body"))
        } else {
            run_cli_admin(&s, &["db", "update"]).map(|_| t("db.ready.body"))
        };
        let (ok, text) = match result {
            Ok(body) => (true, body.to_string()),
            Err(e) => (false, tf("db.failed.body", &[("error", &format!("{e:#}"))])),
        };
        s.push(json!({ "type": "db", "ok": ok, "text": text }));
        if !s.window_open.load(Ordering::SeqCst) {
            let title = if ok { t("db.ready") } else { t("db.failed") };
            s.send(AppEvent::Notify { title: title.into(), body: text, alert: !ok });
        }
    });
    Ok(db_location(home))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn suggests_the_roomiest_non_system_drive() {
        assert_eq!(suggest_drive(&[('C', 200 * GB), ('D', 50 * GB), ('E', 80 * GB)]), Some('E'));
        assert_eq!(suggest_drive(&[('C', 200 * GB), ('D', GB)]), Some('C'));
        assert_eq!(suggest_drive(&[('C', 10 * GB)]), Some('C'));
        assert_eq!(suggest_drive(&[('C', GB), ('D', GB / 2)]), Some('C'));
        assert_eq!(suggest_drive(&[('D', 3 * GB), ('E', 3 * GB)]), Some('D'));
        assert_eq!(suggest_drive(&[]), None);
    }

    #[test]
    fn checks_database_locations() {
        let d = Path::new(r"D:\Dwarpal\db");
        assert_eq!(location_problem(d, DRIVE_FIXED, Some(10 * GB), NEEDED_BYTES), None);
        assert!(location_problem(d, DRIVE_FIXED, Some(10), NEEDED_BYTES).unwrap().contains("free"));
        assert!(location_problem(d, 2, Some(10 * GB), NEEDED_BYTES).is_some());
        assert!(location_problem(d, DRIVE_FIXED, None, NEEDED_BYTES).is_some());
        assert!(location_problem(Path::new(r"\\server\share\db"), DRIVE_FIXED, Some(10 * GB), NEEDED_BYTES).is_some());
        assert!(location_problem(Path::new("relative"), DRIVE_FIXED, Some(10 * GB), NEEDED_BYTES).is_some());
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let inside = Path::new(&windir).join("Temp");
        assert!(location_problem(&inside, DRIVE_FIXED, Some(10 * GB), NEEDED_BYTES).is_some());
    }

    #[test]
    fn applies_settings_by_key() {
        let cfg = Config::default();
        let on = apply_setting(&cfg, "tripwire.enabled", &json!(false)).unwrap();
        assert!(!on.tripwire.enabled);
        let all = apply_setting(&cfg, "privacy.alert_on", &json!("all")).unwrap();
        assert_eq!(settings_of(&all)["privacy.alert_on"], json!("all"));
        assert!(apply_setting(&cfg, "privacy.alert_on", &json!("sometimes")).is_err());
        assert!(apply_setting(&cfg, "tripwire.enabled", &json!("yes")).is_err());
        assert!(apply_setting(&cfg, "watch_paths", &json!([])).is_err());
        let s = settings_of(&cfg);
        for (key, _) in SETTINGS {
            assert!(!s[key].is_null(), "{key} has no value");
        }
    }

    #[test]
    fn recognises_permission_errors() {
        let io = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(config_needs_admin(&anyhow::Error::new(io).context("saving config")));
        assert!(config_needs_admin(&anyhow::anyhow!("writing config.json: Access is denied. (os error 5)")));
        assert!(!config_needs_admin(&anyhow::anyhow!("disk full")));
    }

    #[test]
    fn puts_drive_roots_in_a_subfolder() {
        assert_eq!(with_db_folder(Path::new(r"E:\")), PathBuf::from(r"E:\Dwarpal\db"));
        assert_eq!(with_db_folder(Path::new(r"E:\AV")), PathBuf::from(r"E:\AV"));
        assert_eq!(drive_letter(Path::new(r"e:\x")), Some('E'));
        assert_eq!(drive_letter(Path::new(r"\\?\F:\x")), Some('F'));
    }
}
