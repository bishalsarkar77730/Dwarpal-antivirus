use super::{AppEvent, Shared};
use anyhow::{bail, Context, Result};
use dwarpal::alerts;
use dwarpal::config::{Config, Home};
use dwarpal::detection::scanner::{Scanner, Verdict};
use dwarpal::devguard::{git, DevGuard};
use dwarpal::dns::{self, PROVIDERS};
use dwarpal::firewall::{FirewallState, LAYER_NAMES};
use dwarpal::platform::{autostart, browsers, process_alive, stop_processes_running, terminate};
use dwarpal::protection::quarantine::Quarantine;
use dwarpal::protection::vault::Vault;
use dwarpal::util::{normalize, read_pid};
use dwarpal::web::WebState;
use dwarpal_ui::win::{quote, reveal, run_elevated, run_entry, run_hidden, set_run_entry, sibling};
use rayon::prelude::*;
use serde_json::{json, Value};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const RUN_ENTRY: &str = "Dwarpal";
const CLOUD_ONLY: u32 = 0x0040_0000 | 0x0004_0000 | 0x0000_1000;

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
        "quarantine.list" => Ok(json!(Quarantine::new(home).list()?.into_iter().rev().collect::<Vec<_>>())),
        "quarantine.delete" => {
            Quarantine::new(home).delete(str_arg(args, "id")?)?;
            Ok(Value::Null)
        }
        "quarantine.deleteAll" => {
            let q = Quarantine::new(home);
            let entries = q.list()?;
            for e in &entries {
                q.delete(&e.id)?;
            }
            Ok(json!(entries.len()))
        }
        "quarantine.restore" => restore(home, str_arg(args, "id")?, args["trust"].as_bool().unwrap_or(false)),
        "trusted.remove" => Ok(json!(home.untrust(str_arg(args, "sha")?)?)),
        "scan.start" => scan_start(shared, args),
        "scan.cancel" => {
            shared.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(Value::Null)
        }
        "scan.quarantine" => {
            let path = PathBuf::from(str_arg(args, "path")?);
            let threat = args["threat"].as_str().unwrap_or("Suspicious file").to_string();
            Ok(json!(neutralize(home, &path, &threat)))
        }
        "protection.start" => start_protection(shared),
        "protection.stop" => {
            run_cli(shared, &["stop"])?;
            Ok(Value::Null)
        }
        "settings.set" => set_setting(shared, str_arg(args, "key")?, args["value"].as_bool().unwrap_or(false)),
        "folders.add" => folders_add(shared, str_arg(args, "kind")?),
        "folders.remove" => folders_remove(home, str_arg(args, "kind")?, str_arg(args, "path")?),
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
        "dns.unlock" => Ok(json!(run_cli(shared, &["dns", "unlock"])?.trim())),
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
            if let Ok(mut st) = shared.state.lock() {
                st.global_hooks = Some(on);
            }
            Ok(json!(out.trim()))
        }
        "dev.add" => {
            let Some(dir) = pick_folder("Choose a project folder to protect") else { return Ok(Value::Null) };
            let dir = dir.display().to_string();
            Ok(json!(run_cli(shared, &["dev", "project", "add", dir.as_str()])?.trim()))
        }
        "dev.remove" => {
            let dir = str_arg(args, "path")?.to_string();
            Ok(json!(run_cli(shared, &["dev", "project", "remove", dir.as_str()])?.trim()))
        }
        "dev.scan" => dev_scan(home, Path::new(str_arg(args, "path")?)),
        "pickFolder" => Ok(json!(pick_folder("Choose a folder to scan").map(|p| p.display().to_string()))),
        "reveal" => {
            reveal(Path::new(str_arg(args, "path")?));
            Ok(Value::Null)
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args[key].as_str().with_context(|| format!("missing `{key}`"))
}

fn alive(path: &Path) -> bool {
    read_pid(path).is_some_and(process_alive)
}

fn quarantine_count(home: &Home) -> usize {
    fs::read_dir(home.quarantine_dir())
        .map(|d| d.filter_map(|e| e.ok()).filter(|e| e.path().extension().is_some_and(|x| x == "json")).count())
        .unwrap_or(0)
}

pub fn autostart_on() -> bool {
    autostart::is_enabled() && run_entry(RUN_ENTRY).is_some()
}

pub fn status(shared: &Shared, full: bool) -> Value {
    let home = &shared.home;
    let cfg = home.load_config().unwrap_or_default();
    let guardian = alive(&home.guardian_pid_file());
    let engine = alive(&home.engine_pid_file());
    let fw = FirewallState::load(home);
    if full {
        let on = autostart_on();
        let hooks = git::global_hooks_installed();
        if let Ok(mut st) = shared.state.lock() {
            st.autostart = Some(on);
            st.global_hooks = Some(hooks);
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
        "running": guardian && engine,
        "guardian": guardian,
        "engine": engine,
        "gaming": gaming,
        "unseen": unseen,
        "threats": threats,
        "healed": healed,
        "quarantined": quarantine_count(home),
        "autostart": autostart,
        "settings": {
            "autoQuarantine": cfg.auto_quarantine,
            "defenderCheck": cfg.defender_check,
            "gameMode": cfg.performance.game_mode,
            "backgroundPriority": cfg.performance.background_priority,
            "osvLookup": cfg.dev.osv_lookup,
        },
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
    if full {
        let (roots, files) = Vault::new(home, &cfg).load().map(|m| (m.roots, m.files.len())).unwrap_or_default();
        v["protected"] = json!({ "roots": roots, "files": files });
        v["browsers"] = json!(if cfg.web.watch_browser_downloads { browsers::download_dirs() } else { vec![] });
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
    bail!("dwarpal.exe was not found next to the app; reinstall Dwarpal")
}

fn full_args(home: &Home, args: &[&str]) -> Vec<String> {
    let mut v = vec!["--home".to_string(), home.root.display().to_string()];
    v.extend(args.iter().map(|s| s.to_string()));
    v
}

fn clean_error(out: &str) -> String {
    let text = out.trim();
    let line = text.lines().rev().find(|l| l.trim_start().starts_with("error:")).unwrap_or(text);
    line.trim_start().trim_start_matches("error:").trim().to_string()
}

fn run_cli(shared: &Shared, args: &[&str]) -> Result<String> {
    let exe = cli_exe(&shared.home)?;
    let (code, out) = run_hidden(&exe, &full_args(&shared.home, args))?;
    if code != 0 {
        bail!("{}", clean_error(&out));
    }
    Ok(out)
}

fn run_admin(shared: &Shared, args: &[&str]) -> Result<String> {
    let exe = cli_exe(&shared.home)?;
    let owner = shared.hwnd.load(Ordering::SeqCst);
    let (code, out) = run_elevated(&exe, &full_args(&shared.home, args), owner)?;
    if code != 0 {
        let msg = clean_error(&out);
        bail!("{}", if msg.is_empty() { format!("the command failed (exit code {code})") } else { msg });
    }
    Ok(out)
}

fn start_protection(shared: &Shared) -> Result<Value> {
    let cfg = shared.home.load_config().unwrap_or_default();
    if cfg.firewall.enabled || cfg.dns.locked {
        run_admin(shared, &["start", "--background"])?;
    } else {
        run_cli(shared, &["start", "--background"])?;
    }
    Ok(Value::Null)
}

fn restart_engine(home: &Home) {
    if let Some(pid) = read_pid(&home.engine_pid_file()).filter(|p| process_alive(*p)) {
        terminate(pid);
    }
}

fn set_setting(shared: &Shared, key: &str, value: bool) -> Result<Value> {
    let home = &shared.home;
    let mut cfg = home.load_config()?;
    match key {
        "autoQuarantine" => cfg.auto_quarantine = value,
        "defenderCheck" => cfg.defender_check = value,
        "gameMode" => cfg.performance.game_mode = value,
        "backgroundPriority" => cfg.performance.background_priority = value,
        "osvLookup" => cfg.dev.osv_lookup = value,
        _ => bail!("unknown setting `{key}`"),
    }
    home.save_config(&cfg)?;
    restart_engine(home);
    Ok(Value::Null)
}

fn pick_folder(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_folder()
}

fn folders_add(shared: &Shared, kind: &str) -> Result<Value> {
    let home = &shared.home;
    let title = if kind == "protect" { "Choose a folder to keep self-healing" } else { "Choose a folder to watch" };
    let Some(dir) = pick_folder(title) else { return Ok(Value::Null) };
    let dir = normalize(&dir);
    let mut cfg = home.load_config()?;
    match kind {
        "watch" => {
            if !cfg.watch_paths.iter().any(|p| normalize(p) == dir) {
                cfg.watch_paths.push(dir.clone());
                home.save_config(&cfg)?;
            }
            Ok(json!({ "path": dir }))
        }
        "protect" => {
            if home.contains(&dir) {
                bail!("that folder is Dwarpal's own data folder");
            }
            let scanner = Scanner::new(home, &cfg)?;
            let report = Vault::new(home, &cfg).protect(&dir, &scanner)?;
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

fn folders_remove(home: &Home, kind: &str, path: &str) -> Result<Value> {
    let target = normalize(Path::new(path));
    let mut cfg = home.load_config()?;
    match kind {
        "watch" => {
            cfg.watch_paths.retain(|p| normalize(p) != target && p.as_path() != Path::new(path));
            home.save_config(&cfg)?;
            Ok(Value::Null)
        }
        "protect" => Ok(json!(Vault::new(home, &cfg).unprotect(Path::new(path))?)),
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
        }
        set_run_entry(RUN_ENTRY, None)?;
    }
    if let Ok(mut st) = shared.state.lock() {
        st.autostart = Some(on);
    }
    Ok(json!(on))
}

fn restore(home: &Home, id: &str, trust: bool) -> Result<Value> {
    let q = Quarantine::new(home);
    let entry = q.list()?.into_iter().find(|e| e.id == id).context("that item is no longer in quarantine")?;
    if entry.original_path.exists() {
        bail!("a file already exists at {}; move it away first", entry.original_path.display());
    }
    if trust {
        home.trust(&entry.sha256)?;
    }
    let restored = q.restore(id, false)?;
    Ok(json!({ "path": restored.original_path, "trusted": trust }))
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
                bail!("{} does not exist", p.display());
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

fn background_thread() {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    }
}

fn scan_start(shared: &Arc<Shared>, args: &Value) -> Result<Value> {
    if shared.scanning.swap(true, Ordering::SeqCst) {
        bail!("a scan is already running");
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
        let running = alive(&shared.home.guardian_pid_file());
        let result = if running { run_cli(&shared, &["stop"]).map(|_| Value::Null) } else { start_protection(&shared) };
        let (title, body) = match (&result, running) {
            (Ok(_), true) => ("Protection paused", "Real-time protection is off until you turn it back on."),
            (Ok(_), false) => ("Protection is on", "Dwarpal is watching your files again."),
            (Err(_), _) => ("Could not change protection", "Open Dwarpal for details."),
        };
        shared.send(AppEvent::Notify { title: title.into(), body: body.into(), alert: result.is_err() });
    });
}
