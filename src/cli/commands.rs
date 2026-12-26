use super::args::{Cli, Command, DevCmd, ProtectCmd, QuarantineCmd, SigCmd, WatchCmd};
use super::{
    apk, apps, behavior, checkup, clipboard, db, dev, dns, extensions, harden, idlescan, link, persistence, privacy,
    pup, remote, secrets, snapshots, stealer, system, tripwire, usb, web,
};
use anyhow::{bail, Result};
use dwarpal::alerts;
use dwarpal::config::{Config, Home};
use dwarpal::detection::signatures::{HashSig, PatternSig};
use dwarpal::detection::{Scanner, SignatureFile, Verdict};
use dwarpal::firewall::FirewallState;
use dwarpal::logging;
use dwarpal::platform::{autostart, process_alive, spawn_background};
use dwarpal::protection::quarantine::Store;
use dwarpal::protection::{Quarantine, Vault};
use dwarpal::runtime::engine;
use dwarpal::runtime::guardian::{self, Integrity};
use dwarpal::util::{normalize, read_pid, sha256_file, write_json_atomic};
use rayon::prelude::*;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAILURE: i32 = 1;
pub const EXIT_THREATS: i32 = 2;
pub const EXIT_NEEDS_ADMIN: i32 = 5;

pub fn run(cli: Cli) -> Result<i32> {
    let command = match cli.command {
        Command::Dev(DevCmd::HookRun { kind, args }) => return Ok(dev::hook_run(cli.home, &kind, &args)),
        other => other,
    };
    let home = Home::resolve_with(cli.home, cli.secure_root)?;
    super::lock::receive_pin(cli.pin_stdin, cli.pin_token.as_deref())?;
    super::lock::review(&home, &command)?;
    if cli.lock_check {
        return Ok(EXIT_OK);
    }
    match command {
        Command::Engine { supervised } => {
            logging::init(&home, "engine", !supervised);
            dwarpal::crash::watch(&home, "engine");
            stop_on_ctrl_c(&home);
            engine::run(&home, supervised)?;
            Ok(EXIT_OK)
        }
        Command::Guardian { adopt } => {
            logging::init(&home, "guardian", false);
            dwarpal::crash::watch(&home, "guardian");
            guardian::run(&home, adopt)?;
            Ok(EXIT_OK)
        }
        Command::Start { background } => start(&home, background),
        command => {
            logging::init(&home, "cli", true);
            let service = matches!(command, Command::Service(super::service::ServiceCmd::Run));
            dwarpal::crash::watch(&home, if service { "service" } else { "cli" });
            match command {
                Command::Init => init(&home),
                Command::Scan { at_restart: true, yes, .. } => scan_at_restart(&home, yes),
                Command::Scan { paths, quarantine, .. } => scan(&home, &paths, quarantine),
                Command::Protect(cmd) => protect(&home, cmd),
                Command::Heal => heal(&home),
                Command::Quarantine(cmd) => quarantine(&home, cmd),
                Command::Watch(cmd) => watch(&home, cmd),
                Command::Config(cmd) => super::config::run(&home, cmd),
                Command::Sig(cmd) => sig(&home, cmd),
                Command::Dev(cmd) => dev::run(&home, cmd),
                Command::Firewall(cmd) => system::firewall(&home, cmd),
                Command::Net(cmd) => super::net::run(&home, cmd),
                Command::Panic(cmd) => super::panic::run(&home, cmd),
                Command::Dns(cmd) => dns::dns(&home, cmd),
                Command::Web(cmd) => web::web(&home, cmd),
                Command::Autostart(cmd) => system::autostart(&home, cmd),
                Command::Db(cmd) => db::run(&home, cmd),
                Command::Tripwire(cmd) => tripwire::run(&home, cmd),
                Command::Persistence(cmd) => persistence::run(&home, cmd),
                Command::Usb(cmd) => usb::run(&home, cmd),
                Command::Keyboard(cmd) => super::keyboard::run(&home, cmd),
                Command::Network(cmd) => super::network::run(&home, cmd),
                Command::Secrets(cmd) => secrets::run(&home, cmd),
                Command::Service(cmd) => super::service::run(&home, cmd),
                Command::IdleScan(cmd) => idlescan::run(&home, cmd),
                Command::Lock(cmd) => super::lock::run(&home, cmd),
                Command::Password(cmd) => super::password::run(cmd),
                Command::Report => {
                    println!("{}", dwarpal::report::problem(&home));
                    show_where_to_post(dwarpal::report::PROBLEM_FORM);
                    Ok(EXIT_OK)
                }
                Command::Weekly { json } => super::weekly::run(&home, json),
                Command::Pup(cmd) => pup::run(&home, cmd),
                Command::Remote(cmd) => remote::run(&home, cmd),
                Command::Link(cmd) => link::run(&home, cmd),
                Command::Apk(cmd) => apk::run(&home, cmd),
                Command::Harden(cmd) => harden::run(&home, cmd),
                Command::Snapshots(cmd) => snapshots::run(&home, cmd),
                Command::Apps(cmd) => apps::run(&home, cmd),
                Command::Behavior(cmd) => behavior::run(&home, cmd),
                Command::Scripts(cmd) => super::scripts::run(&home, cmd),
                Command::RunGuard(cmd) => super::runguard::run(&home, cmd),
                Command::Extensions(cmd) => extensions::run(&home, cmd),
                Command::Clipboard(cmd) => clipboard::run(&home, cmd),
                Command::Privacy(cmd) => privacy::run(&home, cmd),
                Command::Checkup(cmd) => checkup::run(&home, cmd),
                Command::Stealer(cmd) => stealer::run(&home, cmd),
                Command::Traps(cmd) => super::traps::run(&home, cmd),
                Command::Alerts { limit, clear } => show_alerts(&home, limit, clear),
                Command::Install => install(&home),
                Command::Stop => stop(&home),
                Command::Status => status(&home),
                Command::Engine { .. } | Command::Guardian { .. } | Command::Start { .. } => unreachable!(),
            }
        }
    }
}

fn stop_on_ctrl_c(home: &Home) {
    let flag = home.stop_flag();
    let _ = ctrlc::set_handler(move || {
        let _ = fs::write(&flag, b"ctrl-c");
    });
}

fn init(home: &Home) -> Result<i32> {
    if !home.config_path().exists() {
        home.save_config(&Config::default())?;
    }
    if !home.signatures_path().exists() {
        write_json_atomic(&home.signatures_path(), &SignatureFile::builtin())?;
    }
    println!("Dwarpal home   : {}", home.root.display());
    println!("Config       : {}", home.config_path().display());
    println!("Signatures   : {}", home.signatures_path().display());
    println!("\nNext: `dwarpal protect add <folder>`, `dwarpal install`, `dwarpal start --background`");
    Ok(EXIT_OK)
}

fn scan_at_restart(home: &Home, yes: bool) -> Result<i32> {
    if !yes {
        println!("This restarts the PC right away. Microsoft Defender then scans it before Windows starts, which takes about 15 minutes.");
        println!("Save your work, then run `dwarpal scan --at-restart --yes`.");
        return Ok(1);
    }
    dwarpal::detection::offline::start(home)?;
    println!("Windows will restart in a moment to run the scan. The result appears in Dwarpal's activity afterwards.");
    Ok(0)
}

fn scan(home: &Home, paths: &[PathBuf], quarantine: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let scanner = Scanner::new(home, &cfg)?;
    scanner.content().warm();
    let started = Instant::now();

    let mut files = Vec::new();
    for p in paths {
        if !p.exists() {
            eprintln!("warning: {} does not exist", p.display());
            continue;
        }
        files.extend(scanner.files_under(&normalize(p)));
    }

    let results: Vec<_> = files
        .into_par_iter()
        .map(|f| {
            let verdict = scanner.scan_file_checked(&f);
            (f, verdict)
        })
        .collect();

    let vault = Quarantine::new(home);
    let (mut threats, mut suspicious, mut unreadable, mut unchecked) = (0, 0, 0, 0);
    for (path, result) in &results {
        if let Some(why) = result.as_ref().ok().and_then(|c| c.unchecked.as_ref()) {
            unchecked += 1;
            println!("[UNCHECKED]   {}  ->  {why}", path.display());
        }
        match result.as_ref().map(|c| &c.verdict) {
            Ok(Verdict::Malicious { threat }) => {
                threats += 1;
                println!("[MALICIOUS]   {}  ->  {threat}", path.display());
                if quarantine {
                    match vault.isolate(path, threat) {
                        Ok(q) => println!("              quarantined as {}", q.id),
                        Err(e) => println!("              quarantine FAILED: {e:#}"),
                    }
                }
            }
            Ok(Verdict::Suspicious { score, reasons }) => {
                suspicious += 1;
                println!("[SUSPICIOUS]  {}  ->  score {score}: {}", path.display(), reasons.join(", "));
            }
            Ok(Verdict::Clean) => {}
            Err(_) => unreadable += 1,
        }
    }
    println!(
        "\nScanned {} files in {:.2}s: {threats} malicious, {suspicious} suspicious, {unreadable} unreadable",
        results.len(),
        started.elapsed().as_secs_f64()
    );
    if unchecked > 0 {
        println!("{unchecked} files could not be fully checked. Open them only if you trust where they came from.");
    }
    if threats > 0 && !quarantine {
        println!("Re-run with --quarantine to isolate the malicious files.");
    }
    Ok(if threats > 0 { EXIT_THREATS } else { EXIT_OK })
}

fn protect(home: &Home, cmd: ProtectCmd) -> Result<i32> {
    let cfg = home.load_config()?;
    let vault = Vault::new(home, &cfg);
    match cmd {
        ProtectCmd::Add { dir } => {
            let scanner = Scanner::new(home, &cfg)?;
            let rep = vault.protect(&dir, &scanner)?;
            println!(
                "Protected {} ({} files, {:.1} MiB)",
                normalize(&dir).display(),
                rep.files,
                rep.bytes as f64 / 1_048_576.0
            );
            print_protect_warnings(&rep);
        }
        ProtectCmd::Remove { dir } => {
            let n = vault.unprotect(&dir)?;
            println!("No longer protecting {} ({n} files released)", normalize(&dir).display());
        }
        ProtectCmd::List => {
            let m = vault.load()?;
            if m.roots.is_empty() {
                println!("No protected folders. Add one with `dwarpal protect add <dir>`.");
            }
            for root in &m.roots {
                let n = m.files.keys().filter(|p| p.starts_with(root)).count();
                println!("{}  ({n} files)", root.display());
            }
        }
        ProtectCmd::Rebaseline => {
            let scanner = Scanner::new(home, &cfg)?;
            for root in vault.load()?.roots {
                let rep = vault.protect(&root, &scanner)?;
                println!("Re-baselined {} ({} files)", root.display(), rep.files);
                print_protect_warnings(&rep);
            }
        }
    }
    Ok(EXIT_OK)
}

fn print_protect_warnings(rep: &dwarpal::protection::ProtectReport) {
    for (path, threat) in &rep.refused {
        println!("  NOT protected (malicious: {threat}): {}", path.display());
    }
    if rep.skipped_large > 0 {
        println!("  {} files skipped (larger than max_protect_bytes)", rep.skipped_large);
    }
    for e in &rep.errors {
        println!("  error: {e}");
    }
}

fn heal(home: &Home) -> Result<i32> {
    let vault = Vault::new(home, &home.load_config()?);
    let rep = vault.heal_all_full(&vault.load()?);
    for (path, why) in &rep.restored {
        println!("HEALED  {} (was {why})", path.display());
    }
    for (path, e) in &rep.failed {
        println!("FAILED  {}: {e}", path.display());
    }
    println!("{} files checked, {} healed, {} failed", rep.checked, rep.restored.len(), rep.failed.len());
    Ok(if rep.failed.is_empty() { EXIT_OK } else { EXIT_FAILURE })
}

fn show_where_to_post(form: &str) {
    eprintln!(
        "Nothing was sent. To report it, check the text above and post it at {}{form}",
        dwarpal::report::NEW_ISSUE
    );
}

fn quarantine(home: &Home, cmd: QuarantineCmd) -> Result<i32> {
    let q = Quarantine::new(home);
    match cmd {
        QuarantineCmd::List { json } => {
            let entries = q.list()?;
            if json {
                let writable: Vec<(Store, bool)> =
                    q.dirs().into_iter().map(|(s, d)| (s, dwarpal::platform::secure::can_write(&d))).collect();
                let list: Vec<serde_json::Value> = entries
                    .iter()
                    .map(|e| {
                        let mut v = serde_json::to_value(e).unwrap_or_default();
                        let ok = writable.iter().any(|(s, w)| *s == e.store && *w);
                        v["needs_admin"] = serde_json::json!(e.store == Store::Protected && !ok);
                        v
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(EXIT_OK);
            }
            if entries.is_empty() {
                println!("Quarantine is empty.");
            }
            for e in entries {
                println!(
                    "{}  {}  {}  {}  [{}]",
                    e.id,
                    e.quarantined_at,
                    e.threat,
                    e.original_path.display(),
                    e.store.label()
                );
            }
        }
        QuarantineCmd::Report { id } => {
            println!("{}", dwarpal::report::false_alarm(home, &q.get(&id)?));
            show_where_to_post(dwarpal::report::FALSE_ALARM_FORM);
        }
        QuarantineCmd::Restore { id, force, trust } => {
            if trust {
                let entry = q.get(&id)?;
                home.require_secure_write("Trusting a file")?;
                home.trust(&entry.sha256)?;
            }
            let e = q.restore(&id, force)?;
            println!("Restored {}", e.original_path.display());
            if trust {
                println!("This file is now trusted and will not be detected again.");
            } else {
                println!("Note: real-time protection will quarantine it again if it is in a watched folder. Use --trust to allow it.");
            }
        }
        QuarantineCmd::Delete { id } => {
            let e = q.delete(&id)?;
            println!("Permanently deleted quarantined copy of {}", e.original_path.display());
        }
    }
    Ok(EXIT_OK)
}

fn watch(home: &Home, cmd: WatchCmd) -> Result<i32> {
    let mut cfg = home.load_config()?;
    match cmd {
        WatchCmd::Add { dir } => {
            let dir = normalize(&dir);
            if !dir.is_dir() {
                bail!("{} is not a directory", dir.display());
            }
            if !cfg.watch_paths.iter().any(|p| normalize(p) == dir) {
                cfg.watch_paths.push(dir.clone());
                home.save_config(&cfg)?;
            }
            println!("Watching {} (a running engine picks this up at its next sweep)", dir.display());
        }
        WatchCmd::Remove { dir } => {
            let dir = normalize(&dir);
            let before = cfg.watch_paths.len();
            cfg.watch_paths.retain(|p| normalize(p) != dir);
            if cfg.watch_paths.len() == before {
                bail!("{} is not being watched", dir.display());
            }
            home.save_config(&cfg)?;
            println!("No longer watching {}", dir.display());
        }
        WatchCmd::List => {
            for p in &cfg.watch_paths {
                println!("{}", p.display());
            }
        }
    }
    Ok(EXIT_OK)
}

fn sig(home: &Home, cmd: SigCmd) -> Result<i32> {
    let path = home.signatures_path();
    let mut file = SignatureFile::load_or_builtin(&path)?;
    match cmd {
        SigCmd::Info => {
            println!(
                "Database   : {}",
                if path.exists() { path.display().to_string() } else { "built-in (run `dwarpal init`)".into() }
            );
            println!("Hashes     : {}", file.hashes.len());
            println!("Patterns   : {}", file.patterns.len());
            println!("Heuristics : {}", file.heuristics.len());
            return Ok(EXIT_OK);
        }
        SigCmd::AddHash { file: target, name } => {
            let sha256 = sha256_file(&target)?;
            let name = name.unwrap_or_else(|| format!("Custom.{}", &sha256[..12]));
            println!("Added hash signature {name} ({sha256})");
            file.hashes.push(HashSig { name, sha256 });
        }
        SigCmd::AddPattern { text, name } => {
            if text.len() < 8 {
                bail!("patterns shorter than 8 bytes cause false positives");
            }
            println!("Added pattern signature {name}");
            file.patterns.push(PatternSig { name, hex: hex::encode(text.as_bytes()) });
        }
    }
    write_json_atomic(&path, &file)?;
    Ok(EXIT_OK)
}

fn install(home: &Home) -> Result<i32> {
    let target = guardian::install(home)?;
    println!("Installed {}", target.display());
    println!("A verified backup is kept in the vault; the guardian repairs the binary if it is modified or deleted.");
    Ok(EXIT_OK)
}

fn running_pid(path: &std::path::Path) -> Option<u32> {
    read_pid(path).filter(|p| process_alive(*p))
}

fn start(home: &Home, background: bool) -> Result<i32> {
    let _ = fs::remove_file(home.stop_flag());
    if dwarpal::platform::service::query().is_some() {
        logging::init(home, "cli", true);
        return match dwarpal::platform::service::start() {
            Ok(dwarpal::platform::service::Started::Already) => {
                println!("Dwarpal is already running as a Windows service.");
                Ok(EXIT_OK)
            }
            Ok(dwarpal::platform::service::Started::Now) => {
                println!("Dwarpal protection started (Windows service).");
                Ok(EXIT_OK)
            }
            Err(e) if dwarpal::platform::service::needs_admin(&e) => {
                eprintln!("error: {e:#}. Starting the Dwarpal service needs administrator rights on this PC.");
                Ok(EXIT_NEEDS_ADMIN)
            }
            Err(e) => Err(e),
        };
    }
    if let Some(pid) = running_pid(&home.guardian_pid_file()) {
        println!("Dwarpal is already running (guardian pid {pid}).");
        return Ok(EXIT_OK);
    }
    if background {
        logging::init(home, "cli", true);
        let exe = guardian::ensure_binary(home)?;
        let child = spawn_background(&exe, &home.child_args("guardian"))?;
        println!("Dwarpal protection started in the background (guardian pid {}).", child.id());
        println!("Logs: {}", home.log_file().display());
    } else {
        logging::init(home, "guardian", true);
        stop_on_ctrl_c(home);
        println!("Dwarpal protection is running. Press Ctrl+C to stop.");
        guardian::run(home, None)?;
    }
    Ok(EXIT_OK)
}

fn stop(home: &Home) -> Result<i32> {
    let svc = dwarpal::platform::service::query();
    let user_mode = running_pid(&home.guardian_pid_file()).is_some()
        || (svc.is_none() && running_pid(&home.engine_pid_file()).is_some());
    if let Some(st) = &svc {
        if st.state != dwarpal::platform::service::State::Stopped {
            match dwarpal::platform::service::stop() {
                Ok(stopped) => {
                    if stopped {
                        let _ = fs::write(home.stop_flag(), b"user");
                    }
                    println!("The Dwarpal service stopped.");
                }
                Err(e) if dwarpal::platform::service::needs_admin(&e) => {
                    eprintln!(
                        "error: Dwarpal runs as a protected Windows service, and only an administrator can stop it. \
                         Run `dwarpal stop` from an administrator terminal, or confirm the Windows permission prompt."
                    );
                    return Ok(EXIT_NEEDS_ADMIN);
                }
                Err(e) => return Err(e),
            }
        }
        if !user_mode {
            if st.state == dwarpal::platform::service::State::Stopped {
                println!("Dwarpal is not running.");
            }
            return Ok(EXIT_OK);
        }
    }
    fs::write(home.stop_flag(), b"stop")?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if running_pid(&home.guardian_pid_file()).is_none() && running_pid(&home.engine_pid_file()).is_none() {
            println!("Dwarpal stopped.");
            return Ok(EXIT_OK);
        }
        thread::sleep(Duration::from_millis(250));
    }
    println!("Dwarpal did not stop within 15s; check {}", home.log_file().display());
    Ok(EXIT_FAILURE)
}

fn status(home: &Home) -> Result<i32> {
    let cfg = home.load_config()?;
    let state = |p: Option<u32>| p.map_or("stopped".to_string(), |pid| format!("running (pid {pid})"));
    let integrity = match guardian::integrity(home) {
        Integrity::NotInstalled => "not installed (run `dwarpal install`)",
        Integrity::Intact => "installed, verified",
        Integrity::Tampered => "TAMPERED (will be repaired on next check)",
        Integrity::Missing => "MISSING (will be repaired on next check)",
    };
    let scanner = Scanner::new(home, &cfg)?;
    let (h, p, x) = scanner.db().counts();
    let m = Vault::new(home, &cfg).load()?;
    let quarantined = Quarantine::new(home).list()?.len();

    let svc = dwarpal::platform::service::query();
    println!("Home        : {}", home.root.display());
    match &svc {
        Some(s) => {
            println!("Protection  : Windows service {}", super::service::describe(s));
            let pid = running_pid(&home.guardian_pid_file());
            if pid.is_some() {
                println!("Guardian    : {}", state(pid));
            } else {
                println!("Guardian    : not needed (Windows restarts the service if it stops)");
            }
            let engine_pid = s
                .pid
                .filter(|_| s.state == dwarpal::platform::service::State::Running)
                .or_else(|| running_pid(&home.engine_pid_file()));
            println!("Engine      : {}", state(engine_pid));
        }
        None => {
            println!("Protection  : user mode (no Windows service)");
            println!("Guardian    : {}", state(running_pid(&home.guardian_pid_file())));
            println!("Engine      : {}", state(running_pid(&home.engine_pid_file())));
        }
    }
    println!("Binary      : {integrity}");
    println!("Signatures  : {h} hashes, {p} patterns, {x} heuristics");
    println!("Scan sandbox: {}", dwarpal::detection::sandbox::status(home, cfg.detection.sandbox).line());
    println!("Protected   : {} folders, {} files", m.roots.len(), m.files.len());
    println!(
        "Watching    : {}",
        cfg.watch_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
    );
    println!("Quarantine  : {quarantined} files");
    println!("Dev projects: {}", cfg.dev.projects.len());
    let fw = FirewallState::load(home);
    println!(
        "Firewall    : {} (layer {} {})",
        if cfg.firewall.enabled { "enabled" } else { "disabled" },
        fw.layer,
        system::layer_name(fw.layer)
    );
    if cfg.dns.v4.is_empty() && cfg.dns.v6.is_empty() {
        println!("DNS         : automatic (not managed by Dwarpal)");
    } else {
        println!(
            "DNS         : {} [{}]{}",
            cfg.dns.label,
            cfg.dns.v4.join(", "),
            if cfg.dns.locked { " locked" } else { "" }
        );
    }
    println!(
        "Web Shield  : {}",
        if cfg.web.enabled {
            format!("on ({} sites blocked)", dwarpal::web::load_blocklist(home).len())
        } else {
            "off".into()
        }
    );
    let service_auto = svc.as_ref().is_some_and(|s| s.automatic == Some(true));
    println!(
        "Autostart   : {}",
        if service_auto {
            "on (Windows service)"
        } else if autostart::is_enabled() {
            "on (logon task)"
        } else {
            "off"
        }
    );
    println!("Alerts      : {} in log", alerts::recent(home, usize::MAX).len());
    Ok(EXIT_OK)
}

fn show_alerts(home: &Home, limit: usize, clear: bool) -> Result<i32> {
    if clear {
        alerts::clear(home)?;
        println!("Alert log cleared.");
        return Ok(EXIT_OK);
    }
    let list = alerts::recent(home, limit);
    if list.is_empty() {
        println!("No alerts.");
    }
    for a in &list {
        println!("{}  {:<8}  {:<10}  {} - {}", a.time, a.level, a.source, a.subject, a.detail);
    }
    Ok(EXIT_OK)
}
