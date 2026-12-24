use crate::plan::{
    configured_db_dir, install_steps, install_steps_with_db, run_plan, same_path, shortcut_script_with_args,
    uninstall_values, update_steps, with_db_location, InstallOptions, Layout, Outcome, Report, Step, RUN_NAME,
};
use crate::{drives, payload, sys};
use anyhow::{Context, Result};
use dwarpal::config::Home;
use dwarpal::migrate;
use dwarpal::platform::safepath::{self, Area};
use dwarpal::platform::{secure, service};
use dwarpal::protection::lock;
use dwarpal::protection::scripts::register;
use dwarpal_ui::win::{run_entry, set_run_entry};
use serde_json::Value;
use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;

const SHORT: Duration = Duration::from_secs(90);
const LONG: Duration = Duration::from_secs(600);
const VERY_LONG: Duration = Duration::from_secs(1800);

pub struct Installer {
    pub layout: Layout,
    pub options: InstallOptions,
    pub documents: Option<PathBuf>,
    pub db_dir: Option<PathBuf>,
}

pub fn stop_everything(layout: &Layout) -> &'static str {
    let _ = lock::pause_for_setup(&dwarpal_home(layout));
    let mut note = "Nothing to close";
    if service::query().is_some_and(|s| s.state != service::State::Stopped) {
        note = match service::stop() {
            Ok(_) => "Stopped the Dwarpal service",
            Err(_) => "The Dwarpal service did not stop",
        };
    }
    let existing = [layout.cli(), layout.home_cli()].into_iter().find(|p| p.is_file());
    if let Some(cli) = existing {
        let _ = sys::run(&cli, &layout.cli_args(&["stop"]), Duration::from_secs(25), false);
        if note == "Nothing to close" {
            note = "Closed the running version";
        }
    }
    sys::kill_app();
    thread::sleep(Duration::from_millis(800));
    payload::sweep_old(&layout.program_dir);
    note
}

pub fn hardened(layout: &Layout) -> bool {
    secure::read_marker(&layout.secure).is_some()
}

pub fn dwarpal_home(layout: &Layout) -> Home {
    if hardened(layout) {
        Home::with_secure_root(layout.home.clone(), layout.secure.clone())
    } else {
        Home { root: layout.home.clone() }
    }
}

fn finish_lock(layout: &Layout, report: Report) -> Report {
    let _ = lock::resume_after_setup(&dwarpal_home(layout));
    report
}

pub fn cli_args(layout: &Layout, args: &[&str]) -> Vec<String> {
    if hardened(layout) {
        layout.secure_args(args)
    } else {
        layout.cli_args(args)
    }
}

fn config_target(layout: &Layout) -> PathBuf {
    if hardened(layout) {
        layout.secure_config()
    } else {
        layout.home.join("config.json")
    }
}

fn write_config(layout: &Layout, edit: impl FnOnce(Value) -> Value) -> Result<()> {
    let path = config_target(layout);
    let current: Value = match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))?,
        Err(_) => Value::Null,
    };
    let text = serde_json::to_vec_pretty(&edit(current))?;
    safepath::write_atomic(&path, &text, Area::Anywhere)
}

pub fn read_config(layout: &Layout) -> Value {
    layout
        .config_sources()
        .iter()
        .find_map(|p| fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()))
        .unwrap_or(Value::Null)
}

pub fn harden(layout: &Layout) -> Outcome {
    match migrate::harden(&layout.home, &layout.secure) {
        Ok(done) => {
            let mut parts = vec![format!("Settings are kept in {}", layout.secure.display())];
            if !done.note.moved.is_empty() {
                parts.push(format!("moved {} item(s) from your user folder", done.note.moved.len()));
            }
            if let secure::Prepared::Replaced(aside) = &done.prepared {
                parts.push(format!("a folder others could change was set aside as {}", aside.display()));
            }
            if done.note.problems.is_empty() && !matches!(done.prepared, secure::Prepared::Replaced(_)) {
                Outcome::ok(parts.join("; "))
            } else {
                parts.extend(done.note.problems.iter().cloned());
                Outcome::warn(parts.join("; "))
            }
        }
        Err(e) => Outcome::fail(format!("{e:#}")),
    }
}

pub fn connect_scripts(layout: &Layout) -> Outcome {
    match register::register(&layout.program_dir) {
        Ok(done) if done.len() == 2 => Outcome::ok("Scripts are checked right before Windows runs them"),
        Ok(done) => Outcome::warn(format!("Only {} programs are covered", done.join(" and "))),
        Err(e) => Outcome::fail(format!("{e:#}")),
    }
}

impl Installer {
    fn dwarpal(&self, args: &[&str], timeout: Duration) -> Result<String> {
        sys::run_checked(&self.layout.cli(), &cli_args(&self.layout, args), timeout)
    }

    fn soft(&self, args: &[&str], timeout: Duration, done: &str) -> Outcome {
        match self.dwarpal(args, timeout) {
            Ok(_) => Outcome::ok(done),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn prepare(&self) -> Outcome {
        Outcome::ok(stop_everything(&self.layout))
    }

    fn files(&self) -> Result<String> {
        let dir = &self.layout.program_dir;
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        payload::extract(dir)?;
        payload::copy_self(&self.layout.uninstaller())?;
        Ok(dir.display().to_string())
    }

    fn engine(&self) -> Result<String> {
        self.dwarpal(&["init"], SHORT)?;
        self.dwarpal(&["install"], SHORT)?;
        Ok("Engine installed with a verified backup copy".into())
    }

    fn shortcuts(&self) -> Result<String> {
        sys::create_shortcut(&self.layout.start_menu_link(), &self.layout.app())?;
        if self.options.desktop {
            sys::create_shortcut(&self.layout.desktop_link(), &self.layout.app())?;
        }
        Ok("Shortcuts added".into())
    }

    fn register(&self) -> Result<String> {
        let kb = (sys::dir_size(&self.layout.program_dir) / 1024).min(u32::MAX as u64) as u32;
        sys::write_uninstall_key(&uninstall_values(&self.layout, env!("CARGO_PKG_VERSION"), kb))?;
        Ok("Listed in Installed apps".into())
    }

    fn autostart(&self) -> Outcome {
        if !self.options.autostart {
            let _ = service::uninstall();
            let _ = self.dwarpal(&["autostart", "disable"], SHORT);
            let _ = set_run_entry(RUN_NAME, None);
            return Outcome::ok("Dwarpal starts only when you open it");
        }
        let entry = set_run_entry(RUN_NAME, Some(&self.layout.run_command()));
        match self.dwarpal(&["service", "install"], SHORT) {
            Ok(_) => {
                let _ = self.dwarpal(&["autostart", "disable"], SHORT);
                match entry {
                    Ok(()) => Outcome::ok("Protection runs as a Windows service from startup"),
                    Err(e) => Outcome::fail(format!("the notification area icon won't start with Windows: {e:#}")),
                }
            }
            Err(service_error) => {
                let task = self.dwarpal(&["autostart", "enable"], SHORT);
                match (task, entry) {
                    (Ok(_), Ok(())) => Outcome::warn(format!(
                        "Starts about 30 seconds after you sign in (the Windows service could not be installed: {service_error:#})"
                    )),
                    (Err(e), _) | (_, Err(e)) => Outcome::fail(format!("{e:#}")),
                }
            }
        }
    }

    fn database(&self) -> Outcome {
        let Some(dir) = &self.db_dir else { return Outcome::ok("Kept the current location") };
        if let Err(e) = drives::prepare(dir, &self.layout) {
            return Outcome::fail(format!("{e:#}"));
        }
        let previous = configured_db_dir(&read_config(&self.layout));
        if previous.as_ref().is_some_and(|p| !same_path(p, dir) && p.is_dir()) {
            let target = dir.display().to_string();
            let _ = self.dwarpal(&["db", "location", "--set", &target], VERY_LONG);
        }
        match write_config(&self.layout, |cfg| with_db_location(cfg, dir)) {
            Ok(()) => Outcome::ok(format!("Stored in {}", dir.display())),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn documents(&self) -> Outcome {
        let Some(docs) = self.documents.as_ref().filter(|d| d.is_dir()) else {
            return Outcome::fail("The Documents folder was not found");
        };
        let docs = docs.display().to_string();
        self.soft(&["protect", "add", &docs], VERY_LONG, "Documents is backed up")
    }

    fn start(&self) -> Outcome {
        match sys::run(&self.layout.cli(), &cli_args(&self.layout, &["start", "--background"]), SHORT, false) {
            Ok((0, _)) => Outcome::ok("Protection is running"),
            Ok((code, _)) => Outcome::fail(format!("the engine exited with code {code}")),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn exec(&self, step: &Step) -> Outcome {
        let wrap = |r: Result<String>| match r {
            Ok(d) => Outcome::ok(d),
            Err(e) => Outcome::fail(format!("{e:#}")),
        };
        match step.id {
            "prepare" => self.prepare(),
            "files" => wrap(self.files()),
            "secure" => harden(&self.layout),
            "engine" => wrap(self.engine()),
            "scripts" => connect_scripts(&self.layout),
            "shortcuts" => wrap(self.shortcuts()),
            "register" => wrap(self.register()),
            "autostart" => self.autostart(),
            "database" => self.database(),
            "web" => self.soft(&["web", "enable"], LONG, "Known harmful sites are blocked in every browser"),
            "firewall" => self.soft(&["firewall", "enable"], LONG, "Firewall rules added"),
            "hooks" => self.soft(&["dev", "hooks", "install", "--global"], SHORT, "New clones and pulls are scanned"),
            "documents" => self.documents(),
            "dns" => self.soft(&["dns", "set", "adguard"], LONG, "AdGuard DNS is on for every app"),
            "start" => self.start(),
            other => Outcome::fail(format!("unknown step {other}")),
        }
    }

    pub fn run(&self, emit: &dyn Fn(Value)) -> Report {
        let steps =
            if self.db_dir.is_some() { install_steps_with_db(&self.options) } else { install_steps(&self.options) };
        finish_lock(&self.layout, run_plan(&steps, emit, |s| self.exec(s)))
    }
}

pub struct Updater {
    pub layout: Layout,
    tray_was_running: Cell<bool>,
    engine_was_running: Cell<bool>,
}

impl Updater {
    pub fn new(layout: Layout) -> Self {
        Self { layout, tray_was_running: Cell::new(false), engine_was_running: Cell::new(false) }
    }

    fn dwarpal(&self, args: &[&str], timeout: Duration) -> Result<String> {
        sys::run_checked(&self.layout.cli(), &cli_args(&self.layout, args), timeout)
    }

    fn prepare(&self) -> Outcome {
        let home = Home { root: self.layout.home.clone() };
        self.tray_was_running.set(!dwarpal::platform::processes_running(&self.layout.app()).is_empty());
        self.engine_was_running.set(service::protection_running(&home));
        Outcome::ok(stop_everything(&self.layout))
    }

    fn files(&self) -> Result<String> {
        let dir = &self.layout.program_dir;
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        payload::extract(dir)?;
        payload::copy_self(&self.layout.uninstaller())?;
        Ok(format!("Updated to version {}", env!("CARGO_PKG_VERSION")))
    }

    fn engine(&self) -> Result<String> {
        self.dwarpal(&["install"], SHORT)?;
        Ok("Engine updated with a verified backup copy".into())
    }

    fn service(&self) -> Outcome {
        if service::query().is_none() {
            return Outcome::ok("No Windows service to refresh");
        }
        match self.dwarpal(&["service", "install", "--refresh"], SHORT) {
            Ok(_) => Outcome::ok("The Windows service points at the new version"),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn register(&self) -> Outcome {
        let kb = (sys::dir_size(&self.layout.program_dir) / 1024).min(u32::MAX as u64) as u32;
        match sys::write_uninstall_key(&uninstall_values(&self.layout, env!("CARGO_PKG_VERSION"), kb)) {
            Ok(()) => Outcome::ok(format!("Version {}", env!("CARGO_PKG_VERSION"))),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn start(&self) -> Outcome {
        if let Some(st) = service::query() {
            if st.state != service::State::Stopped {
                let _ = service::stop();
            }
            return match service::start() {
                Ok(_) => Outcome::ok("Protection is running"),
                Err(e) => Outcome::fail(format!("{e:#}")),
            };
        }
        if !self.engine_was_running.get() {
            return Outcome::ok("Protection was off before the update, so it stays off");
        }
        match sys::run(&self.layout.cli(), &cli_args(&self.layout, &["start", "--background"]), SHORT, false) {
            Ok((0, _)) => Outcome::ok("Protection is running"),
            Ok((code, _)) => Outcome::fail(format!("the engine exited with code {code}")),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn app(&self) -> Outcome {
        let wanted = self.tray_was_running.get() || run_entry(RUN_NAME).is_some();
        if !wanted {
            return Outcome::ok("The app was closed before the update");
        }
        match relaunch_tray(&self.layout) {
            Ok(()) => Outcome::ok("Dwarpal is back in the notification area"),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn exec(&self, step: &Step) -> Outcome {
        let wrap = |r: Result<String>| match r {
            Ok(d) => Outcome::ok(d),
            Err(e) => Outcome::fail(format!("{e:#}")),
        };
        match step.id {
            "prepare" => self.prepare(),
            "files" => wrap(self.files()),
            "secure" => harden(&self.layout),
            "engine" => wrap(self.engine()),
            "scripts" => connect_scripts(&self.layout),
            "service" => self.service(),
            "register" => self.register(),
            "start" => self.start(),
            "app" => self.app(),
            other => Outcome::fail(format!("unknown step {other}")),
        }
    }

    pub fn run(&self, emit: &dyn Fn(Value)) -> Report {
        finish_lock(&self.layout, run_plan(&update_steps(), emit, |s| self.exec(s)))
    }
}

pub fn relaunch_tray(layout: &Layout) -> Result<()> {
    let dir = std::env::temp_dir().join(format!("dwarpal-tray-{}", std::process::id()));
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    sys::remove_later(dir.clone());
    let link = dir.join("Dwarpal.lnk");
    let script = shortcut_script_with_args(&link, &layout.app(), "Dwarpal Antivirus", "--tray");
    let args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script].map(String::from);
    let ps = sys::system_tool(r"WindowsPowerShell\v1.0\powershell.exe");
    sys::run_checked(&ps, &args, Duration::from_secs(60)).context("preparing to reopen the app")?;
    let explorer = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("explorer.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\explorer.exe"));
    Command::new(explorer).arg(&link).spawn().context("reopening the Dwarpal app")?;
    thread::sleep(Duration::from_millis(1500));
    Ok(())
}
