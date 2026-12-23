use crate::plan::{run_plan, uninstall_steps, Facts, Layout, Outcome, Report, Step, UninstallOptions, RUN_NAME};
use crate::sys;
use anyhow::{anyhow, Result};
use dwarpal_ui::win::set_run_entry;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

const SHORT: Duration = Duration::from_secs(90);
const LONG: Duration = Duration::from_secs(300);

pub fn facts(layout: &Layout) -> Facts {
    fs::read(layout.home.join("config.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .map(|v| Facts::from_config(&v))
        .unwrap_or_default()
}

pub struct Uninstaller {
    pub layout: Layout,
    pub options: UninstallOptions,
    pub facts: Facts,
}

impl Uninstaller {
    fn cli(&self) -> Option<PathBuf> {
        [self.layout.cli(), self.layout.home_cli()].into_iter().find(|p| p.is_file())
    }

    fn dwarpal(&self, args: &[&str], timeout: Duration) -> Result<String> {
        let cli = self.cli().ok_or_else(|| anyhow!("the Dwarpal command-line tool is already gone"))?;
        sys::run_checked(&cli, &self.layout.cli_args(args), timeout)
    }

    fn soft(&self, args: &[&str], timeout: Duration, done: &str) -> Outcome {
        match self.dwarpal(args, timeout) {
            Ok(_) => Outcome::ok(done),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn stop(&self) -> Outcome {
        let Some(cli) = self.cli() else { return Outcome::ok("Protection was not running") };
        let result = sys::run(&cli, &self.layout.cli_args(&["stop"]), Duration::from_secs(25), false);
        thread::sleep(Duration::from_millis(600));
        match result {
            Ok((0, _)) => Outcome::ok("Protection stopped"),
            Ok((code, _)) => Outcome::fail(format!("protection did not stop cleanly (code {code})")),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn dns(&self) -> Outcome {
        if self.facts.dns_managed && self.options.dns_reset {
            self.soft(&["dns", "reset"], LONG, "DNS is automatic again")
        } else {
            let keep = if self.facts.dns_label.is_empty() {
                "Your DNS settings are left as they are".to_string()
            } else {
                format!("{} DNS stays in place, unlocked", self.facts.dns_label)
            };
            self.soft(&["dns", "unlock"], SHORT, &keep)
        }
    }

    fn autostart(&self) -> Outcome {
        let task = self.dwarpal(&["autostart", "disable"], SHORT);
        let entry = set_run_entry(RUN_NAME, None);
        match (task, entry) {
            (Ok(_), Ok(())) => Outcome::ok("Dwarpal no longer starts with Windows"),
            (Err(e), _) | (_, Err(e)) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn hooks(&self) -> Outcome {
        let mut problems = Vec::new();
        if let Err(e) = self.dwarpal(&["dev", "hooks", "uninstall", "--global"], SHORT) {
            problems.push(format!("global hooks: {e:#}"));
        }
        for p in &self.facts.projects {
            if !p.exists() {
                continue;
            }
            let path = p.display().to_string();
            if let Err(e) = self.dwarpal(&["dev", "hooks", "uninstall", &path], SHORT) {
                problems.push(format!("{path}: {e:#}"));
            }
        }
        if problems.is_empty() {
            Outcome::ok("Git hooks removed")
        } else {
            Outcome::fail(problems.join("; "))
        }
    }

    fn shortcuts(&self) -> Outcome {
        let mut problems = Vec::new();
        for link in [self.layout.start_menu_link(), self.layout.desktop_link()] {
            if link.exists() {
                if let Err(e) = fs::remove_file(&link) {
                    problems.push(format!("{}: {e}", link.display()));
                }
            }
        }
        if problems.is_empty() {
            Outcome::ok("Shortcuts removed")
        } else {
            Outcome::fail(problems.join("; "))
        }
    }

    fn data(&self) -> Outcome {
        let home = &self.layout.home;
        if !home.exists() {
            return Outcome::ok("Nothing left to delete");
        }
        match fs::remove_dir_all(home) {
            Ok(()) => Outcome::ok("Settings, history and quarantine deleted"),
            Err(e) => {
                sys::remove_later(home.clone());
                Outcome::fail(format!("some files were in use and will be removed in a moment ({e})"))
            }
        }
    }

    fn files(&self) -> Outcome {
        let dir = &self.layout.program_dir;
        if !dir.exists() {
            return Outcome::ok("Program files already removed");
        }
        let mut locked = Vec::new();
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                let path = e.path();
                if sys::same_file(&path, &std::env::current_exe().unwrap_or_default()) {
                    continue;
                }
                let removed = if path.is_dir() { fs::remove_dir_all(&path) } else { fs::remove_file(&path) };
                if removed.is_err() {
                    locked.push(e.file_name().to_string_lossy().into_owned());
                }
            }
        }
        sys::remove_later(dir.clone());
        if locked.is_empty() {
            Outcome::ok("Program files removed")
        } else {
            Outcome::fail(format!("still in use, removed when you close this window: {}", locked.join(", ")))
        }
    }

    fn exec(&self, step: &Step) -> Outcome {
        match step.id {
            "stop" => self.stop(),
            "app" => {
                sys::kill_app();
                Outcome::ok("App closed")
            }
            "firewall" => self.soft(&["firewall", "disable"], LONG, "Firewall rules removed"),
            "web" => self.soft(&["web", "disable"], LONG, "Web Shield is off"),
            "dns" => self.dns(),
            "autostart" => self.autostart(),
            "hooks" => self.hooks(),
            "shortcuts" => self.shortcuts(),
            "register" => match sys::delete_uninstall_key() {
                Ok(()) => Outcome::ok("Removed from Installed apps"),
                Err(e) => Outcome::fail(format!("{e:#}")),
            },
            "data" => self.data(),
            "files" => self.files(),
            other => Outcome::fail(format!("unknown step {other}")),
        }
    }

    pub fn run(&self, emit: &dyn Fn(Value)) -> Report {
        let steps = uninstall_steps(&self.options, &self.facts);
        run_plan(&steps, emit, |s| self.exec(s))
    }
}
