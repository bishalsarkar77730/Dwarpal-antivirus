use crate::payload;
use crate::plan::{install_steps, run_plan, uninstall_values, InstallOptions, Layout, Outcome, Report, Step, RUN_NAME};
use crate::sys;
use anyhow::{Context, Result};
use dwarpal_ui::win::set_run_entry;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

const SHORT: Duration = Duration::from_secs(90);
const LONG: Duration = Duration::from_secs(600);
const VERY_LONG: Duration = Duration::from_secs(1800);

pub struct Installer {
    pub layout: Layout,
    pub options: InstallOptions,
    pub documents: Option<PathBuf>,
}

impl Installer {
    fn dwarpal(&self, args: &[&str], timeout: Duration) -> Result<String> {
        sys::run_checked(&self.layout.cli(), &self.layout.cli_args(args), timeout)
    }

    fn soft(&self, args: &[&str], timeout: Duration, done: &str) -> Outcome {
        match self.dwarpal(args, timeout) {
            Ok(_) => Outcome::ok(done),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn prepare(&self) -> Outcome {
        let existing = [self.layout.cli(), self.layout.home_cli()].into_iter().find(|p| p.is_file());
        let mut note = "Nothing to close";
        if let Some(cli) = existing {
            let _ = sys::run(&cli, &self.layout.cli_args(&["stop"]), Duration::from_secs(25), false);
            note = "Closed the running version";
        }
        sys::kill_app();
        thread::sleep(Duration::from_millis(800));
        payload::sweep_old(&self.layout.program_dir);
        Outcome::ok(note)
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
            let _ = self.dwarpal(&["autostart", "disable"], SHORT);
            let _ = set_run_entry(RUN_NAME, None);
            return Outcome::ok("Dwarpal starts only when you open it");
        }
        let task = self.dwarpal(&["autostart", "enable"], SHORT);
        let entry = set_run_entry(RUN_NAME, Some(&self.layout.run_command()));
        match (task, entry) {
            (Ok(_), Ok(())) => Outcome::ok("Starts about 30 seconds after you sign in"),
            (Err(e), _) | (_, Err(e)) => Outcome::fail(format!("{e:#}")),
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
        match sys::run(&self.layout.cli(), &self.layout.cli_args(&["start", "--background"]), SHORT, false) {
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
            "engine" => wrap(self.engine()),
            "shortcuts" => wrap(self.shortcuts()),
            "register" => wrap(self.register()),
            "autostart" => self.autostart(),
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
        let steps = install_steps(&self.options);
        run_plan(&steps, emit, |s| self.exec(s))
    }
}
