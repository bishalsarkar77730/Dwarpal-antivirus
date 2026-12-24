use crate::install::{cli_args, dwarpal_home, read_config};
use crate::plan::{
    db_dir_or_default, remove_except, run_plan, uninstall_steps, Facts, Layout, Outcome, Report, Step,
    UninstallOptions, RUN_NAME,
};
use crate::{drives, sys};
use anyhow::{anyhow, Result};
use dwarpal::platform::service;
use dwarpal::protection::lock;
use dwarpal::protection::scripts::register;
use dwarpal::protection::snapshots::vaultdir;
use dwarpal_ui::win::set_run_entry;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

const SHORT: Duration = Duration::from_secs(90);
const LONG: Duration = Duration::from_secs(300);

fn remove_entry(path: &Path) -> std::io::Result<()> {
    let kind = fs::symlink_metadata(path)?.file_type();
    if kind.is_symlink() {
        fs::remove_dir(path).or_else(|_| fs::remove_file(path))
    } else if kind.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn clear_vault(dir: &Path, parent: Option<&Path>, later: impl Fn(PathBuf)) -> Result<(), String> {
    let mut busy = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            if !vaultdir::is_vault_entry(&e.file_name().to_string_lossy()) {
                continue;
            }
            let path = e.path();
            if let Err(err) = remove_entry(&path) {
                if path.is_dir() && !path.is_symlink() {
                    later(path.clone());
                }
                busy.push(format!("{} ({err})", path.display()));
            }
        }
    }
    if fs::remove_dir(dir).is_ok() {
        if let Some(parent) = parent {
            let _ = fs::remove_dir(parent);
        }
    }
    if busy.is_empty() {
        Ok(())
    } else {
        Err(busy.join("; "))
    }
}

pub fn facts(layout: &Layout) -> Facts {
    let cfg = read_config(layout);
    let mut facts = Facts::from_config(&cfg);
    facts.db_dir = db_dir_or_default(&cfg, &[layout.db_fallback(), layout.home.join("db")]);
    facts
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
        sys::run_checked(&cli, &self.args(args), timeout)
    }

    fn args(&self, args: &[&str]) -> Vec<String> {
        if self.cli().is_some_and(|c| c == self.layout.cli()) {
            cli_args(&self.layout, args)
        } else {
            self.layout.cli_args(args)
        }
    }

    fn soft(&self, args: &[&str], timeout: Duration, done: &str) -> Outcome {
        match self.dwarpal(args, timeout) {
            Ok(_) => Outcome::ok(done),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn stop(&self) -> Outcome {
        if lock::remove(&dwarpal_home(&self.layout)).is_err() {
            let _ = lock::pause_for_setup(&dwarpal_home(&self.layout));
        }
        let removed = service::uninstall();
        let Some(cli) = self.cli() else {
            return match removed {
                Ok(true) => Outcome::ok("Protection stopped and the Windows service removed"),
                Ok(false) => Outcome::ok("Protection was not running"),
                Err(e) => Outcome::fail(format!("the Windows service could not be removed: {e:#}")),
            };
        };
        let result = sys::run(&cli, &self.args(&["stop"]), Duration::from_secs(25), false);
        thread::sleep(Duration::from_millis(600));
        let online = sys::run(&cli, &self.args(&["panic", "off"]), LONG, false);
        let _ = sys::run(&cli, &self.args(&["net", "unblock", "--all"]), LONG, false);
        let _ = sys::run(&cli, &self.args(&["tripwire", "remove"]), SHORT, false);
        let _ = sys::run(&cli, &self.args(&["traps", "remove"]), SHORT, false);
        let _ = sys::run(&cli, &self.args(&["stealer", "disarm"]), SHORT, false);
        match (removed, result) {
            (Err(e), _) => Outcome::fail(format!("the Windows service could not be removed: {e:#}")),
            (Ok(_), Ok((0, _))) if !matches!(online, Ok((0, _))) => Outcome::warn(
                "The panic button could not be checked. If the internet stays off, Windows turns it back on at the time limit",
            ),
            (Ok(svc), Ok((0, _))) => Outcome::ok(if svc {
                "Protection stopped and the Windows service removed"
            } else {
                "Protection stopped"
            }),
            (Ok(_), Ok((code, _))) => Outcome::fail(format!("protection did not stop cleanly (code {code})")),
            (Ok(_), Err(e)) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn database(&self) -> Outcome {
        let Some(dir) = &self.facts.db_dir else { return Outcome::ok("No separate database folder") };
        match drives::remove(dir) {
            Ok(note) => Outcome::ok(note),
            Err(e) => Outcome::fail(format!("{e:#}")),
        }
    }

    fn dns(&self) -> Outcome {
        let guard = self.dwarpal(&["dns", "guard", "off"], LONG);
        let outcome = self.dns_settings();
        match guard {
            Err(e) if matches!(outcome.state, crate::plan::State::Ok) => {
                Outcome::warn(format!("{}; the DNS guard step reported: {e:#}", outcome.detail))
            }
            _ => outcome,
        }
    }

    fn dns_settings(&self) -> Outcome {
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
        let keep = self.facts.db_dir.as_deref().filter(|d| !self.options.delete_db && d.exists());
        let dirs = [&self.layout.secure, &self.layout.home];
        if dirs.iter().all(|d| !d.exists()) {
            return Outcome::ok("Nothing left to delete");
        }
        let mut busy = Vec::new();
        let mut kept = false;
        for dir in dirs {
            match remove_except(dir, keep) {
                Ok(k) => kept |= k,
                Err(e) => {
                    if keep.is_none() {
                        sys::remove_later(dir.clone());
                    }
                    busy.push(format!("{} ({e})", dir.display()));
                }
            }
        }
        if let Err(e) = self.remove_vault() {
            busy.push(e);
        }
        if !busy.is_empty() {
            return Outcome::fail(format!(
                "some files were in use and will be removed in a moment: {}",
                busy.join("; ")
            ));
        }
        if kept {
            Outcome::ok("Settings, history and quarantine deleted; the detection database was kept")
        } else {
            Outcome::ok("Settings, history and quarantine deleted")
        }
    }

    fn remove_vault(&self) -> Result<(), String> {
        let Some(dir) = self.facts.vault_dir.as_deref() else { return Ok(()) };
        if !dir.join(vaultdir::MARKER).is_file() {
            return Ok(());
        }
        let parent = vaultdir::owned_parent(dir);
        clear_vault(dir, parent.as_deref(), sys::remove_later)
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
                    if path.is_file() {
                        sys::remove_at_restart(&path);
                    }
                    locked.push(e.file_name().to_string_lossy().into_owned());
                }
            }
        }
        sys::remove_later(dir.clone());
        if locked.is_empty() {
            Outcome::ok("Program files removed")
        } else {
            sys::remove_at_restart(dir);
            Outcome::warn(format!(
                "still used by an open program, removed when you close it or restart the PC: {}",
                locked.join(", ")
            ))
        }
    }

    fn exec(&self, step: &Step) -> Outcome {
        match step.id {
            "stop" => self.stop(),
            "app" => {
                sys::kill_app();
                Outcome::ok("App closed")
            }
            "scripts" => match register::unregister() {
                Ok(_) => Outcome::ok("Windows no longer asks Dwarpal about scripts"),
                Err(e) => Outcome::fail(format!("{e:#}")),
            },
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
            "database" => self.database(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn scratch(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("dwarpal-setup-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn vault_in(parent: &Path) -> PathBuf {
        let dir = parent.join("vault");
        fs::create_dir_all(dir.join("objects")).unwrap();
        fs::create_dir_all(dir.join("self")).unwrap();
        fs::write(dir.join("objects").join("a".repeat(64)), b"copy").unwrap();
        fs::write(dir.join("self").join("dwarpal.bin"), b"bin").unwrap();
        fs::write(dir.join("manifest.json"), b"{}").unwrap();
        fs::write(dir.join("self.json"), b"{}").unwrap();
        fs::write(dir.join(".manifest.json.dwarpal-tmp"), b"{").unwrap();
        fs::write(dir.join(vaultdir::MARKER), b"Dwarpal vault folder\r\n").unwrap();
        dir
    }

    #[test]
    fn a_vault_with_user_files_keeps_them_and_its_folder() {
        let base = scratch("vault-user");
        let parent = base.join("Dwarpal");
        let dir = vault_in(&parent);
        fs::write(dir.join("holiday.jpg"), b"photo").unwrap();
        fs::create_dir_all(dir.join("Taxes")).unwrap();
        fs::write(dir.join("Taxes").join("2025.pdf"), b"pdf").unwrap();
        let later = RefCell::new(Vec::new());
        clear_vault(&dir, Some(&parent), |p| later.borrow_mut().push(p)).unwrap();
        assert_eq!(fs::read(dir.join("holiday.jpg")).unwrap(), b"photo");
        assert_eq!(fs::read(dir.join("Taxes").join("2025.pdf")).unwrap(), b"pdf");
        for name in ["objects", "self", "manifest.json", "self.json", ".manifest.json.dwarpal-tmp", vaultdir::MARKER] {
            assert!(!dir.join(name).exists(), "{name} is removed");
        }
        assert!(parent.is_dir());
        assert!(later.borrow().is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_vault_with_only_its_own_files_goes_with_its_empty_parent() {
        let base = scratch("vault-only");
        let parent = base.join("Dwarpal");
        let dir = vault_in(&parent);
        clear_vault(&dir, Some(&parent), |_| {}).unwrap();
        assert!(!dir.exists());
        assert!(!parent.exists());
        assert!(base.is_dir());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_parent_with_other_files_is_kept() {
        let base = scratch("vault-parent");
        let parent = base.join("Dwarpal");
        let dir = vault_in(&parent);
        fs::write(parent.join("notes.txt"), b"mine").unwrap();
        clear_vault(&dir, Some(&parent), |_| {}).unwrap();
        assert!(!dir.exists());
        assert_eq!(fs::read(parent.join("notes.txt")).unwrap(), b"mine");
        let _ = fs::remove_dir_all(&base);
    }
}
