#![warn(missing_debug_implementations, rust_2018_idioms)]

pub mod plan;
#[cfg(windows)]
pub mod probe;

#[cfg(windows)]
mod drives;
#[cfg(windows)]
mod install;
#[cfg(windows)]
mod payload;
#[cfg(windows)]
mod sys;
#[cfg(windows)]
mod ui;
#[cfg(windows)]
mod uninstall;

#[cfg(windows)]
pub use app::run;

#[cfg(windows)]
mod app {
    use crate::install::{Installer, Updater};
    use crate::plan::{
        is_relocation_dir, parse_launch, relaunch_args, same_path, settle_launch, InstallOptions, Launch, Layout, Mode,
        UninstallOptions, RELOCATION_PREFIX,
    };
    use crate::uninstall::{self, Uninstaller};
    use crate::{drives, payload, probe, sys, ui};
    use serde_json::Value;
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::Path;
    use std::process::Command;
    use std::sync::Mutex;

    fn relocate(exe: &Path, args: &[String]) -> Option<i32> {
        let dir = std::env::temp_dir().join(format!("{RELOCATION_PREFIX}{}", std::process::id()));
        fs::create_dir_all(&dir).ok()?;
        let copy = dir.join("uninstall.exe");
        fs::copy(exe, &copy).ok()?;
        let status = Command::new(&copy).args(relaunch_args(args)).current_dir(&dir).status().ok()?;
        Some(status.code().unwrap_or(1))
    }

    fn silent(launch: Launch, layout: Layout) -> i32 {
        let log = Mutex::new(File::create(std::env::temp_dir().join("dwarpal-setup.log")).ok());
        let write = |line: String| {
            if let Ok(mut guard) = log.lock() {
                if let Some(f) = guard.as_mut() {
                    let _ = writeln!(f, "{line}");
                }
            }
        };
        let emit = |v: Value| match v["type"].as_str() {
            Some("step") if v["state"] != "run" => write(format!(
                "{:<10} {:<5} {}",
                v["id"].as_str().unwrap_or_default(),
                v["state"].as_str().unwrap_or_default(),
                v["detail"].as_str().unwrap_or_default()
            )),
            Some("done") => write(match v["error"].as_str() {
                Some(e) => format!("failed: {e}"),
                None => "finished".into(),
            }),
            _ => {}
        };
        let report = match launch.mode {
            Mode::Install => {
                if !payload::present() {
                    write("this build has no Dwarpal payload; build it with scripts\\package.ps1".into());
                    return 1;
                }
                let (docs_on, _) = probe::documents_choice();
                let options = InstallOptions::recommended(probe::git().is_some(), docs_on);
                let db = drives::default_dir(&layout);
                let db_dir = (drives::describe(&db, &layout)["ok"] == true).then_some(db);
                Installer { layout, options, documents: probe::documents(), db_dir }.run(&emit)
            }
            Mode::Update => {
                if !payload::present() {
                    write("this build has no Dwarpal payload; build it with scripts\\package.ps1".into());
                    return 1;
                }
                Updater::new(layout).run(&emit)
            }
            Mode::Uninstall => {
                let facts = uninstall::facts(&layout);
                Uninstaller { layout, options: UninstallOptions::default(), facts }.run(&emit)
            }
        };
        i32::from(!report.ok)
    }

    pub fn run() -> i32 {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let exe = std::env::current_exe().unwrap_or_default();
        let launch = parse_launch(&exe, &args);
        let temp = std::env::temp_dir();
        let _ = std::env::set_current_dir(&temp);
        let Some(layout) = Layout::detect() else { return 1 };
        let launch = settle_launch(launch, layout.cli().is_file(), &args);
        let here = exe.parent().map(Path::to_path_buf).unwrap_or_default();
        if launch.mode == Mode::Uninstall && !launch.relocated && same_path(&here, &layout.program_dir) {
            if let Some(code) = relocate(&exe, &args) {
                return code;
            }
        }
        if launch.relocated && is_relocation_dir(&here, &temp) {
            sys::remove_later(here);
        }
        if !dwarpal_ui::win::first_instance("Local\\DwarpalSetup") {
            return 0;
        }
        let code = if launch.silent { silent(launch, layout) } else { ui::run(launch, layout) };
        sys::flush_cleanup();
        code
    }
}
