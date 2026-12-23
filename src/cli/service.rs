use anyhow::{bail, Context, Result};
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::migrate;
use dwarpal::platform::secure;
use dwarpal::platform::service::{self, ServiceConfig, State, Status};
use dwarpal::runtime::engine;
use std::path::PathBuf;

use super::commands::EXIT_NEEDS_ADMIN;

#[derive(Debug, Subcommand)]
pub enum ServiceCmd {
    #[command(
        about = "Install protection as a Windows service that starts with Windows (requires administrator)",
        long_about = "Install protection as the \"Dwarpal\" Windows service. It runs as LocalSystem, starts \
                      automatically shortly after boot, restarts after 5, 10 and 30 seconds if it fails, and only \
                      SYSTEM may stop or reconfigure it. Settings and protection state are moved into the protected \
                      folder (--secure-root, by default %ProgramData%\\Dwarpal), and both folders are passed to the \
                      service."
    )]
    Install {
        #[arg(long, help = "Only update an existing service; do nothing if it is not installed")]
        refresh: bool,
        #[arg(
            long,
            help = "Install even if dwarpal.exe is outside Program Files (unsafe: a user-writable program would run as SYSTEM)"
        )]
        force: bool,
    },
    #[command(about = "Stop and remove the Windows service (requires administrator)")]
    Uninstall,
    #[command(about = "Show the Windows service status")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(hide = true)]
    Run,
}

pub fn run(home: &Home, cmd: ServiceCmd) -> Result<i32> {
    match cmd {
        ServiceCmd::Install { refresh, force } => install(home, refresh, force),
        ServiceCmd::Uninstall => uninstall(),
        ServiceCmd::Status { json } => status(json),
        ServiceCmd::Run => {
            let home = home.clone();
            service::run_dispatcher(Box::new(move |stop| engine::run_service(&home, stop)))?;
            Ok(0)
        }
    }
}

fn needs_admin(e: anyhow::Error) -> Result<i32> {
    if service::needs_admin(&e) {
        eprintln!("error: {e:#}. Run this from an administrator terminal, or confirm the Windows permission prompt.");
        return Ok(EXIT_NEEDS_ADMIN);
    }
    Err(e)
}

fn install(home: &Home, refresh: bool, force: bool) -> Result<i32> {
    if refresh && service::query().is_none() {
        println!("The Dwarpal service is not installed; nothing to refresh.");
        return Ok(0);
    }
    if !dwarpal::platform::is_elevated() {
        return needs_admin(anyhow::Error::new(service::NeedsAdmin));
    }
    let exe: PathBuf = dunce::canonicalize(std::env::current_exe()?)?;
    if !force && !service::safe_exe_location(&exe, &service::program_dirs()) {
        bail!(
            "{} is not in Program Files. A service runs as SYSTEM, so its program must not be writable by normal users. \
             Install Dwarpal with the setup program, or pass --force if you understand the risk",
            exe.display()
        );
    }
    let secure = match home.is_hardened() {
        true => home.secure_root(),
        false => secure::default_root().context("the ProgramData folder is unknown; pass --secure-root")?,
    };
    let hardened = match migrate::harden(&home.root, &secure) {
        Ok(h) => h,
        Err(e) => return needs_admin(e.context(format!("preparing the protected folder {}", secure.display()))),
    };
    if let secure::Prepared::Replaced(aside) = &hardened.prepared {
        println!("{} was not created by Dwarpal; it was moved to {}.", secure.display(), aside.display());
    }
    for line in hardened.note.moved.iter().map(|m| format!("Moved {m} into the protected folder.")) {
        println!("{line}");
    }
    for p in &hardened.note.problems {
        println!("Note: {p}");
    }
    let home = Home::with_secure_root(home.root.clone(), secure.clone());
    let mut cfg = home.load_config()?;
    if !refresh || !cfg.service.is_captured() {
        let captured = ServiceConfig::capture_current_user();
        if captured != cfg.service {
            cfg.service = captured;
            home.save_config(&cfg)?;
        }
    }
    dwarpal::detection::feeds::protect_db_dir(&home, &dwarpal::detection::feeds::db_dir(&home, &cfg.detection));
    match service::install(&exe, &home.root, Some(&secure)) {
        Ok(existed) => {
            println!(
                "{} the Dwarpal service ({}).",
                if existed { "Updated" } else { "Installed" },
                service::DISPLAY_NAME
            );
            println!("It starts automatically with Windows, and only Windows itself can stop it.");
            println!("Data folder: {}", home.root.display());
            println!("Protected folder: {}", secure.display());
            Ok(0)
        }
        Err(e) => needs_admin(e),
    }
}

fn uninstall() -> Result<i32> {
    match service::uninstall() {
        Ok(true) => {
            println!("The Dwarpal service was stopped and removed.");
            Ok(0)
        }
        Ok(false) => {
            println!("The Dwarpal service is not installed.");
            Ok(0)
        }
        Err(e) => needs_admin(e),
    }
}

pub fn describe(s: &Status) -> String {
    let mut out = match (s.state, s.pid) {
        (State::Running, Some(pid)) => format!("running (pid {pid})"),
        (state, _) => state.label().to_string(),
    };
    if s.automatic == Some(true) {
        out.push_str(", starts with Windows");
    }
    match s.hardened {
        Some(true) => out.push_str(", protected against being stopped"),
        Some(false) => out.push_str(", NOT protected against being stopped"),
        None => {}
    }
    out
}

fn status(json: bool) -> Result<i32> {
    let st = service::query();
    if json {
        println!(
            "{}",
            serde_json::json!({
                "installed": st.is_some(),
                "state": st.as_ref().map(|s| s.state),
                "pid": st.as_ref().and_then(|s| s.pid),
                "automatic": st.as_ref().and_then(|s| s.automatic),
                "hardened": st.as_ref().and_then(|s| s.hardened),
            })
        );
        return Ok(0);
    }
    match st {
        Some(s) => {
            println!("Service     : {} ({})", service::SERVICE_NAME, describe(&s));
            if let Some(cmd) = &s.command {
                println!("Program     : {cmd}");
            }
        }
        None => println!("Service     : not installed"),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_service_state() {
        let s =
            Status { state: State::Running, pid: Some(42), automatic: Some(true), hardened: Some(true), command: None };
        assert_eq!(describe(&s), "running (pid 42), starts with Windows, protected against being stopped");
        let s =
            Status { state: State::Stopped, pid: None, automatic: Some(false), hardened: Some(false), command: None };
        assert_eq!(describe(&s), "stopped, NOT protected against being stopped");
    }
}
