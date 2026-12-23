use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::privacy::{self, AlertOn};

#[derive(Debug, Subcommand)]
pub enum PrivacyCmd {
    #[command(about = "Show which apps are using the camera or microphone now, and recent use")]
    Status,
    #[command(about = "Never alert when this app uses the camera or microphone")]
    Allow {
        #[arg(help = "Full path of the program, its file name, or a Microsoft Store package name")]
        path: String,
    },
    #[command(about = "Remove an app from the allow list and clear its recent history")]
    Forget {
        #[arg(help = "The path or name exactly as it was allowed or as it appears in the recent list")]
        path: String,
    },
}

pub fn run(home: &Home, cmd: PrivacyCmd) -> Result<i32> {
    match cmd {
        PrivacyCmd::Status => status(home),
        PrivacyCmd::Allow { path } => {
            if privacy::allow(home, &path)? {
                println!("Allowed {path}. Dwarpal will not alert when it uses the camera or microphone.");
            } else {
                println!("{path} is already allowed.");
            }
            Ok(0)
        }
        PrivacyCmd::Forget { path } => {
            let (removed, dropped) = privacy::forget(home, &path)?;
            match (removed, dropped) {
                (false, 0) => println!("{path} was not allowed and has no recent history."),
                _ => println!(
                    "{}{} recent entr{} cleared.",
                    if removed { "Removed from the allow list. " } else { "" },
                    dropped,
                    if dropped == 1 { "y" } else { "ies" }
                ),
            }
            Ok(0)
        }
    }
}

fn status(home: &Home) -> Result<i32> {
    let cfg = home.load_config()?.privacy;
    let mode = match cfg.alert_on {
        AlertOn::Unknown => "alerts for unknown apps",
        AlertOn::All => "alerts for every app",
    };
    println!("Camera and microphone alerts: {} ({mode})", if cfg.enabled { "on" } else { "off" });
    let all = privacy::current();
    let now: Vec<_> = all.iter().filter(|u| u.in_use()).collect();
    println!();
    if now.is_empty() {
        println!("Nothing is using the camera or microphone right now.");
    } else {
        println!("In use now:");
        for u in &now {
            println!(
                "  {:<11} {:<28} since {}  {}",
                u.device.label(),
                u.name(),
                privacy::filetime_to_local(u.start),
                u.app
            );
        }
    }
    let state = privacy::load_state(home).unwrap_or_default();
    println!();
    if state.recent.is_empty() {
        let mut past: Vec<_> = all.iter().filter(|u| !u.in_use()).collect();
        past.sort_by_key(|u| std::cmp::Reverse(u.stop));
        if past.is_empty() {
            println!("No recent use recorded yet.");
        } else {
            println!("Last used, as recorded by Windows:");
            for u in past.iter().take(10) {
                println!("  {}  {:<11} {}", privacy::filetime_to_local(u.stop), u.device.label(), u.name());
            }
        }
    } else {
        println!("Recent use:");
        for r in state.recent.iter().take(20) {
            let until = r.stop.as_deref().unwrap_or("still on");
            let flag = if r.alerted { "!" } else { " " };
            println!("{flag} {}  to {until:<19}  {:<11} {:<28} {}", r.start, r.device, r.name, r.verdict);
        }
    }
    if !cfg.allow.is_empty() {
        println!();
        println!("Allowed apps:");
        for a in &cfg.allow {
            println!("  {a}");
        }
    }
    Ok(0)
}
