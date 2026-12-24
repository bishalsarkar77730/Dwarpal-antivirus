use super::commands::{EXIT_FAILURE, EXIT_OK};
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::stealer::{self, traps};

#[derive(Debug, Subcommand)]
pub enum TrapsCmd {
    #[command(about = "Show whether the trap files are in place and being watched")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(about = "Delete every trap file (administrator; used by the uninstaller)")]
    Remove,
}

pub fn run(home: &Home, cmd: TrapsCmd) -> Result<i32> {
    match cmd {
        TrapsCmd::Status { json } => status(home, json),
        TrapsCmd::Remove => {
            let n = traps::remove(home)?;
            println!("Removed {n} trap file(s).");
            let cfg = home.load_config()?;
            if n > 0 && traps::wanted(&cfg) {
                println!("Trap passwords are still turned on, so protection puts them back within a few minutes.");
            }
            Ok(EXIT_OK)
        }
    }
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let s = traps::status(home, &cfg, &stealer::status(home, &cfg));
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
    } else {
        let state = if s.active {
            "active"
        } else if s.enabled {
            "not active"
        } else {
            "off"
        };
        println!("Trap passwords: {state} ({})", s.message);
        for f in &s.files {
            println!("  [{}] {} ({})", if f.intact { "ready" } else { "missing" }, f.path.display(), f.label);
        }
    }
    Ok(if s.enabled && !s.active { EXIT_FAILURE } else { EXIT_OK })
}
