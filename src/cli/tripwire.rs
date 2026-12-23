use super::commands::{EXIT_FAILURE, EXIT_OK};
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::tripwire::{self, DecoyHealth};

#[derive(Debug, Subcommand)]
pub enum TripwireCmd {
    #[command(about = "Show the ransomware tripwire status and check every decoy file")]
    Status,
    #[command(about = "Place (or repair) the hidden decoy files in every protected and watched folder")]
    Place,
    #[command(about = "Delete every decoy file (used by the uninstaller)")]
    Remove,
}

pub fn run(home: &Home, cmd: TripwireCmd) -> Result<i32> {
    match cmd {
        TripwireCmd::Status => {
            let cfg = home.load_config()?;
            let (state, decoys) = tripwire::status(home);
            println!("Tripwire   : {}", if cfg.tripwire.enabled { "on" } else { "off" });
            println!("Settings   : {}", tripwire::describe(&cfg.tripwire));
            println!("Placed     : {}", state.placed_at.as_deref().unwrap_or("never"));
            println!(
                "Triggered  : {} time(s), last {}",
                state.triggers,
                state.last_trigger.as_deref().unwrap_or("never")
            );
            if let Some(detail) = &state.last_detail {
                println!("Last event : {detail}");
            }
            println!("Decoys     : {}", decoys.len());
            let mut damaged = 0;
            for d in &decoys {
                if d.health.damaged() {
                    damaged += 1;
                }
                println!("  [{}] {} ({})", d.health.label(), d.path.display(), d.kind);
            }
            for s in &state.skipped {
                println!("  skipped {}: {}", s.folder.display(), s.reason);
            }
            let watched = tripwire::target_folders(home, &cfg);
            println!("Watched    : {} folder(s)", watched.len());
            for w in &watched {
                println!("  {}", w.display());
            }
            if damaged > 0 {
                println!("{damaged} decoy(s) are damaged: run `dwarpal tripwire place` to repair them.");
                return Ok(EXIT_FAILURE);
            }
            Ok(EXIT_OK)
        }
        TripwireCmd::Place => {
            let cfg = home.load_config()?;
            let rep = tripwire::place(home, &cfg)?;
            println!(
                "Decoys: {} placed, {} already in place, {} removed from folders no longer watched.",
                rep.placed, rep.kept, rep.removed
            );
            for s in &rep.skipped {
                println!("  skipped {}: {}", s.folder.display(), s.reason);
            }
            if !cfg.tripwire.enabled {
                println!("Note: the tripwire is turned off in settings, so protection removes them again.");
            }
            let (_, decoys) = tripwire::status(home);
            Ok(if decoys.iter().all(|d| d.health == DecoyHealth::Intact) { EXIT_OK } else { EXIT_FAILURE })
        }
        TripwireCmd::Remove => {
            let n = tripwire::remove(home)?;
            println!("Removed {n} decoy file(s).");
            Ok(EXIT_OK)
        }
    }
}
