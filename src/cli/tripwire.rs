use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;

#[derive(Debug, Subcommand)]
pub enum TripwireCmd {
    #[command(about = "Show the ransomware tripwire status")]
    Status,
}

pub fn run(_home: &Home, cmd: TripwireCmd) -> Result<i32> {
    match cmd {
        TripwireCmd::Status => Ok(0),
    }
}
