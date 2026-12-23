use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;

#[derive(Debug, Subcommand)]
pub enum PersistenceCmd {
    #[command(about = "Show persistence watch status")]
    Status,
}

pub fn run(_home: &Home, cmd: PersistenceCmd) -> Result<i32> {
    match cmd {
        PersistenceCmd::Status => Ok(0),
    }
}
