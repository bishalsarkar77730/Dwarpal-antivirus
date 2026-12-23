use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;

#[derive(Debug, Subcommand)]
pub enum RemoteCmd {
    #[command(about = "Show status")]
    Status,
}

pub fn run(_home: &Home, cmd: RemoteCmd) -> Result<i32> {
    match cmd {
        RemoteCmd::Status => Ok(0),
    }
}
