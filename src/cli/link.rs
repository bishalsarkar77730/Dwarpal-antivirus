use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;

#[derive(Debug, Subcommand)]
pub enum LinkCmd {
    #[command(about = "Show status")]
    Status,
}

pub fn run(_home: &Home, cmd: LinkCmd) -> Result<i32> {
    match cmd {
        LinkCmd::Status => Ok(0),
    }
}
