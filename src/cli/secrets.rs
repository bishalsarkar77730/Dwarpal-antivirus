use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;

#[derive(Debug, Subcommand)]
pub enum SecretsCmd {
    #[command(about = "Show secret scanning status")]
    Status,
}

pub fn run(_home: &Home, cmd: SecretsCmd) -> Result<i32> {
    match cmd {
        SecretsCmd::Status => Ok(0),
    }
}
