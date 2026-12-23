use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;

#[derive(Debug, Subcommand)]
pub enum DbCmd {
    #[command(about = "Show the state of the detection database")]
    Status,
}

pub fn run(_home: &Home, cmd: DbCmd) -> Result<i32> {
    match cmd {
        DbCmd::Status => Ok(0),
    }
}
