use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;

#[derive(Debug, Subcommand)]
pub enum ServiceCmd {
    #[command(about = "Show the Windows service status")]
    Status,
}

pub fn run(_home: &Home, cmd: ServiceCmd) -> Result<i32> {
    match cmd {
        ServiceCmd::Status => Ok(0),
    }
}
