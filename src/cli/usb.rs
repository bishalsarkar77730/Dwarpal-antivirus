use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;

#[derive(Debug, Subcommand)]
pub enum UsbCmd {
    #[command(about = "Show USB protection status")]
    Status,
}

pub fn run(_home: &Home, cmd: UsbCmd) -> Result<i32> {
    match cmd {
        UsbCmd::Status => Ok(0),
    }
}
