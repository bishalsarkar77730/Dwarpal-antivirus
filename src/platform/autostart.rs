use crate::config::Home;
#[cfg(windows)]
use anyhow::Context;
use anyhow::{bail, Result};
use std::path::Path;

pub const TASK_NAME: &str = "Dwarpal";

fn quote(p: &Path) -> String {
    format!("\"{}\"", p.display())
}

#[cfg(windows)]
pub fn enable(home: &Home, exe: &Path) -> Result<()> {
    let action = format!("{} --home {} start --background", quote(exe), quote(&home.root));
    let out = crate::platform::hidden_command("schtasks")
        .args(["/Create", "/TN", TASK_NAME, "/SC", "ONLOGON", "/RL", "HIGHEST", "/DELAY", "0000:30", "/F", "/TR"])
        .arg(&action)
        .output()
        .context("running schtasks")?;
    if !out.status.success() {
        bail!("schtasks failed (run from an administrator terminal): {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(windows)]
pub fn disable() -> Result<()> {
    let out = crate::platform::hidden_command("schtasks")
        .args(["/Delete", "/TN", TASK_NAME, "/F"])
        .output()
        .context("running schtasks")?;
    if !out.status.success() {
        bail!("schtasks failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(windows)]
pub fn is_enabled() -> bool {
    crate::platform::hidden_command("schtasks")
        .args(["/Query", "/TN", TASK_NAME])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(unix)]
pub fn enable(_home: &Home, _exe: &Path) -> Result<()> {
    bail!("autostart is only implemented for Windows; use a systemd user service or launchd agent")
}

#[cfg(unix)]
pub fn disable() -> Result<()> {
    bail!("autostart is only implemented for Windows")
}

#[cfg(unix)]
pub fn is_enabled() -> bool {
    false
}
