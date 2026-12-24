use super::args::{AutostartCmd, FirewallCmd};
use super::commands::EXIT_OK;
use anyhow::{bail, Context, Result};
use dwarpal::config::Home;
use dwarpal::firewall::LAYER_NAMES;
use dwarpal::platform::{autostart, is_elevated};
use dwarpal::runtime::guardian::{self, Integrity};
use std::path::PathBuf;

pub fn layer_name(layer: u8) -> &'static str {
    LAYER_NAMES.get(layer as usize).copied().unwrap_or("Unknown")
}

fn require_admin(what: &str) -> Result<()> {
    if !is_elevated() {
        bail!("{what} needs administrator rights: run this from an administrator terminal");
    }
    Ok(())
}

fn launch_exe(home: &Home) -> Result<PathBuf> {
    if matches!(guardian::integrity(home), Integrity::Intact) {
        Ok(home.installed_exe())
    } else {
        std::env::current_exe().context("locating the dwarpal executable")
    }
}

pub fn autostart(home: &Home, cmd: AutostartCmd) -> Result<i32> {
    match cmd {
        AutostartCmd::Enable => {
            require_admin("enabling autostart")?;
            let exe = launch_exe(home)?;
            if !matches!(guardian::integrity(home), Integrity::Intact) {
                println!(
                    "note: Dwarpal is not installed; run `dwarpal install` first so the task starts a self-repairing copy."
                );
            }
            autostart::enable(home, &exe)?;
            println!("Dwarpal will start automatically at logon ({} start --background).", exe.display());
        }
        AutostartCmd::Disable => {
            autostart::disable()?;
            println!("Autostart disabled.");
        }
        AutostartCmd::Status => {
            if autostart::is_enabled() {
                println!("Autostart: on (scheduled task \"{}\" exists)", autostart::TASK_NAME);
            } else {
                println!("Autostart: off");
            }
        }
    }
    Ok(EXIT_OK)
}

#[cfg(not(windows))]
pub fn firewall(_home: &Home, _cmd: FirewallCmd) -> Result<i32> {
    bail!("the firewall is only supported on Windows")
}

#[cfg(windows)]
pub fn firewall(home: &Home, cmd: FirewallCmd) -> Result<i32> {
    match cmd {
        FirewallCmd::Enable => fw::enable(home),
        FirewallCmd::Disable => fw::disable(home),
        FirewallCmd::Status => fw::status(home),
        FirewallCmd::Plan { layer } => fw::show_plan(home, layer),
        FirewallCmd::Reset => {
            let mut state = dwarpal::firewall::FirewallState::load(home);
            state.layer = 0;
            state.save(home);
            println!("Firewall layer reset to 0 ({}).", layer_name(0));
            Ok(EXIT_OK)
        }
    }
}

#[cfg(windows)]
mod fw {
    use super::{layer_name, require_admin};
    use crate::cli::commands::EXIT_OK;
    use anyhow::Result;
    use chrono::{Local, TimeZone};
    use dwarpal::config::Home;
    use dwarpal::firewall::{apply, drift, observe, plan, remove_all, FirewallState, Plan};
    use dwarpal::platform::is_elevated;
    use std::path::PathBuf;
    use std::thread;
    use std::time::Duration;

    fn self_exe(home: &Home) -> Option<PathBuf> {
        let installed = home.installed_exe();
        if installed.is_file() {
            Some(installed)
        } else {
            std::env::current_exe().ok()
        }
    }

    fn current_plan(home: &Home, layer: Option<u8>) -> Result<Plan> {
        let cfg = home.load_config()?;
        let layer = layer.unwrap_or_else(|| FirewallState::load(home).layer);
        Ok(plan(&cfg.firewall, layer, self_exe(home).as_deref()))
    }

    pub fn enable(home: &Home) -> Result<i32> {
        require_admin("enabling the firewall")?;
        let mut cfg = home.load_config()?;
        cfg.firewall.enabled = true;
        home.save_config(&cfg)?;
        let state = FirewallState::load(home);
        let desired = plan(&cfg.firewall, state.layer, self_exe(home).as_deref());
        let done = apply(&desired, &observe(), true)?;
        for action in &done {
            println!("  {action}");
        }
        let remaining = drift(&desired, &observe());
        println!(
            "Firewall enabled at layer {} ({}) with {} Dwarpal rule(s).",
            desired.layer,
            layer_name(desired.layer),
            desired.rules.len()
        );
        if remaining.is_empty() {
            println!("Verified: the firewall matches the plan.");
        } else {
            println!("Still differs from the plan:");
            for p in &remaining {
                println!("  - {}", p.desc);
            }
        }
        println!(
            "The engine (`dwarpal start`, ideally launched via `dwarpal autostart enable`) keeps it self-healing:"
        );
        println!("every tampering attempt is repaired immediately and raises the protection layer.");
        Ok(EXIT_OK)
    }

    pub fn disable(home: &Home) -> Result<i32> {
        require_admin("disabling the firewall")?;
        match dwarpal::firewall::panic::release(home) {
            Ok(true) => println!("The internet is back on."),
            Ok(false) => {}
            Err(e) => eprintln!("the panic button could not be undone cleanly: {e:#}"),
        }
        let mut cfg = home.load_config()?;
        cfg.firewall.enabled = false;
        let unblocked = std::mem::take(&mut cfg.firewall.blocked_apps).len();
        home.save_config(&cfg)?;
        println!("Waiting for the firewall sentinel to stand down...");
        thread::sleep(Duration::from_secs(3));
        let removed = remove_all()?;
        let mut state = FirewallState::load(home);
        state.layer = 0;
        state.save(home);
        println!("Firewall protection disabled: removed {removed} Dwarpal rule(s) and restored the default policy.");
        if unblocked > 0 {
            println!("{unblocked} blocked program(s) can use the internet again.");
        }
        Ok(EXIT_OK)
    }

    pub fn status(home: &Home) -> Result<i32> {
        let cfg = home.load_config()?;
        let state = FirewallState::load(home);
        let desired = plan(&cfg.firewall, state.layer, self_exe(home).as_deref());
        let obs = observe();
        let last = state
            .last_tamper
            .and_then(|t| Local.timestamp_opt(t, 0).single())
            .map_or("never".to_string(), |t| t.format("%Y-%m-%d %H:%M:%S").to_string());
        println!("Enabled       : {}", if cfg.firewall.enabled { "yes" } else { "no (run `dwarpal firewall enable`)" });
        println!("Elevated      : {}", if is_elevated() { "yes" } else { "no (read-only view)" });
        println!("Layer         : {} ({}), max {}", state.layer, layer_name(state.layer), cfg.firewall.max_layer);
        println!("Tamper events : {}", state.tamper_events);
        println!("Last tamper   : {last}");
        println!("Dwarpal rules   : {} present, {} planned", obs.rules.len(), desired.rules.len());
        for p in &obs.profiles {
            let mut flags = vec![if p.enabled { "on" } else { "OFF" }];
            if p.policy_disabled {
                flags.push("disabled by policy");
            }
            if p.shields_up {
                flags.push("shields up");
            }
            if p.outbound_block {
                flags.push("outbound blocked");
            }
            if p.inbound_allow {
                flags.push("INBOUND ALLOW");
            }
            println!("  {:<8}    : {}", p.name, flags.join(", "));
        }
        if !cfg.firewall.enabled {
            println!("Drift         : not checked (firewall protection is disabled)");
            return Ok(EXIT_OK);
        }
        let problems = drift(&desired, &obs);
        if problems.is_empty() {
            println!("Drift         : none");
        } else {
            println!("Drift         :");
            for p in &problems {
                println!("  - {}{}", p.desc, if p.tamper { "" } else { " (cleanup)" });
            }
        }
        Ok(EXIT_OK)
    }

    pub fn show_plan(home: &Home, layer: Option<u8>) -> Result<i32> {
        let desired = current_plan(home, layer)?;
        println!("Layer {} ({}): {} rule(s)", desired.layer, layer_name(desired.layer), desired.rules.len());
        let inbound = if desired.inbound_always { "blockinboundalways" } else { "blockinbound" };
        let outbound = if desired.outbound_block { "blockoutbound" } else { "allowoutbound" };
        println!("netsh advfirewall set allprofiles state on");
        println!("netsh advfirewall set allprofiles firewallpolicy {inbound},{outbound}");
        for rule in &desired.rules {
            let args: Vec<String> =
                rule.netsh_add().into_iter().map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a }).collect();
            println!("netsh {}", args.join(" "));
        }
        Ok(EXIT_OK)
    }
}
