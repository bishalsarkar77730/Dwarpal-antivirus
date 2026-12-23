use super::args::WebCmd;
use super::commands::{EXIT_FAILURE, EXIT_OK};
use anyhow::{bail, Result};
use dwarpal::config::Home;
use dwarpal::platform::is_elevated;
use dwarpal::web::{self, WebState};
use std::collections::HashSet;

fn require_admin(what: &str) -> Result<()> {
    if !is_elevated() {
        bail!("{what} edits the Windows hosts file, which needs administrator rights: run this from an administrator terminal");
    }
    Ok(())
}

pub fn web(home: &Home, cmd: WebCmd) -> Result<i32> {
    match cmd {
        WebCmd::Enable => {
            require_admin("turning on Web Shield")?;
            let mut cfg = home.load_config()?;
            println!("Downloading public malware and phishing blocklists (nothing about you is sent)...");
            let state = match web::update(home, &cfg.web) {
                Ok(s) => s,
                Err(e) if !web::load_blocklist(home).is_empty() => {
                    println!("note: {e:#}");
                    WebState::load(home)
                }
                Err(e) => return Err(e),
            };
            let n = web::apply(home)?;
            cfg.web.enabled = true;
            home.save_config(&cfg)?;
            for s in &state.sources {
                println!("  {s}");
            }
            println!("Web Shield is on: {n} dangerous sites are blocked in every browser and app.");
            println!("The list refreshes every {} hours while protection runs.", cfg.web.update_hours);
        }
        WebCmd::Disable => {
            require_admin("turning off Web Shield")?;
            let removed = web::remove()?;
            let mut cfg = home.load_config()?;
            cfg.web.enabled = false;
            home.save_config(&cfg)?;
            println!(
                "Web Shield is off{}.",
                if removed { "; its entries were removed from the hosts file" } else { "" }
            );
        }
        WebCmd::Update => {
            require_admin("updating Web Shield")?;
            let cfg = home.load_config()?;
            let state = web::update(home, &cfg.web)?;
            let n = if cfg.web.enabled { web::apply(home)? } else { state.domains };
            println!(
                "Blocklist updated: {n} sites{}.",
                if cfg.web.enabled { " blocked" } else { " (Web Shield is off)" }
            );
        }
        WebCmd::Status => {
            let cfg = home.load_config()?;
            let state = WebState::load(home);
            println!("Web Shield : {}", if cfg.web.enabled { "on" } else { "off" });
            println!("Blocked    : {} sites", web::load_blocklist(home).len());
            println!("Updated    : {}", state.updated.as_deref().unwrap_or("never"));
            println!("Repairs    : {} hosts file hijack(s) removed", state.repairs);
            match web::read_hosts() {
                Ok(text) => {
                    let hijacks = web::hijacks(&text);
                    if hijacks.is_empty() {
                        println!("Hosts file : clean");
                    } else {
                        println!("Hosts file : {} suspicious redirect(s)!", hijacks.len());
                        for h in hijacks {
                            println!("  line {}: {} -> {}", h.line, h.domain, h.address);
                        }
                        return Ok(EXIT_FAILURE);
                    }
                }
                Err(e) => println!("Hosts file : could not read ({e:#})"),
            }
        }
        WebCmd::Check { site } => {
            let host = web::host_of(&site).unwrap_or(site);
            let set: HashSet<String> = web::load_blocklist(home).into_iter().collect();
            if web::is_blocked(&set, &host) {
                println!("{host} is on the blocklist (malware or phishing).");
                return Ok(2);
            }
            println!("{host} is not on the blocklist.");
        }
    }
    Ok(EXIT_OK)
}
