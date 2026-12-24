use super::commands::EXIT_OK;
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::network::{self, Category, LinkReport, Tone};

#[derive(Debug, Subcommand)]
pub enum NetworkCmd {
    #[command(about = "Check the Wi-Fi security, the router and its DNS servers")]
    Check {
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(
        about = "Accept the DNS servers this network uses now, for example after you changed them in the router"
    )]
    Accept,
    #[command(about = "Forget all known networks and learn them again")]
    Forget,
}

pub fn run(home: &Home, cmd: NetworkCmd) -> Result<i32> {
    match cmd {
        NetworkCmd::Check { json } => check(home, json),
        NetworkCmd::Accept => {
            let n = network::accept(home)?;
            if n == 0 {
                println!("Nothing to accept: this network has no unknown DNS servers.");
            } else {
                println!("Accepted. Dwarpal won't warn about these DNS servers on this network again.");
            }
            Ok(EXIT_OK)
        }
        NetworkCmd::Forget => {
            let n = network::forget(home)?;
            println!("Forgot {n} network{}.", if n == 1 { "" } else { "s" });
            Ok(EXIT_OK)
        }
    }
}

fn heading(l: &LinkReport) -> String {
    let kind = match l.category {
        Some(Category::Public) => " (public network)",
        Some(Category::Private) => " (private network)",
        Some(Category::Company) => " (company network)",
        None => "",
    };
    format!("{}{kind}", l.adapter)
}

fn check(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let status = network::status(home, &cfg);
    let report = network::check(home, &cfg)?;
    if json {
        let all = serde_json::json!({ "status": status, "report": report });
        println!("{}", serde_json::to_string_pretty(&all)?);
        return Ok(EXIT_OK);
    }
    if report.links.is_empty() {
        println!("This PC is not connected to a network with a router.");
    }
    for l in &report.links {
        println!("{}", heading(l));
        for line in &l.lines {
            let mark = match line.tone {
                Tone::Ok => "ok",
                Tone::Info => "--",
                Tone::Warn => "!!",
            };
            println!("  [{mark}] {}", line.text);
        }
        if l.can_accept {
            println!("  If you changed the DNS servers yourself: dwarpal network accept");
        }
    }
    if report.sign_in {
        println!("This network wants you to sign in or accept its terms in a browser first.");
    }
    let state = if status.active {
        "on"
    } else if status.enabled {
        "not active"
    } else {
        "off"
    };
    println!("Automatic check when the network changes: {state} ({})", status.message);
    Ok(EXIT_OK)
}
