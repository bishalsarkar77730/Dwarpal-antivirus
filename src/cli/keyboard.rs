use super::commands::EXIT_OK;
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::keyboard::{self, Known};

#[derive(Debug, Subcommand)]
pub enum KeyboardCmd {
    #[command(about = "Show whether new keyboards are watched and which ones need a look")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(about = "List the keyboards Dwarpal knows")]
    List {
        #[arg(long, help = "Print the list as JSON")]
        json: bool,
    },
    #[command(about = "Mark a keyboard as yours, so Dwarpal stops asking about it")]
    Trust {
        #[arg(value_name = "ID", help = "ID shown by `dwarpal keyboard list`")]
        id: String,
    },
    #[command(about = "Forget a keyboard, so it counts as new the next time it is plugged in")]
    Forget {
        #[arg(value_name = "ID", help = "ID shown by `dwarpal keyboard list`")]
        id: String,
    },
}

pub fn run(home: &Home, cmd: KeyboardCmd) -> Result<i32> {
    match cmd {
        KeyboardCmd::Status { json } => status(home, json),
        KeyboardCmd::List { json } => list(home, json),
        KeyboardCmd::Trust { id } => {
            keyboard::trust(home, &id)?;
            println!("Marked as yours. Dwarpal won't ask about this keyboard again.");
            Ok(EXIT_OK)
        }
        KeyboardCmd::Forget { id } => {
            keyboard::forget(home, &id)?;
            println!("Forgotten. It counts as new the next time it is plugged in.");
            Ok(EXIT_OK)
        }
    }
}

fn line(k: &Known) -> String {
    let mark = if k.mine {
        "yours"
    } else if k.needs_review() {
        "please check"
    } else {
        "known"
    };
    format!("{}  {} ({}, {mark}, first seen {})", k.id, k.name, k.bus.label(), k.first_seen)
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let s = keyboard::status(home, &cfg);
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(EXIT_OK);
    }
    let state = if s.active {
        "active"
    } else if s.enabled {
        "not active"
    } else {
        "off"
    };
    println!("Fake keyboard alert: {state} ({})", s.message);
    println!("  Commands after plugging in: {}", if s.commands { "watched" } else { "not watched" });
    println!("  Known keyboards:            {}", s.known.len());
    if !s.learned {
        println!("  The keyboards you use now are learned when protection starts.");
    }
    if !s.review.is_empty() {
        println!("  Not confirmed yet:");
        for k in &s.review {
            println!("    {}", line(k));
        }
        println!("  If it is yours: dwarpal keyboard trust <ID>");
    }
    Ok(EXIT_OK)
}

fn list(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let known = keyboard::status(home, &cfg).known;
    if json {
        println!("{}", serde_json::to_string_pretty(&known)?);
        return Ok(EXIT_OK);
    }
    if known.is_empty() {
        println!("No keyboards known yet. They are learned when protection starts.");
    }
    for k in &known {
        println!("{}", line(k));
    }
    Ok(EXIT_OK)
}
