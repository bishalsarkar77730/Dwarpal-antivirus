use super::commands::EXIT_OK;
use anyhow::Result;
use dwarpal::config::Home;
use dwarpal::weekly::{self, State};

fn attention_text(id: &str, count: usize) -> String {
    match id {
        "off" => "Protection is off".into(),
        "db_none" => "The detection database has not been downloaded yet".into(),
        "db_old" => format!("The detection database is {count} days old"),
        "scan_none" => "No full scan has finished yet".into(),
        "scan_old" => format!("The last full scan was {count} days ago"),
        "apps" => format!("{count} outdated app(s) with known security holes"),
        "dns" => "The DNS guard stopped working".into(),
        other => other.into(),
    }
}

pub fn run(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let s = weekly::summary(home, &cfg, &State::load(home), weekly::unix_now());
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(EXIT_OK);
    }
    println!("Since {}", s.from);
    if let Some(since) = &s.counting_since {
        println!("Files and sites are counted since {since}.");
    }
    if let Some(n) = s.files {
        println!("Files checked        : {n}");
    }
    println!("Moved to quarantine  : {}", s.quarantined);
    println!("Serious alerts       : {}", s.serious);
    println!("Files repaired       : {}", s.repaired);
    if let Some(n) = s.sites {
        println!("Site lookups blocked : {n}");
    }
    if let Some(n) = s.scripts {
        println!("Scripts blocked      : {n}");
    }
    println!("Detection database   : {}", s.database.as_deref().unwrap_or("not downloaded yet"));
    match &s.full_scan {
        Some(f) => println!("Last full scan       : {} ({} files, {} threats)", f.when, f.files, f.threats),
        None => println!("Last full scan       : never"),
    }
    if s.attention.is_empty() {
        println!("Nothing needs your attention.");
    }
    for a in &s.attention {
        println!("Needs attention      : {}", attention_text(a.id, a.count));
    }
    Ok(EXIT_OK)
}
