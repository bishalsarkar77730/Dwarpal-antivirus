use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::stealer::{self, targets::Target};
use std::collections::BTreeMap;

#[derive(Debug, Subcommand)]
pub enum StealerCmd {
    #[command(about = "Show whether stealer protection is active, how many files it guards, and recent events")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(
        about = "Turn on File System auditing and add audit entries to the protected files (administrator; the Dwarpal service does this automatically)"
    )]
    Arm {
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(
        about = "Remove Dwarpal's audit entries and restore the previous audit policy exactly (administrator; run by the uninstaller)"
    )]
    Disarm {
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "List the browser, wallet, messenger and developer secret files that are protected on this PC")]
    Targets {
        #[arg(long, help = "Print the targets as JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: StealerCmd) -> Result<i32> {
    match cmd {
        StealerCmd::Status { json } => status(home, json),
        StealerCmd::Arm { json } => arm(home, json),
        StealerCmd::Disarm { json } => disarm(home, json),
        StealerCmd::Targets { json } => targets(home, json),
    }
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let s = stealer::status(home, &cfg);
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(0);
    }
    let state = if s.active {
        "active"
    } else if s.enabled {
        "not active"
    } else {
        "off"
    };
    println!("Stealer protection: {state} ({})", s.message);
    println!("  Auditing:            {}", if s.auditing { "on" } else { "off" });
    println!("  Protected files:     {} found, {} with audit entries", s.targets, s.armed);
    println!("  Stop and quarantine: {}", if s.kill { "on" } else { "off (warn only)" });
    if let Some(rt) = &s.runtime {
        println!(
            "  Since {}:     {} access events, {} warnings, {} stopped",
            if rt.started.is_empty() { "start" } else { &rt.started },
            rt.events,
            rt.warned,
            rt.blocked
        );
        if rt.dropped > 0 {
            println!("  Events dropped under load: {}", rt.dropped);
        }
    }
    if s.recent.is_empty() {
        println!("\nNo stealer events.");
    } else {
        println!("\nRecent events:");
        for a in &s.recent {
            println!("  {}  [{}]  {}", a.time, a.level, a.subject);
        }
    }
    Ok(0)
}

fn print_failures(failed: &[(std::path::PathBuf, String)]) {
    for (path, why) in failed {
        println!("  could not update {}: {why}", path.display());
    }
}

fn arm(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let r = stealer::arm(home, &cfg)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        println!("File System auditing: {}", r.audit);
        println!("Protected files: {} ({} newly armed, {} already armed)", r.targets, r.added, r.already);
        print_failures(&r.failed);
    }
    Ok(if r.failed.is_empty() { 0 } else { 1 })
}

fn disarm(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let r = stealer::disarm(home, &cfg)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        println!("Restored audit settings on {} file(s); {} were already gone", r.restored, r.missing);
        if r.audit_restored {
            println!("File System auditing restored to its previous setting");
        }
        print_failures(&r.failed);
    }
    Ok(if r.failed.is_empty() { 0 } else { 1 })
}

fn targets(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let list = stealer::resolve_targets(&cfg);
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(0);
    }
    if list.is_empty() {
        println!("No protected files found for this user.");
        return Ok(0);
    }
    let mut groups: BTreeMap<String, Vec<&Target>> = BTreeMap::new();
    for t in &list {
        groups.entry(t.name.clone()).or_default().push(t);
    }
    for (name, items) in groups {
        println!("{name} ({})", items[0].category.label());
        for t in items {
            println!("  {}{}", t.path.display(), if t.dir { "\\" } else { "" });
        }
    }
    println!("\n{} protected file(s) and folder(s)", list.len());
    Ok(0)
}
