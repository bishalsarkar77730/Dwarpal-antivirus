use super::commands::{EXIT_OK, EXIT_THREATS};
use anyhow::{bail, Result};
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::platform::is_elevated;
use dwarpal::protection::persistence::sources::{self, Category, Entry};
use dwarpal::protection::persistence::{self, cmdline, trust, Action, State};

#[derive(Debug, Subcommand)]
pub enum PersistenceCmd {
    #[command(about = "Show persistence watch status")]
    Status,
    #[command(about = "List startup entries; entries added since the baseline are marked NEW")]
    List {
        #[arg(long, help = "Only one category: run, winlogon, ifeo, service, task or startup-folder")]
        category: Option<String>,
        #[arg(long, help = "Include services and drivers (hundreds of entries)")]
        all: bool,
        #[arg(long, help = "Only show entries added since the baseline")]
        new: bool,
        #[arg(long, help = "Check each program's digital signature (slower)")]
        verify: bool,
        #[arg(long, help = "Print JSON")]
        json: bool,
    },
    #[command(about = "Accept every current startup entry as known (no alerts for them)")]
    ResetBaseline,
    #[command(about = "Look for new startup entries now and handle them like the engine does")]
    Check,
}

pub fn run(home: &Home, cmd: PersistenceCmd) -> Result<i32> {
    match cmd {
        PersistenceCmd::Status => status(home),
        PersistenceCmd::List { category, all, new, verify, json } => list(home, category, all, new, verify, json),
        PersistenceCmd::ResetBaseline => {
            let state = persistence::baseline(home)?;
            println!("Baseline recorded: {} startup entries are now known.", state.entries.len());
            if !state.unreadable.is_empty() {
                println!(
                    "Not readable without administrator rights: {}. They will be added silently once the engine reads them.",
                    labels(&state.unreadable)
                );
            }
            Ok(EXIT_OK)
        }
        PersistenceCmd::Check => {
            let report = persistence::check(home, &Category::ALL)?;
            if report.baseline {
                println!("No baseline existed; recorded {} startup entries as known.", report.total);
                return Ok(EXIT_OK);
            }
            if report.outcomes.is_empty() {
                println!("No new startup entries ({} known).", report.total);
                return Ok(EXIT_OK);
            }
            let mut critical = false;
            for o in &report.outcomes {
                let what = match &o.action {
                    Action::Removed { .. } => {
                        critical = true;
                        "REMOVED".to_string()
                    }
                    Action::RemovalFailed(why) => {
                        critical = true;
                        format!("MALICIOUS, not removed: {why}")
                    }
                    Action::Reported { level } => level.to_uppercase(),
                    Action::Ignored(why) => format!("ignored ({why})"),
                    Action::Baselined => "known".into(),
                };
                println!("[{what}] {} - {}", o.entry.display_name(), o.entry.command);
                if let Some(t) = &o.threat {
                    println!("    threat: {t}");
                }
                if let Some(s) = &o.signature {
                    println!("    {}", s.describe());
                }
                for n in &o.notes {
                    println!("    {n}");
                }
            }
            Ok(if critical { EXIT_THREATS } else { EXIT_OK })
        }
    }
}

fn labels(set: &std::collections::BTreeSet<Category>) -> String {
    set.iter().map(|c| c.label()).collect::<Vec<_>>().join(", ")
}

fn status(home: &Home) -> Result<i32> {
    let cfg = home.load_config()?;
    let state = State::load(home);
    let p = &cfg.persistence;
    println!("Persistence watch : {}", if p.enabled { "on" } else { "off" });
    match &state.baseline_at {
        Some(t) => println!(
            "Baseline          : {t} ({})",
            if state.baseline_elevated { "as administrator" } else { "without administrator rights" }
        ),
        None => println!("Baseline          : not recorded yet (taken silently on first run)"),
    }
    println!("Last check        : {}", state.last_check.as_deref().unwrap_or("never"));
    let counts: Vec<String> = Category::ALL
        .iter()
        .filter(|c| sources::enabled(p, **c))
        .map(|c| format!("{} {}", c.label(), state.count(*c)))
        .collect();
    println!("Known entries     : {} ({})", state.entries.len(), counts.join(", "));
    let off: Vec<&str> = Category::ALL.iter().filter(|c| !sources::enabled(p, **c)).map(|c| c.label()).collect();
    if !off.is_empty() {
        println!("Not watched       : {}", off.join(", "));
    }
    if !state.unreadable.is_empty() {
        println!("Needs admin       : {}", labels(&state.unreadable));
    }
    println!("New entries seen  : {} ({} malicious removed)", state.reported, state.removed);
    println!("Allowlist         : {}", if p.allow.is_empty() { "empty".into() } else { p.allow.join(", ") });
    println!("Safety rescan     : every {} min", p.rescan_minutes.max(5));
    if !is_elevated() {
        println!(
            "Note              : not elevated; removing HKLM entries, services and tasks needs administrator rights"
        );
    }
    Ok(EXIT_OK)
}

fn list(home: &Home, category: Option<String>, all: bool, new_only: bool, verify: bool, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let cats: Vec<Category> = match category.as_deref() {
        Some(c) => match Category::parse(c) {
            Some(c) => vec![c],
            None => bail!("unknown category {c:?}; use run, winlogon, ifeo, service, task or startup-folder"),
        },
        None => Category::ALL.into_iter().filter(|c| all || *c != Category::Service).collect(),
    };
    let collected = sources::collect(&cfg.persistence, &cats);
    let state = State::load(home);
    let fresh: std::collections::HashSet<String> =
        persistence::diff(&state.entries, &collected.entries).into_iter().map(Entry::id).collect();
    let has_baseline = state.baseline_at.is_some();
    let mut rows = Vec::new();
    for e in &collected.entries {
        let is_new = has_baseline && fresh.contains(&e.id());
        if new_only && !is_new {
            continue;
        }
        let target = e.commands().first().and_then(|c| cmdline::resolve(c)).map(|t| t.payload);
        let signature = if verify { target.as_deref().map(trust::verify).map(|s| s.describe()) } else { None };
        rows.push((e, is_new, target, signature));
    }
    if json {
        let out: Vec<serde_json::Value> = rows
            .iter()
            .map(|(e, is_new, target, sig)| {
                serde_json::json!({
                    "category": e.category.key(),
                    "location": e.location,
                    "name": e.name,
                    "command": e.command,
                    "target": target,
                    "signature": sig,
                    "new": is_new,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(EXIT_OK);
    }
    let mut last: Option<Category> = None;
    for (e, is_new, target, sig) in &rows {
        if last != Some(e.category) {
            println!("\n{}:", e.category.label());
            last = Some(e.category);
        }
        let mark = if *is_new { "NEW " } else { "    " };
        println!("  {mark}{} = {}", e.display_name(), e.command);
        if let Some(t) = target {
            let shown = t.display().to_string();
            if !e.command.contains(&shown) || sig.is_some() {
                println!("        -> {shown}{}", sig.as_ref().map(|s| format!(" ({s})")).unwrap_or_default());
            }
        }
    }
    let new_count = rows.iter().filter(|r| r.1).count();
    println!("\n{} entries, {new_count} new since the baseline.", rows.len());
    if !collected.unreadable.is_empty() {
        println!("Not readable without administrator rights: {}.", labels(&collected.unreadable));
    }
    if !has_baseline {
        println!("No baseline yet: run `dwarpal persistence reset-baseline` or start protection.");
    }
    Ok(EXIT_OK)
}
