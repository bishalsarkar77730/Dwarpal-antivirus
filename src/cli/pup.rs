use super::commands::{EXIT_FAILURE, EXIT_OK, EXIT_THREATS};
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::pup::{self, Confidence, HitKind, SystemRunner};
use std::io::{BufRead, IsTerminal, Write};

#[derive(Debug, Subcommand)]
pub enum PupCmd {
    #[command(about = "Look for adware, toolbars, fake optimizers and browser hijacks")]
    Scan {
        #[arg(long, help = "Print the findings as JSON")]
        json: bool,
    },
    #[command(about = "Uninstall an unwanted program and remove its leftover startup entries and tasks")]
    Remove {
        #[arg(help = "Finding id from `dwarpal pup scan`")]
        id: String,
    },
    #[command(about = "Reset a hijacked search engine, home page and startup pages (backs up the settings first)")]
    ResetBrowser {
        #[arg(help = "chrome, edge, brave, vivaldi, opera, opera-gx or firefox")]
        browser: String,
        #[arg(long, help = "Do not ask for confirmation")]
        yes: bool,
    },
    #[command(about = "Stop reporting a finding you want to keep")]
    Ignore {
        #[arg(help = "Finding id from `dwarpal pup scan`")]
        id: String,
        #[arg(long, help = "Report this finding again")]
        undo: bool,
    },
}

fn confirm(question: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).is_ok() && matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

fn scan(home: &Home, json: bool) -> Result<i32> {
    let report = pup::scan(home)?;
    let serious = report.hits.iter().any(|h| h.confidence >= Confidence::Medium);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(if serious { EXIT_THREATS } else { EXIT_OK });
    }
    println!("Checked {} installed programs, startup entries, scheduled tasks and browsers.", report.programs_checked);
    if report.hits.is_empty() {
        println!("No adware or unwanted programs found.");
    }
    for h in &report.hits {
        println!();
        println!("{}  [{} confidence {}]", h.name, h.confidence.label(), h.category.label());
        println!("  id: {}", h.id);
        if let Some(f) = &h.family {
            println!("  family: {f}");
        }
        for r in &h.reasons {
            println!("  - {r}");
        }
        if let Some(d) = &h.install_dir {
            println!("  folder: {}", d.display());
        }
        for s in &h.startup {
            println!("  starts at sign-in: {}\\{}", s.key, s.name);
        }
        for t in &h.tasks {
            println!("  scheduled task: {}", t.name);
        }
        match (h.kind, &h.browser) {
            (HitKind::Browser, Some(b)) => println!("  fix: dwarpal pup reset-browser {}", b.browser),
            _ => println!("  fix: dwarpal pup remove {}", h.id),
        }
    }
    if report.ignored > 0 {
        println!();
        println!("{} finding(s) you chose to keep are hidden.", report.ignored);
    }
    Ok(if serious { EXIT_THREATS } else { EXIT_OK })
}

fn remove(home: &Home, id: &str) -> Result<i32> {
    println!("Starting the program's own uninstaller. Finish its window; Dwarpal waits and then cleans up.");
    let r = pup::remove(home, id, &mut SystemRunner)?;
    if let Some(cmd) = &r.command {
        println!("ran: {cmd}");
    }
    if !r.uninstalled && r.command.is_some() {
        println!("{} is still installed: the uninstaller was cancelled or is still running.", r.name);
        println!("Nothing else was changed. Run this command again once it has finished.");
        return Ok(EXIT_FAILURE);
    }
    println!("{} removed.", r.name);
    for s in &r.removed_startup {
        println!("  removed startup entry {s}");
    }
    for t in &r.removed_tasks {
        println!("  removed scheduled task {t}");
    }
    for f in &r.failed {
        println!("  could not remove {f}");
    }
    if let Some(d) = &r.leftover_dir {
        println!("  its folder is still there: {} (delete it yourself if it is no longer needed)", d.display());
    }
    Ok(if r.failed.is_empty() { EXIT_OK } else { EXIT_FAILURE })
}

fn reset_browser(home: &Home, browser: &str, yes: bool) -> Result<i32> {
    let found = pup::preview_browser(home, browser)?;
    if found.is_empty() {
        println!("No hijacked search engine, home page or startup page found in {browser}.");
        return Ok(EXIT_OK);
    }
    for f in &found {
        println!("{} ({}):", f.browser_name, f.profile);
        for r in &f.reasons {
            println!("  - {r}");
        }
    }
    if !yes && !confirm("Reset these settings? A backup is saved first.") {
        println!("Nothing changed. Run again with --yes to reset without asking.");
        return Ok(EXIT_FAILURE);
    }
    let done = pup::reset_browser(home, browser)?;
    for c in &done {
        println!("{}: {}", c.profile, c.changes.join(", "));
        println!("  backup: {}", c.backup.display());
    }
    if !done.is_empty() {
        println!("Open the browser again; if a hijack comes back, an extension or program is setting it: run `dwarpal pup scan`.");
    }
    Ok(EXIT_OK)
}

pub fn run(home: &Home, cmd: PupCmd) -> Result<i32> {
    match cmd {
        PupCmd::Scan { json } => scan(home, json),
        PupCmd::Remove { id } => remove(home, &id),
        PupCmd::ResetBrowser { browser, yes } => reset_browser(home, &browser, yes),
        PupCmd::Ignore { id, undo } => {
            pup::set_ignored(home, &id, !undo)?;
            println!("{id} {}", if undo { "will be reported again." } else { "will no longer be reported." });
            Ok(EXIT_OK)
        }
    }
}
