use super::commands::{EXIT_FAILURE, EXIT_OK, EXIT_THREATS};
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::idlescan::{self, Outcome, Progress, Start};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PRINT_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Subcommand)]
pub enum IdleScanCmd {
    #[command(about = "Show the last full scan, progress and when the next one is due")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(about = "Run or resume the full scan now in this window (pauses if a game starts)")]
    RunNow {
        #[arg(long, help = "Start again from the beginning instead of continuing a paused scan")]
        fresh: bool,
    },
    #[command(about = "Forget progress and history so the next full scan starts from the beginning")]
    Reset,
}

fn progress_line(p: &Progress) -> String {
    let root = p.roots.get(p.root_index).map(|r| r.display().to_string()).unwrap_or_default();
    format!(
        "{} files ({} MB), {} threats, drive {} of {} ({root})",
        p.files,
        p.bytes / (1024 * 1024),
        p.threats,
        (p.root_index + 1).min(p.roots.len().max(1)),
        p.roots.len()
    )
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let s = idlescan::status(home)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(EXIT_OK);
    }
    println!("Idle full scan: {} (every {} days)", if s.enabled { "on" } else { "off" }, s.interval_days);
    match &s.last_finished {
        Some(t) => println!("Last full scan: {t}, {} files, {} threats", s.last_files, s.last_threats),
        None => println!("Last full scan: never"),
    }
    if let Some(p) = &s.progress {
        if s.paused {
            println!("Paused at: {}", progress_line(p));
            if let Some(why) = &s.paused_because {
                println!("  reason: {why}");
            }
        } else {
            println!("In progress since {}: {}", p.started, progress_line(p));
        }
        if let Some(c) = &p.cursor {
            println!("  resumes after {}", c.display());
        }
    }
    match &s.next_due {
        Some(t) => println!("Next full scan: {t} or later, when the PC is idle"),
        None if !s.enabled => println!("Next full scan: only when you start it"),
        None => println!(
            "{}: the next time the PC is idle{}",
            if s.paused { "Continues by itself" } else { "Next full scan" },
            if s.require_ac_power { " and plugged in" } else { "" }
        ),
    }
    if s.running {
        println!("A full scan is running right now.");
    } else if let Some(w) = &s.waiting_for {
        println!("Waiting: {w}");
    }
    Ok(EXIT_OK)
}

fn run_now(home: &Home, fresh: bool) -> Result<i32> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let _ = ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst));
    println!(
        "Full scan of every fixed drive{}. Press Ctrl+C to pause; it resumes where it stopped.",
        if fresh { ", from the beginning" } else { "" }
    );
    let start = if fresh { Start::Fresh } else { Start::Continue };
    let mut printed: Option<Instant> = None;
    let out = idlescan::run_now(home, start, &stop, &mut |p| {
        if printed.is_none_or(|t| t.elapsed() >= PRINT_EVERY) {
            printed = Some(Instant::now());
            println!("  {}", progress_line(p));
        }
    })?;
    match out {
        Outcome::Finished { files, threats } => {
            println!("Full scan finished: {files} files, {threats} threats.");
            Ok(if threats > 0 { EXIT_THREATS } else { EXIT_OK })
        }
        Outcome::Paused(reason) => {
            println!("Paused: {reason}. Progress is saved; run this again or let it finish while the PC is idle.");
            Ok(EXIT_FAILURE)
        }
    }
}

pub fn run(home: &Home, cmd: IdleScanCmd) -> Result<i32> {
    match cmd {
        IdleScanCmd::Status { json } => status(home, json),
        IdleScanCmd::RunNow { fresh } => run_now(home, fresh),
        IdleScanCmd::Reset => {
            let existed = idlescan::reset(home)?;
            println!(
                "{}",
                if existed { "Full-scan progress and history cleared." } else { "There was nothing to reset." }
            );
            Ok(EXIT_OK)
        }
    }
}
