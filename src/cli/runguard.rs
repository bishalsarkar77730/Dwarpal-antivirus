use super::commands::{EXIT_OK, EXIT_THREATS};
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::behavior::runguard;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum RunGuardCmd {
    #[command(about = "Show whether the run guard is on, which projects it knows and what it blocked")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(about = "Check a project the way the run guard does before a tool runs it (exit code 2 if critical)")]
    Check {
        #[arg(default_value = ".", help = "Folder inside the project")]
        path: PathBuf,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "Allow a project folder, or one file as it is now, so the run guard never blocks it")]
    Allow {
        #[arg(help = "Project folder or file to allow")]
        path: PathBuf,
    },
    #[command(about = "Remove allowances under a path and forget what the run guard knows about it")]
    Forget {
        #[arg(help = "Project folder or file")]
        path: PathBuf,
    },
    #[command(about = "Show what the run guard checked and blocked")]
    Log {
        #[arg(long, default_value_t = 20, help = "How many entries to show")]
        limit: usize,
        #[arg(long, help = "Print the entries as JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: RunGuardCmd) -> Result<i32> {
    match cmd {
        RunGuardCmd::Status { json } => status(home, json),
        RunGuardCmd::Check { path, json } => check(home, &path, json),
        RunGuardCmd::Allow { path } => {
            println!("{}", runguard::allow(home, &path)?);
            Ok(EXIT_OK)
        }
        RunGuardCmd::Forget { path } => {
            let (unallowed, dropped) = runguard::forget(home, &path)?;
            println!("Removed {unallowed} allowance(s) and forgot {dropped} project(s).");
            Ok(EXIT_OK)
        }
        RunGuardCmd::Log { limit, json } => log(home, limit, json),
    }
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let s = runguard::status(home, &cfg);
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(EXIT_OK);
    }
    let state = if s.watching {
        "active"
    } else if s.enabled {
        "not active"
    } else {
        "off"
    };
    println!("Run guard: {state} ({})", s.message);
    println!("  Longest pause:     {:.1} s", s.timeout_ms as f64 / 1000.0);
    println!("  Quarantine files:  {}", if s.quarantine_files { "on" } else { "off (block and alert)" });
    println!("  Projects known:    {}", s.projects.len());
    for p in s.projects.iter().take(20) {
        let state = if p.critical > 0 {
            format!("{} critical", p.critical)
        } else if p.warnings > 0 {
            format!("{} warnings", p.warnings)
        } else {
            "clean".to_string()
        };
        println!("    {}  {} files, {state}, checked {}", p.root, p.files, p.last_checked);
    }
    if !s.allow.projects.is_empty() || !s.allow.files.is_empty() {
        println!("\nAllowed:");
        for p in &s.allow.projects {
            println!("  project  {p}");
        }
        for f in &s.allow.files {
            println!("  file     {}", f.path);
        }
    }
    let blocks: Vec<_> = s.recent.iter().filter(|e| e.verdict == "critical").take(5).collect();
    if !blocks.is_empty() {
        println!("\nRecently blocked:");
        for e in blocks {
            println!("  {}  {} in {}  {}:{}", e.time, e.command, e.project, e.file, e.line);
        }
    }
    Ok(EXIT_OK)
}

fn check(home: &Home, path: &std::path::Path, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let r = runguard::check_path(home, &cfg, path)?;
    let code = if r.verdict == "critical" { EXIT_THREATS } else { EXIT_OK };
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(code);
    }
    for f in &r.findings {
        println!("{}  {}  (score {})", f.level.label().to_uppercase(), f.place(), f.score);
        for reason in &f.reasons {
            println!("          - {reason}");
        }
    }
    let how = if r.checked.first { "first full check" } else { "changed files only" };
    println!(
        "\n{}: {} ({how}: {} files looked at, {} scanned, {} ms)",
        r.root.display(),
        if r.allowed { "allowed by you" } else { r.verdict.as_str() },
        r.checked.walked,
        r.checked.scanned,
        r.millis
    );
    if r.verdict == "critical" {
        println!("A developer tool started in this project would be blocked.");
    }
    Ok(code)
}

fn log(home: &Home, limit: usize, json: bool) -> Result<i32> {
    let mut entries = runguard::recent_log(home, limit);
    entries.reverse();
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(EXIT_OK);
    }
    if entries.is_empty() {
        println!("The run guard hasn't blocked or warned about anything yet.");
    }
    for e in entries {
        println!(
            "{}  {:<8} {:<16} {} in {} (pid {}, {} ms)",
            e.time, e.verdict, e.action, e.command, e.project, e.pid, e.waited_ms
        );
        if !e.file.is_empty() {
            println!("    {}:{}  {}", e.file, e.line, e.reasons.first().cloned().unwrap_or_default());
        }
    }
    Ok(EXIT_OK)
}
