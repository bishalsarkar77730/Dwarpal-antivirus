use super::commands::{EXIT_FAILURE, EXIT_OK, EXIT_THREATS};
use anyhow::{bail, Result};
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::platform::apps::{self, Finding, Report, WingetStatus, WingetUse};

#[derive(Debug, Subcommand)]
pub enum AppsCmd {
    #[command(about = "Show the result of the last app update check")]
    Status,
    #[command(about = "Check installed apps for updates and known security holes")]
    Scan {
        #[arg(long, help = "Print the findings as JSON")]
        json: bool,
        #[arg(long, help = "Only use the built-in list of vulnerable versions; do not ask winget")]
        no_winget: bool,
    },
    #[command(about = "Update an app with winget (runs in your own session)")]
    Update {
        #[arg(help = "winget package id from `dwarpal apps scan`", required_unless_present = "all_critical")]
        id: Option<String>,
        #[arg(long, help = "Update every app that has known security holes", conflicts_with = "id")]
        all_critical: bool,
    },
    #[command(about = "Stop reporting an app you want to keep as it is")]
    Ignore {
        #[arg(help = "App name, winget id or finding key")]
        app: String,
        #[arg(long, help = "Report this app again")]
        undo: bool,
    },
}

fn winget_line(r: &Report) -> String {
    match r.winget {
        WingetStatus::Used => "winget: checked just now".to_string(),
        WingetStatus::Cached => "winget: using the last check (winget runs in your session once a day)".to_string(),
        WingetStatus::Missing => "winget: not installed, only known-vulnerable versions were checked".to_string(),
        WingetStatus::Skipped => "winget: not used".to_string(),
        WingetStatus::Failed => {
            format!("winget: failed ({})", r.winget_error.as_deref().unwrap_or("unknown error"))
        }
    }
}

fn print_finding(f: &Finding) {
    let to = f.target().map(|t| format!(" -> {t}")).unwrap_or_default();
    let tag = if f.critical() { "CRITICAL" } else { "update" };
    println!("{tag:<8}  {} {}{to}", f.app, f.installed);
    if !f.cves.is_empty() {
        println!("          {}", f.cves.join(", "));
    }
    if !f.risk.is_empty() {
        println!("          {}", f.risk);
    }
    println!("          update: {}", f.method());
}

fn print_report(r: &Report) {
    println!("Checked {} installed programs. {}", r.programs, winget_line(r));
    let critical: Vec<&Finding> = r.findings.iter().filter(|f| f.critical()).collect();
    let other: Vec<&Finding> = r.findings.iter().filter(|f| !f.critical()).collect();
    if critical.is_empty() {
        println!("No installed app is on the list of known-vulnerable versions.");
    } else {
        println!("\n{} app(s) with known security holes:", critical.len());
        critical.iter().for_each(|f| print_finding(f));
    }
    if !other.is_empty() {
        println!("\n{} other update(s) available:", other.len());
        other.iter().for_each(|f| print_finding(f));
    }
    if r.ignored > 0 {
        println!("\n{} app(s) you chose to keep are hidden.", r.ignored);
    }
}

fn status(home: &Home) -> Result<i32> {
    let cfg = home.load_config()?;
    let state = apps::State::load(home);
    println!("App update check : {}", if cfg.apps.enabled { "on" } else { "off" });
    println!("Uses winget      : {}", if cfg.apps.winget { "yes" } else { "no" });
    println!("winget found     : {}", if apps::winget_path().is_some() { "yes" } else { "no" });
    println!("Checks every     : {} hours", cfg.apps.check_interval_hours.max(1));
    println!(
        "Ignored apps     : {}",
        if cfg.apps.ignore.is_empty() { "none".into() } else { cfg.apps.ignore.join(", ") }
    );
    match &state.report {
        Some(r) => {
            println!("Last check       : {}", r.generated);
            println!();
            print_report(r);
            Ok(if r.critical() > 0 { EXIT_THREATS } else { EXIT_OK })
        }
        None => {
            println!("Last check       : never (run `dwarpal apps scan`)");
            Ok(EXIT_OK)
        }
    }
}

fn scan(home: &Home, json: bool, no_winget: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let report = apps::check_now(home, &cfg, if no_winget { WingetUse::Off } else { WingetUse::Run });
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_report(&report);
    }
    Ok(if report.critical() > 0 { EXIT_THREATS } else { EXIT_OK })
}

fn update_one(id: &str) -> Result<bool> {
    apps::update_args(id)?;
    println!("Updating {id} with winget...");
    let out = apps::update(id, |line| println!("  {line}"))?;
    if out.ok {
        println!("{id} is up to date.");
    } else {
        println!(
            "{id} was not updated: {}",
            if out.message.is_empty() { "winget reported an error" } else { &out.message }
        );
    }
    Ok(out.ok)
}

fn update(home: &Home, id: Option<String>, all_critical: bool) -> Result<i32> {
    if let Some(id) = id {
        if !update_one(&id)? {
            return Ok(EXIT_FAILURE);
        }
        apps::check_now(home, &home.load_config()?, WingetUse::Run);
        return Ok(EXIT_OK);
    }
    if !all_critical {
        bail!("give a winget id or --all-critical");
    }
    let cfg = home.load_config()?;
    let report = apps::check_now(home, &cfg, WingetUse::Run);
    let risky: Vec<&Finding> = report.findings.iter().filter(|f| f.critical()).collect();
    if risky.is_empty() {
        println!("No app with known security holes needs an update.");
        return Ok(EXIT_OK);
    }
    let mut failed = 0;
    for f in risky {
        match &f.winget_id {
            Some(id) => {
                if !update_one(id)? {
                    failed += 1;
                }
            }
            None => {
                println!(
                    "{} {} can't be updated with winget. Download the update from {}",
                    f.app,
                    f.installed,
                    f.method()
                );
                failed += 1;
            }
        }
    }
    if failed == 0 {
        apps::check_now(home, &cfg, WingetUse::Run);
    }
    Ok(if failed == 0 { EXIT_OK } else { EXIT_FAILURE })
}

pub fn run(home: &Home, cmd: AppsCmd) -> Result<i32> {
    match cmd {
        AppsCmd::Status => status(home),
        AppsCmd::Scan { json, no_winget } => scan(home, json, no_winget),
        AppsCmd::Update { id, all_critical } => update(home, id, all_critical),
        AppsCmd::Ignore { app, undo } => {
            apps::set_ignored(home, &app, !undo)?;
            println!("{app} {}", if undo { "will be reported again." } else { "will no longer be reported." });
            Ok(EXIT_OK)
        }
    }
}
