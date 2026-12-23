use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::remote::{self, tools, Report};

#[derive(Debug, Subcommand)]
pub enum RemoteCmd {
    #[command(about = "Show which remote access tools are installed, running and connected, with the evidence")]
    Status {
        #[arg(long, help = "Print the report as JSON")]
        json: bool,
    },
    #[command(about = "Watch for a few seconds and print what Dwarpal detects right now")]
    Test {
        #[arg(long, default_value_t = 12, help = "How many seconds to watch (3 to 120)")]
        secs: u64,
    },
    #[command(about = "Trust a remote access tool so its connection warning is not shown")]
    Allow {
        #[arg(help = "Tool name, such as anydesk, teamviewer, quickassist or rdp")]
        tool: String,
        #[arg(long, default_value_t = 8, help = "How many hours to trust it for; 0 means until you forget it")]
        hours: u64,
    },
    #[command(about = "Stop trusting a remote access tool")]
    Forget {
        #[arg(help = "Tool name, as shown by `dwarpal remote status`")]
        tool: String,
    },
}

pub fn run(home: &Home, cmd: RemoteCmd) -> Result<i32> {
    match cmd {
        RemoteCmd::Status { json } => status(home, json),
        RemoteCmd::Test { secs } => test(home, secs.clamp(3, 120)),
        RemoteCmd::Allow { tool, hours } => {
            let entry = remote::trust(home, &tool, hours)?;
            let name = tools::display_name(&entry.tool);
            if entry.until == 0 {
                println!("Trusted {name} until you run `dwarpal remote forget {}`.", entry.tool);
            } else {
                println!("Trusted {name} until {}.", remote::local_time(entry.until));
            }
            println!(
                "You are still warned if a banking site is opened while it is connected, unless you turn that off."
            );
            Ok(0)
        }
        RemoteCmd::Forget { tool } => forget(home, &tool),
    }
}

fn forget(home: &Home, tool: &str) -> Result<i32> {
    let name = tools::display_name(tool);
    let mine = remote::forget_trust(home, tool)?;
    let mut cfg = home.load_config()?;
    let mut scratch = remote::TrustFile::default();
    let (_, in_settings) = remote::forget_entry(&mut scratch, &mut cfg.remote, tool);
    if in_settings {
        if home.can_write_secure() {
            home.save_config(&cfg)?;
        } else {
            println!("{name} is also trusted in the protected settings; change those as administrator.");
            return Ok(super::EXIT_NEEDS_ADMIN);
        }
    }
    if mine || in_settings {
        println!("{name} is no longer trusted.");
    } else {
        println!("{name} was not trusted.");
    }
    Ok(0)
}

fn yes(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

fn print_report(r: &Report, cfg: &remote::RemoteConfig) {
    println!(
        "Remote access scam alert: {} (connection warning {}, banking warning {})",
        yes(r.enabled),
        yes(cfg.alert_on_session),
        yes(cfg.banking_alert)
    );
    println!(
        "Guard: {}",
        if r.guard_running { "running in the Dwarpal app" } else { "not running (it runs inside the Dwarpal app)" }
    );
    println!();
    if r.tools.is_empty() {
        println!("No remote access tools are installed or running.");
    }
    for t in &r.tools {
        let mut parts = Vec::new();
        if !t.installed.is_empty() {
            parts.push("installed".to_string());
        }
        if !t.downloaded.is_empty() {
            parts.push("in Downloads".to_string());
        }
        if t.processes > 0 {
            parts.push(format!(
                "running ({} process{}{})",
                t.processes,
                if t.processes == 1 { "" } else { "es" },
                if t.service_processes > 0 { ", as a service" } else { "" }
            ));
        }
        parts.push(if t.connected { "CONNECTED".to_string() } else { "not connected".to_string() });
        if t.trusted {
            parts.push("trusted".to_string());
        }
        println!("{:<24} {}", t.name, parts.join(", "));
        for p in t.installed.iter().chain(&t.downloaded) {
            println!("    {}", p.display());
        }
        for e in &t.evidence {
            println!("    - {e}");
        }
    }
    if !r.sessions.is_empty() {
        println!();
        println!("Connected now:");
        for s in &r.sessions {
            println!("  {} since {}{}", s.name, s.since, if s.trusted { " (trusted)" } else { "" });
            for reason in &s.reasons {
                println!("    - {reason}");
            }
        }
    }
    if !r.trusted.is_empty() {
        println!();
        println!("Trusted:");
        for t in &r.trusted {
            let until =
                if t.until == 0 { "until you forget it".to_string() } else { format!("until {}", t.until_text) };
            println!("  {:<24} {until} ({})", t.name, if t.source == "you" { "by you" } else { "in settings" });
        }
    }
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let report = remote::report(home)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(0);
    }
    let cfg = home.load_config()?.remote;
    print_report(&report, &cfg);
    Ok(0)
}

fn test(home: &Home, secs: u64) -> Result<i32> {
    println!("Watching for {secs} seconds. Nothing is changed or closed.");
    let mut last = String::new();
    let mut connected = false;
    remote::sample(home, secs, &mut |ms, evidence, sessions| {
        let mut lines = Vec::new();
        for e in evidence.iter().filter(|e| e.running()) {
            let state = if sessions.iter().any(|s| s.tool == e.tool) { "connected" } else { "running" };
            lines.push(format!("{} {state}: {}", e.name, remote::evidence_lines(e).join("; ")));
        }
        if lines.is_empty() {
            lines.push("No remote access tool is running.".to_string());
        }
        let text = lines.join("\n");
        if text != last {
            println!("[{:>3} s]", ms / 1000);
            for l in &lines {
                println!("  {l}");
            }
            last = text;
        }
        connected = !sessions.is_empty();
    })?;
    println!();
    println!("{}", if connected { "Someone appears to be connected." } else { "No one appears to be connected." });
    Ok(if connected { 2 } else { 0 })
}
