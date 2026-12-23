use anyhow::Result;
use clap::Subcommand;
use dwarpal::alerts;
use dwarpal::config::Home;
use dwarpal::protection::clipboard::{self, Check};

#[derive(Debug, Subcommand)]
pub enum ClipboardCmd {
    #[command(about = "Show clipboard guard settings and recently blocked swaps")]
    Status,
    #[command(about = "Show how a piece of text would be classified, without touching the clipboard")]
    Test {
        #[arg(required = true, num_args = 1.., help = "Text to classify, such as a UPI ID or wallet address")]
        text: Vec<String>,
    },
}

pub fn run(home: &Home, cmd: ClipboardCmd) -> Result<i32> {
    match cmd {
        ClipboardCmd::Status => status(home),
        ClipboardCmd::Test { text } => Ok(test(&text.join(" "))),
    }
}

fn test(text: &str) -> i32 {
    let Some(ident) = clipboard::classify(text) else {
        println!("Not a payment identifier. The clipboard guard ignores text like this.");
        return 1;
    };
    let validity = match ident.check {
        Check::Verified => "valid (checksum verified)",
        Check::NoChecksum => "valid format (this type has no checksum)",
        Check::Failed => "invalid",
    };
    println!("Type:     {}", ident.kind.name());
    println!("Validity: {validity}, {}", ident.note);
    println!("Shown as: {}", ident.redacted());
    println!("Guarded:  {}", if ident.valid() { "yes" } else { "no, invalid identifiers are ignored" });
    if ident.valid() {
        0
    } else {
        1
    }
}

fn status(home: &Home) -> Result<i32> {
    let cfg = home.load_config()?.clipboard;
    println!("Clipboard guard: {}", if cfg.enabled { "on" } else { "off" });
    println!(
        "Stop and quarantine the swapping program: {}",
        if cfg.kill { "yes, when evidence is strong" } else { "no" }
    );
    println!("Swap window: {} ms (background programs: {} ms)", cfg.window_ms, cfg.background_window_ms);
    println!("The guard runs inside the Dwarpal app, which has access to your clipboard.");
    if let Some(state) = clipboard::load_state(home) {
        println!();
        println!("Active since: {}", state.active_since);
        println!("Swaps blocked: {}   Programs stopped: {}", state.swaps_blocked, state.processes_stopped);
        if let (Some(when), Some(what)) = (&state.last_blocked, &state.last_detail) {
            println!("Last: {when}  {what}");
        }
    }
    let recent: Vec<_> = alerts::recent(home, 500).into_iter().filter(|a| a.kind == "clipboard").collect();
    if !recent.is_empty() {
        println!();
        println!("Recent clipboard alerts:");
        for a in recent.iter().rev().take(10) {
            println!("  {}  {}", a.time, a.detail);
        }
    }
    println!();
    println!("Allowed programs: {}", cfg.allow.join(", "));
    Ok(0)
}
