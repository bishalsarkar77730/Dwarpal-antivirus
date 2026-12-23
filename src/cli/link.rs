use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::web::links::{self, Level, LinkReport, Verdict};
use dwarpal::web::{self, WebState};

#[derive(Debug, Subcommand)]
pub enum LinkCmd {
    #[command(
        about = "Check links, or a whole pasted SMS or WhatsApp message, for scam signs without opening them",
        after_help = "Exit code: 0 = no warning signs, 1 = be careful, 2 = looks like a scam.\nNothing is fetched or looked up online; the check runs entirely on this PC."
    )]
    Check {
        #[arg(required = true, num_args = 1.., help = "Links or message text, e.g. sbi-kyc-update.in or a full SMS in quotes")]
        text: Vec<String>,
        #[arg(long, help = "Print the full report as JSON")]
        json: bool,
    },
    #[command(about = "Show which lists and settings the link checker uses")]
    Status,
}

pub fn run(home: &Home, cmd: LinkCmd) -> Result<i32> {
    match cmd {
        LinkCmd::Check { text, json } => {
            let cfg = home.load_config()?;
            let report = links::check(home, &cfg, &text.join(" "));
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_report(&report);
            }
            Ok(report.verdict.exit_code())
        }
        LinkCmd::Status => status(home),
    }
}

fn mark(v: Verdict) -> &'static str {
    match v {
        Verdict::Safe => "OK  ",
        Verdict::Suspicious => "WARN",
        Verdict::Dangerous => "SCAM",
    }
}

fn print_report(report: &LinkReport) {
    if report.links.is_empty() {
        println!("No links found in that text.");
        return;
    }
    for r in &report.links {
        println!("[{}] {}  {}", mark(r.verdict), r.host, r.verdict.label());
        if r.link != r.host {
            println!("       {}", r.link);
        }
        if let Some(site) = &r.imitates {
            println!("       {} is not {} ({})", r.domain, site.domain, site.brand);
        }
        for reason in &r.reasons {
            let bullet = match reason.level {
                Level::Danger => "!",
                Level::Warn => "-",
                Level::Info => " ",
            };
            println!("     {bullet} {}", reason.text);
        }
        println!();
    }
    if report.verdict > Verdict::Safe {
        println!("What to do:");
        println!("  Don't open the link, and don't install anything it offers.");
        println!("  Never share an OTP, PIN or password. Banks never ask for them.");
        println!("  If it's about your bank account, call the number printed on your card.");
        println!("  Lost money? Call 1930, or report it at cybercrime.gov.in.");
        println!();
    }
    if report.truncated {
        println!("Only the first {} links were checked.", report.links.len());
    }
    if !report.blocklist.note.is_empty() {
        println!("{}", report.blocklist.note);
    }
    println!("{}", report.limits);
}

fn status(home: &Home) -> Result<i32> {
    let cfg = home.load_config()?;
    let list = web::load_blocklist(home).len();
    println!(
        "Clipboard check : {}",
        if cfg.links.check_clipboard { "on (warns when you copy a scam link)" } else { "off" }
    );
    println!("Web Shield      : {}", if cfg.web.enabled { "on" } else { "off" });
    println!(
        "Blocklist       : {}",
        match (cfg.web.enabled, list) {
            (false, _) => "not used while Web Shield is off".to_string(),
            (true, 0) => "not downloaded yet".to_string(),
            (true, n) => format!("{n} sites, updated {}", WebState::load(home).updated.as_deref().unwrap_or("never")),
        }
    );
    println!("Extra official  : {}", cfg.links.extra_official.len());
    println!("Extra shorteners: {}", cfg.links.extra_shorteners.len());
    println!("Trusted sites   : {}", cfg.links.allow.len());
    Ok(0)
}
