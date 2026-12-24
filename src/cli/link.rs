use anyhow::{Context, Result};
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::web::links::{self, qr, Level, LinkReport, Verdict};
use dwarpal::web::{self, WebState};
use std::fs::File;
use std::path::{Path, PathBuf};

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
    #[command(
        about = "Read a QR code from a picture and check what it does, without opening it",
        after_help = "Exit code: 0 = no warning signs, 1 = be careful (every payment code), 2 = looks like a scam.\nThe picture is read entirely on this PC."
    )]
    Qr {
        #[arg(help = "A PNG or JPEG picture or screenshot with a QR code")]
        image: PathBuf,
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
        LinkCmd::Qr { image, json } => picture(home, &image, json),
        LinkCmd::Status => status(home),
    }
}

fn picture(home: &Home, image: &Path, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let mut file = File::open(image).with_context(|| format!("opening {}", image.display()))?;
    let report = qr::check_picture(home, &cfg, &mut file)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(report.verdict.exit_code());
    }
    if report.codes.is_empty() {
        println!("{}", report.message);
    }
    for code in &report.codes {
        println!("[{}] {}  {}", mark(code.verdict), code.title, code.verdict.label());
        if let Some(p) = &code.payment {
            println!("       Pays to   : {}", if p.payee.is_empty() { "(no name)" } else { &p.payee });
            println!("       Payee ID  : {}", if p.id.is_empty() { "(none)" } else { &p.id });
            println!("       Amount    : {}", if p.amount.is_empty() { "you type it yourself" } else { &p.amount });
            if !p.note.is_empty() {
                println!("       Note      : {}", p.note);
            }
        } else {
            println!("       {}", code.text);
        }
        print_reasons(&code.reasons);
        println!();
        if let Some(links) = &code.links {
            print_report(links);
        }
    }
    Ok(report.verdict.exit_code())
}

fn print_reasons(reasons: &[links::Reason]) {
    for reason in reasons {
        let bullet = match reason.level {
            Level::Danger => "!",
            Level::Warn => "-",
            Level::Info => " ",
        };
        println!("     {bullet} {}", reason.text);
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
        print_reasons(&r.reasons);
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
