use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::{needs_admin_error, Home};
use dwarpal::firewall::panic::{self, report, report::Report};
use dwarpal::platform::is_elevated;
use dwarpal::protection::snapshots::{self, plan::Reason};

#[derive(Debug, Subcommand)]
pub enum PanicCmd {
    #[command(about = "Cut this PC off the internet now (requires administrator)")]
    On {
        #[arg(long, value_name = "N", help = "Turn the internet back on after N minutes (5 to 1440)")]
        minutes: Option<u64>,
        #[arg(long, help = "Do it without asking first")]
        yes: bool,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "Turn the internet back on (requires administrator)")]
    Off,
    #[command(about = "Show whether the internet is cut off and what started recently")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: PanicCmd) -> Result<i32> {
    match cmd {
        PanicCmd::On { minutes, yes, json } => on(home, minutes, yes, json),
        PanicCmd::Off => {
            println!(
                "{}",
                if panic::release(home)? { "The internet is back on." } else { "The internet was not cut off." }
            );
            Ok(0)
        }
        PanicCmd::Status { json } => status(home, json),
    }
}

fn on(home: &Home, minutes: Option<u64>, yes: bool, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let minutes = panic::clamp_minutes(minutes.unwrap_or(cfg.panic.minutes));
    if !yes {
        println!("This cuts the PC off the internet and your home network at once.");
        println!("Calls, downloads and online games will disconnect.");
        println!("It comes back after {minutes} minutes at the latest, or when you run `dwarpal panic off`.");
        println!("Nothing was changed. Run `dwarpal panic on --yes` to do it.");
        return Ok(1);
    }
    if !is_elevated() {
        return Err(needs_admin_error("the panic button needs administrator rights"));
    }
    let (state, fresh) = panic::press(home, minutes)?;
    if !json {
        let what = if fresh { "The internet is cut off" } else { "The internet is already cut off" };
        println!("{what} until {} at the latest.", panic::local_text(state.until));
    }
    if fresh {
        let mut r = report::build(home, state.started);
        r.copy_state = if cfg.panic.restore_point { "pending".into() } else { "off".into() };
        keep(home, &r);
        if cfg.panic.restore_point {
            (r.copy_state, r.copy_text) = restore_point(home);
            keep(home, &r);
        }
    }
    status(home, json)
}

fn keep(home: &Home, r: &Report) {
    if let Err(e) = report::save(home, r) {
        log::warn!("panic: the report could not be saved: {e:#}");
    }
}

fn restore_point(home: &Home) -> (String, String) {
    match snapshots::create(home, Reason::Manual) {
        Ok(r) if !r.created.is_empty() => {
            let drives: Vec<String> = r.created.iter().filter_map(|c| c.drive.clone()).collect();
            ("done".into(), drives.join(", "))
        }
        Ok(r) => match r.restore_point {
            Some(text) if text.starts_with("a System") => ("done".into(), text),
            other => {
                let why = r.failed.first().map(|(d, e)| format!("{d} {e}")).or(other);
                ("failed".into(), why.unwrap_or_else(|| "no drive to copy was found".into()))
            }
        },
        Err(e) => ("failed".into(), format!("{e:#}")),
    }
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let minutes = home.load_config()?.panic.minutes;
    let st = panic::status(home, minutes);
    let rep = report::load(home).filter(|r| r.started == st.started && st.active);
    if json {
        let mut v = serde_json::to_value(&st)?;
        v["report"] = serde_json::to_value(&rep)?;
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(0);
    }
    if st.active {
        println!("Internet : CUT OFF by the panic button until {}", st.until_text);
    } else {
        println!("Internet : not cut off by Dwarpal");
    }
    println!("Limit    : {} minutes", st.minutes);
    if let Some(p) = &st.problem {
        println!("Problem  : {p}");
    }
    if let Some(r) = rep {
        print_report(&r);
    }
    Ok(0)
}

fn print_report(r: &Report) {
    match r.copy_state.as_str() {
        "done" => println!("Restore point: made ({})", r.copy_text),
        "pending" => println!("Restore point: being made"),
        "failed" => println!("Restore point: not made ({})", r.copy_text),
        _ => {}
    }
    println!();
    println!("Programs started in the 30 minutes before:");
    for p in &r.programs {
        println!("  {}  {} ({})", p.started, p.path, p.signer);
    }
    if r.programs.is_empty() {
        println!("  none");
    }
    if r.more_programs > 0 {
        println!("  and {} more", r.more_programs);
    }
    for (title, lines) in [("New startup entries in the last day:", &r.startup), ("Recent behaviour:", &r.events)] {
        if lines.is_empty() {
            continue;
        }
        println!();
        println!("{title}");
        for l in lines {
            println!("  {}  {}", l.time, l.title);
            println!("      {}", l.detail);
        }
    }
}
