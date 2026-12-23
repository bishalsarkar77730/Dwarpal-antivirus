use super::commands::EXIT_NEEDS_ADMIN;
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::platform::winsec::{self, ActionReport, Availability, Report, State};

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAILURE: i32 = 1;
pub const EXIT_NOT_VERIFIED: i32 = 3;

#[derive(Debug, Subcommand)]
pub enum HardenCmd {
    #[command(about = "Show which Windows protections are on, which Dwarpal keeps on, and what this edition supports")]
    Status {
        #[arg(long, help = "Print the full status as JSON")]
        json: bool,
    },
    #[command(about = "List every protection with what it does and what it may affect")]
    List {
        #[arg(long, help = "Print the list as JSON")]
        json: bool,
    },
    #[command(
        about = "Turn protections on and keep them on (administrator; exit 5 = needs administrator, 3 = Windows didn't keep a change)"
    )]
    Apply {
        #[arg(help = "Protection ids, see `dwarpal harden list`", required_unless_present = "recommended")]
        ids: Vec<String>,
        #[arg(long, conflicts_with = "ids", help = "Turn on every recommended protection this PC supports")]
        recommended: bool,
        #[arg(long, help = "Show the exact changes without making them")]
        dry_run: bool,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "Put back exactly what Dwarpal changed and stop keeping those protections on (administrator)")]
    Undo {
        #[arg(help = "Protection ids", required_unless_present = "all")]
        ids: Vec<String>,
        #[arg(long, conflicts_with = "ids", help = "Undo every protection Dwarpal turned on")]
        all: bool,
        #[arg(long, help = "Show what would be restored without changing anything")]
        dry_run: bool,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(
        subcommand,
        about = "Folders and programs the attack surface reduction rules leave alone, such as a project folder"
    )]
    Exclude(ExcludeCmd),
}

#[derive(Debug, Subcommand)]
pub enum ExcludeCmd {
    #[command(about = "Exclude a folder or program from the rules (administrator once a rule is on)")]
    Add {
        #[arg(help = "Full path, for example D:\\code")]
        path: String,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "Remove an exclusion Dwarpal added")]
    Remove {
        #[arg(help = "Full path")]
        path: String,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "List the exclusions Dwarpal manages")]
    List {
        #[arg(long, help = "Print the list as JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: HardenCmd) -> Result<i32> {
    match cmd {
        HardenCmd::Status { json } => status(home, json),
        HardenCmd::List { json } => list(json),
        HardenCmd::Apply { ids, recommended, dry_run, json } => apply(home, ids, recommended, dry_run, json),
        HardenCmd::Undo { ids, all, dry_run, json } => undo(home, ids, all, dry_run, json),
        HardenCmd::Exclude(ExcludeCmd::Add { path, json }) => exclude(home, &path, true, json),
        HardenCmd::Exclude(ExcludeCmd::Remove { path, json }) => exclude(home, &path, false, json),
        HardenCmd::Exclude(ExcludeCmd::List { json }) => exclusions(home, json),
    }
}

fn failed(e: anyhow::Error, json: bool) -> Result<i32> {
    let needs_admin = dwarpal::config::needs_admin(&e);
    let code = if needs_admin { EXIT_NEEDS_ADMIN } else { EXIT_FAILURE };
    if json {
        let out = serde_json::json!({ "error": format!("{e:#}"), "needs_admin": needs_admin, "exit_code": code });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        eprintln!("error: {e:#}");
        if needs_admin {
            eprintln!("Run this again from an administrator terminal.");
        }
    }
    Ok(code)
}

fn state_word(s: State) -> &'static str {
    match s {
        State::On => "on",
        State::Off => "off",
        State::Unknown => "unknown",
        State::Unavailable => "n/a",
    }
}

fn print_status(r: &Report) {
    println!("Windows protections on {}", r.edition);
    if let Some(m) = &r.defender.message {
        println!("  {m}");
    }
    println!(
        "  Dwarpal keeps chosen protections on: {} (checked every {} minutes by the Dwarpal service)",
        if r.guard_enabled { "yes" } else { "no" },
        r.interval_minutes
    );
    println!();
    println!("  {:<20} {:<8} {:<6} {:<5} SETTING", "ID", "STATE", "KEPT", "REC");
    for i in &r.items {
        let rec = if i.recommended { "yes" } else { "" };
        let kept = if i.chosen { "yes" } else { "" };
        println!("  {:<20} {:<8} {:<6} {:<5} {} ({})", i.id, state_word(i.state), kept, rec, i.label, i.value);
        match &i.availability {
            Availability::Unconfirmed(reason) => println!("  {:<20} note: {reason}", ""),
            Availability::Unavailable(reason) if r.defender.message.as_deref() != Some(reason) => {
                println!("  {:<20} not available: {reason}", "")
            }
            _ => {}
        }
    }
    if !r.exclusions.is_empty() {
        println!();
        println!("  Rule exclusions: {}", r.exclusions.join(", "));
    }
    for n in &r.notes {
        println!();
        println!("  {n}");
    }
}

fn status(home: &Home, json: bool) -> Result<i32> {
    match winsec::status(home) {
        Ok(r) if json => println!("{}", serde_json::to_string_pretty(&r)?),
        Ok(r) => print_status(&r),
        Err(e) => return failed(e, json),
    }
    Ok(EXIT_OK)
}

fn list(json: bool) -> Result<i32> {
    if json {
        let items: Vec<serde_json::Value> = winsec::DEFS
            .iter()
            .map(|d| {
                serde_json::json!({
                    "id": d.id,
                    "label": d.label,
                    "description": d.description,
                    "may_affect": d.may_affect,
                    "group": d.group,
                    "recommended": d.recommended,
                    "needs_reboot": d.needs_reboot,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
        return Ok(EXIT_OK);
    }
    for d in winsec::DEFS {
        println!("{:<20} {}{}", d.id, d.label, if d.recommended { "  [recommended]" } else { "  [off by default]" });
        println!("{:<20} {}", "", d.description);
        println!("{:<20} May affect: {}", "", d.may_affect);
        println!();
    }
    Ok(EXIT_OK)
}

fn print_action(r: &ActionReport, verb: &str) {
    if r.items.is_empty() {
        println!("Nothing to {verb}.");
    }
    for o in &r.items {
        let head = if let Some(reason) = &o.skipped {
            format!("skipped: {reason}")
        } else if let Some(e) = &o.error {
            format!("not done: {e}")
        } else if r.dry_run && o.changes.is_empty() {
            "nothing to change".to_string()
        } else if r.dry_run {
            format!("would {verb}")
        } else if o.changes.is_empty() {
            "already as wanted".to_string()
        } else if o.verified {
            "done".to_string()
        } else {
            "not confirmed".to_string()
        };
        println!("{:<20} {}", o.id, head);
        for c in &o.changes {
            println!("{:<20}   {}: {} -> {}", "", c.setting, c.before, c.after);
        }
        if let Some(n) = &o.note {
            println!("{:<20}   {n}", "");
        }
    }
    if r.needs_reboot() && !r.dry_run {
        println!();
        println!("Restart the PC to finish.");
    }
}

fn finish(r: &ActionReport, verb: &str, json: bool) -> Result<i32> {
    let code = if r.dry_run || r.all_verified() { EXIT_OK } else { EXIT_NOT_VERIFIED };
    if json {
        let mut v = serde_json::to_value(r)?;
        v["exit_code"] = code.into();
        v["needs_reboot"] = r.needs_reboot().into();
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        print_action(r, verb);
    }
    Ok(code)
}

fn apply(home: &Home, ids: Vec<String>, recommended: bool, dry_run: bool, json: bool) -> Result<i32> {
    let ids = if recommended {
        let report = match winsec::status(home) {
            Ok(r) => r,
            Err(e) => return failed(e, json),
        };
        report.items.iter().filter(|i| i.recommended && i.state != State::Unavailable).map(|i| i.id.clone()).collect()
    } else {
        ids
    };
    match winsec::apply(home, &ids, dry_run) {
        Ok(r) => finish(&r, "turn on", json),
        Err(e) => failed(e, json),
    }
}

fn undo(home: &Home, ids: Vec<String>, all: bool, dry_run: bool, json: bool) -> Result<i32> {
    match winsec::undo(home, &ids, all, dry_run) {
        Ok(r) => finish(&r, "put back", json),
        Err(e) => failed(e, json),
    }
}

fn exclude(home: &Home, path: &str, add: bool, json: bool) -> Result<i32> {
    match winsec::exclude(home, path, add) {
        Ok(r) if json => println!("{}", serde_json::to_string_pretty(&r)?),
        Ok(r) => println!("{}: {}", r.path, r.note),
        Err(e) => return failed(e, json),
    }
    Ok(EXIT_OK)
}

fn exclusions(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&cfg.winsec.exclusions)?);
    } else if cfg.winsec.exclusions.is_empty() {
        println!("No rule exclusions. Add your project folder with `dwarpal harden exclude add D:\\code`.");
    } else {
        for e in &cfg.winsec.exclusions {
            println!("{e}");
        }
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct T {
        #[command(subcommand)]
        cmd: HardenCmd,
    }

    #[test]
    fn parses_the_subcommands() {
        assert!(matches!(T::parse_from(["t", "status", "--json"]).cmd, HardenCmd::Status { json: true }));
        assert!(matches!(
            T::parse_from(["t", "apply", "--recommended", "--dry-run"]).cmd,
            HardenCmd::Apply { recommended: true, dry_run: true, .. }
        ));
        match T::parse_from(["t", "apply", "pua", "asr-lsass"]).cmd {
            HardenCmd::Apply { ids, .. } => assert_eq!(ids, vec!["pua", "asr-lsass"]),
            other => panic!("{other:?}"),
        }
        assert!(T::try_parse_from(["t", "apply"]).is_err());
        assert!(T::try_parse_from(["t", "apply", "pua", "--recommended"]).is_err());
        assert!(matches!(T::parse_from(["t", "undo", "--all"]).cmd, HardenCmd::Undo { all: true, .. }));
        assert!(T::try_parse_from(["t", "undo"]).is_err());
        assert!(matches!(
            T::parse_from(["t", "exclude", "add", r"D:\code"]).cmd,
            HardenCmd::Exclude(ExcludeCmd::Add { .. })
        ));
    }
}
