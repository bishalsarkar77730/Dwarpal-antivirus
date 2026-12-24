use anyhow::Result;
use clap::{ArgMatches, Args, Command, FromArgMatches, Subcommand};
use dwarpal::config::Home;
use dwarpal::platform::checkup::{self, Check, FixReport, Report, Status, UndoReport};

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAILURE: i32 = 1;
pub const EXIT_NOT_VERIFIED: i32 = 3;
pub const EXIT_NOTHING_TO_DO: i32 = 4;
use super::commands::EXIT_NEEDS_ADMIN;

#[derive(Debug)]
pub struct CheckupCmd {
    json: bool,
    action: Option<Action>,
}

#[derive(Debug, Args)]
struct Show {
    #[arg(long, help = "Print the full report as JSON")]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum Action {
    #[command(about = "Fix one weak setting (exit 5 = needs administrator, 4 = no automatic fix, 3 = not verified)")]
    Fix {
        #[arg(help = "Check id, see `dwarpal checkup list-ids`")]
        id: String,
        #[arg(long, help = "Show the exact changes without making them")]
        dry_run: bool,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "Put back exactly what an earlier fix changed")]
    Undo {
        #[arg(help = "Check id that was fixed")]
        id: String,
        #[arg(long, help = "Show what would be restored without changing anything")]
        dry_run: bool,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(name = "list-ids", about = "List every check id")]
    ListIds,
    #[command(about = "Stop counting a check in the score (for settings you changed on purpose)")]
    Ignore {
        #[arg(help = "Check id")]
        id: String,
    },
    #[command(about = "Count an ignored check again")]
    Unignore {
        #[arg(help = "Check id")]
        id: String,
    },
}

impl FromArgMatches for CheckupCmd {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        let show = Show::from_arg_matches(matches)?;
        let action = match matches.subcommand_name() {
            Some(_) => Some(Action::from_arg_matches(matches)?),
            None => None,
        };
        Ok(CheckupCmd { json: show.json, action })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = CheckupCmd::from_arg_matches(matches)?;
        Ok(())
    }
}

impl Subcommand for CheckupCmd {
    fn augment_subcommands(cmd: Command) -> Command {
        Action::augment_subcommands(Show::augment_args(cmd)).subcommand_required(false).arg_required_else_help(false)
    }

    fn augment_subcommands_for_update(cmd: Command) -> Command {
        Action::augment_subcommands_for_update(Show::augment_args_for_update(cmd))
            .subcommand_required(false)
            .arg_required_else_help(false)
    }

    fn has_subcommand(name: &str) -> bool {
        Action::has_subcommand(name)
    }
}

impl CheckupCmd {
    pub fn weakens(&self) -> bool {
        matches!(self.action, Some(Action::Ignore { .. } | Action::Undo { dry_run: false, .. }))
    }
}

pub fn run(home: &Home, cmd: CheckupCmd) -> Result<i32> {
    match cmd.action {
        None => {
            let cfg = home.load_config()?;
            let report = checkup::run(&cfg.checkup, home);
            if cmd.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_report(&report);
            }
            Ok(EXIT_OK)
        }
        Some(Action::ListIds) => {
            for (id, title) in checkup::ids() {
                println!("{id:<20} {title}");
            }
            Ok(EXIT_OK)
        }
        Some(Action::Fix { id, dry_run, json }) => {
            let cfg = home.load_config()?;
            let needs_admin = checkup::check(&cfg.checkup, &id)?.needs_admin;
            let undo_file = checkup::undo_path_for_fix(home, needs_admin);
            if !dry_run && needs_admin {
                if let Err(e) = home.require_secure_write("Fixing a setting") {
                    return failed(&id, e, json);
                }
            }
            match checkup::fix(&undo_file, &cfg.checkup, &id, dry_run) {
                Ok(report) => Ok(print_fix(&report, json)),
                Err(e) => failed(&id, e, json),
            }
        }
        Some(Action::Undo { id, dry_run, json }) => {
            let undo_file = checkup::undo_path_for(home, &id);
            if !dry_run && undo_file == checkup::undo_path(home) {
                if let Err(e) = home.require_secure_write("Undoing a fix") {
                    return failed(&id, e, json);
                }
            }
            match checkup::undo(&undo_file, &id, dry_run) {
                Ok(report) => Ok(print_undo(&report, json)),
                Err(e) => failed(&id, e, json),
            }
        }
        Some(Action::Ignore { id }) => set_ignored(home, &id, true),
        Some(Action::Unignore { id }) => set_ignored(home, &id, false),
    }
}

fn failed(id: &str, e: anyhow::Error, json: bool) -> Result<i32> {
    let needs_admin = dwarpal::config::needs_admin(&e);
    let code = if needs_admin { EXIT_NEEDS_ADMIN } else { EXIT_FAILURE };
    if json {
        let out =
            serde_json::json!({ "id": id, "error": format!("{e:#}"), "needs_admin": needs_admin, "exit_code": code });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        eprintln!("error: {e:#}");
    }
    Ok(code)
}

fn set_ignored(home: &Home, id: &str, ignore: bool) -> Result<i32> {
    let Some((id, title)) = checkup::ids().into_iter().find(|(i, _)| i.eq_ignore_ascii_case(id)) else {
        eprintln!("error: unknown check '{id}'; see `dwarpal checkup list-ids`");
        return Ok(EXIT_FAILURE);
    };
    let mut cfg = home.load_config()?;
    cfg.checkup.ignore.retain(|i| !i.eq_ignore_ascii_case(id));
    if ignore {
        cfg.checkup.ignore.push(id.to_string());
    }
    home.save_config(&cfg)?;
    println!("{title}: {}", if ignore { "ignored, no longer counted in the score" } else { "counted again" });
    Ok(EXIT_OK)
}

fn print_report(report: &Report) {
    let s = &report.score;
    println!("Windows security checkup: {} of {} good ({}%)", s.good, s.total, s.percent);
    println!();
    for c in &report.checks {
        print_check(c);
    }
    println!();
    println!("Checked in {:.1} s.", report.elapsed_ms as f64 / 1000.0);
    if report.checks.iter().any(|c| c.fixable && c.status != Status::Good) {
        println!("See exactly what a fix changes first: dwarpal checkup fix <id> --dry-run");
    }
}

fn print_check(c: &Check) {
    let mut tags = Vec::new();
    if c.informational {
        tags.push("info");
    }
    if c.ignored {
        tags.push("ignored");
    }
    let tags = if tags.is_empty() { String::new() } else { format!("  [{}]", tags.join(", ")) };
    println!("  {}  {:<28} {}{tags}", c.status.symbol(), c.title, c.value);
    if c.status == Status::Good && !c.undo_available {
        return;
    }
    let pad = "      ";
    if c.fixable {
        let mut needs = Vec::new();
        if c.needs_admin {
            needs.push("administrator");
        }
        if c.needs_reboot {
            needs.push("restart");
        }
        let needs = if needs.is_empty() { String::new() } else { format!("  (needs {})", needs.join(" and ")) };
        println!("{pad}fix:  dwarpal checkup fix {}{needs}", c.id);
    } else if let Some(plan) = &c.fix {
        if c.status != Status::Good {
            println!("{pad}{}", plan.summary);
        }
        if let Some(link) = &plan.link {
            if c.status != Status::Good {
                println!("{pad}open: {link}");
            }
        }
    }
    if c.undo_available {
        println!("{pad}undo: dwarpal checkup undo {}", c.id);
    }
}

fn print_changes(changes: &[checkup::PlannedChange]) {
    for c in changes {
        println!("  - {}", c.description);
        println!("      now: {}", c.before);
    }
}

fn print_fix(r: &FixReport, json: bool) -> i32 {
    let code = if r.changes.is_empty() {
        EXIT_NOTHING_TO_DO
    } else if r.dry_run || r.verified {
        EXIT_OK
    } else {
        EXIT_NOT_VERIFIED
    };
    if json {
        match serde_json::to_string_pretty(r) {
            Ok(text) => println!("{text}"),
            Err(e) => eprintln!("error: {e}"),
        }
        return code;
    }
    if r.changes.is_empty() {
        if r.status_before == Status::Good && r.link.is_none() {
            println!("{}: nothing to fix.", r.title);
        } else {
            println!("{}: there is no automatic fix.", r.title);
            if let Some(summary) = &r.summary {
                println!("{summary}");
            }
            if let Some(link) = &r.link {
                println!("Open: {link}");
            }
        }
        return code;
    }
    if r.dry_run {
        println!("{}: {} (dry run, nothing changed)", r.title, r.summary.as_deref().unwrap_or("fix"));
        print_changes(&r.changes);
        if let Some(confirm) = &r.confirm {
            println!("Note: {confirm}");
        }
        let mut needs = Vec::new();
        if r.needs_admin {
            needs.push("administrator rights");
        }
        if r.needs_reboot {
            needs.push("a restart");
        }
        if !needs.is_empty() {
            println!("This fix needs {}.", needs.join(" and "));
        }
        return code;
    }
    println!("{}: {}", r.title, r.summary.as_deref().unwrap_or("fixed"));
    for c in &r.changes {
        println!("  - {}", c.description);
    }
    if r.verified {
        println!("Verified. Undo any time with: dwarpal checkup undo {}", r.id);
    } else {
        println!("Applied, but the new setting did not read back as expected.");
    }
    if r.needs_reboot {
        println!("Restart the PC to finish.");
    }
    code
}

fn print_undo(r: &UndoReport, json: bool) -> i32 {
    let code = if !r.found {
        EXIT_NOTHING_TO_DO
    } else if r.dry_run || r.verified {
        EXIT_OK
    } else {
        EXIT_NOT_VERIFIED
    };
    if json {
        match serde_json::to_string_pretty(r) {
            Ok(text) => println!("{text}"),
            Err(e) => eprintln!("error: {e}"),
        }
        return code;
    }
    if !r.found {
        println!("Nothing to undo for '{}'.", r.id);
        return code;
    }
    if r.dry_run {
        println!("Undo '{}' would restore (dry run, nothing changed):", r.id);
        print_changes(&r.changes);
        return code;
    }
    println!("Restored the previous settings for '{}':", r.id);
    for c in &r.changes {
        println!("  - {}", c.description);
    }
    if !r.verified {
        println!("Some settings did not read back as expected; the undo record was kept.");
    }
    if r.needs_reboot {
        println!("Restart the PC to finish.");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use dwarpal::platform::checkup::NeedsAdmin;

    #[derive(Debug, Parser)]
    struct Cli {
        #[command(subcommand)]
        cmd: Top,
    }

    #[derive(Debug, Subcommand)]
    enum Top {
        #[command(subcommand)]
        Checkup(CheckupCmd),
    }

    fn parse(args: &[&str]) -> CheckupCmd {
        let Top::Checkup(cmd) = Cli::try_parse_from(args).unwrap().cmd;
        cmd
    }

    #[test]
    fn parses_every_form() {
        let c = parse(&["dwarpal", "checkup"]);
        assert!(!c.json && c.action.is_none());
        let c = parse(&["dwarpal", "checkup", "--json"]);
        assert!(c.json && c.action.is_none());
        let c = parse(&["dwarpal", "checkup", "fix", "uac", "--dry-run"]);
        assert!(matches!(c.action, Some(Action::Fix { ref id, dry_run: true, json: false }) if id == "uac"));
        let c = parse(&["dwarpal", "checkup", "undo", "smbv1", "--json"]);
        assert!(matches!(c.action, Some(Action::Undo { ref id, dry_run: false, json: true }) if id == "smbv1"));
        let c = parse(&["dwarpal", "checkup", "list-ids"]);
        assert!(matches!(c.action, Some(Action::ListIds)));
        assert!(Cli::try_parse_from(["dwarpal", "checkup", "fix"]).is_err());
    }

    #[test]
    fn exit_codes() {
        let admin = anyhow::Error::from(NeedsAdmin { id: "uac".into() });
        assert_eq!(failed("uac", admin, true).unwrap(), EXIT_NEEDS_ADMIN);
        assert_eq!(failed("uac", anyhow::anyhow!("boom"), true).unwrap(), EXIT_FAILURE);
        let mut r = FixReport {
            id: "uac".into(),
            title: "User Account Control".into(),
            dry_run: false,
            applied: false,
            verified: false,
            needs_admin: true,
            needs_reboot: false,
            summary: None,
            confirm: None,
            link: None,
            changes: Vec::new(),
            status_before: Status::Good,
            status_after: None,
            value_after: None,
        };
        assert_eq!(print_fix(&r, true), EXIT_NOTHING_TO_DO);
        let step = checkup::Step::reg(checkup::Hive::LocalMachine, "K", "V", checkup::RegValue::Dword(1));
        r.changes.push(checkup::PlannedChange {
            description: step.describe(),
            before: "0".into(),
            after: "1".into(),
            step,
        });
        r.applied = true;
        assert_eq!(print_fix(&r, true), EXIT_NOT_VERIFIED);
        r.verified = true;
        assert_eq!(print_fix(&r, true), EXIT_OK);
    }
}
