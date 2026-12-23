use super::commands::{EXIT_OK, EXIT_THREATS};
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::extensions::{
    self, enumerate, lists, ExtFinding, Level, Locations, ScanOptions, ScanReport, ScanState,
};

#[derive(Debug, Subcommand)]
pub enum ExtensionsCmd {
    #[command(
        about = "Check browser and editor extensions against known-bad lists and risk rules (exit code 2 if critical)"
    )]
    Scan {
        #[arg(long, help = "Print the report as JSON")]
        json: bool,
        #[arg(long, help = "Do not download fresh known-bad lists")]
        offline: bool,
        #[arg(long, help = "Also show low-risk extensions worth a look")]
        all: bool,
    },
    #[command(about = "List every installed browser and editor extension")]
    List {
        #[arg(long, help = "Print the list as JSON")]
        json: bool,
    },
    #[command(about = "Quarantine and remove a known-bad extension (close the browser or editor first)")]
    Remove {
        #[arg(help = "Extension id, as shown by `dwarpal extensions scan` or `list`")]
        id: String,
    },
    #[command(about = "Download the latest known-bad extension lists now")]
    Update,
    #[command(about = "Show extension protection settings and the last scan")]
    Status,
}

pub fn run(home: &Home, cmd: ExtensionsCmd) -> Result<i32> {
    let cfg = home.load_config()?;
    match cmd {
        ExtensionsCmd::Scan { json, offline, all } => {
            let report = extensions::scan(home, &cfg, ScanOptions { offline });
            extensions::record(home, &cfg.extensions, &report);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_report(&report, all);
            }
            Ok(if report.count(Level::Critical) > 0 { EXIT_THREATS } else { EXIT_OK })
        }
        ExtensionsCmd::List { json } => {
            let mut exts = enumerate::all(&Locations::current());
            exts.sort_by(|a, b| a.place().cmp(&b.place()).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
            if json {
                println!("{}", serde_json::to_string_pretty(&exts)?);
                return Ok(EXIT_OK);
            }
            let mut place = String::new();
            for e in &exts {
                if e.place() != place {
                    place = e.place();
                    println!("\n{place}");
                }
                let state = match e.enabled {
                    Some(false) => "  [off]",
                    _ => "",
                };
                println!("  {}  {}  {}  ({}){state}", e.name, e.version, e.id, e.source.label());
            }
            println!("\n{} extensions", exts.len());
            Ok(EXIT_OK)
        }
        ExtensionsCmd::Remove { id } => {
            let removed = extensions::remove(home, &cfg, &id)?;
            for r in &removed {
                let place = if r.profile.is_empty() { r.app.clone() } else { format!("{}, {}", r.app, r.profile) };
                println!("Removed {} ({place}); quarantine id {}", r.name, r.quarantine_id);
                if let Some(n) = &r.note {
                    println!("  note: {n}");
                }
            }
            println!("Restore with `dwarpal quarantine restore <id>` (you get the extension back as a zip).");
            Ok(EXIT_OK)
        }
        ExtensionsCmd::Update => {
            let st = lists::refresh(&extensions::db_dir(home, &cfg))?;
            println!("Known-bad lists updated: {} browser extensions, {} editor extensions.", st.chrome, st.vscode);
            Ok(EXIT_OK)
        }
        ExtensionsCmd::Status => {
            let c = &cfg.extensions;
            let st = ScanState::load(home);
            let kb = lists::KnownBad::load(&extensions::db_dir(home, &cfg));
            let info = extensions::list_info(&kb);
            println!("Weekly extension scan: {}", if c.enabled { "on" } else { "off" });
            println!("Scan every:            {} hours", c.scan_interval_hours);
            println!("Code scanning:         {}", if c.scan_code { "on" } else { "off" });
            println!("Ignored extensions:    {}", c.ignore.len());
            println!(
                "Known-bad lists:       {} browser, {} editor entries (updated {})",
                info.chrome_entries,
                info.vscode_entries,
                info.updated.as_deref().unwrap_or("never; built-in list in use")
            );
            if let Some(e) = &info.last_error {
                println!("Last update error:     {e}");
            }
            if st.last_scan_unix > 0 {
                let when = chrono::DateTime::from_timestamp(st.last_scan_unix as i64, 0)
                    .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                println!(
                    "Last scan:             {when}: {} extensions, {} critical, {} warnings",
                    st.extensions, st.critical, st.warnings
                );
            } else {
                println!("Last scan:             never");
            }
            Ok(EXIT_OK)
        }
    }
}

fn print_finding(f: &ExtFinding) {
    let tag = match f.level {
        Level::Critical => "CRITICAL",
        Level::Warning => "WARNING ",
        Level::Info => "REVIEW  ",
    };
    let off = if f.enabled == Some(false) { ", turned off" } else { "" };
    let place = if f.profile.is_empty() { f.app.clone() } else { format!("{}, {}", f.app, f.profile) };
    println!("{tag}  {} {}  [{}]  {place}{off}", f.name, f.version, f.id);
    for r in &f.reasons {
        println!("          - {r}");
    }
    if f.known_bad.is_some() {
        println!("          > remove it: close {} and run `dwarpal extensions remove {}`", f.app, f.id);
    }
}

fn print_report(report: &ScanReport, all: bool) {
    let shown: Vec<&ExtFinding> = report.findings.iter().filter(|f| all || f.level != Level::Info).collect();
    for f in &shown {
        print_finding(f);
    }
    let hidden = report.count(Level::Info);
    for n in &report.notes {
        println!("note: {n}");
    }
    println!(
        "\n{} extensions checked in {:.1}s: {} critical, {} warnings{}",
        report.extensions,
        report.millis as f64 / 1000.0,
        report.count(Level::Critical),
        report.count(Level::Warning),
        if !all && hidden > 0 { format!(", {hidden} more worth a look (--all)") } else { String::new() }
    );
    println!(
        "Known-bad lists: {} browser, {} editor entries; MalExt Sentry (CC BY 4.0) and the VS Marketplace removed list.",
        report.lists.chrome_entries, report.lists.vscode_entries
    );
}
