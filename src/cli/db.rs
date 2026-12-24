use super::commands::{EXIT_FAILURE, EXIT_OK};
use anyhow::Result;
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::detection::feeds::{self, DbStatus};
use dwarpal::detection::location::{self, dir_size, NEEDED_BYTES, STEADY_BYTES};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum DbCmd {
    #[command(about = "Download the latest malware hashes and YARA rules now (no administrator rights needed)")]
    Update {
        #[arg(
            long,
            value_name = "DIR",
            help = "Store the database in this folder (moves an existing one there first)"
        )]
        dir: Option<PathBuf>,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "Show the state of the detection database")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
        #[arg(long, help = "Re-check every file against its SHA-256 in the manifest")]
        verify: bool,
    },
    #[command(about = "Show or change the folder the detection database is stored in")]
    Location {
        #[arg(long, value_name = "DIR", help = "Move the database to this folder, for example D:\\Dwarpal")]
        set: Option<PathBuf>,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "Add VirusShare hash lists you downloaded yourself; matches only warn")]
    Import {
        #[arg(
            value_name = "PATH",
            help = "VirusShare_NNNNN.md5 files, MantaRay RAW zips, or a folder that holds them"
        )]
        paths: Vec<PathBuf>,
        #[arg(long, conflicts_with = "paths", help = "Delete the imported VirusShare lists")]
        remove: bool,
    },
    #[command(about = "Set the free abuse.ch Auth-Key used for MalwareBazaar, ThreatFox and URLhaus")]
    AuthKey {
        #[arg(value_name = "KEY", help = "Auth-Key from https://auth.abuse.ch/")]
        key: Option<String>,
        #[arg(long, help = "Remove the stored Auth-Key")]
        clear: bool,
    },
}

fn mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

pub fn run(home: &Home, cmd: DbCmd) -> Result<i32> {
    match cmd {
        DbCmd::Update { dir, json } => update(home, dir, json),
        DbCmd::Status { json, verify } => status(home, json, verify),
        DbCmd::Location { set, json } => location_cmd(home, set, json),
        DbCmd::Import { paths, remove } => import(home, &paths, remove),
        DbCmd::AuthKey { key, clear } => auth_key(home, key, clear),
    }
}

fn update(home: &Home, dir: Option<PathBuf>, json: bool) -> Result<i32> {
    if let Some(d) = dir {
        feeds::relocate(home, &d)?;
    }
    let cfg = feeds::confirm_location(home)?;
    let d = &cfg.detection;
    if !d.hashes && !d.yara {
        println!("Hash and YARA detection are both switched off in the settings; nothing to download.");
        return Ok(EXIT_OK);
    }
    if !json {
        println!("Updating the detection database in {}", feeds::db_dir(home, d).display());
        println!("Only public lists are downloaded; nothing about this PC is sent.");
    }
    let mut progress = |m: &str| {
        if !json {
            println!("{m}");
        }
    };
    let report = feeds::update(home, d, &mut progress)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(EXIT_OK);
    }
    for n in &report.notes {
        println!("  {n}");
    }
    if d.hashes {
        println!("Malware hashes : {} ({} new)", report.hashes, report.hashes_added);
    }
    if d.yara {
        println!(
            "YARA rules     : {} ({} skipped because they did not compile)",
            report.yara_rules, report.yara_rejected
        );
    }
    println!("Running protection picks up the new database automatically.");
    Ok(EXIT_OK)
}

fn import(home: &Home, paths: &[PathBuf], remove: bool) -> Result<i32> {
    if remove {
        feeds::remove_virusshare(home)?;
        println!("The VirusShare lists were deleted.");
        return Ok(EXIT_OK);
    }
    if paths.is_empty() {
        println!("Download these in your browser and keep them in one folder, without unzipping:");
        println!("  the RAW zips   https://sourceforge.net/projects/mantarayforensics/files/VirusShare_Hash_Sets/RAW/");
        println!("  newer lists    https://virusshare.com/hashes");
        println!("Then run: dwarpal db import <folder>");
        return Ok(EXIT_FAILURE);
    }
    dwarpal::platform::perf::enter_background_mode();
    let r = feeds::import_virusshare(home, paths, &mut |m| println!("{m}"))?;
    for s in &r.skipped {
        println!("  skipped {s}");
    }
    println!("Added {} new hashes from {} lists; {} in total.", r.added, r.lists, r.total);
    println!("A file found only in these lists gives a warning and is never removed automatically.");
    Ok(EXIT_OK)
}

fn print_status(s: &DbStatus) {
    println!("Folder       : {}{}", s.dir.display(), if s.location_confirmed { "" } else { " (not chosen yet)" });
    println!("Updated      : {}", s.updated.as_deref().unwrap_or("never"));
    println!(
        "Hashes       : {}{}",
        if s.hashes_enabled { s.hash_count.to_string() } else { "off".into() },
        if s.auth_key_needed { " (MalwareBazaar needs an abuse.ch Auth-Key: dwarpal db auth-key <KEY>)" } else { "" }
    );
    if s.advisory_count > 0 {
        println!("Warning only : {} from ThreatFox and URLhaus", s.advisory_count);
    }
    if s.virusshare_count > 0 {
        println!(
            "VirusShare   : {} from {} of {} lists{}",
            s.virusshare_count,
            s.virusshare_lists,
            s.virusshare_total_lists,
            if s.virusshare_enabled { "" } else { " (switched off)" }
        );
    }
    println!(
        "YARA rules   : {}{}",
        if s.yara_enabled { s.yara_rules.to_string() } else { "off".into() },
        s.yara_release.as_deref().map(|r| format!(" (YARA Forge release of {r})")).unwrap_or_default()
    );
    println!("Size on disk : {}", mb(s.size_on_disk));
    if let Some(f) = s.free_bytes {
        println!("Free space   : {}", mb(f));
    }
    for f in &s.files {
        println!("  {:<14} {:>10}  {}", f.name, mb(f.size), if f.intact { "ok" } else { "DAMAGED or missing" });
    }
    let included: Vec<&str> =
        s.yara_repos.iter().filter(|r| r.included && r.rules > 0).map(|r| r.name.as_str()).collect();
    if !included.is_empty() {
        println!("Rule sources : {}", included.join(", "));
    }
    if let Some(e) = &s.last_error {
        println!("Last error   : {e}");
    }
}

fn status(home: &Home, json: bool, verify: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let s = feeds::status(home, &cfg.detection, verify);
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
    } else {
        print_status(&s);
    }
    Ok(if s.files.iter().any(|f| !f.intact) { EXIT_FAILURE } else { EXIT_OK })
}

fn location_cmd(home: &Home, set: Option<PathBuf>, json: bool) -> Result<i32> {
    if let Some(target) = set {
        feeds::relocate(home, &target)?;
        let cfg = home.load_config()?;
        let dir = feeds::db_dir(home, &cfg.detection);
        if json {
            println!(
                "{}",
                serde_json::json!({ "dir": dir, "location_confirmed": true, "size_on_disk": dir_size(&dir) })
            );
        } else {
            println!("The detection database now lives in {}.", dir.display());
        }
        return Ok(EXIT_OK);
    }
    let cfg = home.load_config()?;
    let dir = feeds::db_dir(home, &cfg.detection);
    let free = location::free_bytes(&dir).or_else(|| dir.parent().and_then(location::free_bytes));
    let used = dir_size(&dir);
    if json {
        println!(
            "{}",
            serde_json::json!({
                "dir": dir,
                "location_confirmed": cfg.detection.location_confirmed,
                "size_on_disk": used,
                "free_bytes": free,
                "needed_bytes": NEEDED_BYTES,
                "steady_bytes": STEADY_BYTES,
                "drive_type": location::drive_kind(&dir).label(),
            })
        );
    } else {
        println!("Folder       : {}", dir.display());
        println!(
            "Chosen       : {}",
            if cfg.detection.location_confirmed {
                "yes"
            } else {
                "no (nothing is downloaded until a folder is chosen)"
            }
        );
        println!("Size on disk : {}", mb(used));
        if let Some(f) = free {
            println!("Free space   : {}", mb(f));
        }
        println!("Needs about  : {} ({} kept, the rest only during updates)", mb(NEEDED_BYTES), mb(STEADY_BYTES));
    }
    Ok(EXIT_OK)
}

fn auth_key(home: &Home, key: Option<String>, clear: bool) -> Result<i32> {
    let mut cfg = home.load_config()?;
    if clear {
        cfg.detection.abuse_ch_auth_key.clear();
        home.save_config(&cfg)?;
        println!("The abuse.ch Auth-Key was removed.");
        return Ok(EXIT_OK);
    }
    match key {
        Some(k)
            if k.trim().chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && !k.trim().is_empty() =>
        {
            cfg.detection.abuse_ch_auth_key = k.trim().to_string();
            home.save_config(&cfg)?;
            println!("Auth-Key saved. Run `dwarpal db update` to download MalwareBazaar hashes.");
            Ok(EXIT_OK)
        }
        Some(_) => {
            println!("That does not look like an abuse.ch Auth-Key.");
            Ok(EXIT_FAILURE)
        }
        None => {
            println!(
                "Auth-Key : {}",
                if cfg.detection.abuse_ch_auth_key.trim().is_empty() {
                    "not set (get a free one at https://auth.abuse.ch/)"
                } else {
                    "set"
                }
            );
            Ok(EXIT_OK)
        }
    }
}
