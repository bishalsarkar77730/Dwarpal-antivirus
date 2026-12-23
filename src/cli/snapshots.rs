use super::commands::{EXIT_FAILURE, EXIT_NEEDS_ADMIN, EXIT_OK};
use anyhow::{bail, Result};
use clap::Subcommand;
use dwarpal::config::{needs_admin, Home};
use dwarpal::protection::snapshots::{self, local_time, plan::Reason, vaultdir, Snapshot};
use serde_json::json;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum SnapshotsCmd {
    #[command(about = "Show restore point status, System Protection and the vault folder")]
    Status {
        #[arg(long, help = "Print JSON")]
        json: bool,
        #[arg(long, help = "Ask Windows now instead of showing what the service saw last")]
        live: bool,
    },
    #[command(about = "List the shadow copies Windows keeps")]
    List {
        #[arg(long, help = "Print JSON")]
        json: bool,
    },
    #[command(about = "Create a restore point of the system drive and the drives that hold your protected folders")]
    Create {
        #[arg(long, help = "Why the restore point is made, shown in the list")]
        reason: Option<String>,
        #[arg(long, help = "Create it even while a game runs or the battery is low")]
        force: bool,
        #[arg(long, help = "Print JSON")]
        json: bool,
    },
    #[command(about = "Restore a file or folder from a restore point")]
    Restore {
        #[arg(help = "File or folder to restore, as it was named before")]
        path: Option<PathBuf>,
        #[arg(long, help = "Restore point ID (default: the newest that holds the path)")]
        from: Option<String>,
        #[arg(long, help = "Put the copy in this folder instead of its original place")]
        to: Option<PathBuf>,
        #[arg(long, help = "Restore the files the ransomware tripwire offered after an attack")]
        incident: bool,
        #[arg(long, help = "Print JSON")]
        json: bool,
    },
    #[command(about = "Remove Dwarpal's oldest restore points beyond the number to keep and the storage cap")]
    Prune {
        #[arg(long, help = "Print JSON")]
        json: bool,
    },
    #[command(about = "Turn on Windows System Protection for a drive")]
    EnableProtection {
        #[arg(long, help = "Drive letter (default: the Windows drive)")]
        drive: Option<String>,
    },
    #[command(about = "Show or change where the self-healing vault keeps its copies")]
    VaultLocation {
        #[command(subcommand)]
        action: Option<VaultAction>,
    },
}

#[derive(Debug, Subcommand)]
pub enum VaultAction {
    #[command(about = "Show the vault folder and the free space on each drive")]
    Show {
        #[arg(long, help = "Print JSON")]
        json: bool,
    },
    #[command(about = "Move the vault to a folder, ideally on a spare drive")]
    Set {
        #[arg(help = "New vault folder, such as D:\\Dwarpal\\vault")]
        dir: PathBuf,
        #[arg(long, help = "Print JSON")]
        json: bool,
    },
    #[command(about = "Move the vault back to Dwarpal's data folder")]
    Reset {
        #[arg(long, help = "Print JSON")]
        json: bool,
    },
}

fn admin_or<T>(r: Result<T>) -> Result<std::result::Result<T, i32>> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(e) if needs_admin(&e) => {
            eprintln!(
                "error: {e:#}. Run this from an administrator terminal, or confirm the Windows permission prompt."
            );
            Ok(Err(EXIT_NEEDS_ADMIN))
        }
        Err(e) => Err(e),
    }
}

fn mb(n: u64) -> String {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if n as f64 >= GB {
        format!("{:.1} GB", n as f64 / GB)
    } else {
        format!("{} MB", n / (1024 * 1024))
    }
}

fn print_snapshot(s: &Snapshot) {
    println!(
        "  {}  {}  {}{}",
        local_time(s.created_unix),
        s.drive.as_deref().unwrap_or("?"),
        s.id,
        if s.ours { "  (Dwarpal)" } else { "" }
    );
}

pub fn run(home: &Home, cmd: SnapshotsCmd) -> Result<i32> {
    match cmd {
        SnapshotsCmd::Status { json, live } => status(home, json, live),
        SnapshotsCmd::List { json } => {
            let (snaps, fresh) = snapshots::list(home);
            if json {
                println!("{}", serde_json::to_string_pretty(&json!({ "live": fresh, "snapshots": snaps }))?);
                return Ok(EXIT_OK);
            }
            if !fresh {
                println!("Showing what the service saw last; run as administrator for a live list.");
            }
            if snaps.is_empty() {
                println!("No restore points yet.");
            }
            snaps.iter().for_each(print_snapshot);
            Ok(EXIT_OK)
        }
        SnapshotsCmd::Create { reason, force, json } => {
            let cfg = home.load_config()?;
            if !force {
                if let Err(b) = snapshots::check_now(home, &cfg) {
                    bail!("not now: {b}. Use --force to create it anyway");
                }
            }
            let reason = match reason {
                Some(r) => Reason::Risky(r),
                None => Reason::Manual,
            };
            let rep = match admin_or(snapshots::create(home, reason))? {
                Ok(r) => r,
                Err(code) => return Ok(code),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                for c in &rep.created {
                    println!("Created {} for {}", c.id, c.drive.as_deref().unwrap_or("?"));
                }
                for (d, e) in &rep.failed {
                    println!("Could not create one for {d}: {e}");
                }
                for (d, note) in &rep.storage {
                    println!("{d}: {note}");
                }
                if let Some(rp) = &rep.restore_point {
                    println!("{rp}");
                }
                if !rep.pruned.is_empty() {
                    println!("Removed {} old restore point(s).", rep.pruned.len());
                }
            }
            let ok = !rep.created.is_empty() || rep.restore_point.as_deref().is_some_and(|r| r.starts_with("a System"));
            if !ok {
                let why: Vec<String> = rep.failed.iter().map(|(d, e)| format!("{d} {e}")).collect();
                let why = if why.is_empty() { "no drive to protect was found".to_string() } else { why.join("; ") };
                eprintln!("error: Windows did not create a restore point: {why}");
                return Ok(EXIT_FAILURE);
            }
            Ok(EXIT_OK)
        }
        SnapshotsCmd::Restore { path, from, to, incident, json } => {
            let result = match (incident, path) {
                (true, _) => snapshots::restore_offer(home),
                (false, Some(p)) => snapshots::restore_path(home, &p, from.as_deref(), to.as_deref()),
                (false, None) => bail!("name the file or folder to restore, or pass --incident"),
            };
            let rep = match admin_or(result)? {
                Ok(r) => r,
                Err(code) => return Ok(code),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Restored {} file(s) ({}) from the restore point of {}.",
                    rep.copy.files,
                    mb(rep.copy.bytes),
                    local_time(rep.snapshot.created_unix)
                );
                if !rep.dest.as_os_str().is_empty() {
                    println!("Destination: {}", rep.dest.display());
                }
                if rep.copy.unchanged > 0 {
                    println!("{} file(s) were already the same.", rep.copy.unchanged);
                }
                for (p, why) in &rep.copy.skipped {
                    println!("  skipped {}: {why}", p.display());
                }
            }
            if rep.copy.files + rep.copy.unchanged == 0 {
                if let Some((p, why)) = rep.copy.skipped.first() {
                    eprintln!("error: {} could not be restored: {why}", p.display());
                    return Ok(EXIT_FAILURE);
                }
            }
            Ok(EXIT_OK)
        }
        SnapshotsCmd::Prune { json } => {
            let p = match admin_or(snapshots::prune(home))? {
                Ok(p) => p,
                Err(code) => return Ok(code),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&json!({ "deleted": p.delete, "forgotten": p.forget }))?);
            } else {
                println!("Removed {} old restore point(s).", p.delete.len());
            }
            Ok(EXIT_OK)
        }
        SnapshotsCmd::EnableProtection { drive } => {
            let letter = match drive.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(d) => match d.chars().next() {
                    Some(c) if c.is_ascii_alphabetic() && d.trim_end_matches([':', '\\']).len() == 1 => Some(c),
                    _ => bail!("{d} is not a drive letter"),
                },
            };
            match admin_or(snapshots::enable_protection(home, letter))? {
                Ok(_) => {
                    println!("System Protection is on.");
                    Ok(EXIT_OK)
                }
                Err(code) => Ok(code),
            }
        }
        SnapshotsCmd::VaultLocation { action } => {
            vault_location(home, action.unwrap_or(VaultAction::Show { json: false }))
        }
    }
}

fn status(home: &Home, json: bool, live: bool) -> Result<i32> {
    let st = snapshots::status(home, live);
    if json {
        println!("{}", serde_json::to_string_pretty(&st)?);
        return Ok(EXIT_OK);
    }
    println!("Restore points : {}", if st.enabled { "on" } else { "off" });
    println!(
        "Schedule       : every {} h, keep the newest {}, storage cap {}% of each drive",
        st.config.interval_hours, st.config.keep, st.config.max_storage_percent
    );
    match &st.last_snapshot {
        Some(s) => println!("Last           : {} ({})", local_time(s.created_unix), s.drive.as_deref().unwrap_or("?")),
        None => println!("Last           : none yet"),
    }
    if let Some(n) = st.next_due_unix {
        println!("Next           : {}", local_time(n));
    }
    if let Some(w) = &st.state.waiting {
        println!("Waiting        : {w}");
    }
    if let Some(e) = &st.state.last_error {
        println!("Last problem   : {e}");
    }
    if st.state.inventory.policy_off {
        println!("System Restore : turned off by a policy on this PC");
    }
    if st.state.listed_unix == 0 {
        println!("System Protect : unknown until the service or an administrator checks");
    } else if st.protection_off.is_empty() {
        println!("System Protect : on");
    } else {
        println!(
            "System Protect : off for {} (run `dwarpal snapshots enable-protection` as administrator)",
            st.protection_off.join(", ")
        );
    }
    println!("Shadow copies  : {} on this PC", st.state.inventory.snapshots.len());
    if !st.live {
        println!(
            "               : as of {}",
            if st.state.listed_unix == 0 { "never".into() } else { local_time(st.state.listed_unix) }
        );
    }
    if let Some(o) = &st.offer {
        println!(
            "Waiting restore: {} file(s) from {}; run `dwarpal snapshots restore --incident`",
            o.files.len(),
            local_time(o.snapshot.created_unix)
        );
    }
    print_vault(&st.vault);
    Ok(EXIT_OK)
}

fn print_vault(v: &vaultdir::VaultInfo) {
    println!("Vault folder   : {}{}", v.dir.display(), if v.custom { "" } else { " (default)" });
    println!(
        "Vault holds    : {} file(s), {} copies, {}{}",
        v.files,
        v.objects,
        mb(v.size),
        v.free.map(|f| format!(", {} free on its drive", mb(f))).unwrap_or_default()
    );
    for d in &v.drives {
        println!(
            "  {}:  {} free of {}{}{}",
            d.letter,
            d.free.map(mb).unwrap_or_else(|| "?".into()),
            d.total.map(mb).unwrap_or_else(|| "?".into()),
            if d.system { "  (Windows)" } else { "" },
            if d.vault { "  (vault)" } else { "" }
        );
    }
    if let Some(s) = &v.suggested {
        if !v.custom {
            println!("Suggested      : {} (`dwarpal snapshots vault-location set {}`)", s.display(), s.display());
        }
    }
}

fn vault_location(home: &Home, action: VaultAction) -> Result<i32> {
    let (target, json) = match action {
        VaultAction::Show { json } => {
            let cfg = home.load_config()?;
            let info = vaultdir::info(home, &cfg);
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                print_vault(&info);
            }
            return Ok(EXIT_OK);
        }
        VaultAction::Set { dir, json } => (dir, json),
        VaultAction::Reset { json } => (vaultdir::default_root(home), json),
    };
    let rep = match admin_or(vaultdir::relocate(home, &target))? {
        Ok(r) => r,
        Err(code) => return Ok(code),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
        return Ok(EXIT_OK);
    }
    println!("Vault moved to {} ({} copies, {}).", rep.to.display(), rep.objects, mb(rep.bytes));
    if rep.protected_acl {
        println!("Only administrators and Windows can change it.");
    }
    if !rep.dropped.is_empty() {
        println!(
            "{} file(s) had a damaged copy and are no longer self-healing until you run `dwarpal protect rebaseline`.",
            rep.dropped.len()
        );
    }
    if !rep.old_removed && rep.from != rep.to {
        println!("The old folder {} could not be fully removed.", rep.from.display());
    }
    Ok(EXIT_OK)
}
