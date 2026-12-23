use super::commands::{EXIT_OK, EXIT_THREATS};
use anyhow::{bail, Result};
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::protection::usb::{self, drives, Options, State};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum UsbCmd {
    #[command(about = "Show USB protection status, connected drives and recent scans")]
    Status,
    #[command(about = "Scan a USB drive or folder for USB worms and malware, and repair the shortcut virus")]
    Scan {
        #[arg(help = "Drive letter (E or E:) or a folder")]
        target: String,
        #[arg(long, help = "Only report; quarantine and repair nothing")]
        dry_run: bool,
        #[arg(long, help = "Quarantine threats but do not unhide folders")]
        no_repair: bool,
        #[arg(long, help = "Print JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: UsbCmd) -> Result<i32> {
    match cmd {
        UsbCmd::Status => status(home),
        UsbCmd::Scan { target, dry_run, no_repair, json } => scan(home, &target, dry_run, no_repair, json),
    }
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

fn status(home: &Home) -> Result<i32> {
    let cfg = home.load_config()?;
    let u = &cfg.usb;
    println!("USB protection    : {}", on_off(u.enabled));
    println!("Scan on insert    : {}", on_off(u.scan_on_insert));
    println!("Repair            : {} (removes worm shortcuts and autorun.inf, unhides folders)", on_off(u.repair));
    println!("External disks    : {}", if u.include_external_disks { "scanned too" } else { "ignored" });
    println!("Limits            : {} files, {} MB per drive", u.max_files, u.max_total_mb);
    let connected = drives::connected(u.include_external_disks);
    if connected.is_empty() {
        println!("Connected drives  : none");
    } else {
        for d in connected {
            let vol = drives::volume(d.letter);
            let label =
                vol.as_ref().map(|v| v.1.clone()).filter(|l| !l.is_empty()).unwrap_or_else(|| "no label".into());
            let kind = if d.external { "external disk" } else { "removable" };
            let media = if vol.is_some() { "" } else { ", no media" };
            println!("Connected drive   : {} ({label}, {kind}{media})", d.name());
        }
    }
    let state = State::load(home);
    if state.scans.is_empty() {
        println!("Recent scans      : none");
    } else {
        println!("Recent scans      :");
        for r in state.scans.iter().rev().take(10) {
            println!("  {}  {}", r.time, r.summary);
        }
    }
    Ok(EXIT_OK)
}

fn scan(home: &Home, target: &str, dry_run: bool, no_repair: bool, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let letter = drives::parse_drive(target);
    let root = match letter {
        Some(l) => drives::root_of(l),
        None => PathBuf::from(target),
    };
    if !root.is_dir() {
        bail!("{} is not a drive or folder", root.display());
    }
    let root = if letter.is_some() { root } else { dwarpal::util::normalize(&root) };
    let opts =
        Options { quarantine: cfg.auto_quarantine && !dry_run, repair: cfg.usb.repair && !dry_run && !no_repair };
    if !json {
        println!("Scanning {}...", root.display());
    }
    let report = usb::scan(home, &cfg, &root, opts, &mut || true)?;
    let vol = letter.and_then(drives::volume);
    let label = vol.as_ref().map(|v| v.1.clone()).unwrap_or_default();
    if !dry_run {
        usb::alert(home, &report, &label);
        State::record(home, &report, vol.map(|v| v.0), &label);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for f in &report.findings {
            println!("  {} [{}] {}", f.path.display(), f.kind.label(), f.detail);
            if let Some(a) = &f.action {
                println!("      {a}");
            }
        }
        for d in &report.restored {
            println!("  unhidden: {}", d.display());
        }
        if report.shortcut_virus && !opts.repair {
            println!(
                "The shortcut virus was found. Run without --dry-run/--no-repair to remove it and unhide your folders."
            );
        }
        println!("{}", report.summary());
    }
    Ok(if report.threats() > 0 { EXIT_THREATS } else { EXIT_OK })
}
