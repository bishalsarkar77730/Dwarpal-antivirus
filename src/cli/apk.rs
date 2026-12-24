use anyhow::{bail, Context, Result};
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::detection::inspect::app::{AppReport, Risk, ADVICE, DAMAGED};
use dwarpal::detection::{Scanner, Verdict};
use serde_json::json;
use std::fs::File;
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum ApkCmd {
    #[command(
        about = "Read an Android app (.apk) without installing it and show what it could do on your phone",
        after_help = "Exit code: 0 = nothing obvious found (not proof that it is safe), 1 = some risky permissions or not readable, 2 = looks risky or known malware.\nThe check runs entirely on this PC."
    )]
    Check {
        #[arg(help = "The .apk, .apks or .xapk file")]
        file: PathBuf,
        #[arg(long, help = "Print the full report as JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: ApkCmd) -> Result<i32> {
    match cmd {
        ApkCmd::Check { file, json } => check(home, &file, json),
    }
}

fn check(home: &Home, file: &Path, as_json: bool) -> Result<i32> {
    if !file.is_file() {
        bail!("{} is not a file", file.display());
    }
    let cfg = home.load_config()?;
    let scanner = Scanner::new(home, &cfg)?;
    let threat = match scanner.scan_file(file)? {
        Verdict::Malicious { threat } => Some(threat),
        _ => None,
    };
    let mut source = File::open(file).with_context(|| format!("opening {}", file.display()))?;
    let report = scanner.app_report(&mut source, "");
    let code = match (&threat, &report) {
        (Some(_), _) => 2,
        (None, Ok(r)) => r.risk.exit_code(),
        (None, Err(_)) => 1,
    };
    if as_json {
        let error = report.as_ref().err().map(|e| e.why.clone());
        let out = json!({ "file": file, "threat": threat, "app": report.ok(), "error": error, "advice": ADVICE });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(code);
    }
    if let Some(threat) = &threat {
        println!("[MALWARE] {}  ->  {threat}", file.display());
        println!("  This file is known malware. Delete it and don't install it.");
        println!();
    }
    match report {
        Ok(r) => print_report(&r),
        Err(e) => {
            println!("This Android app could not be checked: {e}.");
            println!("{DAMAGED}.");
            println!("{ADVICE}");
        }
    }
    Ok(code)
}

fn print_report(r: &AppReport) {
    let mark = match r.risk {
        Risk::Nothing => "INFO",
        Risk::Some => "WARN",
        Risk::Risky => "RISK",
    };
    let name = if r.name.is_empty() { "(no name)" } else { &r.name };
    println!("[{mark}] {name}  {}", r.title);
    println!("       Package: {}", r.package);
    println!("       {}", r.signer);
    if !r.reasons.is_empty() {
        println!("\nWhy it looks risky:");
        r.reasons.iter().for_each(|x| println!("  ! {x}"));
    }
    if !r.can.is_empty() {
        println!("\nIf you install it and allow what it asks for, it can:");
        r.can.iter().for_each(|x| println!("  - {x}"));
    }
    println!();
    r.notes.iter().for_each(|x| println!("{x}"));
    println!("{}", r.advice);
}
