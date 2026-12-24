use super::commands::{EXIT_OK, EXIT_THREATS};
use anyhow::{bail, Result};
use clap::Subcommand;
use dwarpal::config::Home;
use dwarpal::devguard::git;
use dwarpal::devguard::secrets::{self, Detector, SecretFinding, SecretReport, ALLOW_FILE, INLINE_ALLOW};
use dwarpal::util::normalize;
use serde::Serialize;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Subcommand)]
pub enum SecretsCmd {
    #[command(about = "Scan a folder or file for API keys, tokens and passwords (exit code 2 when any are found)")]
    Scan {
        #[arg(default_value = ".", help = "Folder or file to scan; with --staged, a path inside the git repository")]
        path: PathBuf,
        #[arg(long, help = "Scan only the lines added in the staged changes (git diff --cached)")]
        staged: bool,
        #[arg(long, help = "Print the findings as JSON")]
        json: bool,
    },
    #[command(about = "Show secret scanning status")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: SecretsCmd) -> Result<i32> {
    match cmd {
        SecretsCmd::Scan { path, staged, json } => scan(home, path, staged, json),
        SecretsCmd::Status { json } => status(home, json),
    }
}

fn scan(home: &Home, path: PathBuf, staged: bool, json: bool) -> Result<i32> {
    let mut cfg = home.load_config()?.secrets;
    dwarpal::protection::stealer::traps::allow_in(home, &mut cfg.allow_paths);
    let target = normalize(&path);
    if !target.exists() {
        bail!("{} does not exist", target.display());
    }
    let started = Instant::now();
    let report = if staged {
        let repo = git::repo_root(if target.is_dir() { &target } else { target.parent().unwrap_or(&target) })?;
        secrets::scan_staged(&cfg, &repo)?
    } else {
        secrets::scan_path(&cfg, &target)?
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", findings_text(&report.findings));
        let what = if staged { "with staged changes in" } else { "in" };
        println!(
            "\nScanned {} file(s) {what} {} in {:.2}s: {} secret(s) found",
            report.files_scanned,
            target.display(),
            started.elapsed().as_secs_f64(),
            report.findings.len()
        );
        if !report.findings.is_empty() {
            print!("{}", advice(false));
        }
    }
    Ok(if report.findings.is_empty() { EXIT_OK } else { EXIT_THREATS })
}

pub fn findings_text(findings: &[SecretFinding]) -> String {
    findings
        .iter()
        .map(|f| {
            format!("  {}:{}  {}  {}  (fingerprint {})\n", f.path, f.line, f.description, f.redacted, f.fingerprint)
        })
        .collect()
}

fn advice(commit: bool) -> String {
    let mut text = String::from("\nTo proceed:\n");
    text.push_str("  - remove the secret and load it from an environment variable or a secret manager");
    text.push_str(if commit { ", then `git add` the file again\n" } else { "\n" });
    text.push_str(&format!(
        "  - if it is not a real secret, put `{INLINE_ALLOW}` in a comment on that line, or add the file path\n    or `fingerprint:<fingerprint>` to {ALLOW_FILE} in the repository root\n"
    ));
    if commit {
        text.push_str("  - if you are sure, commit anyway with `git commit --no-verify`\n");
    }
    text.push_str("A secret that was ever pushed must be revoked; deleting it from the code is not enough.\n");
    text
}

pub fn commit_message(report: &SecretReport, blocked: bool) -> String {
    let n = report.findings.len();
    let head = if blocked {
        format!("Commit BLOCKED: {n} secret(s) found in the staged changes.")
    } else {
        format!("Warning: {n} secret(s) found in the staged changes (blocking is off).")
    };
    format!(
        "\n==== DWARPAL SECRET SCAN ====\n{head}\n\n{}{}=============================\n",
        findings_text(&report.findings),
        advice(true)
    )
}

#[derive(Serialize)]
struct Status {
    enabled: bool,
    block_commits: bool,
    builtin_rules: usize,
    custom_patterns: usize,
    allow_paths: Vec<String>,
    repo: Option<PathBuf>,
    repo_hook: Option<bool>,
    global_hook: bool,
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?.secrets;
    let repo = std::env::current_dir().ok().and_then(|d| git::repo_root(&d).ok());
    let repo_hook =
        repo.as_ref().and_then(|r| git::hooks_dir(r).ok()).map(|d| git::hook_installed(&d, git::PRE_COMMIT));
    let st = Status {
        enabled: cfg.enabled,
        block_commits: cfg.block_commits,
        builtin_rules: secrets::builtin_rule_count(),
        custom_patterns: Detector::new(&cfg).custom_rules(),
        allow_paths: cfg.allow_paths.clone(),
        repo,
        repo_hook,
        global_hook: git::global_commit_hook_installed(),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&st)?);
        return Ok(EXIT_OK);
    }
    let on = |b: bool| if b { "on" } else { "off" };
    println!("Secret scanning:      {}", on(st.enabled));
    println!("Block commits:        {}", on(st.block_commits));
    println!("Detection rules:      {} built-in, {} custom", st.builtin_rules, st.custom_patterns);
    if !st.allow_paths.is_empty() {
        println!("Allowed paths:        {}", st.allow_paths.join(", "));
    }
    println!("Hook for new clones:  {}", if st.global_hook { "installed" } else { "not installed" });
    match (&st.repo, st.repo_hook) {
        (Some(r), Some(true)) => println!("This repository:      pre-commit hook installed ({})", r.display()),
        (Some(r), _) => {
            println!("This repository:      no pre-commit hook ({})", r.display());
            println!("Install it with `dwarpal dev hooks install`.");
        }
        (None, _) => {}
    }
    Ok(EXIT_OK)
}
