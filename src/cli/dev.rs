use super::args::{DevCmd, HooksCmd, InstallArgs, PackageManager, ProjectCmd};
use super::commands::{EXIT_OK, EXIT_THREATS};
use super::secrets as secrets_cli;
use anyhow::{bail, Context, Result};
use dwarpal::alerts;
use dwarpal::config::Home;
use dwarpal::devguard::install::{self, Manager, Options};
use dwarpal::devguard::{git, secrets, DevGuard, Report, Severity};
use dwarpal::logging;
use dwarpal::protection::Quarantine;
use dwarpal::runtime::guardian::{self, Integrity};
use dwarpal::util::normalize;
use std::collections::HashSet;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub fn run(home: &Home, cmd: DevCmd) -> Result<i32> {
    match cmd {
        DevCmd::Scan { path, quarantine, offline, json } => scan(home, &path, quarantine, offline, json),
        DevCmd::Pull { force, offline } => pull(home, force, offline),
        DevCmd::Install(args) => install_packages(home, args),
        DevCmd::Hooks(cmd) => hooks(home, cmd),
        DevCmd::Project(cmd) => project(home, cmd),
        DevCmd::HookRun { kind, args } => Ok(hook_run(Some(home.root.clone()), &kind, &args)),
    }
}

impl From<PackageManager> for Manager {
    fn from(m: PackageManager) -> Self {
        match m {
            PackageManager::Npm => Manager::Npm,
            PackageManager::Pnpm => Manager::Pnpm,
            PackageManager::Yarn => Manager::Yarn,
            PackageManager::Pip => Manager::Pip,
            PackageManager::Cargo => Manager::Cargo,
            PackageManager::Composer => Manager::Composer,
            PackageManager::Go => Manager::Go,
        }
    }
}

fn guard(home: &Home, offline: bool) -> Result<DevGuard> {
    DevGuard::new(home, &home.load_config()?, offline)
}

fn has_threats(report: &Report) -> bool {
    !report.findings.is_empty() || !report.vulnerable.is_empty()
}

fn quarantine_critical(home: &Home, report: &Report) -> (usize, Vec<String>) {
    let vault = Quarantine::new(home);
    let mut seen = HashSet::new();
    let mut isolated = 0;
    let mut lines = Vec::new();
    for f in report.findings.iter().filter(|f| f.severity == Severity::Critical) {
        let Some(path) = &f.path else { continue };
        if !seen.insert(path.clone()) || !path.is_file() {
            continue;
        }
        let threat = format!("DevGuard: {}", f.reasons.join("; "));
        match vault.isolate(path, &threat) {
            Ok(entry) => {
                isolated += 1;
                lines.push(format!("quarantined {} as {}", path.display(), entry.id));
            }
            Err(e) => lines.push(format!("quarantine FAILED for {}: {e:#}", path.display())),
        }
    }
    (isolated, lines)
}

fn scan(home: &Home, path: &Path, quarantine: bool, offline: bool, json: bool) -> Result<i32> {
    let target = normalize(path);
    if !target.exists() {
        bail!("{} does not exist", target.display());
    }
    let guard = guard(home, offline)?;
    let started = Instant::now();
    let mut report = if target.is_dir() {
        guard.scan_project(&target)
    } else {
        let files = vec![target.clone()];
        let mut r = guard.scan_files(&files);
        r.merge(guard.audit_files(&files));
        r
    };
    report.sort();
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        report.print();
        println!("Scanned {} in {:.2}s", target.display(), started.elapsed().as_secs_f64());
    }
    let critical = report.critical();
    if critical > 0 && quarantine {
        let (isolated, lines) = quarantine_critical(home, &report);
        for line in lines.iter().chain(std::iter::once(&format!("{isolated} file(s) quarantined"))) {
            if json {
                eprintln!("{line}");
            } else {
                println!("{line}");
            }
        }
    } else if critical > 0 && !json {
        println!("Re-run with --quarantine to isolate the files with critical findings.");
    }
    Ok(if critical > 0 { EXIT_THREATS } else { EXIT_OK })
}

fn pull(home: &Home, force: bool, offline: bool) -> Result<i32> {
    let repo = git::repo_root(&std::env::current_dir()?)?;
    let guard = guard(home, offline)?;
    let incoming = git::scan_incoming(&guard, &repo)?;
    if incoming.commits == 0 {
        println!("Already up to date with {}", incoming.upstream);
        return Ok(EXIT_OK);
    }
    println!("Scanned {} incoming commit(s) from {}\n", incoming.commits, incoming.upstream);
    incoming.report.print();
    if incoming.report.critical() > 0 && !force {
        println!(
            "\nBLOCKED: nothing was merged; review with `git log -p HEAD..{}`; --force merges anyway",
            incoming.upstream
        );
        return Ok(EXIT_THREATS);
    }
    if incoming.report.critical() > 0 {
        println!("\n--force given: merging despite critical findings");
    }
    git::integrate(&repo, &incoming.sha)?;
    println!("Merged {} ({})", incoming.upstream, &incoming.sha[..incoming.sha.len().min(12)]);
    Ok(EXIT_OK)
}

fn install_packages(home: &Home, args: InstallArgs) -> Result<i32> {
    let guard = guard(home, args.offline)?;
    let opts = Options { force: args.force, allow_sdist: args.allow_sdist };
    let outcome = install::install(&guard, home, args.manager.into(), &args.args, opts)?;
    outcome.report.print();
    if outcome.blocked {
        println!("\nBLOCKED: {}", outcome.message);
        Ok(EXIT_THREATS)
    } else {
        println!("\n{}", outcome.message);
        Ok(EXIT_OK)
    }
}

fn hook_exe(home: &Home) -> Result<PathBuf> {
    if matches!(guardian::integrity(home), Integrity::Intact) {
        Ok(home.installed_exe())
    } else {
        std::env::current_exe().context("locating the dwarpal executable")
    }
}

fn install_repo_hooks(home: &Home, repo: &Path) -> Result<PathBuf> {
    let dir = git::hooks_dir(repo)?;
    git::write_hooks(&dir, &hook_exe(home)?, home)?;
    Ok(normalize(&dir))
}

fn hooks(home: &Home, cmd: HooksCmd) -> Result<i32> {
    match cmd {
        HooksCmd::Install { global: true, .. } => {
            let exe = hook_exe(home)?;
            let template = git::install_global(&exe, home)?;
            println!("Installed Dwarpal hooks into the git template directory {}", template.display());
            println!("Every future `git clone` and `git init` gets them automatically, including the pre-commit");
            println!("secret check that stops API keys, tokens and passwords from being committed.");
            println!("Existing repositories: run `dwarpal dev hooks install` inside each one (or `git init` again).");
        }
        HooksCmd::Install { path, global: false } => {
            let repo = git::repo_root(&normalize(&path))?;
            let dir = install_repo_hooks(home, &repo)?;
            println!("Installed Dwarpal hooks for {} in {}", repo.display(), dir.display());
            println!("Code arriving through pull, merge, rebase and checkout is scanned automatically,");
            println!("and every commit is checked for API keys, tokens and passwords first.");
        }
        HooksCmd::Uninstall { global: true, .. } => {
            git::uninstall_global(home)?;
            println!("Removed Dwarpal hooks from the git template directory; new clones no longer get them.");
        }
        HooksCmd::Uninstall { path, global: false } => {
            let repo = git::repo_root(&normalize(&path))?;
            let n = git::remove_hooks(&git::hooks_dir(&repo)?)?;
            println!("Removed Dwarpal from {n} hook(s) in {}", repo.display());
        }
    }
    Ok(EXIT_OK)
}

fn project(home: &Home, cmd: ProjectCmd) -> Result<i32> {
    let mut cfg = home.load_config()?;
    match cmd {
        ProjectCmd::Add { dir, no_hooks } => {
            let dir = normalize(&dir);
            if !dir.is_dir() {
                bail!("{} is not a directory", dir.display());
            }
            if !cfg.dev.projects.iter().any(|p| normalize(p) == dir) {
                cfg.dev.projects.push(dir.clone());
                home.save_config(&cfg)?;
            }
            println!("Watching project {}", dir.display());
            if !no_hooks {
                match git::repo_root(&dir) {
                    Ok(repo) => {
                        let hooks = install_repo_hooks(home, &repo)?;
                        println!("Installed git hooks in {}", hooks.display());
                    }
                    Err(_) => println!("Not a git repository; no hooks installed."),
                }
            }
        }
        ProjectCmd::Remove { dir } => {
            let dir = normalize(&dir);
            let before = cfg.dev.projects.len();
            cfg.dev.projects.retain(|p| normalize(p) != dir);
            if cfg.dev.projects.len() == before {
                bail!("{} is not a watched project", dir.display());
            }
            home.save_config(&cfg)?;
            println!("No longer watching project {}", dir.display());
            if git::repo_root(&dir).is_ok() {
                println!(
                    "Git hooks were left in place; remove them with `dwarpal dev hooks uninstall {}`.",
                    dir.display()
                );
            }
        }
        ProjectCmd::List => {
            if cfg.dev.projects.is_empty() {
                println!("No projects. Add one with `dwarpal dev project add <dir>`.");
            }
            for p in &cfg.dev.projects {
                let missing = if p.is_dir() { "" } else { "  (missing)" };
                println!("{}{missing}", p.display());
            }
        }
    }
    Ok(EXIT_OK)
}

pub fn hook_run(home: Option<PathBuf>, kind: &str, args: &[String]) -> i32 {
    if kind == git::PRE_COMMIT {
        return commit_hook(home);
    }
    match panic::catch_unwind(AssertUnwindSafe(|| hook_check(home, kind, args))) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("dwarpal: hook check failed ({e:#}); your git operation was not affected"),
        Err(_) => eprintln!("dwarpal: hook check crashed; your git operation was not affected"),
    }
    EXIT_OK
}

fn hook_check(home: Option<PathBuf>, kind: &str, args: &[String]) -> Result<()> {
    let home = Home::resolve(home)?;
    logging::init(&home, "hook", false);
    let cfg = home.load_config()?;
    let guard = DevGuard::new(&home, &cfg, false)?;
    let Some(report) = git::hook_run(&guard, kind, args)? else { return Ok(()) };
    if !has_threats(&report) {
        println!("dwarpal: {} files checked, no threats", report.files_scanned);
        return Ok(());
    }
    println!("\n==== DWARPAL DEVGUARD ====");
    report.print();
    for f in &report.findings {
        let level = match f.severity {
            Severity::Critical => "critical",
            Severity::Warning => "warning",
        };
        let detail = f.reasons.join("; ");
        if f.is_package_warning() && alerts::already_recorded(&home, &detail) {
            continue;
        }
        alerts::record(&home, level, "git-hook", &f.subject, &detail);
    }
    if report.critical() > 0 {
        if cfg.dev.quarantine_after_pull {
            let (isolated, lines) = quarantine_critical(&home, &report);
            for line in &lines {
                println!("{line}");
            }
            if isolated > 0 {
                println!("{isolated} file(s) quarantined. Review with `dwarpal quarantine list`;");
                println!("restore a false positive with `dwarpal quarantine restore <id>`.");
            }
        } else {
            println!("Critical findings: do NOT run, build or install this code until you have reviewed it.");
        }
    }
    println!("========================\n");
    Ok(())
}

fn commit_hook(home: Option<PathBuf>) -> i32 {
    match panic::catch_unwind(AssertUnwindSafe(|| commit_check(home))) {
        Ok(Ok(true)) => git::EXIT_COMMIT_BLOCKED,
        Ok(Ok(false)) => EXIT_OK,
        Ok(Err(e)) => {
            eprintln!("dwarpal: secret check failed ({e:#}); the commit was not blocked");
            EXIT_OK
        }
        Err(_) => {
            eprintln!("dwarpal: secret check crashed; the commit was not blocked");
            EXIT_OK
        }
    }
}

fn commit_check(home: Option<PathBuf>) -> Result<bool> {
    if std::env::var_os(git::SKIP_HOOK_ENV).is_some() {
        return Ok(false);
    }
    let home = Home::resolve(home)?;
    let mut cfg = home.load_config()?.secrets;
    if !cfg.enabled {
        return Ok(false);
    }
    dwarpal::protection::stealer::traps::allow_in(&home, &mut cfg.allow_paths);
    logging::init(&home, "hook", false);
    let started = Instant::now();
    let repo = git::repo_root(&std::env::current_dir()?)?;
    let report = secrets::scan_staged(&cfg, &repo)?;
    log::info!(
        "pre-commit secret check in {}: {} file(s), {} finding(s) in {} ms",
        repo.display(),
        report.files_scanned,
        report.findings.len(),
        started.elapsed().as_millis()
    );
    if report.findings.is_empty() {
        return Ok(false);
    }
    eprint!("{}", secrets_cli::commit_message(&report, cfg.block_commits));
    let level = if cfg.block_commits { "critical" } else { "warning" };
    let action = if cfg.block_commits { "commit blocked" } else { "commit allowed" };
    for f in &report.findings {
        let subject = format!("{}:{}", f.path, f.line);
        let detail = format!("{} {} in {} ({action})", f.description, f.redacted, repo.display());
        alerts::record(&home, level, "git-hook", &subject, &detail);
    }
    Ok(cfg.block_commits)
}
