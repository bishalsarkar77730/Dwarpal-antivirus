use super::deps::{self, Dep, Ecosystem};
use super::{archive, file_name, DevGuard, Report, Severity};
use crate::config::Home;
use crate::util::write_atomic;
use anyhow::{bail, Context, Result};
use log::info;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    Npm,
    Pnpm,
    Yarn,
    Pip,
    Cargo,
}

impl Manager {
    fn eco(self) -> Ecosystem {
        match self {
            Manager::Npm | Manager::Pnpm | Manager::Yarn => Ecosystem::Npm,
            Manager::Pip => Ecosystem::Pypi,
            Manager::Cargo => Ecosystem::Crates,
        }
    }

    fn exe(self) -> String {
        let base = match self {
            Manager::Npm => "npm",
            Manager::Pnpm => "pnpm",
            Manager::Yarn => "yarn",
            Manager::Cargo => return "cargo".into(),
            Manager::Pip => return python(),
        };
        if cfg!(windows) {
            format!("{base}.cmd")
        } else {
            base.into()
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    pub force: bool,
    pub allow_sdist: bool,
}

#[derive(Debug)]
pub struct Outcome {
    pub report: Report,
    pub blocked: bool,
    pub message: String,
}

impl Outcome {
    fn blocked(report: Report, message: impl Into<String>) -> Self {
        Self { report, blocked: true, message: message.into() }
    }
    fn done(report: Report, message: impl Into<String>) -> Self {
        Self { report, blocked: false, message: message.into() }
    }
}

pub fn install(guard: &DevGuard, home: &Home, mgr: Manager, args: &[String], opts: Options) -> Result<Outcome> {
    let args = strip_verb(args);
    let typed = typed_specs(mgr, &args);
    let pre = guard.audit(&typed, &typed);
    if !pre.is_clean() && !opts.force {
        return Ok(Outcome::blocked(pre, "Nothing was installed. Use --force if you are sure about these names."));
    }
    let cwd = std::env::current_dir()?;
    match mgr {
        Manager::Npm | Manager::Pnpm | Manager::Yarn => node(guard, mgr, &cwd, &args, opts),
        Manager::Pip => pip(guard, home, &cwd, &args, opts),
        Manager::Cargo => cargo(guard, &cwd, &args, opts),
    }
}

fn strip_verb(args: &[String]) -> Vec<String> {
    match args.first().map(String::as_str) {
        Some("install" | "i" | "add") => args[1..].to_vec(),
        _ => args.to_vec(),
    }
}

fn typed_specs(mgr: Manager, args: &[String]) -> Vec<Dep> {
    const VALUE_FLAGS: &[&str] = &[
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "-t",
        "--target",
        "--platform",
        "--python-version",
        "--registry",
        "--tag",
        "--prefix",
        "-w",
        "--workspace",
        "-F",
        "--features",
        "--rename",
        "--path",
        "--git",
        "--branch",
        "--rev",
        "-p",
        "--package",
        "--filter",
    ];
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if std::mem::take(&mut skip) {
            continue;
        }
        if a.starts_with('-') {
            skip = VALUE_FLAGS.contains(&a.as_str());
            continue;
        }
        out.extend(deps::parse_spec(mgr.eco(), a));
    }
    out
}

fn run(exe: &str, args: &[String], cwd: &Path) -> Result<()> {
    let status = Command::new(exe)
        .args(args)
        .current_dir(cwd)
        .status()
        .with_context(|| format!("running {exe} (is it installed and on PATH?)"))?;
    if !status.success() {
        bail!("`{exe} {}` failed ({status})", args.join(" "));
    }
    Ok(())
}

fn python() -> String {
    std::env::var("DWARPAL_PYTHON").unwrap_or_else(|_| if cfg!(windows) { "python".into() } else { "python3".into() })
}

struct Backup(Vec<(PathBuf, Option<Vec<u8>>)>);

impl Backup {
    fn take(dir: &Path, names: &[&str]) -> Self {
        Self(names.iter().map(|n| (dir.join(n), fs::read(dir.join(n)).ok())).collect())
    }

    fn restore(&self) -> Result<()> {
        for (path, data) in &self.0 {
            match data {
                Some(d) => write_atomic(path, d)?,
                None => {
                    let _ = fs::remove_file(path);
                }
            }
        }
        Ok(())
    }
}

fn lock_deps(dir: &Path, eco: Ecosystem) -> BTreeSet<Dep> {
    let Ok(entries) = fs::read_dir(dir) else { return BTreeSet::new() };
    let mut out = BTreeSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if deps::lockfile_ecosystem(&name) == Some(eco) {
            if let Ok(text) = fs::read_to_string(entry.path()) {
                out.extend(deps::parse_lockfile(&name, &text));
            }
        }
    }
    out
}

fn new_deps(before: &BTreeSet<Dep>, after: &BTreeSet<Dep>) -> Vec<Dep> {
    after.difference(before).cloned().collect()
}

fn npm_package_root(path: &Path) -> Option<PathBuf> {
    let comps: Vec<Component<'_>> = path.components().collect();
    let idx = comps.iter().rposition(|c| c.as_os_str() == "node_modules")?;
    let scoped = comps.get(idx + 1)?.as_os_str().to_string_lossy().starts_with('@');
    let take = idx + if scoped { 3 } else { 2 };
    (take <= comps.len()).then(|| comps[..take].iter().collect())
}

fn node(guard: &DevGuard, mgr: Manager, cwd: &Path, args: &[String], opts: Options) -> Result<Outcome> {
    let backup =
        Backup::take(cwd, &["package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"]);
    let before = lock_deps(cwd, Ecosystem::Npm);
    let mut cmd: Vec<String> = match (mgr, args.is_empty()) {
        (Manager::Npm, _) | (_, true) => vec!["install".into()],
        _ => vec!["add".into()],
    };
    cmd.extend(args.iter().cloned());
    cmd.push("--ignore-scripts".into());
    info!("installing with lifecycle scripts disabled: {} {}", mgr.exe(), cmd.join(" "));
    run(&mgr.exe(), &cmd, cwd)?;

    let after = lock_deps(cwd, Ecosystem::Npm);
    let added = new_deps(&before, &after);
    let node_modules = cwd.join("node_modules");
    info!(
        "inspecting {} new or changed packages",
        if after.is_empty() { "all".to_string() } else { added.len().to_string() }
    );
    let mut report = guard.audit(&added, &[]);
    let dirs: Vec<PathBuf> = if after.is_empty() {
        vec![node_modules.clone()]
    } else {
        added.iter().map(|d| node_modules.join(&d.name)).filter(|p| p.is_dir()).collect()
    };
    let files: Vec<PathBuf> = dirs.iter().flat_map(|d| guard.project_files(d)).collect();
    report.merge(guard.scan_files(&files));
    report.sort();

    if report.critical() > 0 && !opts.force {
        let mut remove: BTreeSet<PathBuf> = BTreeSet::new();
        for f in report.findings.iter().filter(|f| f.severity == Severity::Critical) {
            if let Some(root) = f.path.as_deref().and_then(npm_package_root) {
                remove.insert(root);
            }
            if let Some(dep) = added.iter().find(|d| d.to_string() == f.subject) {
                remove.insert(node_modules.join(&dep.name));
            }
        }
        for dir in &remove {
            let _ = fs::remove_dir_all(dir);
        }
        backup.restore()?;
        return Ok(Outcome::blocked(
            report,
            format!(
                "No install scripts were run. Removed {} flagged package(s) and restored package.json and lockfiles; \
                 run `{} prune` to tidy node_modules.",
                remove.len(),
                mgr.exe()
            ),
        ));
    }

    match mgr {
        Manager::Npm | Manager::Pnpm => {
            info!("packages verified; running their install scripts");
            run(&mgr.exe(), &["rebuild".into()], cwd)?;
            Ok(Outcome::done(
                report,
                "Installed. Your own project's lifecycle scripts were skipped; run them manually if needed.",
            ))
        }
        _ => Ok(Outcome::done(
            report,
            "Installed with scripts disabled. If a package needs its install script, run `npm rebuild <package>`.",
        )),
    }
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn dist_dep(name: &str) -> Option<Dep> {
    if let Some(stem) = name.strip_suffix(".whl") {
        let mut parts = stem.split('-');
        let (n, v) = (parts.next()?, parts.next()?);
        return Some(Dep::new(Ecosystem::Pypi, n, Some(v.to_string())));
    }
    [".tar.gz", ".zip", ".tar.bz2"].iter().find_map(|ext| {
        let (n, v) = name.strip_suffix(ext)?.rsplit_once('-')?;
        Some(Dep::new(Ecosystem::Pypi, n, Some(v.to_string())))
    })
}

fn pip(guard: &DevGuard, home: &Home, cwd: &Path, args: &[String], opts: Options) -> Result<Outcome> {
    if args.is_empty() {
        bail!(
            "say what to install, e.g. `dwarpal dev install pip requests` or `dwarpal dev install pip -r requirements.txt`"
        );
    }
    let stamp = chrono::Local::now().format("%Y%m%d%H%M%S%3f");
    let staging = TempDir(home.root.join("tmp").join(format!("pip-{stamp}")));
    fs::create_dir_all(&staging.0)?;
    let dest = staging.0.to_string_lossy().into_owned();
    let py = python();

    let mut download: Vec<String> = vec!["-m".into(), "pip".into(), "download".into(), "--dest".into(), dest.clone()];
    if !opts.allow_sdist {
        download.push("--only-binary=:all:".into());
    }
    download.extend(args.iter().cloned());
    info!(
        "downloading without installing{}",
        if opts.allow_sdist { "" } else { " (wheels only, so no setup.py runs)" }
    );
    if let Err(e) = run(&py, &download, cwd) {
        if !opts.allow_sdist {
            bail!(
                "{e:#}\nSome packages may only be published as source. Building those runs their setup.py before \
                 Dwarpal can inspect it; re-run with --allow-sdist to accept that risk."
            );
        }
        return Err(e);
    }

    let files: Vec<PathBuf> = fs::read_dir(&staging.0)?.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    let resolved: Vec<Dep> = files.iter().filter_map(|f| dist_dep(&file_name(f))).collect();
    info!("inspecting {} downloaded distributions", files.len());
    let mut report = guard.audit(&resolved, &[]);
    for f in &files {
        match archive::scan_archive(guard, f) {
            Ok((members, found)) => {
                report.files_scanned += members;
                report.findings.extend(found);
            }
            Err(e) => report.notes.push(format!("could not inspect {}: {e:#}", f.display())),
        }
    }
    report.sort();
    if report.critical() > 0 && !opts.force {
        return Ok(Outcome::blocked(report, "Nothing was installed."));
    }

    let mut install: Vec<String> =
        vec!["-m".into(), "pip".into(), "install".into(), "--no-index".into(), "--find-links".into(), dest];
    install.extend(args.iter().cloned());
    run(&py, &install, cwd)?;
    Ok(Outcome::done(report, "Installed from the verified downloads."))
}

fn cargo_home() -> PathBuf {
    std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".cargo")))
        .unwrap_or_else(|| PathBuf::from(".cargo"))
}

fn cargo_workspace_root(cwd: &Path) -> PathBuf {
    Command::new("cargo")
        .args(["locate-project", "--workspace", "--message-format", "plain"])
        .current_dir(cwd)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()).parent().map(Path::to_path_buf))
        .unwrap_or_else(|| cwd.to_path_buf())
}

fn cargo(guard: &DevGuard, cwd: &Path, args: &[String], opts: Options) -> Result<Outcome> {
    let root = cargo_workspace_root(cwd);
    let backup = Backup::take(&root, &["Cargo.toml", "Cargo.lock"]);
    let member_backup = Backup::take(cwd, &["Cargo.toml"]);
    let before = lock_deps(&root, Ecosystem::Crates);
    if !args.is_empty() {
        let mut add = vec!["add".to_string()];
        add.extend(args.iter().cloned());
        run("cargo", &add, cwd)?;
    }
    info!("fetching sources (build scripts do not run during fetch)");
    run("cargo", &["fetch".into()], cwd)?;

    let after = lock_deps(&root, Ecosystem::Crates);
    let added = new_deps(&before, &after);
    info!("inspecting {} new crates", added.len());
    let mut report = guard.audit(&added, &[]);
    let registries: Vec<PathBuf> = fs::read_dir(cargo_home().join("registry").join("src"))
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    let dirs: Vec<PathBuf> = added
        .iter()
        .filter_map(|d| {
            let v = d.version.as_ref()?;
            registries.iter().map(|r| r.join(format!("{}-{v}", d.name))).find(|p| p.is_dir())
        })
        .collect();
    let files: Vec<PathBuf> = dirs.iter().flat_map(|d| guard.project_files(d)).collect();
    report.merge(guard.scan_files(&files));
    report.sort();

    if report.critical() > 0 && !opts.force {
        backup.restore()?;
        member_backup.restore()?;
        return Ok(Outcome::blocked(report, "Restored Cargo.toml and Cargo.lock; nothing was built."));
    }
    Ok(Outcome::done(report, "Dependencies fetched and verified; build scripts run on your next `cargo build`."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devguard::typosquat;

    #[test]
    fn typed_names_skip_flag_values() {
        let args: Vec<String> =
            ["-r", "reqs.txt", "requests==2.31.0", "--upgrade"].iter().map(|s| s.to_string()).collect();
        let deps = typed_specs(Manager::Pip, &args);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].to_string(), "pypi:requests@2.31.0");
    }

    #[test]
    fn package_roots() {
        let p = Path::new("/p/node_modules/@s/x/lib/a.js");
        assert_eq!(npm_package_root(p).unwrap(), Path::new("/p/node_modules/@s/x"));
        let p = Path::new("/p/node_modules/a/node_modules/b/i.js");
        assert_eq!(npm_package_root(p).unwrap(), Path::new("/p/node_modules/a/node_modules/b"));
    }

    #[test]
    fn typosquats_block_before_anything_is_installed() {
        let args: Vec<String> = ["install", "reqeusts==2.0", "requests"].iter().map(|s| s.to_string()).collect();
        let typed = typed_specs(Manager::Pip, &strip_verb(&args));
        let report = Report {
            findings: typosquat::findings(&typed, &typosquat::TyposquatConfig::default()),
            ..Default::default()
        };
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(!report.is_clean());
        assert!(report.findings[0].reasons[0].contains("Did you mean `requests`?"));
    }

    #[test]
    fn distribution_names() {
        assert_eq!(dist_dep("requests-2.31.0-py3-none-any.whl").unwrap().to_string(), "pypi:requests@2.31.0");
        assert_eq!(dist_dep("my-pkg-1.0.tar.gz").unwrap().to_string(), "pypi:my-pkg@1.0");
    }
}
