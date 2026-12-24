use super::deps::{self, Dep, Ecosystem};
use super::{archive, file_name, DevGuard, Report, Severity};
use crate::config::Home;
use crate::util::write_atomic;
use anyhow::{bail, Context, Result};
use log::info;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    Npm,
    Pnpm,
    Yarn,
    Pip,
    Cargo,
    Composer,
    Go,
}

impl Manager {
    fn eco(self) -> Option<Ecosystem> {
        match self {
            Manager::Npm | Manager::Pnpm | Manager::Yarn => Some(Ecosystem::Npm),
            Manager::Pip => Some(Ecosystem::Pypi),
            Manager::Cargo => Some(Ecosystem::Crates),
            Manager::Composer | Manager::Go => None,
        }
    }

    fn exe(self) -> String {
        let base = match self {
            Manager::Npm => "npm",
            Manager::Pnpm => "pnpm",
            Manager::Yarn => "yarn",
            Manager::Cargo => return "cargo".into(),
            Manager::Pip => return python(),
            Manager::Go => return "go".into(),
            Manager::Composer => return composer_exe(),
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
        Manager::Composer => composer(guard, &cwd, &args, opts),
        Manager::Go => go(guard, &cwd, &args, opts),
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
        if let Some(eco) = mgr.eco() {
            out.extend(deps::parse_spec(eco, a));
        }
    }
    out
}

fn run(exe: &str, args: &[String], cwd: &Path) -> Result<()> {
    run_env(exe, args, cwd, &[])
}

fn run_env(exe: &str, args: &[String], cwd: &Path, envs: &[(&str, String)]) -> Result<()> {
    let status = crate::platform::hidden_command(exe)
        .args(args)
        .current_dir(cwd)
        .envs(envs.iter().map(|(k, v)| (*k, v.as_str())))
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
            Ok(s) => {
                report.files_scanned += s.members;
                report.findings.extend(s.findings);
                if let Some(why) = s.problem {
                    report.notes.push(format!("could not inspect all of {}: {why}", f.display()));
                }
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
    crate::platform::hidden_command("cargo")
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

fn find_on_path(names: &[&str]) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .flat_map(|dir| names.iter().map(move |n| dir.join(n)))
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

fn composer_exe() -> String {
    if let Ok(exe) = std::env::var("DWARPAL_COMPOSER") {
        return exe;
    }
    if cfg!(windows) {
        find_on_path(&["composer.bat", "composer.cmd", "composer.exe"]).unwrap_or_else(|| "composer.bat".into())
    } else {
        "composer".into()
    }
}

fn scan_with_archives(guard: &DevGuard, files: &[PathBuf]) -> Report {
    let mut report = guard.scan_files(files);
    for f in files.iter().filter(|f| archive::is_archive(f)) {
        match archive::scan_archive(guard, f) {
            Ok(s) => {
                report.files_scanned += s.members;
                report.findings.extend(s.findings);
                if let Some(why) = s.problem {
                    report.notes.push(format!("could not inspect all of {}: {why}", f.display()));
                }
            }
            Err(e) => report.notes.push(format!("could not inspect {}: {e:#}", f.display())),
        }
    }
    report
}

fn composer_name_ok(name: &str) -> bool {
    let part = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    let mut parts = name.split('/');
    matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None) if part(a) && part(b))
}

fn parse_installed_json(text: &str) -> BTreeMap<String, String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return BTreeMap::new() };
    let list = match &v {
        serde_json::Value::Array(a) => Some(a),
        serde_json::Value::Object(_) => v.get("packages").and_then(|p| p.as_array()),
        _ => None,
    };
    list.into_iter()
        .flatten()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?;
            if !composer_name_ok(name) {
                return None;
            }
            let field = |ptr: &str| p.pointer(ptr).and_then(|n| n.as_str()).unwrap_or_default();
            let version = Some(field("/version_normalized")).filter(|s| !s.is_empty()).unwrap_or(field("/version"));
            let reference =
                Some(field("/dist/reference")).filter(|s| !s.is_empty()).unwrap_or(field("/source/reference"));
            Some((name.to_string(), format!("{version}#{reference}")))
        })
        .collect()
}

fn composer_installed(vendor: &Path) -> BTreeMap<String, String> {
    fs::read_to_string(vendor.join("composer").join("installed.json"))
        .map(|t| parse_installed_json(&t))
        .unwrap_or_default()
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ComposerChanges {
    added: Vec<String>,
    changed: Vec<String>,
}

fn composer_changes(before: &BTreeMap<String, String>, after: &BTreeMap<String, String>) -> ComposerChanges {
    let mut out = ComposerChanges::default();
    for (name, version) in after {
        match before.get(name) {
            None => out.added.push(name.clone()),
            Some(old) if old != version => out.changed.push(name.clone()),
            Some(_) => {}
        }
    }
    out
}

fn vendor_dir(vendor: &Path, name: &str) -> PathBuf {
    name.split('/').fold(vendor.to_path_buf(), |p, part| p.join(part))
}

fn composer_has_script(dir: &Path, event: &str) -> bool {
    let Ok(text) = fs::read_to_string(dir.join("composer.json")) else { return false };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return false };
    match v.pointer(&format!("/scripts/{event}")) {
        Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
        Some(serde_json::Value::Array(a)) => !a.is_empty(),
        _ => false,
    }
}

struct FlatDirBackup {
    dir: PathBuf,
    files: Vec<(PathBuf, Vec<u8>)>,
}

impl FlatDirBackup {
    fn take(dir: &Path) -> Self {
        let files = fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file())
                    .filter_map(|p| fs::read(&p).ok().map(|d| (p, d)))
                    .collect()
            })
            .unwrap_or_default();
        Self { dir: dir.to_path_buf(), files }
    }

    fn restore(&self) -> Result<()> {
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for p in rd.flatten().map(|e| e.path()).filter(|p| p.is_file()) {
                if !self.files.iter().any(|(k, _)| k == &p) {
                    let _ = fs::remove_file(&p);
                }
            }
        }
        for (path, data) in &self.files {
            write_atomic(path, data)?;
        }
        Ok(())
    }
}

struct ComposerBackup {
    manifests: Backup,
    autoload: Backup,
    meta: FlatDirBackup,
}

impl ComposerBackup {
    fn take(cwd: &Path) -> Self {
        let vendor = cwd.join("vendor");
        Self {
            manifests: Backup::take(cwd, &["composer.json", "composer.lock"]),
            autoload: Backup::take(&vendor, &["autoload.php"]),
            meta: FlatDirBackup::take(&vendor.join("composer")),
        }
    }

    fn roll_back(&self, vendor: &Path, remove: &BTreeSet<String>) -> Result<usize> {
        let mut removed = 0;
        for name in remove.iter().filter(|n| composer_name_ok(n)) {
            let dir = vendor_dir(vendor, name);
            if dir.is_dir() && fs::remove_dir_all(&dir).is_ok() {
                removed += 1;
            }
            if let Some(parent) = dir.parent().filter(|p| *p != vendor) {
                let _ = fs::remove_dir(parent);
            }
        }
        self.manifests.restore()?;
        self.autoload.restore()?;
        self.meta.restore()?;
        Ok(removed)
    }
}

fn composer_command(args: &[String]) -> Vec<String> {
    let mut cmd: Vec<String> = match args.first().map(String::as_str) {
        None => vec!["install".into()],
        Some("update" | "upgrade" | "require" | "remove") => args.to_vec(),
        Some(_) => std::iter::once("require".to_string()).chain(args.iter().cloned()).collect(),
    };
    cmd.extend(["--no-scripts".into(), "--no-plugins".into(), "--no-interaction".into()]);
    cmd
}

fn composer(guard: &DevGuard, cwd: &Path, args: &[String], opts: Options) -> Result<Outcome> {
    let exe = composer_exe();
    let vendor = cwd.join("vendor");
    let backup = ComposerBackup::take(cwd);
    let before = composer_installed(&vendor);
    let cmd = composer_command(args);
    info!("installing with scripts and plugins disabled: {exe} {}", cmd.join(" "));
    run(&exe, &cmd, cwd)?;

    let after = composer_installed(&vendor);
    let changes = composer_changes(&before, &after);
    let names: Vec<&String> = changes.added.iter().chain(&changes.changed).collect();
    let dirs: Vec<PathBuf> = if after.is_empty() {
        vec![vendor.clone()]
    } else {
        names.iter().map(|n| vendor_dir(&vendor, n)).filter(|p| p.is_dir()).collect()
    };
    info!("inspecting {} new or changed composer packages", names.len());
    let files: Vec<PathBuf> = dirs.iter().flat_map(|d| guard.project_files(d)).collect();
    let mut report = scan_with_archives(guard, &files);
    report.deps_checked = names.len();
    report.notes.push(
        "composer packages are checked for malicious code; Packagist names are not checked against a look-alike or \
         blocklist yet"
            .into(),
    );
    report.sort();

    if report.critical() > 0 && !opts.force {
        let mut remove: BTreeSet<String> = changes.added.iter().cloned().collect();
        for name in &changes.changed {
            let dir = vendor_dir(&vendor, name);
            let flagged = report
                .findings
                .iter()
                .any(|f| f.severity == Severity::Critical && f.path.as_deref().is_some_and(|p| p.starts_with(&dir)));
            if flagged {
                remove.insert(name.clone());
            }
        }
        let removed = backup.roll_back(&vendor, &remove)?;
        return Ok(Outcome::blocked(
            report,
            format!(
                "No composer scripts or plugins ran. Removed {removed} new or flagged package(s) and restored \
                 composer.json, composer.lock and the autoloader; run `dwarpal dev install composer` to resync vendor."
            ),
        ));
    }

    let event = if cmd[0] == "install" { "post-install-cmd" } else { "post-update-cmd" };
    if composer_has_script(cwd, event) {
        info!("packages verified; running the project's {event} scripts");
        run(&exe, &["run-script".into(), event.into(), "--no-interaction".into()], cwd)?;
    } else {
        info!("packages verified; rebuilding the autoloader with plugins enabled");
        run(&exe, &["dump-autoload".into(), "--no-interaction".into()], cwd)?;
    }
    Ok(Outcome::done(report, "Installed. Scripts and plugins ran only after every new package was checked."))
}

fn go_sum_modules(dir: &Path) -> BTreeSet<(String, String)> {
    fs::read_to_string(dir.join("go.sum")).map(|t| parse_go_sum(&t)).unwrap_or_default()
}

fn parse_go_sum(text: &str) -> BTreeSet<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            let (module, version, _hash) = (parts.next()?, parts.next()?, parts.next()?);
            (!version.ends_with("/go.mod") && go_path_ok(module) && go_path_ok(version))
                .then(|| (module.to_string(), version.to_string()))
        })
        .collect()
}

fn go_path_ok(module: &str) -> bool {
    !module.is_empty()
        && !module.starts_with('/')
        && !module.contains('\\')
        && !module.contains(':')
        && module.split('/').all(|p| !p.is_empty() && p != "." && p != "..")
}

type GoModules = BTreeMap<(String, String), Option<PathBuf>>;

fn parse_go_list(text: &str) -> GoModules {
    let s = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    serde_json::Deserializer::from_str(text)
        .into_iter::<serde_json::Value>()
        .map_while(|r| r.ok())
        .filter_map(|m| {
            if m.get("Main").and_then(|v| v.as_bool()) == Some(true) {
                return None;
            }
            let path = s(&m, "Path");
            if path.is_empty() {
                return None;
            }
            let mut version = s(&m, "Version");
            let mut dir = s(&m, "Dir");
            if let Some(r) = m.get("Replace") {
                version = format!("{version}=>{}@{}", s(r, "Path"), s(r, "Version"));
                let replaced = s(r, "Dir");
                if !replaced.is_empty() {
                    dir = replaced;
                }
            }
            Some(((path, version), Some(PathBuf::from(dir)).filter(|d| !d.as_os_str().is_empty())))
        })
        .collect()
}

fn go_flags(existing: Option<&str>, mode: &str) -> String {
    existing
        .unwrap_or_default()
        .split_whitespace()
        .filter(|f| !f.starts_with("-mod=") && !f.starts_with("--mod="))
        .chain(std::iter::once(mode))
        .collect::<Vec<_>>()
        .join(" ")
}

fn go_env(mode: &str) -> [(&'static str, String); 2] {
    [("GOFLAGS", go_flags(std::env::var("GOFLAGS").ok().as_deref(), mode)), ("GOTOOLCHAIN", "local".into())]
}

fn go_output(cwd: &Path, args: &[&str]) -> Option<String> {
    let out = crate::platform::hidden_command("go")
        .args(args)
        .current_dir(cwd)
        .envs(go_env("-mod=readonly").iter().map(|(k, v)| (*k, v.as_str())))
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn go_list(cwd: &Path) -> Option<GoModules> {
    go_output(cwd, &["list", "-m", "-json", "all"]).map(|t| parse_go_list(&t))
}

pub fn go_escape(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 4);
    for c in path.chars() {
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn go_mod_cache(cwd: &Path) -> Option<PathBuf> {
    let text = go_output(cwd, &["env", "GOMODCACHE"])?.trim().to_string();
    (!text.is_empty()).then(|| PathBuf::from(text))
}

fn go_cache_dir(cache: &Path, module: &str, version: &str) -> Option<PathBuf> {
    (go_path_ok(module) && go_path_ok(version))
        .then(|| cache.join(format!("{}@{}", go_escape(module), go_escape(version))))
}

fn go_new_dirs(
    before_list: Option<&GoModules>,
    after_list: Option<&GoModules>,
    before_sum: &BTreeSet<(String, String)>,
    after_sum: &BTreeSet<(String, String)>,
    cache: Option<&Path>,
) -> (usize, BTreeSet<PathBuf>) {
    let mut dirs = BTreeSet::new();
    let mut count = 0;
    if let (Some(b), Some(a)) = (before_list, after_list) {
        for ((module, version), dir) in a.iter().filter(|(k, _)| !b.contains_key(*k)) {
            count += 1;
            if let Some(d) = dir.clone().or_else(|| cache.and_then(|c| go_cache_dir(c, module, version))) {
                dirs.insert(d);
            }
        }
    }
    if let Some(c) = cache {
        for (m, v) in after_sum.difference(before_sum) {
            if let Some(d) = go_cache_dir(c, m, v) {
                if dirs.insert(d) {
                    count += 1;
                }
            }
        }
    }
    dirs.retain(|d| d.is_dir());
    (count, dirs)
}

fn go_generate_lines(files: &[PathBuf]) -> usize {
    files
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "go"))
        .filter_map(|f| fs::read_to_string(f).ok())
        .map(|t| t.lines().filter(|l| l.trim_start().starts_with("//go:generate")).count())
        .sum()
}

fn go_get_args(args: &[String]) -> Vec<String> {
    let rest = match args.first().map(String::as_str) {
        Some("get") => &args[1..],
        _ => args,
    };
    std::iter::once("get".to_string()).chain(rest.iter().cloned()).collect()
}

fn go(guard: &DevGuard, cwd: &Path, args: &[String], opts: Options) -> Result<Outcome> {
    let backup = Backup::take(cwd, &["go.mod", "go.sum"]);
    let before_list = go_list(cwd);
    let before_sum = go_sum_modules(cwd);
    let env = go_env("-mod=mod");
    let fetched = (|| -> Result<()> {
        if !args.is_empty() {
            let get = go_get_args(args);
            info!("resolving with GOTOOLCHAIN=local and -mod=mod: go {}", get.join(" "));
            run_env("go", &get, cwd, &env)?;
        }
        info!("downloading modules (Go runs no package code while downloading)");
        run_env("go", &["mod".into(), "download".into()], cwd, &env)
    })();
    if let Err(e) = fetched {
        backup.restore()?;
        return Err(e.context("restored go.mod and go.sum"));
    }

    let after_list = go_list(cwd);
    let after_sum = go_sum_modules(cwd);
    let cache = go_mod_cache(cwd);
    let (count, dirs) =
        go_new_dirs(before_list.as_ref(), after_list.as_ref(), &before_sum, &after_sum, cache.as_deref());
    info!("inspecting {count} new modules");
    let files: Vec<PathBuf> = dirs.iter().flat_map(|d| guard.project_files(d)).collect();
    let mut report = scan_with_archives(guard, &files);
    report.deps_checked = count;
    if cache.is_none() && after_list.is_none() {
        report
            .notes
            .push("could not find the Go module cache (`go env GOMODCACHE`); new modules were not inspected".into());
    }
    let generate = go_generate_lines(&files);
    if generate > 0 {
        report.notes.push(format!(
            "{generate} //go:generate line(s) in new modules were checked; Dwarpal never runs them, and \
             `go generate ./...` only runs your own packages"
        ));
    }
    report.notes.push(
        "Go modules are checked for malicious code; module paths are not checked against a look-alike or blocklist yet"
            .into(),
    );
    report.sort();
    if report.critical() > 0 && !opts.force {
        backup.restore()?;
        return Ok(Outcome::blocked(
            report,
            "Restored go.mod and go.sum; nothing was built. The shared module cache was left untouched; \
             `go clean -modcache` removes the downloaded copy.",
        ));
    }
    Ok(Outcome::done(report, "Modules downloaded and verified. Go runs module code only when you build or run."))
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

    fn scratch() -> tempfile::TempDir {
        match std::env::var_os("DWARPAL_TEST_SCRATCH") {
            Some(base) => {
                fs::create_dir_all(&base).unwrap();
                tempfile::tempdir_in(base).unwrap()
            }
            None => tempfile::tempdir().unwrap(),
        }
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn installed_json_v1_and_v2() {
        let v1 = r#"[
            {"name":"psr/log","version":"1.1.4","version_normalized":"1.1.4.0","dist":{"reference":"d49695b"}},
            {"name":"monolog/monolog","version":"2.9.1","source":{"reference":"f259e2b"}},
            {"name":"../evil","version":"1.0"},
            {"name":"a/b/c","version":"1.0"}
        ]"#;
        let p = parse_installed_json(v1);
        assert_eq!(p.len(), 2, "{p:?}");
        assert_eq!(p["psr/log"], "1.1.4.0#d49695b");
        assert_eq!(p["monolog/monolog"], "2.9.1#f259e2b");

        let v2 = r#"{"packages":[
            {"name":"psr/log","version":"3.0.0","version_normalized":"3.0.0.0","dist":{"reference":"fe5ea30"},"install-path":"../psr/log"},
            {"name":"phpunit/phpunit","version":"10.5.0","install-path":"../phpunit/phpunit"}
        ],"dev":true,"dev-package-names":["phpunit/phpunit"]}"#;
        let p = parse_installed_json(v2);
        assert_eq!(p.len(), 2);
        assert_eq!(p["psr/log"], "3.0.0.0#fe5ea30");
        assert!(p.contains_key("phpunit/phpunit"));
        assert!(parse_installed_json("not json").is_empty());
        assert!(parse_installed_json(r#"{"packages":"x"}"#).is_empty());
    }

    #[test]
    fn composer_diff_and_command() {
        let before =
            parse_installed_json(r#"{"packages":[{"name":"psr/log","version":"1.0"},{"name":"a/b","version":"1"}]}"#);
        let after = parse_installed_json(
            r#"{"packages":[{"name":"psr/log","version":"2.0"},{"name":"a/b","version":"1"},{"name":"new/pkg","version":"1"}]}"#,
        );
        let c = composer_changes(&before, &after);
        assert_eq!(c.added, strings(&["new/pkg"]));
        assert_eq!(c.changed, strings(&["psr/log"]));
        assert_eq!(composer_changes(&after, &after), ComposerChanges::default());

        assert_eq!(composer_command(&[]), strings(&["install", "--no-scripts", "--no-plugins", "--no-interaction"]));
        assert_eq!(
            composer_command(&strings(&["--dev", "psr/log"])),
            strings(&["require", "--dev", "psr/log", "--no-scripts", "--no-plugins", "--no-interaction"])
        );
        assert_eq!(composer_command(&strings(&["update"]))[0], "update");
        assert!(composer_name_ok("symfony/polyfill-php80"));
        for bad in ["", "x", "../x", "a/..", "a/.git", "a\\b/c", "a/b/c", "C:/x"] {
            assert!(!composer_name_ok(bad), "{bad}");
        }
    }

    #[test]
    fn composer_scripts_detected_only_when_present() {
        let d = scratch();
        assert!(!composer_has_script(d.path(), "post-install-cmd"));
        fs::write(
            d.path().join("composer.json"),
            r#"{"scripts":{"post-install-cmd":["@php artisan x"],"post-update-cmd":"","test":"phpunit"}}"#,
        )
        .unwrap();
        assert!(composer_has_script(d.path(), "post-install-cmd"));
        assert!(!composer_has_script(d.path(), "post-update-cmd"));
        assert!(!composer_has_script(d.path(), "post-autoload-dump"));
    }

    #[test]
    fn composer_block_restores_manifests_and_removes_new_packages() {
        let d = scratch();
        let cwd = d.path();
        let vendor = cwd.join("vendor");
        fs::create_dir_all(vendor.join("composer")).unwrap();
        fs::create_dir_all(vendor.join("psr").join("log")).unwrap();
        fs::write(cwd.join("composer.json"), "{\"require\":{}}").unwrap();
        fs::write(vendor.join("autoload.php"), "old autoload").unwrap();
        fs::write(vendor.join("composer").join("installed.json"), "{\"packages\":[]}").unwrap();
        fs::write(vendor.join("psr").join("log").join("Log.php"), "<?php").unwrap();
        let backup = ComposerBackup::take(cwd);

        fs::write(cwd.join("composer.json"), "{\"require\":{\"evil/pkg\":\"*\"}}").unwrap();
        fs::write(cwd.join("composer.lock"), "{}").unwrap();
        fs::write(vendor.join("autoload.php"), "new autoload").unwrap();
        fs::write(vendor.join("composer").join("installed.json"), "{\"packages\":[{\"name\":\"evil/pkg\"}]}").unwrap();
        fs::write(vendor.join("composer").join("autoload_files.php"), "<?php require 'evil';").unwrap();
        fs::create_dir_all(vendor.join("evil").join("pkg").join("src")).unwrap();
        fs::write(vendor.join("evil").join("pkg").join("src").join("x.php"), "<?php").unwrap();

        let remove: BTreeSet<String> = strings(&["evil/pkg", "../escape"]).into_iter().collect();
        assert_eq!(backup.roll_back(&vendor, &remove).unwrap(), 1);
        assert_eq!(fs::read_to_string(cwd.join("composer.json")).unwrap(), "{\"require\":{}}");
        assert!(!cwd.join("composer.lock").exists());
        assert_eq!(fs::read_to_string(vendor.join("autoload.php")).unwrap(), "old autoload");
        assert_eq!(fs::read_to_string(vendor.join("composer").join("installed.json")).unwrap(), "{\"packages\":[]}");
        assert!(!vendor.join("composer").join("autoload_files.php").exists());
        assert!(!vendor.join("evil").exists());
        assert!(vendor.join("psr").join("log").join("Log.php").exists());
    }

    #[test]
    fn go_list_stream() {
        let text = r#"{
	"Path": "example.com/app",
	"Main": true,
	"Dir": "C:\\src\\app",
	"GoMod": "C:\\src\\app\\go.mod"
}
{
	"Path": "github.com/google/uuid",
	"Version": "v1.6.0",
	"Time": "2024-01-23T18:54:04Z",
	"Dir": "C:\\Users\\u\\go\\pkg\\mod\\github.com\\google\\uuid@v1.6.0",
	"GoMod": "C:\\Users\\u\\go\\pkg\\mod\\cache\\download\\github.com\\google\\uuid\\@v\\v1.6.0.mod",
	"GoVersion": "1.17"
}
{
	"Path": "golang.org/x/text",
	"Version": "v0.14.0",
	"Indirect": true
}
{
	"Path": "example.com/old",
	"Version": "v1.0.0",
	"Replace": {"Path": "../local", "Dir": "C:\\src\\local"}
}
"#;
        let m = parse_go_list(text);
        assert_eq!(m.len(), 3, "{m:?}");
        let uuid = &m[&("github.com/google/uuid".to_string(), "v1.6.0".to_string())];
        assert!(uuid.as_ref().unwrap().ends_with("uuid@v1.6.0"));
        assert_eq!(m[&("golang.org/x/text".to_string(), "v0.14.0".to_string())], None);
        let replaced = &m[&("example.com/old".to_string(), "v1.0.0=>../local@".to_string())];
        assert_eq!(replaced.as_deref(), Some(Path::new("C:\\src\\local")));
        assert!(parse_go_list("").is_empty());
        assert_eq!(parse_go_list("{\"Path\":\"a.b/c\",\"Version\":\"v1\"} {broken").len(), 1);
    }

    #[test]
    fn go_sum_lines() {
        let text = "github.com/BurntSushi/toml v1.3.2 h1:x=\n\
                    github.com/BurntSushi/toml v1.3.2/go.mod h1:y=\n\
                    golang.org/x/text v0.14.0 h1:z=\n\
                    \n\
                    truncated v1\n\
                    ../evil v1.0.0 h1:a=\n\
                    C:/evil v1.0.0 h1:a=\n";
        let g = parse_go_sum(text);
        assert_eq!(g.len(), 2, "{g:?}");
        assert!(g.contains(&("golang.org/x/text".to_string(), "v0.14.0".to_string())));
        assert_eq!(go_escape("github.com/BurntSushi/toml"), "github.com/!burnt!sushi/toml");
        assert!(typed_specs(Manager::Go, &["github.com/x/y@v1".into()]).is_empty());
    }

    #[test]
    fn go_new_module_dirs() {
        let d = scratch();
        let cache = d.path().join("mod");
        let listed = cache.join("github.com").join("google").join("uuid@v1.6.0");
        let summed = cache.join("github.com").join("!burnt!sushi").join("toml@v1.3.2");
        let old = cache.join("golang.org").join("x").join("text@v0.14.0");
        for p in [&listed, &summed, &old] {
            fs::create_dir_all(p).unwrap();
        }
        let before_list = parse_go_list(r#"{"Path":"golang.org/x/text","Version":"v0.14.0"}"#);
        let after_list = parse_go_list(&format!(
            r#"{{"Path":"golang.org/x/text","Version":"v0.14.0"}}{{"Path":"github.com/google/uuid","Version":"v1.6.0","Dir":{}}}"#,
            serde_json::to_string(&listed.to_string_lossy()).unwrap()
        ));
        let before_sum = parse_go_sum("golang.org/x/text v0.14.0 h1:z=\n");
        let after_sum = parse_go_sum(
            "golang.org/x/text v0.14.0 h1:z=\ngithub.com/google/uuid v1.6.0 h1:u=\ngithub.com/BurntSushi/toml v1.3.2 h1:x=\n",
        );
        let (count, dirs) =
            go_new_dirs(Some(&before_list), Some(&after_list), &before_sum, &after_sum, Some(cache.as_path()));
        assert_eq!(count, 2);
        assert_eq!(dirs.len(), 2);
        assert!(dirs.contains(&listed) && dirs.contains(&summed) && !dirs.contains(&old));
        let (count, dirs) = go_new_dirs(None, None, &before_sum, &after_sum, Some(cache.as_path()));
        assert_eq!((count, dirs.len()), (2, 2));
    }

    #[test]
    fn go_block_restores_manifests_and_keeps_cache() {
        let d = scratch();
        let cwd = d.path().join("proj");
        let cache = d.path().join("mod").join("evil.example").join("m@v1.0.0");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("m.go"), "package m").unwrap();
        fs::write(cwd.join("go.mod"), "module example.com/app\n\ngo 1.21\n").unwrap();
        let backup = Backup::take(&cwd, &["go.mod", "go.sum"]);
        fs::write(cwd.join("go.mod"), "module example.com/app\n\ngo 1.21\n\nrequire evil.example/m v1.0.0\n").unwrap();
        fs::write(cwd.join("go.sum"), "evil.example/m v1.0.0 h1:a=\n").unwrap();
        backup.restore().unwrap();
        assert_eq!(fs::read_to_string(cwd.join("go.mod")).unwrap(), "module example.com/app\n\ngo 1.21\n");
        assert!(!cwd.join("go.sum").exists());
        assert!(cache.join("m.go").exists());
    }

    #[test]
    fn go_flags_and_args() {
        assert_eq!(go_flags(None, "-mod=mod"), "-mod=mod");
        assert_eq!(go_flags(Some("-mod=vendor -trimpath"), "-mod=mod"), "-trimpath -mod=mod");
        assert_eq!(
            go_get_args(&strings(&["get", "github.com/google/uuid"])),
            strings(&["get", "github.com/google/uuid"])
        );
        assert_eq!(go_get_args(&strings(&["-u", "a.b/get"])), strings(&["get", "-u", "a.b/get"]));
        let files: Vec<PathBuf> = Vec::new();
        assert_eq!(go_generate_lines(&files), 0);
    }

    #[test]
    fn distribution_names() {
        assert_eq!(dist_dep("requests-2.31.0-py3-none-any.whl").unwrap().to_string(), "pypi:requests@2.31.0");
        assert_eq!(dist_dep("my-pkg-1.0.tar.gz").unwrap().to_string(), "pypi:my-pkg@1.0");
    }
}
