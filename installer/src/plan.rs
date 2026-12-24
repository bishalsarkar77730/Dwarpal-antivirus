use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const DISPLAY_NAME: &str = "Dwarpal Antivirus";
pub const PUBLISHER: &str = "Dwarpal";
pub const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Dwarpal";
pub const RUN_NAME: &str = "Dwarpal";
pub const RELOCATED_FLAG: &str = "--relocated";
pub const RELOCATION_PREFIX: &str = "dwarpal-uninstall-";
pub const DOCS_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
pub const DOCS_BUDGET: Duration = Duration::from_secs(2);
pub const UPDATE_FLAG: &str = "--update";
pub const REINSTALL_FLAG: &str = "--reinstall";
pub const DB_NEEDED: u64 = 2 * dwarpal::detection::location::NEEDED_BYTES;
pub const DB_SIZE: u64 = dwarpal::detection::location::STEADY_BYTES;
pub const DB_SPARE_MIN: u64 = 2 * 1024 * 1024 * 1024;
pub const DB_MARKER: &str = ".dwarpal-db";
pub const SECURE_LABEL: &str = "Locking Dwarpal's settings so only administrators can change them";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Install,
    Uninstall,
    Update,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Launch {
    pub mode: Mode,
    pub silent: bool,
    pub relocated: bool,
}

pub fn parse_launch(exe: &Path, args: &[String]) -> Launch {
    let has = |flag: &str| args.iter().any(|a| a.eq_ignore_ascii_case(flag));
    let named = exe.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.eq_ignore_ascii_case("uninstall.exe"));
    Launch {
        mode: if named || has("--uninstall") {
            Mode::Uninstall
        } else if has(UPDATE_FLAG) {
            Mode::Update
        } else {
            Mode::Install
        },
        silent: has("--silent"),
        relocated: has(RELOCATED_FLAG),
    }
}

pub fn settle_launch(launch: Launch, installed: bool, args: &[String]) -> Launch {
    let reinstall = args.iter().any(|a| a.eq_ignore_ascii_case(REINSTALL_FLAG));
    if launch.mode == Mode::Install && installed && !reinstall {
        Launch { mode: Mode::Update, ..launch }
    } else {
        launch
    }
}

pub fn relaunch_args(args: &[String]) -> Vec<String> {
    let mut out: Vec<String> = args
        .iter()
        .filter(|a| !a.eq_ignore_ascii_case(RELOCATED_FLAG) && !a.eq_ignore_ascii_case("--uninstall"))
        .cloned()
        .collect();
    out.push("--uninstall".into());
    out.push(RELOCATED_FLAG.into());
    out
}

pub fn is_relocation_dir(dir: &Path, temp: &Path) -> bool {
    let named = dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(RELOCATION_PREFIX));
    named && dir.parent().is_some_and(|p| same_path(p, temp))
}

pub fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().trim_end_matches(['\\', '/']).replace('/', "\\").to_lowercase();
    norm(a) == norm(b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub program_dir: PathBuf,
    pub home: PathBuf,
    pub secure: PathBuf,
    pub start_menu: PathBuf,
    pub public_desktop: PathBuf,
}

impl Layout {
    pub fn new(program_files: &Path, program_data: &Path, public: &Path, local_app_data: &Path) -> Self {
        Self {
            program_dir: program_files.join("Dwarpal"),
            home: local_app_data.join("Dwarpal"),
            secure: program_data.join("Dwarpal"),
            start_menu: program_data.join("Microsoft").join("Windows").join("Start Menu").join("Programs"),
            public_desktop: public.join("Desktop"),
        }
    }

    pub fn detect() -> Option<Self> {
        let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let program_files =
            env("ProgramW6432").or_else(|| env("ProgramFiles")).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let program_data = env("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let public = env("PUBLIC").unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
        let local = dirs::data_local_dir().or_else(|| env("LOCALAPPDATA"))?;
        Some(Self::new(&program_files, &program_data, &public, &local))
    }

    pub fn cli(&self) -> PathBuf {
        self.program_dir.join("dwarpal.exe")
    }

    pub fn app(&self) -> PathBuf {
        self.program_dir.join("dwarpal-ui.exe")
    }

    pub fn uninstaller(&self) -> PathBuf {
        self.program_dir.join("uninstall.exe")
    }

    pub fn home_cli(&self) -> PathBuf {
        self.home.join("bin").join("dwarpal.exe")
    }

    pub fn start_menu_link(&self) -> PathBuf {
        self.start_menu.join("Dwarpal.lnk")
    }

    pub fn desktop_link(&self) -> PathBuf {
        self.public_desktop.join("Dwarpal.lnk")
    }

    pub fn run_command(&self) -> String {
        format!("\"{}\" --tray", self.app().display())
    }

    pub fn cli_args(&self, args: &[&str]) -> Vec<String> {
        let mut out = vec!["--home".to_string(), self.home.display().to_string()];
        out.extend(args.iter().map(|a| a.to_string()));
        out
    }

    pub fn secure_args(&self, args: &[&str]) -> Vec<String> {
        let mut out = vec![
            "--home".to_string(),
            self.home.display().to_string(),
            "--secure-root".to_string(),
            self.secure.display().to_string(),
        ];
        out.extend(args.iter().map(|a| a.to_string()));
        out
    }

    pub fn secure_config(&self) -> PathBuf {
        self.secure.join("config.json")
    }

    pub fn config_sources(&self) -> [PathBuf; 2] {
        [self.secure_config(), self.home.join("config.json")]
    }

    pub fn db_fallback(&self) -> PathBuf {
        self.secure.join("db")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    Sz(String),
    Dword(u32),
}

pub fn uninstall_values(layout: &Layout, version: &str, size_kb: u32) -> Vec<(&'static str, RegValue)> {
    let uninstaller = layout.uninstaller().display().to_string();
    vec![
        ("DisplayName", RegValue::Sz(DISPLAY_NAME.into())),
        ("DisplayVersion", RegValue::Sz(version.into())),
        ("Publisher", RegValue::Sz(PUBLISHER.into())),
        ("DisplayIcon", RegValue::Sz(format!("{},0", layout.app().display()))),
        ("InstallLocation", RegValue::Sz(layout.program_dir.display().to_string())),
        ("UninstallString", RegValue::Sz(format!("\"{uninstaller}\""))),
        ("QuietUninstallString", RegValue::Sz(format!("\"{uninstaller}\" --silent"))),
        ("NoModify", RegValue::Dword(1)),
        ("NoRepair", RegValue::Dword(1)),
        ("EstimatedSize", RegValue::Dword(size_kb)),
    ]
}

pub fn ps_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

pub fn shortcut_script(link: &Path, target: &Path, description: &str) -> String {
    shortcut_script_with_args(link, target, description, "")
}

pub fn shortcut_script_with_args(link: &Path, target: &Path, description: &str, arguments: &str) -> String {
    let target_s = target.display().to_string();
    let dir = target.parent().map(|p| p.display().to_string()).unwrap_or_default();
    let arguments = if arguments.is_empty() { String::new() } else { format!("$s.Arguments={};", ps_quote(arguments)) };
    format!(
        "$ErrorActionPreference='Stop';$s=(New-Object -ComObject WScript.Shell).CreateShortcut({});\
         $s.TargetPath={};$s.WorkingDirectory={};$s.IconLocation={};$s.Description={};{arguments}$s.Save()",
        ps_quote(&link.display().to_string()),
        ps_quote(&target_s),
        ps_quote(&dir),
        ps_quote(&format!("{target_s},0")),
        ps_quote(description),
    )
}

pub fn cleanup_command(dirs: &[PathBuf]) -> String {
    let mut line = String::from("ping 127.0.0.1 -n 4 >nul");
    for d in dirs {
        line.push_str(&format!(" & rmdir /s /q \"{}\"", d.display()));
    }
    format!("/d /s /c \"{line}\"")
}

pub fn error_line(output: &str, code: i32) -> String {
    let lines: Vec<&str> = output.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let flagged = lines.iter().rev().find_map(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("error:").then(|| l[6..].trim().to_string())
    });
    flagged
        .filter(|l| !l.is_empty())
        .or_else(|| lines.last().map(|l| l.to_string()))
        .unwrap_or_else(|| format!("exited with code {code}"))
}

pub fn find_on_path(name: &str, path_var: &str) -> Option<PathBuf> {
    path_var
        .split(';')
        .map(|p| p.trim().trim_matches('"'))
        .filter(|p| !p.is_empty())
        .map(|p| Path::new(p).join(name))
        .find(|p| p.is_file())
}

pub fn human_size(bytes: u64) -> String {
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.0} MB", (b / MB).max(1.0))
    } else {
        "less than 1 MB".into()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Measure {
    pub bytes: u64,
    pub complete: bool,
    pub cloud: bool,
}

#[cfg(windows)]
fn online_only(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const OFFLINE: u32 = 0x0000_1000;
    const RECALL_ON_OPEN: u32 = 0x0004_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

#[cfg(not(windows))]
fn online_only(_meta: &fs::Metadata) -> bool {
    false
}

pub fn measure(root: &Path, limit: u64, budget: Duration) -> Measure {
    let started = Instant::now();
    let mut m = Measure::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            if m.bytes > limit || started.elapsed() > budget {
                return m;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if online_only(&meta) {
                m.cloud = true;
            }
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                m.bytes += meta.len();
            }
        }
    }
    m.complete = m.bytes <= limit;
    m
}

pub fn docs_choice(found: Option<Measure>, limit: u64) -> (bool, String) {
    let Some(m) = found else {
        return (false, "No Documents folder was found. You can add folders later in Dwarpal.".into());
    };
    if m.cloud {
        return (
            false,
            "Some files in Documents are stored only in OneDrive, so this is off. You can add folders later in Dwarpal."
                .into(),
        );
    }
    if m.bytes > limit {
        return (
            false,
            format!(
                "Documents is large ({}), so this is off. You can add folders later in Dwarpal.",
                human_size(m.bytes)
            ),
        );
    }
    if !m.complete {
        return (
            false,
            "Documents has too many files to check quickly, so this is off. You can add folders later in Dwarpal."
                .into(),
        );
    }
    (
        true,
        format!(
            "Keeps a copy of Documents ({}) and restores files that ransomware changes or deletes.",
            human_size(m.bytes)
        ),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct InstallOptions {
    pub autostart: bool,
    pub web: bool,
    pub firewall: bool,
    pub git_hooks: bool,
    pub documents: bool,
    pub adguard: bool,
    pub desktop: bool,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self::recommended(false, false)
    }
}

impl InstallOptions {
    pub fn recommended(git: bool, documents: bool) -> Self {
        Self { autostart: true, web: true, firewall: true, git_hooks: git, documents, adguard: false, desktop: false }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UninstallOptions {
    pub purge: bool,
    pub dns_reset: bool,
    pub delete_db: bool,
}

impl Default for UninstallOptions {
    fn default() -> Self {
        Self { purge: true, dns_reset: false, delete_db: true }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub firewall: bool,
    pub dns_managed: bool,
    pub dns_label: String,
    pub projects: Vec<PathBuf>,
    pub db_dir: Option<PathBuf>,
    pub vault_dir: Option<PathBuf>,
}

impl Facts {
    pub fn from_config(cfg: &Value) -> Self {
        Self {
            db_dir: configured_db_dir(cfg),
            vault_dir: cfg["snapshots"]["vault_dir"].as_str().filter(|s| !s.is_empty()).map(PathBuf::from),
            firewall: cfg["firewall"]["enabled"].as_bool().unwrap_or(false),
            dns_managed: cfg["dns"]["v4"].as_array().is_some_and(|a| !a.is_empty()),
            dns_label: cfg["dns"]["label"].as_str().unwrap_or_default().to_string(),
            projects: cfg["dev"]["projects"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).map(PathBuf::from).collect())
                .unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Step {
    pub id: &'static str,
    pub label: &'static str,
    pub fatal: bool,
}

const fn step(id: &'static str, label: &'static str, fatal: bool) -> Step {
    Step { id, label, fatal }
}

pub fn install_steps(opts: &InstallOptions) -> Vec<Step> {
    let mut v = vec![
        step("prepare", "Closing any running version", false),
        step("files", "Copying Dwarpal to Program Files", true),
        step("secure", SECURE_LABEL, false),
        step("engine", "Setting up the protection engine", true),
        step("scripts", "Turning on script scanning", false),
        step(
            "shortcuts",
            if opts.desktop { "Adding Start menu and desktop shortcuts" } else { "Adding a Start menu shortcut" },
            false,
        ),
        step("register", "Adding Dwarpal to Installed apps", false),
        step(
            "autostart",
            if opts.autostart { "Starting with Windows" } else { "Removing Dwarpal from startup" },
            false,
        ),
    ];
    let optional = [
        (opts.web, step("web", "Turning on Web Shield", false)),
        (opts.firewall, step("firewall", "Turning on the firewall", false)),
        (opts.git_hooks, step("hooks", "Adding git hooks for new clones and pulls", false)),
        (opts.documents, step("documents", "Backing up Documents", false)),
        (opts.adguard, step("dns", "Switching to AdGuard DNS", false)),
    ];
    v.extend(optional.into_iter().filter(|(on, _)| *on).map(|(_, s)| s));
    v.push(step("start", "Starting protection", false));
    v
}

pub fn install_steps_with_db(opts: &InstallOptions) -> Vec<Step> {
    let mut v = install_steps(opts);
    let at = v.iter().position(|s| s.id == "engine").map_or(v.len(), |i| i + 1);
    v.insert(at, step("database", "Preparing the detection database folder", false));
    v
}

pub fn update_steps() -> Vec<Step> {
    vec![
        step("prepare", "Stopping protection", false),
        step("files", "Replacing program files", true),
        step("secure", SECURE_LABEL, false),
        step("engine", "Updating the protection engine", true),
        step("scripts", "Turning on script scanning", false),
        step("service", "Refreshing the Windows service", false),
        step("register", "Updating Installed apps", false),
        step("start", "Starting protection", false),
        step("app", "Reopening Dwarpal", false),
    ]
}

pub fn uninstall_steps(opts: &UninstallOptions, facts: &Facts) -> Vec<Step> {
    let mut v = vec![
        step("stop", "Stopping protection", false),
        step("app", "Closing the Dwarpal app", false),
        step("scripts", "Disconnecting script scanning", false),
    ];
    if facts.firewall {
        v.push(step("firewall", "Removing firewall rules", false));
    }
    v.push(step("web", "Turning off Web Shield", false));
    v.push(if facts.dns_managed && opts.dns_reset {
        step("dns", "Setting DNS back to automatic", false)
    } else {
        step("dns", "Releasing the DNS lock", false)
    });
    v.push(step("autostart", "Removing startup entries", false));
    v.push(step("hooks", "Removing git protection hooks", false));
    v.push(step("shortcuts", "Removing shortcuts", false));
    v.push(step("register", "Removing Dwarpal from Installed apps", false));
    if opts.delete_db && facts.db_dir.is_some() {
        v.push(step("database", "Deleting the detection database", false));
    }
    if opts.purge {
        v.push(step("data", "Deleting settings, history and quarantine", false));
    }
    v.push(step("files", "Removing program files", false));
    v
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DriveKind {
    Fixed,
    Removable,
    Network,
    Optical,
    Ram,
    Unknown,
}

impl DriveKind {
    pub fn from_raw(kind: u32) -> Self {
        match kind {
            2 => DriveKind::Removable,
            3 => DriveKind::Fixed,
            4 => DriveKind::Network,
            5 => DriveKind::Optical,
            6 => DriveKind::Ram,
            _ => DriveKind::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Drive {
    pub letter: char,
    pub kind: DriveKind,
    pub free: u64,
}

impl Drive {
    pub fn root(&self) -> PathBuf {
        PathBuf::from(format!("{}:\\", self.letter))
    }
}

pub fn drive_letter(path: &Path) -> Option<char> {
    let s = path.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let mut chars = s.chars();
    let letter = chars.next()?.to_ascii_uppercase();
    (letter.is_ascii_alphabetic() && chars.next() == Some(':')).then_some(letter)
}

pub fn default_db_dir(drives: &[Drive], system: char, fallback: &Path) -> PathBuf {
    let system = system.to_ascii_uppercase();
    let fixed: Vec<&Drive> = drives.iter().filter(|d| d.kind == DriveKind::Fixed).collect();
    let spare = fixed.iter().any(|d| d.letter.to_ascii_uppercase() != system && d.free >= DB_SPARE_MIN);
    let best = fixed
        .into_iter()
        .filter(|d| !(spare && d.letter.to_ascii_uppercase() == system))
        .max_by(|a, b| a.free.cmp(&b.free).then(b.letter.cmp(&a.letter)));
    match best {
        Some(d) if d.letter.to_ascii_uppercase() != system => d.root().join("Dwarpal").join("db"),
        _ => fallback.to_path_buf(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FolderFacts {
    pub exists: bool,
    pub empty: bool,
    pub ours: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DbIssue {
    pub message: String,
    pub suggestion: Option<PathBuf>,
}

fn issue(message: impl Into<String>, suggestion: Option<PathBuf>) -> DbIssue {
    DbIssue { message: message.into(), suggestion }
}

fn under(path: &Path, dir: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase();
    let (p, d) = (norm(path), norm(dir));
    !d.is_empty() && (p == d || p.starts_with(&format!("{d}\\")))
}

pub fn check_db_dir(
    dir: &Path,
    drive: Option<&Drive>,
    folder: FolderFacts,
    protected: &[PathBuf],
) -> Result<(), DbIssue> {
    check_db_dir_within(dir, drive, folder, protected, None)
}

pub fn check_db_dir_within(
    dir: &Path,
    drive: Option<&Drive>,
    folder: FolderFacts,
    protected: &[PathBuf],
    own: Option<&Path>,
) -> Result<(), DbIssue> {
    let text = dir.to_string_lossy();
    if text.starts_with(r"\\") && !text.starts_with(r"\\?\") {
        return Err(issue("Network folders can't hold the database. Pick a folder on a drive inside this PC.", None));
    }
    let Some(letter) = drive_letter(dir).filter(|_| dir.is_absolute()) else {
        return Err(issue("Pick a folder on a drive inside this PC.", None));
    };
    let Some(drive) = drive.filter(|d| d.letter.eq_ignore_ascii_case(&letter)) else {
        return Err(issue(format!("Drive {letter}: isn't available."), None));
    };
    let root = drive.root();
    let suggested = Some(root.join("Dwarpal"));
    match drive.kind {
        DriveKind::Fixed => {}
        DriveKind::Removable => {
            return Err(issue(
                format!("{letter}: is a removable drive. Protection would break whenever it's unplugged."),
                None,
            ))
        }
        DriveKind::Network => {
            return Err(issue("Network drives can't hold the database. Pick a drive inside this PC.", None))
        }
        _ => return Err(issue(format!("{letter}: can't be used. Pick a hard drive or SSD inside this PC."), None)),
    }
    if dir.components().count() <= 2 {
        return Err(issue("Pick a folder rather than the whole drive.", suggested));
    }
    let inside_own = own.is_some_and(|o| under(dir, o) && !same_path(dir, o));
    if !inside_own && protected.iter().any(|p| under(dir, p)) {
        return Err(issue("Windows and program folders can't be used. Pick a folder of its own.", suggested));
    }
    if folder.exists && !folder.empty && !folder.ours && !inside_own {
        return Err(issue(
            "This folder already has other files in it. Pick an empty folder, so removing Dwarpal never touches your files.",
            Some(dir.join("Dwarpal")),
        ));
    }
    if !folder.ours && drive.free < DB_NEEDED {
        return Err(issue(
            format!(
                "Only {} is free on {letter}:, and the database needs about {}.",
                human_size(drive.free),
                human_size(DB_NEEDED)
            ),
            None,
        ));
    }
    Ok(())
}

pub fn configured_db_dir(cfg: &Value) -> Option<PathBuf> {
    cfg["detection"]["data_dir"].as_str().filter(|s| !s.is_empty()).map(PathBuf::from)
}

pub fn with_db_location(cfg: Value, dir: &Path) -> Value {
    let mut cfg = if cfg.is_object() { cfg } else { json!({}) };
    if !cfg["detection"].is_object() {
        cfg["detection"] = json!({});
    }
    cfg["detection"]["data_dir"] = json!(dir.display().to_string());
    cfg["detection"]["location_confirmed"] = json!(true);
    cfg
}

pub fn is_under(path: &Path, dir: &Path) -> bool {
    under(path, dir)
}

pub fn db_dir_or_default(cfg: &Value, defaults: &[PathBuf]) -> Option<PathBuf> {
    configured_db_dir(cfg).or_else(|| defaults.iter().find(|d| d.is_dir()).cloned())
}

pub fn remove_except(dir: &Path, keep: Option<&Path>) -> std::io::Result<bool> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let keep = keep.filter(|k| under(k, dir));
    let Some(keep) = keep.filter(|_| meta.is_dir() && !meta.file_type().is_symlink()) else {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            std::fs::remove_dir_all(dir)?;
        } else if meta.is_dir() {
            std::fs::remove_dir(dir)?;
        } else {
            std::fs::remove_file(dir)?;
        }
        return Ok(false);
    };
    if same_path(dir, keep) {
        return Ok(true);
    }
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        remove_except(&path, Some(keep))?;
    }
    Ok(true)
}

pub fn db_removable(dir: &Path, has_marker: bool) -> bool {
    if dir.components().count() <= 2 || !dir.is_absolute() {
        return false;
    }
    let name = |p: Option<&Path>| {
        p.and_then(|p| p.file_name()).map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default()
    };
    has_marker || name(Some(dir)) == "dwarpal" || (name(Some(dir)) == "db" && name(dir.parent()) == "dwarpal")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Run,
    Ok,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub state: State,
    pub detail: String,
}

impl Outcome {
    pub fn ok(detail: impl Into<String>) -> Self {
        Self { state: State::Ok, detail: detail.into() }
    }
    pub fn warn(detail: impl Into<String>) -> Self {
        Self { state: State::Warn, detail: detail.into() }
    }
    pub fn fail(detail: impl Into<String>) -> Self {
        Self { state: State::Fail, detail: detail.into() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepResult {
    pub id: &'static str,
    pub label: &'static str,
    pub state: State,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub ok: bool,
    pub error: Option<String>,
    pub results: Vec<StepResult>,
}

pub fn run_plan(steps: &[Step], emit: &dyn Fn(Value), mut exec: impl FnMut(&Step) -> Outcome) -> Report {
    emit(json!({ "type": "plan", "steps": steps }));
    let mut results = Vec::with_capacity(steps.len());
    let mut error: Option<String> = None;
    for s in steps {
        let outcome = if error.is_some() {
            Outcome { state: State::Skip, detail: String::new() }
        } else {
            emit(json!({ "type": "step", "id": s.id, "state": State::Run, "detail": "" }));
            let mut o = exec(s);
            if o.state == State::Fail && !s.fatal {
                o.state = State::Warn;
            }
            if o.state == State::Fail {
                error = Some(format!("{}: {}", s.label, o.detail));
            }
            o
        };
        emit(json!({ "type": "step", "id": s.id, "state": outcome.state, "detail": outcome.detail }));
        results.push(StepResult { id: s.id, label: s.label, state: outcome.state, detail: outcome.detail });
    }
    let report = Report { ok: error.is_none(), error, results };
    emit(json!({ "type": "done", "ok": report.ok, "error": report.error, "results": report.results }));
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn layout() -> Layout {
        Layout::new(
            Path::new(r"C:\Program Files"),
            Path::new(r"C:\ProgramData"),
            Path::new(r"C:\Users\Public"),
            Path::new(r"C:\Users\ana\AppData\Local"),
        )
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn launch_mode_follows_file_name_and_flags() {
        let setup = Path::new(r"C:\Downloads\DwarpalSetup-0.3.0.exe");
        let un = Path::new(r"C:\Program Files\Dwarpal\Uninstall.EXE");
        assert_eq!(parse_launch(setup, &[]).mode, Mode::Install);
        assert_eq!(parse_launch(un, &[]).mode, Mode::Uninstall);
        let l = parse_launch(setup, &args(&["--uninstall", "--silent"]));
        assert_eq!(l, Launch { mode: Mode::Uninstall, silent: true, relocated: false });
        assert!(parse_launch(setup, &args(&["--relocated"])).relocated);
    }

    #[test]
    fn relaunch_keeps_args_and_marks_relocation_once() {
        let out = relaunch_args(&args(&["--silent", "--uninstall", "--relocated"]));
        assert_eq!(out, args(&["--silent", "--uninstall", "--relocated"]));
        assert_eq!(relaunch_args(&[]), args(&["--uninstall", "--relocated"]));
    }

    #[test]
    fn relocation_dir_must_be_ours_and_inside_temp() {
        let temp = Path::new(r"C:\Users\ana\AppData\Local\Temp");
        assert!(is_relocation_dir(&temp.join("dwarpal-uninstall-42"), temp));
        assert!(is_relocation_dir(Path::new(r"c:\users\ana\appdata\local\temp\dwarpal-uninstall-1"), temp));
        assert!(!is_relocation_dir(&temp.join("other"), temp));
        assert!(!is_relocation_dir(Path::new(r"C:\Program Files\Dwarpal"), temp));
        assert!(!is_relocation_dir(Path::new(r"D:\dwarpal-uninstall-1"), temp));
    }

    #[test]
    fn layout_paths() {
        let l = layout();
        assert_eq!(l.program_dir, PathBuf::from(r"C:\Program Files\Dwarpal"));
        assert_eq!(l.home, PathBuf::from(r"C:\Users\ana\AppData\Local\Dwarpal"));
        assert_eq!(
            l.start_menu_link(),
            PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Dwarpal.lnk")
        );
        assert_eq!(l.desktop_link(), PathBuf::from(r"C:\Users\Public\Desktop\Dwarpal.lnk"));
        assert_eq!(l.secure, PathBuf::from(r"C:\ProgramData\Dwarpal"));
        assert_eq!(l.secure_config(), PathBuf::from(r"C:\ProgramData\Dwarpal\config.json"));
        assert_eq!(l.config_sources()[1], PathBuf::from(r"C:\Users\ana\AppData\Local\Dwarpal\config.json"));
        assert_eq!(
            l.secure_args(&["init"]),
            args(&[
                "--home",
                r"C:\Users\ana\AppData\Local\Dwarpal",
                "--secure-root",
                r"C:\ProgramData\Dwarpal",
                "init"
            ])
        );
        assert_eq!(l.run_command(), r#""C:\Program Files\Dwarpal\dwarpal-ui.exe" --tray"#);
        assert_eq!(
            l.cli_args(&["dev", "hooks", "install", "--global"]),
            args(&["--home", r"C:\Users\ana\AppData\Local\Dwarpal", "dev", "hooks", "install", "--global"])
        );
    }

    #[test]
    fn uninstall_entry_values() {
        let values = uninstall_values(&layout(), "0.3.0", 21000);
        let get = |name: &str| values.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone()).unwrap();
        assert_eq!(get("DisplayName"), RegValue::Sz("Dwarpal Antivirus".into()));
        assert_eq!(get("DisplayVersion"), RegValue::Sz("0.3.0".into()));
        assert_eq!(get("DisplayIcon"), RegValue::Sz(r"C:\Program Files\Dwarpal\dwarpal-ui.exe,0".into()));
        assert_eq!(get("InstallLocation"), RegValue::Sz(r"C:\Program Files\Dwarpal".into()));
        assert_eq!(get("UninstallString"), RegValue::Sz(r#""C:\Program Files\Dwarpal\uninstall.exe""#.into()));
        assert_eq!(
            get("QuietUninstallString"),
            RegValue::Sz(r#""C:\Program Files\Dwarpal\uninstall.exe" --silent"#.into())
        );
        assert_eq!(get("NoModify"), RegValue::Dword(1));
        assert_eq!(get("NoRepair"), RegValue::Dword(1));
        assert_eq!(get("EstimatedSize"), RegValue::Dword(21000));
    }

    #[test]
    fn powershell_quoting_doubles_every_single_quote_kind() {
        assert_eq!(ps_quote("plain"), "'plain'");
        assert_eq!(ps_quote("O'Brien"), "'O''Brien'");
        assert_eq!(ps_quote("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
        assert_eq!(ps_quote("$env:x `n"), "'$env:x `n'");
    }

    #[test]
    fn shortcut_script_quotes_paths() {
        let s = shortcut_script(
            Path::new(r"C:\Users\O'Neil\Desktop\Dwarpal.lnk"),
            Path::new(r"C:\Program Files\Dwarpal\dwarpal-ui.exe"),
            "Dwarpal Antivirus",
        );
        assert!(s.contains(r"CreateShortcut('C:\Users\O''Neil\Desktop\Dwarpal.lnk')"));
        assert!(s.contains(r"$s.TargetPath='C:\Program Files\Dwarpal\dwarpal-ui.exe'"));
        assert!(s.contains(r"$s.WorkingDirectory='C:\Program Files\Dwarpal'"));
        assert!(s.contains(r"$s.IconLocation='C:\Program Files\Dwarpal\dwarpal-ui.exe,0'"));
        assert!(s.contains("$s.Description='Dwarpal Antivirus'"));
        assert!(s.ends_with("$s.Save()"));
        assert!(!s.contains('"'));
    }

    #[test]
    fn cleanup_command_waits_then_removes_each_dir() {
        let cmd =
            cleanup_command(&[PathBuf::from(r"C:\Program Files\Dwarpal"), PathBuf::from(r"C:\T\dwarpal-uninstall-9")]);
        assert_eq!(
            cmd,
            r#"/d /s /c "ping 127.0.0.1 -n 4 >nul & rmdir /s /q "C:\Program Files\Dwarpal" & rmdir /s /q "C:\T\dwarpal-uninstall-9"""#
        );
    }

    #[test]
    fn error_line_prefers_last_message() {
        assert_eq!(error_line("Working...\nError: access is denied\n\n", 1), "access is denied");
        assert_eq!(error_line("  \n", 5), "exited with code 5");
        let clap = "error: unrecognized subcommand 'web'\n\nUsage: dwarpal.exe [OPTIONS] <COMMAND>\n\nFor more information, try '--help'.\n";
        assert_eq!(error_line(clap, 2), "unrecognized subcommand 'web'");
        assert_eq!(error_line("could not reach the list server\n", 1), "could not reach the list server");
    }

    #[test]
    fn sizes_read_naturally() {
        assert_eq!(human_size(10), "less than 1 MB");
        assert_eq!(human_size(5 * 1024 * 1024), "5 MB");
        assert_eq!(human_size(5 * 1024 * 1024 * 1024 + 300 * 1024 * 1024), "5.3 GB");
    }

    #[test]
    fn documents_default_depends_on_size_and_cloud_files() {
        let small = Measure { bytes: 1024 * 1024 * 300, complete: true, cloud: false };
        assert!(docs_choice(Some(small), DOCS_LIMIT).0);
        let big = Measure { bytes: DOCS_LIMIT + 1, complete: false, cloud: false };
        let (on, note) = docs_choice(Some(big), DOCS_LIMIT);
        assert!(!on);
        assert!(note.starts_with("Documents is large (4.0 GB)"));
        assert!(!docs_choice(Some(Measure { cloud: true, ..small }), DOCS_LIMIT).0);
        assert!(!docs_choice(Some(Measure { complete: false, ..small }), DOCS_LIMIT).0);
        assert!(!docs_choice(None, DOCS_LIMIT).0);
    }

    #[test]
    fn measure_walks_and_stops_at_the_limit() {
        let root = std::env::temp_dir().join(format!("dwarpal-setup-test-{}", std::process::id()));
        let nested = root.join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        fs::write(root.join("one.txt"), vec![0u8; 1000]).unwrap();
        fs::write(nested.join("two.txt"), vec![0u8; 500]).unwrap();
        let full = measure(&root, 10_000, Duration::from_secs(5));
        assert_eq!(full, Measure { bytes: 1500, complete: true, cloud: false });
        let capped = measure(&root, 800, Duration::from_secs(5));
        assert!(!capped.complete);
        fs::remove_dir_all(&root).unwrap();
        assert!(measure(&root, 10, Duration::from_secs(1)).complete);
    }

    #[test]
    fn find_on_path_skips_blank_and_quoted_entries() {
        let dir = std::env::temp_dir().join(format!("dwarpal-setup-path-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("tool.exe"), b"x").unwrap();
        let var = format!(";C:\\nowhere;\"{}\";", dir.display());
        assert_eq!(find_on_path("tool.exe", &var), Some(dir.join("tool.exe")));
        assert_eq!(find_on_path("missing.exe", &var), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn install_plan_follows_options() {
        let ids = |o: &InstallOptions| install_steps(o).iter().map(|s| s.id).collect::<Vec<_>>();
        let all = InstallOptions { adguard: true, ..InstallOptions::recommended(true, true) };
        assert_eq!(
            ids(&all),
            [
                "prepare",
                "files",
                "secure",
                "engine",
                "scripts",
                "shortcuts",
                "register",
                "autostart",
                "web",
                "firewall",
                "hooks",
                "documents",
                "dns",
                "start"
            ]
        );
        let none = InstallOptions {
            autostart: false,
            web: false,
            firewall: false,
            git_hooks: false,
            documents: false,
            adguard: false,
            desktop: false,
        };
        assert_eq!(
            ids(&none),
            ["prepare", "files", "secure", "engine", "scripts", "shortcuts", "register", "autostart", "start"]
        );
        let fatal: Vec<_> = install_steps(&all).into_iter().filter(|s| s.fatal).map(|s| s.id).collect();
        assert_eq!(fatal, ["files", "engine"]);
    }

    #[test]
    fn recommended_options_turn_protection_on() {
        let o = InstallOptions::recommended(false, true);
        assert!(o.autostart && o.web && o.firewall && o.documents);
        assert!(!o.git_hooks && !o.adguard && !o.desktop);
        let parsed: InstallOptions = serde_json::from_value(json!({ "gitHooks": true, "web": false })).unwrap();
        assert!(parsed.git_hooks && !parsed.web && parsed.firewall);
    }

    #[test]
    fn uninstall_plan_follows_config() {
        let cfg = json!({
            "firewall": { "enabled": true },
            "dns": { "v4": ["94.140.14.14"], "label": "AdGuard" },
            "dev": { "projects": ["C:\\code\\app", "D:\\work"] }
        });
        let facts = Facts::from_config(&cfg);
        assert!(facts.firewall && facts.dns_managed);
        assert_eq!(facts.dns_label, "AdGuard");
        assert_eq!(facts.projects.len(), 2);
        let steps = uninstall_steps(&UninstallOptions { purge: true, dns_reset: true, ..Default::default() }, &facts);
        let ids: Vec<_> = steps.iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            [
                "stop",
                "app",
                "scripts",
                "firewall",
                "web",
                "dns",
                "autostart",
                "hooks",
                "shortcuts",
                "register",
                "data",
                "files"
            ]
        );
        assert_eq!(steps[5].label, "Setting DNS back to automatic");
        assert!(steps.iter().all(|s| !s.fatal));
        let bare = Facts::from_config(&json!({}));
        let steps = uninstall_steps(&UninstallOptions { purge: false, dns_reset: true, ..Default::default() }, &bare);
        let ids: Vec<_> = steps.iter().map(|s| s.id).collect();
        assert!(!ids.contains(&"firewall") && !ids.contains(&"data"));
        assert_eq!(steps.iter().find(|s| s.id == "dns").unwrap().label, "Releasing the DNS lock");
        assert!(UninstallOptions::default().purge);
    }

    fn drive(letter: char, kind: DriveKind, gb: u64) -> Drive {
        Drive { letter, kind, free: gb * 1024 * 1024 * 1024 }
    }

    #[test]
    fn update_flag_selects_update_mode() {
        let setup = Path::new(r"C:\Users\ana\Downloads\DwarpalSetup-0.4.0.exe");
        let l = parse_launch(setup, &args(&["--update", "--silent"]));
        assert_eq!(l.mode, Mode::Update);
        assert!(l.silent);
        assert_eq!(parse_launch(setup, &args(&["--UPDATE"])).mode, Mode::Update);
        let un = Path::new(r"C:\Program Files\Dwarpal\uninstall.exe");
        assert_eq!(parse_launch(un, &args(&["--update"])).mode, Mode::Uninstall);
    }

    #[test]
    fn running_setup_over_an_install_updates_it() {
        let setup = Path::new(r"C:\Users\ana\Downloads\DwarpalSetup-0.4.3.exe");
        let plain = parse_launch(setup, &[]);
        assert_eq!(settle_launch(plain, true, &[]).mode, Mode::Update);
        assert_eq!(settle_launch(plain, false, &[]).mode, Mode::Install);
        let forced = args(&["--reinstall"]);
        assert_eq!(settle_launch(parse_launch(setup, &forced), true, &forced).mode, Mode::Install);
        let silent = args(&["--silent"]);
        let s = settle_launch(parse_launch(setup, &silent), true, &silent);
        assert_eq!((s.mode, s.silent), (Mode::Update, true));
        let un = Path::new(r"C:\Program Files\Dwarpal\uninstall.exe");
        assert_eq!(settle_launch(parse_launch(un, &[]), true, &[]).mode, Mode::Uninstall);
    }

    #[test]
    fn update_plan_never_touches_choices() {
        let ids: Vec<_> = update_steps().iter().map(|s| s.id).collect();
        assert_eq!(ids, ["prepare", "files", "secure", "engine", "scripts", "service", "register", "start", "app"]);
        for absent in ["autostart", "web", "firewall", "hooks", "documents", "dns", "shortcuts", "database"] {
            assert!(!ids.contains(&absent), "{absent} must not run during an update");
        }
        let fatal: Vec<_> = update_steps().into_iter().filter(|s| s.fatal).map(|s| s.id).collect();
        assert_eq!(fatal, ["files", "engine"]);
    }

    #[test]
    fn database_step_follows_the_engine() {
        let ids: Vec<_> = install_steps_with_db(&InstallOptions::default()).iter().map(|s| s.id).collect();
        assert_eq!(ids[..5], ["prepare", "files", "secure", "engine", "database"]);
        assert_eq!(ids.len(), install_steps(&InstallOptions::default()).len() + 1);
    }

    #[test]
    fn uninstall_deletes_the_database_unless_kept() {
        let facts = Facts::from_config(&json!({ "detection": { "data_dir": "D:\\Dwarpal\\db" } }));
        assert_eq!(facts.db_dir, Some(PathBuf::from(r"D:\Dwarpal\db")));
        let ids = |o: UninstallOptions| uninstall_steps(&o, &facts).iter().map(|s| s.id).collect::<Vec<_>>();
        let with = ids(UninstallOptions::default());
        assert_eq!(with[with.len() - 3..], ["database", "data", "files"]);
        assert!(!ids(UninstallOptions { delete_db: false, ..Default::default() }).contains(&"database"));
        let parsed: UninstallOptions = serde_json::from_value(json!({ "purge": false })).unwrap();
        assert!(parsed.delete_db);
    }

    #[test]
    fn default_database_drive_prefers_a_spare_fixed_drive() {
        let fallback = layout().db_fallback();
        assert_eq!(fallback, PathBuf::from(r"C:\ProgramData\Dwarpal\db"));
        let local = fallback.as_path();
        let drives =
            [drive('C', DriveKind::Fixed, 400), drive('D', DriveKind::Fixed, 50), drive('E', DriveKind::Fixed, 120)];
        assert_eq!(default_db_dir(&drives, 'C', local), PathBuf::from(r"E:\Dwarpal\db"));
        let small = [drive('C', DriveKind::Fixed, 400), drive('D', DriveKind::Fixed, 1)];
        assert_eq!(default_db_dir(&small, 'C', local), fallback);
        let usb = [
            drive('C', DriveKind::Fixed, 40),
            drive('F', DriveKind::Removable, 900),
            drive('Z', DriveKind::Network, 900),
        ];
        assert_eq!(default_db_dir(&usb, 'C', local), fallback);
        assert_eq!(default_db_dir(&[], 'C', local), fallback);
        let tie =
            [drive('C', DriveKind::Fixed, 10), drive('E', DriveKind::Fixed, 80), drive('D', DriveKind::Fixed, 80)];
        assert_eq!(default_db_dir(&tie, 'c', local), PathBuf::from(r"D:\Dwarpal\db"));
        let tiny =
            [drive('C', DriveKind::Fixed, 0), Drive { letter: 'D', kind: DriveKind::Fixed, free: 1024 * 1024 * 1024 }];
        assert_eq!(default_db_dir(&tiny, 'C', local), PathBuf::from(r"D:\Dwarpal\db"));
    }

    #[test]
    fn database_folder_checks() {
        let d = drive('D', DriveKind::Fixed, 100);
        let protected = [PathBuf::from(r"C:\Windows"), PathBuf::from(r"C:\Program Files")];
        let fresh = FolderFacts::default();
        let check = |p: &str, drv: Option<&Drive>, f: FolderFacts| check_db_dir(Path::new(p), drv, f, &protected);
        assert!(check(r"D:\Dwarpal\db", Some(&d), fresh).is_ok());
        let root = check(r"D:\", Some(&d), fresh).unwrap_err();
        assert_eq!(root.suggestion, Some(PathBuf::from(r"D:\Dwarpal")));
        assert!(check(r"\\server\share\db", None, fresh).unwrap_err().message.starts_with("Network"));
        let usb = drive('F', DriveKind::Removable, 100);
        assert!(check(r"F:\Dwarpal", Some(&usb), fresh).unwrap_err().message.contains("removable"));
        let net = drive('Z', DriveKind::Network, 100);
        assert!(check(r"Z:\Dwarpal", Some(&net), fresh).is_err());
        let c = drive('C', DriveKind::Fixed, 100);
        let sys = check(r"C:\Windows\Dwarpal", Some(&c), fresh).unwrap_err();
        assert_eq!(sys.suggestion, Some(PathBuf::from(r"C:\Dwarpal")));
        assert!(check(r"c:\program files\x", Some(&c), fresh).is_err());
        assert!(check(r"C:\Program Files Data\x", Some(&c), fresh).is_ok());
        let busy = FolderFacts { exists: true, empty: false, ours: false };
        let full = check(r"D:\Games", Some(&d), busy).unwrap_err();
        assert_eq!(full.suggestion, Some(PathBuf::from(r"D:\Games\Dwarpal")));
        assert!(check(r"D:\Dwarpal\db", Some(&d), FolderFacts { exists: true, empty: false, ours: true }).is_ok());
        let low = Drive { letter: 'D', kind: DriveKind::Fixed, free: 10 * 1024 * 1024 };
        assert!(check(r"D:\Dwarpal", Some(&low), fresh).unwrap_err().message.starts_with("Only"));
        assert!(check(r"E:\Dwarpal", Some(&d), fresh).is_err());
        assert!(check(r"Dwarpal\db", Some(&d), fresh).is_err());
    }

    #[test]
    fn the_protected_folder_may_hold_the_database_but_not_be_it() {
        let c = drive('C', DriveKind::Fixed, 100);
        let protected = [PathBuf::from(r"C:\Windows"), PathBuf::from(r"C:\ProgramData")];
        let own = PathBuf::from(r"C:\ProgramData\Dwarpal");
        let busy = FolderFacts { exists: true, empty: false, ours: false };
        let check = |p: &str, f: FolderFacts, own: Option<&Path>| {
            check_db_dir_within(Path::new(p), Some(&c), f, &protected, own)
        };
        assert!(check(r"C:\ProgramData\Dwarpal\db", FolderFacts::default(), Some(&own)).is_ok());
        assert!(check(r"C:\ProgramData\Dwarpal\db", busy, Some(&own)).is_ok());
        assert!(check(r"C:\ProgramData\Dwarpal", FolderFacts::default(), Some(&own)).is_err());
        assert!(check(r"C:\ProgramData\Other\db", FolderFacts::default(), Some(&own)).is_err());
        assert!(check(r"C:\ProgramData\Dwarpal\db", FolderFacts::default(), None).is_err());
    }

    #[test]
    fn uninstall_finds_the_database_in_its_default_place() {
        let base = std::env::temp_dir().join(format!("dwarpal-setup-db-{}", std::process::id()));
        let secure_db = base.join("secure").join("db");
        let home_db = base.join("home").join("db");
        std::fs::create_dir_all(&secure_db).unwrap();
        let defaults = [secure_db.clone(), home_db.clone()];
        assert_eq!(db_dir_or_default(&json!({}), &defaults), Some(secure_db.clone()));
        let set = json!({ "detection": { "data_dir": "D:\\Dwarpal\\db" } });
        assert_eq!(db_dir_or_default(&set, &defaults), Some(PathBuf::from(r"D:\Dwarpal\db")));
        std::fs::remove_dir_all(&secure_db).unwrap();
        assert_eq!(db_dir_or_default(&json!({}), &defaults), None);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn removing_data_keeps_a_database_the_user_wants_to_keep() {
        let base = std::env::temp_dir().join(format!("dwarpal-setup-keep-{}", std::process::id()));
        let secure = base.join("Dwarpal");
        let db = secure.join("db");
        std::fs::create_dir_all(db.join("yara")).unwrap();
        std::fs::create_dir_all(secure.join("vault").join("objects")).unwrap();
        std::fs::write(db.join("hashes.bin"), b"db").unwrap();
        std::fs::write(secure.join("config.json"), b"{}").unwrap();
        std::fs::write(secure.join("vault").join("objects").join("x"), b"x").unwrap();
        assert!(remove_except(&secure, Some(&db)).unwrap());
        assert_eq!(std::fs::read(db.join("hashes.bin")).unwrap(), b"db");
        assert!(db.join("yara").is_dir());
        assert!(!secure.join("config.json").exists() && !secure.join("vault").exists());
        assert!(!remove_except(&secure, Some(Path::new(r"D:\Dwarpal\db"))).unwrap());
        assert!(!secure.exists());
        assert!(!remove_except(&secure, None).unwrap());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn database_location_merges_into_config() {
        let cfg = json!({ "web": { "enabled": true }, "detection": { "update_hours": 6 } });
        let out = with_db_location(cfg, Path::new(r"D:\Dwarpal\db"));
        assert_eq!(out["web"]["enabled"], true);
        assert_eq!(out["detection"]["update_hours"], 6);
        assert_eq!(out["detection"]["data_dir"], r"D:\Dwarpal\db");
        assert_eq!(out["detection"]["location_confirmed"], true);
        assert_eq!(configured_db_dir(&out), Some(PathBuf::from(r"D:\Dwarpal\db")));
        let fresh = with_db_location(Value::Null, Path::new(r"E:\x"));
        assert_eq!(fresh["detection"]["location_confirmed"], true);
        assert_eq!(configured_db_dir(&json!({ "detection": { "data_dir": "" } })), None);
    }

    #[test]
    fn only_dwarpal_database_folders_are_deleted() {
        assert!(db_removable(Path::new(r"D:\Dwarpal\db"), false));
        assert!(db_removable(Path::new(r"D:\Dwarpal"), false));
        assert!(db_removable(Path::new(r"D:\Stuff"), true));
        assert!(!db_removable(Path::new(r"D:\Stuff"), false));
        assert!(!db_removable(Path::new(r"D:\"), true));
        assert!(!db_removable(Path::new(r"D:\Games\db"), false));
    }

    #[test]
    fn drive_letters_and_kinds() {
        assert_eq!(drive_letter(Path::new(r"d:\x")), Some('D'));
        assert_eq!(drive_letter(Path::new(r"\\?\E:\x")), Some('E'));
        assert_eq!(drive_letter(Path::new(r"\\srv\x")), None);
        assert_eq!(DriveKind::from_raw(3), DriveKind::Fixed);
        assert_eq!(DriveKind::from_raw(2), DriveKind::Removable);
        assert_eq!(DriveKind::from_raw(4), DriveKind::Network);
        assert_eq!(DriveKind::from_raw(0), DriveKind::Unknown);
        assert_eq!(drive('D', DriveKind::Fixed, 1).root(), PathBuf::from(r"D:\"));
    }

    #[test]
    fn tray_shortcut_carries_arguments() {
        let s = shortcut_script_with_args(
            Path::new(r"C:\T\Dwarpal.lnk"),
            Path::new(r"C:\Program Files\Dwarpal\dwarpal-ui.exe"),
            "Dwarpal",
            "--tray",
        );
        assert!(s.contains("$s.Arguments='--tray';$s.Save()"));
        assert!(!shortcut_script(Path::new(r"C:\a.lnk"), Path::new(r"C:\b.exe"), "x").contains("Arguments"));
    }

    #[test]
    fn plan_runner_downgrades_soft_failures_and_stops_on_fatal_ones() {
        let steps = [step("a", "A", false), step("b", "B", true), step("c", "C", false)];
        let log = RefCell::new(Vec::new());
        let emit = |v: Value| log.borrow_mut().push(v);
        let report = run_plan(&steps, &emit, |s| match s.id {
            "a" => Outcome::fail("soft"),
            "b" => Outcome::fail("hard"),
            _ => Outcome::ok(""),
        });
        assert!(!report.ok);
        assert_eq!(report.error.as_deref(), Some("B: hard"));
        let states: Vec<_> = report.results.iter().map(|r| r.state).collect();
        assert_eq!(states, [State::Warn, State::Fail, State::Skip]);
        let log = log.borrow();
        assert_eq!(log.first().unwrap()["type"], "plan");
        assert_eq!(log.last().unwrap()["type"], "done");
        assert_eq!(log.last().unwrap()["results"][0]["state"], "warn");

        let ok = run_plan(&steps, &|_| {}, |_| Outcome::ok("fine"));
        assert!(ok.ok && ok.error.is_none());
    }
}
