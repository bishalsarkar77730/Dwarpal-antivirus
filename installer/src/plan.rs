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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Install,
    Uninstall,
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
        mode: if named || has("--uninstall") { Mode::Uninstall } else { Mode::Install },
        silent: has("--silent"),
        relocated: has(RELOCATED_FLAG),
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
    pub start_menu: PathBuf,
    pub public_desktop: PathBuf,
}

impl Layout {
    pub fn new(program_files: &Path, program_data: &Path, public: &Path, local_app_data: &Path) -> Self {
        Self {
            program_dir: program_files.join("Dwarpal"),
            home: local_app_data.join("Dwarpal"),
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
    let target_s = target.display().to_string();
    let dir = target.parent().map(|p| p.display().to_string()).unwrap_or_default();
    format!(
        "$ErrorActionPreference='Stop';$s=(New-Object -ComObject WScript.Shell).CreateShortcut({});\
         $s.TargetPath={};$s.WorkingDirectory={};$s.IconLocation={};$s.Description={};$s.Save()",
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
}

impl Default for UninstallOptions {
    fn default() -> Self {
        Self { purge: true, dns_reset: false }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub firewall: bool,
    pub dns_managed: bool,
    pub dns_label: String,
    pub projects: Vec<PathBuf>,
}

impl Facts {
    pub fn from_config(cfg: &Value) -> Self {
        Self {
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
        step("engine", "Setting up the protection engine", true),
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

pub fn uninstall_steps(opts: &UninstallOptions, facts: &Facts) -> Vec<Step> {
    let mut v = vec![step("stop", "Stopping protection", false), step("app", "Closing the Dwarpal app", false)];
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
    if opts.purge {
        v.push(step("data", "Deleting settings, history and quarantine", false));
    }
    v.push(step("files", "Removing program files", false));
    v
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
                "engine",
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
        assert_eq!(ids(&none), ["prepare", "files", "engine", "shortcuts", "register", "autostart", "start"]);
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
        let steps = uninstall_steps(&UninstallOptions { purge: true, dns_reset: true }, &facts);
        let ids: Vec<_> = steps.iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            ["stop", "app", "firewall", "web", "dns", "autostart", "hooks", "shortcuts", "register", "data", "files"]
        );
        assert_eq!(steps[4].label, "Setting DNS back to automatic");
        assert!(steps.iter().all(|s| !s.fatal));
        let bare = Facts::from_config(&json!({}));
        let steps = uninstall_steps(&UninstallOptions { purge: false, dns_reset: true }, &bare);
        let ids: Vec<_> = steps.iter().map(|s| s.id).collect();
        assert!(!ids.contains(&"firewall") && !ids.contains(&"data"));
        assert_eq!(steps.iter().find(|s| s.id == "dns").unwrap().label, "Releasing the DNS lock");
        assert!(UninstallOptions::default().purge);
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
