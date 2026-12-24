use super::reg;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL_WOW: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
const RUN_KEYS: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
];

const BROAD_NAMES: &[&str] = &[
    "program files",
    "program files (x86)",
    "programdata",
    "windows",
    "system32",
    "syswow64",
    "appdata",
    "local",
    "roaming",
    "locallow",
    "programs",
    "temp",
    "tmp",
    "users",
    "common files",
    "desktop",
    "downloads",
    "documents",
    "microsoft",
    "google",
    "mozilla",
    "packages",
    "windowsapps",
];

const BROAD_ENV: &[&str] = &[
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "SystemRoot",
    "windir",
    "LOCALAPPDATA",
    "APPDATA",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "PUBLIC",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
];

#[derive(Debug, Clone, Serialize)]
pub struct Program {
    pub key: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub install_location: String,
    pub display_icon: String,
    pub uninstall: Option<String>,
    pub quiet_uninstall: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StartupEntry {
    pub key: String,
    pub name: String,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Task {
    pub name: String,
    pub command: String,
}

pub fn user_hives() -> Vec<String> {
    let mut out = vec!["HKCU".to_string()];
    if crate::platform::service::in_service_mode() {
        out.extend(
            reg::subkeys("HKU")
                .into_iter()
                .filter(|s| s.starts_with("S-1-5-21-") && !s.ends_with("_Classes"))
                .map(|s| format!("HKU\\{s}")),
        );
    }
    out
}

pub fn uninstall_roots() -> Vec<String> {
    let mut out = vec![format!("HKLM\\{UNINSTALL}"), format!("HKLM\\{UNINSTALL_WOW}")];
    for hive in user_hives() {
        out.push(format!("{hive}\\{UNINSTALL}"));
        out.push(format!("{hive}\\{UNINSTALL_WOW}"));
    }
    out
}

pub fn run_roots() -> Vec<String> {
    let mut out: Vec<String> = RUN_KEYS.iter().map(|k| format!("HKLM\\{k}")).collect();
    for hive in user_hives() {
        out.extend(RUN_KEYS.iter().take(2).map(|k| format!("{hive}\\{k}")));
    }
    out
}

fn nonempty(map: &HashMap<String, String>, name: &str) -> Option<String> {
    map.get(&name.to_lowercase()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn read_programs(roots: &[String]) -> Vec<Program> {
    let mut out = Vec::new();
    for root in roots {
        for sub in reg::subkeys(root) {
            let key = format!("{root}\\{sub}");
            let values: HashMap<String, String> =
                reg::string_values(&key).into_iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
            let Some(name) = nonempty(&values, "DisplayName") else { continue };
            if reg::get_dword(&key, "SystemComponent") == Some(1) || nonempty(&values, "ParentKeyName").is_some() {
                continue;
            }
            out.push(Program {
                key,
                name,
                publisher: nonempty(&values, "Publisher").unwrap_or_default(),
                version: nonempty(&values, "DisplayVersion").unwrap_or_default(),
                install_location: nonempty(&values, "InstallLocation").unwrap_or_default(),
                display_icon: nonempty(&values, "DisplayIcon").unwrap_or_default(),
                uninstall: nonempty(&values, "UninstallString"),
                quiet_uninstall: nonempty(&values, "QuietUninstallString"),
            });
        }
    }
    out
}

pub fn read_startup(roots: &[String]) -> Vec<StartupEntry> {
    let mut out = Vec::new();
    for key in roots {
        for (name, command) in reg::string_values(key) {
            if !command.trim().is_empty() {
                out.push(StartupEntry { key: key.clone(), name, command });
            }
        }
    }
    out
}

pub fn split_command(cmd: &str) -> Option<(String, String)> {
    let cmd = reg::expand_env(cmd.trim());
    if cmd.is_empty() {
        return None;
    }
    if let Some(rest) = cmd.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some((rest[..end].to_string(), rest[end + 1..].trim().to_string()));
    }
    let lower = cmd.to_ascii_lowercase();
    let mut search = 0;
    while let Some(i) = lower[search..].find(".exe") {
        let end = search + i + 4;
        if end == cmd.len() || cmd[end..].starts_with(char::is_whitespace) {
            return Some((cmd[..end].to_string(), cmd[end..].trim().to_string()));
        }
        search = end;
    }
    match cmd.split_once(char::is_whitespace) {
        Some((exe, args)) => Some((exe.to_string(), args.trim().to_string())),
        None => Some((cmd, String::new())),
    }
}

fn strip_icon_index(icon: &str) -> &str {
    let icon = icon.trim().trim_matches('"');
    match icon.rsplit_once(',') {
        Some((path, idx)) if idx.trim().trim_start_matches('-').chars().all(|c| c.is_ascii_digit()) => path,
        _ => icon,
    }
}

fn clean_dir(raw: &str) -> Option<PathBuf> {
    let text = reg::expand_env(raw.trim().trim_matches('"')).trim_end_matches(['\\', '/']).to_string();
    (!text.is_empty()).then(|| PathBuf::from(text))
}

pub fn install_dir(p: &Program) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(d) = clean_dir(&p.install_location) {
        candidates.push(d);
    }
    if !p.display_icon.is_empty() {
        if let Some(parent) =
            clean_dir(strip_icon_index(&p.display_icon)).and_then(|f| f.parent().map(Path::to_path_buf))
        {
            candidates.push(parent);
        }
    }
    for cmd in [&p.uninstall, &p.quiet_uninstall].into_iter().flatten() {
        if let Some((exe, _)) = split_command(cmd) {
            let lower = exe.to_lowercase();
            if lower.ends_with("msiexec.exe") || lower == "msiexec" || lower.ends_with("rundll32.exe") {
                continue;
            }
            if let Some(parent) = Path::new(&exe).parent().filter(|p| !p.as_os_str().is_empty()) {
                candidates.push(parent.to_path_buf());
            }
        }
    }
    candidates.into_iter().find(|d| specific_dir(d))
}

fn lower_str(p: &Path) -> String {
    p.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

pub fn specific_dir(dir: &Path) -> bool {
    if !dir.is_absolute() {
        return false;
    }
    let normals: Vec<String> = dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect();
    if normals.len() < 2 {
        return false;
    }
    let last = normals.last().map(String::as_str).unwrap_or_default();
    if BROAD_NAMES.contains(&last) || normals.iter().any(|n| n == "..") {
        return false;
    }
    if normals.first().is_some_and(|f| f == "users") && normals.len() < 4 {
        return false;
    }
    let me = lower_str(dir);
    for var in BROAD_ENV {
        if let Ok(v) = std::env::var(var) {
            let broad = lower_str(Path::new(&v));
            if !broad.is_empty() && (broad == me || broad.starts_with(&format!("{me}\\"))) {
                return false;
            }
        }
    }
    true
}

pub fn points_into(command: &str, dir: &Path) -> bool {
    let text = reg::expand_env(command).replace('/', "\\").to_lowercase();
    let dir = format!("{}\\", lower_str(dir));
    text.contains(&dir)
}

pub fn in_appdata(dir: &Path) -> bool {
    lower_str(dir).contains("\\appdata\\")
}

pub fn launches_browser_with_url(command: &str) -> bool {
    let lower = command.to_lowercase();
    let browser = ["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe", "vivaldi.exe"]
        .iter()
        .any(|b| lower.contains(b));
    browser && (lower.contains("http://") || lower.contains("https://"))
}

fn unescape_xml(text: &str) -> String {
    text.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = text.find(open)? + open.len();
    let end = text[start..].find(close)? + start;
    Some(&text[start..end])
}

pub fn parse_task_xml(text: &str) -> Vec<Task> {
    let mut out: Vec<Task> = Vec::new();
    let mut known: HashSet<String> = HashSet::new();
    for chunk in text.split("<!--").skip(1) {
        let Some((name, body)) = chunk.split_once("-->") else { continue };
        let name = name.trim();
        if !name.starts_with('\\') {
            continue;
        }
        let mut rest = body;
        while let Some(exec) = between(rest, "<Exec>", "</Exec>") {
            let command = between(exec, "<Command>", "</Command>").map(unescape_xml).unwrap_or_default();
            let args = between(exec, "<Arguments>", "</Arguments>").map(unescape_xml).unwrap_or_default();
            let command = command.trim();
            if !command.is_empty() {
                let quoted = if command.contains(' ') && !command.starts_with('"') {
                    format!("\"{command}\"")
                } else {
                    command.to_string()
                };
                let full = if args.trim().is_empty() { quoted } else { format!("{quoted} {}", args.trim()) };
                let task = Task { name: name.to_string(), command: full };
                if known.insert(format!("{}\n{}", task.name, task.command)) {
                    out.push(task);
                }
            }
            let consumed = exec.as_ptr() as usize - rest.as_ptr() as usize + exec.len() + "</Exec>".len();
            rest = &rest[consumed..];
        }
    }
    out
}

#[cfg(windows)]
pub fn read_tasks() -> Vec<Task> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(30);
    let child = Command::new("schtasks")
        .args(["/Query", "/XML", "ONE"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            log::debug!("schtasks not available: {e}");
            return vec![];
        }
    };
    let Some(mut stdout) = child.stdout.take() else { return vec![] };
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + LIMIT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            _ => {
                log::debug!("schtasks took too long; skipping scheduled tasks");
                let _ = child.kill();
                let _ = child.wait();
                return vec![];
            }
        }
    }
    let bytes = reader.join().unwrap_or_default();
    parse_task_xml(&String::from_utf8_lossy(&bytes))
}

#[cfg(not(windows))]
pub fn read_tasks() -> Vec<Task> {
    vec![]
}

#[cfg(windows)]
pub fn is_signed(path: &Path) -> bool {
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };
    if !path.is_file() {
        return false;
    }
    let w: Vec<u16> = path.as_os_str().to_string_lossy().encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: w.as_ptr(),
            hFile: std::ptr::null_mut(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous = WINTRUST_DATA_0 { pFile: &mut file };
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let rc = WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut WINTRUST_DATA as *mut _);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut WINTRUST_DATA as *mut _);
        rc == 0
    }
}

#[cfg(not(windows))]
pub fn is_signed(_path: &Path) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_command_lines() {
        assert_eq!(
            split_command(r#""C:\Program Files\Foo Bar\uninst.exe" /S"#),
            Some((r"C:\Program Files\Foo Bar\uninst.exe".into(), "/S".into()))
        );
        assert_eq!(
            split_command(r"C:\Program Files\Foo Bar\uninst.exe /S /x"),
            Some((r"C:\Program Files\Foo Bar\uninst.exe".into(), "/S /x".into()))
        );
        assert_eq!(split_command("MsiExec.exe /X{ABC}"), Some(("MsiExec.exe".into(), "/X{ABC}".into())));
        assert_eq!(split_command("   "), None);
    }

    #[test]
    fn broad_folders_are_never_install_dirs() {
        if !cfg!(windows) {
            return;
        }
        for d in [
            r"C:\",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\Windows\System32",
            r"C:\Users",
            r"C:\Users\someone",
            r"C:\Users\someone\AppData\Local",
            r"C:\Users\someone\AppData\Local\Programs",
            r"C:\ProgramData",
            r"relative\dir",
        ] {
            assert!(!specific_dir(Path::new(d)), "{d} must not count as an install folder");
        }
        assert!(specific_dir(Path::new(r"C:\Program Files\SomeToolbar")));
        assert!(specific_dir(Path::new(r"C:\Users\someone\AppData\Roaming\Junk Search")));
    }

    #[test]
    fn install_dir_falls_back_to_icon_and_uninstaller() {
        if !cfg!(windows) {
            return;
        }
        let mut p = Program {
            key: "HKCU\\x".into(),
            name: "X".into(),
            publisher: String::new(),
            version: String::new(),
            install_location: String::new(),
            display_icon: r#""C:\Program Files\Junk\junk.exe",0"#.into(),
            uninstall: Some(r#""C:\Program Files\Junk2\un.exe""#.into()),
            quiet_uninstall: None,
        };
        assert_eq!(install_dir(&p), Some(PathBuf::from(r"C:\Program Files\Junk")));
        p.display_icon.clear();
        assert_eq!(install_dir(&p), Some(PathBuf::from(r"C:\Program Files\Junk2")));
        p.uninstall = Some("MsiExec.exe /X{1}".into());
        assert_eq!(install_dir(&p), None);
        p.install_location = r"C:\Program Files\".into();
        assert_eq!(install_dir(&p), None);
    }

    #[test]
    fn matches_commands_inside_a_folder_only() {
        let dir = Path::new(r"C:\Program Files\Junk");
        assert!(points_into(r#""C:\Program Files\Junk\junk.exe" /tray"#, dir));
        assert!(points_into(r"rundll32 c:/program files/junk/x.dll,Run", dir));
        assert!(!points_into(r#""C:\Program Files\Junkyard\a.exe""#, dir));
        assert!(launches_browser_with_url(r#""C:\chrome.exe" https://junk.example"#));
        assert!(!launches_browser_with_url(r#""C:\chrome.exe" --no-startup-window"#));
    }

    #[test]
    fn parses_task_xml() {
        let text = "<?xml version=\"1.0\"?>\n<Tasks>\n<!-- \\Junk Updater -->\n<Task><Actions Context=\"Author\"><Exec><Command>C:\\Program Files\\Junk\\up.exe</Command><Arguments>/run &amp; /q</Arguments></Exec></Actions></Task>\n<!-- \\Microsoft\\Thing -->\n<Task><Actions><ComHandler><ClassId>{1}</ClassId></ComHandler></Actions></Task>\n<!-- \\Two -->\n<Task><Actions><Exec><Command>\"C:\\a.exe\"</Command></Exec><Exec><Command>b.exe</Command></Exec></Actions></Task>\n</Tasks>";
        let tasks = parse_task_xml(text);
        assert_eq!(
            tasks,
            vec![
                Task { name: "\\Junk Updater".into(), command: "\"C:\\Program Files\\Junk\\up.exe\" /run & /q".into() },
                Task { name: "\\Two".into(), command: "\"C:\\a.exe\"".into() },
                Task { name: "\\Two".into(), command: "b.exe".into() },
            ]
        );
    }
}
