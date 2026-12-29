use super::PersistenceConfig;
use crate::protection::usb::lnk;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Run,
    Winlogon,
    Ifeo,
    Service,
    Task,
    StartupFolder,
}

impl Category {
    pub const ALL: [Category; 6] =
        [Category::Run, Category::Winlogon, Category::Ifeo, Category::Service, Category::Task, Category::StartupFolder];

    pub fn label(self) -> &'static str {
        match self {
            Category::Run => "Run key",
            Category::Winlogon => "Winlogon",
            Category::Ifeo => "Image File Execution Options",
            Category::Service => "service",
            Category::Task => "scheduled task",
            Category::StartupFolder => "Startup folder",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Category::Run => "run",
            Category::Winlogon => "winlogon",
            Category::Ifeo => "ifeo",
            Category::Service => "service",
            Category::Task => "task",
            Category::StartupFolder => "startup-folder",
        }
    }

    pub fn parse(s: &str) -> Option<Category> {
        Category::ALL.into_iter().find(|c| c.key().eq_ignore_ascii_case(s) || c.label().eq_ignore_ascii_case(s))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub category: Category,
    pub location: String,
    pub name: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dll: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<u32>,
}

impl Entry {
    pub fn new(category: Category, location: &str, name: &str, command: &str) -> Self {
        Entry {
            category,
            location: location.to_string(),
            name: name.to_string(),
            command: command.to_string(),
            dll: None,
            start: None,
        }
    }

    pub fn id(&self) -> String {
        format!("{}|{}|{}", self.category.key(), self.location, self.name).to_lowercase()
    }

    pub fn fingerprint(&self) -> String {
        format!("{}|{}", self.command, self.dll.as_deref().unwrap_or("")).to_lowercase()
    }

    pub fn display_name(&self) -> String {
        match self.category {
            Category::Service => format!("service {}", self.name),
            Category::Ifeo => {
                let exe = self.location.rsplit('\\').next().unwrap_or(&self.location);
                format!("debugger for {exe}")
            }
            Category::Winlogon => format!("Winlogon {}", self.name),
            _ => self.name.clone(),
        }
    }

    pub fn commands(&self) -> Vec<String> {
        if let Some(dll) = &self.dll {
            return vec![dll.clone()];
        }
        if self.category == Category::Winlogon && self.name.eq_ignore_ascii_case("Userinit") {
            return self.command.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
        }
        vec![self.command.clone()]
    }

    pub fn file(&self) -> Option<PathBuf> {
        (self.category == Category::StartupFolder).then(|| Path::new(&self.location).join(&self.name))
    }
}

#[derive(Debug, Default)]
pub struct Collected {
    pub entries: Vec<Entry>,
    pub unreadable: BTreeSet<Category>,
}

pub const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
pub const IFEO: [&str; 2] = [
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
];
pub const SERVICES: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";
pub const TASK_TREE: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";
const STARTUP: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";
const COMMON_STARTUP: &str = r"Microsoft\Windows\Start Menu\Programs\StartUp";

pub fn tasks_dir() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    Path::new(&root).join("System32").join("Tasks")
}

pub fn running_as_system() -> bool {
    std::env::var("USERPROFILE").is_ok_and(|p| p.to_ascii_lowercase().contains("systemprofile"))
}

#[derive(Debug, Clone)]
pub struct UserScope {
    pub hive: String,
    pub profile: Option<PathBuf>,
}

#[cfg(windows)]
pub fn user_scopes() -> Vec<UserScope> {
    use super::reg;
    use windows_sys::Win32::System::Registry::KEY_READ;
    if !running_as_system() {
        return vec![UserScope { hive: "HKCU".into(), profile: dirs::home_dir() }];
    }
    let Some(users) = reg::open("HKU", KEY_READ) else { return vec![] };
    let profiles = reg::open(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", KEY_READ);
    users
        .subkeys()
        .into_iter()
        .filter(|sid| sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes"))
        .map(|sid| {
            let profile = profiles
                .as_ref()
                .and_then(|p| p.subkey(&sid))
                .and_then(|k| k.value("ProfileImagePath"))
                .and_then(|v| v.text().map(PathBuf::from));
            UserScope { hive: format!(r"HKU\{sid}"), profile }
        })
        .collect()
}

#[cfg(not(windows))]
pub fn user_scopes() -> Vec<UserScope> {
    vec![UserScope { hive: "HKCU".into(), profile: dirs::home_dir() }]
}

pub fn registry_keys(cfg: &PersistenceConfig, scopes: &[UserScope]) -> Vec<String> {
    let mut out = Vec::new();
    for key in &cfg.registry_keys {
        let upper = key.to_ascii_uppercase();
        let rest = upper
            .strip_prefix(r"HKCU\")
            .or_else(|| upper.strip_prefix(r"HKEY_CURRENT_USER\"))
            .map(|_| key.split_once('\\').map(|(_, r)| r).unwrap_or(""));
        match rest {
            Some(rest) => {
                for s in scopes {
                    out.push(format!(r"{}\{rest}", s.hive));
                }
            }
            None => out.push(key.clone()),
        }
    }
    out.dedup();
    out
}

pub fn startup_folders(cfg: &PersistenceConfig, scopes: &[UserScope]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if cfg.watch_startup_folders {
        for s in scopes {
            if let Some(p) = &s.profile {
                out.push(p.join("AppData").join("Roaming").join(STARTUP));
            }
        }
        let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        out.push(Path::new(&program_data).join(COMMON_STARTUP));
    }
    out.extend(cfg.extra_folders.iter().cloned());
    out
}

pub fn enabled(cfg: &PersistenceConfig, c: Category) -> bool {
    match c {
        Category::Run => !cfg.registry_keys.is_empty(),
        Category::Winlogon => cfg.watch_winlogon,
        Category::Ifeo => cfg.watch_ifeo,
        Category::Service => cfg.watch_services,
        Category::Task => cfg.watch_tasks,
        Category::StartupFolder => cfg.watch_startup_folders || !cfg.extra_folders.is_empty(),
    }
}

pub fn collect(cfg: &PersistenceConfig, cats: &[Category]) -> Collected {
    let scopes = user_scopes();
    let mut out = Collected::default();
    for &c in cats {
        if !enabled(cfg, c) {
            continue;
        }
        match c {
            Category::Run => win::run_keys(&registry_keys(cfg, &scopes), &mut out),
            Category::Winlogon => win::winlogon(&scopes, &mut out),
            Category::Ifeo => win::ifeo(&mut out),
            Category::Service => win::services(&mut out),
            Category::Task => tasks(&tasks_dir(), &mut out),
            Category::StartupFolder => {
                for dir in startup_folders(cfg, &scopes) {
                    folder(&dir, &mut out.entries);
                }
            }
        }
    }
    out
}

pub fn folder(dir: &Path, out: &mut Vec<Entry>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let location = dir.to_string_lossy();
    for e in rd.flatten() {
        let path = e.path();
        if !path.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let is_lnk = path.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk"));
        let command =
            if is_lnk { lnk::read(&path).map(|s| s.command_line()).filter(|c| !c.trim().is_empty()) } else { None }
                .unwrap_or_else(|| format!("\"{}\"", path.display()));
        out.push(Entry::new(Category::StartupFolder, &location, &name, &command));
    }
}

pub fn tasks(dir: &Path, out: &mut Collected) {
    if fs::read_dir(dir).is_err() {
        out.unreadable.insert(Category::Task);
        return;
    }
    for e in walkdir::WalkDir::new(dir).max_depth(12).into_iter().filter_map(Result::ok) {
        if !e.file_type().is_file() {
            continue;
        }
        let Ok(rel) = e.path().strip_prefix(dir) else { continue };
        let name = format!(r"\{}", rel.to_string_lossy());
        let Ok(data) = fs::read(e.path()) else { continue };
        let xml = decode_text(&data);
        let actions = task_actions(&xml);
        let location = dir.to_string_lossy();
        let many = actions.len() > 1;
        for (i, cmd) in actions.into_iter().enumerate() {
            let n = if many { format!("{name}#{}", i + 1) } else { name.clone() };
            out.entries.push(Entry::new(Category::Task, &location, &n, &cmd));
        }
    }
}

pub fn decode_text(data: &[u8]) -> String {
    if data.len() >= 2 && data[0] == 0xFF && data[1] == 0xFE {
        let units: Vec<u16> = data[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return String::from_utf16_lossy(&units);
    }
    let text = String::from_utf8_lossy(data);
    text.strip_prefix('\u{feff}').map(str::to_string).unwrap_or_else(|| text.into_owned())
}

fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

pub const COM_HANDLER: &str = "COM handler ";

pub fn handler_id(command: &str) -> Option<&str> {
    let id = command.strip_prefix(COM_HANDLER)?.trim();
    let inner = id.strip_prefix('{')?.strip_suffix('}')?;
    let parts: Vec<&str> = inner.split('-').collect();
    let sizes = [8, 4, 4, 4, 12];
    let fits = parts.len() == sizes.len()
        && parts.iter().zip(sizes).all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()));
    fits.then_some(id)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Handler {
    pub user: Option<String>,
    pub machine: Option<String>,
}

#[cfg(windows)]
pub fn handler(id: &str) -> Handler {
    use super::reg;
    use windows_sys::Win32::System::Registry::KEY_READ;
    let read = |classes: &str| {
        ["InprocServer32", "LocalServer32"].iter().find_map(|kind| {
            let key = reg::open(&format!(r"{classes}\CLSID\{id}\{kind}"), KEY_READ)?;
            key.value("")?.text().map(str::trim).filter(|t| !t.is_empty()).map(str::to_string)
        })
    };
    let user = user_scopes().iter().find_map(|s| read(&format!(r"{}\Software\Classes", s.hive)));
    Handler { user, machine: read(r"HKLM\SOFTWARE\Classes") }
}

#[cfg(not(windows))]
pub fn handler(_id: &str) -> Handler {
    Handler::default()
}

pub fn task_actions(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<Exec>") {
        let block_end = rest[pos..].find("</Exec>").map(|e| pos + e).unwrap_or(rest.len());
        let block = &rest[pos..block_end];
        if let Some(cmd) = tag(block, "Command") {
            let cmd = unescape(cmd.trim());
            let args = tag(block, "Arguments").map(|a| unescape(a.trim())).unwrap_or_default();
            let quoted = if cmd.contains(' ') && !cmd.starts_with('"') { format!("\"{cmd}\"") } else { cmd };
            out.push(if args.is_empty() { quoted } else { format!("{quoted} {args}") });
        }
        rest = &rest[block_end..];
        if rest.len() <= 7 {
            break;
        }
        rest = &rest[7..];
    }
    if out.is_empty() {
        if let Some(clsid) = tag(xml, "ClassId") {
            out.push(format!("{COM_HANDLER}{}", clsid.trim()));
        }
    }
    out
}

#[cfg(windows)]
mod win {
    use super::{Category, Collected, Entry, UserScope, IFEO, SERVICES, WINLOGON};
    use crate::protection::persistence::reg::{self, Value};
    use windows_sys::Win32::System::Registry::KEY_READ;

    const USER_SERVICE_INSTANCE: u32 = 0x80;

    pub fn run_keys(keys: &[String], out: &mut Collected) {
        for key in keys {
            let Some(k) = reg::open(key, KEY_READ) else { continue };
            for (name, value) in k.values() {
                if let Value::Text(cmd) = value {
                    if !cmd.trim().is_empty() {
                        let name = if name.is_empty() { "(Default)".to_string() } else { name };
                        out.entries.push(Entry::new(Category::Run, key, &name, &cmd));
                    }
                }
            }
        }
    }

    pub fn winlogon(scopes: &[UserScope], out: &mut Collected) {
        let mut keys = vec![format!(r"HKLM\{WINLOGON}")];
        keys.extend(scopes.iter().map(|s| format!(r"{}\{WINLOGON}", s.hive)));
        for key in keys {
            let Some(k) = reg::open(&key, KEY_READ) else { continue };
            for name in ["Shell", "Userinit", "Taskman", "AppSetup"] {
                if let Some(Value::Text(cmd)) = k.value(name) {
                    if !cmd.trim().is_empty() {
                        out.entries.push(Entry::new(Category::Winlogon, &key, name, &cmd));
                    }
                }
            }
        }
    }

    pub fn ifeo(out: &mut Collected) {
        for base in IFEO {
            let Some(k) = reg::open(base, KEY_READ) else { continue };
            for sub in k.subkeys() {
                let Some(s) = k.subkey(&sub) else { continue };
                if let Some(Value::Text(cmd)) = s.value("Debugger") {
                    if !cmd.trim().is_empty() {
                        out.entries.push(Entry::new(Category::Ifeo, &format!(r"{base}\{sub}"), "Debugger", &cmd));
                    }
                }
            }
        }
    }

    pub fn services(out: &mut Collected) {
        let Some(k) = reg::open(SERVICES, KEY_READ) else {
            out.unreadable.insert(Category::Service);
            return;
        };
        for name in k.subkeys() {
            let Some(s) = k.subkey(&name) else { continue };
            if matches!(s.value("Type"), Some(Value::Dword(t)) if t & USER_SERVICE_INSTANCE != 0) {
                continue;
            }
            let Some(Value::Text(image)) = s.value("ImagePath") else { continue };
            if image.trim().is_empty() {
                continue;
            }
            let mut e = Entry::new(Category::Service, SERVICES, &name, &image);
            e.start = match s.value("Start") {
                Some(Value::Dword(d)) => Some(d),
                _ => None,
            };
            if image.to_ascii_lowercase().contains("svchost.exe") {
                e.dll = s
                    .subkey("Parameters")
                    .and_then(|p| p.value("ServiceDll"))
                    .or_else(|| s.value("ServiceDll"))
                    .and_then(|v| v.text().map(str::to_string))
                    .filter(|d| !d.trim().is_empty());
            }
            out.entries.push(e);
        }
    }
}

#[cfg(not(windows))]
mod win {
    use super::{Collected, UserScope};
    pub fn run_keys(_keys: &[String], _out: &mut Collected) {}
    pub fn winlogon(_scopes: &[UserScope], _out: &mut Collected) {}
    pub fn ifeo(_out: &mut Collected) {}
    pub fn services(_out: &mut Collected) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scheduled_task_actions() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task><Actions Context="Author">
<Exec><Command>C:\Program Files\App\up date.exe</Command><Arguments>/c &quot;x&quot;</Arguments></Exec>
<Exec><Command>"C:\Tools\b.exe"</Command></Exec>
</Actions></Task>"#;
        let actions = task_actions(xml);
        assert_eq!(actions, vec![r#""C:\Program Files\App\up date.exe" /c "x""#, r#""C:\Tools\b.exe""#]);
        let com = r#"<Task><Actions><ComHandler><ClassId>{ABC}</ClassId></ComHandler></Actions></Task>"#;
        assert_eq!(task_actions(com), vec!["COM handler {ABC}"]);
        assert_eq!(handler_id("COM handler {ABC}"), None);
        let id = "{13709620-C279-11CE-A49E-444553540000}";
        assert_eq!(handler_id(&format!("COM handler {id}")), Some(id));
        for bad in [r"COM handler {13709620-C279-11CE-A49E-44455354\..\}", "COM handler 13709620", r"C:\a.exe {x}"] {
            assert_eq!(handler_id(bad), None, "{bad}");
        }
        #[cfg(windows)]
        {
            let found = handler(id);
            assert!(found.machine.is_some_and(|m| m.to_lowercase().ends_with("shell32.dll")));
            assert_eq!(found.user, None);
            assert_eq!(handler("{00000000-1111-2222-3333-444444444444}"), Handler::default());
        }
    }

    #[test]
    fn decodes_utf16_task_files() {
        let mut data = vec![0xFF, 0xFE];
        for u in "<Exec><Command>a.exe</Command></Exec>".encode_utf16() {
            data.extend(u.to_le_bytes());
        }
        assert_eq!(task_actions(&decode_text(&data)), vec!["a.exe"]);
    }

    #[test]
    fn reads_startup_folder_files_and_shortcuts() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("desktop.ini"), b"x").unwrap();
        fs::write(dir.path().join("run.bat"), b"echo").unwrap();
        fs::write(dir.path().join("app.lnk"), lnk::build::shortcut(r"C:\Tools\app.exe", "--tray")).unwrap();
        let mut out = Vec::new();
        folder(dir.path(), &mut out);
        out.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].command, r"C:\Tools\app.exe --tray");
        assert!(out[1].command.ends_with("run.bat\""));
        assert_eq!(out[1].file().unwrap(), dir.path().join("run.bat"));
    }

    #[test]
    fn expands_current_user_keys_per_scope() {
        let cfg = PersistenceConfig {
            registry_keys: vec![r"HKCU\Software\X\Run".into(), r"HKLM\Software\Y\Run".into()],
            ..Default::default()
        };
        let scopes = vec![
            UserScope { hive: r"HKU\S-1-5-21-1".into(), profile: None },
            UserScope { hive: r"HKU\S-1-5-21-2".into(), profile: None },
        ];
        assert_eq!(
            registry_keys(&cfg, &scopes),
            vec![r"HKU\S-1-5-21-1\Software\X\Run", r"HKU\S-1-5-21-2\Software\X\Run", r"HKLM\Software\Y\Run"]
        );
    }

    #[test]
    fn identity_and_fingerprint() {
        let a = Entry::new(Category::Run, r"HKCU\Run", "App", "a.exe");
        let mut b = a.clone();
        b.command = "b.exe".into();
        assert_eq!(a.id(), b.id());
        assert_ne!(a.fingerprint(), b.fingerprint());
        let w = Entry::new(Category::Winlogon, "HKLM", "Userinit", r"C:\Windows\system32\userinit.exe, evil.exe");
        assert_eq!(w.commands().len(), 2);
        assert_eq!(Category::parse("startup-folder"), Some(Category::StartupFolder));
    }
}
