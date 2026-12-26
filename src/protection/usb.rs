pub mod drives;
pub mod lnk;

use crate::alerts;
use crate::config::{Config, Home};
use crate::detection::scanner::{Scanner, Verdict};
use crate::platform::perf::GameDetector;
use crate::protection::persistence::cmdline::split_args;
use crate::protection::persistence::trust::{self, Signature};
use crate::protection::quarantine::Quarantine;
use crate::util::{read_json, write_json_atomic};
use anyhow::Result;
use drives::{Drive, HIDDEN, SYSTEM};
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};

pub const ALERT_KIND: &str = "usb";
const MAX_RECORDS: usize = 20;
const MAX_ALERT_LINES: usize = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UsbConfig {
    pub enabled: bool,
    pub scan_on_insert: bool,
    pub include_external_disks: bool,
    pub repair: bool,
    pub poll_secs: u64,
    pub max_files: usize,
    pub max_total_mb: u64,
    pub max_depth: usize,
    pub rescan_hours: u64,
}

impl Default for UsbConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            scan_on_insert: true,
            include_external_disks: true,
            repair: true,
            poll_secs: 2,
            max_files: 20_000,
            max_total_mb: 1024,
            max_depth: 12,
            rescan_hours: 24,
        }
    }
}

const PROGRAM_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "hta", "cpl", "msi",
    "jar", "lnk", "dll",
];
const SCAN_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "hta", "cpl", "msi",
    "jar", "lnk", "dll", "inf", "sys", "doc", "docm", "dotm", "xls", "xlsm", "xlsb", "ppt", "pptm", "apk", "apks",
    "xapk", "zip", "rar", "7z", "iso", "py", "sh",
];
const DOCUMENT_EXT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4",
    "avi", "mkv", "zip", "rar",
];
const LAUNCHERS: &[&str] = &[
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "powershell.exe",
    "pwsh.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "conhost.exe",
    "msiexec.exe",
];
const WINDOWS_MEDIA: &[&str] = &[
    r"setup.exe",
    r"sources\setup.exe",
    r"sources\setuperror.exe",
    r"x64\setup.exe",
    r"x64\sources\setup.exe",
    r"x64\sources\setuperror.exe",
    r"x86\setup.exe",
    r"x86\sources\setup.exe",
    r"x86\sources\setuperror.exe",
];
const MAX_LAUNCHES: usize = 16;
const WINDOWS_MEDIA_ARGS: &[&str] = &["x64", "x86", "amd64", "arm64"];
const SYSTEM_DIRS: &[&str] =
    &["system volume information", "$recycle.bin", ".trashes", ".spotlight-v100", ".fseventsd", ".temporaryitems"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Autorun,
    Shortcut,
    Payload,
    Disguised,
    HiddenProgram,
    Malware,
    Suspicious,
}

impl Kind {
    pub fn is_threat(self) -> bool {
        self != Kind::Suspicious
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Autorun => "autorun.inf launcher",
            Kind::Shortcut => "shortcut virus",
            Kind::Payload => "USB worm payload",
            Kind::Disguised => "disguised program",
            Kind::HiddenProgram => "hidden program",
            Kind::Malware => "malware",
            Kind::Suspicious => "suspicious file",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub path: PathBuf,
    pub kind: Kind,
    pub detail: String,
    pub action: Option<String>,
    pub quarantine_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub root: PathBuf,
    pub name: String,
    pub files: usize,
    pub bytes: u64,
    pub truncated: bool,
    pub aborted: bool,
    pub shortcut_virus: bool,
    pub findings: Vec<Finding>,
    pub removed: usize,
    pub restored: Vec<PathBuf>,
}

impl Report {
    pub fn threats(&self) -> usize {
        self.findings.iter().filter(|f| f.kind.is_threat()).count()
    }

    pub fn suspicious(&self) -> usize {
        self.findings.len() - self.threats()
    }

    pub fn summary(&self) -> String {
        let plural = |n: usize, one: &str, many: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {many}") };
        let threats = self.threats();
        let mut parts = Vec::new();
        if self.removed > 0 {
            parts.push(plural(self.removed, "threat removed", "threats removed"));
        }
        if threats > self.removed {
            let left = threats - self.removed;
            parts.push(if self.removed == 0 {
                plural(left, "threat found", "threats found")
            } else {
                plural(left, "threat could not be removed", "threats could not be removed")
            });
        }
        if !self.restored.is_empty() {
            parts.push(plural(self.restored.len(), "hidden folder restored", "hidden folders restored"));
        }
        if self.suspicious() > 0 {
            parts.push(plural(self.suspicious(), "suspicious file", "suspicious files"));
        }
        if parts.is_empty() {
            parts.push(format!("no threats found ({} files)", self.files));
        }
        let mut s = format!("{} scanned: {}", self.name, parts.join(", "));
        if self.aborted {
            s.push_str(" (scan stopped early)");
        } else if self.truncated {
            s.push_str(" (scan limit reached)");
        }
        s
    }

    pub fn level(&self) -> &'static str {
        if self.threats() > 0 {
            "critical"
        } else if self.suspicious() > 0 {
            "warning"
        } else {
            "info"
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub quarantine: bool,
    pub repair: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanRecord {
    pub time: String,
    pub drive: String,
    pub label: String,
    pub serial: Option<u32>,
    pub files: usize,
    pub threats: usize,
    pub removed: usize,
    pub folders_restored: usize,
    pub truncated: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub scans: Vec<ScanRecord>,
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path("usb-state.json")
}

impl State {
    pub fn load(home: &Home) -> Self {
        read_json(&state_path(home)).unwrap_or_default()
    }

    pub fn record(home: &Home, report: &Report, serial: Option<u32>, label: &str) {
        let mut s = Self::load(home);
        s.scans.push(ScanRecord {
            time: crate::util::now(),
            drive: report.name.clone(),
            label: label.to_string(),
            serial,
            files: report.files,
            threats: report.threats(),
            removed: report.removed,
            folders_restored: report.restored.len(),
            truncated: report.truncated,
            summary: report.summary(),
        });
        let extra = s.scans.len().saturating_sub(MAX_RECORDS);
        s.scans.drain(..extra);
        if let Err(e) = write_json_atomic(&state_path(home), &s) {
            debug!("usb: could not save state: {e:#}");
        }
    }

    pub fn recently_scanned(&self, serial: u32, hours: u64) -> bool {
        let cutoff = chrono::Local::now().naive_local() - chrono::Duration::hours(hours as i64);
        self.scans.iter().any(|r| {
            r.serial == Some(serial)
                && chrono::NaiveDateTime::parse_from_str(&r.time, "%Y-%m-%d %H:%M:%S").is_ok_and(|t| t >= cutoff)
        })
    }
}

fn ext_of(path: &Path) -> String {
    path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

fn is_program(path: &Path) -> bool {
    PROGRAM_EXT.contains(&ext_of(path).as_str())
}

fn lower_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default()
}

pub fn disguised(path: &Path) -> Option<String> {
    let ext = ext_of(path);
    if !PROGRAM_EXT.contains(&ext.as_str()) || ext == "lnk" {
        return None;
    }
    let name = lower_name(path);
    let stem = name.strip_suffix(&format!(".{ext}")).unwrap_or(&name).trim_end().to_string();
    if let Some((_, inner)) = stem.rsplit_once('.') {
        if DOCUMENT_EXT.contains(&inner) {
            return Some(format!("program disguised as a .{inner} file"));
        }
    }
    if ["new folder", "nueva carpeta", "neuer ordner", "nouveau dossier"].contains(&stem.as_str()) {
        return Some("program named like a folder".into());
    }
    if let Some(parent) = path.parent() {
        let original = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let stem_original = original.rsplit_once('.').map(|(s, _)| s.trim_end()).unwrap_or(&original);
        if !stem_original.is_empty() && parent.join(stem_original).is_dir() {
            return Some(format!("program named like the folder \"{stem_original}\""));
        }
    }
    None
}

fn on_drive(target: &str, root: &Path) -> bool {
    let t = target.to_lowercase();
    let r = root.to_string_lossy().to_lowercase();
    let r = r.trim_end_matches('\\');
    t.starts_with(&format!("{r}\\")) || !(t.contains(':') || t.starts_with("\\\\") || t.starts_with('%'))
}

fn clean_token(token: &str) -> String {
    let t = token.trim().trim_matches('"');
    let t = t.split(',').next().unwrap_or(t);
    let t = t.strip_prefix(".\\").unwrap_or(t);
    let t = t.strip_prefix("%~dp0").unwrap_or(t);
    let t = t.strip_prefix("%cd%\\").unwrap_or(t);
    t.trim_start_matches('\\').to_string()
}

pub fn payloads(shortcut: &lnk::Shortcut, root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push = |p: PathBuf| {
        if p.is_file() && !out.contains(&p) {
            out.push(p);
        }
    };
    for t in [shortcut.target.as_deref(), shortcut.relative_path.as_deref()].into_iter().flatten() {
        if on_drive(t, root) {
            let p = Path::new(t);
            push(if p.is_absolute() { p.to_path_buf() } else { root.join(clean_token(t)) });
        }
    }
    for part in shortcut.arguments.split(['&', '|']) {
        for token in split_args(part) {
            let token = clean_token(&token);
            if token.is_empty() || token.starts_with('/') || token.contains("://") {
                continue;
            }
            let p = Path::new(&token);
            if p.is_absolute() {
                if on_drive(&token, root) {
                    push(p.to_path_buf());
                }
            } else {
                push(root.join(p));
            }
        }
    }
    out
}

fn hidden_on_drive(path: &Path, root: &Path) -> bool {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p == root || !p.starts_with(root) {
            return false;
        }
        if drives::attributes(p) & HIDDEN != 0 {
            return true;
        }
        cur = p.parent();
    }
    false
}

pub fn shortcut_threat(shortcut: &lnk::Shortcut, root: &Path, link: &Path) -> Option<String> {
    let name = shortcut.target_name();
    if LAUNCHERS.contains(&name.as_str()) {
        let args: String = shortcut.arguments.chars().take(120).collect();
        return Some(format!("shortcut runs {name} {args}").trim_end().to_string());
    }
    let target = shortcut.target.as_deref().or(shortcut.relative_path.as_deref())?;
    if !(on_drive(target, root) && is_program(Path::new(target)) && !target.to_lowercase().ends_with(".lnk")) {
        return None;
    }
    let t = Path::new(target);
    let full = if t.is_absolute() { t.to_path_buf() } else { root.join(clean_token(target)) };
    let named_like_hidden_folder = link
        .file_stem()
        .map(|stem| root.join(stem))
        .is_some_and(|d| d.is_dir() && drives::attributes(&d) & HIDDEN != 0);
    (named_like_hidden_folder || hidden_on_drive(&full, root))
        .then(|| format!("shortcut runs a hidden program stored on the drive ({target})"))
}

pub fn autorun_launches(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut in_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let name = line.to_ascii_lowercase();
            in_section = name.starts_with("[autorun]") || name.starts_with("[autorun.");
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        let launches =
            key == "open" || key == "shellexecute" || (key.starts_with("shell\\") && key.ends_with("\\command"));
        if launches && !value.is_empty() && !out.iter().any(|v| v == value) {
            out.push(value.to_string());
        }
    }
    out
}

fn read_text(path: &Path, cap: u64) -> String {
    let mut data = Vec::new();
    if let Ok(f) = fs::File::open(path) {
        let _ = f.take(cap).read_to_end(&mut data);
    }
    crate::protection::persistence::sources::decode_text(&data)
}

fn starts_with_mz(path: &Path) -> bool {
    let mut head = [0u8; 2];
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok() && &head == b"MZ"
}

#[derive(Debug, Default)]
struct Plan {
    findings: Vec<Finding>,
    seen: HashSet<PathBuf>,
    victims: HashSet<String>,
    notes: Vec<(PathBuf, String)>,
}

impl Plan {
    fn add(&mut self, path: PathBuf, kind: Kind, detail: String) {
        if self.seen.insert(path.clone()) {
            self.findings.push(Finding { path, kind, detail, action: None, quarantine_id: None });
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Launch {
    WindowsSetup,
    MissingSetup,
    Signed(String),
    Threat,
}

fn has_neighbour(dir: &Path, wanted: &dyn Fn(&Path) -> bool) -> bool {
    fs::read_dir(dir).is_ok_and(|rd| rd.flatten().any(|e| wanted(&e.path())))
}

fn names_a_file(arg: &str, places: [&Path; 2]) -> bool {
    let bare = arg.trim_start_matches(['/', '-', '@']);
    let value = bare.split_once(['=', ':']).map_or(bare, |(_, v)| v);
    [arg, bare, value]
        .iter()
        .map(|t| clean_token(t))
        .any(|t| !t.is_empty() && places.iter().any(|p| p.join(&t).is_file()))
}

fn judge_launch(root: &Path, cmd: &str, verify: &dyn Fn(&Path) -> Signature) -> Launch {
    let args = split_args(cmd);
    let Some((first, rest)) = args.split_first() else { return Launch::Threat };
    let rel = first.replace('/', "\\").to_lowercase();
    let rel = rel.trim_start_matches(".\\").trim_start_matches('\\');
    let odd = rel.contains([':', '%', '*', '?']) || rel.split('\\').any(|p| p.is_empty() || p == "..");
    if odd || !rel.ends_with(".exe") {
        return Launch::Threat;
    }
    let program = rel.split('\\').fold(root.to_path_buf(), |p, part| p.join(part));
    let media = WINDOWS_MEDIA.contains(&rel)
        && rest.iter().all(|a| WINDOWS_MEDIA_ARGS.contains(&a.to_ascii_lowercase().as_str()));
    if !program.is_file() {
        return if media { Launch::MissingSetup } else { Launch::Threat };
    }
    let dir = program.parent().unwrap_or(root);
    if hidden_on_drive(&program, root)
        || has_neighbour(dir, &|p| is_program(p) && drives::attributes(p) & HIDDEN != 0)
        || rest.iter().any(|a| names_a_file(a, [root, dir]))
    {
        return Launch::Threat;
    }
    let Signature::Signed { signer, .. } = verify(&program) else { return Launch::Threat };
    let microsoft = signer.to_lowercase().starts_with("microsoft ");
    match (microsoft, media) {
        (true, true) if dir == root && has_neighbour(root, &|p| ext_of(p) == "dll") => Launch::Signed(signer),
        (true, true) => Launch::WindowsSetup,
        (true, false) => Launch::Threat,
        (false, _) if signer.trim().is_empty() => Launch::Threat,
        (false, _) => Launch::Signed(signer),
    }
}

fn inspect_autorun(root: &Path, path: &Path, plan: &mut Plan, verify: &dyn Fn(&Path) -> Signature) {
    let launches = autorun_launches(&read_text(path, 64 * 1024));
    let too_many = launches.len() > MAX_LAUNCHES;
    let judged: Vec<(String, Launch)> = launches
        .into_iter()
        .take(MAX_LAUNCHES)
        .map(|cmd| {
            let verdict = if too_many { Launch::Threat } else { judge_launch(root, &cmd, verify) };
            (cmd, verdict)
        })
        .collect();
    let windows = judged.iter().any(|(_, l)| *l == Launch::WindowsSetup);
    for (cmd, verdict) in &judged {
        let bad = *verdict == Launch::Threat || (*verdict == Launch::MissingSetup && !windows);
        if !bad {
            continue;
        }
        plan.add(path.to_path_buf(), Kind::Autorun, format!("autorun.inf launches {cmd}"));
        for c in split_args(cmd) {
            let c = clean_token(&c);
            if c.is_empty() || c.contains(':') {
                continue;
            }
            let p = root.join(&c);
            if p.is_file() {
                plan.add(p, Kind::Payload, "program started by autorun.inf".into());
            }
        }
    }
    if let Some((cmd, signer)) = judged.iter().find_map(|(cmd, l)| match l {
        Launch::Signed(signer) => Some((cmd, signer)),
        _ => None,
    }) {
        let note =
            format!("autorun.inf starts {cmd}, a program signed by {signer}; open it only if you trust this drive");
        plan.notes.push((path.to_path_buf(), note));
    }
}

fn inspect_root(root: &Path, plan: &mut Plan, verify: &dyn Fn(&Path) -> Signature) {
    let Ok(rd) = fs::read_dir(root) else { return };
    for e in rd.flatten() {
        let path = e.path();
        let name = lower_name(&path);
        let Ok(ft) = e.file_type() else { continue };
        if !ft.is_file() {
            continue;
        }
        if name == "autorun.inf" {
            inspect_autorun(root, &path, plan, verify);
            continue;
        }
        if ext_of(&path) == "lnk" {
            let Some(s) = lnk::read(&path) else { continue };
            if let Some(why) = shortcut_threat(&s, root, &path) {
                let stem = path.file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
                plan.victims.insert(stem);
                plan.add(path.clone(), Kind::Shortcut, why);
                for p in payloads(&s, root) {
                    plan.add(p, Kind::Payload, format!("started by the shortcut {}", lower_name(&path)));
                }
            }
            continue;
        }
        let attrs = drives::attributes(&path);
        if attrs & HIDDEN != 0 && is_program(&path) {
            plan.add(path.clone(), Kind::HiddenProgram, "hidden program at the root of the drive".into());
        }
    }
}

fn hidden_folders(root: &Path, victims: &HashSet<String>) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(root) else { return vec![] };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let path = e.path();
        if !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let name = lower_name(&path);
        if SYSTEM_DIRS.contains(&name.as_str()) {
            continue;
        }
        let a = drives::attributes(&path);
        let hidden_system = a & HIDDEN != 0 && a & SYSTEM != 0;
        let victim = a & HIDDEN != 0 && victims.contains(&name);
        if hidden_system || victim {
            out.push(path);
        }
    }
    out.sort();
    out
}

fn skip_dir(path: &Path) -> bool {
    let n = lower_name(path);
    n == "system volume information" || n == "$recycle.bin"
}

pub fn display_name(root: &Path) -> String {
    let s = root.to_string_lossy();
    let t = s.trim_end_matches('\\');
    if t.len() == 2 && t.ends_with(':') {
        format!("USB drive {t}")
    } else {
        format!("Folder {}", root.display())
    }
}

pub fn scan(
    home: &Home,
    cfg: &Config,
    root: &Path,
    opts: Options,
    keep_going: &mut dyn FnMut() -> bool,
) -> Result<Report> {
    let scanner = Scanner::new(home, cfg)?;
    let mut report = Report { root: root.to_path_buf(), name: display_name(root), ..Default::default() };
    let mut plan = Plan::default();
    inspect_root(root, &mut plan, &trust::verify);
    report.shortcut_virus = plan.findings.iter().any(|f| f.kind == Kind::Shortcut);

    let max_bytes = cfg.usb.max_total_mb.saturating_mul(1024 * 1024);
    let walker = walkdir::WalkDir::new(root)
        .max_depth(cfg.usb.max_depth.max(1))
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !(e.file_type().is_dir() && skip_dir(e.path())) && !scanner.is_excluded(e.path()));
    for entry in walker.filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        if report.files >= cfg.usb.max_files || report.bytes >= max_bytes {
            report.truncated = true;
            break;
        }
        report.files += 1;
        if report.files.is_multiple_of(200) && !keep_going() {
            report.aborted = true;
            break;
        }
        let path = entry.path();
        if plan.seen.contains(path) {
            continue;
        }
        if let Some(why) = disguised(path) {
            plan.add(path.to_path_buf(), Kind::Disguised, why);
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let ext = ext_of(path);
        let wanted = SCAN_EXT.contains(&ext.as_str())
            || (size <= cfg.max_scan_bytes && !DOCUMENT_EXT.contains(&ext.as_str()) && starts_with_mz(path));
        if !wanted {
            continue;
        }
        report.bytes += size.min(cfg.max_scan_bytes);
        match scanner.scan_file(path) {
            Ok(Verdict::Malicious { threat }) => plan.add(path.to_path_buf(), Kind::Malware, threat),
            Ok(Verdict::Suspicious { score, reasons }) => {
                plan.add(path.to_path_buf(), Kind::Suspicious, format!("score {score}: {}", reasons.join(", ")))
            }
            Ok(Verdict::Clean) => {}
            Err(e) => debug!("usb: could not scan {}: {e:#}", path.display()),
        }
    }

    for (path, note) in std::mem::take(&mut plan.notes) {
        plan.add(path, Kind::Suspicious, note);
    }

    let folders = if report.shortcut_virus { hidden_folders(root, &plan.victims) } else { vec![] };
    let quarantine = Quarantine::new(home);
    for f in plan.findings.iter_mut() {
        let remove = match f.kind {
            Kind::Suspicious => false,
            Kind::Shortcut | Kind::Autorun => opts.quarantine || opts.repair,
            _ => opts.quarantine,
        };
        if !remove {
            if f.kind.is_threat() {
                f.action = Some("left in place".into());
            }
            continue;
        }
        drives::clear_hidden(&f.path);
        match quarantine.isolate(&f.path, &format!("USB {}: {}", f.kind.label(), f.detail)) {
            Ok(q) => {
                f.action = Some(format!("quarantined ({})", q.id));
                f.quarantine_id = Some(q.id);
                report.removed += 1;
            }
            Err(e) => {
                warn!("usb: could not quarantine {}: {e:#}", f.path.display());
                f.action = Some(format!("could not remove: {e:#}"));
            }
        }
    }
    if opts.repair {
        for d in folders {
            if drives::clear_hidden(&d) {
                report.restored.push(d);
            }
        }
    }
    report.findings = plan.findings;
    Ok(report)
}

pub fn alert(home: &Home, report: &Report, label: &str) {
    let mut lines: Vec<String> = report
        .findings
        .iter()
        .take(MAX_ALERT_LINES)
        .map(|f| {
            let action = f.action.as_deref().map(|a| format!(" [{a}]")).unwrap_or_default();
            format!("{} - {}: {}{action}", f.path.display(), f.kind.label(), f.detail)
        })
        .collect();
    if report.findings.len() > MAX_ALERT_LINES {
        lines.push(format!("and {} more", report.findings.len() - MAX_ALERT_LINES));
    }
    if !report.restored.is_empty() {
        let names: Vec<String> = report.restored.iter().map(|p| lower_name(p)).collect();
        lines.push(format!("unhidden folders: {}", names.join(", ")));
    }
    if !label.is_empty() {
        lines.insert(0, format!("volume \"{label}\""));
    }
    lines.push(format!("{} files checked", report.files));
    let qid = report.findings.iter().find_map(|f| f.quarantine_id.clone());
    alerts::record_kind(home, ALERT_KIND, report.level(), &report.summary(), &lines.join("; "), qid.as_deref());
}

fn config_stamp(home: &Home) -> Option<SystemTime> {
    fs::metadata(home.config_path()).and_then(|m| m.modified()).ok()
}

#[derive(Debug)]
struct Tracked {
    drive: Option<Drive>,
    serial: Option<u32>,
}

pub fn guard(home: Home) {
    drives::quiet_errors();
    let mut cfg = home.load_config().unwrap_or_default();
    let mut stamp = config_stamp(&home);
    let mut games = GameDetector::new(&cfg.performance);
    let mut tracked: HashMap<char, Tracked> = HashMap::new();
    let mut pending: Vec<(Drive, Option<u32>, String)> = Vec::new();
    let mut first = true;
    let mut deferred_logged = false;
    loop {
        if home.stop_flag().exists() {
            return;
        }
        let now_stamp = config_stamp(&home);
        if now_stamp != stamp {
            stamp = now_stamp;
            cfg = home.load_config().unwrap_or_default();
            games = GameDetector::new(&cfg.performance);
            tracked.clear();
            first = true;
        }
        let poll = Duration::from_secs(cfg.usb.poll_secs.clamp(1, 60));
        if !cfg.usb.enabled {
            pending.clear();
            thread::sleep(poll.max(Duration::from_secs(5)));
            continue;
        }
        let mask = drives::logical_mask();
        let present = drives::letters(mask);
        tracked.retain(|l, _| present.contains(l));
        pending.retain(|(d, _, _)| present.contains(&d.letter));
        let state = if first { Some(State::load(&home)) } else { None };
        for l in present {
            let t = tracked.entry(l).or_insert_with(|| Tracked {
                drive: drives::classify(l, cfg.usb.include_external_disks),
                serial: None,
            });
            let Some(drive) = t.drive.clone() else { continue };
            let vol = drives::volume(l);
            let serial = vol.as_ref().map(|v| v.0);
            if serial == t.serial {
                continue;
            }
            t.serial = serial;
            let Some((serial, label)) = vol else { continue };
            if state.as_ref().is_some_and(|s| s.recently_scanned(serial, cfg.usb.rescan_hours)) {
                debug!("usb: {} was scanned recently, skipping", drive.name());
                continue;
            }
            info!("usb: {} drive {} connected", if drive.external { "external" } else { "removable" }, drive.name());
            pending.retain(|(d, _, _)| d.letter != drive.letter);
            pending.push((drive, Some(serial), label));
        }
        first = false;
        if !pending.is_empty() && cfg.usb.scan_on_insert {
            if games.active() {
                if !deferred_logged {
                    info!("usb: game running, scan of {} drive(s) deferred", pending.len());
                    deferred_logged = true;
                }
            } else {
                deferred_logged = false;
                for (drive, serial, label) in std::mem::take(&mut pending) {
                    scan_inserted(&home, &cfg, &mut games, &drive, serial, &label);
                }
            }
        } else if !cfg.usb.scan_on_insert {
            pending.clear();
        }
        thread::sleep(poll);
    }
}

fn scan_inserted(home: &Home, cfg: &Config, games: &mut GameDetector, drive: &Drive, serial: Option<u32>, label: &str) {
    let opts = Options { quarantine: cfg.auto_quarantine, repair: cfg.usb.repair };
    let root = drive.root.clone();
    let stop = home.stop_flag();
    let mut keep_going = || {
        while games.active() {
            if stop.exists() || !root.exists() {
                return false;
            }
            thread::sleep(Duration::from_secs(5));
        }
        !stop.exists() && root.exists()
    };
    drives::background(true);
    let started = std::time::Instant::now();
    let result = scan(home, cfg, &drive.root, opts, &mut keep_going);
    drives::background(false);
    match result {
        Ok(report) => {
            info!("usb: {} in {:?}", report.summary(), started.elapsed());
            if !(report.aborted && report.findings.is_empty()) {
                alert(home, &report, label);
                State::record(home, &report, serial, label);
            }
        }
        Err(e) => warn!("usb: scan of {} failed: {e:#}", drive.name()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> (tempfile::TempDir, Home, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let root = dir.path().join("drive");
        fs::create_dir_all(&root).unwrap();
        (dir, home, root)
    }

    fn hide(p: &Path) {
        drives::set_attributes(p, drives::attributes(p) | HIDDEN | SYSTEM);
    }

    fn run(home: &Home, root: &Path, opts: Options) -> Report {
        scan(home, &Config::default(), root, opts, &mut || true).unwrap()
    }

    fn build_shortcut_virus(root: &Path) {
        let worm = root.join("_");
        fs::create_dir_all(&worm).unwrap();
        fs::write(worm.join("helper.exe"), b"MZ test payload").unwrap();
        hide(&worm);
        let payload = worm.join("helper.exe").to_string_lossy().into_owned();
        for name in ["Photos", "College Notes"] {
            let d = root.join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("a.txt"), b"my notes").unwrap();
            hide(&d);
            fs::write(root.join(format!("{name}.lnk")), lnk::build::shortcut(&payload, &format!("\"{name}\"")))
                .unwrap();
        }
        let legit = root.join("Hidden By Me");
        fs::create_dir_all(&legit).unwrap();
        drives::set_attributes(&legit, drives::attributes(&legit) | HIDDEN);
    }

    #[test]
    fn recognises_launcher_shortcuts_and_their_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("_")).unwrap();
        fs::write(root.join("_").join("helper.vbs"), b"x").unwrap();
        let s = lnk::Shortcut {
            target: Some(r"C:\Windows\System32\cmd.exe".into()),
            arguments: r#"/c start wscript _\helper.vbs & start explorer "Photos" & exit"#.into(),
            ..Default::default()
        };
        let link = root.join("Photos.lnk");
        assert!(shortcut_threat(&s, root, &link).unwrap().contains("cmd.exe"));
        assert_eq!(payloads(&s, root), vec![root.join("_").join("helper.vbs")]);
        let normal = lnk::Shortcut { target: Some(r"C:\Program Files\App\app.exe".into()), ..Default::default() };
        assert!(shortcut_threat(&normal, root, &link).is_none());
        let doc = lnk::Shortcut { target: Some(format!("{}\\notes.pdf", root.display())), ..Default::default() };
        assert!(shortcut_threat(&doc, root, &link).is_none());
        let visible = root.join("Portable");
        fs::create_dir_all(&visible).unwrap();
        fs::write(visible.join("app.exe"), b"MZ").unwrap();
        let portable = lnk::Shortcut {
            target: Some(visible.join("app.exe").to_string_lossy().into_owned()),
            ..Default::default()
        };
        assert!(shortcut_threat(&portable, root, &root.join("App.lnk")).is_none());
        drives::set_attributes(&visible, drives::attributes(&visible) | HIDDEN);
        assert!(shortcut_threat(&portable, root, &root.join("App.lnk")).is_some());
    }

    #[test]
    fn detects_and_repairs_the_shortcut_virus() {
        let (_dir, home, root) = layout();
        build_shortcut_virus(&root);
        let report = run(&home, &root, Options { quarantine: true, repair: true });
        assert!(report.shortcut_virus);
        let kinds: Vec<Kind> = report.findings.iter().map(|f| f.kind).collect();
        assert_eq!(kinds.iter().filter(|k| **k == Kind::Shortcut).count(), 2, "{:#?}", report.findings);
        assert!(kinds.contains(&Kind::Payload));
        assert_eq!(report.removed, 3);
        assert!(!root.join("Photos.lnk").exists());
        assert!(!root.join("_").join("helper.vbs").exists());
        let restored: Vec<String> = report.restored.iter().map(|p| lower_name(p)).collect();
        assert!(restored.contains(&"photos".to_string()));
        assert!(restored.contains(&"college notes".to_string()));
        assert!(!restored.contains(&"hidden by me".to_string()));
        assert_eq!(drives::attributes(&root.join("Photos")) & HIDDEN, 0);
        assert_ne!(drives::attributes(&root.join("Hidden By Me")) & HIDDEN, 0);
        assert!(root.join("Photos").join("a.txt").exists());
        assert!(report.summary().contains("3 threats removed"));
        assert!(report.summary().contains("hidden folders restored"));
        assert_eq!(report.level(), "critical");
    }

    #[test]
    fn report_only_mode_changes_nothing() {
        let (_dir, home, root) = layout();
        build_shortcut_virus(&root);
        let report = run(&home, &root, Options { quarantine: false, repair: false });
        assert_eq!(report.removed, 0);
        assert!(report.restored.is_empty());
        assert!(root.join("Photos.lnk").exists());
        assert_ne!(drives::attributes(&root.join("Photos")) & HIDDEN, 0);
        assert!(report.summary().contains("threats found"));
    }

    #[test]
    fn detects_autorun_disguised_and_hidden_programs() {
        let (_dir, home, root) = layout();
        fs::write(root.join("autorun.inf"), "[AutoRun]\r\nopen=setup.exe /q\r\nicon=setup.exe,0\r\n").unwrap();
        fs::write(root.join("setup.exe"), b"MZ worm").unwrap();
        fs::write(root.join("photo.jpg.exe"), b"MZ fake photo").unwrap();
        fs::create_dir_all(root.join("Music")).unwrap();
        fs::write(root.join("Music.exe"), b"MZ fake folder").unwrap();
        let hidden = root.join("svchost.exe");
        fs::write(&hidden, b"MZ hidden").unwrap();
        hide(&hidden);
        fs::write(root.join("report.pdf"), b"%PDF-1.4 real document").unwrap();
        fs::write(root.join("sample.bin"), format!("MZ {}", ["DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE"].join("-")))
            .unwrap();
        let report = run(&home, &root, Options { quarantine: true, repair: true });
        let kind_of = |n: &str| report.findings.iter().find(|f| lower_name(&f.path) == n).map(|f| f.kind);
        assert_eq!(kind_of("autorun.inf"), Some(Kind::Autorun));
        assert_eq!(kind_of("setup.exe"), Some(Kind::Payload));
        assert_eq!(kind_of("photo.jpg.exe"), Some(Kind::Disguised));
        assert_eq!(kind_of("music.exe"), Some(Kind::Disguised));
        assert_eq!(kind_of("svchost.exe"), Some(Kind::HiddenProgram));
        assert_eq!(kind_of("sample.bin"), Some(Kind::Malware));
        assert_eq!(kind_of("report.pdf"), None);
        assert!(!report.shortcut_virus);
        assert!(report.restored.is_empty());
        assert_eq!(report.removed, 6);
        assert!(root.join("report.pdf").exists());
        assert!(root.join("Music").is_dir());
        assert!(!root.join("photo.jpg.exe").exists());
        alert(&home, &report, "PENDRIVE");
        let a = alerts::recent(&home, 1).pop().unwrap();
        assert_eq!(a.kind, ALERT_KIND);
        assert_eq!(a.level, "critical");
        assert!(a.subject.contains("6 threats removed"), "{}", a.subject);
        assert!(a.quarantine_id.is_some());
    }

    #[test]
    fn clean_drive_and_scan_limits() {
        let (_dir, home, root) = layout();
        for i in 0..5 {
            fs::write(root.join(format!("song{i}.mp3")), b"ID3 music").unwrap();
        }
        fs::write(root.join("tool.exe"), b"MZ ordinary program").unwrap();
        let report = run(&home, &root, Options { quarantine: true, repair: true });
        assert!(report.findings.is_empty());
        assert_eq!(report.level(), "info");
        assert!(report.summary().contains("no threats found (6 files)"));
        let mut cfg = Config::default();
        cfg.usb.max_files = 3;
        let report = scan(&home, &cfg, &root, Options { quarantine: false, repair: false }, &mut || true).unwrap();
        assert!(report.truncated);
        assert_eq!(report.files, 3);
    }

    #[test]
    fn autorun_parsing_and_disguise_rules() {
        assert_eq!(autorun_launches("[autorun]\nshell\\open\\command=x.exe\n"), ["x.exe"]);
        assert!(autorun_launches("[autorun]\nicon=a.ico\nlabel=My Drive\n").is_empty());
        assert!(autorun_launches("[other]\nopen=x.exe\n").is_empty());
        assert!(autorun_launches("[autorunner]\nopen=x.exe\n").is_empty());
        let both = "[AutoRun.Amd64]\nopen=setup.exe\nicon=setup.exe,0\n[AutoRun]\nopen=sources\\SetupError.exe x64\n";
        assert_eq!(autorun_launches(both), ["setup.exe", r"sources\SetupError.exe x64"]);
        assert!(disguised(Path::new(r"X:\invoice.pdf .exe")).is_some());
        assert!(disguised(Path::new(r"X:\New Folder.exe")).is_some());
        assert!(disguised(Path::new(r"X:\setup.exe")).is_none());
        assert!(disguised(Path::new(r"X:\notes.txt")).is_none());
        assert_eq!(display_name(Path::new(r"E:\")), "USB drive E:");
    }

    fn by(signer: &str) -> impl Fn(&Path) -> Signature + '_ {
        move |p| match p.is_file() {
            true => Signature::Signed { signer: signer.into(), catalog: false },
            false => Signature::Missing,
        }
    }

    fn judged(root: &Path, verify: &dyn Fn(&Path) -> Signature) -> Vec<(Kind, String)> {
        let mut plan = Plan::default();
        inspect_root(root, &mut plan, verify);
        let mut out: Vec<_> = plan.findings.iter().map(|f| (f.kind, lower_name(&f.path))).collect();
        out.extend(plan.notes.iter().map(|(p, _)| (Kind::Suspicious, lower_name(p))));
        out
    }

    const WINDOWS_AUTORUN: &str =
        "[AutoRun.Amd64]\r\nopen=setup.exe\r\nicon=setup.exe,0\r\n\r\n[AutoRun]\r\nopen=sources\\SetupError.exe x64\r\nicon=sources\\SetupError.exe,0\r\n";
    const MICROSOFT: &str = "Microsoft Corporation";

    #[test]
    fn windows_installation_media_is_left_alone() {
        let (_dir, _home, root) = layout();
        fs::create_dir_all(root.join("sources")).unwrap();
        fs::write(root.join("autorun.inf"), WINDOWS_AUTORUN).unwrap();
        fs::write(root.join("setup.exe"), b"MZ setup").unwrap();
        assert!(judged(&root, &by(MICROSOFT)).is_empty(), "the second program is not on every drive");
        fs::write(root.join("sources").join("SetupError.exe"), b"MZ error").unwrap();
        fs::write(root.join("sources").join("setupcore.dll"), b"MZ library").unwrap();
        assert!(judged(&root, &by(MICROSOFT)).is_empty());
        assert!(judged(&root, &|_| Signature::Unsigned).contains(&(Kind::Autorun, "autorun.inf".into())));
        assert!(judged(&root, &|_| Signature::Invalid("changed".into())).contains(&(Kind::Payload, "setup.exe".into())));
        fs::write(root.join("version.dll"), b"MZ library").unwrap();
        assert_eq!(judged(&root, &by(MICROSOFT)), [(Kind::Suspicious, "autorun.inf".into())]);
        fs::remove_file(root.join("setup.exe")).unwrap();
        fs::remove_file(root.join("sources").join("SetupError.exe")).unwrap();
        assert!(judged(&root, &by(MICROSOFT)).contains(&(Kind::Autorun, "autorun.inf".into())));
    }

    #[test]
    fn signed_programs_on_a_drive_are_mentioned_but_not_removed() {
        let (_dir, _home, root) = layout();
        fs::write(root.join("Launch.exe"), b"MZ vendor").unwrap();
        fs::write(root.join("data.bin"), b"data").unwrap();
        let with = |text: &str| fs::write(root.join("autorun.inf"), format!("[autorun]\r\n{text}\r\n")).unwrap();
        let mention = [(Kind::Suspicious, "autorun.inf".to_string())];
        let vendor = by("Example Storage Ltd");
        for open in ["open=Launch.exe", "open=.\\Launch.exe /auto", "shell\\run\\command=\"Launch.exe\" -quiet"] {
            with(open);
            assert_eq!(judged(&root, &vendor), mention, "{open}");
        }
        for open in [
            "open=Launch.exe data.bin",
            "open=Launch.exe /load:data.bin",
            "open=Launch.exe -f=data.bin",
            "open=missing.exe",
            "open=..\\Launch.exe",
            "open=C:\\Launch.exe",
            "open=run.cmd",
            "open=Launch.exe\r\nshellexecute=run.cmd",
        ] {
            with(open);
            assert!(judged(&root, &vendor).contains(&(Kind::Autorun, "autorun.inf".into())), "{open}");
        }
        let many: Vec<String> = (0..40).map(|i| format!("open=Launch.exe /n{i}")).collect();
        with(&many.join("\r\n"));
        assert!(judged(&root, &vendor).contains(&(Kind::Autorun, "autorun.inf".into())));
        with("open=Launch.exe");
        assert!(judged(&root, &by(MICROSOFT)).contains(&(Kind::Payload, "launch.exe".into())));
        assert!(judged(&root, &by("")).contains(&(Kind::Autorun, "autorun.inf".into())));
        let helper = root.join("helper.dll");
        fs::write(&helper, b"MZ hidden").unwrap();
        hide(&helper);
        assert!(judged(&root, &vendor).contains(&(Kind::Autorun, "autorun.inf".into())));
    }

    #[test]
    fn remembers_recent_scans_by_volume_serial() {
        let (_dir, home, root) = layout();
        let report = Report { root: root.clone(), name: "USB drive E:".into(), ..Default::default() };
        State::record(&home, &report, Some(42), "PEN");
        let s = State::load(&home);
        assert!(s.recently_scanned(42, 24));
        assert!(!s.recently_scanned(7, 24));
        assert_eq!(s.scans[0].label, "PEN");
    }
}
