use super::policy::{file_name, Action, Class, Location, Seen};
use super::targets::{path_key, wild, Category, Roots, Target, TargetRule};
use crate::config::{Config, Home};
use crate::platform::safepath::{self, Area, Link};
use crate::util::{normalize, read_json, sha256_bytes, sha256_file};
use anyhow::{bail, Result};
use log::warn;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const HIDDEN: u32 = 0x2;
const SYSTEM: u32 = 0x4;
const NOT_INDEXED: u32 = 0x2000;
const LEFT_BY_WINDOWS: &[&str] = &["desktop.ini", "thumbs.db"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrapsConfig {
    pub enabled: bool,
}

impl Default for TrapsConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrapFile {
    pub kind: String,
    pub path: PathBuf,
    pub base: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Manifest {
    pub seed: String,
    pub files: Vec<TrapFile>,
}

#[derive(Debug, Clone, Copy)]
enum Root {
    Roaming,
    Local,
    Profile,
}

#[derive(Debug)]
struct Kind {
    name: &'static str,
    label: &'static str,
    root: Root,
    places: &'static [(&'static str, &'static str)],
    build: fn(&mut Maker) -> Vec<u8>,
}

const KINDS: &[Kind] = &[
    Kind {
        name: "wallet",
        label: "fake wallet file",
        root: Root::Roaming,
        places: &[("MultiDoge", "multidoge.wallet"), ("bytecoin", "bytecoin.wallet")],
        build: wallet,
    },
    Kind {
        name: "browser",
        label: "fake browser logins",
        root: Root::Local,
        places: &[("Torch", r"User Data\Default\Login Data"), ("Kometa", r"User Data\Default\Login Data")],
        build: logins,
    },
    Kind {
        name: "passwords",
        label: "fake password list",
        root: Root::Profile,
        places: &[
            ("Passwords", "Chrome Passwords.csv"),
            ("Password Export", "Chrome Passwords.csv"),
            ("Saved Passwords", "Chrome Passwords.csv"),
        ],
        build: csv,
    },
    Kind {
        name: "phrase",
        label: "fake recovery phrase",
        root: Root::Profile,
        places: &[("Wallet Backup", "recovery phrase.txt"), ("Crypto Backup", "recovery phrase.txt")],
        build: phrase,
    },
];

const COPIERS: &[&str] = &["robocopy.exe", "xcopy.exe"];

const RUNTIMES: &[&str] = &["python*.exe", "py.exe", "node.exe", "java.exe", "javaw.exe"];

const ORDINARY: &[&str] = &[
    "git*.exe",
    "rg.exe",
    "fd.exe",
    "grep.exe",
    "find.exe",
    "everything*.exe",
    "agentransack.exe",
    "code*.exe",
    "vscodium.exe",
    "cursor.exe",
    "windsurf.exe",
    "zed.exe",
    "devenv.exe",
    "sublime_text.exe",
    "notepad++.exe",
    "vim.exe",
    "gvim.exe",
    "nvim.exe",
    "emacs.exe",
    "idea*.exe",
    "pycharm*.exe",
    "webstorm*.exe",
    "phpstorm*.exe",
    "rider*.exe",
    "clion*.exe",
    "goland*.exe",
    "rustrover*.exe",
    "studio64.exe",
    "syncthing*.exe",
    "synctrayzor.exe",
    "restic*.exe",
    "rclone*.exe",
    "rsync.exe",
    "kopia*.exe",
    "borg*.exe",
    "duplicati*.exe",
    "duplicacy*.exe",
    "freefilesync*.exe",
    "realtimesync*.exe",
    "nextcloud.exe",
    "owncloud.exe",
    "megasync.exe",
    "pcloud.exe",
    "box.exe",
    "insync.exe",
    "seafile-applet.exe",
    "seadrive.exe",
    "icloud*.exe",
    "synologydrive*.exe",
    "cloud-drive-*.exe",
    "7z*.exe",
    "winrar.exe",
    "rar.exe",
    "totalcmd*.exe",
    "doublecmd.exe",
    "dopus.exe",
];

#[derive(Debug)]
struct Maker {
    seed: String,
    turn: u32,
}

impl Maker {
    fn new(seed: &str, kind: &str) -> Self {
        Self { seed: format!("{seed}|{kind}"), turn: 0 }
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 32);
        while out.len() < len {
            self.turn += 1;
            let hex = sha256_bytes(format!("{}|{}", self.seed, self.turn).as_bytes());
            out.extend(hex.as_bytes().chunks(2).filter_map(|c| {
                let pair = std::str::from_utf8(c).ok()?;
                u8::from_str_radix(pair, 16).ok()
            }));
        }
        out.truncate(len);
        out
    }

    fn text(&mut self, len: usize, set: &[u8]) -> String {
        self.bytes(len).into_iter().map(|b| set[b as usize % set.len()] as char).collect()
    }

    fn word(&mut self) -> String {
        const FIRST: &[u8] = b"bdfgklmnprstv";
        const VOWEL: &[u8] = b"aeiou";
        let b = self.bytes(5);
        let at = |set: &[u8], i: usize| set[b[i] as usize % set.len()] as char;
        [at(FIRST, 0), at(VOWEL, 1), at(FIRST, 2), at(VOWEL, 3), at(FIRST, 4)].iter().collect()
    }

    fn password(&mut self) -> String {
        self.text(14, b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%+")
    }

    fn site(&mut self) -> String {
        format!("{}{}.example", self.word(), self.word())
    }
}

fn wallet(m: &mut Maker) -> Vec<u8> {
    let count = 2048 + m.bytes(1)[0] as usize * 4;
    m.bytes(count)
}

fn logins(m: &mut Maker) -> Vec<u8> {
    let mut out = b"SQLite format 3\0".to_vec();
    out.extend_from_slice(&[0x08, 0x00, 1, 1, 0, 64, 32, 32]);
    out.resize(512, 0);
    for _ in 0..12 {
        let row = format!("https://{}/login\0{}@{}\0", m.site(), m.word(), m.site());
        out.extend_from_slice(row.as_bytes());
        out.extend(m.bytes(48));
    }
    out.resize(4096, 0);
    out
}

fn csv(m: &mut Maker) -> Vec<u8> {
    let mut out = String::from("name,url,username,password,note\r\n");
    for _ in 0..18 {
        let site = m.site();
        let line = format!("{site},https://{site}/login,{}@{},{},\r\n", m.word(), m.site(), m.password());
        out.push_str(&line);
    }
    out.into_bytes()
}

fn phrase(m: &mut Maker) -> Vec<u8> {
    let words: Vec<String> = (0..12).map(|i| format!("{}. {}", i + 1, m.word())).collect();
    format!("{}\r\n", words.join("\r\n")).into_bytes()
}

pub fn manifest_path(home: &Home) -> PathBuf {
    home.secure_path("traps.json")
}

pub fn load(home: &Home) -> Manifest {
    let path = manifest_path(home);
    if !path.exists() {
        return Manifest::default();
    }
    read_json(&path).unwrap_or_else(|e| {
        warn!("the list of trap files is unreadable: {e:#}");
        Manifest::default()
    })
}

pub fn paths(home: &Home) -> Vec<PathBuf> {
    load(home).files.into_iter().map(|f| f.path).collect()
}

pub fn allow_in(home: &Home, allowed: &mut Vec<String>) {
    allowed.extend(paths(home).iter().map(|p| p.to_string_lossy().replace('\\', "/")));
}

fn kind_of(name: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.name == name)
}

pub fn label(kind: &str) -> &'static str {
    kind_of(kind).map(|k| k.label).unwrap_or("trap file")
}

fn known_place(f: &TrapFile) -> bool {
    kind_of(&f.kind)
        .is_some_and(|k| k.places.iter().any(|(base, rel)| f.base.ends_with(base) && f.path == f.base.join(rel)))
}

fn roots(home: &Home, cfg: &Config) -> Option<Roots> {
    let test = cfg!(test)
        || std::env::var_os("DWARPAL_TRIPWIRE_NO_DEFAULTS").is_some()
        || home.root.starts_with(normalize(&std::env::temp_dir()));
    if test && cfg.service.user_profile.is_none() {
        return None;
    }
    let roots = Roots::from_user(&cfg.service);
    roots.profile.is_some().then_some(roots)
}

fn planned(kind: &Kind, roots: &Roots) -> Vec<(PathBuf, PathBuf)> {
    let root = match kind.root {
        Root::Roaming => &roots.roaming,
        Root::Local => &roots.local,
        Root::Profile => &roots.profile,
    };
    let Some(root) = root.as_ref().filter(|r| r.is_dir()) else { return Vec::new() };
    kind.places
        .iter()
        .map(|(base, rel)| {
            let base = root.join(base);
            let path = base.join(rel);
            (base, path)
        })
        .collect()
}

fn only_ours(base: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(base) else { return false };
    let mut dir = base.to_path_buf();
    for part in rel.components() {
        match safepath::link_kind(&dir) {
            Link::Missing => return true,
            Link::Surrogate => return false,
            Link::Plain => {}
        }
        let Ok(entries) = fs::read_dir(&dir) else { return false };
        for e in entries.flatten() {
            let name = e.file_name();
            let lower = name.to_string_lossy().to_lowercase();
            let expected = name == part.as_os_str() || lower.ends_with(".dwarpal-tmp");
            if !expected && !LEFT_BY_WINDOWS.contains(&lower.as_str()) {
                return false;
            }
        }
        dir.push(part);
    }
    true
}

fn intact(f: &TrapFile) -> bool {
    safepath::link_kind(&f.path) == Link::Plain && sha256_file(&f.path).is_ok_and(|h| h == f.sha256)
}

fn delete(f: &TrapFile) -> Result<bool> {
    if !known_place(f) || !intact(f) {
        return Ok(false);
    }
    safepath::remove_file(&f.path, Area::UserData)?;
    let mut dir = f.path.parent();
    while let Some(d) = dir.filter(|d| d.starts_with(&f.base)) {
        if safepath::check_chain(d).is_err() || fs::remove_dir(d).is_err() {
            break;
        }
        dir = d.parent();
    }
    release(f);
    Ok(true)
}

fn release(f: &TrapFile) {
    if !known_place(f) {
        return;
    }
    for path in [&f.path, &f.base] {
        if safepath::link_kind(path) == Link::Plain {
            if let Err(e) = safepath::set_attributes(path, 0, Area::UserData) {
                warn!("{} is still hidden: {e:#}", path.display());
            }
        }
    }
}

fn place(f: &TrapFile, data: &[u8]) -> Result<()> {
    if safepath::link_kind(&f.path) != Link::Missing || !only_ours(&f.base, &f.path) {
        bail!("{} is already in use", f.base.display());
    }
    safepath::write_atomic(&f.path, data, Area::UserData)?;
    safepath::set_attributes(&f.path, HIDDEN | SYSTEM | NOT_INDEXED, Area::UserData)?;
    safepath::set_attributes(&f.base, HIDDEN | SYSTEM | NOT_INDEXED, Area::UserData)
}

fn new_seed(home: &Home) -> String {
    let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    sha256_bytes(format!("traps|{}|{nanos}|{}", home.root.display(), std::process::id()).as_bytes())
}

pub fn wanted(cfg: &Config) -> bool {
    cfg.traps.enabled && cfg.stealer.enabled
}

pub fn refresh(home: &Home, cfg: &Config) -> (Vec<TrapFile>, Option<String>) {
    if !wanted(cfg) {
        return (Vec::new(), remove(home).err().map(|e| format!("{e:#}")));
    }
    match refresh_all(home, cfg) {
        Ok(done) => done,
        Err(e) => (load(home).files.into_iter().filter(intact).collect(), Some(format!("{e:#}"))),
    }
}

fn refresh_all(home: &Home, cfg: &Config) -> Result<(Vec<TrapFile>, Option<String>)> {
    let Some(roots) = roots(home, cfg) else { bail!("the user's folders are not known yet") };
    let before = load(home);
    let seed = if before.seed.is_empty() { new_seed(home) } else { before.seed.clone() };
    let mut next = Manifest { seed: seed.clone(), files: Vec::new() };
    let mut writes: Vec<(TrapFile, Vec<u8>)> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    for kind in KINDS {
        let places = planned(kind, &roots);
        let data = (kind.build)(&mut Maker::new(&seed, kind.name));
        let sha256 = sha256_bytes(&data);
        let known = before.files.iter().find(|f| f.kind == kind.name);
        if let Some(f) = known {
            let alone = only_ours(&f.base, &f.path);
            if intact(f) {
                if alone && places.iter().any(|(_, p)| *p == f.path) {
                    next.files.push(f.clone());
                    continue;
                }
                if let Err(e) = delete(f) {
                    problems.push(format!("{e:#}"));
                    next.files.push(f.clone());
                    continue;
                }
            } else if alone && known_place(f) && places.iter().any(|(_, p)| *p == f.path) {
                let gone = safepath::link_kind(&f.path) == Link::Missing;
                if gone {
                    let f = TrapFile { sha256, ..f.clone() };
                    writes.push((f.clone(), data));
                    next.files.push(f);
                    continue;
                }
                release(f);
            } else {
                release(f);
            }
        }
        let free = places.into_iter().find(|(base, _)| safepath::link_kind(base) == Link::Missing);
        let Some((base, path)) = free else {
            problems.push(format!("no free place for the {}", kind.label));
            continue;
        };
        let f = TrapFile { kind: kind.name.into(), path, base, sha256 };
        writes.push((f.clone(), data));
        next.files.push(f);
    }
    if next != before {
        home.write_secure_json(&manifest_path(home), &next)?;
    }
    for (f, data) in &writes {
        if let Err(e) = place(f, data) {
            problems.push(format!("{e:#}"));
        }
    }
    let ready: Vec<TrapFile> = next.files.into_iter().filter(intact).collect();
    Ok((ready, (!problems.is_empty()).then(|| problems.join("; "))))
}

pub fn remove(home: &Home) -> Result<usize> {
    let mut m = load(home);
    if m.files.is_empty() {
        return Ok(0);
    }
    home.require_secure_write("Removing the trap files")?;
    let mut removed = 0;
    let mut problems = Vec::new();
    let mut left = Vec::new();
    for f in std::mem::take(&mut m.files) {
        match delete(&f) {
            Ok(true) => removed += 1,
            Ok(false) => release(&f),
            Err(e) => {
                problems.push(format!("{e:#}"));
                left.push(f);
            }
        }
    }
    m.files = left;
    home.write_secure_json(&manifest_path(home), &m)?;
    if !problems.is_empty() {
        bail!("could not remove {} trap file(s): {}", problems.len(), problems.join("; "));
    }
    Ok(removed)
}

pub fn watch(files: &[TrapFile], rules: &mut Vec<TargetRule>, targets: &mut Vec<Target>) {
    for f in files {
        let name = label(&f.kind).to_string();
        let path = f.path.clone();
        let key = path_key(&path.to_string_lossy());
        targets.push(Target { rule: rules.len(), name: name.clone(), category: Category::Trap, path, dir: false, key });
        rules.push(TargetRule { name, category: Category::Trap, ..TargetRule::default() });
    }
}

pub fn decide(class: &Class, image: &str, location: Location, seen: &Seen) -> Action {
    let name = file_name(image);
    let is = |list: &[&str]| list.iter().any(|p| wild(p, name));
    let careful = || {
        if seen.distinct >= 2 {
            Action::Block
        } else if seen.new_target {
            Action::Warn { burst: false }
        } else {
            Action::Ignore
        }
    };
    let warn_only = if seen.new_target { Action::Warn { burst: false } } else { Action::Ignore };
    match class {
        Class::Allowed { .. } | Class::Unknown => Action::Ignore,
        Class::Hostile { script_host: true, .. } if is(COPIERS) => Action::Ignore,
        Class::Hostile { script_host: true, .. } if is(RUNTIMES) => careful(),
        Class::Hostile { script_host: true, .. } | Class::Hostile { spoof: true, .. } => Action::Block,
        Class::Hostile { .. } if is(ORDINARY) => warn_only,
        Class::Hostile { .. } if location == Location::UserWritable => Action::Block,
        Class::Hostile { .. } => careful(),
        Class::Risky if is(ORDINARY) => Action::Ignore,
        Class::Risky => warn_only,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileStatus {
    pub path: PathBuf,
    pub label: &'static str,
    pub intact: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub active: bool,
    pub message: String,
    pub armed: usize,
    pub files: Vec<FileStatus>,
}

pub fn status(home: &Home, cfg: &Config, guard: &super::Status) -> Status {
    let files: Vec<FileStatus> = load(home)
        .files
        .iter()
        .map(|f| FileStatus { path: f.path.clone(), label: label(&f.kind), intact: intact(f) })
        .collect();
    let armed = guard.runtime.as_ref().filter(|_| guard.active).map(|r| r.traps_armed).unwrap_or(0);
    let error = guard.runtime.as_ref().map(|r| r.traps_error.clone()).unwrap_or_default();
    let ready = files.iter().filter(|f| f.intact).count();
    let active = wanted(cfg) && armed > 0 && ready > 0;
    let message = if !cfg.traps.enabled {
        "turned off".to_string()
    } else if !cfg.stealer.enabled {
        "stealer protection is turned off".to_string()
    } else if !guard.active {
        guard.message.clone()
    } else if active {
        format!("{} trap file(s) in place", ready.min(armed))
    } else if !error.is_empty() {
        error
    } else {
        "no trap file is in place yet".to_string()
    };
    Status { enabled: cfg.traps.enabled, active, message, armed, files }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Lab {
        _dir: tempfile::TempDir,
        home: Home,
        cfg: Config,
        profile: PathBuf,
    }

    fn lab() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        let root = normalize(dir.path());
        let home = Home::resolve(Some(root.join("home"))).unwrap();
        let profile = root.join("tester");
        for d in [r"AppData\Local", r"AppData\Roaming"] {
            fs::create_dir_all(profile.join(d)).unwrap();
        }
        let mut cfg = Config::default();
        cfg.service.user_profile = Some(profile.clone());
        home.save_config(&cfg).unwrap();
        Lab { _dir: dir, home, cfg, profile }
    }

    fn everything(dir: &Path) -> usize {
        walkdir::WalkDir::new(dir).into_iter().flatten().filter(|e| e.file_type().is_file()).count()
    }

    #[test]
    fn traps_are_placed_kept_put_back_and_removed() {
        let l = lab();
        let (files, problem) = refresh(&l.home, &l.cfg);
        assert_eq!((files.len(), problem), (KINDS.len(), None));
        assert!(files.iter().all(|f| known_place(f) && intact(f) && f.path.starts_with(&l.profile)));
        assert_eq!(paths(&l.home).len(), KINDS.len());
        let (again, _) = refresh(&l.home, &l.cfg);
        assert_eq!(again, files, "nothing moves between checks");
        safepath::remove_file(&files[2].path, Area::UserData).unwrap();
        fs::remove_dir_all(&files[0].base).unwrap();
        let (back, problem) = refresh(&l.home, &l.cfg);
        assert_eq!((back, problem), (files.clone(), None));
        assert_eq!(remove(&l.home).unwrap(), KINDS.len());
        assert!(files.iter().all(|f| !f.base.exists()));
        assert_eq!(everything(&l.profile), 0);
        assert_eq!(remove(&l.home).unwrap(), 0);
    }

    #[test]
    fn real_folders_are_never_touched() {
        let l = lab();
        let mine = l.profile.join("Passwords");
        fs::create_dir_all(&mine).unwrap();
        let torch = l.profile.join(r"AppData\Local\Torch\User Data\Default\Login Data");
        fs::create_dir_all(torch.parent().unwrap()).unwrap();
        fs::write(&torch, b"real").unwrap();
        let (files, problem) = refresh(&l.home, &l.cfg);
        assert_eq!((files.len(), problem), (KINDS.len(), None));
        assert!(files.iter().any(|f| f.base.ends_with("Password Export")));
        assert!(files.iter().any(|f| f.base.ends_with("Kometa")));
        remove(&l.home).unwrap();
        assert!(mine.is_dir());
        assert_eq!(fs::read(&torch).unwrap(), b"real");
    }

    #[test]
    fn a_trap_gives_way_when_someone_uses_its_folder() {
        let l = lab();
        let (files, _) = refresh(&l.home, &l.cfg);
        let own = files[2].base.join("my list.txt");
        fs::write(&own, b"mine").unwrap();
        let (next, _) = refresh(&l.home, &l.cfg);
        assert!(!files[2].path.exists() && own.exists());
        assert_ne!(next[2].base, files[2].base);
        fs::write(&next[3].path, b"edited by its owner").unwrap_or_else(|_| {
            safepath::set_attributes(&next[3].path, 0, Area::UserData).unwrap();
            fs::write(&next[3].path, b"edited by its owner").unwrap();
        });
        remove(&l.home).unwrap();
        assert_eq!(fs::read(&next[3].path).unwrap(), b"edited by its owner", "changed files are not ours any more");
        assert!(own.exists());
    }

    #[test]
    fn a_changed_list_cannot_delete_other_files() {
        let l = lab();
        let victim = l.profile.join("report.txt");
        fs::write(&victim, b"keep").unwrap();
        let f = TrapFile {
            kind: "phrase".into(),
            path: victim.clone(),
            base: l.profile.clone(),
            sha256: sha256_bytes(b"keep"),
        };
        l.home.write_secure_json(&manifest_path(&l.home), &Manifest { seed: "s".into(), files: vec![f] }).unwrap();
        assert_eq!(remove(&l.home).unwrap(), 0);
        assert!(victim.exists());
    }

    #[test]
    fn traps_need_their_switch_the_stealer_guard_and_a_known_user() {
        let mut l = lab();
        refresh(&l.home, &l.cfg);
        l.cfg.traps.enabled = false;
        assert_eq!(refresh(&l.home, &l.cfg), (vec![], None));
        assert_eq!(everything(&l.profile), 0);
        l.cfg.traps.enabled = true;
        l.cfg.stealer.enabled = false;
        assert!(!wanted(&l.cfg));
        l.cfg.stealer.enabled = true;
        l.cfg.service.user_profile = None;
        let (files, problem) = refresh(&l.home, &l.cfg);
        assert!(files.is_empty() && problem.is_some());
    }

    #[test]
    fn contents_are_made_up_and_differ_per_pc() {
        for kind in KINDS {
            let a = (kind.build)(&mut Maker::new("one", kind.name));
            assert_eq!(a, (kind.build)(&mut Maker::new("one", kind.name)));
            assert_ne!(a, (kind.build)(&mut Maker::new("two", kind.name)));
            assert!(a.len() > 60 && a.len() < 8192, "{}: {}", kind.name, a.len());
        }
        let text = String::from_utf8(csv(&mut Maker::new("one", "passwords"))).unwrap();
        assert!(text.lines().skip(1).all(|l| l.split(',').nth(1).unwrap().contains(".example/")));
        assert!(text.lines().all(|l| l.split(',').count() == 5));
    }

    fn act(class: Class, image: &str, location: Location, distinct: usize) -> Action {
        decide(&class, image, location, &Seen { distinct, categories: 1, new_target: true })
    }

    #[test]
    fn unknown_programs_are_stopped_and_everyday_ones_left_alone() {
        const WARN: Action = Action::Warn { burst: false };
        let unsigned = || Class::Hostile { spoof: false, script_host: false };
        let host = || Class::Hostile { spoof: false, script_host: true };
        let user = Location::UserWritable;
        assert_eq!(act(unsigned(), r"C:\Users\a\AppData\Local\Temp\x.exe", user, 1), Action::Block);
        assert_eq!(act(Class::Hostile { spoof: true, script_host: false }, "chrome.exe", user, 1), Action::Block);
        assert_eq!(act(host(), "powershell.exe", Location::System, 1), Action::Block);
        assert_eq!(act(host(), "python3.12.exe", user, 1), WARN);
        assert_eq!(act(host(), "python3.12.exe", user, 2), Action::Block);
        assert_eq!(act(host(), "Robocopy.exe", Location::System, 4), Action::Ignore);
        assert_eq!(act(Class::Unknown, "Backup.exe", Location::ProgramFiles, 4), Action::Ignore);
        assert_eq!(act(Class::Risky, "Code.exe", user, 4), Action::Ignore);
        assert_eq!(act(Class::Risky, "helper.exe", user, 4), WARN);
        assert_eq!(act(unsigned(), "syncthing.exe", user, 4), WARN);
        assert_eq!(act(unsigned(), "tool.exe", Location::Other, 1), WARN);
        assert_eq!(act(unsigned(), "tool.exe", Location::Other, 2), Action::Block);
        assert_eq!(act(Class::Allowed { reason: "x".into() }, "a.exe", user, 4), Action::Ignore);
    }
}
