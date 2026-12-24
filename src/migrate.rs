use crate::config::{Config, Home, USER_QUARANTINE_DIR};
use crate::platform::safepath::{self, Area, Link};
use crate::platform::secure;
use crate::protection::stealer::sacl::ArmState;
use crate::protection::vault::Manifest;
use crate::util::{read_json, write_atomic, write_json_atomic};
use anyhow::{Context, Result};
use log::{info, warn};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const NOTE_FILE: &str = "migrated.json";

const PLAIN_FILES: &[&str] = &[
    "signatures.json",
    "db-manifest.json",
    "persistence-state.json",
    "firewall-state.json",
    "usb-state.json",
    "tripwire-state.json",
    "traps.json",
    "lock.json",
];

const TREES: &[&str] = &["tripwire", "pup-backups", "lock"];

const LEFT_BEHIND: &[(&str, &str)] = &[
    ("checkup-undo.json", "undo records for security checkup fixes were not carried over because they tell an administrator what to write into the registry; the fixes stay applied"),
    ("web-blocklist.txt", "the Web Shield list is downloaded again"),
    ("web-state.json", "the Web Shield list is downloaded again"),
    ("extensions-cache.json", "extension scan results are rebuilt"),
    ("stealer-status.json", "stealer protection writes a fresh status"),
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Note {
    pub at: String,
    pub from: PathBuf,
    pub to: PathBuf,
    pub moved: Vec<String>,
    pub kept: Vec<String>,
    pub left: Vec<String>,
    pub problems: Vec<String>,
}

pub fn note_path(secure_root: &Path) -> PathBuf {
    secure_root.join(NOTE_FILE)
}

pub fn done(home: &Home) -> bool {
    note_path(&home.secure_root()).is_file()
}

pub fn read_note(home: &Home) -> Option<Note> {
    read_json(&note_path(&home.secure_root())).ok()
}

fn strip_bom(data: &[u8]) -> &[u8] {
    data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)
}

fn copy_file(src: &Path, dst: &Path) -> Result<()> {
    let mut from = safepath::open_read_no_follow(src)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let name = dst.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = dst.with_file_name(format!(".{name}.migrating"));
    let _ = fs::remove_file(&tmp);
    {
        let mut to = File::options().write(true).create_new(true).open(&tmp)?;
        std::io::copy(&mut from, &mut to).with_context(|| format!("copying {}", src.display()))?;
        to.sync_all()?;
    }
    if from.metadata()?.len() != fs::metadata(&tmp)?.len() {
        let _ = fs::remove_file(&tmp);
        anyhow::bail!("the copy of {} is incomplete", src.display());
    }
    fs::rename(&tmp, dst).with_context(|| format!("placing {}", dst.display()))
}

fn reset_permissions(dir: &Path) {
    if !crate::platform::is_elevated() {
        return;
    }
    if let Err(e) = secure::protect_tree(dir, secure::PROTECTED_SDDL) {
        warn!("could not reset the permissions of {}: {e:#}", dir.display());
    }
}

#[derive(Debug)]
struct Run<'a> {
    user: &'a Path,
    secure: PathBuf,
    note: Note,
}

impl Run<'_> {
    fn moved(&mut self, what: impl Into<String>) {
        let what = what.into();
        info!("migration: moved {what} into {}", self.secure.display());
        self.note.moved.push(what);
    }

    fn kept(&mut self, what: impl Into<String>) {
        let what = what.into();
        info!("migration: kept {what}");
        self.note.kept.push(what);
    }

    fn problem(&mut self, what: impl Into<String>) {
        let what = what.into();
        warn!("migration: {what}");
        self.note.problems.push(what);
    }

    fn file(&mut self, name: &str, transform: impl FnOnce(&[u8]) -> Result<Vec<u8>>) {
        let src = self.user.join(name);
        let dst = self.secure.join(name);
        if safepath::link_kind(&src) == Link::Missing {
            return;
        }
        if dst.exists() {
            self.kept(format!("the protected {name}; the old copy stays in {}", self.user.display()));
            return;
        }
        let result = (|| -> Result<()> {
            let data = safepath::read_no_follow(&src)?;
            let data = transform(strip_bom(&data))?;
            write_atomic(&dst, &data)?;
            safepath::remove_file(&src, Area::UserData)
        })();
        match result {
            Ok(()) => self.moved(name),
            Err(e) => self.problem(format!("{name} was left in {}: {e:#}", self.user.display())),
        }
    }

    fn tree(&mut self, rel: &str) {
        let src = self.user.join(rel);
        let dst = self.secure.join(rel);
        match safepath::link_kind(&src) {
            Link::Missing => return,
            Link::Surrogate => {
                self.problem(format!("{} is a link and was not followed", src.display()));
                return;
            }
            Link::Plain => {}
        }
        let parent_ready = dst.parent().is_some_and(|p| fs::create_dir_all(p).is_ok());
        if !dst.exists() && parent_ready && safepath::rename(&src, &dst, Area::UserData).is_ok() {
            reset_permissions(&dst);
            self.moved(rel);
            return;
        }
        match self.copy_tree(&src, &dst) {
            Ok(0) => {
                let _ = safepath::remove_dir_all(&src, Area::UserData);
                self.moved(rel);
            }
            Ok(n) => self.problem(format!("{n} item(s) in {} were not moved and were left there", src.display())),
            Err(e) => self.problem(format!("{} was left in place: {e:#}", src.display())),
        }
    }

    fn copy_tree(&mut self, src: &Path, dst: &Path) -> Result<usize> {
        fs::create_dir_all(dst).with_context(|| format!("creating {}", dst.display()))?;
        let mut left = 0;
        let mut walker = WalkDir::new(src).min_depth(1).follow_links(false).into_iter();
        while let Some(entry) = walker.next() {
            let entry = entry?;
            let path = entry.path();
            let rel = path.strip_prefix(src).unwrap_or(path);
            let target = dst.join(rel);
            if entry.path_is_symlink() || safepath::link_kind(path) == Link::Surrogate {
                left += 1;
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                continue;
            }
            if entry.file_type().is_dir() {
                fs::create_dir_all(&target)?;
            } else if target.exists() || copy_file(path, &target).is_err() {
                left += 1;
            }
        }
        Ok(left)
    }

    fn legacy_quarantine(&mut self) {
        let src = self.user.join("quarantine");
        let dst = self.user.join(USER_QUARANTINE_DIR);
        if safepath::link_kind(&src) != Link::Plain {
            return;
        }
        let result = (|| -> Result<usize> {
            if safepath::link_kind(&dst) == Link::Missing {
                safepath::rename(&src, &dst, Area::UserData)?;
                return Ok(0);
            }
            let mut left = 0;
            for entry in fs::read_dir(&src)? {
                let path = entry?.path();
                let target = dst.join(path.file_name().unwrap_or_default());
                if target.exists() || safepath::rename(&path, &target, Area::UserData).is_err() {
                    left += 1;
                }
            }
            if left == 0 {
                let _ = fs::remove_dir(&src);
            }
            Ok(left)
        })();
        match result {
            Ok(0) => {
                info!("migration: earlier quarantined files are kept in {}", dst.display());
                self.note.kept.push(format!("earlier quarantined files, now in {}", dst.display()));
            }
            Ok(n) => self.problem(format!("{n} quarantined file(s) were left in {}", src.display())),
            Err(e) => self.problem(format!("the earlier quarantine was left in {}: {e:#}", src.display())),
        }
    }

    fn database(&mut self) {
        let Ok(mut cfg) = read_json::<Config>(&self.secure.join("config.json")) else { return };
        let has_dir = cfg.detection.data_dir.as_ref().is_some_and(|d| !d.as_os_str().is_empty());
        let src = self.user.join("db");
        if has_dir || safepath::link_kind(&src) != Link::Plain {
            return;
        }
        let dst = self.secure.join("db");
        if !dst.exists() && safepath::rename(&src, &dst, Area::UserData).is_ok() {
            reset_permissions(&dst);
            self.moved("db");
            return;
        }
        cfg.detection.data_dir = Some(src.clone());
        reset_permissions(&src);
        match write_json_atomic(&self.secure.join("config.json"), &cfg) {
            Ok(()) => self.kept(format!("the detection database in {}", src.display())),
            Err(e) => self.problem(format!("could not record the detection database folder: {e:#}")),
        }
    }
}

fn profile_of(user_home: &Path, cfg: Option<&Config>) -> Option<PathBuf> {
    if let Some(p) = cfg.and_then(|c| c.service.user_profile.clone()) {
        return Some(p);
    }
    let local = user_home.parent()?;
    let appdata = local.parent()?;
    let named = |p: &Path, n: &str| p.file_name().is_some_and(|f| f.eq_ignore_ascii_case(n));
    (named(local, "Local") && named(appdata, "AppData")).then(|| appdata.parent().map(Path::to_path_buf)).flatten()
}

pub fn clean_manifest(data: &[u8]) -> Result<Vec<u8>> {
    let mut m: Manifest = serde_json::from_slice(data).context("the vault manifest is not valid")?;
    m.roots.retain(|r| !safepath::is_system_location(r));
    m.files.retain(|p, _| !safepath::is_system_location(p) && m.roots.iter().any(|r| p.starts_with(r)));
    Ok(serde_json::to_vec_pretty(&m)?)
}

pub fn clean_arm_state(data: &[u8], profile: Option<&Path>) -> Result<Vec<u8>> {
    let mut st: ArmState = serde_json::from_slice(data).context("the stealer protection state is not valid")?;
    st.entries.retain(|_, e| profile.is_some_and(|p| safepath::under(&e.path, p)));
    Ok(serde_json::to_vec_pretty(&st)?)
}

pub fn migrate(home: &Home) -> Result<Note> {
    if !home.is_hardened() {
        return Ok(Note::default());
    }
    let secure_root = home.secure_root();
    if let Some(n) = read_note(home) {
        return Ok(n);
    }
    if !secure_root.is_dir() {
        anyhow::bail!("{} does not exist", secure_root.display());
    }
    let mut run = Run {
        user: &home.root,
        secure: secure_root.clone(),
        note: Note { at: crate::util::now(), from: home.root.clone(), to: secure_root.clone(), ..Note::default() },
    };
    info!("migration: moving protection state from {} to {}", home.root.display(), secure_root.display());
    run.file("config.json", |d| {
        serde_json::from_slice::<Config>(d).context("config.json is not a valid Dwarpal configuration")?;
        Ok(d.to_vec())
    });
    let cfg: Option<Config> = read_json(&secure_root.join("config.json")).ok();
    let profile = profile_of(&home.root, cfg.as_ref());
    for name in PLAIN_FILES {
        run.file(name, |d| {
            serde_json::from_slice::<serde_json::Value>(d).with_context(|| format!("{name} is not valid JSON"))?;
            Ok(d.to_vec())
        });
    }
    run.file("stealer-arm.json", |d| clean_arm_state(d, profile.as_deref()));
    fs::create_dir_all(secure_root.join("vault")).context("creating the protected vault folder")?;
    run.file(&format!("vault{}manifest.json", std::path::MAIN_SEPARATOR), clean_manifest);
    run.tree(&format!("vault{}objects", std::path::MAIN_SEPARATOR));
    for t in TREES {
        run.tree(t);
    }
    crate::protection::lock::tighten(&secure_root);
    run.legacy_quarantine();
    run.database();
    for (name, why) in LEFT_BEHIND {
        if home.root.join(name).exists() {
            info!("migration: left {name} in {}: {why}", home.root.display());
            run.note.left.push(format!("{name}: {why}"));
        }
    }
    for dir in [home.quarantine_dir(), home.objects_dir()] {
        let _ = fs::create_dir_all(dir);
    }
    write_json_atomic(&note_path(&secure_root), &run.note)?;
    info!(
        "migration finished: {} moved, {} kept, {} left behind, {} problem(s)",
        run.note.moved.len(),
        run.note.kept.len(),
        run.note.left.len(),
        run.note.problems.len()
    );
    Ok(run.note)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hardened {
    pub prepared: secure::Prepared,
    pub note: Note,
}

pub fn harden(user_home: &Path, secure_root: &Path) -> Result<Hardened> {
    let prepared = secure::prepare_root(secure_root)?;
    if let secure::Prepared::Replaced(aside) = &prepared {
        warn!("{} was not created by Dwarpal; it was moved to {}", secure_root.display(), aside.display());
    }
    let home = Home::with_secure_root(user_home.to_path_buf(), secure_root.to_path_buf());
    let note = migrate(&home)?;
    secure::write_marker(secure_root, user_home)?;
    Ok(Hardened { prepared, note })
}

pub fn ensure_at_start(home: &Home) {
    if !home.is_hardened() {
        return;
    }
    let secure_root = home.secure_root();
    if !secure::is_trusted(&secure_root) || !secure::is_trusted(&secure::marker_path(&secure_root)) {
        if let Err(e) = harden(&home.root, &secure_root) {
            warn!("could not prepare the protected folder {}: {e:#}", secure_root.display());
            return;
        }
    } else if !done(home) {
        if let Err(e) = migrate(home) {
            warn!("could not move protection state into {}: {e:#}", secure_root.display());
        }
    }
    for dir in [home.quarantine_dir(), home.objects_dir()] {
        let _ = fs::create_dir_all(dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection::stealer::sacl::ArmedEntry;
    use crate::protection::vault::FileRecord;

    fn lab() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("Users").join("ana").join("AppData").join("Local").join("Dwarpal");
        fs::create_dir_all(&user).unwrap();
        let secure = dir.path().join("ProgramData").join("Dwarpal");
        fs::create_dir_all(&secure).unwrap();
        let home = Home::with_secure_root(user, secure);
        (dir, home)
    }

    #[test]
    fn moves_settings_vault_and_state_and_keeps_the_quarantine_for_the_user() {
        let (dir, home) = lab();
        let u = home.root.clone();
        let mut cfg = Config::default();
        cfg.exclude.push("my-games".into());
        write_json_atomic(&u.join("config.json"), &cfg).unwrap();
        fs::write(u.join("persistence-state.json"), b"{}").unwrap();
        fs::write(u.join("checkup-undo.json"), b"{}").unwrap();
        fs::create_dir_all(u.join("vault").join("objects")).unwrap();
        fs::write(u.join("vault").join("objects").join("abc"), b"object").unwrap();
        let docs = dir.path().join("Users").join("ana").join("Documents");
        let mut m = Manifest { roots: vec![docs.clone()], ..Manifest::default() };
        m.files.insert(docs.join("a.txt"), FileRecord { sha256: "abc".into(), size: 6 });
        write_json_atomic(&u.join("vault").join("manifest.json"), &m).unwrap();
        fs::create_dir_all(u.join("quarantine")).unwrap();
        fs::write(u.join("quarantine").join("q1.json"), b"{}").unwrap();
        fs::create_dir_all(u.join("tripwire")).unwrap();
        fs::write(u.join("tripwire").join("x.bin"), b"decoy").unwrap();

        let note = migrate(&home).unwrap();
        assert!(note.problems.is_empty(), "{:?}", note.problems);
        let s = home.secure_root();
        let moved: Config = read_json(&s.join("config.json")).unwrap();
        assert!(moved.exclude.contains(&"my-games".to_string()));
        assert!(!u.join("config.json").exists());
        assert!(s.join("persistence-state.json").is_file());
        assert_eq!(fs::read(s.join("vault").join("objects").join("abc")).unwrap(), b"object");
        let mm: Manifest = read_json(&s.join("vault").join("manifest.json")).unwrap();
        assert_eq!(mm.files.len(), 1);
        assert!(s.join("tripwire").join("x.bin").is_file());
        assert!(u.join(USER_QUARANTINE_DIR).join("q1.json").is_file());
        assert!(!u.join("quarantine").exists());
        assert!(u.join("checkup-undo.json").is_file());
        assert!(!s.join("checkup-undo.json").exists());
        assert!(note.left.iter().any(|l| l.starts_with("checkup-undo.json")));
        assert!(done(&home));
        assert_eq!(migrate(&home).unwrap(), note);
        assert_eq!(home.load_config().unwrap().exclude, moved.exclude);
    }

    #[test]
    fn never_overwrites_protected_state_and_never_loses_the_user_copy() {
        let (_dir, home) = lab();
        let u = home.root.clone();
        fs::write(u.join("config.json"), br#"{"heuristic_threshold": 10}"#).unwrap();
        fs::write(home.secure_root().join("config.json"), br#"{"heuristic_threshold": 90}"#).unwrap();
        fs::write(u.join("signatures.json"), b"not json").unwrap();
        let note = migrate(&home).unwrap();
        assert_eq!(home.load_config().unwrap().heuristic_threshold, 90);
        assert!(u.join("config.json").is_file());
        assert!(u.join("signatures.json").is_file());
        assert!(!home.secure_root().join("signatures.json").exists());
        assert_eq!(note.problems.len(), 1);
        assert_eq!(note.kept.len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn does_not_follow_junctions_planted_in_the_user_folder() {
        let (dir, home) = lab();
        let victim = dir.path().join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("keep.dll"), b"system file").unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(home.root.join("tripwire"))
            .arg(&victim)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let note = migrate(&home).unwrap();
        assert!(victim.join("keep.dll").is_file());
        assert!(!home.secure_root().join("tripwire").join("keep.dll").exists());
        assert!(note.problems.iter().any(|p| p.contains("link")), "{:?}", note.problems);
    }

    #[test]
    fn manifest_and_arm_state_drop_entries_outside_the_user() {
        let windir = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
        let docs = PathBuf::from(r"C:\Users\ana\Documents");
        let mut m = Manifest { roots: vec![docs.clone(), windir.clone()], ..Manifest::default() };
        m.files.insert(docs.join("a.txt"), FileRecord { sha256: "a".into(), size: 1 });
        m.files.insert(windir.join("System32").join("x.dll"), FileRecord { sha256: "b".into(), size: 1 });
        let cleaned: Manifest =
            serde_json::from_slice(&clean_manifest(&serde_json::to_vec(&m).unwrap()).unwrap()).unwrap();
        assert_eq!(cleaned.roots, vec![docs.clone()]);
        assert_eq!(cleaned.files.len(), 1);

        let mut st = ArmState::default();
        st.entries.insert("a".into(), ArmedEntry { path: docs.join("Login Data"), ..ArmedEntry::default() });
        st.entries.insert("b".into(), ArmedEntry { path: windir.join("System32"), ..ArmedEntry::default() });
        let raw = serde_json::to_vec(&st).unwrap();
        let kept: ArmState =
            serde_json::from_slice(&clean_arm_state(&raw, Some(Path::new(r"C:\Users\ana"))).unwrap()).unwrap();
        assert_eq!(kept.entries.len(), 1);
        let none: ArmState = serde_json::from_slice(&clean_arm_state(&raw, None).unwrap()).unwrap();
        assert!(none.entries.is_empty());
        assert_eq!(
            profile_of(Path::new(r"C:\Users\ana\AppData\Local\Dwarpal"), None),
            Some(PathBuf::from(r"C:\Users\ana"))
        );
    }
}
