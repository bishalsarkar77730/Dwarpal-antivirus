use crate::config::{Config, Home};
use crate::detection::scanner::{Scanner, Verdict};
use crate::platform::safepath::{self, Area};
use crate::util::{normalize, read_json, sha256_bytes, sha256_file, write_atomic, write_json_atomic};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Manifest {
    pub roots: Vec<PathBuf>,
    pub files: BTreeMap<PathBuf, FileRecord>,
}

impl Manifest {
    pub fn root_for(&self, path: &Path) -> Option<&PathBuf> {
        self.roots.iter().find(|r| path.starts_with(r))
    }
}

#[derive(Debug)]
pub enum Heal {
    Intact,
    Untracked,
    Restored(&'static str),
    Failed(String),
}

#[derive(Debug, Default)]
pub struct ProtectReport {
    pub files: usize,
    pub bytes: u64,
    pub skipped_large: usize,
    pub refused: Vec<(PathBuf, String)>,
    pub errors: Vec<String>,
}

#[derive(Debug, Default)]
pub struct HealReport {
    pub checked: usize,
    pub restored: Vec<(PathBuf, &'static str)>,
    pub failed: Vec<(PathBuf, String)>,
}

type FileStamp = (u64, Option<SystemTime>, Option<SystemTime>);

const STAMP_SETTLE: Duration = Duration::from_secs(2);

fn stamp_of(md: &fs::Metadata) -> FileStamp {
    (md.len(), md.modified().ok(), md.created().ok())
}

#[derive(Debug)]
pub struct Vault {
    objects: PathBuf,
    manifest_path: PathBuf,
    max_bytes: u64,
    home: Home,
    verified: Mutex<HashMap<PathBuf, (FileStamp, String)>>,
}

impl Vault {
    pub fn new(home: &Home, cfg: &Config) -> Self {
        let root = crate::protection::snapshots::vaultdir::root(home, cfg);
        Self {
            objects: crate::protection::snapshots::vaultdir::objects_of(&root),
            manifest_path: crate::protection::snapshots::vaultdir::manifest_of(&root),
            max_bytes: cfg.max_protect_bytes,
            home: home.clone(),
            verified: Mutex::new(HashMap::new()),
        }
    }

    pub fn load(&self) -> Result<Manifest> {
        if self.manifest_path.exists() {
            read_json(&self.manifest_path)
        } else {
            Ok(Manifest::default())
        }
    }

    fn save(&self, m: &Manifest) -> Result<()> {
        write_json_atomic(&self.manifest_path, m)
    }

    fn store(&self, path: &Path) -> Result<FileRecord> {
        let data = safepath::read_no_follow(path)?;
        let sha = sha256_bytes(&data);
        let obj = self.objects.join(&sha);
        if !obj.exists() {
            write_atomic(&obj, &data)?;
        }
        Ok(FileRecord { sha256: sha, size: data.len() as u64 })
    }

    fn restore(&self, rec: &FileRecord, dest: &Path) -> Result<()> {
        let obj = self.objects.join(&rec.sha256);
        let data = fs::read(&obj).with_context(|| format!("vault copy of {} is missing", dest.display()))?;
        if sha256_bytes(&data) != rec.sha256 {
            bail!("vault copy of {} is corrupted", dest.display());
        }
        if dest.is_dir() {
            bail!("{} was replaced by a directory", dest.display());
        }
        safepath::write_atomic(dest, &data, Area::UserData)
    }

    pub fn protect(&self, root: &Path, scanner: &Scanner) -> Result<ProtectReport> {
        let root = normalize(root);
        if !root.is_dir() {
            bail!("{} is not a directory", root.display());
        }
        let mut m = self.load()?;
        if let Some(outer) = m.roots.iter().find(|r| root.starts_with(r) && **r != root) {
            bail!("{} is already covered by protected folder {}", root.display(), outer.display());
        }
        m.files.retain(|p, _| !p.starts_with(&root));
        m.roots.retain(|r| !r.starts_with(&root));
        m.roots.push(root.clone());

        let mut decoys: HashSet<PathBuf> =
            crate::protection::tripwire::TripwireState::load(&self.home).decoys.into_iter().map(|d| d.path).collect();
        decoys.extend(crate::protection::stealer::traps::paths(&self.home));
        let mut rep = ProtectReport::default();
        for entry in WalkDir::new(&root).follow_links(false) {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    rep.errors.push(e.to_string());
                    continue;
                }
            };
            if !entry.file_type().is_file() || scanner.is_excluded(entry.path()) || decoys.contains(entry.path()) {
                continue;
            }
            let path = entry.path();
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if len > self.max_bytes {
                rep.skipped_large += 1;
                continue;
            }
            match scanner.scan_file(path) {
                Ok(Verdict::Malicious { threat }) => {
                    rep.refused.push((path.to_path_buf(), threat));
                    continue;
                }
                Err(e) => {
                    rep.errors.push(format!("{}: {e:#}", path.display()));
                    continue;
                }
                Ok(_) => {}
            }
            match self.store(path) {
                Ok(rec) => {
                    rep.files += 1;
                    rep.bytes += rec.size;
                    m.files.insert(path.to_path_buf(), rec);
                }
                Err(e) => rep.errors.push(format!("{e:#}")),
            }
        }
        self.save(&m)?;
        self.gc(&m)?;
        Ok(rep)
    }

    pub fn unprotect(&self, root: &Path) -> Result<usize> {
        crate::protection::lock::require(&self.home)?;
        let root = normalize(root);
        let mut m = self.load()?;
        if !m.roots.contains(&root) {
            bail!("{} is not a protected folder", root.display());
        }
        let before = m.files.len();
        m.roots.retain(|r| *r != root);
        m.files.retain(|p, _| !p.starts_with(&root));
        self.save(&m)?;
        self.gc(&m)?;
        Ok(before - m.files.len())
    }

    pub fn heal_path(&self, m: &Manifest, path: &Path) -> Heal {
        self.heal_one(m, path, true)
    }

    fn heal_one(&self, m: &Manifest, path: &Path, hash: bool) -> Heal {
        let Some(rec) = m.files.get(path) else { return Heal::Untracked };
        let reason = match fs::metadata(path) {
            Err(_) => "deleted",
            Ok(md) if !md.is_file() => "replaced",
            Ok(md) if md.len() != rec.size => "modified",
            Ok(md) => {
                let stamp = stamp_of(&md);
                if !hash && self.known_intact(path, &stamp, &rec.sha256) {
                    return Heal::Intact;
                }
                match sha256_file(path) {
                    Ok(h) if h == rec.sha256 => {
                        self.remember(path, stamp, &rec.sha256);
                        return Heal::Intact;
                    }
                    Ok(_) => "modified",
                    Err(e) => return Heal::Failed(format!("{e:#}")),
                }
            }
        };
        self.forget(path);
        match self.restore(rec, path) {
            Ok(()) => Heal::Restored(reason),
            Err(e) => Heal::Failed(format!("{e:#}")),
        }
    }

    fn known_intact(&self, path: &Path, stamp: &FileStamp, sha: &str) -> bool {
        self.verified.lock().is_ok_and(|v| v.get(path).is_some_and(|(s, h)| s == stamp && h == sha))
    }

    fn remember(&self, path: &Path, stamp: FileStamp, sha: &str) {
        let settled = stamp.1.is_some_and(|m| SystemTime::now().duration_since(m).is_ok_and(|a| a >= STAMP_SETTLE));
        if let Ok(mut v) = self.verified.lock() {
            if settled {
                v.insert(path.to_path_buf(), (stamp, sha.to_string()));
            } else {
                v.remove(path);
            }
        }
    }

    fn forget(&self, path: &Path) {
        if let Ok(mut v) = self.verified.lock() {
            v.remove(path);
        }
    }

    pub fn heal_all(&self, m: &Manifest) -> HealReport {
        self.heal_every(m, false)
    }

    pub fn heal_all_full(&self, m: &Manifest) -> HealReport {
        self.heal_every(m, true)
    }

    fn heal_every(&self, m: &Manifest, hash: bool) -> HealReport {
        let mut rep = HealReport::default();
        for path in m.files.keys() {
            rep.checked += 1;
            match self.heal_one(m, path, hash) {
                Heal::Restored(why) => rep.restored.push((path.clone(), why)),
                Heal::Failed(e) => rep.failed.push((path.clone(), e)),
                Heal::Intact | Heal::Untracked => {}
            }
        }
        if let Ok(mut v) = self.verified.lock() {
            v.retain(|p, _| m.files.contains_key(p));
        }
        rep
    }

    fn gc(&self, m: &Manifest) -> Result<()> {
        let live: HashSet<&str> = m.files.values().map(|r| r.sha256.as_str()).collect();
        for entry in fs::read_dir(&self.objects)? {
            let path = entry?.path();
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if !live.contains(name.as_str()) {
                let _ = fs::remove_file(&path);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn age(path: &Path, when: SystemTime) {
        fs::OpenOptions::new().write(true).open(path).unwrap().set_modified(when).unwrap();
    }

    #[test]
    fn quick_sweeps_hash_only_files_whose_metadata_changed() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let cfg = Config::default();
        home.save_config(&cfg).unwrap();
        let docs = dir.path().join("docs");
        fs::create_dir_all(&docs).unwrap();
        let a = normalize(&docs.join("a.txt"));
        let b = normalize(&docs.join("b.txt"));
        fs::write(&a, b"alpha alpha").unwrap();
        fs::write(&b, b"bravo bravo").unwrap();
        let vault = Vault::new(&home, &cfg);
        let scanner = Scanner::new(&home, &cfg).unwrap();
        vault.protect(&docs, &scanner).unwrap();
        let m = vault.load().unwrap();
        let old = SystemTime::now() - Duration::from_secs(3600);
        age(&a, old);
        age(&b, old);
        assert!(vault.heal_all(&m).restored.is_empty());
        assert_eq!(vault.verified.lock().unwrap().len(), 2);

        fs::write(&a, b"ALPHA ALPHA").unwrap();
        let rep = vault.heal_all(&m);
        assert_eq!(rep.restored.len(), 1, "a normal edit changes the timestamp and is caught at once");
        assert_eq!(fs::read(&a).unwrap(), b"alpha alpha");

        fs::write(&b, b"BRAVO BRAVO").unwrap();
        age(&b, old);
        assert!(vault.heal_all(&m).restored.is_empty());
        let rep = vault.heal_all_full(&m);
        assert_eq!(rep.restored.len(), 1, "the periodic full pass catches an edit that hid its timestamp");
        assert_eq!(fs::read(&b).unwrap(), b"bravo bravo");
    }
}
