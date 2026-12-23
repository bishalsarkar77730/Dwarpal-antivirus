use crate::config::{Config, Home};
use crate::detection::scanner::{Scanner, Verdict};
use crate::platform::safepath::{self, Area};
use crate::util::{normalize, read_json, sha256_bytes, sha256_file, write_atomic, write_json_atomic};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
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

#[derive(Debug)]
pub struct Vault {
    objects: PathBuf,
    manifest_path: PathBuf,
    max_bytes: u64,
    home: Home,
}

impl Vault {
    pub fn new(home: &Home, cfg: &Config) -> Self {
        Self {
            objects: home.objects_dir(),
            manifest_path: home.manifest_path(),
            max_bytes: cfg.max_protect_bytes,
            home: home.clone(),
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

        let decoys: HashSet<PathBuf> =
            crate::protection::tripwire::TripwireState::load(&self.home).decoys.into_iter().map(|d| d.path).collect();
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
        let Some(rec) = m.files.get(path) else { return Heal::Untracked };
        let reason = match fs::metadata(path) {
            Err(_) => "deleted",
            Ok(md) if !md.is_file() => "replaced",
            Ok(md) if md.len() != rec.size => "modified",
            Ok(_) => match sha256_file(path) {
                Ok(h) if h == rec.sha256 => return Heal::Intact,
                Ok(_) => "modified",
                Err(e) => return Heal::Failed(format!("{e:#}")),
            },
        };
        match self.restore(rec, path) {
            Ok(()) => Heal::Restored(reason),
            Err(e) => Heal::Failed(format!("{e:#}")),
        }
    }

    pub fn heal_all(&self, m: &Manifest) -> HealReport {
        let mut rep = HealReport::default();
        for path in m.files.keys() {
            rep.checked += 1;
            match self.heal_path(m, path) {
                Heal::Restored(why) => rep.restored.push((path.clone(), why)),
                Heal::Failed(e) => rep.failed.push((path.clone(), e)),
                Heal::Intact | Heal::Untracked => {}
            }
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
