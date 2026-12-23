use crate::config::{Config, Home};
use crate::detection::signatures::{SignatureDb, SignatureFile};
use crate::util::{sha256_bytes, sha256_file};
use anyhow::Result;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub enum Verdict {
    Clean,
    Suspicious { score: u32, reasons: Vec<String> },
    Malicious { threat: String },
}

#[derive(Debug)]
pub struct Scanner {
    db: SignatureDb,
    threshold: u32,
    max_bytes: u64,
    home_root: PathBuf,
    exclude: Vec<String>,
    trusted: HashSet<String>,
}

const EXECUTABLE_EXT: &[&str] =
    &["exe", "scr", "com", "bat", "cmd", "js", "jse", "vbs", "vbe", "ps1", "hta", "pif", "lnk", "msi"];
const DOCUMENT_EXT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "mp3", "mp4", "zip", "rar",
];

impl Scanner {
    pub fn new(home: &Home, cfg: &Config) -> Result<Self> {
        let sigs = SignatureFile::load_or_builtin(&home.signatures_path())?;
        Ok(Self {
            db: SignatureDb::new(&sigs)?,
            threshold: cfg.heuristic_threshold,
            max_bytes: cfg.max_scan_bytes,
            home_root: home.root.clone(),
            exclude: cfg.exclude.iter().map(|e| e.to_lowercase()).collect(),
            trusted: cfg.trusted.iter().map(|h| h.to_lowercase()).collect(),
        })
    }

    pub fn db(&self) -> &SignatureDb {
        &self.db
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        if path.starts_with(&self.home_root) {
            return true;
        }
        if self.exclude.is_empty() {
            return false;
        }
        let s = path.to_string_lossy().to_lowercase();
        self.exclude.iter().any(|e| s.contains(e.as_str()))
    }

    pub fn scan_file(&self, path: &Path) -> Result<Verdict> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Ok(Verdict::Clean);
        }
        if meta.len() > self.max_bytes {
            let sha = sha256_file(path)?;
            if self.trusted.contains(&sha) {
                return Ok(Verdict::Clean);
            }
            return Ok(match self.db.lookup_hash(&sha) {
                Some(t) => Verdict::Malicious { threat: t.to_string() },
                None => Verdict::Clean,
            });
        }
        let data = fs::read(path)?;
        Ok(self.scan_bytes(path, &data))
    }

    pub fn scan_bytes(&self, path: &Path, data: &[u8]) -> Verdict {
        let sha = sha256_bytes(data);
        if self.trusted.contains(&sha) {
            return Verdict::Clean;
        }
        if let Some(t) = self.db.lookup_hash(&sha) {
            return Verdict::Malicious { threat: t.to_string() };
        }
        if let Some(t) = self.db.find_pattern(data) {
            return Verdict::Malicious { threat: t.to_string() };
        }
        let mut score = 0;
        let mut reasons = Vec::new();
        for (name, s) in self.db.heuristic_hits(data) {
            score += s;
            reasons.push(format!("{name} (+{s})"));
        }
        if let Some(reason) = double_extension(path) {
            score += 35;
            reasons.push(reason);
        }
        if score >= self.threshold {
            Verdict::Suspicious { score, reasons }
        } else {
            Verdict::Clean
        }
    }

    pub fn files_under(&self, root: &Path) -> Vec<PathBuf> {
        if root.is_file() {
            return vec![root.to_path_buf()];
        }
        WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !self.is_excluded(e.path()))
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect()
    }
}

fn double_extension(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let (prev, last) = (parts[parts.len() - 2], parts[parts.len() - 1]);
    (EXECUTABLE_EXT.contains(&last) && DOCUMENT_EXT.contains(&prev))
        .then(|| format!("Deceptive double extension .{prev}.{last} (+35)"))
}
