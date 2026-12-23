use crate::config::Home;
use crate::util::{clear_readonly, read_json, sha256_bytes, write_atomic, write_json_atomic};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const KEY: &[u8] = b"dwarpal-quarantine-key";

fn scramble(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()];
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: String,
    pub threat: String,
    pub size: u64,
    pub quarantined_at: String,
}

#[derive(Debug)]
pub struct Quarantine {
    dir: PathBuf,
}

impl Quarantine {
    pub fn new(home: &Home) -> Self {
        Self { dir: home.quarantine_dir() }
    }

    fn blob(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }
    fn meta(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn isolate(&self, path: &Path, threat: &str) -> Result<QEntry> {
        let mut data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let sha = sha256_bytes(&data);
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let mut id = format!("{stamp}-{}", &sha[..10]);
        let mut n = 1;
        while self.meta(&id).exists() {
            id = format!("{stamp}-{}-{n}", &sha[..10]);
            n += 1;
        }
        let entry = QEntry {
            id: id.clone(),
            original_path: path.to_path_buf(),
            sha256: sha,
            threat: threat.to_string(),
            size: data.len() as u64,
            quarantined_at: crate::util::now(),
        };
        scramble(&mut data);
        fs::write(self.blob(&id), &data)?;
        write_json_atomic(&self.meta(&id), &entry)?;

        clear_readonly(path);
        if let Err(e) = fs::remove_file(path) {
            let _ = fs::remove_file(self.blob(&id));
            let _ = fs::remove_file(self.meta(&id));
            return Err(e).with_context(|| format!("could not remove {} (in use?)", path.display()));
        }
        Ok(entry)
    }

    pub fn list(&self) -> Result<Vec<QEntry>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "json") {
                if let Ok(q) = read_json::<QEntry>(&path) {
                    out.push(q);
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn get(&self, id: &str) -> Result<QEntry> {
        let meta = self.meta(id);
        if !meta.exists() {
            bail!("no quarantine entry with id {id}");
        }
        read_json(&meta)
    }

    pub fn restore(&self, id: &str, force: bool) -> Result<QEntry> {
        let entry = self.get(id)?;
        if entry.original_path.exists() && !force {
            bail!("{} already exists (use --force to overwrite)", entry.original_path.display());
        }
        let mut data = fs::read(self.blob(id))?;
        scramble(&mut data);
        if sha256_bytes(&data) != entry.sha256 {
            bail!("quarantined copy of {id} is corrupted");
        }
        write_atomic(&entry.original_path, &data)?;
        fs::remove_file(self.blob(id))?;
        fs::remove_file(self.meta(id))?;
        Ok(entry)
    }

    pub fn delete(&self, id: &str) -> Result<QEntry> {
        let entry = self.get(id)?;
        let _ = fs::remove_file(self.blob(id));
        fs::remove_file(self.meta(id))?;
        Ok(entry)
    }
}
