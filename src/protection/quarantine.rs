use crate::config::Home;
use crate::platform::safepath::{self, Area};
use crate::util::{read_json, sha256_bytes, write_json_atomic};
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Store {
    Protected,
    #[default]
    User,
}

impl Store {
    pub fn label(self) -> &'static str {
        match self {
            Store::Protected => "protected",
            Store::User => "user",
        }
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
    #[serde(default)]
    pub store: Store,
}

#[derive(Debug)]
pub struct Quarantine {
    home: Home,
    main: PathBuf,
    main_store: Store,
    user: Option<PathBuf>,
}

#[derive(Debug)]
pub struct SignedSystemFile(pub PathBuf);

impl std::fmt::Display for SignedSystemFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} is a signed Windows file and is never quarantined", self.0.display())
    }
}

impl std::error::Error for SignedSystemFile {}

pub fn is_signed_system_file(path: &Path) -> bool {
    let Some(root) = std::env::var_os("SystemRoot").filter(|v| !v.is_empty()).map(PathBuf::from) else {
        return false;
    };
    safepath::under(&safepath::long_path(&safepath::absolute(path)), &root)
        && crate::protection::persistence::trust::verify(path).is_signed()
}

impl Quarantine {
    pub fn new(home: &Home) -> Self {
        if home.is_hardened() {
            Self {
                home: home.clone(),
                main: home.quarantine_dir(),
                main_store: Store::Protected,
                user: Some(home.user_quarantine_dir()),
            }
        } else {
            Self { home: home.clone(), main: home.quarantine_dir(), main_store: Store::User, user: None }
        }
    }

    pub fn dirs(&self) -> Vec<(Store, PathBuf)> {
        let mut v = vec![(self.main_store, self.main.clone())];
        if let Some(u) = &self.user {
            v.push((Store::User, u.clone()));
        }
        v
    }

    fn dir_of(&self, store: Store) -> &Path {
        match (store, &self.user) {
            (Store::User, Some(u)) => u,
            _ => &self.main,
        }
    }

    fn blob(dir: &Path, id: &str) -> PathBuf {
        dir.join(format!("{id}.bin"))
    }

    fn meta(dir: &Path, id: &str) -> PathBuf {
        dir.join(format!("{id}.json"))
    }

    fn writable_store(&self) -> Result<Store> {
        if self.main_store == Store::User || self.main.parent().is_some_and(|p| p.is_dir()) {
            let _ = fs::create_dir_all(&self.main);
            if self.main_store == Store::User || crate::platform::secure::can_write(&self.main) {
                return Ok(self.main_store);
            }
        }
        match &self.user {
            Some(u) => {
                fs::create_dir_all(u).with_context(|| format!("creating {}", u.display()))?;
                Ok(Store::User)
            }
            None => bail!("the quarantine folder {} cannot be written", self.main.display()),
        }
    }

    fn new_id(&self, sha: &str) -> String {
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let mut id = format!("{stamp}-{}", &sha[..10]);
        let mut n = 1;
        while self.dirs().iter().any(|(_, d)| Self::meta(d, &id).exists()) {
            id = format!("{stamp}-{}-{n}", &sha[..10]);
            n += 1;
        }
        id
    }

    pub fn isolate_bytes(&self, original: &Path, mut data: Vec<u8>, threat: &str) -> Result<QEntry> {
        let store = self.writable_store()?;
        let dir = self.dir_of(store).to_path_buf();
        let sha = sha256_bytes(&data);
        let id = self.new_id(&sha);
        let entry = QEntry {
            id: id.clone(),
            original_path: original.to_path_buf(),
            sha256: sha,
            threat: threat.to_string(),
            size: data.len() as u64,
            quarantined_at: crate::util::now(),
            store,
        };
        scramble(&mut data);
        fs::write(Self::blob(&dir, &id), &data)
            .with_context(|| format!("writing {}", Self::blob(&dir, &id).display()))?;
        if let Err(e) = write_json_atomic(&Self::meta(&dir, &id), &entry) {
            let _ = fs::remove_file(Self::blob(&dir, &id));
            return Err(e);
        }
        Ok(entry)
    }

    fn forget(&self, entry: &QEntry) {
        let dir = self.dir_of(entry.store);
        let _ = fs::remove_file(Self::blob(dir, &entry.id));
        let _ = fs::remove_file(Self::meta(dir, &entry.id));
    }

    pub fn isolate(&self, path: &Path, threat: &str) -> Result<QEntry> {
        if is_signed_system_file(path) {
            return Err(anyhow::Error::new(SignedSystemFile(path.to_path_buf())));
        }
        if crate::detection::feeds::is_own_file(&self.home, path) {
            bail!("{} belongs to Dwarpal's detection database and is never quarantined", path.display());
        }
        let data = safepath::read_no_follow(path)?;
        let entry = self.isolate_bytes(path, data, threat)?;
        if let Err(e) = safepath::remove_file(path, Area::Anywhere) {
            self.forget(&entry);
            return Err(e).with_context(|| format!("could not remove {} (in use?)", path.display()));
        }
        Ok(entry)
    }

    pub fn list(&self) -> Result<Vec<QEntry>> {
        let mut out = Vec::new();
        for (store, dir) in self.dirs() {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if store == self.main_store => {
                    return Err(e).with_context(|| format!("reading {}", dir.display()));
                }
                Err(_) => continue,
            };
            for entry in entries {
                let path = entry?.path();
                if path.extension().is_some_and(|e| e == "json") {
                    if let Ok(mut q) = read_json::<QEntry>(&path) {
                        q.store = store;
                        out.push(q);
                    }
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn get(&self, id: &str) -> Result<QEntry> {
        if id.is_empty() || id.contains(['/', '\\', ':']) || id.contains("..") {
            bail!("no quarantine entry with id {id}");
        }
        for (store, dir) in self.dirs() {
            let meta = Self::meta(&dir, id);
            if meta.exists() {
                let mut q: QEntry = read_json(&meta)?;
                q.store = store;
                return Ok(q);
            }
        }
        bail!("no quarantine entry with id {id}")
    }

    fn require_write(&self, entry: &QEntry) -> Result<()> {
        if entry.store == Store::Protected && !crate::platform::secure::can_write(self.dir_of(entry.store)) {
            return Err(crate::config::needs_admin_error(format!(
                "quarantine entry {} is in the protected quarantine; restoring or deleting it needs administrator rights",
                entry.id
            )));
        }
        Ok(())
    }

    pub fn restore(&self, id: &str, force: bool) -> Result<QEntry> {
        let entry = self.get(id)?;
        self.require_write(&entry)?;
        if entry.original_path.exists() && !force {
            bail!("{} already exists (use --force to overwrite)", entry.original_path.display());
        }
        let dir = self.dir_of(entry.store);
        let mut data = fs::read(Self::blob(dir, id))?;
        scramble(&mut data);
        if sha256_bytes(&data) != entry.sha256 {
            bail!("quarantined copy of {id} is corrupted");
        }
        safepath::write_atomic(&entry.original_path, &data, Area::Anywhere)?;
        fs::remove_file(Self::blob(dir, id))?;
        fs::remove_file(Self::meta(dir, id))?;
        Ok(entry)
    }

    pub fn delete(&self, id: &str) -> Result<QEntry> {
        let entry = self.get(id)?;
        self.require_write(&entry)?;
        let dir = self.dir_of(entry.store);
        let _ = fs::remove_file(Self::blob(dir, id));
        fs::remove_file(Self::meta(dir, id))?;
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(dir: &Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, b"MZ quarantine me").unwrap();
        p
    }

    #[test]
    fn plain_mode_uses_one_user_store() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let q = Quarantine::new(&home);
        let e = q.isolate(&sample(dir.path(), "a.exe"), "Test").unwrap();
        assert_eq!(e.store, Store::User);
        assert!(home.quarantine_dir().join(format!("{}.bin", e.id)).is_file());
        assert_eq!(q.list().unwrap()[0].store, Store::User);
        q.restore(&e.id, false).unwrap();
        assert!(dir.path().join("a.exe").is_file());
    }

    #[test]
    fn hardened_mode_prefers_the_protected_store_and_lists_both() {
        let dir = tempfile::tempdir().unwrap();
        let secure = dir.path().join("secure");
        fs::create_dir_all(&secure).unwrap();
        let home = Home::with_secure_root(dir.path().join("home"), secure.clone());
        fs::create_dir_all(&home.root).unwrap();
        let q = Quarantine::new(&home);
        let e = q.isolate(&sample(dir.path(), "b.exe"), "Test").unwrap();
        assert_eq!(e.store, Store::Protected);
        assert!(secure.join("quarantine").join(format!("{}.json", e.id)).is_file());
        let user_dir = home.user_quarantine_dir();
        fs::create_dir_all(&user_dir).unwrap();
        let mut moved = e.clone();
        moved.id = "20000101-000000-aaaaaaaaaa".into();
        let mut data = b"MZ quarantine me".to_vec();
        scramble(&mut data);
        fs::write(user_dir.join(format!("{}.bin", moved.id)), &data).unwrap();
        moved.original_path = dir.path().join("c.exe");
        write_json_atomic(&user_dir.join(format!("{}.json", moved.id)), &moved).unwrap();
        let list = q.list().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list.iter().find(|x| x.id == moved.id).unwrap().store, Store::User);
        q.restore(&moved.id, false).unwrap();
        assert!(dir.path().join("c.exe").is_file());
        q.delete(&e.id).unwrap();
        assert!(q.list().unwrap().is_empty());
        assert!(q.get("..\\x").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_protected_store_the_process_cannot_write_falls_back_to_the_user_store() {
        if crate::platform::is_elevated() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let secure = dir.path().join("secure");
        fs::create_dir_all(secure.join("quarantine")).unwrap();
        let home = Home::with_secure_root(dir.path().join("home"), secure.clone());
        fs::create_dir_all(&home.root).unwrap();
        let q = Quarantine::new(&home);
        let first = q.isolate(&sample(dir.path(), "d.exe"), "Test").unwrap();
        crate::platform::secure::apply(&secure, crate::platform::secure::PROTECTED_DACL).unwrap();
        let second = q.isolate(&sample(dir.path(), "e.exe"), "Test").unwrap();
        assert_eq!(second.store, Store::User);
        assert!(!dir.path().join("e.exe").exists());
        let e = q.restore(&first.id, false).unwrap_err();
        assert!(crate::config::needs_admin(&e), "{e:#}");
        assert!(crate::config::needs_admin(&q.delete(&first.id).unwrap_err()));
        q.restore(&second.id, false).unwrap();
        assert!(dir.path().join("e.exe").is_file());
        crate::platform::secure::apply(&secure, "D:(A;OICI;FA;;;WD)").unwrap();
        crate::platform::secure::apply(&secure.join("quarantine"), "D:AI(A;OICI;FA;;;WD)").unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn signed_windows_files_are_never_quarantined() {
        let notepad = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32").join("notepad.exe");
        if !notepad.is_file() || crate::platform::is_elevated() {
            return;
        }
        assert!(is_signed_system_file(&notepad));
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let e = Quarantine::new(&home).isolate(&notepad, "Test").unwrap_err();
        assert!(e.downcast_ref::<SignedSystemFile>().is_some(), "{e:#}");
        assert!(notepad.is_file());
    }
}
