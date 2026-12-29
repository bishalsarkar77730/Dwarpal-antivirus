use crate::config::{Config, Home};
use crate::detection::bazaar;
use crate::detection::hashdb::{self, Entry, HashDb};
use crate::detection::knowngood::{self, Sample};
use crate::detection::location::{self, dir_size, NEEDED_BYTES};
use crate::detection::md5list::{self, Md5List};
use crate::detection::sandbox::{self, Content};
use crate::detection::yara::{self, YaraRules};
use crate::detection::yarapack::{self, RepoInfo};
use crate::util::{read_json, sha256_bytes, sha256_file, write_atomic, write_json_atomic};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

pub use crate::detection::location::{check_location, LocationInfo};

pub const HASHES_FILE: &str = "hashes.bin";
pub const RULES_FILE: &str = "rules.yar";
const LEGACY_FILES: &[&str] = &["rules.yarc"];
pub const ADVISORY_FILE: &str = "advisory.bin";
pub const VIRUSSHARE_FILE: &str = "virusshare.bin";
pub const VIRUSSHARE_LISTS: u32 = 520;
const KNOWN_FILES: &[&str] = &[HASHES_FILE, RULES_FILE, ADVISORY_FILE, VIRUSSHARE_FILE];
const MAX_ADVISORY: usize = 300_000;
const MAX_LIST_FILE: u64 = 64 * 1024 * 1024;
const MAX_LIST_SET: u64 = 4 * 1024 * 1024 * 1024;
const MAX_LIST_NUMBER: u32 = 10_000;
const LIST_NAMES: &str =
    "they are named like VirusShare_00519.md5, or VirusShare_0-510_MR4n6_Hash_Sets_RAW_2026_Q3.zip from MantaRay";
const PART_FILE: &str = ".malwarebazaar-full.part";
const MAX_FULL_FEED: u64 = 1024 * 1024 * 1024;
const MAX_SMALL_FEED: u64 = 128 * 1024 * 1024;
const MAX_RULE_PACK: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DetectionConfig {
    pub hashes: bool,
    pub yara: bool,
    pub update_hours: u64,
    pub full_refresh_days: u64,
    pub abuse_ch_auth_key: String,
    pub hash_full_url: String,
    pub hash_recent_url: String,
    pub extra_hash_feeds: Vec<String>,
    pub max_hashes: usize,
    pub yara_url: String,
    pub yara_max_bytes: u64,
    pub yara_timeout_ms: u64,
    pub yara_disabled_rules: Vec<String>,
    pub sandbox: bool,
    pub data_dir: Option<PathBuf>,
    pub location_confirmed: bool,
    pub threatfox_url: String,
    pub urlhaus_url: String,
    pub virusshare: bool,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            hashes: true,
            yara: true,
            update_hours: 24,
            full_refresh_days: 30,
            abuse_ch_auth_key: String::new(),
            hash_full_url: "https://mb-api.abuse.ch/v2/files/exports/{auth_key}/full.csv.zip".into(),
            hash_recent_url: "https://mb-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv".into(),
            extra_hash_feeds: vec![],
            max_hashes: 3_000_000,
            yara_url: "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip".into(),
            yara_max_bytes: 32 * 1024 * 1024,
            yara_timeout_ms: 5000,
            yara_disabled_rules: vec![],
            sandbox: true,
            data_dir: None,
            location_confirmed: false,
            threatfox_url: "https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/full.csv.zip".into(),
            urlhaus_url: "https://urlhaus-api.abuse.ch/v1/payloads/recent/".into(),
            virusshare: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileRecord {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DbManifest {
    pub version: u64,
    pub dir: Option<PathBuf>,
    pub files: BTreeMap<String, FileRecord>,
    pub updated: Option<String>,
    pub updated_unix: u64,
    pub last_attempt_unix: u64,
    pub last_error: Option<String>,
    pub hashes_unix: u64,
    pub hashes_full_unix: u64,
    pub hash_count: usize,
    pub hash_sources: Vec<String>,
    pub full_retry_unix: u64,
    pub hash_notice: Option<String>,
    pub yara_unix: u64,
    pub yara_release: Option<String>,
    pub yara_rules: usize,
    pub yara_rejected: usize,
    pub yara_repos: Vec<RepoInfo>,
    pub advisory_count: usize,
    pub virusshare_count: u64,
    pub virusshare_lists: BTreeSet<u32>,
}

impl DbManifest {
    pub fn load(home: &Home) -> Self {
        read_json(&manifest_path(home)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        home.write_secure_json(&manifest_path(home), self)
    }

    fn bump(&mut self) {
        self.version = unix_millis().max(self.version + 1);
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateReport {
    pub hashes: usize,
    pub hashes_added: usize,
    pub yara_rules: usize,
    pub yara_rejected: usize,
    pub changed: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DbStatus {
    pub dir: PathBuf,
    pub location_confirmed: bool,
    pub version: u64,
    pub updated: Option<String>,
    pub last_error: Option<String>,
    pub hashes_enabled: bool,
    pub yara_enabled: bool,
    pub auth_key_set: bool,
    pub auth_key_needed: bool,
    pub hash_count: usize,
    pub yara_rules: usize,
    pub yara_release: Option<String>,
    pub size_on_disk: u64,
    pub free_bytes: Option<u64>,
    pub needed_bytes: u64,
    pub files: Vec<FileStatus>,
    pub hash_sources: Vec<String>,
    pub notice: Option<String>,
    pub updating: bool,
    pub progress: Option<Progress>,
    pub yara_repos: Vec<RepoInfo>,
    pub advisory_count: usize,
    pub virusshare_enabled: bool,
    pub virusshare_count: u64,
    pub virusshare_lists: usize,
    pub virusshare_total_lists: u32,
    pub virusshare_next: Option<u32>,
    pub virusshare_bytes: u64,
    pub sandbox: sandbox::Status,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FileStatus {
    pub name: String,
    pub size: u64,
    pub intact: bool,
}

pub fn manifest_path(home: &Home) -> PathBuf {
    home.secure_path("db-manifest.json")
}

fn lock_path(home: &Home) -> PathBuf {
    home.secure_path("db-update.lock")
}

fn progress_path(home: &Home) -> PathBuf {
    home.secure_path("db-progress.json")
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Progress {
    pub step: String,
    pub done: u64,
    pub total: Option<u64>,
}

struct Meter {
    path: PathBuf,
    now: Progress,
    written: Option<Instant>,
}

const METER_EVERY: Duration = Duration::from_millis(700);

thread_local! {
    static METER: RefCell<Option<Meter>> = const { RefCell::new(None) };
}

struct MeterGuard;

impl MeterGuard {
    fn start(home: &Home) -> Self {
        let path = progress_path(home);
        METER.with_borrow_mut(|m| *m = Some(Meter { path, now: Progress::default(), written: None }));
        meter_step("starting");
        Self
    }
}

impl Drop for MeterGuard {
    fn drop(&mut self) {
        if let Some(m) = METER.with_borrow_mut(Option::take) {
            let _ = fs::remove_file(m.path);
        }
    }
}

fn meter_step(step: &str) {
    METER.with_borrow_mut(|m| {
        if let Some(m) = m {
            m.now = Progress { step: step.into(), done: 0, total: None };
            m.written = Some(Instant::now());
            let _ = write_json_atomic(&m.path, &m.now);
        }
    });
}

fn meter_bytes(done: u64, total: Option<u64>) {
    METER.with_borrow_mut(|m| {
        if let Some(m) = m {
            let first = m.now.done == 0;
            m.now.done = done;
            m.now.total = total;
            if first || m.written.is_none_or(|t| t.elapsed() >= METER_EVERY) {
                m.written = Some(Instant::now());
                let _ = write_json_atomic(&m.path, &m.now);
            }
        }
    });
}

pub fn db_dir(home: &Home, cfg: &DetectionConfig) -> PathBuf {
    cfg.data_dir.clone().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| home.secure_path("db"))
}

pub fn version(home: &Home) -> u64 {
    DbManifest::load(home).version
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn unix_millis() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

struct UpdateLock(PathBuf);

const LOCK_MAX_AGE: Duration = Duration::from_secs(3 * 3600);

fn lock_holder_alive(pid: u32) -> bool {
    if pid == 0 || !crate::platform::process_alive(pid) {
        return false;
    }
    #[cfg(windows)]
    {
        crate::platform::image_path(pid).is_none_or(|p| {
            p.file_stem().is_some_and(|n| n.to_string_lossy().to_ascii_lowercase().starts_with("dwarpal"))
        })
    }
    #[cfg(not(windows))]
    {
        true
    }
}

fn lock_is_live(path: &Path) -> bool {
    let fresh = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age <= LOCK_MAX_AGE);
    let pid = fs::read_to_string(path).ok().and_then(|t| t.trim().parse::<u32>().ok());
    fresh && pid.is_some_and(lock_holder_alive)
}

pub fn update_running(home: &Home) -> bool {
    lock_is_live(&lock_path(home))
}

impl UpdateLock {
    fn take(home: &Home) -> Result<Self> {
        let path = lock_path(home);
        if !home.is_hardened() {
            fs::create_dir_all(home.secure_root())?;
        }
        let stale = path.exists() && !lock_is_live(&path);
        if stale {
            let _ = fs::remove_file(&path);
        }
        match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                Ok(Self(path))
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                Err(crate::config::needs_admin_error(format!(
                    "the detection database is protected; {} can only be changed by an administrator",
                    path.display()
                )))
            }
            Err(_) => bail!("another detection database update or move is already running"),
        }
    }
}

impl Drop for UpdateLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn verified_read(dir: &Path, manifest: &DbManifest, name: &str) -> Option<Vec<u8>> {
    let rec = manifest.files.get(name)?;
    let path = dir.join(name);
    let data = fs::read(&path).ok()?;
    if data.len() as u64 != rec.size || !sha256_bytes(&data).eq_ignore_ascii_case(&rec.sha256) {
        log::warn!(
            "detection database file {} does not match its manifest; ignoring it until the next update",
            path.display()
        );
        return None;
    }
    Some(data)
}

fn file_intact(dir: &Path, rec: &FileRecord, name: &str) -> bool {
    let path = dir.join(name);
    fs::metadata(&path).is_ok_and(|m| m.len() == rec.size)
        && sha256_file(&path).is_ok_and(|s| s.eq_ignore_ascii_case(&rec.sha256))
}

pub fn own_paths(home: &Home, cfg: &DetectionConfig) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let dir = db_dir(home, cfg);
    let names = KNOWN_FILES.iter().chain(LEGACY_FILES).chain([&PART_FILE]);
    let files = names.map(|n| dir.join(n)).collect();
    (vec![dir.join("extensions")], files)
}

pub fn is_own_file(home: &Home, path: &Path) -> bool {
    let Ok(cfg) = home.load_config() else { return false };
    let (dirs, files) = own_paths(home, &cfg.detection);
    let path = crate::platform::safepath::key(path);
    let under = |d: &PathBuf| path.starts_with(&format!("{}\\", crate::platform::safepath::key(d)));
    files.iter().any(|f| crate::platform::safepath::key(f) == path) || dirs.iter().any(under)
}

fn lost_files(dir: &Path, manifest: &DbManifest) -> bool {
    [RULES_FILE, HASHES_FILE].iter().any(|n| manifest.files.contains_key(*n) && !dir.join(n).is_file())
}

fn file_on_record(dir: &Path, manifest: &DbManifest, name: &str) -> bool {
    manifest.files.get(name).is_some_and(|rec| file_intact(dir, rec, name))
}

#[derive(Debug, Clone)]
pub struct Loaded {
    pub hashes: Option<Arc<HashDb>>,
    pub content: Arc<Content>,
    pub advisory: Option<Arc<HashDb>>,
    pub virusshare: Option<Arc<Md5List>>,
    pub version: u64,
}

type CacheKey = (PathBuf, PathBuf, u64, bool, bool, bool, bool, u64, u64, Vec<String>);

#[derive(Default)]
struct CacheSlot {
    key: Option<CacheKey>,
    hashes: Weak<HashDb>,
    content: Weak<Content>,
    advisory: Weak<HashDb>,
    virusshare: Weak<Md5List>,
}

static CACHE: Mutex<Option<CacheSlot>> = Mutex::new(None);

pub fn load(home: &Home, cfg: &DetectionConfig) -> Loaded {
    let manifest = DbManifest::load(home);
    let dir = db_dir(home, cfg);
    let key: CacheKey = (
        home.root.clone(),
        dir.clone(),
        manifest.version,
        cfg.hashes,
        cfg.yara,
        cfg.virusshare,
        cfg.sandbox,
        cfg.yara_max_bytes,
        cfg.yara_timeout_ms,
        cfg.yara_disabled_rules.clone(),
    );
    let rules_ok = |c: &Arc<Content>| !cfg.yara || c.has_rules() || !manifest.files.contains_key(RULES_FILE);
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let slot = guard.get_or_insert_with(CacheSlot::default);
    if slot.key.as_ref() == Some(&key) {
        let hashes = slot.hashes.upgrade();
        let content = slot.content.upgrade().filter(rules_ok);
        let hashes_ok = !cfg.hashes || hashes.is_some() || !manifest.files.contains_key(HASHES_FILE);
        let advisory = slot.advisory.upgrade();
        let virusshare = slot.virusshare.upgrade();
        let advisory_ok = !cfg.hashes || advisory.is_some() || !manifest.files.contains_key(ADVISORY_FILE);
        let virusshare_ok = !cfg.virusshare || virusshare.is_some() || !manifest.files.contains_key(VIRUSSHARE_FILE);
        if let Some(content) = content.filter(|_| hashes_ok && advisory_ok && virusshare_ok) {
            return Loaded { hashes, content, advisory, virusshare, version: manifest.version };
        }
    }
    let hashes = if cfg.hashes { load_hashes(&dir, &manifest, HASHES_FILE) } else { None };
    let advisory = if cfg.hashes { load_hashes(&dir, &manifest, ADVISORY_FILE) } else { None };
    let virusshare = if cfg.virusshare { load_virusshare(&dir, &manifest) } else { None };
    let content = match slot.content.upgrade().filter(|c| rules_ok(c) && slot.key.as_ref() == Some(&key)) {
        Some(same) => same,
        None => {
            let sources = if cfg.yara { rule_sources(&dir, &manifest, cfg) } else { vec![] };
            let options = sandbox::Options {
                sandbox: cfg.sandbox,
                max_bytes: cfg.yara_max_bytes,
                timeout: Duration::from_millis(cfg.yara_timeout_ms.max(100)),
            };
            let same_place = slot.key.as_ref().is_some_and(|k| k.0 == key.0 && k.1 == key.1);
            Content::new(home, &sources, options, slot.content.upgrade().filter(|_| same_place))
        }
    };
    slot.key = Some(key);
    slot.hashes = hashes.as_ref().map(Arc::downgrade).unwrap_or_default();
    slot.content = Arc::downgrade(&content);
    slot.advisory = advisory.as_ref().map(Arc::downgrade).unwrap_or_default();
    slot.virusshare = virusshare.as_ref().map(Arc::downgrade).unwrap_or_default();
    Loaded { hashes, content, advisory, virusshare, version: manifest.version }
}

fn load_virusshare(dir: &Path, manifest: &DbManifest) -> Option<Arc<Md5List>> {
    let rec = manifest.files.get(VIRUSSHARE_FILE)?;
    let path = dir.join(VIRUSSHARE_FILE);
    if fs::metadata(&path).ok()?.len() != rec.size {
        log::warn!("{} does not match its manifest; ignoring it", path.display());
        return None;
    }
    Md5List::open(&path).map_err(|e| log::warn!("VirusShare list unreadable: {e:#}")).ok().map(Arc::new)
}

fn load_hashes(dir: &Path, manifest: &DbManifest, name: &str) -> Option<Arc<HashDb>> {
    let data = verified_read(dir, manifest, name)?;
    match HashDb::from_bytes(&dir.join(name), &data) {
        Ok(db) if !db.is_empty() => Some(Arc::new(db)),
        Ok(_) => None,
        Err(e) => {
            log::warn!("hash database unreadable: {e:#}");
            None
        }
    }
}

fn rule_sources(dir: &Path, manifest: &DbManifest, cfg: &DetectionConfig) -> Vec<String> {
    let Some(src) = verified_read(dir, manifest, RULES_FILE) else { return vec![] };
    let src = String::from_utf8_lossy(&src).into_owned();
    let mut disabled = builtin_disabled_rules();
    disabled.extend(cfg.yara_disabled_rules.iter().cloned());
    let (trimmed, dropped) = yarapack::drop_rules(&src, &disabled);
    if dropped > 0 {
        vec![trimmed, src]
    } else {
        vec![src]
    }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(90))
        .user_agent("Dwarpal-Detection")
        .build()
}

fn redact(url: &str, key: &str) -> String {
    if key.is_empty() {
        url.to_string()
    } else {
        url.replace(key, "<auth-key>")
    }
}

fn resolve_url(url: &str, key: &str) -> Option<String> {
    if url.contains("{auth_key}") {
        (!key.is_empty()).then(|| url.replace("{auth_key}", key))
    } else {
        Some(url.to_string())
    }
}

#[derive(Debug)]
pub struct RateLimited {
    pub retry_after: Option<u64>,
}

impl std::fmt::Display for RateLimited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the server is limiting downloads right now (HTTP 429)")
    }
}

impl std::error::Error for RateLimited {}

const MAX_RATE_WAIT_SECS: u64 = 120;
const DEFAULT_FULL_RETRY_SECS: u64 = 3 * 3600;

fn retry_after(resp: &ureq::Response) -> Option<u64> {
    resp.header("Retry-After").and_then(|v| v.trim().parse::<u64>().ok())
}

fn call(req: ureq::Request) -> Result<ureq::Response> {
    match req.call() {
        Ok(r) => Ok(r),
        Err(ureq::Error::Status(429, r)) => Err(anyhow::Error::new(RateLimited { retry_after: retry_after(&r) })),
        Err(e) => Err(e.into()),
    }
}

fn rate_limited(e: &anyhow::Error) -> Option<&RateLimited> {
    e.chain().find_map(|c| c.downcast_ref::<RateLimited>())
}

fn in_about(secs: u64) -> String {
    let mins = secs.div_ceil(60).max(1);
    if mins < 90 {
        format!("in about {mins} minute{}", if mins == 1 { "" } else { "s" })
    } else {
        let hours = mins.div_ceil(60);
        format!("in about {hours} hours")
    }
}

fn download_bytes(url: &str, cap: u64) -> Result<(Vec<u8>, String)> {
    fetch_bytes(agent().get(url), cap)
}

fn download_with_key(url: &str, key: &str, cap: u64) -> Result<Vec<u8>> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(90))
        .user_agent("Dwarpal-Detection")
        .redirects(0)
        .build();
    fetch_bytes(agent.get(url).set("Auth-Key", key), cap).map(|(d, _)| d)
}

fn fetch_bytes(req: ureq::Request, cap: u64) -> Result<(Vec<u8>, String)> {
    let resp = call(req)?;
    let final_url = resp.get_url().to_string();
    let total = resp.header("Content-Length").and_then(|v| v.parse().ok());
    let mut data = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut reader = resp.into_reader().take(cap + 1);
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                meter_bytes(data.len() as u64, total);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    if data.len() as u64 > cap {
        bail!("download is larger than {} MB", cap / (1024 * 1024));
    }
    Ok((data, final_url))
}

const MAX_STALLED_RESUMES: u32 = 5;
const MAX_RESUMES: u32 = 400;

fn download_to(url: &str, dest: &Path, cap: u64, progress: &mut dyn FnMut(&str)) -> Result<u64> {
    let agent = agent();
    let mut out = File::create(dest).with_context(|| format!("creating {}", dest.display()))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    let mut shown = 0u64;
    let mut total: Option<u64> = None;
    let mut etag: Option<String> = None;
    let mut resumes = 0u32;
    let mut stalled = 0u32;
    loop {
        let mut req = agent.get(url);
        if done > 0 {
            req = req.set("Range", &format!("bytes={done}-"));
            if let Some(tag) = &etag {
                req = req.set("If-Range", tag);
            }
        }
        let resp = match call(req) {
            Ok(r) => r,
            Err(e) if done > 0 && resumes < MAX_RESUMES && stalled < MAX_STALLED_RESUMES => {
                resumes += 1;
                stalled += 1;
                let wait = match rate_limited(&e) {
                    Some(r) => match r.retry_after {
                        Some(w) if w > MAX_RATE_WAIT_SECS => return Err(e),
                        Some(w) => w,
                        None => 30,
                    },
                    None => u64::from(stalled),
                };
                std::thread::sleep(Duration::from_secs(wait));
                continue;
            }
            Err(e) => return Err(e),
        };
        let partial = resp.status() == 206;
        if done > 0 && !partial {
            out.set_len(0)?;
            out.seek(std::io::SeekFrom::Start(0))?;
            done = 0;
            shown = 0;
        }
        if partial {
            let start = resp
                .header("Content-Range")
                .and_then(|v| v.strip_prefix("bytes "))
                .and_then(|v| v.split('-').next())
                .and_then(|v| v.parse::<u64>().ok());
            if start != Some(done) {
                bail!("the server resumed the download at the wrong place");
            }
        } else {
            total = resp.header("Content-Length").and_then(|v| v.parse().ok());
            etag = resp.header("ETag").filter(|t| !t.starts_with("W/")).map(str::to_string);
        }
        if total.is_some_and(|t| t > cap) {
            bail!("download is larger than {} MB", cap / (1024 * 1024));
        }
        let before = done;
        let mut reader = resp.into_reader().take(cap + 1 - done.min(cap));
        let ended = loop {
            match reader.read(&mut buf) {
                Ok(0) => break true,
                Ok(n) => {
                    out.write_all(&buf[..n])?;
                    done += n as u64;
                    meter_bytes(done, total);
                    if done > cap {
                        bail!("download is larger than {} MB", cap / (1024 * 1024));
                    }
                    if done - shown >= 16 * 1024 * 1024 {
                        shown = done;
                        progress(&match total {
                            Some(t) => format!("  downloaded {} of {} MB", done >> 20, t >> 20),
                            None => format!("  downloaded {} MB", done >> 20),
                        });
                    }
                }
                Err(_) => break false,
            }
        };
        let complete = match total {
            Some(t) => done >= t,
            None => ended,
        };
        if complete {
            break;
        }
        if etag.is_none() || total.is_none() {
            bail!("the download was cut off after {} MB and this server cannot resume it", done >> 20);
        }
        if done > before {
            stalled = 0;
        } else {
            stalled += 1;
        }
        resumes += 1;
        if resumes > MAX_RESUMES || stalled >= MAX_STALLED_RESUMES {
            bail!("the download kept being cut off; got {} of {} MB", done >> 20, total.unwrap_or(0) >> 20);
        }
        std::thread::sleep(Duration::from_millis(500 * u64::from(stalled + 1)));
    }
    if total.is_some_and(|t| done != t) {
        bail!("the download is incomplete: got {done} of {} bytes", total.unwrap_or(0));
    }
    out.sync_all()?;
    Ok(done)
}

fn store(dir: &Path, manifest: &mut DbManifest, name: &str, data: &[u8]) -> Result<bool> {
    let sha = sha256_bytes(data);
    let same = manifest.files.get(name).is_some_and(|r| r.sha256 == sha && r.size == data.len() as u64);
    if same && file_intact(dir, &manifest.files[name], name) {
        return Ok(false);
    }
    let rec = record(dir, name, data)?;
    manifest.files.insert(name.to_string(), rec);
    Ok(true)
}

fn record(dir: &Path, name: &str, data: &[u8]) -> Result<FileRecord> {
    write_atomic(&dir.join(name), data)?;
    Ok(FileRecord { sha256: sha256_bytes(data), size: data.len() as u64 })
}

fn failed(name: &str, e: &anyhow::Error, key: &str) -> String {
    match rate_limited(e) {
        Some(_) => format!("{name}: failed (abuse.ch is limiting downloads right now; Dwarpal tries again later)"),
        None => format!("{name}: failed ({})", redact(&format!("{e:#}"), key)),
    }
}

fn more_from_abuse_ch(
    dir: &Path,
    cfg: &DetectionConfig,
    key: &str,
    manifest: &mut DbManifest,
    sources: &mut Vec<String>,
    fresh: &mut Vec<Entry>,
    progress: &mut dyn FnMut(&str),
) -> bool {
    if key.is_empty() {
        return false;
    }
    let mut unsure = Vec::new();
    if let Some(url) = resolve_url(&cfg.threatfox_url, key).filter(|u| !u.is_empty()) {
        meter_step("threatfox");
        progress("Downloading ThreatFox hashes");
        match download_bytes(&url, MAX_SMALL_FEED).and_then(|(d, _)| bazaar::parse_threatfox(&d)) {
            Ok(t) => {
                sources.push(format!("ThreatFox: {} hashes, and {} that only warn", t.confirmed.len(), t.unsure.len()));
                let known: std::collections::HashSet<[u8; 32]> = fresh.iter().map(|e| e.sha256).collect();
                fresh.extend(t.confirmed.into_iter().filter(|e| !known.contains(&e.sha256)));
                unsure.extend(t.unsure);
            }
            Err(e) => sources.push(failed("ThreatFox", &e, key)),
        }
    }
    if !cfg.urlhaus_url.is_empty() {
        meter_step("urlhaus");
        progress("Downloading the newest URLhaus files list");
        match download_with_key(&cfg.urlhaus_url, key, MAX_SMALL_FEED).and_then(|d| bazaar::parse_urlhaus(&d)) {
            Ok(list) => {
                sources.push(format!("URLhaus: {} hashes that only warn", list.len()));
                unsure.extend(list);
            }
            Err(e) => sources.push(failed("URLhaus", &e, key)),
        }
    }
    if unsure.is_empty() {
        return false;
    }
    let old = verified_read(dir, manifest, ADVISORY_FILE).and_then(|d| hashdb::decode_entries(&d).ok());
    unsure.extend(old.unwrap_or_default());
    unsure.truncate(MAX_ADVISORY);
    let bytes = hashdb::encode(unsure);
    match store(dir, manifest, ADVISORY_FILE, &bytes) {
        Ok(changed) => {
            manifest.advisory_count = hashdb::count_in(&bytes);
            changed
        }
        Err(e) => {
            log::warn!("could not save the warning list: {e:#}");
            false
        }
    }
}

struct HashOutcome {
    count: usize,
    added: usize,
    full: bool,
    changed: bool,
    sources: Vec<String>,
}

fn update_hashes(
    dir: &Path,
    cfg: &DetectionConfig,
    manifest: &mut DbManifest,
    good: &[Sample],
    progress: &mut dyn FnMut(&str),
) -> Result<Option<HashOutcome>> {
    let key = cfg.abuse_ch_auth_key.trim();
    let mut existing: Option<Vec<Entry>> =
        verified_read(dir, manifest, HASHES_FILE).and_then(|d| hashdb::decode_entries(&d).ok());
    let had = existing.as_ref().map_or(0, Vec::len);
    let now = unix_now();
    let full_wanted =
        existing.is_none() || now.saturating_sub(manifest.hashes_full_unix) >= cfg.full_refresh_days.max(1) * 86400;
    let held_back = full_wanted && manifest.full_retry_unix > now;
    let full_due = full_wanted && !held_back;
    manifest.hash_notice = None;
    let mut sources = Vec::new();
    let mut fresh: Vec<Entry> = Vec::new();
    let mut full = false;
    let mut got = false;
    let main_url = if full_due { &cfg.hash_full_url } else { &cfg.hash_recent_url };
    match resolve_url(main_url, key) {
        None => sources.push(
            "MalwareBazaar: skipped, it needs a free abuse.ch Auth-Key (get one at https://auth.abuse.ch/ and run `dwarpal db auth-key <KEY>`)"
                .to_string(),
        ),
        Some(url) if !main_url.is_empty() => {
            let shown = redact(&url, key);
            meter_step(if full_due { "hashes" } else { "recent" });
            progress(&format!("Downloading MalwareBazaar {} list", if full_due { "full" } else { "recent" }));
            let result = if full_due {
                let part = dir.join(PART_FILE);
                let r = download_to(&url, &part, MAX_FULL_FEED, progress).and_then(|_| {
                    meter_step("reading");
                    progress("  reading hashes");
                    bazaar::parse_any(File::open(&part)?, &mut fresh, cfg.max_hashes)
                });
                let _ = fs::remove_file(&part);
                r
            } else {
                download_bytes(&url, MAX_SMALL_FEED)
                    .and_then(|(d, _)| bazaar::parse_any(Cursor::new(d), &mut fresh, cfg.max_hashes))
            };
            let limited = result.as_ref().err().and_then(rate_limited).map(|r| r.retry_after);
            match result {
                Ok(n) if n > 0 || !full_due => {
                    sources.push(format!("{shown}: {n} hashes"));
                    full = full_due;
                    got = true;
                    if full_due {
                        manifest.full_retry_unix = 0;
                    }
                }
                Ok(_) => sources.push(format!("{shown}: no hashes found")),
                Err(_) if full_due && limited.is_some() => {
                    let wait = limited.flatten().unwrap_or(DEFAULT_FULL_RETRY_SECS).max(60);
                    manifest.full_retry_unix = now + wait;
                    fall_back_to_recent(cfg, key, wait, manifest, &mut sources, &mut fresh, &mut got, progress);
                }
                Err(_) if limited.is_some() => sources.push(format!(
                    "{shown}: failed (abuse.ch is limiting downloads right now; Dwarpal tries again automatically later)"
                )),
                Err(e) => sources.push(format!("{shown}: failed ({})", redact(&format!("{e:#}"), key))),
            }
        }
        Some(_) => {}
    }
    if held_back {
        let wait = manifest.full_retry_unix - now;
        fall_back_to_recent(cfg, key, wait, manifest, &mut sources, &mut fresh, &mut got, progress);
    }
    for feed in &cfg.extra_hash_feeds {
        let Some(url) = resolve_url(feed, key) else { continue };
        let shown = redact(&url, key);
        meter_step("extra");
        progress(&format!("Downloading {shown}"));
        match download_bytes(&url, MAX_SMALL_FEED)
            .and_then(|(d, _)| bazaar::parse_any(Cursor::new(d), &mut fresh, cfg.max_hashes))
        {
            Ok(n) => {
                sources.push(format!("{shown}: {n} hashes"));
                got = true;
            }
            Err(e) => sources.push(format!("{shown}: failed ({e:#})")),
        }
    }
    if !got {
        let failed: Vec<&String> = sources.iter().filter(|s| s.contains(": failed (")).collect();
        if !failed.is_empty() {
            bail!("{}", failed.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("; "));
        }
        manifest.hash_sources = sources;
        return Ok(None);
    }
    let advisory_changed = more_from_abuse_ch(dir, cfg, key, manifest, &mut sources, &mut fresh, progress);
    if let Some(note) = knowngood::vet_hashes(&mut fresh, existing.as_mut(), good)? {
        log::warn!("detection update: {note}");
        sources.push(note);
    }
    let mut merged = if full { Vec::new() } else { existing.unwrap_or_default() };
    let before = merged.len();
    merged.extend(fresh);
    if merged.len() > cfg.max_hashes {
        let cut = merged.len() - cfg.max_hashes;
        merged.drain(..cut);
    }
    meter_step("reading");
    progress(&format!("Writing {} hashes", merged.len()));
    let bytes = hashdb::encode(merged);
    let count = hashdb::count_in(&bytes);
    if count == 0 {
        bail!("the downloaded hash lists contained no usable hashes");
    }
    let changed = store(dir, manifest, HASHES_FILE, &bytes)? | advisory_changed;
    let added = if full { count.saturating_sub(had) } else { count.saturating_sub(before) };
    Ok(Some(HashOutcome { count, added, full, changed, sources }))
}

fn pack_date(source: &str) -> Option<String> {
    source
        .lines()
        .take(40)
        .find_map(|l| l.trim().trim_start_matches('*').trim().strip_prefix("Creation Date:"))
        .map(|d| d.trim().to_string())
}

fn release_tag(final_url: &str) -> Option<String> {
    let (_, rest) = final_url.split_once("/releases/download/")?;
    rest.split('/').next().map(str::to_string)
}

pub fn builtin_disabled_rules() -> Vec<String> {
    yara::DISABLED.iter().map(|s| s.to_string()).collect()
}

struct YaraOutcome {
    rules: usize,
    rejected: usize,
    release: Option<String>,
    changed: bool,
    repos: Vec<RepoInfo>,
    note: Option<String>,
}

fn extract_rules(zip_bytes: &[u8]) -> Result<String> {
    let mut zip = zip::ZipArchive::new(Cursor::new(zip_bytes)).context("opening YARA rule pack")?;
    for i in 0..zip.len() {
        let f = zip.by_index(i)?;
        if f.is_file() && f.name().to_ascii_lowercase().ends_with(".yar") {
            let mut text = String::new();
            f.take(MAX_RULE_PACK).read_to_string(&mut text)?;
            return Ok(text);
        }
    }
    bail!("the YARA rule pack contains no .yar file")
}

fn update_yara(
    dir: &Path,
    cfg: &DetectionConfig,
    manifest: &mut DbManifest,
    good_files: &[Sample],
    progress: &mut dyn FnMut(&str),
) -> Result<YaraOutcome> {
    meter_step("rules");
    progress("Downloading YARA Forge core rules");
    let (zip, final_url) = download_bytes(&cfg.yara_url, MAX_RULE_PACK)?;
    meter_step("checking");
    let release_from_url = release_tag(&final_url);
    let source = extract_rules(&zip)?;
    let release = pack_date(&source).or(release_from_url);
    drop(zip);
    let mut disabled = builtin_disabled_rules();
    disabled.extend(cfg.yara_disabled_rules.iter().cloned());
    let pack = yarapack::parse(&source, &disabled);
    drop(source);
    progress(&format!(
        "  {} rules allowed for commercial use from {} of {} repositories; compiling",
        pack.rules.len(),
        pack.repos.iter().filter(|r| r.included).count(),
        pack.repos.len()
    ));
    let (good, rejected) = yara::validate(&pack.imports, &pack.rules);
    let chosen: Vec<&yarapack::RuleChunk> = good.iter().map(|i| &pack.rules[*i]).collect();
    let compiled = YaraRules::compile(&yarapack::render(&pack.imports, &chosen))?;
    progress(&format!("  testing the new rules on {} normal Windows programs", good_files.len()));
    let have_old = file_on_record(dir, manifest, RULES_FILE);
    let (compiled, chosen, note) = knowngood::vet_rules(compiled, &pack.imports, chosen, good_files, have_old)?;
    if let Some(note) = &note {
        log::warn!("detection update: {note}");
    }
    let text = yarapack::render(&pack.imports, &chosen);
    let count = compiled.count();
    if count == 0 {
        bail!("no YARA rules compiled");
    }
    drop(compiled);
    let mut changed = store(dir, manifest, RULES_FILE, text.as_bytes())?;
    for name in LEGACY_FILES {
        changed |= manifest.files.remove(*name).is_some();
        let _ = fs::remove_file(dir.join(name));
    }
    Ok(YaraOutcome { rules: count, rejected, release, changed, repos: pack.repos, note })
}

fn require_db_write(home: &Home, dir: &Path) -> Result<()> {
    home.require_secure_write("Changing the detection database")?;
    if dir.is_dir() && !crate::platform::secure::can_write(dir) {
        return Err(crate::config::needs_admin_error(format!(
            "the detection database folder {} is protected; only an administrator or the Dwarpal service can update it",
            dir.display()
        )));
    }
    Ok(())
}

fn pin_db_dir(dir: &Path) -> Result<Option<crate::platform::safepath::Pinned>> {
    if !crate::platform::safepath::privileged() {
        return Ok(None);
    }
    crate::platform::safepath::check_chain(dir)?;
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(Some(crate::platform::safepath::pin(dir, crate::platform::safepath::Area::UserData)?))
}

pub fn update(home: &Home, cfg: &DetectionConfig, progress: &mut dyn FnMut(&str)) -> Result<UpdateReport> {
    let dir = db_dir(home, cfg);
    require_db_write(home, &dir)?;
    let _lock = UpdateLock::take(home)?;
    let _meter = MeterGuard::start(home);
    let _pinned = pin_db_dir(&dir)?;
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut manifest = DbManifest::load(home);
    if manifest.dir.as_deref().is_some_and(|d| d != dir) {
        forget_files(&mut manifest);
    }
    manifest.dir = Some(dir.clone());
    manifest.last_attempt_unix = unix_now();
    let mut report = UpdateReport::default();
    let mut errors = Vec::new();
    let mut succeeded = false;
    let good = knowngood::samples();
    if cfg.hashes {
        match update_hashes(&dir, cfg, &mut manifest, &good, progress) {
            Ok(Some(o)) => {
                report.hashes = o.count;
                report.hashes_added = o.added;
                report.changed |= o.changed;
                succeeded = true;
                manifest.hash_count = o.count;
                manifest.hashes_unix = unix_now();
                if o.full {
                    manifest.hashes_full_unix = unix_now();
                }
                report.notes.extend(o.sources.iter().cloned());
                manifest.hash_sources = o.sources;
            }
            Ok(None) => {
                report.hashes = manifest.hash_count;
                report.notes.extend(manifest.hash_sources.iter().cloned());
            }
            Err(e) => errors.push(format!("hashes: {e:#}")),
        }
    }
    if cfg.yara {
        match update_yara(&dir, cfg, &mut manifest, &good, progress) {
            Ok(o) => {
                report.yara_rules = o.rules;
                report.yara_rejected = o.rejected;
                report.changed |= o.changed;
                succeeded = true;
                manifest.yara_rules = o.rules;
                manifest.yara_rejected = o.rejected;
                manifest.yara_release = o.release;
                manifest.yara_repos = o.repos;
                manifest.yara_unix = unix_now();
                report.notes.extend(o.note);
            }
            Err(e) => {
                report.yara_rules = manifest.yara_rules;
                errors.push(format!("YARA: {e:#}"));
            }
        }
    }
    if report.changed {
        manifest.bump();
    }
    if succeeded {
        manifest.updated = Some(crate::util::now());
        manifest.updated_unix = unix_now();
    }
    manifest.last_error = (!errors.is_empty()).then(|| errors.join("; "));
    report.notes.extend(errors.iter().cloned());
    manifest.save(home)?;
    if !succeeded && !errors.is_empty() {
        bail!("detection database update failed ({}); the previous database is kept", errors.join("; "));
    }
    Ok(report)
}

fn forget_files(manifest: &mut DbManifest) {
    manifest.files.clear();
    forget_virusshare(manifest);
    manifest.advisory_count = 0;
}

fn forget_virusshare(manifest: &mut DbManifest) {
    manifest.files.remove(VIRUSSHARE_FILE);
    manifest.virusshare_count = 0;
    manifest.virusshare_lists.clear();
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ImportReport {
    pub lists: usize,
    pub added: u64,
    pub total: u64,
    pub skipped: Vec<String>,
}

fn list_number(path: &Path) -> Option<u32> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let rest = name.strip_prefix("virusshare_")?;
    let stem = rest.strip_suffix(".md5").or_else(|| rest.strip_suffix(".md5.txt"))?;
    let digits: String = stem.chars().take_while(char::is_ascii_digit).collect();
    let tail = &stem[digits.len()..];
    let copy = tail.trim().strip_prefix('(').and_then(|t| t.strip_suffix(')'));
    let plain = tail.is_empty() || copy.is_some_and(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()));
    (digits.len() == 5 && plain).then(|| digits.parse().ok()).flatten()
}

fn list_set(path: &Path) -> Option<(u32, u32)> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let rest = name.strip_prefix("virusshare_")?;
    let stem = rest.strip_suffix(".zip").or_else(|| rest.strip_suffix(".md5"))?;
    let (range, tail) = stem.split_once('_')?;
    let (first, last) = range.split_once('-')?;
    let number = |d: &str| (d.len() <= 5 && d.bytes().all(|b| b.is_ascii_digit())).then(|| d.parse::<u32>().ok())?;
    let (first, last) = (number(first)?, number(last)?);
    (tail.starts_with("mr4n6_hash_sets") && first <= last && last < MAX_LIST_NUMBER).then_some((first, last))
}

#[derive(Debug)]
struct ListFile {
    path: PathBuf,
    first: u32,
    last: u32,
    size: u64,
}

fn is_zip(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip"))
}

fn open_zip(path: &Path) -> Result<zip::ZipArchive<File>> {
    zip::ZipArchive::new(File::open(path)?).context("the zip is damaged or not fully downloaded")
}

fn zipped_lists(zip: &mut zip::ZipArchive<File>) -> Result<Vec<(usize, u64)>> {
    let mut found = Vec::new();
    for i in 0..zip.len() {
        let e = zip.by_index(i)?;
        if e.is_file() && e.name().to_ascii_lowercase().ends_with(".md5") {
            found.push((i, e.size()));
        }
    }
    Ok(found)
}

fn list_file(path: &Path) -> Option<ListFile> {
    let single = list_number(path).map(|n| (n, n));
    let (first, last) = single.or_else(|| list_set(path))?;
    Some(ListFile { path: path.to_path_buf(), first, last, size: 0 })
}

fn list_size(list: &ListFile) -> Result<u64> {
    let (size, limit) = if is_zip(&list.path) {
        (zipped_lists(&mut open_zip(&list.path)?)?.iter().fold(0u64, |n, (_, s)| n.saturating_add(*s)), MAX_LIST_SET)
    } else {
        let limit = if list.first == list.last { MAX_LIST_FILE } else { MAX_LIST_SET };
        (fs::metadata(&list.path)?.len(), limit)
    };
    if size > limit {
        bail!("it is too large");
    }
    Ok(size)
}

struct Metered<'a, R> {
    inner: R,
    left: u64,
    done: &'a mut u64,
    total: u64,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.left =
            self.left.checked_sub(n as u64).ok_or_else(|| std::io::Error::other("it is larger than it says"))?;
        *self.done += n as u64;
        meter_bytes(*self.done, Some(self.total));
        Ok(n)
    }
}

fn read_list(list: &ListFile, builder: &mut md5list::Builder, done: &mut u64, total: u64) -> Result<u64> {
    if !is_zip(&list.path) {
        return builder.add_text(Metered { inner: File::open(&list.path)?, left: list.size, done, total });
    }
    let mut zip = open_zip(&list.path)?;
    let mut added = 0;
    for (i, size) in zipped_lists(&mut zip)? {
        added += builder.add_text(Metered { inner: zip.by_index(i)?, left: size, done: &mut *done, total })?;
    }
    Ok(added)
}

fn find_lists(paths: &[PathBuf]) -> Result<Vec<ListFile>> {
    let mut found = Vec::new();
    for p in paths {
        if p.is_dir() {
            let entries = fs::read_dir(p).with_context(|| format!("opening {}", p.display()))?;
            found.extend(entries.flatten().map(|e| e.path()).filter(|p| p.is_file()).filter_map(|p| list_file(&p)));
        } else if p.is_file() {
            found
                .push(list_file(p).with_context(|| format!("{} is not a VirusShare list; {LIST_NAMES}", p.display()))?);
        } else {
            bail!("{} does not exist", p.display());
        }
    }
    if found.is_empty() {
        bail!("no VirusShare lists found there; {LIST_NAMES}");
    }
    found.sort_by(|a, b| (a.first, a.last, &a.path).cmp(&(b.first, b.last, &b.path)));
    found.dedup_by(|a, b| a.path == b.path);
    for list in &mut found {
        list.size = list_size(list).with_context(|| format!("could not read {}", file_name(&list.path)))?;
    }
    Ok(found)
}

fn file_name(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

pub fn import_virusshare(home: &Home, paths: &[PathBuf], progress: &mut dyn FnMut(&str)) -> Result<ImportReport> {
    let lists = find_lists(paths)?;
    let mut cfg = home.load_config()?;
    let dir = db_dir(home, &cfg.detection);
    require_db_write(home, &dir)?;
    if !cfg.detection.location_confirmed {
        bail!("choose a folder for the detection database first");
    }
    let _lock = UpdateLock::take(home)?;
    let _meter = MeterGuard::start(home);
    let _pinned = pin_db_dir(&dir)?;
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut manifest = DbManifest::load(home);
    if manifest.dir.as_deref().is_some_and(|d| !same_dir(d, &dir)) {
        forget_files(&mut manifest);
    }
    let old = load_virusshare(&dir, &manifest);
    if old.is_none() {
        forget_virusshare(&mut manifest);
    }
    let bytes: u64 = lists.iter().map(|l| l.size).sum();
    let kept = old.as_ref().map_or(0, |o| o.len() as u64) * md5list::BYTES_PER_HASH;
    location::check_location_for(&dir, bytes / 32 * md5list::WORK_BYTES_PER_HASH + kept + 32 * 1024 * 1024)?;
    meter_step("importing");
    progress(&format!("Reading {} VirusShare file{}", lists.len(), if lists.len() == 1 { "" } else { "s" }));
    let mut report = ImportReport::default();
    let mut builder = md5list::Builder::new(&dir)?;
    let mut done = 0;
    let mut numbers = BTreeSet::new();
    for list in &lists {
        let name = file_name(&list.path);
        match read_list(list, &mut builder, &mut done, bytes) {
            Ok(0) => report.skipped.push(format!("{name}: no hashes in it")),
            Ok(_) => numbers.extend(list.first..=list.last),
            Err(e) => bail!("could not read {name}: {e:#}"),
        }
    }
    report.lists = numbers.len();
    manifest.virusshare_lists.extend(numbers);
    if report.lists == 0 {
        bail!("none of the files contain hashes; download them again, and take the RAW zips if you use MantaRay's");
    }
    meter_step("saving");
    progress("Sorting and saving the list");
    let part = dir.join(format!(".{VIRUSSHARE_FILE}.part"));
    let saved = builder.finish(old.as_deref(), &part).and_then(|total| {
        let rec = FileRecord { sha256: sha256_file(&part)?, size: fs::metadata(&part)?.len() };
        let dest = dir.join(VIRUSSHARE_FILE);
        crate::util::clear_readonly(&dest);
        fs::rename(&part, &dest).with_context(|| format!("placing {}", dest.display()))?;
        Ok((total, rec))
    });
    let (total, rec) = match saved {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&part);
            return Err(e);
        }
    };
    report.total = total;
    report.added = total.saturating_sub(old.as_ref().map_or(0, |o| o.len() as u64));
    manifest.files.insert(VIRUSSHARE_FILE.into(), rec);
    manifest.dir = Some(dir);
    manifest.virusshare_count = total;
    manifest.bump();
    manifest.save(home)?;
    if !cfg.detection.virusshare {
        cfg.detection.virusshare = true;
        home.save_config(&cfg)?;
    }
    Ok(report)
}

pub fn remove_virusshare(home: &Home) -> Result<()> {
    let mut cfg = home.load_config()?;
    let dir = db_dir(home, &cfg.detection);
    require_db_write(home, &dir)?;
    let _lock = UpdateLock::take(home)?;
    let _pinned = pin_db_dir(&dir)?;
    let mut manifest = DbManifest::load(home);
    forget_virusshare(&mut manifest);
    manifest.bump();
    manifest.save(home)?;
    if cfg.detection.virusshare {
        cfg.detection.virusshare = false;
        home.save_config(&cfg)?;
    }
    let path = dir.join(VIRUSSHARE_FILE);
    if path.is_file() {
        crate::util::clear_readonly(&path);
        fs::remove_file(&path).with_context(|| format!("deleting {}", path.display()))?;
    }
    Ok(())
}

pub fn status(home: &Home, cfg: &DetectionConfig, verify: bool) -> DbStatus {
    let manifest = DbManifest::load(home);
    let dir = db_dir(home, cfg);
    let files: Vec<FileStatus> = manifest
        .files
        .iter()
        .map(|(name, rec)| FileStatus {
            name: name.clone(),
            size: fs::metadata(dir.join(name)).map(|m| m.len()).unwrap_or(0),
            intact: if verify { file_intact(&dir, rec, name) } else { dir.join(name).is_file() },
        })
        .collect();
    let updating = update_running(home);
    let free = location::free_bytes(&dir).or_else(|| dir.parent().and_then(location::free_bytes));
    DbStatus {
        dir: dir.clone(),
        location_confirmed: cfg.location_confirmed,
        version: manifest.version,
        updated: manifest.updated.clone(),
        last_error: manifest.last_error.clone(),
        hashes_enabled: cfg.hashes,
        yara_enabled: cfg.yara,
        auth_key_set: !cfg.abuse_ch_auth_key.trim().is_empty(),
        auth_key_needed: cfg.hashes
            && cfg.abuse_ch_auth_key.trim().is_empty()
            && (cfg.hash_full_url.contains("{auth_key}") || cfg.hash_recent_url.contains("{auth_key}")),
        hash_count: manifest.hash_count,
        yara_rules: manifest.yara_rules,
        yara_release: manifest.yara_release.clone(),
        size_on_disk: dir_size(&dir),
        free_bytes: free,
        needed_bytes: NEEDED_BYTES,
        files,
        hash_sources: manifest.hash_sources.clone(),
        notice: manifest.hash_notice.clone(),
        updating,
        progress: if updating { read_json(&progress_path(home)).ok() } else { None },
        yara_repos: manifest.yara_repos.clone(),
        advisory_count: manifest.advisory_count,
        virusshare_enabled: cfg.virusshare,
        virusshare_count: manifest.virusshare_count,
        virusshare_lists: manifest.virusshare_lists.len(),
        virusshare_total_lists: VIRUSSHARE_LISTS,
        virusshare_next: (0..VIRUSSHARE_LISTS).rev().find(|n| !manifest.virusshare_lists.contains(n)),
        virusshare_bytes: manifest.files.get(VIRUSSHARE_FILE).map_or(0, |r| r.size),
        sandbox: sandbox::status(home, cfg.sandbox),
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let n = |p: &Path| crate::util::normalize(p).to_string_lossy().to_lowercase();
    n(a) == n(b)
}

pub fn confirm_location(home: &Home) -> Result<Config> {
    let mut cfg = home.load_config()?;
    let dir = db_dir(home, &cfg.detection);
    if let Err(e) = location::check_location(&dir) {
        if crate::config::permission_denied(&e) {
            return Err(crate::config::needs_admin_error(format!(
                "the detection database folder {} is protected; only an administrator or the Dwarpal service can update it",
                dir.display()
            )));
        }
        return Err(e);
    }
    if !cfg.detection.location_confirmed {
        cfg.detection.location_confirmed = true;
        home.save_config(&cfg)?;
    }
    Ok(cfg)
}

pub fn relocate(home: &Home, new_dir: &Path) -> Result<()> {
    home.require_secure_write("Moving the detection database")?;
    let _lock = UpdateLock::take(home)?;
    let mut cfg = home.load_config()?;
    let old = db_dir(home, &cfg.detection);
    let target = new_dir.to_path_buf();
    let mut manifest = DbManifest::load(home);
    let current: u64 = manifest.files.values().map(|r| r.size).sum();
    location::check_location_for(&target, NEEDED_BYTES.max(current.saturating_mul(2)))?;
    if same_dir(&old, &target) {
        cfg.detection.data_dir = Some(target);
        cfg.detection.location_confirmed = true;
        return home.save_config(&cfg);
    }
    let _pinned = pin_db_dir(&target)?;
    let mut moved = Vec::new();
    for (name, rec) in manifest.files.clone() {
        let src = old.join(&name);
        if !file_intact(&old, &rec, &name) {
            log::warn!("{} does not match the manifest; it will be downloaded again", src.display());
            manifest.files.remove(&name);
            if name == VIRUSSHARE_FILE {
                forget_virusshare(&mut manifest);
            }
            continue;
        }
        let tmp = target.join(format!(".{name}.moving"));
        fs::copy(&src, &tmp).with_context(|| format!("copying {} to {}", src.display(), tmp.display()))?;
        if !file_intact(&target, &rec, &format!(".{name}.moving")) {
            let _ = fs::remove_file(&tmp);
            for m in &moved {
                let _ = fs::remove_file(target.join(m));
            }
            bail!("the copy of {name} in {} is damaged; nothing was moved", target.display());
        }
        let dest = target.join(&name);
        crate::util::clear_readonly(&dest);
        fs::rename(&tmp, &dest).with_context(|| format!("placing {}", dest.display()))?;
        moved.push(name);
    }
    protect_db_dir(home, &target);
    cfg.detection.data_dir = Some(target.clone());
    cfg.detection.location_confirmed = true;
    home.save_config(&cfg)?;
    manifest.dir = Some(target);
    manifest.bump();
    manifest.save(home)?;
    for name in KNOWN_FILES.iter().chain(LEGACY_FILES).chain([PART_FILE].iter()) {
        let p = old.join(name);
        if p.is_file() {
            crate::util::clear_readonly(&p);
            let _ = fs::remove_file(&p);
        }
    }
    md5list::remove_leftovers(&old);
    let _ = fs::remove_dir(&old);
    Ok(())
}

pub fn protect_db_dir(home: &Home, dir: &Path) {
    if !home.is_hardened() || !crate::platform::is_elevated() || !dir.is_dir() {
        return;
    }
    if crate::platform::secure::is_trusted(dir) {
        return;
    }
    match crate::platform::secure::protect_tree(dir, crate::platform::secure::PROTECTED_SDDL) {
        Ok(n) => log::info!("protected the detection database folder {} ({n} items)", dir.display()),
        Err(e) => log::warn!("could not protect the detection database folder {}: {e:#}", dir.display()),
    }
}

#[allow(clippy::too_many_arguments)]
fn fall_back_to_recent(
    cfg: &DetectionConfig,
    key: &str,
    wait: u64,
    manifest: &mut DbManifest,
    sources: &mut Vec<String>,
    fresh: &mut Vec<Entry>,
    got: &mut bool,
    progress: &mut dyn FnMut(&str),
) {
    let later = in_about(wait);
    let Some(url) = resolve_url(&cfg.hash_recent_url, key).filter(|u| !u.is_empty()) else {
        sources.push(format!(
            "MalwareBazaar full list: failed (abuse.ch is limiting downloads right now; Dwarpal tries again automatically {later})"
        ));
        return;
    };
    let shown = redact(&url, key);
    meter_step("recent");
    progress("  abuse.ch is limiting downloads right now; getting the recent list instead");
    match download_bytes(&url, MAX_SMALL_FEED).and_then(|(d, _)| bazaar::parse_any(Cursor::new(d), fresh, cfg.max_hashes)) {
        Ok(n) => {
            sources.push(format!("{shown}: {n} hashes"));
            *got = true;
            manifest.hash_notice = Some(format!(
                "abuse.ch is limiting downloads right now, so Dwarpal loaded the {n} newest malware hashes. The full list is downloaded automatically {later}."
            ));
        }
        Err(e) => sources.push(match rate_limited(&e) {
            Some(_) => format!(
                "MalwareBazaar: failed (abuse.ch is limiting downloads right now; Dwarpal tries again automatically {later})"
            ),
            None => format!("{shown}: failed ({})", redact(&format!("{e:#}"), key)),
        }),
    }
}

fn due(manifest: &DbManifest, cfg: &DetectionConfig, now: u64) -> bool {
    if manifest.full_retry_unix != 0 && now >= manifest.full_retry_unix {
        return true;
    }
    let every = cfg.update_hours.max(1) * 3600;
    let retry = if manifest.last_error.is_some() { every.min(2 * 3600) } else { every };
    now.saturating_sub(manifest.last_attempt_unix) >= retry
}

pub fn guard(home: Home) {
    let started = Instant::now();
    let mut last_check: Option<Instant> = None;
    loop {
        if home.stop_flag().exists() {
            return;
        }
        std::thread::sleep(Duration::from_secs(5));
        if started.elapsed() < Duration::from_secs(300)
            || last_check.is_some_and(|t| t.elapsed() < Duration::from_secs(900))
        {
            continue;
        }
        last_check = Some(Instant::now());
        let Ok(cfg) = home.load_config() else { continue };
        let d = &cfg.detection;
        if !d.location_confirmed || (!d.hashes && !d.yara) {
            continue;
        }
        let manifest = DbManifest::load(&home);
        let now = unix_now();
        let lost = lost_files(&db_dir(&home, d), &manifest) && now.saturating_sub(manifest.last_attempt_unix) >= 3600;
        if lost {
            log::warn!("a detection database file is missing; downloading it again");
        } else if !due(&manifest, d, now) {
            continue;
        }
        if crate::platform::perf::GameDetector::new(&cfg.performance).active() {
            log::debug!("detection update postponed: a game is running");
            continue;
        }
        match update(&home, d, &mut |m| log::debug!("{m}")) {
            Ok(r) => log::info!("detection database updated: {} hashes, {} YARA rules", r.hashes, r.yara_rules),
            Err(e) => log::warn!("detection database update failed: {e:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().join("home") };
        fs::create_dir_all(&home.root).unwrap();
        (dir, home)
    }

    fn install_hashes(home: &Home, cfg: &DetectionConfig, shas: &[[u8; 32]]) -> PathBuf {
        let dir = db_dir(home, cfg);
        fs::create_dir_all(&dir).unwrap();
        let entries: Vec<Entry> = shas.iter().map(|s| Entry { sha256: *s, family: "Test".into() }).collect();
        let bytes = hashdb::encode(entries);
        let mut m = DbManifest::load(home);
        m.files.insert(HASHES_FILE.into(), record(&dir, HASHES_FILE, &bytes).unwrap());
        m.dir = Some(dir.clone());
        m.hash_count = shas.len();
        m.bump();
        m.save(home).unwrap();
        dir
    }

    #[test]
    fn default_dir_is_under_home() {
        let (_t, home) = home();
        let mut cfg = DetectionConfig::default();
        assert_eq!(db_dir(&home, &cfg), home.root.join("db"));
        cfg.data_dir = Some(PathBuf::from(r"D:\Dwarpal"));
        assert_eq!(db_dir(&home, &cfg), PathBuf::from(r"D:\Dwarpal"));
        assert!(!cfg.location_confirmed);
    }

    #[test]
    fn loads_verified_hashes_and_rejects_tampering() {
        let (_t, home) = home();
        let cfg = DetectionConfig { yara: false, ..Default::default() };
        assert_eq!(version(&home), 0);
        let dir = install_hashes(&home, &cfg, &[[7u8; 32]]);
        let v = version(&home);
        assert!(v > 0);
        let loaded = load(&home, &cfg);
        assert_eq!(
            loaded.hashes.as_ref().unwrap().lookup(&hex::encode([7u8; 32])).as_deref(),
            Some("MalwareBazaar.Test")
        );
        drop(loaded);
        let mut bytes = fs::read(dir.join(HASHES_FILE)).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(dir.join(HASHES_FILE), &bytes).unwrap();
        let mut m = DbManifest::load(&home);
        m.bump();
        m.save(&home).unwrap();
        assert!(load(&home, &cfg).hashes.is_none());
        assert!(version(&home) > v);
    }

    #[test]
    fn scanner_uses_feeds_and_honours_trust() {
        use crate::detection::{Scanner, Verdict};
        let (_t, home) = home();
        let mut cfg = Config::default();
        let bad = b"pretend sample bytes for the hash feed".to_vec();
        let sha = sha256_bytes(&bad);
        let mut raw = [0u8; 32];
        hex::decode_to_slice(&sha, &mut raw).unwrap();
        let dir = install_hashes(&home, &cfg.detection, &[raw]);
        let rules = "rule Dwarpal_Test_Marker\n{\n\tmeta:\n\t\tauthor = \"Tester\"\n\tstrings:\n\t\t$a = \"DWARPAL-FEED-YARA-MARKER\"\n\tcondition:\n\t\t$a\n}\n";
        let mut m = DbManifest::load(&home);
        m.files.insert(RULES_FILE.into(), record(&dir, RULES_FILE, rules.as_bytes()).unwrap());
        m.bump();
        m.save(&home).unwrap();
        let scanner = Scanner::new(&home, &cfg).unwrap();
        assert_eq!(scanner.feed_counts(), (1, 1));
        assert_eq!(scanner.db_version(), version(&home));
        match scanner.scan_bytes(Path::new("a.bin"), &bad) {
            Verdict::Malicious { threat } => assert_eq!(threat, "MalwareBazaar.Test"),
            v => panic!("{v:?}"),
        }
        match scanner.scan_bytes(Path::new("b.txt"), b"xx DWARPAL-FEED-YARA-MARKER xx") {
            Verdict::Malicious { threat } => assert_eq!(threat, "YARA.Dwarpal_Test_Marker (rule by Tester)"),
            v => panic!("{v:?}"),
        }
        cfg.trusted.push(sha);
        let trusting = Scanner::new(&home, &cfg).unwrap();
        assert!(matches!(trusting.scan_bytes(Path::new("a.bin"), &bad), Verdict::Clean));
        cfg.detection.yara_disabled_rules = vec!["dwarpal_test_marker".into()];
        assert_eq!(Scanner::new(&home, &cfg).unwrap().feed_counts(), (1, 0));
        cfg.detection.yara = false;
        cfg.detection.hashes = false;
        let off = Scanner::new(&home, &cfg).unwrap();
        assert_eq!(off.feed_counts(), (0, 0));
    }

    #[test]
    fn relocates_files_and_updates_config() {
        let (t, home) = home();
        let cfg = DetectionConfig::default();
        let old = install_hashes(&home, &cfg, &[[3u8; 32], [4u8; 32]]);
        let target = t.path().join("Dwarpal");
        let before = version(&home);
        assert!(relocate(&home, Path::new("relative-db")).is_err());
        assert!(!Path::new("relative-db").exists());
        relocate(&home, &target).unwrap();
        assert!(target.join(HASHES_FILE).is_file());
        assert!(!old.join(HASHES_FILE).exists());
        let saved = home.load_config().unwrap();
        assert_eq!(saved.detection.data_dir.as_deref(), Some(target.as_path()));
        assert!(saved.detection.location_confirmed);
        assert!(version(&home) > before);
        let loaded = load(&home, &saved.detection);
        assert!(loaded.hashes.unwrap().lookup(&hex::encode([4u8; 32])).is_some());
        assert!(!lock_path(&home).exists());
    }

    fn serve(body: &'static str, hits: usize) -> String {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(hits).flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let mut s = stream;
                let _ =
                    write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        format!("http://{addr}/feed.csv")
    }

    fn serve_choppy(
        versions: Vec<Vec<u8>>,
        chunk: usize,
        switch_after: usize,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&hits);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let (tag, body) =
                    if n < switch_after { ("\"v1\"", &versions[0]) } else { ("\"v2\"", &versions[versions.len() - 1]) };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                let mut from = None;
                let mut if_range = None;
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    let lower = line.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("range: bytes=") {
                        from = v.trim().trim_end_matches('-').parse::<usize>().ok();
                    }
                    if lower.starts_with("if-range:") {
                        if_range = Some(line[9..].trim().to_string());
                    }
                    line.clear();
                }
                let from = from.filter(|_| if_range.as_deref() == Some(tag));
                let mut s = stream;
                let start = from.unwrap_or(0);
                let head = match from {
                    Some(f) => format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {f}-{}/{}\r\nETag: {tag}\r\nConnection: close\r\n\r\n",
                        body.len() - f,
                        body.len() - 1,
                        body.len()
                    ),
                    None => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {tag}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n", body.len()),
                };
                let _ = s.write_all(head.as_bytes());
                let end = (start + chunk).min(body.len());
                let _ = s.write_all(&body[start..end]);
            }
        });
        (format!("http://{addr}/full.zip"), hits)
    }

    fn serve_limited(retry_after: &'static str) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&hits);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let mut s = stream;
                let _ = write!(
                    s,
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {retry_after}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        (format!("http://{addr}/full.csv.zip"), hits)
    }

    #[test]
    fn falls_back_to_the_recent_list_when_the_full_list_is_rate_limited() {
        let (_t, home) = home();
        let (full, full_hits) = serve_limited("600");
        let body = "# \"first_seen_utc\",\"sha256_hash\",\"signature\"\n\"2026-12-20\", \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\", \"Remcos\"\n";
        let recent = serve(body, 2);
        let cfg = DetectionConfig { yara: false, hash_full_url: full, hash_recent_url: recent, ..Default::default() };
        let before = unix_now();
        let first = update(&home, &cfg, &mut |_| {}).unwrap();
        assert_eq!(first.hashes, 1);
        let m = DbManifest::load(&home);
        assert!(m.last_error.is_none());
        assert!(m.full_retry_unix >= before + 600 && m.full_retry_unix <= unix_now() + 600);
        let notice = m.hash_notice.clone().unwrap();
        assert!(notice.contains("limiting downloads") && notice.contains("in about 10 minutes"), "{notice}");
        assert_eq!(m.hashes_full_unix, 0);
        let second = update(&home, &cfg, &mut |_| {}).unwrap();
        assert_eq!(second.hashes, 1);
        assert_eq!(full_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!due(&m, &cfg, before + 60));
        assert!(due(&m, &cfg, m.full_retry_unix));
    }

    #[test]
    fn a_rate_limit_without_a_fallback_is_a_clear_message() {
        let (_t, home) = home();
        let (full, _) = serve_limited("7200");
        let cfg =
            DetectionConfig { yara: false, hash_full_url: full, hash_recent_url: String::new(), ..Default::default() };
        let err = format!("{:#}", update(&home, &cfg, &mut |_| {}).unwrap_err());
        assert!(err.contains("abuse.ch is limiting downloads right now") && err.contains("in about 2 hours"), "{err}");
        assert!(!err.contains("429 Too Many"));
    }

    #[test]
    fn resumes_a_download_the_server_keeps_cutting_off() {
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let (url, hits) = serve_choppy(vec![body.clone()], 30_000, usize::MAX);
        let d = tempfile::tempdir().unwrap();
        let dest = d.path().join("part");
        let n = download_to(&url, &dest, MAX_FULL_FEED, &mut |_| {}).unwrap();
        assert_eq!(n, body.len() as u64);
        assert_eq!(fs::read(&dest).unwrap(), body);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 7);
    }

    #[test]
    fn starts_over_when_the_file_changes_between_pieces() {
        let old: Vec<u8> = vec![1u8; 90_000];
        let new: Vec<u8> = (0..120_000u32).map(|i| (i % 7) as u8).collect();
        let (url, _) = serve_choppy(vec![old, new.clone()], 40_000, 2);
        let d = tempfile::tempdir().unwrap();
        let dest = d.path().join("part");
        let n = download_to(&url, &dest, MAX_FULL_FEED, &mut |_| {}).unwrap();
        assert_eq!(n, new.len() as u64);
        assert_eq!(fs::read(&dest).unwrap(), new);
    }

    #[test]
    fn updates_from_a_feed_and_skips_unchanged_data() {
        let (_t, home) = home();
        let body = "# \"first_seen_utc\",\"sha256_hash\",\"signature\"\n\"2026-12-20\", \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"Lumma\"\n";
        let url = serve(body, 2);
        let cfg =
            DetectionConfig { yara: false, hash_full_url: url.clone(), hash_recent_url: url, ..Default::default() };
        let mut lines = Vec::new();
        let first = update(&home, &cfg, &mut |m| lines.push(m.to_string())).unwrap();
        assert_eq!((first.hashes, first.hashes_added, first.changed), (1, 1, true));
        assert!(!lines.is_empty());
        let v = version(&home);
        assert!(v > 0);
        assert_eq!(load(&home, &cfg).hashes.unwrap().lookup(&"a".repeat(64)).as_deref(), Some("MalwareBazaar.Lumma"));
        let second = update(&home, &cfg, &mut |_| {}).unwrap();
        assert!(!second.changed);
        assert_eq!(version(&home), v);
        assert!(DbManifest::load(&home).updated.is_some());
    }

    #[test]
    fn a_lost_database_file_is_noticed() {
        let (t, _home) = home();
        let record = FileRecord { sha256: String::new(), size: 1 };
        let mut m = DbManifest::default();
        assert!(!lost_files(t.path(), &m));
        m.files.insert(RULES_FILE.into(), record);
        assert!(lost_files(t.path(), &m));
        fs::write(t.path().join(RULES_FILE), "x").unwrap();
        assert!(!lost_files(t.path(), &m));
    }

    fn listed_reason(v: crate::detection::Verdict) -> String {
        assert!(!matches!(v, crate::detection::Verdict::Malicious { .. }));
        v.listed_only().unwrap_or_else(|| panic!("{v:?}")).to_string()
    }

    #[test]
    fn a_virusshare_match_only_warns_and_only_when_switched_on() {
        use crate::detection::{Scanner, Verdict};
        let (t, home) = home();
        let mut cfg = Config::default();
        cfg.detection.yara = false;
        cfg.detection.location_confirmed = true;
        home.save_config(&cfg).unwrap();
        let sample = vec![0x5au8; 4096];
        let sample_file = t.path().join("sample.dat");
        fs::write(&sample_file, &sample).unwrap();
        let from = t.path().join("Downloads");
        fs::create_dir_all(&from).unwrap();
        let line = hex::encode(md5list::md5_bytes(&sample));
        fs::write(from.join("VirusShare_00519.md5"), format!("# list\n{line}\n")).unwrap();
        fs::write(from.join("VirusShare_00518 (1).md5"), "<html>try again</html>").unwrap();
        fs::write(from.join("setup.md5"), format!("{}\n", hex::encode(md5list::md5_bytes(b"x")))).unwrap();
        assert!(import_virusshare(&home, &[from.join("setup.md5")], &mut |_| {}).is_err());
        let r = import_virusshare(&home, std::slice::from_ref(&from), &mut |_| {}).unwrap();
        assert_eq!((r.lists, r.added, r.total, r.skipped.len()), (1, 1, 1, 1));
        let mut saved = home.load_config().unwrap();
        assert!(saved.detection.virusshare);
        let s = status(&home, &saved.detection, true);
        assert_eq!((s.virusshare_lists, s.virusshare_count, s.virusshare_next), (1, 1, Some(518)));
        assert!(s.files.iter().all(|f| f.intact) && s.progress.is_none() && !s.updating);

        let scanner = Scanner::new(&home, &saved).unwrap();
        assert!(listed_reason(scanner.scan_file(&sample_file).unwrap()).contains("VirusShare"));
        assert!(matches!(scanner.scan_bytes(Path::new("b"), &[1u8; 4096]), Verdict::Clean));
        let mut small = saved.clone();
        small.max_scan_bytes = 100;
        let big_file = Scanner::new(&home, &small).unwrap().scan_file(&sample_file).unwrap();
        assert!(listed_reason(big_file).contains("VirusShare"));
        saved.detection.virusshare = false;
        assert!(matches!(Scanner::new(&home, &saved).unwrap().scan_file(&sample_file).unwrap(), Verdict::Clean));

        let target = t.path().join("Moved");
        relocate(&home, &target).unwrap();
        assert!(target.join(VIRUSSHARE_FILE).is_file());
        let moved = home.load_config().unwrap();
        assert!(load(&home, &moved.detection).virusshare.is_some());
        remove_virusshare(&home).unwrap();
        assert!(!target.join(VIRUSSHARE_FILE).exists());
        let after = home.load_config().unwrap();
        assert!(!after.detection.virusshare);
        assert_eq!(status(&home, &after.detection, false).virusshare_count, 0);
    }

    #[test]
    fn only_virusshare_file_names_are_accepted() {
        let n = |s: &str| list_number(Path::new(s));
        assert_eq!(n("VirusShare_00000.md5"), Some(0));
        assert_eq!(n("virusshare_00519 (2).MD5"), Some(519));
        assert_eq!(n("VirusShare_00012.md5.txt"), Some(12));
        assert_eq!(n("VirusShare_0001.md5"), None);
        assert_eq!(n("VirusShare_00001x.md5"), None);
        assert_eq!(n("VirusShare_00001.zip"), None);
        assert_eq!(n("setup.exe.md5"), None);
        let set = |s: &str| list_set(Path::new(s));
        assert_eq!(set("VirusShare_0-510_MR4n6_Hash_Sets_RAW_2026_Q3.zip"), Some((0, 510)));
        assert_eq!(set("VirusShare_511-511_MR4n6_Hash_Sets_RAW_2026_Q3_U01 (1).zip"), Some((511, 511)));
        assert_eq!(set("VirusShare_0-510_MR4n6_Hash_Sets_2026_Q3.md5"), Some((0, 510)));
        assert_eq!(set("VirusShare_510-0_MR4n6_Hash_Sets_RAW_2026_Q3.zip"), None);
        assert_eq!(set("VirusShare_0-99999_MR4n6_Hash_Sets_RAW_2026_Q3.zip"), None);
        assert_eq!(set("VirusShare_-5_MR4n6_Hash_Sets_RAW.zip"), None);
        assert_eq!(set("VirusShare_0-510_samples.zip"), None);
        assert_eq!(set("VirusShare_0-510_MR4n6_Hash_Sets_RAW_2026_Q3.zip.crdownload"), None);
    }

    fn write_zip(path: &Path, files: &[(&str, &str)]) {
        let mut z = zip::ZipWriter::new(File::create(path).unwrap());
        for (name, text) in files {
            z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(text.as_bytes()).unwrap();
        }
        z.finish().unwrap();
    }

    #[test]
    fn mantaray_zips_and_single_lists_are_read_from_one_folder() {
        let (t, home) = home();
        let mut cfg = Config::default();
        cfg.detection.location_confirmed = true;
        home.save_config(&cfg).unwrap();
        let from = t.path().join("lists");
        fs::create_dir_all(&from).unwrap();
        let line = |b: &[u8]| hex::encode_upper(md5list::md5_bytes(b)) + "\n";
        let set = from.join("VirusShare_0-510_MR4n6_Hash_Sets_RAW_2026_Q3.zip");
        let log = line(b"only in the log");
        write_zip(&set, &[("a.md5", &(line(b"one") + &line(b"two"))), ("a_Log.txt", &log), ("CHECKSUM.txt", &log)]);
        write_zip(&from.join("VirusShare_511-511_MR4n6_Hash_Sets_RAW_U01.zip"), &[("b.md5", &line(b"three"))]);
        write_zip(&from.join("VirusShare_0-511_MR4n6_Hash_Sets_Autopsy.zip"), &[("c.kdb", "x")]);
        write_zip(&from.join("photos.zip"), &[("d.md5", &line(b"photo"))]);
        fs::write(from.join("VirusShare_00519.md5"), line(b"one") + &line(b"four")).unwrap();
        let r = import_virusshare(&home, std::slice::from_ref(&from), &mut |_| {}).unwrap();
        assert_eq!((r.lists, r.total, r.skipped.len()), (513, 4, 1));
        let cfg = home.load_config().unwrap();
        assert_eq!(status(&home, &cfg.detection, true).virusshare_next, Some(518));
        let list = load(&home, &cfg.detection).virusshare.unwrap();
        for b in [&b"one"[..], b"two", b"three", b"four"] {
            assert!(list.contains(&md5list::md5_bytes(b)));
        }
        assert!(!list.contains(&md5list::md5_bytes(b"photo")));
        assert!(!list.contains(&md5list::md5_bytes(b"only in the log")));

        let whole = fs::read(&set).unwrap();
        fs::write(&set, &whole[..whole.len() / 2]).unwrap();
        let e = import_virusshare(&home, std::slice::from_ref(&set), &mut |_| {}).unwrap_err();
        assert!(format!("{e:#}").contains("not fully downloaded"), "{e:#}");
        assert_eq!(status(&home, &cfg.detection, true).virusshare_count, 4);
        assert!(load(&home, &cfg.detection).virusshare.is_some());
    }

    #[test]
    fn threatfox_and_urlhaus_join_the_update_with_a_key() {
        use crate::detection::{Scanner, Verdict};
        let (_t, home) = home();
        let sha = |b: &[u8]| sha256_bytes(b);
        let (sure, unsure, seen) = (vec![1u8; 512], vec![2u8; 512], vec![3u8; 512]);
        let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
        let bazaar = leak(format!("# \"sha256_hash\",\"signature\"\n\"{}\", \"Lumma\"\n", "a".repeat(64)));
        let fox = leak(format!(
            "# \"ioc_value\",\"ioc_type\",\"malware_printable\",\"confidence_level\"\n\"{}\", \"sha256_hash\", \"Remcos\", \"100\"\n\"{}\", \"sha256_hash\", \"Vidar\", \"50\"\n",
            sha(&sure),
            sha(&unsure)
        ));
        let haus = leak(format!(
            r#"{{"query_status":"ok","payloads":[{{"sha256_hash":"{}","file_type":"exe","signature":"Mozi"}}]}}"#,
            sha(&seen)
        ));
        let mut cfg = Config::default();
        let url = serve(bazaar, 2);
        cfg.detection = DetectionConfig {
            yara: false,
            abuse_ch_auth_key: "testkey".into(),
            hash_full_url: url.clone(),
            hash_recent_url: url,
            threatfox_url: serve(fox, 2),
            urlhaus_url: serve(haus, 1),
            ..Default::default()
        };
        let r = update(&home, &cfg.detection, &mut |_| {}).unwrap();
        assert_eq!(r.hashes, 2, "{:?}", r.notes);
        assert_eq!(DbManifest::load(&home).advisory_count, 2);
        let scanner = Scanner::new(&home, &cfg).unwrap();
        match scanner.scan_bytes(Path::new("a"), &sure) {
            Verdict::Malicious { threat } => assert_eq!(threat, "ThreatFox.Remcos"),
            v => panic!("{v:?}"),
        }
        assert!(listed_reason(scanner.scan_bytes(Path::new("a"), &unsure)).contains("ThreatFox.Vidar"));
        assert!(listed_reason(scanner.scan_bytes(Path::new("a"), &seen)).contains("URLhaus.Mozi"));
        let again = update(&home, &cfg.detection, &mut |_| {}).unwrap();
        assert!(again.notes.iter().any(|n| n.starts_with("URLhaus: failed")), "{:?}", again.notes);
        assert!(!again.notes.iter().any(|n| n.contains("testkey")));
        assert_eq!(DbManifest::load(&home).advisory_count, 2);
    }

    #[test]
    fn a_running_download_reports_how_much_is_done() {
        let (_t, home) = home();
        let cfg = DetectionConfig::default();
        let lock = UpdateLock::take(&home).unwrap();
        let meter = MeterGuard::start(&home);
        meter_step("hashes");
        let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let (url, _) = serve_choppy(vec![body.clone()], 200_000, usize::MAX);
        METER.with_borrow_mut(|m| m.as_mut().unwrap().written = None);
        download_to(&url, &home.root.join("x.part"), MAX_FULL_FEED, &mut |_| {}).unwrap();
        let p = status(&home, &cfg, false).progress.unwrap();
        assert_eq!((p.step.as_str(), p.total), ("hashes", Some(300_000)));
        assert!(p.done > 0 && p.done <= 300_000);
        let last = METER.with_borrow(|m| m.as_ref().unwrap().now.clone());
        assert_eq!(last.done, 300_000);
        drop(meter);
        assert!(!progress_path(&home).exists());
        assert!(status(&home, &cfg, false).progress.is_none());
        drop(lock);
    }

    #[test]
    fn progress_left_by_a_crash_is_ignored() {
        let (_t, home) = home();
        fs::create_dir_all(home.secure_root()).unwrap();
        fs::write(progress_path(&home), r#"{"step":"hashes","done":5,"total":9}"#).unwrap();
        assert!(status(&home, &DetectionConfig::default(), false).progress.is_none());
    }

    #[test]
    fn lock_is_exclusive() {
        let (_t, home) = home();
        let a = UpdateLock::take(&home).unwrap();
        assert!(UpdateLock::take(&home).is_err());
        drop(a);
        assert!(UpdateLock::take(&home).is_ok());
    }

    #[test]
    fn a_running_update_is_seen_by_a_restarted_app() {
        let (_t, home) = home();
        assert!(!update_running(&home));
        let held = UpdateLock::take(&home).unwrap();
        assert!(update_running(&home));
        assert!(status(&home, &DetectionConfig::default(), false).updating);
        drop(held);
        assert!(!update_running(&home));
    }

    #[test]
    fn a_lock_left_by_a_crashed_update_does_not_block() {
        let (_t, home) = home();
        fs::create_dir_all(home.secure_root()).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let gone = child.id();
        child.wait().unwrap();
        fs::write(lock_path(&home), gone.to_string()).unwrap();
        assert!(!update_running(&home));
        assert!(UpdateLock::take(&home).is_ok());
        fs::write(lock_path(&home), "not a pid").unwrap();
        assert!(!update_running(&home));
    }

    #[test]
    fn urls_need_a_key_when_templated() {
        assert_eq!(resolve_url("https://x/{auth_key}/a.csv", ""), None);
        assert_eq!(resolve_url("https://x/{auth_key}/a.csv", "k1").as_deref(), Some("https://x/k1/a.csv"));
        assert_eq!(resolve_url("https://x/a.txt", "").as_deref(), Some("https://x/a.txt"));
        assert_eq!(redact("https://x/k1/a.csv", "k1"), "https://x/<auth-key>/a.csv");
        assert_eq!(pack_date("/*\n * Name: core\n * Creation Date: 2026-12-20\n */").as_deref(), Some("2026-12-20"));
        assert_eq!(
            release_tag("https://github.com/YARAHQ/yara-forge/releases/download/20261220/yara-forge-rules-core.zip")
                .as_deref(),
            Some("20261220")
        );
    }

    #[test]
    fn schedules_updates() {
        let cfg = DetectionConfig::default();
        let mut m = DbManifest { last_attempt_unix: 1_000_000, ..Default::default() };
        assert!(!due(&m, &cfg, 1_000_000 + 3600));
        assert!(due(&m, &cfg, 1_000_000 + 24 * 3600));
        m.last_error = Some("x".into());
        assert!(due(&m, &cfg, 1_000_000 + 2 * 3600));
    }
}
