use crate::detection::feeds::DetectionConfig;
use crate::detection::inspect::FileChecksConfig;
use crate::devguard::secrets::SecretsConfig;
use crate::devguard::typosquat::TyposquatConfig;
use crate::dns::resolver::ResolverConfig;
use crate::dns::DnsConfig;
use crate::firewall::panic::PanicConfig;
use crate::firewall::FirewallConfig;
use crate::platform::apps::AppsConfig;
use crate::platform::checkup::CheckupConfig;
use crate::platform::service::ServiceConfig;
use crate::platform::winsec::WinSecConfig;
use crate::protection::behavior::runguard::RunGuardConfig;
use crate::protection::behavior::BehaviorConfig;
use crate::protection::clipboard::ClipboardConfig;
use crate::protection::extensions::ExtensionsConfig;
use crate::protection::idlescan::IdleScanConfig;
use crate::protection::keyboard::KeyboardConfig;
use crate::protection::netwatch::NetWatchConfig;
use crate::protection::network::NetworkConfig;
use crate::protection::persistence::PersistenceConfig;
use crate::protection::privacy::PrivacyConfig;
use crate::protection::pup::PupConfig;
use crate::protection::remote::RemoteConfig;
use crate::protection::scripts::ScriptsConfig;
use crate::protection::snapshots::SnapshotConfig;
use crate::protection::stealer::traps::TrapsConfig;
use crate::protection::stealer::StealerConfig;
use crate::protection::tripwire::TripwireConfig;
use crate::protection::usb::UsbConfig;
use crate::util::{self, read_json, write_json_atomic};
use crate::web::links::LinkCheckConfig;
use crate::web::WebConfig;
use crate::weekly::WeeklyConfig;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

const CONFIG_SETTLE: Duration = Duration::from_secs(2);
const CONFIG_CACHE_SLOTS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigStamp {
    len: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
}

static CONFIG_CACHE: Mutex<Option<HashMap<PathBuf, (ConfigStamp, Config)>>> = Mutex::new(None);

fn load_config_cached(path: &Path, now: SystemTime) -> Result<Config> {
    let Ok(meta) = fs::metadata(path) else { return Ok(Config::default()) };
    let stamp = ConfigStamp { len: meta.len(), modified: meta.modified().ok(), created: meta.created().ok() };
    let settled = stamp.modified.is_some_and(|m| now.duration_since(m).is_ok_and(|age| age >= CONFIG_SETTLE));
    if settled {
        if let Ok(cache) = CONFIG_CACHE.lock() {
            if let Some((s, cfg)) = cache.as_ref().and_then(|c| c.get(path)) {
                if *s == stamp {
                    return Ok(cfg.clone());
                }
            }
        }
    }
    let cfg: Config = read_json(path)?;
    if let Ok(mut cache) = CONFIG_CACHE.lock() {
        let map = cache.get_or_insert_with(HashMap::new);
        if settled {
            if map.len() >= CONFIG_CACHE_SLOTS && !map.contains_key(path) {
                map.clear();
            }
            map.insert(path.to_path_buf(), (stamp, cfg.clone()));
        } else {
            map.remove(path);
        }
    }
    Ok(cfg)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub watch_paths: Vec<PathBuf>,
    pub auto_quarantine: bool,
    pub heuristic_threshold: u32,
    pub max_scan_bytes: u64,
    pub max_protect_bytes: u64,
    pub heal_interval_secs: u64,
    pub exclude: Vec<String>,
    pub trusted: Vec<String>,
    pub defender_check: bool,
    pub dev: DevConfig,
    pub firewall: FirewallConfig,
    pub dns: DnsConfig,
    pub web: WebConfig,
    pub detection: DetectionConfig,
    pub tripwire: TripwireConfig,
    pub persistence: PersistenceConfig,
    pub usb: UsbConfig,
    pub keyboard: KeyboardConfig,
    pub network: NetworkConfig,
    pub secrets: SecretsConfig,
    pub service: ServiceConfig,
    pub stealer: StealerConfig,
    pub traps: TrapsConfig,
    pub checkup: CheckupConfig,
    pub privacy: PrivacyConfig,
    pub clipboard: ClipboardConfig,
    pub extensions: ExtensionsConfig,
    pub typosquat: TyposquatConfig,
    pub pup: PupConfig,
    pub remote: RemoteConfig,
    pub links: LinkCheckConfig,
    pub idle_scan: IdleScanConfig,
    pub winsec: WinSecConfig,
    pub snapshots: SnapshotConfig,
    pub dns_guard: ResolverConfig,
    pub apps: AppsConfig,
    pub behavior: BehaviorConfig,
    pub runguard: RunGuardConfig,
    pub scripts: ScriptsConfig,
    pub weekly: WeeklyConfig,
    pub file_checks: FileChecksConfig,
    pub performance: PerformanceConfig,
    pub panic: PanicConfig,
    pub netwatch: NetWatchConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            watch_paths: dirs::download_dir().into_iter().collect(),
            auto_quarantine: true,
            heuristic_threshold: 60,
            max_scan_bytes: 64 * 1024 * 1024,
            max_protect_bytes: 256 * 1024 * 1024,
            heal_interval_secs: 60,
            exclude: vec!["riot games".into(), "riot vanguard".into()],
            trusted: vec![],
            defender_check: true,
            dev: DevConfig::default(),
            firewall: FirewallConfig::default(),
            dns: DnsConfig::default(),
            web: WebConfig::default(),
            detection: DetectionConfig::default(),
            tripwire: TripwireConfig::default(),
            persistence: PersistenceConfig::default(),
            usb: UsbConfig::default(),
            keyboard: KeyboardConfig::default(),
            network: NetworkConfig::default(),
            secrets: SecretsConfig::default(),
            service: ServiceConfig::default(),
            stealer: StealerConfig::default(),
            traps: TrapsConfig::default(),
            checkup: CheckupConfig::default(),
            privacy: PrivacyConfig::default(),
            clipboard: ClipboardConfig::default(),
            extensions: ExtensionsConfig::default(),
            typosquat: TyposquatConfig::default(),
            pup: PupConfig::default(),
            remote: RemoteConfig::default(),
            links: LinkCheckConfig::default(),
            idle_scan: IdleScanConfig::default(),
            winsec: WinSecConfig::default(),
            snapshots: SnapshotConfig::default(),
            dns_guard: ResolverConfig::default(),
            apps: AppsConfig::default(),
            behavior: BehaviorConfig::default(),
            runguard: RunGuardConfig::default(),
            scripts: ScriptsConfig::default(),
            weekly: WeeklyConfig::default(),
            file_checks: FileChecksConfig::default(),
            performance: PerformanceConfig::default(),
            panic: PanicConfig::default(),
            netwatch: NetWatchConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DevConfig {
    pub projects: Vec<PathBuf>,
    pub osv_lookup: bool,
    pub osv_cache_hours: u64,
    pub block_score: u32,
    pub warn_score: u32,
    pub quarantine_after_pull: bool,
}

impl Default for DevConfig {
    fn default() -> Self {
        Self {
            projects: vec![],
            osv_lookup: false,
            osv_cache_hours: 24,
            block_score: 50,
            warn_score: 20,
            quarantine_after_pull: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PerformanceConfig {
    pub background_priority: bool,
    pub game_mode: bool,
    pub game_processes: Vec<String>,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            background_priority: true,
            game_mode: true,
            game_processes: [
                "VALORANT-Win64-Shipping.exe",
                "League of Legends.exe",
                "cs2.exe",
                "FortniteClient-Win64-Shipping.exe",
                "r5apex.exe",
                "GTA5.exe",
                "RocketLeague.exe",
                "Overwatch.exe",
                "EscapeFromTarkov.exe",
                "RainbowSix.exe",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

pub const SECURE_ROOT_ENV: &str = "DWARPAL_SECURE_ROOT";
pub const USER_QUARANTINE_DIR: &str = "quarantine-user";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeedsAdmin;

impl std::fmt::Display for NeedsAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("administrator rights are required")
    }
}

impl std::error::Error for NeedsAdmin {}

pub fn needs_admin_error(what: impl std::fmt::Display) -> anyhow::Error {
    anyhow::Error::new(NeedsAdmin).context(what.to_string())
}

pub fn needs_admin(e: &anyhow::Error) -> bool {
    e.downcast_ref::<NeedsAdmin>().is_some()
        || e.downcast_ref::<crate::platform::checkup::NeedsAdmin>().is_some()
        || e.chain().any(|c| c.is::<NeedsAdmin>() || c.is::<crate::platform::checkup::NeedsAdmin>())
}

pub fn permission_denied(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied || io.raw_os_error() == Some(5))
    })
}

static SECURE_ROOTS: Mutex<Vec<(String, PathBuf)>> = Mutex::new(Vec::new());

fn root_key(root: &Path) -> String {
    crate::platform::safepath::key(root)
}

fn register_secure_root(root: &Path, secure: &Path) {
    let key = root_key(root);
    let mut list = SECURE_ROOTS.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|(k, _)| *k != key);
    if root_key(secure) != key {
        list.push((key, secure.to_path_buf()));
    }
}

fn lookup_secure_root(root: &Path) -> Option<PathBuf> {
    let key = root_key(root);
    SECURE_ROOTS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(k, _)| *k == key).map(|(_, s)| s.clone())
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

pub fn choose_secure_root(root: &Path, explicit_home: bool, explicit_secure: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(p) = env_path(SECURE_ROOT_ENV).filter(|_| !crate::platform::is_elevated()) {
        return Some(util::normalize(&p));
    }
    if let Some(p) = explicit_secure {
        return Some(util::normalize(&p));
    }
    let default = crate::platform::secure::default_root()?;
    let marker = crate::platform::secure::read_marker(&default)?;
    let matches = marker.home.as_deref().is_some_and(|h| root_key(h) == root_key(root));
    (!explicit_home || matches).then_some(default)
}

#[derive(Debug, Clone)]
pub struct Home {
    pub root: PathBuf,
}

impl Home {
    pub fn resolve(explicit: Option<PathBuf>) -> Result<Self> {
        Self::resolve_with(explicit, None)
    }

    pub fn resolve_with(explicit: Option<PathBuf>, explicit_secure: Option<PathBuf>) -> Result<Self> {
        let from_env = env_path("DWARPAL_HOME");
        let explicit_home = explicit.is_some() || from_env.is_some();
        let root = match explicit.or(from_env) {
            Some(p) => p,
            None => dirs::data_local_dir()
                .context("cannot determine the local data directory; pass --home")?
                .join("Dwarpal"),
        };
        fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
        let home = Home { root: util::normalize(&root) };
        match choose_secure_root(&home.root, explicit_home, explicit_secure) {
            Some(secure) => register_secure_root(&home.root, &secure),
            None => register_secure_root(&home.root, &home.root),
        }
        for dir in [home.bin_dir(), home.logs_dir(), home.tmp_dir(), home.self_backup().parent().unwrap().to_path_buf()]
        {
            fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        if home.is_hardened() {
            if home.secure_root().is_dir() {
                for dir in [home.quarantine_dir(), home.objects_dir()] {
                    let _ = fs::create_dir_all(&dir);
                }
            }
        } else {
            for dir in [home.quarantine_dir(), home.objects_dir()] {
                fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
            }
        }
        Ok(home)
    }

    pub fn with_secure_root(root: PathBuf, secure: PathBuf) -> Self {
        register_secure_root(&root, &secure);
        Home { root }
    }

    pub fn secure_root(&self) -> PathBuf {
        lookup_secure_root(&self.root).unwrap_or_else(|| self.root.clone())
    }

    pub fn is_hardened(&self) -> bool {
        lookup_secure_root(&self.root).is_some()
    }

    pub fn user_root(&self) -> &Path {
        &self.root
    }

    pub fn secure_path(&self, name: &str) -> PathBuf {
        self.secure_root().join(name)
    }

    pub fn can_write_secure(&self) -> bool {
        !self.is_hardened() || crate::platform::secure::can_write(&self.secure_root())
    }

    pub fn require_secure_write(&self, what: &str) -> Result<()> {
        if self.can_write_secure() {
            return Ok(());
        }
        Err(needs_admin_error(format!(
            "{what} changes {}, which only an administrator or the Dwarpal service can write",
            self.secure_root().display()
        )))
    }

    pub fn config_path(&self) -> PathBuf {
        self.secure_path("config.json")
    }
    pub fn signatures_path(&self) -> PathBuf {
        self.secure_path("signatures.json")
    }
    pub fn quarantine_dir(&self) -> PathBuf {
        self.secure_path("quarantine")
    }
    pub fn user_quarantine_dir(&self) -> PathBuf {
        self.root.join(USER_QUARANTINE_DIR)
    }
    pub fn vault_dir(&self) -> PathBuf {
        self.secure_path("vault")
    }
    pub fn objects_dir(&self) -> PathBuf {
        self.vault_dir().join("objects")
    }
    pub fn manifest_path(&self) -> PathBuf {
        self.vault_dir().join("manifest.json")
    }
    pub fn self_record(&self) -> PathBuf {
        self.root.join("vault").join("self.json")
    }
    pub fn self_backup(&self) -> PathBuf {
        self.root.join("vault").join("self").join("dwarpal.bin")
    }
    pub fn bin_dir(&self) -> PathBuf {
        self.root.join("bin")
    }
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }
    pub fn log_file(&self) -> PathBuf {
        self.logs_dir().join("dwarpal.log")
    }
    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }
    pub fn alerts_file(&self) -> PathBuf {
        self.root.join("alerts.jsonl")
    }
    pub fn firewall_state_file(&self) -> PathBuf {
        self.secure_path("firewall-state.json")
    }
    pub fn stop_flag(&self) -> PathBuf {
        self.root.join("STOP")
    }
    pub fn guardian_pid_file(&self) -> PathBuf {
        self.root.join("guardian.pid")
    }
    pub fn engine_pid_file(&self) -> PathBuf {
        self.root.join("engine.pid")
    }

    pub fn installed_exe(&self) -> PathBuf {
        self.bin_dir().join(if cfg!(windows) { "dwarpal.exe" } else { "dwarpal" })
    }

    pub fn contains(&self, path: &Path) -> bool {
        path.starts_with(&self.root) || (self.is_hardened() && path.starts_with(self.secure_root()))
    }

    pub fn load_config(&self) -> Result<Config> {
        load_config_cached(&self.config_path(), SystemTime::now())
    }

    pub fn trust(&self, sha256: &str) -> Result<()> {
        let mut cfg = self.load_config()?;
        let sha = sha256.to_lowercase();
        if !cfg.trusted.contains(&sha) {
            cfg.trusted.push(sha);
            self.save_config(&cfg)?;
        }
        Ok(())
    }

    pub fn untrust(&self, sha256: &str) -> Result<bool> {
        let mut cfg = self.load_config()?;
        let before = cfg.trusted.len();
        cfg.trusted.retain(|t| !t.eq_ignore_ascii_case(sha256));
        let changed = cfg.trusted.len() != before;
        if changed {
            self.save_config(&cfg)?;
        }
        Ok(changed)
    }

    pub fn save_config(&self, cfg: &Config) -> Result<()> {
        crate::protection::lock::check_config(self, cfg)?;
        self.write_secure_json(&self.config_path(), cfg)
    }

    pub fn write_secure_json<T: Serialize>(&self, path: &Path, value: &T) -> Result<()> {
        self.secure_write(path, |p| write_json_atomic(p, value))
    }

    pub fn write_secure_bytes(&self, path: &Path, data: &[u8]) -> Result<()> {
        self.secure_write(path, |p| util::write_atomic(p, data))
    }

    fn secure_write(&self, path: &Path, write: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
        if self.is_hardened() && !self.secure_root().is_dir() {
            return Err(anyhow::anyhow!(
                "the protected Dwarpal folder {} does not exist; reinstall Dwarpal or run `dwarpal service install` as administrator",
                self.secure_root().display()
            ));
        }
        match write(path) {
            Ok(()) => Ok(()),
            Err(e) if self.is_hardened() && permission_denied(&e) => {
                Err(needs_admin_error(format!("could not write {}: {e:#}", path.display())))
            }
            Err(e) => Err(e),
        }
    }

    pub fn cli_args(&self) -> Vec<String> {
        let mut v = vec!["--home".into(), self.root.to_string_lossy().into_owned()];
        if self.is_hardened() {
            v.push("--secure-root".into());
            v.push(self.secure_root().to_string_lossy().into_owned());
        }
        v
    }

    pub fn child_args(&self, cmd: &str) -> Vec<String> {
        let mut v = self.cli_args();
        v.push(cmd.into());
        v
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    fn write_aged(path: &Path, cfg: &Config, age: Duration) {
        write_json_atomic(path, cfg).unwrap();
        let f = fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(SystemTime::now() - age).unwrap();
    }

    #[test]
    fn settled_config_is_served_from_cache_until_it_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let now = SystemTime::now();
        assert_eq!(load_config_cached(&path, now).unwrap().heal_interval_secs, Config::default().heal_interval_secs);
        let a = Config { heal_interval_secs: 111, ..Config::default() };
        write_aged(&path, &a, Duration::from_secs(600));
        assert_eq!(load_config_cached(&path, now).unwrap().heal_interval_secs, 111);
        assert_eq!(load_config_cached(&path, now).unwrap().heal_interval_secs, 111);
        let b = Config { heal_interval_secs: 222, ..Config::default() };
        write_aged(&path, &b, Duration::from_secs(300));
        assert_eq!(load_config_cached(&path, now).unwrap().heal_interval_secs, 222);
    }

    #[test]
    fn fresh_writes_are_always_read_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        write_json_atomic(&path, &Config { heal_interval_secs: 7, ..Config::default() }).unwrap();
        assert_eq!(load_config_cached(&path, SystemTime::now()).unwrap().heal_interval_secs, 7);
        assert!(!CONFIG_CACHE.lock().unwrap().as_ref().is_some_and(|c| c.contains_key(&path)));
        write_json_atomic(&path, &Config { heal_interval_secs: 8, ..Config::default() }).unwrap();
        assert_eq!(load_config_cached(&path, SystemTime::now()).unwrap().heal_interval_secs, 8);
    }
}
