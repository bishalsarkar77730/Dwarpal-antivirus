use crate::detection::feeds::DetectionConfig;
use crate::devguard::secrets::SecretsConfig;
use crate::dns::DnsConfig;
use crate::firewall::FirewallConfig;
use crate::platform::service::ServiceConfig;
use crate::protection::persistence::PersistenceConfig;
use crate::protection::tripwire::TripwireConfig;
use crate::protection::usb::UsbConfig;
use crate::util::{self, read_json, write_json_atomic};
use crate::web::WebConfig;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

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
    pub secrets: SecretsConfig,
    pub service: ServiceConfig,
    pub performance: PerformanceConfig,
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
            secrets: SecretsConfig::default(),
            service: ServiceConfig::default(),
            performance: PerformanceConfig::default(),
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

#[derive(Debug, Clone)]
pub struct Home {
    pub root: PathBuf,
}

impl Home {
    pub fn resolve(explicit: Option<PathBuf>) -> Result<Self> {
        let from_env = std::env::var_os("DWARPAL_HOME").filter(|v| !v.is_empty()).map(PathBuf::from);
        let root = match explicit.or(from_env) {
            Some(p) => p,
            None => dirs::data_local_dir()
                .context("cannot determine the local data directory; pass --home")?
                .join("Dwarpal"),
        };
        fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
        let home = Home { root: util::normalize(&root) };
        for dir in [
            home.quarantine_dir(),
            home.objects_dir(),
            home.bin_dir(),
            home.logs_dir(),
            home.tmp_dir(),
            home.self_backup().parent().unwrap().to_path_buf(),
        ] {
            fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        Ok(home)
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }
    pub fn signatures_path(&self) -> PathBuf {
        self.root.join("signatures.json")
    }
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join("quarantine")
    }
    pub fn vault_dir(&self) -> PathBuf {
        self.root.join("vault")
    }
    pub fn objects_dir(&self) -> PathBuf {
        self.vault_dir().join("objects")
    }
    pub fn manifest_path(&self) -> PathBuf {
        self.vault_dir().join("manifest.json")
    }
    pub fn self_record(&self) -> PathBuf {
        self.vault_dir().join("self.json")
    }
    pub fn self_backup(&self) -> PathBuf {
        self.vault_dir().join("self").join("dwarpal.bin")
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
        self.root.join("firewall-state.json")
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
        path.starts_with(&self.root)
    }

    pub fn load_config(&self) -> Result<Config> {
        let path = self.config_path();
        if path.exists() {
            read_json(&path)
        } else {
            Ok(Config::default())
        }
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
        write_json_atomic(&self.config_path(), cfg)
    }

    pub fn child_args(&self, cmd: &str) -> Vec<String> {
        vec!["--home".into(), self.root.to_string_lossy().into_owned(), cmd.into()]
    }
}
