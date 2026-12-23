use super::checks::*;
use super::{Guest, Hive, RegValue, Source};
use chrono::{DateTime, Duration, TimeZone, Utc};
use std::collections::{HashMap, HashSet};

pub struct Fake {
    pub reg: HashMap<(Hive, String, String), RegValue>,
    pub keys: HashSet<(Hive, String)>,
    pub guest: Option<Guest>,
    pub ci: Option<u32>,
    pub uefi: Option<bool>,
    pub last_update: Option<DateTime<Utc>>,
    pub bitlocker: Option<i64>,
    pub now: DateTime<Utc>,
    pub apps: Option<Vec<String>>,
    pub dns_guard: Option<bool>,
}

impl Fake {
    pub fn new() -> Fake {
        Fake {
            reg: HashMap::new(),
            keys: HashSet::new(),
            guest: None,
            ci: None,
            uefi: None,
            last_update: None,
            bitlocker: None,
            now: Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap(),
            apps: None,
            dns_guard: None,
        }
    }

    pub fn healthy() -> Fake {
        let mut f = Fake::new()
            .set(Hive::LocalMachine, SECURE_BOOT, "UEFISecureBootEnabled", RegValue::Dword(1))
            .set(Hive::LocalMachine, HVCI, "Enabled", RegValue::Dword(1))
            .set(Hive::LocalMachine, LSA, "RunAsPPL", RegValue::Dword(2))
            .set(Hive::LocalMachine, DEFENDER_FEATURES, "TamperProtection", RegValue::Dword(5))
            .set(Hive::LocalMachine, WINDEFEND, "Start", RegValue::Dword(2))
            .set(Hive::LocalMachine, TERMINAL_SERVER, "fDenyTSConnections", RegValue::Dword(1))
            .set(Hive::LocalMachine, UAC, "EnableLUA", RegValue::Dword(1))
            .set(Hive::LocalMachine, UAC, "ConsentPromptBehaviorAdmin", RegValue::Dword(5))
            .set(Hive::LocalMachine, UAC, "PromptOnSecureDesktop", RegValue::Dword(1))
            .set(Hive::LocalMachine, NT_VERSION, "EditionID", RegValue::Sz("Professional".into()))
            .set(Hive::LocalMachine, NT_VERSION, "CurrentBuildNumber", RegValue::Sz("26100".into()))
            .set(Hive::CurrentUser, AUTOPLAY, "DisableAutoplay", RegValue::Dword(1))
            .set(Hive::CurrentUser, EDGE_USER, "", RegValue::Dword(1))
            .key(Hive::LocalMachine, EDGE_APP);
        f.guest = Some(Guest { name: "Guest".into(), disabled: true });
        f.ci = Some(0x401);
        f.uefi = Some(true);
        f.bitlocker = Some(1);
        f.last_update = Some(f.now - Duration::days(2));
        f.apps = Some(Vec::new());
        f.dns_guard = Some(true);
        for (hive, key, value, data) in crate::platform::winsec::hooks::healthy_registry() {
            f = f.set(hive, &key, &value, data);
        }
        f
    }

    pub fn set(mut self, hive: Hive, key: &str, value: &str, data: RegValue) -> Fake {
        self.keys.insert((hive, key.to_lowercase()));
        self.reg.insert((hive, key.to_lowercase(), value.to_lowercase()), data);
        self
    }

    pub fn key(mut self, hive: Hive, key: &str) -> Fake {
        self.keys.insert((hive, key.to_lowercase()));
        self
    }
}

impl Source for Fake {
    fn reg(&self, hive: Hive, key: &str, value: &str) -> RegValue {
        self.reg.get(&(hive, key.to_lowercase(), value.to_lowercase())).cloned().unwrap_or(RegValue::Absent)
    }

    fn key_exists(&self, hive: Hive, key: &str) -> bool {
        self.keys.contains(&(hive, key.to_lowercase()))
    }

    fn guest(&self) -> Option<Guest> {
        self.guest.clone()
    }

    fn code_integrity(&self) -> Option<u32> {
        self.ci
    }

    fn uefi(&self) -> Option<bool> {
        self.uefi
    }

    fn last_update_install(&self) -> Option<DateTime<Utc>> {
        self.last_update
    }

    fn bitlocker(&self) -> Option<i64> {
        self.bitlocker
    }

    fn now(&self) -> DateTime<Utc> {
        self.now
    }

    fn risky_apps(&self) -> Option<Vec<String>> {
        self.apps.clone()
    }

    fn dns_guard(&self) -> Option<bool> {
        self.dns_guard
    }
}
