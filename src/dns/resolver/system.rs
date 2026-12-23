use super::upstream::Upstream;
use crate::config::{Config, Home};
use crate::util::{read_json, write_json_atomic};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Mutex;

pub static SYSTEM_LOCK: Mutex<()> = Mutex::new(());

pub const LOOPBACK_V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
pub const LOOPBACK_V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub guid: String,
    pub name: String,
    pub static_v4: Vec<String>,
    pub static_v6: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardState {
    pub active: bool,
    pub since: Option<String>,
    pub adapters: Vec<Saved>,
    pub pending: Vec<Saved>,
    pub secondary_v4: Option<String>,
    pub secondary_v6: Option<String>,
    pub ipv6: bool,
    pub failed: Option<String>,
    pub error: Option<String>,
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path("dns-guard-state.json")
}

impl GuardState {
    pub fn load(home: &Home) -> GuardState {
        read_json(&state_path(home)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        write_json_atomic(&state_path(home), self)
    }

    pub fn take_pending(&mut self, guid: &str) -> Option<Saved> {
        let i = self.pending.iter().position(|s| s.guid == guid)?;
        Some(self.pending.remove(i))
    }

    pub fn plan_release(&self, present: &[String]) -> (Vec<Saved>, Vec<Saved>) {
        let mut seen: Vec<&str> = Vec::new();
        let (mut now, mut later) = (Vec::new(), Vec::new());
        for s in self.adapters.iter().chain(&self.pending) {
            if seen.contains(&s.guid.as_str()) {
                continue;
            }
            seen.push(&s.guid);
            if present.contains(&s.guid) {
                now.push(s.clone());
            } else {
                later.push(s.clone());
            }
        }
        (now, later)
    }

    pub fn released(&mut self, pending: Vec<Saved>) {
        self.active = false;
        self.adapters.clear();
        self.pending = pending;
        self.since = None;
    }
}

pub fn wanted_with(second_v4: Option<IpAddr>, second_v6: Option<IpAddr>, ipv6: bool) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let v4: Vec<IpAddr> = std::iter::once(LOOPBACK_V4).chain(second_v4).collect();
    let v6: Vec<IpAddr> = if ipv6 { std::iter::once(LOOPBACK_V6).chain(second_v6).collect() } else { vec![] };
    (v4, v6)
}

pub fn secondary(previous: &[String], dhcp: &[String], fallback: Option<IpAddr>) -> Option<IpAddr> {
    if !previous.is_empty() {
        return fallback;
    }
    dhcp.iter()
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .find(|ip| ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified())
        .or(fallback)
}

pub fn previous_servers(text: &str) -> Vec<String> {
    let own = text.split([',', ' ', ';']).filter_map(|s| s.trim().parse::<IpAddr>().ok()).any(|ip| ip.is_loopback());
    if own {
        return vec![];
    }
    clean_servers(text)
}

pub fn clean_servers(text: &str) -> Vec<String> {
    text.split([',', ' ', ';'])
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .collect()
}

#[cfg(windows)]
mod imp {
    use super::*;
    pub use crate::dns::Adapter;
    use crate::dns::{adapters, apply, reset, Target};
    use anyhow::Context;

    const TCPIP: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    const TCPIP6: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";

    fn reg_value(values: &[(String, String)], name: &str) -> String {
        values.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).unwrap_or_default()
    }

    fn values(root: &str, guid: &str) -> Vec<(String, String)> {
        crate::platform::winreg::string_values(&format!(r"{root}\{guid}"))
    }

    fn static_servers(root: &str, guid: &str) -> Vec<String> {
        previous_servers(&reg_value(&values(root, guid), "NameServer"))
    }

    fn dhcp_servers(guid: &str) -> Vec<String> {
        clean_servers(&reg_value(&values(TCPIP, guid), "DhcpNameServer"))
    }

    fn wanted_for(saved: &Saved, up: &Upstream, ipv6: bool) -> (Vec<IpAddr>, Vec<IpAddr>) {
        wanted_with(secondary(&saved.static_v4, &dhcp_servers(&saved.guid), up.first_v4()), up.first_v6(), ipv6)
    }

    pub fn network_print() -> String {
        let mut parts: Vec<String> = targets()
            .iter()
            .map(|a| {
                let v = values(TCPIP, &a.guid);
                let get = |n: &str| reg_value(&v, n);
                format!("{}|{}|{}|{}", a.guid, get("DhcpIPAddress"), get("DhcpServer"), get("DhcpNameServer"))
            })
            .collect();
        parts.sort();
        parts.join(";")
    }

    fn capture(a: &Adapter) -> Saved {
        Saved {
            guid: a.guid.clone(),
            name: a.name.clone(),
            static_v4: static_servers(TCPIP, &a.guid),
            static_v6: static_servers(TCPIP6, &a.guid),
        }
    }

    pub fn targets() -> Vec<Adapter> {
        adapters().into_iter().filter(Adapter::is_internet).collect()
    }

    pub fn drifted(st: &GuardState, up: &Upstream) -> Vec<Adapter> {
        targets()
            .into_iter()
            .filter(|a| match st.adapters.iter().find(|s| s.guid == a.guid) {
                Some(s) => a.dns_v4() != wanted_for(s, up, st.ipv6).0,
                None => true,
            })
            .collect()
    }

    pub fn changed_names(st: &GuardState, drifted: &[Adapter]) -> Vec<String> {
        drifted
            .iter()
            .filter(|a| st.adapters.iter().any(|s| s.guid == a.guid) && a.dns_v4().first() != Some(&LOOPBACK_V4))
            .map(|a| a.name.clone())
            .collect()
    }

    pub fn engage(home: &Home, up: &Upstream, ipv6: bool, only: Option<Vec<Adapter>>) -> Result<usize> {
        let _guard = SYSTEM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if super::super::stopping() {
            return Ok(0);
        }
        let list = only.unwrap_or_else(targets);
        if list.is_empty() {
            return Ok(0);
        }
        let mut st = GuardState::load(home);
        for a in &list {
            if !st.adapters.iter().any(|s| s.guid == a.guid) {
                let saved = st.take_pending(&a.guid).unwrap_or_else(|| capture(a));
                st.adapters.push(saved);
            }
        }
        st.active = true;
        st.ipv6 = ipv6;
        st.since.get_or_insert_with(crate::util::now);
        st.secondary_v4 = up.first_v4().map(|ip| ip.to_string());
        st.secondary_v6 = up.first_v6().map(|ip| ip.to_string());
        st.failed = None;
        st.error = None;
        st.save(home).context("saving the DNS guard state")?;
        for a in &list {
            let saved = st.adapters.iter().find(|s| s.guid == a.guid).cloned().unwrap_or_default();
            let (v4, v6) = wanted_for(&saved, up, ipv6);
            let target = Target { label: "Dwarpal DNS guard".into(), v4, v6, doh: None };
            apply(&target, std::slice::from_ref(a), false).context("pointing DNS at the DNS guard")?;
        }
        Ok(list.len())
    }

    fn restore_one(cfg: &Config, saved: &Saved, a: &Adapter) -> Result<()> {
        reset(std::slice::from_ref(a))?;
        let managed = cfg.dns.interfaces.contains(&a.guid) && !(cfg.dns.v4.is_empty() && cfg.dns.v6.is_empty());
        if managed {
            let t = Target::from_config(&cfg.dns);
            apply(&t, std::slice::from_ref(a), t.doh.is_some())?;
        } else if !saved.static_v4.is_empty() || !saved.static_v6.is_empty() {
            let t = Target {
                label: "previous".into(),
                v4: saved.static_v4.iter().filter_map(|s| s.parse().ok()).collect(),
                v6: saved.static_v6.iter().filter_map(|s| s.parse().ok()).collect(),
                doh: None,
            };
            apply(&t, std::slice::from_ref(a), false)?;
        }
        Ok(())
    }

    pub fn release(home: &Home, cfg: &Config) -> Result<usize> {
        let _guard = SYSTEM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = GuardState::load(home);
        if !st.active && st.adapters.is_empty() && st.pending.is_empty() {
            return Ok(0);
        }
        let all = adapters();
        let present: Vec<String> = all.iter().map(|a| a.guid.clone()).collect();
        let (now, later) = st.plan_release(&present);
        let mut restored = 0;
        let mut problems = Vec::new();
        for saved in &now {
            let Some(a) = all.iter().find(|a| a.guid == saved.guid) else { continue };
            match restore_one(cfg, saved, a) {
                Ok(()) => restored += 1,
                Err(e) => problems.push(format!("{}: {e:#}", a.name)),
            }
        }
        if !problems.is_empty() {
            st.error = Some(problems.join("; "));
            let _ = st.save(home);
            anyhow::bail!("could not restore DNS on {}", problems.join("; "));
        }
        st.released(later);
        st.save(home)?;
        Ok(restored)
    }

    pub fn restore_pending(home: &Home, cfg: &Config) -> Result<usize> {
        let _guard = SYSTEM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = GuardState::load(home);
        if st.active || st.pending.is_empty() {
            return Ok(0);
        }
        let all = adapters();
        let present: Vec<String> = all.iter().map(|a| a.guid.clone()).collect();
        let (now, mut later) = st.plan_release(&present);
        if now.is_empty() {
            return Ok(0);
        }
        let mut restored = 0;
        let mut problems = Vec::new();
        for saved in now {
            let Some(a) = all.iter().find(|a| a.guid == saved.guid) else { continue };
            match restore_one(cfg, &saved, a) {
                Ok(()) => restored += 1,
                Err(e) => {
                    problems.push(format!("{}: {e:#}", a.name));
                    later.push(saved);
                }
            }
        }
        st.pending = later;
        st.save(home)?;
        if !problems.is_empty() {
            anyhow::bail!("could not restore DNS on {}", problems.join("; "));
        }
        Ok(restored)
    }

    pub fn system_active() -> Option<bool> {
        let list = targets();
        if list.is_empty() {
            return None;
        }
        Some(list.iter().all(|a| a.dns.first() == Some(&LOOPBACK_V4)))
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    #[derive(Debug, Clone)]
    pub struct Adapter;

    pub fn drifted(_st: &GuardState, _up: &Upstream) -> Vec<Adapter> {
        vec![]
    }

    pub fn changed_names(_st: &GuardState, _drifted: &[Adapter]) -> Vec<String> {
        vec![]
    }

    pub fn network_print() -> String {
        String::new()
    }

    pub fn restore_pending(_home: &Home, _cfg: &Config) -> Result<usize> {
        Ok(0)
    }

    pub fn engage(_home: &Home, _up: &Upstream, _ipv6: bool, _only: Option<Vec<Adapter>>) -> Result<usize> {
        anyhow::bail!("the DNS guard is only supported on Windows")
    }

    pub fn release(home: &Home, _cfg: &Config) -> Result<usize> {
        let _guard = SYSTEM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = GuardState::load(home);
        if st.active {
            st.active = false;
            st.adapters.clear();
            st.save(home)?;
        }
        Ok(0)
    }

    pub fn system_active() -> Option<bool> {
        None
    }
}

pub use imp::*;
