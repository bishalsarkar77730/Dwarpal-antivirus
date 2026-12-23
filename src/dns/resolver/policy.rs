use crate::config::Config;
use crate::web::links::{self, Level, LinkCheckConfig};
use serde::Serialize;
use std::collections::HashSet;

pub const SAFE: &[&str] = &[
    "riotgames.com",
    "riotcdn.net",
    "riotgames.net",
    "rdatasrv.net",
    "pvp.net",
    "playvalorant.com",
    "leagueoflegends.com",
    "lolstatic.com",
    "lolesports.com",
    "riotgames.zendesk.com",
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "microsoftonline.com",
    "live.com",
    "msocsp.com",
    "digicert.com",
    "msedge.net",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
    "abuse.ch",
    "malware-filter.gitlab.io",
    "osv.dev",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    SafeList,
    Allowlist,
    Clean,
    Custom,
    Blocklist,
    Lookalike,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub kind: Kind,
    pub blocked: bool,
    pub reason: String,
}

impl Decision {
    fn allow(kind: Kind, reason: impl Into<String>) -> Decision {
        Decision { kind, blocked: false, reason: reason.into() }
    }

    fn block(kind: Kind, reason: impl Into<String>) -> Decision {
        Decision { kind, blocked: true, reason: reason.into() }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub blocklist: HashSet<String>,
    pub allow: Vec<String>,
    pub block: Vec<String>,
    pub links: LinkCheckConfig,
    pub lookalikes: bool,
}

fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn suffix_match(name: &str, list: &[impl AsRef<str>]) -> bool {
    list.iter().any(|e| {
        let e = e.as_ref().trim().trim_start_matches("*.").trim_end_matches('.').as_bytes();
        let n = name.as_bytes();
        !e.is_empty()
            && n.len() >= e.len()
            && n[n.len() - e.len()..].eq_ignore_ascii_case(e)
            && (n.len() == e.len() || n[n.len() - e.len() - 1] == b'.')
    })
}

pub fn safe(name: &str) -> bool {
    suffix_match(name, SAFE) || crate::web::guarded(name)
}

pub fn lookalike(cfg: &LinkCheckConfig, name: &str) -> Option<(String, Option<String>)> {
    links::domain_verdict(cfg, name).filter(|v| v.level == Level::Danger).map(|v| (v.reason, v.brand))
}

impl Policy {
    pub fn from_config(cfg: &Config, blocklist: HashSet<String>) -> Policy {
        let mut allow = cfg.dns_guard.allow.clone();
        allow.extend(cfg.web.allow.iter().cloned());
        Policy {
            blocklist,
            allow,
            block: cfg.dns_guard.block.clone(),
            links: cfg.links.clone(),
            lookalikes: cfg.dns_guard.block_lookalikes,
        }
    }

    pub fn decide(&self, name: &str) -> Decision {
        let name = normalize(name);
        if name.is_empty() || !name.contains('.') || name.ends_with(".arpa") {
            return Decision::allow(Kind::Clean, "not a website name");
        }
        if safe(&name) {
            return Decision::allow(Kind::SafeList, "on the built-in safe list (games, Windows, updates)");
        }
        if suffix_match(&name, &self.allow) {
            return Decision::allow(Kind::Allowlist, "on your allow list");
        }
        if suffix_match(&name, &self.block) {
            return Decision::block(Kind::Custom, "on your block list");
        }
        if !self.blocklist.is_empty() && crate::web::is_blocked(&self.blocklist, &name) {
            return Decision::block(Kind::Blocklist, "on the Web Shield list of malware and phishing sites");
        }
        if self.lookalikes {
            if let Some((reason, brand)) = lookalike(&self.links, &name) {
                let text = match brand {
                    Some(b) => format!("looks like a fake {b} site: {reason}"),
                    None => format!("looks like a scam site: {reason}"),
                };
                return Decision::block(Kind::Lookalike, text);
            }
        }
        Decision::allow(Kind::Clean, "no warning signs")
    }
}
