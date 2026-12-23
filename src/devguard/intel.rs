use super::deps::{Dep, Ecosystem};
use crate::config::{Config, Home};
use crate::util::{read_json, write_json_atomic};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

const OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const OSV_CHUNK: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageSig {
    pub ecosystem: Ecosystem,
    pub name: String,
    #[serde(default)]
    pub versions: Vec<String>,
    pub reason: String,
}

const KNOWN_BAD: &[(Ecosystem, &str, &[&str], &str)] = &[
    (Ecosystem::Npm, "event-stream", &["3.3.6"], "2018 hijack that injected a crypto-wallet stealer"),
    (Ecosystem::Npm, "flatmap-stream", &[], "2018 wallet-stealing payload behind the event-stream attack"),
    (Ecosystem::Npm, "ua-parser-js", &["0.7.29", "0.8.0", "1.0.0"], "2021 hijack: cryptominer and password stealer"),
    (Ecosystem::Npm, "coa", &["2.0.3", "2.0.4", "2.1.1", "2.1.3", "3.0.1", "3.1.3"], "2021 hijack: password stealer"),
    (Ecosystem::Npm, "rc", &["1.2.9", "1.3.9", "2.3.9"], "2021 hijack: password stealer"),
    (Ecosystem::Npm, "node-ipc", &["10.1.1", "10.1.2"], "2022 protestware that overwrote files"),
    (Ecosystem::Npm, "eslint-scope", &["3.7.2"], "2018 hijack that stole npm tokens"),
    (Ecosystem::Npm, "crossenv", &[], "2017 typosquat of cross-env that stole environment variables"),
    (Ecosystem::Npm, "colors", &["1.4.44-liberty-2"], "2022 sabotaged release"),
    (Ecosystem::Npm, "faker", &["6.6.6"], "2022 sabotaged release"),
    (Ecosystem::Pypi, "ctx", &[], "2022 hijack that stole credentials from environment variables"),
    (Ecosystem::Pypi, "jeIlyfish", &[], "2019 typosquat of jellyfish that stole SSH and GPG keys"),
    (Ecosystem::Pypi, "python3-dateutil", &[], "2019 typosquat of python-dateutil that stole SSH and GPG keys"),
    (Ecosystem::Pypi, "colourama", &[], "2018 typosquat of colorama (clipboard hijacker)"),
    (Ecosystem::Pypi, "torchtriton", &[], "2022 dependency-confusion attack on PyTorch nightly"),
    (Ecosystem::Crates, "rustdecimal", &[], "2022 typosquat of rust_decimal that dropped malware"),
];

const POPULAR_NPM: &[&str] = &[
    "react",
    "react-dom",
    "preact",
    "lodash",
    "express",
    "axios",
    "chalk",
    "commander",
    "debug",
    "moment",
    "request",
    "webpack",
    "typescript",
    "eslint",
    "prettier",
    "jest",
    "mocha",
    "uuid",
    "dotenv",
    "cross-env",
    "body-parser",
    "cors",
    "jsonwebtoken",
    "mongoose",
    "socket.io",
    "nodemon",
    "yargs",
    "async",
    "bluebird",
    "underscore",
    "jquery",
    "colors",
    "color",
    "inquirer",
    "rimraf",
    "glob",
    "semver",
    "minimist",
    "node-fetch",
    "electron",
    "redux",
    "rxjs",
    "tslib",
    "classnames",
    "core-js",
    "bcrypt",
    "sharp",
    "puppeteer",
    "discord.js",
    "ethers",
    "web3",
    "nanoid",
];
const POPULAR_PYPI: &[&str] = &[
    "requests",
    "numpy",
    "pandas",
    "django",
    "flask",
    "urllib3",
    "setuptools",
    "boto3",
    "botocore",
    "pyyaml",
    "matplotlib",
    "scipy",
    "pillow",
    "cryptography",
    "beautifulsoup4",
    "selenium",
    "tensorflow",
    "torch",
    "pytest",
    "colorama",
    "python-dateutil",
    "jinja2",
    "sqlalchemy",
    "openai",
    "fastapi",
    "pydantic",
    "scikit-learn",
    "jellyfish",
    "httpx",
    "aiohttp",
    "certifi",
    "charset-normalizer",
    "packaging",
    "virtualenv",
    "psycopg2",
    "pymongo",
    "redis",
    "celery",
    "paramiko",
    "pycryptodome",
    "discord.py",
    "tqdm",
    "click",
    "rich",
    "uvicorn",
];
const POPULAR_CRATES: &[&str] = &[
    "serde",
    "serde_json",
    "tokio",
    "rand",
    "clap",
    "regex",
    "reqwest",
    "syn",
    "quote",
    "proc-macro2",
    "anyhow",
    "thiserror",
    "chrono",
    "hyper",
    "futures",
    "lazy_static",
    "once_cell",
    "bytes",
    "itertools",
    "rayon",
    "base64",
    "tracing",
    "rust_decimal",
    "actix-web",
    "axum",
    "sqlx",
    "diesel",
    "openssl",
    "rustls",
    "walkdir",
    "tempfile",
    "env_logger",
];

fn popular(eco: Ecosystem) -> &'static [&'static str] {
    match eco {
        Ecosystem::Npm => POPULAR_NPM,
        Ecosystem::Pypi => POPULAR_PYPI,
        Ecosystem::Crates => POPULAR_CRATES,
    }
}

fn osa_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[a.len()][b.len()]
}

#[derive(Debug, Clone)]
struct BlockEntry {
    versions: Vec<String>,
    reason: String,
}

#[derive(Debug, Default)]
pub struct IntelReport {
    pub malicious: Vec<(Dep, String)>,
    pub vulnerable: Vec<(Dep, Vec<String>)>,
    pub errors: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct OsvCache {
    entries: HashMap<String, CachedIds>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedIds {
    ids: Vec<String>,
    at: i64,
}

#[derive(Deserialize)]
struct BatchResponse {
    results: Vec<BatchResult>,
}

#[derive(Deserialize, Default)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<VulnId>,
}

#[derive(Deserialize)]
struct VulnId {
    id: String,
}

#[derive(Debug)]
pub struct Intel {
    blocklist: HashMap<(Ecosystem, String), Vec<BlockEntry>>,
    online: bool,
    cache_path: PathBuf,
    ttl_secs: i64,
}

impl Intel {
    pub fn new(home: &Home, cfg: &Config, offline: bool, extra: &[PackageSig]) -> Self {
        let mut blocklist: HashMap<(Ecosystem, String), Vec<BlockEntry>> = HashMap::new();
        for (eco, name, versions, reason) in KNOWN_BAD {
            blocklist.entry((*eco, eco.normalize(name))).or_default().push(BlockEntry {
                versions: versions.iter().map(|v| v.to_string()).collect(),
                reason: reason.to_string(),
            });
        }
        for sig in extra {
            blocklist
                .entry((sig.ecosystem, sig.ecosystem.normalize(&sig.name)))
                .or_default()
                .push(BlockEntry { versions: sig.versions.clone(), reason: sig.reason.clone() });
        }
        Self {
            blocklist,
            online: cfg.dev.osv_lookup && !offline,
            cache_path: home.root.join("osv-cache.json"),
            ttl_secs: cfg.dev.osv_cache_hours as i64 * 3600,
        }
    }

    pub fn blocklisted(&self, dep: &Dep) -> Option<String> {
        let entries = self.blocklist.get(&(dep.eco, dep.eco.normalize(&dep.name)))?;
        entries
            .iter()
            .find(|e| e.versions.is_empty() || dep.version.as_ref().is_some_and(|v| e.versions.contains(v)))
            .map(|e| format!("known malicious package: {}", e.reason))
    }

    pub fn typosquat(&self, dep: &Dep) -> Option<&'static str> {
        if dep.name.starts_with('@') {
            return None;
        }
        let name = dep.eco.normalize(&dep.name);
        let list = popular(dep.eco);
        if name.len() < 4 || list.iter().any(|p| dep.eco.normalize(p) == name) {
            return None;
        }
        list.iter().copied().find(|p| {
            let p = dep.eco.normalize(p);
            p.len() >= 4 && p.len().abs_diff(name.len()) <= 1 && osa_distance(&p, &name) == 1
        })
    }

    pub fn check(&self, deps: &[Dep]) -> IntelReport {
        let mut rep = IntelReport::default();
        let mut flagged: HashSet<&Dep> = HashSet::new();
        for dep in deps {
            if let Some(reason) = self.blocklisted(dep) {
                rep.malicious.push((dep.clone(), reason));
                flagged.insert(dep);
            }
        }
        if !self.online {
            return rep;
        }
        let candidates: Vec<&Dep> = deps.iter().filter(|d| d.version.is_some() && !flagged.contains(d)).collect();
        if candidates.is_empty() {
            return rep;
        }
        match self.osv_lookup(&candidates) {
            Ok(results) => {
                for (dep, ids) in candidates.into_iter().zip(results) {
                    let (mal, vul): (Vec<String>, Vec<String>) = ids.into_iter().partition(|id| id.starts_with("MAL-"));
                    if !mal.is_empty() {
                        rep.malicious.push((dep.clone(), format!("listed as malicious in OSV ({})", mal.join(", "))));
                    } else if !vul.is_empty() {
                        rep.vulnerable.push((dep.clone(), vul));
                    }
                }
            }
            Err(e) => rep.errors.push(format!("OSV lookup failed ({e:#}); only the offline blocklist was used")),
        }
        rep
    }

    fn osv_lookup(&self, deps: &[&Dep]) -> Result<Vec<Vec<String>>> {
        let now = chrono::Utc::now().timestamp();
        let mut cache: OsvCache = read_json(&self.cache_path).unwrap_or_default();
        let key =
            |d: &Dep| format!("{}|{}|{}", d.eco.osv(), d.eco.normalize(&d.name), d.version.as_deref().unwrap_or(""));
        let stale: Vec<&Dep> = deps
            .iter()
            .copied()
            .filter(|d| cache.entries.get(&key(d)).is_none_or(|c| now - c.at > self.ttl_secs))
            .collect();
        if !stale.is_empty() {
            let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
            for chunk in stale.chunks(OSV_CHUNK) {
                let queries: Vec<_> = chunk
                    .iter()
                    .map(|d| json!({"package": {"name": d.name, "ecosystem": d.eco.osv()}, "version": d.version}))
                    .collect();
                let resp: BatchResponse =
                    agent.post(OSV_BATCH_URL).send_json(json!({ "queries": queries }))?.into_json()?;
                if resp.results.len() != chunk.len() {
                    bail!("OSV returned {} results for {} queries", resp.results.len(), chunk.len());
                }
                for (d, r) in chunk.iter().zip(resp.results) {
                    cache
                        .entries
                        .insert(key(d), CachedIds { ids: r.vulns.into_iter().map(|v| v.id).collect(), at: now });
                }
            }
            cache.entries.retain(|_, c| now - c.at <= self.ttl_secs * 7);
            let _ = write_json_atomic(&self.cache_path, &cache);
        }
        Ok(deps.iter().map(|d| cache.entries.get(&key(d)).map(|c| c.ids.clone()).unwrap_or_default()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance() {
        assert_eq!(osa_distance("lodash", "lodahs"), 1);
        assert_eq!(osa_distance("crossenv", "cross-env"), 1);
        assert_eq!(osa_distance("react", "react"), 0);
    }
}
