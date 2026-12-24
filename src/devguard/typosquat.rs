use super::deps::{Dep, Ecosystem};
use super::{Finding, Severity};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::OnceLock;

const NPM: &[u8] = include_bytes!("typosquat/npm.txt.gz");
const PYPI: &[u8] = include_bytes!("typosquat/pypi.txt.gz");
const CRATES: &[u8] = include_bytes!("typosquat/crates.txt.gz");

const PY_PREFIXES: &[&str] = &["python3-", "python-", "py3-", "py-"];
const PY_SUFFIXES: &[&str] = &["-python3", "-python", "-py3", "-py"];
pub const FINDING_SCORE: u32 = 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TyposquatConfig {
    pub enabled: bool,
    pub max_distance: usize,
    pub targets: usize,
    pub allow: Vec<String>,
}

impl Default for TyposquatConfig {
    fn default() -> Self {
        Self { enabled: true, max_distance: 2, targets: 3000, allow: vec![] }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Suspect {
    pub name: String,
    pub intended: String,
    pub reason: String,
}

impl Suspect {
    pub fn message(&self) -> String {
        format!(
            "`{}` {} the popular package `{}`, a common typosquatting trick. Did you mean `{}`?",
            self.name, self.reason, self.intended, self.intended
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    Punctuation,
    Lookalike,
    PyPrefix,
}

impl Key {
    fn reason(self) -> &'static str {
        match self {
            Key::Punctuation => "differs only in punctuation or scope (`-`, `_`, `.`, `/`) from",
            Key::Lookalike => "uses look-alike characters (like rn for m, 1 for l, 0 for o) to imitate",
            Key::PyPrefix => "adds, drops or changes a `py`/`python` prefix compared with",
        }
    }
}

#[derive(Debug)]
pub struct Index {
    eco: Ecosystem,
    names: Vec<String>,
    normalized: Vec<String>,
    popular: HashSet<String>,
    keys: Vec<(Key, HashMap<String, usize>)>,
}

fn decompress(data: &[u8]) -> String {
    let mut out = String::new();
    let _ = GzDecoder::new(data).read_to_string(&mut out);
    out
}

fn punctuation_key(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '-' | '_' | '.' | '/' | '@')).collect()
}

fn lookalike_key(raw: &str, eco: Ecosystem) -> String {
    let swapped: String = raw.trim().chars().map(|c| if c == 'I' { 'l' } else { c }).collect();
    let mut s = punctuation_key(&eco.normalize(&swapped));
    for (from, to) in [("rn", "m"), ("vv", "w")] {
        s = s.replace(from, to);
    }
    s.chars()
        .map(|c| match c {
            '1' | '|' => 'l',
            '0' => 'o',
            _ => c,
        })
        .collect()
}

fn py_key(s: &str) -> Option<String> {
    let mut core = s;
    let mut changed = false;
    if let Some(rest) = PY_PREFIXES.iter().find_map(|p| core.strip_prefix(p)) {
        core = rest;
        changed = true;
    }
    if let Some(rest) = PY_SUFFIXES.iter().find_map(|p| core.strip_suffix(p)) {
        core = rest;
        changed = true;
    }
    (changed && core.len() >= 3).then(|| punctuation_key(core))
}

fn key_of(kind: Key, eco: Ecosystem, raw: &str, normalized: &str) -> Option<String> {
    match kind {
        Key::Punctuation => Some(punctuation_key(normalized)),
        Key::Lookalike => Some(lookalike_key(raw, eco)),
        Key::PyPrefix => {
            if eco != Ecosystem::Pypi {
                return None;
            }
            py_key(normalized).or_else(|| Some(punctuation_key(normalized)))
        }
    }
}

impl Index {
    pub fn new(eco: Ecosystem, list: &str) -> Self {
        let names: Vec<String> = list.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect();
        let normalized: Vec<String> = names.iter().map(|n| eco.normalize(n)).collect();
        let popular: HashSet<String> = normalized.iter().cloned().collect();
        let keys = [Key::Punctuation, Key::Lookalike, Key::PyPrefix]
            .into_iter()
            .map(|kind| {
                let mut map = HashMap::new();
                for (i, (raw, norm)) in names.iter().zip(&normalized).enumerate() {
                    if let Some(k) = key_of(kind, eco, raw, norm) {
                        if k.len() >= 3 {
                            map.entry(k).or_insert(i);
                        }
                    }
                }
                (kind, map)
            })
            .collect();
        Self { eco, names, normalized, popular, keys }
    }

    pub fn builtin(eco: Ecosystem) -> &'static Index {
        static NPM_INDEX: OnceLock<Index> = OnceLock::new();
        static PYPI_INDEX: OnceLock<Index> = OnceLock::new();
        static CRATES_INDEX: OnceLock<Index> = OnceLock::new();
        let (cell, data) = match eco {
            Ecosystem::Npm => (&NPM_INDEX, NPM),
            Ecosystem::Pypi => (&PYPI_INDEX, PYPI),
            Ecosystem::Crates => (&CRATES_INDEX, CRATES),
        };
        cell.get_or_init(|| Index::new(eco, &decompress(data)))
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn is_popular(&self, name: &str) -> bool {
        self.popular.contains(&self.eco.normalize(name))
    }

    pub fn check(&self, name: &str, cfg: &TyposquatConfig) -> Option<Suspect> {
        if !cfg.enabled {
            return None;
        }
        let norm = self.eco.normalize(name);
        if norm.len() < 3 || self.popular.contains(&norm) {
            return None;
        }
        if cfg.allow.iter().any(|a| self.eco.normalize(a) == norm) {
            return None;
        }
        let suspect = |i: usize, reason: String| Suspect {
            name: name.trim().to_string(),
            intended: self.names[i].clone(),
            reason,
        };
        for (kind, map) in &self.keys {
            let Some(k) = key_of(*kind, self.eco, name, &norm) else { continue };
            if *kind == Key::PyPrefix && py_key(&norm).is_none() && !self.normalized_has_py_affix(map.get(&k)) {
                continue;
            }
            if let Some(&i) = map.get(&k) {
                if self.normalized[i] != norm {
                    return Some(suspect(i, kind.reason().to_string()));
                }
            }
        }
        let limit = cfg.targets.max(1).min(self.names.len());
        let mut best: Option<(usize, usize)> = None;
        for (i, target) in self.normalized.iter().take(limit).enumerate() {
            let allowed = allowed_distance(norm.len(), target.len(), cfg.max_distance);
            if allowed == 0 || target.len().abs_diff(norm.len()) > allowed {
                continue;
            }
            let d = osa_distance(&norm, target);
            if d == 0 || d > allowed || (d >= 2 && !close_enough_for_two(&norm, target)) {
                continue;
            }
            if best.is_none_or(|(bd, _)| d < bd) {
                best = Some((d, i));
                if d == 1 {
                    break;
                }
            }
        }
        let (d, i) = best?;
        Some(suspect(i, describe(&norm, &self.normalized[i], d)))
    }

    fn normalized_has_py_affix(&self, hit: Option<&usize>) -> bool {
        hit.is_some_and(|&i| py_key(&self.normalized[i]).is_some())
    }
}

const FILLER_WORDS: [&str; 6] = ["js", "ts", "node", "py", "python", "rs"];

fn distinctive(name: &str) -> String {
    let words: Vec<&str> =
        name.split(['-', '_', '.', '/', '@']).filter(|w| !w.is_empty() && !FILLER_WORDS.contains(w)).collect();
    words.join("-")
}

fn close_enough_for_two(name: &str, target: &str) -> bool {
    let (a, b) = (distinctive(name), distinctive(target));
    a.chars().next() == b.chars().next() && a.len().min(b.len()) >= 8
}

fn allowed_distance(name_len: usize, target_len: usize, max: usize) -> usize {
    let shortest = name_len.min(target_len);
    match shortest {
        0..=3 => 0,
        4..=7 => max.min(1),
        _ => max.min(2),
    }
}

fn describe(name: &str, target: &str, distance: usize) -> String {
    if distance >= 2 {
        return "is two typos away from".into();
    }
    let a: Vec<char> = name.chars().collect();
    let b: Vec<char> = target.chars().collect();
    if a.len() == b.len() {
        let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        if diff.len() == 2 && diff[1] == diff[0] + 1 && a[diff[0]] == b[diff[1]] && a[diff[1]] == b[diff[0]] {
            return "swaps two letters of".into();
        }
        return "changes one letter of".into();
    }
    if a.len() < b.len() {
        return "is missing a letter from".into();
    }
    let extra = (0..b.len()).find(|&i| a[i] != b[i]).unwrap_or(b.len());
    if extra > 0 && a[extra] == a[extra - 1] {
        "doubles a letter of".into()
    } else {
        "adds a letter to".into()
    }
}

pub fn osa_distance(a: &str, b: &str) -> usize {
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

pub fn check(dep: &Dep, cfg: &TyposquatConfig) -> Option<Suspect> {
    Index::builtin(dep.eco).check(&dep.name, cfg)
}

pub fn finding(dep: &Dep, suspect: &Suspect) -> Finding {
    Finding {
        subject: dep.to_string(),
        severity: Severity::Warning,
        score: FINDING_SCORE,
        reasons: vec![format!("possible typosquat: {}", suspect.message())],
        path: None,
    }
}

pub fn findings(deps: &[Dep], cfg: &TyposquatConfig) -> Vec<Finding> {
    let mut seen = HashSet::new();
    deps.iter()
        .filter(|d| seen.insert((d.eco, d.eco.normalize(&d.name))))
        .filter_map(|d| check(d, cfg).map(|s| finding(d, &s)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> TyposquatConfig {
        TyposquatConfig::default()
    }

    fn intended(eco: Ecosystem, name: &str) -> Option<String> {
        Index::builtin(eco).check(name, &cfg()).map(|s| s.intended)
    }

    #[test]
    fn builtin_lists_load() {
        assert!(Index::builtin(Ecosystem::Npm).len() >= 5000);
        assert!(Index::builtin(Ecosystem::Pypi).len() >= 5000);
        assert!(Index::builtin(Ecosystem::Crates).len() >= 500);
        assert!(Index::builtin(Ecosystem::Pypi).is_popular("requests"));
        assert!(Index::builtin(Ecosystem::Npm).is_popular("@types/node"));
    }

    #[test]
    fn classic_typos_name_the_intended_package() {
        assert_eq!(intended(Ecosystem::Pypi, "reqeusts").as_deref(), Some("requests"));
        assert_eq!(intended(Ecosystem::Pypi, "requets").as_deref(), Some("requests"));
        assert_eq!(intended(Ecosystem::Pypi, "colourama").as_deref(), Some("colorama"));
        assert_eq!(intended(Ecosystem::Npm, "crossenv").as_deref(), Some("cross-env"));
        assert_eq!(intended(Ecosystem::Pypi, "python3-dateutil").as_deref(), Some("python-dateutil"));
        assert_eq!(intended(Ecosystem::Crates, "rustdecimal").as_deref(), Some("rust_decimal"));
    }

    #[test]
    fn reasons_are_plain_english() {
        let s = Index::builtin(Ecosystem::Pypi).check("reqeusts", &cfg()).unwrap();
        assert!(s.reason.contains("swaps two letters"), "{s:?}");
        assert!(s.message().contains("Did you mean `requests`?"));
        let s = Index::builtin(Ecosystem::Npm).check("crossenv", &cfg()).unwrap();
        assert!(s.reason.contains("punctuation"), "{s:?}");
        let s = Index::builtin(Ecosystem::Pypi).check("python3-dateutil", &cfg()).unwrap();
        assert!(s.reason.contains("prefix"), "{s:?}");
    }

    #[test]
    fn popular_close_names_are_not_flagged() {
        for (eco, name) in [
            (Ecosystem::Npm, "react"),
            (Ecosystem::Npm, "preact"),
            (Ecosystem::Npm, "cross-env"),
            (Ecosystem::Npm, "@types/node"),
            (Ecosystem::Pypi, "requests"),
            (Ecosystem::Pypi, "python-dateutil"),
            (Ecosystem::Pypi, "Python_Dateutil"),
            (Ecosystem::Pypi, "colorama"),
            (Ecosystem::Crates, "serde_json"),
            (Ecosystem::Crates, "serde-json"),
        ] {
            assert_eq!(intended(eco, name), None, "{name} must not be flagged");
        }
    }

    #[test]
    fn lookalikes_and_scope_squats() {
        let idx = Index::new(Ecosystem::Npm, "modern-normalize\n@types/node\nlodash\n");
        assert_eq!(idx.check("rnodern-normalize", &cfg()).unwrap().intended, "modern-normalize");
        assert_eq!(idx.check("@types-node", &cfg()).unwrap().intended, "@types/node");
        assert_eq!(idx.check("types-node", &cfg()).unwrap().intended, "@types/node");
        assert_eq!(idx.check("l0dash", &cfg()).unwrap().intended, "lodash");
        let py = Index::new(Ecosystem::Pypi, "jellyfish\n");
        assert_eq!(py.check("jeIlyfish", &cfg()).unwrap().intended, "jellyfish");
    }

    #[test]
    fn distance_two_needs_longer_names() {
        let idx = Index::new(Ecosystem::Npm, "typescript\nchalk\n");
        assert_eq!(idx.check("typscrpt", &cfg()).unwrap().intended, "typescript");
        assert!(idx.check("chxlq", &cfg()).is_none());
        let strict = TyposquatConfig { max_distance: 1, ..cfg() };
        assert!(idx.check("typscrpt", &strict).is_none());
    }

    #[test]
    fn two_typos_need_a_long_shared_name_not_a_shared_suffix() {
        assert_eq!(intended(Ecosystem::Npm, "print-js"), None);
        let idx = Index::new(Ecosystem::Npm, "sprintf-js\ntypescript\nbody-parser\n");
        assert!(idx.check("print-js", &cfg()).is_none());
        assert_eq!(idx.check("sprinf-js", &cfg()).unwrap().intended, "sprintf-js");
        assert_eq!(idx.check("sprintfjs", &cfg()).unwrap().intended, "sprintf-js");
        assert_eq!(idx.check("typscrpt", &cfg()).unwrap().intended, "typescript");
        assert_eq!(idx.check("bdy-parsr", &cfg()).unwrap().intended, "body-parser");
    }

    #[test]
    fn allow_list_and_disable() {
        let allow = TyposquatConfig { allow: vec!["reqeusts".into()], ..cfg() };
        assert!(Index::builtin(Ecosystem::Pypi).check("reqeusts", &allow).is_none());
        let off = TyposquatConfig { enabled: false, ..cfg() };
        assert!(Index::builtin(Ecosystem::Pypi).check("reqeusts", &off).is_none());
    }

    #[test]
    fn findings_are_warnings_with_a_suggestion() {
        let deps = vec![
            Dep::new(Ecosystem::Pypi, "reqeusts", None),
            Dep::new(Ecosystem::Pypi, "requests", None),
            Dep::new(Ecosystem::Pypi, "reqeusts", Some("1.0".into())),
        ];
        let found = findings(&deps, &cfg());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Warning);
        assert!(found[0].reasons[0].contains("Did you mean `requests`?"));
    }

    #[test]
    fn distance() {
        assert_eq!(osa_distance("lodash", "lodahs"), 1);
        assert_eq!(osa_distance("crossenv", "cross-env"), 1);
        assert_eq!(osa_distance("react", "react"), 0);
    }
}
