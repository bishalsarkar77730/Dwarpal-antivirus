use super::lists::KnownBad;
use super::{ExtFinding, Extension, ExtensionsConfig, Family, Level, Source};
use crate::detection::sandbox::{self, Check, Member};
use crate::detection::unpack::{Format, Plan};
use crate::detection::{Scanner, Verdict};
use crate::devguard::rules::CodeRules;
use rayon::prelude::*;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use walkdir::WalkDir;

const FULL_READ_BYTES: u64 = 384 * 1024;
const EDGE_BYTES: u64 = 192 * 1024;
const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_FILES: usize = 120;
const CACHE_VERSION: &str = "2";
const CACHE_DAYS: u64 = 30;
const CODE_CAP: u32 = 100;
const STRONG_CODE: u32 = 25;
const IGNORED_RULES: &[&str] = &["large embedded base64 blob"];
const DOMAIN_LIST_RULE: &str = "contacts a known data-capture endpoint";
const MARKETPLACE_APPS: &[&str] = &["VS Code", "VS Code Insiders"];
const SCRIPT_EXT: &[&str] = &["js", "mjs", "cjs"];
const PROGRAM_EXT: &[&str] = &["exe", "scr", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "hta", "com"];
const NATIVE_EXT: &[&str] = &["node", "dll"];

const PERMISSIONS: &[(&str, u32, u32, &str)] = &[
    ("debugger", 30, 35, "can attach the debugger to tabs and read or change anything in them"),
    ("cookies", 5, 25, "can read your login cookies for every website it can access"),
    ("webRequest", 0, 15, "can watch your web traffic"),
    ("webRequestBlocking", 0, 5, "can block or rewrite your web traffic"),
    ("scripting", 0, 10, "can inject code into web pages"),
    ("nativeMessaging", 10, 15, "can talk to programs installed on your PC"),
    ("management", 20, 20, "can turn other extensions off, including security tools"),
    ("clipboardRead", 5, 15, "can read your clipboard"),
    ("proxy", 20, 25, "can send all your browsing through another server"),
    ("downloads", 0, 10, "can download files to your PC"),
];

type ScannerLoader = Box<dyn Fn() -> Result<Scanner, String> + Send + Sync>;

pub struct Engine {
    scanner: Option<Scanner>,
    loader: Option<ScannerLoader>,
    lazy: OnceLock<Option<Scanner>>,
    load_error: Mutex<Option<String>>,
    rules: Option<CodeRules>,
    extra: Vec<Extra>,
    old: CodeCache,
    fresh: Mutex<HashMap<String, Cached>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CodeCache {
    pub entries: HashMap<String, Cached>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Cached {
    fp: String,
    at: u64,
    code: CodeResult,
    programs: Vec<String>,
    native: usize,
}

struct Extra {
    pattern: Regex,
    also: Option<Regex>,
    score: u32,
    desc: &'static str,
    only: Option<Family>,
}

fn extra(pattern: &str, also: Option<&str>, score: u32, desc: &'static str, only: Option<Family>) -> Extra {
    Extra { pattern: re(pattern), also: also.map(re), score, desc, only }
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").field("code", &self.rules.is_some()).finish()
    }
}

fn re(p: &str) -> Regex {
    Regex::new(p).expect("valid built-in pattern")
}

impl Engine {
    pub fn new(scanner: Option<Scanner>, code: bool) -> Self {
        let network = r"(fetch\s*\(|XMLHttpRequest|sendBeacon|new\s+WebSocket|\$\.(ajax|post))";
        let extra = vec![
            extra(
                r"(\.then\s*\(\s*(eval|Function)\s*\)|(eval|Function)\s*\(\s*await\s+\(?\s*await\s+fetch|(eval|new\s+Function)\s*\(\s*[\w.]*responseText\s*\))",
                None,
                45,
                "runs code downloaded from the internet",
                None,
            ),
            extra(
                r"chrome\.cookies\.getAll\s*\(\s*\{\s*\}",
                Some(network),
                25,
                "collects every cookie and makes network requests",
                Some(Family::Chromium),
            ),
            extra(
                r#"(?i)https?://[^\s'"`]{4,200}\.(exe|msi|scr|bat|ps1|vbs)\b"#,
                Some(r"(child_process|execFile|spawn\s*\(|exec\s*\(|shell\.openExternal|Start-Process)"),
                35,
                "downloads and runs a program",
                None,
            ),
            extra(
                r"chrome\.management\.setEnabled\s*\(",
                None,
                15,
                "switches other extensions on or off",
                Some(Family::Chromium),
            ),
        ];
        Self {
            scanner,
            loader: None,
            lazy: OnceLock::new(),
            load_error: Mutex::new(None),
            rules: if code { CodeRules::new().ok() } else { None },
            extra,
            old: CodeCache::default(),
            fresh: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_cache(mut self, cache: CodeCache) -> Self {
        self.old = cache;
        self
    }

    pub fn with_scanner_loader(mut self, load: impl Fn() -> Result<Scanner, String> + Send + Sync + 'static) -> Self {
        self.loader = Some(Box::new(load));
        self
    }

    fn scanner(&self) -> Option<&Scanner> {
        if let Some(s) = &self.scanner {
            return Some(s);
        }
        let load = self.loader.as_ref()?;
        self.lazy
            .get_or_init(|| match load() {
                Ok(s) => Some(s),
                Err(e) => {
                    if let Ok(mut slot) = self.load_error.lock() {
                        *slot = Some(e);
                    }
                    None
                }
            })
            .as_ref()
    }

    pub fn scanner_loaded(&self) -> bool {
        self.scanner.is_some() || self.lazy.get().is_some_and(Option::is_some)
    }

    pub fn scanner_error(&self) -> Option<String> {
        self.load_error.lock().ok().and_then(|e| e.clone())
    }

    pub fn cache(&self) -> CodeCache {
        CodeCache { entries: self.fresh.lock().map(|m| m.clone()).unwrap_or_default() }
    }

    pub fn merged_cache(&self) -> CodeCache {
        let mut entries = self.old.entries.clone();
        if let Ok(m) = self.fresh.lock() {
            entries.extend(m.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        CodeCache { entries }
    }

    fn deep(&self, ext: &Extension, scan_code: bool) -> Cached {
        let key = ext.path.to_string_lossy().to_lowercase();
        let fp = fingerprint(ext, scan_code && self.rules.is_some());
        let now = chrono::Utc::now().timestamp().max(0) as u64;
        if let Some(fp) = &fp {
            if let Some(c) = self.old.entries.get(&key) {
                if &c.fp == fp && now.saturating_sub(c.at) < CACHE_DAYS * 86400 {
                    if let Ok(mut m) = self.fresh.lock() {
                        m.insert(key, c.clone());
                    }
                    return c.clone();
                }
            }
        }
        let (code, complete) = if scan_code { self.code(ext) } else { (CodeResult::default(), true) };
        let (programs, native) = if ext.family == Family::Editor { bundled_binaries(&ext.path) } else { (vec![], 0) };
        let c = Cached { fp: fp.clone().unwrap_or_default(), at: now, code, programs, native };
        if fp.is_some() && complete {
            if let Ok(mut m) = self.fresh.lock() {
                m.insert(key, c.clone());
            }
        }
        c
    }

    pub fn assess(&self, ext: &Extension, known: &KnownBad, cfg: &ExtensionsConfig) -> Option<ExtFinding> {
        let mut score = 0;
        let mut reasons: Vec<String> = Vec::new();
        let mut known_bad = None;
        let mut critical = false;
        let bad = match ext.family {
            Family::Chromium => known.chrome(&ext.id),
            Family::Editor => known.vscode(&ext.id),
            Family::Firefox => None,
        };
        if let Some(b) = bad {
            let label = if b.name.is_empty() || b.name == ext.name {
                String::new()
            } else {
                format!(" (listed as \"{}\")", b.name)
            };
            reasons.insert(0, format!("on the {} known-bad list: {}{label}", b.list, b.reason));
            known_bad = Some(b.reason.clone());
            critical |= b.critical;
            score += 100;
        }
        let ignored = cfg.ignore.iter().any(|i| i.eq_ignore_ascii_case(&ext.id));
        if ignored && known_bad.is_none() {
            return None;
        }
        let (perm_score, perm_reasons) = permission_score(ext);
        score += perm_score;
        reasons.extend(perm_reasons);
        let (src_score, src_reason) = source_score(ext);
        score += src_score;
        reasons.extend(src_reason);
        let deep = self.deep(ext, cfg.scan_code);
        if ext.family == Family::Editor {
            let (s, r) = editor_score(ext, &deep.programs, deep.native);
            score += s;
            reasons.extend(r);
        }
        if ext.details.iter().any(|d| d == "unsigned") {
            score += 30;
            reasons.push("not signed by Mozilla".into());
        }
        let code = deep.code;
        if let Some(threat) = &code.malware {
            reasons.insert(0, format!("contains known malware: {threat}"));
            critical = true;
            score += 100;
        }
        score += code.score;
        reasons.extend(code.reasons);
        let trusted = trusted_publisher(ext, cfg);
        let strong = !trusted
            && (!matches!(
                ext.source,
                Source::Store | Source::Builtin | Source::Unknown | Source::External | Source::PolicyStore
            ) || code.score >= STRONG_CODE
                || ext.permissions.iter().any(|p| p == "debugger"));
        let level = if critical {
            Level::Critical
        } else if known_bad.is_some() || (score >= cfg.warn_score && strong) {
            Level::Warning
        } else if score >= cfg.info_score {
            Level::Info
        } else {
            return None;
        };
        Some(ExtFinding::new(ext, level, score, known_bad, reasons))
    }

    fn code(&self, ext: &Extension) -> (CodeResult, bool) {
        if self.rules.is_none() && self.scanner.is_none() && self.loader.is_none() {
            return (CodeResult::default(), true);
        }
        let mut complete = true;
        let blobs: Vec<(String, Vec<u8>)> = match ext.family {
            Family::Firefox if ext.path.is_file() => {
                let (scripts, whole) = self.xpi_scripts(&ext.path);
                complete = whole;
                scripts
            }
            _ => {
                let files = script_files(&ext.path, ext.family == Family::Editor, entry_points(ext));
                files.par_iter().filter_map(|(rel, p)| read_edges(p).map(|d| (rel.clone(), d))).collect()
            }
        };
        let hits: Vec<FileHits> = blobs.par_iter().map(|(rel, data)| self.scan_blob(ext.family, rel, data)).collect();
        let mut malware = None;
        let mut best: BTreeMap<String, (u32, String)> = BTreeMap::new();
        for h in hits {
            complete &= h.complete;
            if malware.is_none() {
                malware = h.malware.map(|t| format!("{t} in {}", h.file));
            }
            for (desc, s) in h.hits {
                let e = best.entry(desc.clone()).or_insert((0, h.file.clone()));
                if s > e.0 {
                    *e = (s, h.file.clone());
                }
            }
        }
        let mut score = 0;
        let mut reasons = Vec::new();
        for (desc, (s, file)) in best {
            score += s;
            reasons.push(format!("{desc} in {file}"));
        }
        (CodeResult { score: score.min(CODE_CAP), reasons, malware }, complete)
    }

    fn xpi_scripts(&self, path: &Path) -> (Vec<(String, Vec<u8>)>, bool) {
        let plan = Plan {
            format: Format::Zip,
            partial: true,
            member_max: FULL_READ_BYTES,
            total_max: MAX_TOTAL_BYTES,
            files_max: MAX_FILES,
            exts: SCRIPT_EXT.iter().map(|e| e.to_string()).collect(),
        };
        let mut out = Vec::new();
        let mut keep = |m: Member<'_>| {
            out.push((m.name.to_string(), m.data.to_vec()));
            ControlFlow::Continue(())
        };
        let done = match self.scanner() {
            Some(s) => s.content().walk(path, &plan, false, &mut keep),
            None => sandbox::walk_here(path, &plan, &mut keep),
        };
        (out, done.is_ok_and(|w| !w.failed))
    }

    fn scan_blob(&self, family: Family, rel: &str, data: &[u8]) -> FileHits {
        let mut out = FileHits { file: rel.to_string(), hits: vec![], malware: None, complete: true };
        if let Some(scanner) = self.scanner() {
            let checked = scanner.scan_bytes_checked(Path::new(rel), data, &Check::Skipped);
            out.complete = checked.unchecked.is_none();
            match checked.verdict {
                Verdict::Malicious { threat } => out.malware = Some(threat),
                Verdict::Suspicious { score, reasons } => {
                    out.hits.push((format!("suspicious content ({})", reasons.join(", ")), score.min(40)))
                }
                Verdict::Clean => {}
            }
        }
        if let Some(rules) = &self.rules {
            let suffix_list = std::cell::OnceCell::new();
            for hit in rules.analyze(rel, data) {
                if IGNORED_RULES.iter().any(|i| hit.desc.starts_with(i)) {
                    continue;
                }
                if hit.desc.starts_with(DOMAIN_LIST_RULE)
                    && *suffix_list.get_or_init(|| {
                        rel.to_ascii_lowercase().contains("suffix")
                            || contains_ci(data, b"publicsuffix")
                            || contains_ci(data, b"public_suffix")
                    })
                {
                    continue;
                }
                out.hits.push((hit.desc.clone(), hit.score));
            }
            for x in &self.extra {
                if x.only.is_some_and(|f| f != family) {
                    continue;
                }
                if x.pattern.is_match(data) && x.also.as_ref().is_none_or(|a| a.is_match(data)) {
                    out.hits.push((x.desc.to_string(), x.score));
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct CodeResult {
    score: u32,
    reasons: Vec<String>,
    malware: Option<String>,
}

struct FileHits {
    file: String,
    hits: Vec<(String, u32)>,
    malware: Option<String>,
    complete: bool,
}

fn contains_ci(data: &[u8], needle: &[u8]) -> bool {
    data.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

pub fn trusted_publisher(ext: &Extension, cfg: &ExtensionsConfig) -> bool {
    ext.family == Family::Editor
        && ext.source == Source::Store
        && MARKETPLACE_APPS.contains(&ext.app.as_str())
        && ext.publisher.as_ref().is_some_and(|p| cfg.trusted_publishers.iter().any(|t| t.eq_ignore_ascii_case(p)))
}

pub fn is_broad(host: &str) -> bool {
    if host == "<all_urls>" {
        return true;
    }
    let Some((_, rest)) = host.split_once("://") else { return false };
    let h = rest.split('/').next().unwrap_or("");
    h == "*" || h == "*.*"
}

pub fn permission_score(ext: &Extension) -> (u32, Vec<String>) {
    let broad = ext.hosts.iter().any(|h| is_broad(h));
    let mut score = 0;
    let mut reasons = Vec::new();
    if broad {
        score += 10;
        reasons.push("can read and change everything on every website you visit".to_string());
    }
    let has = |p: &str| ext.permissions.iter().any(|x| x.eq_ignore_ascii_case(p));
    for (perm, alone, with_broad, text) in PERMISSIONS {
        if !has(perm) {
            continue;
        }
        let s = if broad { *with_broad } else { *alone };
        if s > 0 {
            score += s;
            reasons.push(format!("{text} (`{perm}`)"));
        }
    }
    if broad && has("cookies") && (has("webRequest") || has("nativeMessaging") || has("proxy")) {
        score += 15;
        reasons.push("this combination is what session-stealing extensions use".into());
    }
    (score, reasons)
}

pub fn source_score(ext: &Extension) -> (u32, Option<String>) {
    let (score, text) = match ext.source {
        Source::Store | Source::Builtin | Source::Unknown => return (0, None),
        Source::OffStore => match ext.family {
            Family::Firefox => (25, "not installed from addons.mozilla.org".to_string()),
            _ => (25, "not installed from the browser's web store, so no store review".to_string()),
        },
        Source::Unpacked => {
            let dev = if ext.developer_mode { " (Developer mode is on)" } else { "" };
            (30, format!("loaded unpacked in developer mode, never reviewed by any store{dev}"))
        }
        Source::CommandLine => {
            (40, "force-loaded with a --load-extension command line, a trick used by malware".into())
        }
        Source::Policy => (35, "forced on by a policy and not from the web store; you can't remove it normally".into()),
        Source::PolicyStore => (10, "forced on by a policy (normal on work PCs, suspicious at home)".into()),
        Source::External => (5, "installed by another program on this PC, not by you".into()),
        Source::Vsix => (20, "installed from a VSIX file instead of the Marketplace".into()),
    };
    (score, Some(text))
}

pub fn editor_score(ext: &Extension, programs: &[String], native: usize) -> (u32, Vec<String>) {
    let pkg = &ext.manifest;
    let mut score = 0;
    let mut reasons = Vec::new();
    let events: Vec<&str> = pkg
        .get("activationEvents")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if events.contains(&"*") {
        score += 15;
        reasons.push("starts with every editor window, before you use it (activationEvents \"*\")".into());
    } else if events.contains(&"onStartupFinished") {
        score += 5;
        reasons.push("starts automatically when the editor opens".into());
    }
    if let Some(scripts) = pkg.get("scripts").and_then(Value::as_object) {
        for key in ["preinstall", "install", "postinstall"] {
            if let Some(cmd) = scripts.get(key).and_then(Value::as_str) {
                let shown: String = cmd.chars().take(80).collect();
                score += 10;
                reasons.push(format!("has a `{key}` script: {shown}"));
            }
        }
    }
    if !programs.is_empty() {
        score += 20;
        let shown: Vec<&str> = programs.iter().take(3).map(String::as_str).collect();
        reasons.push(format!("ships programs that run outside the editor: {}", shown.join(", ")));
    }
    if native > 0 {
        score += 5;
        reasons.push(format!("ships {native} native module(s)"));
    }
    (score, reasons)
}

fn bundled_binaries(root: &Path) -> (Vec<String>, usize) {
    let mut programs = Vec::new();
    let mut native = 0;
    for e in WalkDir::new(root).follow_links(false).max_depth(8).into_iter().filter_map(|e| e.ok()) {
        if !e.file_type().is_file() {
            continue;
        }
        let ext = extension_of(e.path());
        if PROGRAM_EXT.contains(&ext.as_str()) {
            programs.push(rel_name(root, e.path()));
        } else if NATIVE_EXT.contains(&ext.as_str()) {
            native += 1;
        }
    }
    (programs, native)
}

fn fingerprint(ext: &Extension, code: bool) -> Option<String> {
    if matches!(ext.source, Source::Unpacked | Source::CommandLine) {
        return None;
    }
    let stamp = |p: &Path| {
        let m = fs::metadata(p).ok()?;
        let t = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        Some(format!("{}:{t}", m.len()))
    };
    let marker = match ext.family {
        Family::Firefox => stamp(&ext.path)?,
        Family::Chromium => stamp(&ext.path.join("manifest.json"))?,
        Family::Editor => stamp(&ext.path.join("package.json"))?,
    };
    Some(format!("{CACHE_VERSION}|{code}|{}|{marker}", ext.version))
}

fn read_edges(path: &Path) -> Option<Vec<u8>> {
    let mut f = fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len <= FULL_READ_BYTES {
        let mut data = Vec::with_capacity(len as usize);
        f.read_to_end(&mut data).ok()?;
        return Some(data);
    }
    let mut data = vec![0u8; EDGE_BYTES as usize];
    f.read_exact(&mut data).ok()?;
    data.push(b'\n');
    f.seek(SeekFrom::End(-(EDGE_BYTES as i64))).ok()?;
    let mut tail = Vec::with_capacity(EDGE_BYTES as usize);
    f.read_to_end(&mut tail).ok()?;
    data.extend(tail);
    Some(data)
}

fn extension_of(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

fn rel_name(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).to_string_lossy().replace('\\', "/")
}

fn entry_points(ext: &Extension) -> Vec<PathBuf> {
    let m = &ext.manifest;
    let mut rels: Vec<String> = Vec::new();
    match ext.family {
        Family::Editor => {
            for key in ["main", "browser"] {
                if let Some(v) = m.get(key).and_then(Value::as_str) {
                    rels.push(v.to_string());
                }
            }
        }
        Family::Chromium => {
            if let Some(v) = m.pointer("/background/service_worker").and_then(Value::as_str) {
                rels.push(v.to_string());
            }
            rels.extend(
                m.pointer("/background/scripts")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string),
            );
            if let Some(cs) = m.get("content_scripts").and_then(Value::as_array) {
                for c in cs {
                    rels.extend(
                        c.get("js")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .map(str::to_string),
                    );
                }
            }
        }
        Family::Firefox => {}
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for rel in rels {
        let p = ext.path.join(rel.trim_start_matches("./").trim_start_matches('/'));
        let p = if p.is_file() { p } else { p.with_extension("js") };
        if p.is_file() && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

fn script_files(root: &Path, skip_deps: bool, entries: Vec<PathBuf>) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut total = 0;
    for m in entries {
        if out.len() >= MAX_FILES || total >= MAX_TOTAL_BYTES {
            break;
        }
        if let Ok(meta) = fs::metadata(&m) {
            total += meta.len().min(FULL_READ_BYTES);
            out.push((rel_name(root, &m), m));
        }
    }
    let walker = WalkDir::new(root)
        .follow_links(false)
        .max_depth(12)
        .into_iter()
        .filter_entry(|e| !(skip_deps && e.file_type().is_dir() && e.file_name() == "node_modules"));
    for e in walker.filter_map(|e| e.ok()) {
        if out.len() >= MAX_FILES || total >= MAX_TOTAL_BYTES {
            break;
        }
        if !e.file_type().is_file() || !SCRIPT_EXT.contains(&extension_of(e.path()).as_str()) {
            continue;
        }
        let Ok(meta) = e.metadata() else { continue };
        if out.iter().any(|(_, p)| p == e.path()) {
            continue;
        }
        total += meta.len().min(FULL_READ_BYTES);
        out.push((rel_name(root, e.path()), e.into_path()));
    }
    out
}
