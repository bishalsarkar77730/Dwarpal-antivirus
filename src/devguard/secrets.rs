use super::git;
use crate::util::{normalize, sha256_bytes};
use anyhow::Result;
use rayon::prelude::*;
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::WalkDir;

pub const ALLOW_FILE: &str = ".dwarpal-secrets-allow";
pub const INLINE_ALLOW: &str = "dwarpal:allow-secret";
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_STAGED_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecretsConfig {
    pub enabled: bool,
    pub block_commits: bool,
    pub patterns: Vec<CustomPattern>,
    pub allow_paths: Vec<String>,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self { enabled: true, block_commits: true, patterns: Vec::new(), allow_paths: Vec::new() }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomPattern {
    pub name: String,
    pub regex: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SecretFinding {
    pub path: String,
    pub line: usize,
    pub rule: String,
    pub description: String,
    pub redacted: String,
    pub fingerprint: String,
}

#[derive(Debug, Default, Serialize)]
pub struct SecretReport {
    pub files_scanned: usize,
    pub findings: Vec<SecretFinding>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Check {
    Token(f64),
    PrivateKey,
    UrlPassword,
    Bearer,
    Assign,
    EnvAssign,
    Custom,
}

struct Spec {
    id: &'static str,
    name: &'static str,
    pattern: &'static str,
    group: usize,
    check: Check,
    specific: bool,
}

#[derive(Debug)]
struct Rule {
    id: String,
    name: String,
    re: Regex,
    group: usize,
    check: Check,
    specific: bool,
}

const SPECS: &[Spec] = &[
    Spec {
        id: "private-key",
        name: "Private key",
        pattern: r"-----BEGIN[ A-Z0-9]{0,20}PRIVATE KEY(?: BLOCK)?-----",
        group: 0,
        check: Check::PrivateKey,
        specific: false,
    },
    Spec {
        id: "aws-access-key",
        name: "AWS access key ID",
        pattern: r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "aws-secret-key",
        name: "AWS secret access key",
        pattern: r#"(?i)aws[a-z0-9_.\-]{0,30}(?:secret|sk)[a-z0-9_.\-]{0,30}["']?\s*(?::=|=>|=|:)\s*["']?([a-z0-9/+]{40})(?:[^a-z0-9/+=]|$)"#,
        group: 1,
        check: Check::Token(3.8),
        specific: true,
    },
    Spec {
        id: "github-token",
        name: "GitHub token",
        pattern: r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "github-pat",
        name: "GitHub fine-grained token",
        pattern: r"\b(github_pat_[A-Za-z0-9_]{70,255})\b",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "gitlab-token",
        name: "GitLab personal access token",
        pattern: r"\b(glpat-[A-Za-z0-9_\-]{20,64})(?:[^A-Za-z0-9_\-]|$)",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "slack-token",
        name: "Slack token",
        pattern: r"\b(xox[abposre]-[A-Za-z0-9\-]{10,250})",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "slack-webhook",
        name: "Slack webhook URL",
        pattern: r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/([A-Za-z0-9]{20,40})",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "stripe-live-key",
        name: "Stripe live secret key",
        pattern: r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,247})\b",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "google-api-key",
        name: "Google API key",
        pattern: r"\b(AIza[0-9A-Za-z_\-]{35})(?:[^0-9A-Za-z_\-]|$)",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "anthropic-key",
        name: "Anthropic API key",
        pattern: r"\b(sk-ant-[A-Za-z0-9_\-]{32,200})",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "openai-key",
        name: "OpenAI API key",
        pattern: r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,250})",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "openai-key",
        name: "OpenAI API key",
        pattern: r"\b(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "npm-token",
        name: "npm access token",
        pattern: r"\b(npm_[A-Za-z0-9]{36})\b",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "pypi-token",
        name: "PyPI upload token",
        pattern: r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,300})",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "discord-bot-token",
        name: "Discord bot token",
        pattern: r"\b([MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38})(?:[^A-Za-z0-9_\-.]|$)",
        group: 1,
        check: Check::Token(3.5),
        specific: true,
    },
    Spec {
        id: "discord-webhook",
        name: "Discord webhook URL",
        pattern: r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/([A-Za-z0-9_\-]{60,68})",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "telegram-bot-token",
        name: "Telegram bot token",
        pattern: r"\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{33})(?:[^A-Za-z0-9_\-]|$)",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "twilio-api-key",
        name: "Twilio API key",
        pattern: r"\b(SK[0-9a-f]{32})\b",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "twilio-auth-token",
        name: "Twilio auth token",
        pattern: r#"(?i)twilio[a-z0-9_.\-]{0,30}["']?\s*(?::=|=>|=|:)\s*["']?([0-9a-f]{32})\b"#,
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "sendgrid-key",
        name: "SendGrid API key",
        pattern: r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?:[^A-Za-z0-9_\-]|$)",
        group: 1,
        check: Check::Token(3.0),
        specific: true,
    },
    Spec {
        id: "azure-storage-key",
        name: "Azure storage account key",
        pattern: r"(?i)AccountKey=([a-z0-9+/]{86}==)",
        group: 1,
        check: Check::Token(3.5),
        specific: true,
    },
    Spec {
        id: "connection-string",
        name: "Password in a connection string",
        pattern: r#"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|ftps?|sftp|smtps?|ldaps?|https?)://([^\s:@/'"`<>]{1,128}):([^\s@/'"`<>]{1,256})@[^\s'"`<>]{1,512})"#,
        group: 3,
        check: Check::UrlPassword,
        specific: false,
    },
    Spec {
        id: "bearer-token",
        name: "Bearer token",
        pattern: r"(?i)\bbearer[ \t]+([a-z0-9_\-.~+/]{20,500}=*)",
        group: 1,
        check: Check::Bearer,
        specific: false,
    },
    Spec {
        id: "assigned-secret",
        name: "Secret assigned to a variable",
        pattern: r#"(?i)([a-z0-9_.\-]*(?:passw(?:or)?d|passphrase|pwd|secret|token|api[_.\-]?key|access[_.\-]?key|auth[_.\-]?key|private[_.\-]?key|credentials?|signing[_.\-]?key|encryption[_.\-]?key|master[_.\-]?key|client[_.\-]?key)[a-z0-9_.\-]*)["']?[ \t]*(?::=|=>|=|:)[ \t]*["'`]([^"'`\s]{6,300})["'`]"#,
        group: 2,
        check: Check::Assign,
        specific: false,
    },
    Spec {
        id: "config-secret",
        name: "Secret in a configuration file",
        pattern: r#"(?im)^[ \t]*(?:-[ \t]+)?(?:export[ \t]+)?([a-z0-9_.\-]*(?:passw(?:or)?d|passphrase|pwd|secret|token|api[_.\-]?key|access[_.\-]?key|auth[_.\-]?key|private[_.\-]?key|credentials?|signing[_.\-]?key|encryption[_.\-]?key|master[_.\-]?key|client[_.\-]?key)[a-z0-9_.\-]*)[ \t]*[:=][ \t]*["']?([^\s"'#]{6,300})["']?[ \t]*\r?$"#,
        group: 2,
        check: Check::EnvAssign,
        specific: false,
    },
];

const SKIP_DIRS: &[&str] =
    &[".git", "node_modules", "target", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache"];

const LOCKFILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "cargo.lock",
    "poetry.lock",
    "pipfile.lock",
    "composer.lock",
    "gemfile.lock",
    "go.sum",
    "packages.lock.json",
    "flake.lock",
    "uv.lock",
    "pdm.lock",
];

const BINARY_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "tif", "tiff", "psd", "pdf", "zip", "gz", "tgz", "bz2", "xz",
    "7z", "rar", "jar", "war", "exe", "dll", "so", "dylib", "lib", "a", "o", "obj", "pdb", "class", "pyc", "pyo",
    "wasm", "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "avi", "mov", "mkv", "wav", "flac", "ogg", "webm",
    "db", "sqlite", "sqlite3", "bin", "dat", "iso", "dmg", "msi", "node", "map",
];

const TEST_DIRS: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "testdata",
    "test_data",
    "test-data",
    "fixtures",
    "fixture",
    "__fixtures__",
    "spec",
    "specs",
    "__mocks__",
    "mocks",
    "examples",
    "example",
    "samples",
];

const CONFIG_EXTS: &[&str] = &["yml", "yaml", "ini", "properties", "cfg", "conf", "toml", "env"];
const CONFIG_NAMES: &[&str] = &[".npmrc", ".pypirc", "credentials", ".git-credentials"];

const PLACEHOLDER_WORDS: &[&str] = &[
    "example",
    "xxxx",
    "your_",
    "your-",
    "yourkey",
    "yourtoken",
    "yoursecret",
    "yourpass",
    "yourapi",
    "_here",
    "-here",
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "dummy",
    "sample",
    "fake",
    "redacted",
    "replace",
    "insert",
    "todo",
    "fixme",
    "notreal",
    "not_real",
    "not-a-real",
    "foobar",
    "lorem",
    "mock",
    "<",
    ">",
    "${",
    "{{",
    "}}",
    "%(",
    "$(",
    "****",
    "...",
    "\u{2026}",
    "process.env",
    "os.environ",
    "getenv",
    "secrets.",
    "vault:",
    "encrypted[",
    "abcdefgh",
    "12345678",
    "qwertyui",
    "0000000",
];

const TOKEN_PLACEHOLDERS: &[&str] = &[
    "example",
    "xxxx",
    "your",
    "placeholder",
    "dummy",
    "sample",
    "fake",
    "redacted",
    "<",
    ">",
    "${",
    "{{",
    "...",
    "*",
    "12345678",
    "abcdefgh",
    "0000000",
];

const PLACEHOLDER_EXACT: &[&str] = &[
    "password",
    "secret",
    "token",
    "passwd",
    "admin",
    "root",
    "none",
    "null",
    "nil",
    "undefined",
    "true",
    "false",
    "default",
    "string",
    "required",
    "optional",
    "empty",
    "unknown",
    "value",
    "testing",
    "password123",
    "letmein",
];

const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "pass",
    "passwd",
    "pwd",
    "secret",
    "postgres",
    "root",
    "admin",
    "mysql",
    "redis",
    "guest",
    "test",
    "user",
    "username",
    "changeme",
    "example",
    "dbpass",
    "mongo",
    "sa",
    "dev",
    "development",
    "local",
    "docker",
    "default",
    "rabbitmq",
    "toor",
    "pa55word",
    "p4ssw0rd",
    "opensesame",
];

const EXCLUDED_NAME_SUFFIXES: &[&str] = &[
    "url",
    "uri",
    "endpoint",
    "path",
    "file",
    "filename",
    "dir",
    "name",
    "type",
    "field",
    "label",
    "header",
    "length",
    "len",
    "count",
    "expiry",
    "expires",
    "expiration",
    "ttl",
    "timeout",
    "hint",
    "placeholder",
    "prompt",
    "regex",
    "pattern",
    "policy",
    "env",
    "var",
    "format",
    "route",
    "input",
    "id",
    "prefix",
    "suffix",
    "mode",
    "enabled",
    "required",
    "error",
    "message",
    "msg",
    "text",
    "title",
    "template",
    "provider",
    "option",
    "options",
    "manager",
    "service",
    "validation",
    "valid",
    "reset",
    "confirm",
    "rule",
    "rules",
    "strength",
    "column",
    "param",
    "attribute",
    "attr",
    "selector",
    "class",
    "location",
    "source",
    "method",
    "version",
    "scope",
    "scopes",
    "audience",
    "issuer",
    "algorithm",
    "size",
    "bits",
    "lifetime",
    "limit",
    "usage",
    "index",
    "event",
    "status",
    "visible",
    "icon",
    "button",
    "link",
    "page",
    "view",
    "form",
    "schema",
    "model",
    "table",
    "query",
    "host",
    "port",
    "user",
    "username",
    "email",
    "hash",
    "hashed",
];

fn builtin() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        SPECS
            .iter()
            .map(|s| Rule {
                id: s.id.to_string(),
                name: s.name.to_string(),
                re: Regex::new(&s.pattern.replace(r"\b", r"(?-u:\b)")).expect("built-in secret pattern"),
                group: s.group,
                check: s.check,
                specific: s.specific,
            })
            .collect()
    })
}

pub fn builtin_rule_count() -> usize {
    SPECS.len()
}

#[derive(Debug)]
pub struct Detector {
    custom: Vec<Rule>,
}

#[derive(Debug, Default, Clone, Copy)]
struct FileKind {
    env: bool,
    config: bool,
    relaxed: bool,
}

impl FileKind {
    fn of(path: &str) -> Self {
        let lower = path.to_ascii_lowercase();
        let mut parts: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
        let name = parts.pop().unwrap_or_default();
        let template = [".example", ".sample", ".template", ".dist", ".defaults", ".schema"];
        let is_template = template.iter().any(|t| name.contains(t));
        let env = !is_template && (name == ".env" || name.starts_with(".env.") || name.ends_with(".env"));
        let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        let config = CONFIG_EXTS.contains(&ext) || CONFIG_NAMES.contains(&name) || name.starts_with(".env");
        let test_name =
            [".test.", ".spec.", "_test.", "_spec."].iter().any(|t| name.contains(t)) || name.starts_with("test_");
        let relaxed = is_template || test_name || parts.iter().any(|p| TEST_DIRS.contains(p));
        Self { env, config, relaxed }
    }
}

impl Detector {
    pub fn new(cfg: &SecretsConfig) -> Self {
        let custom = cfg
            .patterns
            .iter()
            .filter(|p| !p.regex.trim().is_empty())
            .filter_map(|p| match Regex::new(&p.regex) {
                Ok(re) => Some(Rule {
                    id: "custom".to_string(),
                    name: if p.name.trim().is_empty() { "Custom secret pattern".to_string() } else { p.name.clone() },
                    group: usize::from(re.captures_len() > 1),
                    re,
                    check: Check::Custom,
                    specific: true,
                }),
                Err(e) => {
                    log::warn!("ignoring secret pattern {:?}: {e}", p.name);
                    None
                }
            })
            .collect();
        Self { custom }
    }

    pub fn custom_rules(&self) -> usize {
        self.custom.len()
    }

    pub fn scan_text(&self, path: &str, text: &str) -> Vec<SecretFinding> {
        let kind = FileKind::of(path);
        let starts = line_starts(text);
        let mut taken: BTreeMap<usize, usize> = BTreeMap::new();
        let mut allowed: HashMap<usize, bool> = HashMap::new();
        let mut out = Vec::new();
        for rule in builtin().iter().chain(&self.custom) {
            if kind.relaxed && !rule.specific {
                continue;
            }
            if rule.check == Check::EnvAssign && !kind.config && !kind.env {
                continue;
            }
            for caps in rule.re.captures_iter(text) {
                let Some(m) = caps.get(rule.group) else { continue };
                if m.as_str().is_empty() || taken.range(..m.end()).next_back().is_some_and(|(_, e)| m.start() < *e) {
                    continue;
                }
                let idx = starts.partition_point(|&s| s <= m.start()) - 1;
                let line_end = starts.get(idx + 1).copied().unwrap_or(text.len());
                if *allowed.entry(idx).or_insert_with(|| text[starts[idx]..line_end].contains(INLINE_ALLOW)) {
                    continue;
                }
                let Some((secret, shown)) = validate(rule, &caps, text, m.end(), kind) else { continue };
                taken.insert(m.start(), m.end());
                out.push(SecretFinding {
                    path: path.to_string(),
                    line: idx + 1,
                    rule: rule.id.clone(),
                    description: rule.name.clone(),
                    redacted: shown,
                    fingerprint: fingerprint(&secret),
                });
            }
        }
        out.sort_by(|a, b| a.line.cmp(&b.line).then(a.rule.cmp(&b.rule)));
        out
    }
}

fn line_starts(text: &str) -> Vec<usize> {
    std::iter::once(0).chain(text.match_indices('\n').map(|(i, _)| i + 1)).collect()
}

fn validate(rule: &Rule, caps: &Captures<'_>, text: &str, end: usize, kind: FileKind) -> Option<(String, String)> {
    let value = caps.get(rule.group)?.as_str();
    let ok = match rule.check {
        Check::Token(min) => !token_placeholder(value) && entropy(value) >= min && distinct(value) >= 8,
        Check::PrivateKey => {
            let body = key_body(&text[end..floor_boundary(text, end + 8192)])?;
            return Some((body, caps.get(0)?.as_str().to_string()));
        }
        Check::UrlPassword => {
            let user = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            let host = caps.get(0).map(|m| m.as_str()).and_then(|u| u.rsplit_once('@')).map(|(_, h)| h);
            url_password(user, value) && !host.is_some_and(doc_host)
        }
        Check::Bearer => !is_placeholder(value) && value.len() >= 20 && entropy(value) >= 3.5 && classes(value) >= 2,
        Check::Assign | Check::EnvAssign => {
            let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            assigned(name, value, kind.env)
        }
        Check::Custom => !is_placeholder(value),
    };
    ok.then(|| (value.to_string(), redact(value)))
}

fn floor_boundary(text: &str, mut i: usize) -> usize {
    if i >= text.len() {
        return text.len();
    }
    while !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn key_body(after: &str) -> Option<String> {
    let unescaped = after.replace("\\n", "\n").replace("\\r", "");
    let mut body = String::new();
    for line in unescaped.lines().take(60) {
        let l = line.trim().trim_matches(|c: char| c == '"' || c == '\'' || c == ',' || c == '+' || c == '\\').trim();
        if l.starts_with("-----END") {
            break;
        }
        if l.is_empty() || (body.is_empty() && l.contains(':')) {
            continue;
        }
        if !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=') {
            break;
        }
        body.push_str(l);
        if body.len() >= 256 {
            break;
        }
    }
    (body.len() >= 64 && distinct(&body) >= 16).then_some(body)
}

fn doc_host(rest: &str) -> bool {
    let host = if rest.starts_with('[') {
        rest.split(']').next().unwrap_or(rest).trim_start_matches('[')
    } else {
        rest.split([':', '/', '?', '#']).next().unwrap_or(rest)
    };
    let host = host.to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    host == "localhost"
        || host.ends_with(".localhost")
        || host.starts_with("127.")
        || host == "0.0.0.0"
        || host == "::1"
        || host.starts_with("2001:db8:")
        || labels.contains(&"example")
        || ["test", "invalid", "local"].contains(labels.last().unwrap_or(&""))
}

fn url_password(user: &str, password: &str) -> bool {
    let lower = password.to_ascii_lowercase();
    if password.len() < 3 || password == user || COMMON_PASSWORDS.contains(&lower.as_str()) {
        return false;
    }
    if user.contains(['[', ']']) || password.contains(['[', ']']) {
        return false;
    }
    if password.starts_with(['$', '%', '{', '<', '*', '[']) || password.bytes().all(|b| b == b'*' || b == b'x') {
        return false;
    }
    if password.len() <= 5 && password.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    !is_placeholder(password)
}

fn normalized_name(name: &str) -> String {
    name.trim_matches(|c: char| c == '"' || c == '\'')
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_password_name(n: &str) -> bool {
    n.contains("passw") || n.contains("pwd") || n.contains("passphrase")
}

fn excluded_name(n: &str) -> bool {
    n.contains("tokeniz") || n.contains("secretar") || EXCLUDED_NAME_SUFFIXES.iter().any(|s| n.ends_with(s))
}

fn assigned(name: &str, value: &str, env: bool) -> bool {
    let n = normalized_name(name);
    if n.is_empty() || excluded_name(&n) || is_placeholder(value) || is_reference(value) {
        return false;
    }
    let (min_len, min_entropy, min_classes) = if env {
        (6, 2.5, 1)
    } else if is_password_name(&n) {
        (8, 3.0, 2)
    } else {
        (16, 3.5, 2)
    };
    value.chars().count() >= min_len && entropy(value) >= min_entropy && classes(value) >= min_classes
}

fn is_reference(value: &str) -> bool {
    if value.starts_with(['$', '%', '@', ':', '&', '*', '/', '~', '#', '!', '[', '{']) || value.starts_with("./") {
        return true;
    }
    if value.contains("://") || value.contains('\\') || value.contains('(') {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    let exts = [".pem", ".key", ".json", ".txt", ".yaml", ".yml", ".p12", ".pfx", ".crt", ".env", ".js", ".ts"];
    if exts.iter().any(|e| lower.ends_with(e)) {
        return true;
    }
    identifier_like(value)
}

fn identifier_like(value: &str) -> bool {
    let words: Vec<&str> = value.split(['_', '.', '-']).collect();
    let snake = words.iter().all(|w| {
        w.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()) && w.bytes().all(|b| b.is_ascii_alphanumeric())
    });
    let one_case = value.bytes().all(|b| !b.is_ascii_uppercase()) || value.bytes().all(|b| !b.is_ascii_lowercase());
    if snake && words.len() > 1 && one_case {
        return true;
    }
    if !words.iter().all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphabetic())) {
        return false;
    }
    let lower = value.bytes().all(|b| !b.is_ascii_uppercase());
    let upper = value.bytes().all(|b| !b.is_ascii_lowercase());
    words.len() > 1 || lower || upper
}

pub fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if PLACEHOLDER_EXACT.contains(&lower.as_str()) || PLACEHOLDER_WORDS.iter().any(|w| lower.contains(w)) {
        return true;
    }
    if lower.starts_with("test")
        || lower.ends_with("test")
        || ["_test", "test_", "-test", "test-"].iter().any(|t| lower.contains(t))
    {
        return true;
    }
    let d = distinct(value);
    d < 4 || (value.len() >= 16 && d < 6)
}

fn token_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    TOKEN_PLACEHOLDERS.iter().any(|w| lower.contains(w)) || distinct(value) < 8
}

fn distinct(value: &str) -> usize {
    value.chars().collect::<HashSet<_>>().len()
}

fn classes(value: &str) -> usize {
    let mut c = [false; 4];
    for b in value.bytes() {
        let i = match b {
            b'a'..=b'z' => 0,
            b'A'..=b'Z' => 1,
            b'0'..=b'9' => 2,
            _ => 3,
        };
        c[i] = true;
    }
    c.iter().filter(|x| **x).count()
}

pub fn entropy(value: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in value.bytes() {
        counts[b as usize] += 1;
    }
    let n = value.len() as f64;
    if n == 0.0 {
        return 0.0;
    }
    counts.iter().filter(|&&c| c > 0).map(|&c| c as f64 / n).map(|p| -p * p.log2()).sum()
}

pub fn redact(secret: &str) -> String {
    let n = secret.chars().count();
    let keep = if n >= 16 {
        4
    } else if n >= 10 {
        2
    } else {
        0
    };
    let prefix: String = secret.chars().take(keep).collect();
    format!("{prefix}\u{2026}")
}

pub fn fingerprint(secret: &str) -> String {
    sha256_bytes(secret.as_bytes())[..16].to_string()
}

#[derive(Debug, Default)]
pub struct Allowlist {
    base: PathBuf,
    paths: Vec<String>,
    fingerprints: HashSet<String>,
}

impl Allowlist {
    pub fn load(base: &Path, cfg: &SecretsConfig) -> Self {
        let mut allow = Self { base: base.to_path_buf(), paths: cfg.allow_paths.clone(), ..Default::default() };
        if let Ok(text) = fs::read_to_string(base.join(ALLOW_FILE)) {
            allow.add_lines(&text);
        }
        allow
    }

    pub fn find(start: &Path, cfg: &SecretsConfig) -> Self {
        let found = start.ancestors().find(|d| d.join(ALLOW_FILE).is_file()).unwrap_or(start);
        Self::load(found, cfg)
    }

    fn add_lines(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if let Some(fp) = lower.strip_prefix("fingerprint:").or_else(|| lower.strip_prefix("fp:")) {
                let fp = fp.trim();
                self.fingerprints.insert(fp.chars().take(16).collect());
            } else {
                self.paths.push(line.to_string());
            }
        }
    }

    pub fn allows_path(&self, abs: &Path) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let rel = abs.strip_prefix(&self.base).map(slash).unwrap_or_default();
        let full = slash(abs);
        self.paths.iter().any(|p| (!rel.is_empty() && glob_match(p, &rel)) || glob_match(p, &full))
    }

    pub fn allows_fingerprint(&self, fp: &str) -> bool {
        self.fingerprints.contains(fp)
    }
}

fn slash(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pattern = pattern.trim().replace('\\', "/");
    let pattern = pattern.trim_start_matches("./");
    let path = path.trim_start_matches("./");
    if pattern.is_empty() {
        return false;
    }
    let pattern = match pattern.strip_suffix('/') {
        Some(dir) => format!("{dir}/**"),
        None => pattern.to_string(),
    };
    let pat = pattern.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if !pat.trim_start_matches('/').contains('/') {
        return p.split('/').any(|seg| wild(pat.as_bytes(), seg.as_bytes()));
    }
    let pat = pat.trim_start_matches('/');
    wild(pat.as_bytes(), p.as_bytes()) || wild(format!("{pat}/**").as_bytes(), p.as_bytes())
}

const MAX_PATTERN: usize = 1024;
const MAX_PATH: usize = 4096;

fn wild(p: &[u8], s: &[u8]) -> bool {
    if p.len() > MAX_PATTERN || s.len() > MAX_PATH {
        return false;
    }
    let width = s.len() + 1;
    let mut rows = vec![vec![false; width]; 3];
    rows[0][s.len()] = true;
    for at in (0..p.len()).rev() {
        let mut row = vec![false; width];
        let (next, after, later) = (&rows[0], &rows[1], &rows[2]);
        match p[at] {
            b'*' if p.get(at + 1) == Some(&b'*') => {
                let slash = p.get(at + 2) == Some(&b'/');
                let mut any = false;
                for i in (0..width).rev() {
                    let here = if slash { later[i] } else { after[i] };
                    any |= here || (i > 0 && s[i - 1] == b'/' && after[i]);
                    row[i] = any || (i == 0 && here);
                }
            }
            b'*' => {
                for i in (0..width).rev() {
                    row[i] = next[i] || (i < s.len() && s[i] != b'/' && row[i + 1]);
                }
            }
            c => {
                for i in 0..s.len() {
                    row[i] = next[i + 1] && if c == b'?' { s[i] != b'/' } else { s[i] == c };
                }
            }
        }
        rows.rotate_right(1);
        rows[0] = row;
    }
    rows[0][0]
}

fn skip_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ALLOW_FILE || LOCKFILES.contains(&lower.as_str()) {
        return true;
    }
    if lower.ends_with(".min.js") || lower.ends_with(".min.css") || lower.ends_with(".lock") {
        return true;
    }
    lower.rsplit_once('.').is_some_and(|(_, ext)| BINARY_EXTS.contains(&ext))
}

fn read_text(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    fs::File::open(path).ok()?.read_to_end(&mut data).ok()?;
    if data[..data.len().min(8000)].contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&data).into_owned())
}

fn walk(root: &Path) -> Vec<PathBuf> {
    WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            !(e.file_type().is_dir() && e.depth() > 0 && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file() && !skip_file(&e.file_name().to_string_lossy()))
        .map(|e| e.into_path())
        .collect()
}

pub fn scan_path(cfg: &SecretsConfig, target: &Path) -> Result<SecretReport> {
    let target = normalize(target);
    if !target.exists() {
        anyhow::bail!("{} does not exist", target.display());
    }
    let detector = Detector::new(cfg);
    let (root, files) = if target.is_dir() {
        let files = walk(&target);
        (target, files)
    } else {
        let root = target.parent().map(Path::to_path_buf).unwrap_or_default();
        (root, vec![target])
    };
    let allow = Allowlist::find(&root, cfg);
    let results: Vec<Vec<SecretFinding>> = files
        .par_iter()
        .filter(|p| !allow.allows_path(p))
        .filter_map(|p| {
            let text = read_text(p)?;
            let rel = p.strip_prefix(&root).map(slash).unwrap_or_else(|_| slash(p));
            Some(
                detector
                    .scan_text(&rel, &text)
                    .into_iter()
                    .filter(|f| !allow.allows_fingerprint(&f.fingerprint))
                    .collect(),
            )
        })
        .collect();
    let mut report = SecretReport { files_scanned: results.len(), findings: results.into_iter().flatten().collect() };
    report.findings.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    Ok(report)
}

#[derive(Debug, Default, PartialEq)]
pub struct Added {
    pub path: String,
    pub lines: Vec<usize>,
    pub text: String,
}

fn unquote(path: &str) -> String {
    let Some(inner) = path.strip_prefix('"').and_then(|p| p.strip_suffix('"')) else { return path.to_string() };
    let mut out = Vec::new();
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let c = bytes[i + 1];
            if (b'0'..=b'7').contains(&c) && i + 4 <= bytes.len() {
                let oct = std::str::from_utf8(&bytes[i + 1..i + 4]).ok().and_then(|o| u8::from_str_radix(o, 8).ok());
                if let Some(v) = oct {
                    out.push(v);
                    i += 4;
                    continue;
                }
            }
            out.push(match c {
                b'n' => b'\n',
                b't' => b'\t',
                other => other,
            });
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_diff(diff: &str) -> Vec<Added> {
    let mut out = Vec::new();
    let mut cur: Option<Added> = None;
    let mut in_hunk = false;
    let mut next = 0usize;
    for raw in diff.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.starts_with("diff --git ") {
            out.extend(cur.take());
            in_hunk = false;
            continue;
        }
        if !in_hunk {
            if let Some(rest) = line.strip_prefix("+++ ") {
                out.extend(cur.take());
                let p = unquote(rest.trim_end_matches('\t'));
                if let Some(path) = p.strip_prefix("b/") {
                    cur = Some(Added { path: path.to_string(), ..Default::default() });
                }
                continue;
            }
        }
        if let Some(h) = line.strip_prefix("@@ ") {
            in_hunk = true;
            next = h
                .split(' ')
                .find_map(|t| t.strip_prefix('+'))
                .and_then(|t| t.split(',').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(1);
            continue;
        }
        if !in_hunk {
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            if let Some(c) = cur.as_mut() {
                if c.text.len() < MAX_STAGED_BYTES {
                    c.lines.push(next);
                    c.text.push_str(added);
                    c.text.push('\n');
                }
            }
            next += 1;
        } else if line.starts_with(' ') {
            next += 1;
        }
    }
    out.extend(cur);
    out.retain(|a| !a.lines.is_empty());
    out
}

pub fn scan_added(cfg: &SecretsConfig, repo: &Path, added: &[Added]) -> SecretReport {
    let detector = Detector::new(cfg);
    let allow = Allowlist::load(repo, cfg);
    let results: Vec<Vec<SecretFinding>> = added
        .par_iter()
        .filter(|a| !skip_file(a.path.rsplit('/').next().unwrap_or(&a.path)))
        .filter(|a| !allow.allows_path(&repo.join(&a.path)))
        .map(|a| {
            detector
                .scan_text(&a.path, &a.text)
                .into_iter()
                .filter(|f| !allow.allows_fingerprint(&f.fingerprint))
                .map(|mut f| {
                    f.line = a.lines.get(f.line - 1).copied().unwrap_or(f.line);
                    f
                })
                .collect()
        })
        .collect();
    let mut report = SecretReport { files_scanned: results.len(), findings: results.into_iter().flatten().collect() };
    report.findings.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    report
}

pub fn scan_staged(cfg: &SecretsConfig, repo: &Path) -> Result<SecretReport> {
    let diff = git::staged_diff(repo)?;
    Ok(scan_added(cfg, repo, &parse_diff(&diff)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(len: usize, seed: u64, alphabet: &str) -> String {
        let chars: Vec<char> = alphabet.chars().collect();
        let mut x = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (0..len)
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                chars[((x >> 33) % chars.len() as u64) as usize]
            })
            .collect()
    }

    const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const UPPER_NUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const URLSAFE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
    const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const HEX: &str = "0123456789abcdef";

    fn scan(path: &str, text: &str) -> Vec<SecretFinding> {
        Detector::new(&SecretsConfig::default()).scan_text(path, text)
    }

    fn rules(path: &str, text: &str) -> Vec<String> {
        scan(path, text).into_iter().map(|f| f.rule).collect()
    }

    fn hits(rule: &str, path: &str, text: &str) -> bool {
        rules(path, text).iter().any(|r| r == rule)
    }

    fn tokens() -> Vec<(&'static str, String)> {
        vec![
            ("aws-access-key", ["AK", "IA", &noise(16, 1, UPPER_NUM)].concat()),
            ("github-token", ["gh", "p_", &noise(36, 2, ALNUM)].concat()),
            ("github-token", ["gh", "s_", &noise(36, 3, ALNUM)].concat()),
            ("github-token", ["gh", "o_", &noise(36, 4, ALNUM)].concat()),
            ("github-pat", ["github", "_pat_", &noise(22, 5, ALNUM), "_", &noise(59, 6, ALNUM)].concat()),
            ("gitlab-token", ["gl", "pat-", &noise(20, 7, URLSAFE)].concat()),
            ("slack-token", ["xo", "xb-", &noise(12, 8, "0123456789"), "-", &noise(24, 9, ALNUM)].concat()),
            ("stripe-live-key", ["sk", "_live_", &noise(24, 10, ALNUM)].concat()),
            ("stripe-live-key", ["rk", "_live_", &noise(24, 11, ALNUM)].concat()),
            ("google-api-key", ["AI", "za", &noise(35, 12, URLSAFE)].concat()),
            ("anthropic-key", ["sk-", "ant-", "api03-", &noise(90, 13, URLSAFE)].concat()),
            ("openai-key", ["sk-", "proj-", &noise(60, 14, URLSAFE)].concat()),
            ("openai-key", ["sk-", &noise(20, 15, ALNUM), "T3Blbk", "FJ", &noise(20, 16, ALNUM)].concat()),
            ("npm-token", ["np", "m_", &noise(36, 17, ALNUM)].concat()),
            ("pypi-token", ["py", "pi-", "AgEIcHlwaS5vcmc", &noise(70, 18, URLSAFE)].concat()),
            (
                "discord-bot-token",
                ["M", &noise(23, 19, ALNUM), ".", &noise(6, 20, ALNUM), ".", &noise(27, 21, URLSAFE)].concat(),
            ),
            ("telegram-bot-token", [&noise(9, 22, "123456789"), ":", "AA", &noise(33, 23, URLSAFE)].concat()),
            ("twilio-api-key", ["S", "K", &noise(32, 24, HEX)].concat()),
            ("sendgrid-key", ["S", "G.", &noise(22, 25, URLSAFE), ".", &noise(43, 26, URLSAFE)].concat()),
        ]
    }

    #[test]
    fn provider_tokens_are_detected() {
        for (rule, token) in tokens() {
            let text = format!("const value = \"{token}\";\n");
            assert!(hits(rule, "src/app.js", &text), "{rule} not found in {text}");
            let found = scan("src/app.js", &text);
            assert_eq!(found.len(), 1, "{rule}: {found:?}");
            assert!(!found[0].redacted.contains(&token[6..]), "{rule} not redacted");
        }
    }

    #[test]
    fn provider_tokens_still_found_in_test_folders() {
        let token = ["gh", "p_", &noise(36, 30, ALNUM)].concat();
        assert!(hits("github-token", "tests/fixtures/data.json", &format!("{{\"t\": \"{token}\"}}")));
    }

    #[test]
    fn provider_placeholders_are_ignored() {
        let samples = [
            ["AK", "IA", "IOSFODNN7", "EXAMPLE"].concat(),
            ["gh", "p_", &"x".repeat(36)].concat(),
            ["gh", "p_", "1234567890", "abcdefghij", "1234567890", "abcdef"].concat(),
            ["sk", "_live_", "your_stripe_key_here_please"].concat(),
            ["xo", "xb-", "your-slack-bot-token"].concat(),
            ["np", "m_", &"0".repeat(36)].concat(),
        ];
        for s in samples {
            assert!(scan("src/a.js", &format!("k = '{s}'\n")).is_empty(), "flagged placeholder {s}");
        }
    }

    #[test]
    fn aws_secret_and_azure_keys() {
        let secret = noise(40, 40, B64);
        assert!(hits("aws-secret-key", "config.py", &format!("aws_secret_access_key = \"{secret}\"\n")));
        let example = ["wJalrXUtnFEMI/K7MDENG/bPxRfiCY", "EXAMPLE", "KEY"].concat();
        assert!(scan("config.py", &format!("aws_secret_access_key = \"{example}\"\n")).is_empty());
        let account = [&noise(86, 41, B64), "=="].concat();
        let conn = format!("DefaultEndpointsProtocol=https;AccountName=acct;Account{}={account};\n", "Key");
        assert!(hits("azure-storage-key", "app.config", &conn));
    }

    #[test]
    fn webhooks_are_detected() {
        let slack = format!(
            "https://hooks.slack.com/services/T{}/B{}/{}",
            noise(9, 50, UPPER_NUM),
            noise(9, 51, UPPER_NUM),
            noise(24, 52, ALNUM)
        );
        assert!(hits("slack-webhook", "notify.py", &format!("url = \"{slack}\"\n")));
        let discord = format!(
            "https://{}/api/webhooks/{}/{}",
            "discord.com",
            noise(18, 53, "0123456789"),
            noise(68, 54, URLSAFE)
        );
        assert!(hits("discord-webhook", "notify.py", &format!("url = \"{discord}\"\n")));
    }

    fn pem(kind: &str, body: &str) -> String {
        let dashes = "-----";
        format!("{dashes}BEGIN {kind}PRIVATE KEY{dashes}\n{body}\n{dashes}END {kind}PRIVATE KEY{dashes}\n")
    }

    #[test]
    fn private_keys_need_a_real_body() {
        let body = (0..5).map(|i| noise(64, 60 + i, B64)).collect::<Vec<_>>().join("\n");
        let found = scan("deploy/id_rsa", &pem("RSA ", &body));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].rule, "private-key");
        assert!(found[0].redacted.contains("BEGIN RSA"));
        assert!(!found[0].redacted.contains(&body[..20]));
        assert!(hits("private-key", "key.pem", &pem("", &body)));
        assert!(hits("private-key", "key.pem", &pem("OPENSSH ", &body)));
        let json = format!("{{\"private_key\": \"{}\"}}", pem("", &body).replace('\n', "\\n"));
        assert!(hits("private-key", "service-account.json", &json));
        assert!(scan("README.md", &pem("RSA ", "MIIEpAIBAAKCAQEA...")).is_empty());
        assert!(scan("README.md", &pem("", "<your key here>")).is_empty());
        assert!(scan("tests/certs/key.pem", &pem("RSA ", &body)).is_empty());
    }

    #[test]
    fn connection_strings_with_passwords() {
        let pw = noise(14, 70, ALNUM);
        assert!(hits(
            "connection-string",
            "src/db.ts",
            &format!("const url = 'postgres://app:{pw}@db.internal:5432/x'\n")
        ));
        assert!(hits(
            "connection-string",
            "src/db.ts",
            &format!("MONGO = \"mongodb+srv://admin:{pw}@cluster0.x.net/db\"\n")
        ));
        for safe in [
            "postgres://postgres:postgres@localhost/db",
            "postgres://app:Zq8vL2mPx91k@localhost:5432/db",
            "ftp://rms:Zq8vL2mPx91k@example.com",
            "postgresql://[user[:password]@][host][:port]",
            "http://Aladdin:opensesame@proxy.corp",
            "postgres://user:password@localhost/db",
            "mysql://root:${DB_PASSWORD}@db/app",
            "redis://:<password>@host:6379",
            "https://user:***@example.com",
            "https://medium.com/@someone",
            "http://localhost:8080/path@x",
        ] {
            assert!(scan("src/db.ts", &format!("u = \"{safe}\"\n")).is_empty(), "flagged {safe}");
        }
    }

    #[test]
    fn assigned_secrets_use_entropy_and_names() {
        let strong = noise(24, 80, ALNUM);
        assert!(hits("assigned-secret", "src/app.py", &format!("API_KEY = \"{strong}\"\n")));
        assert!(hits("assigned-secret", "src/app.js", &format!("const clientSecret = '{strong}';\n")));
        assert!(hits(
            "assigned-secret",
            "settings.json",
            &format!("{{\"db_password\": \"{}\"}}\n", noise(12, 81, B64))
        ));
        for safe in [
            "password = \"changeme\"",
            "password = \"${DB_PASSWORD}\"",
            "password_field = \"Xy9#kLm2pQ7!\"",
            "token_url = \"https://auth.example.com/token\"",
            "api_key = \"your_api_key_here\"",
            "secret = \"auth.password.required\"",
            "TOKEN = \"ACCESS_TOKEN_NAME\"",
            "api_key = \"short1\"",
            "password = \"aaaaaaaaaaaa\"",
            "if password == \"Xy9kLm2pQ7wz\":",
            "token = get_token()",
            "Plugin::CachingSha2Password => \"caching_sha2_password\",",
            "ci_token: ENCRYPTED[0f3a9c2b7d6e5f4a]",
        ] {
            assert!(scan("src/app.py", &format!("{safe}\n")).is_empty(), "flagged {safe}");
        }
    }

    #[test]
    fn env_and_config_files() {
        let v = noise(12, 90, ALNUM);
        assert!(hits("config-secret", ".env", &format!("DB_PASSWORD={v}\nDEBUG=true\n")));
        assert!(!scan("config/.env.production", &format!("export STRIPE_TOKEN=\"{v}\"\n")).is_empty());
        assert!(hits("config-secret", "app.yaml", &format!("db:\n  password: {v}Q9\n")));
        assert!(scan(".env.example", &format!("DB_PASSWORD={v}\n")).is_empty());
        assert!(scan(".env", "DB_PASSWORD=changeme\nAPI_KEY=\nTOKEN=${TOKEN}\n").is_empty());
        assert!(scan("src/main.rs", &format!("password: {v}Q9\n")).is_empty());
    }

    #[test]
    fn generic_rules_skip_test_fixtures() {
        let strong = noise(24, 100, ALNUM);
        assert!(scan("tests/test_login.py", &format!("password = \"{strong}\"\n")).is_empty());
        assert!(scan("src/login.test.ts", &format!("const token = \"{strong}\"\n")).is_empty());
    }

    #[test]
    fn bearer_tokens() {
        let t = noise(40, 110, URLSAFE);
        assert!(hits("bearer-token", "scripts/call.sh", &format!("curl -H \"Authorization: Bearer {t}\" x\n")));
        assert!(scan("README.md", "curl -H \"Authorization: Bearer YOUR_ACCESS_TOKEN_HERE\"\n").is_empty());
    }

    #[test]
    fn inline_marker_and_line_numbers() {
        let token = ["gh", "p_", &noise(36, 120, ALNUM)].concat();
        let text = format!("a\nb\nt = \"{token}\"\nu = \"{token}\" # dwarpal:allow-secret\n");
        let found = scan("x.py", &text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 3);
        assert!(found[0].redacted.starts_with("ghp_") && found[0].redacted.ends_with('\u{2026}'));
        assert_eq!(found[0].fingerprint, fingerprint(&token));
    }

    #[test]
    fn custom_patterns() {
        let cfg = SecretsConfig {
            patterns: vec![
                CustomPattern { name: "Acme key".into(), regex: r"acme_([A-Za-z0-9]{24})".into() },
                CustomPattern { name: "broken".into(), regex: "(".into() },
            ],
            ..Default::default()
        };
        let d = Detector::new(&cfg);
        assert_eq!(d.custom_rules(), 1);
        let found = d.scan_text("a.txt", &format!("k=acme_{}\n", noise(24, 130, ALNUM)));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].description, "Acme key");
    }

    #[test]
    fn redaction_never_shows_whole_secret() {
        assert_eq!(redact("abcdefghijklmnopqrst"), "abcd\u{2026}");
        assert_eq!(redact("abcdefghijk"), "ab\u{2026}");
        assert_eq!(redact("abcdef"), "\u{2026}");
    }

    #[test]
    fn globs() {
        assert!(glob_match("tests/fixtures/", "tests/fixtures/a/b.json"));
        assert!(glob_match("fixtures", "src/fixtures/a.json"));
        assert!(glob_match("*.pem", "deploy/keys/server.pem"));
        assert!(glob_match("docs/**/*.md", "docs/a/b/c.md"));
        assert!(glob_match("docs/**/*.md", "docs/c.md"));
        assert!(glob_match("config/dev.env", "config/dev.env"));
        assert!(glob_match("config", "config/dev.env"));
        assert!(!glob_match("config/*.env", "config/sub/dev.env"));
        assert!(!glob_match("src/*.rs", "lib/a.rs"));
    }

    #[test]
    fn allowlist_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalize(dir.path());
        let token = ["gh", "p_", &noise(36, 140, ALNUM)].concat();
        let other = ["gh", "p_", &noise(36, 141, ALNUM)].concat();
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("docs/guide.md"), format!("{other}\n")).unwrap();
        fs::write(root.join("src/a.py"), format!("a = \"{token}\"\nb = \"{other}\"\n")).unwrap();
        let cfg = SecretsConfig::default();
        assert_eq!(scan_path(&cfg, &root).unwrap().findings.len(), 3);
        fs::write(root.join(ALLOW_FILE), format!("# reviewed\ndocs/\nfingerprint:{}\n", fingerprint(&token))).unwrap();
        let report = scan_path(&cfg, &root).unwrap();
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert_eq!(report.findings[0].path, "src/a.py");
        assert_eq!(report.findings[0].line, 2);
        let cfg = SecretsConfig { allow_paths: vec!["src/*.py".into()], ..Default::default() };
        assert!(scan_path(&cfg, &root).unwrap().findings.is_empty());
    }

    #[test]
    fn folder_scan_skips_vendor_lockfiles_and_binaries() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalize(dir.path());
        let token = ["gh", "p_", &noise(36, 150, ALNUM)].concat();
        for rel in ["node_modules/x/index.js", "target/debug/out.txt", "package-lock.json", "app.min.js"] {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, format!("t = \"{token}\"\n")).unwrap();
        }
        let mut bin = format!("t = \"{token}\"\n").into_bytes();
        bin.insert(0, 0);
        fs::write(root.join("blob.data"), bin).unwrap();
        let report = scan_path(&SecretsConfig::default(), &root).unwrap();
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[test]
    fn diff_parsing_tracks_added_lines() {
        let diff = [
            "diff --git a/src/a.py b/src/a.py",
            "index 1..2 100644",
            "--- a/src/a.py",
            "+++ b/src/a.py",
            "@@ -3,0 +4,2 @@ def f():",
            "+first",
            "++++ not a header",
            "@@ -10 +12 @@",
            "-old",
            "+third",
            "diff --git a/gone.txt b/gone.txt",
            "--- a/gone.txt",
            "+++ /dev/null",
            "@@ -1 +0,0 @@",
            "-bye",
            "diff --git \"a/sp ace.txt\" \"b/sp ace.txt\"",
            "+++ \"b/sp ace.txt\"",
            "@@ -0,0 +1 @@",
            "+hello",
            "",
        ]
        .join("\n");
        let added = parse_diff(&diff);
        assert_eq!(added.len(), 2, "{added:?}");
        assert_eq!(added[0].path, "src/a.py");
        assert_eq!(added[0].lines, vec![4, 5, 12]);
        assert_eq!(added[0].text, "first\n+++ not a header\nthird\n");
        assert_eq!(added[1].path, "sp ace.txt");
        assert_eq!(added[1].lines, vec![1]);
    }

    #[test]
    fn staged_findings_map_to_file_lines() {
        let token = ["gh", "p_", &noise(36, 160, ALNUM)].concat();
        let added = vec![Added { path: "src/k.js".into(), lines: vec![40, 41], text: format!("x\nt='{token}'\n") }];
        let report = scan_added(&SecretsConfig::default(), Path::new("."), &added);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].line, 41);
    }

    #[test]
    fn placeholders() {
        for p in ["changeme", "<API_KEY>", "${TOKEN}", "xxxxxxxx", "your_key_here", "test_secret_value", "aaaa1111"] {
            assert!(is_placeholder(p), "{p}");
        }
        assert!(!is_placeholder(&noise(20, 170, ALNUM)));
        assert!(!is_placeholder("Contest2024!x"));
    }

    #[test]
    fn config_defaults() {
        let cfg: SecretsConfig = serde_json::from_str("{}").unwrap();
        assert!(cfg.enabled && cfg.block_commits);
        assert!(cfg.patterns.is_empty() && cfg.allow_paths.is_empty());
    }
}
