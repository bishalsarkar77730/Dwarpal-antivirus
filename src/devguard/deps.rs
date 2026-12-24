use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Npm,
    Pypi,
    Crates,
}

impl Ecosystem {
    pub fn osv(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::Pypi => "PyPI",
            Ecosystem::Crates => "crates.io",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::Pypi => "pypi",
            Ecosystem::Crates => "crates",
        }
    }

    pub fn normalize(self, name: &str) -> String {
        let lower = name.trim().to_ascii_lowercase();
        match self {
            Ecosystem::Npm => lower,
            Ecosystem::Crates => lower.replace('_', "-"),
            Ecosystem::Pypi => {
                let mut out = String::with_capacity(lower.len());
                for c in lower.chars() {
                    if matches!(c, '-' | '_' | '.') {
                        if !out.ends_with('-') {
                            out.push('-');
                        }
                    } else {
                        out.push(c);
                    }
                }
                out
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Dep {
    pub eco: Ecosystem,
    pub name: String,
    pub version: Option<String>,
}

impl Dep {
    pub fn new(eco: Ecosystem, name: impl Into<String>, version: Option<String>) -> Self {
        let version = version.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        Self { eco, name: name.into().trim().to_string(), version }
    }

    pub fn unversioned(&self) -> Dep {
        Dep { version: None, ..self.clone() }
    }
}

impl fmt::Display for Dep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.version {
            Some(v) => write!(f, "{}:{}@{}", self.eco.label(), self.name, v),
            None => write!(f, "{}:{}", self.eco.label(), self.name),
        }
    }
}

fn is_requirements(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.starts_with("requirements") && l.ends_with(".txt")
}

pub fn lockfile_ecosystem(file_name: &str) -> Option<Ecosystem> {
    match file_name {
        "package-lock.json" | "npm-shrinkwrap.json" | "yarn.lock" | "pnpm-lock.yaml" => Some(Ecosystem::Npm),
        "Cargo.lock" => Some(Ecosystem::Crates),
        "poetry.lock" | "uv.lock" | "Pipfile.lock" => Some(Ecosystem::Pypi),
        n if is_requirements(n) => Some(Ecosystem::Pypi),
        _ => None,
    }
}

pub fn is_dependency_file(file_name: &str) -> bool {
    lockfile_ecosystem(file_name).is_some() || file_name == "package.json"
}

pub fn parse_lockfile(file_name: &str, text: &str) -> Vec<Dep> {
    match file_name {
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock(text),
        "yarn.lock" => yarn_lock(text),
        "pnpm-lock.yaml" => pnpm_lock(text),
        "Cargo.lock" => toml_packages(text, Ecosystem::Crates),
        "poetry.lock" | "uv.lock" => toml_packages(text, Ecosystem::Pypi),
        "Pipfile.lock" => pipfile_lock(text),
        n if is_requirements(n) => requirements(text),
        _ => vec![],
    }
}

pub fn parse_direct(file_name: &str, text: &str) -> Vec<Dep> {
    let deps = match file_name {
        "package.json" => package_json(text),
        n if is_requirements(n) => requirements(text),
        _ => vec![],
    };
    deps.into_iter().map(|d| d.unversioned()).collect()
}

fn npm_lock(text: &str) -> Vec<Dep> {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return vec![] };
    let mut out = Vec::new();
    if let Some(pkgs) = v.get("packages").and_then(Value::as_object) {
        for (key, info) in pkgs {
            let Some(idx) = key.rfind("node_modules/") else { continue };
            if info.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let version = info.get("version").and_then(Value::as_str).map(str::to_string);
            out.push(Dep::new(Ecosystem::Npm, &key[idx + "node_modules/".len()..], version));
        }
    } else if let Some(deps) = v.get("dependencies") {
        npm_lock_v1(deps, &mut out);
    }
    out
}

fn npm_lock_v1(deps: &Value, out: &mut Vec<Dep>) {
    let Some(map) = deps.as_object() else { return };
    for (name, info) in map {
        let version = info.get("version").and_then(Value::as_str).map(str::to_string);
        out.push(Dep::new(Ecosystem::Npm, name, version));
        if let Some(nested) = info.get("dependencies") {
            npm_lock_v1(nested, out);
        }
    }
}

fn version_mark(spec: &str) -> Option<usize> {
    spec.char_indices().skip(1).find(|(_, c)| *c == '@').map(|(i, _)| i)
}

fn npm_spec_name(spec: &str) -> Option<&str> {
    let spec = spec.trim().trim_matches('"');
    if spec.is_empty() {
        return None;
    }
    let end = version_mark(spec).unwrap_or(spec.len());
    Some(&spec[..end])
}

fn yarn_lock(text: &str) -> Vec<Dep> {
    let mut out = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && line.ends_with(':') {
            names = line
                .trim_end_matches(':')
                .split(", ")
                .filter_map(npm_spec_name)
                .filter(|n| *n != "__metadata")
                .map(str::to_string)
                .collect();
            names.dedup();
        } else if line.starts_with("  version") && !line.starts_with("   ") {
            let ver = line.trim_start()["version".len()..].trim_start_matches(':').trim().trim_matches('"');
            for n in names.drain(..) {
                out.push(Dep::new(Ecosystem::Npm, n, Some(ver.to_string())));
            }
        }
    }
    out
}

fn pnpm_lock(text: &str) -> Vec<Dep> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in text.lines() {
        if !line.starts_with(' ') {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages || !line.starts_with("  ") || line.starts_with("   ") || !line.trim_end().ends_with(':') {
            continue;
        }
        let key = line.trim().trim_end_matches(':').trim_matches(|c| c == '\'' || c == '"');
        let key = key.trim_start_matches('/');
        let key = key.split('(').next().unwrap_or(key);
        if key.len() < 2 {
            continue;
        }
        if let Some(at) = version_mark(key) {
            out.push(Dep::new(Ecosystem::Npm, &key[..at], Some(key[at + 1..].to_string())));
        } else if let Some(slash) = key.rfind('/') {
            out.push(Dep::new(Ecosystem::Npm, &key[..slash], Some(key[slash + 1..].to_string())));
        }
    }
    out
}

fn toml_str(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim();
    Some(rest.trim_matches('"').to_string())
}

fn toml_packages(text: &str, eco: Ecosystem) -> Vec<Dep> {
    let mut out = Vec::new();
    for block in text.split("[[package]]").skip(1) {
        let (mut name, mut version, mut source) = (None, None, String::new());
        for line in block.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                break;
            }
            if let Some(v) = toml_str(line, "name") {
                name = Some(v);
            } else if let Some(v) = toml_str(line, "version") {
                version = Some(v);
            } else if line.starts_with("source") {
                source = line.to_string();
            }
        }
        let local = match eco {
            Ecosystem::Crates => !(source.contains("registry+") || source.contains("sparse+")),
            _ => ["editable", "virtual", "directory", "path ="].iter().any(|k| source.contains(k)),
        };
        if let (Some(n), false) = (name, local) {
            out.push(Dep::new(eco, n, version));
        }
    }
    out
}

fn pipfile_lock(text: &str) -> Vec<Dep> {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return vec![] };
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        if let Some(map) = v.get(section).and_then(Value::as_object) {
            for (name, info) in map {
                let version =
                    info.get("version").and_then(Value::as_str).map(|s| s.trim_start_matches("==").to_string());
                out.push(Dep::new(Ecosystem::Pypi, name, version));
            }
        }
    }
    out
}

fn requirements(text: &str) -> Vec<Dep> {
    text.lines()
        .filter_map(|line| {
            let line = line.split(" #").next()?.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('-') || line.contains("://") {
                return None;
            }
            parse_spec(Ecosystem::Pypi, line)
        })
        .collect()
}

fn package_json(text: &str) -> Vec<Dep> {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return vec![] };
    let mut out = Vec::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] {
        let Some(map) = v.get(section).and_then(Value::as_object) else { continue };
        for (name, spec) in map {
            let spec = spec.as_str().unwrap_or("");
            const LOCAL: &[&str] = &["file:", "link:", "workspace:", "git", "http", "github:", "npm:", "portal:"];
            if LOCAL.iter().any(|p| spec.starts_with(p)) {
                continue;
            }
            out.push(Dep::new(Ecosystem::Npm, name, None));
        }
    }
    out
}

fn exact_version(v: &str) -> Option<String> {
    let v = v.trim().trim_start_matches('=');
    let ok = v.chars().next().is_some_and(|c| c.is_ascii_digit())
        && v.chars().all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c));
    ok.then(|| v.to_string())
}

pub fn parse_spec(eco: Ecosystem, spec: &str) -> Option<Dep> {
    let spec = spec.trim();
    if spec.is_empty() || spec.starts_with(['-', '.', '/', '\\']) || spec.contains("://") || spec.contains('\\') {
        return None;
    }
    match eco {
        Ecosystem::Npm => {
            if ["git", "file:", "link:", "github:"].iter().any(|p| spec.starts_with(p)) {
                return None;
            }
            let name = npm_spec_name(spec)?;
            if name.contains('/') && !name.starts_with('@') {
                return None;
            }
            let version = spec.get(name.len() + 1..).and_then(exact_version);
            Some(Dep::new(eco, name, version))
        }
        Ecosystem::Pypi => {
            let end = spec.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c))).unwrap_or(spec.len());
            if end == 0 {
                return None;
            }
            let version =
                spec.split_once("==").and_then(|(_, v)| v.split([';', ',', ' ']).next()).and_then(exact_version);
            Some(Dep::new(eco, &spec[..end], version))
        }
        Ecosystem::Crates => {
            let (name, version) = match spec.split_once('@') {
                Some((n, v)) => (n, exact_version(v)),
                None => (spec, None),
            };
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                .then(|| Dep::new(eco, name, version))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_lock_v3() {
        let text = r#"{"packages":{"":{"name":"app"},"node_modules/a":{"version":"1.0.0"},
            "node_modules/@s/b":{"version":"2.0.0"},"node_modules/a/node_modules/c":{"version":"3.0.0"}}}"#;
        let deps = parse_lockfile("package-lock.json", text);
        let mut names: Vec<String> = deps.iter().map(|d| d.to_string()).collect();
        names.sort();
        assert_eq!(names, ["npm:@s/b@2.0.0", "npm:a@1.0.0", "npm:c@3.0.0"]);
    }

    #[test]
    fn yarn_v1_and_berry() {
        let v1 = "# yarn\n\"@s/x@^1.0.0\", \"@s/x@^1.1.0\":\n  version \"1.2.0\"\n  resolved \"...\"\n\nlodash@^4:\n  version \"4.17.21\"\n";
        let deps = parse_lockfile("yarn.lock", v1);
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].to_string(), "npm:@s/x@1.2.0");
        let berry = "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.21\":\n  version: 4.17.21\n";
        let deps = parse_lockfile("yarn.lock", berry);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].to_string(), "npm:lodash@4.17.21");
    }

    #[test]
    fn pnpm_v9() {
        let text = "lockfileVersion: '9.0'\npackages:\n  '@s/x@1.0.0':\n    resolution: {}\n  lodash@4.17.21:\n    resolution: {}\nsnapshots:\n  lodash@4.17.21: {}\n";
        let deps = parse_lockfile("pnpm-lock.yaml", text);
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[1].to_string(), "npm:lodash@4.17.21");
    }

    #[test]
    fn cargo_lock_skips_workspace_crates() {
        let text = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let deps = parse_lockfile("Cargo.lock", text);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].to_string(), "crates:serde@1.0.0");
    }

    #[test]
    fn requirements_and_specs() {
        let deps = parse_lockfile("requirements.txt", "requests[socks]==2.31.0 # pinned\n-r other.txt\nflask>=2\n");
        assert_eq!(deps[0].to_string(), "pypi:requests@2.31.0");
        assert_eq!(deps[1].to_string(), "pypi:flask");
        assert_eq!(parse_spec(Ecosystem::Npm, "@types/node@20.1.0").unwrap().to_string(), "npm:@types/node@20.1.0");
        assert_eq!(parse_spec(Ecosystem::Npm, "lodash@^4").unwrap().to_string(), "npm:lodash");
        assert!(parse_spec(Ecosystem::Npm, "user/repo").is_none());
        assert_eq!(parse_spec(Ecosystem::Crates, "serde@1.0.1").unwrap().to_string(), "crates:serde@1.0.1");
    }

    #[test]
    fn pypi_normalization() {
        assert_eq!(Ecosystem::Pypi.normalize("Python_Dateutil"), "python-dateutil");
        assert_eq!(Ecosystem::Pypi.normalize("zope..interface"), "zope-interface");
    }
}
