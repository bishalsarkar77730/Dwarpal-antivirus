use crate::protection::behavior::rules::plain_path;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use walkdir::WalkDir;

pub const MANIFESTS: &[&str] = &[
    "package.json",
    "pyproject.toml",
    "setup.py",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "Gemfile",
    "Makefile",
];

const PROJECT_EXTS: &[&str] = &["csproj", "fsproj", "vbproj", "sln"];

pub const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".gradle",
    "obj",
    "coverage",
    ".turbo",
    ".parcel-cache",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
];

pub const MAX_FILES: usize = 200_000;

fn has_manifest(dir: &Path) -> bool {
    if MANIFESTS.iter().any(|m| dir.join(m).is_file()) {
        return true;
    }
    std::fs::read_dir(dir).is_ok_and(|rd| {
        rd.flatten().take(500).any(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.rsplit_once('.').is_some_and(|(_, ext)| PROJECT_EXTS.iter().any(|x| x.eq_ignore_ascii_case(ext)))
        })
    })
}

fn same_dir(a: &Path, b: &Path) -> bool {
    key(a) == key(b)
}

pub fn key(path: &Path) -> String {
    plain_path(&path.to_string_lossy()).trim_end_matches(['\\', '/']).replace('/', "\\")
}

pub fn find_root(start: &Path, stops: &[PathBuf]) -> Option<PathBuf> {
    let mut manifest = None;
    for dir in start.ancestors().take(40) {
        if dir.parent().is_none() || stops.iter().any(|s| same_dir(s, dir)) {
            break;
        }
        if dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        if manifest.is_none() && has_manifest(dir) {
            manifest = Some(dir.to_path_buf());
        }
    }
    manifest
}

pub fn under(path: &Path, dir: &Path) -> bool {
    let (p, d) = (key(path), key(dir));
    !d.is_empty() && (p == d || p.starts_with(&format!("{d}\\")))
}

pub fn system_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot"] {
        if let Some(v) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            out.push(PathBuf::from(v));
        }
    }
    if let Some(pd) = std::env::var_os("ProgramData").filter(|v| !v.is_empty()) {
        out.push(PathBuf::from(pd).join("Dwarpal"));
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        out.push(dir);
    }
    out
}

pub fn ignored(root: &Path, dirs: &[PathBuf], exclude: &[String]) -> bool {
    let lower = root.to_string_lossy().to_lowercase();
    dirs.iter().any(|d| under(root, d))
        || exclude.iter().any(|e| !e.trim().is_empty() && lower.contains(&e.trim().to_lowercase()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Sources,
    Everything,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub rel: String,
    pub size: u64,
    pub mtime: u64,
}

pub fn skipped(name: &str, scope: Scope, extra: &[String]) -> bool {
    if name.eq_ignore_ascii_case(".git") {
        return true;
    }
    if extra.iter().any(|e| e.eq_ignore_ascii_case(name)) {
        return true;
    }
    scope == Scope::Sources && SKIP_DIRS.iter().any(|d| d.eq_ignore_ascii_case(name))
}

pub fn rel_of(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let s = rel.to_string_lossy().replace('\\', "/");
    (!s.is_empty()).then_some(s)
}

pub fn in_skipped_dir(rel: &str, scope: Scope, extra: &[String]) -> bool {
    let mut parts: Vec<&str> = rel.split('/').collect();
    parts.pop();
    parts.iter().any(|p| skipped(p, scope, extra))
}

pub fn mtime_of(meta: &std::fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|m| m.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

pub fn walk(root: &Path, scope: Scope, extra: &[String], exclude: &[String]) -> (Vec<Seen>, bool) {
    let exclude: Vec<String> = exclude.iter().map(|e| e.trim().to_lowercase()).filter(|e| !e.is_empty()).collect();
    let mut out = Vec::new();
    let mut truncated = false;
    let it = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| {
        if e.depth() == 0 || !e.file_type().is_dir() {
            return true;
        }
        let name = e.file_name().to_string_lossy();
        if skipped(&name, scope, extra) || e.path().join("CACHEDIR.TAG").is_file() {
            return false;
        }
        exclude.is_empty() || {
            let p = e.path().to_string_lossy().to_lowercase();
            !exclude.iter().any(|x| p.contains(x.as_str()))
        }
    });
    for e in it.flatten() {
        if !e.file_type().is_file() {
            continue;
        }
        if out.len() >= MAX_FILES {
            truncated = true;
            break;
        }
        let Some(rel) = rel_of(root, e.path()) else { continue };
        let Ok(meta) = e.metadata() else { continue };
        out.push(Seen { rel, size: meta.len(), mtime: mtime_of(&meta) });
    }
    (out, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn root_prefers_git_then_nearest_manifest() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        let repo = home.join("code").join("mono");
        let app = repo.join("packages").join("app");
        let src = app.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::write(app.join("package.json"), "{}").unwrap();
        let stops = vec![home.clone()];
        assert!(same_dir(&find_root(&src, &stops).unwrap(), &repo));
        fs::remove_dir_all(repo.join(".git")).unwrap();
        assert!(same_dir(&find_root(&src, &stops).unwrap(), &app));
        let lone = home.join("notes");
        fs::create_dir_all(&lone).unwrap();
        assert!(find_root(&lone, &stops).is_none());
        fs::write(home.join("package.json"), "{}").unwrap();
        assert!(find_root(&lone, &stops).is_none(), "the home folder itself is never a project");
        let dotnet = home.join("svc");
        fs::create_dir_all(&dotnet).unwrap();
        fs::write(dotnet.join("Api.csproj"), "<Project/>").unwrap();
        assert!(same_dir(&find_root(&dotnet, &stops).unwrap(), &dotnet));
        assert!(find_root(Path::new("C:\\"), &stops).is_none());
    }

    #[test]
    fn ignores_system_and_excluded_places() {
        let dirs = vec![PathBuf::from(r"C:\Program Files"), PathBuf::from(r"C:\Windows")];
        assert!(ignored(Path::new(r"C:\Program Files\nodejs\node_modules\npm"), &dirs, &[]));
        assert!(ignored(Path::new(r"c:\windows\system32"), &dirs, &[]));
        assert!(!ignored(Path::new(r"C:\Program Files Extra\x"), &dirs, &[]));
        assert!(!ignored(Path::new(r"C:\Users\a\code\app"), &dirs, &[]));
        assert!(ignored(Path::new(r"D:\Riot Games\x"), &dirs, &["riot games".into()]));
    }

    #[test]
    fn walk_skips_dependency_and_build_dirs_for_sources() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        for f in
            ["index.js", "src/a.ts", "node_modules/x/i.js", "dist/b.js", ".git/HEAD", "target/c.rs", "cache/x/y.js"]
        {
            let p = r.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }
        fs::write(r.join("cache").join("CACHEDIR.TAG"), "Signature").unwrap();
        let names = |s: Scope, extra: &[String]| {
            let mut v: Vec<String> = walk(r, s, extra, &[]).0.into_iter().map(|x| x.rel).collect();
            v.sort();
            v
        };
        assert_eq!(names(Scope::Sources, &[]), vec!["index.js", "src/a.ts"]);
        assert_eq!(
            names(Scope::Everything, &[]),
            vec!["dist/b.js", "index.js", "node_modules/x/i.js", "src/a.ts", "target/c.rs"]
        );
        assert_eq!(names(Scope::Sources, &["src".into()]), vec!["index.js"]);
        assert!(in_skipped_dir("node_modules/x/i.js", Scope::Sources, &[]));
        assert!(!in_skipped_dir("node_modules/x/i.js", Scope::Everything, &[]));
        assert!(in_skipped_dir(".git/HEAD", Scope::Everything, &[]));
        assert!(!in_skipped_dir("index.js", Scope::Sources, &[]));
    }
}
