use super::project::{self, in_skipped_dir, key, rel_of, under, Scope, Seen};
use crate::config::Home;
use crate::devguard::{DevGuard, Finding, Severity};
use crate::util::{self, sha256_file};
use log::debug;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

pub const INDEX_FILE: &str = "runguard-index.json";
pub const SUMMARY_FILE: &str = "runguard-summary.json";
pub const ALLOW_FILE: &str = "runguard-allow.json";
const MAX_FEED: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    Clean,
    Warning,
    Critical,
}

impl Level {
    pub fn of(s: Severity) -> Self {
        match s {
            Severity::Critical => Level::Critical,
            Severity::Warning => Level::Warning,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Level::Clean => "clean",
            Level::Warning => "warning",
            Level::Critical => "critical",
        }
    }

    fn code(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry(pub u64, pub u64, pub u8);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenFinding {
    pub file: String,
    pub level: Level,
    pub score: u32,
    pub reasons: Vec<String>,
    pub line: usize,
    pub alerted: bool,
}

impl OpenFinding {
    pub fn from_finding(rel: String, f: &Finding) -> Self {
        Self {
            file: rel,
            level: Level::of(f.severity),
            score: f.score,
            line: f.reasons.iter().find_map(|r| line_in(r)).unwrap_or(0),
            reasons: f.reasons.clone(),
            alerted: false,
        }
    }

    pub fn place(&self) -> String {
        if self.line > 0 {
            format!("{}:{}", self.file, self.line)
        } else {
            self.file.clone()
        }
    }
}

pub fn line_in(reason: &str) -> Option<usize> {
    let i = reason.rfind("line ")?;
    let digits: String = reason[i + 5..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok().filter(|n| *n > 0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Project {
    pub root: String,
    pub name: String,
    pub auto: bool,
    pub first_seen: String,
    pub last_checked: String,
    pub full: bool,
    pub launches: u64,
    pub blocked: u64,
    pub files: HashMap<String, Entry>,
    pub findings: Vec<OpenFinding>,
}

impl Project {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_string_lossy().into_owned(),
            name: root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| root.display().to_string()),
            auto: true,
            first_seen: util::now(),
            ..Self::default()
        }
    }

    fn set_file(&mut self, rel: &str, size: u64, mtime: u64, found: Option<OpenFinding>) {
        self.findings.retain(|f| f.file != rel);
        let level = found.as_ref().map(|f| f.level).unwrap_or_default();
        self.files.insert(rel.to_string(), Entry(size, mtime, level.code()));
        if let Some(mut f) = found {
            f.file = rel.to_string();
            self.findings.push(f);
        }
    }

    fn drop_file(&mut self, rel: &str) {
        self.files.remove(rel);
        self.findings.retain(|f| f.file != rel);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Index {
    pub version: u32,
    pub projects: BTreeMap<String, Project>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub root: String,
    pub name: String,
    pub auto: bool,
    pub files: usize,
    pub critical: usize,
    pub warnings: usize,
    pub last_checked: String,
    pub launches: u64,
    pub blocked: u64,
}

pub fn index_path(home: &Home) -> PathBuf {
    home.root.join(INDEX_FILE)
}

pub fn summary_path(home: &Home) -> PathBuf {
    home.root.join(SUMMARY_FILE)
}

pub fn allow_path(home: &Home) -> PathBuf {
    home.root.join(ALLOW_FILE)
}

pub fn rules_version() -> u32 {
    let part = |v: &str| v.parse::<u32>().unwrap_or(0);
    part(env!("CARGO_PKG_VERSION_MAJOR")) * 1_000_000
        + part(env!("CARGO_PKG_VERSION_MINOR")) * 1_000
        + part(env!("CARGO_PKG_VERSION_PATCH"))
}

impl Index {
    pub fn load(home: &Home) -> Self {
        let path = index_path(home);
        let mut index = if path.exists() {
            util::read_json::<Index>(&path).unwrap_or_else(|e| {
                debug!("runguard: starting a fresh index: {e:#}");
                Self::default()
            })
        } else {
            Self::default()
        };
        index.recheck_if_rules_changed();
        index
    }

    fn recheck_if_rules_changed(&mut self) {
        if self.version == rules_version() {
            return;
        }
        self.version = rules_version();
        for p in self.projects.values_mut() {
            p.full = false;
        }
    }

    pub fn save(&self, home: &Home) -> anyhow::Result<()> {
        let data = serde_json::to_vec(self)?;
        util::write_atomic(&index_path(home), &data)?;
        let summary: Vec<Summary> = self.projects.values().map(summarize).collect();
        util::write_atomic(&summary_path(home), &serde_json::to_vec_pretty(&summary)?)
    }

    pub fn project_of(&self, path: &Path) -> Option<String> {
        self.projects
            .iter()
            .filter(|(_, p)| under(path, Path::new(&p.root)))
            .map(|(k, _)| k.clone())
            .max_by_key(|k| k.len())
    }

    pub fn forget(&mut self, path: &Path) -> usize {
        let before = self.projects.len();
        self.projects.retain(|_, p| !under(Path::new(&p.root), path));
        before - self.projects.len()
    }
}

pub fn summarize(p: &Project) -> Summary {
    Summary {
        root: p.root.clone(),
        name: p.name.clone(),
        auto: p.auto,
        files: p.files.len(),
        critical: p.findings.iter().filter(|f| f.level == Level::Critical).count(),
        warnings: p.findings.iter().filter(|f| f.level == Level::Warning).count(),
        last_checked: p.last_checked.clone(),
        launches: p.launches,
        blocked: p.blocked,
    }
}

pub fn load_summary(home: &Home) -> Vec<Summary> {
    let mut list: Vec<Summary> = util::read_json(&summary_path(home)).unwrap_or_default();
    let mut drives = HashMap::new();
    list.retain(|s| !deleted(Path::new(&s.root), &mut drives));
    list
}

fn deleted(root: &Path, drives: &mut HashMap<PathBuf, bool>) -> bool {
    let Some(drive) = root.ancestors().last() else { return false };
    let connected = *drives.entry(drive.to_path_buf()).or_insert_with(|| drive.try_exists().unwrap_or(false));
    connected && matches!(root.try_exists(), Ok(false))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AllowedFile {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Allow {
    pub projects: Vec<String>,
    pub files: Vec<AllowedFile>,
}

impl Allow {
    pub fn load(home: &Home) -> Self {
        util::read_json(&allow_path(home)).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> anyhow::Result<()> {
        util::write_json_atomic(&allow_path(home), self)
    }

    pub fn project(&self, root: &Path) -> bool {
        self.projects.iter().any(|p| under(root, Path::new(p)))
    }

    pub fn file(&self, path: &Path) -> bool {
        if self.projects.iter().any(|p| under(path, Path::new(p))) {
            return true;
        }
        let k = key(path);
        self.files
            .iter()
            .any(|f| key(Path::new(&f.path)) == k && sha256_file(path).is_ok_and(|h| h.eq_ignore_ascii_case(&f.sha256)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Warning,
    Critical,
}

pub fn decide<'a>(project: &'a Project, allow: &Allow) -> (Verdict, Vec<&'a OpenFinding>) {
    let root = Path::new(&project.root);
    if allow.project(root) {
        return (Verdict::Clean, vec![]);
    }
    let mut open: Vec<&OpenFinding> = project.findings.iter().filter(|f| !allow.file(&root.join(&f.file))).collect();
    open.sort_by(|a, b| b.level.cmp(&a.level).then(b.score.cmp(&a.score)));
    let verdict = match open.first().map(|f| f.level) {
        Some(Level::Critical) => Verdict::Critical,
        Some(Level::Warning) => Verdict::Warning,
        _ => Verdict::Clean,
    };
    (verdict, open)
}

#[derive(Debug)]
pub struct Scan<'a> {
    pub guard: &'a DevGuard,
    pub threads: usize,
    pub skip: &'a [String],
    pub exclude: &'a [String],
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Checked {
    pub first: bool,
    pub walked: usize,
    pub scanned: usize,
    pub removed: usize,
    pub truncated: bool,
    pub walk_ms: u64,
    pub scan_ms: u64,
}

fn scan_paths(scan: &Scan<'_>, paths: &[PathBuf]) -> Vec<Finding> {
    if paths.is_empty() {
        return vec![];
    }
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(scan.threads.max(1))
        .thread_name(|i| format!("runguard-scan-{i}"))
        .start_handler(|_| super::background_thread())
        .build();
    match pool {
        Ok(pool) => pool.install(|| scan.guard.scan_files(paths).findings),
        Err(_) => scan.guard.scan_files(paths).findings,
    }
}

pub fn changed(project: &Project, seen: &[Seen]) -> Vec<String> {
    seen.iter()
        .filter(|s| project.files.get(&s.rel).is_none_or(|e| e.0 != s.size || e.1 != s.mtime))
        .map(|s| s.rel.clone())
        .collect()
}

pub fn verify(index: &mut Index, root: &Path, scope: Scope, scan: &Scan<'_>) -> Checked {
    let k = key(root);
    let project = index.projects.entry(k).or_insert_with(|| Project::new(root));
    let first = !project.full;
    let scope = if first { Scope::Everything } else { scope };
    let started = Instant::now();
    let (seen, truncated) = project::walk(root, scope, scan.skip, scan.exclude);
    let walk_ms = started.elapsed().as_millis() as u64;
    let todo = if first { seen.iter().map(|s| s.rel.clone()).collect() } else { changed(project, &seen) };
    let paths: Vec<PathBuf> = todo.iter().map(|r| root.join(r)).collect();
    let scanning = Instant::now();
    let findings = scan_paths(scan, &paths);
    let scan_ms = scanning.elapsed().as_millis() as u64;
    let mut by_rel: HashMap<String, OpenFinding> = HashMap::new();
    for f in &findings {
        let Some(rel) = f.path.as_deref().and_then(|p| rel_of(root, p)) else { continue };
        let open = OpenFinding::from_finding(rel.clone(), f);
        let keep = by_rel.get(&rel).is_none_or(|old| (open.level, open.score) > (old.level, old.score));
        if keep {
            by_rel.insert(rel, open);
        }
    }
    let sizes: HashMap<&str, &Seen> = seen.iter().map(|s| (s.rel.as_str(), s)).collect();
    for rel in &todo {
        let Some(s) = sizes.get(rel.as_str()) else { continue };
        let found = by_rel.remove(rel).map(|mut f| {
            if let Some(old) = project.findings.iter().find(|o| o.file == *rel) {
                f.alerted = old.alerted && old.reasons == f.reasons;
            }
            f
        });
        project.set_file(rel, s.size, s.mtime, found);
    }
    let mut removed = 0;
    if !truncated {
        let present: HashSet<&str> = seen.iter().map(|s| s.rel.as_str()).collect();
        let gone: Vec<String> = project
            .files
            .keys()
            .filter(|r| !present.contains(r.as_str()) && !in_skipped_dir(r, scope, scan.skip))
            .cloned()
            .collect();
        removed = gone.len();
        for r in gone {
            project.drop_file(&r);
        }
    }
    project.full = true;
    project.last_checked = util::now();
    Checked { first, walked: seen.len(), scanned: todo.len(), removed, truncated, walk_ms, scan_ms }
}

#[derive(Debug, Clone)]
struct Fed {
    path: PathBuf,
    size: u64,
    mtime: u64,
    finding: Option<OpenFinding>,
}

static FEED: Mutex<Vec<Fed>> = Mutex::new(Vec::new());

pub fn feed(path: &Path, finding: Option<&Finding>) {
    let Ok(meta) = std::fs::metadata(path) else { return };
    let fed = Fed {
        path: path.to_path_buf(),
        size: meta.len(),
        mtime: project::mtime_of(&meta),
        finding: finding.map(|f| OpenFinding::from_finding(String::new(), f)),
    };
    let mut q = FEED.lock().unwrap_or_else(|e| e.into_inner());
    if q.len() >= MAX_FEED {
        q.remove(0);
    }
    q.push(fed);
}

pub fn drain_feed(index: &mut Index) -> usize {
    let items: Vec<Fed> = std::mem::take(&mut *FEED.lock().unwrap_or_else(|e| e.into_inner()));
    let mut applied = 0;
    for f in items {
        let Some(k) = index.project_of(&f.path) else { continue };
        let Some(p) = index.projects.get_mut(&k) else { continue };
        let Some(rel) = rel_of(Path::new(&p.root), &f.path) else { continue };
        p.set_file(&rel, f.size, f.mtime, f.finding);
        applied += 1;
    }
    applied
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project_with(findings: Vec<OpenFinding>) -> Project {
        Project { root: r"C:\code\app".into(), full: true, findings, ..Project::default() }
    }

    fn of(file: &str, level: Level, score: u32) -> OpenFinding {
        OpenFinding { file: file.into(), level, score, reasons: vec!["x".into()], ..OpenFinding::default() }
    }

    #[test]
    fn decision_takes_the_worst_open_finding() {
        let allow = Allow::default();
        assert_eq!(decide(&project_with(vec![]), &allow).0, Verdict::Clean);
        let p = project_with(vec![of("a.js", Level::Warning, 25), of("b.js", Level::Critical, 90)]);
        let (v, open) = decide(&p, &allow);
        assert_eq!(v, Verdict::Critical);
        assert_eq!(open[0].file, "b.js");
        assert_eq!(decide(&project_with(vec![of("a.js", Level::Warning, 25)]), &allow).0, Verdict::Warning);
        let whole = Allow { projects: vec![r"C:\Code\App".into()], files: vec![] };
        assert_eq!(decide(&p, &whole).0, Verdict::Clean);
        let other = Allow { projects: vec![r"C:\code\app2".into()], files: vec![] };
        assert_eq!(decide(&p, &other).0, Verdict::Critical);
    }

    #[test]
    fn allowing_a_file_is_tied_to_its_content() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("b.js");
        std::fs::write(&file, "one").unwrap();
        let p = Project {
            root: root.to_string_lossy().into_owned(),
            findings: vec![of("b.js", Level::Critical, 90)],
            ..Project::default()
        };
        let allow = Allow {
            projects: vec![],
            files: vec![AllowedFile {
                path: file.to_string_lossy().to_uppercase(),
                sha256: sha256_file(&file).unwrap(),
            }],
        };
        assert_eq!(decide(&p, &allow).0, Verdict::Clean);
        std::fs::write(&file, "two").unwrap();
        assert_eq!(decide(&p, &allow).0, Verdict::Critical);
    }

    #[test]
    fn a_new_version_checks_known_projects_again() {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        std::fs::create_dir_all(&home.root).unwrap();
        let root = d.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        let guard = DevGuard::new(&home, &crate::config::Config::default(), true).unwrap();
        let scan = Scan { guard: &guard, threads: 1, skip: &[], exclude: &[] };
        let mut index = Index::load(&home);
        assert!(verify(&mut index, &root, Scope::Everything, &scan).first);
        let k = key(&root);
        let mut stale = of("package.json", Level::Warning, 30);
        stale.alerted = true;
        index.projects.get_mut(&k).unwrap().findings.push(stale);
        index.save(&home).unwrap();
        let mut same = Index::load(&home);
        assert!(!verify(&mut same, &root, Scope::Everything, &scan).first);
        assert_eq!(same.projects[&k].findings.len(), 1);
        index.version = 1;
        index.save(&home).unwrap();
        let mut newer = Index::load(&home);
        assert!(verify(&mut newer, &root, Scope::Everything, &scan).first);
        assert!(newer.projects[&k].findings.is_empty());
        assert_eq!(newer.version, rules_version());
    }

    #[test]
    fn mtime_diff_finds_new_and_changed_files() {
        let mut p = Project::default();
        p.files.insert("a.js".into(), Entry(10, 100, 0));
        p.files.insert("b.js".into(), Entry(10, 100, 0));
        let seen = vec![
            Seen { rel: "a.js".into(), size: 10, mtime: 100 },
            Seen { rel: "b.js".into(), size: 10, mtime: 101 },
            Seen { rel: "c.js".into(), size: 1, mtime: 1 },
        ];
        assert_eq!(changed(&p, &seen), vec!["b.js".to_string(), "c.js".to_string()]);
    }

    #[test]
    fn lines_are_read_from_reasons() {
        assert_eq!(line_in("code hidden off-screen (+45, line 2)"), Some(2));
        assert_eq!(line_in("no line here"), None);
        let f = OpenFinding { file: "src/a.js".into(), line: 7, ..OpenFinding::default() };
        assert_eq!(f.place(), "src/a.js:7");
    }

    #[test]
    fn index_round_trips_and_forgets() {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        let mut idx = Index::default();
        let mut p = Project::new(Path::new(r"C:\code\app"));
        p.set_file("src/a.js", 5, 9, Some(of("", Level::Critical, 80)));
        p.set_file("b.js", 1, 1, None);
        idx.projects.insert(key(Path::new(&p.root)), p);
        idx.save(&home).unwrap();
        let back = Index::load(&home);
        let bp = back.projects.values().next().unwrap();
        assert_eq!(bp.files["src/a.js"], Entry(5, 9, 2));
        assert_eq!(bp.findings[0].file, "src/a.js");
        assert_eq!(summarize(bp).critical, 1);
        assert_eq!(back.project_of(Path::new(r"c:\CODE\app\src\a.js")).as_deref(), Some(r"c:\code\app"));
        assert!(back.project_of(Path::new(r"c:\code\application\x.js")).is_none());
        let mut back = back;
        assert_eq!(back.forget(Path::new(r"C:\code")), 1);
        assert!(back.projects.is_empty());
    }

    #[test]
    fn the_list_leaves_out_deleted_folders_but_keeps_unplugged_drives() {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        let (kept, gone) = (d.path().join("kept"), d.path().join("gone"));
        let mut roots = vec![kept.clone(), gone.clone()];
        for r in &roots {
            std::fs::create_dir_all(r).unwrap();
        }
        let unplugged = ('D'..='Z').rev().map(|c| PathBuf::from(format!("{c}:\\"))).find(|p| !p.exists());
        let away = unplugged.filter(|_| cfg!(windows)).map(|p| p.join("code").join("app"));
        roots.extend(away.clone());
        let mut idx = Index::default();
        for r in &roots {
            idx.projects.insert(key(r), Project::new(r));
        }
        idx.save(&home).unwrap();
        let listed = || -> HashSet<String> { load_summary(&home).iter().map(|s| key(Path::new(&s.root))).collect() };
        assert_eq!(listed(), roots.iter().map(|r| key(r)).collect());
        std::fs::remove_dir_all(&gone).unwrap();
        let left: HashSet<String> = [Some(kept), away].iter().flatten().map(|r| key(r)).collect();
        assert_eq!(listed(), left);
        assert_eq!(Index::load(&home).projects.len(), roots.len());
    }

    #[test]
    fn engine_feed_updates_known_projects_only() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        let a = root.join("a.js");
        std::fs::write(&a, "x").unwrap();
        let mut idx = Index::default();
        idx.projects.insert(key(&root), Project::new(&root));
        let finding = Finding {
            subject: a.display().to_string(),
            severity: Severity::Critical,
            score: 90,
            reasons: vec!["obfuscated (+90, line 3)".into()],
            path: Some(a.clone()),
        };
        feed(&a, Some(&finding));
        feed(&d.path().join("elsewhere.js"), None);
        assert!(drain_feed(&mut idx) >= 1);
        let p = &idx.projects[&key(&root)];
        assert_eq!(p.findings[0].file, "a.js");
        assert_eq!(p.findings[0].line, 3);
        assert_eq!(p.files["a.js"].2, 2);
    }
}
