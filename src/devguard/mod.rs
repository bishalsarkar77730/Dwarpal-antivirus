pub mod archive;
mod decoded;
pub mod deps;
pub mod git;
pub mod install;
pub mod intel;
pub mod rules;
pub mod secrets;
pub mod typosquat;

use crate::config::{Config, Home};
use crate::detection::sandbox::{Check, Content};
use crate::detection::{Scanner, SignatureFile, Verdict};
use anyhow::Result;
use rayon::prelude::*;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use walkdir::WalkDir;

pub use deps::{Dep, Ecosystem};
pub use intel::Intel;

const MAX_CODE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub subject: String,
    pub severity: Severity,
    pub score: u32,
    pub reasons: Vec<String>,
    #[serde(skip)]
    pub path: Option<PathBuf>,
}

impl Finding {
    pub fn is_package_warning(&self) -> bool {
        self.path.is_none() && self.severity == Severity::Warning && !self.reasons.is_empty()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Vulnerable {
    pub package: String,
    pub advisories: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub files_scanned: usize,
    pub deps_checked: usize,
    pub findings: Vec<Finding>,
    pub vulnerable: Vec<Vulnerable>,
    pub notes: Vec<String>,
}

impl Report {
    pub fn critical(&self) -> usize {
        self.findings.iter().filter(|f| f.severity == Severity::Critical).count()
    }

    pub fn warnings(&self) -> usize {
        self.findings.iter().filter(|f| f.severity == Severity::Warning).count()
    }

    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn merge(&mut self, other: Report) {
        self.files_scanned += other.files_scanned;
        self.deps_checked += other.deps_checked;
        self.findings.extend(other.findings);
        self.vulnerable.extend(other.vulnerable);
        self.notes.extend(other.notes);
    }

    pub fn sort(&mut self) {
        self.findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.score.cmp(&a.score)));
    }

    pub fn print(&self) {
        for f in &self.findings {
            let tag = match f.severity {
                Severity::Critical => "CRITICAL",
                Severity::Warning => "WARNING ",
            };
            println!("{tag}  {}  (score {})", f.subject, f.score);
            for r in &f.reasons {
                println!("          - {r}");
            }
        }
        if !self.vulnerable.is_empty() {
            println!("\nDependencies with known vulnerabilities (not malware, but worth upgrading):");
            for v in &self.vulnerable {
                println!("  {}  {}", v.package, v.advisories.join(", "));
            }
        }
        for n in &self.notes {
            println!("note: {n}");
        }
        println!(
            "\n{} files and {} dependencies checked: {} critical, {} warnings, {} vulnerable dependencies",
            self.files_scanned,
            self.deps_checked,
            self.critical(),
            self.warnings(),
            self.vulnerable.len()
        );
    }
}

#[derive(Debug)]
pub struct DevGuard {
    scanner: Scanner,
    rules: rules::CodeRules,
    intel: Intel,
    squat: typosquat::TyposquatConfig,
    block: u32,
    warn: u32,
    traps: Vec<PathBuf>,
}

impl DevGuard {
    pub fn new(home: &Home, cfg: &Config, offline: bool) -> Result<Self> {
        let sigs = SignatureFile::load_or_builtin(&home.signatures_path())?;
        Ok(Self {
            scanner: Scanner::new(home, cfg)?,
            rules: rules::CodeRules::new()?,
            intel: Intel::new(home, cfg, offline, &sigs.packages),
            squat: cfg.typosquat.clone(),
            block: cfg.dev.block_score,
            warn: cfg.dev.warn_score,
            traps: crate::protection::stealer::traps::paths(home),
        })
    }

    pub fn intel(&self) -> &Intel {
        &self.intel
    }

    fn grade(&self, subject: String, path: Option<&Path>, score: u32, reasons: Vec<String>) -> Option<Finding> {
        let severity = if score >= self.block {
            Severity::Critical
        } else if score >= self.warn {
            Severity::Warning
        } else {
            return None;
        };
        Some(Finding { subject, severity, score, reasons, path: path.map(Path::to_path_buf) })
    }

    pub fn scan_blob(&self, subject: &str, path: Option<&Path>, file_name: &str, data: &[u8]) -> Option<Finding> {
        self.scan_member(subject, path, file_name, data, &Check::Skipped)
    }

    pub fn content(&self) -> &Arc<Content> {
        self.scanner.content()
    }

    pub fn scan_member(
        &self,
        subject: &str,
        path: Option<&Path>,
        file_name: &str,
        data: &[u8],
        earlier: &Check,
    ) -> Option<Finding> {
        let mut score = 0;
        let mut reasons = Vec::new();
        match self.scanner.scan_bytes_checked(Path::new(file_name), data, earlier).verdict {
            Verdict::Malicious { threat } => {
                score += 100;
                reasons.push(format!("matches malware signature {threat} (+100)"));
            }
            Verdict::Suspicious { score: s, reasons: r } => {
                score += s;
                reasons.extend(r);
            }
            Verdict::Clean => {}
        }
        if rules::is_code(file_name) || rules::auto_run_kind(subject).is_some() {
            for hit in self.rules.analyze_at(subject, file_name, data) {
                score += hit.score;
                reasons.push(hit.to_string());
            }
        }
        self.grade(subject.to_string(), path, score, reasons)
    }

    pub fn scan_file(&self, path: &Path) -> Option<Finding> {
        if self.traps.iter().any(|t| t == path) {
            return None;
        }
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let subject = path.display().to_string();
        if meta.len() > MAX_CODE_BYTES {
            return match self.scanner.scan_file(path) {
                Ok(Verdict::Malicious { threat }) => {
                    self.grade(subject, Some(path), 100, vec![format!("matches malware signature {threat} (+100)")])
                }
                _ => None,
            };
        }
        let data = fs::read(path).ok()?;
        self.scan_blob(&subject, Some(path), &file_name(path), &data)
    }

    pub fn scan_files(&self, files: &[PathBuf]) -> Report {
        let findings = files.par_iter().filter_map(|f| self.scan_file(f)).collect();
        Report { files_scanned: files.len(), findings, ..Default::default() }
    }

    pub fn project_files(&self, root: &Path) -> Vec<PathBuf> {
        WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !(e.file_type().is_dir() && skip_dir(e.path())) && !self.scanner.is_excluded(e.path()))
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect()
    }

    pub fn scan_project(&self, root: &Path) -> Report {
        let files = self.project_files(root);
        let mut report = self.scan_files(&files);
        report.merge(self.audit_files(&files));
        report.sort();
        report
    }

    pub fn audit_files(&self, files: &[PathBuf]) -> Report {
        let mut all = BTreeSet::new();
        let mut direct = BTreeSet::new();
        for f in files {
            let name = file_name(f);
            if in_dependency_dir(f) || !deps::is_dependency_file(&name) {
                continue;
            }
            let Ok(text) = fs::read_to_string(f) else { continue };
            all.extend(deps::parse_lockfile(&name, &text));
            direct.extend(deps::parse_direct(&name, &text));
        }
        self.audit(&all.into_iter().collect::<Vec<_>>(), &direct.into_iter().collect::<Vec<_>>())
    }

    pub fn audit(&self, resolved: &[Dep], direct: &[Dep]) -> Report {
        let mut report = Report { deps_checked: resolved.len().max(direct.len()), ..Default::default() };
        let intel = self.intel.check(resolved);
        for (dep, reason) in intel.malicious {
            report.findings.push(Finding {
                subject: dep.to_string(),
                severity: Severity::Critical,
                score: 100,
                reasons: vec![reason],
                path: None,
            });
        }
        for (dep, advisories) in intel.vulnerable {
            report.vulnerable.push(Vulnerable { package: dep.to_string(), advisories });
        }
        report.notes.extend(intel.errors);
        report.findings.extend(typosquat::findings(direct, &self.squat));
        report.sort();
        report
    }
}

pub fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn skip_dir(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == ".git") || path.join("CACHEDIR.TAG").exists()
}

pub fn in_dependency_dir(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(n) => {
            let n = n.to_string_lossy();
            n == "node_modules" || n == "site-packages" || n == ".venv" || n == "venv"
        }
        _ => false,
    })
}
