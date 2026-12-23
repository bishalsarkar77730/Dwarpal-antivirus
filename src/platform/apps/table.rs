use super::version::{below_fix, Version};
use serde::Deserialize;
use std::sync::OnceLock;

const BUILTIN: &str = include_str!("vulnerable.json");
pub const BROWSER_MAJORS_BEHIND: u64 = 2;

#[derive(Debug, Clone, Deserialize)]
pub struct Table {
    pub reviewed: String,
    pub apps: Vec<Entry>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(rename = "match")]
    pub patterns: Vec<String>,
    pub exclude: Vec<String>,
    pub winget: Vec<String>,
    pub url: String,
    pub vulns: Vec<Vuln>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Vuln {
    pub cves: Vec<String>,
    pub fixed: Vec<String>,
    pub risk: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub cves: Vec<String>,
    pub fixed: String,
    pub risk: String,
}

pub fn builtin() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| serde_json::from_str(BUILTIN).expect("the built-in vulnerable app table is valid JSON"))
}

fn starts_word(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|rest| rest.chars().next().is_none_or(|c| !c.is_alphanumeric()))
}

impl Entry {
    pub fn browser(&self) -> bool {
        self.kind == "browser"
    }

    pub fn matches_name(&self, name: &str) -> bool {
        let lower = name.trim().trim_end_matches('\u{2026}').to_lowercase();
        if self.exclude.iter().any(|x| lower.contains(x.as_str())) {
            return false;
        }
        self.patterns.iter().any(|p| starts_word(&lower, p))
    }

    pub fn matches_id(&self, id: &str) -> bool {
        self.winget.iter().any(|w| {
            id.eq_ignore_ascii_case(w)
                || (id.get(..w.len()).is_some_and(|head| head.eq_ignore_ascii_case(w))
                    && id.as_bytes().get(w.len()) == Some(&b'.'))
        })
    }

    pub fn matches(&self, name: &str, id: Option<&str>) -> bool {
        let lower = name.to_lowercase();
        if self.exclude.iter().any(|x| lower.contains(x.as_str())) {
            return false;
        }
        id.is_some_and(|i| self.matches_id(i)) || self.matches_name(name)
    }

    pub fn check(&self, installed: &str) -> Option<Verdict> {
        let have = Version::parse(installed)?;
        let mut cves = Vec::new();
        let mut risks = Vec::new();
        let mut fixed: Option<(Version, String)> = None;
        for v in &self.vulns {
            let floors: Vec<(Version, &String)> =
                v.fixed.iter().filter_map(|f| Version::parse(f).map(|p| (p, f))).collect();
            let plain: Vec<Version> = floors.iter().map(|(p, _)| p.clone()).collect();
            if plain.is_empty() || !below_fix(&have, &plain) {
                continue;
            }
            cves.extend(v.cves.iter().cloned());
            risks.push(v.risk.clone());
            let same = floors.iter().filter(|(p, _)| p.major() == have.major()).max_by(|a, b| a.0.cmp(&b.0));
            let target = same.or_else(|| floors.iter().max_by(|a, b| a.0.cmp(&b.0)));
            if let Some((p, text)) = target {
                if fixed.as_ref().is_none_or(|(f, _)| p > f) {
                    fixed = Some((p.clone(), (*text).clone()));
                }
            }
        }
        let (_, fixed) = fixed?;
        Some(Verdict { cves, fixed, risk: risks.last().cloned().unwrap_or_default() })
    }

    pub fn check_browser(&self, installed: &str, available: &str) -> Option<Verdict> {
        let have = Version::parse(installed)?;
        let latest = Version::parse(available)?;
        if latest.major() < have.major() + BROWSER_MAJORS_BEHIND {
            return None;
        }
        let risk = self.vulns.first().map(|v| v.risk.clone()).unwrap_or_default();
        Some(Verdict { cves: Vec::new(), fixed: available.trim().to_string(), risk })
    }
}

impl Table {
    pub fn find(&self, name: &str, id: Option<&str>) -> Option<&Entry> {
        self.apps.iter().find(|e| e.matches(name, id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> &'static Entry {
        builtin().apps.iter().find(|e| e.id == id).unwrap()
    }

    #[test]
    fn the_builtin_table_is_well_formed() {
        let t = builtin();
        assert!(t.apps.len() >= 12);
        for e in &t.apps {
            assert!(!e.name.is_empty() && !e.patterns.is_empty(), "{}", e.id);
            assert!(e.url.starts_with("https://"), "{}", e.id);
            assert!(e.patterns.iter().chain(&e.exclude).all(|p| p == &p.to_lowercase()), "{}", e.id);
            assert!(!e.vulns.is_empty(), "{}", e.id);
            for v in &e.vulns {
                assert!(!v.risk.is_empty(), "{}", e.id);
                assert!(v.cves.iter().all(|c| c.starts_with("CVE-")), "{}", e.id);
                assert!(v.fixed.iter().all(|f| Version::parse(f).is_some()), "{}", e.id);
                assert!(e.browser() || !v.fixed.is_empty(), "{}", e.id);
            }
        }
    }

    #[test]
    fn names_match_on_word_boundaries() {
        let t = builtin();
        assert_eq!(t.find("WinRAR 7.20 (64-bit)", None).map(|e| e.id.as_str()), Some("winrar"));
        assert_eq!(t.find("7-Zip 24.08 (x64)", None).map(|e| e.id.as_str()), Some("7zip"));
        assert_eq!(t.find("7-Zip 9.20 (x64 edition)", None).map(|e| e.id.as_str()), Some("7zip"));
        assert_eq!(t.find("PuTTY release 0.80 (64-bit)", None).map(|e| e.id.as_str()), Some("putty"));
        assert_eq!(t.find("Zoom Workplace", None).map(|e| e.id.as_str()), Some("zoom"));
        assert_eq!(t.find("Git", None).map(|e| e.id.as_str()), Some("git"));
        assert_eq!(t.find("Java 8 Update 441 (64-bit)", None).map(|e| e.id.as_str()), Some("java8"));
        assert!(t.find("ZoomIt", None).is_none());
        assert!(t.find("Zoom Outlook Plugin", None).is_none());
        assert!(t.find("GitHub Desktop", None).is_none());
        assert!(t.find("Git LFS version 3.4.0", None).is_none());
        assert!(t.find("Microsoft Edge WebView2 Runtime", None).is_none());
        assert!(t.find("Google Chrome Canary", Some("Google.Chrome.Canary")).is_none());
        assert!(t.find("KeePass Password Safe 1.42", None).is_none());
        assert!(t.find("Java(TM) SE Development Kit 26.0.1 (64-bit)", None).is_none());
        assert_eq!(
            t.find("Mozilla Firefox (x64 de)", Some("Mozilla.Firefox.de")).map(|e| e.id.as_str()),
            Some("firefox")
        );
        assert_eq!(t.find("Some truncated na\u{2026}", Some("7zip.7zip")).map(|e| e.id.as_str()), Some("7zip"));
    }

    #[test]
    fn known_vulnerable_versions_are_flagged() {
        let rar = entry("winrar");
        let v = rar.check("6.22.0").unwrap();
        assert!(v.cves.contains(&"CVE-2023-38831".to_string()) && v.cves.contains(&"CVE-2025-8088".to_string()));
        assert_eq!(v.fixed, "7.13");
        assert_eq!(rar.check("7.12.0").unwrap().cves, vec!["CVE-2025-8088"]);
        assert!(rar.check("7.13.0").is_none());
        assert!(rar.check("7.20.0").is_none());
        let zip = entry("7zip");
        assert_eq!(zip.check("24.08").unwrap().cves, vec!["CVE-2025-0411", "CVE-2025-11001", "CVE-2025-11002"]);
        assert_eq!(zip.check("24.09").unwrap().fixed, "25.00");
        assert!(zip.check("25.01").is_none());
        assert!(entry("vlc").check("3.0.20").is_some());
        assert!(entry("vlc").check("3.0.21.0").is_none());
        assert!(entry("notepad-plus-plus").check("8.8.1 (64-bit)").is_some());
        assert!(entry("notepad-plus-plus").check("8.8.2 (64-bit)").is_none());
        assert_eq!(entry("putty").check("0.80.0.0").unwrap().cves, vec!["CVE-2024-31497"]);
        assert!(entry("putty").check("0.81.0.0").is_none());
        let any = entry("anydesk");
        assert_eq!(any.check("8.0.6").unwrap().fixed, "8.0.8");
        assert_eq!(any.check("7.0.14").unwrap().fixed, "7.0.15");
        assert!(any.check("ad 9.7.15").is_none());
        assert!(entry("java8").check("8.0.4510.10").is_some());
        assert!(entry("java8").check("8.0.4610.11").is_none());
        assert!(entry("teamviewer").check("15.40.8").is_some());
        assert!(entry("teamviewer").check("15.60.3").is_none());
        assert!(entry("acrobat-reader").check("23.003.20284").is_some());
        assert!(entry("acrobat-reader").check("24.005.20320").is_none());
        assert!(entry("zoom").check("5.16.2 (23457)").is_some());
        assert!(entry("zoom").check("6.4.0").is_none());
        assert!(entry("chrome").check("100.0").is_none());
        assert!(entry("vlc").check("Unknown").is_none());
    }

    #[test]
    fn browsers_need_to_be_two_majors_behind() {
        let chrome = entry("chrome");
        assert!(chrome.check_browser("131.0.6778.86", "131.0.6778.140").is_none());
        assert!(chrome.check_browser("130.0.1", "131.0.6778.86").is_none());
        assert_eq!(chrome.check_browser("128.0.6613.120", "131.0.6778.86").unwrap().fixed, "131.0.6778.86");
        assert!(chrome.check_browser("x", "131").is_none());
    }
}
