use super::{Category, Confidence};
use anyhow::{Context, Result};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::sync::OnceLock;

const BUILTIN: &str = include_str!("rules.json");

#[derive(Debug, Deserialize)]
struct RawRules {
    version: u32,
    families: Vec<RawFamily>,
    hijack_hosts: Vec<RawHost>,
    good_search_hosts: Vec<String>,
    mainstream_names: Vec<String>,
    mainstream_publishers: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawFamily {
    id: String,
    name: String,
    category: Category,
    confidence: Confidence,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    publishers: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawHost {
    host: String,
    family: String,
}

#[derive(Debug)]
pub struct Family {
    pub id: String,
    pub name: String,
    pub category: Category,
    pub confidence: Confidence,
    names: Vec<Regex>,
    publishers: Vec<Regex>,
    paths: Vec<Regex>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Name,
    Publisher,
    Path,
}

#[derive(Debug)]
pub struct RuleHit<'a> {
    pub family: &'a Family,
    pub field: Field,
}

#[derive(Debug)]
pub struct Rules {
    pub version: u32,
    pub families: Vec<Family>,
    hijack_hosts: Vec<(String, String)>,
    good_search: Vec<Regex>,
    mainstream_names: Vec<Regex>,
    mainstream_publishers: Vec<Regex>,
}

fn compile(patterns: &[String]) -> Result<Vec<Regex>> {
    patterns
        .iter()
        .map(|p| RegexBuilder::new(p).case_insensitive(true).build().with_context(|| format!("bad PUP rule {p:?}")))
        .collect()
}

pub fn norm_path(path: &str) -> String {
    path.trim().trim_matches('"').replace('\\', "/").to_lowercase()
}

fn host_matches(host: &str, wanted: &str) -> bool {
    host == wanted || host.strip_suffix(wanted).is_some_and(|rest| rest.ends_with('.'))
}

impl Rules {
    pub fn builtin() -> &'static Rules {
        static RULES: OnceLock<Rules> = OnceLock::new();
        RULES.get_or_init(|| Rules::parse(BUILTIN).expect("built-in PUP rules are valid"))
    }

    pub fn parse(text: &str) -> Result<Rules> {
        let raw: RawRules = serde_json::from_str(text).context("parsing PUP rules")?;
        let mut families = Vec::with_capacity(raw.families.len());
        for f in raw.families {
            families.push(Family {
                names: compile(&f.names)?,
                publishers: compile(&f.publishers)?,
                paths: compile(&f.paths)?,
                id: f.id,
                name: f.name,
                category: f.category,
                confidence: f.confidence,
            });
        }
        Ok(Rules {
            version: raw.version,
            families,
            hijack_hosts: raw.hijack_hosts.into_iter().map(|h| (h.host.to_lowercase(), h.family)).collect(),
            good_search: compile(&raw.good_search_hosts)?,
            mainstream_names: compile(&raw.mainstream_names)?,
            mainstream_publishers: compile(&raw.mainstream_publishers)?,
        })
    }

    pub fn is_mainstream_name(&self, name: &str) -> bool {
        let name = name.trim();
        self.mainstream_names.iter().any(|r| r.is_match(name))
    }

    pub fn is_mainstream_publisher(&self, publisher: &str) -> bool {
        let p = publisher.trim();
        !p.is_empty() && self.mainstream_publishers.iter().any(|r| r.is_match(p))
    }

    pub fn match_program(&self, name: &str, publisher: &str, paths: &[String]) -> Option<RuleHit<'_>> {
        let name = name.trim();
        let publisher = publisher.trim();
        let paths: Vec<String> = paths.iter().map(|p| norm_path(p)).filter(|p| !p.is_empty()).collect();
        for family in &self.families {
            if family.names.iter().any(|r| r.is_match(name)) {
                return Some(RuleHit { family, field: Field::Name });
            }
            if !publisher.is_empty() && family.publishers.iter().any(|r| r.is_match(publisher)) {
                return Some(RuleHit { family, field: Field::Publisher });
            }
            if paths.iter().any(|p| family.paths.iter().any(|r| r.is_match(p))) {
                return Some(RuleHit { family, field: Field::Path });
            }
        }
        None
    }

    pub fn match_command(&self, command: &str) -> Option<&Family> {
        let text = norm_path(command);
        self.families.iter().find(|f| f.paths.iter().any(|r| r.is_match(&text)))
    }

    pub fn hijack_family(&self, host: &str) -> Option<&str> {
        let host = host.to_lowercase();
        self.hijack_hosts.iter().find(|(h, _)| host_matches(&host, h)).map(|(_, f)| f.as_str())
    }

    pub fn good_search_host(&self, host: &str) -> bool {
        let host = host.to_lowercase();
        self.good_search.iter().any(|r| r.is_match(&host))
    }

    pub fn hijack_in_text(&self, text: &str) -> Option<(String, &str)> {
        let lower = text.to_lowercase();
        for word in lower.split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '|' || c == ',') {
            if let Some(host) = host_of(word) {
                if let Some(f) = self.hijack_family(&host) {
                    return Some((host, f));
                }
            }
        }
        None
    }
}

pub fn host_of(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() || url.starts_with('{') {
        return None;
    }
    let rest = match url.find("://") {
        Some(i) => &url[i + 3..],
        None if url.contains('.') && !url.contains('\\') && !url.contains(' ') => url,
        None => return None,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = authority.split(':').next().unwrap_or("").trim_end_matches('.').to_lowercase();
    (host.contains('.') && !host.starts_with('{')).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> &'static Rules {
        Rules::builtin()
    }

    #[test]
    fn builtin_rules_compile() {
        let r = rules();
        assert!(r.families.len() >= 40);
        let mut ids: Vec<&str> = r.families.iter().map(|f| f.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), r.families.len(), "family ids must be unique");
    }

    #[test]
    fn known_pups_match() {
        let r = rules();
        let hit = r.match_program("Ask Toolbar", "APN, LLC", &[]).unwrap();
        assert_eq!(hit.family.id, "ask-toolbar");
        assert_eq!(hit.family.category, Category::Toolbar);
        assert_eq!(r.match_program("Reimage Repair", "", &[]).unwrap().family.category, Category::FakeOptimizer);
        assert_eq!(r.match_program("Mobogenie", "", &[]).unwrap().family.id, "mobogenie");
        assert_eq!(r.match_program("Segurazo", "", &[]).unwrap().family.category, Category::Scareware);
        assert_eq!(r.match_program("Search Protect", "", &[]).unwrap().family.category, Category::BrowserHijacker);
        let by_publisher = r.match_program("Some Helper", "Mindspark Interactive Network", &[]).unwrap();
        assert_eq!(by_publisher.field, Field::Publisher);
        let by_path = r.match_program("Updater", "", &[r"C:\Users\x\AppData\Local\KuaiZip\kz.exe".into()]).unwrap();
        assert_eq!((by_path.family.id.as_str(), by_path.field), ("kuaizip", Field::Path));
    }

    #[test]
    fn mainstream_software_never_matches() {
        let r = rules();
        let cases = [
            ("Google Chrome", "Google LLC", r"C:\Program Files\Google\Chrome\Application"),
            ("VLC media player", "VideoLAN", r"C:\Program Files\VideoLAN\VLC"),
            ("7-Zip 24.08 (x64)", "Igor Pavlov", r"C:\Program Files\7-Zip"),
            ("Mozilla Firefox (x64 en-US)", "Mozilla", r"C:\Program Files\Mozilla Firefox"),
            ("Microsoft Edge", "Microsoft Corporation", r"C:\Program Files (x86)\Microsoft\Edge\Application"),
            ("Notepad++ (64-bit x64)", "Notepad++ Team", r"C:\Program Files\Notepad++"),
            ("Steam", "Valve Corporation", r"C:\Program Files (x86)\Steam"),
            ("Riot Vanguard", "Riot Games, Inc.", r"C:\Program Files\Riot Vanguard"),
            ("Babylon", "Babylon Ltd.", r"C:\Program Files\Babylon\Babylon-Pro"),
            ("Ask Me Anything Notes", "Indie Dev", r"C:\Program Files\AMA"),
            ("Delta Chat", "merlinux GmbH", r"C:\Users\x\AppData\Local\Programs\deltachat-desktop"),
            ("Conductor", "Conductor Inc", r"C:\Program Files\Conductor"),
        ];
        for (name, publisher, dir) in cases {
            assert!(r.match_program(name, publisher, &[dir.to_string()]).is_none(), "{name} must not be flagged");
        }
        assert!(r.is_mainstream_name("Google Chrome"));
        assert!(r.is_mainstream_name("VLC media player"));
        assert!(r.is_mainstream_name("7-Zip 24.08 (x64)"));
        assert!(r.is_mainstream_publisher("Google LLC"));
        assert!(!r.is_mainstream_publisher(""));
        assert!(!r.is_mainstream_name("Reimage Repair"));
    }

    #[test]
    fn hosts_are_classified() {
        let r = rules();
        assert_eq!(
            host_of("https://search.conduit.com/Results.aspx?q={searchTerms}").as_deref(),
            Some("search.conduit.com")
        );
        assert_eq!(host_of("{google:baseURL}search?q={searchTerms}"), None);
        assert_eq!(host_of("www.trovi.com/?q=1").as_deref(), Some("www.trovi.com"));
        assert_eq!(r.hijack_family("www.trovi.com"), Some("Trovi"));
        assert_eq!(r.hijack_family("isearch.omiga-plus.com"), Some("ELEX"));
        assert_eq!(r.hijack_family("notv9.com"), None);
        assert!(r.good_search_host("www.google.co.in"));
        assert!(r.good_search_host("www.bing.com"));
        assert!(r.good_search_host("in.search.yahoo.com"));
        assert!(r.good_search_host("duckduckgo.com"));
        assert!(!r.good_search_host("search.conduit.com"));
        assert!(!r.good_search_host("google.evil.example"));
        assert_eq!(
            r.hijack_in_text("\"C:\\Program Files\\Google\\Chrome\\chrome.exe\" http://www.istartsurf.com/?type=hp")
                .unwrap()
                .1,
            "ELEX"
        );
    }
}
