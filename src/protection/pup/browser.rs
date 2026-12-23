use super::rules::{host_of, Rules};
use super::Confidence;
use crate::platform::safepath::{self, Area};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct BrowserDef {
    pub key: &'static str,
    pub name: &'static str,
    rel: &'static str,
    roaming: bool,
    single: bool,
    pub process: &'static str,
}

pub const BROWSERS: &[BrowserDef] = &[
    BrowserDef {
        key: "chrome",
        name: "Google Chrome",
        rel: r"Google\Chrome\User Data",
        roaming: false,
        single: false,
        process: "chrome.exe",
    },
    BrowserDef {
        key: "edge",
        name: "Microsoft Edge",
        rel: r"Microsoft\Edge\User Data",
        roaming: false,
        single: false,
        process: "msedge.exe",
    },
    BrowserDef {
        key: "brave",
        name: "Brave",
        rel: r"BraveSoftware\Brave-Browser\User Data",
        roaming: false,
        single: false,
        process: "brave.exe",
    },
    BrowserDef {
        key: "vivaldi",
        name: "Vivaldi",
        rel: r"Vivaldi\User Data",
        roaming: false,
        single: false,
        process: "vivaldi.exe",
    },
    BrowserDef {
        key: "opera",
        name: "Opera",
        rel: r"Opera Software\Opera Stable",
        roaming: true,
        single: true,
        process: "opera.exe",
    },
    BrowserDef {
        key: "opera-gx",
        name: "Opera GX",
        rel: r"Opera Software\Opera GX Stable",
        roaming: true,
        single: true,
        process: "opera.exe",
    },
    BrowserDef {
        key: "firefox",
        name: "Mozilla Firefox",
        rel: r"Mozilla\Firefox\Profiles",
        roaming: true,
        single: false,
        process: "firefox.exe",
    },
];

const FIREFOX_KEYS: &[&str] = &[
    "browser.startup.homepage",
    "browser.newtab.url",
    "keyword.url",
    "browser.search.defaulturl",
    "browser.search.selectedengine",
    "browser.search.defaultenginename",
];

#[derive(Debug, Clone, Default)]
pub struct Roots {
    pub local: Option<PathBuf>,
    pub roaming: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserFinding {
    pub browser: String,
    pub browser_name: String,
    pub profile: String,
    pub prefs: PathBuf,
    pub search: Option<String>,
    pub homepage: Option<String>,
    pub startup: Vec<String>,
    #[serde(skip)]
    pub confidence: Confidence,
    #[serde(skip)]
    pub family: Option<String>,
    #[serde(skip)]
    pub reasons: Vec<String>,
}

pub fn find(key: &str) -> Option<&'static BrowserDef> {
    let k = key.trim().to_lowercase().replace([' ', '_'], "-");
    BROWSERS.iter().find(|b| b.key == k || b.name.to_lowercase().replace(' ', "-") == k)
}

fn base(def: &BrowserDef, roots: &Roots) -> Option<PathBuf> {
    let root = if def.roaming { roots.roaming.as_ref() } else { roots.local.as_ref() }?;
    Some(root.join(def.rel))
}

fn profiles(def: &BrowserDef, roots: &Roots) -> Vec<(String, PathBuf)> {
    let Some(dir) = base(def, roots) else { return vec![] };
    if def.single {
        let p = dir.join("Preferences");
        return if p.is_file() { vec![("Default".into(), p)] } else { vec![] };
    }
    let Ok(entries) = fs::read_dir(&dir) else { return vec![] };
    let mut out: Vec<(String, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if def.key == "firefox" {
                let prefs = e.path().join("prefs.js");
                return prefs.is_file().then_some((name, prefs));
            }
            let wanted = name == "Default" || name.starts_with("Profile ");
            let prefs = e.path().join("Preferences");
            (wanted && prefs.is_file()).then_some((name, prefs))
        })
        .collect();
    out.sort();
    out
}

fn search_url(v: &Value) -> Option<String> {
    ["/default_search_provider_data/template_url_data/url", "/default_search_provider/search_url"]
        .iter()
        .find_map(|p| v.pointer(p).and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

fn startup_urls(v: &Value) -> Vec<String> {
    if v.pointer("/session/restore_on_startup").and_then(Value::as_i64) != Some(4) {
        return vec![];
    }
    v.pointer("/session/startup_urls")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

#[derive(Debug, Clone, Default)]
pub struct Inspection {
    pub search: Option<String>,
    pub homepage: Option<String>,
    pub startup: Vec<String>,
    pub confidence: Confidence,
    pub family: Option<String>,
    pub reasons: Vec<String>,
}

pub fn inspect_chromium(v: &Value, rules: &Rules) -> Option<Inspection> {
    let mut reasons = Vec::new();
    let mut confidence = Confidence::Low;
    let mut family: Option<String> = None;
    let mut bad_search = None;
    if let Some(url) = search_url(v) {
        if let Some(host) = host_of(&url) {
            let lower = url.to_lowercase();
            if let Some(f) = rules.hijack_family(&host) {
                reasons.push(format!("search engine set to {host} ({f} hijacker)"));
                confidence = Confidence::High;
                family = Some(f.to_string());
                bad_search = Some(url);
            } else if host.ends_with("yahoo.com") && (lower.contains("hspart=") || lower.contains("/yhs/")) {
                reasons.push(format!(
                    "search engine set to a partner-tagged Yahoo address ({host}), typical of bundled installers"
                ));
                confidence = confidence.max(Confidence::Medium);
                bad_search = Some(url);
            } else if !rules.good_search_host(&host) {
                reasons.push(format!("search engine set to an unrecognised site ({host})"));
                bad_search = Some(url);
            }
        }
    }
    let mut bad_home = None;
    if let Some(home) = v.get("homepage").and_then(Value::as_str) {
        if let Some((host, f)) = host_of(home).and_then(|h| rules.hijack_family(&h).map(|f| (h.clone(), f.to_string())))
        {
            reasons.push(format!("home page set to {host} ({f} hijacker)"));
            confidence = Confidence::High;
            family.get_or_insert(f);
            bad_home = Some(home.to_string());
        }
    }
    let mut bad_startup = Vec::new();
    for url in startup_urls(v) {
        if let Some((host, f)) = host_of(&url).and_then(|h| rules.hijack_family(&h).map(|f| (h.clone(), f.to_string())))
        {
            reasons.push(format!("opens {host} on startup ({f} hijacker)"));
            confidence = Confidence::High;
            family.get_or_insert(f);
            bad_startup.push(url);
        }
    }
    if reasons.is_empty() {
        return None;
    }
    Some(Inspection { search: bad_search, homepage: bad_home, startup: bad_startup, confidence, family, reasons })
}

fn firefox_prefs(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("user_pref(") else { continue };
        let rest = rest.trim_end().trim_end_matches(';').trim_end().trim_end_matches(')');
        let Some((key, value)) = rest.split_once(',') else { continue };
        let key = key.trim().trim_matches('"').to_string();
        let value = value.trim().trim_matches('"').replace("\\\\", "\\");
        out.push((key, value));
    }
    out
}

fn firefox_hijacks(text: &str, rules: &Rules) -> Vec<(String, String, String, String)> {
    firefox_prefs(text)
        .into_iter()
        .filter(|(k, _)| FIREFOX_KEYS.contains(&k.to_lowercase().as_str()))
        .filter_map(|(k, v)| rules.hijack_in_text(&v).map(|(host, f)| (k, v, host, f.to_string())))
        .collect()
}

fn inspect_firefox(profile_dir: &Path, rules: &Rules) -> Option<Inspection> {
    let mut reasons = Vec::new();
    let mut family = None;
    let mut search = None;
    let mut home = None;
    for file in ["prefs.js", "user.js"] {
        let Ok(text) = fs::read_to_string(profile_dir.join(file)) else { continue };
        for (key, value, host, f) in firefox_hijacks(&text, rules) {
            reasons.push(format!("{key} points to {host} ({f} hijacker)"));
            family.get_or_insert(f);
            if key.to_lowercase().contains("homepage") || key.to_lowercase().contains("newtab") {
                home = Some(value);
            } else {
                search = Some(value);
            }
        }
    }
    (!reasons.is_empty()).then_some(Inspection {
        search,
        homepage: home,
        startup: vec![],
        confidence: Confidence::High,
        family,
        reasons,
    })
}

pub fn scan(roots: &Roots, rules: &Rules, only: Option<&BrowserDef>) -> Vec<BrowserFinding> {
    let mut out = Vec::new();
    for def in BROWSERS.iter().filter(|d| only.is_none_or(|o| o.key == d.key)) {
        for (profile, prefs) in profiles(def, roots) {
            let found = if def.key == "firefox" {
                inspect_firefox(&prefs.parent().map(Path::to_path_buf).unwrap_or_default(), rules)
            } else {
                fs::read_to_string(&prefs)
                    .ok()
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .and_then(|v| inspect_chromium(&v, rules))
            };
            if let Some(i) = found {
                out.push(BrowserFinding {
                    browser: def.key.into(),
                    browser_name: def.name.into(),
                    profile,
                    prefs,
                    search: i.search,
                    homepage: i.homepage,
                    startup: i.startup,
                    confidence: i.confidence,
                    family: i.family,
                    reasons: i.reasons,
                });
            }
        }
    }
    out
}

pub fn reset_chromium(v: &mut Value, f: &BrowserFinding) -> Vec<String> {
    let mut changes = Vec::new();
    let Some(obj) = v.as_object_mut() else { return changes };
    if f.search.is_some() {
        let mut removed = obj.remove("default_search_provider_data").is_some();
        removed |= obj.remove("default_search_provider").is_some();
        if removed {
            changes.push("search engine reset to the browser default".into());
        }
    }
    if f.homepage.is_some() {
        obj.remove("homepage");
        obj.insert("homepage_is_newtabpage".into(), Value::Bool(true));
        changes.push("home page reset to the new tab page".into());
    }
    if !f.startup.is_empty() {
        if let Some(session) = obj.get_mut("session").and_then(Value::as_object_mut) {
            session.insert("restore_on_startup".into(), Value::from(5));
            session.remove("startup_urls");
            changes.push("startup pages reset to the new tab page".into());
        }
    }
    changes
}

pub fn reset_firefox_text(text: &str, rules: &Rules) -> (String, usize) {
    let mut removed = 0;
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            let bad = !firefox_hijacks(line, rules).is_empty();
            removed += usize::from(bad);
            !bad
        })
        .collect();
    let mut out = kept.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    (out, removed)
}

fn slug(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect()
}

fn backup(backup_dir: &Path, def: &BrowserDef, profile: &str, file: &Path) -> Result<PathBuf> {
    fs::create_dir_all(backup_dir)?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "Preferences".into());
    let dest = backup_dir.join(format!("{}-{}-{stamp}-{name}", def.key, slug(profile)));
    let data =
        crate::platform::safepath::read_no_follow(file).with_context(|| format!("backing up {}", file.display()))?;
    fs::write(&dest, data).with_context(|| format!("backing up {}", file.display()))?;
    Ok(dest)
}

#[derive(Debug, Clone, Serialize)]
pub struct ResetChange {
    pub profile: String,
    pub file: PathBuf,
    pub backup: PathBuf,
    pub changes: Vec<String>,
}

pub fn reset(
    def: &BrowserDef,
    roots: &Roots,
    rules: &Rules,
    running: &HashSet<String>,
    backup_dir: &Path,
) -> Result<Vec<ResetChange>> {
    if running.contains(def.process) {
        bail!(
            "{} is running. Close every {} window (and any background or startup-boost copy) and try again; it would overwrite the reset when it exits.",
            def.name,
            def.name
        );
    }
    let mut out = Vec::new();
    for f in scan(roots, rules, Some(def)) {
        if def.key == "firefox" {
            let dir = f.prefs.parent().map(Path::to_path_buf).unwrap_or_default();
            for file in ["prefs.js", "user.js"] {
                let path = dir.join(file);
                let Ok(text) = fs::read_to_string(&path) else { continue };
                let (cleaned, removed) = reset_firefox_text(&text, rules);
                if removed == 0 {
                    continue;
                }
                let saved = backup(backup_dir, def, &f.profile, &path)?;
                safepath::write_atomic(&path, cleaned.as_bytes(), Area::UserData)?;
                out.push(ResetChange {
                    profile: f.profile.clone(),
                    file: path,
                    backup: saved,
                    changes: vec![format!("removed {removed} hijacked setting(s)")],
                });
            }
            continue;
        }
        let text = fs::read_to_string(&f.prefs).with_context(|| format!("reading {}", f.prefs.display()))?;
        let mut v: Value = serde_json::from_str(&text).with_context(|| format!("parsing {}", f.prefs.display()))?;
        let saved = backup(backup_dir, def, &f.profile, &f.prefs)?;
        let changes = reset_chromium(&mut v, &f);
        if changes.is_empty() {
            let _ = fs::remove_file(&saved);
            continue;
        }
        safepath::write_atomic(&f.prefs, serde_json::to_string(&v)?.as_bytes(), Area::UserData)?;
        out.push(ResetChange { profile: f.profile.clone(), file: f.prefs.clone(), backup: saved, changes });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn hijacked_chrome(root: &Path) -> PathBuf {
        let profile = root.join(r"Google\Chrome\User Data\Default");
        fs::create_dir_all(&profile).unwrap();
        let prefs = profile.join("Preferences");
        let v = json!({
            "default_search_provider_data": { "template_url_data": { "url": "http://search.conduit.com/Results.aspx?q={searchTerms}", "short_name": "Search" } },
            "homepage": "http://www.istartsurf.com/?type=hp",
            "homepage_is_newtabpage": false,
            "session": { "restore_on_startup": 4, "startup_urls": ["http://www.istartsurf.com/"] },
            "download": { "default_directory": "D:\\Dl" }
        });
        fs::write(&prefs, v.to_string()).unwrap();
        prefs
    }

    #[test]
    fn detects_a_hijacked_chromium_profile() {
        let dir = tempfile::tempdir().unwrap();
        hijacked_chrome(dir.path());
        let clean = dir.path().join(r"Google\Chrome\User Data\Profile 1");
        fs::create_dir_all(&clean).unwrap();
        let v = json!({ "default_search_provider_data": { "template_url_data": { "url": "{google:baseURL}search?q={searchTerms}" } }, "homepage": "https://example.org/" });
        fs::write(clean.join("Preferences"), v.to_string()).unwrap();
        let roots = Roots { local: Some(dir.path().to_path_buf()), roaming: None };
        let found = scan(&roots, Rules::builtin(), None);
        assert_eq!(found.len(), 1, "{found:?}");
        let f = &found[0];
        assert_eq!((f.browser.as_str(), f.profile.as_str()), ("chrome", "Default"));
        assert_eq!(f.confidence, Confidence::High);
        assert_eq!(f.family.as_deref(), Some("Conduit"));
        assert!(f.homepage.is_some());
        assert_eq!(f.startup.len(), 1);
        assert_eq!(f.reasons.len(), 3);
    }

    #[test]
    fn unknown_and_partner_search_engines_are_lower_confidence() {
        let rules = Rules::builtin();
        let v = json!({ "default_search_provider_data": { "template_url_data": { "url": "https://search.yahoo.com/yhs/search?hspart=iry&p={searchTerms}" } } });
        assert_eq!(inspect_chromium(&v, rules).unwrap().confidence, Confidence::Medium);
        let v = json!({ "default_search_provider_data": { "template_url_data": { "url": "https://find.example.net/?q={searchTerms}" } } });
        assert_eq!(inspect_chromium(&v, rules).unwrap().confidence, Confidence::Low);
        let v = json!({ "default_search_provider_data": { "template_url_data": { "url": "https://duckduckgo.com/?q={searchTerms}" } } });
        assert!(inspect_chromium(&v, rules).is_none());
    }

    #[test]
    fn reset_backs_up_and_refuses_while_running() {
        let dir = tempfile::tempdir().unwrap();
        let prefs = hijacked_chrome(dir.path());
        let before = fs::read_to_string(&prefs).unwrap();
        let roots = Roots { local: Some(dir.path().to_path_buf()), roaming: None };
        let def = find("chrome").unwrap();
        let backups = dir.path().join("backups");
        let running: HashSet<String> = ["chrome.exe".to_string()].into();
        assert!(reset(def, &roots, Rules::builtin(), &running, &backups).is_err());
        assert_eq!(fs::read_to_string(&prefs).unwrap(), before);

        let done = reset(def, &roots, Rules::builtin(), &HashSet::new(), &backups).unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!(fs::read_to_string(&done[0].backup).unwrap(), before);
        let v: Value = serde_json::from_str(&fs::read_to_string(&prefs).unwrap()).unwrap();
        assert!(v.get("default_search_provider_data").is_none());
        assert!(v.get("homepage").is_none());
        assert_eq!(v["homepage_is_newtabpage"], true);
        assert_eq!(v["session"]["restore_on_startup"], 5);
        assert_eq!(v["download"]["default_directory"], "D:\\Dl");
        assert!(scan(&roots, Rules::builtin(), Some(def)).is_empty());
    }

    #[test]
    fn firefox_homepage_hijack_is_found_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join(r"Mozilla\Firefox\Profiles\abc.default-release");
        fs::create_dir_all(&profile).unwrap();
        let text = "user_pref(\"browser.startup.homepage\", \"http://www.mystartsearch.com/?type=hp\");\nuser_pref(\"browser.download.dir\", \"D:\\\\Dl\");\n";
        fs::write(profile.join("prefs.js"), text).unwrap();
        let roots = Roots { local: None, roaming: Some(dir.path().to_path_buf()) };
        let found = scan(&roots, Rules::builtin(), None);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].browser, "firefox");
        let done =
            reset(find("firefox").unwrap(), &roots, Rules::builtin(), &HashSet::new(), &dir.path().join("b")).unwrap();
        assert_eq!(done.len(), 1);
        let after = fs::read_to_string(profile.join("prefs.js")).unwrap();
        assert!(!after.contains("mystartsearch"));
        assert!(after.contains("browser.download.dir"));
    }
}
