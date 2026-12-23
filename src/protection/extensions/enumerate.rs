use super::{Extension, Family, Source};
use crate::platform::service::ServiceConfig;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct Locations {
    pub local: Option<PathBuf>,
    pub roaming: Option<PathBuf>,
    pub home: Option<PathBuf>,
}

impl Locations {
    pub fn current() -> Self {
        Self { local: dirs::data_local_dir(), roaming: dirs::config_dir(), home: dirs::home_dir() }
    }

    pub fn for_user(user: &ServiceConfig) -> Self {
        if !user.is_captured() {
            return Self::current();
        }
        Self { local: user.local_app_data(), roaming: user.roaming_app_data(), home: user.profile() }
    }

    pub fn under(profile: &Path) -> Self {
        Self {
            local: Some(profile.join("AppData").join("Local")),
            roaming: Some(profile.join("AppData").join("Roaming")),
            home: Some(profile.to_path_buf()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    Local,
    Roaming,
}

#[derive(Debug)]
pub struct ChromiumApp {
    pub name: &'static str,
    base: Base,
    rel: &'static str,
    pub exe: &'static str,
}

const fn chromium(name: &'static str, base: Base, rel: &'static str, exe: &'static str) -> ChromiumApp {
    ChromiumApp { name, base, rel, exe }
}

pub const CHROMIUM: &[ChromiumApp] = &[
    chromium("Google Chrome", Base::Local, r"Google\Chrome\User Data", "chrome.exe"),
    chromium("Google Chrome Beta", Base::Local, r"Google\Chrome Beta\User Data", "chrome.exe"),
    chromium("Google Chrome Dev", Base::Local, r"Google\Chrome Dev\User Data", "chrome.exe"),
    chromium("Google Chrome Canary", Base::Local, r"Google\Chrome SxS\User Data", "chrome.exe"),
    chromium("Chromium", Base::Local, r"Chromium\User Data", "chrome.exe"),
    chromium("Microsoft Edge", Base::Local, r"Microsoft\Edge\User Data", "msedge.exe"),
    chromium("Microsoft Edge Beta", Base::Local, r"Microsoft\Edge Beta\User Data", "msedge.exe"),
    chromium("Microsoft Edge Dev", Base::Local, r"Microsoft\Edge Dev\User Data", "msedge.exe"),
    chromium("Brave", Base::Local, r"BraveSoftware\Brave-Browser\User Data", "brave.exe"),
    chromium("Vivaldi", Base::Local, r"Vivaldi\User Data", "vivaldi.exe"),
    chromium("Opera", Base::Roaming, r"Opera Software\Opera Stable", "opera.exe"),
    chromium("Opera GX", Base::Roaming, r"Opera Software\Opera GX Stable", "opera.exe"),
];

pub const EDITORS: &[(&str, &str, &str)] = &[
    ("VS Code", ".vscode", "code.exe"),
    ("VS Code Insiders", ".vscode-insiders", "code - insiders.exe"),
    ("Cursor", ".cursor", "cursor.exe"),
    ("VSCodium", ".vscode-oss", "vscodium.exe"),
    ("Windsurf", ".windsurf", "windsurf.exe"),
];

pub const FIREFOX_EXE: &str = "firefox.exe";

const STORE_UPDATE_URLS: &[&str] = &[
    "clients2.google.com/service/update2/crx",
    "edge.microsoft.com/extensionwebstorebase/v1/crx",
    "extension-updates.opera.com/api/omaha/update",
];

const LOC_INTERNAL: i64 = 1;
const LOC_EXTERNAL_PREF: i64 = 2;
const LOC_EXTERNAL_REGISTRY: i64 = 3;
const LOC_UNPACKED: i64 = 4;
const LOC_COMPONENT: i64 = 5;
const LOC_EXTERNAL_PREF_DOWNLOAD: i64 = 6;
const LOC_EXTERNAL_POLICY_DOWNLOAD: i64 = 7;
const LOC_COMMAND_LINE: i64 = 8;
const LOC_EXTERNAL_POLICY: i64 = 9;
const LOC_EXTERNAL_COMPONENT: i64 = 10;

pub fn exe_for(app: &str) -> Option<&'static str> {
    if app == "Firefox" {
        return Some(FIREFOX_EXE);
    }
    CHROMIUM.iter().find(|c| c.name == app).map(|c| c.exe).or_else(|| EDITORS.iter().find(|e| e.0 == app).map(|e| e.2))
}

pub fn all(loc: &Locations) -> Vec<Extension> {
    let mut out = Vec::new();
    for app in CHROMIUM {
        let base = match app.base {
            Base::Local => loc.local.as_ref(),
            Base::Roaming => loc.roaming.as_ref(),
        };
        if let Some(base) = base {
            out.extend(chromium_app(app.name, &base.join(app.rel)));
        }
    }
    if let Some(roaming) = &loc.roaming {
        out.extend(firefox(&roaming.join("Mozilla").join("Firefox").join("Profiles")));
    }
    if let Some(home) = &loc.home {
        for (name, dir, _) in EDITORS {
            out.extend(editor(name, &home.join(dir).join("extensions")));
        }
    }
    out
}

pub fn is_chrome_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

fn read_value(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    serde_json::from_str(text).ok()
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

pub fn chromium_profiles(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if root.join("Extensions").is_dir() || root.join("Preferences").is_file() {
        out.push(root.to_path_buf());
    }
    if let Ok(entries) = fs::read_dir(root) {
        for e in entries.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "System Profile" || !p.is_dir() {
                continue;
            }
            if p.join("Extensions").is_dir() || p.join("Preferences").is_file() {
                out.push(p);
            }
        }
    }
    out
}

#[derive(Debug, Default, Clone)]
pub struct PrefEntry {
    pub location: Option<i64>,
    pub from_store: Option<bool>,
    pub enabled: Option<bool>,
    pub path: Option<String>,
    pub by_default: bool,
}

#[derive(Debug)]
pub struct Prefs {
    pub entries: HashMap<String, PrefEntry>,
    pub developer_mode: bool,
}

pub fn chromium_prefs(profile: &Path) -> Prefs {
    let mut entries: HashMap<String, PrefEntry> = HashMap::new();
    let mut developer_mode = false;
    for file in ["Preferences", "Secure Preferences"] {
        let Some(v) = read_value(&profile.join(file)) else { continue };
        if v.pointer("/extensions/ui/developer_mode").and_then(Value::as_bool) == Some(true) {
            developer_mode = true;
        }
        let Some(settings) = v.pointer("/extensions/settings").and_then(Value::as_object) else { continue };
        for (id, s) in settings {
            let e = entries.entry(id.clone()).or_default();
            if let Some(l) = s.get("location").and_then(Value::as_i64) {
                e.location = Some(l);
            }
            if let Some(b) = s.get("from_webstore").and_then(Value::as_bool) {
                e.from_store = Some(b);
            }
            if let Some(p) = s.get("path").and_then(Value::as_str) {
                e.path = Some(p.to_string());
            }
            if s.get("was_installed_by_default").and_then(Value::as_bool) == Some(true) {
                e.by_default = true;
            }
            let reasons_off = match s.get("disable_reasons") {
                Some(Value::Array(a)) => Some(!a.is_empty()),
                Some(Value::Number(n)) => Some(n.as_i64().unwrap_or(0) != 0),
                _ => None,
            };
            let state = s.get("state").and_then(Value::as_i64);
            let enabled = match (reasons_off, state) {
                (Some(true), _) | (_, Some(0)) => Some(false),
                (Some(false), _) | (_, Some(_)) => Some(true),
                _ => e.enabled,
            };
            e.enabled = enabled.or(Some(true));
        }
    }
    Prefs { entries, developer_mode }
}

fn latest_version_dir(dir: &Path) -> Option<PathBuf> {
    let mut best: Option<(Vec<u64>, PathBuf)> = None;
    for e in fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        if !p.join("manifest.json").is_file() {
            continue;
        }
        let key: Vec<u64> =
            e.file_name().to_string_lossy().split(['.', '_']).map(|part| part.parse().unwrap_or(0)).collect();
        if best.as_ref().is_none_or(|(k, _)| key > *k) {
            best = Some((key, p));
        }
    }
    best.map(|(_, p)| p)
}

pub fn localized(raw: &str, dir: &Path, default_locale: Option<&str>) -> String {
    let Some(key) = raw.strip_prefix("__MSG_").and_then(|r| r.strip_suffix("__")) else { return raw.to_string() };
    let key = key.to_ascii_lowercase();
    let mut locales: Vec<String> = default_locale.into_iter().map(str::to_string).collect();
    locales.extend(["en".to_string(), "en_US".to_string()]);
    for loc in locales {
        let Some(v) = read_value(&dir.join("_locales").join(&loc).join("messages.json")) else { continue };
        let Some(obj) = v.as_object() else { continue };
        if let Some(msg) = obj
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == key)
            .and_then(|(_, m)| m.get("message"))
            .and_then(Value::as_str)
        {
            return msg.to_string();
        }
    }
    raw.to_string()
}

pub fn is_store_url(url: &str) -> bool {
    let u = url.trim().trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/');
    STORE_UPDATE_URLS.iter().any(|s| u.eq_ignore_ascii_case(s))
}

pub fn chromium_source(entry: Option<&PrefEntry>, update_url: Option<&str>) -> Source {
    let store_url = update_url.is_some_and(is_store_url);
    let from_store = entry.and_then(|e| e.from_store).unwrap_or(false) || store_url;
    let by_default = entry.is_some_and(|e| e.by_default);
    match entry.and_then(|e| e.location) {
        Some(LOC_COMPONENT | LOC_EXTERNAL_COMPONENT) => Source::Builtin,
        Some(LOC_UNPACKED) => Source::Unpacked,
        Some(LOC_COMMAND_LINE) => Source::CommandLine,
        Some(LOC_EXTERNAL_POLICY | LOC_EXTERNAL_POLICY_DOWNLOAD) => {
            if from_store {
                Source::PolicyStore
            } else {
                Source::Policy
            }
        }
        Some(LOC_EXTERNAL_PREF | LOC_EXTERNAL_REGISTRY | LOC_EXTERNAL_PREF_DOWNLOAD) => {
            if by_default {
                Source::Store
            } else if from_store {
                Source::External
            } else {
                Source::OffStore
            }
        }
        Some(LOC_INTERNAL) | None | Some(_) => {
            if from_store || by_default {
                Source::Store
            } else {
                Source::OffStore
            }
        }
    }
}

fn chromium_manifest(app: &str, profile: &Path, id: &str, dir: &Path, entry: Option<&PrefEntry>) -> Option<Extension> {
    let manifest = read_value(&dir.join("manifest.json"))?;
    let default_locale = manifest.get("default_locale").and_then(Value::as_str);
    let raw_name = manifest.get("name").and_then(Value::as_str).unwrap_or(id);
    let name = localized(raw_name, dir, default_locale);
    let version = manifest.get("version").and_then(Value::as_str).unwrap_or("").to_string();
    let mut permissions = Vec::new();
    let mut hosts = Vec::new();
    for key in ["permissions", "optional_permissions", "host_permissions", "optional_host_permissions"] {
        for p in str_list(manifest.get(key)) {
            if looks_like_host(&p) {
                hosts.push(p);
            } else {
                permissions.push(p);
            }
        }
    }
    if let Some(scripts) = manifest.get("content_scripts").and_then(Value::as_array) {
        for cs in scripts {
            hosts.extend(str_list(cs.get("matches")));
        }
    }
    dedup(&mut permissions);
    dedup(&mut hosts);
    let update_url = manifest.get("update_url").and_then(Value::as_str);
    let source = chromium_source(entry, update_url);
    Some(Extension {
        id: id.to_string(),
        name,
        version,
        app: app.to_string(),
        family: Family::Chromium,
        profile: profile.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        path: dir.to_path_buf(),
        enabled: entry.and_then(|e| e.enabled),
        source,
        permissions,
        hosts,
        publisher: manifest
            .get("author")
            .and_then(|a| a.as_str().or_else(|| a.get("email")?.as_str()))
            .map(str::to_string),
        developer_mode: false,
        update_url: update_url.map(str::to_string),
        manifest,
        remove_path: dir.to_path_buf(),
        details: vec![],
    })
}

pub fn looks_like_host(p: &str) -> bool {
    p == "<all_urls>" || p.contains("://")
}

fn dedup(v: &mut Vec<String>) {
    let mut seen = HashSet::new();
    v.retain(|x| seen.insert(x.clone()));
}

pub fn chromium_app(app: &str, root: &Path) -> Vec<Extension> {
    let mut out = Vec::new();
    for profile in chromium_profiles(root) {
        let prefs = chromium_prefs(&profile);
        let mut seen = HashSet::new();
        let ext_dir = profile.join("Extensions");
        if let Ok(entries) = fs::read_dir(&ext_dir) {
            for e in entries.flatten() {
                let id = e.file_name().to_string_lossy().into_owned();
                if !is_chrome_id(&id) {
                    continue;
                }
                let Some(dir) = latest_version_dir(&e.path()) else { continue };
                let entry = prefs.entries.get(&id);
                if let Some(mut ext) = chromium_manifest(app, &profile, &id, &dir, entry) {
                    if ext.source == Source::Builtin {
                        continue;
                    }
                    ext.developer_mode = prefs.developer_mode;
                    ext.remove_path = e.path();
                    seen.insert(id);
                    out.push(ext);
                }
            }
        }
        for (id, entry) in &prefs.entries {
            if seen.contains(id) || !matches!(entry.location, Some(LOC_UNPACKED | LOC_COMMAND_LINE)) {
                continue;
            }
            let Some(p) = entry.path.as_deref().map(PathBuf::from) else { continue };
            let dir = if p.is_absolute() { p } else { ext_dir.join(p) };
            if let Some(mut ext) = chromium_manifest(app, &profile, id, &dir, Some(entry)) {
                ext.developer_mode = prefs.developer_mode;
                out.push(ext);
            }
        }
    }
    out
}

pub fn firefox(profiles: &Path) -> Vec<Extension> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(profiles) else { return out };
    for e in entries.flatten() {
        let profile = e.path();
        let Some(v) = read_value(&profile.join("extensions.json")) else { continue };
        let Some(addons) = v.get("addons").and_then(Value::as_array) else { continue };
        let profile_name = e.file_name().to_string_lossy().into_owned();
        for a in addons {
            if let Some(ext) = firefox_addon(a, &profile, &profile_name) {
                out.push(ext);
            }
        }
    }
    out
}

fn firefox_addon(a: &Value, profile: &Path, profile_name: &str) -> Option<Extension> {
    if a.get("type").and_then(Value::as_str) != Some("extension") {
        return None;
    }
    let location = a.get("location").and_then(Value::as_str).unwrap_or("");
    if matches!(location, "app-builtin" | "app-system-defaults" | "app-system-addons" | "app-builtin-addons") {
        return None;
    }
    let id = a.get("id").and_then(Value::as_str)?.to_string();
    let name = a.pointer("/defaultLocale/name").and_then(Value::as_str).unwrap_or(&id).to_string();
    let version = a.get("version").and_then(Value::as_str).unwrap_or("").to_string();
    let active = a.get("active").and_then(Value::as_bool);
    let user_disabled = a.get("userDisabled").and_then(Value::as_bool).unwrap_or(false);
    let enabled = Some(active.unwrap_or(!user_disabled) && !user_disabled);
    let source_uri = a.get("sourceURI").and_then(Value::as_str).unwrap_or("");
    let telemetry = a.pointer("/installTelemetryInfo/source").and_then(Value::as_str).unwrap_or("");
    let signed = a.get("signedState").and_then(Value::as_i64);
    let source = if location == "app-temporary" || a.get("temporarilyInstalled").and_then(Value::as_bool) == Some(true)
    {
        Source::Unpacked
    } else if matches!(
        location,
        "app-global" | "app-system-local" | "app-system-share" | "winreg-app-user" | "winreg-app-global"
    ) {
        Source::External
    } else if telemetry == "amo" || source_uri.starts_with("https://addons.mozilla.org/") || telemetry == "disco" {
        Source::Store
    } else if telemetry.is_empty() && source_uri.is_empty() && signed.is_some_and(|s| s >= 2) {
        Source::Unknown
    } else {
        Source::OffStore
    };
    let mut permissions = str_list(a.pointer("/userPermissions/permissions"));
    permissions.extend(str_list(a.pointer("/optionalPermissions/permissions")));
    let mut hosts = str_list(a.pointer("/userPermissions/origins"));
    hosts.extend(str_list(a.pointer("/optionalPermissions/origins")));
    dedup(&mut permissions);
    dedup(&mut hosts);
    let path = a
        .get("path")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| profile.join("extensions").join(format!("{id}.xpi")));
    let mut details = Vec::new();
    if signed.is_some_and(|s| s <= 0) {
        details.push("unsigned".to_string());
    }
    Some(Extension {
        id,
        name,
        version,
        app: "Firefox".into(),
        family: Family::Firefox,
        profile: profile_name.to_string(),
        remove_path: path.clone(),
        path,
        enabled,
        source,
        permissions,
        hosts,
        publisher: a.pointer("/defaultLocale/creator").and_then(Value::as_str).map(str::to_string),
        developer_mode: false,
        update_url: None,
        manifest: a.clone(),
        details,
    })
}

#[derive(Debug, Default)]
struct EditorMeta {
    source: Option<String>,
    builtin: bool,
    id: Option<String>,
}

fn editor_metadata(root: &Path) -> HashMap<String, EditorMeta> {
    let mut out = HashMap::new();
    let Some(Value::Array(list)) = read_value(&root.join("extensions.json")) else { return out };
    for item in list {
        let folder = item.get("relativeLocation").and_then(Value::as_str).map(str::to_string).or_else(|| {
            let p = item.pointer("/location/fsPath").or_else(|| item.pointer("/location/path"))?.as_str()?;
            Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned())
        });
        let Some(folder) = folder else { continue };
        out.insert(
            folder.to_ascii_lowercase(),
            EditorMeta {
                source: item.pointer("/metadata/source").and_then(Value::as_str).map(str::to_string),
                builtin: item.pointer("/metadata/isBuiltin").and_then(Value::as_bool) == Some(true),
                id: item.pointer("/identifier/id").and_then(Value::as_str).map(str::to_ascii_lowercase),
            },
        );
    }
    out
}

pub fn editor(app: &str, root: &Path) -> Vec<Extension> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(root) else { return out };
    let meta = editor_metadata(root);
    let listed: HashSet<String> = meta.values().filter_map(|m| m.id.clone()).collect();
    let obsolete: HashSet<String> = read_value(&root.join(".obsolete"))
        .and_then(|v| v.as_object().map(|o| o.keys().map(|k| k.to_ascii_lowercase()).collect()))
        .unwrap_or_default();
    for e in entries.flatten() {
        let dir = e.path();
        let folder = e.file_name().to_string_lossy().to_ascii_lowercase();
        if folder.starts_with('.') || obsolete.contains(&folder) {
            continue;
        }
        let Some(pkg) = read_value(&dir.join("package.json")) else { continue };
        let (Some(publisher), Some(pname)) =
            (pkg.get("publisher").and_then(Value::as_str), pkg.get("name").and_then(Value::as_str))
        else {
            continue;
        };
        let m = meta.get(&folder);
        let id = format!("{publisher}.{pname}");
        if m.is_some_and(|m| m.builtin) || (m.is_none() && listed.contains(&id.to_ascii_lowercase())) {
            continue;
        }
        let source = match m.and_then(|m| m.source.as_deref()) {
            Some("gallery") => Source::Store,
            Some("vsix") => Source::Vsix,
            Some("resource") => Source::Unpacked,
            _ => Source::Unknown,
        };
        let raw_name = pkg.get("displayName").and_then(Value::as_str).unwrap_or(pname);
        let name = localized_nls(raw_name, &dir);
        out.push(Extension {
            id,
            name,
            version: pkg.get("version").and_then(Value::as_str).unwrap_or("").to_string(),
            app: app.to_string(),
            family: Family::Editor,
            profile: String::new(),
            path: dir.clone(),
            enabled: None,
            source,
            permissions: vec![],
            hosts: vec![],
            publisher: Some(publisher.to_string()),
            developer_mode: false,
            update_url: None,
            manifest: pkg,
            remove_path: dir,
            details: vec![],
        });
    }
    out
}

fn localized_nls(raw: &str, dir: &Path) -> String {
    let Some(key) = raw.strip_prefix('%').and_then(|r| r.strip_suffix('%')) else { return raw.to_string() };
    read_value(&dir.join("package.nls.json"))
        .and_then(|v| v.get(key).and_then(|m| m.as_str().or_else(|| m.get("message")?.as_str())).map(str::to_string))
        .unwrap_or_else(|| raw.to_string())
}
