use crate::platform::service::ServiceConfig;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrowserDownloads {
    pub browser: String,
    pub path: PathBuf,
}

const CHROMIUM: &[(&str, &str, bool)] = &[
    ("Google Chrome", r"Google\Chrome\User Data", false),
    ("Microsoft Edge", r"Microsoft\Edge\User Data", false),
    ("Brave", r"BraveSoftware\Brave-Browser\User Data", false),
    ("Vivaldi", r"Vivaldi\User Data", false),
    ("Opera", r"Opera Software\Opera Stable", true),
    ("Opera GX", r"Opera Software\Opera GX Stable", true),
];

fn chromium_dirs(prefs: &Path) -> Vec<PathBuf> {
    let Ok(text) = fs::read_to_string(prefs) else { return vec![] };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return vec![] };
    ["/download/default_directory", "/savefile/default_directory"]
        .iter()
        .filter_map(|p| v.pointer(p).and_then(|x| x.as_str()))
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn chromium_profiles(root: &Path, single: bool) -> Vec<PathBuf> {
    if single {
        return vec![root.join("Preferences")];
    }
    let Ok(entries) = fs::read_dir(root) else { return vec![] };
    entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "Default" || n.starts_with("Profile ") || n == "Guest Profile")
        })
        .map(|p| p.join("Preferences"))
        .collect()
}

pub fn firefox_dir(prefs_js: &str) -> Option<PathBuf> {
    let mut folder_list = None;
    let mut dir = None;
    for line in prefs_js.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("user_pref(\"browser.download.folderList\",") {
            folder_list = rest.trim().trim_end_matches(");").trim().parse::<i32>().ok();
        }
        if let Some(rest) = line.strip_prefix("user_pref(\"browser.download.dir\",") {
            let raw = rest.trim().trim_end_matches(");").trim();
            let raw = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"'))?;
            dir = Some(PathBuf::from(raw.replace("\\\\", "\\")));
        }
    }
    if folder_list == Some(2) {
        dir
    } else {
        None
    }
}

pub fn download_dirs() -> Vec<BrowserDownloads> {
    download_dirs_in(dirs::data_local_dir(), dirs::config_dir(), dirs::download_dir())
}

pub fn download_dirs_for(user: &ServiceConfig) -> Vec<BrowserDownloads> {
    if !user.is_captured() {
        return download_dirs();
    }
    download_dirs_in(user.local_app_data(), user.roaming_app_data(), user.downloads())
}

pub fn download_dirs_in(
    local: Option<PathBuf>,
    roaming: Option<PathBuf>,
    default: Option<PathBuf>,
) -> Vec<BrowserDownloads> {
    let mut out: Vec<BrowserDownloads> = Vec::new();
    let mut push = |browser: &str, path: PathBuf| {
        if path.is_dir() && !out.iter().any(|b| b.path == path) {
            out.push(BrowserDownloads { browser: browser.to_string(), path });
        }
    };
    for (name, rel, in_roaming) in CHROMIUM {
        let base = if *in_roaming { roaming.as_ref() } else { local.as_ref() };
        let Some(base) = base else { continue };
        for prefs in chromium_profiles(&base.join(rel), *in_roaming) {
            for dir in chromium_dirs(&prefs) {
                push(name, dir);
            }
        }
    }
    if let Some(profiles) = roaming.as_ref().map(|r| r.join(r"Mozilla\Firefox\Profiles")) {
        if let Ok(entries) = fs::read_dir(profiles) {
            for e in entries.filter_map(|e| e.ok()) {
                if let Some(dir) = fs::read_to_string(e.path().join("prefs.js")).ok().and_then(|t| firefox_dir(&t)) {
                    push("Firefox", dir);
                }
            }
        }
    }
    out.retain(|b| default.as_ref().is_none_or(|d| crate::util::normalize(d) != crate::util::normalize(&b.path)));
    out
}

pub fn is_partial_download(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .is_some_and(|e| matches!(e.as_str(), "crdownload" | "part" | "partial" | "download" | "opdownload"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_firefox_custom_folder() {
        let prefs = "user_pref(\"browser.download.dir\", \"D:\\\\Stuff\\\\Downloads\");\nuser_pref(\"browser.download.folderList\", 2);\n";
        assert_eq!(firefox_dir(prefs), Some(PathBuf::from(r"D:\Stuff\Downloads")));
        assert_eq!(firefox_dir("user_pref(\"browser.download.folderList\", 1);"), None);
    }

    #[test]
    fn reads_chromium_preferences() {
        let dir = tempfile::tempdir().unwrap();
        let prefs = dir.path().join("Preferences");
        fs::write(&prefs, r#"{"download":{"default_directory":"E:\\Dl"},"savefile":{"default_directory":""}}"#)
            .unwrap();
        assert_eq!(chromium_dirs(&prefs), vec![PathBuf::from(r"E:\Dl")]);
    }

    #[test]
    fn finds_browser_folders_under_a_recorded_profile() {
        let profile = tempfile::tempdir().unwrap();
        let local = profile.path().join(r"AppData\Local");
        let roaming = profile.path().join(r"AppData\Roaming");
        let custom = profile.path().join("ChromeDl");
        let edge_default = profile.path().join("Downloads");
        fs::create_dir_all(&custom).unwrap();
        fs::create_dir_all(&edge_default).unwrap();
        let chrome = local.join(r"Google\Chrome\User Data\Default");
        fs::create_dir_all(&chrome).unwrap();
        let json = serde_json::json!({ "download": { "default_directory": custom } });
        fs::write(chrome.join("Preferences"), json.to_string()).unwrap();
        let edge = local.join(r"Microsoft\Edge\User Data\Profile 1");
        fs::create_dir_all(&edge).unwrap();
        let json = serde_json::json!({ "download": { "default_directory": edge_default } });
        fs::write(edge.join("Preferences"), json.to_string()).unwrap();
        let ff = roaming.join(r"Mozilla\Firefox\Profiles\abc.default");
        fs::create_dir_all(&ff).unwrap();
        let ff_dir = profile.path().join("FoxDl");
        fs::create_dir_all(&ff_dir).unwrap();
        let line = format!(
            "user_pref(\"browser.download.dir\", \"{}\");\nuser_pref(\"browser.download.folderList\", 2);\n",
            ff_dir.display().to_string().replace('\\', "\\\\")
        );
        fs::write(ff.join("prefs.js"), line).unwrap();

        let user = ServiceConfig { user_profile: Some(profile.path().to_path_buf()), ..ServiceConfig::default() };
        let found = download_dirs_for(&user);
        let paths: Vec<&PathBuf> = found.iter().map(|b| &b.path).collect();
        assert!(paths.contains(&&custom), "{found:?}");
        assert!(paths.contains(&&ff_dir), "{found:?}");
        assert!(!paths.contains(&&edge_default), "the default Downloads folder is watched already");
        assert_eq!(found.iter().find(|b| b.path == custom).unwrap().browser, "Google Chrome");
    }

    #[test]
    fn partial_downloads_are_skipped() {
        assert!(is_partial_download(Path::new("Unconfirmed 1234.crdownload")));
        assert!(is_partial_download(Path::new("setup.exe.part")));
        assert!(!is_partial_download(Path::new("setup.exe")));
    }
}
