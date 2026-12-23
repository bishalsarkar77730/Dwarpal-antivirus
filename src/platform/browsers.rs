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
    let mut out: Vec<BrowserDownloads> = Vec::new();
    let mut push = |browser: &str, path: PathBuf| {
        if path.is_dir() && !out.iter().any(|b| b.path == path) {
            out.push(BrowserDownloads { browser: browser.to_string(), path });
        }
    };
    let local = dirs::data_local_dir();
    let roaming = dirs::config_dir();
    for (name, rel, in_roaming) in CHROMIUM {
        let base = if *in_roaming { roaming.as_ref() } else { local.as_ref() };
        let Some(base) = base else { continue };
        for prefs in chromium_profiles(&base.join(rel), *in_roaming) {
            for dir in chromium_dirs(&prefs) {
                push(name, dir);
            }
        }
    }
    if let Some(profiles) = roaming.map(|r| r.join(r"Mozilla\Firefox\Profiles")) {
        if let Ok(entries) = fs::read_dir(profiles) {
            for e in entries.filter_map(|e| e.ok()) {
                if let Some(dir) = fs::read_to_string(e.path().join("prefs.js")).ok().and_then(|t| firefox_dir(&t)) {
                    push("Firefox", dir);
                }
            }
        }
    }
    let default = dirs::download_dir();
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
    fn partial_downloads_are_skipped() {
        assert!(is_partial_download(Path::new("Unconfirmed 1234.crdownload")));
        assert!(is_partial_download(Path::new("setup.exe.part")));
        assert!(!is_partial_download(Path::new("setup.exe")));
    }
}
