use crate::config::Home;
use crate::crash;
use crate::detection::feeds::DbManifest;
use crate::protection::quarantine::QEntry;
use std::path::Path;

pub const NEW_ISSUE: &str = "https://github.com/bishalsarkar77730/Dwarpal-antivirus/issues/new";
pub const FALSE_ALARM_FORM: &str = "?template=false_alarm.md";
pub const PROBLEM_FORM: &str = "?template=problem.md";
const MAX_CRASHES: usize = 5;
const MIN_NAME: usize = 3;

fn is_word(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

fn replace_word(text: &str, word: &str, with: &str) -> String {
    let word: Vec<char> = word.to_lowercase().chars().collect();
    if word.len() < MIN_NAME {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let same = |a: char, b: char| a == b || a.to_lowercase().eq([b]);
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let end = i + word.len();
        let hit = end <= chars.len()
            && chars[i..end].iter().zip(&word).all(|(a, b)| same(*a, *b))
            && !is_word(i.checked_sub(1).map(|p| chars[p]))
            && !is_word(chars.get(end).copied());
        if hit {
            out.push_str(with);
            i = end;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn hide_paths(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let free = !is_word(i.checked_sub(1).map(|p| chars[p]));
        let slash = |at: usize| matches!(chars.get(at), Some('\\' | '/'));
        let drive = free && chars[i].is_ascii_alphabetic() && chars.get(i + 1) == Some(&':') && slash(i + 2);
        let share = free && chars[i] == '\\' && chars.get(i + 1) == Some(&'\\');
        if !(drive || share) {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        out.push_str("<path>");
        while i < chars.len() && !matches!(chars[i], '"' | '\'' | '<' | '>' | '|' | ';' | ',' | ')' | '\n') {
            i += 1;
        }
    }
    out
}

fn people() -> Vec<String> {
    let mut names: Vec<String> =
        ["USERNAME", "COMPUTERNAME", "USER", "HOSTNAME"].iter().filter_map(|k| std::env::var(k).ok()).collect();
    if let Some(folder) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        names.extend(Path::new(&folder).file_name().map(|n| n.to_string_lossy().into_owned()));
    }
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    names
}

fn scrub_with(text: &str, names: &[String]) -> String {
    names.iter().fold(hide_paths(text), |t, name| replace_word(&t, name, "<name>"))
}

pub fn scrub(text: &str) -> String {
    scrub_with(text, &people())
}

fn kind_of(path: &Path) -> String {
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    if ext.is_empty() || ext.len() > 8 || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return "no known file type".into();
    }
    format!(".{ext} file")
}

fn place_of(path: &Path) -> &'static str {
    let text = path.to_string_lossy().to_lowercase().replace('/', "\\");
    let has = |part: &str| text.contains(part);
    if has("\\downloads\\") {
        "Downloads folder"
    } else if has("\\desktop\\") {
        "Desktop"
    } else if has("\\node_modules\\") || has("\\site-packages\\") || has("\\.cargo\\") || has("\\.nuget\\") {
        "downloaded package of a project"
    } else if has("\\temp\\") || has("\\tmp\\") {
        "temporary folder"
    } else if has("\\appdata\\") {
        "app data folder"
    } else if has(":\\program files") {
        "Program Files"
    } else if has(":\\windows\\") {
        "Windows folder"
    } else if has("\\documents\\") {
        "Documents folder"
    } else {
        "another folder"
    }
}

fn size_text(bytes: u64) -> String {
    match bytes {
        0..=1023 => format!("{bytes} bytes"),
        1024..=1_048_575 => format!("{:.1} KB", bytes as f64 / 1024.0),
        _ => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
    }
}

fn detection_data(home: &Home) -> String {
    let m = DbManifest::load(home);
    if m.hash_count == 0 && m.yara_rules == 0 {
        return "not downloaded".into();
    }
    let rules = m.yara_release.as_deref().map(|r| format!(" from {}", scrub(r))).unwrap_or_default();
    format!("{} rules{rules}, {} file fingerprints", m.yara_rules, m.hash_count)
}

fn flagged_as(entry: &QEntry) -> String {
    let mut text = scrub(&entry.threat);
    let name = entry.original_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let stem = entry.original_path.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    for part in [name, stem] {
        text = replace_word(&text, &part, "<file>");
    }
    text
}

pub fn false_alarm(home: &Home, entry: &QEntry) -> String {
    let day = entry.quarantined_at.split_whitespace().next().unwrap_or_default();
    [
        "**False alarm**".to_string(),
        String::new(),
        format!("- Flagged as: {}", flagged_as(entry)),
        format!("- SHA-256: {}", entry.sha256),
        format!("- File: {}, {}", kind_of(&entry.original_path), size_text(entry.size)),
        format!("- Found in: {}", place_of(&entry.original_path)),
        format!("- Date: {day}"),
        format!("- Dwarpal: {}", env!("CARGO_PKG_VERSION")),
        format!("- Detection data: {}", detection_data(home)),
        String::new(),
        "**Why I think this file is safe**".to_string(),
        String::new(),
        "(Write where the file comes from, for example the name of the program and its website.)".to_string(),
        String::new(),
    ]
    .join("\n")
}

#[cfg(windows)]
fn system() -> String {
    use crate::platform::checkup::{read_registry, Hive, RegValue};
    const KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let build = match read_registry(Hive::LocalMachine, KEY, "CurrentBuildNumber") {
        Ok(RegValue::Sz(b)) => b,
        _ => return "Windows".into(),
    };
    let name = if build.parse::<u32>().is_ok_and(|b| b >= 22_000) { "Windows 11" } else { "Windows 10" };
    format!("{name}, build {build}")
}

#[cfg(not(windows))]
fn system() -> String {
    std::env::consts::OS.into()
}

pub fn problem(home: &Home) -> String {
    let mut lines = vec![
        "**What went wrong**".to_string(),
        String::new(),
        "(Write what you did and what happened.)".to_string(),
        String::new(),
        "**Details**".to_string(),
        String::new(),
        format!("- Dwarpal: {}", env!("CARGO_PKG_VERSION")),
        format!("- System: {}", system()),
        format!("- Detection data: {}", detection_data(home)),
    ];
    let crashes = crash::recent(home, MAX_CRASHES);
    if crashes.is_empty() {
        lines.push("- Crashes: none recorded".into());
    } else {
        lines.push("- Last crashes:".into());
        for c in &crashes {
            let thread = if c.thread.is_empty() { String::new() } else { format!(", {}", scrub(&c.thread)) };
            let (what, place) = (scrub(&c.what), scrub(&c.place));
            lines.push(format!("  - {} ({} {}{thread}): {what} at {place}", c.time, c.role, c.version));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crash::Crash;
    use crate::protection::quarantine::Store;
    use std::path::PathBuf;

    fn home() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        (dir, home)
    }

    #[test]
    fn names_and_paths_are_hidden() {
        let names = ["Asha Rao".to_string(), "asha".to_string(), "PC-77".to_string(), "al".to_string()];
        let clean = |t: &str| scrub_with(t, &names);
        assert_eq!(clean(r"opening C:\Users\Asha Rao\notes one.txt"), "opening <path>");
        assert_eq!(clean(r#"runs "D:\work\a b.exe" /q; then \\server\share\x"#), r#"runs "<path>" /q; then <path>"#);
        assert_eq!(clean("ASHA on pc-77 used ashalar and al"), "<name> on <name> used ashalar and al");
        assert_eq!(clean("score 80: rule x, see https://example.com/a"), "score 80: rule x, see https://example.com/a");
        assert_eq!(clean("src/engine.rs:41"), "src/engine.rs:41");
        assert_eq!(clean("İasha ünit"), "İasha ünit");
    }

    #[test]
    fn a_false_alarm_report_has_no_file_or_user_name() {
        let (_dir, home) = home();
        let entry = QEntry {
            id: "1".into(),
            original_path: PathBuf::from(r"C:\Users\Asha Rao\Downloads\Family Budget Tool.exe"),
            sha256: "ab".repeat(32),
            threat: r"USB disguised program: family budget tool.exe started by C:\Users\Asha Rao\x.lnk".into(),
            size: 2048,
            quarantined_at: "2026-12-26 10:11:12".into(),
            store: Store::default(),
        };
        let text = false_alarm(&home, &entry);
        for part in ["Asha", "Rao", "Family", "Budget", "budget", "Users", "10:11"] {
            assert!(!text.contains(part), "{part} is in\n{text}");
        }
        for part in [
            "Flagged as: USB disguised program: <file> started by <path>",
            &"ab".repeat(32),
            ".exe file, 2.0 KB",
            "Downloads folder",
            "Date: 2026-12-26",
            env!("CARGO_PKG_VERSION"),
            "not downloaded",
        ] {
            assert!(text.contains(part), "{part} is missing in\n{text}");
        }
    }

    #[test]
    fn a_problem_report_lists_scrubbed_crashes() {
        let (_dir, home) = home();
        assert!(problem(&home).contains("Crashes: none recorded"));
        let crash = Crash {
            time: "2026-12-26 10:11:12".into(),
            version: "0.6.4".into(),
            role: "engine".into(),
            thread: "worker".into(),
            what: r"could not open C:\Users\Asha\a.txt".into(),
            place: "src/engine.rs:41".into(),
        };
        crash::record(&home, &crash);
        let text = problem(&home);
        assert!(text.contains("(engine 0.6.4, worker): could not open <path> at src/engine.rs:41"), "{text}");
        assert!(!text.contains("Asha"));
    }

    #[test]
    fn odd_file_types_are_not_repeated() {
        assert_eq!(kind_of(Path::new("a.JS")), ".js file");
        for name in ["noext", "salary.private-notes", "x.ünit"] {
            assert_eq!(kind_of(Path::new(name)), "no known file type", "{name}");
        }
    }
}
