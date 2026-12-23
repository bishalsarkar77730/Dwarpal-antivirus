use super::version::Version;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const LIST_TIMEOUT: Duration = Duration::from_secs(60);
pub const UPDATE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const ELLIPSIS: char = '\u{2026}';
const NO_APPLICATIONS_FOUND: i32 = 0x8A15_0014_u32 as i32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub name: String,
    pub id: String,
    pub version: String,
    pub available: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub explicit: bool,
}

impl Row {
    pub fn truncated_id(&self) -> bool {
        self.id.ends_with(ELLIPSIS) || self.id.ends_with("...")
    }

    pub fn clean_name(&self) -> &str {
        self.name.trim_end_matches(ELLIPSIS).trim_end_matches("...").trim()
    }
}

fn wide(c: char) -> bool {
    matches!(c as u32,
        0x1100..=0x115F
        | 0x2E80..=0x303E
        | 0x3041..=0x33FF
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0xA000..=0xA4CF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE30..=0xFE4F
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x1F300..=0x1F64F
        | 0x1F900..=0x1F9FF
        | 0x20000..=0x3FFFD)
}

fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\t' {
            out.push(' ');
        } else if !c.is_control() && !matches!(c, '\u{2580}'..='\u{259F}') {
            out.push(c);
        }
    }
    out
}

fn clean_line(raw: &str) -> String {
    let last = raw.split('\r').rfind(|s| !s.trim().is_empty()).unwrap_or("");
    let mut text = strip_ansi(last);
    while let Some(i) = text.find('\u{8}') {
        text.remove(i);
    }
    text.trim_end().to_string()
}

fn cells(line: &str) -> Vec<char> {
    let mut out = Vec::with_capacity(line.len());
    for c in line.chars() {
        out.push(c);
        if wide(c) {
            out.push('\0');
        }
    }
    out
}

fn slice(row: &[char], from: usize, to: Option<usize>) -> String {
    if from >= row.len() {
        return String::new();
    }
    let end = to.unwrap_or(row.len()).min(row.len());
    row[from..end.max(from)].iter().filter(|c| **c != '\0').collect::<String>().trim().to_string()
}

fn is_rule(line: &str) -> bool {
    let t = line.trim();
    t.chars().count() >= 10 && t.chars().all(|c| c == '-' || c == '\u{2500}')
}

fn header_starts(header: &[char]) -> Vec<usize> {
    let mut starts = Vec::new();
    for (i, c) in header.iter().enumerate() {
        if *c != ' ' && *c != '\0' && (i == 0 || header[i - 1] == ' ') {
            starts.push(i);
        }
    }
    starts
}

fn refine(mut starts: Vec<usize>, rows: &[Vec<char>]) -> Vec<usize> {
    if starts.len() <= 5 {
        return starts;
    }
    let first = starts.first().copied();
    starts.retain(|&s| Some(s) == first || rows.iter().all(|r| r.len() <= s || r[s - 1] == ' '));
    starts.truncate(5);
    starts
}

fn token_row(line: &str, columns: usize) -> Option<Row> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let tail = if columns >= 5 { 4 } else { 3 };
    if tokens.len() < tail + 1 {
        return None;
    }
    let split = tokens.len() - tail;
    let rest = &tokens[split..];
    Some(Row {
        name: tokens[..split].join(" "),
        id: rest[0].to_string(),
        version: rest[1].to_string(),
        available: rest[2].to_string(),
        source: rest.get(3).map(|s| s.to_string()).unwrap_or_default(),
        explicit: false,
    })
}

fn valid(row: &Row) -> bool {
    !row.name.is_empty()
        && !row.id.is_empty()
        && !row.id.contains(char::is_whitespace)
        && Version::parse(&row.version).is_some()
        && Version::parse(&row.available).is_some()
}

fn parse_row(line: &str, starts: &[usize]) -> Option<Row> {
    let row = cells(line);
    let field = |i: usize| slice(&row, starts[i], starts.get(i + 1).copied());
    let positional = Row {
        name: field(0),
        id: field(1),
        version: field(2),
        available: field(3),
        source: if starts.len() > 4 { field(4) } else { String::new() },
        explicit: false,
    };
    if valid(&positional) {
        return Some(positional);
    }
    token_row(line, starts.len()).filter(valid)
}

pub fn parse(output: &str) -> Vec<Row> {
    let lines: Vec<String> = output.split('\n').map(clean_line).collect();
    let mut out = Vec::new();
    let mut tables = 0;
    let mut i = 1;
    while i < lines.len() {
        if !is_rule(&lines[i]) || lines[i - 1].trim().is_empty() {
            i += 1;
            continue;
        }
        let header = cells(&lines[i - 1]);
        let mut body = Vec::new();
        let mut j = i + 1;
        while j < lines.len() && !lines[j].trim().is_empty() && !is_rule(&lines[j]) {
            body.push(lines[j].clone());
            j += 1;
        }
        if j < lines.len() && is_rule(&lines[j]) && !body.is_empty() {
            body.pop();
            j -= 1;
        }
        let body_cells: Vec<Vec<char>> = body.iter().map(|l| cells(l)).collect();
        let starts = refine(header_starts(&header), &body_cells);
        if starts.len() >= 4 {
            for line in &body {
                if let Some(mut row) = parse_row(line, &starts) {
                    row.explicit = tables > 0;
                    out.push(row);
                }
            }
            tables += 1;
        }
        i = j.max(i + 1);
    }
    out
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

pub fn list_args() -> Vec<String> {
    ["list", "--upgrade-available", "--source", "winget", "--accept-source-agreements", "--disable-interactivity"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

pub fn update_args(id: &str) -> Result<Vec<String>> {
    if !valid_id(id) {
        bail!("`{id}` is not a winget package id");
    }
    Ok([
        "upgrade",
        "--id",
        id,
        "-e",
        "--silent",
        "--source",
        "winget",
        "--accept-package-agreements",
        "--accept-source-agreements",
        "--disable-interactivity",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect())
}

pub fn locate() -> Option<PathBuf> {
    if crate::platform::service::in_service_mode() {
        return None;
    }
    let alias = dirs::data_local_dir().map(|d| d.join(r"Microsoft\WindowsApps\winget.exe"));
    if let Some(p) = alias.filter(|p| p.exists()) {
        return Some(p);
    }
    std::env::var_os("PATH")
        .and_then(|path| std::env::split_paths(&path).map(|d| d.join("winget.exe")).find(|p| p.is_file()))
}

#[derive(Debug, Clone)]
pub struct Output {
    pub code: Option<i32>,
    pub text: String,
    pub timed_out: bool,
}

pub fn run_timed(
    exe: &std::path::Path,
    args: &[String],
    timeout: Duration,
    mut on_line: impl FnMut(&str),
) -> Result<Output> {
    let mut cmd = Command::new(exe);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000 | 0x0000_4000);
    }
    let mut child = cmd.spawn().with_context(|| format!("running {}", exe.display()))?;
    let mut stdout = child.stdout.take().ok_or_else(|| anyhow!("no output pipe"))?;
    let mut stderr = child.stderr.take().ok_or_else(|| anyhow!("no error pipe"))?;
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let err_reader = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = stderr.read_to_end(&mut text);
        text
    });
    let started = Instant::now();
    let mut bytes = Vec::new();
    let mut emitted = 0;
    let mut timed_out = false;
    let code = loop {
        while let Ok(chunk) = rx.try_recv() {
            bytes.extend_from_slice(&chunk);
        }
        if let Some(end) = bytes[emitted..].iter().rposition(|b| *b == b'\n') {
            let text = String::from_utf8_lossy(&bytes[emitted..emitted + end]).into_owned();
            for line in text.split('\n').map(clean_line).filter(|l| !l.trim().is_empty()) {
                on_line(&line);
            }
            emitted += end + 1;
        }
        if let Some(status) = child.try_wait()? {
            break status.code();
        }
        if started.elapsed() >= timeout {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = reader.join();
    while let Ok(chunk) = rx.try_recv() {
        bytes.extend_from_slice(&chunk);
    }
    if emitted < bytes.len() {
        let text = String::from_utf8_lossy(&bytes[emitted..]).into_owned();
        for line in text.split('\n').map(clean_line).filter(|l| !l.trim().is_empty()) {
            on_line(&line);
        }
    }
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if let Ok(err) = err_reader.join() {
        text.push_str(&String::from_utf8_lossy(&err));
    }
    Ok(Output { code, text, timed_out })
}

pub fn last_message(text: &str) -> String {
    text.split('\n')
        .map(clean_line)
        .rfind(|l| !l.trim().is_empty() && !is_rule(l))
        .unwrap_or_default()
        .trim()
        .to_string()
}

pub fn list_upgrades() -> Result<Vec<Row>> {
    let exe = locate().ok_or_else(|| anyhow!("winget is not available"))?;
    let out = run_timed(&exe, &list_args(), LIST_TIMEOUT, |_| {})?;
    if out.timed_out {
        bail!("winget did not answer within {} seconds", LIST_TIMEOUT.as_secs());
    }
    let rows = parse(&out.text);
    let had_table = out.text.split('\n').any(|l| is_rule(&clean_line(l)));
    if rows.is_empty() && !had_table && out.code != Some(0) && out.code != Some(NO_APPLICATIONS_FOUND) {
        let msg = last_message(&out.text);
        if msg.is_empty() {
            bail!("winget failed with exit code {:?}", out.code);
        }
        return Err(anyhow!("winget: {msg}"));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: &str = include_str!("fixtures/winget-en.txt");
    const DE: &str = include_str!("fixtures/winget-de.txt");
    const TRUNCATED: &str = include_str!("fixtures/winget-truncated.txt");
    const SPINNER: &str = include_str!("fixtures/winget-spinner.txt");
    const CJK: &str = include_str!("fixtures/winget-zh.txt");
    const NONE: &str = include_str!("fixtures/winget-none.txt");

    fn find<'a>(rows: &'a [Row], id: &str) -> &'a Row {
        rows.iter().find(|r| r.id == id).unwrap_or_else(|| panic!("{id} missing from {rows:#?}"))
    }

    #[test]
    fn parses_an_english_table_with_odd_versions_and_a_second_table() {
        let rows = parse(EN);
        assert_eq!(rows.len(), 8, "{rows:#?}");
        let any = find(&rows, "AnyDesk.AnyDesk");
        assert_eq!(any.name, "AnyDesk");
        assert_eq!(any.version, "ad 9.7.15");
        assert_eq!(any.available, "9.8.6");
        assert_eq!(any.source, "winget");
        let sdk = find(&rows, "Microsoft.WindowsSDK.10.0.28000");
        assert_eq!(sdk.version, "< 10.0.28000.1721");
        assert_eq!(sdk.available, "10.0.28000.3231");
        let vc = find(&rows, "Microsoft.VCRedist.2013.x64");
        assert_eq!(vc.name, "Microsoft Visual C++ 2013 Redistributable (x64) - 12.0.40649");
        let rar = find(&rows, "RARLab.WinRAR");
        assert_eq!((rar.version.as_str(), rar.available.as_str()), ("7.20.0", "7.30.0"));
        assert!(!rar.explicit);
        let studio = find(&rows, "Google.AndroidStudio");
        assert!(studio.explicit);
        assert_eq!(studio.available, "2026.2.3.7");
        assert!(!rows.iter().any(|r| r.name.contains("upgrades available")));
    }

    #[test]
    fn parses_a_german_header() {
        let rows = parse(DE);
        assert_eq!(rows.len(), 4, "{rows:#?}");
        let zip = find(&rows, "7zip.7zip");
        assert_eq!(zip.name, "7-Zip 24.08 (x64)");
        assert_eq!((zip.version.as_str(), zip.available.as_str()), ("24.08", "25.01"));
        assert_eq!(zip.source, "winget");
        assert_eq!(find(&rows, "Notepad++.Notepad++").version, "8.6.9");
    }

    #[test]
    fn keeps_truncated_names_and_flags_truncated_ids() {
        let rows = parse(TRUNCATED);
        assert_eq!(rows.len(), 4, "{rows:#?}");
        let vc = find(&rows, "Microsoft.VCRedist.2015+.x64");
        assert!(vc.name.ends_with('\u{2026}'));
        assert_eq!(vc.clean_name(), "Microsoft Visual C++ 2015-2022 Redistributable (x64) -");
        let long = rows.iter().find(|r| r.truncated_id()).unwrap();
        assert_eq!(long.version, "1.2.3");
        assert!(!valid_id(&long.id));
        let vlc = find(&rows, "VideoLAN.VLC");
        assert_eq!((vlc.version.as_str(), vlc.available.as_str()), ("3.0.20", "3.0.21"));
    }

    #[test]
    fn ignores_spinners_progress_and_ansi() {
        let rows = parse(SPINNER);
        assert_eq!(rows.len(), 2, "{rows:#?}");
        assert_eq!(find(&rows, "PuTTY.PuTTY").version, "0.80.0.0");
        assert_eq!(find(&rows, "Mozilla.Firefox").available, "134.0.1");
    }

    #[test]
    fn handles_double_width_names() {
        let rows = parse(CJK);
        assert_eq!(rows.len(), 3, "{rows:#?}");
        let wx = find(&rows, "Tencent.WeChat");
        assert_eq!(wx.name, "微信");
        assert_eq!((wx.version.as_str(), wx.available.as_str()), ("3.9.10.19", "3.9.12.17"));
        assert_eq!(find(&rows, "Zoom.Zoom").version, "5.16.2");
        assert_eq!(find(&rows, "Git.Git").available, "2.47.1");
    }

    #[test]
    fn no_table_means_no_rows() {
        assert!(parse(NONE).is_empty());
        assert!(parse("").is_empty());
        assert_eq!(last_message(NONE), "No installed package found matching input criteria.");
    }

    #[test]
    fn update_arguments_are_fixed_and_ids_are_checked() {
        let args = update_args("RARLab.WinRAR").unwrap();
        assert_eq!(args[..4], ["upgrade", "--id", "RARLab.WinRAR", "-e"]);
        for flag in ["--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"]
        {
            assert!(args.iter().any(|a| a == flag), "{flag}");
        }
        assert!(update_args("--all").is_err());
        assert!(update_args("a b").is_err());
        assert!(update_args("x&calc").is_err());
        assert!(update_args("Notepad++.Notepad++").is_ok());
        assert!(list_args().contains(&"--upgrade-available".to_string()));
    }
}
