use super::{local_text, unix_now};
use crate::alerts;
use crate::config::Home;
use crate::protection::behavior::rules::{in_risky_dir, plain_path, SCRIPT_HOSTS, SHELLS};
use crate::protection::behavior::safety::{is_game, Guardrails};
use crate::protection::behavior::{self, cmdline::stem};
use crate::protection::persistence::trust;
use crate::util::read_json;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const REPORT_FILE: &str = "panic-report.json";
pub const PROGRAM_WINDOW_SECS: u64 = 30 * 60;
pub const STARTUP_WINDOW_SECS: u64 = 24 * 3600;
const MAX_IMAGES: usize = 150;
const MAX_PROGRAMS: usize = 40;
const MAX_LINES: usize = 20;
const FILETIME_EPOCH_SECS: u64 = 11_644_473_600;
const SYSTEM_TOOLS: &[&str] = &["rundll32", "regsvr32", "certutil", "bitsadmin", "schtasks", "reg", "curl", "msiexec"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Program {
    pub name: String,
    pub path: String,
    pub signer: String,
    pub signed: bool,
    pub risky: bool,
    pub count: usize,
    pub started: String,
    pub started_unix: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Line {
    pub time: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub started: u64,
    pub programs: Vec<Program>,
    pub more_programs: usize,
    pub startup: Vec<Line>,
    pub events: Vec<Line>,
    pub copy_state: String,
    pub copy_text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Started {
    pub image: String,
    pub at: u64,
}

pub fn path(home: &Home) -> PathBuf {
    home.secure_path(REPORT_FILE)
}

pub fn load(home: &Home) -> Option<Report> {
    read_json(&path(home)).ok()
}

pub fn save(home: &Home, report: &Report) -> Result<()> {
    home.write_secure_json(&path(home), report)
}

pub fn unix_of(filetime: u64) -> Option<u64> {
    (filetime / 10_000_000).checked_sub(FILETIME_EPOCH_SECS)
}

#[cfg(windows)]
fn started_since(cutoff: u64) -> Vec<Started> {
    use crate::protection::behavior::proc::image_path;
    use crate::protection::remote::probe;
    probe::processes(&mut probe::Buffers::default())
        .into_iter()
        .filter(|p| p.pid > 4 && p.pid != std::process::id() && !is_game(&stem(&p.name)))
        .filter_map(|p| {
            let at = unix_of(p.created).filter(|t| *t >= cutoff)?;
            Some(Started { image: image_path(p.pid)?, at })
        })
        .collect()
}

#[cfg(not(windows))]
fn started_since(_cutoff: u64) -> Vec<Started> {
    Vec::new()
}

pub fn programs(
    list: Vec<Started>,
    rails: &Guardrails,
    signer: &mut dyn FnMut(&str) -> (bool, String),
) -> (Vec<Program>, usize) {
    let mut by_image: HashMap<String, Program> = HashMap::new();
    for s in list {
        let name = stem(&s.image);
        let routine = rails.in_system_dir(&s.image)
            && !SHELLS.contains(&name.as_str())
            && !SCRIPT_HOSTS.contains(&name.as_str())
            && !SYSTEM_TOOLS.contains(&name.as_str());
        if routine || is_game(&name) || rails.excluded(&s.image) || rails.is_own(&s.image) {
            continue;
        }
        let p = by_image.entry(plain_path(&s.image)).or_insert_with(|| Program {
            name: s.image.rsplit(['\\', '/']).next().unwrap_or_default().to_string(),
            path: s.image.clone(),
            risky: in_risky_dir(&s.image),
            ..Program::default()
        });
        p.count += 1;
        p.started_unix = p.started_unix.max(s.at);
    }
    let mut all: Vec<Program> = by_image.into_values().collect();
    all.sort_by_key(|p| (!p.risky, std::cmp::Reverse(p.started_unix), p.path.clone()));
    let total = all.len();
    all.truncate(MAX_IMAGES);
    for p in &mut all {
        (p.signed, p.signer) = signer(&p.path);
        p.started = local_text(p.started_unix);
    }
    all.sort_by_key(|p| (p.signed, !p.risky, std::cmp::Reverse(p.started_unix), p.path.clone()));
    all.truncate(MAX_PROGRAMS);
    let more = total - all.len();
    (all, more)
}

fn startup_lines(list: Vec<alerts::Alert>, cutoff: &str) -> Vec<Line> {
    let mut out: Vec<Line> = list
        .into_iter()
        .filter(|a| a.kind == "persistence" && a.time.as_str() >= cutoff)
        .map(|a| Line { time: a.time, title: a.subject, detail: a.detail })
        .collect();
    out.reverse();
    out.truncate(MAX_LINES);
    out
}

fn event_lines(list: Vec<behavior::LogEntry>, cutoff: &str) -> Vec<Line> {
    let mut out: Vec<Line> = list
        .into_iter()
        .filter(|e| e.time.as_str() >= cutoff && e.action != "allowed" && !is_game(&stem(&e.image)))
        .map(|e| Line { time: e.time, title: e.title, detail: e.image })
        .collect();
    out.reverse();
    out.truncate(MAX_LINES);
    out
}

pub fn build(home: &Home, started: u64) -> Report {
    let cfg = home.load_config().unwrap_or_default();
    let now = unix_now();
    let mut exclude = cfg.exclude.clone();
    exclude.extend(cfg.performance.game_processes.iter().cloned());
    let rails = Guardrails::current(&exclude);
    let mut signer = |p: &str| {
        let sig = trust::verify(Path::new(p));
        (sig.is_signed(), sig.describe())
    };
    let (programs, more_programs) =
        programs(started_since(now.saturating_sub(PROGRAM_WINDOW_SECS)), &rails, &mut signer);
    Report {
        started,
        programs,
        more_programs,
        startup: startup_lines(alerts::recent(home, 500), &local_text(now.saturating_sub(STARTUP_WINDOW_SECS))),
        events: event_lines(behavior::recent_log(home, 200), &local_text(now.saturating_sub(PROGRAM_WINDOW_SECS))),
        ..Report::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rails() -> Guardrails {
        Guardrails {
            own_pid: 1,
            own_dirs: vec![r"c:\program files\dwarpal".into()],
            exclude: vec!["riot games".into()],
            system_root: r"c:\windows".into(),
        }
    }

    fn s(image: &str, at: u64) -> Started {
        Started { image: image.into(), at }
    }

    #[test]
    fn unsigned_programs_come_first_and_games_are_never_looked_at() {
        let list = vec![
            s(r"C:\Program Files\App\app.exe", 50),
            s(r"C:\Users\b\Downloads\new.exe", 10),
            s(r"C:\Users\b\Downloads\NEW.exe", 20),
            s(r"C:\Riot Games\VALORANT\live\game.exe", 90),
            s(r"C:\x\vgc.exe", 90),
            s(r"C:\Program Files\Dwarpal\dwarpal.exe", 90),
            s(r"C:\Windows\System32\svchost.exe", 90),
            s(r"C:\Windows\System32\cmd.exe", 5),
        ];
        let mut asked = Vec::new();
        let (p, more) = programs(list, &rails(), &mut |x| {
            asked.push(x.to_lowercase());
            (!x.to_lowercase().contains("downloads"), "x".into())
        });
        let names: Vec<&str> = p.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, vec!["new.exe", "app.exe", "cmd.exe"]);
        assert_eq!((p[0].count, p[0].started_unix, more), (2, 20, 0));
        assert!(!asked.iter().any(|a| a.contains("riot") || a.contains("vgc")));
    }

    #[test]
    fn long_lists_are_cut_and_counted() {
        let list = (0..300).map(|i| s(&format!(r"C:\x\{i}.exe"), i)).collect();
        let mut n = 0;
        let (p, more) = programs(list, &rails(), &mut |_| {
            n += 1;
            (true, String::new())
        });
        assert_eq!((p.len(), more, n), (MAX_PROGRAMS, 300 - MAX_PROGRAMS, MAX_IMAGES));
    }

    #[test]
    fn filetimes_before_1970_are_ignored() {
        assert_eq!(unix_of(0), None);
        assert_eq!(unix_of(116_444_736_000_000_000), Some(0));
    }

    #[test]
    fn only_recent_startup_entries_are_shown() {
        let a = |time: &str, kind: &str| alerts::Alert {
            time: time.into(),
            kind: kind.into(),
            subject: time.into(),
            ..alerts::Alert::default()
        };
        let list = vec![
            a("2026-12-20 10:00:00", "persistence"),
            a("2026-12-24 10:00:00", "persistence"),
            a("2026-12-24 11:00:00", "usb"),
        ];
        let l = startup_lines(list, "2026-12-23 12:00:00");
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].time, "2026-12-24 10:00:00");
    }
}
