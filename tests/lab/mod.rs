mod attacks;
mod files;
mod more;
mod normal;
mod proc;
mod report;
mod run;
mod scripts;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const HOLDOUT_SEED: &str = "dwarpal-lab-holdout-1:";

#[derive(Debug, Clone)]
pub enum Event {
    Procs(Vec<proc::P>),
    Files(files::FileSim),
    Reads(more::ReadSim),
    Startup(more::StartSim),
    Clip(Vec<more::Copy>),
    Link(String),
    Package(Vec<(String, String)>),
    Usb(Vec<more::UsbItem>),
    Remote(more::RemoteSim),
    Extension(more::ExtSim),
    Script(scripts::Script),
}

impl Event {
    fn engine(&self) -> &'static str {
        match self {
            Event::Procs(_) => "behaviour rules",
            Event::Files(_) => "ransomware tripwire",
            Event::Reads(_) => "password stealer guard",
            Event::Startup(_) => "startup monitor",
            Event::Clip(_) => "clipboard guard",
            Event::Link(_) => "link checker",
            Event::Package(_) => "package checks",
            Event::Usb(_) => "USB scan",
            Event::Remote(_) => "remote access guard",
            Event::Extension(_) => "browser add-on checks",
            Event::Script(_) => "script text scan",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Case {
    pub key: String,
    pub scenario: String,
    pub group: &'static str,
    pub attack: bool,
    pub event: Event,
}

impl Case {
    pub fn attack(technique: &'static str, scenario: &str, id: &str, event: Event) -> Case {
        Case { key: format!("attack:{id}"), scenario: scenario.into(), group: technique, attack: true, event }
    }

    pub fn normal(area: &'static str, id: &str, event: Event) -> Case {
        Case { key: format!("normal:{area}/{id}"), scenario: id.into(), group: area, attack: false, event }
    }

    fn held_out(&self) -> bool {
        let digest = crate::util::sha256_bytes(format!("{HOLDOUT_SEED}{}", self.scenario).as_bytes());
        self.attack && u32::from_str_radix(&digest[..8], 16).unwrap().is_multiple_of(3)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    Quiet,
    Logged,
    Warned,
    Stopped,
}

impl Level {
    pub fn word(self, attack: bool) -> &'static str {
        match (self, attack) {
            (Level::Stopped, true) => "stopped",
            (Level::Warned, true) => "warned only",
            (Level::Logged, true) => "logged only",
            (Level::Quiet, true) => "missed",
            (Level::Stopped, false) => "wrongly stopped",
            (Level::Warned, false) => "warned",
            (_, false) => "fine",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Row {
    pub key: String,
    pub group: &'static str,
    pub engine: &'static str,
    pub attack: bool,
    pub held_out: bool,
    pub level: Level,
}

fn all() -> Vec<Case> {
    let mut out = attacks::all();
    out.extend(normal::all());
    out.extend(files::attacks());
    out.extend(files::normal());
    out.extend(more::all());
    out.extend(scripts::all().into_iter().map(|s| {
        let id = format!("script-{}", s.id);
        Case::normal("scripts", &id, Event::Script(s))
    }));
    out
}

pub fn worse(attack: bool, before: Level, after: Level) -> bool {
    let noise = |l: Level| if l == Level::Logged { Level::Quiet } else { l };
    if attack {
        after < before
    } else {
        noise(after) > noise(before)
    }
}

fn flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1")
}

fn baseline_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("lab").join("baseline.json")
}

#[test]
fn case_list_is_sound() {
    let cases = all();
    let mut seen = BTreeSet::new();
    let twice: Vec<&str> = cases.iter().filter(|c| !seen.insert(&c.key)).map(|c| c.key.as_str()).collect();
    assert!(twice.is_empty(), "used twice: {twice:?}");
    let attacks = cases.iter().filter(|c| c.attack).count();
    let held = cases.iter().filter(|c| c.held_out()).count();
    assert!(attacks >= 100, "{attacks} attack cases");
    assert!(cases.len() - attacks >= 100, "{} normal cases", cases.len() - attacks);
    assert!(held * 5 > attacks && held * 2 < attacks, "{held} of {attacks} attack cases are held out");
}

#[test]
fn worse_means_less_protection_or_more_noise() {
    assert!(worse(true, Level::Stopped, Level::Warned));
    assert!(!worse(true, Level::Quiet, Level::Logged));
    assert!(worse(false, Level::Logged, Level::Warned));
    assert!(!worse(false, Level::Quiet, Level::Logged));
    assert!(!worse(false, Level::Stopped, Level::Warned));
}

#[test]
fn detection_lab_matches_the_stored_baseline() {
    let cases = all();
    let lab = run::Lab::new();
    let rows: Vec<Row> = cases
        .iter()
        .map(|c| Row {
            key: c.key.clone(),
            group: c.group,
            engine: c.event.engine(),
            attack: c.attack,
            held_out: c.held_out(),
            level: lab.run(&c.event),
        })
        .collect();
    let show = flag("DWARPAL_LAB_SHOW_HELD_OUT");
    let text = report::markdown(&rows, show);
    println!("{text}");
    if let Some(dir) = std::env::var_os("DWARPAL_LAB_OUT").filter(|d| !d.is_empty()).map(PathBuf::from) {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("detection-lab.md"), &text).unwrap();
        std::fs::write(dir.join("detection-lab.json"), report::json(&rows, show)).unwrap();
    }
    let now: BTreeMap<String, Level> = rows.iter().map(|r| (r.key.clone(), r.level)).collect();
    if flag("DWARPAL_LAB_SAVE_BASELINE") {
        std::fs::write(baseline_path(), serde_json::to_string_pretty(&now).unwrap() + "\n").unwrap();
        return;
    }
    let stored = std::fs::read_to_string(baseline_path())
        .expect("no stored baseline yet: run once with DWARPAL_LAB_SAVE_BASELINE=1");
    let stored: BTreeMap<String, Level> = serde_json::from_str(&stored).unwrap();
    let gone: Vec<&String> = stored.keys().filter(|k| !now.contains_key(*k)).collect();
    let mut held = 0;
    let mut named = Vec::new();
    for r in &rows {
        let Some(before) = stored.get(&r.key).filter(|b| worse(r.attack, **b, r.level)) else { continue };
        if r.held_out && !show {
            held += 1;
        } else {
            named.push(format!("{}: {} -> {}", r.key, before.word(r.attack), r.level.word(r.attack)));
        }
    }
    assert!(gone.is_empty(), "in the baseline but no longer tested: {gone:?}");
    assert!(named.is_empty() && held == 0, "worse than the baseline: {named:#?} and {held} held-out cases");
}
