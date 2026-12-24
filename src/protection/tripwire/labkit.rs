use super::attrib::{self, Facts, Proc};
use super::decoy::Rng;
use super::detect::{self, Change};
use super::signs::{self, Scene, Soft};
use super::{Monitor, Trigger, TripwireState, SETTLE};
use crate::config::{Config, Home};
use crate::util::normalize;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone)]
pub(crate) enum Op {
    Write(String, Vec<u8>),
    Create(String, Vec<u8>),
    Rename(String, String),
    Delete(String),
    WriteDecoy(usize, Vec<u8>),
    RenameDecoy(usize, String),
    DeleteDecoy(usize),
}

#[derive(Debug, Clone)]
pub(crate) struct Step {
    pub at_ms: u64,
    pub op: Op,
}

#[derive(Debug, Clone)]
pub(crate) struct Writer {
    pub image: &'static str,
    pub signed: bool,
    pub holds: bool,
    pub bytes: u64,
    pub minutes_running: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Seen {
    Quiet,
    Alert { trigger: &'static str, step: usize, chosen: Option<String> },
}

pub(crate) fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = Rng::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    (0..len).map(|_| rng.below(256) as u8).collect()
}

fn age(path: &Path) {
    use std::os::windows::fs::FileTimesExt;
    let then = SystemTime::now() - Duration::from_secs(3600);
    let times = fs::FileTimes::new().set_created(then).set_modified(then);
    fs::OpenOptions::new().write(true).open(path).and_then(|f| f.set_times(times)).unwrap();
}

fn scene(writer: &Writer) -> Scene {
    let now = attrib::now_filetime();
    let proc = |pid: u32, image: &str, bytes: u64, minutes: u64| Proc {
        pid,
        ppid: 900_000,
        name: image.rsplit('\\').next().unwrap_or(image).to_lowercase(),
        path: Some(PathBuf::from(image)),
        created: now - minutes * 60 * 10_000_000,
        write_bytes: bytes,
        write_ops: bytes / 4096 + 1,
    };
    let procs = vec![
        proc(900_001, writer.image, writer.bytes, writer.minutes_running),
        proc(900_002, r"C:\Program Files\Google\Chrome\Application\chrome.exe", 400_000, 240),
        proc(900_003, r"C:\Users\tester\AppData\Local\Microsoft\OneDrive\OneDrive.exe", 90_000, 240),
        proc(900_004, r"C:\Users\tester\AppData\Local\Discord\app-1.0.9163\Discord.exe", 60_000, 120),
    ];
    let holders = if writer.holds { vec![(900_001, 0)] } else { vec![] };
    Scene { procs, base: attrib::IoBase::new(), holders, now_filetime: now }
}

fn choose(mon: &Monitor, trigger: &Trigger, writer: &Writer) -> Option<String> {
    let s = scene(writer);
    let facts = Facts { now_filetime: s.now_filetime, files_touched: mon.touched(trigger).len() };
    let own = PathBuf::from(writer.image);
    let signed = |p: &Path| p != own || writer.signed;
    let ranked = attrib::rank(&s.procs, &s.base, &s.holders, &mon.policy, facts, &signed);
    attrib::choose(&ranked, mon.cfg.min_confidence).map(|s| s.proc.name.clone())
}

fn reported(mon: &Monitor, trigger: &Trigger, writer: &Writer) -> bool {
    let Trigger::Soft(Soft::Packed { files, .. }) = trigger else { return true };
    let own = PathBuf::from(writer.image);
    let signed = |p: &Path| p != own || writer.signed;
    signs::packer(&scene(writer), &mon.policy, mon.cfg.min_confidence, files.len(), &signed).is_some()
}

pub(crate) fn play(root: &Path, before: &[(String, Vec<u8>)], steps: &[Step], writer: &Writer) -> Seen {
    let home = Home::resolve(Some(root.join("home"))).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    let docs = normalize(&root.join("docs"));
    let mut cfg = Config::default();
    cfg.watch_paths.clear();
    cfg.tripwire.default_folders = false;
    cfg.tripwire.folders = vec![docs.clone()];
    home.save_config(&cfg).unwrap();
    let at = |rel: &str| docs.join(rel);
    for (rel, data) in before {
        let p = at(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        age(&p);
    }
    super::place(&home, &cfg).unwrap();
    let mut decoys: Vec<PathBuf> = TripwireState::load(&home).decoys.into_iter().map(|d| d.path).collect();
    decoys.sort();
    let mut mon = Monitor::new(&home, &cfg);
    mon.candidates = Some(Default::default());
    let start = Instant::now();
    let mut result = None;
    for (i, step) in steps.iter().enumerate() {
        let now = start + Duration::from_millis(step.at_ms);
        if let Some(t) = settle(&mut mon, now).filter(|t| reported(&mon, t, writer)) {
            result = Some((t, i));
            break;
        }
        let mut hit_decoy = false;
        match &step.op {
            Op::Write(rel, data) => {
                fs::write(at(rel), data).unwrap();
                changed(&mut mon, at(rel), Change::Modified, now);
            }
            Op::Create(rel, data) => {
                fs::create_dir_all(at(rel).parent().unwrap()).unwrap();
                fs::write(at(rel), data).unwrap();
                changed(&mut mon, at(rel), Change::Created, now);
            }
            Op::Rename(from, to) => {
                fs::rename(at(from), at(to)).unwrap();
                mon.vanished.push(at(from), now);
                mon.renames.push((at(from), at(to), now));
                if !mon.ignored(&at(to)) {
                    mon.pending.insert(at(to), (Change::Renamed { from: at(from) }, now));
                }
            }
            Op::Delete(rel) => {
                fs::remove_file(at(rel)).unwrap();
                if !mon.ignored(&at(rel)) {
                    mon.signs.gone(&at(rel), now);
                }
                mon.vanished.push(at(rel), now);
            }
            Op::WriteDecoy(n, data) => {
                super::decoy::unhide(&decoys[*n]);
                fs::write(&decoys[*n], data).unwrap();
                hit_decoy = true;
            }
            Op::RenameDecoy(n, ext) => {
                let mut to = decoys[*n].clone().into_os_string();
                to.push(ext);
                fs::rename(&decoys[*n], to).unwrap();
                hit_decoy = true;
            }
            Op::DeleteDecoy(n) => {
                super::decoy::unhide(&decoys[*n]);
                fs::remove_file(&decoys[*n]).unwrap();
                hit_decoy = true;
            }
        }
        if hit_decoy {
            let damaged = mon.damaged_decoys(true);
            if !damaged.is_empty() {
                result = Some((Trigger::Decoy(damaged), i));
                break;
            }
        }
    }
    if result.is_none() {
        let last = steps.last().map(|s| s.at_ms).unwrap_or(0) + 1000;
        result = settle(&mut mon, start + Duration::from_millis(last))
            .filter(|t| reported(&mon, t, writer))
            .map(|t| (t, steps.len()));
    }
    let seen = match result {
        None => Seen::Quiet,
        Some((t, step)) => Seen::Alert {
            trigger: match t {
                Trigger::Decoy(_) => "decoy",
                Trigger::Burst(_) => "burst",
                Trigger::Soft(_) => "notice",
            },
            step,
            chosen: if matches!(t, Trigger::Soft(_)) { None } else { choose(&mon, &t, writer) },
        },
    };
    let _ = super::remove(&home);
    seen
}

fn changed(mon: &mut Monitor, path: PathBuf, change: Change, now: Instant) {
    if !mon.ignored(&path) {
        mon.pending.entry(path).or_insert((change, now)).1 = now;
    }
}

fn settle(mon: &mut Monitor, now: Instant) -> Option<Trigger> {
    let mut ready: Vec<(PathBuf, Change, Instant)> = mon
        .pending
        .iter()
        .filter(|(_, (_, t))| now.saturating_duration_since(*t) >= SETTLE)
        .map(|(p, (c, t))| (p.clone(), c.clone(), *t))
        .collect();
    ready.sort_by_key(|r| r.2);
    let mut fired = false;
    for (path, change, t) in ready {
        mon.pending.remove(&path);
        fired |= mon.absorb(path, &change, t + SETTLE);
    }
    mon.verdict(fired, now)
}

#[test]
fn noise_looks_encrypted() {
    assert!(detect::entropy(&noise(3, 4096)) > 7.9);
}
