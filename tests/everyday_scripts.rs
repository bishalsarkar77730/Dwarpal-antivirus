#![cfg(windows)]

use dwarpal::config::Home;
use dwarpal::detection::feeds::{self, DbManifest, FileRecord};
use dwarpal::detection::sandbox;
use dwarpal::protection::scripts::{Judge, Ruling};
use dwarpal::util::sha256_bytes;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const ENDINGS: &[&str] = &["ps1", "psm1", "psd1", "vbs", "js", "wsf"];

#[test]
#[ignore = "needs DWARPAL_BENCH_RULES and DWARPAL_BENCH_DIR (folders separated by ;)"]
fn normal_scripts_are_not_blocked() {
    sandbox::use_worker(PathBuf::from(env!("CARGO_BIN_EXE_dwarpal")));
    let folder = tempfile::tempdir().unwrap();
    let home = Home::resolve(Some(folder.path().join("home"))).unwrap();
    let cfg = home.load_config().unwrap();
    let dir = feeds::db_dir(&home, &cfg.detection);
    std::fs::create_dir_all(&dir).unwrap();
    let rules = std::fs::read(std::env::var("DWARPAL_BENCH_RULES").unwrap()).unwrap();
    std::fs::write(dir.join(feeds::RULES_FILE), &rules).unwrap();
    let record = FileRecord { sha256: sha256_bytes(&rules), size: rules.len() as u64 };
    let files = [(feeds::RULES_FILE.to_string(), record)].into();
    DbManifest { version: 7, files, ..DbManifest::default() }.save(&home).unwrap();
    let judge = Judge::new(&home, &cfg).unwrap();
    let started = Instant::now();
    judge.rule("", b"Get-Date");
    println!("ready in {:?}", started.elapsed());
    let (mut times, mut flagged, mut blocked) = (Vec::new(), 0, 0);
    let limit = Instant::now();
    for root in std::env::var("DWARPAL_BENCH_DIR").unwrap().split(';') {
        for e in walkdir::WalkDir::new(root).into_iter().flatten().filter(|e| e.file_type().is_file()) {
            let ending = e.path().extension().unwrap_or_default().to_string_lossy().to_lowercase();
            if !ENDINGS.contains(&ending.as_str()) || limit.elapsed() > Duration::from_secs(90) {
                continue;
            }
            let Ok(data) = std::fs::read(e.path()) else { continue };
            let one = Instant::now();
            let ruling = judge.rule("", &data);
            times.push((one.elapsed(), e.path().to_path_buf()));
            if ruling != Ruling::Clean {
                println!("{ruling:?} {}", e.path().display());
                flagged += usize::from(!matches!(ruling, Ruling::Note(_)));
                blocked += usize::from(matches!(ruling, Ruling::Bad(_)));
            }
        }
    }
    times.sort();
    let at = |p: usize| times[(times.len() - 1) * p / 100].0;
    println!("{} scripts, {flagged} flagged, {blocked} would be blocked", times.len());
    println!("median {:?}, p95 {:?}, p99 {:?}, slowest {:?}", at(50), at(95), at(99), times.last().unwrap());
    assert_eq!(blocked, 0);
}
