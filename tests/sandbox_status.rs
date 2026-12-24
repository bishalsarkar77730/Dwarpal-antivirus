#![cfg(windows)]

use dwarpal::config::Home;
use dwarpal::detection::feeds::{self, DbManifest, FileRecord};
use dwarpal::detection::sandbox::{self, Mode};
use dwarpal::detection::{Scanner, Verdict};
use dwarpal::platform::process_alive;
use dwarpal::util::sha256_bytes;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const RULES: &str = r#"rule Marker { meta: author = "Ana" strings: $a = "SANDBOX-TEST-MARKER" condition: $a }"#;

#[test]
fn the_scanner_uses_the_scan_process() {
    sandbox::use_worker(PathBuf::from(env!("CARGO_BIN_EXE_dwarpal")));
    let folder = tempfile::tempdir().unwrap();
    let home = Home::resolve(Some(folder.path().join("home"))).unwrap();
    let mut cfg = home.load_config().unwrap();
    let dir = feeds::db_dir(&home, &cfg.detection);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(feeds::RULES_FILE), RULES).unwrap();
    let record = FileRecord { sha256: sha256_bytes(RULES.as_bytes()), size: RULES.len() as u64 };
    let files = [(feeds::RULES_FILE.to_string(), record)].into();
    DbManifest { version: 7, files, ..DbManifest::default() }.save(&home).unwrap();
    sandbox::publish_to(&home);
    let scanner = Scanner::new(&home, &cfg).unwrap();
    let found = scanner.scan_bytes(Path::new("a.txt"), b"SANDBOX-TEST-MARKER");
    assert!(matches!(found, Verdict::Malicious { threat } if threat == "YARA.Marker (rule by Ana)"));
    let status = sandbox::status(&home, true);
    assert_eq!(status.mode, Mode::On, "the strictest lock has to work: {status:?}");
    let pid = status.worker_pid.unwrap();
    assert!(pid != std::process::id() && process_alive(pid));
    drop(scanner);
    let waited = Instant::now();
    while process_alive(pid) {
        assert!(waited.elapsed() < Duration::from_secs(20), "the scan process ends with its scanner");
        std::thread::sleep(Duration::from_millis(50));
    }
    cfg.detection.sandbox = false;
    let plain = Scanner::new(&home, &cfg).unwrap();
    assert!(matches!(plain.scan_bytes(Path::new("a"), b"SANDBOX-TEST-MARKER"), Verdict::Malicious { .. }));
}
