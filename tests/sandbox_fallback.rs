use dwarpal::config::Home;
use dwarpal::detection::sandbox::{self, Check, Content, Mode, Options};
use std::path::Path;
use std::time::Duration;

#[test]
fn files_are_still_checked_when_the_scan_process_cannot_start() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
    sandbox::use_worker(dir.path().join("missing.exe"));
    sandbox::publish_to(&home);
    let rule = "rule Marker { strings: $a = \"SANDBOX-TEST-MARKER\" condition: $a }".to_string();
    let options = Options { sandbox: true, max_bytes: 1 << 20, timeout: Duration::from_secs(5) };
    let c = Content::new(&home, &[rule], options, None);
    assert_eq!(c.scan(Path::new("a"), "1", b"SANDBOX-TEST-MARKER"), Check::Found("YARA.Marker".into()));
    assert_eq!(c.scan(Path::new("a"), "2", b"fine"), Check::Clear);
    let status = sandbox::status(&home, true);
    assert_eq!(status.mode, Mode::Fallback);
    assert!(status.line().contains("NOT WORKING"));
}
