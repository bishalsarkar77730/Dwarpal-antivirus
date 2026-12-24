#![cfg(windows)]

use dwarpal::config::Home;
use dwarpal::detection::sandbox::{self, Check, Content, Options};
use dwarpal::detection::unpack::{Format, Plan, Walked};
use dwarpal::util::sha256_bytes;
use std::io::Write;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const RULES: &str = r#"
import "pe"
rule ELCEEF_HTML_Smuggling_Test { strings: $a = "SANDBOX-PAGE-MARKER" condition: $a }
rule Marker { meta: author = "Ana" strings: $a = "SANDBOX-TEST-MARKER" condition: $a }
rule Program { condition: pe.number_of_sections > 0 and filesize < 200KB }
"#;

fn home() -> (TempDir, Home) {
    sandbox::use_worker(PathBuf::from(env!("CARGO_BIN_EXE_dwarpal")));
    let dir = tempfile::tempdir().unwrap();
    let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
    (dir, home)
}

fn options(sandbox: bool) -> Options {
    Options { sandbox, max_bytes: 8 << 20, timeout: Duration::from_secs(5) }
}

fn content(home: &Home, sandbox: bool) -> Arc<Content> {
    Content::new(home, &[RULES.to_string()], options(sandbox), None)
}

fn check(c: &Arc<Content>, name: &str, data: &[u8]) -> Check {
    c.scan(Path::new(name), &sha256_bytes(data), data)
}

fn zip(path: &Path, files: &[(&str, Vec<u8>)]) {
    let mut z = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
    for (name, data) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap();
}

fn plan(format: Format) -> Plan {
    Plan { format, partial: false, member_max: 1 << 20, total_max: 4 << 20, files_max: usize::MAX, exts: vec![] }
}

fn members(c: &Arc<Content>, path: &Path, format: Format) -> (Vec<(String, usize, Check)>, Walked) {
    let mut out = Vec::new();
    let walked = c.walk(path, &plan(format), true, &mut |m| {
        let check = if m.check == Check::Skipped { check(c, m.name, m.data) } else { m.check };
        out.push((m.name.to_string(), m.data.len(), check));
        ControlFlow::Continue(())
    });
    (out, walked.unwrap())
}

#[test]
fn verdicts_match_the_same_process() {
    let (dir, home) = home();
    let (inside, outside) = (content(&home, false), content(&home, true));
    let noise: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let program = std::fs::read(r"C:\Windows\System32\whoami.exe").unwrap();
    let mut broken = program.clone();
    broken.truncate(900);
    let corpus: Vec<(&str, Vec<u8>)> = vec![
        ("empty.bin", vec![]),
        ("one.bin", vec![0]),
        ("text.txt", b"hello SANDBOX-TEST-MARKER".to_vec()),
        ("page.html", b"SANDBOX-PAGE-MARKER".to_vec()),
        ("page.js", b"SANDBOX-PAGE-MARKER".to_vec()),
        ("noise.bin", noise.clone()),
        ("late.bin", [noise.as_slice(), b"SANDBOX-TEST-MARKER"].concat()),
        ("whoami.exe", program),
        ("broken.exe", broken),
        ("too-big.bin", [vec![1; 8 << 20], b"SANDBOX-TEST-MARKER".to_vec()].concat()),
    ];
    for (name, data) in &corpus {
        assert_eq!(check(&inside, name, data), check(&outside, name, data), "{name}");
    }
    assert_eq!(check(&outside, "text.txt", &corpus[2].1), Check::Found("YARA.Marker (rule by Ana)".into()));
    assert_eq!(outside.rule_count(), 3);
    let path = dir.path().join("all.zip");
    zip(&path, &corpus[..5]);
    let (a, b) = (members(&inside, &path, Format::Zip), members(&outside, &path, Format::Zip));
    assert_eq!(a, b);
    assert_eq!(b.1, Walked { members: 5, problem: None, failed: false });
    let path = dir.path().join("all.tar.gz");
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        std::fs::File::create(&path).unwrap(),
        flate2::Compression::default(),
    ));
    for (name, data) in &corpus[..5] {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_cksum();
        tar.append_data(&mut h, name, data.as_slice()).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
    assert_eq!(members(&inside, &path, Format::Tar), members(&outside, &path, Format::Tar));
}

#[test]
fn archive_limits_and_damage_are_reported_the_same_way() {
    let (dir, home) = home();
    let (inside, outside) = (content(&home, false), content(&home, true));
    let bomb = dir.path().join("bomb.zip");
    let names = ["a", "b", "c", "d", "e", "f", "g"];
    zip(&bomb, &names.map(|n| (n, vec![0u8; 1 << 20])));
    let (a, b) = (members(&inside, &bomb, Format::Zip), members(&outside, &bomb, Format::Zip));
    assert_eq!(a, b);
    assert!(b.0.len() == 4 && b.1.problem.unwrap().contains("bomb"));
    let cut = dir.path().join("cut.zip");
    let bytes = std::fs::read(&bomb).unwrap();
    std::fs::write(&cut, &bytes[..bytes.len() / 2]).unwrap();
    assert_eq!(members(&inside, &cut, Format::Zip), members(&outside, &cut, Format::Zip));
    assert!(members(&outside, &cut, Format::Zip).1.problem.is_some());
    assert_eq!(check(&outside, "a.txt", b"SANDBOX-TEST-MARKER"), Check::Found("YARA.Marker (rule by Ana)".into()));
}

#[test]
fn many_requests_run_at_once() {
    let (_dir, home) = home();
    let c = content(&home, true);
    std::thread::scope(|s| {
        for t in 0..24 {
            let c = &c;
            s.spawn(move || {
                for i in 0..40 {
                    let bad = (t + i) % 3 == 0;
                    let data = format!("{t} {i} {}", if bad { "SANDBOX-TEST-MARKER" } else { "fine" });
                    assert_eq!(matches!(check(c, "x.txt", data.as_bytes()), Check::Found(_)), bad);
                }
            });
        }
    });
}

#[test]
fn a_database_change_never_leaves_a_gap() {
    let (_dir, home) = home();
    let old = content(&home, true);
    assert_eq!(old.rule_count(), 3);
    let more = format!("{RULES}\nrule Newer {{ strings: $a = \"SANDBOX-NEWER-MARKER\" condition: $a }}");
    let new = Content::new(&home, &[more], options(true), Some(Arc::clone(&old)));
    drop(old);
    for _ in 0..50 {
        assert!(matches!(check(&new, "a", b"SANDBOX-TEST-MARKER"), Check::Found(_)));
    }
    assert_eq!(new.rule_count(), 4);
    assert_eq!(check(&new, "a", b"SANDBOX-NEWER-MARKER"), Check::Found("YARA.Newer".into()));
}

#[cfg(debug_assertions)]
mod probes {
    use super::*;

    fn probe(what: &str) -> Vec<u8> {
        format!("{}{what}", sandbox::probe::MARK).into_bytes()
    }

    fn answer(c: &Arc<Content>, what: &str) -> Check {
        check(c, "probe.bin", &probe(what))
    }

    fn incomplete(c: &Check) -> bool {
        matches!(c, Check::Incomplete(_))
    }

    fn still_works(c: &Arc<Content>) {
        assert_eq!(check(c, "a.txt", b"SANDBOX-TEST-MARKER"), Check::Found("YARA.Marker (rule by Ana)".into()));
    }

    #[test]
    fn the_scan_process_is_locked_in() {
        let (dir, home) = home();
        let c = content(&home, true);
        let blocked = Check::Found("YARA.Probe_blocked".into());
        assert_eq!(answer(&c, "ping"), Check::Found("YARA.Probe_allowed".into()));
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, b"private").unwrap();
        assert_eq!(answer(&c, &format!("read|{}", secret.display())), blocked);
        let target = dir.path().join("written.txt");
        assert_eq!(answer(&c, &format!("write|{}", target.display())), blocked);
        assert!(!target.exists());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let connect = answer(&c, &format!("connect|{address}"));
        assert!(connect == blocked || incomplete(&connect), "{connect:?}");
        assert!(listener.accept().is_err());
        assert_eq!(answer(&c, r"spawn|C:\Windows\System32\whoami.exe"), blocked);
        assert_eq!(answer(&c, "environment"), blocked);
        still_works(&c);
    }

    #[test]
    fn crashes_hangs_and_memory_bombs_are_survived() {
        let (_dir, home) = home();
        let options = Options { timeout: Duration::from_millis(200), ..options(true) };
        let c = Content::new(&home, &[RULES.to_string()], options, None);
        for what in ["crash", "bomb", "hang", "panic", "garbage"] {
            assert!(incomplete(&answer(&c, what)), "{what}");
            still_works(&c);
        }
        let again = Instant::now();
        assert!(incomplete(&answer(&c, "crash")));
        assert!(again.elapsed() < Duration::from_secs(1), "a known bad file is not tried again");
        let alerts = dwarpal::alerts::recent(&home, 10);
        assert!(alerts.is_empty(), "only the scanner reports files");
    }

    #[test]
    fn innocent_files_survive_a_crash_next_to_them() {
        let (_dir, home) = home();
        let c = content(&home, true);
        std::thread::scope(|s| {
            for t in 0..8 {
                let c = &c;
                s.spawn(move || {
                    for i in 0..30 {
                        let data = format!("SANDBOX-TEST-MARKER {t} {i}");
                        assert!(matches!(check(c, "x", data.as_bytes()), Check::Found(_)));
                    }
                });
            }
            assert!(incomplete(&answer(&c, "crash")));
        });
    }

    #[test]
    fn an_archive_that_crashes_the_scan_process_is_reported_once() {
        let (dir, home) = home();
        let c = content(&home, true);
        let path = dir.path().join("mixed.zip");
        zip(&path, &[("a.txt", b"one".to_vec()), ("b.txt", b"two".to_vec()), ("c.bin", probe("crash"))]);
        let (seen, walked) = members(&c, &path, Format::Zip);
        assert_eq!(seen.iter().map(|s| s.0.as_str()).collect::<Vec<_>>(), ["a.txt", "b.txt"]);
        assert!(walked.failed && walked.problem.unwrap().contains("could not be fully checked"));
        let alerts = dwarpal::alerts::recent(&home, 10);
        assert_eq!(alerts.iter().filter(|a| a.kind == "scan-incomplete").count(), 1);
        still_works(&c);
    }
}

#[test]
#[ignore = "measures speed; set DWARPAL_BENCH_RULES and DWARPAL_BENCH_DIR"]
fn measure() {
    let (_dir, home) = home();
    let rules = std::fs::read_to_string(std::env::var("DWARPAL_BENCH_RULES").unwrap()).unwrap();
    let files: Vec<PathBuf> = walkdir::WalkDir::new(std::env::var("DWARPAL_BENCH_DIR").unwrap())
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .take(4000)
        .collect();
    for sandboxed in [false, true] {
        let options = Options { max_bytes: 32 << 20, ..options(sandboxed) };
        let c = Content::new(&home, std::slice::from_ref(&rules), options, None);
        let started = Instant::now();
        let count = c.rule_count();
        println!("sandbox {sandboxed}: {count} rules ready in {:?}", started.elapsed());
        let mut times: Vec<Duration> = Vec::with_capacity(files.len());
        let started = Instant::now();
        for f in &files {
            let Ok(data) = std::fs::read(f) else { continue };
            let one = Instant::now();
            c.scan(f, "", &data);
            times.push(one.elapsed());
        }
        times.sort_unstable();
        let at = |p: usize| times.get(times.len() * p / 100).copied().unwrap_or_default();
        let (count, total) = (times.len(), started.elapsed());
        println!("sandbox {sandboxed}: {count} files in {total:?}, median {:?}, p99 {:?}", at(50), at(99));
    }
}
