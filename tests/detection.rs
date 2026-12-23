mod common;

use common::{test_malware, Sandbox};
use dwarpal::detection::Verdict;

#[test]
fn clean_file_is_clean() {
    let sb = Sandbox::new();
    let f = sb.file("notes.txt", b"just some ordinary text");
    assert!(matches!(sb.scanner().scan_file(&f).unwrap(), Verdict::Clean));
}

#[test]
fn pattern_signature_is_detected() {
    let sb = Sandbox::new();
    let f = sb.file("dropper.bin", &test_malware());
    match sb.scanner().scan_file(&f).unwrap() {
        Verdict::Malicious { threat } => assert_eq!(threat, "Dwarpal.SelfTest"),
        v => panic!("expected malicious, got {v:?}"),
    }
}

#[test]
fn hash_signature_is_detected_even_above_size_limit() {
    let mut sb = Sandbox::new();
    let data = vec![7u8; 4096];
    let f = sb.file("big.bin", &data);
    let mut sigs = dwarpal::detection::SignatureFile::builtin();
    sigs.hashes.push(dwarpal::detection::signatures::HashSig {
        name: "Test.Hash".into(),
        sha256: dwarpal::util::sha256_bytes(&data),
    });
    dwarpal::util::write_json_atomic(&sb.home.signatures_path(), &sigs).unwrap();
    sb.cfg.max_scan_bytes = 1024;
    assert!(matches!(sb.scanner().scan_file(&f).unwrap(), Verdict::Malicious { .. }));
}

#[test]
fn heuristics_score_ascii_and_utf16() {
    let sb = Sandbox::new();
    let text = ["vssadmin", "delete", "shadows"].join(" ") + " / " + &["recoveryenabled", "no"].join(" ");
    let ascii = sb.file("a.txt", text.as_bytes());
    let wide: Vec<u8> = text.bytes().flat_map(|b| [b, 0]).collect();
    let utf16 = sb.file("w.txt", &wide);
    for f in [ascii, utf16] {
        match sb.scanner().scan_file(&f).unwrap() {
            Verdict::Suspicious { score, .. } => assert_eq!(score, 85),
            v => panic!("expected suspicious for {}, got {v:?}", f.display()),
        }
    }
}

#[test]
fn double_extension_alone_is_below_threshold() {
    let sb = Sandbox::new();
    let f = sb.file("invoice.pdf.exe", b"nothing special");
    assert!(matches!(sb.scanner().scan_file(&f).unwrap(), Verdict::Clean));
}

#[test]
fn data_directory_is_excluded() {
    let sb = Sandbox::new();
    let scanner = sb.scanner();
    assert!(scanner.is_excluded(&sb.home.quarantine_dir().join("x.bin")));
    assert!(!scanner.is_excluded(&sb.work.join("x.bin")));
}
