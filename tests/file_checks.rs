mod common;
#[path = "../src/detection/inspect/samples.rs"]
mod samples;

use common::Sandbox;
use dwarpal::alerts;
use dwarpal::detection::scanner::Verdict;
use dwarpal::detection::Scanner;

fn risky_macro() -> String {
    samples::vba::starter(&samples::vba::launch("tool.exe"))
}

fn document(code: &str) -> Vec<u8> {
    samples::zipped(&[("word/vbaProject.bin", samples::vba::file("", code)), ("word/document.xml", b"<a/>".to_vec())])
}

fn fake_bank() -> Vec<u8> {
    samples::apk("com.helper.app", "SBI KYC", &["android.permission.READ_SMS"], vec![samples::launcher()])
}

#[test]
fn documents_are_warned_about_and_never_called_malware() {
    let s = Sandbox::new();
    let scanner = s.scanner();
    let bad = s.file("invoice.docm", &document(&risky_macro()));
    let v = scanner.scan_file(&bad).unwrap();
    assert!(v.file_check_only() && !v.app_only(), "{v:?}");
    let plain = s.file("plain.docm", &document("Sub A()\r\nRange(\"A1\") = 1\r\nEnd Sub"));
    assert!(matches!(scanner.scan_file(&plain).unwrap(), Verdict::Clean));
    let data = document(&risky_macro());
    assert!(matches!(scanner.scan_bytes(&bad, &data), Verdict::Clean));
    assert!(scanner.member_warning("invoice.docm", &data).is_some());
    assert!(scanner.member_warning("invoice.txt", &data).is_none());
}

#[test]
fn risky_apps_get_one_clear_warning() {
    let mut s = Sandbox::new();
    let path = s.file("bank.apk", &fake_bank());
    match s.scanner().scan_file(&path).unwrap() {
        Verdict::Suspicious { reasons, .. } => {
            assert_eq!(reasons.len(), 1);
            assert!(reasons[0].contains("SBI") && reasons[0].contains("WhatsApp"), "{reasons:?}");
        }
        other => panic!("{other:?}"),
    }
    let chess = s.file("chess.apk", &samples::apk("com.chess", "Chess", &[], vec![samples::launcher()]));
    assert!(matches!(s.scanner().scan_file(&chess).unwrap(), Verdict::Clean));
    s.cfg.max_scan_bytes = 100;
    let v = Scanner::new(&s.home, &s.cfg).unwrap().scan_file(&path).unwrap();
    assert!(v.app_only(), "{v:?}");
    s.cfg.file_checks.android = false;
    let v = Scanner::new(&s.home, &s.cfg).unwrap().scan_file(&path).unwrap();
    assert!(matches!(v, Verdict::Clean));
}

#[test]
fn an_unreadable_app_is_reported_and_not_called_clean() {
    let s = Sandbox::new();
    let path = s.file("odd.apk", &samples::zipped(&[("AndroidManifest.xml", vec![0; 64])]));
    let checked = s.scanner().scan_file_checked(&path).unwrap();
    assert!(checked.unchecked.is_some());
    let told = alerts::recent(&s.home, 10);
    assert!(told.iter().any(|a| a.kind == "scan-incomplete" && a.subject == path.display().to_string()));
}
