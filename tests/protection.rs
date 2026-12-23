mod common;

use common::{read, test_malware, Sandbox};
use dwarpal::protection::{Heal, Quarantine, Vault};
use std::fs;

#[test]
fn quarantine_round_trip() {
    let sb = Sandbox::new();
    let f = sb.file("evil.exe", &test_malware());
    let q = Quarantine::new(&sb.home);

    let entry = q.isolate(&f, "Dwarpal.SelfTest").unwrap();
    assert!(!f.exists(), "original must be removed");
    assert_eq!(q.list().unwrap().len(), 1);

    let blob = fs::read(sb.home.quarantine_dir().join(format!("{}.bin", entry.id))).unwrap();
    assert_ne!(blob, test_malware());

    q.restore(&entry.id, false).unwrap();
    assert_eq!(read(&f), test_malware());
    assert!(q.list().unwrap().is_empty());
}

#[test]
fn quarantine_restore_refuses_to_overwrite() {
    let sb = Sandbox::new();
    let f = sb.file("evil.exe", &test_malware());
    let q = Quarantine::new(&sb.home);
    let entry = q.isolate(&f, "x").unwrap();
    fs::write(&f, b"new file").unwrap();
    assert!(q.restore(&entry.id, false).is_err());
    q.restore(&entry.id, true).unwrap();
    assert_eq!(read(&f), test_malware());
}

#[test]
fn vault_heals_modified_deleted_and_encrypted_files() {
    let sb = Sandbox::new();
    let doc = sb.file("docs/report.txt", b"quarterly numbers");
    let img = sb.file("docs/sub/photo.jpg", b"\xFF\xD8 jpeg bytes");
    let vault = Vault::new(&sb.home, &sb.cfg);
    let rep = vault.protect(&sb.work.join("docs"), &sb.scanner()).unwrap();
    assert_eq!(rep.files, 2);

    fs::write(&doc, b"\x00encrypted garbage\x00").unwrap();
    fs::remove_dir_all(sb.work.join("docs/sub")).unwrap();

    let m = vault.load().unwrap();
    let healed = vault.heal_all(&m);
    assert_eq!(healed.restored.len(), 2);
    assert!(healed.failed.is_empty());
    assert_eq!(read(&doc), b"quarterly numbers");
    assert_eq!(read(&img), b"\xFF\xD8 jpeg bytes");

    assert!(matches!(vault.heal_path(&m, &doc), Heal::Intact));
}

#[test]
fn vault_refuses_to_baseline_malware() {
    let sb = Sandbox::new();
    sb.file("docs/ok.txt", b"fine");
    sb.file("docs/bad.exe", &test_malware());
    let vault = Vault::new(&sb.home, &sb.cfg);
    let rep = vault.protect(&sb.work.join("docs"), &sb.scanner()).unwrap();
    assert_eq!(rep.files, 1);
    assert_eq!(rep.refused.len(), 1);
}

#[test]
fn vault_detects_corrupted_backup() {
    let sb = Sandbox::new();
    let doc = sb.file("docs/a.txt", b"original");
    let vault = Vault::new(&sb.home, &sb.cfg);
    vault.protect(&sb.work.join("docs"), &sb.scanner()).unwrap();
    for obj in fs::read_dir(sb.home.objects_dir()).unwrap() {
        fs::write(obj.unwrap().path(), b"tampered backup").unwrap();
    }
    fs::write(&doc, b"changed").unwrap();
    let m = vault.load().unwrap();
    assert!(matches!(vault.heal_path(&m, &doc), Heal::Failed(_)));
    assert_eq!(read(&doc), b"changed", "a corrupted backup must never be written out");
}

#[test]
fn unprotect_releases_files_and_vault_objects() {
    let sb = Sandbox::new();
    sb.file("docs/a.txt", b"a");
    let vault = Vault::new(&sb.home, &sb.cfg);
    vault.protect(&sb.work.join("docs"), &sb.scanner()).unwrap();
    assert_eq!(vault.unprotect(&sb.work.join("docs")).unwrap(), 1);
    assert_eq!(fs::read_dir(sb.home.objects_dir()).unwrap().count(), 0);
}
