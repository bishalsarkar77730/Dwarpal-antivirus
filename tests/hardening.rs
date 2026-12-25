use dwarpal::config::{Config, Home};
use dwarpal::protection::quarantine::Quarantine;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Lab {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    secure: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let secure = tmp.path().join("secure");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&secure).unwrap();
        Self { home, secure, _tmp: tmp }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_dwarpal"))
            .arg("--home")
            .arg(&self.home)
            .args(args)
            .env_remove("DWARPAL_HOME")
            .env("DWARPAL_SECURE_ROOT", &self.secure)
            .env("RUST_LOG", "off")
            .output()
            .unwrap()
    }

    fn file(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.home.parent().unwrap().join(name);
        fs::write(&p, data).unwrap();
        p
    }
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!("{e}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    })
}

fn settings(max: u64) -> Vec<u8> {
    let cfg = Config { max_protect_bytes: max, ..Config::default() };
    serde_json::to_vec_pretty(&cfg).unwrap()
}

fn elevated() -> bool {
    dwarpal::platform::is_elevated()
}

#[test]
fn config_apply_writes_the_protected_settings() {
    if elevated() {
        return;
    }
    let lab = Lab::new();
    let file = lab.file("new.json", &settings(12_345));
    let out = lab.run(&["config", "apply", file.to_str().unwrap(), "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(json(&out)["applied"], true);
    assert!(lab.secure.join("config.json").is_file());
    assert!(!lab.home.join("config.json").exists());
    let show = json(&lab.run(&["config", "show", "--json"]));
    assert_eq!(show["hardened"], true);
    assert_eq!(show["writable"], true);
    assert_eq!(show["config"]["max_protect_bytes"], 12_345);
    assert_eq!(Path::new(show["secure_root"].as_str().unwrap()), dwarpal::util::normalize(&lab.secure));
}

#[test]
fn config_apply_rejects_a_bad_file_without_touching_settings() {
    let lab = Lab::new();
    let file = lab.file("bad.json", b"[1, 2, 3]");
    let out = lab.run(&["config", "apply", file.to_str().unwrap(), "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json(&out)["applied"], false);
    assert!(!lab.secure.join("config.json").exists());
    assert!(!lab.home.join("config.json").exists());
}

#[test]
fn protected_changes_exit_with_code_5_when_the_folder_is_locked() {
    if elevated() || cfg!(not(windows)) {
        return;
    }
    let lab = Lab::new();
    let file = lab.file("new.json", &settings(777));
    dwarpal::platform::secure::apply(&lab.secure, dwarpal::platform::secure::PROTECTED_DACL).unwrap();
    let apply = lab.run(&["config", "apply", file.to_str().unwrap()]);
    let stealer = lab.run(&["stealer", "arm"]);
    let db = lab.run(&["db", "location", "--set", lab.home.join("db").to_str().unwrap()]);
    let show = lab.run(&["config", "show", "--json"]);
    dwarpal::platform::secure::apply(&lab.secure, "D:(A;OICI;FA;;;WD)").unwrap();
    assert_eq!(apply.status.code(), Some(5), "{}", String::from_utf8_lossy(&apply.stderr));
    assert!(String::from_utf8_lossy(&apply.stderr).contains("administrator"));
    assert_eq!(stealer.status.code(), Some(5), "{}", String::from_utf8_lossy(&stealer.stderr));
    assert_eq!(db.status.code(), Some(5), "{}", String::from_utf8_lossy(&db.stderr));
    assert_eq!(json(&show)["writable"], false);
    assert!(!lab.secure.join("config.json").exists());
}

#[test]
fn quarantine_list_marks_which_store_holds_each_file() {
    if elevated() {
        return;
    }
    let lab = Lab::new();
    let hardened = Home::with_secure_root(lab.home.clone(), lab.secure.clone());
    Quarantine::new(&hardened).isolate_bytes(&lab.home.join("a.exe"), b"one".to_vec(), "Test.A").unwrap();
    let plain = Lab::new();
    let home = Home::resolve(Some(plain.home.clone())).unwrap();
    Quarantine::new(&home).isolate_bytes(&plain.home.join("b.exe"), b"two".to_vec(), "Test.B").unwrap();

    let list = json(&lab.run(&["quarantine", "list", "--json"]));
    let entries = list.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["store"], "protected");
    assert_eq!(entries[0]["needs_admin"], false);

    let out = Command::new(env!("CARGO_BIN_EXE_dwarpal"))
        .arg("--home")
        .arg(&plain.home)
        .args(["quarantine", "list", "--json"])
        .env_remove("DWARPAL_HOME")
        .env_remove("DWARPAL_SECURE_ROOT")
        .output()
        .unwrap();
    let list = json(&out);
    let entries = list.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["store"], "user");
    assert_eq!(entries[0]["needs_admin"], false);
}
