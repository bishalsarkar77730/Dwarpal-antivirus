#![allow(dead_code)]

use dwarpal::config::{Config, Home};
use dwarpal::detection::Scanner;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub fn test_malware() -> Vec<u8> {
    let marker = ["DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE"].join("-");
    format!("MZ fake payload {marker} trailing bytes").into_bytes()
}

pub struct Sandbox {
    _tmp: TempDir,
    pub home: Home,
    pub work: PathBuf,
    pub cfg: Config,
}

impl Sandbox {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(tmp.path().join("home"))).unwrap();
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let work = dwarpal::util::normalize(&work);
        Self { _tmp: tmp, home, work, cfg: Config { watch_paths: vec![], ..Config::default() } }
    }

    pub fn scanner(&self) -> Scanner {
        Scanner::new(&self.home, &self.cfg).unwrap()
    }

    pub fn file(&self, rel: &str, data: &[u8]) -> PathBuf {
        let p = self.work.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        p
    }
}

pub fn read(p: &Path) -> Vec<u8> {
    fs::read(p).unwrap()
}
