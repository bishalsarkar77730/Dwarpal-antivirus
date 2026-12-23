use crate::config::Home;
use crate::util::now;
use log::{LevelFilter, Log, Metadata, Record};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::sync::Mutex;

pub const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

pub const FILE_ONLY: &str = "dwarpal::file_only";

struct Logger {
    file: Mutex<Option<File>>,
    stderr: bool,
    role: &'static str,
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level() && metadata.target().starts_with("dwarpal")
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!("{} {:<5} [{}:{}] {}", now(), record.level(), self.role, std::process::id(), record.args());
        if self.stderr && record.target() != FILE_ONLY {
            eprintln!("{line}");
        }
        if let Ok(mut guard) = self.file.lock() {
            if let Some(f) = guard.as_mut() {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    fn flush(&self) {
        if let Ok(mut guard) = self.file.lock() {
            if let Some(f) = guard.as_mut() {
                let _ = f.flush();
            }
        }
    }
}

pub fn init(home: &Home, role: &'static str, stderr: bool) {
    use crate::platform::safepath::{self, Area};
    let path = home.log_file();
    let privileged = safepath::privileged();
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        let rotated = path.with_extension("log.1");
        if privileged {
            let _ = safepath::rename(&path, &rotated, Area::Anywhere);
        } else {
            let _ = fs::rename(&path, rotated);
        }
    }
    let file = if privileged {
        safepath::open_append(&path, Area::Anywhere).ok()
    } else {
        OpenOptions::new().create(true).append(true).open(&path).ok()
    };
    let level = if std::env::var_os("DWARPAL_DEBUG").is_some() { LevelFilter::Debug } else { LevelFilter::Info };
    let logger = Logger { file: Mutex::new(file), stderr, role };
    if log::set_boxed_logger(Box::new(logger)).is_ok() {
        log::set_max_level(level);
    }
}
