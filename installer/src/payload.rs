use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

pub const FILES: [(&str, &[u8]); 4] = [
    ("dwarpal.exe", include_bytes!(concat!(env!("OUT_DIR"), "/dwarpal.exe.gz"))),
    ("dwarpal-ui.exe", include_bytes!(concat!(env!("OUT_DIR"), "/dwarpal-ui.exe.gz"))),
    ("dwarpal-amsi.dll", include_bytes!(concat!(env!("OUT_DIR"), "/dwarpal-amsi.dll.gz"))),
    ("dwarpal-amsi32.dll", include_bytes!(concat!(env!("OUT_DIR"), "/dwarpal-amsi32.dll.gz"))),
];

pub fn present() -> bool {
    FILES.iter().all(|(_, data)| !data.is_empty())
}

fn aside(target: &Path) -> PathBuf {
    let name = target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    (0..100)
        .map(|i| target.with_file_name(if i == 0 { format!("{name}.old") } else { format!("{name}.{i}.old") }))
        .find(|p| !p.exists() || fs::remove_file(p).is_ok())
        .unwrap_or_else(|| target.with_file_name(format!("{name}.{}.old", std::process::id())))
}

pub fn replace(target: &Path, write: impl FnOnce(&mut BufWriter<File>) -> io::Result<()>) -> Result<()> {
    let staged = target.with_extension("new");
    {
        let file = File::create(&staged).with_context(|| format!("writing {}", staged.display()))?;
        let mut out = BufWriter::new(file);
        write(&mut out).with_context(|| format!("writing {}", staged.display()))?;
        out.flush()?;
        out.get_ref().sync_all()?;
    }
    if target.exists() && fs::remove_file(target).is_err() {
        let old = aside(target);
        fs::rename(target, &old)
            .with_context(|| format!("{} is in use and could not be moved aside", target.display()))?;
    }
    fs::rename(&staged, target).with_context(|| format!("placing {}", target.display()))?;
    Ok(())
}

pub fn extract(dir: &Path) -> Result<u64> {
    let mut total = 0;
    for (name, data) in FILES {
        let target = dir.join(name);
        replace(&target, |out| io::copy(&mut GzDecoder::new(data), out).map(|_| ()))?;
        total += fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
    }
    Ok(total)
}

pub fn copy_self(target: &Path) -> Result<()> {
    let me = std::env::current_exe().context("finding the setup program")?;
    if crate::sys::same_file(&me, target) {
        return Ok(());
    }
    let mut src = File::open(&me).with_context(|| format!("reading {}", me.display()))?;
    replace(target, |out| io::copy(&mut src, out).map(|_| ()))
}

pub fn sweep_old(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if name.ends_with(".old") || name.ends_with(".new") {
            let _ = fs::remove_file(e.path());
        }
    }
}
