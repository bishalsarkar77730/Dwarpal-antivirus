use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opinion {
    Clean,
    Threat(String),
    Unavailable,
}

const RISKY: &[&str] = &[
    "exe", "dll", "scr", "msi", "msix", "appx", "com", "pif", "cpl", "sys", "js", "jse", "vbs", "vbe", "wsf", "ps1",
    "psm1", "bat", "cmd", "hta", "lnk", "jar", "zip", "rar", "7z", "iso", "img", "vhd", "vhdx", "docm", "xlsm", "pptm",
    "one", "chm", "reg",
];

pub fn is_risky(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| RISKY.iter().any(|r| r.eq_ignore_ascii_case(e)))
}

fn version_of(name: &str) -> Vec<u64> {
    name.split(['.', '-']).map_while(|p| p.parse().ok()).collect()
}

pub fn engine() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let data = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let mut best: Option<(Vec<u64>, PathBuf)> = None;
    if let Ok(rd) = std::fs::read_dir(data.join(r"Microsoft\Windows Defender\Platform")) {
        for e in rd.flatten() {
            let ver = version_of(&e.file_name().to_string_lossy());
            let exe = e.path().join("MpCmdRun.exe");
            if !ver.is_empty() && exe.is_file() && best.as_ref().is_none_or(|(v, _)| ver > *v) {
                best = Some((ver, exe));
            }
        }
    }
    best.map(|(_, p)| p).or_else(|| {
        let pf =
            std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let exe = pf.join(r"Windows Defender\MpCmdRun.exe");
        exe.is_file().then_some(exe)
    })
}

pub fn threat_name(output: &str) -> Option<String> {
    output.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim() == "Threat" && !v.trim().is_empty()).then(|| v.trim().to_string())
    })
}

pub fn scan(exe: &Path, file: &Path, timeout: Duration) -> Opinion {
    let mut cmd = Command::new(exe);
    cmd.args(["-Scan", "-ScanType", "3", "-File"])
        .arg(file)
        .arg("-DisableRemediation")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000 | 0x0000_4000);
    }
    let Ok(mut child) = cmd.spawn() else { return Opinion::Unavailable };
    let stdout = child.stdout.take();
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout {
            let _ = out.read_to_end(&mut buf);
        }
        buf.retain(|b| *b != 0);
        String::from_utf8_lossy(&buf).into_owned()
    });
    let deadline = Instant::now() + timeout;
    let code = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code(),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let output = reader.join().unwrap_or_default();
    match code {
        Some(0) => Opinion::Clean,
        Some(2) => Opinion::Threat(format!("Defender:{}", threat_name(&output).unwrap_or_else(|| "Detected".into()))),
        _ => Opinion::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_threat_name_from_report() {
        let out = "Scan starting...\r\nScan finished.\r\n\r\n<===LIST OF DETECTED THREATS===>\r\n---- Threat information ----\r\nThreat                  : Trojan:Win32/Wacatac.B!ml\r\nResources               : 1 total\r\n    file                : C:\\x\\a.exe\r\n";
        assert_eq!(threat_name(out).as_deref(), Some("Trojan:Win32/Wacatac.B!ml"));
        assert_eq!(threat_name("Scan finished.\r\n"), None);
    }

    #[test]
    fn picks_risky_extensions() {
        assert!(is_risky(Path::new("setup.EXE")));
        assert!(is_risky(Path::new("invoice.pdf.js")));
        assert!(is_risky(Path::new("tool.zip")));
        assert!(!is_risky(Path::new("photo.jpg")));
        assert!(!is_risky(Path::new("README")));
    }

    #[test]
    fn orders_platform_versions() {
        assert!(version_of("4.18.25010.11-0") > version_of("4.18.24090.11-0"));
        assert!(version_of("notes").is_empty());
    }
}
