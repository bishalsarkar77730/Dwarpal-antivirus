use super::state::{
    self, Entry, Setting, Snapshot, Value, BLOCKLIST_VALUE, CI_CONFIG, MITIGATION_KEY, MITIGATION_VALUES, NT_VERSION,
    PROBE_SCRIPT,
};
use super::{Applied, System};
use crate::platform::checkup::{read_registry, write_registry, Hive, RegValue};
use anyhow::{bail, Context, Result};
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROBE_TIMEOUT: Duration = Duration::from_secs(45);
const APPLY_TIMEOUT: Duration = Duration::from_secs(120);
const CACHE_FOR: Duration = Duration::from_secs(3);

static CACHE: Mutex<Option<(Instant, Snapshot)>> = Mutex::new(None);

pub struct Live;

fn powershell() -> PathBuf {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

fn run_hidden(script: &str, timeout: Duration) -> Result<(bool, String)> {
    let exe = powershell();
    let mut child = Command::new(&exe)
        .args(["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .with_context(|| format!("running {}", exe.display()))?;
    let mut stdout = child.stdout.take().context("no stdout")?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            let out = reader.join().unwrap_or_default();
            return Ok((status.success(), out));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("PowerShell did not finish within {} s", timeout.as_secs());
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn registry_part(snap: &mut Snapshot) {
    snap.edition = read_registry(Hive::LocalMachine, NT_VERSION, "EditionID")
        .ok()
        .and_then(|v| v.text().map(str::to_string))
        .unwrap_or_default();
    snap.build = read_registry(Hive::LocalMachine, NT_VERSION, "CurrentBuildNumber")
        .ok()
        .and_then(|v| v.text().and_then(|t| t.trim().parse().ok()))
        .unwrap_or(0);
    snap.blocklist = read_registry(Hive::LocalMachine, CI_CONFIG, BLOCKLIST_VALUE).ok();
    let raw: Result<Vec<RegValue>> =
        MITIGATION_VALUES.iter().map(|v| read_registry(Hive::LocalMachine, MITIGATION_KEY, v)).collect();
    snap.exploit_raw = raw.unwrap_or_default();
}

fn fill(snap: &mut Snapshot, out: &str) {
    let probe = state::parse_probe(out);
    snap.prefs = probe.prefs;
    snap.status = probe.status;
    snap.mitigation = probe.mitigation;
    snap.products = probe.products;
}

fn read(powershell: bool) -> Result<Snapshot> {
    let mut snap = Snapshot::default();
    registry_part(&mut snap);
    if powershell {
        let (_, out) = run_hidden(PROBE_SCRIPT, PROBE_TIMEOUT)?;
        fill(&mut snap, &out);
    }
    Ok(snap)
}

fn cache_get() -> Option<Snapshot> {
    let guard = CACHE.lock().ok()?;
    guard.as_ref().filter(|(t, _)| t.elapsed() < CACHE_FOR).map(|(_, s)| s.clone())
}

fn cache_put(snap: &Snapshot) {
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((Instant::now(), snap.clone()));
    }
}

fn write_raw(setting: &Setting, value: &Value) -> Result<()> {
    match (setting, value) {
        (Setting::DriverBlocklist, Value::Raw(v)) => {
            let data = v.first().context("no value to write")?;
            write_registry(Hive::LocalMachine, CI_CONFIG, BLOCKLIST_VALUE, data)
        }
        (Setting::Exploit, Value::Raw(v)) if v.len() == MITIGATION_VALUES.len() => {
            for (name, data) in MITIGATION_VALUES.iter().zip(v) {
                write_registry(Hive::LocalMachine, MITIGATION_KEY, name, data)?;
            }
            Ok(())
        }
        _ => bail!("can't write {}", setting.describe()),
    }
}

fn is_registry(entry: &Entry) -> bool {
    matches!(entry.value, Value::Raw(_))
}

impl System for Live {
    fn snapshot(&self, powershell: bool) -> Result<Snapshot> {
        if powershell {
            if let Some(s) = cache_get() {
                return Ok(s);
            }
        }
        let snap = read(powershell)?;
        if powershell {
            cache_put(&snap);
        }
        Ok(snap)
    }

    fn apply(&self, entries: &[Entry], powershell: bool) -> Applied {
        let mut errors: Vec<String> = Vec::new();
        for e in entries.iter().filter(|e| is_registry(e)) {
            log::info!("winsec: restoring {}", e.setting.describe());
            if let Err(err) = write_raw(&e.setting, &e.value) {
                errors.push(format!("{err:#}"));
            }
        }
        let ps: Vec<&Entry> = entries.iter().filter(|e| !is_registry(e)).collect();
        for e in &ps {
            log::info!("winsec: setting {} to {}", e.setting.describe(), e.value.describe());
        }
        let mut snap = Snapshot::default();
        registry_part(&mut snap);
        if !ps.is_empty() || powershell {
            let script = if ps.is_empty() {
                PROBE_SCRIPT.to_string()
            } else {
                let body = state::script(&ps);
                format!("{};{PROBE_SCRIPT}", body.trim_end_matches("exit $failed").trim_end_matches(';'))
            };
            match run_hidden(&script, APPLY_TIMEOUT) {
                Ok((_, out)) => {
                    errors.extend(
                        out.lines().filter(|l| l.trim_start().starts_with("step ")).map(|l| l.trim().to_string()),
                    );
                    fill(&mut snap, &out);
                }
                Err(e) => errors.push(format!("{e:#}")),
            }
            cache_put(&snap);
        }
        let error = (!errors.is_empty()).then(|| errors.join("; "));
        Applied { error, after: snap }
    }

    fn elevated(&self) -> bool {
        crate::platform::is_elevated()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_read_is_read_only_and_parses() {
        let before = read(false).unwrap();
        assert!(!before.edition.is_empty());
        assert!(before.build > 0);
        assert!(before.blocklist.is_some());
        let snap = read(true).unwrap();
        println!("edition {} build {}", snap.edition_label(), snap.build);
        println!("defender {:?}", snap.defender());
        println!("prefs {:?}", snap.prefs);
        println!("mitigation {:?}", snap.mitigation);
        for d in super::super::DEFS {
            println!(
                "{:<20} {:?} {}",
                d.id,
                super::super::items::state(d, &snap),
                super::super::items::value_text(d, &snap)
            );
        }
        assert_eq!(read(false).unwrap().blocklist, before.blocklist);
    }
}
