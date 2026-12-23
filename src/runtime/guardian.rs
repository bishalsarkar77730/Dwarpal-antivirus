use crate::config::Home;
use crate::platform::perf::{self, GameDetector};
use crate::platform::{process_alive, spawn_background};
use crate::util::{clear_readonly, read_json, read_pid, sha256_bytes, sha256_file, write_json_atomic};
use anyhow::{bail, Context, Result};
use log::{error, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

#[derive(Serialize, Deserialize)]
struct SelfRecord {
    sha256: String,
    size: u64,
    installed_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    NotInstalled,
    Intact,
    Tampered,
    Missing,
}

pub fn install(home: &Home) -> Result<PathBuf> {
    let me = std::env::current_exe()?;
    let data = fs::read(&me).with_context(|| format!("reading {}", me.display()))?;
    let target = home.installed_exe();
    if crate::util::normalize(&me) != crate::util::normalize(&target) {
        replace_file(&target, &data).context("is Dwarpal running? stop it first with `dwarpal stop`")?;
    }
    fs::write(home.self_backup(), &data)?;
    write_json_atomic(
        &home.self_record(),
        &SelfRecord { sha256: sha256_bytes(&data), size: data.len() as u64, installed_at: crate::util::now() },
    )?;
    Ok(target)
}

pub fn integrity(home: &Home) -> Integrity {
    let Ok(rec) = read_json::<SelfRecord>(&home.self_record()) else { return Integrity::NotInstalled };
    match sha256_file(&home.installed_exe()) {
        Ok(h) if h == rec.sha256 => Integrity::Intact,
        Ok(_) => Integrity::Tampered,
        Err(_) => Integrity::Missing,
    }
}

pub fn ensure_binary(home: &Home) -> Result<PathBuf> {
    match integrity(home) {
        Integrity::NotInstalled => return Ok(std::env::current_exe()?),
        Integrity::Intact => return Ok(home.installed_exe()),
        Integrity::Tampered => warn!("engine binary has been TAMPERED with - restoring from vault"),
        Integrity::Missing => warn!("engine binary is MISSING - restoring from vault"),
    }
    let rec: SelfRecord = read_json(&home.self_record())?;
    let backup = fs::read(home.self_backup()).context("vault backup of the engine binary is missing")?;
    if sha256_bytes(&backup) != rec.sha256 {
        bail!("vault backup of the engine binary is corrupted too; run `dwarpal install` again");
    }
    replace_file(&home.installed_exe(), &backup)?;
    info!("engine binary restored and verified");
    Ok(home.installed_exe())
}

fn replace_file(target: &Path, data: &[u8]) -> Result<()> {
    if target.exists() {
        clear_readonly(target);
        if fs::remove_file(target).is_err() {
            let stamp = chrono::Local::now().format("%Y%m%d%H%M%S");
            let aside = target.with_extension(format!("bad-{stamp}"));
            fs::rename(target, &aside).with_context(|| format!("moving {} aside", target.display()))?;
        }
    }
    fs::write(target, data).with_context(|| format!("writing {}", target.display()))
}

#[derive(Debug)]
enum EngineProc {
    Down,
    Child(Child),
    Adopted(u32),
}

impl EngineProc {
    fn alive(&mut self) -> bool {
        match self {
            EngineProc::Down => false,
            EngineProc::Child(c) => matches!(c.try_wait(), Ok(None)),
            EngineProc::Adopted(pid) => process_alive(*pid),
        }
    }

    fn pid(&self) -> Option<u32> {
        match self {
            EngineProc::Down => None,
            EngineProc::Child(c) => Some(c.id()),
            EngineProc::Adopted(pid) => Some(*pid),
        }
    }
}

const INTEGRITY_INTERVAL: Duration = Duration::from_secs(30);
const FULL_INTEGRITY_INTERVAL: Duration = Duration::from_secs(6 * 3600);

type ExeStamp = Option<(u64, Option<SystemTime>, Option<SystemTime>)>;

fn exe_stamp(home: &Home) -> ExeStamp {
    let meta = fs::metadata(home.installed_exe()).ok()?;
    Some((meta.len(), meta.modified().ok(), meta.created().ok()))
}

fn still_verified(verified: Option<&(ExeStamp, Instant)>, now: &ExeStamp) -> bool {
    verified.is_some_and(|(s, t)| now.is_some() && s == now && t.elapsed() < FULL_INTEGRITY_INTERVAL)
}

pub fn run(home: &Home, adopt: Option<u32>) -> Result<()> {
    let cfg = home.load_config().unwrap_or_default();
    if cfg.performance.background_priority {
        perf::enter_background_mode();
    }
    let mut games = GameDetector::new(&cfg.performance);
    let me = std::process::id();
    if let Some(pid) = read_pid(&home.guardian_pid_file()) {
        if pid != me && process_alive(pid) {
            bail!("a guardian is already running (pid {pid})");
        }
    }
    fs::write(home.guardian_pid_file(), me.to_string())?;
    info!("guardian online");

    let mut engine = EngineProc::Down;
    let candidate = adopt.or_else(|| read_pid(&home.engine_pid_file()));
    if let Some(pid) = candidate.filter(|p| process_alive(*p)) {
        info!("adopting running engine (pid {pid})");
        engine = EngineProc::Adopted(pid);
    }

    let mut restarts: VecDeque<Instant> = VecDeque::new();
    let mut last_integrity = Instant::now();
    let mut verified: Option<(ExeStamp, Instant)> = None;
    let mut played = false;

    while !home.stop_flag().exists() {
        if !engine.alive() {
            if let Some(pid) = engine.pid() {
                warn!("engine (pid {pid}) went down - self-healing");
            }
            restarts.retain(|t| t.elapsed() < Duration::from_secs(60));
            if restarts.len() >= 5 {
                error!("engine is crash-looping; backing off for 30s");
                sleep_unless_stopped(home, Duration::from_secs(30));
                restarts.clear();
                continue;
            }
            engine = match ensure_binary(home).and_then(|exe| start_engine(home, &exe)) {
                Ok(child) => {
                    info!("engine started (pid {})", child.id());
                    restarts.push_back(Instant::now());
                    EngineProc::Child(child)
                }
                Err(e) => {
                    error!("cannot start engine: {e:#}");
                    sleep_unless_stopped(home, Duration::from_secs(5));
                    EngineProc::Down
                }
            };
        }

        if last_integrity.elapsed() >= INTEGRITY_INTERVAL && games.active() {
            played = true;
        } else if last_integrity.elapsed() >= INTEGRITY_INTERVAL {
            let stamp = exe_stamp(home);
            if std::mem::take(&mut played) {
                verified = None;
            }
            if !still_verified(verified.as_ref(), &stamp) {
                match ensure_binary(home) {
                    Ok(_) => verified = Some((exe_stamp(home), Instant::now())),
                    Err(e) => {
                        error!("self-integrity check failed: {e:#}");
                        verified = None;
                    }
                }
            }
            last_integrity = Instant::now();
        }
        thread::sleep(Duration::from_secs(1));
    }

    info!("stop requested, guardian shutting down");
    let deadline = Instant::now() + Duration::from_secs(8);
    while engine.alive() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(200));
    }
    if let EngineProc::Child(c) = &mut engine {
        if matches!(c.try_wait(), Ok(None)) {
            warn!("engine did not stop in time; killing it");
            let _ = c.kill();
        }
    }
    if read_pid(&home.guardian_pid_file()) == Some(me) {
        let _ = fs::remove_file(home.guardian_pid_file());
    }
    Ok(())
}

fn start_engine(home: &Home, exe: &Path) -> Result<Child> {
    let mut args = home.child_args("engine");
    args.push("--supervised".into());
    spawn_background(exe, &args)
}

fn sleep_unless_stopped(home: &Home, total: Duration) {
    let end = Instant::now() + total;
    while Instant::now() < end && !home.stop_flag().exists() {
        thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integrity_is_rehashed_only_when_the_binary_changes_or_the_proof_is_old() {
        let t = SystemTime::now();
        let a: ExeStamp = Some((100, Some(t), Some(t)));
        let b: ExeStamp = Some((101, Some(t), Some(t)));
        let now = Instant::now();
        assert!(!still_verified(None, &a));
        assert!(still_verified(Some(&(a, now)), &a));
        assert!(!still_verified(Some(&(a, now)), &b));
        assert!(!still_verified(Some(&(None, now)), &None));
        if let Some(old) = now.checked_sub(FULL_INTEGRITY_INTERVAL + Duration::from_secs(1)) {
            assert!(!still_verified(Some(&(a, old)), &a));
        }
    }
}
