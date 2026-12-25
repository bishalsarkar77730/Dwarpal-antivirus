use super::*;
use crate::detection::scanner::Scanner;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct Lab {
    root: PathBuf,
    home: Home,
    docs: PathBuf,
    cfg: Config,
    originals: Vec<(PathBuf, Vec<u8>)>,
}

impl Lab {
    fn new(name: &str) -> Self {
        let base = std::env::var_os("DWARPAL_TEST_TMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
        let root = base.join(format!("tw-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let home = Home::resolve(Some(root.join("home"))).unwrap();
        let docs = normalize(&{
            let d = root.join("docs");
            fs::create_dir_all(&d).unwrap();
            d
        });
        let mut cfg = Config::default();
        cfg.watch_paths.clear();
        cfg.tripwire.default_folders = false;
        cfg.tripwire.folders = vec![docs.clone()];
        cfg.tripwire.cooldown_secs = 5;
        home.save_config(&cfg).unwrap();
        Self { root, home, docs, cfg, originals: Vec::new() }
    }

    fn fill(&mut self, n: usize) {
        for i in 0..n {
            let path = self.docs.join(format!("file_{i:02}.txt"));
            let body = format!("Invoice {i}: the quarterly report lists every payment made this year. ").repeat(40);
            fs::write(&path, body.as_bytes()).unwrap();
            self.originals.push((path, body.into_bytes()));
        }
    }

    fn protect(&self) {
        let scanner = Scanner::new(&self.home, &self.cfg).unwrap();
        let rep = Vault::new(&self.home, &self.cfg).protect(&self.docs, &scanner).unwrap();
        assert_eq!(rep.files, self.originals.len());
    }

    fn assert_restored(&self) {
        for (path, data) in &self.originals {
            assert_eq!(&fs::read(path).unwrap_or_default(), data, "{} was not restored", path.display());
        }
        let leftovers: Vec<_> = fs::read_dir(&self.docs)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "locked"))
            .collect();
        assert!(leftovers.is_empty(), "encrypted copies left behind: {leftovers:?}");
    }

    fn ransomware_alerts(&self) -> Vec<alerts::Alert> {
        alerts::recent(&self.home, 50).into_iter().filter(|a| a.kind == "ransomware").collect()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = remove(&self.home);
        let _ = fs::remove_dir_all(&self.root);
    }
}

const ATTACK: &str = r#"
param([string]$dir, [string]$go, [int]$delay, [string]$mode)
while (-not (Test-Path -LiteralPath $go)) { Start-Sleep -Milliseconds 50 }
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
if ($mode -eq 'benign') {
  for ($i = 0; $i -lt 40; $i++) {
    $buf = New-Object byte[] 20000
    $rng.GetBytes($buf)
    $buf[0] = 0xFF; $buf[1] = 0xD8; $buf[2] = 0xFF; $buf[3] = 0xE0
    [IO.File]::WriteAllBytes((Join-Path $dir ("photo_$i.jpg")), $buf)
    $rng.GetBytes($buf)
    [IO.File]::WriteAllBytes((Join-Path $dir ("download_$i.bin")), $buf)
    Start-Sleep -Milliseconds $delay
  }
  Get-ChildItem -LiteralPath $dir -File -Filter 'file_*.txt' | ForEach-Object {
    [IO.File]::AppendAllText($_.FullName, "edited by the user`r`n")
  }
  exit 0
}
$files = Get-ChildItem -LiteralPath $dir -Force -File | Sort-Object Name
foreach ($f in $files) {
  $len = [Math]::Max([int]$f.Length, 8192)
  $buf = New-Object byte[] $len
  $rng.GetBytes($buf)
  $s = [IO.File]::Open($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
  $s.SetLength(0)
  $s.Write($buf, 0, $buf.Length)
  $s.Close()
  [IO.File]::Move($f.FullName, $f.FullName + '.locked')
  Start-Sleep -Milliseconds $delay
}
Start-Sleep -Seconds 60
"#;

struct Attacker {
    child: Child,
    exe: PathBuf,
    go: PathBuf,
}

impl Attacker {
    fn spawn(lab: &Lab, mode: &str, delay_ms: u32) -> Self {
        let tools = lab.root.join("attacker");
        fs::create_dir_all(&tools).unwrap();
        let system = PathBuf::from(std::env::var("SystemRoot").unwrap());
        let exe = tools.join("ps-copy.exe");
        fs::copy(system.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"), &exe).unwrap();
        let script = tools.join("attack.ps1");
        fs::write(&script, ATTACK).unwrap();
        let go = tools.join("go");
        let child = Command::new(&exe)
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&script)
            .arg("-dir")
            .arg(&lab.docs)
            .arg("-go")
            .arg(&go)
            .arg("-delay")
            .arg(delay_ms.to_string())
            .arg("-mode")
            .arg(mode)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self { child, exe, go }
    }

    fn release(&self) {
        fs::write(&self.go, b"go").unwrap();
    }

    fn wait(&mut self, limit: Duration) -> Option<std::process::ExitStatus> {
        let start = Instant::now();
        while start.elapsed() < limit {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }
}

impl Drop for Attacker {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn start(lab: &Lab, only: u32) -> (Arc<AtomicBool>, std::thread::JoinHandle<Monitor>) {
    let mut mon = Monitor::new(&lab.home, &lab.cfg);
    mon.candidates = Some([only].into_iter().collect());
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let handle = std::thread::spawn(move || {
        mon.run(&move || flag.load(Ordering::SeqCst), false).unwrap();
        mon
    });
    std::thread::sleep(Duration::from_millis(1500));
    (stop, handle)
}

fn wait_for_alert(lab: &Lab, limit: Duration) -> Option<alerts::Alert> {
    let start = Instant::now();
    while start.elapsed() < limit {
        if let Some(a) = lab.ransomware_alerts().pop() {
            return Some(a);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

#[test]
fn places_hidden_decoys_and_removes_them_cleanly() {
    let mut lab = Lab::new("place");
    lab.fill(2);
    let rep = place(&lab.home, &lab.cfg).unwrap();
    assert_eq!(rep.placed, 2, "{rep:?}");
    let (state, list) = status(&lab.home);
    assert_eq!(state.decoys.len(), 2);
    assert!(state.seed != 0);
    for d in &list {
        assert_eq!(d.health, DecoyHealth::Intact, "{}", d.path.display());
        assert!(d.path.starts_with(&lab.docs));
        assert!(backup_of(&lab.home, &state.decoys.iter().find(|x| x.path == d.path).unwrap().sha256).is_file());
    }
    let again = place(&lab.home, &lab.cfg).unwrap();
    assert_eq!((again.placed, again.kept), (0, 2), "placing twice keeps the same decoys");
    assert!(is_decoy(&lab.home, &list[0].path));

    let removed = remove(&lab.home).unwrap();
    assert_eq!(removed, 2);
    assert!(list.iter().all(|d| !d.path.exists()));
    assert!(TripwireState::load(&lab.home).decoys.is_empty());
    assert!(lab.originals.iter().all(|(p, _)| p.exists()), "user files are untouched");
}

#[test]
fn never_overwrites_a_user_file_with_a_decoy_name() {
    let lab = Lab::new("clash");
    let state = TripwireState { seed: 77, ..TripwireState::default() };
    state.save(&lab.home).unwrap();
    let planned = decoy::plan(&lab.docs, 77, chrono::Local::now().year());
    fs::write(&planned[0].0, b"my own file").unwrap();
    let rep = place(&lab.home, &lab.cfg).unwrap();
    assert_eq!(rep.placed, 1);
    assert_eq!(fs::read(&planned[0].0).unwrap(), b"my own file");
    remove(&lab.home).unwrap();
    assert_eq!(fs::read(&planned[0].0).unwrap(), b"my own file");
}

#[test]
fn skips_onedrive_and_missing_folders() {
    let lab = Lab::new("skip");
    let cfg = TripwireConfig::default();
    let od = vec![normalize(&lab.root)];
    assert!(folder_problem(&lab.docs, &cfg, &od).unwrap().contains("OneDrive"));
    assert!(folder_problem(&lab.docs, &cfg, &[]).is_none());
    let allowed = TripwireConfig { decoys_in_onedrive: true, ..TripwireConfig::default() };
    assert!(folder_problem(&lab.docs, &allowed, &od).is_none());
    assert!(folder_problem(&lab.root.join("nope"), &cfg, &[]).unwrap().contains("does not exist"));
}

#[test]
fn decoys_are_kept_out_of_the_vault() {
    let mut lab = Lab::new("vault");
    lab.fill(3);
    place(&lab.home, &lab.cfg).unwrap();
    let scanner = Scanner::new(&lab.home, &lab.cfg).unwrap();
    let vault = Vault::new(&lab.home, &lab.cfg);
    vault.protect(&lab.docs, &scanner).unwrap();
    assert_eq!(vault.load().unwrap().files.len(), 3, "protecting a folder skips the decoys");
    place(&lab.home, &lab.cfg).unwrap();
    assert_eq!(vault.load().unwrap().files.len(), 3, "placing again keeps them out of the vault");
}

#[test]
fn defaults_are_never_used_in_tests() {
    let lab = Lab::new("defaults");
    let mut cfg = lab.cfg.clone();
    cfg.tripwire.default_folders = true;
    let targets = target_folders(&lab.home, &cfg);
    assert_eq!(targets, vec![lab.docs.clone()]);
}

#[test]
fn restores_and_alerts_even_without_a_suspect() {
    let mut lab = Lab::new("nosuspect");
    lab.fill(4);
    lab.protect();
    place(&lab.home, &lab.cfg).unwrap();
    let decoy_path = TripwireState::load(&lab.home).decoys[0].path.clone();
    decoy::unhide(&decoy_path);
    fs::write(&decoy_path, b"encrypted").unwrap();
    fs::write(&lab.originals[0].0, [0xAAu8; 5000]).unwrap();
    fs::remove_file(&lab.originals[1].0).unwrap();

    let mut mon = Monitor::new(&lab.home, &lab.cfg);
    mon.candidates = Some(HashSet::new());
    let damaged = mon.damaged_decoys(false);
    assert_eq!(damaged, vec![decoy_path.clone()]);
    mon.respond(Trigger::Decoy(damaged));
    assert!(lab.ransomware_alerts().is_empty(), "the alert waits until files are restored");
    mon.finish();

    lab.assert_restored();
    assert_eq!(check(&mon.decoys[&decoy_path]), DecoyHealth::Intact);
    let alerts = lab.ransomware_alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].level, "critical");
    assert!(alerts[0].detail.contains("could not identify"), "{}", alerts[0].detail);
    assert!(alerts[0].detail.contains("Restored 2"), "{}", alerts[0].detail);

    fs::write(&lab.originals[2].0, b"x").unwrap();
    mon.respond(Trigger::Burst(10));
    assert_eq!(lab.ransomware_alerts().len(), 1, "cooldown prevents a second alert");
    assert!(mon.restore_due, "the restore is deferred until the cooldown ends");
    assert_eq!(TripwireState::load(&lab.home).triggers, 1);
}

#[cfg(windows)]
#[test]
fn decoys_are_hidden_system_files() {
    let lab = Lab::new("hidden");
    place(&lab.home, &lab.cfg).unwrap();
    for d in TripwireState::load(&lab.home).decoys {
        assert!(decoy::is_hidden(&d.path), "{}", d.path.display());
        let name = d.path.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with('!') || name.starts_with('~'));
    }
}

#[cfg(windows)]
#[test]
fn stops_a_simulated_ransomware_that_hits_a_decoy() {
    let mut lab = Lab::new("decoy");
    lab.fill(25);
    lab.protect();
    place(&lab.home, &lab.cfg).unwrap();
    let mut attacker = Attacker::spawn(&lab, "encrypt", 150);
    let (stop, handle) = start(&lab, attacker.child.id());
    attacker.release();

    let alert = wait_for_alert(&lab, Duration::from_secs(30));
    let status = attacker.wait(Duration::from_secs(10));
    stop.store(true, Ordering::SeqCst);
    let mon = handle.join().unwrap();

    let alert = alert.expect("the tripwire raised a ransomware alert");
    let status = status.expect("the attacker was stopped");
    assert!(!status.success(), "the attacker was terminated, not finished");
    assert!(alert.detail.contains("Stopped ps-copy.exe"), "{}", alert.detail);
    assert!(alert.detail.contains("decoy"), "{}", alert.detail);
    let qid = alert.quarantine_id.clone().expect("the attacker's program was quarantined");
    let q = Quarantine::new(&lab.home).list().unwrap();
    assert!(q.iter().any(|e| e.id == qid && e.original_path == attacker.exe));
    assert!(!attacker.exe.exists());
    assert!(mon.responses >= 1);
    lab.assert_restored();
    for d in TripwireState::load(&lab.home).decoys {
        assert_eq!(check(&d), DecoyHealth::Intact, "{}", d.path.display());
    }
    let encrypted = lab.originals.iter().filter(|(p, _)| p.with_extension("txt.locked").exists()).count();
    assert_eq!(encrypted, 0);
}

#[cfg(windows)]
#[test]
fn stops_an_encryption_burst_without_decoys() {
    let mut lab = Lab::new("burst");
    lab.fill(30);
    lab.protect();
    lab.cfg.tripwire.burst_files = 6;
    lab.home.save_config(&lab.cfg).unwrap();
    let mut attacker = Attacker::spawn(&lab, "encrypt", 60);
    let (stop, handle) = start(&lab, attacker.child.id());
    attacker.release();

    let alert = wait_for_alert(&lab, Duration::from_secs(30));
    let status = attacker.wait(Duration::from_secs(10));
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();

    let alert = alert.expect("the burst raised a ransomware alert");
    assert!(!status.expect("the attacker was stopped").success());
    assert!(alert.detail.contains("were encrypted or renamed"), "{}", alert.detail);
    assert!(alert.detail.contains("Stopped ps-copy.exe"), "{}", alert.detail);
    lab.assert_restored();
}

#[cfg(windows)]
#[test]
fn ignores_normal_bulk_file_activity() {
    let mut lab = Lab::new("benign");
    lab.fill(10);
    lab.protect();
    place(&lab.home, &lab.cfg).unwrap();
    let mut attacker = Attacker::spawn(&lab, "benign", 20);
    let (stop, handle) = start(&lab, attacker.child.id());
    attacker.release();
    let status = attacker.wait(Duration::from_secs(30)).expect("the benign program finished");
    std::thread::sleep(Duration::from_millis(1500));
    stop.store(true, Ordering::SeqCst);
    let mon = handle.join().unwrap();
    assert!(status.success(), "the benign program was not killed");
    assert_eq!(mon.responses, 0);
    assert!(lab.ransomware_alerts().is_empty());
}

#[cfg(windows)]
#[test]
fn measures_the_cost_of_an_io_sample() {
    let skip = HashSet::new();
    let start = Instant::now();
    let rounds = 5;
    let mut n = 0;
    for _ in 0..rounds {
        n = attrib::snapshot(false, &skip).len();
    }
    let per = start.elapsed() / rounds;
    eprintln!("io sample: {n} processes in {per:?}");
    assert!(per < Duration::from_millis(250));
}

#[test]
fn unchanged_decoys_are_checked_by_metadata_between_full_passes() {
    let mut lab = Lab::new("decoystamp");
    lab.fill(2);
    place(&lab.home, &lab.cfg).unwrap();
    let decoys = TripwireState::load(&lab.home).decoys;
    assert!(!decoys.is_empty());
    for d in &decoys {
        let f = fs::OpenOptions::new().write(true).open(&d.path).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(60)).unwrap();
    }
    let mut mon = Monitor::new(&lab.home, &lab.cfg);
    assert!(mon.damaged_decoys(false).is_empty());
    assert_eq!(mon.verified.len(), decoys.len());
    assert!(mon.damaged_decoys(false).is_empty());
    let target = decoys[0].path.clone();
    decoy::unhide(&target);
    fs::write(&target, vec![b'x'; decoys[0].size as usize]).unwrap();
    assert_eq!(mon.damaged_decoys(false), vec![target.clone()]);
    assert!(!mon.verified.contains_key(&target));
    assert_eq!(mon.damaged_decoys(true), vec![target]);
}

#[test]
fn doubtful_bulk_changes_are_reported_once_and_nothing_is_stopped() {
    let lab = Lab::new("notice");
    let mut mon = Monitor::new(&lab.home, &lab.cfg);
    mon.candidates = Some(HashSet::new());
    let files: Vec<PathBuf> = (0..12).map(|i| lab.docs.join(format!("a{i}.txt.zzz"))).collect();
    mon.respond(Trigger::Soft(Soft::Renamed { files: files.clone(), ext: "zzz".into() }));
    let alerts = lab.ransomware_alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].level, "warning");
    assert!(alerts[0].detail.contains("12 files were renamed to end in .zzz"), "{}", alerts[0].detail);
    assert!(alerts[0].detail.contains("did not stop anything"), "{}", alerts[0].detail);
    mon.respond(Trigger::Soft(Soft::Gone { files }));
    assert_eq!(lab.ransomware_alerts().len(), 1);
    assert!(mon.last_attempt.is_none() && mon.last_response.is_none(), "a real attack is still answered at once");
}

#[test]
fn a_burst_stops_a_program_only_when_the_damaged_files_are_still_there() {
    let lab = Lab::new("lasting");
    let mut mon = Monitor::new(&lab.home, &lab.cfg);
    let now = Instant::now();
    let files: Vec<PathBuf> = (0..12).map(|i| lab.docs.join(format!("a{i}.txt"))).collect();
    for f in &files {
        fs::write(f, b"x").unwrap();
        mon.burst.record(f.clone(), now);
    }
    assert!(matches!(mon.verdict(true, now), Some(Trigger::Burst(12))));
    for f in &files[..8] {
        fs::remove_file(f).unwrap();
    }
    assert!(matches!(mon.verdict(true, now), Some(Trigger::Soft(Soft::Gone { .. }))));
    for f in &files[..8] {
        let to = lab.docs.join(format!("{}.locked", f.file_name().unwrap().to_string_lossy()));
        fs::write(&to, b"x").unwrap();
        mon.renames.push((f.clone(), to, now));
    }
    assert!(matches!(mon.verdict(true, now), Some(Trigger::Burst(12))), "renamed files are still there");
    assert!(mon.verdict(false, now).is_none());
}
