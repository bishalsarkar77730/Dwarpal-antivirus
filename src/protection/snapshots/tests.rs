use super::plan::{self, Blocker, Decision, Inputs, Reason};
use super::vaultdir::{self, Switch};
use super::*;
use crate::protection::vault::{FileRecord, Manifest, Vault};
use crate::util::{sha256_bytes, write_json_atomic};
use std::cell::RefCell;
use std::fs;

const DAY: u64 = 24 * 3600;
const NOW: u64 = 1_800_000_000;
const DEV: &str = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3";
const VOL_C: &str = r"\\?\Volume{404b0971-60ab-415a-b748-c44520335064}\";
const VOL_D: &str = r"\\?\Volume{862ad7b2-d6a6-4d98-88c3-d0fd3c583e55}\";

fn scratch(name: &str) -> PathBuf {
    let base = std::env::var_os("DWARPAL_TEST_TMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = base.join(format!("snap-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    crate::util::normalize(&dir)
}

fn gid(n: u32) -> String {
    format!("{{{n:08X}-0000-4000-8000-000000000000}}")
}

fn snap(n: u32, volume: &str, created: u64) -> Snapshot {
    Snapshot {
        id: gid(n),
        volume: volume.into(),
        drive: Some("C:".into()),
        device: format!(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{n}"),
        created_unix: created,
        client_accessible: true,
        ours: false,
    }
}

fn owned(n: u32, volume: &str, created: u64) -> OwnedSnapshot {
    OwnedSnapshot {
        id: gid(n),
        volume: volume.into(),
        drive: Some("C:".into()),
        created_unix: created,
        reason: "scheduled".into(),
    }
}

fn ready() -> Inputs {
    Inputs { now: NOW, gaming: false, on_ac: Some(true), battery: Some(100), requested: None, last_incident: None }
}

fn done_at(t: u64) -> SnapshotState {
    SnapshotState { last_attempt_unix: t, last_success_unix: t, ..SnapshotState::default() }
}

#[test]
fn keeps_the_newest_per_drive_and_forgets_vanished_ones() {
    let ours: Vec<OwnedSnapshot> = (1..=10).map(|i| owned(i, VOL_C, NOW - (10 - i as u64) * DAY)).collect();
    let mut live: Vec<Snapshot> = (2..=10).map(|i| snap(i, VOL_C, NOW - (10 - i as u64) * DAY)).collect();
    live.push(snap(50, VOL_C, NOW - 30 * DAY));
    let p = plan::prune_plan(&ours, &live, &[], 7, 10, false);
    assert_eq!(p.forget, vec![gid(1)]);
    let mut deleted = p.delete.clone();
    deleted.sort();
    assert_eq!(deleted, vec![gid(2), gid(3)]);
    assert!(!p.delete.contains(&gid(50)), "never touches restore points Dwarpal did not make");
}

#[test]
fn retention_counts_each_drive_separately() {
    let ours = vec![owned(1, VOL_C, NOW - 2 * DAY), owned(2, VOL_C, NOW - DAY), owned(3, VOL_D, NOW - 3 * DAY)];
    let live = vec![snap(1, VOL_C, NOW - 2 * DAY), snap(2, VOL_C, NOW - DAY), snap(3, VOL_D, NOW - 3 * DAY)];
    let p = plan::prune_plan(&ours, &live, &[], 1, 10, false);
    assert_eq!(p.delete, vec![gid(1)]);
    let none = plan::prune_plan(&ours, &live, &[], 0, 10, false);
    assert_eq!(none.delete, vec![gid(1)], "keep is at least one");
}

#[test]
fn storage_cap_removes_the_oldest_but_never_the_last() {
    let ours: Vec<OwnedSnapshot> = (1..=4).map(|i| owned(i, VOL_C, NOW - (5 - i as u64) * DAY)).collect();
    let live: Vec<Snapshot> = (1..=4).map(|i| snap(i, VOL_C, NOW - (5 - i as u64) * DAY)).collect();
    let gb = 1024 * 1024 * 1024u64;
    let storage = vec![Storage { volume: VOL_C.into(), used: 60 * gb, capacity: 500 * gb, ..Storage::default() }];
    let p = plan::prune_plan(&ours, &live, &storage, 7, 10, false);
    assert_eq!(p.delete, vec![gid(1)]);
    let over = vec![Storage { volume: VOL_C.into(), used: 400 * gb, capacity: 500 * gb, ..Storage::default() }];
    let p = plan::prune_plan(&ours, &live, &over, 7, 10, false);
    assert_eq!(p.delete.len(), 3);
    assert!(!p.delete.contains(&gid(4)), "the newest stays");
    let under = vec![Storage { volume: VOL_C.into(), used: 10 * gb, capacity: 500 * gb, ..Storage::default() }];
    assert!(plan::prune_plan(&ours, &live, &under, 7, 10, false).delete.is_empty());
}

#[test]
fn nothing_is_pruned_after_a_ransomware_incident() {
    let ours: Vec<OwnedSnapshot> = (1..=9).map(|i| owned(i, VOL_C, NOW - (10 - i as u64) * DAY)).collect();
    let live: Vec<Snapshot> = (2..=9).map(|i| snap(i, VOL_C, NOW - (10 - i as u64) * DAY)).collect();
    let p = plan::prune_plan(&ours, &live, &[], 3, 10, true);
    assert!(p.delete.is_empty());
    assert_eq!(p.forget, vec![gid(1)]);
}

#[test]
fn schedule_runs_daily_and_retries_after_a_failure() {
    let cfg = SnapshotConfig::default();
    assert_eq!(plan::decide(&cfg, &SnapshotState::default(), &ready()), Decision::Run(Reason::Scheduled));
    assert_eq!(plan::decide(&cfg, &done_at(NOW - 3600), &ready()), Decision::NotDue);
    assert_eq!(plan::decide(&cfg, &done_at(NOW - DAY), &ready()), Decision::Run(Reason::Scheduled));
    let failed = SnapshotState {
        last_success_unix: NOW - 3 * DAY,
        last_attempt_unix: NOW - 1800,
        last_error: Some("code 6".into()),
        ..SnapshotState::default()
    };
    assert_eq!(plan::decide(&cfg, &failed, &ready()), Decision::NotDue);
    let later = SnapshotState { last_attempt_unix: NOW - plan::RETRY_SECS, ..failed };
    assert_eq!(plan::decide(&cfg, &later, &ready()), Decision::Run(Reason::Scheduled));
    let off = SnapshotConfig { enabled: false, ..SnapshotConfig::default() };
    assert_eq!(plan::decide(&off, &SnapshotState::default(), &ready()), Decision::NotDue);
}

#[test]
fn never_while_gaming_on_low_battery_or_right_after_an_attack() {
    let cfg = SnapshotConfig::default();
    let due = SnapshotState::default();
    let i = Inputs { gaming: true, ..ready() };
    assert_eq!(plan::decide(&cfg, &due, &i), Decision::Wait(Blocker::Gaming));
    let i = Inputs { on_ac: Some(false), battery: Some(29), ..ready() };
    assert_eq!(plan::decide(&cfg, &due, &i), Decision::Wait(Blocker::LowBattery(Some(29))));
    let i = Inputs { on_ac: Some(false), battery: Some(30), ..ready() };
    assert_eq!(plan::decide(&cfg, &due, &i), Decision::Run(Reason::Scheduled));
    let i = Inputs { on_ac: Some(false), battery: None, ..ready() };
    assert_eq!(plan::decide(&cfg, &due, &i), Decision::Wait(Blocker::LowBattery(None)));
    let i = Inputs { on_ac: Some(true), battery: Some(5), ..ready() };
    assert_eq!(plan::decide(&cfg, &due, &i), Decision::Run(Reason::Scheduled));
    let i = Inputs { on_ac: None, battery: None, ..ready() };
    assert_eq!(plan::decide(&cfg, &due, &i), Decision::Run(Reason::Scheduled));
    let i = Inputs { last_incident: Some(NOW - 600), ..ready() };
    assert_eq!(plan::decide(&cfg, &due, &i), Decision::Wait(Blocker::RecentIncident));
    let i = Inputs { last_incident: Some(NOW - 2 * 3600), ..ready() };
    assert_eq!(plan::decide(&cfg, &due, &i), Decision::Run(Reason::Scheduled));
}

#[test]
fn risky_events_get_one_extra_restore_point_when_cheap() {
    let cfg = SnapshotConfig::default();
    let recent = done_at(NOW - 7 * 3600);
    let ask = Inputs { requested: Some((NOW - 10, "a package install".into())), ..ready() };
    assert_eq!(plan::decide(&cfg, &recent, &ask), Decision::Run(Reason::Risky("a package install".into())));
    assert_eq!(plan::decide(&cfg, &done_at(NOW - 3600), &ask), Decision::NotDue);
    let stale = Inputs { requested: Some((NOW - plan::REQUEST_STALE_SECS - 1, "x".into())), ..ready() };
    assert_eq!(plan::decide(&cfg, &recent, &stale), Decision::NotDue);
    let after_risky = SnapshotState { risky_unix: NOW - 3600, ..recent.clone() };
    assert_eq!(plan::decide(&cfg, &after_risky, &ask), Decision::NotDue);
    let no = SnapshotConfig { before_risky: false, ..SnapshotConfig::default() };
    assert_eq!(plan::decide(&no, &recent, &ask), Decision::NotDue);
    let gaming = Inputs { gaming: true, ..ask };
    assert_eq!(plan::decide(&cfg, &recent, &gaming), Decision::Wait(Blocker::Gaming));
}

#[test]
fn paths_map_into_the_shadow_copy() {
    let mount = Path::new(r"C:\");
    assert_eq!(
        plan::shadow_path(DEV, mount, Path::new(r"C:\Users\Asha\Documents\Tax 2025.xlsx")).unwrap(),
        PathBuf::from(format!(r"{DEV}\Users\Asha\Documents\Tax 2025.xlsx"))
    );
    assert_eq!(
        plan::shadow_path(DEV, mount, Path::new(r"c:\users\asha\notes.txt")).unwrap(),
        PathBuf::from(format!(r"{DEV}\users\asha\notes.txt"))
    );
    assert_eq!(
        plan::shadow_path(DEV, Path::new(r"c:\"), Path::new(r"\\?\C:\Users\Asha\a.txt")).unwrap(),
        PathBuf::from(format!(r"{DEV}\Users\Asha\a.txt"))
    );
    assert_eq!(
        plan::shadow_path(&format!(r"{DEV}\"), mount, Path::new(r"C:\Users\Asha\Pictures\")).unwrap(),
        PathBuf::from(format!(r"{DEV}\Users\Asha\Pictures"))
    );
    assert_eq!(
        plan::shadow_path(DEV, Path::new(r"D:\Mounts\Photos\"), Path::new(r"D:\Mounts\Photos\2024\beach.jpg")).unwrap(),
        PathBuf::from(format!(r"{DEV}\2024\beach.jpg"))
    );
    assert!(plan::shadow_path(DEV, mount, Path::new(r"D:\Users\a.txt")).is_none());
    assert!(plan::shadow_path(DEV, Path::new(r"C:\Data"), Path::new(r"C:\DataX\a.txt")).is_none());
    assert_eq!(plan::shadow_path(DEV, mount, Path::new(r"C:\")).unwrap(), PathBuf::from(DEV));
    assert_eq!(plan::relative_to(mount, Path::new(r"C:\")).unwrap(), PathBuf::new());
    assert_eq!(plan::relative_to(mount, Path::new(r"C:/Users/A")).unwrap(), PathBuf::from(r"Users\A"));
}

#[test]
fn snapshots_are_found_by_id_and_time() {
    let snaps = vec![snap(1, VOL_C, NOW - 3 * DAY), snap(2, VOL_C, NOW - DAY), snap(3, VOL_D, NOW - 100)];
    assert_eq!(plan::latest_before(&snaps, Some(VOL_C), NOW).unwrap().id, gid(2));
    assert_eq!(plan::latest_before(&snaps, Some(VOL_C), NOW - 2 * DAY).unwrap().id, gid(1));
    assert!(plan::latest_before(&snaps, Some(VOL_C), NOW - 4 * DAY).is_none());
    assert_eq!(plan::latest_before(&snaps, None, NOW).unwrap().id, gid(3));
    let upper = gid(2).to_ascii_lowercase();
    assert_eq!(plan::find(&snaps, &upper).unwrap().id, gid(2));
    assert_eq!(plan::find(&snaps, "00000003").unwrap().id, gid(3));
    assert!(plan::find(&snaps, "0000000").is_none(), "an ambiguous prefix matches nothing");
    assert!(plan::find(&snaps, "").is_none());
    assert!(plan::valid_id(&gid(7)));
    assert!(plan::valid_id("404b0971-60ab-415a-b748-c44520335064"));
    assert!(!plan::valid_id("{404b0971-60ab-415a-b748-c4452033506'}"));
    assert!(!plan::valid_id("x'; Remove-Item C:\\ -Recurse; '"));
    let newest = pick(&snaps, VOL_C, None, |_| true).unwrap();
    assert_eq!(newest.id, gid(2));
    let older = pick(&snaps, VOL_C, None, |s| s.id == gid(1)).unwrap();
    assert_eq!(older.id, gid(1));
    assert!(pick(&snaps, VOL_C, Some(&gid(3)), |_| true).is_err(), "a restore point of another drive is refused");
    assert!(pick(&snaps, VOL_C, None, |_| false).is_err());
}

#[test]
fn target_drives_cover_windows_and_protected_folders() {
    let roots =
        vec![PathBuf::from(r"D:\Photos"), PathBuf::from(r"c:\Users\A\Documents"), PathBuf::from(r"\\nas\share")];
    assert_eq!(plan::target_drives('c', &roots, &[PathBuf::from(r"E:\")]), vec!['C', 'D', 'E']);
}

#[test]
fn storage_limit_is_only_raised_to_a_safe_size() {
    let gb = 1024 * 1024 * 1024u64;
    assert_eq!(plan::storage_target(500 * gb, 20 * gb, 5 * gb, 10), Some(50 * gb));
    assert_eq!(plan::storage_target(500 * gb, 50 * gb, 5 * gb, 10), None);
    assert_eq!(plan::storage_target(500 * gb, 100 * gb, 80 * gb, 10), Some(88 * gb));
    assert_eq!(plan::storage_target(500 * gb, u64::MAX, 0, 10), Some(50 * gb));
    assert_eq!(plan::storage_target(0, 0, 0, 10), None);
    assert_eq!(plan::storage_target(500 * gb, 0, 0, 0), None);
}

#[test]
fn windows_answers_are_parsed() {
    let text = format!(
        "noise\r\n{}",
        serde_json::json!({
            "error": null,
            "volumes": [
                { "id": VOL_C, "letter": "C:", "capacity": 480u64 << 30, "free": 120u64 << 30 },
                { "id": VOL_D, "letter": "", "capacity": 500u64 << 30, "free": 400u64 << 30 }
            ],
            "shadows": { "id": gid(9), "volume": VOL_C, "device": DEV, "created": 1_700_000_000, "client": true },
            "storage": [{ "volume": VOL_C, "diff": VOL_C, "used": 1024, "allocated": 2048, "max": 18446744073709551615u64 }],
            "protected": format!(r"{}:(C%3A)", VOL_C),
            "policy_off": false
        })
    );
    let inv = sys::parse_inventory(&text).unwrap();
    assert_eq!(inv.volumes.len(), 2);
    assert!(inv.volumes[0].protection);
    assert!(!inv.volumes[1].protection);
    assert_eq!(inv.volumes[1].letter, None);
    assert_eq!(inv.snapshots.len(), 1);
    assert_eq!(inv.snapshots[0].drive.as_deref(), Some("C:"));
    assert_eq!(inv.snapshots[0].created_unix, 1_700_000_000);
    assert_eq!(inv.storage[0].max, u64::MAX);
    assert_eq!(inv.storage[0].capacity, 480u64 << 30);
    let empty = sys::parse_inventory(r#"{"error":"Initialization failure","volumes":[],"shadows":null,"storage":[],"protected":[],"policy_off":true}"#).unwrap();
    assert!(empty.snapshots.is_empty() && empty.policy_off);
    assert_eq!(empty.error.as_deref(), Some("Initialization failure"));
    assert!(sys::parse_inventory("access denied").is_err());
    assert!(sys::valid_volume(VOL_C));
    assert!(!sys::valid_volume(r"\\?\Volume{404b0971-60ab-415a-b748-c44520335064}'\"));
    let a = sys::parse_answer(r#"{"rc":0,"id":"{404B0971-60AB-415A-B748-C44520335064}"}"#).unwrap();
    assert_eq!(a.rc, Some(0));
    assert!(plan::valid_id(a.id.as_deref().unwrap()));
}

#[test]
fn power_states_are_read() {
    assert_eq!(sys::classify_power(1, 0, 20), (Some(true), Some(20)));
    assert_eq!(sys::classify_power(0, 0, 55), (Some(false), Some(55)));
    assert_eq!(sys::classify_power(255, 128, 255), (Some(true), None));
    assert_eq!(sys::classify_power(255, 255, 255), (None, None));
    assert_eq!(plan::power_ok(30, Some(false), Some(30)), Ok(()));
}

#[test]
fn scripts_only_carry_checked_values() {
    let s = sys::delete_script(&plan::id_key(&gid(5)));
    assert!(s.contains("ID='{00000005-0000-4000-8000-000000000000}'"), "{s}");
    assert!(s.contains(&["Win32_", "Shadow", "Copy"].concat()), "{s}");
    assert!(s.contains(&["Remove-", "Cim", "Instance"].concat()) && !s.contains('§'), "{s}");
    assert!(sys::create_script(r"C:\").contains("Volume='C:\\';Context='ClientAccessible'"));
    assert!(sys::enable_script('D').contains("-Drive 'D:\\'"));
}

#[test]
fn restore_copies_files_and_folders() {
    let root = scratch("restore");
    let shadow = root.join("shadow");
    fs::create_dir_all(shadow.join("Docs").join("Old")).unwrap();
    fs::write(shadow.join("Docs").join("a.txt"), b"alpha").unwrap();
    fs::write(shadow.join("Docs").join("Old").join("b.txt"), b"bravo").unwrap();
    let live = root.join("live");
    fs::create_dir_all(live.join("Docs")).unwrap();
    fs::write(live.join("Docs").join("a.txt"), b"ENCRYPTED").unwrap();

    let rep = restore::copy_tree(&shadow.join("Docs"), &live.join("Docs")).unwrap();
    assert_eq!((rep.files, rep.unchanged), (2, 0), "{rep:?}");
    assert_eq!(fs::read(live.join("Docs").join("a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(live.join("Docs").join("Old").join("b.txt")).unwrap(), b"bravo");
    let again = restore::copy_tree(&shadow.join("Docs"), &live.join("Docs")).unwrap();
    assert_eq!((again.files, again.unchanged), (0, 2));

    let chosen = root.join("chosen");
    let dest = restore::destination(&live.join("Docs").join("a.txt"), Some(&chosen)).unwrap();
    assert_eq!(dest, safepath_abs(&chosen).join("a.txt"));
    let one = restore::copy_tree(&shadow.join("Docs").join("a.txt"), &dest).unwrap();
    assert_eq!(one.files, 1);
    assert_eq!(fs::read(&dest).unwrap(), b"alpha");
    assert!(restore::destination(Path::new(r"C:\"), Some(&chosen)).is_err());
    assert!(restore::copy_tree(&shadow.join("missing.txt"), &dest).is_err());
    let _ = fs::remove_dir_all(&root);
}

fn safepath_abs(p: &Path) -> PathBuf {
    crate::platform::safepath::absolute(p)
}

#[test]
fn only_changed_or_missing_files_are_offered() {
    let root = scratch("offer");
    let old = root.join("old.txt");
    fs::write(&old, b"original").unwrap();
    let same = root.join("same.txt");
    fs::write(&same, b"original").unwrap();
    let changed = root.join("changed.txt");
    fs::write(&changed, b"origineX").unwrap();
    assert!(!damaged_or_missing(&same, &old, 8));
    assert!(damaged_or_missing(&changed, &old, 8));
    assert!(damaged_or_missing(&root.join("gone.txt"), &old, 8));
    assert!(damaged_or_missing(&same, &old, 9));
    let _ = fs::remove_dir_all(&root);
}

struct Lab {
    root: PathBuf,
    home: Home,
    files: Vec<(PathBuf, Vec<u8>)>,
}

impl Lab {
    fn new(name: &str) -> Self {
        let root = scratch(name);
        let home = Home::resolve(Some(root.join("home"))).unwrap();
        home.save_config(&Config::default()).unwrap();
        let docs = root.join("docs");
        fs::create_dir_all(&docs).unwrap();
        let old = vaultdir::root(&home, &Config::default());
        let mut m = Manifest { roots: vec![docs.clone()], ..Manifest::default() };
        let mut files = Vec::new();
        for i in 0..5 {
            let body = format!("document {i} ").repeat(50 + i).into_bytes();
            let path = docs.join(format!("doc{i}.txt"));
            fs::write(&path, &body).unwrap();
            let sha = sha256_bytes(&body);
            fs::create_dir_all(vaultdir::objects_of(&old)).unwrap();
            fs::write(vaultdir::objects_of(&old).join(&sha), &body).unwrap();
            m.files.insert(path.clone(), FileRecord { sha256: sha, size: body.len() as u64 });
            files.push((path, body));
        }
        write_json_atomic(&vaultdir::manifest_of(&old), &m).unwrap();
        Lab { root, home, files }
    }

    fn old(&self) -> PathBuf {
        vaultdir::default_root(&self.home)
    }

    fn shas(&self) -> Vec<String> {
        let mut v: Vec<String> = self.files.iter().map(|(_, b)| sha256_bytes(b)).collect();
        v.sort();
        v
    }

    fn assert_old_intact(&self) {
        let m = vaultdir::load_manifest(&self.old()).unwrap();
        assert_eq!(m.files.len(), self.files.len());
        for sha in self.shas() {
            let data = fs::read(vaultdir::objects_of(&self.old()).join(&sha)).unwrap();
            assert_eq!(sha256_bytes(&data), sha);
        }
        assert_eq!(self.home.load_config().unwrap().snapshots.vault_dir, None);
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn vault_moves_to_a_new_folder_and_keeps_healing() {
    let lab = Lab::new("move");
    let target = lab.root.join("spare").join("vault");
    let rep = vaultdir::relocate(&lab.home, &target).unwrap();
    assert_eq!(rep.objects, lab.files.len());
    assert!(rep.dropped.is_empty());
    assert!(rep.old_removed);
    assert!(vaultdir::moved_stamp(&lab.home).is_some(), "the engine is told to reload the vault");
    let cfg = lab.home.load_config().unwrap();
    assert_eq!(cfg.snapshots.vault_dir.as_deref(), Some(safepath_abs(&target).as_path()));
    assert!(!vaultdir::manifest_of(&lab.old()).exists());
    assert!(fs::read_dir(vaultdir::objects_of(&lab.old())).map(|mut d| d.next().is_none()).unwrap_or(true));
    assert!(target.join(vaultdir::MARKER).is_file());
    assert_eq!(vaultdir::manifest_path(&lab.home), vaultdir::manifest_of(&safepath_abs(&target)));

    let vault = Vault::new(&lab.home, &cfg);
    let m = vault.load().unwrap();
    assert_eq!(m.files.len(), lab.files.len());
    let (path, body) = &lab.files[2];
    fs::write(path, b"encrypted garbage").unwrap();
    assert!(matches!(vault.heal_path(&m, path), crate::protection::vault::Heal::Restored(_)));
    assert_eq!(&fs::read(path).unwrap(), body);

    let back = vaultdir::relocate(&lab.home, &vaultdir::default_root(&lab.home)).unwrap();
    assert_eq!(back.objects, lab.files.len());
    assert_eq!(lab.home.load_config().unwrap().snapshots.vault_dir, None);
    assert_eq!(vaultdir::load_manifest(&lab.old()).unwrap().files.len(), lab.files.len());
}

#[test]
fn a_failure_midway_leaves_the_old_vault_in_charge() {
    let lab = Lab::new("fail");
    let target = lab.root.join("spare").join("vault");
    let objects = vaultdir::objects_of(&target);
    let last = lab.shas().pop().unwrap();
    fs::create_dir_all(objects.join(&last)).unwrap();
    fs::write(target.join(vaultdir::MARKER), b"left from an earlier try").unwrap();

    let err = vaultdir::relocate(&lab.home, &target).unwrap_err();
    assert!(format!("{err:#}").contains("copying"), "{err:#}");
    lab.assert_old_intact();
    let left: Vec<String> =
        fs::read_dir(&objects).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(left, vec![last], "copies made before the failure are cleaned up");
    assert!(!target.join("manifest.json").exists());
    assert!(target.join(vaultdir::MARKER).exists(), "files that were there before are left alone");
}

struct Failing {
    at: &'static str,
    commits: RefCell<Vec<PathBuf>>,
}

impl Switch for Failing {
    fn protect(&self, _dir: &Path) -> Result<bool> {
        if self.at == "protect" {
            anyhow::bail!("permissions could not be set");
        }
        Ok(false)
    }

    fn commit(&self, dir: &Path) -> Result<()> {
        if self.at == "commit" {
            anyhow::bail!("settings could not be saved");
        }
        self.commits.borrow_mut().push(dir.to_path_buf());
        Ok(())
    }
}

#[test]
fn a_failed_switch_leaves_the_old_vault_in_charge() {
    for at in ["protect", "commit"] {
        let lab = Lab::new(at);
        let target = lab.root.join("spare-vault");
        let sw = Failing { at, commits: RefCell::new(Vec::new()) };
        assert!(vaultdir::move_vault(&lab.old(), &target, true, &sw).is_err());
        lab.assert_old_intact();
        assert!(!target.exists(), "the new folder is removed again when {at} fails");
    }
    let lab = Lab::new("ok-switch");
    let target = lab.root.join("spare-vault");
    let sw = Failing { at: "", commits: RefCell::new(Vec::new()) };
    let rep = vaultdir::move_vault(&lab.old(), &target, true, &sw).unwrap();
    assert_eq!(sw.commits.borrow().as_slice(), std::slice::from_ref(&target));
    assert_eq!(rep.objects, lab.files.len());
}

struct LateWriter {
    old: PathBuf,
    path: PathBuf,
    body: Vec<u8>,
}

impl Switch for LateWriter {
    fn protect(&self, _dir: &Path) -> Result<bool> {
        Ok(false)
    }

    fn commit(&self, _dir: &Path) -> Result<()> {
        let sha = sha256_bytes(&self.body);
        fs::write(vaultdir::objects_of(&self.old).join(&sha), &self.body).unwrap();
        let mut m = vaultdir::load_manifest(&self.old).unwrap();
        m.files.insert(self.path.clone(), FileRecord { sha256: sha, size: self.body.len() as u64 });
        write_json_atomic(&vaultdir::manifest_of(&self.old), &m).unwrap();
        Ok(())
    }
}

#[test]
fn copies_added_during_a_move_follow_it_and_strangers_stay() {
    let lab = Lab::new("late");
    let old = lab.old();
    fs::write(old.join("notes.txt"), b"mine").unwrap();
    fs::write(vaultdir::objects_of(&old).join("readme.txt"), b"also mine").unwrap();
    let path = lab.root.join("docs").join("late.txt");
    let body = b"protected while the vault was moving".to_vec();
    fs::write(&path, &body).unwrap();
    let late = sha256_bytes(&body);
    let sw = LateWriter { old: old.clone(), path: path.clone(), body: body.clone() };
    let target = lab.root.join("spare-vault");

    let rep = vaultdir::move_vault(&old, &target, true, &sw).unwrap();
    assert_eq!(rep.objects, lab.files.len());
    assert!(!rep.old_removed, "the old objects folder still holds a file Dwarpal did not make");
    assert_eq!(fs::read(vaultdir::objects_of(&target).join(&late)).unwrap(), body);
    assert!(!vaultdir::objects_of(&old).join(&late).exists());
    for sha in lab.shas() {
        assert!(!vaultdir::objects_of(&old).join(&sha).exists());
        assert!(vaultdir::objects_of(&target).join(&sha).is_file());
    }
    let m = vaultdir::load_manifest(&target).unwrap();
    assert_eq!(m.files.len(), lab.files.len() + 1);
    assert_eq!(m.files.get(&path).map(|r| r.sha256.as_str()), Some(late.as_str()));
    assert_eq!(fs::read(old.join("notes.txt")).unwrap(), b"mine");
    assert_eq!(fs::read(vaultdir::objects_of(&old).join("readme.txt")).unwrap(), b"also mine");
    assert!(!vaultdir::manifest_of(&old).exists());
}

#[test]
fn a_damaged_copy_is_dropped_not_spread() {
    let lab = Lab::new("damaged");
    let bad = lab.shas()[0].clone();
    fs::write(vaultdir::objects_of(&lab.old()).join(&bad), b"tampered").unwrap();
    let target = lab.root.join("spare").join("vault");
    let rep = vaultdir::relocate(&lab.home, &target).unwrap();
    assert_eq!(rep.dropped.len(), 1);
    assert_eq!(rep.objects, lab.files.len() - 1);
    assert!(!vaultdir::objects_of(&target).join(&bad).exists());
    assert_eq!(vaultdir::load_manifest(&target).unwrap().files.len(), lab.files.len() - 1);
}

#[test]
fn unsuitable_vault_folders_are_refused() {
    let lab = Lab::new("refuse");
    let cfg = lab.home.load_config().unwrap();
    assert!(vaultdir::check(&lab.home, &cfg, &lab.old().join("objects").join("x")).is_err());
    assert!(vaultdir::check(&lab.home, &cfg, &lab.root.join("docs").join("vault")).is_err());
    assert!(vaultdir::check(&lab.home, &cfg, &lab.home.root.join("elsewhere")).is_err());
    assert!(vaultdir::check(&lab.home, &cfg, Path::new("relative")).is_err());
    let busy = lab.root.join("busy");
    fs::create_dir_all(&busy).unwrap();
    fs::write(busy.join("holiday.jpg"), b"x").unwrap();
    assert!(vaultdir::relocate(&lab.home, &busy).is_err());
    lab.assert_old_intact();
    assert!(busy.join("holiday.jpg").exists());
    if cfg!(windows) {
        assert!(vaultdir::check(&lab.home, &cfg, Path::new(r"\\server\share\vault")).is_err());
        assert!(vaultdir::parent_problem(Path::new(r"D:\Stuff\vault"), true).is_some());
        assert!(vaultdir::parent_problem(Path::new(r"D:\Stuff\vault"), false).is_none());
        assert!(vaultdir::parent_problem(Path::new(r"D:\Dwarpal\vault"), true).is_none());
        assert!(vaultdir::parent_problem(Path::new(r"D:\DwarpalVault"), true).is_none());
    }
}

#[test]
fn suggestion_prefers_a_spare_drive_with_room() {
    let gb = 1024 * 1024 * 1024u64;
    let d = |letter: char, free: u64, system: bool| vaultdir::DriveInfo {
        root: sys::drive_root(letter),
        letter,
        kind: "fixed".into(),
        free: Some(free * gb),
        total: Some(500 * gb),
        system,
        vault: false,
        suggested: vaultdir::suggested_for(letter),
    };
    let list = vec![d('C', 300, true), d('D', 50, false), d('E', 200, false)];
    assert_eq!(vaultdir::suggestion(&list, gb), Some(PathBuf::from(r"E:\Dwarpal\vault")));
    assert_eq!(vaultdir::suggestion(&list[..1], gb), None);
    assert_eq!(vaultdir::suggestion(&[d('D', 1, false)], gb), None);
}

#[cfg(windows)]
#[test]
fn the_vault_folder_gets_a_locked_down_acl() {
    use crate::platform::secure;
    let root = scratch("acl");
    let dir = root.join("vault");
    fs::create_dir_all(dir.join("objects")).unwrap();
    fs::write(dir.join("objects").join("copy"), b"known good").unwrap();
    let n = vaultdir::apply_acl(&dir, secure::PROTECTED_DACL).unwrap();
    assert_eq!(n, 2);
    let sddl = secure::read_sddl(&dir).unwrap();
    assert!(sddl.contains("D:PAI"), "inheritance is broken: {sddl}");
    assert!(sddl.contains("(A;OICI;FA;;;SY)") && sddl.contains("(A;OICI;FA;;;BA)"), "{sddl}");
    assert!(sddl.contains("(A;OICI;0x1200a9;;;BU)"), "users may only read: {sddl}");
    assert_eq!(fs::read(dir.join("objects").join("copy")).unwrap(), b"known good");
    if !crate::platform::is_elevated() {
        assert!(!secure::can_write(&dir));
        assert!(fs::write(dir.join("objects").join("copy"), b"evil").is_err());
    }
    secure::apply(&dir, "D:(A;OICI;FA;;;WD)").unwrap();
    secure::apply(&dir.join("objects"), "D:AI").unwrap();
    secure::apply(&dir.join("objects").join("copy"), "D:AI").unwrap();
    let _ = fs::remove_dir_all(&root);
}

#[cfg(windows)]
#[test]
fn files_are_traced_to_their_volume() {
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let (mount, volume) = locate(Path::new(&windir).join("not-there.txt").as_path()).unwrap();
    assert!(sys::valid_volume(&volume), "{volume}");
    assert_eq!(plan::drive_of(&mount), plan::drive_of(Path::new(&windir)));
    let shadow = plan::shadow_path(DEV, &mount, &Path::new(&windir).join("not-there.txt")).unwrap();
    assert!(shadow.to_string_lossy().starts_with(DEV));
    assert!(shadow.to_string_lossy().ends_with(r"\not-there.txt"));
}
