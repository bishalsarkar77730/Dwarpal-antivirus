#[cfg(test)]
mod fake;
mod guard;
pub mod hooks;
mod items;
mod state;
#[cfg(windows)]
mod sys;
mod tools;
mod undo;

use crate::config::{needs_admin_error, Home};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub use guard::guard;
pub use items::{Availability, Def, Group, State, DEFS};
pub use state::{DefenderState, Entry, Pref, Setting, Snapshot, Value};
pub use undo::{Change, Record, UndoFile};

pub const UNDO_FILE: &str = "winsec-undo.json";
pub const MIN_INTERVAL_MINUTES: u64 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WinSecConfig {
    pub enabled: bool,
    pub items: Vec<String>,
    pub interval_minutes: u64,
    pub exclusions: Vec<String>,
    pub allow_dwarpal_apps: bool,
    pub allow_dev_tools: bool,
    pub allowed_apps: Vec<String>,
}

impl Default for WinSecConfig {
    fn default() -> Self {
        WinSecConfig {
            enabled: true,
            items: Vec::new(),
            interval_minutes: 10,
            exclusions: Vec::new(),
            allow_dwarpal_apps: true,
            allow_dev_tools: false,
            allowed_apps: Vec::new(),
        }
    }
}

impl WinSecConfig {
    pub fn interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.interval_minutes.max(MIN_INTERVAL_MINUTES) * 60)
    }

    pub fn chosen(&self) -> Vec<&'static Def> {
        DEFS.iter().filter(|d| self.items.iter().any(|i| i.eq_ignore_ascii_case(d.id))).collect()
    }
}

#[derive(Debug)]
pub struct Applied {
    pub error: Option<String>,
    pub after: Snapshot,
}

pub trait System {
    fn snapshot(&self, powershell: bool) -> Result<Snapshot>;
    fn apply(&self, entries: &[Entry], powershell: bool) -> Applied;
    fn elevated(&self) -> bool;
}

#[cfg(windows)]
pub fn live() -> Box<dyn System> {
    Box::new(sys::Live)
}

#[cfg(not(windows))]
pub fn live() -> Box<dyn System> {
    Box::new(Unsupported)
}

#[cfg(not(windows))]
struct Unsupported;

#[cfg(not(windows))]
impl System for Unsupported {
    fn snapshot(&self, _: bool) -> Result<Snapshot> {
        Ok(Snapshot::default())
    }
    fn apply(&self, _: &[Entry], _: bool) -> Applied {
        Applied { error: Some("Windows protections can only be changed on Windows".into()), after: Snapshot::default() }
    }
    fn elevated(&self) -> bool {
        false
    }
}

pub fn undo_path(home: &Home) -> PathBuf {
    home.secure_path(UNDO_FILE)
}

pub fn ids() -> Vec<(&'static str, &'static str)> {
    DEFS.iter().map(|d| (d.id, d.label)).collect()
}

pub fn label(id: &str) -> String {
    items::find(id).map_or_else(|| id.to_string(), |d| d.label.to_string())
}

pub fn recommended_ids() -> Vec<&'static str> {
    items::recommended()
}

#[derive(Debug, Clone, Serialize)]
pub struct ItemStatus {
    pub id: String,
    pub label: String,
    pub description: String,
    pub may_affect: String,
    pub group: Group,
    pub recommended: bool,
    pub state: State,
    pub value: String,
    pub availability: Availability,
    pub chosen: bool,
    pub applied_by_dwarpal: bool,
    pub needs_reboot: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub generated: String,
    pub elevated: bool,
    pub edition: String,
    pub home_edition: bool,
    pub defender: DefenderState,
    pub guard_enabled: bool,
    pub interval_minutes: u64,
    pub exclusions: Vec<String>,
    pub allow_dwarpal_apps: bool,
    pub allow_dev_tools: bool,
    pub allowed_apps: Vec<String>,
    pub notes: Vec<String>,
    pub items: Vec<ItemStatus>,
}

pub fn report_from(snap: &Snapshot, cfg: &WinSecConfig, undo: &UndoFile, elevated: bool) -> Report {
    let items = DEFS
        .iter()
        .map(|d| ItemStatus {
            id: d.id.to_string(),
            label: d.label.to_string(),
            description: d.description.to_string(),
            may_affect: d.may_affect.to_string(),
            group: d.group,
            recommended: d.recommended && !matches!(items::availability(d, snap), Availability::Unconfirmed(_)),
            state: items::state(d, snap),
            value: items::value_text(d, snap),
            availability: items::availability(d, snap),
            chosen: cfg.items.iter().any(|i| i.eq_ignore_ascii_case(d.id)),
            applied_by_dwarpal: undo.records.contains_key(d.id),
            needs_reboot: d.needs_reboot,
        })
        .collect();
    let mut notes = Vec::new();
    if snap.prefs.as_ref().is_some_and(|p| p.allowed_apps.is_none() || p.asr_exclusions.is_none()) {
        notes.push("Only an administrator can see the apps allowed through controlled folder access and the rule exclusions, so those show as unknown here.".to_string());
    }
    if snap.defender().tamper_protection == Some(true) {
        notes.push("Tamper protection is on. That's good: Windows may refuse to let any program, Dwarpal included, change cloud-delivered protection. If a change doesn't stick, switch it on in Windows Security.".to_string());
    }
    Report {
        generated: crate::util::now(),
        elevated,
        edition: snap.edition_label(),
        home_edition: snap.home_edition(),
        defender: snap.defender(),
        guard_enabled: cfg.enabled,
        interval_minutes: cfg.interval_minutes.max(MIN_INTERVAL_MINUTES),
        exclusions: cfg.exclusions.clone(),
        allow_dwarpal_apps: cfg.allow_dwarpal_apps,
        allow_dev_tools: cfg.allow_dev_tools,
        allowed_apps: cfg.allowed_apps.clone(),
        notes,
        items,
    }
}

pub fn report_with(sys: &dyn System, cfg: &WinSecConfig, undo_file: &Path) -> Result<Report> {
    let snap = sys.snapshot(true)?;
    let undo = UndoFile::load(undo_file).unwrap_or_default();
    Ok(report_from(&snap, cfg, &undo, sys.elevated()))
}

pub fn status(home: &Home) -> Result<Report> {
    let cfg = home.load_config()?;
    report_with(live().as_ref(), &cfg.winsec, &undo_path(home))
}

#[derive(Debug, Clone, Serialize)]
pub struct Planned {
    pub setting: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    pub id: String,
    pub label: String,
    pub done: bool,
    pub verified: bool,
    pub skipped: Option<String>,
    pub note: Option<String>,
    pub error: Option<String>,
    pub needs_reboot: bool,
    pub changes: Vec<Planned>,
}

impl Outcome {
    fn new(def: &Def) -> Outcome {
        Outcome {
            id: def.id.to_string(),
            label: def.label.to_string(),
            done: false,
            verified: false,
            skipped: None,
            note: None,
            error: None,
            needs_reboot: false,
            changes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionReport {
    pub dry_run: bool,
    pub items: Vec<Outcome>,
}

impl ActionReport {
    pub fn all_verified(&self) -> bool {
        self.items.iter().all(|o| o.verified || o.skipped.is_some())
    }

    pub fn anything_done(&self) -> bool {
        self.items.iter().any(|o| o.done || o.verified)
    }

    pub fn needs_reboot(&self) -> bool {
        self.items.iter().any(|o| o.needs_reboot)
    }
}

fn planned(change: &Change) -> Planned {
    let after = match (&change.setting, &change.after) {
        (Setting::Exploit, Value::Number(_)) => "DEP, CFG, SEHOP and bottom-up ASLR on".to_string(),
        (_, v) => v.describe(),
    };
    Planned { setting: change.setting.describe(), before: change.before.describe(), after }
}

pub fn resolve(ids: &[String]) -> Result<Vec<&'static Def>> {
    let mut out: Vec<&'static Def> = Vec::new();
    for id in ids {
        let Some(def) = items::find(id) else { bail!("unknown protection '{id}'; see `dwarpal harden list`") };
        if !out.iter().any(|d| d.id == def.id) {
            out.push(def);
        }
    }
    Ok(out)
}

fn changed(before: &Value, now: &Value) -> bool {
    before != now
}

fn tamper_hint(entries: &[Entry], snap: &Snapshot) -> Option<String> {
    let touches_cloud = entries
        .iter()
        .any(|e| matches!(e.setting, Setting::Pref(Pref::MapsReporting) | Setting::Pref(Pref::SubmitSamplesConsent)));
    (touches_cloud && snap.defender().tamper_protection == Some(true)).then(|| {
        "Tamper protection kept Windows from changing cloud-delivered protection. Turn on cloud-delivered protection and automatic sample submission in Windows Security, then try again.".to_string()
    })
}

pub fn apply_planned(
    sys: &dyn System,
    undo_file: &Path,
    cfg: &WinSecConfig,
    defs: &[&'static Def],
    snap: &Snapshot,
    dry_run: bool,
) -> Result<ActionReport> {
    let mut report = ActionReport { dry_run, items: Vec::new() };
    let mut work: Vec<(usize, &'static Def, Vec<Change>)> = Vec::new();
    for def in defs {
        let mut out = Outcome::new(def);
        match items::availability(def, snap) {
            Availability::Unavailable(reason) => {
                out.skipped = Some(reason);
                report.items.push(out);
                continue;
            }
            Availability::Unconfirmed(reason) => out.note = Some(reason),
            Availability::Available => {}
        }
        let targets = items::targets(def, snap, cfg);
        let changes: Vec<Change> = targets
            .iter()
            .map(|e| Change { setting: e.setting.clone(), before: snap.value(&e.setting), after: e.value.clone() })
            .collect();
        out.changes = changes.iter().map(planned).collect();
        if let Some(c) = changes.iter().find(|c| !c.before.known()) {
            out.error = Some(format!(
                "couldn't read the current value of {}, so it couldn't be undone later; run this as administrator",
                c.setting.describe()
            ));
            report.items.push(out);
            continue;
        }
        if changes.is_empty() {
            out.verified = items::is_on(def, snap) == Some(true);
            if !out.verified {
                out.error = Some("Windows didn't report this setting".into());
            }
            report.items.push(out);
            continue;
        }
        out.needs_reboot = def.needs_reboot;
        work.push((report.items.len(), def, changes));
        report.items.push(out);
    }
    if dry_run || work.is_empty() {
        return Ok(report);
    }
    if !sys.elevated() {
        return Err(needs_admin_error("changing Windows protections needs administrator rights"));
    }
    let previous = UndoFile::load(undo_file)?;
    let mut tentative = previous.clone();
    for (_, def, changes) in &work {
        tentative.merge(def.id, def.label, changes);
    }
    tentative.save(undo_file)?;
    let entries: Vec<Entry> =
        work.iter().flat_map(|(_, _, c)| c.iter().map(|c| Entry::new(c.setting.clone(), c.after.clone()))).collect();
    let powershell = work.iter().any(|(_, d, _)| d.uses_powershell());
    let applied = sys.apply(&entries, powershell);
    let after = applied.after;
    let mut final_file = previous;
    for (index, def, changes) in &work {
        let effective: Vec<Change> =
            changes.iter().filter(|c| changed(&c.before, &after.value(&c.setting))).cloned().collect();
        if !effective.is_empty() {
            final_file.merge(def.id, def.label, &effective);
        }
        let out = &mut report.items[*index];
        out.done = !effective.is_empty();
        out.verified = items::is_on(def, &after) == Some(true);
        if !out.verified {
            let own: Vec<Entry> = changes.iter().map(|c| Entry::new(c.setting.clone(), c.after.clone())).collect();
            out.error = tamper_hint(&own, &after)
                .or_else(|| applied.error.clone())
                .or_else(|| Some("Windows didn't keep the change".to_string()));
        }
    }
    final_file.save(undo_file)?;
    Ok(report)
}

pub fn apply_with(
    sys: &dyn System,
    undo_file: &Path,
    cfg: &WinSecConfig,
    defs: &[&'static Def],
    dry_run: bool,
) -> Result<ActionReport> {
    if !dry_run && !sys.elevated() {
        return Err(needs_admin_error("changing Windows protections needs administrator rights"));
    }
    let snap = sys.snapshot(defs.iter().any(|d| d.uses_powershell()))?;
    apply_planned(sys, undo_file, cfg, defs, &snap, dry_run)
}

fn still_needed<'a>(cfg: &'a WinSecConfig, undoing: &'a [&'static Def]) -> impl Fn(&Setting) -> Option<String> + 'a {
    move |setting: &Setting| {
        cfg.chosen()
            .into_iter()
            .filter(|d| !undoing.iter().any(|u| u.id == d.id))
            .find(|d| items::settings_of(d, cfg).contains(setting))
            .map(|d| d.id.to_string())
    }
}

pub fn undo_with(
    sys: &dyn System,
    undo_file: &Path,
    cfg: &WinSecConfig,
    defs: &[&'static Def],
    dry_run: bool,
) -> Result<ActionReport> {
    if !dry_run && !sys.elevated() {
        return Err(needs_admin_error("undoing Windows protections needs administrator rights"));
    }
    let original = UndoFile::load(undo_file)?;
    let mut file = original.clone();
    let needed = still_needed(cfg, defs);
    let mut report = ActionReport { dry_run, items: Vec::new() };
    let mut work: Vec<(usize, &'static Def, Vec<Change>, Record)> = Vec::new();
    for def in defs {
        let mut out = Outcome::new(def);
        let record = file.records.get(def.id).cloned();
        match (record, file.take(def.id, &needed)) {
            (Some(record), Some(restore)) => {
                out.changes = restore
                    .iter()
                    .map(|c| Planned {
                        setting: c.setting.describe(),
                        before: c.after.describe(),
                        after: c.before.describe(),
                    })
                    .collect();
                out.needs_reboot = def.needs_reboot && !restore.is_empty();
                if restore.is_empty() {
                    out.verified = true;
                } else {
                    work.push((report.items.len(), def, restore, record));
                }
            }
            _ => {
                out.verified = true;
                out.note = Some("Dwarpal didn't change this setting, so there's nothing to put back.".into());
            }
        }
        report.items.push(out);
    }
    if dry_run {
        return Ok(report);
    }
    if work.is_empty() {
        file.save(undo_file)?;
        return Ok(report);
    }
    let entries: Vec<Entry> = work
        .iter()
        .flat_map(|(_, _, r, _)| r.iter().map(|c| Entry::new(c.setting.clone(), c.before.clone())))
        .collect();
    let powershell = entries.iter().any(|e| e.setting.uses_powershell());
    let applied = sys.apply(&entries, powershell);
    for (index, def, restore, record) in work {
        let ok = restore.iter().all(|c| applied.after.value(&c.setting) == c.before);
        let out = &mut report.items[index];
        out.done = true;
        out.verified = ok;
        if !ok {
            out.error = applied.error.clone().or_else(|| Some("Windows didn't take back the earlier value".into()));
            file.records.insert(def.id.to_string(), record);
        }
    }
    file.save(undo_file)?;
    Ok(report)
}

fn known_ids(ids: &[String]) -> Vec<String> {
    DEFS.iter().filter(|d| ids.iter().any(|i| i.eq_ignore_ascii_case(d.id))).map(|d| d.id.to_string()).collect()
}

fn refresh_allowed_apps(cfg: &mut WinSecConfig) {
    let mut apps = Vec::new();
    if cfg.allow_dwarpal_apps {
        apps.extend(tools::dwarpal_apps());
    }
    if cfg.allow_dev_tools {
        apps.extend(tools::dev_tools(&tools::search_dirs()));
    }
    for app in apps {
        if !cfg.allowed_apps.iter().any(|a| state::same_path(a, &app)) {
            cfg.allowed_apps.push(app);
        }
    }
}

pub fn apply(home: &Home, ids: &[String], dry_run: bool) -> Result<ActionReport> {
    let defs = resolve(ids)?;
    let mut cfg = home.load_config()?;
    let sys = live();
    if !dry_run {
        home.require_secure_write("Turning on Windows protections")?;
        if !sys.elevated() {
            return Err(needs_admin_error("changing Windows protections needs administrator rights"));
        }
    }
    if defs.iter().any(|d| d.id == "cfa") {
        refresh_allowed_apps(&mut cfg.winsec);
    }
    let report = apply_with(sys.as_ref(), &undo_path(home), &cfg.winsec, &defs, dry_run)?;
    if !dry_run {
        let mut items = cfg.winsec.items.clone();
        for o in report.items.iter().filter(|o| o.verified || (o.skipped.is_none() && o.error.is_none())) {
            if !items.iter().any(|i| i.eq_ignore_ascii_case(&o.id)) {
                items.push(o.id.clone());
            }
        }
        cfg.winsec.items = known_ids(&items);
        cfg.winsec.enabled = true;
        home.save_config(&cfg)?;
    }
    Ok(report)
}

pub fn undo(home: &Home, ids: &[String], all: bool, dry_run: bool) -> Result<ActionReport> {
    let mut cfg = home.load_config()?;
    let undo_file = undo_path(home);
    let defs = if all {
        let file = UndoFile::load(&undo_file)?;
        DEFS.iter()
            .filter(|d| {
                file.records.contains_key(d.id) || cfg.winsec.items.iter().any(|i| i.eq_ignore_ascii_case(d.id))
            })
            .collect()
    } else {
        resolve(ids)?
    };
    if defs.is_empty() {
        return Ok(ActionReport { dry_run, items: Vec::new() });
    }
    let sys = live();
    if !dry_run {
        home.require_secure_write("Undoing Windows protections")?;
        if !sys.elevated() {
            return Err(needs_admin_error("undoing Windows protections needs administrator rights"));
        }
    }
    let mut remaining = cfg.winsec.clone();
    remaining.items.retain(|i| !defs.iter().any(|d| d.id.eq_ignore_ascii_case(i)));
    let report = undo_with(sys.as_ref(), &undo_file, &remaining, &defs, dry_run)?;
    if !dry_run {
        cfg.winsec.items = remaining.items;
        home.save_config(&cfg)?;
    }
    Ok(report)
}

#[derive(Debug, Clone, Serialize)]
pub struct ExcludeReport {
    pub path: String,
    pub added: bool,
    pub windows_changed: bool,
    pub note: String,
}

pub fn normalize_exclusion(path: &str) -> Result<String> {
    let p = path.trim().trim_matches('"');
    if p.is_empty() {
        bail!("give a folder or program path");
    }
    let pb = PathBuf::from(p);
    let absolute = pb.is_absolute() || p.starts_with(r"\\");
    if !absolute {
        bail!("'{p}' is not a full path; use something like D:\\code");
    }
    let normalized = crate::util::normalize(&pb).to_string_lossy().trim_end_matches(['\\', '/']).to_string();
    if normalized.len() <= 3 {
        bail!("excluding a whole drive would switch these rules off; pick a project folder instead");
    }
    Ok(normalized)
}

pub fn exclude_with(
    sys: &dyn System,
    undo_file: &Path,
    cfg: &mut WinSecConfig,
    path: &str,
    add: bool,
) -> Result<ExcludeReport> {
    let path = normalize_exclusion(path)?;
    let setting = Setting::AsrExclusion(path.clone());
    let listed = cfg.exclusions.iter().any(|e| state::same_path(e, &path));
    if add {
        if !listed {
            cfg.exclusions.push(path.clone());
        }
        let owner = cfg
            .chosen()
            .into_iter()
            .filter(|d| matches!(d.kind, items::Kind::Asr(_)))
            .map(|d| d.id)
            .find(|id| UndoFile::load(undo_file).is_ok_and(|f| f.records.contains_key(*id)));
        let Some(owner) = owner else {
            return Ok(ExcludeReport {
                path,
                added: true,
                windows_changed: false,
                note: "Saved. It's added to Windows when you turn on an attack surface reduction rule.".into(),
            });
        };
        if !sys.elevated() {
            return Err(needs_admin_error("adding a rule exclusion needs administrator rights"));
        }
        let snap = sys.snapshot(true)?;
        let before = snap.value(&setting);
        if before == Value::Present(true) {
            return Ok(ExcludeReport {
                path,
                added: true,
                windows_changed: false,
                note: "Already excluded in Windows.".into(),
            });
        }
        if !before.known() {
            bail!("couldn't read the current exclusions; run this as administrator");
        }
        let change = Change { setting: setting.clone(), before, after: Value::Present(true) };
        let mut file = UndoFile::load(undo_file)?;
        file.merge(owner, &label(owner), std::slice::from_ref(&change));
        file.save(undo_file)?;
        let applied = sys.apply(&[Entry::new(setting.clone(), Value::Present(true))], true);
        if applied.after.value(&setting) != Value::Present(true) {
            bail!("Windows didn't add the exclusion: {}", applied.error.unwrap_or_else(|| "no reason given".into()));
        }
        return Ok(ExcludeReport {
            path,
            added: true,
            windows_changed: true,
            note: "Excluded from the rules now.".into(),
        });
    }
    cfg.exclusions.retain(|e| !state::same_path(e, &path));
    let mut file = UndoFile::load(undo_file)?;
    let recorded = file.records.values().flat_map(|r| r.changes.iter()).find(|c| c.setting == setting).cloned();
    let Some(change) = recorded else {
        let note = if listed {
            "Removed from Dwarpal's list. Windows wasn't changed because Dwarpal didn't add it there."
        } else {
            "It wasn't on Dwarpal's list."
        };
        return Ok(ExcludeReport { path, added: false, windows_changed: false, note: note.into() });
    };
    if !sys.elevated() {
        return Err(needs_admin_error("removing a rule exclusion needs administrator rights"));
    }
    let applied = sys.apply(&[Entry::new(setting.clone(), change.before.clone())], true);
    if applied.after.value(&setting) != change.before {
        bail!("Windows didn't remove the exclusion: {}", applied.error.unwrap_or_else(|| "no reason given".into()));
    }
    file.forget(&setting);
    file.save(undo_file)?;
    Ok(ExcludeReport { path, added: false, windows_changed: true, note: "Removed from Windows too.".into() })
}

pub fn exclude(home: &Home, path: &str, add: bool) -> Result<ExcludeReport> {
    home.require_secure_write("Changing rule exclusions")?;
    let mut cfg = home.load_config()?;
    let report = exclude_with(live().as_ref(), &undo_path(home), &mut cfg.winsec, path, add)
        .with_context(|| format!("{} exclusion", if add { "adding the" } else { "removing the" }))?;
    home.save_config(&cfg)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::fake::Fake;
    use super::items::{ASR_LSASS, ASR_PREVALENCE};
    use super::*;

    fn defs(ids: &[&str]) -> Vec<&'static Def> {
        resolve(&ids.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn resolve_rejects_unknown_ids_and_dedupes() {
        assert!(resolve(&["nope".into()]).is_err());
        let d = resolve(&["pua".into(), "PUA".into(), "cfa".into()]).unwrap();
        assert_eq!(d.iter().map(|d| d.id).collect::<Vec<_>>(), vec!["pua", "cfa"]);
    }

    #[test]
    fn dry_run_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh();
        let before = sys.snap();
        let r = apply_with(&sys, &undo, &WinSecConfig::default(), &defs(&["cloud-high", "asr-lsass"]), true).unwrap();
        assert!(r.dry_run);
        assert_eq!(r.items[0].changes.len(), 1);
        assert_eq!(r.items[0].changes[0].before, "0");
        assert_eq!(r.items[0].changes[0].after, "2");
        assert_eq!(sys.snap(), before);
        assert!(!undo.exists());
        assert_eq!(sys.applies(), 0);
    }

    #[test]
    fn needs_admin_before_touching_anything() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().not_elevated();
        let e = apply_with(&sys, &undo, &WinSecConfig::default(), &defs(&["pua"]), false).unwrap_err();
        assert!(crate::config::needs_admin(&e));
        let e = undo_with(&sys, &undo, &WinSecConfig::default(), &defs(&["pua"]), false).unwrap_err();
        assert!(crate::config::needs_admin(&e));
        assert_eq!(sys.applies(), 0);
        assert!(!undo.exists());
    }

    #[test]
    fn apply_then_undo_restores_exactly() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().with(|s| s.mitigation.as_mut().unwrap().dep = state::OPTION_OFF);
        let original = sys.snap();
        let cfg = WinSecConfig::default();
        let ids = defs(&["cloud-high", "asr-lsass", "driver-blocklist", "exploit-protection", "pua"]);
        let r = apply_with(&sys, &undo, &cfg, &ids, false).unwrap();
        assert!(r.all_verified(), "{r:?}");
        let now = sys.snap();
        assert_eq!(now.prefs.as_ref().unwrap().cloud, 2);
        assert_eq!(now.prefs.as_ref().unwrap().asr.get(ASR_LSASS), Some(&1));
        assert!(now.mitigation.unwrap().all_explicit());
        let file = UndoFile::load(&undo).unwrap();
        assert!(file.records.contains_key("cloud-high"));
        assert!(file.records.contains_key("pua") && !file.records.contains_key("cfa"));
        let chosen = WinSecConfig { items: vec![], ..cfg.clone() };
        let r = undo_with(&sys, &undo, &chosen, &ids, false).unwrap();
        assert!(r.all_verified(), "{r:?}");
        let back = sys.snap();
        assert_eq!(back.prefs, original.prefs);
        assert_eq!(back.exploit_raw, original.exploit_raw);
        assert_eq!(back.blocklist, original.blocklist);
        assert_eq!(back.mitigation, original.mitigation);
        assert!(UndoFile::load(&undo).unwrap().records.is_empty());
        let again = undo_with(&sys, &undo, &chosen, &defs(&["pua"]), false).unwrap();
        assert!(again.items[0].note.is_some());
    }

    #[test]
    fn a_failed_change_is_not_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().refuse(Setting::Pref(Pref::CloudBlockLevel));
        let r = apply_with(&sys, &undo, &WinSecConfig::default(), &defs(&["cloud-high", "pua"]), false).unwrap();
        assert!(!r.items[0].verified);
        assert!(r.items[0].error.is_some());
        assert!(!UndoFile::load(&undo).unwrap().records.contains_key("cloud-high"));
    }

    #[test]
    fn tamper_protection_explains_a_cloud_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh()
            .with(|s| s.prefs.as_mut().unwrap().maps = 0)
            .tamper()
            .refuse(Setting::Pref(Pref::MapsReporting));
        let r = apply_with(&sys, &undo, &WinSecConfig::default(), &defs(&["block-first-sight"]), false).unwrap();
        assert!(r.items[0].error.as_deref().unwrap().contains("Tamper protection"));
    }

    #[test]
    fn defender_items_are_skipped_behind_another_antivirus() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().third_party("Kaspersky Standard");
        let r = apply_with(&sys, &undo, &WinSecConfig::default(), &defs(&["pua", "driver-blocklist"]), false).unwrap();
        assert!(r.items[0].skipped.as_deref().unwrap().contains("Kaspersky Standard"));
        assert!(r.items[1].verified);
        assert!(r.all_verified());
    }

    #[test]
    fn unreadable_lists_block_apply() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().with(|s| s.prefs.as_mut().unwrap().allowed_apps = None);
        let cfg = WinSecConfig { allowed_apps: vec![r"C:\x\git.exe".into()], ..WinSecConfig::default() };
        let r = apply_with(&sys, &undo, &cfg, &defs(&["cfa"]), false).unwrap();
        assert!(r.items[0].error.as_deref().unwrap().contains("administrator"));
        assert_eq!(sys.applies(), 0);
    }

    #[test]
    fn undo_keeps_shared_settings_for_items_still_on() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().with(|s| s.prefs.as_mut().unwrap().maps = 0);
        let cfg =
            WinSecConfig { items: vec!["cloud-high".into(), "block-first-sight".into()], ..WinSecConfig::default() };
        apply_with(&sys, &undo, &cfg, &defs(&["cloud-high", "block-first-sight"]), false).unwrap();
        assert_eq!(sys.snap().prefs.unwrap().maps, 2);
        let remaining = WinSecConfig { items: vec!["block-first-sight".into()], ..cfg.clone() };
        let r = undo_with(&sys, &undo, &remaining, &defs(&["cloud-high"]), false).unwrap();
        assert!(r.all_verified());
        let p = sys.snap().prefs.unwrap();
        assert_eq!((p.cloud, p.maps), (0, 2));
        let none = WinSecConfig { items: vec![], ..cfg };
        undo_with(&sys, &undo, &none, &defs(&["block-first-sight"]), false).unwrap();
        assert_eq!(sys.snap().prefs.unwrap().maps, 0);
    }

    #[test]
    fn exclusions_follow_the_asr_rules() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh();
        let mut cfg = WinSecConfig::default();
        let r = exclude_with(&sys, &undo, &mut cfg, r"D:\code\proj", true).unwrap();
        assert!(!r.windows_changed);
        assert_eq!(cfg.exclusions, vec![r"D:\code\proj".to_string()]);
        cfg.items = vec!["asr-prevalence".into()];
        apply_with(&sys, &undo, &cfg, &defs(&["asr-prevalence"]), false).unwrap();
        let p = sys.snap().prefs.unwrap();
        assert_eq!(p.asr.get(ASR_PREVALENCE), Some(&1));
        assert_eq!(p.asr_exclusions, Some(vec![r"D:\code\proj".to_string()]));
        let r = exclude_with(&sys, &undo, &mut cfg, r"E:\work", true).unwrap();
        assert!(r.windows_changed);
        assert_eq!(sys.snap().prefs.unwrap().asr_exclusions.unwrap().len(), 2);
        let r = exclude_with(&sys, &undo, &mut cfg, r"E:\work\", false).unwrap();
        assert!(r.windows_changed);
        assert_eq!(sys.snap().prefs.unwrap().asr_exclusions.unwrap(), vec![r"D:\code\proj".to_string()]);
        assert!(exclude_with(&sys, &undo, &mut cfg, "relative", true).is_err());
        assert!(exclude_with(&sys, &undo, &mut cfg, r"C:\", true).is_err());
    }

    #[test]
    fn report_marks_chosen_applied_and_home_caveats() {
        let dir = tempfile::tempdir().unwrap();
        let undo = dir.path().join(UNDO_FILE);
        let sys = Fake::fresh().with(|s| s.edition = "CoreSingleLanguage".into());
        let cfg = WinSecConfig { items: vec!["pua".into(), "asr-lsass".into()], ..WinSecConfig::default() };
        apply_with(&sys, &undo, &cfg, &defs(&["asr-lsass"]), false).unwrap();
        let r = report_with(&sys, &cfg, &undo).unwrap();
        assert!(r.home_edition);
        assert_eq!(r.edition, "Windows Home");
        let get = |id: &str| r.items.iter().find(|i| i.id == id).unwrap();
        assert!(get("asr-lsass").chosen && get("asr-lsass").applied_by_dwarpal);
        assert_eq!(get("asr-lsass").state, State::On);
        assert!(get("pua").chosen && !get("pua").applied_by_dwarpal);
        assert!(!get("network-protection").recommended);
        assert!(matches!(get("network-protection").availability, Availability::Unconfirmed(_)));
        assert!(!get("cfa").recommended);
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["items"][0]["state"], "off");
        assert_eq!(json["items"][0]["group"], "defender");
    }

    #[test]
    fn config_defaults_are_safe() {
        let c = WinSecConfig::default();
        assert!(c.enabled && c.items.is_empty() && !c.allow_dev_tools && c.allow_dwarpal_apps);
        assert_eq!(c.interval().as_secs(), 600);
        let tiny = WinSecConfig { interval_minutes: 1, ..WinSecConfig::default() };
        assert_eq!(tiny.interval().as_secs(), 300);
        let parsed: WinSecConfig = serde_json::from_str(r#"{"items":["pua"]}"#).unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.chosen().len(), 1);
    }
}
