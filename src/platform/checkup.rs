mod checks;
#[cfg(test)]
mod fake;
#[cfg(windows)]
mod sys;
mod undo;

use crate::config::Home;
use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub use undo::{Change, UndoFile, UndoRecord};

pub const UNDO_FILE: &str = "checkup-undo.json";
pub const USER_UNDO_FILE: &str = "checkup-undo-user.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CheckupConfig {
    pub ignore: Vec<String>,
    pub stale_update_days: u32,
}

impl Default for CheckupConfig {
    fn default() -> Self {
        CheckupConfig { ignore: Vec::new(), stale_update_days: 30 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Good,
    Warning,
    Risk,
    Unknown,
}

impl Status {
    pub fn symbol(self) -> &'static str {
        match self {
            Status::Good => "✓",
            Status::Warning => "!",
            Status::Risk => "✗",
            Status::Unknown => "?",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Hive {
    #[serde(rename = "HKLM")]
    LocalMachine,
    #[serde(rename = "HKCU")]
    CurrentUser,
}

impl Hive {
    pub fn short(self) -> &'static str {
        match self {
            Hive::LocalMachine => "HKLM",
            Hive::CurrentUser => "HKCU",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum RegValue {
    Absent,
    Dword(u32),
    Qword(u64),
    Sz(String),
    ExpandSz(String),
    MultiSz(Vec<String>),
    Binary(Vec<u8>),
}

impl RegValue {
    pub fn dword(&self) -> Option<u32> {
        match self {
            RegValue::Dword(v) => Some(*v),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            RegValue::Sz(s) | RegValue::ExpandSz(s) => Some(s),
            _ => None,
        }
    }

    pub fn multi(&self) -> Option<&[String]> {
        match self {
            RegValue::MultiSz(v) => Some(v),
            _ => None,
        }
    }
}

impl fmt::Display for RegValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegValue::Absent => write!(f, "(not set)"),
            RegValue::Dword(v) => write!(f, "{v} (REG_DWORD)"),
            RegValue::Qword(v) => write!(f, "{v} (REG_QWORD)"),
            RegValue::Sz(s) => write!(f, "\"{s}\" (REG_SZ)"),
            RegValue::ExpandSz(s) => write!(f, "\"{s}\" (REG_EXPAND_SZ)"),
            RegValue::MultiSz(v) => write!(f, "[{}] (REG_MULTI_SZ)", v.join(", ")),
            RegValue::Binary(b) => write!(f, "{} (REG_BINARY)", hex::encode(b)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProfile {
    Domain,
    Private,
    Public,
}

impl FirewallProfile {
    pub const ALL: [FirewallProfile; 3] = [FirewallProfile::Domain, FirewallProfile::Private, FirewallProfile::Public];

    pub fn key(self) -> &'static str {
        match self {
            FirewallProfile::Domain => "DomainProfile",
            FirewallProfile::Private => "StandardProfile",
            FirewallProfile::Public => "PublicProfile",
        }
    }

    pub fn policy_keys(self) -> &'static [&'static str] {
        match self {
            FirewallProfile::Domain => &["DomainProfile"],
            FirewallProfile::Private => &["PrivateProfile", "StandardProfile"],
            FirewallProfile::Public => &["PublicProfile"],
        }
    }

    pub fn netsh(self) -> &'static str {
        match self {
            FirewallProfile::Domain => "domainprofile",
            FirewallProfile::Private => "privateprofile",
            FirewallProfile::Public => "publicprofile",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            FirewallProfile::Domain => "work (domain) networks",
            FirewallProfile::Private => "private networks",
            FirewallProfile::Public => "public networks",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Step {
    Registry { hive: Hive, key: String, value: String, data: RegValue },
    GuestAccount { name: String, disabled: bool },
    Firewall { profile: FirewallProfile, on: bool },
    WinSec { id: String, on: bool, values: Vec<crate::platform::winsec::Entry> },
}

impl Step {
    pub fn reg(hive: Hive, key: &str, value: &str, data: RegValue) -> Step {
        Step::Registry { hive, key: key.to_string(), value: value.to_string(), data }
    }

    pub fn target(&self) -> String {
        match self {
            Step::Registry { hive, key, value, .. } => format!("{}\\{}\\{}", hive.short(), key, value).to_lowercase(),
            Step::GuestAccount { name, .. } => format!("account:{}", name.to_lowercase()),
            Step::Firewall { profile, .. } => format!("firewall:{}", profile.netsh()),
            Step::WinSec { id, .. } => format!("winsec:{id}"),
        }
    }

    pub fn needs_admin(&self) -> bool {
        match self {
            Step::Registry { hive: Hive::LocalMachine, .. } => true,
            Step::Registry { key, .. } => key.to_lowercase().starts_with(r"software\policies"),
            Step::GuestAccount { .. } | Step::Firewall { .. } | Step::WinSec { .. } => true,
        }
    }

    pub fn state(&self) -> String {
        match self {
            Step::Registry { data, .. } => data.to_string(),
            Step::GuestAccount { disabled, .. } => if *disabled { "off" } else { "on" }.to_string(),
            Step::Firewall { on, .. } | Step::WinSec { on, .. } => if *on { "on" } else { "off" }.to_string(),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Step::Registry { hive, key, value, data: RegValue::Absent } => {
                format!("delete {}\\{}\\{}", hive.short(), key, display_name(value))
            }
            Step::Registry { hive, key, value, data } => {
                format!("set {}\\{}\\{} = {}", hive.short(), key, display_name(value), data)
            }
            Step::GuestAccount { name, disabled } => {
                format!("{} the \"{}\" account", if *disabled { "disable" } else { "enable" }, name)
            }
            Step::Firewall { profile, on } => {
                let state = if *on { "on" } else { "off" };
                format!(
                    "turn the firewall {state} for {} (netsh advfirewall set {} state {state})",
                    profile.label(),
                    profile.netsh()
                )
            }
            Step::WinSec { id, on, .. } => crate::platform::winsec::hooks::describe(id, *on),
        }
    }
}

fn display_name(value: &str) -> &str {
    if value.is_empty() {
        "(Default)"
    } else {
        value
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixPlan {
    pub summary: String,
    pub steps: Vec<Step>,
    pub link: Option<String>,
    pub confirm: Option<String>,
    pub needs_admin: bool,
    pub needs_reboot: bool,
}

impl FixPlan {
    pub fn auto(summary: impl Into<String>, steps: Vec<Step>) -> FixPlan {
        let needs_admin = steps.iter().any(Step::needs_admin);
        FixPlan { summary: summary.into(), steps, link: None, confirm: None, needs_admin, needs_reboot: false }
    }

    pub fn manual(summary: impl Into<String>, link: Option<&str>) -> FixPlan {
        FixPlan {
            summary: summary.into(),
            steps: Vec::new(),
            link: link.map(str::to_string),
            confirm: None,
            needs_admin: false,
            needs_reboot: false,
        }
    }

    pub fn reboot(mut self) -> FixPlan {
        self.needs_reboot = true;
        self
    }

    pub fn with_link(mut self, link: &str) -> FixPlan {
        self.link = Some(link.to_string());
        self
    }

    pub fn with_confirm(mut self, text: &str) -> FixPlan {
        self.confirm = Some(text.to_string());
        self
    }

    pub fn is_automatic(&self) -> bool {
        !self.steps.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub title: String,
    pub status: Status,
    pub why: String,
    pub value: String,
    pub informational: bool,
    pub ignored: bool,
    pub fixable: bool,
    pub needs_admin: bool,
    pub needs_reboot: bool,
    pub undo_available: bool,
    pub fix: Option<FixPlan>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Score {
    pub good: usize,
    pub warning: usize,
    pub risk: usize,
    pub unknown: usize,
    pub total: usize,
    pub percent: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub generated: String,
    pub elevated: bool,
    pub elapsed_ms: u64,
    pub score: Score,
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guest {
    pub name: String,
    pub disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedChange {
    pub description: String,
    pub before: String,
    pub after: String,
    pub step: Step,
}

impl PlannedChange {
    fn new(current: &Step, target: &Step) -> PlannedChange {
        PlannedChange {
            description: target.describe(),
            before: current.state(),
            after: target.state(),
            step: target.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixReport {
    pub id: String,
    pub title: String,
    pub dry_run: bool,
    pub applied: bool,
    pub verified: bool,
    pub needs_admin: bool,
    pub needs_reboot: bool,
    pub summary: Option<String>,
    pub confirm: Option<String>,
    pub link: Option<String>,
    pub changes: Vec<PlannedChange>,
    pub status_before: Status,
    pub status_after: Option<Status>,
    pub value_after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoReport {
    pub id: String,
    pub dry_run: bool,
    pub found: bool,
    pub restored: bool,
    pub verified: bool,
    pub needs_admin: bool,
    pub needs_reboot: bool,
    pub changes: Vec<PlannedChange>,
}

#[derive(Debug, Clone)]
pub struct NeedsAdmin {
    pub id: String,
}

impl fmt::Display for NeedsAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "changing '{}' needs administrator rights; run this again as administrator", self.id)
    }
}

impl std::error::Error for NeedsAdmin {}

pub trait Source: Sync {
    fn reg(&self, hive: Hive, key: &str, value: &str) -> RegValue;
    fn key_exists(&self, hive: Hive, key: &str) -> bool;
    fn guest(&self) -> Option<Guest>;
    fn code_integrity(&self) -> Option<u32>;
    fn uefi(&self) -> Option<bool>;
    fn last_update_install(&self) -> Option<DateTime<Utc>>;
    fn bitlocker(&self) -> Option<i64>;
    fn now(&self) -> DateTime<Utc>;
    fn risky_apps(&self) -> Option<Vec<String>> {
        None
    }
    fn dns_guard(&self) -> Option<bool> {
        crate::dns::resolver::system_active()
    }
    fn readable(&self, _hive: Hive, _key: &str) -> bool {
        true
    }
}

#[cfg(windows)]
pub fn read_registry(hive: Hive, key: &str, value: &str) -> Result<RegValue> {
    sys::read_value(hive, key, value)
}

#[cfg(windows)]
pub fn write_registry(hive: Hive, key: &str, value: &str, data: &RegValue) -> Result<()> {
    sys::apply(&Step::reg(hive, key, value, data.clone()))
}

pub fn undo_path(home: &Home) -> PathBuf {
    home.secure_path(UNDO_FILE)
}

pub fn user_undo_path(home: &Home) -> PathBuf {
    home.user_root().join(USER_UNDO_FILE)
}

pub fn undo_path_for_fix(home: &Home, needs_admin: bool) -> PathBuf {
    if needs_admin {
        undo_path(home)
    } else {
        user_undo_path(home)
    }
}

fn user_records(home: &Home) -> UndoFile {
    let mut file = UndoFile::load(&user_undo_path(home)).unwrap_or_default();
    file.records.retain(|_, r| !r.changes.iter().any(|c| c.before.needs_admin() || c.after.needs_admin()));
    file
}

pub fn undo_path_for(home: &Home, id: &str) -> PathBuf {
    let mine = user_records(home).records.keys().any(|k| k.eq_ignore_ascii_case(id));
    undo_path_for_fix(home, !mine)
}

pub fn ids() -> Vec<(&'static str, &'static str)> {
    checks::DEFS.iter().map(|d| (d.id, d.title)).collect()
}

pub fn evaluate(source: &dyn Source, cfg: &CheckupConfig) -> Vec<Check> {
    checks::DEFS.par_iter().map(|def| checks::build(def, source, cfg)).collect()
}

pub fn score(checks: &[Check]) -> Score {
    let mut s = Score::default();
    for c in checks.iter().filter(|c| !c.informational && !c.ignored) {
        match c.status {
            Status::Good => s.good += 1,
            Status::Warning => s.warning += 1,
            Status::Risk => s.risk += 1,
            Status::Unknown => s.unknown += 1,
        }
    }
    s.total = s.good + s.warning + s.risk;
    s.percent = (s.good * 100 + s.total / 2).checked_div(s.total).map_or(100, |p| p as u32);
    s
}

fn mark_undo(checks: &mut [Check], home: &Home) {
    let shared = UndoFile::load(&undo_path(home)).unwrap_or_default();
    let mine = user_records(home);
    for c in checks.iter_mut() {
        c.undo_available = shared.records.contains_key(&c.id) || mine.records.contains_key(&c.id);
    }
}

pub fn run(cfg: &CheckupConfig, home: &Home) -> Report {
    let started = Instant::now();
    let source = live(true);
    let mut checks = evaluate(source.as_ref(), cfg);
    mark_undo(&mut checks, home);
    let elapsed_ms = started.elapsed().as_millis() as u64;
    log::debug!("checkup finished in {elapsed_ms} ms");
    Report { generated: crate::util::now(), elevated: super::is_elevated(), elapsed_ms, score: score(&checks), checks }
}

pub fn check(cfg: &CheckupConfig, id: &str) -> Result<Check> {
    let def = find(id)?;
    let source = live(def.slow);
    Ok(checks::build(def, source.as_ref(), cfg))
}

fn find(id: &str) -> Result<&'static checks::Def> {
    match checks::DEFS.iter().find(|d| d.id.eq_ignore_ascii_case(id)) {
        Some(d) => Ok(d),
        None => bail!("unknown check '{id}'; see `dwarpal checkup list-ids`"),
    }
}

#[cfg(windows)]
fn live(slow: bool) -> Box<dyn Source> {
    Box::new(sys::Live::new(slow))
}

#[cfg(not(windows))]
fn live(_slow: bool) -> Box<dyn Source> {
    Box::new(Unsupported)
}

#[cfg(not(windows))]
struct Unsupported;

#[cfg(not(windows))]
impl Source for Unsupported {
    fn reg(&self, _: Hive, _: &str, _: &str) -> RegValue {
        RegValue::Absent
    }
    fn key_exists(&self, _: Hive, _: &str) -> bool {
        false
    }
    fn guest(&self) -> Option<Guest> {
        None
    }
    fn code_integrity(&self) -> Option<u32> {
        None
    }
    fn uefi(&self) -> Option<bool> {
        None
    }
    fn last_update_install(&self) -> Option<DateTime<Utc>> {
        None
    }
    fn bitlocker(&self) -> Option<i64> {
        None
    }
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

#[cfg(windows)]
use sys::{apply, capture, verify};

#[cfg(not(windows))]
fn capture(_: &Step) -> Result<Step> {
    bail!("the security checkup only changes settings on Windows")
}

#[cfg(not(windows))]
fn apply(_: &Step) -> Result<()> {
    bail!("the security checkup only changes settings on Windows")
}

#[cfg(not(windows))]
fn verify(_: &Step) -> bool {
    false
}

pub fn fix(undo_file: &Path, cfg: &CheckupConfig, id: &str, dry_run: bool) -> Result<FixReport> {
    let def = find(id)?;
    let source = live(def.slow);
    let current = checks::build(def, source.as_ref(), cfg);
    drop(source);
    let plan = current.fix.clone();
    let mut report = FixReport {
        id: def.id.to_string(),
        title: def.title.to_string(),
        dry_run,
        applied: false,
        verified: false,
        needs_admin: current.needs_admin,
        needs_reboot: current.needs_reboot,
        summary: plan.as_ref().map(|p| p.summary.clone()),
        confirm: plan.as_ref().and_then(|p| p.confirm.clone()),
        link: plan.as_ref().and_then(|p| p.link.clone()),
        changes: Vec::new(),
        status_before: current.status,
        status_after: None,
        value_after: None,
    };
    let Some(plan) = plan.filter(FixPlan::is_automatic) else { return Ok(report) };
    let mut changes = Vec::new();
    for step in &plan.steps {
        changes.push(Change { before: capture(step)?, after: step.clone() });
    }
    report.changes = changes.iter().map(|c| PlannedChange::new(&c.before, &c.after)).collect();
    if dry_run {
        return Ok(report);
    }
    if plan.needs_admin && !super::is_elevated() {
        return Err(NeedsAdmin { id: def.id.to_string() }.into());
    }
    let previous = UndoFile::load(undo_file)?;
    let mut updated = previous.clone();
    updated.merge(def.id, def.title, plan.needs_reboot, &changes);
    updated.save(undo_file)?;
    let mut done: Vec<&Change> = Vec::new();
    for change in &changes {
        if change.before == change.after {
            continue;
        }
        log::info!("checkup fix {}: {}", def.id, change.after.describe());
        if let Err(e) = apply(&change.after) {
            for undone in done.iter().rev() {
                if let Err(e) = apply(&undone.before) {
                    log::warn!("checkup fix {}: rolling back {} failed: {e:#}", def.id, undone.before.describe());
                }
            }
            previous.save(undo_file)?;
            return Err(e.context(format!("applying fix '{}'", def.id)));
        }
        done.push(change);
    }
    report.applied = true;
    report.verified = changes.iter().all(|c| verify(&c.after));
    let source = live(def.slow);
    let after = checks::build(def, source.as_ref(), cfg);
    report.status_after = Some(after.status);
    report.value_after = Some(after.value);
    Ok(report)
}

pub fn undo(undo_file: &Path, id: &str, dry_run: bool) -> Result<UndoReport> {
    let mut file = UndoFile::load(undo_file)?;
    let key = find(id).map(|d| d.id.to_string()).unwrap_or_else(|_| id.to_string());
    let mut report = UndoReport {
        id: key.clone(),
        dry_run,
        found: false,
        restored: false,
        verified: false,
        needs_admin: false,
        needs_reboot: false,
        changes: Vec::new(),
    };
    let Some(record) = file.records.get(&key).cloned() else { return Ok(report) };
    report.found = true;
    report.needs_reboot = record.needs_reboot;
    report.needs_admin = record.changes.iter().any(|c| c.before.needs_admin());
    let restore = record.restore_steps();
    let mut todo = Vec::new();
    for step in &restore {
        let current = capture(step)?;
        report.changes.push(PlannedChange::new(&current, step));
        if current != *step {
            todo.push(step.clone());
        }
    }
    if dry_run {
        return Ok(report);
    }
    if !todo.is_empty() && report.needs_admin && !super::is_elevated() {
        return Err(NeedsAdmin { id: key }.into());
    }
    for step in &todo {
        log::info!("checkup undo {key}: {}", step.describe());
        apply(step)?;
    }
    report.restored = true;
    report.verified = restore.iter().all(verify);
    if report.verified {
        file.records.remove(&key);
        file.save(undo_file)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_skips_informational_ignored_and_unknown() {
        let mk = |id: &str, status, informational, ignored| Check {
            id: id.into(),
            title: id.into(),
            status,
            why: String::new(),
            value: String::new(),
            informational,
            ignored,
            fixable: false,
            needs_admin: false,
            needs_reboot: false,
            undo_available: false,
            fix: None,
        };
        let checks = vec![
            mk("a", Status::Good, false, false),
            mk("b", Status::Good, false, false),
            mk("c", Status::Warning, false, false),
            mk("d", Status::Risk, false, false),
            mk("e", Status::Unknown, false, false),
            mk("f", Status::Risk, true, false),
            mk("g", Status::Risk, false, true),
        ];
        let s = score(&checks);
        assert_eq!((s.good, s.warning, s.risk, s.unknown, s.total, s.percent), (2, 1, 1, 1, 4, 50));
        assert_eq!(score(&[]).percent, 100);
    }

    #[test]
    fn user_fixes_keep_their_undo_record_outside_the_protected_folder() {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        assert_eq!(undo_path_for_fix(&home, false), home.user_root().join(USER_UNDO_FILE));
        assert_eq!(undo_path_for_fix(&home, true), undo_path(&home));
        assert_eq!(undo_path_for(&home, "autoplay"), undo_path(&home));
        let change = |hive| Change {
            before: Step::reg(hive, r"Software\X", "V", RegValue::Dword(0)),
            after: Step::reg(hive, r"Software\X", "V", RegValue::Dword(1)),
        };
        let mut file = UndoFile::default();
        file.merge("autoplay", "AutoPlay", false, &[change(Hive::CurrentUser)]);
        file.merge("uac", "UAC", false, &[change(Hive::LocalMachine)]);
        file.save(&user_undo_path(&home)).unwrap();
        assert_eq!(undo_path_for(&home, "autoplay"), user_undo_path(&home));
        assert_eq!(undo_path_for(&home, "uac"), undo_path(&home));
    }

    #[test]
    fn step_descriptions_and_admin_rules() {
        let lm = Step::reg(Hive::LocalMachine, r"SYSTEM\X", "V", RegValue::Dword(1));
        assert!(lm.needs_admin());
        assert_eq!(lm.describe(), r"set HKLM\SYSTEM\X\V = 1 (REG_DWORD)");
        let cu = Step::reg(Hive::CurrentUser, r"Software\Microsoft\Edge\SmartScreenEnabled", "", RegValue::Dword(1));
        assert!(!cu.needs_admin());
        assert!(cu.describe().contains("(Default)"));
        let cu_policy = Step::reg(Hive::CurrentUser, r"Software\Policies\Microsoft\X", "V", RegValue::Absent);
        assert!(cu_policy.needs_admin());
        assert_eq!(cu_policy.describe(), r"delete HKCU\Software\Policies\Microsoft\X\V");
        let fw = Step::Firewall { profile: FirewallProfile::Public, on: true };
        assert!(fw.describe().contains("netsh advfirewall set publicprofile state on"));
        assert_eq!(fw.target(), "firewall:publicprofile");
    }

    #[test]
    fn unknown_id_is_an_error() {
        assert!(find("nope").is_err());
        assert_eq!(find("UAC").unwrap().id, "uac");
    }

    #[test]
    fn report_serializes_with_lowercase_status() {
        let checks = evaluate(&fake::Fake::healthy(), &CheckupConfig::default());
        let json = serde_json::to_value(&checks[0]).unwrap();
        assert_eq!(json["status"], "good");
        let plan = FixPlan::auto("x", vec![Step::reg(Hive::LocalMachine, "K", "V", RegValue::Absent)]);
        let json = serde_json::to_value(&plan).unwrap();
        assert_eq!(json["steps"][0]["kind"], "registry");
        assert_eq!(json["steps"][0]["hive"], "HKLM");
        assert_eq!(json["steps"][0]["data"]["type"], "absent");
    }

    #[cfg(windows)]
    #[test]
    fn live_checkup_is_read_only_and_quick() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let undo_file = undo_path(&home);
        let started = Instant::now();
        let report = run(&CheckupConfig::default(), &home);
        let elapsed = started.elapsed();
        assert_eq!(report.checks.len(), ids().len());
        assert!(elapsed.as_secs() < 20, "checkup took {elapsed:?}");
        assert!(!undo_file.exists());
        for c in &report.checks {
            println!("{} {:<20} {:<8?} {}", c.status.symbol(), c.id, c.status, c.value);
        }
        println!(
            "score {}/{} ({}%) in {} ms",
            report.score.good, report.score.total, report.score.percent, report.elapsed_ms
        );
    }

    #[cfg(windows)]
    #[test]
    fn live_dry_runs_change_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let undo_file = dir.path().join(UNDO_FILE);
        for (id, _) in ids().into_iter().filter(|(id, _)| *id != "windows-update" && *id != "bitlocker") {
            let report = fix(&undo_file, &CheckupConfig::default(), id, true).unwrap();
            assert!(report.dry_run && !report.applied);
            for c in &report.changes {
                println!("{id}: {} ({} -> {})", c.description, c.before, c.after);
            }
        }
        assert!(!undo_file.exists());
        let undo = undo(&undo_file, "uac", true).unwrap();
        assert!(!undo.found);
    }
}
