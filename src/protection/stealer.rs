pub mod audit;
pub mod event;
pub mod policy;
pub mod sacl;
pub mod sign;
pub mod targets;
pub mod traps;
pub mod watch;

use crate::alerts;
use crate::config::{Config, Home};
use crate::platform;
use crate::protection::Quarantine;
use crate::util::{self, read_json, write_json_atomic};
use anyhow::{bail, Result};
use event::AccessEvent;
use log::{debug, error, info, warn};
use policy::{decide, file_name, Action, Class, Location, Places, Policy, Sig, Tracker};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use targets::{locate, path_key, Category, Roots, Target, TargetRule};

pub const ALERT_KIND: &str = "stealer";
pub const NEEDS_SERVICE: &str = "needs the Dwarpal service";
const DAY_MS: u64 = 24 * 3600 * 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StealerConfig {
    pub enabled: bool,
    pub kill: bool,
    pub quarantine: bool,
    pub window_secs: u64,
    pub burst_targets: usize,
    pub rearm_minutes: u64,
    pub builtin_targets: bool,
    pub disabled_targets: Vec<String>,
    pub extra_targets: Vec<TargetRule>,
    pub trusted_readers: Vec<String>,
    pub trusted_paths: Vec<PathBuf>,
}

impl Default for StealerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            kill: true,
            quarantine: true,
            window_secs: 120,
            burst_targets: 3,
            rearm_minutes: 5,
            builtin_targets: true,
            disabled_targets: vec![],
            extra_targets: vec![],
            trusted_readers: vec![],
            trusted_paths: vec![],
        }
    }
}

pub fn rules(cfg: &StealerConfig) -> Vec<TargetRule> {
    let mut out: Vec<TargetRule> = if cfg.builtin_targets { targets::builtin() } else { vec![] };
    out.retain(|r| !cfg.disabled_targets.iter().any(|d| d.eq_ignore_ascii_case(&r.name)));
    out.extend(cfg.extra_targets.iter().filter(|r| !r.paths.is_empty()).cloned());
    out
}

pub fn resolve_targets(cfg: &Config) -> Vec<Target> {
    targets::resolve(&rules(&cfg.stealer), &Roots::from_user(&cfg.service))
        .into_iter()
        .filter(|t| t.path.parent().is_none_or(|p| crate::platform::safepath::check_chain(p).is_ok()))
        .collect()
}

pub fn state_path(home: &Home) -> PathBuf {
    home.secure_path("stealer-arm.json")
}

pub fn runtime_path(home: &Home) -> PathBuf {
    home.secure_path("stealer-status.json")
}

pub fn load_state(home: &Home) -> sacl::ArmState {
    read_json(&state_path(home)).unwrap_or_default()
}

fn save_state(home: &Home, state: &sacl::ArmState) -> Result<()> {
    let path = state_path(home);
    if state.entries.is_empty() && !state.audit_changed {
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        return Ok(());
    }
    write_json_atomic(&path, state)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Runtime {
    pub active: bool,
    pub message: String,
    pub pid: u32,
    pub started: String,
    pub updated_unix: u64,
    pub targets: usize,
    pub armed: usize,
    pub events: u64,
    pub warned: u64,
    pub blocked: u64,
    pub dropped: u64,
    pub traps_armed: usize,
    pub traps_error: String,
}

impl Runtime {
    pub fn fresh(&self, now_unix: u64) -> bool {
        now_unix.saturating_sub(self.updated_unix) <= 15 * 60
    }
}

pub fn load_runtime(home: &Home) -> Option<Runtime> {
    read_json(&runtime_path(home)).ok()
}

fn save_runtime(home: &Home, rt: &mut Runtime) {
    rt.updated_unix = unix_now();
    if let Err(e) = write_json_atomic(&runtime_path(home), rt) {
        debug!("stealer status not saved: {e:#}");
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub active: bool,
    pub message: String,
    pub auditing: bool,
    pub targets: usize,
    pub armed: usize,
    pub kill: bool,
    pub runtime: Option<Runtime>,
    pub recent: Vec<alerts::Alert>,
}

pub fn recent_events(home: &Home, limit: usize) -> Vec<alerts::Alert> {
    let mut all: Vec<alerts::Alert> = alerts::recent(home, 2000).into_iter().filter(|a| a.kind == ALERT_KIND).collect();
    let skip = all.len().saturating_sub(limit);
    all.drain(..skip);
    all
}

pub fn status(home: &Home, cfg: &Config) -> Status {
    let targets = resolve_targets(cfg);
    let state = load_state(home);
    let runtime = load_runtime(home);
    let live = runtime.as_ref().filter(|r| r.fresh(unix_now()));
    let active = cfg.stealer.enabled && live.is_some_and(|r| r.active);
    let message = if !cfg.stealer.enabled {
        "turned off".to_string()
    } else if active {
        "watching for programs that read saved passwords, cookies, wallets and keys".to_string()
    } else if let Some(r) = live.filter(|r| !r.message.is_empty()) {
        r.message.clone()
    } else {
        NEEDS_SERVICE.to_string()
    };
    Status {
        enabled: cfg.stealer.enabled,
        active,
        message,
        auditing: active || state.audit_changed,
        targets: targets.len(),
        armed: sacl::armed_count(&state, &targets),
        kill: cfg.stealer.kill,
        runtime,
        recent: recent_events(home, 10),
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ArmSummary {
    pub audit: String,
    pub targets: usize,
    pub added: usize,
    pub already: usize,
    pub failed: Vec<(PathBuf, String)>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DisarmSummary {
    pub restored: usize,
    pub missing: usize,
    pub audit_restored: bool,
    pub failed: Vec<(PathBuf, String)>,
}

fn require_admin(what: &str) -> Result<()> {
    if !platform::is_elevated() {
        return Err(crate::config::needs_admin_error(format!(
            "{what} needs administrator rights: run it from an elevated terminal, or let the Dwarpal service do it"
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn arm_with(home: &Home, targets: &[Target]) -> Result<ArmSummary> {
    audit::enable_security_privilege()?;
    let mut state = load_state(home);
    let now = util::now();
    let audit = match audit::enable(&mut audit::WinAudit)? {
        Some(previous) => {
            if !state.audit_changed {
                state.audit_changed = true;
                state.audit_previous = previous;
                state.audit_armed_at = now.clone();
            }
            "turned on".to_string()
        }
        None => "already on".to_string(),
    };
    let report = sacl::arm_targets(&mut sacl::WinSacl, &mut state, targets, &now);
    save_state(home, &state)?;
    Ok(ArmSummary {
        audit,
        targets: targets.len(),
        added: report.added,
        already: report.already,
        failed: report.failed,
    })
}

#[cfg(not(windows))]
fn arm_with(_home: &Home, _targets: &[Target]) -> Result<ArmSummary> {
    bail!("stealer protection is only available on Windows")
}

pub fn arm(home: &Home, cfg: &Config) -> Result<ArmSummary> {
    require_admin("Arming stealer protection")?;
    arm_with(home, &resolve_targets(cfg))
}

#[cfg(windows)]
fn disarm_with(home: &Home, targets: &[Target]) -> Result<DisarmSummary> {
    audit::enable_security_privilege()?;
    let mut state = load_state(home);
    let report = sacl::disarm_targets(&mut sacl::WinSacl, &mut state, targets);
    let mut audit_restored = false;
    if state.audit_changed {
        audit::restore(&mut audit::WinAudit, state.audit_previous)?;
        state.audit_changed = false;
        audit_restored = true;
    }
    save_state(home, &state)?;
    Ok(DisarmSummary { restored: report.restored, missing: report.missing, audit_restored, failed: report.failed })
}

#[cfg(not(windows))]
fn disarm_with(_home: &Home, _targets: &[Target]) -> Result<DisarmSummary> {
    Ok(DisarmSummary::default())
}

pub fn disarm(home: &Home, cfg: &Config) -> Result<DisarmSummary> {
    let state = load_state(home);
    if !platform::is_elevated() {
        if state.entries.is_empty() && !state.audit_changed {
            return Ok(DisarmSummary::default());
        }
        require_admin("Disarming stealer protection")?;
    }
    disarm_with(home, &resolve_targets(cfg))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub action: Action,
    pub class: Class,
    pub target: String,
    pub category: Category,
    pub touched: Vec<String>,
    pub categories: Vec<Category>,
}

impl Serialize for Action {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Action::Ignore => "ignore",
            Action::Warn { burst: false } => "warn",
            Action::Warn { burst: true } => "warn-burst",
            Action::Block => "block",
        })
    }
}

#[derive(Debug)]
pub struct Engine {
    cfg: StealerConfig,
    rules: Vec<TargetRule>,
    targets: Vec<Target>,
    policy: Policy,
    tracker: Tracker,
    warned: HashMap<String, u64>,
    blocked: HashMap<String, u64>,
    self_pid: u32,
}

impl Engine {
    pub fn new(cfg: &StealerConfig, rules: Vec<TargetRule>, targets: Vec<Target>, policy: Policy) -> Self {
        Self {
            cfg: cfg.clone(),
            rules,
            targets,
            policy,
            tracker: Tracker::new(cfg.window_secs),
            warned: HashMap::new(),
            blocked: HashMap::new(),
            self_pid: std::process::id(),
        }
    }

    pub fn from_config(cfg: &Config) -> Self {
        let profile = cfg.service.profile();
        let places = Places::detect(profile.as_deref());
        let me = std::env::current_exe().ok();
        let policy = Policy::new(places, &cfg.stealer.trusted_readers, &cfg.stealer.trusted_paths, me.as_deref());
        Self::new(&cfg.stealer, rules(&cfg.stealer), resolve_targets(cfg), policy)
    }

    pub fn with_traps(mut self, files: &[traps::TrapFile]) -> Self {
        traps::watch(files, &mut self.rules, &mut self.targets);
        self
    }

    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    fn split_targets(&self) -> (Vec<Target>, Vec<Target>) {
        self.targets.iter().cloned().partition(|t| t.category != Category::Trap)
    }

    pub fn location(&self, image: &str) -> Location {
        self.policy.places.classify(image)
    }

    pub fn evaluate(&mut self, ev: &AccessEvent, now_ms: u64, sig: &mut dyn FnMut(&Path) -> Sig) -> Option<Verdict> {
        if !ev.is_read() || ev.pid <= 4 || ev.pid == self.self_pid || ev.process.trim().is_empty() {
            return None;
        }
        let target = locate(&self.targets, &ev.object)?;
        let rule = self.rules.get(target.rule)?;
        let image_key = path_key(&ev.process);
        let window = self.cfg.window_secs.max(1) * 1000;
        if self.blocked.get(&image_key).is_some_and(|t| now_ms.saturating_sub(*t) <= window) {
            return None;
        }
        let image = Path::new(&ev.process);
        let class = self.policy.classify(&ev.process, rule, &mut || sig(image));
        if class.allowed() {
            return None;
        }
        let (name, category) = (target.name.clone(), target.category);
        let seen = self.tracker.record(ev.pid, &ev.process, &name, category, now_ms);
        let mut action = if category == Category::Trap {
            traps::decide(&class, &ev.process, self.location(&ev.process), &seen)
        } else {
            decide(&class, category, &seen, self.cfg.burst_targets)
        };
        if let Action::Warn { burst } = action {
            let key = format!("{image_key}|{name}|{burst}");
            if self.warned.get(&key).is_some_and(|t| now_ms.saturating_sub(*t) < DAY_MS) {
                action = Action::Ignore;
            } else {
                self.warned.insert(key, now_ms);
            }
        }
        if action == Action::Ignore {
            return None;
        }
        let touched = self.tracker.touched(ev.pid, &ev.process);
        let categories = self.tracker.categories(ev.pid, &ev.process);
        if action == Action::Block {
            self.blocked.insert(image_key, now_ms);
            self.tracker.forget(ev.pid, &ev.process);
        }
        Some(Verdict { action, class, target: name, category, touched, categories })
    }

    pub fn prune(&mut self, now_ms: u64) {
        self.tracker.prune(now_ms);
        let window = self.cfg.window_secs.max(1) * 1000;
        self.blocked.retain(|_, t| now_ms.saturating_sub(*t) <= window);
        self.warned.retain(|_, t| now_ms.saturating_sub(*t) < DAY_MS);
    }
}

pub fn advice(categories: &[Category]) -> Vec<&'static str> {
    let mut out = Vec::new();
    if categories.contains(&Category::Browser) {
        out.push("Change the passwords saved in your browser, starting with email, banking and UPI accounts.");
        out.push(
            "Sign out of all other sessions in Google, Microsoft, social media and shopping accounts so stolen cookies stop working, and turn on two-step verification.",
        );
    }
    if categories.contains(&Category::Wallet) {
        out.push(
            "Move your crypto to a new wallet with a new recovery phrase, created on a clean device. Treat the old wallet as copied.",
        );
    }
    if categories.contains(&Category::Messenger) {
        out.push(
            "Telegram: Settings > Devices > Terminate all other sessions. Discord: change your password to reset your login token.",
        );
    }
    if categories.contains(&Category::Developer) {
        out.push(
            "Rotate your SSH keys and remove the old ones from GitHub, GitLab and your servers. Revoke and recreate cloud, npm, PyPI, Docker and Git tokens.",
        );
    }
    if categories.contains(&Category::Custom) {
        out.push("Change any passwords or keys stored in the protected files that were read.");
    }
    if categories.contains(&Category::Trap) {
        out.push(
            "The trap file held nothing real, but the program may have read your real passwords too. Change the important ones, starting with email and banking.",
        );
    }
    out.push("Run a full scan with Dwarpal to look for anything else the program left behind.");
    out
}

fn kill_verified(pid: u32, image: &str) -> bool {
    let Some(actual) = sign::image_of(pid) else { return false };
    if path_key(&actual.to_string_lossy()) != path_key(image) {
        return false;
    }
    platform::terminate(pid)
}

fn quarantinable(class: &Class, location: Location, sig: &Sig) -> bool {
    match class {
        Class::Hostile { script_host: true, .. } => false,
        Class::Hostile { .. } | Class::Risky => !location.protected() && !sig.signed_by("Microsoft"),
        _ => false,
    }
}

fn describe_class(class: &Class) -> &'static str {
    match class {
        Class::Hostile { spoof: true, .. } => "pretends to be a trusted program",
        Class::Hostile { script_host: true, .. } => "is a script or command tool",
        Class::Hostile { .. } => "is not from a verified publisher",
        Class::Risky => "runs from a user folder",
        Class::Unknown => "is not on the list of programs allowed to read it",
        Class::Allowed { .. } => "is allowed",
    }
}

#[derive(Debug)]
pub struct Response {
    pub killed: bool,
    pub quarantine_id: Option<String>,
}

pub fn respond(
    home: &Home,
    cfg: &StealerConfig,
    ev: &AccessEvent,
    verdict: &Verdict,
    sig: &Sig,
    location: Location,
) -> Response {
    let name = file_name(&ev.process).to_string();
    let touched = if verdict.touched.is_empty() { verdict.target.clone() } else { verdict.touched.join(", ") };
    let trap = if verdict.category == Category::Trap {
        " This is a trap file that Dwarpal hid on this PC. It holds nothing real, and normal programs have no reason to open it."
    } else {
        ""
    };
    match verdict.action {
        Action::Block => {
            let mut killed = cfg.kill && kill_verified(ev.pid, &ev.process);
            let mut quarantine_id = None;
            if cfg.quarantine && quarantinable(&verdict.class, location, sig) {
                let image = PathBuf::from(&ev.process);
                if cfg.kill {
                    killed |= !platform::stop_processes_running(&image).is_empty();
                }
                for attempt in 0..5 {
                    match Quarantine::new(home).isolate(&image, &format!("Stealer.Behavior ({touched})")) {
                        Ok(entry) => {
                            quarantine_id = Some(entry.id);
                            break;
                        }
                        Err(e) if attempt == 4 => warn!("could not quarantine {}: {e:#}", image.display()),
                        Err(_) => std::thread::sleep(Duration::from_millis(300)),
                    }
                }
            }
            let done = match (killed, quarantine_id.is_some()) {
                (true, true) => "Dwarpal stopped it and moved it to quarantine.",
                (true, false) => "Dwarpal stopped it.",
                (false, true) => "Dwarpal moved it to quarantine.",
                (false, false) if cfg.kill => "It had already exited, so there was nothing to stop.",
                (false, false) => "Stopping programs is turned off, so it is still running.",
            };
            let steps = advice(&verdict.categories).iter().map(|s| format!("- {s}")).collect::<Vec<_>>().join("\n");
            let detail = format!(
                "{name} (process {}, {}, {}) read {touched}.{trap} The program {}. {done}\n\nWhat to do now:\n{steps}",
                ev.pid,
                ev.process,
                sig.describe(),
                describe_class(&verdict.class),
            );
            error!("STEALER BLOCKED: {name} pid {} read {touched}", ev.pid);
            alerts::record_kind(
                home,
                ALERT_KIND,
                "critical",
                &format!("Password stealer stopped: {name}"),
                &detail,
                quarantine_id.as_deref(),
            );
            Response { killed, quarantine_id }
        }
        Action::Warn { burst } => {
            let what = if burst { touched.clone() } else { verdict.target.clone() };
            let what = if trap.is_empty() { format!("your {what}") } else { format!("a trap file: {what}") };
            let detail = format!(
                "{name} ({}, {}) read {what}.{trap} The program {}. If you don't recognize it, run a scan and check Activity. If you trust it, add its folder to stealer.trusted_paths.",
                ev.process,
                sig.describe(),
                describe_class(&verdict.class),
            );
            warn!("stealer protection: {name} pid {} read {what}", ev.pid);
            alerts::record_kind(home, ALERT_KIND, "warning", &format!("{name} read {what}"), &detail, None);
            Response { killed: false, quarantine_id: None }
        }
        Action::Ignore => Response { killed: false, quarantine_id: None },
    }
}

fn trusted_hash(cfg: &Config, image: &Path) -> bool {
    !cfg.trusted.is_empty()
        && util::sha256_file(image).is_ok_and(|h| cfg.trusted.iter().any(|t| t.eq_ignore_ascii_case(&h)))
}

fn stopping(home: &Home) -> bool {
    platform::service::stop_requested(home)
}

fn idle(home: &Home, secs: u64) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if stopping(home) {
            return false;
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    !stopping(home)
}

fn fingerprint(cfg: &Config) -> String {
    serde_json::to_string(&(&cfg.stealer, &cfg.service, &cfg.trusted, &cfg.traps)).unwrap_or_default()
}

fn engine_with_traps(home: &Home, cfg: &Config, rt: &mut Runtime) -> Engine {
    let (files, problem) = traps::refresh(home, cfg);
    if let Some(why) = &problem {
        warn!("trap files: {why}");
    }
    rt.traps_error = problem.unwrap_or_default();
    Engine::from_config(cfg).with_traps(&files)
}

fn arm_traps(home: &Home, list: &[Target], rt: &mut Runtime) {
    rt.traps_armed = 0;
    if list.is_empty() {
        return;
    }
    match arm_with(home, list) {
        Ok(s) => {
            rt.traps_armed = s.added + s.already;
            for (path, why) in &s.failed {
                warn!("the trap file {} is not being watched: {why}", path.display());
                rt.traps_error = format!("a trap file is not being watched: {why}");
            }
        }
        Err(e) => {
            warn!("the trap files are not being watched: {e:#}");
            rt.traps_error = format!("{e:#}");
        }
    }
}

pub fn guard(home: Home) {
    let started = util::now();
    let mut rt = Runtime { pid: std::process::id(), started: started.clone(), ..Runtime::default() };
    let mut disarmed = false;
    loop {
        if stopping(&home) {
            return;
        }
        let cfg = match home.load_config() {
            Ok(c) => c,
            Err(e) => {
                debug!("stealer protection: config not readable: {e:#}");
                if !idle(&home, 60) {
                    return;
                }
                continue;
            }
        };
        if !cfg.stealer.enabled {
            if !disarmed && platform::is_elevated() {
                if let Err(e) = traps::remove(&home) {
                    warn!("{e:#}");
                }
                match disarm(&home, &cfg) {
                    Ok(r) if r.restored > 0 || r.audit_restored => {
                        info!("stealer protection turned off: restored {} file(s)", r.restored)
                    }
                    Ok(_) => {}
                    Err(e) => warn!("stealer protection could not be disarmed: {e:#}"),
                }
                disarmed = true;
            }
            rt.active = false;
            rt.message = "turned off".into();
            save_runtime(&home, &mut rt);
            if !idle(&home, 60) {
                return;
            }
            continue;
        }
        disarmed = false;
        if !platform::is_elevated() {
            rt.active = false;
            rt.message = NEEDS_SERVICE.into();
            save_runtime(&home, &mut rt);
            info!("stealer protection {NEEDS_SERVICE}: object-access auditing requires administrator rights");
            return;
        }
        match run(&home, &cfg, &mut rt) {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                error!("stealer protection stopped: {e:#}");
                rt.active = false;
                rt.message = format!("not running: {e:#}");
                save_runtime(&home, &mut rt);
                if !idle(&home, 300) {
                    return;
                }
            }
        }
    }
}

fn run(home: &Home, cfg: &Config, rt: &mut Runtime) -> Result<bool> {
    let mut cfg = cfg.clone();
    let mut engine = engine_with_traps(home, &cfg, rt);
    let (real, trap) = engine.split_targets();
    let summary = arm_with(home, &real)?;
    arm_traps(home, &trap, rt);
    info!(
        "stealer protection armed: auditing {}, {} target(s), {} newly protected",
        summary.audit, summary.targets, summary.added
    );
    for (path, why) in &summary.failed {
        warn!("stealer protection could not protect {}: {why}", path.display());
    }
    let (sub, rx) = watch::Subscription::start("Security", event::query(), 512)?;
    rt.active = true;
    rt.message.clear();
    rt.targets = summary.targets;
    rt.armed = summary.added + summary.already;
    save_runtime(home, rt);
    let clock = Instant::now();
    let mut sigs = sign::SigCache::default();
    let mut last_reload = Instant::now();
    let mut last_arm = Instant::now();
    let mut print = fingerprint(&cfg);
    loop {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(xml) => {
                rt.events += 1;
                if let Some(ev) = event::parse(&xml) {
                    let now_ms = clock.elapsed().as_millis() as u64;
                    let mut lookup = |p: &Path| sigs.get(p);
                    if let Some(verdict) = engine.evaluate(&ev, now_ms, &mut lookup) {
                        let image = PathBuf::from(&ev.process);
                        if trusted_hash(&cfg, &image) {
                            debug!("stealer protection: {} is trusted by hash", image.display());
                        } else {
                            let sig = sigs.get(&image);
                            let location = engine.location(&ev.process);
                            let resp = respond(home, &cfg.stealer, &ev, &verdict, &sig, location);
                            match verdict.action {
                                Action::Block => rt.blocked += 1,
                                Action::Warn { .. } => rt.warned += 1,
                                Action::Ignore => {}
                            }
                            debug!("stealer response: killed={} quarantined={:?}", resp.killed, resp.quarantine_id);
                            save_runtime(home, rt);
                        }
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => bail!("the event subscription ended"),
        }
        if stopping(home) {
            rt.active = false;
            save_runtime(home, rt);
            return Ok(true);
        }
        if last_reload.elapsed() >= Duration::from_secs(60) {
            last_reload = Instant::now();
            engine.prune(clock.elapsed().as_millis() as u64);
            if let Ok(fresh) = home.load_config() {
                if !fresh.stealer.enabled {
                    drop(sub);
                    rt.active = false;
                    save_runtime(home, rt);
                    return Ok(false);
                }
                let next = fingerprint(&fresh);
                if next != print {
                    print = next;
                    cfg = fresh;
                    engine = Engine::from_config(&cfg);
                    last_arm = Instant::now() - Duration::from_secs(cfg.stealer.rearm_minutes.max(1) * 60);
                }
            }
        }
        if last_arm.elapsed() >= Duration::from_secs(cfg.stealer.rearm_minutes.max(1) * 60) {
            last_arm = Instant::now();
            engine = engine_with_traps(home, &cfg, rt);
            let (real, trap) = engine.split_targets();
            arm_traps(home, &trap, rt);
            match arm_with(home, &real) {
                Ok(s) => {
                    if s.added > 0 {
                        info!("stealer protection: re-protected {} file(s)", s.added);
                    }
                    rt.targets = s.targets;
                    rt.armed = s.added + s.already;
                }
                Err(e) => warn!("stealer protection re-arm failed: {e:#}"),
            }
            rt.dropped = sub.dropped();
            save_runtime(home, rt);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn touch(root: &Path, rel: &str) -> PathBuf {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"x").unwrap();
        p
    }

    fn places() -> Places {
        Places {
            trusted: vec![],
            writable: vec![r"c:\users".into(), r"c:\programdata".into()],
            system: vec![r"c:\windows".into()],
            program_files: vec![r"c:\program files".into()],
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        engine: Engine,
    }

    fn fixture(cfg: StealerConfig) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        touch(&root, r"AppData\Local\Google\Chrome\User Data\Default\Login Data");
        touch(&root, r"AppData\Local\Google\Chrome\User Data\Default\Network\Cookies");
        touch(&root, r"AppData\Local\Google\Chrome\User Data\Local State");
        touch(&root, r".aws\credentials");
        touch(&root, r".npmrc");
        touch(&root, r".kube\config");
        touch(&root, r"AppData\Roaming\Telegram Desktop\tdata\key_datas");
        let r = rules(&cfg);
        let t = targets::resolve(&r, &Roots::under(&root));
        let policy = Policy::new(places(), &cfg.trusted_readers, &cfg.trusted_paths, None);
        Fixture { _dir: dir, engine: Engine::new(&cfg, r, t, policy), root }
    }

    fn ev(pid: u32, process: &str, object: &Path) -> AccessEvent {
        AccessEvent {
            event_id: 4663,
            pid,
            process: process.into(),
            object: object.to_string_lossy().into_owned(),
            object_type: "File".into(),
            access_mask: 1,
            ..AccessEvent::default()
        }
    }

    fn unsigned(_: &Path) -> Sig {
        Sig::default()
    }

    #[test]
    fn default_config_is_safe_and_round_trips() {
        let c = StealerConfig::default();
        assert!(c.enabled && c.kill && c.quarantine);
        let back: StealerConfig = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
        let partial: StealerConfig = serde_json::from_str(r#"{"kill": false}"#).unwrap();
        assert!(!partial.kill && partial.enabled);
    }

    #[test]
    fn rules_are_configurable() {
        let mut c = StealerConfig::default();
        let all = rules(&c).len();
        c.disabled_targets = vec!["npm token".into(), "KUBERNETES CONFIG".into()];
        c.extra_targets =
            vec![TargetRule { name: "Vault".into(), paths: vec![r"~\vault.kdbx".into()], ..TargetRule::default() }];
        let r = rules(&c);
        assert_eq!(r.len(), all - 1);
        assert!(r.iter().all(|x| x.name != "npm token" && x.name != "Kubernetes config"));
        assert!(r.iter().any(|x| x.name == "Vault"));
        c.builtin_targets = false;
        assert_eq!(rules(&c).len(), 1);
    }

    #[test]
    fn unsigned_temp_program_reading_login_data_is_blocked() {
        let mut f = fixture(StealerConfig::default());
        let login = f.root.join(r"AppData\Local\Google\Chrome\User Data\Default\Login Data");
        let bad = r"C:\Users\tester\AppData\Local\Temp\x\update.exe";
        let v = f.engine.evaluate(&ev(500, bad, &login), 0, &mut unsigned).unwrap();
        assert_eq!(v.action, Action::Block);
        assert_eq!(v.target, "Chrome saved passwords");
        assert_eq!(v.categories, vec![Category::Browser]);
        assert!(f.engine.evaluate(&ev(500, bad, &login), 10, &mut unsigned).is_none());
        assert!(quarantinable(&v.class, Location::UserWritable, &Sig::default()));
    }

    #[test]
    fn real_chrome_is_ignored_and_fake_chrome_blocked() {
        let mut f = fixture(StealerConfig::default());
        let cookies = f.root.join(r"AppData\Local\Google\Chrome\User Data\Default\Network\Cookies");
        let real = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let mut google = |_: &Path| Sig { signed: true, signer: "Google LLC".into() };
        assert!(f.engine.evaluate(&ev(600, real, &cookies), 0, &mut google).is_none());
        let fake = r"C:\Users\tester\AppData\Roaming\chrome.exe";
        let v = f.engine.evaluate(&ev(601, fake, &cookies), 0, &mut unsigned).unwrap();
        assert_eq!(v.action, Action::Block);
        assert_eq!(v.class, Class::Hostile { spoof: true, script_host: false });
    }

    #[test]
    fn developer_reads_need_a_burst() {
        let mut f = fixture(StealerConfig::default());
        let bad = r"C:\Users\tester\Downloads\tool.exe";
        let a = f.engine.evaluate(&ev(700, bad, &f.root.join(r".aws\credentials")), 0, &mut unsigned).unwrap();
        assert_eq!(a.action, Action::Warn { burst: false });
        assert!(f.engine.evaluate(&ev(700, bad, &f.root.join(r".aws\credentials")), 100, &mut unsigned).is_none());
        let b = f.engine.evaluate(&ev(700, bad, &f.root.join(".npmrc")), 200, &mut unsigned).unwrap();
        assert_eq!(b.action, Action::Warn { burst: false });
        let c = f.engine.evaluate(&ev(700, bad, &f.root.join(r".kube\config")), 300, &mut unsigned).unwrap();
        assert_eq!(c.action, Action::Block);
        assert_eq!(c.touched.len(), 3);
        assert!(advice(&c.categories).iter().any(|s| s.contains("SSH")));
    }

    #[test]
    fn burst_outside_window_does_not_block() {
        let mut f = fixture(StealerConfig { window_secs: 10, ..StealerConfig::default() });
        let bad = r"C:\Users\tester\Downloads\tool.exe";
        f.engine.evaluate(&ev(710, bad, &f.root.join(r".aws\credentials")), 0, &mut unsigned);
        f.engine.evaluate(&ev(710, bad, &f.root.join(".npmrc")), 20_000, &mut unsigned);
        let c = f.engine.evaluate(&ev(710, bad, &f.root.join(r".kube\config")), 40_000, &mut unsigned).unwrap();
        assert_eq!(c.action, Action::Warn { burst: false });
    }

    #[test]
    fn signed_program_files_reader_only_warns_once() {
        let mut f = fixture(StealerConfig::default());
        let login = f.root.join(r"AppData\Local\Google\Chrome\User Data\Default\Login Data");
        let tool = r"C:\Program Files\Vendor\Sync\sync.exe";
        let mut vendor = |_: &Path| Sig { signed: true, signer: "Vendor Inc".into() };
        let v = f.engine.evaluate(&ev(800, tool, &login), 0, &mut vendor).unwrap();
        assert_eq!(v.action, Action::Warn { burst: false });
        assert_eq!(v.class, Class::Unknown);
        assert!(f.engine.evaluate(&ev(801, tool, &login), 5_000, &mut vendor).is_none());
        f.engine.prune(DAY_MS + 10);
        assert!(f.engine.evaluate(&ev(802, tool, &login), DAY_MS + 10, &mut vendor).is_some());
    }

    #[test]
    fn trusted_paths_and_owners_pass() {
        let mut f = fixture(StealerConfig {
            trusted_paths: vec![PathBuf::from(r"C:\Users\tester\Tools")],
            ..StealerConfig::default()
        });
        let login = f.root.join(r"AppData\Local\Google\Chrome\User Data\Default\Login Data");
        assert!(f.engine.evaluate(&ev(900, r"C:\Users\tester\Tools\pw.exe", &login), 0, &mut unsigned).is_none());
        let tg = f.root.join(r"AppData\Roaming\Telegram Desktop\tdata\key_datas");
        let mut tsig = |_: &Path| Sig { signed: true, signer: "Telegram FZ-LLC".into() };
        let telegram = r"C:\Users\tester\AppData\Roaming\Telegram Desktop\Telegram.exe";
        assert!(f.engine.evaluate(&ev(901, telegram, &tg), 0, &mut tsig).is_none());
    }

    #[test]
    fn ignores_non_targets_system_and_writes() {
        let mut f = fixture(StealerConfig::default());
        let bad = r"C:\Users\tester\Downloads\x.exe";
        assert!(f.engine.evaluate(&ev(1000, bad, &f.root.join("notes.txt")), 0, &mut unsigned).is_none());
        let login = f.root.join(r"AppData\Local\Google\Chrome\User Data\Default\Login Data");
        assert!(f.engine.evaluate(&ev(4, "", &login), 0, &mut unsigned).is_none());
        let mut write = ev(1001, bad, &login);
        write.access_mask = 0x2;
        assert!(f.engine.evaluate(&write, 0, &mut unsigned).is_none());
        let me = ev(std::process::id(), bad, &login);
        assert!(f.engine.evaluate(&me, 0, &mut unsigned).is_none());
    }

    #[test]
    fn script_hosts_are_killed_but_never_quarantined() {
        let mut f = fixture(StealerConfig::default());
        let state = f.root.join(r"AppData\Local\Google\Chrome\User Data\Local State");
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let mut ms = |_: &Path| Sig { signed: true, signer: "Microsoft Windows".into() };
        let v = f.engine.evaluate(&ev(1100, ps, &state), 0, &mut ms).unwrap();
        assert_eq!(v.action, Action::Block);
        assert!(!quarantinable(&v.class, Location::System, &Sig::default()));
        assert!(!quarantinable(
            &Class::Hostile { spoof: false, script_host: false },
            Location::ProgramFiles,
            &Sig::default()
        ));
        assert!(!quarantinable(
            &Class::Risky,
            Location::UserWritable,
            &Sig { signed: true, signer: "Microsoft Corporation".into() }
        ));
    }

    #[test]
    fn respond_records_alert_without_killing_when_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().join("home") };
        fs::create_dir_all(&home.root).unwrap();
        let cfg = StealerConfig { kill: false, quarantine: false, ..StealerConfig::default() };
        let event = ev(999_999, r"C:\Users\tester\Downloads\gone.exe", Path::new(r"C:\x\Login Data"));
        let verdict = Verdict {
            action: Action::Block,
            class: Class::Hostile { spoof: false, script_host: false },
            target: "Chrome saved passwords".into(),
            category: Category::Browser,
            touched: vec!["Chrome saved passwords".into(), "Chrome cookies".into()],
            categories: vec![Category::Browser],
        };
        let r = respond(&home, &cfg, &event, &verdict, &Sig::default(), Location::UserWritable);
        assert!(!r.killed);
        assert!(r.quarantine_id.is_none());
        let recent = recent_events(&home, 10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].kind, ALERT_KIND);
        assert_eq!(recent[0].level, "critical");
        assert!(recent[0].subject.contains("gone.exe"));
        assert!(recent[0].detail.contains("Change the passwords"));
        assert!(recent[0].detail.contains("Chrome cookies"));
        let warn = Verdict { action: Action::Warn { burst: false }, ..verdict };
        respond(&home, &cfg, &event, &warn, &Sig::default(), Location::UserWritable);
        assert_eq!(recent_events(&home, 10)[1].level, "warning");
    }

    #[test]
    fn respond_quarantines_a_fake_stealer_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().join("home") };
        fs::create_dir_all(home.quarantine_dir()).unwrap();
        let fake = touch(dir.path(), r"drop\stealer.exe");
        let cfg = StealerConfig { kill: false, ..StealerConfig::default() };
        let event = ev(999_998, &fake.to_string_lossy(), Path::new(r"C:\x\Login Data"));
        let verdict = Verdict {
            action: Action::Block,
            class: Class::Hostile { spoof: false, script_host: false },
            target: "Chrome saved passwords".into(),
            category: Category::Browser,
            touched: vec![],
            categories: vec![Category::Browser],
        };
        let r = respond(&home, &cfg, &event, &verdict, &Sig::default(), Location::UserWritable);
        assert!(r.quarantine_id.is_some());
        assert!(!fake.exists());
        assert_eq!(recent_events(&home, 5)[0].quarantine_id, r.quarantine_id);
    }

    #[test]
    fn status_without_service_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().join("home") };
        fs::create_dir_all(&home.root).unwrap();
        let mut cfg = Config::default();
        cfg.service.user_profile = Some(dir.path().join("profile"));
        touch(&dir.path().join("profile"), ".npmrc");
        let s = status(&home, &cfg);
        assert!(!s.active);
        assert_eq!(s.message, NEEDS_SERVICE);
        assert_eq!(s.targets, 1);
        assert_eq!(s.armed, 0);
        let mut rt = Runtime { active: true, ..Runtime::default() };
        save_runtime(&home, &mut rt);
        assert!(status(&home, &cfg).active);
        rt.updated_unix = 1;
        write_json_atomic(&runtime_path(&home), &rt).unwrap();
        assert!(!status(&home, &cfg).active);
        cfg.stealer.enabled = false;
        assert_eq!(status(&home, &cfg).message, "turned off");
    }

    #[test]
    fn disarm_without_state_is_a_no_op_for_uninstall() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().join("home") };
        fs::create_dir_all(&home.root).unwrap();
        let mut cfg = Config::default();
        cfg.service.user_profile = Some(dir.path().join("profile"));
        if !platform::is_elevated() {
            let r = disarm(&home, &cfg).unwrap();
            assert_eq!(r.restored, 0);
            assert!(!r.audit_restored);
            assert!(arm(&home, &cfg).is_err());
        }
    }

    #[test]
    fn state_file_is_removed_when_empty() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        let mut state = sacl::ArmState { audit_changed: true, ..Default::default() };
        save_state(&home, &state).unwrap();
        assert!(state_path(&home).exists());
        assert!(load_state(&home).audit_changed);
        state.audit_changed = false;
        save_state(&home, &state).unwrap();
        assert!(!state_path(&home).exists());
    }
}
