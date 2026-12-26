use super::files::FileSim;
use super::more::{self, Body, Copy, ExtSim, ReadSim, RemoteSim, StartSim, UsbItem, SECRETS};
use super::proc::P;
use super::scripts::{Language, Script};
use super::{Event, Level};
use crate::config::{Config, Home};
use crate::detection::{Scanner, Verdict};
use crate::devguard::{self, deps, DevGuard};
use crate::protection::behavior::rules::{self, Env, Severity};
use crate::protection::behavior::safety::Guardrails;
use crate::protection::clipboard::tracker::{Change, Owner, Tracker};
use crate::protection::extensions::lists::KnownBad;
use crate::protection::extensions::{self, risk, Extension, Family, Source};
use crate::protection::persistence::sources::{Category, Entry};
use crate::protection::persistence::{self, Action as StartupAction};
use crate::protection::remote::detect::{gather, Conn, Proc as RemoteProc, Snapshot};
use crate::protection::remote::Monitor;
use crate::protection::scripts::{Judge, Ruling};
use crate::protection::stealer::event::{AccessEvent, FILE_READ_DATA};
use crate::protection::stealer::policy::{Action as StealerAction, Places, Policy, Sig};
use crate::protection::stealer::{self, targets};
use crate::protection::tripwire::labkit::{self, Seen};
use crate::protection::usb::{self, drives, lnk};
use crate::web::links;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const LISTED_ID: &str = "abcdefghijklmnopabcdefghijklmnop";
const PLAIN_ID: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";

const SIGNED_PLACES: &[&str] = &[
    r"c:\program files\",
    r"c:\program files (x86)\",
    r"c:\programdata\microsoft\windows defender\",
    r"c:\users\tester\appdata\local\discord\",
    r"c:\users\tester\appdata\local\microsoft\onedrive\",
    r"c:\users\tester\appdata\local\microsoft\windowsapps\",
    r"c:\users\tester\appdata\local\packages\microsoft.",
    r"c:\users\tester\appdata\local\programs\microsoft vs code\",
    r"c:\users\tester\appdata\roaming\zoom\",
];

const LOOSE_WINDOWS: &[&str] = &[r"c:\windows\temp\", r"c:\windows\tasks\", r"c:\windows\system32\drivers\"];

struct FakeEnv<'a> {
    files: &'a [(String, String)],
}

impl Env for FakeEnv<'_> {
    fn signer(&mut self, path: &str) -> Option<String> {
        let p = path.to_lowercase();
        if p.starts_with(r"c:\windows\") {
            return (!LOOSE_WINDOWS.iter().any(|d| p.starts_with(d))).then(|| "Microsoft Windows".into());
        }
        (p.contains(r"\signed\") || SIGNED_PLACES.iter().any(|d| p.starts_with(d))).then(|| "Test Vendor".into())
    }

    fn read_text(&mut self, path: &str) -> Option<String> {
        self.files.iter().find(|(p, _)| p.eq_ignore_ascii_case(path)).map(|(_, t)| t.clone())
    }

    fn system_root(&self) -> String {
        r"c:\windows".into()
    }
}

pub struct Lab {
    tmp: TempDir,
    home: Home,
    cfg: Config,
    engine: rules::Engine,
    rails: Guardrails,
    scanner: Scanner,
    judge: Judge,
    guard: DevGuard,
    addons: risk::Engine,
}

impl Lab {
    pub fn new() -> Lab {
        let tmp = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(tmp.path().join("home"))).unwrap();
        let cfg = Config { watch_paths: vec![], auto_quarantine: false, defender_check: false, ..Config::default() };
        home.save_config(&cfg).unwrap();
        let engine = rules::Engine::new(rules::builtin(), &cfg.behavior.disabled_rules);
        let rails = Guardrails { system_root: r"c:\windows".into(), ..Guardrails::current(&cfg.exclude) };
        let scanner = Scanner::new(&home, &cfg).unwrap();
        let judge = Judge::new(&home, &cfg).unwrap();
        let guard = DevGuard::new(&home, &cfg, true).unwrap();
        Lab { tmp, home, cfg, engine, rails, scanner, judge, guard, addons: risk::Engine::new(None, false) }
    }

    pub fn run(&self, event: &Event) -> Level {
        match event {
            Event::Procs(list) => list.iter().map(|p| self.process(p)).max().unwrap_or_default(),
            Event::Files(sim) => files(sim),
            Event::Reads(sim) => self.reads(sim),
            Event::Startup(sim) => self.startup(sim),
            Event::Clip(list) => self.clipboard(list),
            Event::Link(text) => self.link(text),
            Event::Package(list) => self.package(list),
            Event::Usb(items) => self.usb(items),
            Event::Remote(sim) => self.remote(sim),
            Event::Extension(sim) => self.extension(sim),
            Event::Script(s) => self.script(s),
        }
    }

    fn folder(&self) -> PathBuf {
        let dir = tempfile::Builder::new().prefix("case").tempdir_in(self.tmp.path()).unwrap();
        crate::util::normalize(&dir.keep())
    }

    fn process(&self, p: &P) -> Level {
        let proc = rules::Proc {
            pid: 0x7fff_fff0,
            ppid: 0x7fff_fff1,
            created: 1,
            image: p.image.clone(),
            cmdline: p.cmd.clone(),
            parent_image: p.parent.clone(),
            grandparent_image: p.grand.clone(),
        };
        let mut env = FakeEnv { files: &p.files };
        let hits = self.engine.evaluate(&proc, &mut env);
        let Some(top) = hits.first() else { return Level::Quiet };
        if self.rails.protected(&proc, top.lolbin, &mut env).is_some() {
            return Level::Quiet;
        }
        if self.cfg.behavior.is_allowed(&top.id, &proc) || top.severity == Severity::Info {
            return Level::Logged;
        }
        if self.cfg.behavior.kill && top.action.kills() {
            Level::Stopped
        } else {
            Level::Warned
        }
    }

    fn reads(&self, sim: &ReadSim) -> Level {
        let profile = self.folder();
        for rel in SECRETS {
            let p = profile.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"empty lab file").unwrap();
        }
        let key = |p: &str| p.to_string();
        let places = Places {
            trusted: vec![key(r"c:\programdata\microsoft\windows defender\platform")],
            writable: vec![key(r"c:\users"), key(r"c:\programdata"), key(r"c:\windows\temp")],
            system: vec![key(r"c:\windows")],
            program_files: vec![key(r"c:\program files"), key(r"c:\program files (x86)")],
        };
        let rules = stealer::rules(&self.cfg.stealer);
        let found = targets::resolve(&rules, &targets::Roots::under(&profile));
        let policy = Policy::new(places, &[], &[], None);
        let mut engine = stealer::Engine::new(&self.cfg.stealer, rules, found, policy);
        if sim.files.iter().any(|f| more::TRAPS.contains(f)) {
            let mut cfg = self.cfg.clone();
            cfg.service.user_profile = Some(profile.clone());
            let home = Home::resolve(Some(self.folder())).unwrap();
            let (files, problem) = stealer::traps::refresh(&home, &cfg);
            assert_eq!((files.len(), problem), (more::TRAPS.len(), None));
            engine = engine.with_traps(&files);
        }
        let mut sig = |_: &Path| Sig { signed: !sim.signer.is_empty(), signer: sim.signer.to_string() };
        let mut level = Level::Quiet;
        for (i, rel) in sim.files.iter().enumerate() {
            let ev = AccessEvent {
                event_id: 4663,
                pid: 0x7fff_fff0,
                process: sim.image.to_string(),
                object: profile.join(rel).to_string_lossy().into_owned(),
                object_type: "File".into(),
                access_mask: FILE_READ_DATA,
                ..AccessEvent::default()
            };
            let seen = engine.evaluate(&ev, 1000 + i as u64 * sim.gap_ms, &mut sig);
            level = level.max(match seen.map(|v| v.action) {
                Some(StealerAction::Block) => Level::Stopped,
                Some(StealerAction::Warn { .. }) => Level::Warned,
                _ => Level::Quiet,
            });
        }
        level
    }

    fn startup(&self, sim: &StartSim) -> Level {
        let dir = self.folder();
        let file = dir.join(if sim.file.is_empty() { "unused" } else { sim.file });
        match sim.body {
            Body::None => {}
            Body::Unsigned => fs::write(&file, b"a lab file that does nothing").unwrap(),
            Body::Signed => {
                let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
                fs::copy(Path::new(&root).join(r"System32\where.exe"), &file).unwrap();
            }
        }
        let place = match sim.category {
            Category::StartupFolder => dir.to_string_lossy().into_owned(),
            _ => r"HKCU\Software\DwarpalLabNotReal".to_string(),
        };
        let command = match sim.category {
            Category::StartupFolder => file.to_string_lossy().into_owned(),
            _ => sim.command.replace("{file}", &file.to_string_lossy()),
        };
        let entry = Entry::new(sim.category, &place, sim.name, &command);
        match persistence::check_one(&self.home, &self.cfg, &entry).action {
            StartupAction::Reported { level: "critical" } => Level::Stopped,
            StartupAction::Reported { level: "warning" } => Level::Warned,
            StartupAction::Reported { .. } => Level::Logged,
            other => panic!("{}: unexpected {other:?}", sim.name),
        }
    }

    fn clipboard(&self, list: &[Copy]) -> Level {
        let cfg = &self.cfg.clipboard;
        let mut tracker = Tracker::new(cfg.window_ms, cfg.background_window_ms);
        let mut level = Level::Quiet;
        for c in list {
            let swap = tracker.observe(Change {
                at_ms: c.at_ms,
                text: Some(c.text.clone()),
                owner: c.pid.map(|pid| Owner { pid, exe: None, visible_window: false }),
                foreground_pid: Some(c.foreground),
                last_input_ms: c.input_ms,
                allowed: false,
                ours: false,
            });
            level = level.max(match swap {
                Some(s) if s.restore_text.is_some() => Level::Stopped,
                Some(s) if s.alert => Level::Warned,
                Some(_) => Level::Logged,
                None => Level::Quiet,
            });
        }
        level
    }

    fn link(&self, text: &str) -> Level {
        match links::check_text(&self.cfg.links, text, None).verdict {
            links::Verdict::Dangerous => Level::Warned,
            links::Verdict::Suspicious => Level::Logged,
            links::Verdict::Safe => Level::Quiet,
        }
    }

    fn package(&self, list: &[(String, String)]) -> Level {
        let grade = |s: devguard::Severity| match s {
            devguard::Severity::Critical => Level::Stopped,
            devguard::Severity::Warning => Level::Warned,
        };
        let mut level = Level::Quiet;
        let (mut resolved, mut direct) = (BTreeSet::new(), BTreeSet::new());
        for (rel, text) in list {
            let path = Path::new(rel);
            let name = devguard::file_name(path);
            if let Some(f) = self.guard.scan_blob(rel, Some(path), &name, text.as_bytes()) {
                level = level.max(grade(f.severity));
            }
            if !devguard::in_dependency_dir(path) && deps::is_dependency_file(&name) {
                resolved.extend(deps::parse_lockfile(&name, text));
                direct.extend(deps::parse_direct(&name, text));
            }
        }
        let resolved: Vec<_> = resolved.into_iter().collect();
        let direct: Vec<_> = direct.into_iter().collect();
        let audit = self.guard.audit(&resolved, &direct);
        audit.findings.iter().map(|f| grade(f.severity)).fold(level, Level::max)
    }

    fn usb(&self, items: &[UsbItem]) -> Level {
        let root = self.folder();
        let at = |rel: &str| {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            p
        };
        let hide = |p: &Path| assert!(drives::set_attributes(p, drives::attributes(p) | drives::HIDDEN));
        for item in items {
            match item {
                UsbItem::Folder(rel, hidden) => {
                    let p = at(rel);
                    fs::create_dir_all(&p).unwrap();
                    if *hidden {
                        hide(&p);
                    }
                }
                UsbItem::File(rel, data, hidden) => {
                    let p = at(rel);
                    fs::write(&p, data).unwrap();
                    if *hidden {
                        hide(&p);
                    }
                }
                UsbItem::Windows(rel, source) => {
                    let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
                    fs::copy(windows.join(source), at(rel)).unwrap();
                }
                UsbItem::Shortcut(rel, target, args) => {
                    let target = target.replace("{root}", &root.to_string_lossy());
                    fs::write(at(rel), lnk::build::shortcut(&target, args)).unwrap();
                }
            }
        }
        let look_only = usb::Options { quarantine: false, repair: false };
        let report = usb::scan(&self.home, &self.cfg, &root, look_only, &mut || true).unwrap();
        if report.threats() > 0 {
            Level::Stopped
        } else if report.suspicious() > 0 {
            Level::Warned
        } else {
            Level::Quiet
        }
    }

    fn remote(&self, sim: &RemoteSim) -> Level {
        let cfg = &self.cfg.remote;
        let site = sim.bank.and_then(|b| cfg.site_for("chrome.exe", &format!("{b} - Google Chrome")));
        let mut monitor = Monitor::default();
        let mut level = Level::Quiet;
        for second in 0..40u64 {
            let mut snap = Snapshot { session: 1, rdp: sim.rdp, ..Snapshot::default() };
            if !sim.exe.is_empty() {
                let cpu = second * if sim.busy { 500_000 } else { 5_000 };
                let name = sim.exe.to_string();
                snap.procs = vec![RemoteProc { pid: 500, parent: 400, name, session: 1, cpu, created: 1 }];
                let conn = Conn {
                    pid: 500,
                    local_port: sim.local_port,
                    remote_port: sim.remote_port,
                    remote: std::net::Ipv4Addr::new(203, 0, 113, 9).into(),
                };
                snap.conns = vec![conn; sim.connections];
            }
            monitor.tracker.update(100_000 + second * 1000, &gather(&snap, &[]), &cfg.params());
            if !monitor.decide(cfg, &HashSet::new(), false, site.as_deref()).is_empty() {
                level = Level::Warned;
            }
        }
        level
    }

    fn extension(&self, sim: &ExtSim) -> Level {
        let text = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let ext = Extension {
            id: if sim.listed { LISTED_ID } else { PLAIN_ID }.into(),
            name: "Lab add-on".into(),
            version: "1".into(),
            app: "Google Chrome".into(),
            family: Family::Chromium,
            profile: "Default".into(),
            path: PathBuf::from("Z:/nowhere"),
            enabled: Some(true),
            source: if sim.store { Source::Store } else { Source::Unpacked },
            permissions: text(&sim.permissions),
            hosts: text(&sim.hosts),
            publisher: None,
            developer_mode: !sim.store,
            update_url: None,
            manifest: serde_json::json!({}),
            remove_path: PathBuf::from("Z:/nowhere"),
            details: vec![],
        };
        let mut known = KnownBad::default();
        known.insert_chrome(LISTED_ID, "malware");
        match self.addons.assess(&ext, &known, &self.cfg.extensions).map(|f| f.level) {
            Some(extensions::Level::Info) => Level::Logged,
            Some(_) => Level::Warned,
            None => Level::Quiet,
        }
    }

    fn script(&self, s: &Script) -> Level {
        let on_disk = match self.scanner.scan_bytes(Path::new(s.file), s.text.as_bytes()) {
            Verdict::Malicious { .. } => Level::Stopped,
            Verdict::Suspicious { .. } => Level::Warned,
            Verdict::Clean => Level::Quiet,
        };
        if !matches!(s.language, Language::PowerShell | Language::JScript | Language::VbScript) {
            return on_disk;
        }
        let path = format!(r"C:\Users\tester\work\{}", s.file);
        on_disk.max(match self.judge.rule(&path, s.text.as_bytes()) {
            Ruling::Bad(_) => Level::Stopped,
            Ruling::Warn(_) => Level::Warned,
            Ruling::Note(_) => Level::Logged,
            Ruling::Clean => Level::Quiet,
        })
    }
}

fn files(sim: &FileSim) -> Level {
    let tmp = tempfile::tempdir().unwrap();
    let own = sim.writer.image.rsplit('\\').next().unwrap_or_default().to_lowercase();
    match labkit::play(tmp.path(), &sim.before, &sim.steps, &sim.writer) {
        Seen::Quiet => Level::Quiet,
        Seen::Alert { chosen: Some(name), .. } if name == own => Level::Stopped,
        Seen::Alert { chosen, .. } => {
            if let Some(other) = chosen {
                println!("note: the tripwire picked {other} instead of {own}");
            }
            Level::Warned
        }
    }
}
