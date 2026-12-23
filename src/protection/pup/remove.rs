use super::programs::{self, StartupEntry, Task};
use super::{reg, HitKind, PupHit, Sources};
use crate::alerts;
use crate::config::Home;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub trait Runner {
    fn uninstall(&mut self, exe: &str, args: &str) -> Result<Option<i32>>;
    fn still_running(&mut self, uninstaller: &str) -> bool;
    fn delete_task(&mut self, name: &str) -> Result<()>;
    fn pause(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

#[derive(Debug, Default)]
pub struct SystemRunner;

const HELPER_NAMES: &[&str] = &["au_.exe", "un_a.exe", "un_b.exe", "un.exe", "uninst.exe", "_iu14d2n.tmp"];

impl Runner for SystemRunner {
    fn uninstall(&mut self, exe: &str, args: &str) -> Result<Option<i32>> {
        if crate::platform::service::in_service_mode() {
            bail!("uninstallers need a visible desktop; run `dwarpal pup remove` from your own account");
        }
        let mut cmd = crate::platform::hidden_command(exe);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            if !args.is_empty() {
                cmd.raw_arg(args);
            }
        }
        #[cfg(not(windows))]
        cmd.args(args.split_whitespace());
        let status = cmd.status().with_context(|| format!("starting {exe}"))?;
        Ok(status.code())
    }

    fn still_running(&mut self, uninstaller: &str) -> bool {
        let names = crate::platform::perf::running_process_names();
        let own = Path::new(uninstaller).file_name().map(|n| n.to_string_lossy().to_lowercase());
        let own = own.filter(|n| n != "msiexec.exe" && n != "msiexec");
        own.is_some_and(|n| names.contains(&n)) || HELPER_NAMES.iter().any(|h| names.contains(*h))
    }

    fn delete_task(&mut self, name: &str) -> Result<()> {
        let mut cmd = std::process::Command::new("schtasks");
        cmd.args(["/Delete", "/TN", name, "/F"]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let out = cmd.output().context("running schtasks")?;
        if !out.status.success() {
            bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RemoveReport {
    pub id: String,
    pub name: String,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub uninstalled: bool,
    pub removed_startup: Vec<String>,
    pub removed_tasks: Vec<String>,
    pub failed: Vec<String>,
    pub leftover_dir: Option<PathBuf>,
}

pub fn uninstall_command(hit: &PupHit) -> Option<(String, String)> {
    let raw = hit.quiet_uninstall_command.as_deref().or(hit.uninstall_command.as_deref())?;
    let (exe, args) = programs::split_command(raw)?;
    let lower = exe.to_lowercase();
    if lower.ends_with("msiexec.exe") || lower == "msiexec" {
        let args = match args.get(..2) {
            Some(p) if p.eq_ignore_ascii_case("/i") => format!("/X{}", &args[2..]),
            _ => args,
        };
        return Some((exe, args));
    }
    Some((exe, args))
}

fn remove_startup(entries: &[StartupEntry], report: &mut RemoveReport) {
    for s in entries {
        let label = format!("{}\\{}", s.key, s.name);
        match reg::delete_value(&s.key, &s.name) {
            Ok(()) => report.removed_startup.push(label),
            Err(e) => {
                let hint = if s.key.starts_with("HKLM") { " (needs an administrator terminal)" } else { "" };
                report.failed.push(format!("startup entry {label}: {e:#}{hint}"));
            }
        }
    }
}

fn remove_tasks(tasks: &[Task], runner: &mut dyn Runner, report: &mut RemoveReport) {
    for t in tasks {
        match runner.delete_task(&t.name) {
            Ok(()) => report.removed_tasks.push(t.name.clone()),
            Err(e) => report.failed.push(format!("scheduled task {}: {e:#}", t.name)),
        }
    }
}

fn leftovers(dir: &Path, sources: &Sources) -> (Vec<StartupEntry>, Vec<Task>) {
    let startup = programs::read_startup(&sources.run_keys)
        .into_iter()
        .filter(|s| programs::points_into(&s.command, dir))
        .collect();
    let tasks = match &sources.tasks {
        Some(t) => t.clone(),
        None => programs::read_tasks(),
    };
    (startup, tasks.into_iter().filter(|t| programs::points_into(&t.command, dir)).collect())
}

pub fn needs_admin(hit: &PupHit) -> bool {
    let machine = |k: &str| {
        let k = k.to_ascii_uppercase();
        k.starts_with("HKLM") || k.starts_with("HKEY_LOCAL_MACHINE")
    };
    hit.registry_key.as_deref().is_some_and(machine) || hit.startup.iter().any(|s| machine(&s.key))
}

pub fn remove_hit(hit: &PupHit, sources: &Sources, runner: &mut dyn Runner, wait: Duration) -> Result<RemoveReport> {
    if needs_admin(hit) && !crate::platform::is_elevated() {
        return Err(crate::config::needs_admin_error(format!(
            "{} is installed for every user of this PC; removing it needs administrator rights",
            hit.name
        )));
    }
    let mut report = RemoveReport { id: hit.id.clone(), name: hit.name.clone(), ..RemoveReport::default() };
    match hit.kind {
        HitKind::Browser => {
            let key = hit.browser.as_ref().map(|b| b.browser.as_str()).unwrap_or("<browser>");
            bail!("{} is a browser setting, not a program; reset it with `dwarpal pup reset-browser {key}`", hit.name)
        }
        HitKind::Startup => {
            remove_startup(&hit.startup, &mut report);
            report.uninstalled = report.failed.is_empty();
            return Ok(report);
        }
        HitKind::Task => {
            remove_tasks(&hit.tasks, runner, &mut report);
            report.uninstalled = report.failed.is_empty();
            return Ok(report);
        }
        HitKind::Program => {}
    }
    let Some((exe, args)) = uninstall_command(hit) else {
        bail!("{} has no uninstaller registered; remove it from Settings > Apps instead", hit.name);
    };
    report.command = Some(if args.is_empty() { exe.clone() } else { format!("{exe} {args}") });
    report.exit_code = runner.uninstall(&exe, &args)?;
    let key = hit.registry_key.clone().unwrap_or_default();
    let deadline = Instant::now() + wait;
    while reg::exists(&key) && Instant::now() < deadline && runner.still_running(&exe) {
        runner.pause(Duration::from_secs(1));
    }
    report.uninstalled = !reg::exists(&key);
    if !report.uninstalled {
        return Ok(report);
    }
    if let Some(dir) = hit.install_dir.as_deref().filter(|d| programs::specific_dir(d)) {
        let (startup, tasks) = leftovers(dir, sources);
        remove_startup(&startup, &mut report);
        remove_tasks(&tasks, runner, &mut report);
        if dir.exists() {
            report.leftover_dir = Some(dir.to_path_buf());
        }
    }
    Ok(report)
}

pub fn remove(home: &Home, id: &str, runner: &mut dyn Runner) -> Result<RemoveReport> {
    let cfg = home.load_config()?;
    let sources = Sources::system(&cfg);
    remove_with(home, id, &sources, runner, Duration::from_secs(cfg.pup.uninstall_wait_secs))
}

pub fn remove_with(
    home: &Home,
    id: &str,
    sources: &Sources,
    runner: &mut dyn Runner,
    wait: Duration,
) -> Result<RemoveReport> {
    let report = super::analyse(sources, super::Rules::builtin(), &[]);
    let Some(hit) = report.hits.iter().find(|h| h.id.eq_ignore_ascii_case(id)) else {
        bail!("no unwanted program with id {id}; run `dwarpal pup scan` to see the current ids");
    };
    let result = remove_hit(hit, sources, runner, wait)?;
    record(home, hit, &result);
    Ok(result)
}

fn record(home: &Home, hit: &PupHit, r: &RemoveReport) {
    let mut parts = Vec::new();
    match (hit.kind, r.uninstalled) {
        (HitKind::Program, true) => parts.push(format!("uninstalled ({})", hit.category.label())),
        (HitKind::Program, false) => {
            parts.push("the uninstaller did not finish or was cancelled; nothing else was changed".to_string())
        }
        _ => {}
    }
    if let Some(code) = r.exit_code {
        parts.push(format!("uninstaller exit code {code}"));
    }
    if !r.removed_startup.is_empty() {
        parts.push(format!("removed startup entries: {}", r.removed_startup.join(", ")));
    }
    if !r.removed_tasks.is_empty() {
        parts.push(format!("removed scheduled tasks: {}", r.removed_tasks.join(", ")));
    }
    if !r.failed.is_empty() {
        parts.push(format!("could not remove: {}", r.failed.join("; ")));
    }
    if let Some(dir) = &r.leftover_dir {
        parts.push(format!("leftover folder {}", dir.display()));
    }
    let level = if r.uninstalled && r.failed.is_empty() { "info" } else { "warning" };
    alerts::record_kind(home, "pup", level, &hit.name, &parts.join("; "), None);
}

#[cfg(all(test, windows))]
mod tests {
    use super::super::testkit::TestKey;
    use super::super::{Roots, Rules};
    use super::*;

    #[derive(Debug, Default)]
    struct FakeRunner {
        delete_key: Option<String>,
        ran: Vec<(String, String)>,
        tasks_deleted: Vec<String>,
    }

    impl Runner for FakeRunner {
        fn uninstall(&mut self, exe: &str, args: &str) -> Result<Option<i32>> {
            self.ran.push((exe.to_string(), args.to_string()));
            if let Some(k) = self.delete_key.take() {
                reg::delete_tree(&k)?;
            }
            Ok(Some(0))
        }
        fn still_running(&mut self, _uninstaller: &str) -> bool {
            false
        }
        fn delete_task(&mut self, name: &str) -> Result<()> {
            self.tasks_deleted.push(name.to_string());
            Ok(())
        }
        fn pause(&mut self, _d: Duration) {}
    }

    fn sources(k: &TestKey, tasks: Vec<Task>) -> Sources {
        Sources {
            uninstall_keys: vec![k.uninstall()],
            run_keys: vec![k.run()],
            browsers: Roots::default(),
            tasks: Some(tasks),
            check_signatures: false,
        }
    }

    #[test]
    fn removes_a_program_and_its_leftovers_with_an_injected_runner() {
        let k = TestKey::new();
        let dir = k.temp_dir("Segurazo");
        let key = k.add_program(
            "Seg",
            &[
                ("DisplayName", "Segurazo"),
                ("InstallLocation", &dir.display().to_string()),
                ("UninstallString", &format!("\"{}\\uninstall.exe\" /x", dir.display())),
                ("QuietUninstallString", &format!("\"{}\\uninstall.exe\" /S", dir.display())),
            ],
        );
        reg::set_string(&k.run(), "SegTray", &format!("\"{}\\tray.exe\"", dir.display())).unwrap();
        reg::set_string(&k.run(), "Keep", r#""C:\Program Files\Other\keep.exe""#).unwrap();
        let task = Task { name: r"\SegUpdate".into(), command: format!("{}\\up.exe", dir.display()) };
        let src = sources(&k, vec![task, Task { name: r"\Other".into(), command: r"C:\Other\o.exe".into() }]);
        let id = super::super::analyse(&src, Rules::builtin(), &[]).hits[0].id.clone();

        let home_dir = tempfile::tempdir().unwrap();
        let home = Home { root: home_dir.path().to_path_buf() };
        let mut runner = FakeRunner { delete_key: Some(key.clone()), ..FakeRunner::default() };
        let r = remove_with(&home, &id, &src, &mut runner, Duration::from_secs(5)).unwrap();
        assert_eq!(runner.ran, vec![(format!("{}\\uninstall.exe", dir.display()), "/S".to_string())]);
        assert!(r.uninstalled);
        assert_eq!(r.removed_startup.len(), 1);
        assert_eq!(runner.tasks_deleted, vec![r"\SegUpdate".to_string()]);
        assert!(reg::get_string(&k.run(), "SegTray").is_none());
        assert!(reg::get_string(&k.run(), "Keep").is_some());
        assert_eq!(r.leftover_dir.as_deref(), Some(dir.as_path()));
        let alerts = crate::alerts::recent(&home, 5);
        assert_eq!(alerts.last().unwrap().kind, "pup");
    }

    #[test]
    fn a_cancelled_uninstall_changes_nothing_else() {
        let k = TestKey::new();
        let dir = k.temp_dir("Restoro");
        k.add_program(
            "Res",
            &[
                ("DisplayName", "Restoro"),
                ("InstallLocation", &dir.display().to_string()),
                ("UninstallString", "MsiExec.exe /I{00000000-1111-2222-3333-444444444444}"),
            ],
        );
        reg::set_string(&k.run(), "ResTray", &format!("\"{}\\tray.exe\"", dir.display())).unwrap();
        let src = sources(&k, vec![]);
        let id = super::super::analyse(&src, Rules::builtin(), &[]).hits[0].id.clone();
        let home_dir = tempfile::tempdir().unwrap();
        let home = Home { root: home_dir.path().to_path_buf() };
        let mut runner = FakeRunner::default();
        let r = remove_with(&home, &id, &src, &mut runner, Duration::from_secs(5)).unwrap();
        assert_eq!(runner.ran[0].1, "/X{00000000-1111-2222-3333-444444444444}");
        assert!(!r.uninstalled);
        assert!(r.removed_startup.is_empty());
        assert!(reg::get_string(&k.run(), "ResTray").is_some());
    }

    #[test]
    fn browser_findings_are_not_removed_here() {
        let k = TestKey::new();
        let src = sources(&k, vec![]);
        let home_dir = tempfile::tempdir().unwrap();
        let home = Home { root: home_dir.path().to_path_buf() };
        assert!(remove_with(&home, "browser-chrome-default", &src, &mut FakeRunner::default(), Duration::ZERO).is_err());
    }
}
