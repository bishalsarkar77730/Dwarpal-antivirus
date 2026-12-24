use crate::plan::{cleanup_command, error_line, shortcut_script, RegValue, UNINSTALL_KEY};
use anyhow::{bail, Context, Result};
use dwarpal_ui::win::{wide, CREATE_NO_WINDOW};
use std::fs::{self, File};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY,
    KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};

const DETACHED_PROCESS: u32 = 0x0000_0008;
static CLEANUP: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static LOG_SEQ: AtomicU32 = AtomicU32::new(0);

pub fn system_tool(relative: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(relative)
}

pub fn run(exe: &Path, args: &[String], timeout: Duration, capture: bool) -> Result<(i32, String)> {
    let log = std::env::temp_dir().join(format!(
        "dwarpal-setup-{}-{}.log",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let mut cmd = Command::new(exe);
    cmd.args(args).stdin(Stdio::null()).creation_flags(CREATE_NO_WINDOW);
    if capture {
        let out = File::create(&log).context("creating a temporary log file")?;
        cmd.stdout(out.try_clone()?).stderr(out);
    } else {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    let spawned = cmd.spawn().with_context(|| format!("starting {}", exe.display()));
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&log);
            return Err(e);
        }
    };
    let started = Instant::now();
    let code = loop {
        if let Some(status) = child.try_wait()? {
            break status.code().unwrap_or(-1);
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&log);
            bail!("timed out after {} seconds", timeout.as_secs());
        }
        thread::sleep(Duration::from_millis(80));
    };
    let text = if capture { fs::read_to_string(&log).unwrap_or_default() } else { String::new() };
    let _ = fs::remove_file(&log);
    Ok((code, text))
}

pub fn run_checked(exe: &Path, args: &[String], timeout: Duration) -> Result<String> {
    let (code, text) = run(exe, args, timeout, true)?;
    if code != 0 {
        bail!("{}", error_line(&text, code));
    }
    Ok(text)
}

pub fn kill_app() {
    let args = ["/F", "/IM", "dwarpal-ui.exe"].map(String::from);
    let _ = run(&system_tool("taskkill.exe"), &args, Duration::from_secs(15), false);
}

pub fn create_shortcut(link: &Path, target: &Path) -> Result<()> {
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let script = shortcut_script(link, target, "Dwarpal Antivirus");
    let args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script].map(String::from);
    let ps = system_tool(r"WindowsPowerShell\v1.0\powershell.exe");
    run_checked(&ps, &args, Duration::from_secs(60)).context("creating the shortcut")?;
    if !link.is_file() {
        bail!("the shortcut was not created");
    }
    Ok(())
}

pub fn write_uninstall_key(values: &[(&str, RegValue)]) -> Result<()> {
    let path = wide(UNINSTALL_KEY);
    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        bail!("could not open the Installed apps registry key (error {rc})");
    }
    let mut failed = 0u32;
    for (name, value) in values {
        let name = wide(name);
        let rc = unsafe {
            match value {
                RegValue::Sz(s) => {
                    let data = wide(s);
                    RegSetValueExW(key, name.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), (data.len() * 2) as u32)
                }
                RegValue::Dword(v) => RegSetValueExW(key, name.as_ptr(), 0, REG_DWORD, (v as *const u32).cast(), 4),
            }
        };
        if rc != 0 {
            failed = rc;
        }
    }
    unsafe { RegCloseKey(key) };
    if failed != 0 {
        bail!("could not write the Installed apps entry (error {failed})");
    }
    Ok(())
}

pub fn delete_uninstall_key() -> Result<()> {
    let path = wide(UNINSTALL_KEY);
    let rc = unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), KEY_WOW64_64KEY, 0) };
    if rc != 0 && rc != 2 {
        bail!("could not remove the Installed apps entry (error {rc})");
    }
    Ok(())
}

pub fn dir_size(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .map(|entries| {
            entries.flatten().filter_map(|e| e.metadata().ok()).map(|m| if m.is_dir() { 0 } else { m.len() }).sum()
        })
        .unwrap_or(0)
}

pub fn remove_later(dir: PathBuf) {
    if let Ok(mut list) = CLEANUP.lock() {
        if !list.contains(&dir) {
            list.push(dir);
        }
    }
}

pub fn remove_at_restart(path: &Path) {
    let mut target = path.to_path_buf();
    if path.is_file() {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let aside = path.with_file_name(format!("{name}.{}.old", std::process::id()));
        if fs::rename(path, &aside).is_ok() {
            target = aside;
        }
    }
    unsafe { MoveFileExW(wide(&target.display().to_string()).as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
}

pub fn flush_cleanup() {
    let dirs = CLEANUP.lock().map(|mut l| std::mem::take(&mut *l)).unwrap_or_default();
    if dirs.is_empty() {
        return;
    }
    let _ = Command::new(system_tool("cmd.exe"))
        .raw_arg(cleanup_command(&dirs))
        .current_dir(system_tool(""))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn();
}

pub fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}
