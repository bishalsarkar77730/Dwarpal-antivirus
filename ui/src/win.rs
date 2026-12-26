use anyhow::{bail, Context, Result};
use std::ffi::c_void;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, HWND};
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, SW_HIDE, SW_SHOWNORMAL};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const WM_DWARPAL_SHOW: u32 = 0x8000 + 2;
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn first_instance(name: &str) -> bool {
    let name = wide(name);
    unsafe {
        let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        !handle.is_null() && GetLastError() != ERROR_ALREADY_EXISTS
    }
}

pub fn signal_window(class: &str, message: u32, wparam: usize) -> bool {
    let class = wide(class);
    unsafe {
        let hwnd = FindWindowW(class.as_ptr(), std::ptr::null());
        !hwnd.is_null() && PostMessageW(hwnd, message, wparam, 0) != 0
    }
}

fn personalize(name: &str) -> Option<u32> {
    let path = wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let value = wide(name);
    let mut key: HKEY = std::ptr::null_mut();
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut key) != 0 {
            return None;
        }
        let mut data = 0u32;
        let mut size = 4u32;
        let mut kind = 0u32;
        let rc = RegQueryValueExW(
            key,
            value.as_ptr(),
            std::ptr::null(),
            &mut kind,
            &mut data as *mut u32 as *mut u8,
            &mut size,
        );
        RegCloseKey(key);
        (rc == 0 && kind == REG_DWORD).then_some(data)
    }
}

pub fn system_light() -> bool {
    personalize("AppsUseLightTheme") == Some(1)
}

pub fn style_window(hwnd: isize, dark: bool) {
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;
    let hwnd = hwnd as HWND;
    let dark: u32 = dark.into();
    unsafe {
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark as *const u32 as *const c_void, 4);
        DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &DWMWCP_ROUND as *const u32 as *const c_void, 4);
    }
}

pub fn cloak(hwnd: isize, on: bool) {
    const DWMWA_CLOAK: u32 = 13;
    let value: i32 = on.into();
    unsafe {
        DwmSetWindowAttribute(hwnd as HWND, DWMWA_CLOAK, &value as *const i32 as *const c_void, 4);
    }
}

pub fn set_transitions(hwnd: isize, on: bool) {
    const DWMWA_TRANSITIONS_FORCEDISABLED: u32 = 3;
    let disabled: i32 = (!on).into();
    unsafe {
        DwmSetWindowAttribute(
            hwnd as HWND,
            DWMWA_TRANSITIONS_FORCEDISABLED,
            &disabled as *const i32 as *const c_void,
            4,
        );
    }
}

pub fn dark_menus() {
    let lib = wide("uxtheme.dll");
    unsafe {
        let module = LoadLibraryW(lib.as_ptr());
        if module.is_null() {
            return;
        }
        if let Some(set_mode) = GetProcAddress(module, 135usize as *const u8) {
            let set_mode: extern "system" fn(i32) -> i32 = std::mem::transmute(set_mode);
            set_mode(1);
        }
        if let Some(flush) = GetProcAddress(module, 136usize as *const u8) {
            let flush: extern "system" fn() = std::mem::transmute(flush);
            flush();
        }
    }
}

fn open_run_key(access: u32) -> Option<HKEY> {
    let path = wide(RUN_KEY);
    let mut key: HKEY = std::ptr::null_mut();
    unsafe {
        let rc = if access == KEY_READ {
            RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, access, &mut key)
        } else {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                access,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        (rc == 0).then_some(key)
    }
}

pub fn run_entry(name: &str) -> Option<String> {
    let key = open_run_key(KEY_READ)?;
    let value = wide(name);
    let mut buf = vec![0u16; 2048];
    let mut size = (buf.len() * 2) as u32;
    let mut kind = 0u32;
    let rc = unsafe {
        RegQueryValueExW(key, value.as_ptr(), std::ptr::null(), &mut kind, buf.as_mut_ptr() as *mut u8, &mut size)
    };
    unsafe { RegCloseKey(key) };
    if rc != 0 || kind != REG_SZ {
        return None;
    }
    let len = (size as usize / 2).min(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]).trim_end_matches('\0').to_string())
}

pub fn set_run_entry(name: &str, command: Option<&str>) -> Result<()> {
    let key = open_run_key(KEY_WRITE).context("opening the Windows startup registry key")?;
    let value = wide(name);
    let rc = unsafe {
        match command {
            Some(cmd) => {
                let data = wide(cmd);
                RegSetValueExW(key, value.as_ptr(), 0, REG_SZ, data.as_ptr() as *const u8, (data.len() * 2) as u32)
            }
            None => {
                let rc = RegDeleteValueW(key, value.as_ptr());
                if rc == 2 {
                    0
                } else {
                    rc
                }
            }
        }
    };
    unsafe { RegCloseKey(key) };
    if rc != 0 {
        bail!("could not update the startup entry (error {rc})");
    }
    Ok(())
}

pub fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"', '&', '|', '<', '>', '^']) {
        return arg.to_string();
    }
    format!("\"{}\"", arg.replace('"', "\\\""))
}

pub fn run_hidden_with_input(exe: &Path, args: &[String], input: &[u8]) -> Result<(i32, String)> {
    let running = || format!("running {}", exe.display());
    let mut child = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(running)?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    Ok(outcome(child.wait_with_output().with_context(running)?))
}

pub fn run_hidden(exe: &Path, args: &[String]) -> Result<(i32, String)> {
    let out = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("running {}", exe.display()))?;
    Ok(outcome(out))
}

fn outcome(out: Output) -> (i32, String) {
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

pub fn run_elevated(exe: &Path, args: &[String], owner: isize) -> Result<(i32, String)> {
    let log = std::env::temp_dir().join(format!("dwarpal-elevated-{}-{}.txt", std::process::id(), stamp()));
    let mut line = quote(&exe.display().to_string());
    for a in args {
        line.push(' ');
        line.push_str(&quote(a));
    }
    let params = format!("/d /s /c \"{line} > {} 2>&1\"", quote(&log.display().to_string()));
    let verb = wide("runas");
    let file = wide("cmd.exe");
    let params_w = wide(&params);
    let code = unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.hwnd = owner as HWND;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params_w.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            if GetLastError() == ERROR_CANCELLED {
                bail!("{}", crate::text::t("elevate.cancelled"));
            }
            bail!("{}", crate::text::t("elevate.failed"));
        }
        if info.hProcess.is_null() {
            bail!("the administrator process did not start");
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 0u32;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        code as i32
    };
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    Ok((code, text))
}

fn stamp() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

pub fn reveal(path: &Path) {
    let mut cmd = Command::new("explorer.exe");
    if path.is_file() {
        cmd.raw_arg(format!("/select,\"{}\"", path.display()));
    } else if path.is_dir() {
        cmd.arg(path);
    } else if let Some(parent) = path.parent().filter(|p| p.is_dir()) {
        cmd.arg(parent);
    } else {
        return;
    }
    let _ = cmd.spawn();
}

pub fn allowed_uri(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    let schemes = ["ms-settings:", "windowsdefender:"];
    let sites = [
        "https://auth.abuse.ch/",
        "https://cybercrime.gov.in/",
        "https://virusshare.com/hashes",
        "https://sourceforge.net/projects/mantarayforensics/",
        "https://github.com/bishalsarkar77730/dwarpal-antivirus/issues/new",
    ];
    !lower.contains(['"', ' ', '\n', '\r'])
        && (schemes.iter().any(|s| lower.starts_with(s)) || sites.iter().any(|s| lower.starts_with(s)))
}

pub fn open_uri(uri: &str) -> Result<()> {
    if !allowed_uri(uri) {
        bail!("{}", crate::text::t("uri.blocked"));
    }
    let verb = wide("open");
    let target = wide(uri.trim());
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if rc as isize <= 32 {
        bail!("{}", crate::text::t("uri.blocked"));
    }
    Ok(())
}

pub fn launch_as_user(exe: &Path) -> Result<()> {
    Command::new("explorer.exe").arg(exe).spawn().context("starting the Dwarpal app")?;
    Ok(())
}

pub fn sibling(name: &str) -> Option<PathBuf> {
    let p = std::env::current_exe().ok()?.parent()?.join(name);
    p.is_file().then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_pages_open_in_the_browser() {
        let forms = [dwarpal::report::FALSE_ALARM_FORM, dwarpal::report::PROBLEM_FORM];
        for form in forms {
            assert!(allowed_uri(&format!("{}{form}", dwarpal::report::NEW_ISSUE)), "{form}");
        }
        for uri in ["https://github.com/other/issues/new", "https://example.com/", "file:///C:/a.exe", "C:\\a.exe"] {
            assert!(!allowed_uri(uri), "{uri}");
        }
    }
}
