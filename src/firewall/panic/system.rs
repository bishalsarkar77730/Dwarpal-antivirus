use super::{owns, task_xml, Backend, TASK};
use crate::firewall::windows::{delete_rule, netsh, observe, run_quiet, GPO};
use crate::firewall::RuleSpec;
use crate::platform::winreg::read_dword;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

const POLICY_KEYS: [&str; 4] = ["DomainProfile", "StandardProfile", "PrivateProfile", "PublicProfile"];

#[derive(Debug)]
pub(super) struct System;

pub(super) fn system32() -> PathBuf {
    let mut buf = [0u16; 512];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return PathBuf::from(r"C:\Windows\System32");
    }
    PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]))
}

fn schtasks(args: &[&str]) -> Result<()> {
    let exe = system32().join("schtasks.exe");
    run_quiet(&exe.to_string_lossy(), &args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
}

fn task_file() -> PathBuf {
    let sys = system32();
    let windows = sys.parent().unwrap_or(Path::new(r"C:\Windows"));
    let stamp =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
    windows.join("Temp").join(format!("dwarpal-panic-{}-{stamp}.xml", std::process::id()))
}

fn write_utf16(path: &Path, text: &str) -> Result<()> {
    let mut data = vec![0xFF, 0xFE];
    data.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(&data)?;
    f.sync_all()?;
    Ok(())
}

impl Backend for System {
    fn refusal(&mut self) -> Option<String> {
        let set = |key: &str, value: &str| read_dword(&format!(r"{GPO}\{key}"), value);
        if POLICY_KEYS.iter().any(|k| set(k, "AllowLocalPolicyMerge") == Some(0)) {
            return Some(
                "this PC's organisation manages Windows Firewall, so Dwarpal can't cut the internet off".into(),
            );
        }
        if POLICY_KEYS.iter().any(|k| set(k, "EnableFirewall") == Some(0)) {
            return Some("a Windows policy keeps the firewall off, so Dwarpal can't cut the internet off".into());
        }
        None
    }

    fn profiles_off(&mut self) -> Vec<String> {
        observe().profiles.iter().filter(|p| !p.enabled).map(|p| format!("{}profile", p.name.to_lowercase())).collect()
    }

    fn set_profile(&mut self, profile: &str, on: bool) -> Result<()> {
        if !["domainprofile", "privateprofile", "publicprofile"].contains(&profile) {
            bail!("unknown firewall profile {profile}");
        }
        netsh(&["advfirewall", "set", profile, "state", if on { "on" } else { "off" }])
    }

    fn rules(&mut self) -> HashMap<String, bool> {
        observe().rules.into_iter().filter(|(name, _)| owns(name)).collect()
    }

    fn add(&mut self, rule: &RuleSpec) -> Result<()> {
        run_quiet("netsh", &rule.netsh_add())
    }

    fn delete(&mut self, name: &str) {
        delete_rule(name);
    }

    fn arm(&mut self, at: u64) -> Result<()> {
        let xml = task_xml(at, &system32().to_string_lossy());
        let file = task_file();
        let made = write_utf16(&file, &xml)
            .and_then(|()| schtasks(&["/Create", "/TN", TASK, "/XML", &file.to_string_lossy(), "/RU", "SYSTEM", "/F"]));
        let _ = std::fs::remove_file(&file);
        made?;
        schtasks(&["/Query", "/TN", TASK]).context("Windows did not keep the timer")
    }

    fn disarm(&mut self) -> Result<()> {
        if schtasks(&["/Query", "/TN", TASK]).is_err() {
            return Ok(());
        }
        schtasks(&["/Delete", "/TN", TASK, "/F"])
    }
}
