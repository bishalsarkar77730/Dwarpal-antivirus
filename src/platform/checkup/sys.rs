use super::checks::FIREWALL;
use super::{FirewallProfile, Guest, Hive, RegValue, Source, Step};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::Deserialize;
use std::ffi::c_void;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::{Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ,
    REG_OPTION_NON_VOLATILE, REG_QWORD, REG_SZ, RRF_NOEXPAND, RRF_RT_ANY,
};
use windows_sys::Win32::System::SystemInformation::{
    FirmwareTypeBios, FirmwareTypeUefi, GetFirmwareType, FIRMWARE_TYPE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SLOW_TIMEOUT: Duration = Duration::from_secs(10);
const NETSH_TIMEOUT: Duration = Duration::from_secs(20);
const UF_SCRIPT: u32 = 0x0001;
const UF_ACCOUNTDISABLE: u32 = 0x0002;
const FILTER_NORMAL_ACCOUNT: u32 = 0x0002;
const GUEST_RID: u32 = 501;
const SYSTEM_CODE_INTEGRITY_INFORMATION: u32 = 103;

const PROBE_SCRIPT: &str = "$ErrorActionPreference='SilentlyContinue';$o=@{};\
try{$r=(New-Object -ComObject Microsoft.Update.AutoUpdate).Results;$d=$r.LastInstallationSuccessDate;\
if($d -and $d.Year -gt 2000){$o.wu=$d.ToString('s')}}catch{};\
try{$v=(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive+'\\').Self.ExtendedProperty('System.Volume.BitLockerProtection');\
if($null -ne $v){$o.bl=[int]$v}}catch{};\
$o|ConvertTo-Json -Compress";

#[repr(C)]
struct UserInfo20 {
    name: *mut u16,
    full_name: *mut u16,
    comment: *mut u16,
    flags: u32,
    user_id: u32,
}

#[repr(C)]
struct UserInfo1008 {
    flags: u32,
}

#[repr(C)]
struct CodeIntegrityInformation {
    length: u32,
    options: u32,
}

#[link(name = "netapi32", kind = "raw-dylib")]
extern "system" {
    fn NetUserEnum(
        servername: *const u16,
        level: u32,
        filter: u32,
        bufptr: *mut *mut u8,
        prefmaxlen: u32,
        entriesread: *mut u32,
        totalentries: *mut u32,
        resume_handle: *mut u32,
    ) -> u32;
    fn NetUserSetInfo(
        servername: *const u16,
        username: *const u16,
        level: u32,
        buf: *const u8,
        parm_err: *mut u32,
    ) -> u32;
    fn NetApiBufferFree(buffer: *const c_void) -> u32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn NtQuerySystemInformation(class: u32, info: *mut c_void, length: u32, returned: *mut u32) -> i32;
}

#[derive(Debug, Default, Deserialize)]
struct Slow {
    wu: Option<String>,
    bl: Option<i64>,
}

pub struct Live {
    slow: OnceLock<Slow>,
    pending: Mutex<Option<JoinHandle<Slow>>>,
}

impl Live {
    pub fn new(with_slow: bool) -> Live {
        let pending = with_slow.then(|| thread::spawn(probe_slow));
        Live { slow: OnceLock::new(), pending: Mutex::new(pending) }
    }

    fn slow(&self) -> &Slow {
        self.slow.get_or_init(|| {
            let handle = self.pending.lock().ok().and_then(|mut p| p.take());
            handle.and_then(|h| h.join().ok()).unwrap_or_default()
        })
    }
}

impl Source for Live {
    fn reg(&self, hive: Hive, key: &str, value: &str) -> RegValue {
        read_value(hive, key, value).unwrap_or_else(|e| {
            log::debug!("checkup: reading {}\\{key}\\{value}: {e:#}", hive.short());
            RegValue::Absent
        })
    }

    fn key_exists(&self, hive: Hive, key: &str) -> bool {
        key_exists(hive, key)
    }

    fn readable(&self, hive: Hive, key: &str) -> bool {
        key_readable(hive, key)
    }

    fn guest(&self) -> Option<Guest> {
        find_guest().map(|(name, flags)| Guest { name, disabled: flags & UF_ACCOUNTDISABLE != 0 })
    }

    fn code_integrity(&self) -> Option<u32> {
        let mut info =
            CodeIntegrityInformation { length: std::mem::size_of::<CodeIntegrityInformation>() as u32, options: 0 };
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_CODE_INTEGRITY_INFORMATION,
                &mut info as *mut CodeIntegrityInformation as *mut c_void,
                info.length,
                ptr::null_mut(),
            )
        };
        (status >= 0).then_some(info.options)
    }

    fn uefi(&self) -> Option<bool> {
        let mut kind: FIRMWARE_TYPE = 0;
        if unsafe { GetFirmwareType(&mut kind) } == 0 {
            return None;
        }
        match kind {
            k if k == FirmwareTypeUefi => Some(true),
            k if k == FirmwareTypeBios => Some(false),
            _ => None,
        }
    }

    fn last_update_install(&self) -> Option<DateTime<Utc>> {
        let text = self.slow().wu.as_deref()?;
        NaiveDateTime::parse_from_str(text.trim(), "%Y-%m-%dT%H:%M:%S").ok().map(|n| n.and_utc())
    }

    fn bitlocker(&self) -> Option<i64> {
        self.slow().bl
    }

    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    fn risky_apps(&self) -> Option<Vec<String>> {
        Some(crate::platform::apps::risky_names())
    }
}

fn system32() -> PathBuf {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32")
}

fn run_hidden(exe: &PathBuf, args: &[&str], timeout: Duration) -> Result<(bool, String)> {
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .with_context(|| format!("running {}", exe.display()))?;
    let mut stdout = child.stdout.take().context("no stdout")?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            let out = reader.join().unwrap_or_default();
            return Ok((status.success(), out));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{} did not finish within {} s", exe.display(), timeout.as_secs());
        }
        thread::sleep(Duration::from_millis(15));
    }
}

fn probe_slow() -> Slow {
    let exe = system32().join(r"WindowsPowerShell\v1.0\powershell.exe");
    let args = ["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", PROBE_SCRIPT];
    match run_hidden(&exe, &args, SLOW_TIMEOUT) {
        Ok((_, out)) => {
            let line = out.lines().rev().find(|l| l.trim_start().starts_with('{')).unwrap_or("{}");
            serde_json::from_str(line.trim()).unwrap_or_else(|e| {
                log::debug!("checkup: unexpected probe output {out:?}: {e}");
                Slow::default()
            })
        }
        Err(e) => {
            log::debug!("checkup: probe failed: {e:#}");
            Slow::default()
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn root(hive: Hive) -> HKEY {
    match hive {
        Hive::LocalMachine => HKEY_LOCAL_MACHINE,
        Hive::CurrentUser => HKEY_CURRENT_USER,
    }
}

fn utf16(bytes: &[u8]) -> Vec<u16> {
    bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect()
}

fn decode(kind: u32, bytes: &[u8]) -> RegValue {
    match kind {
        REG_DWORD if bytes.len() >= 4 => RegValue::Dword(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
        REG_QWORD if bytes.len() >= 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[..8]);
            RegValue::Qword(u64::from_le_bytes(b))
        }
        REG_SZ | REG_EXPAND_SZ => {
            let units: Vec<u16> = utf16(bytes).into_iter().take_while(|&u| u != 0).collect();
            let s = String::from_utf16_lossy(&units);
            if kind == REG_SZ {
                RegValue::Sz(s)
            } else {
                RegValue::ExpandSz(s)
            }
        }
        REG_MULTI_SZ => RegValue::MultiSz(
            utf16(bytes).split(|&u| u == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect(),
        ),
        _ => RegValue::Binary(bytes.to_vec()),
    }
}

fn encode(data: &RegValue) -> Option<(u32, Vec<u8>)> {
    let text = |s: &str| -> Vec<u8> { wide(s).iter().flat_map(|u| u.to_le_bytes()).collect() };
    Some(match data {
        RegValue::Absent => return None,
        RegValue::Dword(v) => (REG_DWORD, v.to_le_bytes().to_vec()),
        RegValue::Qword(v) => (REG_QWORD, v.to_le_bytes().to_vec()),
        RegValue::Sz(s) => (REG_SZ, text(s)),
        RegValue::ExpandSz(s) => (REG_EXPAND_SZ, text(s)),
        RegValue::MultiSz(list) => {
            let mut units: Vec<u16> = Vec::new();
            for s in list {
                units.extend(s.encode_utf16());
                units.push(0);
            }
            units.push(0);
            (REG_MULTI_SZ, units.iter().flat_map(|u| u.to_le_bytes()).collect())
        }
        RegValue::Binary(b) => (REG_BINARY, b.clone()),
    })
}

pub fn read_value(hive: Hive, key: &str, value: &str) -> Result<RegValue> {
    let (k, v) = (wide(key), wide(value));
    let flags = RRF_RT_ANY | RRF_NOEXPAND;
    let mut size: u32 = 256;
    for _ in 0..4 {
        let mut buf = vec![0u8; size as usize];
        let mut kind: u32 = 0;
        let rc = unsafe {
            RegGetValueW(
                root(hive),
                k.as_ptr(),
                v.as_ptr(),
                flags,
                &mut kind,
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
            )
        };
        match rc {
            ERROR_SUCCESS => return Ok(decode(kind, &buf[..size as usize])),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(RegValue::Absent),
            ERROR_MORE_DATA => continue,
            other => bail!("registry error {other}"),
        }
    }
    bail!("registry value keeps growing")
}

pub fn key_exists(hive: Hive, key: &str) -> bool {
    let k = wide(key);
    let mut handle: HKEY = ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root(hive), k.as_ptr(), 0, KEY_READ, &mut handle) };
    if rc == ERROR_SUCCESS {
        unsafe { RegCloseKey(handle) };
        return true;
    }
    rc != ERROR_FILE_NOT_FOUND && rc != ERROR_PATH_NOT_FOUND
}

pub fn key_readable(hive: Hive, key: &str) -> bool {
    let k = wide(key);
    let mut handle: HKEY = ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root(hive), k.as_ptr(), 0, KEY_READ, &mut handle) };
    if rc == ERROR_SUCCESS {
        unsafe { RegCloseKey(handle) };
    }
    rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND
}

fn write_value(hive: Hive, key: &str, value: &str, data: &RegValue) -> Result<()> {
    let (k, v) = (wide(key), wide(value));
    let Some((kind, bytes)) = encode(data) else {
        let rc = unsafe { RegDeleteKeyValueW(root(hive), k.as_ptr(), v.as_ptr()) };
        if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
            return Ok(());
        }
        bail!("deleting {}\\{key}\\{value} failed (error {rc})", hive.short());
    };
    let mut handle: HKEY = ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            root(hive),
            k.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            ptr::null(),
            &mut handle,
            ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        bail!("opening {}\\{key} for writing failed (error {rc})", hive.short());
    }
    let rc = unsafe { RegSetValueExW(handle, v.as_ptr(), 0, kind, bytes.as_ptr(), bytes.len() as u32) };
    unsafe { RegCloseKey(handle) };
    if rc != ERROR_SUCCESS {
        bail!("writing {}\\{key}\\{value} failed (error {rc})", hive.short());
    }
    Ok(())
}

fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

fn find_guest() -> Option<(String, u32)> {
    let mut resume: u32 = 0;
    loop {
        let mut buf: *mut u8 = ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        let rc = unsafe {
            NetUserEnum(ptr::null(), 20, FILTER_NORMAL_ACCOUNT, &mut buf, u32::MAX, &mut read, &mut total, &mut resume)
        };
        if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
            log::debug!("checkup: NetUserEnum failed with {rc}");
            return None;
        }
        let mut found = None;
        if !buf.is_null() {
            let users = unsafe { std::slice::from_raw_parts(buf as *const UserInfo20, read as usize) };
            found = users.iter().find(|u| u.user_id == GUEST_RID).map(|u| (from_wide_ptr(u.name), u.flags));
            unsafe { NetApiBufferFree(buf as *const c_void) };
        }
        if found.is_some() || rc != ERROR_MORE_DATA {
            return found;
        }
    }
}

fn account_flags(name: &str) -> Option<u32> {
    find_guest().filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, flags)| flags)
}

fn set_account_disabled(name: &str, disabled: bool) -> Result<()> {
    let flags = account_flags(name).with_context(|| format!("account \"{name}\" not found"))?;
    let flags = if disabled { flags | UF_ACCOUNTDISABLE } else { flags & !UF_ACCOUNTDISABLE } | UF_SCRIPT;
    let info = UserInfo1008 { flags };
    let n = wide(name);
    let mut parm_err = 0u32;
    let rc = unsafe {
        NetUserSetInfo(ptr::null(), n.as_ptr(), 1008, &info as *const UserInfo1008 as *const u8, &mut parm_err)
    };
    if rc != 0 {
        bail!("changing the \"{name}\" account failed (error {rc})");
    }
    Ok(())
}

fn firewall_on(profile: FirewallProfile) -> Result<bool> {
    let key = format!(r"{FIREWALL}\{}", profile.key());
    Ok(read_value(Hive::LocalMachine, &key, "EnableFirewall")?.dword().unwrap_or(1) != 0)
}

fn set_firewall(profile: FirewallProfile, on: bool) -> Result<()> {
    let exe = system32().join("netsh.exe");
    let state = if on { "on" } else { "off" };
    let (ok, out) = run_hidden(&exe, &["advfirewall", "set", profile.netsh(), "state", state], NETSH_TIMEOUT)?;
    if !ok {
        bail!("netsh advfirewall set {} state {state} failed: {}", profile.netsh(), out.trim());
    }
    Ok(())
}

pub fn capture(step: &Step) -> Result<Step> {
    Ok(match step {
        Step::Registry { hive, key, value, .. } => {
            Step::Registry { hive: *hive, key: key.clone(), value: value.clone(), data: read_value(*hive, key, value)? }
        }
        Step::GuestAccount { name, .. } => {
            let flags = account_flags(name).with_context(|| format!("account \"{name}\" not found"))?;
            Step::GuestAccount { name: name.clone(), disabled: flags & UF_ACCOUNTDISABLE != 0 }
        }
        Step::Firewall { profile, .. } => Step::Firewall { profile: *profile, on: firewall_on(*profile)? },
        Step::WinSec { id, values, .. } => crate::platform::winsec::hooks::capture(id, values)?,
    })
}

pub fn apply(step: &Step) -> Result<()> {
    match step {
        Step::Registry { hive, key, value, data } => write_value(*hive, key, value, data),
        Step::GuestAccount { name, disabled } => set_account_disabled(name, *disabled),
        Step::Firewall { profile, on } => set_firewall(*profile, *on),
        Step::WinSec { id, values, .. } => crate::platform::winsec::hooks::set(id, values),
    }
}

pub fn verify(step: &Step) -> bool {
    capture(step).is_ok_and(|now| now == *step)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_encoding_round_trips() {
        for v in [
            RegValue::Dword(0xDEAD_BEEF),
            RegValue::Qword(1 << 40),
            RegValue::Sz("RemoteSigned".into()),
            RegValue::ExpandSz("%SystemRoot%\\x".into()),
            RegValue::MultiSz(vec!["MRxSmb20".into(), "NSI".into(), "Bowser".into()]),
            RegValue::Binary(vec![1, 2, 3]),
        ] {
            let (kind, bytes) = encode(&v).unwrap();
            assert_eq!(decode(kind, &bytes), v);
        }
        assert!(encode(&RegValue::Absent).is_none());
    }

    #[test]
    fn reads_known_values_without_writing() {
        let build =
            read_value(Hive::LocalMachine, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber")
                .unwrap();
        assert!(build.text().is_some());
        assert_eq!(read_value(Hive::LocalMachine, r"SOFTWARE\Dwarpal\No\Such\Key", "x").unwrap(), RegValue::Absent);
        assert!(key_exists(Hive::LocalMachine, r"SOFTWARE\Microsoft"));
        assert!(!key_exists(Hive::LocalMachine, r"SOFTWARE\Dwarpal\No\Such\Key"));
        let step = Step::reg(Hive::LocalMachine, r"SOFTWARE\Dwarpal\No\Such\Key", "x", RegValue::Absent);
        assert!(verify(&step));
    }
}
