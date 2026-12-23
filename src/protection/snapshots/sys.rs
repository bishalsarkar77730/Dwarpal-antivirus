use super::{Inventory, Snapshot, Storage, VolumeInfo};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const QUERY_TIMEOUT: Duration = Duration::from_secs(90);
pub const CREATE_TIMEOUT: Duration = Duration::from_secs(600);

fn one_or_many<'de, D, T>(d: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Shape<T> {
        Many(Vec<T>),
        One(T),
        Null,
    }
    Ok(match Option::<Shape<T>>::deserialize(d)? {
        Some(Shape::Many(v)) => v,
        Some(Shape::One(t)) => vec![t],
        Some(Shape::Null) | None => Vec::new(),
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawVolume {
    id: String,
    letter: Option<String>,
    capacity: u64,
    free: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawShadow {
    id: String,
    volume: String,
    device: String,
    created: i64,
    client: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawStorage {
    volume: String,
    diff: String,
    used: u64,
    allocated: u64,
    max: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawInventory {
    error: Option<String>,
    #[serde(deserialize_with = "one_or_many")]
    volumes: Vec<RawVolume>,
    #[serde(deserialize_with = "one_or_many")]
    shadows: Vec<RawShadow>,
    #[serde(deserialize_with = "one_or_many")]
    storage: Vec<RawStorage>,
    #[serde(deserialize_with = "one_or_many")]
    protected: Vec<String>,
    policy_off: bool,
}

pub fn guid_of(text: &str) -> Option<String> {
    let start = text.find('{')?;
    let end = text[start..].find('}')? + start;
    Some(text[start + 1..end].to_ascii_lowercase())
}

pub fn valid_volume(v: &str) -> bool {
    v.len() == 49
        && v.starts_with(r"\\?\Volume{")
        && v.ends_with(r"}\")
        && guid_of(v).is_some_and(|g| super::plan::valid_id(&g))
}

pub fn parse_inventory(text: &str) -> Result<Inventory> {
    let line = text.lines().rev().find(|l| l.trim_start().starts_with('{')).context("no answer from Windows")?;
    let raw: RawInventory = serde_json::from_str(line.trim()).context("unexpected answer from Windows")?;
    let protected: Vec<String> = raw.protected.iter().filter_map(|p| guid_of(p)).collect();
    let volumes: Vec<VolumeInfo> = raw
        .volumes
        .into_iter()
        .filter(|v| !v.id.is_empty())
        .map(|v| VolumeInfo {
            protection: guid_of(&v.id).is_some_and(|g| protected.contains(&g)),
            letter: v.letter.filter(|l| !l.is_empty()).map(|l| l.trim_end_matches('\\').to_ascii_uppercase()),
            id: v.id,
            capacity: v.capacity,
            free: v.free,
        })
        .collect();
    let letter_of = |vol: &str| volumes.iter().find(|v| v.id.eq_ignore_ascii_case(vol)).and_then(|v| v.letter.clone());
    let snapshots = raw
        .shadows
        .into_iter()
        .filter(|s| !s.id.is_empty() && !s.device.is_empty())
        .map(|s| Snapshot {
            drive: letter_of(&s.volume),
            id: s.id,
            volume: s.volume,
            device: s.device,
            created_unix: s.created.max(0) as u64,
            client_accessible: s.client,
            ours: false,
        })
        .collect();
    let storage = raw
        .storage
        .into_iter()
        .map(|s| Storage {
            capacity: volumes.iter().find(|v| v.id.eq_ignore_ascii_case(&s.volume)).map(|v| v.capacity).unwrap_or(0),
            volume: s.volume,
            diff_volume: s.diff,
            used: s.used,
            allocated: s.allocated,
            max: s.max,
        })
        .collect();
    Ok(Inventory { volumes, snapshots, storage, policy_off: raw.policy_off, error: raw.error })
}

const QUERY_TEMPLATE: &str = concat!(
    "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;$o=@{error=$null};",
    "try{$o.volumes=@(Get-CimInstance Win32_Volume -Filter 'DriveType=3' | ForEach-Object {@{id=[string]$_.DeviceID;letter=[string]$_.DriveLetter;capacity=[uint64]$_.Capacity;free=[uint64]$_.FreeSpace}});",
    "$o.shadows=@(Get-CimInstance §C | ForEach-Object {@{id=[string]$_.ID;volume=[string]$_.VolumeName;device=[string]$_.DeviceObject;created=([DateTimeOffset]$_.InstallDate).ToUnixTimeSeconds();client=[bool]$_.ClientAccessible}});",
    "$o.storage=@(Get-CimInstance §S | ForEach-Object {@{volume=[string]$_.Volume.DeviceID;diff=[string]$_.DiffVolume.DeviceID;used=[uint64]$_.UsedSpace;allocated=[uint64]$_.AllocatedSpace;max=[uint64]$_.MaxSpace}})}",
    "catch{$o.error=$_.Exception.Message};",
    "$k=Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SPP\\Clients' -ErrorAction SilentlyContinue;",
    "$o.protected=@(if($k){$k.'{09F7EDC5-294E-4180-AF6A-FB0E6A0E9513}'});",
    "$p=Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\SystemRestore' -ErrorAction SilentlyContinue;",
    "$o.policy_off=[bool]($p -and ($p.DisableSR -eq 1));",
    "$o | ConvertTo-Json -Compress -Depth 4"
);

fn unveil(script: &str) -> String {
    script
        .replace("§C", &crate::protection::behavior::cmdline::hide!("Win32_·Shadow·Copy"))
        .replace("§S", &crate::protection::behavior::cmdline::hide!("Win32_·Shadow·Storage"))
        .replace("§R", &crate::protection::behavior::cmdline::hide!("Remove-·Cim·Instance"))
}

pub fn create_rc_text(rc: i64) -> &'static str {
    match rc {
        1 => "access denied",
        2 => "invalid argument",
        3 => "the volume was not found",
        4 => "the volume does not support shadow copies",
        5 => "this Windows edition does not support that kind of shadow copy",
        6 => "there is not enough shadow copy storage on the drive",
        7 => "the volume is in use",
        8 => "the maximum number of shadow copies has been reached",
        9 => "another shadow copy is being created",
        10 => "a shadow copy provider refused",
        11 => "the shadow copy provider is not registered",
        12 => "the shadow copy provider failed",
        _ => "Windows reported an unknown error",
    }
}

pub fn create_script(volume: &str) -> String {
    unveil(&format!(
        "$ErrorActionPreference='Stop';try{{$r=Invoke-CimMethod -ClassName §C -MethodName Create -Arguments @{{Volume='{volume}';Context='ClientAccessible'}};@{{rc=[int]$r.ReturnValue;id=[string]$r.ShadowID}} | ConvertTo-Json -Compress}}catch{{@{{rc=-1;error=$_.Exception.Message}} | ConvertTo-Json -Compress}}"
    ))
}

pub fn delete_script(id: &str) -> String {
    unveil(&format!(
        "$ErrorActionPreference='Stop';try{{$s=@(Get-CimInstance §C -Filter \"ID='{{{id}}}'\");foreach($x in $s){{§R -InputObject $x}};@{{removed=$s.Count}} | ConvertTo-Json -Compress}}catch{{@{{removed=-1;error=$_.Exception.Message}} | ConvertTo-Json -Compress}}"
    ))
}

pub fn storage_script(volume: &str, max: u64) -> String {
    unveil(&format!(
        "$ErrorActionPreference='Stop';try{{$s=@(Get-CimInstance §S | Where-Object {{$_.Volume.DeviceID -eq '{volume}'}});if($s.Count -gt 0){{Set-CimInstance -InputObject $s[0] -Property @{{MaxSpace=[uint64]{max}}};@{{ok=$true}} | ConvertTo-Json -Compress}}else{{@{{ok=$false;error='no shadow storage on this drive yet'}} | ConvertTo-Json -Compress}}}}catch{{@{{ok=$false;error=$_.Exception.Message}} | ConvertTo-Json -Compress}}"
    ))
}

pub fn enable_script(letter: char) -> String {
    format!(
        "$ErrorActionPreference='Stop';try{{Enable-ComputerRestore -Drive '{letter}:\\';@{{ok=$true}} | ConvertTo-Json -Compress}}catch{{@{{ok=$false;error=$_.Exception.Message}} | ConvertTo-Json -Compress}}"
    )
}

pub const RESTORE_POINT: &str = "$ErrorActionPreference='Stop';try{$w=$null;Checkpoint-Computer -Description 'Dwarpal restore point' -RestorePointType MODIFY_SETTINGS -WarningVariable w -WarningAction SilentlyContinue;@{ok=($w.Count -eq 0);error=[string]($w -join ' ')} | ConvertTo-Json -Compress}catch{@{ok=$false;error=$_.Exception.Message} | ConvertTo-Json -Compress}";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Answer {
    pub rc: Option<i64>,
    pub id: Option<String>,
    pub ok: Option<bool>,
    pub removed: Option<i64>,
    pub error: Option<String>,
}

pub fn parse_answer(text: &str) -> Result<Answer> {
    let line = text.lines().rev().find(|l| l.trim_start().starts_with('{')).context("no answer from Windows")?;
    serde_json::from_str(line.trim()).context("unexpected answer from Windows")
}

pub fn run_answer(script: &str, timeout: Duration) -> Result<Answer> {
    parse_answer(&powershell(script, timeout)?)
}

pub fn query() -> Result<Inventory> {
    parse_inventory(&powershell(&unveil(QUERY_TEMPLATE), QUERY_TIMEOUT)?)
}

pub fn system_letter() -> char {
    std::env::var("SystemDrive")
        .ok()
        .and_then(|d| super::plan::drive_of(Path::new(&d)))
        .or_else(|| std::env::var("SystemRoot").ok().and_then(|d| super::plan::drive_of(Path::new(&d))))
        .unwrap_or('C')
}

#[cfg(windows)]
mod imp {
    use anyhow::{bail, Context, Result};
    use std::io::{Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeNameForVolumeMountPointW, GetVolumePathNameW};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
    }

    pub fn power() -> (Option<bool>, Option<u8>) {
        let mut s = SystemPowerStatus {
            ac_line_status: 255,
            battery_flag: 255,
            battery_life_percent: 255,
            system_status_flag: 0,
            battery_life_time: 0,
            battery_full_life_time: 0,
        };
        if unsafe { GetSystemPowerStatus(&mut s) } == 0 {
            return (None, None);
        }
        super::classify_power(s.ac_line_status, s.battery_flag, s.battery_life_percent)
    }

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    fn from_wide(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    pub fn volume_of(path: &Path) -> Option<(PathBuf, String)> {
        let w = wide(path);
        let mut mount = vec![0u16; 1024];
        if unsafe { GetVolumePathNameW(w.as_ptr(), mount.as_mut_ptr(), mount.len() as u32) } == 0 {
            return None;
        }
        let mount_text = from_wide(&mount);
        let mount_w: Vec<u16> = mount_text.encode_utf16().chain(std::iter::once(0)).collect();
        let mut name = vec![0u16; 64];
        if unsafe { GetVolumeNameForVolumeMountPointW(mount_w.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
            return None;
        }
        Some((PathBuf::from(mount_text), from_wide(&name)))
    }

    pub fn powershell(script: &str, timeout: Duration) -> Result<String> {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let exe = root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let mut child = Command::new(&exe)
            .args(["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .with_context(|| format!("running {}", exe.display()))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes()).context("sending the request to PowerShell")?;
            stdin.write_all(b"\r\n").context("sending the request to PowerShell")?;
        }
        let mut stdout = child.stdout.take().context("no output from PowerShell")?;
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        });
        let deadline = Instant::now() + timeout;
        loop {
            if child.try_wait()?.is_some() {
                return Ok(reader.join().unwrap_or_default());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("Windows did not answer within {} seconds", timeout.as_secs());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use anyhow::{bail, Result};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    pub fn power() -> (Option<bool>, Option<u8>) {
        (None, None)
    }

    pub fn volume_of(_path: &Path) -> Option<(PathBuf, String)> {
        None
    }

    pub fn powershell(_script: &str, _timeout: Duration) -> Result<String> {
        bail!("shadow copies need Windows")
    }
}

pub use imp::{power, powershell, volume_of};

pub fn classify_power(ac_line_status: u8, battery_flag: u8, percent: u8) -> (Option<bool>, Option<u8>) {
    let pct = (percent <= 100).then_some(percent);
    match (ac_line_status, battery_flag) {
        (1, _) => (Some(true), pct),
        (_, 128) => (Some(true), None),
        (0, _) => (Some(false), pct),
        _ => (None, pct),
    }
}

pub fn ensure_windows() -> Result<()> {
    if !cfg!(windows) {
        bail!("restore points need Windows");
    }
    Ok(())
}

pub fn drive_root(letter: char) -> PathBuf {
    PathBuf::from(format!("{}:\\", letter.to_ascii_uppercase()))
}
