use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub(super) struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: Option<PathBuf>,
    pub created: u64,
    pub write_bytes: u64,
    pub write_ops: u64,
}

pub(super) type IoBase = HashMap<u32, (u64, u64, u64)>;

pub(super) fn baseline_of(procs: &[Proc]) -> IoBase {
    procs.iter().map(|p| (p.pid, (p.created, p.write_bytes, p.write_ops))).collect()
}

pub(super) const NEVER_SUSPECT: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "nissrv.exe",
    "mssense.exe",
    "dwarpal.exe",
    "dwarpal-ui.exe",
    "dwarpal-setup.exe",
    "onedrive.exe",
    "onedrivestandaloneupdater.exe",
    "filecoauth.exe",
    "filesynchelper.exe",
    "dropbox.exe",
    "dropboxupdate.exe",
    "googledrivefs.exe",
    "googledrivesync.exe",
    "box.exe",
    "boxsync.exe",
    "megasync.exe",
    "pcloud.exe",
    "nextcloud.exe",
    "owncloud.exe",
    "syncthing.exe",
    "seadrive.exe",
    "seafile-applet.exe",
    "insync.exe",
    "icloudservices.exe",
    "iclouddrive.exe",
    "icloudphotos.exe",
    "synologydrive.exe",
    "cloud-drive-ui.exe",
    "cloud-drive-daemon.exe",
    "bzbui.exe",
    "bztransmit.exe",
    "bztransmit64.exe",
    "carbonite.exe",
    "crashplanservice.exe",
    "code42service.exe",
    "trueimage.exe",
    "trueimagehomeservice.exe",
    "acronis_cyber_protect_home_office.exe",
    "veeam.endpoint.service.exe",
    "veeam.endpoint.manager.exe",
    "reflect.exe",
    "reflectbin.exe",
    "backupper.exe",
    "abservice.exe",
    "todobackup.exe",
    "tbservice.exe",
    "idrivew.exe",
    "filehistory.exe",
    "sdclt.exe",
    "robocopy.exe",
    "vss_service.exe",
    "vssvc.exe",
    "wbengine.exe",
];

pub(super) const NEVER_OPEN: &[&str] = &[
    "valorant-win64-shipping.exe",
    "vgc.exe",
    "vgtray.exe",
    "riotclientservices.exe",
    "easyanticheat.exe",
    "easyanticheat_eos.exe",
    "beservice.exe",
    "faceit.exe",
    "faceitservice.exe",
];

pub(super) const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "cmd.exe",
    "rundll32.exe",
    "regsvr32.exe",
];

#[derive(Debug, Clone)]
pub(super) struct Policy {
    pub own_pid: u32,
    pub protected_roots: Vec<String>,
    pub user_roots: Vec<String>,
    pub own_dirs: Vec<String>,
    pub trusted: HashSet<String>,
}

fn lower_dir(p: &Path) -> String {
    let mut s = p.to_string_lossy().to_lowercase().replace('/', "\\");
    if !s.ends_with('\\') {
        s.push('\\');
    }
    s
}

impl Policy {
    pub fn new(own_dirs: &[PathBuf], trusted: &[String], extra_skip: &[String]) -> Self {
        let env_dir = |v: &str| std::env::var_os(v).filter(|x| !x.is_empty()).map(PathBuf::from);
        let mut protected_roots: Vec<String> = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
            .iter()
            .filter_map(|v| env_dir(v))
            .map(|p| lower_dir(&p))
            .collect();
        if protected_roots.is_empty() {
            protected_roots =
                vec![r"c:\windows\".into(), r"c:\program files\".into(), r"c:\program files (x86)\".into()];
        }
        let mut user_roots: Vec<String> = ["TEMP", "TMP", "LOCALAPPDATA", "APPDATA", "ProgramData", "PUBLIC"]
            .iter()
            .filter_map(|v| env_dir(v))
            .map(|p| lower_dir(&p))
            .collect();
        for d in [dirs::download_dir(), dirs::desktop_dir(), dirs::document_dir()].into_iter().flatten() {
            user_roots.push(lower_dir(&d));
        }
        user_roots.extend([r"\appdata\".into(), r"\temp\".into(), r"\downloads\".into(), r"\users\public\".into()]);
        let mut trusted_set: HashSet<String> = trusted.iter().map(|t| t.to_lowercase()).collect();
        trusted_set.extend(extra_skip.iter().map(|t| t.to_lowercase()));
        Self {
            own_pid: std::process::id(),
            protected_roots,
            user_roots,
            own_dirs: own_dirs.iter().map(|d| lower_dir(d)).collect(),
            trusted: trusted_set,
        }
    }

    pub fn is_script_host(name: &str) -> bool {
        SCRIPT_HOSTS.contains(&name)
    }

    pub fn in_protected_root(&self, path: &Path) -> bool {
        let s = path.to_string_lossy().to_lowercase();
        self.protected_roots.iter().any(|r| s.starts_with(r.as_str()))
    }

    pub fn user_writable(&self, path: &Path) -> bool {
        let s = path.to_string_lossy().to_lowercase();
        self.user_roots
            .iter()
            .any(|r| if r.starts_with('\\') { s.contains(r.as_str()) } else { s.starts_with(r.as_str()) })
    }

    pub fn may_quarantine(&self, p: &Proc) -> bool {
        p.path.as_deref().is_some_and(|path| !self.in_protected_root(path) && !Self::is_script_host(&p.name))
    }

    pub fn eligible(&self, p: &Proc) -> bool {
        if p.pid <= 4 || p.pid == self.own_pid {
            return false;
        }
        let name = p.name.as_str();
        if NEVER_SUSPECT.contains(&name) || NEVER_OPEN.contains(&name) || self.trusted.contains(name) {
            return false;
        }
        let Some(path) = p.path.as_deref() else { return false };
        let s = path.to_string_lossy().to_lowercase();
        if self.own_dirs.iter().any(|d| s.starts_with(d.as_str())) {
            return false;
        }
        if self.trusted.iter().any(|t| t.contains('\\') && s.starts_with(t.as_str())) {
            return false;
        }
        Self::is_script_host(name) || !self.in_protected_root(path)
    }
}

#[derive(Debug, Clone)]
pub(super) struct Scored {
    pub proc: Proc,
    pub score: i32,
    pub holds_file: bool,
    pub reasons: Vec<String>,
    pub written: u64,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Facts {
    pub now_filetime: u64,
    pub files_touched: usize,
}

pub(super) fn delta(p: &Proc, base: &IoBase) -> (u64, u64) {
    match base.get(&p.pid) {
        Some(&(created, bytes, ops)) if created == p.created => {
            (p.write_bytes.saturating_sub(bytes), p.write_ops.saturating_sub(ops))
        }
        _ => (p.write_bytes, p.write_ops),
    }
}

pub(super) fn rank(
    procs: &[Proc],
    base: &IoBase,
    holders: &[(u32, u64)],
    policy: &Policy,
    facts: Facts,
    signed: &dyn Fn(&Path) -> bool,
) -> Vec<Scored> {
    let eligible: Vec<&Proc> = procs.iter().filter(|p| policy.eligible(p)).collect();
    let deltas: Vec<(u64, u64)> = eligible.iter().map(|p| delta(p, base)).collect();
    let mut sorted: Vec<u64> = deltas.iter().map(|d| d.0).collect();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    let top = sorted.first().copied().unwrap_or(0);
    let second = sorted.get(1).copied().unwrap_or(0);
    let mut out: Vec<Scored> = Vec::new();
    for (p, &(bytes, ops)) in eligible.iter().zip(&deltas) {
        let holds =
            holders.iter().any(|&(pid, start)| pid == p.pid && (start == 0 || p.created == 0 || start == p.created));
        if bytes == 0 && !holds {
            continue;
        }
        let path = p.path.as_deref().unwrap_or(Path::new(""));
        let mut score = 0i32;
        let mut reasons = Vec::new();
        if holds {
            score += 50;
            reasons.push("had a damaged file open".to_string());
        }
        if bytes > 0 && bytes == top && top >= second.saturating_mul(2) {
            score += 30;
            reasons.push(format!("wrote far more than any other program ({})", human(bytes)));
        } else if bytes > 0 && bytes.saturating_mul(2) >= top {
            score += 15;
            reasons.push(format!("was one of the heaviest writers ({})", human(bytes)));
        }
        if ops >= facts.files_touched.max(3) as u64 || bytes >= 256 * 1024 {
            score += 10;
        }
        if policy.user_writable(path) {
            score += 20;
            reasons.push("runs from a user-writable folder".to_string());
        }
        if Policy::is_script_host(&p.name) {
            score += 10;
            reasons.push("is a script host".to_string());
        }
        const FIFTEEN_MIN: u64 = 15 * 60 * 10_000_000;
        if p.created != 0 && facts.now_filetime.saturating_sub(p.created) < FIFTEEN_MIN {
            score += 10;
            reasons.push("started recently".to_string());
        }
        if score >= 40 && signed(path) {
            score -= 40;
            reasons.push("is digitally signed".to_string());
        }
        out.push(Scored { proc: (*p).clone(), score, holds_file: holds, reasons, written: bytes });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(b.written.cmp(&a.written)));
    out
}

pub(super) fn choose(ranked: &[Scored], min_confidence: i32) -> Option<&Scored> {
    let top = ranked.first()?;
    if top.score < min_confidence {
        return None;
    }
    let runner_up = ranked.get(1).map(|s| s.score).unwrap_or(0);
    (top.holds_file || top.score - runner_up >= 15).then_some(top)
}

pub(super) fn human(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.0} KB", b as f64 / 1024.0),
        b => format!("{b} bytes"),
    }
}

pub(super) fn children_of<'a>(procs: &'a [Proc], parent: &Proc) -> Vec<&'a Proc> {
    let mut out: Vec<&Proc> = Vec::new();
    let mut frontier = vec![parent];
    while let Some(cur) = frontier.pop() {
        for p in procs {
            if p.ppid == cur.pid
                && p.pid != cur.pid
                && p.pid != parent.pid
                && (cur.created == 0 || p.created >= cur.created)
                && !out.iter().any(|o| o.pid == p.pid)
            {
                out.push(p);
                frontier.push(p);
            }
        }
        if out.len() > 64 {
            break;
        }
    }
    out
}

#[cfg(windows)]
pub(super) fn now_filetime() -> u64 {
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    let mut ft = unsafe { std::mem::zeroed() };
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    ft_u64(&ft)
}

#[cfg(not(windows))]
pub(super) fn now_filetime() -> u64 {
    0
}

#[cfg(windows)]
fn ft_u64(ft: &windows_sys::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

#[cfg(windows)]
fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub(super) fn snapshot(with_paths: bool, skip_open: &HashSet<String>) -> Vec<Proc> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessIoCounters, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, IO_COUNTERS,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let mut out = Vec::new();
    let mut buf = vec![0u16; 1024];
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap, &mut entry) != 0;
        while more {
            let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
            let mut p = Proc { pid: entry.th32ProcessID, ppid: entry.th32ParentProcessID, name, ..Proc::default() };
            if p.pid > 4 && !skip_open.contains(&p.name) && !NEVER_OPEN.contains(&p.name.as_str()) {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, p.pid);
                if !h.is_null() {
                    let mut io: IO_COUNTERS = std::mem::zeroed();
                    if GetProcessIoCounters(h, &mut io) != 0 {
                        p.write_bytes = io.WriteTransferCount;
                        p.write_ops = io.WriteOperationCount;
                    }
                    let (mut c, mut e, mut k, mut u): (FILETIME, FILETIME, FILETIME, FILETIME) =
                        (std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed());
                    if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0 {
                        p.created = ft_u64(&c);
                    }
                    if with_paths {
                        let mut n = buf.len() as u32;
                        if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n) != 0 {
                            p.path = Some(std::ffi::OsString::from_wide(&buf[..n as usize]).into());
                        }
                    }
                    CloseHandle(h);
                }
            }
            out.push(p);
            more = Process32NextW(snap, &mut entry) != 0;
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(not(windows))]
pub(super) fn snapshot(_with_paths: bool, _skip_open: &HashSet<String>) -> Vec<Proc> {
    Vec::new()
}

#[cfg(windows)]
pub(super) fn rm_holders(files: &[PathBuf]) -> Vec<(u32, u64)> {
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY, RM_PROCESS_INFO,
    };
    let existing: Vec<&PathBuf> = files.iter().filter(|f| f.is_file()).take(64).collect();
    if existing.is_empty() {
        return Vec::new();
    }
    let wides: Vec<Vec<u16>> = existing.iter().map(|f| wide(f.as_os_str())).collect();
    let ptrs: Vec<*const u16> = wides.iter().map(|w| w.as_ptr()).collect();
    let mut out = Vec::new();
    unsafe {
        let mut session = 0u32;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        if RmStartSession(&mut session, 0, key.as_mut_ptr()) != 0 {
            return out;
        }
        if RmRegisterResources(session, ptrs.len() as u32, ptrs.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) == 0
        {
            let mut needed = 0u32;
            let mut count = 0u32;
            let mut reasons = 0u32;
            let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();
            let mut rc = RmGetList(session, &mut needed, &mut count, std::ptr::null_mut(), &mut reasons);
            for _ in 0..3 {
                if rc != ERROR_MORE_DATA {
                    break;
                }
                infos = vec![std::mem::zeroed(); needed as usize + 4];
                count = infos.len() as u32;
                rc = RmGetList(session, &mut needed, &mut count, infos.as_mut_ptr(), &mut reasons);
            }
            if rc == 0 {
                for info in infos.iter().take(count as usize) {
                    out.push((info.Process.dwProcessId, ft_u64(&info.Process.ProcessStartTime)));
                }
            }
        }
        RmEndSession(session);
    }
    out
}

#[cfg(not(windows))]
pub(super) fn rm_holders(_files: &[PathBuf]) -> Vec<(u32, u64)> {
    Vec::new()
}

#[cfg(windows)]
pub(super) fn is_signed(path: &Path) -> bool {
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };
    if path.as_os_str().is_empty() {
        return false;
    }
    let w = wide(path.as_os_str());
    unsafe {
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: w.as_ptr(),
            hFile: std::ptr::null_mut(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous = WINTRUST_DATA_0 { pFile: &mut file };
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let rc = WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut WINTRUST_DATA as *mut _);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut WINTRUST_DATA as *mut _);
        rc == 0
    }
}

#[cfg(not(windows))]
pub(super) fn is_signed(_path: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            own_pid: 999,
            protected_roots: vec![r"c:\windows\".into(), r"c:\program files\".into()],
            user_roots: vec![r"c:\users\a\appdata\".into(), r"\temp\".into(), r"\downloads\".into()],
            own_dirs: vec![r"c:\users\a\appdata\local\dwarpal\".into()],
            trusted: ["mybackup.exe".to_string()].into_iter().collect(),
        }
    }

    fn proc(pid: u32, name: &str, path: &str, bytes: u64) -> Proc {
        Proc {
            pid,
            ppid: 1,
            name: name.into(),
            path: Some(PathBuf::from(path)),
            created: 1,
            write_bytes: bytes,
            write_ops: bytes / 4096,
        }
    }

    #[test]
    fn excludes_system_sync_backup_and_self() {
        let p = policy();
        assert!(!p.eligible(&proc(4, "system", r"C:\x\y.exe", 0)));
        assert!(!p.eligible(&proc(999, "me.exe", r"C:\x\me.exe", 0)));
        assert!(!p.eligible(&proc(10, "notepad.exe", r"C:\Windows\System32\notepad.exe", 0)));
        assert!(!p.eligible(&proc(11, "app.exe", r"C:\Program Files\App\app.exe", 0)));
        assert!(!p.eligible(&proc(12, "explorer.exe", r"C:\Users\a\AppData\explorer.exe", 0)));
        assert!(!p.eligible(&proc(13, "onedrive.exe", r"C:\Users\a\AppData\Local\Microsoft\OneDrive\OneDrive.exe", 0)));
        assert!(!p.eligible(&proc(14, "dropbox.exe", r"C:\Users\a\AppData\Roaming\Dropbox\bin\Dropbox.exe", 0)));
        assert!(!p.eligible(&proc(15, "mybackup.exe", r"D:\Tools\mybackup.exe", 0)));
        assert!(!p.eligible(&proc(16, "dwarpal-x.exe", r"C:\Users\a\AppData\Local\Dwarpal\bin\dwarpal-x.exe", 0)));
        assert!(!p.eligible(&proc(17, "vgc.exe", r"D:\Riot\vgc.exe", 0)));
        let mut no_path = proc(18, "ghost.exe", "", 0);
        no_path.path = None;
        assert!(!p.eligible(&no_path));
        assert!(p.eligible(&proc(
            20,
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            0
        )));
        assert!(p.eligible(&proc(21, "invoice.exe", r"C:\Users\a\Downloads\invoice.exe", 0)));
        assert!(p.eligible(&proc(22, "tool.exe", r"D:\Tools\tool.exe", 0)));
    }

    #[test]
    fn never_quarantines_system_binaries_or_script_hosts() {
        let p = policy();
        assert!(!p.may_quarantine(&proc(1, "powershell.exe", r"C:\Windows\System32\powershell.exe", 0)));
        assert!(!p.may_quarantine(&proc(1, "cmd.exe", r"D:\x\cmd.exe", 0)));
        assert!(p.may_quarantine(&proc(1, "evil.exe", r"C:\Users\a\AppData\Local\Temp\evil.exe", 0)));
    }

    #[test]
    fn picks_the_unsigned_heavy_writer_from_appdata() {
        let p = policy();
        let procs = vec![
            proc(30, "chrome.exe", r"C:\Users\a\AppData\Local\Google\Chrome\Application\chrome.exe", 900_000),
            proc(31, "evil.exe", r"C:\Users\a\AppData\Local\Temp\evil.exe", 5_000_000),
            proc(32, "game.exe", r"D:\Games\game.exe", 100_000),
            proc(33, "svchost.exe", r"C:\Windows\System32\svchost.exe", 90_000_000),
        ];
        let facts = Facts { now_filetime: 2, files_touched: 5 };
        let ranked = rank(&procs, &IoBase::new(), &[], &p, facts, &|_| false);
        assert_eq!(ranked[0].proc.pid, 31);
        assert!(ranked[0].score >= 60, "{:?}", ranked[0]);
        assert_eq!(choose(&ranked, 60).unwrap().proc.pid, 31);
    }

    #[test]
    fn signed_programs_and_ties_are_not_confident() {
        let p = policy();
        let procs = vec![proc(40, "app.exe", r"C:\Users\a\AppData\Local\Programs\App\app.exe", 5_000_000)];
        let facts = Facts { now_filetime: 2, files_touched: 5 };
        let ranked = rank(&procs, &IoBase::new(), &[], &p, facts, &|_| true);
        assert!(choose(&ranked, 60).is_none(), "{ranked:?}");

        let twins = vec![
            proc(41, "a.exe", r"C:\Users\a\AppData\a.exe", 5_000_000),
            proc(42, "b.exe", r"C:\Users\a\AppData\b.exe", 4_900_000),
        ];
        let ranked = rank(&twins, &IoBase::new(), &[], &p, facts, &|_| false);
        assert!(choose(&ranked, 60).is_none(), "two similar writers are ambiguous: {ranked:?}");
        let ranked = rank(&twins, &IoBase::new(), &[(42, 1)], &p, facts, &|_| false);
        assert_eq!(choose(&ranked, 60).unwrap().proc.pid, 42, "holding the decoy open settles it");
    }

    #[test]
    fn uses_the_io_baseline_for_recent_writes() {
        let p = policy();
        let procs = vec![
            proc(50, "old.exe", r"C:\Users\a\AppData\old.exe", 50_000_000),
            proc(51, "new.exe", r"C:\Users\a\AppData\new.exe", 2_000_000),
        ];
        let mut base = IoBase::new();
        base.insert(50, (1, 49_999_000, 0));
        base.insert(51, (1, 0, 0));
        let ranked = rank(&procs, &base, &[], &p, Facts { now_filetime: 2, files_touched: 3 }, &|_| false);
        assert_eq!(ranked[0].proc.pid, 51);
        base.insert(50, (7, 49_999_000, 0));
        assert_eq!(delta(&procs[0], &base).0, 50_000_000, "a reused pid starts from zero");
    }

    #[test]
    fn finds_children_without_pid_reuse() {
        let parent = Proc { pid: 10, ppid: 1, created: 100, ..Proc::default() };
        let procs = vec![
            parent.clone(),
            Proc { pid: 11, ppid: 10, created: 150, ..Proc::default() },
            Proc { pid: 12, ppid: 11, created: 160, ..Proc::default() },
            Proc { pid: 13, ppid: 10, created: 50, ..Proc::default() },
            Proc { pid: 14, ppid: 2, created: 170, ..Proc::default() },
        ];
        let kids: Vec<u32> = children_of(&procs, &parent).iter().map(|p| p.pid).collect();
        assert_eq!(kids, vec![11, 12]);
    }

    #[cfg(windows)]
    #[test]
    fn snapshot_sees_this_process() {
        let procs = snapshot(true, &HashSet::new());
        let me = procs.iter().find(|p| p.pid == std::process::id()).expect("own process listed");
        assert!(me.path.is_some());
        assert!(me.created > 0);
    }
}
