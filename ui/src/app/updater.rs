use super::{AppEvent, Shared};
use anyhow::{bail, Context, Result};
use dwarpal_ui::text::{t, tf};
use dwarpal_ui::win::wide;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering as CmpOrdering;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE, HWND};
use windows_sys::Win32::Security::Cryptography::{CertNameToStrW, CERT_X500_NAME_STR, X509_ASN_ENCODING};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UI_NONE,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
const REPO: Option<&str> = option_env!("DWARPAL_UPDATE_REPO");
const USER_AGENT: &str = "Dwarpal-Updater";
const SUMS: &str = "SHA256SUMS.txt";
const DAY: u64 = 24 * 60 * 60;
const MAX_INSTALLER: u64 = 512 * 1024 * 1024;
const MAX_SUMS: u64 = 1024 * 1024;
const FILE_SHARE_READ: u32 = 1;
const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<String>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let t = text.trim();
        let t = t.strip_prefix(['v', 'V']).unwrap_or(t);
        let t = t.split('+').next().unwrap_or_default();
        let (core, pre) = match t.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (t, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        let mut nums = [0u64; 3];
        for (slot, part) in nums.iter_mut().zip(&parts) {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = part.parse().ok()?;
        }
        let pre = match pre {
            Some(p) => {
                let ids: Vec<String> = p.split('.').map(str::to_string).collect();
                if ids.iter().any(|i| i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
                    return None;
                }
                ids
            }
            None => vec![],
        };
        Some(Self { core: nums, pre })
    }
}

fn cmp_ident(a: &str, b: &str) -> CmpOrdering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(x), Ok(y)) => x.cmp(&y),
        (Ok(_), Err(_)) => CmpOrdering::Less,
        (Err(_), Ok(_)) => CmpOrdering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.core.cmp(&other.core).then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => CmpOrdering::Equal,
            (true, false) => CmpOrdering::Greater,
            (false, true) => CmpOrdering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(&other.pre) {
                    let c = cmp_ident(a, b);
                    if c != CmpOrdering::Equal {
                        return c;
                    }
                }
                self.pre.len().cmp(&other.pre.len())
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.core[0], self.core[1], self.core[2])?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    pub page: String,
    pub installer: Asset,
    pub sums: Asset,
}

pub fn installer_name(version: &Version) -> String {
    format!("DwarpalSetup-{version}.exe")
}

pub fn valid_repo(slug: &str) -> bool {
    let ok = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    match slug.split_once('/') {
        Some((owner, name)) => ok(owner) && ok(name) && name != "." && name != "..",
        None => false,
    }
}

pub fn repo() -> Option<&'static str> {
    REPO.map(str::trim).filter(|s| valid_repo(s))
}

fn download_prefix(repo: &str) -> String {
    format!("https://github.com/{repo}/releases/download/")
}

fn asset(list: &[Value], name: &str, repo: &str) -> Result<Asset> {
    let a = list
        .iter()
        .find(|a| a["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name)))
        .with_context(|| format!("the release has no {name}"))?;
    let url = a["browser_download_url"].as_str().unwrap_or_default().to_string();
    if !url.to_ascii_lowercase().starts_with(&download_prefix(repo).to_ascii_lowercase()) {
        bail!("the download link for {name} does not point to the {repo} releases on GitHub");
    }
    Ok(Asset { name: name.to_string(), url, size: a["size"].as_u64().unwrap_or(0) })
}

pub fn parse_release(v: &Value, repo: &str) -> Result<Release> {
    if v["draft"].as_bool() == Some(true) || v["prerelease"].as_bool() == Some(true) {
        bail!("the latest release is a draft or pre-release");
    }
    let tag = v["tag_name"].as_str().context("the release has no version tag")?;
    let version = Version::parse(tag).with_context(|| format!("`{tag}` is not a version number"))?;
    let list = v["assets"].as_array().map(Vec::as_slice).unwrap_or_default();
    let installer = asset(list, &installer_name(&version), repo)?;
    let sums = asset(list, SUMS, repo)?;
    let page = v["html_url"].as_str().unwrap_or_default().to_string();
    Ok(Release { version, page, installer, sums })
}

pub fn parse_sums(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.trim().trim_start_matches('\u{feff}');
        let (hash, rest) = line.split_once(char::is_whitespace)?;
        let file = rest.trim().trim_start_matches('*').trim();
        let file = file.rsplit(['/', '\\']).next().unwrap_or(file);
        (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && file.eq_ignore_ascii_case(name))
            .then(|| hash.to_ascii_lowercase())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer {
    Unsigned,
    Trusted(String),
    Invalid(i32),
}

pub fn signature_policy(current: &Signer, update: &Signer) -> Result<Option<String>> {
    match (current, update) {
        (Signer::Trusted(mine), Signer::Trusted(theirs)) if mine == theirs => Ok(None),
        (Signer::Trusted(mine), Signer::Trusted(theirs)) => {
            bail!("the update is signed by \"{theirs}\", not by \"{mine}\" like this copy of Dwarpal, so it was not installed")
        }
        (Signer::Trusted(_), Signer::Unsigned) => bail!("the update is not digitally signed, so it was not installed"),
        (_, Signer::Invalid(code)) => {
            bail!("the update's digital signature is not valid (error 0x{:08X}), so it was not installed", *code as u32)
        }
        (Signer::Invalid(code), _) => bail!(
            "Windows could not verify this copy of Dwarpal's own signature (error 0x{:08X}), so the update can't be checked safely. Try again later.",
            *code as u32
        ),
        (Signer::Unsigned, Signer::Unsigned) => {
            Ok(Some("this is an unsigned build and so is the update; only the checksum was verified".into()))
        }
        (Signer::Unsigned, Signer::Trusted(s)) => {
            Ok(Some(format!("this is an unsigned build; the update is signed by \"{s}\" and its checksum matched")))
        }
    }
}

unsafe fn signer_subject(state: HANDLE) -> Option<String> {
    let prov = WTHelperProvDataFromStateData(state);
    if prov.is_null() {
        return None;
    }
    let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
    if sgnr.is_null() {
        return None;
    }
    let cert = WTHelperGetProvCertFromChain(sgnr, 0);
    if cert.is_null() || (*cert).pCert.is_null() || (*(*cert).pCert).pCertInfo.is_null() {
        return None;
    }
    let name = &(*(*(*cert).pCert).pCertInfo).Subject;
    let len = CertNameToStrW(X509_ASN_ENCODING, name, CERT_X500_NAME_STR, std::ptr::null_mut(), 0);
    if len <= 1 {
        return None;
    }
    let mut buf = vec![0u16; len as usize];
    let len = CertNameToStrW(X509_ASN_ENCODING, name, CERT_X500_NAME_STR, buf.as_mut_ptr(), len);
    Some(String::from_utf16_lossy(&buf[..len.saturating_sub(1) as usize]))
}

pub fn signer(path: &Path, file: Option<&File>) -> Signer {
    let path_w = wide(&path.display().to_string());
    unsafe {
        let mut info: WINTRUST_FILE_INFO = std::mem::zeroed();
        info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        info.pcwszFilePath = path_w.as_ptr();
        info.hFile = file.map(|f| f.as_raw_handle() as HANDLE).unwrap_or(std::ptr::null_mut());
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut info;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let rc = WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut WINTRUST_DATA as *mut _);
        let result = match rc {
            0 => match signer_subject(data.hWVTStateData) {
                Some(s) => Signer::Trusted(s),
                None => Signer::Invalid(rc),
            },
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => Signer::Unsigned,
            other => Signer::Invalid(other),
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut WINTRUST_DATA as *mut _);
        result
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Idle,
    Downloading,
    Verifying,
    Launching,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Downloading => "downloading",
            Phase::Verifying => "verifying",
            Phase::Launching => "launching",
        }
    }
}

#[derive(Debug, Default)]
pub struct Updates {
    checking: bool,
    latest: Option<Release>,
    error: Option<String>,
    phase: Phase,
    progress: u8,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn local_time(secs: u64) -> Option<String> {
    if secs == 0 {
        return None;
    }
    let t = chrono::DateTime::from_timestamp(secs as i64, 0)?;
    Some(t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
}

fn current_version() -> Version {
    Version::parse(CURRENT).unwrap_or(Version { core: [0, 0, 0], pre: vec![] })
}

fn newer(r: &Release) -> bool {
    r.version > current_version()
}

pub fn status(shared: &Shared) -> Value {
    let ui = shared.ui_state();
    let remembered = Version::parse(&ui.update_notified).filter(|v| *v > current_version());
    let u = shared.updates.lock();
    let (checking, latest, available, page, error, phase, progress) = match &u {
        Ok(u) => (
            u.checking,
            u.latest.as_ref().map(|r| r.version.to_string()).or_else(|| remembered.as_ref().map(|v| v.to_string())),
            u.latest.as_ref().map(newer).unwrap_or(remembered.is_some()),
            u.latest.as_ref().map(|r| r.page.clone()).unwrap_or_default(),
            u.error.clone(),
            u.phase,
            u.progress,
        ),
        Err(_) => (false, None, false, String::new(), None, Phase::Idle, 0),
    };
    json!({
        "configured": repo().is_some(),
        "repo": repo(),
        "current": CURRENT,
        "auto": ui.auto_update(),
        "checking": checking,
        "checked": local_time(ui.update_checked_at),
        "latest": latest,
        "available": available,
        "page": page,
        "error": error,
        "phase": phase.name(),
        "progress": progress,
    })
}

fn push(shared: &Shared) {
    shared.push(json!({ "type": "update", "data": status(shared) }));
}

fn agent(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(timeout)
        .user_agent(USER_AGENT)
        .redirects(5)
        .build()
}

fn http_error(e: ureq::Error, what: &str) -> anyhow::Error {
    match e {
        ureq::Error::Status(404, _) => anyhow::anyhow!("{}", t("update.no_release")),
        ureq::Error::Status(403 | 429, _) => anyhow::anyhow!("{}", t("update.rate_limited")),
        ureq::Error::Status(code, _) => {
            anyhow::anyhow!("{}", tf("update.http", &[("code", &code.to_string()), ("what", t(what))]))
        }
        ureq::Error::Transport(e) => {
            anyhow::anyhow!("{}", tf("update.offline", &[("what", t(what)), ("error", &e.to_string())]))
        }
    }
}

fn fetch_latest(repo: &str) -> Result<Release> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let resp = agent(Duration::from_secs(30))
        .get(&url)
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", "2022-11-28")
        .call()
        .map_err(|e| http_error(e, "update.what.check"))?;
    let text = resp.into_string().context("reading GitHub's answer")?;
    let v: Value = serde_json::from_str(&text).context("GitHub's answer was not valid JSON")?;
    parse_release(&v, repo)
}

pub fn check(shared: &Arc<Shared>, manual: bool) -> Result<Value> {
    let Some(repo) = repo() else { bail!("{}", t("update.no_source")) };
    {
        let mut u = shared.updates.lock().map_err(|_| anyhow::anyhow!("update state is unavailable"))?;
        if u.checking {
            drop(u);
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(60) {
                thread::sleep(Duration::from_millis(250));
                if shared.updates.lock().map(|u| !u.checking).unwrap_or(true) {
                    break;
                }
            }
            return Ok(status(shared));
        }
        u.checking = true;
        u.error = None;
    }
    push(shared);
    let result = fetch_latest(repo);
    let found = result.as_ref().ok().filter(|r| newer(r)).map(|r| r.version.to_string());
    if let Ok(mut u) = shared.updates.lock() {
        u.checking = false;
        match &result {
            Ok(r) => u.latest = Some(r.clone()),
            Err(e) => u.error = Some(format!("{e:#}")),
        }
    }
    let mut notify = None;
    shared.edit_ui_state(|st| {
        if result.is_ok() {
            st.update_checked_at = unix_now();
        }
        if let Some(v) = &found {
            if &st.update_notified != v {
                st.update_notified = v.clone();
                notify = Some(v.clone());
            }
        }
    });
    if let Some(v) = notify {
        if !manual || !shared.window_open.load(Ordering::SeqCst) {
            shared.send(AppEvent::NotifyRoute {
                title: tf("update.available", &[("version", &v)]),
                body: t("update.available.body").into(),
                route: "settings".into(),
            });
        }
    }
    push(shared);
    match result {
        Err(e) if manual => Err(e),
        Err(e) => {
            log::warn!("update check failed: {e:#}");
            Ok(status(shared))
        }
        Ok(_) => Ok(status(shared)),
    }
}

pub fn set_auto(shared: &Arc<Shared>, on: bool) -> Value {
    shared.edit_ui_state(|st| st.auto_update = Some(on));
    status(shared)
}

pub fn start(shared: Arc<Shared>, delay: Duration) {
    if repo().is_none() {
        return;
    }
    thread::spawn(move || {
        thread::sleep(delay);
        loop {
            let ui = shared.ui_state();
            let gaming = shared.state.lock().map(|s| s.gaming).unwrap_or(false);
            let due = unix_now().saturating_sub(ui.update_checked_at) >= DAY;
            if ui.auto_update() && due && !gaming {
                let _ = check(&shared, false);
            }
            thread::sleep(Duration::from_secs(30 * 60));
        }
    });
}

fn set_phase(shared: &Shared, phase: Phase, progress: u8) {
    if let Ok(mut u) = shared.updates.lock() {
        u.phase = phase;
        u.progress = progress;
    }
    push(shared);
}

fn download_sums(asset: &Asset) -> Result<String> {
    let resp =
        agent(Duration::from_secs(60)).get(&asset.url).call().map_err(|e| http_error(e, "update.what.download"))?;
    let mut text = String::new();
    resp.into_reader().take(MAX_SUMS).read_to_string(&mut text).context("reading SHA256SUMS.txt")?;
    Ok(text)
}

fn download_installer(shared: &Shared, asset: &Asset, dest: &Path) -> Result<()> {
    if asset.size > MAX_INSTALLER {
        bail!("the installer is unexpectedly large ({} bytes)", asset.size);
    }
    let resp =
        agent(Duration::from_secs(120)).get(&asset.url).call().map_err(|e| http_error(e, "update.what.download"))?;
    let total = resp.header("Content-Length").and_then(|v| v.parse::<u64>().ok()).unwrap_or(asset.size);
    let mut reader = resp.into_reader().take(MAX_INSTALLER + 1);
    let part = dest.with_extension("part");
    let mut out = File::create(&part).with_context(|| format!("creating {}", part.display()))?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    let mut shown = 0u8;
    loop {
        let n = reader.read(&mut buf).context("downloading the update")?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        done += n as u64;
        if done > MAX_INSTALLER {
            bail!("the download is larger than any Dwarpal installer should be");
        }
        let pct = (done * 100).checked_div(total).unwrap_or(0).min(100) as u8;
        if pct != shown {
            shown = pct;
            set_phase(shared, Phase::Downloading, pct);
        }
    }
    out.sync_all()?;
    drop(out);
    if asset.size > 0 && done != asset.size {
        let _ = fs::remove_file(&part);
        bail!("the download was incomplete ({done} of {} bytes)", asset.size);
    }
    fs::rename(&part, dest).with_context(|| format!("saving {}", dest.display()))?;
    Ok(())
}

fn sha256_of(file: &mut File) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn launch_elevated(exe: &Path, owner: isize) -> Result<()> {
    let verb = wide("runas");
    let file = wide(&exe.display().to_string());
    let params = wide("--update");
    let dir = exe.parent().map(|p| wide(&p.display().to_string()));
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        info.hwnd = owner as HWND;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.lpDirectory = dir.as_ref().map(|d| d.as_ptr()).unwrap_or(std::ptr::null());
        info.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut info) == 0 {
            if GetLastError() == ERROR_CANCELLED {
                bail!("{}", t("elevate.cancelled"));
            }
            bail!("could not start the installer (error {})", GetLastError());
        }
        if !info.hProcess.is_null() {
            CloseHandle(info.hProcess);
        }
    }
    Ok(())
}

fn update_dir() -> PathBuf {
    std::env::temp_dir().join("DwarpalUpdate")
}

fn install_inner(shared: &Arc<Shared>) -> Result<Value> {
    if repo().is_none() {
        bail!("{}", t("update.no_source"));
    }
    let mut release = shared.updates.lock().ok().and_then(|u| u.latest.clone());
    if release.is_none() {
        check(shared, true)?;
        release = shared.updates.lock().ok().and_then(|u| u.latest.clone());
    }
    let release = release.context("no release information is available")?;
    if !newer(&release) {
        bail!("{}", tf("update.newest", &[("version", CURRENT)]));
    }
    set_phase(shared, Phase::Downloading, 0);
    let sums = download_sums(&release.sums)?;
    let expected = parse_sums(&sums, &release.installer.name)
        .with_context(|| format!("SHA256SUMS.txt has no checksum for {}", release.installer.name))?;
    let dir = update_dir();
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let dest = dir.join(&release.installer.name);
    download_installer(shared, &release.installer, &dest)?;
    set_phase(shared, Phase::Verifying, 100);
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&dest)
        .with_context(|| format!("opening {}", dest.display()))?;
    let actual = sha256_of(&mut file)?;
    if actual != expected {
        drop(file);
        let _ = fs::remove_file(&dest);
        bail!("{}", t("update.checksum"));
    }
    let me = std::env::current_exe().context("finding the running app")?;
    let current = signer(&me, None);
    let update = signer(&dest, Some(&file));
    if let Some(warning) = signature_policy(&current, &update)? {
        log::warn!("{warning}");
    }
    set_phase(shared, Phase::Launching, 100);
    let owner = shared.hwnd.load(Ordering::SeqCst);
    let launched = launch_elevated(&dest, owner);
    drop(file);
    launched?;
    let s = Arc::clone(shared);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(900));
        s.send(AppEvent::Exit);
    });
    Ok(json!({ "version": release.version.to_string(), "signed": matches!(update, Signer::Trusted(_)) }))
}

pub fn install(shared: &Arc<Shared>) -> Result<Value> {
    {
        let u = shared.updates.lock().map_err(|_| anyhow::anyhow!("update state is unavailable"))?;
        if u.phase != Phase::Idle {
            bail!("{}", t("update.busy"));
        }
    }
    let result = install_inner(shared);
    if let Err(e) = &result {
        if let Ok(mut u) = shared.updates.lock() {
            u.phase = Phase::Idle;
            u.progress = 0;
            u.error = Some(format!("{e:#}"));
        }
        push(shared);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn parses_versions() {
        assert_eq!(v("v1.2.3").to_string(), "1.2.3");
        assert_eq!(v(" 0.10.0+build.7 ").to_string(), "0.10.0");
        assert_eq!(v("1.0.0-rc.1").to_string(), "1.0.0-rc.1");
        for bad in ["", "1.2", "1.2.3.4", "1.x.3", "v", "1.2.3-", "1.2.3-a..b", "1..3", "-1.2.3"] {
            assert!(Version::parse(bad).is_none(), "{bad} should not parse");
        }
    }

    #[test]
    fn compares_versions() {
        assert!(v("0.3.1") > v("0.3.0"));
        assert!(v("0.10.0") > v("0.9.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        assert!(v("1.0.0") > v("1.0.0-rc.1"));
        assert!(v("1.0.0-rc.2") > v("1.0.0-rc.1"));
        assert!(v("1.0.0-rc.10") > v("1.0.0-rc.9"));
        assert!(v("1.0.0-beta") > v("1.0.0-alpha"));
        assert!(v("1.0.0-alpha.1") > v("1.0.0-alpha"));
        assert!(v("1.0.0-alpha.beta") > v("1.0.0-alpha.1"));
        assert_eq!(v("v2.0.0").cmp(&v("2.0.0+meta")), CmpOrdering::Equal);
        assert!(current_version() >= v("0.0.1"));
    }

    #[test]
    fn checks_repo_slugs() {
        assert!(valid_repo("owner/dwarpal"));
        assert!(valid_repo("my-org/Dwarpal_app.v2"));
        for bad in ["", "owner", "owner/", "/repo", "a/b/c", "owner/..", "own er/repo", "owner/repo?x=1"] {
            assert!(!valid_repo(bad), "{bad} should be rejected");
        }
    }

    fn release_json(tag: &str, installer_url: &str) -> Value {
        json!({
            "tag_name": tag,
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/owner/dwarpal/releases/tag/v0.4.0",
            "assets": [
                { "name": "SHA256SUMS.txt", "size": 120,
                  "browser_download_url": "https://github.com/owner/dwarpal/releases/download/v0.4.0/SHA256SUMS.txt" },
                { "name": "DwarpalSetup-0.4.0.exe", "size": 9000000, "browser_download_url": installer_url },
                { "name": "notes.txt", "size": 3, "browser_download_url": "https://example.com/notes.txt" }
            ]
        })
    }

    #[test]
    fn parses_a_release() {
        let url = "https://github.com/owner/dwarpal/releases/download/v0.4.0/DwarpalSetup-0.4.0.exe";
        let r = parse_release(&release_json("v0.4.0", url), "owner/dwarpal").unwrap();
        assert_eq!(r.version, v("0.4.0"));
        assert_eq!(r.installer.name, "DwarpalSetup-0.4.0.exe");
        assert_eq!(r.installer.url, url);
        assert_eq!(r.installer.size, 9_000_000);
        assert_eq!(r.sums.name, "SHA256SUMS.txt");
        assert!(r.page.ends_with("/v0.4.0"));
    }

    #[test]
    fn rejects_bad_releases() {
        let good = "https://github.com/owner/dwarpal/releases/download/v0.4.0/DwarpalSetup-0.4.0.exe";
        assert!(parse_release(&release_json("v0.4.0", "https://evil.example/DwarpalSetup-0.4.0.exe"), "owner/dwarpal")
            .is_err());
        assert!(parse_release(&release_json("v0.4.0", good), "other/dwarpal").is_err());
        assert!(parse_release(&release_json("v0.5.0", good), "owner/dwarpal").is_err());
        assert!(parse_release(&release_json("latest", good), "owner/dwarpal").is_err());
        let mut pre = release_json("v0.4.0", good);
        pre["prerelease"] = json!(true);
        assert!(parse_release(&pre, "owner/dwarpal").is_err());
        let mut none = release_json("v0.4.0", good);
        none["assets"] = json!([]);
        assert!(parse_release(&none, "owner/dwarpal").is_err());
    }

    #[test]
    fn parses_checksum_files() {
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        let text = format!(
            "\u{feff}{a}  dwarpal.exe\r\n{b} *DwarpalSetup-0.4.0.exe\r\n\nnot a line\n{}  dist/other.exe\n",
            "c".repeat(64)
        );
        assert_eq!(parse_sums(&text, "DwarpalSetup-0.4.0.exe"), Some("b".repeat(64)));
        assert_eq!(parse_sums(&text, "dwarpal.exe"), Some(a.clone()));
        assert_eq!(parse_sums(&text, "other.exe"), Some("c".repeat(64)));
        assert_eq!(parse_sums(&text, "missing.exe"), None);
        assert_eq!(parse_sums(&format!("{}  x.exe", "z".repeat(64)), "x.exe"), None);
        assert_eq!(parse_sums(&format!("{}  x.exe", "a".repeat(63)), "x.exe"), None);
    }

    #[test]
    fn applies_the_signature_policy() {
        let me = Signer::Trusted("CN=Dwarpal".into());
        assert_eq!(signature_policy(&me, &Signer::Trusted("CN=Dwarpal".into())).unwrap(), None);
        assert!(signature_policy(&me, &Signer::Trusted("CN=Someone else".into())).is_err());
        assert!(signature_policy(&me, &Signer::Unsigned).is_err());
        assert!(signature_policy(&me, &Signer::Invalid(1)).is_err());
        assert!(signature_policy(&Signer::Unsigned, &Signer::Unsigned).unwrap().is_some());
        assert!(signature_policy(&Signer::Unsigned, &Signer::Trusted("CN=X".into())).unwrap().is_some());
        assert!(signature_policy(&Signer::Unsigned, &Signer::Invalid(5)).is_err());
        assert!(signature_policy(&Signer::Invalid(5), &Signer::Unsigned).is_err());
    }

    #[test]
    fn treats_plain_files_as_unsigned() {
        let dir = std::env::temp_dir().join(format!("dwarpal-sigtest-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let plain = dir.join("plain.txt");
        fs::write(&plain, b"hello").unwrap();
        assert_eq!(signer(&plain, None), Signer::Unsigned);
        let _ = fs::remove_dir_all(&dir);
    }
}
