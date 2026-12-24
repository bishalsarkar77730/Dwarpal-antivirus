use super::link::{Keeper, Link, Patience};
use super::COMMAND;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use windows_sys::core::HRESULT;
use windows_sys::Win32::Foundation::{
    LocalFree, SetHandleInformation, ERROR_IO_PENDING, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, FreeSid, GetSecurityDescriptorDacl, SetTokenInformation, TokenDefaultDacl,
    TokenIntegrityLevel, ACL, DISABLE_MAX_PRIVILEGE, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    GetErrorMode, SetErrorMode, SEM_FAILCRITICALERRORS, THREAD_ERROR_MODE,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
    JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
    JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateProcessAsUserW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    GetProcessTimes, InitializeProcThreadAttributeList, OpenProcessToken, UpdateProcThreadAttribute,
    WaitForMultipleObjects, WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS,
    EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    STARTUPINFOEXW,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const TOKEN_ALL: u32 = 0x000f_01ff;
const CONTAINER_NAME: &str = "Dwarpal.ScanWorker";
const PIPE_BUFFER: u32 = 64 * 1024;
const SLICE: Duration = Duration::from_millis(100);
const DRAIN: u32 = 500;
const OPT_OUT_OF_ALL_PACKAGES: u32 = 1;
const NO_CHILD_PROCESSES: u32 = 1;
const LOW_INTEGRITY: &str = "S-1-16-4096";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const RESTRICTING: &[&str] = &["S-1-1-0", "S-1-5-32-545", "S-1-5-12"];
const OWN_PIPE_ONLY: &str = "D:P(A;;GA;;;OW)(A;;GA;;;SY)";
const SE_GROUP_INTEGRITY: u32 = 0x20;

const NO_DATA_EXECUTION: u64 = 0x1;
const RELOCATE_IMAGES: u64 = 1 << 8;
const HEAP_TERMINATE: u64 = 1 << 12;
const BOTTOM_UP_ASLR: u64 = 1 << 16;
const HIGH_ENTROPY_ASLR: u64 = 1 << 20;
const STRICT_HANDLES: u64 = 1 << 24;
const NO_WIN32K: u64 = 1 << 28;
const NO_EXTENSION_POINTS: u64 = 1 << 32;
const NO_DYNAMIC_CODE: u64 = 1 << 36;
const MICROSOFT_DLLS_ONLY: u64 = 1 << 44;
const NO_FONTS: u64 = 1 << 48;
const NO_REMOTE_IMAGES: u64 = 1 << 52;
const NO_LOW_LABEL_IMAGES: u64 = 1 << 56;
const PREFER_SYSTEM32: u64 = 1 << 60;

const BASIC_MITIGATIONS: u64 = NO_DATA_EXECUTION
    | RELOCATE_IMAGES
    | HEAP_TERMINATE
    | BOTTOM_UP_ASLR
    | HIGH_ENTROPY_ASLR
    | STRICT_HANDLES
    | NO_EXTENSION_POINTS
    | NO_DYNAMIC_CODE
    | NO_REMOTE_IMAGES
    | NO_LOW_LABEL_IMAGES
    | PREFER_SYSTEM32;
const STRICT_MITIGATIONS: u64 = BASIC_MITIGATIONS | NO_WIN32K | NO_FONTS | MICROSOFT_DLLS_ONLY;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cage {
    Strict,
    Container,
    Restricted,
}

pub const CAGES: &[Cage] = &[Cage::Strict, Cage::Container, Cage::Restricted];

impl Cage {
    pub fn reduced(self) -> bool {
        self != Cage::Strict
    }

    fn contained(self) -> bool {
        self != Cage::Restricted
    }

    fn mitigations(self) -> u64 {
        if self == Cage::Strict {
            STRICT_MITIGATIONS
        } else {
            BASIC_MITIGATIONS
        }
    }
}

static ERROR_MODE: Mutex<()> = Mutex::new(());

struct Quiet {
    before: THREAD_ERROR_MODE,
    _turn: MutexGuard<'static, ()>,
}

impl Quiet {
    fn start() -> Self {
        let turn = ERROR_MODE.lock().unwrap_or_else(|e| e.into_inner());
        let before = unsafe { GetErrorMode() };
        unsafe { SetErrorMode(before | SEM_FAILCRITICALERRORS) };
        Self { before, _turn: turn }
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        unsafe { SetErrorMode(self.before) };
    }
}

fn last(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn owned(handle: HANDLE, what: &str) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(last(what));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle as _) })
}

fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0 as _) };
    }
}

fn sid(text: &str) -> io::Result<Local> {
    let mut out: PSID = ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut out) } == 0 {
        return Err(last("reading a security identifier"));
    }
    Ok(Local(out as _))
}

fn descriptor(sddl: &str) -> io::Result<Local> {
    let mut out: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl).as_ptr(),
            SDDL_REVISION_1,
            &mut out,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last("reading a security descriptor"));
    }
    Ok(Local(out as _))
}

struct ContainerSid(PSID);

impl ContainerSid {
    fn derive() -> io::Result<Self> {
        let mut out: PSID = ptr::null_mut();
        let hr: HRESULT = unsafe { DeriveAppContainerSidFromAppContainerName(wide(CONTAINER_NAME).as_ptr(), &mut out) };
        if hr != 0 || out.is_null() {
            return Err(io::Error::other(format!("naming the app container: 0x{hr:08x}")));
        }
        Ok(Self(out))
    }
}

impl Drop for ContainerSid {
    fn drop(&mut self) {
        unsafe { FreeSid(self.0) };
    }
}

type CreateLowBoxToken = unsafe extern "system" fn(
    *mut HANDLE,
    HANDLE,
    u32,
    *const ObjectAttributes,
    PSID,
    u32,
    *const SID_AND_ATTRIBUTES,
    u32,
    *const HANDLE,
) -> i32;

fn low_box_api() -> io::Result<CreateLowBoxToken> {
    unsafe {
        let ntdll = GetModuleHandleW(wide("ntdll.dll").as_ptr());
        let found = if ntdll.is_null() { None } else { GetProcAddress(ntdll, c"NtCreateLowBoxToken".as_ptr() as _) };
        let found = found.ok_or_else(|| last("finding the app container support in Windows"))?;
        Ok(std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateLowBoxToken>(found))
    }
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: HANDLE,
    name: *const c_void,
    attributes: u32,
    descriptor: *const c_void,
    quality: *const c_void,
}

fn boxed_token(token: &OwnedHandle) -> io::Result<OwnedHandle> {
    let package = ContainerSid::derive()?;
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root: ptr::null_mut(),
        name: ptr::null(),
        attributes: 0,
        descriptor: ptr::null(),
        quality: ptr::null(),
    };
    let create = low_box_api()?;
    let mut out: HANDLE = ptr::null_mut();
    let status =
        unsafe { create(&mut out, raw(token), TOKEN_ALL, &attributes, package.0, 0, ptr::null(), 0, ptr::null()) };
    if status < 0 {
        return Err(io::Error::other(format!("creating an app container token: 0x{status:08x}")));
    }
    owned(out, "creating an app container token")
}

fn limited_token(cage: Cage) -> io::Result<OwnedHandle> {
    let mut mine: HANDLE = ptr::null_mut();
    let access = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut mine) } == 0 {
        return Err(last("opening the process token"));
    }
    let mine = owned(mine, "opening the process token")?;
    let admins = sid(ADMINISTRATORS)?;
    let deny = [SID_AND_ATTRIBUTES { Sid: admins.0 as _, Attributes: 0 }];
    let allowed: Vec<Local> =
        if cage.contained() { Vec::new() } else { RESTRICTING.iter().map(|s| sid(s)).collect::<io::Result<_>>()? };
    let restrict: Vec<SID_AND_ATTRIBUTES> =
        allowed.iter().map(|s| SID_AND_ATTRIBUTES { Sid: s.0 as _, Attributes: 0 }).collect();
    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe {
        CreateRestrictedToken(
            raw(&mine),
            DISABLE_MAX_PRIVILEGE,
            deny.len() as u32,
            deny.as_ptr(),
            0,
            ptr::null(),
            restrict.len() as u32,
            if restrict.is_empty() { ptr::null() } else { restrict.as_ptr() },
            &mut token,
        )
    };
    if ok == 0 {
        return Err(last("creating a restricted token"));
    }
    let token = owned(token, "creating a restricted token")?;
    if cage.contained() {
        return boxed_token(&token);
    }
    lower(&token)?;
    Ok(token)
}

fn lower(token: &OwnedHandle) -> io::Result<()> {
    let low = sid(LOW_INTEGRITY)?;
    let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: low.0 as _, Attributes: SE_GROUP_INTEGRITY } };
    let sd = descriptor("D:(A;;GA;;;SY)(A;;GA;;;OW)(A;;GA;;;RC)")?;
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = ptr::null_mut();
    unsafe {
        if GetSecurityDescriptorDacl(sd.0 as _, &mut present, &mut dacl, &mut defaulted) == 0 {
            return Err(last("reading a security descriptor"));
        }
        let default = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
        let size = std::mem::size_of::<TOKEN_DEFAULT_DACL>() as u32;
        if SetTokenInformation(raw(token), TokenDefaultDacl, &default as *const _ as _, size) == 0 {
            return Err(last("setting the token permissions"));
        }
        let size = std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32;
        if SetTokenInformation(raw(token), TokenIntegrityLevel, &label as *const _ as _, size) == 0 {
            return Err(last("lowering the token integrity"));
        }
    }
    Ok(())
}

fn job(memory: u64) -> io::Result<OwnedHandle> {
    let job = owned(unsafe { CreateJobObjectW(ptr::null(), ptr::null()) }, "creating a job")?;
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = memory as usize;
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };
    unsafe {
        if SetInformationJobObject(
            raw(&job),
            JobObjectExtendedLimitInformation,
            &limits as *const _ as _,
            std::mem::size_of_val(&limits) as u32,
        ) == 0
            || SetInformationJobObject(
                raw(&job),
                JobObjectBasicUIRestrictions,
                &ui as *const _ as _,
                std::mem::size_of_val(&ui) as u32,
            ) == 0
        {
            return Err(last("limiting the job"));
        }
    }
    Ok(job)
}

fn pipe_name() -> io::Result<Vec<u16>> {
    let mut bytes = [0u8; 16];
    let rc = unsafe {
        BCryptGenRandom(ptr::null_mut(), bytes.as_mut_ptr(), bytes.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
    };
    if rc != 0 {
        return Err(io::Error::other(format!("no random numbers: 0x{rc:08x}")));
    }
    Ok(wide(&format!(r"\\.\pipe\dwarpal-scan-{}-{}", std::process::id(), hex::encode(bytes))))
}

fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let name = pipe_name()?;
    let sd = descriptor(OWN_PIPE_ONLY)?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let server = owned(
        unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &attrs,
            )
        },
        "creating a pipe",
    )?;
    let client = owned(
        unsafe {
            CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, ptr::null(), OPEN_EXISTING, 0, ptr::null_mut())
        },
        "opening a pipe",
    )?;
    Ok((server, client))
}

struct Attributes {
    list: Vec<usize>,
}

impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut size) };
        let mut this = Self { list: vec![0usize; size.div_ceil(std::mem::size_of::<usize>()).max(1)] };
        if unsafe { InitializeProcThreadAttributeList(this.ptr(), count, 0, &mut size) } == 0 {
            this.list.clear();
            return Err(last("preparing the process attributes"));
        }
        Ok(this)
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.list.as_mut_ptr() as _
    }

    fn set<T>(&mut self, id: u32, value: &[T]) -> io::Result<()> {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.ptr(),
                0,
                id as usize,
                value.as_ptr() as _,
                std::mem::size_of_val(value),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(last("setting a process attribute"));
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        if !self.list.is_empty() {
            unsafe { DeleteProcThreadAttributeList(self.ptr()) };
        }
    }
}

fn windows_dir() -> io::Result<String> {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(last("finding the Windows folder"));
    }
    Ok(String::from_utf16_lossy(&buf[..n]))
}

#[derive(Debug)]
pub struct Child {
    process: Arc<OwnedHandle>,
    job: OwnedHandle,
    pid: u32,
}

impl Keeper for Child {
    fn kill(&self) {
        unsafe { TerminateJobObject(raw(&self.job), 1) };
    }

    fn exit_code(&self) -> Option<u32> {
        let mut code = 0;
        unsafe {
            if WaitForSingleObject(raw(&self.process), DRAIN) != WAIT_OBJECT_0 {
                return None;
            }
            (GetExitCodeProcess(raw(&self.process), &mut code) != 0).then_some(code)
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }
}

pub fn spawn(exe: &Path, lanes: usize, memory: u64, cage: Cage) -> io::Result<(Child, Vec<PipeLink>)> {
    let job = job(memory)?;
    let token = limited_token(cage)?;
    let (mut servers, mut clients) = (Vec::with_capacity(lanes), Vec::with_capacity(lanes));
    for _ in 0..lanes {
        let (server, client) = pipe()?;
        servers.push(server);
        clients.push(client);
    }
    let handles: Vec<HANDLE> = clients.iter().map(raw).collect();
    let jobs = [raw(&job)];
    let mitigations = [cage.mitigations()];
    let mut attributes = Attributes::new(5)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigations)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &[NO_CHILD_PROCESSES])?;
    if cage == Cage::Strict {
        attributes.set(PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &[OPT_OUT_OF_ALL_PACKAGES])?;
    }
    let windows = windows_dir()?;
    let env: Vec<u16> = format!("SystemRoot={windows}\0windir={windows}\0\0").encode_utf16().collect();
    let cwd = wide(&format!(r"{windows}\System32"));
    let app: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut command: Vec<u16> = std::iter::once(b'"' as u16)
        .chain(exe.as_os_str().encode_wide())
        .chain(format!("\" {COMMAND}").encode_utf16())
        .chain(handles.iter().flat_map(|h| format!(" {:x}", *h as usize).encode_utf16().collect::<Vec<_>>()))
        .chain(std::iter::once(0))
        .collect();
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = attributes.ptr();
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    for h in &handles {
        unsafe { SetHandleInformation(*h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    }
    let quiet = Quiet::start();
    let ok = unsafe {
        CreateProcessAsUserW(
            raw(&token),
            app.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS,
            env.as_ptr() as _,
            cwd.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    let failed = (ok == 0).then(|| last("starting the scan process"));
    drop(quiet);
    drop(clients);
    if let Some(e) = failed {
        return Err(e);
    }
    let process = Arc::new(owned(info.hProcess, "starting the scan process")?);
    drop(owned(info.hThread, "starting the scan process")?);
    let child = Child { process, job, pid: info.dwProcessId };
    let links = servers
        .into_iter()
        .map(|pipe| PipeLink::new(pipe, Arc::clone(&child.process)))
        .collect::<io::Result<Vec<_>>>()?;
    Ok((child, links))
}

fn ticks(t: &FILETIME) -> u64 {
    (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
}

fn cpu_time(process: &OwnedHandle) -> Duration {
    let mut t: [FILETIME; 4] = unsafe { std::mem::zeroed() };
    let [created, exited, kernel, user] = &mut t;
    if unsafe { GetProcessTimes(raw(process), created, exited, kernel, user) } == 0 {
        return Duration::ZERO;
    }
    Duration::from_nanos((ticks(kernel) + ticks(user)).saturating_mul(100))
}

pub struct PipeLink {
    pipe: OwnedHandle,
    event: OwnedHandle,
    process: Arc<OwnedHandle>,
    patience: Patience,
    since: Instant,
    cpu: Option<Duration>,
}

impl std::fmt::Debug for PipeLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeLink").field("patience", &self.patience).finish_non_exhaustive()
    }
}

impl PipeLink {
    fn new(pipe: OwnedHandle, process: Arc<OwnedHandle>) -> io::Result<Self> {
        let event = owned(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) }, "creating an event")?;
        Ok(Self { pipe, event, process, patience: Patience::default(), since: Instant::now(), cpu: None })
    }

    fn worn_out(&mut self) -> bool {
        let waited = self.since.elapsed();
        let now = cpu_time(&self.process);
        let used = now.saturating_sub(*self.cpu.get_or_insert(now));
        waited >= self.patience.hard || (waited >= self.patience.soft && used >= self.patience.soft / 2)
    }

    fn settle(&mut self, started: i32, overlapped: &mut OVERLAPPED) -> io::Result<usize> {
        if started == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(e);
            }
        }
        let handles = [raw(&self.event), raw(&self.process)];
        let mut verdict = Ok(());
        loop {
            match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, SLICE.as_millis() as u32) } {
                WAIT_OBJECT_0 => break,
                WAIT_TIMEOUT => {
                    if super::stopping() {
                        verdict = Err(io::ErrorKind::Interrupted);
                    } else if self.worn_out() {
                        verdict = Err(io::ErrorKind::TimedOut);
                    } else {
                        continue;
                    }
                }
                _ => {
                    if unsafe { WaitForSingleObject(raw(&self.event), DRAIN) } == WAIT_OBJECT_0 {
                        break;
                    }
                    verdict = Err(io::ErrorKind::BrokenPipe);
                }
            }
            unsafe { CancelIoEx(raw(&self.pipe), overlapped) };
            break;
        }
        let mut moved = 0;
        let ok = unsafe { GetOverlappedResult(raw(&self.pipe), overlapped, &mut moved, 1) };
        if ok != 0 {
            return Ok(moved as usize);
        }
        let e = io::Error::last_os_error();
        match verdict {
            Err(io::ErrorKind::Interrupted) => Err(io::Error::other("stopping")),
            Err(kind) => Err(kind.into()),
            Ok(()) => Err(e),
        }
    }

    fn overlapped(&self) -> OVERLAPPED {
        let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
        o.hEvent = raw(&self.event);
        o
    }
}

impl Link for PipeLink {
    fn be_patient(&mut self, patience: Patience) {
        self.patience = patience;
        self.since = Instant::now();
        self.cpu = None;
    }
}

impl Read for PipeLink {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut o = self.overlapped();
        let len = buf.len().min(1 << 30) as u32;
        let started = unsafe { ReadFile(raw(&self.pipe), buf.as_mut_ptr(), len, ptr::null_mut(), &mut o) };
        self.settle(started, &mut o)
    }
}

impl Write for PipeLink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut o = self.overlapped();
        let len = buf.len().min(1 << 30) as u32;
        let started = unsafe { WriteFile(raw(&self.pipe), buf.as_ptr(), len, ptr::null_mut(), &mut o) };
        self.settle(started, &mut o)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn inherited(args: impl Iterator<Item = String>) -> Option<Vec<File>> {
    let handles: Option<Vec<usize>> =
        args.map(|a| usize::from_str_radix(&a, 16).ok().filter(|h| *h != 0 && *h != usize::MAX)).collect();
    let handles = handles.filter(|h| !h.is_empty() && h.len() <= 64)?;
    Some(handles.into_iter().map(|h| unsafe { File::from_raw_handle(h as _) }).collect())
}

pub fn quiet_crashes() {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
    };
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX) };
}
