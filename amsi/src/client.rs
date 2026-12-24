use crate::wire::{self, Answer};
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_SUCCESS, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{
    IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_DATA, OPEN_EXISTING,
    SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const DEADLINE_MS: u64 = 1500;
const BUSY_WAIT_MS: u64 = 100;
const MAX_FAILURES: u32 = 3;
const REST_MS: u64 = 30_000;

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn now() -> u64 {
    unsafe { GetTickCount64() }
}

#[derive(Debug, Default)]
pub struct Breaker {
    failures: AtomicU32,
    until: AtomicU64,
}

impl Breaker {
    pub const fn new() -> Self {
        Self { failures: AtomicU32::new(0), until: AtomicU64::new(0) }
    }

    fn open(&self) -> bool {
        self.until.load(Ordering::Relaxed) > now()
    }

    fn record(&self, slow: bool) {
        if !slow {
            self.failures.store(0, Ordering::Relaxed);
        } else if self.failures.fetch_add(1, Ordering::Relaxed) + 1 >= MAX_FAILURES {
            self.failures.store(0, Ordering::Relaxed);
            self.until.store(now() + REST_MS, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    Absent,
    Refused,
    Slow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    ServiceOnly,
    Anyone,
}

fn owned_by_windows(pipe: HANDLE) -> bool {
    let mut owner: PSID = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    unsafe {
        let rc = GetSecurityInfo(
            pipe,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        );
        if rc != ERROR_SUCCESS {
            return false;
        }
        let ok = !owner.is_null()
            && (IsWellKnownSid(owner, WinLocalSystemSid) != 0
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0);
        LocalFree(sd as _);
        ok
    }
}

fn connect(name: &str, trust: Trust, deadline: u64) -> Result<Owned, Failure> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let give_up = deadline.min(now() + BUSY_WAIT_MS);
    loop {
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | FILE_WRITE_DATA,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            let pipe = Owned(h);
            return if trust == Trust::Anyone || owned_by_windows(pipe.0) { Ok(pipe) } else { Err(Failure::Refused) };
        }
        if unsafe { GetLastError() } != ERROR_PIPE_BUSY {
            return Err(Failure::Absent);
        }
        let left = give_up.saturating_sub(now());
        if left == 0 {
            return Err(Failure::Slow);
        }
        unsafe { WaitNamedPipeW(wide.as_ptr(), left as u32) };
    }
}

fn finish(pipe: HANDLE, event: HANDLE, started: i32, op: &mut OVERLAPPED, deadline: u64) -> Result<usize, Failure> {
    let mut moved = 0u32;
    unsafe {
        if started == 0 && GetLastError() != ERROR_IO_PENDING {
            return Err(Failure::Refused);
        }
        let left = deadline.saturating_sub(now()).min(u64::from(u32::MAX - 1)) as u32;
        if WaitForSingleObject(event, left) != WAIT_OBJECT_0 {
            CancelIoEx(pipe, op);
            GetOverlappedResult(pipe, op, &mut moved, 1);
            return Err(Failure::Slow);
        }
        if GetOverlappedResult(pipe, op, &mut moved, 1) == 0 || moved == 0 {
            return Err(Failure::Refused);
        }
    }
    Ok(moved as usize)
}

fn exchange(pipe: HANDLE, request: &[u8], deadline: u64) -> Result<Answer, Failure> {
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(Failure::Refused);
    }
    let event = Owned(event);
    let mut sent = 0;
    while sent < request.len() {
        let mut op: OVERLAPPED = unsafe { std::mem::zeroed() };
        op.hEvent = event.0;
        let rest = &request[sent..];
        let rc = unsafe { WriteFile(pipe, rest.as_ptr(), rest.len() as u32, ptr::null_mut(), &mut op) };
        sent += finish(pipe, event.0, rc, &mut op, deadline)?;
    }
    let mut reply = [0u8; wire::REPLY];
    let mut got = 0;
    while got < reply.len() {
        let mut op: OVERLAPPED = unsafe { std::mem::zeroed() };
        op.hEvent = event.0;
        let rest = &mut reply[got..];
        let rc = unsafe { ReadFile(pipe, rest.as_mut_ptr(), rest.len() as u32, ptr::null_mut(), &mut op) };
        got += finish(pipe, event.0, rc, &mut op, deadline)?;
    }
    wire::parse_answer(&reply).ok_or(Failure::Refused)
}

pub fn ask(pipe: &str, trust: Trust, breaker: &Breaker, app: &str, name: &str, content: &[u8]) -> Option<Answer> {
    if content.is_empty() || breaker.open() {
        return None;
    }
    let deadline = now() + DEADLINE_MS;
    let result = connect(pipe, trust, deadline).and_then(|h| {
        let request = wire::encode(app, name, content);
        exchange(h.0, &request, deadline)
    });
    breaker.record(result == Err(Failure::Slow));
    result.ok()
}

pub(crate) unsafe fn slice<'a>(address: *const c_void, len: usize) -> &'a [u8] {
    if address.is_null() || len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(address as *const u8, len) }
    }
}
