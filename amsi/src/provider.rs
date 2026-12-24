use crate::client::{self, Breaker, Trust};
use crate::wire::{self, Answer};
use crate::{DISPLAY_NAME, PIPE_NAME};
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::core::{GUID, HRESULT, PWSTR};
use windows_sys::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_FAIL, E_NOINTERFACE, E_OUTOFMEMORY, E_POINTER, S_FALSE, S_OK,
};
use windows_sys::Win32::System::Com::CoTaskMemAlloc;

pub const CLSID: GUID = GUID::from_u128(0x5e1b1d0a_7c46_4d0e_9c55_3b0c6d1f7a42);
pub const IID_PROVIDER: GUID = GUID::from_u128(0xb2cabfe3_fe04_42b1_a5df_08d483d4d125);
pub const IID_FACTORY: GUID = GUID::from_u128(0x00000001_0000_0000_c000_000000000046);
pub const IID_UNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);

pub const RESULT_NOT_DETECTED: i32 = 1;
pub const RESULT_DETECTED: i32 = 32768;

const ATTR_APP_NAME: i32 = 0;
const ATTR_CONTENT_NAME: i32 = 1;
const ATTR_CONTENT_SIZE: i32 = 2;
const ATTR_CONTENT_ADDRESS: i32 = 3;
const NAME_BYTES: usize = 4096;

const TRUST: Trust = if cfg!(feature = "lab") { Trust::Anyone } else { Trust::ServiceOnly };

static LIVE: AtomicU32 = AtomicU32::new(0);
static BREAKER: Breaker = Breaker::new();

fn same(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn guarded(fallback: HRESULT, f: impl FnOnce() -> HRESULT) -> HRESULT {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

#[repr(C)]
#[derive(Debug)]
pub struct StreamVtbl {
    pub query: unsafe extern "system" fn(*mut Stream, *const GUID, *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(*mut Stream) -> u32,
    pub release: unsafe extern "system" fn(*mut Stream) -> u32,
    pub get_attribute: unsafe extern "system" fn(*mut Stream, i32, u32, *mut u8, *mut u32) -> HRESULT,
    pub read: unsafe extern "system" fn(*mut Stream, u64, u32, *mut u8, *mut u32) -> HRESULT,
}

#[repr(C)]
#[derive(Debug)]
pub struct Stream {
    pub vtbl: *const StreamVtbl,
}

#[repr(C)]
#[derive(Debug)]
pub struct ProviderVtbl {
    pub query: unsafe extern "system" fn(*mut Provider, *const GUID, *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(*mut Provider) -> u32,
    pub release: unsafe extern "system" fn(*mut Provider) -> u32,
    pub scan: unsafe extern "system" fn(*mut Provider, *mut Stream, *mut i32) -> HRESULT,
    pub close_session: unsafe extern "system" fn(*mut Provider, u64),
    pub display_name: unsafe extern "system" fn(*mut Provider, *mut PWSTR) -> HRESULT,
}

#[repr(C)]
#[derive(Debug)]
pub struct Provider {
    pub vtbl: *const ProviderVtbl,
    refs: AtomicU32,
}

#[repr(C)]
#[derive(Debug)]
pub struct FactoryVtbl {
    pub query: unsafe extern "system" fn(*mut Factory, *const GUID, *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(*mut Factory) -> u32,
    pub release: unsafe extern "system" fn(*mut Factory) -> u32,
    pub create: unsafe extern "system" fn(*mut Factory, *mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    pub lock: unsafe extern "system" fn(*mut Factory, i32) -> HRESULT,
}

#[repr(C)]
#[derive(Debug)]
pub struct Factory {
    pub vtbl: *const FactoryVtbl,
}

unsafe impl Sync for Factory {}

static PROVIDER_VTBL: ProviderVtbl = ProviderVtbl {
    query: provider_query,
    add_ref: provider_add_ref,
    release: provider_release,
    scan: provider_scan,
    close_session: provider_close_session,
    display_name: provider_display_name,
};

static FACTORY_VTBL: FactoryVtbl = FactoryVtbl {
    query: factory_query,
    add_ref: factory_ref,
    release: factory_ref,
    create: factory_create,
    lock: factory_lock,
};

static FACTORY: Factory = Factory { vtbl: &FACTORY_VTBL };

unsafe extern "system" fn provider_query(this: *mut Provider, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe {
        if same(&*iid, &IID_UNKNOWN) || same(&*iid, &IID_PROVIDER) {
            provider_add_ref(this);
            *out = this as *mut c_void;
            return S_OK;
        }
        *out = ptr::null_mut();
    }
    E_NOINTERFACE
}

unsafe extern "system" fn provider_add_ref(this: *mut Provider) -> u32 {
    unsafe { (*this).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "system" fn provider_release(this: *mut Provider) -> u32 {
    let left = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if left == 0 {
        drop(unsafe { Box::from_raw(this) });
        LIVE.fetch_sub(1, Ordering::AcqRel);
    }
    left
}

unsafe fn number(stream: *mut Stream, attribute: i32, width: usize) -> Option<u64> {
    let mut raw = [0u8; 8];
    let mut used = 0u32;
    let room = width.min(raw.len()) as u32;
    let hr = unsafe { ((*(*stream).vtbl).get_attribute)(stream, attribute, room, raw.as_mut_ptr(), &mut used) };
    (hr >= 0).then(|| u64::from_le_bytes(raw))
}

unsafe fn name(stream: *mut Stream, attribute: i32) -> String {
    let mut raw = vec![0u8; NAME_BYTES];
    let mut used = 0u32;
    let hr =
        unsafe { ((*(*stream).vtbl).get_attribute)(stream, attribute, raw.len() as u32, raw.as_mut_ptr(), &mut used) };
    if hr < 0 {
        return String::new();
    }
    let units: Vec<u16> =
        raw.as_chunks::<2>().0.iter().map(|c| u16::from_ne_bytes(*c)).take_while(|u| *u != 0).collect();
    String::from_utf16_lossy(&units)
}

unsafe fn read_at(stream: *mut Stream, from: u64, want: usize, out: &mut Vec<u8>) {
    let start = out.len();
    out.resize(start + want, 0);
    let mut got = 0usize;
    while got < want {
        let mut n = 0u32;
        let at = unsafe { out.as_mut_ptr().add(start + got) };
        let hr = unsafe { ((*(*stream).vtbl).read)(stream, from + got as u64, (want - got) as u32, at, &mut n) };
        if hr < 0 || n == 0 || n as usize > want - got {
            break;
        }
        got += n as usize;
    }
    out.truncate(start + got);
}

unsafe fn content(stream: *mut Stream) -> Vec<u8> {
    let Some(size) = (unsafe { number(stream, ATTR_CONTENT_SIZE, size_of::<u64>()) }) else { return vec![] };
    let address = unsafe { number(stream, ATTR_CONTENT_ADDRESS, size_of::<usize>()) }.unwrap_or(0) as usize;
    if address != 0 {
        let Ok(len) = usize::try_from(size) else { return vec![] };
        return wire::clip(unsafe { client::slice(address as *const c_void, len) });
    }
    let mut out = Vec::new();
    if size <= wire::MAX_CONTENT as u64 {
        unsafe { read_at(stream, 0, size as usize, &mut out) };
    } else {
        let half = wire::MAX_CONTENT / 2;
        unsafe {
            read_at(stream, 0, half, &mut out);
            read_at(stream, size - half as u64, half, &mut out);
        }
    }
    out
}

pub unsafe fn scan_stream(stream: *mut Stream, pipe: &str, trust: Trust, breaker: &Breaker) -> i32 {
    let body = unsafe { content(stream) };
    let (app, title) = unsafe { (name(stream, ATTR_APP_NAME), name(stream, ATTR_CONTENT_NAME)) };
    match client::ask(pipe, trust, breaker, &app, &title, &body) {
        Some(Answer::Block) => RESULT_DETECTED,
        _ => RESULT_NOT_DETECTED,
    }
}

unsafe extern "system" fn provider_scan(_this: *mut Provider, stream: *mut Stream, result: *mut i32) -> HRESULT {
    if stream.is_null() || result.is_null() {
        return E_POINTER;
    }
    unsafe { *result = RESULT_NOT_DETECTED };
    guarded(S_OK, || {
        unsafe { *result = scan_stream(stream, PIPE_NAME, TRUST, &BREAKER) };
        S_OK
    })
}

unsafe extern "system" fn provider_close_session(_this: *mut Provider, _session: u64) {}

unsafe extern "system" fn provider_display_name(_this: *mut Provider, out: *mut PWSTR) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    let text: Vec<u16> = DISPLAY_NAME.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mem = CoTaskMemAlloc(text.len() * 2) as *mut u16;
        *out = mem;
        if mem.is_null() {
            return E_OUTOFMEMORY;
        }
        ptr::copy_nonoverlapping(text.as_ptr(), mem, text.len());
    }
    S_OK
}

unsafe extern "system" fn factory_query(this: *mut Factory, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe {
        if same(&*iid, &IID_UNKNOWN) || same(&*iid, &IID_FACTORY) {
            *out = this as *mut c_void;
            return S_OK;
        }
        *out = ptr::null_mut();
    }
    E_NOINTERFACE
}

unsafe extern "system" fn factory_ref(_this: *mut Factory) -> u32 {
    1
}

unsafe extern "system" fn factory_create(
    _this: *mut Factory,
    outer: *mut c_void,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe { *out = ptr::null_mut() };
    if !outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    guarded(E_FAIL, || {
        LIVE.fetch_add(1, Ordering::AcqRel);
        let p = Box::into_raw(Box::new(Provider { vtbl: &PROVIDER_VTBL, refs: AtomicU32::new(1) }));
        unsafe {
            let hr = provider_query(p, iid, out);
            provider_release(p);
            hr
        }
    })
}

unsafe extern "system" fn factory_lock(_this: *mut Factory, lock: i32) -> HRESULT {
    if lock != 0 {
        LIVE.fetch_add(1, Ordering::AcqRel);
    } else {
        LIVE.fetch_sub(1, Ordering::AcqRel);
    }
    S_OK
}

#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    clsid: *const GUID,
    iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    if clsid.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe {
        *out = ptr::null_mut();
        if !same(&*clsid, &CLSID) {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        factory_query(&FACTORY as *const Factory as *mut Factory, iid, out)
    }
}

#[no_mangle]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    if LIVE.load(Ordering::Acquire) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}
