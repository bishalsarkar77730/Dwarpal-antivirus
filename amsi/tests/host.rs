#![cfg(windows)]

use dwarpal_amsi::client::{Breaker, Trust};
use dwarpal_amsi::provider::{
    scan_stream, DllCanUnloadNow, DllGetClassObject, Factory, Provider, Stream, StreamVtbl, CLSID, IID_FACTORY,
    IID_PROVIDER, RESULT_NOT_DETECTED,
};
use dwarpal_amsi::wire::{self, Answer};
use std::ffi::c_void;
use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle;
use std::ptr;
use windows_sys::core::{GUID, HRESULT};

#[repr(C)]
struct Script {
    stream: Stream,
    text: Vec<u8>,
    mapped: bool,
}

unsafe extern "system" fn query(_: *mut Stream, _: *const GUID, _: *mut *mut c_void) -> HRESULT {
    -1
}

unsafe extern "system" fn refs(_: *mut Stream) -> u32 {
    1
}

unsafe extern "system" fn attribute(this: *mut Stream, id: i32, size: u32, out: *mut u8, used: *mut u32) -> HRESULT {
    let s = &*(this as *const Script);
    let wide = |t: &str| t.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let value = match id {
        0 => wide("TestHost"),
        1 => wide(r"C:\scripts\a.ps1"),
        2 => (s.text.len() as u64).to_ne_bytes().to_vec(),
        3 if s.mapped => (s.text.as_ptr() as usize).to_ne_bytes().to_vec(),
        _ => return -1,
    };
    let fixed = matches!(id, 2 | 3);
    if value.len() > size as usize || (fixed && value.len() != size as usize) {
        return -1;
    }
    ptr::copy_nonoverlapping(value.as_ptr(), out, value.len());
    *used = value.len() as u32;
    0
}

unsafe extern "system" fn read(this: *mut Stream, at: u64, size: u32, out: *mut u8, used: *mut u32) -> HRESULT {
    let s = &*(this as *const Script);
    let rest = &s.text[(at as usize).min(s.text.len())..];
    let n = rest.len().min(size as usize).min(1000);
    ptr::copy_nonoverlapping(rest.as_ptr(), out, n);
    *used = n as u32;
    0
}

static VTBL: StreamVtbl = StreamVtbl { query, add_ref: refs, release: refs, get_attribute: attribute, read };

fn script(text: &[u8], mapped: bool) -> Script {
    Script { stream: Stream { vtbl: &VTBL }, text: text.to_vec(), mapped }
}

fn answer_once(name: &str, answer: Answer) -> std::thread::JoinHandle<wire::Request> {
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW};
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let pipe =
        unsafe { CreateNamedPipeW(wide.as_ptr(), PIPE_ACCESS_DUPLEX, 0, 1, 65536, 65536, 0, ptr::null()) } as usize;
    std::thread::spawn(move || {
        let mut f = unsafe {
            ConnectNamedPipe(pipe as _, ptr::null_mut());
            std::fs::File::from_raw_handle(pipe as _)
        };
        let r = wire::read_request(&mut f).unwrap();
        wire::write_answer(&mut f, answer).unwrap();
        f.flush().unwrap();
        let _ = f.read(&mut [0u8; 1]);
        r
    })
}

#[test]
fn windows_can_create_the_scanner_and_it_never_fails_a_script_by_itself() {
    unsafe {
        let mut raw: *mut c_void = ptr::null_mut();
        let other = GUID::from_u128(7);
        assert!(DllGetClassObject(&other, &IID_FACTORY, &mut raw) < 0);
        assert!(DllGetClassObject(ptr::null(), &IID_FACTORY, &mut raw) < 0);
        assert_eq!(DllGetClassObject(&CLSID, &IID_FACTORY, &mut raw), 0);
        let factory = raw as *mut Factory;
        assert!(((*(*factory).vtbl).create)(factory, ptr::null_mut(), &other, &mut raw) < 0);
        assert_eq!(DllCanUnloadNow(), 0);
        assert_eq!(((*(*factory).vtbl).create)(factory, ptr::null_mut(), &IID_PROVIDER, &mut raw), 0);
        assert_eq!(DllCanUnloadNow(), 1);
        let provider = raw as *mut Provider;
        let vtbl = &*(*provider).vtbl;
        let mut result = -1;
        assert_eq!((vtbl.scan)(provider, &mut script(b"Get-Date", false).stream, &mut result), 0);
        assert_eq!(result, RESULT_NOT_DETECTED);
        assert!((vtbl.scan)(provider, ptr::null_mut(), &mut result) < 0);
        let mut text: *mut u16 = ptr::null_mut();
        assert_eq!((vtbl.display_name)(provider, &mut text), 0);
        assert_eq!(std::slice::from_raw_parts(text, 8), "Dwarpal\0".encode_utf16().collect::<Vec<_>>());
        windows_sys::Win32::System::Com::CoTaskMemFree(text as _);
        assert_eq!((vtbl.release)(provider), 0);
        assert_eq!(DllCanUnloadNow(), 0);
    }
}

#[test]
fn the_whole_script_reaches_the_service() {
    for (i, mapped) in [false, true].into_iter().enumerate() {
        let name = format!(r"\\.\pipe\DwarpalHostTest-{i}-{}", std::process::id());
        let body: Vec<u8> = (0..150_000u32).map(|n| (n % 251) as u8).collect();
        let server = answer_once(&name, Answer::Block);
        let mut s = script(&body, mapped);
        let got = unsafe { scan_stream(&mut s.stream, &name, Trust::Anyone, &Breaker::new()) };
        assert_eq!(got, 32768);
        let r = server.join().unwrap();
        assert_eq!((r.app.as_str(), r.name.as_str()), ("TestHost", r"C:\scripts\a.ps1"));
        assert!(r.content == body);
    }
}
