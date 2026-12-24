#![cfg(all(windows, feature = "lab"))]

use dwarpal_amsi::wire::{self, Answer};
use dwarpal_amsi::{CLSID_TEXT, PIPE_NAME};
use std::io::Read;
use std::os::windows::io::FromRawHandle;
use std::ptr;
use std::sync::mpsc::{channel, Sender};
use std::time::Instant;
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Antimalware::{AmsiInitialize, AmsiScanBuffer, AmsiUninitialize};
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOverridePredefKey, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, REG_OPTION_VOLATILE, REG_SZ,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct TempKey(String, HKEY);

impl Drop for TempKey {
    fn drop(&mut self) {
        unsafe {
            RegOverridePredefKey(HKEY_LOCAL_MACHINE, ptr::null_mut());
            RegCloseKey(self.1);
            assert_eq!(RegDeleteTreeW(HKEY_CURRENT_USER, wide(&self.0).as_ptr()), 0);
        }
    }
}

fn create(root: HKEY, path: &str, values: &[(&str, &str)]) -> HKEY {
    let mut key: HKEY = ptr::null_mut();
    unsafe {
        let rc = RegCreateKeyExW(
            root,
            wide(path).as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_ALL_ACCESS,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        );
        assert_eq!(rc, 0, "{path}");
        for (n, v) in values {
            let v = wide(v);
            RegSetValueExW(key, wide(n).as_ptr(), 0, REG_SZ, v.as_ptr() as _, (v.len() * 2) as u32);
        }
    }
    key
}

fn serve(seen: Sender<wire::Request>) {
    let pipes: Vec<usize> = (0..2)
        .map(|_| unsafe {
            CreateNamedPipeW(wide(PIPE_NAME).as_ptr(), PIPE_ACCESS_DUPLEX, 0, 2, 65536, 65536, 0, ptr::null()) as usize
        })
        .collect();
    for pipe in pipes {
        let seen = seen.clone();
        std::thread::spawn(move || loop {
            use windows_sys::Win32::System::Pipes::DisconnectNamedPipe;
            unsafe { ConnectNamedPipe(pipe as _, ptr::null_mut()) };
            let mut f = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(pipe as _) });
            if let Ok(r) = wire::read_request(&mut *f) {
                let bad = r.content.windows(3).any(|w| w == b"bad");
                let _ = wire::write_answer(&mut *f, if bad { Answer::Block } else { Answer::Allow });
                let _ = f.read(&mut [0u8; 1]);
                let _ = seen.send(r);
            }
            unsafe { DisconnectNamedPipe(pipe as _) };
        });
    }
}

#[test]
fn the_real_windows_scan_interface_loads_the_scanner() {
    let dll = std::env::var("DWARPAL_LAB_DLL").expect("path of a DLL built with the lab feature");
    let (tx, rx) = channel();
    serve(tx);
    let name = format!(r"Software\DwarpalLab-{}", std::process::id());
    let root = create(HKEY_CURRENT_USER, &name, &[]);
    let _guard = TempKey(name, root);
    create(root, &format!(r"SOFTWARE\Microsoft\AMSI\Providers\{CLSID_TEXT}"), &[("", "Dwarpal")]);
    for classes in
        [r"SOFTWARE\Classes\CLSID", r"SOFTWARE\Classes\WOW6432Node\CLSID", r"SOFTWARE\WOW6432Node\Classes\CLSID"]
    {
        create(
            root,
            &format!(r"{classes}\{CLSID_TEXT}\InprocServer32"),
            &[("", dll.as_str()), ("ThreadingModel", "Both")],
        );
    }
    create(root, &format!(r"SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers\{CLSID_TEXT}"), &[("", "Dwarpal")]);
    unsafe {
        assert_eq!(RegOverridePredefKey(HKEY_LOCAL_MACHINE, root), 0);
        let mut ctx = ptr::null_mut();
        assert!(AmsiInitialize(wide("LabHost").as_ptr(), &mut ctx) >= 0);
        let scan = |text: &str| {
            let mut result = -1;
            let hr = AmsiScanBuffer(
                ctx,
                text.as_ptr() as _,
                text.len() as u32,
                wide("lab.ps1").as_ptr(),
                ptr::null_mut(),
                &mut result,
            );
            (hr, result)
        };
        let bad = scan("this is a bad script");
        println!("good {:?}", scan("this is a good script"));
        let started = Instant::now();
        for _ in 0..1000 {
            scan("this is a good script");
        }
        println!("one scan takes {:?}", started.elapsed() / 1000);
        AmsiUninitialize(ctx);
        let first = rx.recv_timeout(std::time::Duration::from_secs(2)).expect("the scanner was asked");
        assert_eq!((first.app.as_str(), first.name.as_str()), ("LabHost", "lab.ps1"));
        assert_eq!(bad, (0, 32768));
    }
}
