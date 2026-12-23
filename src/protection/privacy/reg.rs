use super::{Device, Usage};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_NOTIFY, KEY_READ, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, RRF_RT_REG_QWORD,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForMultipleObjects, WaitForSingleObject};

const BASE: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

fn open(root: HKEY, sub: &str, access: u32) -> Option<Key> {
    let w = wide(sub);
    let mut h: HKEY = ptr::null_mut();
    (unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, access, &mut h) } == ERROR_SUCCESS).then_some(Key(h))
}

fn subkeys(key: &Key) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = vec![0u16; 1024];
    for index in 0.. {
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                buf.as_mut_ptr(),
                &mut len,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            break;
        }
        out.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    out
}

fn qword(key: &Key, sub: &str, value: &str) -> u64 {
    let (s, v) = (wide(sub), wide(value));
    let mut data: u64 = 0;
    let mut size = std::mem::size_of::<u64>() as u32;
    let rc = unsafe {
        RegGetValueW(
            key.0,
            s.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_QWORD,
            ptr::null_mut(),
            &mut data as *mut u64 as *mut c_void,
            &mut size,
        )
    };
    if rc == ERROR_SUCCESS {
        data
    } else {
        0
    }
}

pub fn read_all() -> Vec<Usage> {
    let mut out: Vec<Usage> = Vec::new();
    for (root, machine) in [(HKEY_CURRENT_USER, false), (HKEY_LOCAL_MACHINE, true)] {
        for device in Device::ALL {
            let path = format!(r"{BASE}\{}", device.key());
            let Some(key) = open(root, &path, KEY_READ) else { continue };
            for name in subkeys(&key) {
                if name.eq_ignore_ascii_case("NonPackaged") {
                    continue;
                }
                let start = qword(&key, &name, "LastUsedTimeStart");
                if start == 0 {
                    continue;
                }
                let stop = qword(&key, &name, "LastUsedTimeStop");
                out.push(Usage { device, app: name, path: None, start, stop, machine });
            }
            let Some(np) = open(root, &format!(r"{path}\NonPackaged"), KEY_READ) else { continue };
            for name in subkeys(&np) {
                let start = qword(&np, &name, "LastUsedTimeStart");
                if start == 0 {
                    continue;
                }
                let stop = qword(&np, &name, "LastUsedTimeStop");
                let path = PathBuf::from(name.replace('#', "\\"));
                out.push(Usage {
                    device,
                    app: path.to_string_lossy().into_owned(),
                    path: Some(path),
                    start,
                    stop,
                    machine,
                });
            }
        }
    }
    out
}

pub struct Watch {
    keys: Vec<Key>,
    events: Vec<HANDLE>,
    armed: Vec<bool>,
}

impl Watch {
    pub fn new() -> Self {
        let mut w = Watch { keys: vec![], events: vec![], armed: vec![] };
        w.open();
        w
    }

    fn open(&mut self) {
        for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            let Some(key) = open(root, BASE, KEY_NOTIFY) else { continue };
            let ev = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
            if ev.is_null() {
                continue;
            }
            self.keys.push(key);
            self.events.push(ev);
            self.armed.push(false);
        }
    }

    pub fn wait(&mut self, timeout: Duration) -> bool {
        if self.keys.is_empty() {
            self.open();
        }
        let filter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
        for i in 0..self.keys.len() {
            if !self.armed[i] {
                self.armed[i] =
                    unsafe { RegNotifyChangeKeyValue(self.keys[i].0, 1, filter, self.events[i], 1) } == ERROR_SUCCESS;
            }
        }
        if !self.armed.iter().any(|&a| a) {
            std::thread::sleep(timeout);
            return false;
        }
        let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        let rc = unsafe { WaitForMultipleObjects(self.events.len() as u32, self.events.as_ptr(), 0, ms) };
        let fired = rc.wrapping_sub(WAIT_OBJECT_0) as usize;
        if fired >= self.events.len() {
            return false;
        }
        for i in 0..self.events.len() {
            if i == fired || unsafe { WaitForSingleObject(self.events[i], 0) } == WAIT_OBJECT_0 {
                self.armed[i] = false;
            }
        }
        true
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        for &e in &self.events {
            unsafe { CloseHandle(e) };
        }
    }
}
