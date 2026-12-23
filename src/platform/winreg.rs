use std::ffi::c_void;
use std::ptr;
use std::thread;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumValueW, RegGetValueW, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_NOTIFY, KEY_READ, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_SZ, RRF_RT_REG_DWORD,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForMultipleObjects, WaitForSingleObject};
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub fn read_dword(subkey: &str, value: &str) -> Option<u32> {
    let (k, v) = (wide(subkey), wide(value));
    let mut data: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            &mut data as *mut u32 as *mut c_void,
            &mut size,
        )
    };
    (rc == ERROR_SUCCESS).then_some(data)
}

pub fn open_key(subkey: &str, access: u32) -> Option<HKEY> {
    let k = wide(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, k.as_ptr(), 0, access, &mut hkey) };
    (rc == ERROR_SUCCESS).then_some(hkey)
}

pub fn string_values(subkey: &str) -> Vec<(String, String)> {
    let Some(hkey) = open_key(subkey, KEY_READ) else { return vec![] };
    let mut out = Vec::new();
    let mut name = vec![0u16; 16_384];
    let mut data = vec![0u8; 64 * 1024];
    let mut index = 0;
    loop {
        let mut name_len = name.len() as u32;
        let mut data_len = data.len() as u32;
        let mut kind = 0u32;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                ptr::null(),
                &mut kind,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        index += 1;
        if rc == ERROR_MORE_DATA {
            continue;
        }
        if rc != ERROR_SUCCESS {
            break;
        }
        if kind != REG_SZ {
            continue;
        }
        let units: Vec<u16> = data[..data_len as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        out.push((String::from_utf16_lossy(&name[..name_len as usize]), String::from_utf16_lossy(&units)));
    }
    unsafe { RegCloseKey(hkey) };
    out
}

#[derive(Debug)]
pub struct RegWatch {
    keys: Vec<HKEY>,
    events: Vec<HANDLE>,
    armed: Vec<bool>,
}

impl RegWatch {
    pub fn new(subkeys: &[&str]) -> Self {
        let mut w = RegWatch { keys: vec![], events: vec![], armed: vec![] };
        for sk in subkeys {
            if let Some(k) = open_key(sk, KEY_NOTIFY) {
                let ev = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
                if ev.is_null() {
                    unsafe { RegCloseKey(k) };
                    continue;
                }
                w.keys.push(k);
                w.events.push(ev);
                w.armed.push(false);
            }
        }
        w
    }

    pub fn arm(&mut self) {
        for i in 0..self.keys.len() {
            if !self.armed[i] {
                let filter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
                let rc = unsafe { RegNotifyChangeKeyValue(self.keys[i], 1, filter, self.events[i], 1) };
                self.armed[i] = rc == ERROR_SUCCESS;
            }
        }
    }

    pub fn wait(&mut self, timeout: Duration) -> bool {
        if self.events.is_empty() {
            thread::sleep(timeout);
            return false;
        }
        let rc = unsafe {
            WaitForMultipleObjects(self.events.len() as u32, self.events.as_ptr(), 0, timeout.as_millis() as u32)
        };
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

impl Drop for RegWatch {
    fn drop(&mut self) {
        for (&k, &e) in self.keys.iter().zip(&self.events) {
            unsafe {
                RegCloseKey(k);
                CloseHandle(e);
            }
        }
    }
}
