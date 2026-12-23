use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_SET_VALUE,
    KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub fn split_root(path: &str) -> Option<(HKEY, &str)> {
    let (root, rest) = path.split_once('\\').unwrap_or((path, ""));
    let hkey = match root.to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKU" | "HKEY_USERS" => HKEY_USERS,
        _ => return None,
    };
    Some((hkey, rest))
}

#[derive(Debug)]
pub struct Key(pub HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Dword(u32),
    Other,
}

impl Value {
    pub fn text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }
}

fn decode(kind: u32, data: &[u8]) -> Value {
    match kind {
        REG_SZ | REG_EXPAND_SZ => {
            let units: Vec<u16> =
                data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&u| u != 0).collect();
            Value::Text(String::from_utf16_lossy(&units))
        }
        REG_DWORD if data.len() >= 4 => Value::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]])),
        _ => Value::Other,
    }
}

pub fn open(path: &str, access: u32) -> Option<Key> {
    let (root, sub) = split_root(path)?;
    open_under(root, sub, access)
}

fn open_under(root: HKEY, sub: &str, access: u32) -> Option<Key> {
    let w = wide(sub);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, access | KEY_WOW64_64KEY, &mut hkey) };
    (rc == ERROR_SUCCESS).then_some(Key(hkey))
}

impl Key {
    pub fn subkey(&self, name: &str) -> Option<Key> {
        open_under(self.0, name, KEY_READ)
    }

    pub fn values(&self) -> Vec<(String, Value)> {
        let mut out = Vec::new();
        let mut name = vec![0u16; 16_384];
        let mut data = vec![0u8; 8 * 1024];
        let mut index = 0;
        while index < 10_000 {
            let mut name_len = name.len() as u32;
            let mut data_len = data.len() as u32;
            let mut kind = 0u32;
            let rc = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    ptr::null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if rc == ERROR_MORE_DATA && data_len as usize > data.len() && data.len() < 1024 * 1024 {
                data.resize(data_len as usize, 0);
                continue;
            }
            index += 1;
            if rc == ERROR_MORE_DATA {
                continue;
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            out.push((String::from_utf16_lossy(&name[..name_len as usize]), decode(kind, &data[..data_len as usize])));
        }
        out
    }

    pub fn value(&self, name: &str) -> Option<Value> {
        let w = wide(name);
        let mut kind = 0u32;
        let mut len = 0u32;
        let rc = unsafe { RegQueryValueExW(self.0, w.as_ptr(), ptr::null(), &mut kind, ptr::null_mut(), &mut len) };
        if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
            return None;
        }
        let mut data = vec![0u8; len as usize + 2];
        let mut len = data.len() as u32;
        let rc = unsafe { RegQueryValueExW(self.0, w.as_ptr(), ptr::null(), &mut kind, data.as_mut_ptr(), &mut len) };
        (rc == ERROR_SUCCESS).then(|| decode(kind, &data[..len as usize]))
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut name = vec![0u16; 512];
        let mut index = 0;
        loop {
            let mut len = name.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            index += 1;
            if rc == ERROR_MORE_DATA {
                continue;
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        out
    }
}

pub fn delete_value(path: &str, name: &str) -> bool {
    let Some(key) = open(path, KEY_SET_VALUE) else { return false };
    let w = wide(name);
    unsafe { RegDeleteValueW(key.0, w.as_ptr()) == ERROR_SUCCESS }
}

pub fn set_string(path: &str, name: &str, value: &str) -> bool {
    let Some(key) = open(path, KEY_SET_VALUE) else { return false };
    write_string(&key, name, value)
}

fn write_string(key: &Key, name: &str, value: &str) -> bool {
    let n = wide(name);
    let data: Vec<u8> = wide(value).iter().flat_map(|u| u.to_le_bytes()).collect();
    unsafe { RegSetValueExW(key.0, n.as_ptr(), 0, REG_SZ, data.as_ptr(), data.len() as u32) == ERROR_SUCCESS }
}

pub fn create(path: &str) -> Option<Key> {
    let (root, sub) = split_root(path)?;
    let w = wide(sub);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            w.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
            ptr::null(),
            &mut hkey,
            ptr::null_mut(),
        )
    };
    (rc == ERROR_SUCCESS).then_some(Key(hkey))
}

pub fn create_string(path: &str, name: &str, value: &str) -> bool {
    create(path).is_some_and(|k| write_string(&k, name, value))
}

pub fn delete_tree(path: &str) -> bool {
    let Some((root, sub)) = split_root(path) else { return false };
    if sub.is_empty() {
        return false;
    }
    let w = wide(sub);
    unsafe { RegDeleteTreeW(root, w.as_ptr()) == ERROR_SUCCESS || open_under(root, sub, KEY_READ).is_none() }
}
