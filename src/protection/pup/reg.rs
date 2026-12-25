#[cfg(windows)]
mod imp {
    use anyhow::{bail, Result};
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD,
        REG_EXPAND_SZ, REG_SZ,
    };

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn split_root(path: &str) -> Option<(HKEY, &str)> {
        let (root, sub) = path.split_once('\\').unwrap_or((path, ""));
        let hive = match root.to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
            "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
            "HKU" | "HKEY_USERS" => HKEY_USERS,
            _ => return None,
        };
        Some((hive, sub))
    }

    fn open(path: &str, access: u32) -> Option<Key> {
        let (root, sub) = split_root(path)?;
        let w = wide(sub);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, access | KEY_WOW64_64KEY, &mut hkey) };
        (rc == ERROR_SUCCESS).then_some(Key(hkey))
    }

    fn decode(kind: u32, data: &[u8]) -> Option<String> {
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return None;
        }
        let units: Vec<u16> =
            data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&u| u != 0).collect();
        let text = String::from_utf16_lossy(&units);
        Some(if kind == REG_EXPAND_SZ { super::expand_env(&text) } else { text })
    }

    pub fn exists(path: &str) -> bool {
        open(path, KEY_READ).is_some()
    }

    pub fn subkeys(path: &str) -> Vec<String> {
        let Some(key) = open(path, KEY_READ) else { return vec![] };
        let mut out = Vec::new();
        let mut name = vec![0u16; 512];
        let mut index = 0;
        loop {
            let mut len = name.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    key.0,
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

    pub fn string_values(path: &str) -> Vec<(String, String)> {
        let Some(key) = open(path, KEY_READ) else { return vec![] };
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
                    key.0,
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
            if let Some(text) = decode(kind, &data[..data_len as usize]) {
                out.push((String::from_utf16_lossy(&name[..name_len as usize]), text));
            }
        }
        out
    }

    fn query(path: &str, value: &str) -> Option<(u32, Vec<u8>)> {
        let key = open(path, KEY_READ)?;
        let w = wide(value);
        let mut kind = 0u32;
        let mut len = 0u32;
        let rc = unsafe { RegQueryValueExW(key.0, w.as_ptr(), ptr::null(), &mut kind, ptr::null_mut(), &mut len) };
        if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
            return None;
        }
        let mut data = vec![0u8; len as usize + 2];
        let mut len = data.len() as u32;
        let rc = unsafe { RegQueryValueExW(key.0, w.as_ptr(), ptr::null(), &mut kind, data.as_mut_ptr(), &mut len) };
        data.truncate(len as usize);
        (rc == ERROR_SUCCESS).then_some((kind, data))
    }

    #[cfg(test)]
    pub fn get_string(path: &str, value: &str) -> Option<String> {
        let (kind, data) = query(path, value)?;
        decode(kind, &data)
    }

    pub fn get_dword(path: &str, value: &str) -> Option<u32> {
        let (kind, data) = query(path, value)?;
        (kind == REG_DWORD && data.len() >= 4).then(|| u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    }

    pub fn delete_value(path: &str, value: &str) -> Result<()> {
        let Some(key) = open(path, KEY_SET_VALUE) else { bail!("cannot open {path} for writing (access denied?)") };
        let w = wide(value);
        let rc = unsafe { RegDeleteValueW(key.0, w.as_ptr()) };
        if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
            bail!("could not delete {path}\\{value} (error {rc})");
        }
        Ok(())
    }

    #[cfg(test)]
    fn create(path: &str) -> Result<Key> {
        use windows_sys::Win32::System::Registry::{RegCreateKeyExW, REG_OPTION_NON_VOLATILE};
        let Some((root, sub)) = split_root(path) else { bail!("unknown registry root in {path}") };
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
        if rc != ERROR_SUCCESS {
            bail!("could not create {path} (error {rc})");
        }
        Ok(Key(hkey))
    }

    #[cfg(test)]
    fn set(path: &str, value: &str, kind: u32, data: &[u8]) -> Result<()> {
        use windows_sys::Win32::System::Registry::RegSetValueExW;
        let key = create(path)?;
        let n = wide(value);
        let rc = unsafe { RegSetValueExW(key.0, n.as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) };
        if rc != ERROR_SUCCESS {
            bail!("could not write {path}\\{value} (error {rc})");
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn set_string(path: &str, value: &str, text: &str) -> Result<()> {
        let data: Vec<u8> = wide(text).iter().flat_map(|u| u.to_le_bytes()).collect();
        set(path, value, REG_SZ, &data)
    }

    #[cfg(test)]
    pub fn delete_if_empty(path: &str) {
        use windows_sys::Win32::System::Registry::RegDeleteKeyW;
        if let Some((root, sub)) = split_root(path).filter(|(_, s)| !s.trim_matches('\\').is_empty()) {
            let w = wide(sub);
            unsafe { RegDeleteKeyW(root, w.as_ptr()) };
        }
    }

    #[cfg(test)]
    pub fn delete_tree(path: &str) -> Result<()> {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;
        let Some((root, sub)) = split_root(path) else { bail!("unknown registry root in {path}") };
        if sub.trim_matches('\\').is_empty() {
            bail!("refusing to delete a registry hive");
        }
        let w = wide(sub);
        let rc = unsafe { RegDeleteTreeW(root, w.as_ptr()) };
        if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
            bail!("could not delete {path} (error {rc})");
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use anyhow::{bail, Result};

    pub fn exists(_path: &str) -> bool {
        false
    }
    pub fn subkeys(_path: &str) -> Vec<String> {
        vec![]
    }
    pub fn string_values(_path: &str) -> Vec<(String, String)> {
        vec![]
    }
    #[cfg(test)]
    pub fn get_string(_path: &str, _value: &str) -> Option<String> {
        None
    }
    pub fn get_dword(_path: &str, _value: &str) -> Option<u32> {
        None
    }
    pub fn delete_value(_path: &str, _value: &str) -> Result<()> {
        bail!("the registry only exists on Windows")
    }
    #[cfg(test)]
    pub fn set_string(_path: &str, _value: &str, _text: &str) -> Result<()> {
        bail!("the registry only exists on Windows")
    }
    #[cfg(test)]
    pub fn delete_if_empty(_path: &str) {}
    #[cfg(test)]
    pub fn delete_tree(_path: &str) -> Result<()> {
        bail!("the registry only exists on Windows")
    }
}

#[cfg(all(test, windows))]
pub use imp::get_string;
#[cfg(test)]
pub use imp::{delete_if_empty, delete_tree, set_string};
pub use imp::{delete_value, exists, get_dword, string_values, subkeys};

const MAX_EXPANDED: usize = 64 * 1024;

pub fn expand_env(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('%').filter(|_| out.len() < MAX_EXPANDED) {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_known_variables_only() {
        let root = std::env::var("SystemRoot").unwrap_or_default();
        if !root.is_empty() {
            assert_eq!(expand_env(r"%SystemRoot%\x.exe"), format!(r"{root}\x.exe"));
        }
        assert_eq!(expand_env("%DWARPAL_NOPE_VAR%\\a"), "%DWARPAL_NOPE_VAR%\\a");
        assert_eq!(expand_env("100% sure"), "100% sure");
    }
}
