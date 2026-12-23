use super::policy::Sig;
use crate::protection::persistence::trust::Signature;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Default)]
pub struct SigCache {
    entries: HashMap<PathBuf, (u64, Option<SystemTime>, Sig)>,
}

impl SigCache {
    pub fn get(&mut self, path: &Path) -> Sig {
        let meta = std::fs::metadata(path).ok();
        let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let modified = meta.as_ref().and_then(|m| m.modified().ok());
        if let Some((l, m, s)) = self.entries.get(path) {
            if *l == len && *m == modified {
                return s.clone();
            }
        }
        if self.entries.len() > 512 {
            self.entries.clear();
        }
        let sig = verify(path);
        self.entries.insert(path.to_path_buf(), (len, modified, sig.clone()));
        sig
    }
}

pub fn verify(path: &Path) -> Sig {
    match crate::protection::persistence::trust::verify(path) {
        Signature::Signed { signer, .. } => Sig { signed: true, signer },
        _ => Sig::default(),
    }
}

#[cfg(not(windows))]
pub fn image_of(_pid: u32) -> Option<PathBuf> {
    None
}

#[cfg(windows)]
pub fn image_of(pid: u32) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(handle);
        ok.then(|| std::ffi::OsString::from_wide(&buf[..len as usize]).into())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn system_binaries_are_signed_and_fakes_are_not() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let notepad = Path::new(&root).join("System32").join("notepad.exe");
        if notepad.is_file() {
            let sig = verify(&notepad);
            assert!(sig.signed, "{sig:?}");
            assert!(sig.signer.contains("Microsoft"), "{sig:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("chrome.exe");
        std::fs::write(&fake, b"MZ not a real program").unwrap();
        let mut cache = SigCache::default();
        assert!(!cache.get(&fake).signed);
        assert!(!cache.get(&fake).signed);
        assert!(!verify(&dir.path().join("missing.exe")).signed);
    }

    #[test]
    fn own_image_path() {
        let me = image_of(std::process::id()).unwrap();
        assert_eq!(
            me.to_string_lossy().to_lowercase(),
            std::env::current_exe().unwrap().to_string_lossy().to_lowercase()
        );
    }
}
