use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    Signed { signer: String, catalog: bool },
    Unsigned,
    Invalid(String),
    Missing,
}

impl Signature {
    pub fn is_signed(&self) -> bool {
        matches!(self, Signature::Signed { .. })
    }

    pub fn describe(&self) -> String {
        match self {
            Signature::Signed { signer, .. } if signer.is_empty() => "signed".into(),
            Signature::Signed { signer, .. } => format!("signed by {signer}"),
            Signature::Unsigned => "unsigned".into(),
            Signature::Invalid(why) => format!("invalid signature: {why}"),
            Signature::Missing => "file not found".into(),
        }
    }
}

#[cfg(not(windows))]
pub fn verify(path: &Path) -> Signature {
    if path.is_file() {
        Signature::Unsigned
    } else {
        Signature::Missing
    }
}

#[cfg(windows)]
pub fn verify(path: &Path) -> Signature {
    if !path.is_file() {
        return Signature::Missing;
    }
    match win::embedded(path) {
        Ok(signer) => Signature::Signed { signer, catalog: false },
        Err(code) if code == win::TRUST_E_NOSIGNATURE || code == win::TRUST_E_SUBJECT_FORM_UNKNOWN => {
            match win::catalog(path) {
                Some(Ok(signer)) => Signature::Signed { signer, catalog: true },
                Some(Err(code)) => Signature::Invalid(win::describe(code)),
                None => Signature::Unsigned,
            }
        }
        Err(code) => Signature::Invalid(win::describe(code)),
    }
}

#[cfg(windows)]
mod win {
    use crate::protection::persistence::reg::wide;
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{HANDLE, HWND};
    use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
        WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    pub const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
    pub const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;

    #[repr(C)]
    struct CatalogInfo {
        cb_struct: u32,
        catalog_file: [u16; 260],
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn CryptCATAdminAcquireContext2(
            admin: *mut isize,
            subsystem: *const GUID,
            hash_algorithm: *const u16,
            strong_hash_policy: *const core::ffi::c_void,
            flags: u32,
        ) -> i32;
        fn CryptCATAdminCalcHashFromFileHandle2(
            admin: isize,
            file: HANDLE,
            hash_len: *mut u32,
            hash: *mut u8,
            flags: u32,
        ) -> i32;
        fn CryptCATAdminEnumCatalogFromHash(
            admin: isize,
            hash: *const u8,
            hash_len: u32,
            flags: u32,
            prev: *mut isize,
        ) -> isize;
        fn CryptCATCatalogInfoFromContext(cat: isize, info: *mut CatalogInfo, flags: u32) -> i32;
        fn CryptCATAdminReleaseCatalogContext(admin: isize, cat: isize, flags: u32) -> i32;
        fn CryptCATAdminReleaseContext(admin: isize, flags: u32) -> i32;
        fn WTHelperProvDataFromStateData(state: HANDLE) -> *mut core::ffi::c_void;
        fn WTHelperGetProvSignerFromChain(
            prov: *mut core::ffi::c_void,
            signer: u32,
            counter: i32,
            counter_index: u32,
        ) -> *mut CRYPT_PROVIDER_SGNR;
    }

    pub fn describe(code: i32) -> String {
        match code as u32 {
            0x80096010 => "the file was changed after it was signed".into(),
            0x800B0109 => "signed with an untrusted root certificate".into(),
            0x800B0101 => "the certificate has expired".into(),
            0x800B010C => "the certificate was revoked".into(),
            0x800B0111 => "the publisher is explicitly distrusted".into(),
            0x80096004 => "the signature could not be verified".into(),
            other => format!("error 0x{other:08X}"),
        }
    }

    fn data(choice: u32, union: WINTRUST_DATA_0) -> WINTRUST_DATA {
        let mut d: WINTRUST_DATA = unsafe { std::mem::zeroed() };
        d.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        d.dwUIChoice = WTD_UI_NONE;
        d.fdwRevocationChecks = WTD_REVOKE_NONE;
        d.dwUnionChoice = choice;
        d.Anonymous = union;
        d.dwStateAction = WTD_STATEACTION_VERIFY;
        d.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
        d
    }

    fn run(mut d: WINTRUST_DATA) -> Result<String, i32> {
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let hwnd: HWND = ptr::null_mut();
        let rc = unsafe { WinVerifyTrust(hwnd, &mut action, &mut d as *mut WINTRUST_DATA as *mut core::ffi::c_void) };
        let signer = if rc == 0 { signer_name(d.hWVTStateData) } else { String::new() };
        d.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe { WinVerifyTrust(hwnd, &mut action, &mut d as *mut WINTRUST_DATA as *mut core::ffi::c_void) };
        if rc == 0 {
            Ok(signer)
        } else {
            Err(rc)
        }
    }

    fn signer_name(state: HANDLE) -> String {
        if state.is_null() {
            return String::new();
        }
        unsafe {
            let prov = WTHelperProvDataFromStateData(state);
            if prov.is_null() {
                return String::new();
            }
            let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
            if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
                return String::new();
            }
            let cert = (*(*sgnr).pasCertChain).pCert;
            if cert.is_null() {
                return String::new();
            }
            let mut buf = vec![0u16; 256];
            let n = CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                ptr::null(),
                buf.as_mut_ptr(),
                buf.len() as u32,
            );
            String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
        }
    }

    pub fn embedded(path: &Path) -> Result<String, i32> {
        let w = wide(&path.to_string_lossy());
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: w.as_ptr(),
            hFile: ptr::null_mut(),
            pgKnownSubject: ptr::null_mut(),
        };
        run(data(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut file }))
    }

    pub fn catalog(path: &Path) -> Option<Result<String, i32>> {
        let f = File::open(path).ok()?;
        let handle = f.as_raw_handle() as HANDLE;
        let algo = wide("SHA256");
        let mut admin: isize = 0;
        if unsafe { CryptCATAdminAcquireContext2(&mut admin, ptr::null(), algo.as_ptr(), ptr::null(), 0) } == 0 {
            return None;
        }
        let result = (|| {
            let mut len: u32 = 0;
            unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, ptr::null_mut(), 0) };
            if len == 0 || len > 128 {
                return None;
            }
            let mut hash = vec![0u8; len as usize];
            if unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, hash.as_mut_ptr(), 0) } == 0 {
                return None;
            }
            let cat = unsafe { CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, ptr::null_mut()) };
            if cat == 0 {
                return None;
            }
            let mut info = CatalogInfo { cb_struct: std::mem::size_of::<CatalogInfo>() as u32, catalog_file: [0; 260] };
            let ok = unsafe { CryptCATCatalogInfoFromContext(cat, &mut info, 0) } != 0;
            let out = ok.then(|| {
                let tag = wide(&hex::encode_upper(&hash));
                let member = wide(&path.to_string_lossy());
                let mut ci: WINTRUST_CATALOG_INFO = unsafe { std::mem::zeroed() };
                ci.cbStruct = std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32;
                ci.pcwszCatalogFilePath = info.catalog_file.as_ptr();
                ci.pcwszMemberTag = tag.as_ptr();
                ci.pcwszMemberFilePath = member.as_ptr();
                ci.hMemberFile = handle;
                ci.pbCalculatedFileHash = hash.as_mut_ptr();
                ci.cbCalculatedFileHash = len;
                ci.hCatAdmin = admin;
                run(data(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut ci }))
            });
            unsafe { CryptCATAdminReleaseCatalogContext(admin, cat, 0) };
            out
        })();
        unsafe { CryptCATAdminReleaseContext(admin, 0) };
        result
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_binaries_are_signed_and_text_files_are_not() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let notepad = Path::new(&root).join("System32").join("notepad.exe");
        if notepad.is_file() {
            let sig = verify(&notepad);
            assert!(sig.is_signed(), "{sig:?}");
            assert!(sig.describe().contains("Microsoft"), "{sig:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.exe");
        std::fs::write(&plain, b"MZ not really a program").unwrap();
        assert!(!verify(&plain).is_signed());
        assert_eq!(verify(&dir.path().join("missing.exe")), Signature::Missing);
    }
}
