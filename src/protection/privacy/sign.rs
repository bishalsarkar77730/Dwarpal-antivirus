use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer {
    Signed(String),
    Os,
    Unsigned,
}

impl Signer {
    pub fn trusted(&self) -> bool {
        !matches!(self, Signer::Unsigned)
    }

    pub fn name(&self) -> Option<&str> {
        match self {
            Signer::Signed(s) if !s.is_empty() => Some(s),
            Signer::Os => Some("Microsoft Windows"),
            _ => None,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Signer::Signed(s) if s.is_empty() => "signed".into(),
            Signer::Signed(s) => format!("signed by {s}"),
            Signer::Os => "part of Windows".into(),
            Signer::Unsigned => "unsigned".into(),
        }
    }
}

pub fn user_writable(path: &Path) -> bool {
    let p = path.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    let p = p.strip_prefix(r"\\?\").unwrap_or(&p);
    let rest = p.get(2..).unwrap_or("");
    rest.starts_with(r"\users\")
        || rest.starts_with(r"\programdata\")
        || rest.starts_with(r"\windows\temp\")
        || rest.starts_with(r"\windows\tasks\")
        || rest.starts_with(r"\$recycle.bin\")
        || p.contains(r"\appdata\")
        || p.contains(r"\temp\")
        || p.contains(r"\downloads\")
}

fn in_windows_dir(path: &Path) -> bool {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_ascii_lowercase();
    let p = path.to_string_lossy().to_ascii_lowercase();
    p.starts_with(&format!("{root}\\"))
}

pub fn check(path: &Path) -> Signer {
    if let Some(name) = embedded(path) {
        return Signer::Signed(name);
    }
    if path.is_file() && in_windows_dir(path) && !user_writable(path) {
        return Signer::Os;
    }
    Signer::Unsigned
}

#[cfg(not(windows))]
fn embedded(_path: &Path) -> Option<String> {
    None
}

#[cfg(windows)]
fn embedded(path: &Path) -> Option<String> {
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose,
        CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
        CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    fn signer_name(w: &[u16]) -> String {
        unsafe {
            let (mut enc, mut content, mut format) = (0u32, 0u32, 0u32);
            let mut store: HCERTSTORE = ptr::null_mut();
            let mut msg: *mut c_void = ptr::null_mut();
            let ok = CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                w.as_ptr() as *const c_void,
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut enc,
                &mut content,
                &mut format,
                &mut store,
                &mut msg,
                ptr::null_mut(),
            );
            if ok == 0 {
                return String::new();
            }
            let mut name = String::new();
            let mut len = 0u32;
            if CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, ptr::null_mut(), &mut len) != 0 && len > 0 {
                let mut buf = vec![0u64; (len as usize).div_ceil(8)];
                if CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, buf.as_mut_ptr() as *mut c_void, &mut len) != 0 {
                    let info = &*(buf.as_ptr() as *const CMSG_SIGNER_INFO);
                    let mut find: CERT_INFO = std::mem::zeroed();
                    find.Issuer = info.Issuer;
                    find.SerialNumber = info.SerialNumber;
                    let cert = CertFindCertificateInStore(
                        store,
                        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                        0,
                        CERT_FIND_SUBJECT_CERT,
                        &find as *const CERT_INFO as *const c_void,
                        ptr::null(),
                    );
                    if !cert.is_null() {
                        let mut out = vec![0u16; 256];
                        let n = CertGetNameStringW(
                            cert,
                            CERT_NAME_SIMPLE_DISPLAY_TYPE,
                            0,
                            ptr::null(),
                            out.as_mut_ptr(),
                            out.len() as u32,
                        );
                        name = String::from_utf16_lossy(&out[..(n as usize).saturating_sub(1)]);
                        CertFreeCertificateContext(cert);
                    }
                }
            }
            if !msg.is_null() {
                CryptMsgClose(msg);
            }
            if !store.is_null() {
                CertCloseStore(store, 0);
            }
            name
        }
    }

    if !path.is_file() {
        return None;
    }
    let w: Vec<u16> = path.as_os_str().to_string_lossy().encode_utf16().chain(Some(0)).collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: w.as_ptr(),
        hFile: ptr::null_mut(),
        pgKnownSubject: ptr::null_mut(),
    };
    let mut d: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    d.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    d.dwUIChoice = WTD_UI_NONE;
    d.fdwRevocationChecks = WTD_REVOKE_NONE;
    d.dwUnionChoice = WTD_CHOICE_FILE;
    d.Anonymous = WINTRUST_DATA_0 { pFile: &mut file };
    d.dwStateAction = WTD_STATEACTION_VERIFY;
    d.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let hwnd: HWND = ptr::null_mut();
    let rc = unsafe { WinVerifyTrust(hwnd, &mut action, &mut d as *mut WINTRUST_DATA as *mut c_void) };
    d.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(hwnd, &mut action, &mut d as *mut WINTRUST_DATA as *mut c_void) };
    (rc == 0).then(|| signer_name(&w))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn user_writable_locations() {
        for p in [
            r"C:\Users\x\AppData\Local\Temp\a.exe",
            r"C:\Users\x\Downloads\a.exe",
            r"C:\ProgramData\thing\a.exe",
            r"C:\Windows\Temp\a.exe",
            r"\\?\C:\Users\x\Desktop\a.exe",
            r"D:\Temp\a.exe",
        ] {
            assert!(user_writable(&PathBuf::from(p)), "{p}");
        }
        for p in [r"C:\Program Files\Zoom\bin\Zoom.exe", r"C:\Windows\System32\svchost.exe"] {
            assert!(!user_writable(&PathBuf::from(p)), "{p}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_programs_are_trusted_and_plain_files_are_not() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let notepad = Path::new(&root).join("System32").join("notepad.exe");
        if notepad.is_file() {
            assert!(check(&notepad).trusted());
        }
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.exe");
        std::fs::write(&plain, b"MZ not a program").unwrap();
        assert_eq!(check(&plain), Signer::Unsigned);
        assert_eq!(check(&dir.path().join("missing.exe")), Signer::Unsigned);
    }
}
