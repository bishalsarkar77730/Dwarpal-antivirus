use crate::platform::safepath::{self, Link};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const MARKER_FILE: &str = "hardened.json";
pub const PROTECTED_DACL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
pub const PROTECTED_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
pub const INHERIT_DACL: &str = "D:AI";

const PRIVILEGED_SIDS: &[&str] =
    &["SY", "BA", "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];

const WRITE_MASK: u32 =
    0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x0200_0000 | 0x1000_0000 | 0x4000_0000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Marker {
    pub version: u32,
    pub home: Option<PathBuf>,
    pub created: String,
}

impl Default for Marker {
    fn default() -> Self {
        Marker { version: 1, home: None, created: String::new() }
    }
}

pub fn default_root() -> Option<PathBuf> {
    std::env::var_os("ProgramData").filter(|v| !v.is_empty()).map(|p| PathBuf::from(p).join("Dwarpal"))
}

fn right_bits(code: &str) -> u32 {
    match code {
        "CC" => 0x1,
        "DC" => 0x2,
        "LC" => 0x4,
        "SW" => 0x8,
        "RP" => 0x10,
        "WP" => 0x20,
        "DT" => 0x40,
        "LO" => 0x80,
        "CR" => 0x100,
        "SD" => 0x0001_0000,
        "RC" => 0x0002_0000,
        "WD" => 0x0004_0000,
        "WO" => 0x0008_0000,
        "GA" => 0x1000_0000,
        "GX" => 0x2000_0000,
        "GW" => 0x4000_0000,
        "GR" => 0x8000_0000,
        "FA" => 0x001f_01ff,
        "FR" => 0x0012_0089,
        "FW" => 0x0012_0116,
        "FX" => 0x0012_00a0,
        "KA" => 0x000f_003f,
        "KR" => 0x0002_0019,
        "KW" => 0x0002_0006,
        "KX" => 0x0002_0019,
        _ => u32::MAX,
    }
}

pub fn rights_mask(rights: &str) -> u32 {
    if let Some(hex) = rights.strip_prefix("0x").or_else(|| rights.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).unwrap_or(u32::MAX);
    }
    if !rights.len().is_multiple_of(2) {
        return u32::MAX;
    }
    rights.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).map_or(u32::MAX, right_bits)).fold(0, |a, b| a | b)
}

fn privileged_sid(sid: &str) -> bool {
    PRIVILEGED_SIDS.iter().any(|s| s.eq_ignore_ascii_case(sid))
}

fn section<'a>(sddl: &'a str, tag: &str) -> Option<&'a str> {
    let mut rest = sddl;
    let mut offset = 0;
    loop {
        let at = rest.find(tag)?;
        let before = &sddl[..offset + at];
        if before.matches('(').count() == before.matches(')').count() {
            let start = offset + at + tag.len();
            let tail = &sddl[start..];
            let mut depth = 0;
            let mut end = tail.len();
            let mut previous = 0;
            for (i, ch) in tail.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    ':' if depth == 0 && i >= 1 => {
                        end = previous;
                        break;
                    }
                    _ => {}
                }
                previous = i;
            }
            return Some(&tail[..end]);
        }
        offset += at + tag.len();
        rest = &sddl[offset..];
    }
}

pub fn owner_of(sddl: &str) -> Option<String> {
    section(sddl, "O:").map(|s| s.to_string())
}

pub fn sddl_trusted(sddl: &str) -> bool {
    let Some(owner) = owner_of(sddl) else { return false };
    if !privileged_sid(&owner) {
        return false;
    }
    let Some(dacl) = section(sddl, "D:") else { return false };
    if dacl.starts_with("NO_ACCESS_CONTROL") {
        return false;
    }
    for ace in dacl.split('(').skip(1) {
        let parts: Vec<&str> = ace.trim_end_matches(')').split(';').collect();
        if parts.len() < 6 {
            return false;
        }
        if !matches!(parts[0], "A" | "OA" | "XA" | "ZA") {
            continue;
        }
        if privileged_sid(parts[5]) {
            continue;
        }
        if rights_mask(parts[2]) & WRITE_MASK != 0 {
            return false;
        }
    }
    true
}

pub fn is_trusted(path: &Path) -> bool {
    safepath::link_kind(path) == Link::Plain && sys::read_sddl(path).is_some_and(|s| sddl_trusted(&s))
}

pub fn read_sddl(path: &Path) -> Option<String> {
    sys::read_sddl(path)
}

pub fn marker_path(root: &Path) -> PathBuf {
    root.join(MARKER_FILE)
}

pub fn read_marker(root: &Path) -> Option<Marker> {
    let marker = marker_path(root);
    if !is_trusted(root) || !is_trusted(&marker) {
        return None;
    }
    crate::util::read_json(&marker).ok()
}

pub fn write_marker(root: &Path, home: &Path) -> Result<()> {
    let marker = Marker { version: 1, home: Some(home.to_path_buf()), created: crate::util::now() };
    crate::util::write_json_atomic(&marker_path(root), &marker)
}

pub fn can_write(dir: &Path) -> bool {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let probe = dir.join(format!(".dwarpal-probe-{}-{nanos}", std::process::id()));
    match fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn create_dir_with(dir: &Path, sddl: &str) -> Result<()> {
    sys::create_dir_with(dir, sddl).with_context(|| format!("creating {}", dir.display()))
}

pub fn apply(path: &Path, sddl: &str) -> Result<()> {
    sys::apply(path, sddl).with_context(|| format!("setting permissions on {}", path.display()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prepared {
    Created,
    Existing,
    Replaced(PathBuf),
}

pub fn prepare_root(dir: &Path) -> Result<Prepared> {
    sys::enable_ownership_privileges();
    let outcome = match safepath::link_kind(dir) {
        Link::Missing => {
            create_dir_with(dir, PROTECTED_SDDL)?;
            Prepared::Created
        }
        Link::Surrogate => {
            fs::remove_dir(dir).or_else(|_| fs::remove_file(dir)).with_context(|| {
                format!("{} is a link that someone else created; it could not be removed", dir.display())
            })?;
            create_dir_with(dir, PROTECTED_SDDL)?;
            Prepared::Replaced(dir.to_path_buf())
        }
        Link::Plain if read_sddl(dir).is_some_and(|s| sddl_trusted(&s)) => {
            apply(dir, PROTECTED_SDDL)?;
            Prepared::Existing
        }
        Link::Plain => {
            let _ = apply(dir, PROTECTED_SDDL);
            let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
            let name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "Dwarpal".into());
            let aside = dir.with_file_name(format!("{name}.untrusted-{stamp}"));
            fs::rename(dir, &aside).with_context(|| {
                format!("{} was created by someone else and could not be moved aside", dir.display())
            })?;
            create_dir_with(dir, PROTECTED_SDDL)?;
            Prepared::Replaced(aside)
        }
    };
    if !is_trusted(dir) {
        bail!("{} is not protected after setting its permissions", dir.display());
    }
    Ok(outcome)
}

pub fn protect_tree(dir: &Path, sddl: &str) -> Result<usize> {
    sys::enable_ownership_privileges();
    if safepath::link_kind(dir) != Link::Plain {
        bail!("{} is missing or is a link", dir.display());
    }
    apply(dir, sddl)?;
    let owner_only = owner_of(sddl).map(|o| format!("O:{o}{INHERIT_DACL}")).unwrap_or_else(|| INHERIT_DACL.into());
    let mut changed = 0;
    let mut links = Vec::new();
    for entry in walkdir::WalkDir::new(dir).min_depth(1).follow_links(false).contents_first(false) {
        let Ok(entry) = entry else { continue };
        let path = entry.path().to_path_buf();
        if safepath::link_kind(&path) == Link::Surrogate || entry.path_is_symlink() {
            links.push(path);
            continue;
        }
        if links.iter().any(|l| path.starts_with(l)) {
            continue;
        }
        apply(&path, &owner_only)?;
        changed += 1;
    }
    for l in links {
        let _ = fs::remove_dir(&l).or_else(|_| fs::remove_file(&l));
    }
    Ok(changed)
}

#[cfg(windows)]
mod sys {
    use anyhow::{bail, Result};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED, UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn read_sddl(path: &Path) -> Option<String> {
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let w = wide(path);
        let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        unsafe {
            let rc = GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                info,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            );
            if rc != ERROR_SUCCESS || sd.is_null() {
                return None;
            }
            let mut text: *mut u16 = ptr::null_mut();
            let mut len = 0u32;
            let ok =
                ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, info, &mut text, &mut len);
            LocalFree(sd as _);
            if ok == 0 || text.is_null() {
                return None;
            }
            let slice = std::slice::from_raw_parts(text, len as usize);
            let out = String::from_utf16_lossy(slice).trim_end_matches('\0').to_string();
            LocalFree(text as _);
            Some(out)
        }
    }

    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Drop for Descriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as _) };
            }
        }
    }

    fn parse(sddl: &str) -> Result<Descriptor> {
        let w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, ptr::null_mut())
        };
        if ok == 0 {
            bail!("invalid security descriptor {sddl}: {}", std::io::Error::last_os_error());
        }
        Ok(Descriptor(sd))
    }

    pub fn create_dir_with(dir: &Path, sddl: &str) -> Result<()> {
        let sd = parse(sddl)?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        if unsafe { CreateDirectoryW(wide(dir).as_ptr(), &attrs) } == 0 {
            bail!("{}", std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn apply(path: &Path, sddl: &str) -> Result<()> {
        let sd = parse(sddl)?;
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        let mut control = 0u16;
        let mut revision = 0u32;
        unsafe {
            GetSecurityDescriptorOwner(sd.0, &mut owner, &mut defaulted);
            GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted);
            GetSecurityDescriptorControl(sd.0, &mut control, &mut revision);
        }
        let mut info = 0;
        if !owner.is_null() {
            info |= OWNER_SECURITY_INFORMATION;
        }
        if present != 0 {
            info |= DACL_SECURITY_INFORMATION;
            info |= if control & SE_DACL_PROTECTED != 0 {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
        }
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wide(path).as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                info,
                owner,
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS {
            bail!("{}", std::io::Error::from_raw_os_error(rc as i32));
        }
        Ok(())
    }

    pub fn enable_ownership_privileges() {
        for p in ["SeTakeOwnershipPrivilege", "SeRestorePrivilege"] {
            let _ = crate::protection::stealer::audit::enable_privilege(p);
        }
    }
}

#[cfg(not(windows))]
mod sys {
    use anyhow::Result;
    use std::path::Path;

    pub fn read_sddl(_path: &Path) -> Option<String> {
        None
    }

    pub fn create_dir_with(dir: &Path, _sddl: &str) -> Result<()> {
        std::fs::create_dir(dir)?;
        Ok(())
    }

    pub fn apply(_path: &Path, _sddl: &str) -> Result<()> {
        Ok(())
    }

    pub fn enable_ownership_privileges() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_descriptor_is_trusted() {
        assert!(sddl_trusted(PROTECTED_SDDL));
        assert!(sddl_trusted("O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"));
        assert!(sddl_trusted("O:S-1-5-32-544D:P(A;;FA;;;S-1-5-18)(A;;FR;;;AU)(D;;FA;;;WD)"));
    }

    #[test]
    fn a_folder_a_user_could_change_is_not_trusted() {
        let user = "S-1-5-21-1-2-3-1001";
        assert!(!sddl_trusted(&format!("O:{user}D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")));
        assert!(!sddl_trusted("O:BAD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIID;0x1301bf;;;BU)"));
        assert!(!sddl_trusted("O:BAD:(A;;FA;;;SY)(A;OICIIO;GA;;;CO)"));
        assert!(!sddl_trusted("O:BAD:(A;;0x6;;;AU)"));
        assert!(!sddl_trusted("O:BAD:(A;;FW;;;IU)"));
        assert!(!sddl_trusted("O:BAD:(A;;WD;;;WD)"));
        assert!(!sddl_trusted("O:BAD:NO_ACCESS_CONTROL"));
        assert!(!sddl_trusted("O:BA"));
        assert!(!sddl_trusted("D:PAI(A;OICI;FA;;;SY)"));
        assert!(!sddl_trusted("O:BAD:(A;;ZZ;;;BU)"));
    }

    #[test]
    fn rights_are_decoded() {
        assert_eq!(rights_mask("0x1200a9"), 0x1200a9);
        assert_eq!(rights_mask("FA"), 0x1f01ff);
        assert_eq!(rights_mask("CCLCRP"), 0x15);
        assert_eq!(rights_mask("0x1200a9") & WRITE_MASK, 0);
        assert_ne!(rights_mask("FW") & WRITE_MASK, 0);
        assert_eq!(rights_mask("FR") & WRITE_MASK, 0);
        assert_eq!(rights_mask("FX") & WRITE_MASK, 0);
    }

    #[test]
    fn owner_and_dacl_sections_are_found() {
        assert_eq!(owner_of(PROTECTED_SDDL).as_deref(), Some("BA"));
        assert_eq!(owner_of("O:S-1-5-18G:SYD:(A;;FA;;;SY)").as_deref(), Some("S-1-5-18"));
        assert_eq!(section("O:BAD:P(A;;FA;;;SY)S:(AU;SA;FA;;;WD)", "D:"), Some("P(A;;FA;;;SY)"));
        assert_eq!(section("O:BAG:SYD:P(A;;FA;;;SY)", "G:"), Some("SY"));
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_the_user_created_with_an_admin_looking_dacl_is_not_trusted_and_not_writable() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("Dwarpal");
        create_dir_with(&fake, PROTECTED_DACL).unwrap();
        let sddl = read_sddl(&fake).unwrap();
        if !crate::platform::is_elevated() {
            assert!(!sddl_trusted(&sddl), "{sddl}");
            assert!(!is_trusted(&fake));
            assert!(!can_write(&fake));
            assert!(fs::write(fake.join(MARKER_FILE), b"{}").is_err());
        }
        assert!(read_marker(&fake).is_none());
        apply(&fake, "D:(A;OICI;FA;;;WD)").unwrap();
        assert!(can_write(&fake));
        fs::write(marker_path(&fake), br#"{"version":1}"#).unwrap();
        assert!(read_marker(&fake).is_none());
    }

    #[test]
    fn an_ordinary_temp_folder_is_writable_but_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        assert!(can_write(dir.path()));
        assert!(!is_trusted(dir.path()));
        assert!(!can_write(&dir.path().join("missing")));
    }
}
