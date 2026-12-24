use super::targets::Target;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const FILE_ACE: &str = "(AU;SA;0x1;;;WD)";
pub const DIR_ACE: &str = "(AU;OICIIOSA;0x1;;;WD)";
const NULL_SACL: &str = "NO_ACCESS_CONTROL";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sacl {
    pub flags: String,
    pub aces: Vec<String>,
}

fn split_aces(body: &str) -> Vec<String> {
    let mut aces = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, c) in body.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    start = i;
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    aces.push(body[start..=i].to_string());
                }
            }
            _ => {}
        }
    }
    aces
}

impl Sacl {
    pub fn parse(sddl: &str) -> Sacl {
        let s = sddl.trim();
        let Some(i) = s.find("S:") else { return Sacl::default() };
        let body = &s[i + 2..];
        let open = body.find('(').unwrap_or(body.len());
        Sacl { flags: body[..open].replace(NULL_SACL, ""), aces: split_aces(&body[open..]) }
    }

    pub fn render(&self) -> String {
        format!("S:{}{}", self.flags, self.aces.concat())
    }

    pub fn protected(&self) -> bool {
        self.flags.to_ascii_uppercase().contains('P')
    }

    pub fn explicit(&self) -> Sacl {
        Sacl { flags: self.flags.clone(), aces: self.aces.iter().filter(|a| !inherited(a)).cloned().collect() }
    }

    pub fn has_ours(&self) -> bool {
        self.aces.iter().any(|a| is_ours(a))
    }

    pub fn with_ours(&self, dir: bool) -> Sacl {
        let mut out = self.explicit();
        if !out.has_ours() {
            out.aces.push(if dir { DIR_ACE } else { FILE_ACE }.to_string());
        }
        out
    }

    pub fn without_ours(&self) -> Sacl {
        let mut out = self.explicit();
        out.aces.retain(|a| !is_ours(a));
        out
    }
}

fn fields(ace: &str) -> Vec<String> {
    ace.trim_start_matches('(').trim_end_matches(')').split(';').map(|s| s.trim().to_ascii_uppercase()).collect()
}

fn flag_pairs(flags: &str) -> Vec<String> {
    flags.as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).into_owned()).collect()
}

fn inherited(ace: &str) -> bool {
    fields(ace).get(1).is_some_and(|f| flag_pairs(f).iter().any(|p| p == "ID"))
}

pub fn is_ours(ace: &str) -> bool {
    let f = fields(ace);
    if f.len() < 6 {
        return false;
    }
    let pairs = flag_pairs(&f[1]);
    let rights_ok = f[2] == "0X1" || f[2] == "CC" || f[2] == "0X00000001";
    let sid_ok = f[5] == "WD" || f[5] == "S-1-1-0";
    f[0] == "AU" && rights_ok && sid_ok && pairs.iter().any(|p| p == "SA") && !pairs.iter().any(|p| p == "ID")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArmedEntry {
    pub path: PathBuf,
    pub dir: bool,
    pub original: String,
    pub armed_at: String,
}

impl Default for ArmedEntry {
    fn default() -> Self {
        Self { path: PathBuf::new(), dir: false, original: String::new(), armed_at: String::new() }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArmState {
    pub audit_changed: bool,
    pub audit_previous: u32,
    pub audit_armed_at: String,
    pub entries: BTreeMap<String, ArmedEntry>,
}

pub trait SaclStore {
    fn read(&mut self, path: &Path) -> Result<String>;
    fn write(&mut self, path: &Path, sddl: &str, protected: bool) -> Result<()>;
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct ArmReport {
    pub added: usize,
    pub already: usize,
    pub failed: Vec<(PathBuf, String)>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct DisarmReport {
    pub restored: usize,
    pub missing: usize,
    pub failed: Vec<(PathBuf, String)>,
}

pub fn arm_targets(store: &mut dyn SaclStore, state: &mut ArmState, targets: &[Target], now: &str) -> ArmReport {
    let mut report = ArmReport::default();
    for t in targets {
        let current = match store.read(&t.path) {
            Ok(s) => s,
            Err(e) => {
                report.failed.push((t.path.clone(), format!("{e:#}")));
                continue;
            }
        };
        let sacl = Sacl::parse(&current);
        if sacl.has_ours() {
            report.already += 1;
            continue;
        }
        let armed = sacl.with_ours(t.dir);
        match store.write(&t.path, &armed.render(), sacl.protected()) {
            Ok(()) => {
                report.added += 1;
                state.entries.entry(t.key.clone()).or_insert_with(|| ArmedEntry {
                    path: t.path.clone(),
                    dir: t.dir,
                    original: sacl.explicit().render(),
                    armed_at: now.to_string(),
                });
            }
            Err(e) => report.failed.push((t.path.clone(), format!("{e:#}"))),
        }
    }
    report
}

pub fn disarm_targets(store: &mut dyn SaclStore, state: &mut ArmState, extra: &[Target]) -> DisarmReport {
    let mut report = DisarmReport::default();
    let keys: Vec<String> = state.entries.keys().cloned().collect();
    for key in keys {
        let entry = state.entries[&key].clone();
        if !entry.path.exists() {
            report.missing += 1;
            state.entries.remove(&key);
            continue;
        }
        let current = store.read(&entry.path).map(|s| Sacl::parse(&s)).unwrap_or_default();
        let original = Sacl::parse(&entry.original);
        let restore = if original.has_ours() { original.without_ours() } else { original.explicit() };
        let keep_others: Vec<String> =
            current.explicit().aces.into_iter().filter(|a| !is_ours(a) && !restore.aces.contains(a)).collect();
        let mut target = restore.clone();
        target.aces.extend(keep_others);
        match store.write(&entry.path, &target.render(), restore.protected()) {
            Ok(()) => {
                report.restored += 1;
                state.entries.remove(&key);
            }
            Err(e) => report.failed.push((entry.path.clone(), format!("{e:#}"))),
        }
    }
    for t in extra {
        if state.entries.contains_key(&t.key) {
            continue;
        }
        let Ok(current) = store.read(&t.path) else { continue };
        let sacl = Sacl::parse(&current);
        if !sacl.has_ours() {
            continue;
        }
        match store.write(&t.path, &sacl.without_ours().render(), sacl.protected()) {
            Ok(()) => report.restored += 1,
            Err(e) => report.failed.push((t.path.clone(), format!("{e:#}"))),
        }
    }
    report
}

pub fn armed_count(state: &ArmState, targets: &[Target]) -> usize {
    targets.iter().filter(|t| state.entries.contains_key(&t.key)).count()
}

#[cfg(windows)]
#[derive(Debug)]
pub struct WinSacl;

#[cfg(windows)]
impl SaclStore for WinSacl {
    fn read(&mut self, path: &Path) -> Result<String> {
        win::read(path)
    }
    fn write(&mut self, path: &Path, sddl: &str, protected: bool) -> Result<()> {
        win::write(path, sddl, protected)
    }
}

#[cfg(windows)]
mod win {
    use anyhow::{bail, Result};
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{LocalFree, BOOL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorSacl, InitializeAcl, ACL, ACL_REVISION, PROTECTED_SACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, SACL_SECURITY_INFORMATION, UNPROTECTED_SACL_SECURITY_INFORMATION,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn read(path: &Path) -> Result<String> {
        let name = wide(&path.to_string_lossy());
        let mut sacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                SACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sacl,
                &mut sd,
            )
        };
        if rc != 0 {
            bail!("reading the audit settings failed (error {rc})");
        }
        let mut text: *mut u16 = ptr::null_mut();
        let mut len = 0u32;
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                SACL_SECURITY_INFORMATION,
                &mut text,
                &mut len,
            )
        };
        let out = if ok != 0 && !text.is_null() {
            let slice = unsafe { std::slice::from_raw_parts(text, len as usize) };
            let s = String::from_utf16_lossy(slice).trim_end_matches('\0').to_string();
            unsafe { LocalFree(text as _) };
            Ok(s)
        } else {
            Err(anyhow::anyhow!("converting the audit settings failed: {}", std::io::Error::last_os_error()))
        };
        unsafe { LocalFree(sd as _) };
        out
    }

    #[cfg(test)]
    pub fn canonical(sddl: &str) -> Result<String> {
        let text = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            bail!("invalid {sddl}");
        }
        let mut out: *mut u16 = ptr::null_mut();
        let mut len = 0u32;
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                SACL_SECURITY_INFORMATION,
                &mut out,
                &mut len,
            )
        };
        unsafe { LocalFree(sd as _) };
        if ok == 0 || out.is_null() {
            bail!("cannot render {sddl}");
        }
        let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, len as usize) });
        unsafe { LocalFree(out as _) };
        Ok(s.trim_end_matches('\0').to_string())
    }

    pub fn write(path: &Path, sddl: &str, protected: bool) -> Result<()> {
        let name = wide(&path.to_string_lossy());
        let protection =
            if protected { PROTECTED_SACL_SECURITY_INFORMATION } else { UNPROTECTED_SACL_SECURITY_INFORMATION };
        let mut empty = [0u64; 4];
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let acl: *mut ACL = if super::Sacl::parse(sddl).aces.is_empty() {
            let p = empty.as_mut_ptr() as *mut ACL;
            if unsafe { InitializeAcl(p, std::mem::size_of_val(&empty) as u32, ACL_REVISION) } == 0 {
                bail!("building an empty audit list failed: {}", std::io::Error::last_os_error());
            }
            p
        } else {
            let text = wide(sddl);
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            } == 0
            {
                bail!("invalid audit settings {sddl}: {}", std::io::Error::last_os_error());
            }
            let mut present: BOOL = 0;
            let mut defaulted: BOOL = 0;
            let mut acl: *mut ACL = ptr::null_mut();
            let ok = unsafe { GetSecurityDescriptorSacl(sd, &mut present, &mut acl, &mut defaulted) };
            if ok == 0 || present == 0 {
                unsafe { LocalFree(sd as _) };
                bail!("the audit settings {sddl} have no audit list");
            }
            acl
        };
        let rc = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                SACL_SECURITY_INFORMATION | protection,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
                acl,
            )
        };
        if !sd.is_null() {
            unsafe { LocalFree(sd as _) };
        }
        if rc != 0 {
            bail!("writing the audit settings failed (error {rc})");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::targets::{path_key, Category};
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Fake {
        sacls: HashMap<PathBuf, String>,
        writes: Vec<(PathBuf, String, bool)>,
        fail_read: Vec<PathBuf>,
    }

    impl SaclStore for Fake {
        fn read(&mut self, path: &Path) -> Result<String> {
            if self.fail_read.iter().any(|p| p == path) {
                anyhow::bail!("access denied");
            }
            Ok(self.sacls.get(path).cloned().unwrap_or_default())
        }
        fn write(&mut self, path: &Path, sddl: &str, protected: bool) -> Result<()> {
            self.writes.push((path.to_path_buf(), sddl.to_string(), protected));
            self.sacls.insert(path.to_path_buf(), sddl.to_string());
            Ok(())
        }
    }

    fn target(path: &Path, dir: bool) -> Target {
        Target {
            rule: 0,
            name: "t".into(),
            category: Category::Custom,
            path: path.to_path_buf(),
            dir,
            key: path_key(&path.to_string_lossy()),
        }
    }

    #[test]
    fn parse_and_render() {
        let s = Sacl::parse("S:PAI(AU;SA;FA;;;WD)(AU;IDFA;0x1;;;BA)");
        assert_eq!(s.flags, "PAI");
        assert_eq!(s.aces.len(), 2);
        assert!(s.protected());
        assert_eq!(s.render(), "S:PAI(AU;SA;FA;;;WD)(AU;IDFA;0x1;;;BA)");
        assert_eq!(s.explicit().aces, vec!["(AU;SA;FA;;;WD)"]);
        assert_eq!(Sacl::parse(""), Sacl::default());
        assert_eq!(Sacl::parse("S:").render(), "S:");
        assert!(!Sacl::parse("S:AI").protected());
        assert!(Sacl::parse("S:P").protected());
    }

    #[test]
    fn recognizes_our_ace_in_all_spellings() {
        assert!(is_ours(FILE_ACE));
        assert!(is_ours(DIR_ACE));
        assert!(is_ours("(AU;SA;CC;;;WD)"));
        assert!(is_ours("(AU;OICIIOSA;CC;;;S-1-1-0)"));
        assert!(!is_ours("(AU;IDSA;CC;;;WD)"));
        assert!(!is_ours("(AU;FA;CC;;;WD)"));
        assert!(!is_ours("(AU;SA;FA;;;WD)"));
        assert!(!is_ours("(AU;SA;CC;;;BA)"));
        assert!(!is_ours("(ML;;NW;;;LW)"));
    }

    #[test]
    fn arm_adds_once_and_records_original() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Login Data");
        let folder = dir.path().join("leveldb");
        std::fs::write(&file, b"x").unwrap();
        std::fs::create_dir(&folder).unwrap();
        let mut fake = Fake::default();
        fake.sacls.insert(file.clone(), "S:(AU;FA;FA;;;BA)".into());
        let mut state = ArmState::default();
        let targets = vec![target(&file, false), target(&folder, true)];
        let r = arm_targets(&mut fake, &mut state, &targets, "now");
        assert_eq!(r.added, 2);
        assert_eq!(fake.sacls[&file], format!("S:(AU;FA;FA;;;BA){FILE_ACE}"));
        assert_eq!(fake.sacls[&folder], format!("S:{DIR_ACE}"));
        assert_eq!(state.entries.len(), 2);
        assert_eq!(state.entries[&path_key(&file.to_string_lossy())].original, "S:(AU;FA;FA;;;BA)");
        let r2 = arm_targets(&mut fake, &mut state, &targets, "later");
        assert_eq!(r2.added, 0);
        assert_eq!(r2.already, 2);
        assert_eq!(fake.writes.len(), 2);
        assert_eq!(armed_count(&state, &targets), 2);
    }

    #[test]
    fn rearm_after_replacement_keeps_first_original() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Local State");
        std::fs::write(&file, b"x").unwrap();
        let mut fake = Fake::default();
        let mut state = ArmState::default();
        let targets = vec![target(&file, false)];
        arm_targets(&mut fake, &mut state, &targets, "t1");
        fake.sacls.insert(file.clone(), "S:(AU;SA;FA;;;BA)".into());
        let r = arm_targets(&mut fake, &mut state, &targets, "t2");
        assert_eq!(r.added, 1);
        assert_eq!(state.entries.values().next().unwrap().original, "S:");
        assert_eq!(state.entries.values().next().unwrap().armed_at, "t1");
    }

    #[test]
    fn disarm_restores_exactly_and_keeps_foreign_aces() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let gone = dir.path().join("gone");
        std::fs::write(&a, b"x").unwrap();
        std::fs::write(&b, b"x").unwrap();
        let mut fake = Fake::default();
        fake.sacls.insert(a.clone(), "S:PAI(AU;FA;FA;;;BA)".into());
        let mut state = ArmState::default();
        arm_targets(&mut fake, &mut state, &[target(&a, false), target(&b, false)], "t");
        state.entries.insert(
            "gone".into(),
            ArmedEntry { path: gone.clone(), dir: false, original: "S:".into(), armed_at: "t".into() },
        );
        let mut current_b = Sacl::parse(&fake.sacls[&b]);
        current_b.aces.push("(AU;SA;FA;;;SY)".into());
        fake.sacls.insert(b.clone(), current_b.render());
        let r = disarm_targets(&mut fake, &mut state, &[]);
        assert_eq!(r.restored, 2);
        assert_eq!(r.missing, 1);
        assert!(r.failed.is_empty());
        assert_eq!(fake.sacls[&a], "S:PAI(AU;FA;FA;;;BA)");
        assert!(fake.writes.iter().any(|(p, _, protected)| p == &a && *protected));
        assert_eq!(fake.sacls[&b], "S:(AU;SA;FA;;;SY)");
        assert!(state.entries.is_empty());
    }

    #[test]
    fn disarm_without_state_strips_our_ace() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        std::fs::write(&a, b"x").unwrap();
        let mut fake = Fake::default();
        fake.sacls.insert(a.clone(), "S:(AU;SA;FA;;;SY)(AU;SA;CC;;;WD)(AU;IDSA;CC;;;WD)".into());
        let mut state = ArmState::default();
        let r = disarm_targets(&mut fake, &mut state, &[target(&a, false)]);
        assert_eq!(r.restored, 1);
        assert_eq!(fake.sacls[&a], "S:(AU;SA;FA;;;SY)");
    }

    #[test]
    fn arm_reports_failures() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        std::fs::write(&a, b"x").unwrap();
        let mut fake = Fake { fail_read: vec![a.clone()], ..Fake::default() };
        let mut state = ArmState::default();
        let r = arm_targets(&mut fake, &mut state, &[target(&a, false)], "t");
        assert_eq!(r.failed.len(), 1);
        assert!(state.entries.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn windows_accepts_and_renders_our_aces() {
        for ace in [FILE_ACE, DIR_ACE] {
            let rendered = win::canonical(&format!("S:{ace}")).unwrap();
            let sacl = Sacl::parse(&rendered);
            assert!(sacl.has_ours(), "{rendered}");
            assert_eq!(sacl.aces.len(), 1);
        }
        let mixed = win::canonical(&format!("S:PAI(AU;FA;FA;;;BA){FILE_ACE}")).unwrap();
        let sacl = Sacl::parse(&mixed);
        assert!(sacl.protected(), "{mixed}");
        assert_eq!(sacl.without_ours().aces.len(), 1);
        assert_eq!(
            win::canonical(&sacl.without_ours().render()).unwrap(),
            win::canonical("S:PAI(AU;FA;FA;;;BA)").unwrap()
        );
    }

    #[cfg(windows)]
    #[test]
    fn files_without_an_audit_list_can_be_armed() {
        for empty in ["S:AINO_ACCESS_CONTROL", "S:NO_ACCESS_CONTROL", "S:PAINO_ACCESS_CONTROL"] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("Login Data");
            std::fs::write(&file, b"x").unwrap();
            let mut fake = Fake::default();
            fake.sacls.insert(file.clone(), empty.into());
            let mut state = ArmState::default();
            let r = arm_targets(&mut fake, &mut state, &[target(&file, false)], "t");
            assert_eq!((r.added, r.failed.len()), (1, 0));
            let written = win::canonical(&fake.sacls[&file]).unwrap();
            assert!(Sacl::parse(&written).has_ours(), "{written}");
            assert!(win::canonical(&state.entries.values().next().unwrap().original).is_ok());
            assert_eq!(Sacl::parse(empty).protected(), empty.starts_with("S:P"));
        }
    }

    #[test]
    fn state_roundtrip() {
        let mut state = ArmState { audit_changed: true, audit_previous: 2, ..ArmState::default() };
        state.entries.insert("k".into(), ArmedEntry { path: "C:\\x".into(), ..ArmedEntry::default() });
        let json = serde_json::to_string(&state).unwrap();
        let back: ArmState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, state);
        let partial: ArmState = serde_json::from_str("{}").unwrap();
        assert_eq!(partial, ArmState::default());
    }
}
