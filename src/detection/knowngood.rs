use crate::detection::hashdb::{parse_sha256, Entry};
use crate::detection::yara::YaraRules;
use crate::detection::yarapack::{self, RuleChunk};
use crate::protection::persistence::trust::{self, Signature};
use crate::util::sha256_file;
use anyhow::{bail, Result};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 24 * 1024 * 1024;
const MAX_TOTAL: u64 = 160 * 1024 * 1024;
const MAX_BAD_RULES: usize = 5;
const MAX_BAD_HASHES: usize = 3;
const MAKERS: &[&str] = &[
    "microsoft ",
    "google llc",
    "mozilla corporation",
    "brave software",
    "johannes schindelin",
    "openjs foundation",
    "node.js foundation",
    "python software foundation",
    "videolan",
    "valve corp",
];
const WINDOWS: &[&str] = &[
    r"explorer.exe",
    r"notepad.exe",
    r"regedit.exe",
    r"System32\cmd.exe",
    r"System32\svchost.exe",
    r"System32\services.exe",
    r"System32\lsass.exe",
    r"System32\winlogon.exe",
    r"System32\taskhostw.exe",
    r"System32\taskmgr.exe",
    r"System32\conhost.exe",
    r"System32\dllhost.exe",
    r"System32\rundll32.exe",
    r"System32\regsvr32.exe",
    r"System32\msiexec.exe",
    r"System32\mshta.exe",
    r"System32\wscript.exe",
    r"System32\cscript.exe",
    r"System32\schtasks.exe",
    r"System32\certutil.exe",
    r"System32\bitsadmin.exe",
    r"System32\net.exe",
    r"System32\netsh.exe",
    r"System32\reg.exe",
    r"System32\curl.exe",
    r"System32\tar.exe",
    r"System32\mstsc.exe",
    r"System32\msinfo32.exe",
    r"System32\robocopy.exe",
    r"System32\kernel32.dll",
    r"System32\kernelbase.dll",
    r"System32\ntdll.dll",
    r"System32\user32.dll",
    r"System32\advapi32.dll",
    r"System32\shell32.dll",
    r"System32\ole32.dll",
    r"System32\combase.dll",
    r"System32\crypt32.dll",
    r"System32\wininet.dll",
    r"System32\winhttp.dll",
    r"System32\ws2_32.dll",
    r"System32\urlmon.dll",
    r"System32\amsi.dll",
    r"System32\ucrtbase.dll",
    r"System32\WindowsPowerShell\v1.0\powershell.exe",
    r"System32\OpenSSH\ssh.exe",
    r"SysWOW64\cmd.exe",
    r"SysWOW64\kernel32.dll",
    r"SysWOW64\ntdll.dll",
    r"Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    r"Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe",
    r"Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll",
];
const PROGRAMS: &[&str] = &[
    r"Microsoft\Edge\Application\msedge.exe",
    r"Google\Chrome\Application\chrome.exe",
    r"Mozilla Firefox\firefox.exe",
    r"BraveSoftware\Brave-Browser\Application\brave.exe",
    r"Git\cmd\git.exe",
    r"Git\bin\bash.exe",
    r"Git\usr\bin\ssh.exe",
    r"nodejs\node.exe",
    r"PowerShell\7\pwsh.exe",
    r"dotnet\dotnet.exe",
    r"Microsoft VS Code\Code.exe",
    r"VideoLAN\VLC\vlc.exe",
    r"Steam\steam.exe",
];
const OWN: &[&str] = &[r"Dwarpal\dwarpal.exe", r"Dwarpal\dwarpal-ui.exe"];

#[derive(Debug, Clone)]
pub struct Sample {
    pub path: PathBuf,
    pub sha256: [u8; 32],
    pub size: u64,
}

fn from_known_maker(path: &Path) -> bool {
    match trust::verify(path) {
        Signature::Signed { signer, .. } => {
            let signer = signer.to_lowercase();
            MAKERS.iter().any(|m| signer.starts_with(m))
        }
        _ => false,
    }
}

fn folder(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute())
}

pub fn samples() -> Vec<Sample> {
    let mut wanted: Vec<(PathBuf, bool)> = Vec::new();
    if let Some(root) = folder("SystemRoot") {
        wanted.extend(WINDOWS.iter().map(|f| (root.join(f), true)));
    }
    let mut roots: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(|n| folder(n)).collect();
    roots.dedup();
    for root in roots {
        wanted.extend(PROGRAMS.iter().map(|f| (root.join(f), true)));
        wanted.extend(OWN.iter().map(|f| (root.join(f), false)));
    }
    let mut out = Vec::new();
    let mut total = 0;
    for (path, signed) in wanted {
        let Ok(size) = fs::metadata(&path).map(|m| m.len()) else { continue };
        if size == 0 || size > MAX_FILE || total + size > MAX_TOTAL || (signed && !from_known_maker(&path)) {
            continue;
        }
        let Some(sha256) = sha256_file(&path).ok().and_then(|h| parse_sha256(&h)) else { continue };
        total += size;
        out.push(Sample { path, sha256, size });
    }
    out
}

fn names(list: impl IntoIterator<Item = String>) -> String {
    let all: Vec<String> = list.into_iter().collect();
    let shown = all.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    if all.len() > 5 {
        format!("{shown} and {} more", all.len() - 5)
    } else {
        shown
    }
}

pub fn vet_rules<'a>(
    compiled: YaraRules,
    imports: &[String],
    chosen: Vec<&'a RuleChunk>,
    samples: &[Sample],
    have_old: bool,
) -> Result<(YaraRules, Vec<&'a RuleChunk>, Option<String>)> {
    let mut wrong = BTreeSet::new();
    for s in samples {
        let Ok(data) = fs::read(&s.path) else { continue };
        for rule in compiled.sure_rules(&s.path, &data) {
            log::debug!("YARA rule {rule} flags the known good file {}", s.path.display());
            wrong.insert(rule);
        }
    }
    if wrong.is_empty() {
        return Ok((compiled, chosen, None));
    }
    if have_old && wrong.len() > MAX_BAD_RULES {
        bail!(
            "{} of the new rules flag normal Windows programs ({}), so the old rules are kept",
            wrong.len(),
            names(wrong)
        );
    }
    let kept: Vec<&RuleChunk> = chosen.into_iter().filter(|r| !wrong.contains(&r.name)).collect();
    let compiled = YaraRules::compile(&yarapack::render(imports, &kept))?;
    let note = format!("left out {} new rule(s) that flag normal Windows programs: {}", wrong.len(), names(wrong));
    Ok((compiled, kept, Some(note)))
}

pub fn vet_hashes(
    fresh: &mut Vec<Entry>,
    existing: Option<&mut Vec<Entry>>,
    samples: &[Sample],
) -> Result<Option<String>> {
    let good: HashSet<[u8; 32]> = samples.iter().map(|s| s.sha256).collect();
    let wrong: HashSet<[u8; 32]> = fresh.iter().map(|e| e.sha256).filter(|h| good.contains(h)).collect();
    let named = || {
        let hit = samples.iter().filter(|s| wrong.contains(&s.sha256));
        names(hit.filter_map(|s| Some(s.path.file_name()?.to_string_lossy().into_owned())).collect::<BTreeSet<_>>())
    };
    if wrong.len() > MAX_BAD_HASHES && existing.as_ref().is_some_and(|e| !e.is_empty()) {
        bail!("the new list contains {} normal Windows programs ({}), so the old list is kept", wrong.len(), named());
    }
    if let Some(old) = existing {
        old.retain(|e| !good.contains(&e.sha256));
    }
    if wrong.is_empty() {
        return Ok(None);
    }
    fresh.retain(|e| !good.contains(&e.sha256));
    Ok(Some(format!("left out {} normal Windows program(s) from the new list: {}", wrong.len(), named())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::sha256_bytes;

    fn sample(dir: &tempfile::TempDir, name: &str, data: &[u8]) -> Sample {
        let path = dir.path().join(name);
        fs::write(&path, data).unwrap();
        Sample { path, sha256: parse_sha256(&sha256_bytes(data)).unwrap(), size: data.len() as u64 }
    }

    fn chunk(name: &str, meta: &str, mark: &str) -> RuleChunk {
        let text = format!("rule {name} {{ {meta} strings: $a = \"{mark}\" condition: $a }}\n");
        RuleChunk { name: name.into(), repo: "Test".into(), text }
    }

    fn vet(chunks: &[RuleChunk], samples: &[Sample], have_old: bool) -> Result<(usize, Vec<String>, Option<String>)> {
        let chosen: Vec<&RuleChunk> = chunks.iter().collect();
        let compiled = YaraRules::compile(&yarapack::render(&[], &chosen)).unwrap();
        let (rules, kept, note) = vet_rules(compiled, &[], chosen, samples, have_old)?;
        Ok((rules.count(), kept.iter().map(|r| r.name.clone()).collect(), note))
    }

    #[test]
    fn a_rule_that_flags_a_good_file_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let good = [sample(&dir, "explorer.exe", b"MZ ordinary-window-code hint-only")];
        let chunks = [
            chunk("Bad", "", "ordinary-window-code"),
            chunk("Weak", "meta: score = 40", "hint-only"),
            chunk("Fine", "", "really-evil-code"),
        ];
        let (count, kept, note) = vet(&chunks, &good, true).unwrap();
        assert_eq!((count, kept), (2, vec!["Weak".to_string(), "Fine".to_string()]));
        assert!(note.unwrap().ends_with("programs: Bad"));
        let (count, _, note) = vet(&chunks[1..], &good, true).unwrap();
        assert_eq!((count, note), (2, None));
        assert_eq!(vet(&chunks, &[], true).unwrap().0, 3);
    }

    #[test]
    fn a_broken_rule_pack_keeps_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let good = [sample(&dir, "explorer.exe", b"MZ ordinary-window-code")];
        let mut chunks: Vec<RuleChunk> =
            (0..=MAX_BAD_RULES).map(|i| chunk(&format!("Bad{i}"), "", "ordinary-window-code")).collect();
        chunks.push(chunk("Fine", "", "really-evil-code"));
        let e = vet(&chunks, &good, true).unwrap_err().to_string();
        assert!(e.contains("old rules are kept") && e.contains("and 1 more"), "{e}");
        assert_eq!(vet(&chunks, &good, false).unwrap().1, ["Fine"]);
    }

    fn entry(data: &[u8]) -> Entry {
        Entry { sha256: parse_sha256(&sha256_bytes(data)).unwrap(), family: "Test".into() }
    }

    #[test]
    fn good_files_never_stay_in_the_hash_list() {
        let dir = tempfile::tempdir().unwrap();
        let good: Vec<Sample> = (0..5u8).map(|i| sample(&dir, &format!("tool{i}.exe"), &[b'M', b'Z', i])).collect();
        let known = |s: &Sample| Entry { sha256: s.sha256, family: "Test".into() };
        let evil = entry(b"evil");
        let mut fresh = vec![evil.clone(), known(&good[0])];
        let mut old = vec![entry(b"older evil"), known(&good[1])];
        let note = vet_hashes(&mut fresh, Some(&mut old), &good).unwrap().unwrap();
        assert!(note.ends_with(": tool0.exe"), "{note}");
        assert_eq!((fresh.len(), old.len()), (1, 1));
        assert!(vet_hashes(&mut fresh, Some(&mut old), &good).unwrap().is_none());

        let broken = || good.iter().map(known).chain([evil.clone()]).collect::<Vec<_>>();
        let mut fresh = broken();
        let e = vet_hashes(&mut fresh, Some(&mut old), &good).unwrap_err().to_string();
        assert!(e.contains("old list is kept"), "{e}");
        assert_eq!((fresh.len(), old.len()), (6, 1));
        assert!(vet_hashes(&mut fresh, None, &good).unwrap().is_some());
        assert_eq!(fresh.len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn finds_signed_windows_programs_on_this_pc() {
        let found = samples();
        assert!(found.len() >= 20, "{found:?}");
        assert!(found.iter().any(|s| s.path.ends_with("ntdll.dll")));
        assert!(found.iter().map(|s| s.size).sum::<u64>() <= MAX_TOTAL);
        assert!(!from_known_maker(&std::env::current_exe().unwrap()));
    }

    #[test]
    #[ignore]
    fn real_rules_against_this_pc() {
        let Some(file) = std::env::var_os("DWARPAL_REAL_RULES") else { return };
        let start = std::time::Instant::now();
        let good = samples();
        println!("{} files, {} bytes in {:?}", good.len(), good.iter().map(|s| s.size).sum::<u64>(), start.elapsed());
        let start = std::time::Instant::now();
        let rules = YaraRules::compile(&fs::read_to_string(file).unwrap()).unwrap();
        println!("{} rules compiled in {:?}", rules.count(), start.elapsed());
        let start = std::time::Instant::now();
        for s in &good {
            let hits = rules.sure_rules(&s.path, &fs::read(&s.path).unwrap());
            if !hits.is_empty() {
                println!("{}: {hits:?}", s.path.display());
            }
        }
        println!("scanned in {:?}", start.elapsed());
    }
}
