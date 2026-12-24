mod keyfile;

use anyhow::{bail, ensure, Context, Result};
use dwarpal_update_verify as verify;
use ed25519_dalek::{Signer, VerifyingKey};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use verify::Update;
use zeroize::Zeroizing;

pub use keyfile::{Cost, STRONG};

pub const MIN_PASSPHRASE: usize = 16;
const MAX_KEY_FILE: u64 = 4096;

pub type Ask<'a> = &'a mut dyn FnMut(&str) -> Result<Zeroizing<String>>;

fn refuse_repo(target: &Path) -> Result<()> {
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent).with_context(|| format!("the folder {} does not exist", parent.display()))?;
    let source = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).ok();
    let inside = parent
        .ancestors()
        .any(|dir| dir.join(".git").exists() || dir.join("update-keys.txt").exists() || source.as_deref() == Some(dir));
    ensure!(
        !inside,
        "{} is inside a code repository. The private key must stay out of it, so pick a folder on a USB drive.",
        target.display()
    );
    Ok(())
}

pub fn keygen(path: &Path, cost: Cost, ask: Ask) -> Result<VerifyingKey> {
    refuse_repo(path)?;
    ensure!(fs::symlink_metadata(path).is_err(), "{} already exists and will not be overwritten", path.display());
    let passphrase = ask("New passphrase (nothing is shown while you type): ")?;
    ensure!(
        passphrase.chars().count() >= MIN_PASSPHRASE,
        "the passphrase must have at least {MIN_PASSPHRASE} characters; four or more random words work well"
    );
    let again = ask("Type it again: ")?;
    ensure!(*passphrase == *again, "the two passphrases are different; no key was created");
    let key = keyfile::generate()?;
    let sealed = keyfile::seal(&key, &passphrase, cost)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("could not create {}", path.display()))?;
    let written = file.write_all(sealed.as_bytes()).and_then(|_| file.sync_all());
    drop(file);
    let checked = written
        .context("could not write the key file")
        .and_then(|_| read_key_file(path))
        .and_then(|text| keyfile::unseal(&text, &passphrase))
        .and_then(|back| {
            ensure!(back.verifying_key() == key.verifying_key(), "the saved key file does not match the new key");
            Ok(())
        });
    if let Err(e) = checked {
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(key.verifying_key())
}

fn read_key_file(path: &Path) -> Result<Zeroizing<String>> {
    let file = File::open(path).with_context(|| format!("could not open the key file {}", path.display()))?;
    let mut text = Zeroizing::new(String::new());
    file.take(MAX_KEY_FILE).read_to_string(&mut text).context("could not read the key file")?;
    Ok(text)
}

fn version_of(name: &str) -> Option<&str> {
    let version = name.strip_prefix("DwarpalSetup-")?.strip_suffix(".exe")?;
    let (core, pre) = version.split_once('-').map_or((version, None), |(c, p)| (c, Some(p)));
    let number = |n: &str| n.parse::<u64>().is_ok_and(|v| v.to_string() == n);
    let core_ok = core.split('.').count() == 3 && core.split('.').all(number);
    let pre_ok = pre.is_none_or(|p| {
        p.split('.').all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    });
    (core_ok && pre_ok).then_some(version)
}

pub fn describe(installer: &Path) -> Result<Update> {
    let name = installer.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let Some(version) = version_of(name) else {
        bail!("the installer must be named DwarpalSetup-<version>.exe, for example DwarpalSetup-1.2.3.exe");
    };
    let mut file = File::open(installer).with_context(|| format!("could not open {}", installer.display()))?;
    let (size, sha256) = verify::measure(&mut file).with_context(|| format!("reading {}", installer.display()))?;
    ensure!(size > 0, "{} is empty", installer.display());
    Ok(Update { version: version.into(), file: name.into(), size, sha256 })
}

pub fn signature_path(installer: &Path) -> PathBuf {
    let name = installer.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    installer.with_file_name(verify::signature_name(name))
}

pub fn sign(installer: &Path, key_file: &Path, ask: Ask) -> Result<(Update, VerifyingKey, PathBuf)> {
    let update = describe(installer)?;
    let sealed = read_key_file(key_file)?;
    keyfile::check(&sealed)?;
    let passphrase = ask(&format!("Passphrase to sign {}: ", update.file))?;
    let key = keyfile::unseal(&sealed, &passphrase)?;
    let text = verify::format_signature(&key.sign(&verify::message(&update)?));
    verify::verify(&[key.verifying_key()], &update, text.as_bytes())?;
    let out = signature_path(installer);
    fs::write(&out, text).with_context(|| format!("could not write {}", out.display()))?;
    Ok((update, key.verifying_key(), out))
}

pub fn verify_files(installer: &Path, keys_file: &Path) -> Result<Update> {
    let keys = fs::read_to_string(keys_file).with_context(|| format!("could not read {}", keys_file.display()))?;
    let keys = verify::parse_keys(&keys)?;
    let path = signature_path(installer);
    let mut signature = vec![];
    File::open(&path)
        .with_context(|| format!("could not open {}", path.display()))?
        .take(verify::MAX_SIGNATURE_FILE as u64 + 1)
        .read_to_end(&mut signature)?;
    let update = describe(installer)?;
    verify::verify(&keys, &update, &signature)?;
    Ok(update)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const CHEAP: Cost = Cost { memory_kib: 64, passes: 1, lanes: 1 };
    const PASS: &str = "throwaway words for tests";

    fn typed(answers: &[&str]) -> impl FnMut(&str) -> Result<Zeroizing<String>> {
        let mut left: Vec<String> = answers.iter().rev().map(|s| s.to_string()).collect();
        move |_| left.pop().map(Zeroizing::new).context("asked too often")
    }

    fn new_key(dir: &TempDir, name: &str) -> (PathBuf, VerifyingKey) {
        let path = dir.path().join(name);
        let public = keygen(&path, CHEAP, &mut typed(&[PASS, PASS])).unwrap();
        (path, public)
    }

    fn setup() -> (TempDir, PathBuf, VerifyingKey, PathBuf, PathBuf) {
        let dir = TempDir::new().unwrap();
        let (key, public) = new_key(&dir, "a.key");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let installer = out.join("DwarpalSetup-1.2.3.exe");
        fs::write(&installer, b"pretend installer").unwrap();
        let keys = out.join("keys.txt");
        fs::write(&keys, format!("{}\n", hex::encode(public.to_bytes()))).unwrap();
        (dir, key, public, installer, keys)
    }

    #[test]
    fn signs_and_verifies() {
        let (_dir, key, public, installer, keys) = setup();
        let (update, used, sig) = sign(&installer, &key, &mut typed(&[PASS])).unwrap();
        assert_eq!(used, public);
        assert_eq!(update.version, "1.2.3");
        assert_eq!(update.size, 17);
        assert!(sig.ends_with("DwarpalSetup-1.2.3.exe.sig"));
        assert_eq!(verify_files(&installer, &keys).unwrap(), update);

        fs::write(&installer, b"pretend installeR").unwrap();
        assert!(verify_files(&installer, &keys).is_err());
        fs::write(&installer, b"pretend installer").unwrap();
        verify_files(&installer, &keys).unwrap();

        let renamed = installer.with_file_name("DwarpalSetup-9.9.9.exe");
        fs::copy(&installer, &renamed).unwrap();
        fs::copy(&sig, signature_path(&renamed)).unwrap();
        assert!(verify_files(&renamed, &keys).is_err());

        fs::write(&keys, "").unwrap();
        assert!(verify_files(&installer, &keys).is_err());
        fs::remove_file(&sig).unwrap();
        assert!(verify_files(&installer, &keys).is_err());
    }

    #[test]
    fn a_second_key_can_take_over() {
        let (dir, _, public, installer, keys) = setup();
        let (next, next_public) = new_key(&dir, "b.key");
        sign(&installer, &next, &mut typed(&[PASS])).unwrap();
        assert!(verify_files(&installer, &keys).is_err());
        let both = [public, next_public].map(|k| hex::encode(k.to_bytes())).join("\n");
        fs::write(&keys, both).unwrap();
        verify_files(&installer, &keys).unwrap();
    }

    #[test]
    fn never_overwrites_a_key() {
        let (_dir, key, _, _, _) = setup();
        let before = fs::read(&key).unwrap();
        let err = keygen(&key, CHEAP, &mut typed(&[PASS, PASS])).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(fs::read(&key).unwrap(), before);
    }

    #[test]
    fn never_writes_a_key_into_a_repo() {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        for path in [here.join("x.key"), here.join("../../x.key"), here.join("src/../x.key")] {
            let err = keygen(&path, CHEAP, &mut typed(&[PASS, PASS])).unwrap_err();
            assert!(err.to_string().contains("repository"), "{err}");
            assert!(!path.exists());
        }
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("proj/sub")).unwrap();
        fs::write(dir.path().join("proj/.git"), "gitdir: elsewhere").unwrap();
        assert!(keygen(&dir.path().join("proj/sub/x.key"), CHEAP, &mut typed(&[PASS, PASS])).is_err());
        assert!(keygen(&dir.path().join("missing/x.key"), CHEAP, &mut typed(&[PASS, PASS])).is_err());
    }

    #[test]
    fn refuses_weak_or_mistyped_passphrases() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("x.key");
        assert!(keygen(&path, CHEAP, &mut typed(&["short", "short"])).is_err());
        assert!(keygen(&path, CHEAP, &mut typed(&[PASS, "something else entirely"])).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn key_file_is_encrypted_and_tamper_evident() {
        let (_dir, key, _, installer, _) = setup();
        let text = fs::read_to_string(&key).unwrap();
        let seed = keyfile::unseal(&text, PASS).unwrap().to_bytes();
        assert!(!text.contains(&hex::encode(seed)));
        assert!(!text.contains(PASS));
        assert!(sign(&installer, &key, &mut typed(&["not the passphrase"])).is_err());
        assert!(!signature_path(&installer).exists());
        for (i, line) in text.lines().enumerate().skip(1) {
            let last = line.chars().last().unwrap();
            let changed = format!("{}{}", &line[..line.len() - 1], if last == '1' { '2' } else { '1' });
            let bad: Vec<&str> = text.lines().enumerate().map(|(n, l)| if n == i { &changed[..] } else { l }).collect();
            assert!(keyfile::unseal(&bad.join("\n"), PASS).is_err(), "line {i}");
        }
        assert!(keyfile::unseal(&text.replace("argon2id 64 1 1", "argon2id 4294967295 1 1"), PASS).is_err());
        assert!(keyfile::unseal(&text[..text.len() / 2], PASS).is_err());
        assert!(keyfile::unseal("hello", PASS).is_err());
    }

    #[test]
    fn two_keys_are_never_the_same() {
        let dir = TempDir::new().unwrap();
        assert_ne!(new_key(&dir, "a.key").1, new_key(&dir, "b.key").1);
    }

    #[test]
    fn only_signs_properly_named_installers() {
        assert_eq!(version_of("DwarpalSetup-1.2.3.exe"), Some("1.2.3"));
        assert_eq!(version_of("DwarpalSetup-1.2.3-rc.1.exe"), Some("1.2.3-rc.1"));
        for bad in [
            "setup.exe",
            "DwarpalSetup-1.2.exe",
            "DwarpalSetup-01.2.3.exe",
            "DwarpalSetup-+1.2.3.exe",
            "DwarpalSetup-1.2.3.4.exe",
            "DwarpalSetup-1.2.3-.exe",
            "DwarpalSetup-1.2.3 (1).exe",
            "DwarpalSetup-1.2.3+b.exe",
            "dwarpalsetup-1.2.3.exe",
        ] {
            assert_eq!(version_of(bad), None, "{bad}");
        }
    }
}
