use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{self, Read};

pub const MAX_KEYS: usize = 2;
pub const MAX_SIGNATURE_FILE: usize = 1024;
const DOMAIN: &str = "dwarpal-update-installer-v1";
const SIGNATURE_HEADER: &str = "dwarpal-update-signature-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    NoKeys,
    BadKeys(String),
    BadUpdate(String),
    Malformed,
    Mismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoKeys => f.write_str("there is no update key"),
            Error::BadKeys(why) => write!(f, "the update key list is not valid: {why}"),
            Error::BadUpdate(why) => f.write_str(why),
            Error::Malformed => f.write_str("the signature file is damaged or is not a Dwarpal update signature"),
            Error::Mismatch => {
                f.write_str("the signature does not match this installer, its name, its version or the update key")
            }
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub version: String,
    pub file: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

pub fn installer_name(version: &str) -> String {
    format!("DwarpalSetup-{version}.exe")
}

pub fn signature_name(installer: &str) -> String {
    format!("{installer}.sig")
}

fn plain(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub fn message(update: &Update) -> Result<Vec<u8>, Error> {
    if !plain(&update.version) || !plain(&update.file) {
        return Err(Error::BadUpdate("the version or the installer name has characters that are not allowed".into()));
    }
    let hash = hex::encode(update.sha256);
    Ok(format!("{DOMAIN}\n{}\n{}\n{}\n{hash}\n", update.version, update.file, update.size).into_bytes())
}

pub fn parse_keys(text: &str) -> Result<Vec<VerifyingKey>, Error> {
    let mut keys: Vec<VerifyingKey> = vec![];
    for line in text.trim_start_matches('\u{feff}').lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut raw = [0u8; 32];
        if hex::decode_to_slice(line, &mut raw).is_err() {
            return Err(Error::BadKeys("every line must be one public key of 64 hex characters".into()));
        }
        let key = VerifyingKey::from_bytes(&raw)
            .ok()
            .filter(|k| !k.is_weak())
            .ok_or_else(|| Error::BadKeys(format!("{line} is not a usable ed25519 public key")))?;
        if keys.contains(&key) {
            return Err(Error::BadKeys(format!("{line} is listed twice")));
        }
        keys.push(key);
    }
    if keys.len() > MAX_KEYS {
        return Err(Error::BadKeys(format!("at most {MAX_KEYS} keys are allowed")));
    }
    Ok(keys)
}

pub fn format_signature(signature: &Signature) -> String {
    format!("{SIGNATURE_HEADER}\n{}\n", hex::encode(signature.to_bytes()))
}

pub fn parse_signature(data: &[u8]) -> Result<Signature, Error> {
    if data.len() > MAX_SIGNATURE_FILE {
        return Err(Error::Malformed);
    }
    let text = std::str::from_utf8(data).map_err(|_| Error::Malformed)?;
    let lines: Vec<&str> = text.lines().collect();
    let [header, value] = lines[..] else { return Err(Error::Malformed) };
    let mut raw = [0u8; 64];
    if header != SIGNATURE_HEADER || hex::decode_to_slice(value, &mut raw).is_err() {
        return Err(Error::Malformed);
    }
    Ok(Signature::from_bytes(&raw))
}

pub fn verify(keys: &[VerifyingKey], update: &Update, signature: &[u8]) -> Result<(), Error> {
    if keys.is_empty() {
        return Err(Error::NoKeys);
    }
    let signature = parse_signature(signature)?;
    let message = message(update)?;
    if keys.iter().any(|k| k.verify_strict(&message, &signature).is_ok()) {
        Ok(())
    } else {
        Err(Error::Mismatch)
    }
}

pub fn measure(reader: &mut impl Read) -> io::Result<(u64, [u8; 32])> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, hasher.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn update() -> Update {
        let (size, sha256) = measure(&mut &b"installer bytes"[..]).unwrap();
        Update { version: "0.5.0".into(), file: installer_name("0.5.0"), size, sha256 }
    }

    fn sign(k: &SigningKey, u: &Update) -> Vec<u8> {
        format_signature(&k.sign(&message(u).unwrap())).into_bytes()
    }

    fn line(k: &SigningKey) -> String {
        hex::encode(k.verifying_key().to_bytes())
    }

    #[test]
    fn message_layout_is_fixed() {
        let u = Update { version: "1.2.3".into(), file: "DwarpalSetup-1.2.3.exe".into(), size: 7, sha256: [0xab; 32] };
        let expected = format!("dwarpal-update-installer-v1\n1.2.3\nDwarpalSetup-1.2.3.exe\n7\n{}\n", "ab".repeat(32));
        assert_eq!(message(&u).unwrap(), expected.into_bytes());
    }

    #[test]
    fn accepts_a_valid_signature_from_either_key() {
        let keys = parse_keys(&format!("{}\r\n{}\r\n", line(&key(1)), line(&key(2)))).unwrap();
        assert_eq!(verify(&keys, &update(), &sign(&key(1), &update())), Ok(()));
        assert_eq!(verify(&keys, &update(), &sign(&key(2), &update())), Ok(()));
        assert_eq!(verify(&keys, &update(), &sign(&key(3), &update())), Err(Error::Mismatch));
        assert_eq!(verify(&keys[..1], &update(), &sign(&key(2), &update())), Err(Error::Mismatch));
    }

    #[test]
    fn binds_every_field() {
        let keys = [key(1).verifying_key()];
        let sig = sign(&key(1), &update());
        let other_hash = measure(&mut &b"installer bytez"[..]).unwrap().1;
        for changed in [
            Update { version: "0.6.0".into(), ..update() },
            Update { file: installer_name("0.6.0"), ..update() },
            Update { size: update().size + 1, ..update() },
            Update { sha256: other_hash, ..update() },
        ] {
            assert_eq!(verify(&keys, &changed, &sig), Err(Error::Mismatch), "{changed:?}");
        }
    }

    #[test]
    fn a_signature_without_the_fixed_text_does_not_count() {
        let keys = [key(1).verifying_key()];
        let full = message(&update()).unwrap();
        let bare = &full[DOMAIN.len() + 1..];
        let sig = format_signature(&key(1).sign(bare));
        assert_eq!(verify(&keys, &update(), sig.as_bytes()), Err(Error::Mismatch));
    }

    #[test]
    fn rejects_damaged_signature_files() {
        let keys = [key(1).verifying_key()];
        let good = sign(&key(1), &update());
        for cut in 0..good.len() - 1 {
            assert_eq!(verify(&keys, &update(), &good[..cut]), Err(Error::Malformed), "cut at {cut}");
        }
        let text = String::from_utf8(good.clone()).unwrap();
        let bad = [
            b"<html>Not Found</html>".to_vec(),
            vec![0xff; 200],
            vec![b'a'; MAX_SIGNATURE_FILE + 1],
            format!("{text}extra\n").into_bytes(),
            text.replace("-v1", "-v2").into_bytes(),
            text.lines().last().unwrap().as_bytes().to_vec(),
        ];
        for b in &bad {
            assert_eq!(verify(&keys, &update(), b), Err(Error::Malformed));
        }
        let zeros = format!("{SIGNATURE_HEADER}\n{}\n", "0".repeat(128));
        assert_eq!(verify(&keys, &update(), zeros.as_bytes()), Err(Error::Mismatch));
        assert_eq!(verify(&keys, &update(), text.replace('\n', "\r\n").as_bytes()), Ok(()));
    }

    #[test]
    fn needs_a_key() {
        assert_eq!(parse_keys("\n  \r\n"), Ok(vec![]));
        assert_eq!(verify(&[], &update(), &sign(&key(1), &update())), Err(Error::NoKeys));
    }

    #[test]
    fn rejects_bad_key_lists() {
        let (a, b, c) = (line(&key(1)), line(&key(2)), line(&key(3)));
        let weak = format!("01{}", "0".repeat(62));
        for bad in [format!("{a}\n{a}"), format!("{a}\n{b}\n{c}"), a[..63].to_string(), format!("{a}\nhello"), weak] {
            assert!(matches!(parse_keys(&bad), Err(Error::BadKeys(_))), "{bad}");
        }
    }

    #[test]
    fn refuses_names_that_could_confuse_the_message() {
        for bad in ["", "1.0.0\n2", "a b", "../x", "é"] {
            assert!(message(&Update { version: bad.into(), ..update() }).is_err());
            assert!(message(&Update { file: bad.into(), ..update() }).is_err());
        }
    }
}
