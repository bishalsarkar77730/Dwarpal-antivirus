use anyhow::{bail, ensure, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

const HEADER: &str = "dwarpal-update-private-key-v1";
const DAMAGED: &str = "this is not a Dwarpal update key file, or it is damaged";
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_PASSES: u32 = 16;
const MAX_LANES: u32 = 4;

#[derive(Debug, Clone, Copy)]
pub struct Cost {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

pub const STRONG: Cost = Cost { memory_kib: 256 * 1024, passes: 4, lanes: 1 };

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| anyhow::anyhow!("Windows could not provide random numbers: {e}"))?;
    Ok(out)
}

fn cipher(passphrase: &str, salt: &[u8], cost: Cost) -> Result<XChaCha20Poly1305> {
    let params = Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(32))
        .map_err(|e| anyhow::anyhow!("key settings are not valid: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut_slice())
        .map_err(|e| anyhow::anyhow!("could not process the passphrase: {e}"))?;
    XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| anyhow::anyhow!("could not set up encryption"))
}

pub fn generate() -> Result<SigningKey> {
    let seed = Zeroizing::new(random::<32>()?);
    Ok(SigningKey::from_bytes(&seed))
}

pub fn seal(key: &SigningKey, passphrase: &str, cost: Cost) -> Result<String> {
    let salt = random::<16>()?;
    let nonce = random::<24>()?;
    let head = format!(
        "{HEADER}\npublic {}\nargon2id {} {} {}\nsalt {}\nnonce {}\n",
        hex::encode(key.verifying_key().to_bytes()),
        cost.memory_kib,
        cost.passes,
        cost.lanes,
        hex::encode(salt),
        hex::encode(nonce),
    );
    let seed = Zeroizing::new(key.to_bytes());
    let sealed = cipher(passphrase, &salt, cost)?
        .encrypt(&XNonce::from(nonce), Payload { msg: seed.as_slice(), aad: head.as_bytes() })
        .map_err(|_| anyhow::anyhow!("could not encrypt the key"))?;
    Ok(format!("{head}sealed {}\n", hex::encode(sealed)))
}

struct Parsed {
    head: String,
    public: [u8; 32],
    cost: Cost,
    salt: [u8; 16],
    nonce: [u8; 24],
    sealed: [u8; 48],
}

fn field<const N: usize>(line: &str, name: &str) -> Result<[u8; N]> {
    let value = line.strip_prefix(name).and_then(|v| v.strip_prefix(' ')).context(DAMAGED)?;
    let mut out = [0u8; N];
    hex::decode_to_slice(value, &mut out).ok().context(DAMAGED)?;
    Ok(out)
}

fn parse(text: &str) -> Result<Parsed> {
    let lines: Vec<&str> = text.lines().collect();
    let [header, public, kdf, salt, nonce, sealed] = lines[..] else { bail!(DAMAGED) };
    ensure!(header == HEADER, DAMAGED);
    let numbers = kdf
        .strip_prefix("argon2id ")
        .and_then(|v| v.split(' ').map(|n| n.parse::<u32>().ok()).collect::<Option<Vec<u32>>>())
        .context(DAMAGED)?;
    let [memory_kib, passes, lanes] = numbers[..] else { bail!(DAMAGED) };
    ensure!(memory_kib <= MAX_MEMORY_KIB && passes <= MAX_PASSES && lanes <= MAX_LANES, DAMAGED);
    Ok(Parsed {
        head: format!("{}\n", lines[..5].join("\n")),
        public: field(public, "public")?,
        cost: Cost { memory_kib, passes, lanes },
        salt: field(salt, "salt")?,
        nonce: field(nonce, "nonce")?,
        sealed: field(sealed, "sealed")?,
    })
}

pub fn check(text: &str) -> Result<()> {
    parse(text).map(|_| ())
}

pub fn unseal(text: &str, passphrase: &str) -> Result<SigningKey> {
    let p = parse(text)?;
    let seed = cipher(passphrase, &p.salt, p.cost)?
        .decrypt(&XNonce::from(p.nonce), Payload { msg: &p.sealed, aad: p.head.as_bytes() })
        .map(Zeroizing::new)
        .map_err(|_| anyhow::anyhow!("wrong passphrase, or the key file is damaged"))?;
    let key = SigningKey::try_from(seed.as_slice()).ok().context(DAMAGED)?;
    ensure!(key.verifying_key().to_bytes() == p.public, DAMAGED);
    Ok(key)
}
