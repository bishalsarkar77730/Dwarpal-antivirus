use sha2::{Digest, Sha256};

pub const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn b58_digit(c: u8) -> Option<u8> {
    BASE58.iter().position(|&a| a == c).map(|p| p as u8)
}

pub fn is_base58(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| b58_digit(c).is_some())
}

pub fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let mut le: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.bytes() {
        let mut carry = b58_digit(c)? as u32;
        for b in le.iter_mut() {
            carry += (*b as u32) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            le.push(carry as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut out = vec![0u8; zeros];
    out.extend(le.iter().rev());
    Some(out)
}

pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(data)).into()
}

pub fn base58check_decode(s: &str) -> Option<Vec<u8>> {
    let raw = base58_decode(s)?;
    if raw.len() < 5 {
        return None;
    }
    let (payload, check) = raw.split_at(raw.len() - 4);
    (double_sha256(payload)[..4] == *check).then(|| payload.to_vec())
}

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.iter().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.iter().map(|c| c & 31));
    v
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bech32Variant {
    Bech32,
    Bech32m,
}

pub fn bech32_decode(s: &str) -> Option<(String, Vec<u8>, Bech32Variant)> {
    if s.len() > 90 || !s.is_ascii() {
        return None;
    }
    let has_lower = s.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = s.bytes().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    let s = s.to_ascii_lowercase();
    let sep = s.rfind('1')?;
    if sep == 0 || sep + 7 > s.len() {
        return None;
    }
    let hrp = &s.as_bytes()[..sep];
    if hrp.iter().any(|&c| !(33..=126).contains(&c)) {
        return None;
    }
    let data: Vec<u8> = s.as_bytes()[sep + 1..]
        .iter()
        .map(|c| BECH32.iter().position(|a| a == c).map(|p| p as u8))
        .collect::<Option<_>>()?;
    let mut values = hrp_expand(hrp);
    values.extend(&data);
    let variant = match polymod(&values) {
        1 => Bech32Variant::Bech32,
        BECH32M_CONST => Bech32Variant::Bech32m,
        _ => return None,
    };
    let payload = data[..data.len() - 6].to_vec();
    Some((String::from_utf8_lossy(hrp).into_owned(), payload, variant))
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv = (1u32 << to) - 1;
    let mut out = Vec::new();
    for &v in data {
        if (v as u32) >> from != 0 {
            return None;
        }
        acc = (acc << from) | v as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

pub fn segwit_decode(expected_hrp: &str, s: &str) -> Option<(u8, Vec<u8>)> {
    let (hrp, data, variant) = bech32_decode(s)?;
    if hrp != expected_hrp || data.is_empty() {
        return None;
    }
    let version = data[0];
    if version > 16 {
        return None;
    }
    let program = convert_bits(&data[1..], 5, 8, false)?;
    if !(2..=40).contains(&program.len()) {
        return None;
    }
    match (version, variant) {
        (0, Bech32Variant::Bech32) if program.len() == 20 || program.len() == 32 => Some((0, program)),
        (1..=16, Bech32Variant::Bech32m) => Some((version, program)),
        _ => None,
    }
}

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];
const KECCAK_ROT: [u32; 24] =
    [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const KECCAK_PI: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

fn keccak_f(st: &mut [u64; 25]) {
    for rc in KECCAK_RC {
        let mut c = [0u64; 5];
        for (x, cx) in c.iter_mut().enumerate() {
            *cx = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                st[x + 5 * y] ^= d;
            }
        }
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let next = st[j];
            st[j] = t.rotate_left(KECCAK_ROT[i]);
            t = next;
        }
        for y in 0..5 {
            let row = [st[5 * y], st[5 * y + 1], st[5 * y + 2], st[5 * y + 3], st[5 * y + 4]];
            for x in 0..5 {
                st[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        st[0] ^= rc;
    }
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut st = [0u64; 25];
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    let last = padded.len() - 1;
    padded[last] |= 0x80;
    for block in padded.chunks(RATE) {
        for (i, lane) in block.chunks(8).enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(lane);
            st[i] ^= u64::from_le_bytes(b);
        }
        keccak_f(&mut st);
    }
    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&st[i].to_le_bytes());
    }
    out
}

pub const MONERO_BLOCK_CHARS: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

pub fn monero_base58_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 8 / 11 + 8);
    for chunk in bytes.chunks(11) {
        let n = MONERO_BLOCK_CHARS.iter().position(|&l| l == chunk.len())?;
        let mut num: u128 = 0;
        for &c in chunk {
            num = num * 58 + b58_digit(c)? as u128;
        }
        if n < 16 && num >> (8 * n) != 0 {
            return None;
        }
        let be = num.to_be_bytes();
        out.extend_from_slice(&be[16 - n..]);
    }
    Some(out)
}

#[cfg(test)]
pub mod encode {
    use super::*;

    pub fn base58(data: &[u8]) -> String {
        let mut digits: Vec<u8> = Vec::new();
        for &b in data {
            let mut carry = b as u32;
            for d in digits.iter_mut() {
                carry += (*d as u32) << 8;
                *d = (carry % 58) as u8;
                carry /= 58;
            }
            while carry > 0 {
                digits.push((carry % 58) as u8);
                carry /= 58;
            }
        }
        let zeros = data.iter().take_while(|&&b| b == 0).count();
        let mut s = "1".repeat(zeros);
        s.extend(digits.iter().rev().map(|&d| BASE58[d as usize] as char));
        s
    }

    pub fn base58check(payload: &[u8]) -> String {
        let mut v = payload.to_vec();
        v.extend_from_slice(&double_sha256(payload)[..4]);
        base58(&v)
    }

    pub fn monero_base58(data: &[u8]) -> String {
        let mut s = String::new();
        for chunk in data.chunks(8) {
            let mut num: u128 = 0;
            for &b in chunk {
                num = (num << 8) | b as u128;
            }
            let width = MONERO_BLOCK_CHARS[chunk.len()];
            let mut block = vec![b'1'; width];
            for slot in block.iter_mut().rev() {
                *slot = BASE58[(num % 58) as usize];
                num /= 58;
            }
            s.push_str(std::str::from_utf8(&block).unwrap());
        }
        s
    }

    pub fn monero_address(prefix: u8, body_len: usize, seed: u8) -> String {
        let mut data = vec![prefix];
        data.extend((0..body_len).map(|i| seed.wrapping_mul(31).wrapping_add((i as u8).wrapping_mul(7))));
        let check = keccak256(&data);
        data.extend_from_slice(&check[..4]);
        monero_base58(&data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak_matches_known_vectors() {
        assert_eq!(hex::encode(keccak256(b"")), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
        assert_eq!(hex::encode(keccak256(b"abc")), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
        let long = vec![0x61u8; 200];
        assert_ne!(keccak256(&long), keccak256(&long[..199]));
    }

    #[test]
    fn base58_round_trips() {
        for data in [vec![0u8, 0, 1, 2, 3], vec![255; 25], vec![0x41; 21]] {
            assert_eq!(base58_decode(&encode::base58(&data)).unwrap(), data);
        }
        assert!(base58_decode("0OIl").is_none());
        let s = encode::base58check(&[0, 1, 2, 3]);
        assert_eq!(base58check_decode(&s).unwrap(), vec![0, 1, 2, 3]);
    }

    #[test]
    fn bech32_spec_vectors() {
        assert!(bech32_decode("A12UEL5L").is_some());
        assert!(bech32_decode("a12uel5l").is_some());
        assert!(bech32_decode("A1LQFN3A").is_some_and(|(_, _, v)| v == Bech32Variant::Bech32m));
        assert!(bech32_decode("A12uEL5L").is_none());
        assert!(bech32_decode("pzry9x0s0muk").is_none());
        let (v, p) = segwit_decode("bc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").unwrap();
        assert_eq!((v, hex::encode(p)), (0, "751e76e8199196d454941c45d1b3a323f1433bd6".to_string()));
        assert!(segwit_decode("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0").is_some());
        assert!(segwit_decode("bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").is_none());
        assert!(segwit_decode("bc", "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_none());
        assert!(segwit_decode("tb", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").is_none());
    }

    #[test]
    fn monero_base58_round_trips() {
        let addr = encode::monero_address(18, 64, 3);
        assert_eq!(addr.len(), 95);
        let raw = monero_base58_decode(&addr).unwrap();
        assert_eq!(raw.len(), 69);
        assert_eq!(raw[0], 18);
    }
}
