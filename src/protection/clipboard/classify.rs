use super::crypto::{
    base58_decode, base58check_decode, bech32_decode, is_base58, keccak256, monero_base58_decode, segwit_decode,
};
use serde::Serialize;
use std::fmt;

pub const MAX_TEXT_CHARS: usize = 400;

pub const UPI_HANDLES: &[&str] = &[
    "okaxis",
    "okhdfcbank",
    "oksbi",
    "okicici",
    "okbizaxis",
    "ybl",
    "ibl",
    "axl",
    "paytm",
    "pthdfc",
    "ptaxis",
    "ptsbi",
    "ptyes",
    "upi",
    "apl",
    "yapl",
    "rapl",
    "axisbank",
    "axisb",
    "hdfcbank",
    "icici",
    "sbi",
    "kotak",
    "kmbl",
    "idfcbank",
    "idfcfirst",
    "indus",
    "federal",
    "fbl",
    "rbl",
    "yesbank",
    "yesbankltd",
    "ikwik",
    "freecharge",
    "airtel",
    "mairtel",
    "jio",
    "jupiteraxis",
    "fam",
    "slice",
    "naviaxis",
    "waaxis",
    "wahdfcbank",
    "wasbi",
    "waicici",
    "abfspay",
    "timecosmos",
    "pockets",
    "ezeepay",
    "aubank",
    "barodampay",
    "boi",
    "cnrb",
    "pnb",
    "unionbank",
    "uboi",
    "citi",
    "hsbc",
    "sc",
    "dbs",
    "centralbank",
    "mahb",
    "indianbank",
    "iob",
    "ucobank",
    "kvb",
    "kbl",
    "cub",
    "dlb",
    "equitas",
    "ujjivan",
    "superyes",
    "dhani",
    "postbank",
    "ippb",
    "imobile",
    "pingpay",
    "okpay",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Kind {
    Upi,
    BankAccount,
    Ifsc,
    Bitcoin,
    Ethereum,
    Tron,
    Solana,
    Litecoin,
    Monero,
    Iban,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Upi => "UPI ID",
            Kind::BankAccount => "bank account",
            Kind::Ifsc => "IFSC code",
            Kind::Bitcoin => "Bitcoin address",
            Kind::Ethereum => "Ethereum address",
            Kind::Tron => "TRON address",
            Kind::Solana => "Solana address",
            Kind::Litecoin => "Litecoin address",
            Kind::Monero => "Monero address",
            Kind::Iban => "IBAN",
        }
    }

    pub fn with_article(self) -> String {
        let n = self.name();
        let article = match self {
            Kind::Ifsc | Kind::Ethereum | Kind::Iban => "an",
            _ => "a",
        };
        let n = if self == Kind::BankAccount { "bank account number" } else { n };
        format!("{article} {n}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Check {
    Verified,
    NoChecksum,
    Failed,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Ident {
    pub kind: Kind,
    pub value: String,
    pub check: Check,
    pub note: &'static str,
}

impl fmt::Debug for Ident {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ident({:?}, {}, {:?})", self.kind, self.redacted(), self.check)
    }
}

impl Ident {
    fn new(kind: Kind, value: impl Into<String>, check: Check, note: &'static str) -> Self {
        Ident { kind, value: value.into(), check, note }
    }

    pub fn valid(&self) -> bool {
        self.check != Check::Failed
    }

    pub fn redacted(&self) -> String {
        format!("{} {}", self.kind.name(), mask(self.kind, &self.value))
    }
}

fn ends(s: &str, head: usize, tail: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= head + tail + 1 {
        let keep = (chars.len() / 3).max(1).min(chars.len());
        return format!("{}…", chars[..keep].iter().collect::<String>());
    }
    let h: String = chars[..head].iter().collect();
    let t: String = chars[chars.len() - tail..].iter().collect();
    if tail == 0 {
        format!("{h}…")
    } else {
        format!("{h}…{t}")
    }
}

pub fn mask(kind: Kind, value: &str) -> String {
    match kind {
        Kind::Upi => match value.split_once('@') {
            Some((name, handle)) => format!("{}…@{handle}", name.chars().take(2).collect::<String>()),
            None => ends(value, 2, 0),
        },
        Kind::BankAccount => match value.split_once('/') {
            Some((acct, ifsc)) => {
                let last: String = acct.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
                format!("…{last} at {}", ifsc.chars().take(4).collect::<String>())
            }
            None => ends(value, 0, 4),
        },
        Kind::Ifsc => ends(value, 5, 0),
        Kind::Iban => ends(value, 4, 4),
        _ => ends(value, 6, 4),
    }
}

fn upi(text: &str) -> Option<Ident> {
    let (name, handle) = text.split_once('@')?;
    if !(2..=256).contains(&name.len())
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        || !(2..=32).contains(&handle.len())
        || !handle.bytes().all(|c| c.is_ascii_alphanumeric())
        || !handle.bytes().next().is_some_and(|c| c.is_ascii_alphabetic())
    {
        return None;
    }
    let value = format!("{}@{}", name.to_ascii_lowercase(), handle.to_ascii_lowercase());
    let known = UPI_HANDLES.contains(&handle.to_ascii_lowercase().as_str());
    Some(if known {
        Ident::new(Kind::Upi, value, Check::NoChecksum, "known bank handle")
    } else {
        Ident::new(Kind::Upi, value, Check::Failed, "unrecognised UPI handle")
    })
}

pub fn is_ifsc(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 11
        && b[..4].iter().all(|c| c.is_ascii_uppercase())
        && b[4] == b'0'
        && b[5..].iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

fn ethereum(t: &str) -> Option<Ident> {
    let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    if hex.len() != 40 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex.to_ascii_lowercase();
    let value = format!("0x{lower}");
    let has_lower = hex.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = hex.bytes().any(|c| c.is_ascii_uppercase());
    if !(has_lower && has_upper) {
        return Some(Ident::new(Kind::Ethereum, value, Check::NoChecksum, "no EIP-55 checksum (all one case)"));
    }
    let hash = keccak256(lower.as_bytes());
    let ok = hex.bytes().enumerate().all(|(i, c)| {
        let nibble = if i % 2 == 0 { hash[i / 2] >> 4 } else { hash[i / 2] & 0x0f };
        if c.is_ascii_digit() {
            true
        } else {
            c.is_ascii_uppercase() == (nibble >= 8)
        }
    });
    Some(if ok {
        Ident::new(Kind::Ethereum, value, Check::Verified, "EIP-55 checksum ok")
    } else {
        Ident::new(Kind::Ethereum, value, Check::Failed, "EIP-55 checksum mismatch")
    })
}

fn segwit(t: &str) -> Option<Ident> {
    let lower = t.to_ascii_lowercase();
    let (kind, hrp) = if lower.starts_with("bc1") {
        (Kind::Bitcoin, "bc")
    } else if lower.starts_with("ltc1") {
        (Kind::Litecoin, "ltc")
    } else {
        return None;
    };
    if !(14..=90).contains(&t.len()) {
        return None;
    }
    if bech32_decode(t).is_none() && !lower.bytes().skip(hrp.len() + 1).all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(match segwit_decode(hrp, t) {
        Some(_) => Ident::new(kind, lower, Check::Verified, "bech32 checksum ok"),
        None => Ident::new(kind, lower, Check::Failed, "bech32 checksum mismatch"),
    })
}

fn monero(t: &str) -> Option<Ident> {
    if !(t.len() == 95 || t.len() == 106) || !(t.starts_with('4') || t.starts_with('8')) || !is_base58(t) {
        return None;
    }
    let ok = monero_base58_decode(t).is_some_and(|raw| {
        let expected = if t.len() == 95 { 69 } else { 77 };
        raw.len() == expected
            && matches!(raw[0], 18 | 42 | 19)
            && keccak256(&raw[..raw.len() - 4])[..4] == raw[raw.len() - 4..]
    });
    Some(if ok {
        Ident::new(Kind::Monero, t, Check::Verified, "Keccak checksum ok")
    } else {
        Ident::new(Kind::Monero, t, Check::Failed, "Keccak checksum mismatch")
    })
}

fn base58_address(t: &str) -> Option<Ident> {
    if !(25..=35).contains(&t.len()) || !is_base58(t) {
        return None;
    }
    let kind = match t.as_bytes()[0] {
        b'1' | b'3' => Kind::Bitcoin,
        b'L' | b'M' => Kind::Litecoin,
        b'T' if t.len() == 34 => Kind::Tron,
        _ => return None,
    };
    let payload = base58check_decode(t).filter(|p| p.len() == 21);
    let matches = payload.as_ref().is_some_and(|p| match kind {
        Kind::Bitcoin => matches!(p[0], 0x00 | 0x05),
        Kind::Litecoin => matches!(p[0], 0x30 | 0x32),
        Kind::Tron => p[0] == 0x41,
        _ => false,
    });
    if matches {
        return Some(Ident::new(kind, t, Check::Verified, "Base58Check checksum ok"));
    }
    Some(Ident::new(kind, t, Check::Failed, "Base58Check checksum mismatch"))
}

fn solana(t: &str) -> Option<Ident> {
    if !(32..=44).contains(&t.len()) || !is_base58(t) {
        return None;
    }
    let raw = base58_decode(t)?;
    let has_digit = t.bytes().any(|c| c.is_ascii_digit());
    let has_upper = t.bytes().any(|c| c.is_ascii_uppercase());
    let has_lower = t.bytes().any(|c| c.is_ascii_lowercase());
    (raw.len() == 32 && has_digit && has_upper && has_lower)
        .then(|| Ident::new(Kind::Solana, t, Check::NoChecksum, "32-byte public key (Solana has no checksum)"))
}

fn iban(text: &str) -> Option<Ident> {
    let compact: String = text.chars().filter(|c| *c != ' ').collect::<String>().to_ascii_uppercase();
    let b = compact.as_bytes();
    if !(15..=34).contains(&b.len())
        || !b[..2].iter().all(|c| c.is_ascii_uppercase())
        || !b[2..4].iter().all(|c| c.is_ascii_digit())
        || !b[4..].iter().all(|c| c.is_ascii_alphanumeric())
        || !b[4..].iter().any(|c| c.is_ascii_digit())
    {
        return None;
    }
    if text.contains(' ') && !text.split(' ').filter(|g| !g.is_empty()).all(|g| g.len() <= 4) {
        return None;
    }
    let mut rem: u32 = 0;
    for &c in b[4..].iter().chain(&b[..4]) {
        let v = if c.is_ascii_digit() { (c - b'0') as u32 } else { (c - b'A') as u32 + 10 };
        rem = if v >= 10 { (rem * 100 + v) % 97 } else { (rem * 10 + v) % 97 };
    }
    Some(if rem == 1 {
        Ident::new(Kind::Iban, compact, Check::Verified, "mod-97 checksum ok")
    } else {
        Ident::new(Kind::Iban, compact, Check::Failed, "mod-97 checksum mismatch")
    })
}

fn bank_account(text: &str) -> Option<Ident> {
    let tokens: Vec<&str> = text.split(|c: char| !c.is_ascii_alphanumeric()).filter(|t| !t.is_empty()).collect();
    let ifsc = tokens.iter().map(|t| t.to_ascii_uppercase()).find(|t| is_ifsc(t))?;
    let account = tokens.iter().find(|t| {
        (9..=18).contains(&t.len()) && t.bytes().all(|c| c.is_ascii_digit()) && !t.bytes().all(|c| c == t.as_bytes()[0])
    })?;
    Some(Ident::new(Kind::BankAccount, format!("{account}/{ifsc}"), Check::NoChecksum, "account number with IFSC"))
}

pub fn classify(text: &str) -> Option<Ident> {
    let t = text.trim().trim_matches(|c: char| c == '"' || c == '\'' || c == '`');
    if t.is_empty() || t.chars().count() > MAX_TEXT_CHARS {
        return None;
    }
    if !t.contains(char::is_whitespace) {
        if t.len() > 120 {
            return None;
        }
        let single =
            t.strip_prefix("upi://pay?pa=").map(|r| r.split('&').next().unwrap_or(r)).map(upi).unwrap_or_else(|| {
                ethereum(t)
                    .or_else(|| segwit(t))
                    .or_else(|| monero(t))
                    .or_else(|| base58_address(t))
                    .or_else(|| solana(t))
                    .or_else(|| is_ifsc(&t.to_ascii_uppercase()).then(|| ifsc(t)))
                    .or_else(|| iban(t))
                    .or_else(|| upi(t))
            });
        if single.is_some() {
            return single;
        }
    }
    if t.len() <= 42 {
        if let Some(i) = iban(t) {
            return Some(i);
        }
    }
    bank_account(t)
}

fn ifsc(t: &str) -> Ident {
    Ident::new(Kind::Ifsc, t.to_ascii_uppercase(), Check::NoChecksum, "IFSC format (no checksum exists)")
}

#[cfg(test)]
mod tests {
    use super::super::crypto::encode;
    use super::*;

    fn kind_of(s: &str) -> Option<(Kind, Check)> {
        classify(s).map(|i| (i.kind, i.check))
    }

    fn flip_last(s: &str) -> String {
        let mut b = s.as_bytes().to_vec();
        let last = b.len() - 1;
        b[last] = if b[last] == b'2' { b'3' } else { b'2' };
        String::from_utf8(b).unwrap()
    }

    #[test]
    fn upi_ids_need_a_known_handle() {
        assert_eq!(kind_of("ravi.kumar@okhdfcbank"), Some((Kind::Upi, Check::NoChecksum)));
        assert_eq!(kind_of(" 9876543210@ybl \n"), Some((Kind::Upi, Check::NoChecksum)));
        assert_eq!(kind_of("upi://pay?pa=shop@paytm&pn=Shop"), Some((Kind::Upi, Check::NoChecksum)));
        assert_eq!(kind_of("someone@madeupbank"), Some((Kind::Upi, Check::Failed)));
        assert_eq!(kind_of("someone@example.com"), None);
        assert_eq!(classify("Ravi@OKSBI").unwrap().value, "ravi@oksbi");
    }

    #[test]
    fn ifsc_and_bank_accounts() {
        assert_eq!(kind_of("HDFC0001234"), Some((Kind::Ifsc, Check::NoChecksum)));
        assert_eq!(kind_of("sbin0005943"), Some((Kind::Ifsc, Check::NoChecksum)));
        assert_eq!(kind_of("HDFC1001234"), None);
        let acct = classify("A/c No: 50100123456789\nIFSC: HDFC0001234").unwrap();
        assert_eq!(acct.kind, Kind::BankAccount);
        assert_eq!(acct.value, "50100123456789/HDFC0001234");
        assert!(classify("50100123456789").is_none());
        assert!(classify("A/c 111111111111 IFSC HDFC0001234").is_none());
        assert!(classify("call 9876543210 tomorrow").is_none());
    }

    #[test]
    fn bitcoin_base58_and_bech32() {
        let p2pkh = encode::base58check(&[[0u8].as_slice(), &[7u8; 20]].concat());
        let p2sh = encode::base58check(&[[5u8].as_slice(), &[9u8; 20]].concat());
        assert_eq!(kind_of(&p2pkh), Some((Kind::Bitcoin, Check::Verified)));
        assert_eq!(kind_of(&p2sh), Some((Kind::Bitcoin, Check::Verified)));
        assert_eq!(kind_of(&flip_last(&p2pkh)), Some((Kind::Bitcoin, Check::Failed)));
        assert_eq!(kind_of("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"), Some((Kind::Bitcoin, Check::Verified)));
        assert_eq!(
            kind_of("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
            Some((Kind::Bitcoin, Check::Verified))
        );
        assert_eq!(kind_of("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"), Some((Kind::Bitcoin, Check::Failed)));
    }

    #[test]
    fn ethereum_eip55() {
        for good in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(kind_of(good), Some((Kind::Ethereum, Check::Verified)), "{good}");
        }
        assert_eq!(kind_of("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"), Some((Kind::Ethereum, Check::NoChecksum)));
        assert_eq!(kind_of("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"), Some((Kind::Ethereum, Check::Failed)));
        assert_eq!(kind_of("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe"), None);
    }

    #[test]
    fn tron_litecoin_solana_monero() {
        let tron = encode::base58check(&[[0x41u8].as_slice(), &[3u8; 20]].concat());
        assert!(tron.starts_with('T') && tron.len() == 34);
        assert_eq!(kind_of(&tron), Some((Kind::Tron, Check::Verified)));
        assert_eq!(kind_of(&flip_last(&tron)), Some((Kind::Tron, Check::Failed)));

        let ltc = encode::base58check(&[[0x30u8].as_slice(), &[4u8; 20]].concat());
        assert!(ltc.starts_with('L'));
        assert_eq!(kind_of(&ltc), Some((Kind::Litecoin, Check::Verified)));
        assert_eq!(kind_of(&flip_last(&ltc)), Some((Kind::Litecoin, Check::Failed)));

        let key: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
        let sol = encode::base58(&key);
        assert_eq!(kind_of(&sol), Some((Kind::Solana, Check::NoChecksum)));

        let xmr = encode::monero_address(18, 64, 5);
        assert!(xmr.starts_with('4'));
        assert_eq!(kind_of(&xmr), Some((Kind::Monero, Check::Verified)));
        let sub = encode::monero_address(42, 64, 6);
        assert!(sub.starts_with('8'));
        assert_eq!(kind_of(&sub), Some((Kind::Monero, Check::Verified)));
        let integrated = encode::monero_address(19, 72, 7);
        assert_eq!(integrated.len(), 106);
        assert_eq!(kind_of(&integrated), Some((Kind::Monero, Check::Verified)));
        let mut bad = xmr.into_bytes();
        bad[50] = if bad[50] == b'a' { b'b' } else { b'a' };
        assert_eq!(kind_of(&String::from_utf8(bad).unwrap()), Some((Kind::Monero, Check::Failed)));
    }

    #[test]
    fn iban_mod97() {
        assert_eq!(kind_of("GB82 WEST 1234 5698 7654 32"), Some((Kind::Iban, Check::Verified)));
        assert_eq!(kind_of("DE89370400440532013000"), Some((Kind::Iban, Check::Verified)));
        assert_eq!(kind_of("GB82WEST12345698765433"), Some((Kind::Iban, Check::Failed)));
    }

    #[test]
    fn ordinary_text_is_not_an_identifier() {
        for s in ["hello world", "", "   ", "https://example.com/a", "fn main() {}", "Hello@World there"] {
            assert!(classify(s).is_none(), "{s}");
        }
        assert!(classify(&"a".repeat(1000)).is_none());
    }

    #[test]
    fn redaction_hides_the_middle() {
        let u = classify("ravikumar@okhdfcbank").unwrap();
        assert_eq!(u.redacted(), "UPI ID ra…@okhdfcbank");
        let a = classify("50100123456789 HDFC0001234").unwrap();
        assert_eq!(a.redacted(), "bank account …6789 at HDFC");
        let e = classify("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
        assert_eq!(e.redacted(), "Ethereum address 0x5aae…eaed");
        let b = classify("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
        assert_eq!(b.redacted(), "Bitcoin address bc1qw5…f3t4");
        assert!(!format!("{b:?}").contains("w508d6qejxtdg4y5"));
        assert_eq!(classify("GB82 WEST 1234 5698 7654 32").unwrap().redacted(), "IBAN GB82…5432");
        assert_eq!(classify("HDFC0001234").unwrap().redacted(), "IFSC code HDFC0…");
    }
}
