use std::sync::LazyLock;

const SEPARATORS: &[char] = &[',', ';', '|', '&', '(', ')'];

const fn is_mark(b: &[u8], i: usize) -> bool {
    b[i] == 0xC2 && i + 1 < b.len() && b[i + 1] == 0xB7
}

const fn veil(i: usize) -> u8 {
    ((i as u8).wrapping_mul(73) ^ 0xA7).wrapping_add(0x3D)
}

pub const fn hidden_len(text: &str) -> usize {
    let b = text.as_bytes();
    let (mut i, mut n) = (0, 0);
    while i < b.len() {
        if is_mark(b, i) {
            i += 2;
        } else {
            n += 1;
            i += 1;
        }
    }
    n
}

pub const fn hide_bytes<const N: usize>(text: &str) -> [u8; N] {
    let b = text.as_bytes();
    let mut out = [0u8; N];
    let (mut i, mut n) = (0, 0);
    while i < b.len() {
        if is_mark(b, i) {
            i += 2;
        } else {
            out[n] = b[i] ^ veil(n);
            n += 1;
            i += 1;
        }
    }
    out
}

pub fn reveal(bytes: &[u8]) -> String {
    let plain: Vec<u8> = bytes.iter().enumerate().map(|(i, b)| b ^ veil(i)).collect();
    String::from_utf8_lossy(&plain).into_owned()
}

macro_rules! hide {
    ($text:literal) => {{
        const N: usize = $crate::protection::behavior::cmdline::hidden_len($text);
        const B: [u8; N] = $crate::protection::behavior::cmdline::hide_bytes::<N>($text);
        $crate::protection::behavior::cmdline::reveal(&B)
    }};
}
pub(crate) use hide;

static HIDDEN_PROGRAMS: LazyLock<[String; 4]> =
    LazyLock::new(|| [hide!("vss·admin"), hide!("bcd·edit"), hide!("wb·admin"), hide!("disk·shadow")]);

const KNOWN_PROGRAMS: &[&str] = &[
    "wmic",
    "cipher",
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "msiexec",
    "schtasks",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    pub raw: Vec<String>,
    pub words: Vec<String>,
    pub flat: String,
    pub dense: String,
}

fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '^' | '"' | '\'' | '`' => {}
            '\u{2013}' | '\u{2014}' | '\u{2015}' => out.push('-'),
            c if c.is_whitespace() || c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn expand_env(token: &str) -> String {
    let lower = token.to_lowercase();
    for (var, program) in [("%comspec%", "cmd"), ("$env:comspec", "cmd")] {
        if lower == var {
            return program.to_string();
        }
    }
    lower
}

fn strip_ext(name: &str) -> &str {
    for ext in [".exe", ".com"] {
        if let Some(stem) = name.strip_suffix(ext) {
            if !stem.is_empty() {
                return stem;
            }
        }
    }
    name
}

fn looks_like_drive_path(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
}

fn word_of(token: &str) -> String {
    let lower = expand_env(token);
    if lower.contains('\\') || looks_like_drive_path(&lower) {
        let base = lower.rsplit(['\\', '/']).next().unwrap_or(&lower);
        let stem = strip_ext(base);
        if stem.len() != base.len() || KNOWN_PROGRAMS.contains(&stem) || HIDDEN_PROGRAMS.iter().any(|k| k == stem) {
            return stem.to_string();
        }
        return lower;
    }
    if lower.len() > 1 && lower.starts_with('-') {
        return format!("/{}", &lower[1..]);
    }
    strip_ext(&lower).to_string()
}

pub fn parse(text: &str) -> Parsed {
    let cleaned = clean(text);
    let raw: Vec<String> = cleaned
        .split(|c: char| c == ' ' || SEPARATORS.contains(&c))
        .filter(|t| !t.is_empty())
        .map(String::from)
        .collect();
    let words = raw.iter().map(|t| word_of(t)).collect();
    let flat = cleaned.to_lowercase().split(' ').filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ");
    let dense = flat.chars().filter(|c| *c != ' ' && *c != '+').collect();
    Parsed { raw, words, flat, dense }
}

pub fn word_matches(word: &str, pattern: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => word.starts_with(prefix),
        None => word == pattern,
    }
}

pub fn has_phrase(words: &[String], phrase: &str) -> bool {
    let parts: Vec<&str> = phrase.split(' ').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.len() > words.len() {
        return false;
    }
    words.windows(parts.len()).any(|w| w.iter().zip(&parts).all(|(word, p)| word_matches(word, p)))
}

pub fn has_word(words: &[String], word: &str) -> bool {
    words.iter().any(|w| word_matches(w, word))
}

pub fn dense_of(pattern: &str) -> String {
    clean(pattern).to_lowercase().chars().filter(|c| *c != ' ' && *c != '+').collect()
}

fn switch_name(word: &str) -> Option<&str> {
    word.strip_prefix('/').filter(|s| !s.is_empty())
}

pub fn is_encoded_flag(word: &str) -> bool {
    let Some(name) = switch_name(word) else { return false };
    name == "ec" || "encodedcommand".starts_with(name)
}

pub fn is_window_flag(word: &str) -> bool {
    switch_name(word).is_some_and(|name| "windowstyle".starts_with(name))
}

pub fn hidden_window(words: &[String]) -> bool {
    words
        .windows(2)
        .any(|w| is_window_flag(&w[0]) && (w[1] == "1" || (!w[1].is_empty() && "hidden".starts_with(w[1].as_str()))))
}

pub fn encoded_payload(parsed: &Parsed) -> Option<String> {
    let i = parsed.words.iter().position(|w| is_encoded_flag(w))?;
    let payload = parsed.raw.get(i + 1)?;
    decode_utf16_base64(payload)
}

fn b64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let body = text.trim().trim_end_matches('=');
    if body.len() < 4 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in body.bytes() {
        acc = (acc << 6) | b64_value(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

pub fn decode_utf16_base64(text: &str) -> Option<String> {
    let bytes = decode_base64(text)?;
    if bytes.len() < 2 {
        return None;
    }
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let ascii = units.iter().filter(|u| (0x20..0x7f).contains(*u) || matches!(**u, 9 | 10 | 13)).count();
    (ascii * 2 >= units.len()).then(|| String::from_utf16_lossy(&units))
}

pub fn encode_utf16_base64(text: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, b)| acc | ((*b as u32) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn first_program(text: &str) -> String {
    let trimmed = text.trim_start();
    let token = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or_default()
    } else {
        trimmed.split(' ').next().unwrap_or_default()
    };
    token.to_string()
}

pub fn stem(path: &str) -> String {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase();
    strip_ext(&base).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        parse(text).words
    }

    #[test]
    fn hidden_literals_round_trip() {
        assert_eq!(hide!("ab·cd ef"), "abcd ef");
        assert_eq!(hide!(""), "");
        assert_eq!(hidden_len("a·b·"), 2);
        let raw = hide_bytes::<5>("he·llo");
        assert_ne!(&raw, b"hello");
        assert_eq!(reveal(&raw), "hello");
        assert_eq!(hide!("caf\u{e9}"), "caf\u{e9}");
    }

    #[test]
    fn strips_carets_quotes_case_and_spaces() {
        let w = words("B^i^T\"sadmin\"   /TRANSFER\tjob   /Download");
        assert_eq!(w, vec!["bitsadmin", "/transfer", "job", "/download"]);
    }

    #[test]
    fn reduces_program_paths_and_extensions() {
        assert_eq!(words(r"C:\Windows\System32\certutil.exe -hashfile")[0], "certutil");
        assert_eq!(words(r"%SystemRoot%\system32\CERTUTIL.EXE -hashfile")[0], "certutil");
        assert_eq!(words(r"%windir%\sysnative\schtasks /query")[0], "schtasks");
        let vss = hide!("vss·admin");
        assert_eq!(words(&format!(r"%windir%\sysnative\{vss} list"))[0], vss);
        assert_eq!(words("c:/windows/system32/wmic.exe os get")[0], "wmic");
        assert_eq!(words("certutil.exe -hashfile")[0], "certutil");
        assert_eq!(words("%COMSPEC% /c dir")[0], "cmd");
        assert_eq!(words(r"cipher /w:C:\Users\bob")[1], r"/w:c:\users\bob");
        assert_eq!(words(r"notepad C:\notes\todo.txt")[1], r"c:\notes\todo.txt");
    }

    #[test]
    fn normalizes_switches_and_dashes() {
        assert_eq!(words("schtasks -query /fo list")[1], "/query");
        assert_eq!(words("powershell \u{2013}EncodedCommand x")[1], "/encodedcommand");
        assert_eq!(words("powershell –w hidden")[1], "/w");
    }

    #[test]
    fn splits_on_pipes_and_parens() {
        let run = hide!("i·ex");
        let w = words(&format!("iwr https://x.test/a.ps1|{run}"));
        assert_eq!(w, vec!["iwr".to_string(), "https://x.test/a.ps1".into(), run.clone()]);
        assert!(has_word(&words(&format!("{}(New-Object x)", run.to_uppercase())), &run));
    }

    #[test]
    fn dense_joins_concatenated_strings() {
        let p = parse("$a = 'Ams'+'iUtils'; I`E`X ('Down'+'loadString')");
        assert!(p.dense.contains(&hide!("am·siutils")));
        assert!(p.dense.contains(&hide!("download·string")));
        assert!(p.dense.contains(&hide!("i·ex")));
    }

    #[test]
    fn phrases_and_prefixes() {
        let w = words("schtasks /query /fo list /v");
        assert!(has_phrase(&w, "/fo list"));
        assert!(!has_phrase(&w, "list /fo"));
        assert!(has_phrase(&w, "/q*"));
        assert!(!has_phrase(&w, ""));
        assert!(has_word(&words("tool -f http://x.test/a"), "http*"));
    }

    #[test]
    fn encoded_flag_abbreviations() {
        for f in ["/e", "/ec", "/en", "/enc", "/enco", "/encodedcommand"] {
            assert!(is_encoded_flag(f), "{f}");
        }
        for f in ["/ex", "/executionpolicy", "/encodedarguments", "/f", "e", "/"] {
            assert!(!is_encoded_flag(f), "{f}");
        }
    }

    #[test]
    fn hidden_window_variants() {
        assert!(hidden_window(&words("powershell -w hidden -c x")));
        assert!(hidden_window(&words("powershell -WindowStyle Hidden")));
        assert!(hidden_window(&words("powershell -win 1")));
        assert!(hidden_window(&words("powershell -wi h")));
        assert!(!hidden_window(&words("powershell -w normal")));
        assert!(!hidden_window(&words("powershell -File w.ps1")));
    }

    #[test]
    fn base64_round_trip_and_decoding() {
        let text = "Write-Output 'hello'";
        let enc = encode_utf16_base64(text);
        assert_eq!(decode_utf16_base64(&enc).as_deref(), Some(text));
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVsbG8").unwrap(), b"hello");
        assert!(decode_base64("not*base64").is_none());
        assert!(decode_base64("ab").is_none());
        assert!(decode_utf16_base64("aGVsbG8gd29ybGQ=").is_none());
    }

    #[test]
    fn extracts_encoded_payload_with_original_case() {
        let enc = encode_utf16_base64("Get-Date");
        let p = parse(&format!("powershell.exe -NoP -EncodedCommand {enc}"));
        assert_eq!(encoded_payload(&p).as_deref(), Some("Get-Date"));
        let p = parse(&format!("powershell -e \"{enc}\""));
        assert_eq!(encoded_payload(&p).as_deref(), Some("Get-Date"));
        assert!(encoded_payload(&parse("powershell -enc")).is_none());
        assert!(encoded_payload(&parse("powershell -File build.ps1")).is_none());
    }

    #[test]
    fn first_program_and_stem() {
        assert_eq!(first_program(r#""C:\Program Files\App\app.exe" --x"#), r"C:\Program Files\App\app.exe");
        assert_eq!(first_program("cmd.exe /c dir"), "cmd.exe");
        assert_eq!(stem(r"C:\Windows\System32\svchost.exe"), "svchost");
        assert_eq!(stem("WINWORD.EXE"), "winword");
        assert_eq!(stem("pwsh"), "pwsh");
    }
}
