use std::io::{self, Read, Write};

pub const MAGIC: u32 = 0x3143_5344;
pub const MAX_CONTENT: usize = 8 * 1024 * 1024;
pub const MAX_NAME: usize = 1024;
pub const HEADER: usize = 16;
pub const REPLY: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Allow,
    Block,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    pub app: String,
    pub name: String,
    pub content: Vec<u8>,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

fn units(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for u in text.encode_utf16().take(MAX_NAME) {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn text(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    String::from_utf16_lossy(&units)
}

fn field(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

pub fn clip(content: &[u8]) -> Vec<u8> {
    if content.len() <= MAX_CONTENT {
        return content.to_vec();
    }
    let half = MAX_CONTENT / 2;
    let mut out = Vec::with_capacity(MAX_CONTENT);
    out.extend_from_slice(&content[..half]);
    out.extend_from_slice(&content[content.len() - half..]);
    out
}

pub fn encode(app: &str, name: &str, content: &[u8]) -> Vec<u8> {
    let (app, name) = (units(app), units(name));
    let mut out = Vec::with_capacity(HEADER + app.len() + name.len() + content.len());
    for n in [MAGIC, app.len() as u32, name.len() as u32, content.len() as u32] {
        out.extend_from_slice(&n.to_le_bytes());
    }
    out.extend_from_slice(&app);
    out.extend_from_slice(&name);
    out.extend_from_slice(content);
    out
}

pub fn read_request(input: &mut dyn Read) -> io::Result<Request> {
    let mut head = [0u8; HEADER];
    input.read_exact(&mut head)?;
    if field(&head, 0) != MAGIC {
        return Err(invalid("not a script scan request"));
    }
    let (app, name, content) = (field(&head, 4) as usize, field(&head, 8) as usize, field(&head, 12) as usize);
    if app > MAX_NAME * 2 || name > MAX_NAME * 2 || content > MAX_CONTENT {
        return Err(invalid("the script scan request is too large"));
    }
    let mut names = vec![0u8; app + name];
    input.read_exact(&mut names)?;
    let mut body = Vec::new();
    let got = input.take(content as u64).read_to_end(&mut body)?;
    if got != content {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Request { app: text(&names[..app]), name: text(&names[app..]), content: body })
}

pub fn write_answer(out: &mut dyn Write, answer: Answer) -> io::Result<()> {
    let mut reply = [0u8; REPLY];
    reply[..4].copy_from_slice(&MAGIC.to_le_bytes());
    reply[4] = u8::from(answer == Answer::Block);
    out.write_all(&reply)
}

pub fn parse_answer(reply: &[u8; REPLY]) -> Option<Answer> {
    match (field(reply, 0) == MAGIC, field(reply, 4)) {
        (true, 0) => Some(Answer::Allow),
        (true, 1) => Some(Answer::Block),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_answers_round_trip() {
        let raw = encode("PowerShell", "C:\\é.ps1", b"abc");
        let r = read_request(&mut raw.as_slice()).unwrap();
        assert_eq!((r.app.as_str(), r.name.as_str(), r.content.as_slice()), ("PowerShell", "C:\\é.ps1", &b"abc"[..]));
        for a in [Answer::Allow, Answer::Block] {
            let mut out = Vec::new();
            write_answer(&mut out, a).unwrap();
            assert_eq!(parse_answer(&out.try_into().unwrap()), Some(a));
        }
        assert_eq!(parse_answer(&[1; REPLY]), None);
    }

    #[test]
    fn broken_requests_are_refused() {
        let raw = encode("a", "b", b"content");
        for cut in 0..raw.len() {
            assert!(read_request(&mut &raw[..cut]).is_err(), "{cut}");
        }
        for at in [0, 5, 9, 15] {
            let mut bad = raw.clone();
            bad[at] = 0xff;
            assert!(read_request(&mut bad.as_slice()).is_err(), "{at}");
        }
    }

    #[test]
    fn long_content_keeps_both_ends() {
        let mut big = vec![b' '; MAX_CONTENT * 2];
        big[0] = b'A';
        *big.last_mut().unwrap() = b'Z';
        let c = clip(&big);
        assert_eq!((c.len(), c[0], c[MAX_CONTENT - 1]), (MAX_CONTENT, b'A', b'Z'));
        assert_eq!(clip(b"x"), b"x");
        assert_eq!(read_request(&mut encode(&"n".repeat(5000), "", b"").as_slice()).unwrap().app.len(), MAX_NAME);
    }
}
