use super::link::garbled;
use super::Check;
use crate::detection::unpack::{Format, Plan};
use std::io;

pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "/3");

pub const LOAD: u8 = 1;
pub const SCAN: u8 = 2;
pub const UNPACK: u8 = 3;
pub const CHUNK: u8 = 4;
pub const NEXT: u8 = 5;
pub const TRIM: u8 = 6;
pub const INSPECT: u8 = 7;

pub const HELLO: u8 = 65;
pub const READY: u8 = 66;
pub const REJECTED: u8 = 67;
pub const VERDICT: u8 = 68;
pub const FETCH: u8 = 69;
pub const MEMBER: u8 = 70;
pub const DONE: u8 = 71;
pub const TRIMMED: u8 = 72;
pub const FACTS: u8 = 73;

pub const MAX_RULES: usize = 128 * 1024 * 1024;
pub const MAX_SMALL: usize = 256 * 1024;
pub const MAX_FETCH: usize = 1024 * 1024;
const MAX_THREAT: usize = 1200;
const MAX_ERROR: usize = 500;

#[derive(Debug, Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    pub fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }

    pub fn flag(self, v: bool) -> Self {
        self.u8(u8::from(v))
    }

    pub fn u32(mut self, v: u32) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn text(mut self, v: &str) -> Self {
        self.0.extend_from_slice(&(v.len() as u32).to_le_bytes());
        self.0.extend_from_slice(v.as_bytes());
        self
    }
}

#[derive(Debug)]
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(garbled("message too short"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    pub fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn flag(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(garbled("bad flag")),
        }
    }

    pub fn u32(&mut self) -> io::Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> io::Result<u64> {
        let low = u64::from(self.u32()?);
        Ok(low | (u64::from(self.u32()?) << 32))
    }

    pub fn text(&mut self, limit: usize) -> io::Result<&'a str> {
        let len = self.u32()? as usize;
        if len > limit {
            return Err(garbled("text longer than allowed"));
        }
        std::str::from_utf8(self.take(len)?).map_err(|_| garbled("text is not UTF-8"))
    }

    pub fn rest(self) -> &'a [u8] {
        self.0
    }

    pub fn end(self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(garbled("message too long"))
        }
    }
}

pub fn put_check(w: Writer, check: &Check, partial: bool) -> Writer {
    let (tag, text) = match check {
        Check::Skipped => (0, ""),
        Check::Clear => (1, ""),
        Check::Found(t) => (2, t.as_str()),
        Check::Incomplete(t) => (3, t.as_str()),
        Check::Doubtful(t) => (4, t.as_str()),
    };
    w.u8(tag).flag(partial).text(text)
}

pub fn get_check(r: &mut Reader<'_>) -> io::Result<(Check, bool)> {
    let tag = r.u8()?;
    let partial = r.flag()?;
    let text = r.text(MAX_THREAT)?;
    let check = match tag {
        0 if text.is_empty() => Check::Skipped,
        1 if text.is_empty() => Check::Clear,
        2 if threat_ok(text) => Check::Found(text.to_string()),
        3 => Check::Incomplete(plain(text, MAX_ERROR)),
        4 if threat_ok(text) => Check::Doubtful(text.to_string()),
        _ => return Err(garbled("bad verdict")),
    };
    Ok((check, partial))
}

fn threat_ok(text: &str) -> bool {
    text.len() > "YARA.".len() && text.starts_with("YARA.") && !text.chars().any(char::is_control)
}

pub fn plain(text: &str, limit: usize) -> String {
    text.chars().take(limit).map(|c| if c.is_control() { ' ' } else { c }).collect()
}

pub fn put_plan(w: Writer, plan: &Plan) -> Writer {
    w.u8(match plan.format {
        Format::Tar => 0,
        Format::Zip => 1,
    })
    .flag(plan.partial)
    .u64(plan.member_max)
    .u64(plan.total_max)
    .u64(plan.files_max as u64)
    .text(&plan.exts.join(","))
}

pub fn get_plan(r: &mut Reader<'_>) -> io::Result<Plan> {
    Ok(Plan {
        format: match r.u8()? {
            0 => Format::Tar,
            1 => Format::Zip,
            _ => return Err(garbled("bad archive kind")),
        },
        partial: r.flag()?,
        member_max: r.u64()?,
        total_max: r.u64()?,
        files_max: r.u64()? as usize,
        exts: r.text(1024)?.split(',').filter(|e| !e.is_empty()).map(str::to_string).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(w: Writer) -> io::Result<(Check, bool)> {
        get_check(&mut Reader::new(&w.0))
    }

    #[test]
    fn verdicts_survive_the_trip() {
        for check in [
            Check::Skipped,
            Check::Clear,
            Check::Found("YARA.Demo (rule by Ana)".into()),
            Check::Incomplete("the scan engine failed on this file".into()),
            Check::Doubtful("YARA.Demo (rule by Ana)".into()),
        ] {
            assert_eq!(decode(put_check(Writer::default(), &check, true)).unwrap(), (check, true));
        }
    }

    #[test]
    fn invalid_verdicts_are_refused() {
        for text in ["", "YARA.", "Anything", "YARA.a\nTHREAT forged line", "YARA.\u{1b}[2J"] {
            assert!(decode(put_check(Writer::default(), &Check::Found(text.into()), false)).is_err(), "{text:?}");
            assert!(decode(put_check(Writer::default(), &Check::Doubtful(text.into()), false)).is_err(), "{text:?}");
        }
        let long = format!("YARA.{}", "a".repeat(MAX_THREAT));
        assert!(decode(put_check(Writer::default(), &Check::Found(long), false)).is_err());
        assert!(decode(Writer::default().u8(9).flag(false).text("")).is_err());
        assert!(decode(Writer::default().u8(1).u8(7).text("")).is_err());
        assert!(decode(Writer::default().u8(1).flag(false).u32(u32::MAX)).is_err());
        assert!(decode(Writer::default().u8(1)).is_err());
        let mut bad = Writer::default().u8(3).flag(false).u32(2);
        bad.0.extend_from_slice(&[0xff, 0xfe]);
        assert!(decode(bad).is_err());
    }

    #[test]
    fn plans_survive_the_trip() {
        let plan = Plan {
            format: Format::Zip,
            partial: true,
            member_max: 7,
            total_max: u64::MAX,
            files_max: 120,
            exts: vec!["js".into(), "mjs".into()],
        };
        let w = put_plan(Writer::default(), &plan);
        let mut r = Reader::new(&w.0);
        assert_eq!(get_plan(&mut r).unwrap(), plan);
        r.end().unwrap();
    }
}
