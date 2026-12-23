use std::fmt::Write as _;

pub const TYPE_A: u16 = 1;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;

pub const NOERROR: u8 = 0;
pub const FORMERR: u8 = 1;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;
pub const NOTIMP: u8 = 4;

pub const EDNS_SIZE: u16 = 1232;
const MAX_NAME_WIRE: usize = 255;
const MAX_JUMPS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qd: u16,
    pub an: u16,
    pub ns: u16,
    pub ar: u16,
}

impl Header {
    pub fn parse(buf: &[u8]) -> Option<Header> {
        let b = buf.get(..12)?;
        let w = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        Some(Header { id: w(0), flags: w(2), qd: w(4), an: w(6), ns: w(8), ar: w(10) })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        for v in [self.id, self.flags, self.qd, self.an, self.ns, self.ar] {
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0f) as u8
    }

    pub fn truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }

    pub fn rd(&self) -> bool {
        self.flags & 0x0100 != 0
    }

    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000f) as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

fn push_label(out: &mut String, label: &[u8]) {
    for &b in label {
        match b {
            b'A'..=b'Z' => out.push((b + 32) as char),
            b'.' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x21..=0x7e => out.push(b as char),
            _ => {
                let _ = write!(out, "\\{b:03}");
            }
        }
    }
}

pub fn read_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut pos = start;
    let mut end = None;
    let mut jumps = 0;
    let mut wire = 1;
    loop {
        let len = *buf.get(pos)? as usize;
        match len & 0xc0 {
            0x00 if len == 0 => {
                return Some((name, end.unwrap_or(pos + 1)));
            }
            0x00 => {
                let label = buf.get(pos + 1..pos + 1 + len)?;
                wire += len + 1;
                if wire > MAX_NAME_WIRE {
                    return None;
                }
                if !name.is_empty() {
                    name.push('.');
                }
                push_label(&mut name, label);
                pos += 1 + len;
            }
            0xc0 => {
                let lo = *buf.get(pos + 1)? as usize;
                let target = ((len & 0x3f) << 8) | lo;
                if target >= pos {
                    return None;
                }
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return None;
                }
                end.get_or_insert(pos + 2);
                pos = target;
            }
            _ => return None,
        }
    }
}

pub fn encode_name(name: &str, out: &mut Vec<u8>) -> Option<()> {
    let start = out.len();
    let bytes = name.trim_end_matches('.').as_bytes();
    let mut label: Vec<u8> = Vec::with_capacity(63);
    let mut i = 0;
    let flush = |label: &mut Vec<u8>, out: &mut Vec<u8>| -> Option<()> {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label);
        label.clear();
        Some(())
    };
    if !bytes.is_empty() {
        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    flush(&mut label, out)?;
                    i += 1;
                }
                b'\\' => {
                    let rest = bytes.get(i + 1..)?;
                    if rest.len() >= 3 && rest[..3].iter().all(u8::is_ascii_digit) {
                        let v: u16 = std::str::from_utf8(&rest[..3]).ok()?.parse().ok()?;
                        label.push(u8::try_from(v).ok()?);
                        i += 4;
                    } else {
                        label.push(*rest.first()?);
                        i += 2;
                    }
                }
                b => {
                    label.push(b);
                    i += 1;
                }
            }
        }
        flush(&mut label, out)?;
    }
    out.push(0);
    (out.len() - start <= MAX_NAME_WIRE).then_some(())
}

fn u16_at(buf: &[u8], pos: usize) -> Option<u16> {
    let b = buf.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn u32_at(buf: &[u8], pos: usize) -> Option<u32> {
    let b = buf.get(pos..pos + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_question(buf: &[u8], pos: usize) -> Option<(Question, usize)> {
    let (name, p) = read_name(buf, pos)?;
    Some((Question { name, qtype: u16_at(buf, p)?, qclass: u16_at(buf, p + 2)? }, p + 4))
}

fn read_record(buf: &[u8], pos: usize) -> Option<(Record, usize)> {
    let (name, p) = read_name(buf, pos)?;
    let rtype = u16_at(buf, p)?;
    let class = u16_at(buf, p + 2)?;
    let ttl = u32_at(buf, p + 4)?;
    let len = u16_at(buf, p + 8)? as usize;
    let data = buf.get(p + 10..p + 10 + len)?.to_vec();
    Some((Record { name, rtype, class, ttl, data }, p + 10 + len))
}

fn skip_record(buf: &[u8], pos: usize) -> Option<usize> {
    let (_, p) = read_name(buf, pos)?;
    let len = u16_at(buf, p + 8)? as usize;
    let end = p + 10 + len;
    (end <= buf.len()).then_some(end)
}

pub fn parse_message(buf: &[u8]) -> Option<Message> {
    let header = Header::parse(buf)?;
    let mut pos = 12;
    let mut m = Message { header, ..Default::default() };
    for _ in 0..header.qd {
        let (q, p) = read_question(buf, pos)?;
        m.questions.push(q);
        pos = p;
    }
    for (count, list) in [(header.an, &mut m.answers), (header.ns, &mut m.authority), (header.ar, &mut m.additional)] {
        for _ in 0..count {
            let (r, p) = read_record(buf, pos)?;
            list.push(r);
            pos = p;
        }
    }
    Some(m)
}

pub fn build_message(m: &Message) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(512);
    let header = Header {
        qd: u16::try_from(m.questions.len()).ok()?,
        an: u16::try_from(m.answers.len()).ok()?,
        ns: u16::try_from(m.authority.len()).ok()?,
        ar: u16::try_from(m.additional.len()).ok()?,
        ..m.header
    };
    header.write(&mut out);
    for q in &m.questions {
        encode_name(&q.name, &mut out)?;
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
    }
    for r in m.answers.iter().chain(&m.authority).chain(&m.additional) {
        encode_name(&r.name, &mut out)?;
        out.extend_from_slice(&r.rtype.to_be_bytes());
        out.extend_from_slice(&r.class.to_be_bytes());
        out.extend_from_slice(&r.ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(r.data.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&r.data);
    }
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub rd: bool,
    pub question: Question,
    pub question_end: usize,
    pub edns: Option<u16>,
}

impl Query {
    pub fn udp_limit(&self) -> usize {
        self.edns.map_or(512, |s| s.clamp(512, EDNS_SIZE)) as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    Drop,
    Respond(Vec<u8>),
}

pub fn header_only(id: u16, query_flags: u16, rcode: u8) -> Vec<u8> {
    let flags = 0x8000 | (query_flags & 0x7900) | 0x0080 | rcode as u16;
    let mut out = Vec::with_capacity(12);
    Header { id, flags, ..Default::default() }.write(&mut out);
    out
}

pub fn parse_query(buf: &[u8]) -> Result<Query, Reject> {
    let h = Header::parse(buf).ok_or(Reject::Drop)?;
    if h.is_response() {
        return Err(Reject::Drop);
    }
    if h.opcode() != 0 {
        return Err(Reject::Respond(header_only(h.id, h.flags, NOTIMP)));
    }
    let formerr = || Reject::Respond(header_only(h.id, h.flags, FORMERR));
    if h.qd != 1 {
        return Err(formerr());
    }
    let (question, question_end) = read_question(buf, 12).ok_or_else(formerr)?;
    let mut pos = question_end;
    for _ in 0..(h.an as usize + h.ns as usize) {
        pos = skip_record(buf, pos).ok_or_else(formerr)?;
    }
    let mut edns = None;
    for _ in 0..h.ar {
        let (_, p) = read_name(buf, pos).ok_or_else(formerr)?;
        if u16_at(buf, p).ok_or_else(formerr)? == TYPE_OPT {
            edns = Some(u16_at(buf, p + 2).ok_or_else(formerr)?);
        }
        pos = skip_record(buf, pos).ok_or_else(formerr)?;
    }
    Ok(Query { id: h.id, rd: h.rd(), question, question_end, edns })
}

pub fn build_query(id: u16, q: &Question, edns: Option<u16>) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    Header { id, flags: 0x0100, qd: 1, ar: u16::from(edns.is_some()), ..Default::default() }.write(&mut out);
    encode_name(&q.name, &mut out)?;
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());
    if let Some(size) = edns {
        push_opt(&mut out, size);
    }
    Some(out)
}

fn push_opt(out: &mut Vec<u8>, size: u16) {
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
}

pub fn answer(q: &Query, raw: &[u8], rcode: u8, records: &[(u16, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end + records.len() * 28 + 11);
    let flags = 0x8000 | if q.rd { 0x0100 } else { 0 } | 0x0080 | rcode as u16;
    Header { id: q.id, flags, qd: 1, an: records.len() as u16, ..Default::default() }.write(&mut out);
    out.extend_from_slice(raw.get(12..q.question_end).unwrap_or_default());
    for (rtype, ttl, data) in records {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&q.question.qclass.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

pub fn finalize(mut resp: Vec<u8>, q: &Query, udp: bool) -> Vec<u8> {
    if resp.len() < 12 {
        return resp;
    }
    if q.edns.is_some() {
        push_opt(&mut resp, EDNS_SIZE);
        let ar = u16::from_be_bytes([resp[10], resp[11]]).saturating_add(1);
        resp[10..12].copy_from_slice(&ar.to_be_bytes());
    }
    if udp && resp.len() > q.udp_limit() {
        let mut t = Vec::with_capacity(q.question_end + 11);
        let flags = u16::from_be_bytes([resp[2], resp[3]]) | 0x0200;
        Header { id: q.id, flags, qd: 1, ar: u16::from(q.edns.is_some()), ..Default::default() }.write(&mut t);
        t.extend_from_slice(resp.get(12..q.question_end).unwrap_or_default());
        if q.edns.is_some() {
            push_opt(&mut t, EDNS_SIZE);
        }
        return t;
    }
    resp
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layout {
    pub question_end: usize,
    pub ttl_offsets: Vec<usize>,
    pub answer_ttl: Option<u32>,
    pub negative_ttl: Option<u32>,
    pub opt: Option<(usize, usize)>,
}

pub fn layout(buf: &[u8]) -> Option<Layout> {
    let h = Header::parse(buf)?;
    let mut pos = 12;
    for _ in 0..h.qd {
        pos = read_question(buf, pos)?.1;
    }
    let mut out = Layout { question_end: pos, ..Default::default() };
    for (section, count) in [(0, h.an), (1, h.ns), (2, h.ar)] {
        for _ in 0..count {
            let start = pos;
            let (_, p) = read_name(buf, pos)?;
            let rtype = u16_at(buf, p)?;
            let ttl = u32_at(buf, p + 4)?;
            let len = u16_at(buf, p + 8)? as usize;
            let end = p + 10 + len;
            if end > buf.len() {
                return None;
            }
            if rtype == TYPE_OPT {
                out.opt = Some((start, end));
            } else {
                out.ttl_offsets.push(p + 4);
                if section == 0 {
                    out.answer_ttl = Some(out.answer_ttl.map_or(ttl, |t| t.min(ttl)));
                } else if section == 1 && rtype == TYPE_SOA && len >= 4 {
                    let minimum = u32_at(buf, end - 4)?;
                    out.negative_ttl = Some(ttl.min(minimum));
                }
            }
            pos = end;
        }
    }
    Some(out)
}

pub fn strip_opt(mut buf: Vec<u8>) -> Option<(Vec<u8>, Layout)> {
    let l = layout(&buf)?;
    let Some((start, end)) = l.opt else { return Some((buf, l)) };
    buf.drain(start..end);
    let ar = u16::from_be_bytes([buf[10], buf[11]]).saturating_sub(1);
    buf[10..12].copy_from_slice(&ar.to_be_bytes());
    let l = layout(&buf)?;
    Some((buf, l))
}

pub fn response_matches(buf: &[u8], id: u16, q: &Question) -> bool {
    let Some(h) = Header::parse(buf) else { return false };
    if h.id != id || !h.is_response() || h.qd != 1 {
        return false;
    }
    read_question(buf, 12).is_some_and(|(got, _)| {
        got.qtype == q.qtype && got.qclass == q.qclass && got.name.eq_ignore_ascii_case(&q.name)
    })
}

pub fn addresses(buf: &[u8]) -> Vec<std::net::IpAddr> {
    let Some(m) = parse_message(buf) else { return vec![] };
    m.answers
        .iter()
        .filter_map(|r| match (r.rtype, r.data.len()) {
            (TYPE_A, 4) => Some(std::net::IpAddr::from(<[u8; 4]>::try_from(&r.data[..]).ok()?)),
            (TYPE_AAAA, 16) => Some(std::net::IpAddr::from(<[u8; 16]>::try_from(&r.data[..]).ok()?)),
            _ => None,
        })
        .collect()
}
