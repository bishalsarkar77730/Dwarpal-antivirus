use super::ole::{self, Ole};
use super::vba::{self, Macros};
use super::{clean, extension, find, has, u16_at, u32_at, utf16, Facts, Kind};
use crate::detection::unpack::{self, Limits};
use crate::protection::behavior::cmdline::hide;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::sync::LazyLock;

pub const PREFIX: &str = "Document: ";

const MAX_FILE: u64 = 128 * 1024 * 1024;
const MAX_STREAM: usize = 32 * 1024 * 1024;
const MAX_TEXT: usize = 16 * 1024 * 1024;
const MAX_PACKAGES: usize = 32;
const MAX_NESTED: usize = 8;
const MAX_RECORDS: usize = 2_000_000;
const MAX_FIELDS: usize = 1024 * 1024;
const MAX_OLD_FIELDS: usize = 100_000;
const PARTS: Limits = Limits { member_max: 16 * 1024 * 1024, total_max: 96 * 1024 * 1024, files_max: 4000 };
const INNER_PARTS: Limits = Limits { member_max: 8 * 1024 * 1024, total_max: 32 * 1024 * 1024, files_max: 1000 };

const OFFICE_EXT: &[&str] = &[
    "doc", "dot", "wbk", "docx", "docm", "dotx", "dotm", "xls", "xlt", "xla", "xlw", "xlm", "xlsx", "xlsm", "xlsb",
    "xltx", "xltm", "xlam", "ppt", "pot", "pps", "ppa", "pptx", "pptm", "potx", "potm", "ppsx", "ppsm", "ppam",
];
const PLAIN_EXT: &[&str] = &["docx", "dotx", "xlsx", "xltx", "pptx", "potx", "ppsx"];
const PROGRAM_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "ps1", "lnk", "msi",
    "cpl", "dll", "jar",
];

static PROGRAMS: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        hide!("cm·d"),
        hide!("power·shell"),
        hide!("msh·ta"),
        hide!("run·dll32"),
        hide!("regsvr·32"),
        hide!("cert·util"),
        hide!("bits·admin"),
        hide!("wscr·ipt"),
        hide!("cscr·ipt"),
        hide!("msi·exec"),
    ]
});
static SHEET_CALLS: LazyLock<Vec<String>> =
    LazyLock::new(|| vec![hide!("ex·ec("), hide!("ca·ll("), hide!("regi·ster("), hide!("urldownload·tofile")]);
static SHEET_START: LazyLock<[String; 2]> = LazyLock::new(|| [hide!("auto_·open"), hide!("auto_·close")]);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Remote {
    #[default]
    None,
    Shared,
    Web,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Document {
    pub office: bool,
    pub encrypted: bool,
    pub macros: Macros,
    pub sheets: bool,
    pub sheets_hidden: bool,
    pub sheets_start: bool,
    pub sheets_run: bool,
    pub dde: bool,
    pub dde_program: bool,
    pub template: Remote,
    pub template_site: String,
    pub object: Remote,
    pub object_site: String,
    pub program: String,
    pub partial: bool,
}

impl Facts for Document {
    const KIND: Kind = Kind::Office;

    fn read<R: Read + Seek>(mut input: R) -> Result<Self> {
        let mut head = [0u8; 8];
        input.seek(SeekFrom::Start(0))?;
        let mut out = Document::default();
        if input.read_exact(&mut head).is_err() {
            return Ok(out);
        }
        input.seek(SeekFrom::Start(0))?;
        if head == ole::MAGIC {
            let mut data = Vec::new();
            input.take(MAX_FILE).read_to_end(&mut data)?;
            compound(&data, &mut out)?;
        } else if head.starts_with(b"PK") {
            packed(input, PARTS, 0, &mut out)?;
        }
        Ok(out)
    }

    fn tidy(&mut self) {
        self.template_site = clean(&self.template_site, 120);
        self.object_site = clean(&self.object_site, 120);
        self.program = clean(&self.program, 120);
    }
}

pub fn is_candidate(name: &str, data: &[u8]) -> bool {
    let ext = extension(name);
    if !OFFICE_EXT.contains(&ext.as_str()) {
        return false;
    }
    data.starts_with(&ole::MAGIC) || data.starts_with(b"PK")
}

fn compound(data: &[u8], out: &mut Document) -> Result<()> {
    let ole = Ole::open(data)?;
    let word = ole.has("WordDocument");
    let slides = ole.has("PowerPoint Document");
    let book = ["Workbook", "Book"].into_iter().find(|n| ole.has(n));
    out.office |= word || slides || book.is_some();
    out.encrypted |= ole.has("EncryptedPackage") || ole.has("EncryptionInfo");
    if let Some(m) = vba::inspect(&ole) {
        out.office = true;
        out.macros.add(m);
    }
    if let Some(stream) = book.and_then(|n| ole.stream(n, MAX_STREAM)) {
        workbook(&stream, out);
    }
    if let Some(stream) = word.then(|| ole.stream("WordDocument", MAX_TEXT)).flatten() {
        word_fields(&stream, out);
    }
    if let Some(stream) = slides.then(|| ole.stream("PowerPoint Document", MAX_STREAM)).flatten() {
        slide_objects(&stream, out);
    }
    packages(&ole, out);
    Ok(())
}

fn packages(ole: &Ole<'_>, out: &mut Document) {
    for e in ole.entries.iter().filter(|e| e.is("\u{1}Ole10Native")).take(MAX_PACKAGES) {
        if let Some(name) = program_in(&ole.read(e, MAX_STREAM)) {
            out.program = name;
        }
    }
}

fn program_in(data: &[u8]) -> Option<String> {
    let text = |at: usize| -> Option<(String, usize)> {
        let rest = data.get(at..)?;
        let len = rest.iter().take(1024).position(|b| *b == 0)?;
        Some((rest[..len].iter().map(|b| char::from(*b)).collect(), at + len + 1))
    };
    let (label, at) = text(6)?;
    let (path, at) = text(at)?;
    let leaf = |s: &str| s.rsplit(['\\', '/']).next().unwrap_or(s).to_string();
    let runnable = |s: &str| PROGRAM_EXT.contains(&extension(s).as_str());
    if let Some(name) = [&label, &path].into_iter().find(|n| runnable(n)) {
        return Some(leaf(name));
    }
    let temp = u32_at(data, at + 4)? as usize;
    let begin = at.checked_add(8)?.checked_add(temp)?.checked_add(4)?;
    data.get(begin..)?.starts_with(b"MZ").then(|| if label.is_empty() { "a program".into() } else { leaf(&label) })
}

fn workbook(data: &[u8], out: &mut Document) {
    let mut at = 0;
    let mut in_macros = false;
    for _ in 0..MAX_RECORDS {
        let (Some(kind), Some(len)) = (u16_at(data, at), u16_at(data, at + 2)) else { return };
        let from = at + 4;
        let end = (from + usize::from(len)).min(data.len());
        let body = &data[from.min(end)..end];
        match kind {
            0x002f => {
                out.encrypted = true;
                return;
            }
            0x0809 => in_macros = u16_at(body, 2) == Some(0x0040),
            0x0085 if body.get(5) == Some(&1) => {
                out.sheets = true;
                out.sheets_hidden |= body[4] & 3 != 0;
            }
            0x0018 => out.sheets_start |= starts_sheet(body),
            0x0006 if in_macros => out.sheets_run |= calls_out(body.get(20..).unwrap_or(&[])),
            _ => {}
        }
        at = from + usize::from(len);
    }
    out.partial = true;
}

fn starts_sheet(body: &[u8]) -> bool {
    let (Some(flags), Some(count), Some(wide)) = (u16_at(body, 0), body.get(3), body.get(14)) else { return false };
    let text = body.get(15..).unwrap_or(&[]);
    if flags & 0x20 != 0 && *count == 1 {
        return matches!(text.first(), Some(1 | 2));
    }
    let count = usize::from(*count);
    let name =
        if wide & 1 == 1 { utf16(text, count) } else { text.iter().take(count).map(|b| char::from(*b)).collect() };
    let name = name.to_lowercase();
    SHEET_START.iter().any(|w| name.starts_with(w.as_str()))
}

fn calls_out(formula: &[u8]) -> bool {
    formula.windows(4).any(|w| {
        matches!(w[0], 0x22 | 0x42 | 0x62) && matches!(u16::from_le_bytes([w[2], w[3]]) & 0x7fff, 110 | 149 | 150)
    })
}

fn word_fields(data: &[u8], out: &mut Document) {
    let text: Vec<u8> = data.iter().filter(|b| **b != 0).map(u8::to_ascii_lowercase).collect();
    let mut from = 0;
    for _ in 0..MAX_OLD_FIELDS {
        let Some(at) = find(&text, b"\x13", from) else { return };
        let end = text.len().min(at + 512);
        let field: String = text[at + 1..end].iter().take_while(|b| **b != 0x15).map(|b| char::from(*b)).collect();
        field_text(&field, out);
        from = at + 1;
    }
}

fn field_text(field: &str, out: &mut Document) {
    let mut words = field.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty());
    if words.any(|w| w == "dde" || w == "ddeauto") {
        out.dde = true;
        out.dde_program |= names_program(&words.collect::<Vec<_>>().join(" "));
    }
}

fn names_program(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| PROGRAMS.iter().any(|p| p == w))
}

fn slide_objects(data: &[u8], out: &mut Document) {
    let mut at = 0;
    let mut found = 0;
    for _ in 0..MAX_RECORDS {
        let (Some(head), Some(kind), Some(len)) = (u16_at(data, at), u16_at(data, at + 2), u32_at(data, at + 4)) else {
            return;
        };
        let from = at + 8;
        let end = from.saturating_add(len as usize).min(data.len());
        if kind == 0x1011 && found < MAX_PACKAGES {
            found += 1;
            let body = &data[from.min(end)..end];
            let mut plain = Vec::new();
            let inner = if head >> 4 == 1 {
                let packed = flate2::read::ZlibDecoder::new(body.get(4..).unwrap_or(&[]));
                let _ = packed.take(MAX_TEXT as u64).read_to_end(&mut plain);
                plain.as_slice()
            } else {
                body
            };
            object(inner, out);
        }
        at = end.max(from);
        if at >= data.len() {
            return;
        }
    }
    out.partial = true;
}

fn object(data: &[u8], out: &mut Document) {
    if let Ok(ole) = Ole::open(data) {
        if let Some(m) = vba::inspect(&ole) {
            out.macros.add(m);
        }
        if let Some(stream) = ole.stream("Workbook", MAX_STREAM) {
            workbook(&stream, out);
        }
        packages(&ole, out);
    }
}

fn tidy_part(name: &str) -> String {
    name.replace('\\', "/").trim_start_matches('/').to_lowercase()
}

fn wanted(name: &str) -> bool {
    let name = tidy_part(name);
    let text = name.starts_with("word/")
        && name.ends_with(".xml")
        && ["document", "header", "footer", "footnotes", "endnotes", "comments"]
            .iter()
            .any(|p| name["word/".len()..].starts_with(p));
    text || name.ends_with(".rels")
        || name.contains("/embeddings/")
        || name.starts_with("xl/macrosheets/")
        || name.starts_with("xl/externallinks/")
        || name == "xl/workbook.xml"
        || (name.ends_with(".bin") && !name.contains("printersettings") && !name.starts_with("xl/worksheets/"))
}

fn packed<R: Read + Seek>(input: R, limits: Limits, depth: usize, out: &mut Document) -> Result<()> {
    let mut nested = 0;
    let walked = unpack::pick(input, limits, &wanted, &mut |name, data| {
        out.partial |= data.len() as u64 >= limits.member_max;
        part(&tidy_part(name), data, depth, &mut nested, out);
        ControlFlow::Continue(())
    });
    out.partial |= walked.problem.is_some() || walked.members >= limits.files_max;
    if walked.members == 0 {
        if let Some(why) = walked.problem {
            anyhow::bail!("{why}");
        }
    }
    Ok(())
}

fn part(name: &str, data: &[u8], depth: usize, nested: &mut usize, out: &mut Document) {
    out.office |= ["word/", "xl/", "ppt/"].iter().any(|p| name.starts_with(p));
    if name.contains("/embeddings/") {
        let runnable = PROGRAM_EXT.contains(&extension(name).as_str());
        if runnable || data.starts_with(b"MZ") {
            out.program = name.rsplit('/').next().unwrap_or(name).to_string();
        } else if data.starts_with(b"PK") && depth == 0 && *nested < MAX_NESTED {
            *nested += 1;
            let _ = packed(Cursor::new(data), INNER_PARTS, depth + 1, out);
        }
    }
    if name.starts_with("xl/macrosheets/") && !name.ends_with(".rels") {
        out.sheets = true;
        out.sheets_run |=
            if data.starts_with(b"<") || data.starts_with(&[0xef, 0xbb]) || data.starts_with(&[0xff, 0xfe]) {
                let text = xml(data).to_lowercase();
                SHEET_CALLS.iter().any(|c| text.contains(c.as_str()))
            } else {
                calls_out(data)
            };
    }
    if data.starts_with(&ole::MAGIC) {
        object(data, out);
    } else if name.ends_with(".rels") {
        links(&xml(data), out);
    } else if name == "xl/workbook.xml" {
        let text = xml(data).to_lowercase();
        out.sheets_start |= SHEET_START.iter().any(|w| text.contains(w.as_str()));
        out.sheets_hidden |= text.contains("state=\"hidden\"") || text.contains("state=\"veryhidden\"");
    } else if name == "xl/workbook.bin" {
        let wide = |w: &String| w.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let lower = data.to_ascii_lowercase();
        out.sheets_start |= SHEET_START.iter().any(|w| has(&lower, &wide(w)));
    } else if name.starts_with("xl/externallinks/") {
        for tag in tags(&xml(data)).filter(|t| local(t) == "ddelink") {
            out.dde = true;
            let service = attribute(tag, "ddeservice").unwrap_or_default();
            out.dde_program |= names_program(&service.to_lowercase());
        }
    } else if name.starts_with("word/") && name.ends_with(".xml") {
        for field in fields(&xml(data)) {
            field_text(&field, out);
        }
    }
}

fn xml(data: &[u8]) -> String {
    match data {
        [0xff, 0xfe, rest @ ..] => utf16(rest, MAX_TEXT),
        [0xfe, 0xff, rest @ ..] => {
            let swapped: Vec<u8> = rest.as_chunks::<2>().0.iter().flat_map(|b| [b[1], b[0]]).collect();
            utf16(&swapped, MAX_TEXT)
        }
        [b'<', 0, ..] => utf16(data, MAX_TEXT),
        _ => String::from_utf8_lossy(data).into_owned(),
    }
}

fn tags(text: &str) -> impl Iterator<Item = &str> {
    text.split('<').skip(1).map(|t| t.split_once('>').map_or(t, |(tag, _)| tag))
}

fn local(tag: &str) -> String {
    let name = tag.split(|c: char| c.is_whitespace() || c == '/').next().unwrap_or("");
    name.rsplit(':').next().unwrap_or(name).chars().take(40).collect::<String>().to_ascii_lowercase()
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let mut rest = tag;
    while let Some((before, after)) = rest.split_once('=') {
        let key = before.trim_end().rsplit(|c: char| c.is_whitespace()).next().unwrap_or("");
        let value = after.trim_start();
        let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let (value, next) = value[1..].split_once(quote)?;
        if key.rsplit(':').next().is_some_and(|k| k.eq_ignore_ascii_case(name)) {
            return Some(entities(value));
        }
        rest = next;
    }
    None
}

fn entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        let end = after.bytes().take(9).position(|b| b == b';');
        let decoded = end.and_then(|end| {
            let name = after.get(..end)?;
            let c = match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let number = name.strip_prefix('#')?;
                    let hex = number.strip_prefix(['x', 'X']);
                    char::from_u32(hex.map_or_else(|| number.parse().ok(), |h| u32::from_str_radix(h, 16).ok())?)?
                }
            };
            Some((c, after.get(end + 1..)?))
        });
        match decoded {
            Some((c, next)) => {
                out.push(c);
                rest = next;
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn fields(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut now = String::new();
    let mut total = 0;
    for piece in text.split('<').skip(1) {
        let Some((tag, body)) = piece.split_once('>') else { continue };
        match local(tag).as_str() {
            "fldchar" if attribute(tag, "fldchartype").is_some_and(|t| t.eq_ignore_ascii_case("begin")) => {
                out.push(std::mem::take(&mut now));
            }
            "instrtext" if !tag.starts_with('/') && !tag.ends_with('/') => now.push_str(&entities(body)),
            "fldsimple" => out.extend(attribute(tag, "instr")),
            _ => {}
        }
        total += 1;
        if now.len() > MAX_FIELDS || total > MAX_RECORDS {
            break;
        }
    }
    out.push(now);
    out.retain(|f| !f.trim().is_empty());
    out.iter_mut().for_each(|f| f.make_ascii_lowercase());
    out
}

fn links(text: &str, out: &mut Document) {
    for tag in tags(text).filter(|t| local(t) == "relationship") {
        if !attribute(tag, "targetmode").is_some_and(|m| m.trim().eq_ignore_ascii_case("external")) {
            continue;
        }
        let kind = attribute(tag, "type").unwrap_or_default().to_lowercase();
        let target = attribute(tag, "target").unwrap_or_default();
        let Some((place, site)) = place_of(&target) else { continue };
        if kind.ends_with("/attachedtemplate") && out.template != Remote::Web {
            out.template = place;
            out.template_site = site;
        } else if ["/oleobject", "/frame", "/subdocument"].iter().any(|k| kind.ends_with(k))
            && out.object != Remote::Web
        {
            out.object = place;
            out.object_site = site;
        }
    }
}

fn place_of(target: &str) -> Option<(Remote, String)> {
    let plain = target.trim().replace('\\', "/");
    let lower = plain.to_lowercase();
    let lower = lower.strip_prefix("mhtml:").unwrap_or(&lower);
    let host = |rest: &str| -> String {
        let end = rest.split(['/', '?', '#', '!']).next().unwrap_or("");
        let end = end.rsplit('@').next().unwrap_or(end);
        end.split(':').next().unwrap_or("").to_string()
    };
    for scheme in ["http://", "https://", "ftp://"] {
        if let Some(rest) = lower.strip_prefix(scheme) {
            let site = host(rest);
            let company = ["sharepoint.com", "sharepoint-df.com", "officeapps.live.com", "templates.office.com"]
                .iter()
                .any(|d| site == *d || site.ends_with(&format!(".{d}")));
            let inside = !site.contains('.') || private(&site);
            return Some((if company || inside { Remote::Shared } else { Remote::Web }, site));
        }
    }
    let share = lower.strip_prefix("file:").unwrap_or(lower).trim_start_matches('/');
    let network = lower.starts_with("//") || lower.starts_with("file://");
    if network && !share.contains(":/") {
        let site = host(share);
        let web = site.contains('.') && !private(&site) && !site.ends_with(".local") && !site.ends_with(".lan");
        return Some((if web { Remote::Web } else { Remote::Shared }, site));
    }
    None
}

fn private(site: &str) -> bool {
    site.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_private() || ip.is_loopback() || ip.is_link_local())
}

pub fn judge(doc: &Document, name: &str) -> (u32, Vec<String>) {
    let mut score = 0;
    let mut reasons = Vec::new();
    let mut add = |points: u32, text: String| {
        score += points;
        reasons.push(format!("{PREFIX}{text} (+{points})"));
    };
    let m = &doc.macros;
    if m.present {
        if PLAIN_EXT.contains(&extension(name).as_str()) {
            add(20, "contains macros although its type should not allow them".into());
        }
        if m.auto && m.memory {
            add(70, "a macro that starts by itself puts code directly into memory".into());
        } else if m.auto && m.run && m.download {
            add(75, "a macro that starts by itself downloads a file and starts a program".into());
        } else if m.auto && m.run {
            add(60, "a macro that starts by itself also starts another program".into());
        } else if m.auto && m.download {
            add(60, "a macro that starts by itself downloads a file".into());
        } else if m.auto && m.fetch {
            add(40, "a macro that starts by itself contacts a website".into());
        } else if m.run && m.download {
            add(40, "a macro can download a file and start a program".into());
        }
        if m.auto && m.scrambled {
            let other = m.run || m.download || m.memory;
            add(if other { 10 } else { 60 }, "its macros are written to hide what they do".into());
        }
        if m.unreadable {
            add(30, "some macros are listed but cannot be read".into());
        }
    }
    if doc.sheets {
        let points = match (doc.sheets_run, doc.sheets_start) {
            (true, true) => 80,
            (true, false) => 60,
            (false, true) if doc.sheets_hidden => 60,
            (false, true) => 40,
            (false, false) => 20,
        };
        add(points, "uses old Excel 4 macros, which are often used to hide malware".into());
    }
    if doc.dde_program {
        add(70, "tries to start a program through a data link (DDE)".into());
    } else if doc.dde {
        add(20, "contains a data link to another program (DDE)".into());
    }
    match doc.template {
        Remote::Web => add(60, format!("loads its template from {}", site(&doc.template_site))),
        Remote::Shared => add(10, "loads its template from another computer".into()),
        Remote::None => {}
    }
    if doc.object == Remote::Web {
        add(60, format!("loads hidden content from {}", site(&doc.object_site)));
    }
    if !doc.program.is_empty() {
        add(60, format!("has a program inside it ({})", doc.program));
    }
    (score, reasons)
}

fn site(name: &str) -> String {
    if name.is_empty() {
        "the internet".into()
    } else {
        name.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::inspect::samples::{ole as make_ole, relation, vba as build, zipped};

    fn look(data: &[u8]) -> Document {
        let mut doc = Document::read(Cursor::new(data)).unwrap();
        doc.tidy();
        doc
    }

    fn score(data: &[u8], name: &str) -> u32 {
        judge(&look(data), name).0
    }

    fn risky() -> String {
        build::starter(&build::launch("tool.exe"))
    }

    #[test]
    fn macros_that_start_programs_are_suspicious() {
        let project = build::file("", &risky());
        let file = zipped(&[("[Content_Types].xml", vec![]), ("word/vbaProject.bin", project.clone())]);
        let doc = look(&file);
        assert!(doc.office && doc.macros.auto && doc.macros.run, "{doc:?}");
        assert_eq!(judge(&doc, "a.docm").0, 60);
        assert_eq!(judge(&doc, "a.docx").0, 80);
        assert!(judge(&doc, "a.docm").1.iter().all(|r| r.starts_with(PREFIX)));
        let parts = build::project("Macros/", &risky());
        let mut old: Vec<(&str, Vec<u8>)> = vec![("WordDocument", vec![1; 700])];
        old.extend(parts.iter().map(|(n, d)| (n.as_str(), d.clone())));
        assert_eq!(score(&make_ole(&old), "a.doc"), 60);
    }

    #[test]
    fn plain_documents_and_plain_macros_are_quiet() {
        let project = build::file("", "Sub Total()\r\nRange(\"A1\") = 2\r\nEnd Sub");
        let file = zipped(&[("xl/vbaProject.bin", project), ("xl/workbook.xml", b"<workbook/>".to_vec())]);
        let doc = look(&file);
        assert!(doc.macros.present);
        assert_eq!(judge(&doc, "sheet.xlsm"), (0, vec![]));
        let link = zipped(&[("word/_rels/document.xml.rels", relation("hyperlink", "https://example.com/a"))]);
        assert_eq!(score(&link, "a.docx"), 0);
        let page = b"<w:instrText> PAGE </w:instrText><w:instrText>added</w:instrText>".to_vec();
        assert_eq!(score(&zipped(&[("word/document.xml", page)]), "a.docx"), 0);
        assert_eq!(look(b"short"), Document::default());
    }

    #[test]
    fn remote_templates_and_objects_are_reported() {
        let made = |kind: &str, target: &str| {
            let file = zipped(&[("word/_rels/settings.xml.rels", relation(kind, target))]);
            let doc = look(&file);
            (judge(&doc, "a.docx").0, doc.template_site, doc.object_site)
        };
        assert_eq!(made("attachedTemplate", "https://bad.example/x.dotm"), (60, "bad.example".into(), String::new()));
        assert_eq!(made("attachedTemplate", "https://firm.sharepoint.com/x.dotm").0, 10);
        assert_eq!(made("attachedTemplate", "file:///C:\\Users\\a\\Normal.dotm").0, 0);
        assert_eq!(made("attachedTemplate", "\\\\server\\share\\x.dotm").0, 10);
        assert_eq!(made("attachedTemplate", "\\\\bad.example\\share\\x.dotm").0, 60);
        assert_eq!(made("oleObject", "mhtml:http://bad.example/x.html!x-usc").2, "bad.example");
        assert_eq!(made("image", "https://bad.example/x.png").0, 0);
    }

    #[test]
    fn split_data_links_are_joined() {
        let program = PROGRAMS[0].clone();
        let begin = "<w:fldChar w:fldCharType=\"begin\"/>";
        let body = format!(
            "{begin}<w:instrText xml:space=\"preserve\">DD</w:instrText><w:instrText>EAUTO c:\\\\x\\\\{program}.exe</w:instrText>{begin}<w:instrText>PAGE</w:instrText>"
        );
        let doc = look(&zipped(&[("word/document.xml", body.into_bytes())]));
        assert!(doc.dde && doc.dde_program, "{doc:?}");
        let sheet = "<ddeLink xmlns=\"x\" ddeService=\"Excel\" ddeTopic=\"a\"/>".to_string();
        let doc = look(&zipped(&[("xl/externalLinks/externalLink1.xml", sheet.into_bytes())]));
        assert!(doc.dde && !doc.dde_program);
        assert!(judge(&doc, "a.xlsx").0 < 60);
    }

    #[test]
    fn old_excel_macros_are_scored_by_what_they_do() {
        let record = |kind: u16, body: &[u8]| {
            let mut out = kind.to_le_bytes().to_vec();
            out.extend_from_slice(&(body.len() as u16).to_le_bytes());
            out.extend_from_slice(body);
            out
        };
        let mut book = record(0x0809, &[0, 6, 5, 0]);
        book.extend(record(0x0085, &[0, 0, 0, 0, 1, 1, 1, 0, b'a']));
        let mut name = vec![0u8; 15];
        (name[0], name[3]) = (0x20, 1);
        name.push(1);
        book.extend(record(0x0018, &name));
        book.extend(record(0x0809, &[0, 6, 0x40, 0]));
        let quiet = make_ole(&[("Workbook", book.clone())]);
        let doc = look(&quiet);
        assert!(doc.sheets && doc.sheets_hidden && doc.sheets_start && !doc.sheets_run);
        let mut cell = vec![0u8; 22];
        cell.extend_from_slice(&[0x42, 1, 110, 0]);
        book.extend(record(0x0006, &cell));
        assert_eq!(score(&make_ole(&[("Workbook", book)]), "a.xls"), 80);
    }

    #[test]
    fn programs_inside_documents_are_found() {
        let mut native = vec![0, 0, 0, 0, 2, 0];
        native.extend_from_slice(b"Invoice.pdf\0C:\\tmp\\run.bat\0");
        let inner = make_ole(&[("\u{1}Ole10Native", native)]);
        let doc = look(&zipped(&[("word/embeddings/oleObject1.bin", inner)]));
        assert_eq!(doc.program, "run.bat");
        let mut native = vec![0, 0, 0, 0, 2, 0];
        native.extend_from_slice(b"notes.txt\0notes.txt\0\0\0\0\0\x02\0\0\0a\0\x09\0\0\0MZ");
        assert_eq!(program_in(&native).as_deref(), Some("notes.txt"));
        let sheet = zipped(&[("xl/workbook.xml", vec![])]);
        assert_eq!(look(&zipped(&[("ppt/embeddings/sheet.xlsx", sheet)])).program, "");
    }

    #[test]
    fn wide_text_is_read() {
        let text = String::from_utf8(relation("attachedTemplate", "https://bad.example/&#120;.dotm")).unwrap();
        let mut wide = vec![0xff, 0xfe];
        wide.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(look(&zipped(&[("word/_rels/settings.xml.rels", wide)])).template, Remote::Web);
        assert_eq!(entities("a&amp;b&#x41;&zz;&"), "a&bA&zz;&");
    }

    #[test]
    fn candidates_need_an_office_name_and_shape() {
        assert!(is_candidate("a.DOCM", b"PK\x03\x04"));
        assert!(is_candidate("a.xls", &ole::MAGIC));
        assert!(!is_candidate("a.zip", b"PK\x03\x04"));
        assert!(!is_candidate("setup.msi", &ole::MAGIC));
        assert!(!is_candidate("a.doc", b"plain"));
    }
}
