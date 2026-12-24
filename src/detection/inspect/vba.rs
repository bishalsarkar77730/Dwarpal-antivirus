use super::ole::{Entry, Ole};
use super::{find, u16_at, u32_at, utf16};
use crate::protection::behavior::cmdline::hide;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::LazyLock;

const CHUNK: usize = 4096;
const MAX_MODULE: usize = 1024 * 1024;
const MAX_SOURCE: usize = 8 * 1024 * 1024;
const MAX_STREAM: usize = 16 * 1024 * 1024;
const MAX_LIST: usize = 2 * 1024 * 1024;
const MAX_MODULES: usize = 2000;
const MAX_PROJECTS: usize = 16;
const MANY_LETTERS: usize = 40;
const LONG_TEXT: usize = 200;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Macros {
    pub present: bool,
    pub modules: u32,
    pub unreadable: bool,
    pub auto: bool,
    pub run: bool,
    pub download: bool,
    pub fetch: bool,
    pub memory: bool,
    pub scrambled: bool,
}

impl Macros {
    pub fn add(&mut self, other: Macros) {
        self.present |= other.present;
        self.modules = self.modules.saturating_add(other.modules);
        self.unreadable |= other.unreadable;
        self.auto |= other.auto;
        self.run |= other.run;
        self.download |= other.download;
        self.fetch |= other.fetch;
        self.memory |= other.memory;
        self.scrambled |= other.scrambled;
    }
}

struct Words {
    auto: Vec<String>,
    shell: String,
    shell_object: String,
    shell_calls: [String; 2],
    run: Vec<String>,
    direct_download: String,
    fetch: Vec<String>,
    save: Vec<String>,
    reserve: Vec<String>,
    inject: Vec<String>,
    reverse: String,
}

static WORDS: LazyLock<Words> = LazyLock::new(|| Words {
    auto: vec![
        hide!("auto·open"),
        hide!("auto_·open"),
        hide!("auto·exec"),
        hide!("auto·exit"),
        hide!("auto·close"),
        hide!("auto_·close"),
        hide!("auto·new"),
        hide!("document_·open"),
        hide!("document_·close"),
        hide!("document_·new"),
        hide!("workbook_·open"),
        hide!("workbook_·activate"),
        hide!("workbook_·beforeclose"),
    ],
    shell: hide!("she·ll"),
    shell_object: hide!("wscript·.shell"),
    shell_calls: [hide!(".r·un"), hide!(".ex·ec")],
    run: vec![
        hide!("shell·execute"),
        hide!("win32_·process"),
        hide!("power·shell"),
        hide!("msh·ta"),
        hide!("cert·util"),
        hide!("bits·admin"),
        hide!("regsvr·32"),
        hide!("run·dll32"),
        hide!("wscript·.exe"),
        hide!("cscript·.exe"),
        hide!("sch·tasks"),
        hide!("createprocess·a"),
    ],
    direct_download: hide!("urldownload·tofile"),
    fetch: vec![
        hide!("xml·http"),
        hide!("win·http"),
        hide!("internetopen·url"),
        hide!("internetread·file"),
        hide!("web·client"),
    ],
    save: vec![hide!("saveto·file"), hide!("adodb·.stream"), hide!("for ·binary")],
    reserve: vec![hide!("virtual·alloc"), hide!("heap·create"), hide!("allocatevirtual·memory")],
    inject: vec![
        hide!("rtlmove·memory"),
        hide!("writeprocess·memory"),
        hide!("writevirtual·memory"),
        hide!("create·thread"),
        hide!("callwindow·proc"),
        hide!("createremote·thread"),
        hide!("queueuser·apc"),
    ],
    reverse: hide!("str·reverse("),
});

pub fn decompress(data: &[u8], max: usize) -> Option<Vec<u8>> {
    if data.first() != Some(&1) {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut at = 1;
    while out.len() < max {
        let Some(head) = u16_at(data, at) else { break };
        if (head >> 12) & 7 != 3 {
            break;
        }
        let end = (at + usize::from(head & 0x0fff) + 3).min(data.len());
        let start = out.len();
        let mut p = at + 2;
        if head & 0x8000 == 0 {
            out.extend_from_slice(&data[p.min(end)..end.min(p + CHUNK)]);
        } else {
            while p < end && out.len() - start < CHUNK {
                let flags = data[p];
                p += 1;
                for bit in 0..8 {
                    if p >= end || out.len() - start >= CHUNK {
                        break;
                    }
                    if (flags >> bit) & 1 == 0 {
                        out.push(data[p]);
                        p += 1;
                        continue;
                    }
                    let Some(token) = u16_at(&data[..end], p) else { return Some(out) };
                    p += 2;
                    let done = out.len() - start;
                    let mut bits = 4;
                    while (1usize << bits) < done {
                        bits += 1;
                    }
                    let length = usize::from(token & (0xffff >> bits)) + 3;
                    let back = usize::from(token >> (16 - bits)) + 1;
                    if back > done {
                        return Some(out);
                    }
                    for _ in 0..length {
                        out.push(out[out.len() - back]);
                    }
                }
            }
        }
        at = end;
    }
    out.truncate(max);
    Some(out)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Module {
    pub stream: String,
    pub offset: usize,
}

pub fn modules(list: &[u8]) -> Vec<Module> {
    let mut out: Vec<Module> = Vec::new();
    let mut now = Module::default();
    let mut at = 0;
    while let (Some(id), Some(size)) = (u16_at(list, at), u32_at(list, at + 2)) {
        let size = if id == 0x0009 { 6 } else { size as usize };
        let from = at + 6;
        let Some(body) = from.checked_add(size).and_then(|end| list.get(from..end)) else { break };
        match id {
            0x001a => now.stream = body.iter().take(64).map(|b| char::from(*b)).collect(),
            0x0032 if !body.is_empty() => now.stream = utf16(body, 64),
            0x0031 => now.offset = u32_at(body, 0).unwrap_or(0) as usize,
            0x002b => {
                out.push(std::mem::take(&mut now));
                if out.len() >= MAX_MODULES {
                    break;
                }
            }
            _ => {}
        }
        at = from + size;
    }
    out
}

fn hidden_start(data: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = find(data, b"\0Attribut", from) {
        if at >= 3 && data[at - 3] == 1 {
            return Some(at - 3);
        }
        from = at + 1;
    }
    None
}

fn source_of(data: &[u8], offset: Option<usize>, max: usize) -> Option<Vec<u8>> {
    let at_offset = offset.and_then(|o| data.get(o..)).and_then(|d| decompress(d, max)).filter(|t| !t.is_empty());
    at_offset.or_else(|| hidden_start(data).and_then(|o| decompress(&data[o..], max)).filter(|t| !t.is_empty()))
}

pub fn inspect(ole: &Ole<'_>) -> Option<Macros> {
    let lists: Vec<&Entry> = ole.entries.iter().filter(|e| e.is("dir")).take(MAX_PROJECTS).collect();
    let mut known: HashMap<String, &Entry> = HashMap::new();
    for e in ole.entries.iter().filter(|e| !e.storage) {
        known.entry(e.path.to_lowercase()).or_insert(e);
    }
    let mut left = MAX_SOURCE;
    let mut out = Macros::default();
    let mut read: Vec<&str> = Vec::new();
    let mut take = |entry: &Entry, offset: Option<usize>, out: &mut Macros| -> bool {
        if left == 0 {
            out.unreadable = true;
            return false;
        }
        let data = ole.read(entry, MAX_STREAM);
        let Some(text) = source_of(&data, offset, left.min(MAX_MODULE)) else { return false };
        left -= text.len();
        out.present = true;
        out.modules += 1;
        out.add(judge(&text));
        true
    };
    for list in lists {
        let Some(plain) = decompress(&ole.read(list, MAX_LIST), MAX_LIST) else { continue };
        for m in modules(&plain) {
            out.present = true;
            let path = format!("{}/{}", list.parent(), m.stream).to_lowercase();
            match known.get(path.trim_start_matches('/')) {
                Some(e) => {
                    read.push(&e.path);
                    if !take(e, Some(m.offset), &mut out) {
                        out.unreadable = true;
                    }
                }
                None => out.unreadable = true,
            }
        }
    }
    for e in &ole.entries {
        let folder = e.parent().rsplit('/').next().unwrap_or("");
        let code = folder.eq_ignore_ascii_case("vba") && !e.is("dir") && !e.name.starts_with(['_', '\u{1}']);
        if !e.storage && code && !read.contains(&e.path.as_str()) && read.len() < MAX_MODULES {
            read.push(&e.path);
            take(e, None, &mut out);
        }
    }
    out.present.then_some(out)
}

fn plain_lines(source: &[u8]) -> (String, usize) {
    let text: String = source.iter().map(|b| char::from(*b).to_ascii_lowercase()).collect();
    let text = text.replace("\r\n", "\n").replace('\r', "\n").replace(" _\n", " ");
    let mut out = String::with_capacity(text.len());
    let mut letters = 0;
    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with("attribute vb_") || line == "rem" || line.starts_with("rem ") {
            continue;
        }
        fold(without_comment(line), &mut out, &mut letters);
        out.push('\n');
    }
    (out, letters)
}

fn without_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '\'' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

fn letter_call(rest: &str) -> Option<(char, usize)> {
    let mut at = 3;
    let bytes = rest.as_bytes();
    if bytes.get(at) == Some(&b'w') || bytes.get(at) == Some(&b'b') {
        at += 1;
    }
    if bytes.get(at) == Some(&b'$') {
        at += 1;
    }
    if bytes.get(at) != Some(&b'(') {
        return None;
    }
    at += 1;
    let end = at + bytes[at..].iter().take(12).position(|b| *b == b')')?;
    let number = rest.get(at..end)?.trim().trim_end_matches(['&', '%', '#']);
    let value = match number.strip_prefix("&h") {
        Some(h) => u32::from_str_radix(h, 16).ok()?,
        None => number.parse().ok()?,
    };
    char::from_u32(value).filter(|c| (' '..='~').contains(c)).map(|c| (c.to_ascii_lowercase(), end + 1))
}

fn fold(line: &str, out: &mut String, letters: &mut usize) {
    let begin = out.len();
    let mut rest = line;
    let mut quoted = false;
    let mut word = false;
    let open = |out: &mut String| {
        let held = out[begin..].trim_end().len() + begin;
        let joined = out[begin..held].strip_suffix(['&', '+']).map(|s| s.trim_end().len() + begin);
        match joined.filter(|at| out[begin..*at].ends_with('"') && *at > begin + 1) {
            Some(at) => out.truncate(at - 1),
            None => out.push('"'),
        }
    };
    while let Some(c) = rest.chars().next() {
        if !quoted && !word && c == 'c' && rest.starts_with("chr") {
            if let Some((letter, used)) = letter_call(rest) {
                *letters += usize::from(letter.is_ascii_alphanumeric());
                open(out);
                out.push(if letter == '"' { ' ' } else { letter });
                out.push('"');
                rest = &rest[used..];
                continue;
            }
        }
        if c == '"' {
            if quoted {
                out.push('"');
            } else {
                open(out);
            }
            quoted = !quoted;
        } else {
            out.push(c);
        }
        word = !quoted && (c.is_alphanumeric() || c == '_');
        rest = &rest[c.len_utf8()..];
    }
}

fn starts_itself(text: &str) -> bool {
    WORDS.auto.iter().any(|name| {
        text.match_indices(name.as_str()).any(|(at, _)| {
            let before = text[..at].trim_end_matches([' ', '\t']);
            let after = text[at + name.len()..].trim_start_matches([' ', '\t']);
            before.len() < at && before.ends_with("sub") && after.starts_with('(')
        })
    })
}

fn runs_shell(text: &str) -> bool {
    let name = WORDS.shell.as_str();
    text.match_indices(name).any(|(at, _)| {
        let before = &text[..at];
        let joined = before.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '"'));
        if joined && !before.ends_with("vba.") {
            return false;
        }
        let word = before.trim_end().rsplit(|c: char| !c.is_alphanumeric()).next().unwrap_or("");
        if matches!(word, "dim" | "set" | "sub" | "function" | "private" | "public" | "const" | "lib" | "alias") {
            return false;
        }
        let after = &text[at + name.len()..];
        let args = after.trim_start_matches([' ', '\t']);
        let spaced = args.len() < after.len();
        let value = args.trim_start_matches('(').trim_start();
        if value.starts_with("\"explorer") || value.starts_with("\"notepad") {
            return false;
        }
        if args.starts_with('(') || args.starts_with('"') {
            return true;
        }
        let next: String = args.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        spaced && !next.is_empty() && !matches!(next.as_str(), "as" | "then" | "is" | "and" | "or" | "in" | "to")
    })
}

fn long_texts(text: &str) -> usize {
    let blob = |s: &&str| s.len() >= LONG_TEXT && !s.contains(' ') && s.bytes().all(|b| b.is_ascii_graphic());
    text.lines().flat_map(|l| l.split('"').skip(1).step_by(2)).filter(blob).count()
}

pub fn judge(source: &[u8]) -> Macros {
    let w = &*WORDS;
    let (text, letters) = plain_lines(source);
    let any = |list: &[String]| list.iter().any(|x| text.contains(x.as_str()));
    let shell_object = text.contains(&w.shell_object) && any(&w.shell_calls);
    let direct = text.contains(&w.direct_download);
    let web = any(&w.fetch);
    let saved = any(&w.save);
    Macros {
        present: false,
        modules: 0,
        unreadable: false,
        auto: starts_itself(&text),
        run: shell_object || any(&w.run) || runs_shell(&text),
        download: direct || (web && saved),
        fetch: web,
        memory: any(&w.reserve) && any(&w.inject),
        scrambled: letters >= MANY_LETTERS || text.matches(w.reverse.as_str()).count() >= 3 || long_texts(&text) >= 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::inspect::samples::{ole, vba as build};

    fn look(code: &str) -> Macros {
        judge(code.as_bytes())
    }

    #[test]
    fn compressed_text_is_read_back() {
        let text: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(decompress(&build::compress(&text), 1 << 20).unwrap(), text);
        assert_eq!(decompress(&build::compress(&text), 100).unwrap().len(), 100);
        let sample = [0x01, 0x03, 0xb0, 0x02, 0x61, 0x45, 0x00];
        assert_eq!(decompress(&sample, 100).unwrap(), vec![b'a'; 73]);
        assert_eq!(decompress(b"\x02abc", 10), None);
        assert_eq!(decompress(&[1], 10).unwrap(), b"");
        assert_eq!(decompress(&[1, 0x03, 0xb0, 0xff, 0xff, 0xff], 10).unwrap(), b"");
    }

    #[test]
    fn a_macro_project_is_read_from_the_file() {
        let code = build::starter(&build::launch("tool.exe"));
        let file = build::file("Macros/", &code);
        let found = inspect(&Ole::open(&file).unwrap()).unwrap();
        assert!(found.present && found.auto && found.run && !found.unreadable, "{found:?}");
        assert_eq!(found.modules, 1);
        let empty = ole(&[("WordDocument", vec![1; 600])]);
        assert_eq!(inspect(&Ole::open(&empty).unwrap()), None);
    }

    #[test]
    fn a_missing_module_is_noticed() {
        let file = ole(&[("VBA/dir", build::list(&["Gone"]))]);
        let found = inspect(&Ole::open(&file).unwrap()).unwrap();
        assert!(found.present && found.unreadable);
    }

    #[test]
    fn ordinary_macros_are_quiet() {
        let sum =
            look("Sub Total()\r\n  Range(\"A1\").Value = Application.Sum(Range(\"B1:B9\")) ' shell \"x\"\r\nEnd Sub");
        assert_eq!(sum, Macros::default());
        let dim = look("Dim shell As Object\r\nSet shell = Nothing\r\nmyshell = 1\r\nIf shell Then x = 1");
        assert!(!dim.run);
        let folder = look(&build::starter(&build::launch("explorer.exe C:\\Reports")));
        assert!(folder.auto && !folder.run);
    }

    #[test]
    fn split_words_are_joined() {
        let (a, b) = ("po\" & \"wer", "sh\" + _\r\n \"ell");
        let hidden = look(&format!("x = \"{a}{b}\""));
        assert!(hidden.run, "{hidden:?}");
        let spelled: String = "msh".chars().map(|c| format!("Chr({}) & ", c as u32)).collect();
        let hidden = look(&format!("x = {spelled}\"ta\""));
        assert!(hidden.run, "{hidden:?}");
        let many: String = (0..50).map(|_| "Chr$(&H41) & ".to_string()).collect();
        assert!(look(&format!("x = {many}\"\"")).scrambled);
        let breaks: String = (0..80).map(|_| "Chr(13) & Chr(34) & ".to_string()).collect();
        assert!(!look(&format!("x = {breaks}\"\"")).scrambled);
    }

    #[test]
    fn downloads_need_a_saved_file() {
        let web = format!("Set r = CreateObject(\"MSXML2.XML{}\")", "HTTP");
        let only = look(&web);
        assert!(only.fetch && !only.download);
        let both = look(&format!("{web}\r\ns.SaveTo{} \"a\"", "File"));
        assert!(both.download);
    }
}
