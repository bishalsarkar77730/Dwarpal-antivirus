use super::{u16_at, u32_at, utf16};
use anyhow::{bail, Result};

pub const NAME: u32 = 0x0101_0003;
pub const LABEL: u32 = 0x0101_0001;
pub const PERMISSION: u32 = 0x0101_0006;
pub const DEBUGGABLE: u32 = 0x0101_000f;

const POOL: u16 = 0x0001;
const IDS: u16 = 0x0180;
const OPEN: u16 = 0x0102;
const CLOSE: u16 = 0x0103;
const ATTRIBUTE: usize = 20;
const MAX_TEXT: usize = 512;
const MAX_ELEMENTS: usize = 200_000;
const MAX_ATTRIBUTES: usize = 400_000;

#[derive(Debug, Clone, Default)]
pub struct Pool<'a> {
    data: &'a [u8],
    count: usize,
    offsets: usize,
    start: usize,
    narrow: bool,
}

impl<'a> Pool<'a> {
    pub fn new(chunk: &'a [u8]) -> Option<Self> {
        let count = u32_at(chunk, 8)? as usize;
        let start = u32_at(chunk, 20)? as usize;
        let narrow = u32_at(chunk, 16)? & 0x100 != 0;
        let offsets = usize::from(u16_at(chunk, 2)?).max(28);
        Some(Self { data: chunk, count: count.min(chunk.len() / 4), offsets, start, narrow })
    }

    pub fn get(&self, index: u32) -> Option<String> {
        let index = index as usize;
        if index >= self.count {
            return None;
        }
        let offset = u32_at(self.data, self.offsets + index * 4)? as usize;
        let mut at = self.start.checked_add(offset)?;
        if self.narrow {
            at += if self.data.get(at)? & 0x80 != 0 { 2 } else { 1 };
            let low = usize::from(*self.data.get(at)?);
            let len = if low & 0x80 != 0 {
                at += 1;
                ((low & 0x7f) << 8) | usize::from(*self.data.get(at)?)
            } else {
                low
            };
            at += 1;
            let rest = self.data.get(at..)?;
            Some(String::from_utf8_lossy(&rest[..len.min(MAX_TEXT).min(rest.len())]).into_owned())
        } else {
            let low = usize::from(u16_at(self.data, at)?);
            at += 2;
            let len = if low & 0x8000 != 0 {
                at += 2;
                ((low & 0x7fff) << 16) | usize::from(u16_at(self.data, at - 2)?)
            } else {
                low
            };
            Some(utf16(self.data.get(at..)?, len.min(MAX_TEXT)))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Link(u32),
    Number(u32),
    Empty,
}

impl Value {
    pub fn text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Element {
    pub tag: String,
    attributes: Vec<(u32, String, Value)>,
}

impl Element {
    pub fn by_id(&self, id: u32) -> Option<&Value> {
        self.attributes.iter().find(|(i, _, _)| *i == id).map(|(_, _, v)| v)
    }

    pub fn by_name(&self, name: &str) -> Option<&Value> {
        self.attributes.iter().find(|(i, n, _)| *i == 0 && n == name).map(|(_, _, v)| v)
    }

    pub fn name(&self) -> &str {
        self.by_id(NAME).or_else(|| self.by_name("name")).and_then(Value::text).unwrap_or("")
    }
}

#[derive(Debug)]
pub enum Event<'e> {
    Open(&'e Element),
    Close,
}

pub fn walk(data: &[u8], visit: &mut dyn FnMut(Event<'_>)) -> Result<()> {
    let mut at = usize::from(u16_at(data, 2).unwrap_or(8)).max(8);
    let mut pool: Option<Pool<'_>> = None;
    let mut ids: &[u8] = &[];
    let (mut elements, mut spent) = (0, 0);
    while let (Some(kind), Some(size)) = (u16_at(data, at), u32_at(data, at + 4)) {
        let size = size as usize;
        if size < 8 {
            bail!("the app description is damaged");
        }
        let chunk = &data[at..data.len().min(at.saturating_add(size))];
        match kind {
            POOL if pool.is_none() => pool = Pool::new(chunk),
            IDS if ids.is_empty() => ids = chunk.get(usize::from(u16_at(chunk, 2).unwrap_or(8))..).unwrap_or(&[]),
            OPEN => {
                let Some(pool) = &pool else { bail!("the app description has no text") };
                elements += 1;
                if elements > MAX_ELEMENTS || spent > MAX_ATTRIBUTES {
                    bail!("the app description is too long");
                }
                if let Some(e) = element(chunk, pool, ids, &mut spent) {
                    visit(Event::Open(&e));
                }
            }
            CLOSE => visit(Event::Close),
            _ => {}
        }
        at += chunk.len();
    }
    if elements == 0 {
        bail!("the app description is empty");
    }
    Ok(())
}

fn element(chunk: &[u8], pool: &Pool<'_>, ids: &[u8], spent: &mut usize) -> Option<Element> {
    let tag = pool.get(u32_at(chunk, 20)?).unwrap_or_default();
    let start = 16 + usize::from(u16_at(chunk, 24)?);
    let step = usize::from(u16_at(chunk, 26)?).max(ATTRIBUTE);
    let count = usize::from(u16_at(chunk, 28)?);
    let mut attributes = Vec::new();
    for i in 0..count {
        let at = start + i * step;
        let (Some(name), Some(raw), Some(kind), Some(value)) =
            (u32_at(chunk, at + 4), u32_at(chunk, at + 8), chunk.get(at + 15), u32_at(chunk, at + 16))
        else {
            break;
        };
        *spent += 1;
        let id = (name as usize).checked_mul(4).and_then(|n| u32_at(ids, n)).unwrap_or(0);
        let label = if id == 0 { pool.get(name).unwrap_or_default() } else { String::new() };
        let useful = matches!(id, NAME | LABEL | PERMISSION | DEBUGGABLE)
            || matches!(label.as_str(), "name" | "label" | "permission" | "package" | "split");
        if !useful {
            continue;
        }
        let id = match label.as_str() {
            "label" => LABEL,
            "permission" => PERMISSION,
            _ => id,
        };
        let value = match kind {
            0x03 => pool.get(value).or_else(|| pool.get(raw)).map_or(Value::Empty, Value::Text),
            0x01 | 0x07 => Value::Link(value),
            0x10..=0x1f => Value::Number(value),
            _ => pool.get(raw).map_or(Value::Empty, Value::Text),
        };
        attributes.push((id, label, value));
    }
    Some(Element { tag, attributes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::inspect::samples::axml::{document, tag};

    fn seen(data: &[u8]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        walk(data, &mut |e| match e {
            Event::Open(e) => out.push(format!("{}:{}", e.tag, e.name())),
            Event::Close => out.push("/".into()),
        })?;
        Ok(out)
    }

    #[test]
    fn elements_and_attributes_are_read() {
        let root = tag(
            "manifest",
            &[("package", "in.example.app"), ("other", "x")],
            vec![
                tag("application", &[("label", "@7f010002"), ("debuggable", "true")], vec![]),
                tag("uses", &[("name", "ü.x")], vec![]),
            ],
        );
        for narrow in [false, true] {
            let data = document(&root, narrow);
            assert_eq!(seen(&data).unwrap(), ["manifest:", "application:", "/", "uses:ü.x", "/", "/"]);
            let mut found = Vec::new();
            walk(&data, &mut |e| {
                if let Event::Open(e) = e {
                    found.extend(e.by_name("package").cloned());
                    found.extend(e.by_id(LABEL).cloned());
                    found.extend(e.by_id(DEBUGGABLE).cloned());
                }
            })
            .unwrap();
            assert_eq!(found, [Value::Text("in.example.app".into()), Value::Link(0x7f01_0002), Value::Number(1)]);
        }
    }

    #[test]
    fn damaged_descriptions_do_not_crash() {
        let data = document(&tag("manifest", &[("package", "a.b")], vec![tag("x", &[("name", "y")], vec![])]), true);
        for cut in 0..data.len() {
            let _ = seen(&data[..cut]);
        }
        for i in 0..data.len() {
            let mut bad = data.clone();
            bad[i] ^= 0xff;
            let _ = seen(&bad);
        }
        assert!(seen(b"").is_err());
        assert!(seen(&[3, 0, 8, 0, 8, 0, 0, 0]).is_err());
    }
}
