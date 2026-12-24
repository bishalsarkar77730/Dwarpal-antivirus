#![allow(dead_code, unused_imports, clippy::needless_range_loop)]

pub use office::{relation, zipped};
pub use ole::ole;

pub mod ole {
    const MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
    const SECTOR: usize = 512;

    struct Node {
        name: String,
        data: Option<Vec<u8>>,
        children: Vec<usize>,
    }

    pub fn ole(streams: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut nodes = vec![Node { name: "Root Entry".into(), data: None, children: vec![] }];
        for (path, data) in streams {
            let parts: Vec<&str> = path.split('/').collect();
            let mut at = 0;
            for (i, part) in parts.iter().enumerate() {
                let last = i + 1 == parts.len();
                let known = nodes[at].children.iter().copied().find(|c| nodes[*c].name == *part);
                at = match known {
                    Some(c) => c,
                    None => {
                        nodes.push(Node { name: part.to_string(), data: last.then(|| data.clone()), children: vec![] });
                        let new = nodes.len() - 1;
                        nodes[at].children.push(new);
                        new
                    }
                };
            }
        }
        let mut sectors: Vec<Vec<u8>> = Vec::new();
        let mut chains: Vec<(usize, usize)> = Vec::new();
        let mut put = |data: &[u8]| -> (u32, usize) {
            let first = sectors.len();
            for part in data.chunks(SECTOR) {
                let mut s = part.to_vec();
                s.resize(SECTOR, 0);
                sectors.push(s);
            }
            let count = sectors.len() - first;
            chains.push((first, count));
            (if count == 0 { u32::MAX - 1 } else { first as u32 }, data.len())
        };
        let placed: Vec<(u32, usize)> = nodes.iter().map(|n| n.data.as_deref().map_or((0, 0), &mut put)).collect();
        let mut dir = Vec::new();
        for (i, n) in nodes.iter().enumerate() {
            let sibling = nodes
                .iter()
                .find_map(|p| p.children.iter().position(|c| *c == i).and_then(|at| p.children.get(at + 1)))
                .map_or(u32::MAX, |c| *c as u32);
            let mut e = vec![0u8; 128];
            for (k, u) in n.name.encode_utf16().enumerate() {
                e[k * 2..k * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            e[64..66].copy_from_slice(&((n.name.encode_utf16().count() as u16 + 1) * 2).to_le_bytes());
            e[66] = if i == 0 {
                5
            } else if n.data.is_some() {
                2
            } else {
                1
            };
            e[68..72].copy_from_slice(&u32::MAX.to_le_bytes());
            e[72..76].copy_from_slice(&sibling.to_le_bytes());
            e[76..80].copy_from_slice(&n.children.first().map_or(u32::MAX, |c| *c as u32).to_le_bytes());
            e[116..120].copy_from_slice(&placed[i].0.to_le_bytes());
            e[120..128].copy_from_slice(&(placed[i].1 as u64).to_le_bytes());
            dir.extend_from_slice(&e);
        }
        let (dir_start, _) = put(&dir);
        let used = sectors.len();
        let tables = (used + 1).div_ceil(SECTOR / 4).max(1) + 1;
        let mut fat = vec![u32::MAX; tables * SECTOR / 4];
        for (first, count) in chains {
            for k in 0..count {
                fat[first + k] = if k + 1 == count { 0xffff_fffe } else { (first + k + 1) as u32 };
            }
        }
        for k in 0..tables {
            fat[used + k] = 0xffff_fffd;
        }
        let mut out = vec![0u8; SECTOR];
        out[..8].copy_from_slice(&MAGIC);
        out[26..28].copy_from_slice(&3u16.to_le_bytes());
        out[28..30].copy_from_slice(&0xfffeu16.to_le_bytes());
        out[30..32].copy_from_slice(&9u16.to_le_bytes());
        out[32..34].copy_from_slice(&6u16.to_le_bytes());
        out[44..48].copy_from_slice(&(tables as u32).to_le_bytes());
        out[48..52].copy_from_slice(&dir_start.to_le_bytes());
        out[60..64].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
        out[68..72].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
        for i in 0..109 {
            let v = if i < tables { (used + i) as u32 } else { u32::MAX };
            out[76 + i * 4..80 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
        for s in &sectors {
            out.extend_from_slice(s);
        }
        for f in fat {
            out.extend_from_slice(&f.to_le_bytes());
        }
        out
    }
}

pub mod vba {
    pub fn compress(text: &[u8]) -> Vec<u8> {
        let mut out = vec![1];
        for part in text.chunks(3600) {
            let mut body = Vec::new();
            for eight in part.chunks(8) {
                body.push(0);
                body.extend_from_slice(eight);
            }
            let head = 0xb000u16 | (body.len() as u16 - 1);
            out.extend_from_slice(&head.to_le_bytes());
            out.extend_from_slice(&body);
        }
        out
    }

    pub fn list(names: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut put = |id: u16, body: &[u8]| {
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(body);
        };
        put(0x0003, &[0xe4, 4]);
        for n in names {
            put(0x0019, n.as_bytes());
            put(0x001a, n.as_bytes());
            put(0x0031, &0u32.to_le_bytes());
            put(0x002b, &[]);
        }
        compress(&out)
    }

    pub fn project(prefix: &str, code: &str) -> Vec<(String, Vec<u8>)> {
        let text = format!("Attribute VB_Name = \"One\"\r\n{code}");
        vec![(format!("{prefix}VBA/dir"), list(&["One"])), (format!("{prefix}VBA/One"), compress(text.as_bytes()))]
    }

    pub fn file(prefix: &str, code: &str) -> Vec<u8> {
        let parts = project(prefix, code);
        let refs: Vec<(&str, Vec<u8>)> = parts.iter().map(|(n, d)| (n.as_str(), d.clone())).collect();
        super::ole(&refs)
    }

    pub fn starter(body: &str) -> String {
        format!("Sub {}{}()\r\n{body}\r\nEnd Sub\r\n", "Document_", "Open")
    }

    pub fn launch(what: &str) -> String {
        format!("{}{} \"{what}\", 0", "She", "ll")
    }
}

pub mod office {
    use std::io::{Cursor, Write};

    pub fn zipped(parts: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in parts {
            z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(data).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    pub fn relation(kind: &str, target: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\"?><Relationships><Relationship Id=\"r1\" Type=\"http://x/relationships/{kind}\" Target=\"{target}\" TargetMode=\"External\"/></Relationships>"
        )
        .into_bytes()
    }
}

pub mod axml {
    const NAMES: [u32; 4] = [0x0101_0003, 0x0101_0001, 0x0101_0006, 0x0101_000f];

    pub fn pool(texts: &[String], narrow: bool) -> Vec<u8> {
        let mut offsets = Vec::new();
        let mut body: Vec<u8> = Vec::new();
        for t in texts {
            offsets.extend_from_slice(&(body.len() as u32).to_le_bytes());
            if narrow {
                body.push(t.chars().count() as u8);
                body.push(t.len() as u8);
                body.extend_from_slice(t.as_bytes());
                body.push(0);
            } else {
                body.extend_from_slice(&(t.encode_utf16().count() as u16).to_le_bytes());
                body.extend(t.encode_utf16().flat_map(u16::to_le_bytes));
                body.extend_from_slice(&[0, 0]);
            }
        }
        body.resize(body.len().next_multiple_of(4), 0);
        let start = 28 + offsets.len();
        let mut out = vec![1, 0, 28, 0];
        for v in [(start + body.len()) as u32, texts.len() as u32, 0, if narrow { 0x100 } else { 0 }, start as u32, 0] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend(offsets);
        out.extend(body);
        out
    }

    #[derive(Debug, Clone)]
    pub struct Tag(pub &'static str, pub Vec<(&'static str, String)>, pub Vec<Tag>);

    pub fn tag(name: &'static str, attributes: &[(&'static str, &str)], inside: Vec<Tag>) -> Tag {
        Tag(name, attributes.iter().map(|(k, v)| (*k, v.to_string())).collect(), inside)
    }

    fn intern(texts: &mut Vec<String>, text: &str) -> u32 {
        match texts.iter().position(|t| t == text) {
            Some(i) => i as u32,
            None => {
                texts.push(text.to_string());
                texts.len() as u32 - 1
            }
        }
    }

    fn put(tag: &Tag, texts: &mut Vec<String>, out: &mut Vec<u8>) {
        let mut body = Vec::new();
        for v in [1u32, u32::MAX, u32::MAX, intern(texts, tag.0)] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for v in [20u16, 20, tag.1.len() as u16, 0, 0, 0] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for (name, value) in &tag.1 {
            let (kind, data) = match value.strip_prefix('@') {
                Some(id) => (1u8, u32::from_str_radix(id, 16).unwrap()),
                None if *name == "debuggable" => (0x12, u32::from(value == "true")),
                None => (3, intern(texts, value)),
            };
            for v in [u32::MAX, intern(texts, name), u32::MAX] {
                body.extend_from_slice(&v.to_le_bytes());
            }
            body.extend_from_slice(&[8, 0, 0, kind]);
            body.extend_from_slice(&data.to_le_bytes());
        }
        out.extend_from_slice(&[2, 1, 16, 0]);
        out.extend_from_slice(&(body.len() as u32 + 8).to_le_bytes());
        out.extend(body);
        for t in &tag.2 {
            put(t, texts, out);
        }
        out.extend_from_slice(&[3, 1, 16, 0, 24, 0, 0, 0]);
        out.extend_from_slice(&[0; 16]);
    }

    pub fn document(root: &Tag, narrow: bool) -> Vec<u8> {
        let mut texts: Vec<String> = ["name", "label", "permission", "debuggable"].map(str::to_string).to_vec();
        let mut body = Vec::new();
        put(root, &mut texts, &mut body);
        let mut ids = vec![0x80, 1, 8, 0, 24, 0, 0, 0];
        for id in NAMES {
            ids.extend_from_slice(&id.to_le_bytes());
        }
        let pool = pool(&texts, narrow);
        let mut out = vec![3, 0, 8, 0];
        out.extend_from_slice(&((8 + pool.len() + ids.len() + body.len()) as u32).to_le_bytes());
        out.extend(pool);
        out.extend(ids);
        out.extend(body);
        out
    }
}

pub mod arsc {
    use super::axml::pool;

    pub fn table(texts: &[&str]) -> Vec<u8> {
        let texts: Vec<String> = texts.iter().map(|t| t.to_string()).collect();
        let mut types = Vec::new();
        for (language, skip) in [([b'h', b'i', 0, 0], 1usize), ([0; 4], 0)] {
            let count = texts.len();
            let head = 20 + 28;
            let mut body = Vec::new();
            for i in 0..count {
                body.extend_from_slice(&((i * 16) as u32).to_le_bytes());
            }
            for i in 0..count {
                body.extend_from_slice(&[8, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 3]);
                body.extend_from_slice(&(((i + skip) % count) as u32).to_le_bytes());
            }
            types.extend_from_slice(&[1, 2, head as u8, 0]);
            types.extend_from_slice(&((head + body.len()) as u32).to_le_bytes());
            types.extend_from_slice(&[1, 0, 0, 0]);
            types.extend_from_slice(&(count as u32).to_le_bytes());
            types.extend_from_slice(&((head + count * 4) as u32).to_le_bytes());
            types.extend_from_slice(&28u32.to_le_bytes());
            types.extend_from_slice(&[0; 4]);
            types.extend_from_slice(&language);
            types.extend_from_slice(&[0; 16]);
            types.extend(body);
        }
        let mut package = vec![0, 2, 32, 1];
        package.extend_from_slice(&((288 + types.len()) as u32).to_le_bytes());
        package.extend_from_slice(&0x7fu32.to_le_bytes());
        package.resize(288, 0);
        package.extend(types);
        let texts = pool(&texts, true);
        let mut out = vec![2, 0, 12, 0];
        out.extend_from_slice(&((12 + texts.len() + package.len()) as u32).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend(texts);
        out.extend(package);
        out
    }
}

pub mod cert {
    const V2: u32 = 0x7109_871a;
    const BLOCK_NAME: &[u8] = b"APK Sig Block 42";

    fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else {
            out.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        out.extend_from_slice(body);
        out
    }

    fn named(name: &str) -> Vec<u8> {
        let pair = |id: u8, text: &str| {
            let inner = [wrap(6, &[0x55, 4, id]), wrap(12, text.as_bytes())].concat();
            wrap(0x31, &wrap(0x30, &inner))
        };
        wrap(0x30, &[pair(6, "IN"), pair(3, name)].concat())
    }

    pub fn certificate(name: &str) -> Vec<u8> {
        let inner = [
            wrap(0xa0, &[2, 1, 2]),
            wrap(2, &[1]),
            wrap(0x30, &[]),
            named("Issuer"),
            wrap(0x30, &[]),
            named(name),
            wrap(0x30, &[0; 200]),
        ];
        wrap(0x30, &wrap(0x30, &inner.concat()))
    }

    pub fn pkcs7(name: &str) -> Vec<u8> {
        let signed = [wrap(2, &[1]), wrap(0x31, &[]), wrap(0x30, &[]), wrap(0xa0, &certificate(name))].concat();
        wrap(0x30, &[wrap(6, &[0x2a, 3]), wrap(0xa0, &wrap(0x30, &signed))].concat())
    }

    fn sized(data: &[u8]) -> Vec<u8> {
        [&(data.len() as u32).to_le_bytes()[..], data].concat()
    }

    pub fn add_block(zip: &[u8], name: &str) -> Vec<u8> {
        let signed = [sized(b"digest"), sized(&sized(&certificate(name)))].concat();
        let value = sized(&sized(&sized(&signed)));
        let mut pairs = (value.len() as u64 + 4).to_le_bytes().to_vec();
        pairs.extend_from_slice(&V2.to_le_bytes());
        pairs.extend(value);
        let len = (pairs.len() as u64 + 24).to_le_bytes();
        let block = [&len[..], &pairs, &len, BLOCK_NAME].concat();
        let end = zip.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        let directory = u32::from_le_bytes(zip[end + 16..end + 20].try_into().unwrap()) as usize;
        let mut out = [&zip[..directory], &block, &zip[directory..]].concat();
        let end = end + block.len();
        out[end + 16..end + 20].copy_from_slice(&((directory + block.len()) as u32).to_le_bytes());
        out
    }
}

fn field(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut out) = (u32::from(a), u32::from(b), 0u32);
    while b > 0 {
        if b & 1 == 1 {
            out ^= a;
        }
        a <<= 1;
        if a & 0x100 != 0 {
            a ^= 0x11d;
        }
        b >>= 1;
    }
    out as u8
}

fn correction(data: &[u8], count: usize) -> Vec<u8> {
    let mut divisor = vec![0u8; count];
    divisor[count - 1] = 1;
    let mut root = 1u8;
    for _ in 0..count {
        for j in 0..count {
            divisor[j] = field(divisor[j], root);
            if j + 1 < count {
                divisor[j] ^= divisor[j + 1];
            }
        }
        root = field(root, 2);
    }
    let mut rest = vec![0u8; count];
    for b in data {
        let factor = b ^ rest.remove(0);
        rest.push(0);
        for (r, d) in rest.iter_mut().zip(&divisor) {
            *r ^= field(*d, factor);
        }
    }
    rest
}

pub fn qr(text: &str) -> Vec<Vec<bool>> {
    let sizes = [(19usize, 7usize), (34, 10), (55, 15), (80, 20), (108, 26)];
    let version = sizes.iter().position(|(d, _)| text.len() + 2 <= *d).expect("text too long");
    let (room, extra) = sizes[version];
    let mut bits: Vec<bool> = Vec::new();
    let mut put = |value: u32, count: u32| bits.extend((0..count).rev().map(|i| (value >> i) & 1 == 1));
    put(4, 4);
    put(text.len() as u32, 8);
    text.bytes().for_each(|b| put(u32::from(b), 8));
    put(0, 4);
    let mut words: Vec<u8> = bits.chunks(8).map(|c| c.iter().fold(0, |n, b| (n << 1) | u8::from(*b))).collect();
    for pad in [0xec, 0x11].into_iter().cycle() {
        if words.len() >= room {
            break;
        }
        words.push(pad);
    }
    words.extend(correction(&words, extra));
    let size = 21 + version * 4;
    let mut grid: Vec<Vec<Option<bool>>> = vec![vec![None; size]; size];
    for (top, left) in [(0, 0), (0, size - 7), (size - 7, 0)] {
        for y in 0..9 {
            for x in 0..9 {
                let (row, column) = ((top + y).wrapping_sub(1), (left + x).wrapping_sub(1));
                if row < size && column < size {
                    let far = usize::abs_diff(y, 4).max(usize::abs_diff(x, 4));
                    grid[row][column] = Some(far != 2 && far != 4);
                }
            }
        }
    }
    for i in 8..size - 8 {
        grid[6][i] = Some(i % 2 == 0);
        grid[i][6] = Some(i % 2 == 0);
    }
    if version > 0 {
        let middle = size - 7;
        for y in 0..5 {
            for x in 0..5 {
                let far = usize::abs_diff(y, 2).max(usize::abs_diff(x, 2));
                grid[middle + y - 2][middle + x - 2] = Some(far != 1);
            }
        }
    }
    let format = 0b111_0111_1100_0100u32;
    let bit = |i: usize| Some((format >> i) & 1 == 1);
    for i in 0..6 {
        grid[i][8] = bit(i);
        grid[8][5 - i] = bit(9 + i);
    }
    (grid[7][8], grid[8][8], grid[8][7]) = (bit(6), bit(7), bit(8));
    for i in 0..8 {
        grid[8][size - 1 - i] = bit(i);
    }
    for i in 8..15 {
        grid[size - 15 + i][8] = bit(i);
    }
    grid[size - 8][8] = Some(true);
    let mut stream = words.iter().flat_map(|w| (0..8).rev().map(move |i| (w >> i) & 1 == 1));
    let mut right = size - 1;
    let mut upward = true;
    loop {
        if right == 6 {
            right = 5;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for x in [right, right - 1] {
                if grid[y][x].is_none() {
                    grid[y][x] = Some(stream.next().unwrap_or(false) ^ ((x + y) % 2 == 0));
                }
            }
        }
        upward = !upward;
        if right < 2 {
            break;
        }
        right -= 2;
    }
    grid.into_iter().map(|r| r.into_iter().map(|c| c.unwrap_or(false)).collect()).collect()
}

pub fn png(width: usize, height: usize, pixels: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width as u32, height as u32);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(pixels).unwrap();
    writer.finish().unwrap();
    out
}

pub fn qr_png(text: &str, scale: usize) -> Vec<u8> {
    let code = qr(text);
    let side = (code.len() + 8) * scale;
    let mut pixels = vec![255u8; side * side];
    for (i, p) in pixels.iter_mut().enumerate() {
        let (y, x) = ((i / side / scale).wrapping_sub(4), (i % side / scale).wrapping_sub(4));
        if code.get(y).and_then(|r| r.get(x)) == Some(&true) {
            *p = 0;
        }
    }
    png(side, side, &pixels)
}

pub fn manifest(package: &str, label: &str, permissions: &[&str], inside: Vec<axml::Tag>) -> Vec<u8> {
    use axml::{document, tag};
    let mut parts: Vec<axml::Tag> =
        permissions.iter().map(|p| tag("uses-permission", &[("name", *p)], vec![])).collect();
    parts.push(tag("application", &[("label", label)], inside));
    document(&tag("manifest", &[("package", package)], parts), true)
}

pub fn launcher() -> axml::Tag {
    use axml::tag;
    let filter = vec![
        tag("action", &[("name", "android.intent.action.MAIN")], vec![]),
        tag("category", &[("name", "android.intent.category.LAUNCHER")], vec![]),
    ];
    tag("activity", &[("name", ".Main")], vec![tag("intent-filter", &[], filter)])
}

pub fn apk(package: &str, label: &str, permissions: &[&str], inside: Vec<axml::Tag>) -> Vec<u8> {
    zipped(&[("AndroidManifest.xml", manifest(package, label, permissions, inside)), ("classes.dex", vec![1; 40])])
}
