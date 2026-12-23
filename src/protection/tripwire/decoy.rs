use anyhow::Result;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Pdf,
    Docx,
    Xlsx,
    Jpg,
}

impl Kind {
    pub fn ext(self) -> &'static str {
        match self {
            Kind::Pdf => "pdf",
            Kind::Docx => "docx",
            Kind::Xlsx => "xlsx",
            Kind::Jpg => "jpg",
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

pub(super) fn seed_from(text: &str) -> u64 {
    let digest = crate::util::sha256_bytes(text.as_bytes());
    u64::from_str_radix(&digest[..16], 16).unwrap_or(0x5EED)
}

const DOC_NAMES: &[&str] = &[
    "Bank Statement",
    "Tax Return",
    "Salary Slip",
    "Passwords",
    "Insurance Policy",
    "Property Papers",
    "Accounts",
    "Invoices",
    "Loan Agreement",
    "Investments",
];

const PHOTO_NAMES: &[&str] = &["Aadhaar Card", "PAN Card", "Passport Scan", "Family Photo", "IMG_0001"];

pub(super) fn is_pictures(folder: &Path) -> bool {
    let name = folder.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    name.contains("picture") || name.contains("photo") || name.contains("image")
}

pub(super) fn plan(folder: &Path, seed: u64, year: i32) -> Vec<(PathBuf, Kind)> {
    let mut rng = Rng::new(seed ^ seed_from(&folder.to_string_lossy().to_lowercase()));
    let pictures = is_pictures(folder);
    let names = if pictures { PHOTO_NAMES } else { DOC_NAMES };
    let a = rng.below(names.len());
    let b = (a + 1 + rng.below(names.len() - 1)) % names.len();
    let mut kind = || if pictures { Kind::Jpg } else { *rng.pick(&[Kind::Pdf, Kind::Docx, Kind::Xlsx]) };
    let (k1, k2) = (kind(), kind());
    vec![
        (folder.join(format!("!{} {year}.{}", names[a], k1.ext())), k1),
        (folder.join(format!("~{} {year}.{}", names[b], k2.ext())), k2),
    ]
}

const WORDS: &[&str] = &[
    "account",
    "balance",
    "transfer",
    "amount",
    "credit",
    "debit",
    "branch",
    "payment",
    "salary",
    "interest",
    "loan",
    "policy",
    "premium",
    "deposit",
    "statement",
    "period",
    "total",
    "invoice",
    "number",
    "customer",
    "reference",
    "rupees",
    "date",
    "tax",
    "return",
    "assessment",
    "year",
    "income",
    "deduction",
    "section",
    "savings",
    "nominee",
    "address",
    "mobile",
    "email",
    "signature",
    "approved",
    "pending",
    "cleared",
    "cheque",
    "online",
    "charges",
];

fn sentence(rng: &mut Rng) -> String {
    let n = 6 + rng.below(10);
    let mut words: Vec<String> = (0..n).map(|_| rng.pick(WORDS).to_string()).collect();
    if rng.below(3) == 0 {
        words.push(format!("{}", 1000 + rng.below(9_000_000)));
    }
    let mut s = words.join(" ");
    if let Some(first) = s.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    s.push('.');
    s
}

fn zip(entries: &[(&str, String)]) -> Result<Vec<u8>> {
    use zip::write::SimpleFileOptions;
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, body) in entries {
        w.start_file(*name, opts)?;
        w.write_all(body.as_bytes())?;
    }
    Ok(w.finish()?.into_inner())
}

const RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="TARGET"/></Relationships>"#;

fn docx(rng: &mut Rng) -> Result<Vec<u8>> {
    let types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
    let mut body = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>"#,
    );
    for _ in 0..(300 + rng.below(200)) {
        body.push_str("<w:p><w:r><w:t>");
        body.push_str(&sentence(rng));
        body.push_str("</w:t></w:r></w:p>");
    }
    body.push_str("</w:body></w:document>");
    zip(&[
        ("[Content_Types].xml", types.to_string()),
        ("_rels/.rels", RELS.replace("TARGET", "word/document.xml")),
        ("word/document.xml", body),
    ])
}

fn xlsx(rng: &mut Rng) -> Result<Vec<u8>> {
    let types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#;
    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let wb_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let mut sheet = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
    );
    for r in 1..(600 + rng.below(300)) {
        sheet.push_str(&format!("<row r=\"{r}\">"));
        for (i, col) in ["A", "B", "C", "D"].iter().enumerate() {
            let v = if i == 0 { 20_260_000 + rng.below(1231) } else { rng.below(2_500_000) };
            sheet.push_str(&format!("<c r=\"{col}{r}\"><v>{v}</v></c>"));
        }
        sheet.push_str("</row>");
    }
    sheet.push_str("</sheetData></worksheet>");
    zip(&[
        ("[Content_Types].xml", types.to_string()),
        ("_rels/.rels", RELS.replace("TARGET", "xl/workbook.xml")),
        ("xl/workbook.xml", workbook.to_string()),
        ("xl/_rels/workbook.xml.rels", wb_rels.to_string()),
        ("xl/worksheets/sheet1.xml", sheet),
    ])
}

fn pdf(rng: &mut Rng) -> Vec<u8> {
    let mut stream = String::from("BT /F1 10 Tf 50 800 Td 12 TL\n");
    for _ in 0..(500 + rng.below(300)) {
        stream.push_str(&format!("({}) '\n", sentence(rng)));
    }
    stream.push_str("ET\n");
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
            .to_string(),
        format!("<< /Length {} >>\nstream\n{stream}endstream", stream.len()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
    ];
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::new();
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{obj}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for off in offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objects.len() + 1).as_bytes(),
    );
    out
}

fn jpg(rng: &mut Rng) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0];
    out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    out.extend((0..64).map(|i| (2 + i / 4) as u8));
    out.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x11, 0x08, 0x04, 0x38, 0x07, 0x80, 0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1,
    ]);
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x0C, 0x03, 1, 0, 2, 0x11, 3, 0x11, 0x00, 0x3F, 0x00]);
    let n = 40_000 + rng.below(40_000);
    for _ in 0..n / 8 {
        for b in rng.next().to_le_bytes() {
            out.push(if b == 0xFF { 0xFE } else { b });
        }
    }
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

pub(super) fn content(kind: Kind, seed: u64) -> Result<Vec<u8>> {
    let mut rng = Rng::new(seed);
    Ok(match kind {
        Kind::Pdf => pdf(&mut rng),
        Kind::Docx => docx(&mut rng)?,
        Kind::Xlsx => xlsx(&mut rng)?,
        Kind::Jpg => jpg(&mut rng),
    })
}

#[cfg(windows)]
fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub(super) fn attributes(path: &Path) -> Option<u32> {
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES};
    let a = unsafe { GetFileAttributesW(wide(path).as_ptr()) };
    (a != INVALID_FILE_ATTRIBUTES).then_some(a)
}

#[cfg(not(windows))]
pub(super) fn attributes(_path: &Path) -> Option<u32> {
    None
}

#[cfg(windows)]
fn set_attributes(path: &Path, attrs: u32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::SetFileAttributesW;
    unsafe { SetFileAttributesW(wide(path).as_ptr(), attrs) != 0 }
}

#[cfg(windows)]
pub(super) fn hide(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM};
    set_attributes(path, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)
}

#[cfg(not(windows))]
pub(super) fn hide(_path: &Path) -> bool {
    true
}

#[cfg(windows)]
pub(super) fn is_hidden(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM};
    attributes(path).is_some_and(|a| a & FILE_ATTRIBUTE_HIDDEN != 0 && a & FILE_ATTRIBUTE_SYSTEM != 0)
}

#[cfg(not(windows))]
pub(super) fn is_hidden(_path: &Path) -> bool {
    true
}

#[cfg(windows)]
pub(super) fn unhide(path: &Path) {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    set_attributes(path, FILE_ATTRIBUTE_NORMAL);
}

#[cfg(not(windows))]
pub(super) fn unhide(_path: &Path) {}

#[cfg(windows)]
pub(super) fn is_cloud_placeholder(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    };
    attributes(path).is_some_and(|a| {
        a & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_OFFLINE) != 0
    })
}

#[cfg(not(windows))]
pub(super) fn is_cloud_placeholder(_path: &Path) -> bool {
    false
}

pub(super) fn write(path: &Path, data: &[u8]) -> Result<()> {
    use crate::platform::safepath::{self, Area, Link};
    if safepath::link_kind(path) == Link::Surrogate {
        anyhow::bail!("{} was replaced by a link", path.display());
    }
    if path.exists() {
        unhide(path);
    }
    safepath::write_atomic(path, data, Area::UserData)?;
    hide(path);
    Ok(())
}

pub(super) fn delete(path: &Path) -> std::io::Result<()> {
    use crate::platform::safepath::{self, Area, Link};
    if safepath::link_kind(path) != Link::Surrogate {
        unhide(path);
    }
    safepath::remove_file(path, Area::UserData).map_err(std::io::Error::other)
}

pub(super) fn onedrive_roots() -> Vec<PathBuf> {
    ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .iter()
        .filter_map(std::env::var_os)
        .filter(|v| !v.is_empty())
        .map(|v| crate::util::normalize(Path::new(&v)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection::tripwire::detect;

    #[test]
    fn decoys_have_real_file_headers() {
        let d = content(Kind::Docx, 1).unwrap();
        let x = content(Kind::Xlsx, 2).unwrap();
        let p = content(Kind::Pdf, 3).unwrap();
        let j = content(Kind::Jpg, 4).unwrap();
        for (data, ext) in [(&d, "docx"), (&x, "xlsx"), (&p, "pdf"), (&j, "jpg")] {
            assert!(data.len() > 8 * 1024, "{ext} decoy is too small to look real");
            assert!(detect::expected_magic(ext).unwrap()(data), "{ext} header");
        }
        let archive = zip::ZipArchive::new(Cursor::new(d)).unwrap();
        assert!(archive.file_names().any(|n| n == "word/document.xml"));
        assert!(p.ends_with(b"%%EOF\n"));
        assert!(j.ends_with(&[0xFF, 0xD9]));
    }

    #[test]
    fn content_is_unique_per_seed_and_stable() {
        assert_eq!(content(Kind::Pdf, 9).unwrap(), content(Kind::Pdf, 9).unwrap());
        assert_ne!(content(Kind::Pdf, 9).unwrap(), content(Kind::Pdf, 10).unwrap());
    }

    #[test]
    fn decoy_names_sort_first_and_last() {
        let folder = Path::new(r"C:\Users\x\Documents");
        let planned = plan(folder, 42, 2026);
        assert_eq!(planned.len(), 2);
        let first = planned[0].0.file_name().unwrap().to_string_lossy().to_string();
        let last = planned[1].0.file_name().unwrap().to_string_lossy().to_string();
        assert!(first.starts_with('!'));
        assert!(last.starts_with('~'));
        for ordinary in ["0001.txt", "Aadhaar.pdf", "report.docx", "zzz.txt", "_notes.md"] {
            assert!(first.to_uppercase().as_str() < ordinary.to_uppercase().as_str());
            assert!(last.to_uppercase().as_str() > ordinary.to_uppercase().as_str());
        }
        assert_ne!(planned[0].0, planned[1].0);
        assert!(plan(Path::new(r"C:\Users\x\Pictures"), 42, 2026).iter().all(|(_, k)| *k == Kind::Jpg));
    }
}
