use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(super) const SAMPLE_BYTES: usize = 4096;
pub(super) const MIN_SAMPLE: usize = 256;

pub(super) fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0;
    let mut distinct = 0u32;
    for &c in counts.iter().filter(|&&c| c > 0) {
        distinct += 1;
        let p = c as f64 / n;
        h -= p * p.log2();
    }
    let correction = (distinct.saturating_sub(1)) as f64 / (2.0 * n * std::f64::consts::LN_2);
    (h + correction).min(8.0)
}

fn starts(data: &[u8], magic: &[u8]) -> bool {
    data.len() >= magic.len() && &data[..magic.len()] == magic
}

fn is_zip(d: &[u8]) -> bool {
    starts(d, b"PK\x03\x04") || starts(d, b"PK\x05\x06") || starts(d, b"PK\x07\x08")
}

fn is_ole(d: &[u8]) -> bool {
    starts(d, &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
}

fn is_iso_media(d: &[u8]) -> bool {
    d.len() >= 8 && &d[4..8] == b"ftyp"
}

fn is_pdf(d: &[u8]) -> bool {
    let head = &d[..d.len().min(1024)];
    head.windows(5).any(|w| w == b"%PDF-")
}

fn is_riff(d: &[u8]) -> bool {
    starts(d, b"RIFF")
}

fn is_mp3(d: &[u8]) -> bool {
    starts(d, b"ID3") || (d.len() >= 2 && d[0] == 0xFF && d[1] & 0xE0 == 0xE0)
}

const SAVE_DIRS: &[&str] = &["my games", "saved games", "savegames", "savedgames"];

const TEXT_EXTS: &[&str] = &[
    "txt", "csv", "tsv", "md", "json", "xml", "html", "htm", "log", "ini", "cfg", "conf", "yml", "yaml", "toml", "py",
    "rs", "js", "ts", "jsx", "tsx", "c", "cc", "cpp", "h", "hpp", "java", "kt", "cs", "go", "rb", "php", "sql", "ps1",
    "bat", "cmd", "sh", "svg", "tex", "css", "scss", "vue", "srt", "rtf",
];

pub(super) fn expected_magic(ext: &str) -> Option<fn(&[u8]) -> bool> {
    let check: fn(&[u8]) -> bool = match ext {
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "zip" | "jar" | "apk" | "odt" | "ods" | "odp"
        | "epub" | "xps" | "vsdx" | "kmz" | "cbz" => is_zip,
        "doc" | "xls" | "ppt" | "msg" | "pub" | "vsd" => is_ole,
        "pdf" => is_pdf,
        "jpg" | "jpeg" | "jfif" => |d| starts(d, &[0xFF, 0xD8, 0xFF]),
        "png" => |d| starts(d, &[0x89, b'P', b'N', b'G']),
        "gif" => |d| starts(d, b"GIF8"),
        "bmp" => |d| starts(d, b"BM"),
        "tif" | "tiff" => |d| starts(d, b"II*\0") || starts(d, b"MM\0*"),
        "webp" | "wav" | "avi" => is_riff,
        "mp3" => is_mp3,
        "mp4" | "m4a" | "m4v" | "mov" | "heic" | "heif" | "avif" | "3gp" => is_iso_media,
        "mkv" | "webm" => |d| starts(d, &[0x1A, 0x45, 0xDF, 0xA3]),
        "flac" => |d| starts(d, b"fLaC"),
        "ogg" | "opus" => |d| starts(d, b"OggS"),
        "7z" => |d| starts(d, &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]),
        "rar" => |d| starts(d, b"Rar!"),
        "gz" | "tgz" => |d| starts(d, &[0x1F, 0x8B]),
        "psd" => |d| starts(d, b"8BPS"),
        "exe" | "dll" | "sys" => |d| starts(d, b"MZ"),
        "kdbx" => |d| starts(d, &[0x03, 0xD9, 0xA2, 0x9A]),
        "sqlite" | "db" => |d| starts(d, b"SQLite format 3"),
        "ts" => |d| d.len() > 188 && d[0] == 0x47 && d[188] == 0x47,
        e if TEXT_EXTS.contains(&e) => |_| false,
        _ => return None,
    };
    Some(check)
}

pub(super) fn has_known_magic(d: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        b"PK\x03\x04",
        b"PK\x05\x06",
        &[0xD0, 0xCF, 0x11, 0xE0],
        &[0xFF, 0xD8, 0xFF],
        &[0x89, b'P', b'N', b'G'],
        b"GIF8",
        b"RIFF",
        b"ID3",
        &[0x1A, 0x45, 0xDF, 0xA3],
        b"fLaC",
        b"OggS",
        &[0x37, 0x7A, 0xBC, 0xAF],
        b"Rar!",
        &[0x1F, 0x8B],
        &[0xFD, b'7', b'z', b'X', b'Z', 0x00],
        &[0x28, 0xB5, 0x2F, 0xFD],
        b"BZh",
        b"MSCF",
        &[0x04, 0x22, 0x4D, 0x18],
        b"PACK",
        b"8BPS",
        b"MZ",
        &[0x03, 0xD9, 0xA2, 0x9A],
        b"SQLite format 3",
        b"II*\0",
        b"MM\0*",
        b"!<arch>",
        b"Microsoft C/C++ MSF",
        &[0x78, 0x01],
        &[0x78, 0x5E],
        &[0x78, 0x9C],
        &[0x78, 0xDA],
    ];
    MAGICS.iter().any(|m| starts(d, m)) || is_iso_media(d) || is_pdf(d)
}

pub(super) fn ext_of(path: &Path) -> String {
    path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Change {
    Created,
    Modified,
    Renamed { from: PathBuf },
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Evidence {
    pub existed_before: bool,
    pub replaces_vanished: bool,
}

pub(super) fn suspicious(path: &Path, sample: &[u8], change: &Change, ev: Evidence, threshold: f64) -> bool {
    if sample.len() < MIN_SAMPLE || entropy(sample) < threshold {
        return false;
    }
    let ext = ext_of(path);
    if let Some(check) = expected_magic(&ext) {
        return !check(sample);
    }
    if has_known_magic(sample) {
        return false;
    }
    let ext_changed = matches!(change, Change::Renamed { from } if ext_of(from) != ext);
    ext_changed || ev.replaces_vanished || (ev.existed_before && !game_save(path))
}

pub(super) fn is_text(ext: &str) -> bool {
    TEXT_EXTS.contains(&ext)
}

pub(super) fn game_save(path: &Path) -> bool {
    path.components().any(|c| match c {
        std::path::Component::Normal(n) => {
            let n = n.to_string_lossy().to_lowercase();
            SAVE_DIRS.contains(&n.as_str())
        }
        _ => false,
    })
}

pub(super) fn replaces(new: &Path, old: &Path) -> bool {
    if new.parent() != old.parent() || new == old {
        return false;
    }
    let (Some(n), Some(o)) = (new.file_name(), old.file_name()) else { return false };
    let n = n.to_string_lossy().to_lowercase();
    let o = o.to_string_lossy().to_lowercase();
    if n.len() > o.len() && n.starts_with(&o) {
        return true;
    }
    let stem = |s: &str| s.split('.').next().unwrap_or("").to_string();
    let so = stem(&o);
    !so.is_empty() && so.len() >= 3 && stem(&n) == so && ext_of(new) != ext_of(old)
}

#[derive(Debug)]
pub(super) struct Burst {
    window: Duration,
    threshold: usize,
    hits: VecDeque<(Instant, PathBuf)>,
}

impl Burst {
    pub fn new(window: Duration, threshold: usize) -> Self {
        Self { window, threshold: threshold.max(2), hits: VecDeque::new() }
    }

    pub fn record(&mut self, path: PathBuf, now: Instant) -> bool {
        self.prune(now);
        if !self.hits.iter().any(|(_, p)| *p == path) {
            self.hits.push_back((now, path));
        }
        if self.hits.len() > 4096 {
            self.hits.pop_front();
        }
        self.hits.len() >= self.threshold
    }

    fn prune(&mut self, now: Instant) {
        while self.hits.front().is_some_and(|(t, _)| now.duration_since(*t) > self.window) {
            self.hits.pop_front();
        }
    }

    pub fn count(&self) -> usize {
        self.hits.len()
    }

    pub fn reached(&mut self, now: Instant) -> bool {
        self.prune(now);
        self.hits.len() >= self.threshold
    }

    pub fn paths(&self) -> impl DoubleEndedIterator<Item = &PathBuf> + '_ {
        self.hits.iter().map(|(_, p)| p)
    }

    pub fn clear(&mut self) {
        self.hits.clear();
    }
}

#[derive(Debug, Default)]
pub(super) struct Recent {
    items: VecDeque<(Instant, PathBuf)>,
}

impl Recent {
    pub fn push(&mut self, path: PathBuf, now: Instant) {
        self.items.push_back((now, path));
        if self.items.len() > 2048 {
            self.items.pop_front();
        }
    }

    pub fn prune(&mut self, keep: Duration, now: Instant) {
        while self.items.front().is_some_and(|(t, _)| now.duration_since(*t) > keep) {
            self.items.pop_front();
        }
    }

    pub fn find(&self, f: impl Fn(&Path) -> bool) -> Option<&Path> {
        self.items.iter().map(|(_, p)| p.as_path()).find(|p| f(p))
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        let mut seen = HashMap::new();
        for (i, (_, p)) in self.items.iter().enumerate() {
            seen.entry(p.clone()).or_insert(i);
        }
        let mut out: Vec<(usize, PathBuf)> = seen.into_iter().map(|(p, i)| (i, p)).collect();
        out.sort();
        out.into_iter().map(|(_, p)| p).collect()
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }
}

pub(super) fn ignored(path: &Path, ignore_dirs: &[String], exclude: &[String]) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    if exclude.iter().any(|e| !e.is_empty() && lower.contains(e.as_str())) {
        return true;
    }
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if name.ends_with(".dwarpal-tmp") || name.starts_with("~$") || name.ends_with(".tmp") {
        return true;
    }
    path.components().any(|c| match c {
        std::path::Component::Normal(n) => {
            let n = n.to_string_lossy().to_lowercase();
            ignore_dirs.contains(&n)
        }
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(n: usize, mut seed: u64) -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect()
    }

    fn ev(existed: bool) -> Evidence {
        Evidence { existed_before: existed, replaces_vanished: false }
    }

    #[test]
    fn entropy_separates_text_from_ciphertext() {
        let text = "The quarterly report shows revenue grew in every region. ".repeat(80);
        assert!(entropy(text.as_bytes()) < 5.0);
        assert!(entropy(&noise(4096, 7)) > 7.9);
        assert!(entropy(&noise(512, 9)) > 7.5, "small random samples are bias corrected");
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[0u8; 1000]), 0.0);
    }

    #[test]
    fn encrypted_documents_with_a_broken_header_are_suspicious() {
        let data = noise(4096, 3);
        let p = Path::new(r"C:\d\report.docx");
        assert!(suspicious(p, &data, &Change::Modified, ev(true), 7.5));
        assert!(suspicious(Path::new(r"C:\d\notes.txt"), &data, &Change::Created, ev(false), 7.5));
    }

    #[test]
    fn real_compressed_files_are_not_suspicious() {
        let mut zip = b"PK\x03\x04".to_vec();
        zip.extend(noise(4092, 5));
        assert!(!suspicious(Path::new(r"C:\d\report.docx"), &zip, &Change::Modified, ev(true), 7.5));
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        jpg.extend(noise(4092, 6));
        assert!(!suspicious(Path::new(r"C:\d\photo.jpg"), &jpg, &Change::Created, ev(false), 7.5));
        assert!(!suspicious(Path::new(r"C:\d\backup.bin"), &zip, &Change::Modified, ev(true), 7.5));
    }

    #[test]
    fn unknown_extensions_need_a_ransomware_pattern() {
        let data = noise(4096, 11);
        let p = Path::new(r"C:\d\data.bin");
        assert!(!suspicious(p, &data, &Change::Created, ev(false), 7.5), "a new random file alone is fine");
        assert!(suspicious(p, &data, &Change::Modified, ev(true), 7.5), "an old file rewritten with noise");
        let renamed = Change::Renamed { from: PathBuf::from(r"C:\d\data.docx") };
        assert!(suspicious(Path::new(r"C:\d\data.docx.locked"), &data, &renamed, ev(false), 7.5));
        let paired = Evidence { existed_before: false, replaces_vanished: true };
        assert!(suspicious(Path::new(r"C:\d\a.xlsx.enc"), &data, &Change::Created, paired, 7.5));
    }

    #[test]
    fn packed_game_saves_are_fine_until_they_are_renamed() {
        let data = noise(4096, 12);
        let save = Path::new(r"C:\d\My Games\Rocket\slot1.sav");
        assert!(!suspicious(save, &data, &Change::Modified, ev(true), 7.5));
        let renamed = Change::Renamed { from: save.to_path_buf() };
        let locked = Path::new(r"C:\d\My Games\Rocket\slot1.sav.locked");
        assert!(suspicious(locked, &data, &renamed, ev(true), 7.5));
        assert!(suspicious(Path::new(r"C:\d\My Games\notes.txt"), &data, &Change::Modified, ev(true), 7.5));
    }

    #[test]
    fn low_entropy_or_tiny_files_never_count() {
        let text = "hello world, nothing to see here ".repeat(200);
        assert!(!suspicious(Path::new(r"C:\d\x.locked"), text.as_bytes(), &Change::Modified, ev(true), 7.5));
        assert!(!suspicious(Path::new(r"C:\d\x.docx"), &noise(100, 1), &Change::Modified, ev(true), 7.5));
    }

    #[test]
    fn detects_replacement_names() {
        assert!(replaces(Path::new(r"C:\d\report.docx.locked"), Path::new(r"C:\d\report.docx")));
        assert!(replaces(Path::new(r"C:\d\report.crypt"), Path::new(r"C:\d\report.docx")));
        assert!(!replaces(Path::new(r"C:\e\report.docx.locked"), Path::new(r"C:\d\report.docx")));
        assert!(!replaces(Path::new(r"C:\d\other.docx"), Path::new(r"C:\d\report.docx")));
        assert!(!replaces(Path::new(r"C:\d\report.docx"), Path::new(r"C:\d\report.docx")));
    }

    #[test]
    fn burst_counts_distinct_files_inside_the_window() {
        let mut b = Burst::new(Duration::from_secs(5), 3);
        let t0 = Instant::now();
        assert!(!b.record(PathBuf::from("a"), t0));
        assert!(!b.record(PathBuf::from("a"), t0), "the same file twice counts once");
        assert!(!b.record(PathBuf::from("b"), t0 + Duration::from_secs(1)));
        assert!(b.record(PathBuf::from("c"), t0 + Duration::from_secs(2)));
        assert!(!b.record(PathBuf::from("d"), t0 + Duration::from_secs(10)), "old hits expire");
        assert_eq!(b.count(), 1);
        b.clear();
        assert_eq!(b.count(), 0);
    }

    #[test]
    fn ignores_build_folders_temp_files_and_exclusions() {
        let dirs = vec![".git".to_string(), "node_modules".to_string()];
        let excl = vec!["riot games".to_string()];
        assert!(ignored(Path::new(r"C:\Docs\repo\.git\objects\ab\cdef"), &dirs, &excl));
        assert!(ignored(Path::new(r"C:\Docs\app\node_modules\x\index.js"), &dirs, &excl));
        assert!(ignored(Path::new(r"C:\Riot Games\x.bin"), &dirs, &excl));
        assert!(ignored(Path::new(r"C:\Docs\~$report.docx"), &dirs, &excl));
        assert!(!ignored(Path::new(r"C:\Docs\report.docx"), &dirs, &excl));
    }
}
