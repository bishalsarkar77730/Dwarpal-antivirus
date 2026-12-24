use super::attrib::{self, Facts, IoBase, Policy, Proc, Scored};
use super::detect::{self, entropy, expected_magic, ext_of, Burst, Change, Evidence, MIN_SAMPLE, SAMPLE_BYTES};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const EXTRA_BYTES: usize = 2048;
const MIN_EXTRA: usize = 1024;
const MIN_ARCHIVE: u64 = 4096;
const PACK_MEMORY: Duration = Duration::from_secs(600);
const PACK_GAP: Duration = Duration::from_secs(10);
const ONE_BY_ONE: usize = 3;
const MAX_BORN: usize = 1024;
const MAX_RELABELS: usize = 2048;
const LONG_RUNNING: u64 = 10 * 60 * 10_000_000;

const OFFICE: &[&str] = &["docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "epub", "vsdx", "xps"];

const ARCHIVES: &[&str] = &["zip", "7z", "rar", "gz", "tgz", "tar", "xz", "txz", "bz2", "tbz", "zst", "cab", "lz4"];

const ARCHIVERS: &[&str] = &[
    "7z.exe",
    "7za.exe",
    "7zr.exe",
    "7zg.exe",
    "7zfm.exe",
    "7-zipportable.exe",
    "winrar.exe",
    "rar.exe",
    "winzip64.exe",
    "winzip32.exe",
    "peazip.exe",
    "bandizip.exe",
    "nanazip.exe",
    "nanazip.modern.filemanager.exe",
    "izarc.exe",
    "zip.exe",
    "tar.exe",
];

const ORDINARY: &[&str] = &[
    "3dm",
    "aac",
    "aar",
    "abw",
    "accdb",
    "ai",
    "aiff",
    "amr",
    "ape",
    "appx",
    "arw",
    "asc",
    "asp",
    "aspx",
    "astro",
    "azw3",
    "backup",
    "bak",
    "bin",
    "blend",
    "bundle",
    "cbr",
    "cbt",
    "cdr",
    "cjs",
    "copy",
    "cr2",
    "cr3",
    "crdownload",
    "crw",
    "crx",
    "cshtml",
    "cts",
    "dart",
    "dat",
    "data",
    "dds",
    "default",
    "dib",
    "disabled",
    "dist",
    "djvu",
    "dng",
    "dot",
    "dotx",
    "download",
    "draft",
    "dwg",
    "dxf",
    "ear",
    "eml",
    "env",
    "eps",
    "erb",
    "example",
    "fb2",
    "fbx",
    "fig",
    "fla",
    "flv",
    "geojson",
    "glb",
    "gltf",
    "gradle",
    "groovy",
    "gsheet",
    "hidden",
    "htaccess",
    "icloud",
    "ico",
    "idx",
    "img",
    "inc",
    "indd",
    "ipynb",
    "iso",
    "jad",
    "jl",
    "jpe",
    "json5",
    "jsonc",
    "jsonl",
    "jsp",
    "jxl",
    "key",
    "krita",
    "less",
    "lua",
    "m2ts",
    "m4b",
    "m4r",
    "markdown",
    "mcaddon",
    "mcpack",
    "mcworld",
    "mdb",
    "mdx",
    "mht",
    "mhtml",
    "mid",
    "mjs",
    "mobi",
    "mpeg",
    "mpg",
    "mts",
    "ndjson",
    "nef",
    "new",
    "nfo",
    "nrw",
    "numbers",
    "nupkg",
    "obj",
    "off",
    "old",
    "opml",
    "orf",
    "orig",
    "original",
    "pages",
    "part",
    "partial",
    "pbix",
    "pcx",
    "phtml",
    "pl",
    "pm",
    "pot",
    "potx",
    "pps",
    "ppsx",
    "prev",
    "prn",
    "properties",
    "ps",
    "psb",
    "psm1",
    "pst",
    "r",
    "raf",
    "raw",
    "razor",
    "rw2",
    "sample",
    "sass",
    "sav",
    "save",
    "scala",
    "sketch",
    "skp",
    "sqlite3",
    "srw",
    "step",
    "stl",
    "stp",
    "sub",
    "svelte",
    "swf",
    "swift",
    "tab",
    "temp",
    "template",
    "text",
    "tf",
    "thm",
    "tif",
    "tmpl",
    "torrent",
    "ttf",
    "usdz",
    "vcf",
    "vhd",
    "vhdx",
    "vob",
    "vsix",
    "vtt",
    "war",
    "whl",
    "wma",
    "wmv",
    "wps",
    "xcf",
    "xhtml",
    "xlam",
    "xlsb",
    "xlt",
    "xltx",
    "xmp",
    "xpi",
    "xsd",
    "xsl",
    "xslt",
    "zipx",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Damage {
    Cipher,
    Wiped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Sign {
    Clean,
    Damage(Damage),
    Relabel { from: String, to: String },
    Archive,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Scene {
    pub procs: Vec<Proc>,
    pub base: IoBase,
    pub holders: Vec<(u32, u64)>,
    pub now_filetime: u64,
}

#[derive(Debug, Clone)]
pub(super) enum Soft {
    Gone { files: Vec<PathBuf> },
    Renamed { files: Vec<PathBuf>, ext: String },
    Packed { files: Vec<PathBuf>, archive: PathBuf, scene: Scene },
}

impl Soft {
    pub fn files(&self) -> &[PathBuf] {
        match self {
            Soft::Gone { files } | Soft::Renamed { files, .. } | Soft::Packed { files, .. } => files,
        }
    }

    pub fn describe(&self, window_secs: u64) -> String {
        let n = self.files().len();
        match self {
            Soft::Gone { .. } => format!(
                "{n} files were overwritten and then deleted within {window_secs} seconds. Secure-delete tools do this, and so does malware that wipes files"
            ),
            Soft::Renamed { ext, .. } => {
                format!("{n} files were renamed to end in .{ext} within {window_secs} seconds. Their contents did not change")
            }
            Soft::Packed { archive, .. } => {
                format!("Files were packed into {} and {n} files were deleted soon after", archive.display())
            }
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Body {
    pub middle: Vec<u8>,
    pub tail: Vec<u8>,
}

fn read_at(f: &mut File, at: u64, len: usize) -> Option<Vec<u8>> {
    f.seek(SeekFrom::Start(at)).ok()?;
    let mut buf = Vec::with_capacity(len);
    f.take(len as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub(super) fn read_body(path: &Path, len: u64) -> Option<Body> {
    let head = SAMPLE_BYTES as u64;
    let rest = len.saturating_sub(head);
    if rest < MIN_EXTRA as u64 {
        return Some(Body::default());
    }
    let take = rest.min(EXTRA_BYTES as u64);
    let mut f = File::open(path).ok()?;
    let tail_at = len - take;
    let tail = read_at(&mut f, tail_at, take as usize)?;
    let middle_at = (len / 2).max(head);
    let middle =
        if middle_at + EXTRA_BYTES as u64 <= tail_at { read_at(&mut f, middle_at, EXTRA_BYTES)? } else { Vec::new() };
    Some(Body { middle, tail })
}

#[derive(Debug)]
pub(super) struct Look<'a> {
    pub path: &'a Path,
    pub head: &'a [u8],
    pub len: u64,
    pub change: &'a Change,
    pub ev: Evidence,
    pub replaced: Option<&'a Path>,
    pub threshold: f64,
}

pub(super) fn judge(look: &Look<'_>, body: &dyn Fn() -> Option<Body>) -> Sign {
    if detect::suspicious(look.path, look.head, look.change, look.ev, look.threshold) {
        return Sign::Damage(Damage::Cipher);
    }
    let ext = ext_of(look.path);
    let before = match look.change {
        Change::Renamed { from } => Some(ext_of(from)),
        _ => look.replaced.map(ext_of),
    };
    let moved = before.as_ref().is_some_and(|b| *b != ext);
    let rewritten = match look.change {
        Change::Modified => look.ev.existed_before && !detect::game_save(look.path),
        Change::Created | Change::Renamed { .. } => moved || look.ev.replaces_vanished,
    };
    if rewritten {
        let known = [Some(&ext), before.as_ref()].into_iter().flatten().find(|e| expected_magic(e).is_some());
        if let Some(damage) = known.and_then(|kind| damaged(kind, look, body)) {
            return Sign::Damage(damage);
        }
    }
    if let (Change::Renamed { from }, Some(before)) = (look.change, before) {
        if moved
            && look.ev.existed_before
            && expected_magic(&before).is_some()
            && stranger(&ext)
            && std::fs::symlink_metadata(from).is_err()
        {
            return Sign::Relabel { from: before, to: ext };
        }
    }
    if !matches!(look.change, Change::Modified) && look.len >= MIN_ARCHIVE && is_archive(&ext, look.head) {
        return Sign::Archive;
    }
    Sign::Clean
}

fn damaged(kind: &str, look: &Look<'_>, body: &dyn Fn() -> Option<Body>) -> Option<Damage> {
    if look.head.len() < MIN_SAMPLE {
        return None;
    }
    if one_byte(look.head, look.head[0]) {
        let rest = body()?;
        let same = one_byte(&rest.middle, look.head[0]) && one_byte(&rest.tail, look.head[0]);
        return same.then_some(Damage::Wiped);
    }
    let matches_kind = expected_magic(kind).is_some_and(|check| check(look.head));
    if !matches_kind && encoded(look.head) {
        return Some(Damage::Cipher);
    }
    let noisy = |d: &[u8]| d.len() >= MIN_EXTRA && entropy(d) >= look.threshold;
    if detect::is_text(kind) {
        if !reads_as_text(look.head) {
            return None;
        }
        if look.head.get(SAMPLE_BYTES / 2..).is_some_and(noisy) {
            return Some(Damage::Cipher);
        }
        let rest = body()?;
        return (noisy(&rest.middle) || noisy(&rest.tail)).then_some(Damage::Cipher);
    }
    let endings = endings(kind);
    if endings.is_empty() || !matches_kind {
        return None;
    }
    let rest = body()?;
    let closed = endings.iter().any(|e| rest.tail.windows(e.len()).any(|w| w == *e));
    (!closed && noisy(&rest.tail)).then_some(Damage::Cipher)
}

fn endings(kind: &str) -> &'static [&'static [u8]] {
    if OFFICE.contains(&kind) {
        &[b"PK\x05\x06"]
    } else if kind == "pdf" {
        &[b"%%EOF", b"startxref"]
    } else {
        &[]
    }
}

fn one_byte(data: &[u8], byte: u8) -> bool {
    data.iter().all(|b| *b == byte)
}

fn reads_as_text(head: &[u8]) -> bool {
    let start = &head[..head.len().min(MIN_SAMPLE)];
    start.starts_with(&[0xFF, 0xFE])
        || start.starts_with(&[0xFE, 0xFF])
        || start.iter().all(|b| *b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B))
}

fn encoded(head: &[u8]) -> bool {
    let body: Vec<u8> = head.iter().copied().filter(|b| !matches!(b, b'\r' | b'\n')).collect();
    if body.len() < MIN_EXTRA || !body.iter().all(u8::is_ascii_graphic) {
        return false;
    }
    let distinct = body.iter().collect::<HashSet<_>>().len();
    distinct >= 16 && entropy(&body) >= (distinct as f64).log2() - 0.12
}

fn stranger(ext: &str) -> bool {
    if ext.is_empty() || expected_magic(ext).is_some() || ORDINARY.contains(&ext) || ARCHIVES.contains(&ext) {
        return false;
    }
    if ext.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let stem: String = ext.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
    stem.len() == ext.len() || expected_magic(&stem).is_none()
}

fn is_archive(ext: &str, head: &[u8]) -> bool {
    let packed =
        [&b"PK\x03\x04"[..], &[0x37, 0x7A, 0xBC, 0xAF], b"Rar!", &[0x1F, 0x8B]].iter().any(|m| head.starts_with(m));
    if ARCHIVES.contains(&ext) {
        packed || detect::has_known_magic(head) || ext == "tar"
    } else {
        packed && expected_magic(ext).is_none() && !ORDINARY.contains(&ext)
    }
}

pub(super) fn quiet_base(procs: &[Proc], now_filetime: u64) -> IoBase {
    let settled: Vec<Proc> = procs
        .iter()
        .filter(|p| p.created != 0 && now_filetime.saturating_sub(p.created) > LONG_RUNNING)
        .cloned()
        .collect();
    attrib::baseline_of(&settled)
}

pub(super) fn packer(
    scene: &Scene,
    policy: &Policy,
    min_confidence: i32,
    files_touched: usize,
    signed: &dyn Fn(&Path) -> bool,
) -> Option<Scored> {
    let facts = Facts { now_filetime: scene.now_filetime, files_touched };
    let ranked = attrib::rank(&scene.procs, &scene.base, &scene.holders, policy, facts, signed);
    let top = attrib::choose(&ranked, min_confidence)?;
    let path = top.proc.path.as_deref()?;
    let doubtful = policy.user_writable(path)
        && !Policy::is_script_host(&top.proc.name)
        && !ARCHIVERS.contains(&top.proc.name.as_str())
        && !signed(path);
    doubtful.then(|| top.clone())
}

#[derive(Debug)]
struct Pack {
    path: PathBuf,
    at: Instant,
    others: usize,
    scene: Option<Scene>,
}

#[derive(Debug)]
struct Relabel {
    at: Instant,
    path: PathBuf,
    from: String,
    to: String,
}

#[derive(Debug)]
pub(super) struct Signs {
    window: Duration,
    threshold: usize,
    born: HashMap<PathBuf, Instant>,
    deleted: Burst,
    pack: Option<Pack>,
    relabels: VecDeque<Relabel>,
    ready: Option<Soft>,
    pub last: Option<Damage>,
}

impl Signs {
    pub fn new(window: Duration, threshold: usize) -> Self {
        Self {
            window,
            threshold: threshold.max(2),
            born: HashMap::new(),
            deleted: Burst::new(window, threshold),
            pack: None,
            relabels: VecDeque::new(),
            ready: None,
            last: None,
        }
    }

    pub fn born(&mut self, path: &Path, now: Instant) {
        if expected_magic(&ext_of(path)).is_none() {
            return;
        }
        if self.born.len() >= MAX_BORN {
            self.born.retain(|_, t| now.duration_since(*t) < PACK_MEMORY / 10);
            if self.born.len() >= MAX_BORN {
                self.born.clear();
            }
        }
        self.born.insert(path.to_path_buf(), now);
    }

    pub fn gone(&mut self, path: &Path, now: Instant) {
        if expected_magic(&ext_of(path)).is_none() {
            return;
        }
        if self.born.remove(path).is_some_and(|t| now.duration_since(t) < PACK_MEMORY) {
            return;
        }
        self.deleted.record(path.to_path_buf(), now);
    }

    pub fn archive(&mut self, path: PathBuf, now: Instant) {
        if let Some(p) = self.pack.as_mut().filter(|p| now.duration_since(p.at) < PACK_GAP) {
            p.others += 1;
            return;
        }
        self.pack = Some(Pack { path, at: now, others: 0, scene: None });
    }

    pub fn unseen_archive(&self) -> Option<PathBuf> {
        self.pack.as_ref().filter(|p| p.scene.is_none()).map(|p| p.path.clone())
    }

    pub fn set_scene(&mut self, scene: Scene) {
        if let Some(p) = &mut self.pack {
            p.scene = Some(scene);
        }
    }

    pub fn relabel(&mut self, path: PathBuf, from: String, to: String, now: Instant) {
        while self
            .relabels
            .front()
            .is_some_and(|r| now.duration_since(r.at) > self.window || self.relabels.len() >= MAX_RELABELS)
        {
            self.relabels.pop_front();
        }
        if !self.relabels.iter().any(|r| r.path == path) {
            self.relabels.push_back(Relabel { at: now, path, from, to: to.clone() });
        }
        let same: Vec<&Relabel> = self.relabels.iter().filter(|r| r.to == to).collect();
        let kinds = same.iter().map(|r| r.from.as_str()).collect::<HashSet<_>>().len();
        let needed = if kinds > 1 { self.threshold } else { self.threshold * 2 };
        if same.len() >= needed {
            let files = same.iter().map(|r| r.path.clone()).collect();
            self.ready = Some(Soft::Renamed { files, ext: to });
            self.relabels.clear();
        }
    }

    pub fn soft(&mut self, now: Instant) -> Option<Soft> {
        if self.pack.as_ref().is_some_and(|p| now.duration_since(p.at) > PACK_MEMORY || p.others >= ONE_BY_ONE) {
            self.pack = None;
        }
        if self.pack.is_some() && self.deleted.reached(now) {
            let pack = self.pack.take()?;
            let files = self.deleted.paths().cloned().collect();
            self.deleted.clear();
            return Some(Soft::Packed { files, archive: pack.path, scene: pack.scene.unwrap_or_default() });
        }
        self.ready.take()
    }
}

#[cfg(test)]
mod tests {
    use super::super::decoy::Rng;
    use super::*;

    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut rng = Rng::new(seed);
        (0..len).map(|_| rng.below(256) as u8).collect()
    }

    fn prose(len: usize) -> Vec<u8> {
        "The quarterly report shows revenue grew in every region. ".bytes().cycle().take(len).collect()
    }

    fn letters(seed: u64, len: usize, alphabet: &[u8]) -> Vec<u8> {
        let mut rng = Rng::new(seed);
        (0..len).map(|_| *rng.pick(alphabet)).collect()
    }

    fn see(path: &str, data: &[u8], change: Change, old: bool) -> Sign {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample");
        std::fs::write(&file, data).unwrap();
        let ev = Evidence { existed_before: old && change != Change::Created, replaces_vanished: false };
        let look = Look {
            path: Path::new(path),
            head: &data[..data.len().min(SAMPLE_BYTES)],
            len: data.len() as u64,
            change: &change,
            ev,
            replaced: None,
            threshold: 7.5,
        };
        judge(&look, &|| read_body(&file, data.len() as u64))
    }

    fn renamed(from: &str) -> Change {
        Change::Renamed { from: PathBuf::from(from) }
    }

    const CIPHER: Sign = Sign::Damage(Damage::Cipher);

    #[test]
    fn text_with_an_encrypted_rest_is_damage() {
        let mut data = prose(20_000);
        data[9_000..].copy_from_slice(&noise(1, 11_000));
        assert_eq!(see(r"Q:\no\a.txt", &data, Change::Modified, true), CIPHER);
        assert_eq!(see(r"Q:\no\a.txt.part", &data, renamed(r"Q:\no\a.txt"), true), CIPHER);
        assert_eq!(see(r"Q:\no\a.txt", &data, Change::Created, false), Sign::Clean, "a new file is not judged");
        assert_eq!(see(r"Q:\no\a.txt", &prose(20_000), Change::Modified, true), Sign::Clean);
        let mut middle = prose(20_000);
        middle[9_000..13_000].copy_from_slice(&noise(2, 4_000));
        assert_eq!(see(r"Q:\no\a.csv", &middle, Change::Modified, true), CIPHER);
    }

    #[test]
    fn documents_without_their_ending_are_damage() {
        let mut good = b"PK\x03\x04".to_vec();
        good.extend(noise(3, 12_000));
        good.extend(b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(see(r"Q:\no\a.docx", &good, Change::Modified, true), Sign::Clean);
        let cut = good.len() - 22;
        assert_eq!(see(r"Q:\no\a.docx", &good[..cut], Change::Modified, true), CIPHER);
        let mut half = good[..cut].to_vec();
        half.extend(vec![0; 4_000]);
        assert_eq!(see(r"Q:\no\a.docx", &half, Change::Modified, true), Sign::Clean, "still being copied");
        let mut pdf = b"%PDF-1.7\n".to_vec();
        pdf.extend(noise(4, 12_000));
        assert_eq!(see(r"Q:\no\a.pdf", &pdf, Change::Modified, true), CIPHER);
        pdf.extend(b"\nstartxref\n116\n%%EOF\n");
        assert_eq!(see(r"Q:\no\a.pdf", &pdf, Change::Modified, true), Sign::Clean);
    }

    #[test]
    fn encoded_ciphertext_is_told_apart_from_text() {
        let base64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let blob = letters(5, 6_000, base64);
        assert_eq!(see(r"Q:\no\a.jpg.x1", &blob, renamed(r"Q:\no\a.jpg"), true), CIPHER);
        assert_eq!(see(r"Q:\no\a.txt", &blob, Change::Modified, true), CIPHER);
        assert_eq!(see(r"Q:\no\a.txt", &letters(6, 6_000, b"0123456789abcdef"), Change::Modified, true), CIPHER);
        let mut lines = Vec::new();
        for part in blob.chunks(76) {
            lines.extend_from_slice(part);
            lines.extend_from_slice(b"\r\n");
        }
        assert!(encoded(&lines));
        assert!(!encoded(&prose(6_000)));
        assert!(!encoded(&letters(7, 6_000, b"0123456789")));
        assert!(!encoded(b"{\"id\":12,\"name\":\"report\",\"rows\":[1,2,3]},".repeat(100).as_slice()));
        assert_eq!(see(r"Q:\no\token.b64", &blob, Change::Created, false), Sign::Clean);
    }

    #[test]
    fn zeros_count_only_for_files_that_were_there() {
        let zeros = vec![0u8; 9_000];
        assert_eq!(see(r"Q:\no\a.jpg", &zeros, Change::Modified, true), Sign::Damage(Damage::Wiped));
        assert_eq!(see(r"Q:\no\a.jpg", &zeros, Change::Created, false), Sign::Clean, "space set aside for a download");
        assert_eq!(see(r"Q:\no\disk.vhdx", &zeros, Change::Modified, true), Sign::Clean);
        assert_eq!(see(r"Q:\no\b.jpg", &zeros, renamed(r"Q:\no\a.jpg"), true), Sign::Clean);
        let mut partly = zeros.clone();
        partly[8_000..].copy_from_slice(&noise(8, 1_000));
        assert_eq!(see(r"Q:\no\a.jpg", &partly, Change::Modified, true), Sign::Clean);
    }

    #[test]
    fn new_endings_are_strange_only_when_nobody_uses_them() {
        for ext in ["zzz", "locked", "k8x2", "encrypted", "id-7781"] {
            assert!(stranger(ext), "{ext}");
        }
        for ext in ["", "jpeg", "bak", "old", "1", "0042", "jpg_original", "docx~", "zip", "cr2", "mjs"] {
            assert!(!stranger(ext), "{ext}");
        }
        let text = prose(3_000);
        let label = Sign::Relabel { from: "txt".into(), to: "zzz".into() };
        assert_eq!(see(r"Q:\no\a.txt.zzz", &text, renamed(r"Q:\no\a.txt"), true), label);
        assert_eq!(see(r"Q:\no\a.txt.zzz", &text, renamed(r"Q:\no\a.txt"), false), Sign::Clean);
        assert_eq!(see(r"Q:\no\2026-a.txt", &text, renamed(r"Q:\no\a.txt"), true), Sign::Clean);
    }

    #[test]
    fn mass_renames_need_one_ending_and_many_files() {
        let t = Instant::now();
        let mut s = Signs::new(Duration::from_secs(5), 10);
        for i in 0..10 {
            assert!(s.soft(t).is_none());
            let from = if i % 2 == 0 { "txt" } else { "jpg" };
            s.relabel(PathBuf::from(format!("{i}.zzz")), from.into(), "zzz".into(), t);
        }
        assert!(matches!(s.soft(t), Some(Soft::Renamed { files, ext }) if files.len() == 10 && ext == "zzz"));
        assert!(s.soft(t).is_none(), "reported once");
        for i in 0..15 {
            s.relabel(PathBuf::from(format!("{i}.abc")), "txt".into(), "abc".into(), t);
        }
        assert!(s.soft(t).is_none(), "one kind of file needs more");
        for i in 0..40 {
            let at = t + Duration::from_secs(10 + i * 2);
            s.relabel(PathBuf::from(format!("{i}.slow")), format!("k{i}"), "slow".into(), at);
        }
        assert!(s.soft(t + Duration::from_secs(100)).is_none(), "spread out over time");
    }

    #[test]
    fn deletes_matter_only_after_one_archive_of_older_files() {
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        let fresh = || Signs::new(Duration::from_secs(5), 10);
        let delete = |s: &mut Signs, when: Instant| {
            (0..12).for_each(|i| s.gone(&PathBuf::from(format!("{i}.docx")), when));
        };
        let mut s = fresh();
        delete(&mut s, t);
        assert!(s.soft(t).is_none(), "deleting alone is fine");
        s.archive("a.7z".into(), at(60));
        assert!(s.soft(at(60)).is_none(), "the deletes were long before");
        delete(&mut s, at(90));
        assert!(matches!(s.soft(at(90)), Some(Soft::Packed { files, .. }) if files.len() == 12));
        assert!(s.soft(at(90)).is_none());

        let mut s = fresh();
        (0..12).for_each(|i| s.born(&PathBuf::from(format!("{i}.docx")), t));
        s.archive("a.7z".into(), at(1));
        delete(&mut s, at(2));
        assert!(s.soft(at(2)).is_none(), "cleaning up its own files is fine");

        let mut s = fresh();
        (0..5).for_each(|i| s.archive(PathBuf::from(format!("{i}.log.gz")), at(1)));
        delete(&mut s, at(2));
        assert!(s.soft(at(2)).is_none(), "one archive per file is log rotation");

        let mut s = fresh();
        s.archive("a.7z".into(), t);
        delete(&mut s, at(700));
        assert!(s.soft(at(700)).is_none());
    }

    #[test]
    fn only_a_doubtful_program_is_named_as_the_packer() {
        let policy = Policy {
            own_pid: 1,
            protected_roots: vec![r"c:\windows\".into(), r"c:\program files\".into()],
            user_roots: vec![r"\temp\".into(), r"\downloads\".into()],
            own_dirs: vec![],
            trusted: Default::default(),
        };
        let look = |path: &str, trusted: bool| {
            let name = path.rsplit('\\').next().unwrap().to_lowercase();
            let proc =
                Proc { pid: 50, name, path: Some(path.into()), created: 5, write_bytes: 5_000_000, ..Proc::default() };
            let scene = Scene { procs: vec![proc], holders: vec![(50, 5)], now_filetime: 10, ..Scene::default() };
            packer(&scene, &policy, 60, 12, &|_| trusted).is_some()
        };
        assert!(look(r"C:\Users\a\Temp\svc.exe", false));
        assert!(!look(r"C:\Users\a\Temp\svc.exe", true));
        assert!(!look(r"C:\Users\a\Downloads\7zFM.exe", false));
        assert!(!look(r"C:\Program Files\7-Zip\7zG.exe", false));
        assert!(!look(r"D:\Tools\backup.exe", false));
    }

    #[test]
    fn long_running_programs_start_from_their_present_counters() {
        let now = 100 * LONG_RUNNING;
        let proc = |pid, created| Proc { pid, created, write_bytes: 900, ..Proc::default() };
        let base = quiet_base(&[proc(1, now - 2 * LONG_RUNNING), proc(2, now - 5), proc(3, 0)], now);
        assert_eq!(base.keys().copied().collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn extra_samples_are_small_and_stay_inside_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x");
        for len in [0usize, 300, 4_096, 5_000, 5_200, 8_192, 9_000, 200_000] {
            std::fs::write(&file, noise(9, len)).unwrap();
            let body = read_body(&file, len as u64).unwrap();
            assert!(body.middle.len() <= EXTRA_BYTES && body.tail.len() <= EXTRA_BYTES, "{len}");
            assert_eq!(body.tail.is_empty(), len < SAMPLE_BYTES + MIN_EXTRA, "{len}");
        }
        assert!(read_body(&file, 900_000).is_some(), "a file that shrank is no problem");
    }
}
