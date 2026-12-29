use crate::config::{Config, Home};
use crate::detection::feeds;
use crate::detection::hashdb::HashDb;
use crate::detection::inspect::apk::{self, App};
use crate::detection::inspect::app::{self, AppReport, Risk};
use crate::detection::inspect::office::{self, Document};
use crate::detection::inspect::{extension, FileChecksConfig, Source};
use crate::detection::md5list::{self, Md5List};
use crate::detection::sandbox::{Check, Content, Unread};
use crate::detection::signatures::{SignatureDb, SignatureFile};
use crate::exclusion::{self, Hit};
use crate::platform::safepath;
use crate::protection::behavior::rules::in_risky_dir;
use crate::util::{sha256_bytes, sha256_file};
use crate::web::links::LinkCheckConfig;
use anyhow::Result;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub enum Verdict {
    Clean,
    Suspicious { score: u32, reasons: Vec<String> },
    Malicious { threat: String },
}

pub const LISTED_SCORE: u32 = 25;
pub const DOUBTFUL_SCORE: u32 = 35;
const LISTED: &str = "Listed by ";
const DOUBTFUL: &str = "Looks a bit like ";
const MIN_LISTED_BYTES: u64 = 256;

impl Verdict {
    fn listed(reason: String) -> Self {
        Self::Suspicious { score: LISTED_SCORE, reasons: vec![reason] }
    }

    pub fn listed_only(&self) -> Option<&str> {
        match self {
            Self::Suspicious { reasons, .. } if reasons.len() == 1 && reasons[0].starts_with(LISTED) => {
                Some(&reasons[0])
            }
            _ => None,
        }
    }

    fn with_hint(self, threat: &str) -> Self {
        let hint = format!("{DOUBTFUL}{threat} (+{DOUBTFUL_SCORE})");
        match self {
            Self::Clean => Self::Suspicious { score: DOUBTFUL_SCORE, reasons: vec![hint] },
            Self::Suspicious { score, mut reasons } => {
                reasons.push(hint);
                Self::Suspicious { score: score + DOUBTFUL_SCORE, reasons }
            }
            known => known,
        }
    }

    fn only(&self, prefixes: &[&str]) -> bool {
        let from = |r: &String| prefixes.iter().any(|p| r.starts_with(p));
        matches!(self, Self::Suspicious { reasons, .. } if !reasons.is_empty() && reasons.iter().all(from))
    }

    pub fn file_check_only(&self) -> bool {
        self.only(&[app::PREFIX, office::PREFIX, DOUBTFUL])
    }

    pub fn app_only(&self) -> bool {
        self.only(&[app::PREFIX])
    }
}

type Extra = (u32, Vec<String>);

#[derive(Debug, Clone)]
pub struct Checked {
    pub verdict: Verdict,
    pub unchecked: Option<String>,
}

impl Checked {
    fn full(verdict: Verdict) -> Self {
        Self { verdict, unchecked: None }
    }
}

#[derive(Debug)]
pub struct Scanner {
    db: SignatureDb,
    threshold: u32,
    max_bytes: u64,
    home_root: PathBuf,
    own_dirs: Vec<String>,
    own_files: Vec<String>,
    exclude: Vec<String>,
    trusted: HashSet<String>,
    feed_hashes: Option<Arc<HashDb>>,
    advisory: Option<Arc<HashDb>>,
    virusshare: Option<Arc<Md5List>>,
    content: Arc<Content>,
    db_version: u64,
    checks: FileChecksConfig,
    links: LinkCheckConfig,
}

const EXECUTABLE_EXT: &[&str] =
    &["exe", "scr", "com", "bat", "cmd", "js", "jse", "vbs", "vbe", "ps1", "hta", "pif", "lnk", "msi"];
const DOCUMENT_EXT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "mp3", "mp4", "zip", "rar",
];

const BIG_START: u64 = 16 * 1024 * 1024;
const RUNNABLE_EXT: &[&str] = &[
    "exe", "dll", "scr", "com", "pif", "cpl", "sys", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "hta", "lnk", "jar",
];
const DATA_EXT: &[&str] = &["pb", "dat", "db", "idx", "cache", "log", "map", "lock"];
const OPENABLE_START: &[&[u8]] = &[
    b"MZ",
    b"PK",
    b"\x7fELF",
    b"%PDF",
    b"\xd0\xcf\x11\xe0",
    b"Rar!",
    b"7z\xbc\xaf",
    b"MSCF",
    b"{\\rtf",
    b"#!",
    b"<",
    b"\x1f\x8b",
    b"L\0\0\0",
    b"\xca\xfe\xba\xbe",
    b"dex\n",
    b"@",
    b"\xef\xbb\xbf",
    b"\xff\xfe",
];

const BUILD_OUTPUT: &[(&[u8], &[&str])] =
    &[(b"rust\0\0\0", &["rmeta"]), (b"!<arch>\n", &["rlib", "lib", "a"]), (b"Microsoft C/C++ MSF 7.00\r\n", &["pdb"])];

impl Scanner {
    pub fn new(home: &Home, cfg: &Config) -> Result<Self> {
        let sigs = SignatureFile::load_or_builtin(&home.signatures_path())?;
        let loaded = feeds::load(home, &cfg.detection);
        let (mut dirs, files) = feeds::own_paths(home, &cfg.detection);
        if home.is_hardened() {
            dirs.push(home.secure_root());
        }
        Ok(Self {
            own_dirs: dirs.iter().map(|d| format!("{}\\", safepath::key(d))).collect(),
            own_files: files.iter().map(|f| safepath::key(f)).collect(),
            db: SignatureDb::new(&sigs)?,
            threshold: cfg.heuristic_threshold,
            max_bytes: cfg.max_scan_bytes,
            home_root: home.root.clone(),
            exclude: cfg.exclude.iter().map(|e| e.to_lowercase()).collect(),
            trusted: cfg.trusted.iter().map(|h| h.to_lowercase()).collect(),
            feed_hashes: loaded.hashes,
            advisory: loaded.advisory,
            virusshare: loaded.virusshare,
            content: loaded.content,
            db_version: loaded.version,
            checks: cfg.file_checks.clone(),
            links: cfg.links.clone(),
        })
    }

    pub fn db_version(&self) -> u64 {
        self.db_version
    }

    pub fn feed_counts(&self) -> (usize, usize) {
        (self.feed_hashes.as_ref().map_or(0, |h| h.len()), self.content.rule_count())
    }

    pub fn content(&self) -> &Arc<Content> {
        &self.content
    }

    fn hash_threat(&self, sha: &str, path: &Path) -> Option<String> {
        if let Some(t) = self.db.lookup_hash(sha) {
            return Some(t.to_string());
        }
        self.feed_hashes.as_ref().and_then(|h| h.lookup(sha)).filter(|_| !made_by_windows(path))
    }

    fn is_own(&self, path: &Path) -> bool {
        let key = safepath::key(&long_name(path));
        self.own_files.contains(&key) || self.own_dirs.iter().any(|d| key.starts_with(d.as_str()))
    }

    fn listed(&self, sha: &str, len: u64, md5: impl FnOnce() -> [u8; 16]) -> Option<Verdict> {
        if len < MIN_LISTED_BYTES {
            return None;
        }
        if let Some(name) = self.advisory.as_ref().and_then(|a| a.lookup(sha)) {
            return Some(Verdict::listed(format!("{LISTED}{name}, but not confirmed as malware (warning only)")));
        }
        self.virusshare.as_ref().filter(|v| v.contains(&md5())).map(|_| {
            Verdict::listed(format!("{LISTED}VirusShare, which can also contain harmless files (warning only)"))
        })
    }

    pub fn db(&self) -> &SignatureDb {
        &self.db
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        if self.is_own(path) {
            return true;
        }
        if safepath::under(&long_name(path), &self.home_root) {
            return !(runnable_name(path) || path.is_dir());
        }
        if self.exclude.is_empty() {
            return false;
        }
        let text = path.to_string_lossy();
        match exclusion::hit(&text, &self.exclude) {
            Hit::No => false,
            Hit::Place => true,
            Hit::Name if in_risky_dir(&text) => false,
            Hit::Name if runnable_name(path) => is_signed(path),
            Hit::Name => !path.is_dir(),
        }
    }

    pub fn is_user_excluded(&self, path: &Path) -> bool {
        self.is_own(path) || exclusion::applies(&path.to_string_lossy(), &self.exclude)
    }

    pub fn scan_file(&self, path: &Path) -> Result<Verdict> {
        self.scan_file_checked(path).map(|c| c.verdict)
    }

    pub fn scan_file_checked(&self, path: &Path) -> Result<Checked> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() || self.is_own(path) {
            return Ok(Checked::full(Verdict::Clean));
        }
        crate::weekly::count_file();
        if meta.len() > self.max_bytes {
            let (sha, md5) =
                if self.virusshare.is_some() { md5list::sha256_and_md5(path)? } else { (sha256_file(path)?, [0; 16]) };
            if self.trusted.contains(&sha) {
                return Ok(Checked::full(Verdict::Clean));
            }
            if let Some(threat) = self.hash_threat(&sha, path) {
                return Ok(Checked::full(Verdict::Malicious { threat }));
            }
            if let Some(found) = self.start_of_big_program(path)? {
                return Ok(Checked::full(found));
            }
            let listed = self.listed(&sha, meta.len(), || md5).filter(|_| !is_signed(path));
            if listed.is_none() && self.checks.android && is_app(path) {
                let mut unchecked = None;
                let (score, reasons) = self.app_warning(path, &mut File::open(path)?, &sha, &mut unchecked);
                let verdict = if score > 0 { Verdict::Suspicious { score, reasons } } else { Verdict::Clean };
                return Ok(Checked { verdict, unchecked });
            }
            return Ok(Checked::full(listed.unwrap_or(Verdict::Clean)));
        }
        let data = fs::read(path)?;
        let mut checked = self.examine(path, &data, &Check::Skipped, true);
        if matches!(checked.verdict, Verdict::Suspicious { .. }) && data.starts_with(b"MZ") && is_signed(path) {
            checked.verdict = Verdict::Clean;
        }
        Ok(checked)
    }

    fn start_of_big_program(&self, path: &Path) -> Result<Option<Verdict>> {
        use std::io::Read;
        let mut start = Vec::new();
        File::open(path)?.take(BIG_START.min(self.max_bytes)).read_to_end(&mut start)?;
        if !(runnable_name(path) || start.starts_with(b"MZ")) {
            return Ok(None);
        }
        Ok(match self.examine(path, &start, &Check::Skipped, false).verdict {
            Verdict::Clean => None,
            Verdict::Suspicious { .. } if is_signed(path) => None,
            found => Some(found),
        })
    }

    pub fn scan_bytes(&self, path: &Path, data: &[u8]) -> Verdict {
        self.scan_bytes_checked(path, data, &Check::Skipped).verdict
    }

    pub fn scan_bytes_checked(&self, path: &Path, data: &[u8], earlier: &Check) -> Checked {
        self.examine(path, data, earlier, false)
    }

    pub fn app_report(&self, source: &mut dyn Source, sha: &str) -> Result<AppReport, Unread> {
        let facts: App = self.content.inspect(source, sha)?;
        Ok(app::judge(&facts, &self.links))
    }

    pub fn checks_app(&self, path: &Path) -> bool {
        self.checks.android && is_app(path)
    }

    pub fn member_warning(&self, name: &str, data: &[u8]) -> Option<Verdict> {
        let mut unchecked = None;
        let (score, reasons) = self.file_checks(Path::new(name), data, "", &mut unchecked);
        (score >= self.threshold).then_some(Verdict::Suspicious { score, reasons })
    }

    fn app_warning(&self, path: &Path, source: &mut dyn Source, sha: &str, unchecked: &mut Option<String>) -> Extra {
        match self.app_report(source, sha) {
            Ok(r) if r.risk == Risk::Risky => (app::SCORE.max(self.threshold), vec![r.alert()]),
            Ok(_) => (0, vec![]),
            Err(e) => {
                self.content.report(&path.display().to_string(), &format!("{e}. {}", app::DAMAGED));
                unchecked.get_or_insert(e.why);
                (0, vec![])
            }
        }
    }

    fn file_checks(&self, path: &Path, data: &[u8], sha: &str, unchecked: &mut Option<String>) -> Extra {
        if self.checks_app(path) {
            return self.app_warning(path, &mut Cursor::new(data), sha, unchecked);
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if !self.checks.office || !office::is_candidate(&name, data) {
            return (0, vec![]);
        }
        match self.content.inspect::<Document>(&mut Cursor::new(data), sha) {
            Ok(facts) => office::judge(&facts, &name),
            Err(e) => {
                if e.crashed {
                    self.content.report(&path.display().to_string(), &e.why);
                } else {
                    log::debug!("{} could not be read as a document: {e}", path.display());
                }
                unchecked.get_or_insert(e.why);
                (0, vec![])
            }
        }
    }

    fn examine(&self, path: &Path, data: &[u8], earlier: &Check, whole: bool) -> Checked {
        let sha = sha256_bytes(data);
        if self.trusted.contains(&sha) {
            return Checked::full(Verdict::Clean);
        }
        if let Some(threat) = self.hash_threat(&sha, path) {
            if self.db.lookup_hash(&sha).is_none() && cannot_run(path, data) {
                let why = format!("{LISTED}{threat}, but a data file like this cannot run by itself (warning only)");
                return Checked::full(Verdict::listed(why));
            }
            return Checked::full(Verdict::Malicious { threat });
        }
        if let Some(t) = self.db.find_pattern(data) {
            return Checked::full(Verdict::Malicious { threat: t.to_string() });
        }
        let check = match earlier {
            Check::Skipped => self.content.scan(path, &sha, data),
            done => done.clone(),
        };
        let mut hint = None;
        let mut unchecked = match check {
            Check::Found(threat) => return Checked::full(Verdict::Malicious { threat }),
            Check::Doubtful(threat) => {
                hint = Some(threat);
                None
            }
            Check::Incomplete(why) => {
                if *earlier == Check::Skipped {
                    self.content.report(&path.display().to_string(), &why);
                }
                Some(why)
            }
            Check::Skipped | Check::Clear => None,
        };
        let extra = if whole { self.file_checks(path, data, &sha, &mut unchecked) } else { (0, vec![]) };
        let verdict = self.without_rules(path, data, &sha, extra);
        Checked { verdict: hint.map_or(verdict.clone(), |threat| verdict.with_hint(&threat)), unchecked }
    }

    fn without_rules(&self, path: &Path, data: &[u8], sha: &str, extra: Extra) -> Verdict {
        let (mut score, mut reasons) = extra;
        let hits = if is_build_output(path, data) { vec![] } else { self.db.heuristic_hits(data) };
        for (name, s) in hits {
            score += s;
            reasons.push(format!("{name} (+{s})"));
        }
        if let Some(reason) = double_extension(path) {
            score += 35;
            reasons.push(reason);
        }
        if score >= self.threshold {
            Verdict::Suspicious { score, reasons }
        } else {
            self.listed(sha, data.len() as u64, || md5list::md5_bytes(data)).unwrap_or(Verdict::Clean)
        }
    }

    pub fn files_under(&self, root: &Path) -> Vec<PathBuf> {
        if root.is_file() {
            return vec![root.to_path_buf()];
        }
        WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !self.is_excluded(e.path()))
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect()
    }
}

fn is_build_output(path: &Path, data: &[u8]) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
    BUILD_OUTPUT.iter().any(|(magic, exts)| exts.contains(&ext.as_str()) && data.starts_with(magic))
}

fn is_app(path: &Path) -> bool {
    path.file_name().is_some_and(|n| apk::EXTENSIONS.contains(&extension(&n.to_string_lossy()).as_str()))
}

fn long_name(path: &Path) -> std::borrow::Cow<'_, Path> {
    if !path.as_os_str().to_string_lossy().contains('~') {
        return path.into();
    }
    for above in path.ancestors() {
        if let (Ok(real), Ok(rest)) = (dunce::canonicalize(above), path.strip_prefix(above)) {
            return real.join(rest).into();
        }
    }
    path.into()
}

pub fn runnable_name(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
    RUNNABLE_EXT.contains(&ext.as_str())
}

fn made_by_windows(path: &Path) -> bool {
    use crate::protection::persistence::trust::{verify, Signature};
    path.is_file()
        && matches!(verify(path), Signature::Signed { signer, catalog }
            if catalog || signer.to_lowercase().starts_with("microsoft "))
}

fn cannot_run(path: &Path, data: &[u8]) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
    DATA_EXT.contains(&ext.as_str()) && !OPENABLE_START.iter().any(|m| data.starts_with(m))
}

fn is_signed(path: &Path) -> bool {
    crate::protection::persistence::trust::verify(path).is_signed()
}

fn double_extension(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let (prev, last) = (parts[parts.len() - 2], parts[parts.len() - 1]);
    (EXECUTABLE_EXT.contains(&last) && DOCUMENT_EXT.contains(&prev))
        .then(|| format!("Deceptive double extension .{prev}.{last} (+35)"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::feeds::{DbManifest, FileRecord, RULES_FILE};

    const WEAK: &str = r#"rule Weak { meta: score = 65 strings: $a = "MARK-WEAK" condition: $a }"#;

    fn scanner(rules: &str) -> (tempfile::TempDir, Scanner) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let mut cfg = home.load_config().unwrap();
        cfg.detection.sandbox = false;
        let db = feeds::db_dir(&home, &cfg.detection);
        fs::create_dir_all(&db).unwrap();
        fs::write(db.join(RULES_FILE), rules).unwrap();
        let record = FileRecord { sha256: sha256_bytes(rules.as_bytes()), size: rules.len() as u64 };
        let files = [(RULES_FILE.to_string(), record)].into();
        DbManifest { version: 1, files, ..DbManifest::default() }.save(&home).unwrap();
        let scanner = Scanner::new(&home, &cfg).unwrap();
        (dir, scanner)
    }

    fn injection() -> Vec<u8> {
        let file = SignatureFile::builtin();
        let wanted = file.heuristics.iter().filter(|h| h.name.starts_with("Inject.") || h.name == "Persist.RunKey");
        wanted.flat_map(|h| hex::decode(&h.hex).unwrap()).collect()
    }

    const STRONG: &str = r#"rule Strong { strings: $a = "MARK-STRONG" condition: $a }"#;

    #[test]
    fn its_own_database_is_never_flagged_or_quarantined() {
        let (dir, s) = scanner(STRONG);
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let cfg = home.load_config().unwrap();
        let own = feeds::db_dir(&home, &cfg.detection).join(RULES_FILE);
        let shouted = PathBuf::from(own.to_string_lossy().to_uppercase());
        for path in [&own, &shouted] {
            assert!(matches!(s.scan_file(path).unwrap(), Verdict::Clean), "{}", path.display());
            assert!(s.is_own(path));
        }
        let copy = dir.path().join("copy.yar");
        fs::write(&copy, STRONG).unwrap();
        assert!(matches!(s.scan_file(&copy).unwrap(), Verdict::Malicious { .. }));
        let quarantine = crate::protection::quarantine::Quarantine::new(&home);
        let refused = quarantine.isolate(&own, "Test").unwrap_err().to_string();
        assert!(refused.contains("never quarantined"), "{refused}");
        assert!(own.is_file());
        assert!(quarantine.isolate(&copy, "Test").is_ok());
    }

    fn with_listed(samples: &[&[u8]]) -> (tempfile::TempDir, Scanner) {
        use crate::detection::hashdb::{self, Entry};
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let mut cfg = home.load_config().unwrap();
        cfg.detection.sandbox = false;
        let db = feeds::db_dir(&home, &cfg.detection);
        fs::create_dir_all(&db).unwrap();
        let listed = |d: &&[u8]| Entry {
            sha256: hashdb::parse_sha256(&sha256_bytes(d)).unwrap(),
            family: "MalwareBazaar.Test".into(),
        };
        let bytes = hashdb::encode(samples.iter().map(listed).collect());
        fs::write(db.join(feeds::HASHES_FILE), &bytes).unwrap();
        let record = FileRecord { sha256: sha256_bytes(&bytes), size: bytes.len() as u64 };
        let files = [(feeds::HASHES_FILE.to_string(), record)].into();
        DbManifest { version: 1, files, ..DbManifest::default() }.save(&home).unwrap();
        let scanner = Scanner::new(&home, &cfg).unwrap();
        (dir, scanner)
    }

    #[test]
    fn a_listed_data_file_only_warns() {
        let list = b"\x0a\x10names of websites ".repeat(40);
        let program = [b"MZ".as_slice(), &list].concat();
        let (dir, s) = with_listed(&[&list, &program]);
        let scan = |name: &str, data: &[u8]| {
            let path = dir.path().join(name);
            fs::write(&path, data).unwrap();
            s.scan_file(&path).unwrap()
        };
        let warned = scan("typosquatting_list.pb", &list);
        assert!(warned.listed_only().is_some_and(|r| r.contains("cannot run by itself")), "{warned:?}");
        for (name, data) in [("list.exe", &list), ("list", &list), ("list.js", &list), ("cache.dat", &program)] {
            assert!(matches!(scan(name, data), Verdict::Malicious { .. }), "{name}");
        }
        assert!(matches!(scan("other.pb", b"something else"), Verdict::Clean));
    }

    #[cfg(windows)]
    #[test]
    fn a_listed_windows_program_is_not_a_threat() {
        let system = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32");
        let real = system.join("regsvr32.exe");
        let data = fs::read(&real).unwrap();
        let (dir, s) = with_listed(&[&data]);
        assert!(matches!(s.scan_file(&real).unwrap(), Verdict::Clean));
        let mut changed = data.clone();
        changed.extend_from_slice(b"added");
        let (dir2, s2) = with_listed(&[&changed]);
        let fake = dir2.path().join("regsvr32.exe");
        fs::write(&fake, &changed).unwrap();
        assert!(matches!(s2.scan_file(&fake).unwrap(), Verdict::Malicious { .. }));
        drop(dir);
    }

    #[test]
    fn a_padded_program_is_still_checked() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let mut cfg = home.load_config().unwrap();
        cfg.detection.sandbox = false;
        cfg.max_scan_bytes = 4096;
        let s = Scanner::new(&home, &cfg).unwrap();
        let file = SignatureFile::builtin();
        let mark = hex::decode(&file.patterns.iter().find(|p| p.name.starts_with("Dwarpal")).unwrap().hex).unwrap();
        let padded = [b"MZ".as_slice(), &mark, &vec![0u8; 20_000]].concat();
        let scan = |name: &str, data: &[u8]| {
            let path = dir.path().join(name);
            fs::write(&path, data).unwrap();
            s.scan_file(&path).unwrap()
        };
        assert!(matches!(scan("setup.exe", &padded), Verdict::Malicious { .. }));
        assert!(matches!(scan("noext", &padded), Verdict::Malicious { .. }));
        assert!(matches!(scan("run.ps1", &padded[2..]), Verdict::Malicious { .. }));
        assert!(matches!(scan("movie.mkv", &padded[2..]), Verdict::Clean));
        assert!(matches!(scan("clean.exe", &[b"MZ".as_slice(), &vec![0u8; 20_000]].concat()), Verdict::Clean));
    }

    #[test]
    fn a_folder_named_like_an_exclusion_does_not_hide_programs() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(dir.path().join("home"))).unwrap();
        let mut cfg = home.load_config().unwrap();
        cfg.detection.sandbox = false;
        let mine = dir.path().join("mine");
        cfg.exclude = vec!["riot games".into(), mine.to_string_lossy().into_owned()];
        let s = Scanner::new(&home, &cfg).unwrap();
        let games = dir.path().join("Riot Games");
        fs::create_dir_all(&games).unwrap();
        fs::create_dir_all(&mine).unwrap();
        fs::write(games.join("tool.exe"), b"MZ unsigned").unwrap();
        fs::write(mine.join("tool.exe"), b"MZ unsigned").unwrap();
        assert!(!s.is_excluded(&games));
        assert!(!s.is_excluded(&games.join("tool.exe")));
        let landing = in_risky_dir(&games.to_string_lossy());
        assert_eq!(s.is_excluded(&games.join("data.pak")), !landing);
        assert!(s.is_excluded(&mine) && s.is_excluded(&mine.join("tool.exe")));
        assert!(!s.is_excluded(Path::new(r"C:\Users\a\Downloads\Riot Games\data.pak")));
    }

    #[test]
    fn programs_cannot_hide_in_the_data_folder() {
        let (dir, s) = scanner(STRONG);
        let home = dir.path().join("home");
        fs::create_dir_all(home.join("logs")).unwrap();
        for name in ["logs", r"logs\dwarpal-helper.exe", r"logs\run.ps1", "update.DLL"] {
            assert!(!s.is_excluded(&home.join(name)), "{name}");
        }
        for name in [r"logs\dwarpal.log", "alerts.json", r"quarantine\a.bin", r"vault\objects\ab12"] {
            assert!(s.is_excluded(&home.join(name)), "{name}");
        }
        fs::write(home.join("logs").join("dwarpal-helper.exe"), "MARK-STRONG").unwrap();
        fs::write(home.join("logs").join("dwarpal.log"), "MARK-STRONG").unwrap();
        let found = s.files_under(&home);
        assert!(found.iter().any(|f| f.ends_with("dwarpal-helper.exe")), "{found:?}");
        assert!(!found.iter().any(|f| f.ends_with("dwarpal.log")));
    }

    #[test]
    fn a_weak_rule_warns_and_is_never_called_malicious() {
        let (_dir, s) = scanner(WEAK);
        let v = s.scan_bytes(Path::new("install.bat"), b"MARK-WEAK");
        assert!(v.file_check_only(), "{v:?}");
        assert!(matches!(&v, Verdict::Suspicious { score: DOUBTFUL_SCORE, .. }), "{v:?}");
        let both = [b"MARK-WEAK".as_slice(), &injection()].concat();
        let v = s.scan_bytes(Path::new("a.exe"), &both);
        assert!(!v.file_check_only());
        assert!(matches!(&v, Verdict::Suspicious { score, reasons } if *score == 95 && reasons.len() == 5), "{v:?}");
        assert!(matches!(s.scan_bytes(Path::new("a.exe"), b"plain"), Verdict::Clean));
    }

    #[test]
    fn libraries_made_by_a_build_are_not_suspicious() {
        let (_dir, s) = scanner(WEAK);
        let words = injection();
        for (name, magic) in [
            ("libwindows-1.rmeta", b"rust\0\0\0\x0b".as_slice()),
            ("kernel32.lib", b"!<arch>\n"),
            ("libx.rlib", b"!<arch>\n"),
            ("app.pdb", b"Microsoft C/C++ MSF 7.00\r\n"),
        ] {
            let data = [magic, &words].concat();
            assert!(matches!(s.scan_bytes(Path::new(name), &data), Verdict::Clean), "{name}");
            for other in ["run.bat", "tool.exe", "noext"] {
                assert!(matches!(s.scan_bytes(Path::new(other), &data), Verdict::Suspicious { .. }), "{other}");
            }
            assert!(matches!(s.scan_bytes(Path::new(name), &words), Verdict::Suspicious { .. }), "{name}");
        }
    }
}
