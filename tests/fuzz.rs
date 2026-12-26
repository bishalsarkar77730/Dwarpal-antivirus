use dwarpal::config::{Config, Home};
use dwarpal::detection::inspect::picture::Codes;
use dwarpal::detection::inspect::{arsc, axml, cert, facts_json, ole, vba, Kind};
use dwarpal::detection::unpack::{self, Format, Plan};
#[cfg(windows)]
use dwarpal::detection::yara;
use dwarpal::detection::{bazaar, hashdb, md5list, yarapack};
use dwarpal::devguard::{deps, rules as dev_rules, secrets};
use dwarpal::dns::resolver::packet;
use dwarpal::platform::secure;
use dwarpal::protection::behavior::{cmdline, rules as behavior};
use dwarpal::protection::extensions::lists;
use dwarpal::protection::persistence::cmdline as startup;
use dwarpal::protection::pup::programs;
use dwarpal::protection::stealer::{event, sacl};
use dwarpal::protection::usb::{self, lnk};
use dwarpal::web::links::{self, qr};
use std::hint::black_box;
use std::io::{Cursor, Write};
use std::ops::ControlFlow;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[path = "../src/detection/inspect/samples.rs"]
mod samples;

const SLOW: Duration = Duration::from_secs(8);
const STUCK: Duration = Duration::from_secs(40);
const MAX_INPUT: usize = 256 * 1024;

const TOKENS: &[&str] = &[
    "%",
    "%A%",
    "%%",
    "%PATH%",
    "\"",
    "'",
    "`",
    "\\",
    "\\\\",
    "/",
    "..",
    "\r\n",
    "\n",
    "\t",
    "\0",
    "@",
    "@@",
    "{",
    "}",
    "[",
    "]",
    "[[",
    "(",
    "((((",
    ")",
    "<",
    ">",
    "</",
    "/>",
    "<a>",
    "&lt;",
    "&#x0;",
    "&#xFFFFFFFF;",
    "&",
    "&&",
    "|",
    "^",
    "^^",
    "*",
    "**",
    "?",
    "=",
    "==",
    ":",
    "::",
    ";",
    ",",
    ",,",
    "#",
    "/*",
    "*/",
    "//",
    "http://",
    "https://",
    "xn--",
    "-",
    "--",
    "- ",
    "é",
    "İ",
    "ß",
    "😀",
    "\u{202e}",
    "\u{feff}",
    "\u{0301}",
    "K",
    "0",
    "-1",
    "65535",
    "4294967295",
    "18446744073709551616",
    "NaN",
    "1e999",
    "null",
    "true",
    "D:(A;;FA;;;SY)",
    "S:",
    "name = ",
    "version = ",
    "import ",
    "cmd /c ",
    "A",
    "AAAA",
];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn range(&mut self, len: usize, max: usize) -> std::ops::Range<usize> {
        let start = self.below(len + 1);
        start..(start + self.below(max + 1)).min(len)
    }
}

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut data = seeds[rng.below(seeds.len())].clone();
    for _ in 0..=rng.below(6) {
        let at = rng.below(data.len() + 1);
        match rng.below(11) {
            0 | 1 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            2 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = [0, 1, 0x7f, 0x80, 0xc0, 0xff][rng.below(6)];
            }
            3 => data.truncate(at),
            4 => drop(data.drain(rng.range(data.len(), 24))),
            5 | 6 => {
                let token = TOKENS[rng.below(TOKENS.len())].bytes();
                drop(data.splice(at..at, token));
            }
            7 => {
                let piece = data[rng.range(data.len(), 64)].to_vec();
                drop(data.splice(at..at, piece));
            }
            8 => {
                let other = &seeds[rng.below(seeds.len())];
                let piece = other[rng.range(other.len(), 256)].to_vec();
                drop(data.splice(at..at, piece));
            }
            9 if data.len() >= 4 => {
                let i = rng.below(data.len() - 3);
                let big = [0u32, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX, u32::MAX - 3][rng.below(6)];
                data[i..i + 4].copy_from_slice(&big.to_le_bytes());
            }
            _ if rng.below(40) == 0 => {
                let piece = match rng.below(2) {
                    0 => TOKENS[rng.below(TOKENS.len())].as_bytes().to_vec(),
                    _ => data[rng.range(data.len(), 32)].to_vec(),
                };
                let size = 1 << (10 + rng.below(8));
                let many: Vec<u8> =
                    piece.iter().copied().cycle().take(if piece.is_empty() { 0 } else { size }).collect();
                drop(data.splice(at..at, many));
            }
            _ => {}
        }
    }
    data.truncate(MAX_INPUT);
    data
}

fn budget() -> Duration {
    let ms = std::env::var("DWARPAL_FUZZ_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(2500);
    Duration::from_millis(ms)
}

fn first_seed() -> u64 {
    std::env::var("DWARPAL_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(1)
}

fn save(name: &str, round: u64, data: &[u8]) {
    if let Ok(dir) = std::env::var("DWARPAL_FUZZ_SAVE") {
        std::fs::write(Path::new(&dir).join(format!("{}-{round}.bin", name.replace(' ', "-"))), data).unwrap();
    }
}

fn fuzz(name: &str, seeds: &[&[u8]], target: &dyn Fn(&[u8])) {
    let seeds: Vec<Vec<u8>> = seeds.iter().map(|s| s.to_vec()).collect();
    for seed in &seeds {
        target(seed);
    }
    let current: Arc<Mutex<(u64, Instant, Vec<u8>)>> = Arc::new(Mutex::new((0, Instant::now(), Vec::new())));
    let (label, watched) = (name.to_string(), Arc::downgrade(&current));
    std::thread::spawn(move || {
        while let Some(now) = watched.upgrade() {
            let stuck = {
                let guard = now.lock().unwrap();
                (guard.0 > 0 && guard.1.elapsed() > STUCK).then(|| (guard.0, guard.2.clone()))
            };
            drop(now);
            if let Some((round, data)) = stuck {
                save(&label, round, &data);
                eprintln!("{label}: DWARPAL_FUZZ_SEED={round} never finished on {} bytes", data.len());
                std::process::exit(101);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    let started = Instant::now();
    let mut round = first_seed();
    let mut runs = 0u64;
    while started.elapsed() < budget() {
        let data = mutate(&mut Rng(round), &seeds);
        let one = Instant::now();
        *current.lock().unwrap() = (round, one, data.clone());
        let result = catch_unwind(AssertUnwindSafe(|| target(&data)));
        let took = one.elapsed();
        if result.is_err() || took >= SLOW {
            save(name, round, &data);
        }
        let shown = || String::from_utf8_lossy(&data[..data.len().min(300)]).into_owned();
        assert!(result.is_ok(), "{name}: DWARPAL_FUZZ_SEED={round} crashed on {} bytes: {:?}", data.len(), shown());
        assert!(took < SLOW, "{name}: DWARPAL_FUZZ_SEED={round} took {took:?} on {} bytes: {:?}", data.len(), shown());
        round += 1;
        runs += 1;
    }
    println!("{name}: {runs} inputs");
}

fn text(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

fn zipped(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn tarred(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_cksum();
        tar.append_data(&mut h, name, *data).unwrap();
    }
    tar.into_inner().unwrap()
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(data).unwrap();
    z.finish().unwrap()
}

fn open_archive(data: &[u8], format: Format) {
    for partial in [false, true] {
        let plan = Plan { format, partial, member_max: 1 << 20, total_max: 4 << 20, files_max: 500, exts: vec![] };
        let mut total = 0;
        unpack::unpack(Cursor::new(data), &plan, &mut |name, bytes| {
            black_box(name.len());
            assert!(bytes.len() <= 1 << 20);
            total += bytes.len();
            ControlFlow::Continue(())
        });
        assert!(total <= 5 << 20);
    }
}

#[test]
fn archives() {
    let files: &[(&str, &[u8])] = &[("a/setup.py", b"import os"), ("b.txt", &[7; 3000]), ("c/", b"")];
    let (zip, tar) = (zipped(files), tarred(&files[..2]));
    fuzz("zip", &[&zip, &zipped(&[])], &|d| open_archive(d, Format::Zip));
    fuzz("tar", &[&tar], &|d| open_archive(&gz(d), Format::Tar));
    fuzz("gzip", &[&gz(&tar)], &|d| open_archive(d, Format::Tar));
}

#[test]
fn detection_database() {
    let sha = "ab".repeat(32);
    let md5 = "cd".repeat(16);
    let csv =
        format!("\"2026-01-01\",\"{sha}\",\"{md5}\",\"x\",\"a\",\"f.exe\",\"exe\",\"m\",\"Fam\"\n# note\n{sha}\n");
    let zip = zipped(&[("full.csv", csv.as_bytes())]);
    fuzz("hash lists", &[csv.as_bytes(), &zip], &|d| {
        let _ = bazaar::parse_any(Cursor::new(d), &mut Vec::new(), 10_000);
        let _ = bazaar::parse_reader(d, &mut Vec::new(), 10_000);
        let _ = bazaar::parse_threatfox(d);
        let _ = bazaar::parse_urlhaus(d);
        let t = text(d);
        black_box((hashdb::parse_sha256(&t), md5list::parse_md5(&t), hashdb::clean_family(&t)));
    });
    let mut binary = b"DWHASH01".to_vec();
    binary.extend((0..400u32).flat_map(u32::to_le_bytes));
    fuzz("hash database", &[&binary, &[0; 64]], &|d| {
        black_box(hashdb::count_in(d));
        let _ = hashdb::decode_entries(d);
        let _ = hashdb::HashDb::from_bytes(Path::new("x"), d);
    });
    let rules = "/* note */ import \"pe\"\nrule A : t { meta: author = \"B\" strings: $a = \"x\\\"y\" condition: $a }\nprivate rule C { condition: true }";
    fuzz("rule files", &[rules.as_bytes()], &|d| {
        let t = text(d);
        yarapack::parse(&t, &["A".into()]);
        yarapack::drop_rules(&t, &["C".into()]);
        yarapack::author_of(&t);
        yarapack::classify_license(&t);
    });
}

#[cfg(windows)]
#[test]
fn programs_under_rules() {
    let rules = "import \"pe\"\nrule S { condition: pe.number_of_sections > 900 and pe.imphash() == \"0\" }\nrule E { condition: pe.exports(\"none\") and pe.entry_point == 1 and pe.number_of_resources > 9999 }";
    let set = yara::YaraRules::compile(rules).unwrap();
    let small = std::fs::read(r"C:\Windows\System32\whoami.exe").unwrap();
    fuzz("programs", &[&small[..small.len().min(MAX_INPUT)]], &|d| {
        set.scan(d);
    });
}

#[test]
fn developer_files() {
    let npm = r#"{"lockfileVersion":3,"packages":{"node_modules/@a/b":{"version":"1.0.0"}},"dependencies":{"c":{"version":"2","dependencies":{"d":{"version":"3"}}}}}"#;
    let yarn = "\"@a/b@npm:^1.0.0\", x@1:\n  version \"1.2.3\"\n";
    let pnpm = "packages:\n  /@a/b@1.0.0(react@18):\n    dev: true\n  'c@2.0.0':\n";
    let toml = "[[package]]\nname = \"serde\"\nversion = \"1.0\"\n";
    let req = "a==1.0 # x\nb>=2 ; python_version<'3'\n-r other.txt\n";
    let names = [
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "Cargo.lock",
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "requirements.txt",
        "package.json",
        "Cargo.toml",
        "pyproject.toml",
        "go.mod",
        "go.sum",
        "composer.lock",
    ];
    let seeds = [npm, yarn, pnpm, toml, req].map(str::as_bytes);
    fuzz("package lists", &seeds, &|d| {
        let t = text(d);
        for name in names {
            black_box((deps::parse_lockfile(name, &t).len(), deps::parse_direct(name, &t).len()));
        }
    });
    let env = "DB_PASSWORD=abc123 # dwarpal:allow\napi_key: \"zzzz\"\nurl = https://user:pw@example.com/x\n";
    let detector = secrets::Detector::new(&secrets::SecretsConfig::default());
    fuzz("secret search", &[env.as_bytes(), npm.as_bytes()], &|d| {
        let t = text(d);
        for path in [".env", "src/a.js", "README.md"] {
            black_box(detector.scan_text(path, &t).len());
        }
    });
    let tasks = r#"{ // note
      "version":"2.0.0","tasks":[{"label":"a","command":"echo","runOptions":{"runOn":"folderOpen"}}]}"#;
    let go = "package a\nimport \"os/exec\"\nfunc init() { exec.Command(\"a\") }\n";
    let engine = dev_rules::CodeRules::new().unwrap();
    fuzz("project files", &[tasks.as_bytes(), go.as_bytes(), npm.as_bytes()], &|d| {
        for (path, name) in [
            (".vscode/tasks.json", "tasks.json"),
            (".vscode/settings.json", "settings.json"),
            ("package.json", "package.json"),
            ("setup.py", "setup.py"),
            ("a.pth", "a.pth"),
            ("a.go", "a.go"),
            ("build.rs", "build.rs"),
            ("Makefile", "Makefile"),
        ] {
            black_box(engine.analyze_at(path, name, d).len());
        }
    });
}

struct NoEnv;

impl behavior::Env for NoEnv {
    fn signer(&mut self, _path: &str) -> Option<String> {
        None
    }

    fn read_text(&mut self, _path: &str) -> Option<String> {
        None
    }

    fn system_root(&self) -> String {
        r"C:\Windows".into()
    }
}

#[test]
fn command_lines() {
    let seeds = [
        r#""C:\Program Files\A b\c.exe" /x "y z" --k=v"#,
        r"%SystemRoot%\System32\rundll32.exe a.dll,Entry 1",
        r#"cmd.exe /c start "" /b C:\x\y.bat ^& echo %USERNAME%"#,
        "powershell -nop -w hidden -enc QQBCAEMA",
        r"\??\C:\Windows\system32\conhost.exe --headless cmd /c a",
    ]
    .map(str::as_bytes);
    let engine = behavior::Engine::new(behavior::builtin(), &[]);
    fuzz("program starts", &seeds, &|d| {
        let t = text(d);
        cmdline::parse(&t);
        cmdline::reveal(d);
        for image in [r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", ""]
        {
            let proc = behavior::Proc {
                image: image.into(),
                cmdline: t.clone(),
                parent_image: r"C:\Users\a\AppData\Local\Temp\b.exe".into(),
                ..Default::default()
            };
            black_box(engine.evaluate(&proc, &mut NoEnv).len());
        }
    });
    fuzz("startup commands", &seeds, &|d| {
        let t = text(d);
        startup::split_args(&t);
        let grown = startup::expand_env(&t, &|_| Some("%A%%A%".repeat(20)));
        assert!(grown.len() < 64 << 20);
        programs::split_command(&t);
        programs::points_into(&t, Path::new(r"C:\Program Files\A b"));
        programs::launches_browser_with_url(&t);
        usb::autorun_launches(&format!("[autorun]\nopen={t}"));
    });
}

#[test]
fn windows_records() {
    let xml = "<Event><System><EventID>4663</EventID></System><EventData><Data Name='ObjectName'>C:\\a&amp;b</Data><Data Name=\"ProcessId\">0x1f</Data></EventData></Event>";
    let task = "<Tasks><Task><URI>\\A</URI><Exec><Command>C:\\a.exe</Command><Arguments>&quot;x&quot;</Arguments></Exec></Task></Tasks>";
    fuzz("event records", &[xml.as_bytes(), task.as_bytes()], &|d| {
        let t = text(d);
        event::parse(&t);
        event::data_fields(&t);
        programs::parse_task_xml(&t);
    });
    let sddl = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;;0x1200a9;;;BU)S:AI(AU;SA;FR;;;WD)";
    fuzz("permissions", &[sddl.as_bytes()], &|d| {
        let t = text(d);
        secure::sddl_trusted(&t);
        secure::owner_of(&t);
        secure::rights_mask(&t);
        sacl::Sacl::parse(&t).render();
    });
    let mut shortcut = vec![0u8; 0x4c];
    shortcut[0] = 0x4c;
    shortcut[4..20].copy_from_slice(&[1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
    shortcut[20] = 0xa7;
    shortcut.extend([4, 0, 0, 0, 0, 0, 3, 0, b'a', 0, b'b', 0, b'c', 0, 1, 0, b'x', 0]);
    fuzz("shortcuts", &[&shortcut], &|d| {
        lnk::parse(d);
    });
}

#[test]
fn network_and_links() {
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 3, b'w', b'w', b'w', 2, b'a', b'b', 0, 0, 1, 0, 1];
    let plain = query[..].to_vec();
    query.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    fuzz("DNS messages", &[&plain, &query], &|d| {
        packet::parse_message(d);
        let _ = packet::parse_query(d);
        packet::layout(d);
        for start in [0, 12, d.len()] {
            packet::read_name(d, start);
        }
    });
    let message = "pay now hxxps://paypa1[.]com/login?x=1 or http://user@1.2.3.4:99/a, www.xn--80ak6aa92e.com.";
    fuzz("links", &[message.as_bytes()], &|d| {
        links::extract(&text(d));
    });
    let csv = "id,\"a \"\"b\"\"\",c\nabcdefghijklmnopabcdefghijklmnop,malware,x\n";
    fuzz("extension lists", &[csv.as_bytes()], &|d| {
        let t = text(d);
        lists::parse_chrome_csv(&t);
        lists::parse_removed_packages(&t);
        lists::split_csv(&t);
    });
}

#[test]
fn file_checks() {
    let code = samples::vba::starter(&samples::vba::launch("tool.exe"));
    let old = samples::vba::file("Macros/", &code);
    fuzz("compound files", &[&old], &|d| {
        if let Ok(file) = ole::Ole::open(d) {
            for e in &file.entries {
                file.read(e, 1 << 20);
            }
            vba::inspect(&file);
        }
    });
    let packed = samples::vba::compress(code.as_bytes());
    fuzz("macro text", &[&packed, code.as_bytes()], &|d| {
        vba::decompress(d, 1 << 20);
        vba::modules(d);
        vba::judge(d);
    });
    let new = samples::zipped(&[
        ("word/vbaProject.bin", old.clone()),
        ("word/_rels/settings.xml.rels", samples::relation("attachedTemplate", "https://a.example/x")),
        ("word/document.xml", b"<w:fldChar w:fldCharType=\"begin\"/><w:instrText>DDE a b</w:instrText>".to_vec()),
        ("xl/workbook.xml", b"<sheet name=\"a\" state=\"hidden\"/>".to_vec()),
    ]);
    fuzz("documents", &[&old, &new], &|d| {
        let _ = facts_json(Kind::Office, Cursor::new(d));
    });
    let inside = || vec![samples::launcher()];
    let manifest = samples::manifest("a.b", "@7f010000", &["android.permission.READ_SMS"], inside());
    fuzz("app descriptions", &[&manifest], &|d| {
        let _ = axml::walk(d, &mut |_| {});
    });
    let table = samples::arsc::table(&["One", "Two"]);
    fuzz("app names", &[&table], &|d| {
        arsc::text(d, 0x7f01_0000);
        arsc::text(d, 0x7f01_0001);
    });
    let signed = samples::cert::pkcs7("Example");
    fuzz("app signers", &[&signed], &|d| {
        cert::signer_in_pkcs7(d);
        cert::subject(d);
    });
    let app = samples::cert::add_block(&samples::apk("a.b", "A", &["android.permission.READ_SMS"], inside()), "B");
    let bundle = samples::zipped(&[("base.apk", app.clone())]);
    fuzz("apps", &[&app, &bundle], &|d| {
        let _ = facts_json(Kind::Android, Cursor::new(d));
    });
}

#[test]
fn qr_pictures() {
    let small = samples::qr_png("upi://pay?pa=a@b", 3);
    let mut jpeg = vec![0xff, 0xd8, 0xff, 0xdb, 0, 0x43, 0];
    jpeg.extend([1; 64]);
    jpeg.extend([0xff, 0xc0, 0, 11, 8, 0, 8, 0, 8, 1, 1, 0x11, 0]);
    for class in [0u8, 0x10] {
        jpeg.extend([0xff, 0xc4, 0, 20, class, 1]);
        jpeg.extend([0; 15]);
        jpeg.push(0);
    }
    jpeg.extend([0xff, 0xda, 0, 8, 1, 1, 0, 0, 0x3f, 0, 0, 0xff, 0xd9]);
    fuzz("QR pictures", &[&small, &jpeg], &|d| {
        let _ = facts_json(Kind::Picture, Cursor::new(d));
    });
    let home = Home { root: std::env::temp_dir().join("dwarpal-no-such-home") };
    let cfg = Config::default();
    let shop = "00020126260010A0000005240109shop@bank5909TEA STALL";
    fuzz("QR texts", &[b"upi://pay?pa=a@b&pn=Shop&am=1.00&tn=x", shop.as_bytes(), b"WIFI:S:a;;"], &|d| {
        let codes = Codes { codes: vec![text(d)], ..Codes::default() };
        qr::describe(&home, &cfg, &codes);
    });
}
