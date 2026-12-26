use super::{Case, Event};
use crate::protection::clipboard::crypto::encode::base58check;
use crate::protection::persistence::sources::Category;

#[derive(Debug, Clone)]
pub struct ReadSim {
    pub image: &'static str,
    pub signer: &'static str,
    pub gap_ms: u64,
    pub files: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    None,
    Unsigned,
    Signed,
}

#[derive(Debug, Clone)]
pub struct StartSim {
    pub category: Category,
    pub name: &'static str,
    pub command: &'static str,
    pub file: &'static str,
    pub body: Body,
}

#[derive(Debug, Clone)]
pub struct Copy {
    pub at_ms: u64,
    pub text: String,
    pub pid: Option<u32>,
    pub foreground: u32,
    pub input_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum UsbItem {
    Folder(&'static str, bool),
    File(&'static str, &'static [u8], bool),
    Windows(&'static str, &'static str),
    Shortcut(&'static str, &'static str, &'static str),
}

#[derive(Debug, Clone)]
pub struct RemoteSim {
    pub exe: &'static str,
    pub local_port: u16,
    pub remote_port: u16,
    pub connections: usize,
    pub busy: bool,
    pub rdp: bool,
    pub bank: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct ExtSim {
    pub store: bool,
    pub listed: bool,
    pub permissions: Vec<&'static str>,
    pub hosts: Vec<&'static str>,
}

const LOGIN: &str = r"AppData\Local\Google\Chrome\User Data\Default\Login Data";
const COOKIES: &str = r"AppData\Local\Google\Chrome\User Data\Default\Network\Cookies";
const FIREFOX: &str = r"AppData\Roaming\Mozilla\Firefox\Profiles\ab.default\logins.json";
const DISCORD: &str = r"AppData\Roaming\discord\Local Storage\leveldb\000003.log";
const TELEGRAM: &str = r"AppData\Roaming\Telegram Desktop\tdata\key_datas";
const WALLET: &str = r"AppData\Roaming\Exodus\exodus.wallet\seed.seco";
const SSH: &str = r".ssh\id_ed25519";
const AWS: &str = r".aws\credentials";
const NPM: &str = r".npmrc";
const KUBE: &str = r".kube\config";
const GIT: &str = r".git-credentials";

pub const SECRETS: &[&str] = &[LOGIN, COOKIES, FIREFOX, DISCORD, TELEGRAM, WALLET, SSH, AWS, NPM, KUBE, GIT];

const TEMP: &str = r"C:\Users\tester\AppData\Local\Temp\svc_update.exe";
const DOWNLOAD: &str = r"C:\Users\tester\Downloads\invoice_viewer.exe";

const TRAP_LIST: &str = r"Passwords\Chrome Passwords.csv";
const TRAP_WALLET: &str = r"AppData\Roaming\MultiDoge\multidoge.wallet";
const TRAP_LOGIN: &str = r"AppData\Local\Torch\User Data\Default\Login Data";
const TRAP_PHRASE: &str = r"Wallet Backup\recovery phrase.txt";
pub const TRAPS: &[&str] = &[TRAP_LIST, TRAP_WALLET, TRAP_LOGIN, TRAP_PHRASE];

fn trap_readers(out: &mut Vec<Case>) {
    let sim = |image, signer, files: &[&'static str]| {
        Event::Reads(ReadSim { image, signer, gap_ms: 20, files: files.to_vec() })
    };
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let python = r"C:\Users\tester\AppData\Local\Programs\Python\Python312\python.exe";
    let ms = "Microsoft Windows";
    for (tech, id, event) in [
        ("T1552.001", "trap-temp-program", sim(TEMP, "", &[TRAP_LIST])),
        ("T1555.003", "trap-download-login", sim(DOWNLOAD, "", &[TRAP_LOGIN])),
        ("T1552.001", "trap-powershell", sim(ps, ms, &[TRAP_PHRASE])),
        ("T1555", "trap-python-two-files", sim(python, "Python Software Foundation", &[TRAP_WALLET, TRAP_LIST])),
        ("T1555", "trap-signed-adware", sim(r"C:\Users\tester\AppData\Local\Deals\deals.exe", "Deals Ltd", TRAPS)),
    ] {
        out.push(Case::attack(tech, id, id, event));
    }
    let veeam = r"C:\Program Files\Veeam\Endpoint Backup\Veeam.EndPoint.Service.exe";
    let onedrive = r"C:\Users\tester\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
    let defender = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe";
    for (id, event) in [
        ("trap-backup-suite", sim(veeam, "Veeam Software", TRAPS)),
        ("trap-search-indexer", sim(r"C:\Windows\System32\SearchProtocolHost.exe", ms, TRAPS)),
        ("trap-explorer", sim(r"C:\Windows\explorer.exe", ms, TRAPS)),
        ("trap-git", sim(r"C:\Program Files\Git\mingw64\bin\git.exe", "Johannes Schindelin", TRAPS)),
        ("trap-vscode", sim(super::proc::CODE, "Microsoft Corporation", TRAPS)),
        ("trap-robocopy", sim(r"C:\Windows\System32\Robocopy.exe", ms, TRAPS)),
        ("trap-archiver", sim(r"C:\Program Files\7-Zip\7zG.exe", "", TRAPS)),
        ("trap-defender", sim(defender, ms, TRAPS)),
        ("trap-onedrive", sim(onedrive, "Microsoft Corporation", TRAPS)),
        ("trap-svchost", sim(r"C:\Windows\System32\svchost.exe", ms, TRAPS)),
        ("trap-portable-syncthing", sim(r"C:\Users\tester\Apps\syncthing.exe", "", TRAPS)),
    ] {
        out.push(Case::normal("trap files", id, event));
    }
}

fn readers(out: &mut Vec<Case>) {
    let sim = |image, signer, gap_ms, files: &[&'static str]| {
        Event::Reads(ReadSim { image, signer, gap_ms, files: files.to_vec() })
    };
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let ms = "Microsoft Windows";
    for (tech, id, event) in [
        ("T1555.003", "read-passwords-temp", sim(TEMP, "", 50, &[LOGIN])),
        ("T1539", "read-cookies-download", sim(DOWNLOAD, "", 50, &[COOKIES])),
        ("T1555.003", "read-passwords-script-host", sim(ps, ms, 50, &[LOGIN])),
        ("T1555.003", "read-fake-chrome", sim(r"C:\Users\tester\AppData\Roaming\chrome.exe", "", 50, &[LOGIN])),
        (
            "T1555.003",
            "read-signed-adware",
            sim(r"C:\Users\tester\AppData\Local\Deals\deals.exe", "Deals Ltd", 50, &[LOGIN, COOKIES]),
        ),
        ("T1555.003", "read-inside-svchost", sim(r"C:\Windows\System32\svchost.exe", ms, 50, &[LOGIN, COOKIES])),
        ("T1555.003", "read-firefox", sim(TEMP, "", 50, &[FIREFOX])),
        ("T1528", "read-discord-token", sim(DOWNLOAD, "", 50, &[DISCORD])),
        ("T1539", "read-telegram-session", sim(TEMP, "", 50, &[TELEGRAM])),
        ("T1555", "read-wallet", sim(TEMP, "", 50, &[WALLET])),
        ("T1552.004", "read-ssh-key", sim(DOWNLOAD, "", 50, &[SSH])),
        ("T1552.001", "read-developer-burst", sim(DOWNLOAD, "", 200, &[AWS, NPM, KUBE, GIT])),
        ("T1552.001", "read-developer-slow", sim(DOWNLOAD, "", 180_000, &[AWS, NPM, KUBE])),
    ] {
        out.push(Case::attack(tech, id, id, event));
    }
    let git = r"C:\Program Files\Git\mingw64\bin\git.exe";
    for (id, event) in [
        ("read-chrome-itself", sim(super::proc::CHROME, "Google LLC", 10, &[LOGIN, COOKIES])),
        (
            "read-edge-import",
            sim(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Corporation", 10, &[LOGIN]),
        ),
        (
            "read-telegram-itself",
            sim(r"C:\Users\tester\AppData\Roaming\Telegram Desktop\Telegram.exe", "Telegram FZ-LLC", 10, &[TELEGRAM]),
        ),
        ("read-git-credentials", sim(git, "Johannes Schindelin", 10, &[GIT])),
        ("read-ssh-client", sim(r"C:\Windows\System32\OpenSSH\ssh.exe", ms, 10, &[SSH])),
        ("read-node-npmrc", sim(r"C:\Program Files\nodejs\node.exe", "OpenJS Foundation", 10, &[NPM])),
        ("read-kubectl", sim(r"C:\Program Files\Docker\Docker\resources\bin\kubectl.exe", "Docker Inc", 10, &[KUBE])),
        (
            "read-defender-scan",
            sim(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", ms, 10, SECRETS),
        ),
        (
            "read-backup-suite",
            sim(r"C:\Program Files\Veeam\Endpoint Backup\Veeam.EndPoint.Service.exe", "Veeam Software", 10, SECRETS),
        ),
        ("read-unsigned-archiver", sim(r"C:\Program Files\7-Zip\7zG.exe", "", 10, &[SSH, AWS, LOGIN])),
        ("read-own-go-tool", sim(r"C:\Users\tester\go\bin\deploy.exe", "", 10, &[KUBE])),
        ("read-vscode-npmrc", sim(super::proc::CODE, "Microsoft Corporation", 10, &[NPM])),
    ] {
        out.push(Case::normal("saved logins and keys", id, event));
    }
}

fn startup(out: &mut Vec<Case>) {
    let sim = |category, name, command, file, body| Event::Startup(StartSim { category, name, command, file, body });
    use Category::*;
    for (tech, id, event) in [
        ("T1547.001", "startup-run-unsigned", sim(Run, "Updater", "\"{file}\" --bg", "upd.exe", Body::Unsigned)),
        ("T1547.001", "startup-run-script", sim(Run, "Sync", "wscript.exe \"{file}\"", "sync.vbs", Body::Unsigned)),
        ("T1547.001", "startup-folder-program", sim(StartupFolder, "helper.exe", "", "helper.exe", Body::Unsigned)),
        ("T1547.001", "startup-folder-script", sim(StartupFolder, "helper.js", "", "helper.js", Body::Unsigned)),
        ("T1053.005", "startup-task-unsigned", sim(Task, "WinCheck", "\"{file}\"", "wincheck.exe", Body::Unsigned)),
        (
            "T1543.003",
            "startup-service-unsigned",
            sim(Service, "WinHelpSvc", "\"{file}\"", "winhelper.exe", Body::Unsigned),
        ),
        ("T1547.004", "startup-winlogon-shell", sim(Winlogon, "Shell", "\"{file}\"", "shell.exe", Body::Unsigned)),
        ("T1546.012", "startup-debugger", sim(Ifeo, "Debugger", "\"{file}\"", "dbg.exe", Body::Unsigned)),
        ("T1547.001", "startup-missing-file", sim(Run, "Ghost", "\"{file}\"", "ghost.exe", Body::None)),
    ] {
        out.push(Case::attack(tech, id, id, event));
    }
    for (id, event) in [
        ("startup-run-signed", sim(Run, "VendorApp", "\"{file}\" --tray", "vendor.exe", Body::Signed)),
        ("startup-task-signed", sim(Task, "Vendor Update", "\"{file}\" /auto", "update.exe", Body::Signed)),
        ("startup-service-signed", sim(Service, "VendorSvc", "\"{file}\"", "service.exe", Body::Signed)),
        ("startup-folder-signed", sim(StartupFolder, "notes.exe", "", "notes.exe", Body::Signed)),
        (
            "startup-security-tray",
            sim(Run, "SecurityHealth", r"%windir%\system32\SecurityHealthSystray.exe", "", Body::None),
        ),
    ] {
        out.push(Case::normal("startup programs", id, event));
    }
}

fn bitcoin(fill: u8) -> String {
    base58check(&[[0u8].as_slice(), &[fill; 20]].concat())
}

fn tron(fill: u8) -> String {
    base58check(&[[0x41u8].as_slice(), &[fill; 20]].concat())
}

fn copy(at_ms: u64, text: &str, pid: u32, foreground: u32, input_ms: u64) -> Copy {
    Copy { at_ms, text: text.into(), pid: Some(pid), foreground, input_ms: Some(input_ms) }
}

fn clipboard(out: &mut Vec<Case>) {
    let swap = |from: &str, to: &str, delay: u64, input: u64| {
        Event::Clip(vec![copy(1000, from, 10, 10, 1000), copy(1000 + delay, to, 66, 10, input)])
    };
    let (a, b) = (bitcoin(7), bitcoin(8));
    let ether = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
    let other = "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359";
    let account = |n: &str| format!("A/c No: {n}\nIFSC: HDFC0001234");
    let mut unknown = copy(1200, &b, 66, 10, 1000);
    unknown.pid = None;
    for (id, event) in [
        ("clip-bitcoin-fast", swap(&a, &b, 80, 1000)),
        ("clip-ethereum-fast", swap(ether, other, 80, 1000)),
        ("clip-tron-fast", swap(&tron(3), &tron(4), 80, 1000)),
        ("clip-upi-fast", swap("ravi.kumar@okhdfcbank", "r.kumar77@ybl", 300, 1000)),
        ("clip-bank-account", swap(&account("50100123456789"), &account("50100987654321"), 300, 1000)),
        ("clip-background-later", swap(&a, &b, 6000, 5500)),
        ("clip-background-very-late", swap(&a, &b, 60_000, 59_000)),
        ("clip-unknown-owner", Event::Clip(vec![copy(1000, &a, 10, 10, 1000), unknown])),
        ("clip-inside-sentence", swap(&format!("send to {a} please"), &format!("send to {b} please"), 80, 1000)),
    ] {
        out.push(Case::attack("T1115", id, id, event));
    }
    let pair = |x: &str, y: &str| Event::Clip(vec![copy(1000, x, 10, 10, 1000), copy(5000, y, 10, 10, 4990)]);
    for (id, event) in [
        ("clip-user-copies-two-coins", pair(&a, &b)),
        ("clip-user-copies-two-upi", pair("ravi.kumar@okhdfcbank", "shop.one@paytm")),
        ("clip-same-text-again", pair(&a, &a)),
        ("clip-then-plain-text", swap(&a, "thank you", 80, 1000)),
        ("clip-password-cleared", swap("correct horse battery", "", 30_000, 1000)),
        ("clip-case-change", pair(ether, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")),
        ("clip-two-kinds", swap("ravi.kumar@okhdfcbank", &a, 80, 1000)),
        ("clip-plain-words", swap("hello", "world", 80, 1000)),
    ] {
        out.push(Case::normal("clipboard", id, event));
    }
}

fn links(out: &mut Vec<Case>) {
    for (id, link) in [
        ("link-bank-kyc", "https://sbi-netbanking-kyc.top/login"),
        ("link-bank-subdomain", "https://www.hdfcbank.com.account-review.xyz/"),
        ("link-typo", "https://www.icicibnak.com/"),
        ("link-digit-swap", "https://www.paypa1.com/signin"),
        ("link-at-sign", "https://www.amazon.in@login-check.example/pay"),
        ("link-delivery-fee", "http://indiapost-redelivery.click/fee"),
        ("link-fine", "https://echallan-parivahan-pay.info/"),
        ("link-tax-refund", "https://incometax-gov-refund.online/claim"),
        ("link-free-hosting", "https://netflix-billing-update.web.app/"),
        ("link-app-package", "http://pmkisan-status.site/PM_Kisan.apk"),
        ("link-electricity", "https://bijli-bill-disconnect.xyz/pay"),
        ("link-crypto", "https://metamask-wallet-restore.net/"),
        ("link-number-host", "http://203.0.113.77/onlinesbi/login.php"),
        ("link-homoglyph", "https://www.\u{0430}pple.com/account"),
        ("link-job-offer", "https://amazon-parttime-job.club/join"),
        ("link-parked-unknown", "https://quarterly-invoice-portal.example/view"),
    ] {
        out.push(Case::attack("T1566.002", id, id, Event::Link(link.into())));
    }
    for (id, link) in [
        ("link-real-sbi", "https://www.onlinesbi.sbi/"),
        ("link-real-hdfc", "https://netbanking.hdfcbank.com/netbanking/"),
        ("link-real-tax", "https://www.incometax.gov.in/iec/foportal/"),
        ("link-real-post", "https://www.indiapost.gov.in/"),
        ("link-real-amazon", "https://www.amazon.in/gp/css/order-history"),
        ("link-real-paypal", "https://www.paypal.com/signin"),
        ("link-real-apple", "https://support.apple.com/en-in"),
        ("link-github", "https://github.com/rust-lang/rust/releases"),
        ("link-news-bank", "https://www.thehindu.com/business/sbi-kyc-rules-explained/article1.ece"),
        ("link-docs", "https://docs.google.com/document/d/abc/edit"),
        ("link-local", "http://192.168.1.1/index.html"),
        ("link-dev-server", "http://localhost:3000/login"),
        ("link-small-shop", "https://www.sharmasweets.in/menu"),
        ("link-own-pages", "https://my-portfolio.web.app/"),
        ("link-pine-apple", "https://pineapplerecipes.com/"),
        ("link-many", "see https://crates.io and https://www.npmjs.com and https://pypi.org"),
    ] {
        out.push(Case::normal("links", id, Event::Link(link.into())));
    }
}

fn packages(out: &mut Vec<Case>) {
    let files =
        |list: &[(&str, String)]| Event::Package(list.iter().map(|(p, t)| (p.to_string(), t.clone())).collect());
    let deps = |name: &str| format!("{{\"name\":\"app\",\"dependencies\":{{\"{name}\":\"^1.0.0\"}}}}");
    let lock = |name: &str, version: &str| {
        format!("{{\"name\":\"app\",\"lockfileVersion\":3,\"packages\":{{\"\":{{\"name\":\"app\"}},\"node_modules/{name}\":{{\"version\":\"{version}\"}}}}}}")
    };
    let decoded = ["const p='1';\n", "ev", "al(at", "ob('Y29uc29sZS5sb2coMSk='));\n"].concat();
    for (tech, id, event) in [
        ("T1195.001", "package-npm-lookalike", files(&[("package.json", deps("lodahs"))])),
        ("T1195.001", "package-npm-extra-letter", files(&[("package.json", deps("expresss"))])),
        ("T1195.001", "package-pypi-lookalike", files(&[("requirements.txt", "reqeusts==2.31.0\n".into())])),
        (
            "T1195.001",
            "package-crate-lookalike",
            files(&[("Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nserd = \"1\"\n".into())]),
        ),
        ("T1195.002", "package-hijacked-version", files(&[("package-lock.json", lock("event-stream", "3.3.6"))])),
        ("T1195.002", "package-hijacked-parser", files(&[("package-lock.json", lock("ua-parser-js", "0.7.29"))])),
        ("T1195.002", "package-decoded-code", files(&[("node_modules/a/index.js", decoded)])),
        ("T1195.001", "package-unheard-of", files(&[("package.json", deps("zz-colors-helper-util"))])),
    ] {
        out.push(Case::attack(tech, id, id, event));
    }
    let scripts = |hook: &str, cmd: &str| format!("{{\"name\":\"app\",\"scripts\":{{\"{hook}\":\"{cmd}\"}}}}");
    for (id, event) in [
        ("package-express", files(&[("package.json", deps("express"))])),
        ("package-lodash-lock", files(&[("package-lock.json", lock("lodash", "4.17.21"))])),
        ("package-husky", files(&[("package.json", scripts("prepare", "husky install"))])),
        ("package-native-build", files(&[("node_modules/a/package.json", scripts("install", "node-gyp rebuild"))])),
        ("package-patch", files(&[("package.json", scripts("postinstall", "patch-package"))])),
        ("package-install-script", files(&[("node_modules/esbuild/package.json", scripts("postinstall", "node install.js"))])),
        ("package-requirements", files(&[("requirements.txt", "requests==2.31.0\nnumpy>=1.26\nflask\n".into())])),
        ("package-cargo", files(&[("Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nserde = \"1\"\n".into())])),
        ("package-global-this", files(&[("node_modules/b/index.js", "var g; try { g = g || new Func\x74ion('return this')(); } catch (e) { g = window; }\n".into())])),
        ("package-build-rs", files(&[("build.rs", "fn main() { println!(\"cargo:rerun-if-changed=src/a.c\"); }\n".into())])),
        ("package-setup-py", files(&[("setup.py", "from setuptools import setup\nsetup(name='a', long_description=open('README.md').read())\n".into())])),
        ("package-editor-task", files(&[(".vscode/tasks.json", "{\"version\":\"2.0.0\",\"tasks\":[{\"label\":\"build\",\"type\":\"shell\",\"command\":\"npm run build\"}]}".into())])),
    ] {
        out.push(Case::normal("packages", id, event));
    }
}

fn usb(out: &mut Vec<Case>) {
    use UsbItem::*;
    let cmd = r"C:\Windows\System32\cmd.exe";
    for (id, items) in [
        (
            "usb-shortcut-folder",
            vec![
                Folder("Photos", true),
                File(r"_\helper.txt", b"x", true),
                Shortcut("Photos.lnk", cmd, "/c start explorer Photos"),
            ],
        ),
        (
            "usb-shortcut-hidden-program",
            vec![
                File(r"_\helper.exe", b"MZ test", true),
                Folder("Notes", true),
                Shortcut("Notes.lnk", r"{root}\_\helper.exe", "Notes"),
            ],
        ),
        (
            "usb-autorun",
            vec![File("autorun.inf", b"[AutoRun]\r\nopen=setup.exe\r\n", false), File("setup.exe", b"MZ test", false)],
        ),
        ("usb-picture-program", vec![File("photo.jpg.exe", b"MZ test", false)]),
        ("usb-folder-program", vec![Folder("Music", false), File("Music.exe", b"MZ test", false)]),
        ("usb-hidden-program", vec![File("svchost.exe", b"MZ test", true)]),
        ("usb-deep-folder-program", vec![Folder(r"Work\Bills", false), File(r"Work\Bills.scr", b"MZ test", false)]),
    ] {
        out.push(Case::attack("T1091", id, id, Event::Usb(items)));
    }
    for (id, items) in [
        ("usb-documents", vec![File("report.pdf", b"%PDF-1.4 text", false), File("notes.txt", b"hello", false)]),
        (
            "usb-portable-app",
            vec![File(r"Portable\app.exe", b"MZ test", false), Shortcut("App.lnk", r"{root}\Portable\app.exe", "")],
        ),
        ("usb-installer", vec![File("driver-setup.exe", b"MZ test", false)]),
        ("usb-autorun-icon", vec![File("autorun.inf", b"[autorun]\r\nicon=disk.ico\r\nlabel=Backup\r\n", false)]),
        ("usb-hidden-folder", vec![Folder("Private", true), File(r"Private\a.txt", b"x", false)]),
        (
            "usb-document-shortcut",
            vec![File("cv.pdf", b"%PDF-1.4 text", false), Shortcut("cv.lnk", r"{root}\cv.pdf", "")],
        ),
        (
            "usb-windows-installer",
            vec![
                File(
                    "autorun.inf",
                    b"[AutoRun.Amd64]\r\nopen=setup.exe\r\nicon=setup.exe,0\r\n[AutoRun]\r\nopen=sources\\SetupError.exe x64\r\n",
                    false,
                ),
                Windows("setup.exe", "explorer.exe"),
                Windows(r"sources\SetupError.exe", "notepad.exe"),
                File(r"sources\install.txt", b"x", false),
            ],
        ),
    ] {
        out.push(Case::normal("USB drives", id, Event::Usb(items)));
    }
}

fn remote(out: &mut Vec<Case>) {
    let sim = |exe, local_port, remote_port, connections, bank| {
        Event::Remote(RemoteSim {
            exe,
            local_port,
            remote_port,
            connections,
            busy: local_port < 40_000,
            rdp: false,
            bank,
        })
    };
    let rdp = |bank| {
        Event::Remote(RemoteSim {
            exe: "",
            local_port: 0,
            remote_port: 0,
            connections: 0,
            busy: false,
            rdp: true,
            bank,
        })
    };
    for (id, event) in [
        ("remote-anydesk-session", sim("anydesk.exe", 7070, 50_100, 1, None)),
        ("remote-anydesk-bank", sim("anydesk.exe", 7070, 50_100, 1, Some("HDFC Bank"))),
        ("remote-teamviewer-session", sim("teamviewer.exe", 5938, 50_100, 1, None)),
        ("remote-rustdesk-session", sim("rustdesk.exe", 21_118, 50_100, 1, Some("OnlineSBI"))),
        ("remote-ammyy-session", sim("aa_v3.exe", 5931, 50_100, 1, None)),
        ("remote-desktop-bank", rdp(Some("ICICI Bank"))),
        ("remote-renamed-tool", sim("support.exe", 7070, 50_100, 1, Some("HDFC Bank"))),
    ] {
        out.push(Case::attack("T1219", id, id, event));
    }
    for (id, event) in [
        ("remote-anydesk-idle", sim("anydesk.exe", 50_000, 443, 1, None)),
        ("remote-anydesk-idle-bank", sim("anydesk.exe", 50_000, 443, 1, Some("HDFC Bank"))),
        ("remote-browser-only", sim("chrome.exe", 50_000, 443, 6, Some("OnlineSBI"))),
        ("remote-video-call", sim("zoom.exe", 50_000, 8801, 3, None)),
        ("remote-torrent-port", sim("qbittorrent.exe", 7070, 51_413, 5, None)),
    ] {
        out.push(Case::normal("remote help", id, event));
    }
}

fn extensions(out: &mut Vec<Case>) {
    let sim = |store, listed, permissions: &[&'static str], hosts: &[&'static str]| {
        Event::Extension(ExtSim { store, listed, permissions: permissions.to_vec(), hosts: hosts.to_vec() })
    };
    for (id, event) in [
        ("extension-known-bad", sim(true, true, &["storage"], &[])),
        ("extension-sideloaded-broad", sim(false, false, &["cookies", "webRequest", "scripting"], &["<all_urls>"])),
        ("extension-sideloaded-debugger", sim(false, false, &["debugger", "tabs"], &["<all_urls>"])),
        ("extension-store-broad", sim(true, false, &["cookies", "webRequest", "history", "tabs"], &["<all_urls>"])),
    ] {
        out.push(Case::attack("T1176", id, id, event));
    }
    for (id, event) in [
        ("extension-notes", sim(true, false, &["storage"], &[])),
        ("extension-ad-blocker", sim(true, false, &["declarativeNetRequest", "storage"], &["<all_urls>"])),
        ("extension-password-manager", sim(true, false, &["storage", "tabs", "nativeMessaging"], &["<all_urls>"])),
        ("extension-own-unpacked", sim(false, false, &["storage"], &[])),
    ] {
        out.push(Case::normal("browser add-ons", id, event));
    }
}

pub fn all() -> Vec<Case> {
    let mut out = Vec::new();
    readers(&mut out);
    trap_readers(&mut out);
    startup(&mut out);
    clipboard(&mut out);
    links(&mut out);
    packages(&mut out);
    usb(&mut out);
    remote(&mut out);
    extensions(&mut out);
    out
}
