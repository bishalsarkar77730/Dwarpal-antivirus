use super::{Case, Event};
use dwarpal::protection::behavior::cmdline::encode_utf16_base64;

pub const DOWNLOAD: &str = r"C:\Users\tester\Downloads\invoice_viewer.exe";
pub const TEMP: &str = r"C:\Users\tester\AppData\Local\Temp\svc_update.exe";
pub const ROAMING: &str = r"C:\Users\tester\AppData\Roaming\winhelper\winhelper.exe";
pub const WORD: &str = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE";
pub const EXCEL: &str = r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE";
pub const OUTLOOK: &str = r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE";
pub const ONENOTE: &str = r"C:\Program Files\Microsoft Office\root\Office16\ONENOTE.EXE";
pub const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
pub const EXPLORER: &str = r"C:\Windows\explorer.exe";
pub const CMD: &str = r"C:\Windows\System32\cmd.exe";
pub const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
pub const SERVICES: &str = r"C:\Windows\System32\services.exe";
pub const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";
pub const CODE: &str = r"C:\Users\tester\AppData\Local\Programs\Microsoft VS Code\Code.exe";
pub const TERMINAL: &str =
    r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.0.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe";

#[derive(Debug, Clone, Default)]
pub struct P {
    pub image: String,
    pub cmd: String,
    pub parent: String,
    pub grand: String,
    pub files: Vec<(String, String)>,
}

pub fn img(name: &str) -> String {
    if name.contains('\\') {
        return name.to_string();
    }
    match name {
        "powershell" => PS.into(),
        "pwsh" => r"C:\Program Files\PowerShell\7\pwsh.exe".into(),
        "wmic" => r"C:\Windows\System32\wbem\WMIC.exe".into(),
        "explorer" => EXPLORER.into(),
        "chrome" => CHROME.into(),
        "installutil" | "regasm" | "regsvcs" | "msbuild" | "csc" => {
            format!(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\{name}.exe")
        }
        "mpcmdrun" => r"C:\Program Files\Windows Defender\MpCmdRun.exe".into(),
        n => format!(r"C:\Windows\System32\{n}.exe"),
    }
}

pub fn ev(parent: &str, program: &str, cmd: &str) -> P {
    P { image: img(program), cmd: cmd.into(), parent: img(parent), ..P::default() }
}

impl P {
    pub fn under(mut self, grand: &str) -> P {
        self.grand = img(grand);
        self
    }

    pub fn file(mut self, path: &str, text: String) -> P {
        self.files.push((path.into(), text));
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V {
    Plain,
    Mixed,
    FullPath,
    Quoted,
    Shell,
    Caret,
    Env,
    Renamed,
}

fn mixed(text: &str) -> String {
    text.chars()
        .enumerate()
        .map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() })
        .collect()
}

fn careted(text: &str) -> String {
    let mut out = String::new();
    for (i, c) in text.chars().enumerate() {
        if i > 0 && i % 3 == 0 && c.is_ascii_alphabetic() {
            out.push('^');
        }
        out.push(c);
    }
    out
}

fn quoted(args: &str) -> String {
    args.split(' ')
        .map(|a| if a.is_empty() || a.contains('"') { a.to_string() } else { format!("\"{a}\"") })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn variant(v: V, parent: &str, program: &str, args: &str) -> Vec<P> {
    let child = |cmd: String| ev("cmd", program, &cmd).under(parent);
    let shell = |cmd: String| ev(parent, "cmd", &cmd);
    match v {
        V::Plain => vec![ev(parent, program, &format!("{program} {args}"))],
        V::Mixed => vec![ev(parent, program, &format!("{} {}", mixed(program), mixed(args)))],
        V::FullPath => vec![ev(parent, program, &format!("\"{}\"  {args}", img(program)))],
        V::Quoted => vec![ev(parent, program, &format!("\"{program}.exe\" {}", quoted(args)))],
        V::Shell => vec![shell(format!("cmd.exe /c {program} {args}")), child(format!("{program}  {args}"))],
        V::Caret => {
            vec![shell(format!("cmd /c {} {args}", careted(program))), child(format!("{program}  {args}"))]
        }
        V::Env => vec![
            shell(format!(r#"C:\Windows\system32\cmd.exe /d /s /c "%SystemRoot%\System32\{program}.exe {args}""#)),
            child(format!(r"C:\Windows\System32\{program}.exe {args}")),
        ],
        V::Renamed => {
            let image = r"C:\Users\tester\AppData\Local\Temp\kx81.exe";
            vec![ev(parent, image, &format!("{image} {args}"))]
        }
    }
}

pub fn spread(
    out: &mut Vec<Case>,
    tech: &'static str,
    scenario: &str,
    parent: &str,
    program: &str,
    args: String,
    variants: &[V],
) {
    for v in variants {
        let id = format!("{scenario}/{}", format!("{v:?}").to_lowercase());
        out.push(Case::attack(tech, scenario, &id, Event::Procs(variant(*v, parent, program, &args))));
    }
}

pub fn ticked(script: &str) -> String {
    const ESCAPES: &str = "abefnrtvu0";
    let mut out = String::new();
    let mut run = 0usize;
    for c in script.chars() {
        run = if c.is_ascii_alphabetic() { run + 1 } else { 0 };
        if run > 2 && run.is_multiple_of(3) && !ESCAPES.contains(c.to_ascii_lowercase()) {
            out.push('`');
        }
        out.push(c);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S {
    Plain,
    Mixed,
    Encoded,
    EncodedShort,
    Ticked,
    Shell,
    Core,
}

pub fn ps(out: &mut Vec<Case>, tech: &'static str, scenario: &str, parent: &str, script: String, variants: &[S]) {
    for v in variants {
        let id = format!("{scenario}/{}", format!("{v:?}").to_lowercase());
        let q = script.replace('"', "\\\"");
        let events = match v {
            S::Plain => vec![ev(parent, "powershell", &format!("powershell.exe -NoProfile -Command \"{q}\""))],
            S::Mixed => vec![ev(parent, "powershell", &format!("PoWeRsHeLl -nOp -C \"{}\"", mixed(&q)))],
            S::Encoded => vec![ev(
                parent,
                "powershell",
                &format!("powershell -NoP -W Hidden -EncodedCommand {}", encode_utf16_base64(&script)),
            )],
            S::EncodedShort => {
                vec![ev(parent, "powershell", &format!("{PS} -ep bypass -e {}", encode_utf16_base64(&script)))]
            }
            S::Ticked => vec![ev(parent, "powershell", &format!("powershell -c \"{}\"", ticked(&q)))],
            S::Shell => vec![
                ev(parent, "cmd", &format!("cmd /c start /min powershell -nop -c \"{q}\"")),
                ev("cmd", "powershell", &format!("powershell -nop -c \"{q}\"")).under(parent),
            ],
            S::Core => vec![ev(parent, "pwsh", &format!("pwsh -NoLogo -Command \"{q}\""))],
        };
        out.push(Case::attack(tech, scenario, &id, Event::Procs(events)));
    }
}

pub fn push(out: &mut Vec<Case>, tech: &'static str, id: &str, events: Vec<P>) {
    let scenario = id.split('/').next().unwrap_or(id);
    out.push(Case::attack(tech, scenario, id, Event::Procs(events)));
}

pub fn one(out: &mut Vec<Case>, tech: &'static str, id: &str, parent: &str, program: &str, cmd: String) {
    push(out, tech, id, vec![ev(parent, program, &cmd)]);
}
