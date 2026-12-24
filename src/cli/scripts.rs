use anyhow::{bail, Context, Result};
use clap::Subcommand;
use dwarpal::config::{Config, Home};
use dwarpal::protection::scripts::{self, Judge, Ruling};
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum ScriptsCmd {
    #[command(about = "Show whether scripts are checked before Windows runs them")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(about = "Prove that it works: ask PowerShell to run a harmless test script that Dwarpal must block")]
    Check,
    #[command(about = "Judge a script file without running it")]
    Test {
        #[arg(value_name = "FILE", help = "PowerShell, JavaScript, VBScript or other script file")]
        file: PathBuf,
    },
    #[command(about = "Connect the script scanner to Windows (administrator, done by the installer)")]
    Connect,
    #[command(about = "Disconnect the script scanner from Windows (administrator)")]
    Disconnect,
}

pub fn run(home: &Home, cmd: ScriptsCmd) -> Result<i32> {
    match cmd {
        ScriptsCmd::Status { json } => status(home, json),
        ScriptsCmd::Check => check(),
        ScriptsCmd::Test { file } => test(home, &file),
        ScriptsCmd::Connect => connect(),
        ScriptsCmd::Disconnect => disconnect(),
    }
}

fn status(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let s = scripts::status(home, &cfg);
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(0);
    }
    let state = if s.active {
        "active"
    } else if s.enabled {
        "not active"
    } else {
        "off"
    };
    println!("Script scanning: {state} ({})", s.message);
    println!("  Bad scripts:     {}", if s.block { "blocked" } else { "reported only" });
    println!("  64-bit programs: {}", if s.registered { "connected" } else { "not connected" });
    println!("  32-bit programs: {}", if s.registered_32 { "connected" } else { "not connected" });
    println!("  Checked {}, blocked {}, warned about {}", s.checked, s.blocked, s.warned);
    Ok(0)
}

fn test(home: &Home, file: &Path) -> Result<i32> {
    let cfg: Config = home.load_config()?;
    let content = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let judge = Judge::new(home, &cfg)?;
    let name = dwarpal::platform::safepath::absolute(file);
    Ok(match judge.rule(&name.display().to_string(), &content) {
        Ruling::Clean => {
            println!("Allowed: nothing suspicious found");
            0
        }
        Ruling::Note(why) => {
            println!("Allowed, written to the log: {why}");
            0
        }
        Ruling::Warn(why) => {
            println!("Allowed with a warning: {why}");
            2
        }
        Ruling::Bad(why) => {
            println!("Blocked: {why}");
            1
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Proof {
    Blocked,
    Ran,
    Unclear,
}

const RAN: &str = "dwarpal-test-script-ran";

fn read_proof(output: &str) -> Proof {
    if output.contains("ScriptContainedMaliciousContent") {
        Proof::Blocked
    } else if output.lines().any(|l| l.trim() == RAN) {
        Proof::Ran
    } else {
        Proof::Unclear
    }
}

#[cfg(windows)]
fn check() -> Result<i32> {
    let marker = ["DWARPAL", "SELFTEST", "MALWARE", "SIGNATURE"].join("-");
    let halves = RAN.split_at(8);
    let script = format!("$null = '{marker}'; Write-Output ('{}' + '{}')", halves.0, halves.1);
    let windows = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let mut bad = 0;
    for (label, folder) in [("64-bit", "System32"), ("32-bit", "SysWOW64")] {
        let ps = windows.join(folder).join(r"WindowsPowerShell\v1.0\powershell.exe");
        if !ps.is_file() {
            continue;
        }
        let out = std::process::Command::new(&ps)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdin(std::process::Stdio::null())
            .output()
            .with_context(|| format!("starting {}", ps.display()))?;
        let text = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        let proof = read_proof(&text);
        println!(
            "{label} PowerShell: {}",
            match proof {
                Proof::Blocked => "the test script was blocked",
                Proof::Ran => "the test script was NOT blocked",
                Proof::Unclear => "no clear answer",
            }
        );
        bad += i32::from(proof != Proof::Blocked);
    }
    if bad > 0 {
        println!("Run `dwarpal scripts status` to see what is missing.");
    }
    Ok(i32::from(bad > 0))
}

#[cfg(not(windows))]
fn check() -> Result<i32> {
    bail!("script scanning is only available on Windows")
}

#[cfg(windows)]
fn connect() -> Result<i32> {
    let exe = std::env::current_exe().context("finding the Dwarpal folder")?;
    let Some(dir) = exe.parent() else { bail!("the Dwarpal folder was not found") };
    let done = scripts::register::register(dir)?;
    println!(
        "Connected for {} programs. Programs that are already open pick it up when they restart.",
        done.join(" and ")
    );
    Ok(0)
}

#[cfg(windows)]
fn disconnect() -> Result<i32> {
    let any = scripts::register::unregister()?;
    println!("{}", if any { "The script scanner is disconnected" } else { "The script scanner was not connected" });
    Ok(0)
}

#[cfg(not(windows))]
fn connect() -> Result<i32> {
    bail!("script scanning is only available on Windows")
}

#[cfg(not(windows))]
fn disconnect() -> Result<i32> {
    connect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_understands_powershell() {
        let blocked = "At line:1 char:1\r\n+ FullyQualifiedErrorId : ScriptContainedMaliciousContent\r\n";
        assert_eq!(read_proof(blocked), Proof::Blocked);
        assert_eq!(read_proof("dwarpal-test-script-ran\r\n"), Proof::Ran);
        assert_eq!(read_proof("+ 'dwarpal-test-script-ran' is not recognized"), Proof::Unclear);
        assert_eq!(read_proof(""), Proof::Unclear);
    }
}
