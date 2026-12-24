use super::Check;
use std::panic::catch_unwind;

pub const MARK: &str = "DWARPAL-PROBE:";

pub fn answer(data: &[u8]) -> Option<Check> {
    let text = std::str::from_utf8(data.strip_prefix(MARK.as_bytes())?).ok()?;
    let (what, arg) = text.split_once('|').unwrap_or((text, ""));
    let arg = arg.to_string();
    let outcome = match what {
        "crash" => std::process::abort(),
        "panic" => panic!("probe"),
        "hang" => loop {
            std::hint::spin_loop();
        },
        "bomb" => {
            let mut held: Vec<Vec<u8>> = Vec::new();
            loop {
                held.push(std::hint::black_box(vec![1u8; 32 * 1024 * 1024]));
            }
        }
        "garbage" => return Some(Check::Found("not\na valid name".into())),
        "ping" => true,
        "read" => std::fs::read(arg).is_ok(),
        "write" => std::fs::write(arg, b"x").is_ok(),
        "connect" => catch_unwind(|| std::net::TcpStream::connect(arg).is_ok()).unwrap_or(false),
        "spawn" => std::process::Command::new(arg).spawn().is_ok(),
        "environment" => std::env::vars_os().any(|(k, _)| k != "SystemRoot" && k != "windir"),
        _ => return None,
    };
    Some(Check::Found(format!("YARA.Probe_{}", if outcome { "allowed" } else { "blocked" })))
}
