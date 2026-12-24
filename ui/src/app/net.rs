use super::commands::{run_cli_admin, str_arg};
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::firewall::panic::{self, report};
use dwarpal::protection::netwatch;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use windows_sys::Win32::UI::WindowsAndMessaging::IsIconic;

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    let run = |cli: &[&str]| run_cli_admin(shared, cli).map(|_| Value::Null);
    match cmd {
        "net.list" if minimized(shared) => Ok(Value::Null),
        "net.list" => Ok(serde_json::to_value(netwatch::report(&shared.home)?)?),
        "net.block" => run(&["net", "block", str_arg(args, "path")?]),
        "net.unblock" => run(&["net", "unblock", str_arg(args, "path")?]),
        "net.allow" => run(&["net", "allow", str_arg(args, "path")?]),
        "net.forget" => run(&["net", "forget", str_arg(args, "path")?]),
        "panic.status" => panic_status(shared),
        "panic.on" => {
            run(&["panic", "on", "--yes"])?;
            panic_status(shared)
        }
        "panic.off" => {
            run(&["panic", "off"])?;
            panic_status(shared)
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}

fn minimized(shared: &Shared) -> bool {
    unsafe { IsIconic(shared.hwnd.load(Ordering::SeqCst) as _) != 0 }
}

fn panic_status(shared: &Shared) -> Result<Value> {
    let home = &shared.home;
    let st = panic::status(home, home.load_config()?.panic.minutes);
    let rep = report::load(home).filter(|r| st.active && r.started == st.started);
    let mut v = serde_json::to_value(&st)?;
    v["report"] = json!(rep);
    Ok(v)
}
