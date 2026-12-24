use super::commands::{run_cli_admin, str_arg};
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::protection::{keyboard, network};
use serde_json::{json, Value};
use std::sync::Arc;

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    match cmd {
        "keyboard.status" => {
            let cfg = shared.home.load_config()?;
            Ok(json!(keyboard::status(&shared.home, &cfg)))
        }
        "keyboard.trust" => {
            run_cli_admin(shared, &["keyboard", "trust", keyboard_id(args)?])?;
            Ok(Value::Null)
        }
        "keyboard.forget" => {
            run_cli_admin(shared, &["keyboard", "forget", keyboard_id(args)?])?;
            Ok(Value::Null)
        }
        "network.check" => {
            let cfg = shared.home.load_config()?;
            let status = network::status(&shared.home, &cfg);
            let report = network::check(&shared.home, &cfg)?;
            Ok(json!({ "status": status, "tone": report.tone(), "report": report }))
        }
        "network.accept" => {
            run_cli_admin(shared, &["network", "accept"])?;
            Ok(Value::Null)
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}

fn keyboard_id(args: &Value) -> Result<&str> {
    let id = str_arg(args, "id")?;
    if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("that is not a keyboard ID");
    }
    Ok(id)
}
