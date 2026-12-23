use super::commands::str_arg;
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::web::links;
use serde_json::Value;
use std::sync::Arc;

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    match cmd {
        "links.check" => {
            let text = str_arg(args, "text")?;
            let cfg = shared.home.load_config().unwrap_or_default();
            Ok(serde_json::to_value(links::check(&shared.home, &cfg, text))?)
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}
