use super::commands::{run_admin, str_arg};
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::dns::resolver;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    let home = &shared.home;
    match cmd {
        "dnsguard.status" => {
            let r = resolver::report(home);
            let mut v = serde_json::to_value(&r)?;
            v["top"] = json!(r.stats.top_today.iter().take(5).collect::<Vec<_>>());
            v["blockLabel"] = json!(r.block_mode.label());
            Ok(v)
        }
        "dnsguard.set" => {
            let on = args["on"].as_bool().unwrap_or(false);
            let out = run_admin(shared, &["dns", "guard", if on { "on" } else { "off" }])?;
            Ok(json!(out.trim()))
        }
        "dnsguard.test" => {
            let (domain, d) = resolver::test_domain(home, str_arg(args, "domain")?)?;
            Ok(json!({ "domain": domain, "blocked": d.blocked, "kind": d.kind, "reason": d.reason }))
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}
