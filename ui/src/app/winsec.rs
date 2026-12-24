use super::commands::{clean_error, run_admin_code, run_cli_code, save_config, str_arg, EXIT_NEEDS_ADMIN};
use super::features::first_json;
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::platform::winsec;
use dwarpal_ui::text::{t, tf};
use serde_json::{json, Value};

pub fn handle(shared: &Shared, cmd: &str, args: &Value) -> Result<Value> {
    match cmd {
        "winsec.status" => status(shared),
        "winsec.apply" => run(shared, "apply", &ids(args)?),
        "winsec.undo" => run(shared, "undo", &ids(args)?),
        "winsec.recommended" => run(shared, "apply", &["--recommended".to_string()]),
        "winsec.exclude" => exclude(shared, args),
        "winsec.option" => option(shared, str_arg(args, "key")?, args["on"].as_bool().unwrap_or(false)),
        _ => bail!("unknown command `{cmd}`"),
    }
}

fn status(shared: &Shared) -> Result<Value> {
    Ok(serde_json::to_value(winsec::status(&shared.home)?)?)
}

fn ids(args: &Value) -> Result<Vec<String>> {
    let list: Vec<String> = match &args["ids"] {
        Value::Array(a) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    };
    let known: Vec<String> =
        list.into_iter().filter(|id| winsec::ids().iter().any(|(k, _)| k.eq_ignore_ascii_case(id))).collect();
    if known.is_empty() {
        bail!("{}", t("ws.unknown"));
    }
    Ok(known)
}

fn cli(shared: &Shared, args: &[&str]) -> Result<(i32, Value)> {
    let (mut code, mut out) = run_cli_code(shared, args)?;
    if code == EXIT_NEEDS_ADMIN {
        (code, out) = run_admin_code(shared, args)?;
    }
    let reply = first_json(&out).unwrap_or(Value::Null);
    match code {
        0 | 3 => Ok((code, reply)),
        EXIT_NEEDS_ADMIN => bail!("{}", t("admin.needed")),
        _ => {
            let msg = reply["error"].as_str().map(str::to_string).unwrap_or_else(|| clean_error(&out));
            if msg.is_empty() {
                bail!("{}", tf("cli.failed", &[("code", &code.to_string())]));
            }
            bail!("{msg}")
        }
    }
}

fn run(shared: &Shared, verb: &str, ids: &[String]) -> Result<Value> {
    let mut args: Vec<&str> = vec!["harden", verb];
    args.extend(ids.iter().map(String::as_str));
    args.push("--json");
    let (code, report) = cli(shared, &args)?;
    Ok(json!({ "code": code, "report": report, "status": status(shared)? }))
}

fn exclude(shared: &Shared, args: &Value) -> Result<Value> {
    let add = args["on"].as_bool().unwrap_or(true);
    if add {
        super::lock::need_pin(shared)?;
    }
    let path = match args["path"].as_str() {
        Some(p) if !p.trim().is_empty() => p.to_string(),
        _ if add => match rfd::FileDialog::new().set_title(t("ws.pick")).pick_folder() {
            Some(p) => p.display().to_string(),
            None => return Ok(Value::Null),
        },
        _ => bail!("{}", t("ws.unknown")),
    };
    let verb = if add { "add" } else { "remove" };
    let (_, reply) = cli(shared, &["harden", "exclude", verb, path.as_str(), "--json"])?;
    Ok(json!({ "report": reply, "status": status(shared)? }))
}

fn option(shared: &Shared, key: &str, on: bool) -> Result<Value> {
    let mut cfg = shared.home.load_config()?;
    match key {
        "enabled" => cfg.winsec.enabled = on,
        "allow_dwarpal_apps" => cfg.winsec.allow_dwarpal_apps = on,
        "allow_dev_tools" => cfg.winsec.allow_dev_tools = on,
        _ => bail!("{}", t("ws.unknown")),
    }
    save_config(shared, &cfg)?;
    let cfa_kept = cfg.winsec.items.iter().any(|i| i.eq_ignore_ascii_case("cfa"));
    if on && key.starts_with("allow_") && cfa_kept {
        return run(shared, "apply", &["cfa".to_string()]);
    }
    Ok(json!({ "status": status(shared)? }))
}
