use super::commands::{config_needs_admin, run_cli_admin, str_arg};
use super::features::first_json;
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::config::Home;
use dwarpal::detection::location;
use dwarpal::protection::snapshots::{self, vaultdir};
use dwarpal_ui::text::t;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    let home = &shared.home;
    match cmd {
        "snapshots.status" => status(home),
        "snapshots.create" => admin_json(shared, &["snapshots", "create", "--json"]),
        "snapshots.pickFile" => Ok(json!(pick_file().map(|p| p.display().to_string()))),
        "snapshots.pickFolder" => Ok(json!(pick_folder(t("pick.restore_folder")).map(|p| p.display().to_string()))),
        "snapshots.pickTarget" => Ok(json!(pick_folder(t("pick.restore_to")).map(|p| p.display().to_string()))),
        "snapshots.restore" => restore(shared, str_arg(args, "path")?, args["to"].as_str()),
        "snapshots.restoreIncident" => admin_json(shared, &["snapshots", "restore", "--incident", "--json"]),
        "snapshots.enableProtection" => {
            let drive = args["drive"].as_str().unwrap_or_default().trim().to_string();
            let mut cli = vec!["snapshots", "enable-protection"];
            if !drive.is_empty() {
                cli.extend(["--drive", drive.as_str()]);
            }
            run_cli_admin(shared, &cli)?;
            status(home)
        }
        "snapshots.vaultPick" => Ok(vault_pick(home)),
        "snapshots.vaultCheck" => Ok(vault_check(home, Path::new(str_arg(args, "path")?))),
        "snapshots.vaultSet" => vault_set(shared, Path::new(str_arg(args, "path")?)),
        _ => bail!("unknown command `{cmd}`"),
    }
}

fn status(home: &Home) -> Result<Value> {
    let st = snapshots::status(home, false);
    let mut v = serde_json::to_value(&st)?;
    v["system_drive"] = json!(std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()));
    Ok(v)
}

fn admin_json(shared: &Shared, args: &[&str]) -> Result<Value> {
    let out = run_cli_admin(shared, args)?;
    Ok(first_json(&out).unwrap_or(Value::Null))
}

fn restore(shared: &Shared, path: &str, to: Option<&str>) -> Result<Value> {
    let mut args = vec!["snapshots", "restore", path, "--json"];
    if let Some(dir) = to.filter(|d| !d.trim().is_empty()) {
        args.extend(["--to", dir]);
    }
    admin_json(shared, &args)
}

fn pick_file() -> Option<PathBuf> {
    rfd::FileDialog::new().set_title(t("pick.restore_file")).pick_file()
}

fn pick_folder(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_folder()
}

fn with_vault_folder(p: &Path) -> PathBuf {
    if location::is_drive_root(p) {
        p.join("Dwarpal").join("vault")
    } else {
        p.to_path_buf()
    }
}

fn vault_check(home: &Home, path: &Path) -> Value {
    let dir = with_vault_folder(path);
    let cfg = home.load_config().unwrap_or_default();
    let free = dir.ancestors().find(|a| a.is_dir()).and_then(location::free_bytes);
    let problem = preflight(home, &cfg, &dir);
    json!({ "path": dir, "free": free, "ok": problem.is_none(), "problem": problem })
}

fn preflight(home: &Home, cfg: &dwarpal::config::Config, dir: &Path) -> Option<String> {
    if location::is_network_path(dir) {
        return Some(t("location.network").into());
    }
    if location::drive_kind(dir) != location::DriveKind::Fixed {
        return Some(t("vault.removable").into());
    }
    if location::inside_protected(dir, &location::protected_roots()) {
        return Some(t("location.windows").into());
    }
    vaultdir::parent_problem(dir, home.is_hardened()).filter(|_| dir != vaultdir::default_root(home)).or_else(|| {
        let current = vaultdir::root(home, cfg);
        (dir.starts_with(&current) && dir != current).then(|| t("vault.inside").to_string())
    })
}

fn vault_pick(home: &Home) -> Value {
    let cfg = home.load_config().unwrap_or_default();
    let start = vaultdir::root(home, &cfg);
    let mut dialog = rfd::FileDialog::new().set_title(t("pick.vault"));
    if let Some(s) = start.ancestors().find(|a| a.is_dir()) {
        dialog = dialog.set_directory(s);
    }
    match dialog.pick_folder() {
        Some(p) => vault_check(home, &p),
        None => Value::Null,
    }
}

fn vault_set(shared: &Shared, path: &Path) -> Result<Value> {
    let dir = with_vault_folder(path);
    let home = &shared.home;
    let cfg = home.load_config()?;
    if let Some(problem) = preflight(home, &cfg, &dir) {
        bail!("{problem}");
    }
    let target = dir.display().to_string();
    let by_cli = || admin_json(shared, &["snapshots", "vault-location", "set", target.as_str(), "--json"]);
    if dwarpal::protection::lock::applies(home) {
        return by_cli();
    }
    match vaultdir::relocate(home, &dir) {
        Ok(rep) => Ok(serde_json::to_value(rep)?),
        Err(e) if config_needs_admin(&e) => by_cli(),
        Err(e) => Err(e),
    }
}
