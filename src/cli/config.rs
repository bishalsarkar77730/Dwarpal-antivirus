use super::commands::{EXIT_FAILURE, EXIT_OK};
use anyhow::{Context, Result};
use clap::Subcommand;
use dwarpal::config::{Config, Home};
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    #[command(
        about = "Show where the settings live, whether this process may change them, and the settings themselves"
    )]
    Show {
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(
        about = "Replace the settings with the contents of a JSON file (exit code 5 when administrator rights are needed)",
        long_about = "Check that the file is a valid Dwarpal configuration and then replace the settings with it in one \
                      atomic step. Once Dwarpal is installed the settings live in a protected folder, so this needs \
                      administrator rights and exits with code 5 without them."
    )]
    Apply {
        #[arg(value_name = "JSON_FILE", help = "File with the complete configuration")]
        file: PathBuf,
        #[arg(long, value_name = "HEX", help = "Refuse the file unless its SHA-256 matches this value")]
        sha256: Option<String>,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
}

pub fn run(home: &Home, cmd: ConfigCmd) -> Result<i32> {
    match cmd {
        ConfigCmd::Show { json } => show(home, json),
        ConfigCmd::Apply { file, sha256, json } => apply(home, &file, sha256.as_deref(), json),
    }
}

pub fn parse(data: &[u8]) -> Result<Config> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let value: serde_json::Value = serde_json::from_slice(data).context("the file is not valid JSON")?;
    if !value.is_object() {
        anyhow::bail!("the file must contain a JSON object with the settings");
    }
    serde_json::from_value(value).context("the file is not a valid Dwarpal configuration")
}

fn show(home: &Home, json: bool) -> Result<i32> {
    let cfg = home.load_config()?;
    let writable = home.can_write_secure();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "path": home.config_path(),
                "hardened": home.is_hardened(),
                "secure_root": home.secure_root(),
                "user_root": home.user_root(),
                "writable": writable,
                "config": cfg,
            }))?
        );
        return Ok(EXIT_OK);
    }
    println!("Settings file : {}", home.config_path().display());
    println!(
        "Protected     : {}",
        if home.is_hardened() { "yes (only an administrator or the Dwarpal service can change it)" } else { "no" }
    );
    println!("Can change    : {}", if writable { "yes" } else { "no (run as administrator)" });
    println!("{}", serde_json::to_string_pretty(&cfg)?);
    Ok(EXIT_OK)
}

pub fn verify(data: &[u8], expected: Option<&str>) -> Result<()> {
    match expected {
        Some(want) if !dwarpal::util::sha256_bytes(data).eq_ignore_ascii_case(want.trim()) => {
            anyhow::bail!("the settings file was changed before it could be applied, so nothing was saved")
        }
        _ => Ok(()),
    }
}

fn apply(home: &Home, file: &Path, sha256: Option<&str>, json: bool) -> Result<i32> {
    let data = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let cfg = match verify(&data, sha256).and_then(|()| parse(&data)) {
        Ok(c) => c,
        Err(e) => {
            if json {
                println!("{}", serde_json::json!({ "applied": false, "error": format!("{e:#}") }));
            } else {
                eprintln!("error: {e:#}");
            }
            return Ok(EXIT_FAILURE);
        }
    };
    dwarpal::protection::lock::check_config(home, &cfg)?;
    home.require_secure_write("Saving settings")?;
    home.save_config(&cfg)?;
    log::info!("settings replaced from {}", file.display());
    if json {
        println!("{}", serde_json::json!({ "applied": true, "path": home.config_path() }));
    } else {
        println!("Settings saved to {}.", home.config_path().display());
        println!("Running protection picks them up within a minute.");
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_partial_configs_and_rejects_garbage() {
        let cfg = parse(b"\xef\xbb\xbf{\"heuristic_threshold\": 75}").unwrap();
        assert_eq!(cfg.heuristic_threshold, 75);
        assert!(!cfg.exclude.is_empty());
        assert!(parse(b"[1,2]").is_err());
        assert!(parse(b"{\"heuristic_threshold\": \"high\"}").is_err());
        assert!(parse(b"not json").is_err());
    }

    #[test]
    fn a_swapped_file_is_refused() {
        let data = b"{\"heuristic_threshold\": 75}";
        let hash = dwarpal::util::sha256_bytes(data);
        assert!(verify(data, Some(&hash)).is_ok());
        assert!(verify(data, Some(&hash.to_uppercase())).is_ok());
        assert!(verify(b"{\"exclude\": [\"c:\\\\\"]}", Some(&hash)).is_err());
        assert!(verify(data, None).is_ok());
    }
}
