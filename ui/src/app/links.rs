use super::commands::str_arg;
use super::Shared;
use anyhow::{bail, Context, Result};
use dwarpal::config::Home;
use dwarpal::detection::{Scanner, Verdict};
use dwarpal::web::links::{self, qr};
use dwarpal_ui::text::t;
use serde_json::{json, Value};
use std::fs::File;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

const MAX_PASTED: usize = 20 * 1024 * 1024;

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    let home = &shared.home;
    match cmd {
        "links.check" => {
            let text = str_arg(args, "text")?;
            let cfg = home.load_config().unwrap_or_default();
            Ok(serde_json::to_value(links::check(home, &cfg, text))?)
        }
        "links.qr" => {
            let dialog = rfd::FileDialog::new().set_title(t("pick.qr"));
            let Some(path) = dialog.add_filter(t("pick.qr.type"), &["png", "jpg", "jpeg"]).pick_file() else {
                return Ok(Value::Null);
            };
            let cfg = home.load_config().unwrap_or_default();
            let mut picture = File::open(&path).with_context(|| format!("opening {}", path.display()))?;
            Ok(serde_json::to_value(qr::check_picture(home, &cfg, &mut picture)?)?)
        }
        "links.qrPaste" => {
            let cfg = home.load_config().unwrap_or_default();
            let mut picture = Cursor::new(from_base64(str_arg(args, "image")?)?);
            Ok(serde_json::to_value(qr::check_picture(home, &cfg, &mut picture)?)?)
        }
        "links.apk" => {
            let dialog = rfd::FileDialog::new().set_title(t("pick.apk"));
            match dialog.add_filter(t("pick.apk.type"), &["apk", "apks", "xapk", "apkm"]).pick_file() {
                Some(path) => android(home, &path),
                None => Ok(Value::Null),
            }
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}

fn android(home: &Home, path: &Path) -> Result<Value> {
    let scanner = Scanner::new(home, &home.load_config().unwrap_or_default())?;
    let threat = match scanner.scan_file(path)? {
        Verdict::Malicious { threat } => Some(threat),
        _ => None,
    };
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let (app, error) = match scanner.app_report(&mut file, "") {
        Ok(report) => (Some(report), None),
        Err(e) => (None, Some(e.why)),
    };
    Ok(json!({ "file": path, "threat": threat, "app": app, "error": error }))
}

fn from_base64(text: &str) -> Result<Vec<u8>> {
    let body = text.trim_end_matches('=').as_bytes();
    if body.len() / 4 * 3 > MAX_PASTED {
        bail!("that picture is too large");
    }
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 3);
    for group in body.chunks(4) {
        let mut bits = 0u32;
        for i in 0..4 {
            let value = match group.get(i).copied() {
                Some(c @ b'A'..=b'Z') => c - b'A',
                Some(c @ b'a'..=b'z') => c - b'a' + 26,
                Some(c @ b'0'..=b'9') => c - b'0' + 52,
                Some(b'+') => 62,
                Some(b'/') => 63,
                None => 0,
                Some(_) => bail!("the pasted picture could not be read"),
            };
            bits = (bits << 6) | u32::from(value);
        }
        let bytes = bits.to_be_bytes();
        out.extend_from_slice(&bytes[1..group.len()]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_pictures_are_decoded_and_bounded() {
        assert_eq!(from_base64("").unwrap(), b"");
        assert_eq!(from_base64("TWFu").unwrap(), b"Man");
        assert_eq!(from_base64("TWE=").unwrap(), b"Ma");
        assert_eq!(from_base64("TQ==").unwrap(), b"M");
        assert_eq!(from_base64("+/+/").unwrap(), [0xfb, 0xff, 0xbf]);
        assert_eq!(from_base64("T").unwrap(), b"");
        assert!(from_base64("TW Fu").is_err());
        assert!(from_base64(&"A".repeat(MAX_PASTED / 3 * 4 + 64)).is_err());
    }
}
