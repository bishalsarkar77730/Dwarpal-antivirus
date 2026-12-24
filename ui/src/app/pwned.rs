use super::Shared;
use anyhow::{bail, Result};
use dwarpal::protection::lock::Hidden;
use dwarpal::web::pwned;
use dwarpal_ui::text::t;
use serde_json::{json, Value};

const MAX_LENGTH: usize = 1024;

pub fn handle(shared: &Shared, cmd: &str, args: &Value) -> Result<Value> {
    match cmd {
        "pwned.status" => {}
        "pwned.agree" => {
            let on = args["on"].as_bool().unwrap_or(false);
            shared.edit_ui_state(|st| st.leak_check_agreed = on);
        }
        _ => bail!("unknown command `{cmd}`"),
    }
    Ok(json!({ "agreed": shared.ui_state().leak_check_agreed, "sent": pwned::WHAT_IS_SENT }))
}

pub fn check(shared: &Shared, password: Option<Hidden>) -> Result<Value> {
    if !shared.ui_state().leak_check_agreed {
        bail!("{}", t("pwned.agree_first"));
    }
    let Some(password) = password.filter(|p| !p.is_empty()) else {
        bail!("{}", t("pwned.empty"));
    };
    if password.len() > MAX_LENGTH {
        bail!("{}", t("pwned.too_long"));
    }
    Ok(json!({ "seen": pwned::check(&password)? }))
}
