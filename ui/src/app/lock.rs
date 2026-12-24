use super::commands::{clean_error, config_needs_admin, run_admin, run_cli_admin, run_cli_code};
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::config::Home;
use dwarpal::protection::lock::{self, LockError};
use dwarpal_ui::text::t;
use serde_json::{json, Value};

const EXIT_PIN_NEEDED: i32 = 6;
const EXIT_PIN_REFUSED: i32 = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Refused {
    needed: bool,
    message: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

pub fn handle(shared: &Shared, cmd: &str) -> Result<Value> {
    let home = &shared.home;
    match cmd {
        "lock.status" => {}
        "lock.set" => save_new(shared, "set")?,
        "lock.change" => save_new(shared, "change")?,
        "lock.off" => {
            run_cli_admin(shared, &["lock", "off"])?;
        }
        "lock.reset" => {
            run_admin(shared, &["lock", "reset"])?;
        }
        _ => bail!("unknown command `{cmd}`"),
    }
    Ok(status(home))
}

pub fn status(home: &Home) -> Value {
    let state = lock::state(home);
    json!({ "enabled": state.enabled, "since": state.since, "protected": home.is_hardened() })
}

fn save_new(shared: &Shared, verb: &str) -> Result<()> {
    match lock::new_pin_problem() {
        Some(problem) => bail!("{problem}"),
        None => run_cli_admin(shared, &["lock", verb]).map(|_| ()),
    }
}

pub fn confirm(shared: &Shared) -> Result<()> {
    match lock::require(&shared.home) {
        Err(e) if lock::refusal(&e).is_none() && config_needs_admin(&e) => {
            run_admin(shared, &["lock", "check"])?;
            lock::approve_thread();
            Ok(())
        }
        other => other,
    }
}

pub fn need_pin(shared: &Shared) -> Result<()> {
    if lock::applies(&shared.home) && !lock::has_pin() {
        return Err(LockError::PinNeeded.into());
    }
    Ok(())
}

pub fn before_admin(shared: &Shared, args: &[&str]) -> Result<()> {
    if !lock::applies(&shared.home) || lock::has_pin() {
        return Ok(());
    }
    let mut check = vec!["--lock-check"];
    check.extend(args);
    run_cli_code(shared, &check).map(|_| ())
}

pub fn answer(done: (i32, String)) -> Result<(i32, String)> {
    let needed = match done.0 {
        EXIT_PIN_NEEDED => true,
        EXIT_PIN_REFUSED => false,
        _ => return Ok(done),
    };
    let text = clean_error(&done.1);
    let message = text.rsplit(": ").next().unwrap_or(&text).trim().to_string();
    let message = if message.is_empty() { t("lock.refused").to_string() } else { message };
    Err(Refused { needed, message }.into())
}

pub fn describe(e: &anyhow::Error) -> Value {
    let found = match lock::refusal(e) {
        Some(l) => Some((l == LockError::PinNeeded, l.to_string())),
        None => e.chain().find_map(|c| c.downcast_ref::<Refused>()).map(|r| (r.needed, r.message.clone())),
    };
    match found {
        Some((needed, message)) => json!({ "lock": if needed { "needed" } else { "refused" }, "message": message }),
        None => json!(format!("{e:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    #[test]
    fn pin_exit_codes_become_questions() {
        let out = "error: Changing exclude: Dwarpal's settings are locked, and this needs the PIN.\n";
        let e = answer((EXIT_PIN_NEEDED, out.into())).unwrap_err();
        let v = describe(&e);
        assert_eq!(v["lock"], json!("needed"));
        assert_eq!(v["message"], json!("Dwarpal's settings are locked, and this needs the PIN."));
        let e = answer((EXIT_PIN_REFUSED, "error: That PIN is not right. You can try again in 30 seconds.".into()));
        let v = describe(&e.unwrap_err().context("saving"));
        assert_eq!(v["lock"], json!("refused"));
        assert_eq!(v["message"], json!("That PIN is not right. You can try again in 30 seconds."));
        assert!(answer((1, "error: disk full".into())).is_ok());
    }

    #[test]
    fn refusals_from_this_process_look_the_same() {
        let e: Result<()> = Err(LockError::PinNeeded.into());
        assert_eq!(describe(&e.context("Changing exclude").unwrap_err())["lock"], json!("needed"));
        assert_eq!(describe(&LockError::Wrong { wait: 0 }.into())["lock"], json!("refused"));
        assert_eq!(describe(&anyhow::anyhow!("disk full")), json!("disk full"));
    }
}
