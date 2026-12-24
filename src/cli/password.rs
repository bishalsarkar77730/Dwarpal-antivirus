use super::commands::{EXIT_OK, EXIT_THREATS};
use super::lock::{hidden_prompt, interactive, read_stdin};
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use dwarpal::protection::lock::Hidden;
use dwarpal::web::pwned;
use std::io::IsTerminal;
use zeroize::Zeroizing;

const MAX_PASSWORD: u64 = 1024;

#[derive(Debug, Subcommand)]
pub enum PasswordCmd {
    #[command(
        about = "Check one password against known data leaks (exit code 2 if it was found)",
        long_about = "Type the password at the hidden prompt, or pass it on standard input together with --agree. It is \
                      never read from the command line. Only the first 5 characters of its SHA-1 fingerprint are sent \
                      to the free Pwned Passwords service."
    )]
    Check {
        #[arg(long, help = "Agree to sending the first 5 characters of the password's fingerprint")]
        agree: bool,
    },
}

fn agreed() -> Result<bool> {
    println!("{}", pwned::WHAT_IS_SENT);
    println!("Type yes to go on:");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).context("reading from the terminal")?;
    Ok(answer.trim().eq_ignore_ascii_case("yes"))
}

fn password() -> Result<Hidden> {
    if interactive() {
        return hidden_prompt("Password to check: ");
    }
    if std::io::stdin().is_terminal() {
        bail!("the password can't be typed here safely; pass it on standard input");
    }
    let data = read_stdin(MAX_PASSWORD)?;
    let text = std::str::from_utf8(&data).ok().context("the password is not valid text")?;
    Ok(Zeroizing::new(text.trim_end_matches(['\r', '\n']).to_string()))
}

pub fn run(cmd: PasswordCmd) -> Result<i32> {
    let PasswordCmd::Check { agree } = cmd;
    if !agree {
        if !interactive() {
            bail!("nothing was sent; add --agree after reading `dwarpal password check --help`");
        }
        if !agreed()? {
            println!("Nothing was sent.");
            return Ok(EXIT_OK);
        }
    }
    let seen = pwned::check(&password()?)?;
    if seen == 0 {
        println!("Not found in the leaks this service knows. That doesn't prove it is strong, so keep it long and use it in one place only.");
        return Ok(EXIT_OK);
    }
    println!("Seen {seen} time(s) in known data leaks. Change it everywhere you use it, and pick a new password for each site.");
    Ok(EXIT_THREATS)
}
