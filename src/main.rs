#![cfg_attr(not(windows), allow(dead_code))]

mod cli;

use clap::Parser;

fn main() {
    let mut words = std::env::args_os().skip(1);
    if words.next().is_some_and(|w| w == dwarpal::detection::sandbox::COMMAND) {
        let rest = words.map(|w| w.to_string_lossy().into_owned());
        std::process::exit(dwarpal::detection::sandbox::worker_main(rest));
    }
    if let Ok(exe) = std::env::current_exe() {
        dwarpal::detection::sandbox::use_worker(exe);
    }
    let args = cli::Cli::parse();
    let code = match cli::run(args) {
        Ok(code) => code,
        Err(e) if dwarpal::config::needs_admin(&e) => {
            log::warn!(target: dwarpal::logging::FILE_ONLY, "{e:#}");
            eprintln!(
                "error: {e:#}. Run this from an administrator terminal, or confirm the Windows permission prompt."
            );
            cli::EXIT_NEEDS_ADMIN
        }
        Err(e) if cli::lock_exit_code(&e).is_some() => {
            log::warn!(target: dwarpal::logging::FILE_ONLY, "{e:#}");
            eprintln!("error: {e:#}.");
            cli::lock_exit_code(&e).unwrap_or(cli::EXIT_FAILURE)
        }
        Err(e) => {
            log::error!(target: dwarpal::logging::FILE_ONLY, "{e:#}");
            eprintln!("error: {e:#}");
            cli::EXIT_FAILURE
        }
    };
    std::process::exit(code);
}
