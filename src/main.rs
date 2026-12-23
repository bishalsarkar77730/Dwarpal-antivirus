mod cli;

use clap::Parser;

fn main() {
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
        Err(e) => {
            log::error!(target: dwarpal::logging::FILE_ONLY, "{e:#}");
            eprintln!("error: {e:#}");
            cli::EXIT_FAILURE
        }
    };
    std::process::exit(code);
}
