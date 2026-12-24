use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use dwarpal_updatesign::{keygen, sign, verify_files, STRONG};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "dwarpal-updatesign", about = "Creates the offline update key and signs Dwarpal installers")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Create a new update key, protected by a passphrase")]
    Keygen {
        #[arg(help = "New key file, on a USB drive and outside the project")]
        path: PathBuf,
    },
    #[command(about = "Sign an installer and write <installer>.sig next to it")]
    Sign {
        #[arg(help = "The finished DwarpalSetup-<version>.exe")]
        installer: PathBuf,
        #[arg(long, help = "The private key file")]
        key: PathBuf,
    },
    #[command(about = "Check an installer and its .sig against the public keys")]
    Verify {
        #[arg(help = "The DwarpalSetup-<version>.exe to check")]
        installer: PathBuf,
        #[arg(long, default_value = "update-keys.txt", help = "File with the public keys")]
        keys: PathBuf,
    },
}

fn ask(prompt: &str) -> Result<Zeroizing<String>> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .context("could not read the passphrase; run this in a normal terminal window")
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen { path } => {
            let public = keygen(&path, STRONG, &mut ask)?;
            println!("Private key saved to {}", path.display());
            println!("Make a second backup of that file now. It and the passphrase can't be recovered.");
            println!("Add this public key as its own line in update-keys.txt:");
            println!("{}", hex::encode(public.to_bytes()));
        }
        Command::Sign { installer, key } => {
            let (update, public, out) = sign(&installer, &key, &mut ask)?;
            println!("Signed {} ({} bytes)", update.file, update.size);
            println!("SHA-256: {}", hex::encode(update.sha256));
            println!("Public key: {}", hex::encode(public.to_bytes()));
            println!("Signature: {}", out.display());
        }
        Command::Verify { installer, keys } => {
            let update = verify_files(&installer, &keys)?;
            println!("OK: {} is version {} and is signed by an update key", update.file, update.version);
        }
    }
    Ok(())
}
