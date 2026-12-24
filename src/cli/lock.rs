use super::args::{
    AutostartCmd, Command, DevCmd, DnsCmd, DnsGuardCmd, FirewallCmd, HooksCmd, ProjectCmd, ProtectCmd, QuarantineCmd,
    WatchCmd, WebCmd,
};
use super::commands::EXIT_OK;
use super::{
    apps, behavior, db, harden, keyboard, net, network, persistence, privacy, pup, remote, runguard, scripts, service,
    snapshots, stealer, traps, tripwire,
};
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use dwarpal::config::{needs_admin_error, Home};
use dwarpal::protection::lock::{self, pass, Hidden, LockError};
use dwarpal::protection::Vault;
use dwarpal::util::normalize;
use std::io::{IsTerminal, Read};
use zeroize::Zeroizing;

pub const EXIT_PIN_NEEDED: i32 = 6;
pub const EXIT_PIN_REFUSED: i32 = 7;
const MAX_INPUT: u64 = 1024;

#[derive(Debug, Subcommand)]
pub enum LockCmd {
    #[command(about = "Show whether the settings lock is on")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(about = "Choose a PIN and turn the lock on (administrator once Dwarpal is installed)")]
    Set,
    #[command(about = "Change the PIN; asks for the current one first")]
    Change,
    #[command(about = "Turn the lock off; asks for the PIN")]
    Off,
    #[command(
        about = "Forgotten PIN: remove the lock without it (administrator; this is recorded as an alert)",
        long_about = "Remove the settings lock without the PIN. This needs administrator rights and is recorded as an \
                      alert, so the owner of the PC can see it. The lock stops other people who use this PC from \
                      weakening protection. It does not stop an administrator, or malware that already has \
                      administrator rights."
    )]
    Reset,
    #[command(hide = true)]
    Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Review {
    System,
    Fine,
    Settings,
    Weaker,
}

fn weaker_if(yes: bool) -> Review {
    if yes {
        Review::Weaker
    } else {
        Review::Fine
    }
}

fn dns_managed(home: &Home) -> bool {
    home.load_config().is_ok_and(|c| !c.dns.v4.is_empty() || !c.dns.v6.is_empty() || c.dns_guard.enabled)
}

fn already_protected(home: &Home, dir: &std::path::Path) -> bool {
    let Ok(cfg) = home.load_config() else { return true };
    let dir = normalize(dir);
    Vault::new(home, &cfg).load().is_ok_and(|m| m.roots.contains(&dir))
}

fn judge(home: &Home, command: &Command) -> Review {
    use Review::*;
    match command {
        c if is_system(c) => System,
        Command::Stop
        | Command::Service(service::ServiceCmd::Uninstall)
        | Command::Protect(ProtectCmd::Remove { .. } | ProtectCmd::Rebaseline)
        | Command::Quarantine(QuarantineCmd::Restore { .. })
        | Command::Watch(WatchCmd::Remove { .. })
        | Command::Dev(DevCmd::Hooks(HooksCmd::Uninstall { .. }) | DevCmd::Project(ProjectCmd::Remove { .. }))
        | Command::Firewall(FirewallCmd::Disable | FirewallCmd::Reset)
        | Command::Web(WebCmd::Disable)
        | Command::Autostart(AutostartCmd::Disable)
        | Command::Tripwire(tripwire::TripwireCmd::Remove)
        | Command::Persistence(persistence::PersistenceCmd::ResetBaseline)
        | Command::Stealer(stealer::StealerCmd::Disarm { .. })
        | Command::Privacy(privacy::PrivacyCmd::Allow { .. })
        | Command::Remote(remote::RemoteCmd::Allow { .. })
        | Command::RunGuard(runguard::RunGuardCmd::Allow { .. })
        | Command::Behavior(behavior::BehaviorCmd::Allow { .. })
        | Command::Scripts(scripts::ScriptsCmd::Disconnect)
        | Command::Traps(traps::TrapsCmd::Remove)
        | Command::Keyboard(keyboard::KeyboardCmd::Trust { .. })
        | Command::Network(network::NetworkCmd::Accept)
        | Command::Net(net::NetCmd::Allow { .. } | net::NetCmd::Unblock { .. })
        | Command::Apps(apps::AppsCmd::Ignore { undo: false, .. })
        | Command::Pup(pup::PupCmd::Ignore { undo: false, .. })
        | Command::Harden(
            harden::HardenCmd::Undo { dry_run: false, .. } | harden::HardenCmd::Exclude(harden::ExcludeCmd::Add { .. }),
        )
        | Command::Snapshots(snapshots::SnapshotsCmd::VaultLocation {
            action: Some(snapshots::VaultAction::Set { .. } | snapshots::VaultAction::Reset { .. }),
        })
        | Command::Db(
            db::DbCmd::Location { set: Some(_), .. }
            | db::DbCmd::Update { dir: Some(_), .. }
            | db::DbCmd::Import { remove: true, .. }
            | db::DbCmd::AuthKey { clear: true, .. },
        )
        | Command::Lock(LockCmd::Change | LockCmd::Off | LockCmd::Check) => Weaker,
        Command::Checkup(cmd) => weaker_if(cmd.weakens()),
        Command::Protect(ProtectCmd::Add { dir }) => weaker_if(already_protected(home, dir)),
        Command::Dns(DnsCmd::Set { .. } | DnsCmd::Reset { .. } | DnsCmd::Unlock) => weaker_if(dns_managed(home)),
        Command::Dns(DnsCmd::Guard(DnsGuardCmd::Off)) => Weaker,
        Command::Dns(DnsCmd::Guard(DnsGuardCmd::On))
        | Command::Service(service::ServiceCmd::Install { .. })
        | Command::Harden(harden::HardenCmd::Apply { .. })
        | Command::Firewall(FirewallCmd::Enable)
        | Command::Web(WebCmd::Enable)
        | Command::Start { .. } => Fine,
        _ => Settings,
    }
}

pub fn review(home: &Home, command: &Command) -> Result<()> {
    if is_system(command) {
        lock::exempt_process();
        return Ok(());
    }
    if !lock::applies(home) {
        return Ok(());
    }
    match judge(home, command) {
        Review::Weaker => lock::require(home),
        Review::Fine => {
            lock::approve_thread();
            Ok(())
        }
        Review::System | Review::Settings => Ok(()),
    }
}

fn is_system(command: &Command) -> bool {
    matches!(command, Command::Engine { .. } | Command::Guardian { .. } | Command::Service(service::ServiceCmd::Run))
}

pub fn exit_code(e: &anyhow::Error) -> Option<i32> {
    Some(match lock::refusal(e)? {
        LockError::PinNeeded => EXIT_PIN_NEEDED,
        LockError::Wrong { .. } | LockError::Wait { .. } => EXIT_PIN_REFUSED,
    })
}

pub fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal() && std::io::stderr().is_terminal()
}

pub fn hidden_prompt(text: &str) -> Result<Hidden> {
    rpassword::prompt_password(text).map(Zeroizing::new).context("reading from the terminal")
}

fn ask(can_check: bool) -> Result<Option<Hidden>> {
    if !interactive() {
        return Ok(None);
    }
    if !can_check {
        return Err(needs_admin_error("Checking the settings PIN"));
    }
    hidden_prompt("Settings PIN: ").map(Some)
}

pub fn read_stdin(max: u64) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::with_capacity(max as usize + 1));
    std::io::stdin().lock().take(max + 1).read_to_end(&mut data).context("reading standard input")?;
    if data.len() as u64 > max {
        bail!("too much text on standard input");
    }
    Ok(data)
}

pub fn receive_pin(stdin: bool, token: Option<&str>) -> Result<()> {
    lock::set_asker(ask);
    if let Some(token) = token {
        return lock::supply_payload(&pass::receive(token)?);
    }
    if stdin && !std::io::stdin().is_terminal() {
        return lock::supply_payload(&read_stdin(MAX_INPUT)?);
    }
    Ok(())
}

fn new_pin() -> Result<Hidden> {
    if let Some(pin) = lock::take_new_pin() {
        return Ok(pin);
    }
    if !interactive() {
        bail!("no new PIN was given; run this in a terminal, or pass it on the second line of standard input with --pin-stdin");
    }
    println!("Use at least 6 digits, or a password with at least 8 characters.");
    let first = hidden_prompt("New PIN: ")?;
    if let Some(problem) = lock::pin_problem(&first) {
        bail!("{problem}");
    }
    if *hidden_prompt("New PIN again: ")? != *first {
        bail!("the two PINs are not the same, so nothing was changed");
    }
    Ok(first)
}

pub fn run(home: &Home, cmd: LockCmd) -> Result<i32> {
    match cmd {
        LockCmd::Status { json } => status(home, json)?,
        LockCmd::Set => {
            if lock::enabled(home) {
                bail!("the settings lock is already on; use `dwarpal lock change` for a new PIN");
            }
            home.require_secure_write("Setting the PIN")?;
            lock::set(home, &new_pin()?)?;
            println!("The settings lock is on. Turning protection off or weakening it now needs the PIN.");
            println!("It stops other people who use this PC. It does not stop an administrator, or malware with administrator rights.");
        }
        LockCmd::Change => {
            if !lock::enabled(home) {
                bail!("the settings lock is off; use `dwarpal lock set` to turn it on");
            }
            home.require_secure_write("Changing the PIN")?;
            lock::set(home, &new_pin()?)?;
            println!("The PIN was changed.");
        }
        LockCmd::Off => {
            lock::turn_off(home)?;
            println!("The settings lock is off.");
        }
        LockCmd::Reset => {
            let was = lock::reset(home)?;
            println!(
                "{}",
                if was { "The settings lock was removed, and an alert was recorded." } else { "The lock was not on." }
            );
        }
        LockCmd::Check => println!("The PIN is right."),
    }
    Ok(EXIT_OK)
}

fn status(home: &Home, json: bool) -> Result<()> {
    let state = lock::state(home);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "enabled": state.enabled,
                "since": state.since,
                "protected": home.is_hardened(),
            }))?
        );
        return Ok(());
    }
    println!("Settings lock : {}", if state.enabled { "on" } else { "off" });
    if state.enabled {
        println!("On since      : {}", state.since);
        if !home.is_hardened() {
            println!(
                "Note          : Dwarpal is not installed as a service, so its files can be changed without the PIN."
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::args::Cli;
    use super::*;
    use clap::Parser;

    fn judged(args: &[&str]) -> Review {
        let d = tempfile::tempdir().unwrap();
        let home = Home::resolve(Some(d.path().join("home"))).unwrap();
        let cli = Cli::try_parse_from(std::iter::once("dwarpal").chain(args.iter().copied())).unwrap();
        judge(&home, &cli.command)
    }

    #[test]
    fn weakening_commands_need_the_pin() {
        for args in [
            &["stop"][..],
            &["service", "uninstall"],
            &["protect", "remove", "x"],
            &["protect", "rebaseline"],
            &["quarantine", "restore", "id1"],
            &["watch", "remove", "x"],
            &["dev", "hooks", "uninstall", "--global"],
            &["dev", "project", "remove", "x"],
            &["firewall", "disable"],
            &["web", "disable"],
            &["dns", "guard", "off"],
            &["autostart", "disable"],
            &["tripwire", "remove"],
            &["persistence", "reset-baseline"],
            &["stealer", "disarm"],
            &["scripts", "disconnect"],
            &["traps", "remove"],
            &["keyboard", "trust", "x"],
            &["network", "accept"],
            &["net", "allow", "x"],
            &["net", "unblock", "x"],
            &["runguard", "allow", "x"],
            &["behavior", "allow", "r", "x.exe"],
            &["privacy", "allow", "x.exe"],
            &["remote", "allow", "anydesk"],
            &["pup", "ignore", "x"],
            &["apps", "ignore", "x"],
            &["checkup", "ignore", "uac"],
            &["checkup", "undo", "uac"],
            &["harden", "undo", "--all"],
            &["harden", "exclude", "add", "x"],
            &["db", "import", "--remove"],
            &["lock", "off"],
            &["lock", "change"],
        ] {
            assert_eq!(judged(args), Review::Weaker, "{args:?}");
        }
    }

    #[test]
    fn strengthening_and_reading_never_ask() {
        for args in [
            &["start"][..],
            &["status"],
            &["scan", "x"],
            &["protect", "add", "x"],
            &["quarantine", "delete", "id1"],
            &["firewall", "enable"],
            &["web", "enable"],
            &["dns", "guard", "on"],
            &["dns", "set", "adguard"],
            &["harden", "apply", "--recommended"],
            &["harden", "undo", "--all", "--dry-run"],
            &["service", "install"],
            &["apps", "ignore", "x", "--undo"],
            &["checkup", "fix", "uac"],
            &["checkup"],
            &["panic", "on", "--yes"],
            &["panic", "off"],
            &["net", "block", "x"],
            &["lock", "set"],
            &["lock", "reset"],
            &["lock", "status"],
        ] {
            assert_ne!(judged(args), Review::Weaker, "{args:?}");
        }
        assert_eq!(judged(&["engine"]), Review::System);
    }

    #[test]
    fn exit_codes_tell_a_missing_pin_from_a_wrong_one() {
        let e = anyhow::Error::from(LockError::PinNeeded).context("Changing exclude");
        assert_eq!(exit_code(&e), Some(EXIT_PIN_NEEDED));
        assert_eq!(exit_code(&LockError::Wait { wait: 30 }.into()), Some(EXIT_PIN_REFUSED));
        assert_eq!(exit_code(&anyhow::anyhow!("disk full")), None);
    }

    #[test]
    fn there_is_no_option_that_takes_the_pin_itself() {
        assert!(Cli::try_parse_from(["dwarpal", "--pin", "204817", "stop"]).is_err());
        assert!(Cli::try_parse_from(["dwarpal", "--pin-stdin", "stop"]).unwrap().pin_stdin);
        assert!(Cli::try_parse_from(["dwarpal", "stop", "--pin-stdin"]).unwrap().pin_stdin);
    }
}
