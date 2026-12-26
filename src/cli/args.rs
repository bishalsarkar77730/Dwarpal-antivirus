use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "dwarpal", version, about = "Dwarpal: a self-healing antivirus written in Rust")]
pub struct Cli {
    #[arg(
        long,
        global = true,
        env = "DWARPAL_HOME",
        value_name = "DIR",
        help = "Data directory (default: %LOCALAPPDATA%\\Dwarpal or ~/.local/share/Dwarpal)"
    )]
    pub home: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        value_name = "DIR",
        help = "Protected folder for settings and state that the Dwarpal service trusts (default: %ProgramData%\\Dwarpal once Dwarpal is installed)"
    )]
    pub secure_root: Option<PathBuf>,

    #[arg(long, global = true, help = "Read the settings PIN from standard input instead of asking for it")]
    pub pin_stdin: bool,

    #[arg(long, global = true, hide = true, value_name = "CODE", conflicts_with = "pin_stdin")]
    pub pin_token: Option<String>,

    #[arg(long, global = true, hide = true)]
    pub lock_check: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(about = "Create the data directory, default config and signature database")]
    Init,
    #[command(about = "Scan files or folders on demand (exit code 2 if threats are found)")]
    Scan {
        #[arg(required_unless_present = "at_restart")]
        paths: Vec<PathBuf>,
        #[arg(long, help = "Quarantine malicious files that are found")]
        quarantine: bool,
        #[arg(
            long,
            conflicts_with_all = ["paths", "quarantine"],
            help = "Restart the PC and let Microsoft Defender scan it before Windows starts, to find hidden malware"
        )]
        at_restart: bool,
        #[arg(long, requires = "at_restart", help = "Confirm the restart without asking")]
        yes: bool,
    },
    #[command(subcommand, about = "Manage self-healing protected folders")]
    Protect(ProtectCmd),
    #[command(about = "Verify every protected file now and restore anything damaged")]
    Heal,
    #[command(subcommand, about = "Inspect, restore or delete quarantined files")]
    Quarantine(QuarantineCmd),
    #[command(subcommand, about = "Manage folders watched in real time")]
    Watch(WatchCmd),
    #[command(
        subcommand,
        about = "Show the settings, or replace them from a file (administrator once Dwarpal is installed)"
    )]
    Config(super::config::ConfigCmd),
    #[command(subcommand, about = "Inspect or extend the signature database")]
    Sig(SigCmd),
    #[command(subcommand, about = "Developer protection: scan code, packages and incoming git commits")]
    Dev(DevCmd),
    #[command(subcommand, about = "Self-healing layered firewall (Windows)")]
    Firewall(FirewallCmd),
    #[command(subcommand, about = "Show which programs use the internet and block the ones you don't trust")]
    Net(super::net::NetCmd),
    #[command(subcommand, about = "Panic button: cut the internet off, and turn it back on")]
    Panic(super::panic::PanicCmd),
    #[command(subcommand, about = "Change your DNS in one command (AdGuard, Cloudflare, Google, Quad9...)")]
    Dns(DnsCmd),
    #[command(subcommand, about = "Web Shield: block malware and phishing websites in every browser")]
    Web(WebCmd),
    #[command(subcommand, about = "Detection database: download hash feeds and YARA rules")]
    Db(super::db::DbCmd),
    #[command(subcommand, about = "Ransomware tripwire: decoy files that stop encryption in its tracks")]
    Tripwire(super::tripwire::TripwireCmd),
    #[command(subcommand, about = "Watch startup entries, scheduled tasks and services for new persistence")]
    Persistence(super::persistence::PersistenceCmd),
    #[command(subcommand, about = "Scan USB drives automatically when they are plugged in")]
    Usb(super::usb::UsbCmd),
    #[command(subcommand, about = "Warn when an unknown keyboard, or a USB stick posing as one, is plugged in")]
    Keyboard(super::keyboard::KeyboardCmd),
    #[command(subcommand, about = "Check the Wi-Fi security, the router and its DNS servers")]
    Network(super::network::NetworkCmd),
    #[command(subcommand, about = "Find API keys, tokens and passwords in code and block commits that contain them")]
    Secrets(super::secrets::SecretsCmd),
    #[command(subcommand, about = "Run protection as a Windows service")]
    Service(super::service::ServiceCmd),
    #[command(
        subcommand,
        about = "Stop password, cookie and token stealers from reading browser and developer secrets"
    )]
    Stealer(super::stealer::StealerCmd),
    #[command(subcommand, about = "Trap passwords: hidden fake logins that give password stealers away")]
    Traps(super::traps::TrapsCmd),
    #[command(subcommand, about = "Security checkup: find and fix weak Windows settings")]
    Checkup(super::checkup::CheckupCmd),
    #[command(subcommand, about = "Camera and microphone alerts for unknown apps")]
    Privacy(super::privacy::PrivacyCmd),
    #[command(subcommand, about = "Clipboard guard: stop UPI ID, bank account and crypto address swaps")]
    Clipboard(super::clipboard::ClipboardCmd),
    #[command(subcommand, about = "Scan browser and VS Code extensions")]
    Extensions(super::extensions::ExtensionsCmd),
    #[command(subcommand, about = "Find and remove adware, toolbars and junk programs")]
    Pup(super::pup::PupCmd),
    #[command(subcommand, about = "Warn when someone controls this PC remotely, especially during banking")]
    Remote(super::remote::RemoteCmd),
    #[command(subcommand, about = "Check a link from an SMS, WhatsApp or email before you open it")]
    Link(super::link::LinkCmd),
    #[command(subcommand, about = "Check an Android app (.apk) before you put it on your phone")]
    Apk(super::apk::ApkCmd),
    #[command(subcommand, about = "Turn on Windows' own hidden protections and keep them on")]
    Harden(super::harden::HardenCmd),
    #[command(subcommand, about = "Restore points for your files that ransomware can't wipe")]
    Snapshots(super::snapshots::SnapshotsCmd),
    #[command(subcommand, about = "Find outdated apps with known security holes and update them")]
    Apps(super::apps::AppsCmd),
    #[command(subcommand, about = "Watch what programs do and stop attack behaviour")]
    Behavior(super::behavior::BehaviorCmd),
    #[command(subcommand, about = "Check PowerShell and other scripts right before Windows runs them")]
    Scripts(super::scripts::ScriptsCmd),
    #[command(
        subcommand,
        name = "runguard",
        about = "Check a project before npm, python, cargo, go and other tools run its code"
    )]
    RunGuard(super::runguard::RunGuardCmd),
    #[command(subcommand, about = "Ask for a PIN before protection is turned off or weakened")]
    Lock(super::lock::LockCmd),
    #[command(subcommand, about = "Check whether a password has appeared in a known data leak")]
    Password(super::password::PasswordCmd),
    #[command(about = "Write a problem report with the last crashes; it is only shown, never sent")]
    Report,
    #[command(about = "Show what Dwarpal did in the last seven days")]
    Weekly {
        #[arg(long, help = "Print the summary as JSON")]
        json: bool,
    },
    #[command(subcommand, about = "Full scan while the PC is idle and plugged in")]
    IdleScan(super::idlescan::IdleScanCmd),
    #[command(subcommand, about = "Start protection automatically at logon")]
    Autostart(AutostartCmd),
    #[command(about = "Show or clear recent security alerts")]
    Alerts {
        #[arg(short = 'n', long, default_value_t = 20, help = "How many recent alerts to show")]
        limit: usize,
        #[arg(long, help = "Delete the alert log")]
        clear: bool,
    },
    #[command(about = "Install the binary into the data directory with a vault backup (enables binary self-repair)")]
    Install,
    #[command(about = "Start protection (guardian + engine)")]
    Start {
        #[arg(long, help = "Run detached instead of in this terminal")]
        background: bool,
    },
    #[command(about = "Stop protection gracefully")]
    Stop,
    #[command(about = "Show the state of protection")]
    Status,
    #[command(hide = true)]
    Engine {
        #[arg(long)]
        supervised: bool,
    },
    #[command(hide = true)]
    Guardian {
        #[arg(long)]
        adopt: Option<u32>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProtectCmd {
    #[command(about = "Snapshot a folder; it will be healed automatically from now on")]
    Add { dir: PathBuf },
    #[command(about = "Stop protecting a folder and drop its snapshot")]
    Remove { dir: PathBuf },
    #[command(about = "List protected folders")]
    List,
    #[command(about = "Accept the current contents of all protected folders as the new known-good state")]
    Rebaseline,
}

#[derive(Debug, Subcommand)]
pub enum QuarantineCmd {
    #[command(about = "List quarantined files")]
    List {
        #[arg(long, help = "Print the list as JSON, with the store each file is in")]
        json: bool,
    },
    #[command(about = "Restore a quarantined file to its original location")]
    Restore {
        id: String,
        #[arg(long, help = "Overwrite a file that now exists at the original location")]
        force: bool,
        #[arg(long, help = "Trust this file so it is never detected again")]
        trust: bool,
    },
    #[command(about = "Write a false alarm report for a quarantined file; it is only shown, never sent")]
    Report { id: String },
    #[command(about = "Permanently delete a quarantined file")]
    Delete { id: String },
}

#[derive(Debug, Subcommand)]
pub enum WatchCmd {
    Add { dir: PathBuf },
    Remove { dir: PathBuf },
    List,
}

#[derive(Debug, Subcommand)]
pub enum SigCmd {
    #[command(about = "Show signature counts")]
    Info,
    #[command(about = "Mark a file's SHA-256 as malicious")]
    AddHash {
        file: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    #[command(about = "Add a text pattern that marks any file containing it as malicious")]
    AddPattern {
        text: String,
        #[arg(long)]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DevCmd {
    #[command(about = "Scan a codebase or file for malicious code and risky dependencies (exit code 2 if critical)")]
    Scan {
        #[arg(default_value = ".", help = "Project directory or single file to scan")]
        path: PathBuf,
        #[arg(long, help = "Quarantine files with critical findings")]
        quarantine: bool,
        #[arg(long, help = "Skip online package intelligence lookups")]
        offline: bool,
        #[arg(long, help = "Print the report as JSON")]
        json: bool,
    },
    #[command(about = "Fetch, scan incoming commits, and merge only if they are safe")]
    Pull {
        #[arg(long, help = "Merge even if critical findings are reported")]
        force: bool,
        #[arg(long, help = "Skip online package intelligence lookups")]
        offline: bool,
    },
    #[command(about = "Download and verify packages before any of their code runs, then install them")]
    Install(InstallArgs),
    #[command(
        subcommand,
        about = "Install or remove git hooks that scan code after every pull, merge and checkout, and block commits that contain secrets"
    )]
    Hooks(HooksCmd),
    #[command(subcommand, about = "Manage the projects Dwarpal watches for developer threats")]
    Project(ProjectCmd),
    #[command(hide = true)]
    HookRun {
        kind: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    #[arg(long, help = "Install even if threats are found")]
    pub force: bool,
    #[arg(long, help = "Skip online package intelligence lookups")]
    pub offline: bool,
    #[arg(long, help = "pip: allow source distributions (their setup.py runs during download)")]
    pub allow_sdist: bool,
    #[arg(value_enum, help = "Package manager to use")]
    pub manager: PackageManager,
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        help = "Arguments passed to the package manager (packages to install)"
    )]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PackageManager {
    Npm,
    Pnpm,
    Yarn,
    Pip,
    Cargo,
    Composer,
    Go,
}

#[derive(Debug, Subcommand)]
pub enum HooksCmd {
    #[command(about = "Install the scanning hooks into a repository, or globally with --global")]
    Install {
        #[arg(default_value = ".", help = "Path inside the git repository")]
        path: PathBuf,
        #[arg(long, help = "Install into git's template directory so every future clone and git init gets them")]
        global: bool,
    },
    #[command(about = "Remove the scanning hooks from a repository, or globally with --global")]
    Uninstall {
        #[arg(default_value = ".", help = "Path inside the git repository")]
        path: PathBuf,
        #[arg(long, help = "Remove the hooks from git's template directory")]
        global: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProjectCmd {
    #[command(about = "Add a project directory (also installs git hooks when it is a repository)")]
    Add {
        dir: PathBuf,
        #[arg(long, help = "Do not install git hooks")]
        no_hooks: bool,
    },
    #[command(about = "Stop watching a project directory")]
    Remove { dir: PathBuf },
    #[command(about = "List watched projects")]
    List,
}

#[derive(Debug, Subcommand)]
pub enum FirewallCmd {
    #[command(about = "Turn on the self-healing firewall (requires administrator)")]
    Enable,
    #[command(about = "Remove every Dwarpal firewall rule and restore the default policy (requires administrator)")]
    Disable,
    #[command(about = "Show the firewall layer, tampering history and drift")]
    Status,
    #[command(about = "Show the netsh commands for a layer without changing anything")]
    Plan {
        #[arg(long, help = "Layer to show (default: the current layer)")]
        layer: Option<u8>,
    },
    #[command(about = "Reset the escalation layer to 0 (Baseline)")]
    Reset,
}

#[derive(Debug, Subcommand)]
pub enum DnsCmd {
    #[command(about = "List the built-in DNS providers")]
    List,
    #[command(about = "Show the DNS each network adapter is using right now")]
    Status,
    #[command(
        about = "Switch DNS to a provider (e.g. adguard) or to your own server addresses (requires administrator)"
    )]
    Set {
        #[arg(
            required = true,
            value_name = "PROVIDER|IP",
            help = "Provider name from `dwarpal dns list` (adguard, dns.adguard.com, cloudflare, google, quad9...) or IP addresses"
        )]
        target: Vec<String>,
        #[arg(
            long,
            short = 'i',
            value_name = "ADAPTER",
            help = "Only change this adapter (name like Wi-Fi, or its number); repeatable"
        )]
        interface: Vec<String>,
        #[arg(long, help = "Also turn on encrypted DNS (DNS over HTTPS) for these servers")]
        doh: bool,
        #[arg(long, help = "Do not revert the DNS if another program changes it")]
        no_lock: bool,
    },
    #[command(about = "Put DNS back to automatic (router / ISP) (requires administrator)")]
    Reset {
        #[arg(long, short = 'i', value_name = "ADAPTER", help = "Only reset this adapter; repeatable")]
        interface: Vec<String>,
    },
    #[command(about = "Stop reverting DNS changes made by other programs, without changing the DNS")]
    Unlock,
    #[command(about = "Measure how fast each DNS provider answers from your connection")]
    Test {
        #[arg(value_name = "PROVIDER|IP", help = "Only test these (default: every provider plus your current DNS)")]
        targets: Vec<String>,
    },
    #[command(subcommand, about = "DNS guard: a local DNS resolver that blocks scam and malware sites for every app")]
    Guard(DnsGuardCmd),
}

#[derive(Debug, Subcommand)]
pub enum DnsGuardCmd {
    #[command(about = "Show whether the DNS guard is on and working")]
    Status {
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
    #[command(
        about = "Turn the DNS guard on: this PC's DNS goes through Dwarpal, with your normal DNS kept as the backup (requires administrator)"
    )]
    On,
    #[command(about = "Turn the DNS guard off and put your previous DNS back (requires administrator)")]
    Off,
    #[command(about = "Check offline whether the DNS guard would block a website, without changing anything")]
    Test {
        #[arg(value_name = "DOMAIN", help = "Website name or link, e.g. example.com")]
        domain: String,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    #[command(about = "Show lookups and blocked sites today")]
    Stats {
        #[arg(long, help = "Print the statistics as JSON")]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum WebCmd {
    #[command(
        about = "Download the blocklists and block dangerous sites through the hosts file (requires administrator)"
    )]
    Enable,
    #[command(about = "Remove Web Shield entries from the hosts file (requires administrator)")]
    Disable,
    #[command(about = "Refresh the blocklists now (requires administrator)")]
    Update,
    #[command(about = "Show Web Shield state and check the hosts file for hijacks")]
    Status,
    #[command(about = "Check whether a website or URL is on the blocklist")]
    Check { site: String },
}

#[derive(Debug, Subcommand)]
pub enum AutostartCmd {
    #[command(about = "Start Dwarpal at logon through a scheduled task (requires administrator)")]
    Enable,
    #[command(about = "Remove the logon scheduled task")]
    Disable,
    #[command(about = "Show whether the logon scheduled task exists")]
    Status,
}
