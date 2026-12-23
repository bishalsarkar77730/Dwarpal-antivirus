# Dwarpal

A self-healing antivirus for Windows, written in Rust. It stops malware, repairs files that ransomware or anything else damages, keeps itself running when attacked, blocks dangerous websites, protects developers from malicious packages and git clones, and manages a self-healing firewall. It stays out of the way while you work or play.

Dwarpal collects nothing. There is no account, no server and no telemetry; everything it knows lives in a folder on your PC.

## Install

Build the installer once:

```powershell
.\scripts\package.ps1
```

This produces `dist\DwarpalSetup-<version>.exe`. Run it, confirm the Windows permission prompt, and pick what to switch on. The defaults are the secure choice:

| Setting | Default |
|---|---|
| Start with Windows (tray icon and background protection) | on |
| Web Shield (blocks malware and phishing sites) | on |
| Self-healing firewall | on |
| Scan every git clone and pull | on when git is installed |
| Self-healing for Documents | on when Documents is under 4 GB |
| AdGuard DNS | off |
| Desktop shortcut | off |

The installer copies `dwarpal.exe`, `dwarpal-ui.exe` and `uninstall.exe` to `%ProgramFiles%\Dwarpal`, adds a Start menu entry and an entry in Settings > Apps, and starts protection. `DwarpalSetup.exe --silent` installs with the defaults and logs to `%TEMP%\dwarpal-setup.log`.

To uninstall, use Settings > Apps > Dwarpal. The uninstaller stops protection and undoes everything setup did: firewall rules, Web Shield entries in the hosts file, the DNS lock, git hooks, the scheduled task and the startup entry. You choose whether to keep your settings and quarantined files.

## The app

`dwarpal-ui.exe` is a native Windows app. Its screens are compiled into the exe and drawn by the WebView2 engine built into Windows; nothing is loaded from the internet. It follows the Windows light or dark theme (or you pick one), uses the Mica material when transparency effects are on, resizes down to small windows, and lives in the system tray.

- **Overview**: protection state, threats stopped, files repaired, and every shield at a glance.
- **Scan**: quick scan of the places malware usually lands (Downloads, Desktop, browser download folders, Temp, Startup), or any folder or USB drive.
- **Quarantine**: restore or delete isolated files; restore can also mark a file as trusted.
- **Activity**: every detection, repair and blocked change, filterable.
- **Protection**, **Web & Network**, **Developer**: every setting, with plain explanations.

The tray icon turns red when something needs a look. Startup cost is small: the tray app starts with Windows and waits 15 seconds before doing anything, and the engine starts 30 seconds after sign-in at background priority.

## What happens when a threat is found

1. Any running process started from the file is stopped.
2. The file is moved to quarantine, scrambled so it can't run.
3. A Windows notification tells you what was found and where it came from (for example "downloaded from example-site.com"). While you're in a full-screen game, notifications wait until you're done.
4. The tray icon turns red until you've looked at it in **Activity**.
5. If it was a false alarm, restore it from **Quarantine** and tick "Trust this file" so Dwarpal leaves that exact file alone.

Damaged protected files are restored automatically, and DNS, hosts-file and firewall tampering is undone the moment it happens.

## Features

| Area | What it does |
|---|---|
| **Detection** | SHA-256 hash signatures, byte-pattern signatures (Aho-Corasick, one pass), and weighted heuristics (ransomware commands, process injection, obfuscated PowerShell and JavaScript, credential dumpers, deceptive `.pdf.exe` names) in ASCII and UTF-16LE. |
| **Microsoft Defender second opinion** | New programs, scripts and archives are also checked locally with the Defender engine built into Windows (`MpCmdRun.exe`). Nothing is uploaded. |
| **Real-time protection** | Watches Downloads, browser download folders (Chrome, Edge, Brave, Opera, Vivaldi, Firefox) and any folder you add. Files are scanned once they stop changing; half-finished downloads are skipped. Archives (zip, wheel, tar.gz, crate) are opened and each member is checked. |
| **Web Shield** | Blocks around 18,000 known malware and phishing sites for every browser and app through the hosts file, using public blocklists downloaded to your PC. Files downloaded from a listed site are stopped. If malware redirects banking, Microsoft, Google, GitHub, npm or antivirus sites through the hosts file, Dwarpal removes the redirect. |
| **Quarantine** | Scrambled storage with metadata. Restores are hash-checked. |
| **File self-healing** | Protected folders are snapshotted into a content-addressed vault. Any file that is modified, encrypted, replaced or deleted is restored. |
| **Process and binary self-healing** | A guardian and the engine restart each other, with crash-loop back-off. The installed binary is checked against a vault copy and repaired. |
| **DevGuard** | Scans codebases, installed packages, every git clone and every pull for supply-chain malware before the code runs. See [Developer protection](#developer-protection-devguard). |
| **Self-healing firewall** | Manages Windows Firewall in layers, repairs tampering instantly and escalates to a stricter layer when attacked. |
| **DNS changer** | One click or command switches every adapter to AdGuard, Cloudflare, Google, Quad9, OpenDNS or your own servers, optionally encrypted, and locks it. |
| **Gaming friendly** | Background priority, game mode, Riot folders excluded, no kernel driver, nothing ever touches game processes. |

## How Dwarpal compares to commercial antivirus

Kaspersky, Bitdefender, Quick Heal and Microsoft Defender have kernel drivers that block a file before it runs, emulators and unpackers, and threat databases built from millions of machines. Dwarpal has none of those, so on raw detection of brand-new Windows malware it does not beat them, and it does not claim to.

Where Dwarpal is genuinely stronger:

- **Developers**: it checks packages before their install scripts run, scans every git clone and pull, and catches obfuscated supply-chain payloads. Commercial suites mostly don't look at this.
- **Self-healing**: files, firewall, DNS and hosts-file changes are reverted automatically instead of only reported.
- **Gaming**: no kernel driver, nothing that conflicts with anti-cheat, and game mode that holds back all heavy work.
- **Privacy**: zero data collection. Commercial suites upload samples and telemetry.

Keep Microsoft Defender's real-time protection on next to Dwarpal. They don't conflict, and Dwarpal already uses Defender's engine as a second opinion.

## Command line

The engine is also a full CLI:

```powershell
dwarpal init
dwarpal scan <PATH>... [--quarantine]
dwarpal protect add|remove|list|rebaseline
dwarpal heal
dwarpal quarantine list | restore <ID> [--force] [--trust] | delete <ID>
dwarpal watch add|remove|list
dwarpal sig info | add-hash <FILE> | add-pattern <TEXT> --name <NAME>
dwarpal dev scan [PATH] [--quarantine] [--offline] [--json]
dwarpal dev pull [--force] [--offline]
dwarpal dev install <npm|pnpm|yarn|pip|cargo> [--force] [--offline] [--allow-sdist] <ARGS>...
dwarpal dev hooks install|uninstall [PATH] [--global]
dwarpal dev project add <DIR> [--no-hooks] | remove <DIR> | list
dwarpal web enable | disable | update | status | check <SITE>
dwarpal firewall enable|disable|status|plan [--layer N]|reset
dwarpal dns list | status | test [PROVIDER|IP]...
dwarpal dns set <PROVIDER|IP>... [-i ADAPTER] [--doh] [--no-lock]
dwarpal dns reset [-i ADAPTER] | unlock
dwarpal autostart enable|disable|status
dwarpal alerts [-n N] [--clear]
dwarpal install
dwarpal start [--background] | stop | status
```

Global option: `--home <DIR>` or the `DWARPAL_HOME` environment variable (also honoured by the app). The default is `%LOCALAPPDATA%\Dwarpal`. `DWARPAL_DEBUG=1` turns on debug logging. Firewall, DNS, Web Shield and autostart changes need administrator rights; the app asks Windows for permission when needed.

After you intentionally edit files in a protected folder, run `dwarpal protect rebaseline`, or Dwarpal treats your edits as tampering and reverts them.

## Developer protection (DevGuard)

- **`dwarpal dev scan [PATH]`** scans a codebase, including `node_modules`, virtualenvs and vendored code. It combines the malware signatures with supply-chain rules: decoded `eval`, download piped into a shell, reverse shells, Discord and Telegram exfiltration webhooks, credential and wallet theft, miners, risky install scripts, network access in `build.rs` and `setup.py`, executable `.pth` files, and obfuscated JavaScript (string-array rotation, `_0x` identifiers, code hidden after a long run of spaces). It audits every lockfile and manifest it finds. Exit code `2` on critical findings; `--json` for CI.
- **`dwarpal dev pull`** fetches, scans only the incoming changes straight from git objects, and merges only if nothing critical is found.
- **`dwarpal dev install <manager> <args>`** installs with scripts disabled, verifies every new package, and only then lets install scripts run. Flagged packages are removed and manifests restored. pip installs wheels only; cargo fetches without running build scripts.
- **Git hooks** scan after every pull, merge, rebase and checkout, and scan a fresh clone in full. `--global` (the "Scan every git clone and pull" switch in the app) puts them in git's template directory, so every future clone with git, GitHub Desktop or `gh` is covered.
- **Package intelligence**: a built-in offline blocklist, typosquat detection, and optional [OSV](https://osv.dev) lookups.

**Privacy note on OSV:** OSV lookups are **off by default**. When you turn them on, only package names and versions (like `lodash 4.17.21`) are sent to Google's free OSV database to ask whether they are known malware. No code, files, paths or personal data ever leave your PC.

## Firewall layers

| Layer | Name | Effect |
|---|---|---|
| 0 | **Baseline** | Firewall on for every profile, default inbound block, risky inbound ports blocked, outbound blocked for download tools malware abuses (`certutil`, `mshta`, `bitsadmin` and others). |
| 1 | **Hardened** | Blocks all unsolicited inbound connections, plus outbound PowerShell, `rundll32` and .NET build tools. |
| 2 | **Lockdown** | Only approved programs may connect. Opt-in through `firewall.max_layer`. |

Tampering is repaired the moment it happens and raises the layer by one; after a quiet period it steps back down. Riot Games, VALORANT and Vanguard are always allowed.

## Configuration (`<home>/config.json`)

| Key | Default | Meaning |
|---|---|---|
| `watch_paths` | Downloads | Folders scanned in real time |
| `auto_quarantine` | `true` | Stop and quarantine threats automatically |
| `defender_check` | `true` | Second opinion from Microsoft Defender for new risky files |
| `trusted` | `[]` | SHA-256 hashes of files you restored and trust |
| `heuristic_threshold` | `60` | Score at which a file is suspicious |
| `exclude` | `["riot games", "riot vanguard"]` | Path substrings to skip |
| `web.enabled` | `false` | Web Shield (turned on by the installer by default) |
| `web.update_hours` | `24` | How often the blocklists are refreshed |
| `web.allow` | `[]` | Sites you never want blocked |
| `web.repair_hosts` | `true` | Remove hosts-file redirects of important sites |
| `web.watch_browser_downloads` | `true` | Scan browser download folders |
| `web.block_downloads_from_listed_sites` | `true` | Quarantine files downloaded from listed sites |
| `dev.projects` | `[]` | Projects watched in real time |
| `dev.osv_lookup` | `false` | Ask OSV about package versions |
| `firewall.enabled` / `firewall.max_layer` | `false` / `1` | Firewall management and highest layer |
| `dns.locked` | `false` | Revert DNS changes made by other programs |
| `performance.background_priority` | `true` | Run at background priority |
| `performance.game_mode` | `true` | Hold heavy work while a game runs |

## Data directory

```
%LOCALAPPDATA%\Dwarpal\
├── config.json  signatures.json  ui-state.json
├── alerts.jsonl           Recent alerts
├── web-blocklist.txt      Downloaded Web Shield list
├── web-state.json         Last update, site count, redirects removed
├── firewall-state.json    Current layer and tampering history
├── osv-cache.json         Cached OSV answers (only if OSV is on)
├── git-template/hooks/    Global git hooks
├── vault/                 Known-good copies of protected files and of Dwarpal itself
├── quarantine/            Isolated files
├── webview/               The app's local WebView2 profile
└── logs/dwarpal.log
```

## Project layout

```
src/                 Engine library and CLI (crate `dwarpal`)
├── cli/             Argument definitions and command handlers
├── detection/       Signatures, scanner, Microsoft Defender second opinion
├── protection/      Quarantine and the healing vault
├── devguard/        Code rules, lockfile audits, installs, git hooks, archives
├── web/             Web Shield: blocklists, hosts file, download origin
├── firewall/        Self-healing layered firewall
├── dns/             DNS changer and lock
├── platform/        Processes, autostart, browsers, game mode, registry
└── runtime/         Real-time engine and guardian
ui/                  Desktop app and tray (crate `dwarpal-ui`)
├── src/shell.rs     Native window, WebView2 surface, theme, resizing
├── src/win.rs       Win32 helpers
├── src/app/         Tray, alert monitor, commands
└── assets/          Logo, icons and the app's screens
installer/           Installer and uninstaller (crate `dwarpal-setup`)
scripts/package.ps1  Builds dist\DwarpalSetup-<version>.exe
tools/icongen/       Regenerates the logo and icons
tests/               Integration tests
```

## Testing

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

The built-in `Dwarpal.SelfTest` signature matches a harmless marker (the words DWARPAL, SELFTEST, MALWARE and SIGNATURE joined by hyphens), and the EICAR test string is detected too. Test samples are assembled at runtime, so the repository never trips a scanner.

## Limitations

- **No kernel driver.** Dwarpal reacts within about a second of a file landing; it cannot block a file before it is written. An attacker with administrator rights can stop it.
- **The firewall is a policy manager**, not a packet filter. Escalation makes tampering noisy and costly, not impossible.
- **Web Shield works by domain.** It does not inspect pages, and blocklists always trail brand-new phishing sites by hours.
- **DevGuard is a strong filter, not a proof.** Git hooks run after git updates the working tree; use `dwarpal dev pull` to check incoming commits first.
- **The vault is on the same disk.** It complements real backups but doesn't replace them.

## License

MIT
