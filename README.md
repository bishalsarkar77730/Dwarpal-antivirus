# Dwarpal

A self-healing antivirus for Windows, written in Rust. It stops malware, watches what programs do and stops attack behaviour, catches ransomware mid-encryption and puts your files back from its vault or a Windows restore copy, blocks password stealers and clipboard hijackers, cleans infected USB drives, blocks dangerous and look-alike scam websites, warns when someone controls your PC remotely, checks SMS and WhatsApp links, finds apps with known security holes, switches on Windows' hidden protections, protects developers from malicious packages, extensions and leaked secrets, and manages a self-healing firewall. It stays out of the way while you work or play.

Dwarpal collects nothing. There is no account, no server and no telemetry; everything it knows lives in a folder on your PC.

## Install

Build the installer once:

```powershell
.\scripts\package.ps1
```

This produces `dist\DwarpalSetup-<version>.exe`. Run it, confirm the Windows permission prompt, and pick what to switch on. The defaults are the secure choice:

| Setting | Default |
|---|---|
| Start with Windows (protection as a Windows service, tray icon at sign-in) | on |
| Web Shield (blocks malware and phishing sites) | on |
| Self-healing firewall | on |
| Scan every git clone and pull | on when git is installed |
| Self-healing for Documents | on when Documents is under 4 GB |
| AdGuard DNS | off |
| Desktop shortcut | off |
| Detection database folder | the fixed drive with the most free space, preferring a drive other than C: |

The installer copies `dwarpal.exe`, `dwarpal-ui.exe` and `uninstall.exe` to `%ProgramFiles%\Dwarpal`, adds a Start menu entry and an entry in Settings > Apps, and starts protection. `DwarpalSetup.exe --silent` installs with the defaults and logs to `%TEMP%\dwarpal-setup.log`.

To uninstall, use Settings > Apps > Dwarpal. The uninstaller stops protection and undoes everything setup did: the Windows service, firewall rules, Web Shield entries in the hosts file, the DNS lock and DNS guard, git hooks, ransomware decoy files, stealer-protection auditing, the startup entry, the protected data folder and a vault you moved to another drive. You choose whether to keep the detection database. Windows protections you switched on stay on, because they are Windows' own; `dwarpal harden undo --all` puts them back first if you want.

### Updates

The app checks GitHub Releases once a day (switch it off under Protection > Updates). It only asks whether a newer version exists. An update is installed only if its SHA-256 matches the published `SHA256SUMS.txt` and, for signed builds, it is signed by the same publisher; it installs in place with one Windows permission prompt and keeps every setting. The detection database updates itself separately. See [docs/RELEASING.md](docs/RELEASING.md) for publishing a release and signing it.

## The app

`dwarpal-ui.exe` is a native Windows app. Its screens are compiled into the exe and drawn by the WebView2 engine built into Windows; nothing is loaded from the internet. It follows the Windows light or dark theme (or you pick one), uses the Mica material when transparency effects are on, resizes down to small windows, and lives in the system tray.

- **Overview**: protection state, threats stopped, files repaired, and every shield at a glance.
- **Scan**: quick scan of the places malware usually lands (Downloads, Desktop, browser download folders, Temp, Startup), any folder, USB drives, browser and VS Code extensions, adware, and the weekly full scan.
- **Security checkup**: Windows security settings with a score, one-click fixes and undo.
- **Activity**: every detection, repair and blocked change, filterable.
- **Quarantine**: restore or delete isolated files; restore can also mark a file as trusted.
- **Protection**, **Privacy**, **Web & Network**, **Developer**: every shield and setting, with plain explanations, including the behaviour monitor, restore points, Windows protections, startup programs, camera and microphone use, the remote-access alert, the clipboard guard, the link checker, the DNS guard, the detection database and updates.
- **App updates** (under Scan): apps with known security holes and one-click updates.

The tray icon turns red when something needs a look. The window opens only once its first screen is fully drawn. Startup cost is small: protection runs as a Windows service with delayed automatic start, and the tray app waits 15 seconds after sign-in before doing anything.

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
| **Detection** | SHA-256 hash signatures, MalwareBazaar, ThreatFox and URLhaus hashes (need a free abuse.ch Auth-Key), optional VirusShare lists you download yourself (warning only), about 2,900 permissively licensed YARA rules from YARA Forge, byte-pattern signatures (Aho-Corasick, one pass), and weighted heuristics (ransomware commands, process injection, obfuscated PowerShell and JavaScript, credential dumpers, deceptive `.pdf.exe` names) in ASCII and UTF-16LE. Heuristic-only hits on validly signed programs are ignored. You choose the folder the database is stored in, and nothing is downloaded before you do. |
| **Works offline** | Scanning never needs the internet: signatures, YARA rules, the hash list, DevGuard rules, the link checker and the Defender second opinion all run from files on your PC. The internet is only used to download updates. |
| **Deep scan at restart** | One button restarts the PC and lets Microsoft Defender Offline scan it before Windows starts, which finds rootkits and other malware that hides from programs running inside Windows. The result appears in Activity afterwards. |
| **Microsoft Defender second opinion** | New programs, scripts and archives are also checked locally with the Defender engine built into Windows (`MpCmdRun.exe`). Nothing is uploaded. |
| **Real-time protection** | Watches Downloads, browser download folders (Chrome, Edge, Brave, Opera, Vivaldi, Firefox) and any folder you add. Files are scanned once they stop changing; half-finished downloads are skipped. Archives (zip, wheel, tar.gz, crate) are opened and each member is checked. |
| **Web Shield** | Blocks around 18,000 known malware and phishing sites for every browser and app through the hosts file, using public blocklists downloaded to your PC. Files downloaded from a listed site are stopped. If malware redirects banking, Microsoft, Google, GitHub, npm or antivirus sites through the hosts file, Dwarpal removes the redirect. |
| **Quarantine** | Scrambled storage with metadata. Restores are hash-checked. |
| **File self-healing** | Protected folders are snapshotted into a content-addressed vault. Any file that is modified, encrypted, replaced or deleted is restored. The vault can live on a spare drive you choose, locked so ordinary programs can only read it. |
| **Behaviour monitor** | Watches every new program. Ransomware preparing an attack (wiping restore copies, disabling boot repair, deleting backups) is stopped at once; documents, PDFs and browsers starting script tools, encoded PowerShell with download cradles, abused Windows tools (certutil, mshta, regsvr32, rundll32, bitsadmin) and fake system processes are stopped or reported. New unsigned programs from Downloads, Temp or a USB drive are paused, scanned and only then allowed to run. Games and anti-cheat are never touched. Needs the Windows service. |
| **Restore points** | The service takes a daily Windows shadow copy of your drives, keeps the newest seven and restores single files or folders from them. After a ransomware incident, files the vault doesn't hold are offered from the last copy taken before the attack. Turns on System Protection if it's off. |
| **Ransomware tripwire** | Hidden decoy documents in Documents, Desktop and Pictures, plus burst detection of mass encryption. The program responsible is identified with Restart Manager and write counters, stopped and quarantined, and the damaged files are restored from the vault. |
| **Stealer protection** | Browser passwords and cookies, crypto wallets, Telegram and Discord sessions, SSH keys and cloud and package-manager credentials are audited with Windows object-access auditing. An unknown or unsigned program reading them is stopped and you're told exactly what to change. Needs the Windows service. |
| **Startup programs** | Run keys, Startup folders, scheduled tasks, services, Winlogon and debugger hijacks are watched. A malicious new entry is removed and its program quarantined; unknown ones are reported with their signer. |
| **USB protection** | New pen drives and USB disks are scanned at low priority. The shortcut virus, autorun.inf launchers and disguised programs are removed, and the folders the worm hid are made visible again. |
| **Camera and microphone** | A warning when an unknown or unsigned app starts using the camera or microphone. |
| **Clipboard guard** | Catches malware that swaps a copied UPI ID, bank account, IFSC or crypto address, puts your original back and stops the program. Clipboard contents are never stored. |
| **Security checkup** | 21 Windows settings checked in about a second (updates, Secure Boot, BitLocker, Memory integrity, SmartScreen, UAC, Remote Desktop, SMBv1, guest account, firewall, AutoPlay, Defender cloud and PUA protection, attack surface reduction rules, the vulnerable driver blocklist, apps with known security holes and more), each with a one-click fix you can undo. |
| **Windows protections** | Switches on the protections Windows ships but leaves off: attack surface reduction rules (credential theft from LSASS, vulnerable signed drivers, ransomware, script downloads, unsigned programs from USB), Defender cloud protection High, block at first sight, PUA blocking, exploit protection and the vulnerable driver blocklist, with Controlled Folder Access as an option. Each can be undone, and the service switches them back on if something turns them off. |
| **App updates** | Finds installed apps with known exploited security holes (WinRAR, 7-Zip, AnyDesk, Zoom, Reader, Java, VLC, PuTTY and more) and every app winget can update, and updates them with one click. |
| **Remote-access scam alert** | Warns the moment someone connects to your PC with AnyDesk, TeamViewer, Quick Assist, Remote Desktop, Chrome Remote Desktop or RustDesk, and warns loudly if a banking, UPI or payment site is opened during the session. One click disconnects. |
| **Scam link checker** | Paste an SMS, WhatsApp message or email and every link in it is checked offline for bank and brand look-alikes, fake addresses, scam words, shorteners and `.apk` downloads, with plain reasons and what to do. Scam links you copy anywhere are flagged too. |
| **Browser and VS Code extensions** | Installed extensions are checked against known-malicious lists, risky permissions and obfuscated code. Known-bad ones can be removed. |
| **Adware cleanup** | Toolbars, fake optimizers, bundleware and search hijackers are found and removed through their own uninstaller; hijacked browser settings can be reset. |
| **Idle full scan** | A weekly full scan that runs only while you're away, on mains power, with no game running, and pauses the moment you're back. |
| **Process and binary self-healing** | Protection runs as a hardened Windows service that Windows restarts if it stops, and that ordinary programs, even admin accounts without approval, can't stop. Without the service, a guardian and the engine restart each other. The installed binary is checked against a vault copy and repaired. |
| **DevGuard** | Scans codebases, installed packages, every git clone and every pull for supply-chain malware before the code runs, blocks fake look-alike package names, and stops commits that contain API keys or passwords. See [Developer protection](#developer-protection-devguard). |
| **Self-healing firewall** | Manages Windows Firewall in layers, repairs tampering instantly and escalates to a stricter layer when attacked. |
| **DNS guard** | A small resolver on your PC that blocks malware, phishing and look-alike scam domains for every app, with the real DNS kept as a fallback so the internet never breaks. Off by default. |
| **Protection watchdog** | The tray warns and restarts protection if it stops unexpectedly, and raises an alert if Defender's real-time or tamper protection is turned off. |
| **DNS changer** | One click or command switches every adapter to AdGuard, Cloudflare, Google, Quad9, OpenDNS or your own servers, optionally encrypted, and locks it. |
| **Gaming friendly** | Background priority, game mode, Riot folders excluded, no kernel driver, nothing ever touches game processes. |

## How Dwarpal compares to commercial antivirus

Kaspersky, Bitdefender, Quick Heal and Microsoft Defender have kernel drivers that block a file before it runs, emulators and unpackers, and threat databases built from millions of machines. Dwarpal has none of those, so on raw detection of brand-new Windows malware it does not beat them, and it does not claim to.

Where Dwarpal is genuinely stronger:

- **Developers**: it checks packages before their install scripts run, scans every git clone and pull, catches obfuscated supply-chain payloads, blocks look-alike package names, and stops secrets from being committed. Commercial suites mostly don't look at this.
- **Everyday Indian threats**: USB shortcut-virus repair, a clipboard guard for UPI IDs and bank details, remote-access scam alerts during banking, and an offline SMS and WhatsApp link checker.
- **Self-healing**: files, firewall, DNS and hosts-file changes are reverted automatically instead of only reported.
- **Gaming**: no kernel driver, nothing that conflicts with anti-cheat, and game mode that holds back all heavy work.
- **Privacy**: zero data collection. Commercial suites upload samples and telemetry.

Keep Microsoft Defender's real-time protection on next to Dwarpal. They don't conflict, and Dwarpal already uses Defender's engine as a second opinion.

## Command line

The engine is also a full CLI:

```powershell
dwarpal init
dwarpal scan <PATH>... [--quarantine] | --at-restart [--yes]
dwarpal protect add|remove|list|rebaseline
dwarpal heal
dwarpal quarantine list | restore <ID> [--force] [--trust] | delete <ID>
dwarpal watch add|remove|list
dwarpal sig info | add-hash <FILE> | add-pattern <TEXT> --name <NAME>
dwarpal dev scan [PATH] [--quarantine] [--offline] [--json]
dwarpal dev pull [--force] [--offline]
dwarpal dev install <npm|pnpm|yarn|pip|cargo|composer|go> [--force] [--offline] [--allow-sdist] <ARGS>...
dwarpal dev hooks install|uninstall [PATH] [--global]
dwarpal dev project add <DIR> [--no-hooks] | remove <DIR> | list
dwarpal web enable | disable | update | status | check <SITE>
dwarpal firewall enable|disable|status|plan [--layer N]|reset
dwarpal dns list | status | test [PROVIDER|IP]...
dwarpal dns set <PROVIDER|IP>... [-i ADAPTER] [--doh] [--no-lock]
dwarpal dns reset [-i ADAPTER] | unlock
dwarpal db update [--dir D] | status [--verify] | location [--set D] | auth-key [KEY] [--clear]
dwarpal tripwire status | place | remove
dwarpal stealer status | arm | disarm | targets
dwarpal persistence status | list [--new] | check | reset-baseline
dwarpal usb status | scan <DRIVE|PATH> [--dry-run] [--no-repair]
dwarpal privacy status | allow <PATH> | forget <PATH>
dwarpal clipboard status | test <TEXT>
dwarpal checkup [--json] | fix <ID> [--dry-run] | undo <ID> | ignore <ID> | list-ids
dwarpal extensions scan [--offline] | list | remove <ID> | update | status
dwarpal pup scan | remove <ID> | reset-browser <BROWSER> | ignore <ID>
dwarpal idle-scan status | run-now | reset
dwarpal behavior status | rules [--json] | test <COMMAND LINE> | allow <RULE> <IMAGE> | log
dwarpal runguard status | check [PATH] | allow <PATH> | forget <PATH> | log
dwarpal snapshots status | list | create | restore <PATH> [--from ID] [--to DIR] | prune | vault-location [show|set <DIR>|reset]
dwarpal harden status | list | apply <IDS>|--recommended | undo <IDS>|--all | exclude add|remove <PATH>
dwarpal apps status | scan [--json] [--no-winget] | update <ID>|--all-critical | ignore <APP>
dwarpal remote status | test | allow <TOOL> [--hours N] | forget <TOOL>
dwarpal link check <TEXT>... [--json] | status
dwarpal dns guard status | on | off | test <DOMAIN> | stats
dwarpal secrets scan [PATH] [--staged] | status
dwarpal service install | uninstall | status
dwarpal config show | apply <FILE>
dwarpal autostart enable|disable|status
dwarpal alerts [-n N] [--clear]
dwarpal install
dwarpal start [--background] | stop | status
```

Global options: `--home <DIR>` or the `DWARPAL_HOME` environment variable (also honoured by the app), and `--secure-root <DIR>` for the protected folder. The default is `%LOCALAPPDATA%\Dwarpal`. `DWARPAL_DEBUG=1` turns on debug logging. Firewall, DNS, Web Shield, service and autostart changes need administrator rights; commands that need them exit with code `5` without them, and the app asks Windows for permission when needed.

After you intentionally edit files in a protected folder, run `dwarpal protect rebaseline`, or Dwarpal treats your edits as tampering and reverts them.

## Developer protection (DevGuard)

- **`dwarpal dev scan [PATH]`** scans a codebase, including `node_modules`, virtualenvs and vendored code. It combines the malware signatures with supply-chain rules: decoded `eval`, download piped into a shell, reverse shells, Discord and Telegram exfiltration webhooks, credential and wallet theft, miners, risky install scripts, network access in `build.rs` and `setup.py`, executable `.pth` files, and obfuscated JavaScript (string-array rotation, `_0x` identifiers, code hidden after a long run of spaces). It audits every lockfile and manifest it finds. Exit code `2` on critical findings; `--json` for CI.
- **`dwarpal dev pull`** fetches, scans only the incoming changes straight from git objects, and merges only if nothing critical is found.
- **`dwarpal dev install <manager> <args>`** installs with scripts disabled, verifies every new package, and only then lets install scripts run. Flagged packages are removed and manifests restored. pip installs wheels only; cargo fetches without running build scripts; composer installs with `--no-scripts --no-plugins` and runs them only after the new packages pass; go downloads modules and checks the new ones in the module cache (Go runs no package code while downloading).
- **Git hooks** scan after every pull, merge, rebase and checkout, and scan a fresh clone in full. `--global` (the "Scan every git clone and pull" switch in the app) puts them in git's template directory, so every future clone with git, GitHub Desktop or `gh` is covered.
- **Secret scanning**: a pre-commit hook (installed with the other hooks) blocks commits that contain API keys, tokens, private keys or passwords for 26 kinds of secret, including AWS, GitHub, OpenAI, Anthropic, Stripe and npm. Secrets are shown masked. Allow a false alarm with `dwarpal:allow-secret` on the line or in `.dwarpal-secrets-allow`, or commit with `--no-verify`. `dwarpal secrets scan [PATH] [--staged]` runs the same check by hand.
- **Run guard**: before npm, npx, pnpm, yarn, bun, deno, node, python, pip, uv, poetry, pytest, cargo, go, java, gradle, mvn, dotnet, msbuild, php, composer, ruby, bundle, rake, make, cmake or `docker compose` runs a project's code, the process is paused, the project (nearest `.git` or manifest) is checked, and it is stopped if the project has malicious code, such as obfuscated JavaScript hidden after a long run of spaces at the end of a normal file. The first run in a project checks it once in full; after that only files whose size or time changed are scanned, so a clean, known project starts with no noticeable delay. The pause never lasts longer than `runguard.timeout_ms`; a check that takes longer keeps going and stops the program if it finds something critical. It also checks the spots that run code by themselves: VS Code `folderOpen` tasks and settings, `predev`/`prestart`/`prepare` scripts, `conftest.py` and `sitecustomize.py`, `go:generate` and `init()`, Gradle and Maven exec, composer scripts, the default Makefile target, committed git hooks, compose files that mount your home folder or the Docker socket, and `.env` code injection. `dwarpal runguard allow <PATH>` allows a project or one file as it is now, without administrator rights. Needs the behaviour monitor; games and anti-cheat are never touched, and the work runs at background priority with two threads while you play.
- **Look-alike package names**: `dev install` and every project scan compare names with the top 10,000 npm, 8,000 PyPI and 1,000 crates.io packages, so `reqeusts` is blocked with "Did you mean `requests`?".
- **Package intelligence**: a built-in offline blocklist and optional [OSV](https://osv.dev) lookups.

**Privacy note on OSV:** OSV lookups are **off by default**. When you turn them on, only package names and versions (like `lodash 4.17.21`) are sent to Google's free OSV database to ask whether they are known malware. No code, files, paths or personal data ever leave your PC.

## Firewall layers

| Layer | Name | Effect |
|---|---|---|
| 0 | **Baseline** | Firewall on for every profile, default inbound block, risky inbound ports blocked, outbound blocked for download tools malware abuses (`certutil`, `mshta`, `bitsadmin` and others). |
| 1 | **Hardened** | Blocks all unsolicited inbound connections, plus outbound PowerShell, `rundll32` and .NET build tools. |
| 2 | **Lockdown** | Only approved programs may connect. Opt-in through `firewall.max_layer`. |

Tampering is repaired the moment it happens and raises the layer by one; after a quiet period it steps back down. Riot Games, VALORANT and Vanguard are always allowed.

## Configuration (`config.json`)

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
| `detection.hashes` / `detection.yara` | `true` / `true` | abuse.ch hashes and YARA rules |
| `detection.virusshare` | `false` | Warn about files found in the VirusShare lists you added with `dwarpal db import <folder>` |
| `detection.abuse_ch_auth_key` | empty | Your free abuse.ch Auth-Key for MalwareBazaar, ThreatFox and URLhaus |
| `detection.data_dir` | chosen at install | Where the detection database is stored |
| `tripwire.enabled` / `tripwire.kill` | `true` / `true` | Ransomware decoys and stopping the program responsible |
| `stealer.enabled` / `stealer.trusted_paths` | `true` / `[]` | Stealer protection and programs allowed to read protected files |
| `persistence.enabled` / `persistence.allow` | `true` / `[]` | Startup watch and entries never reported |
| `usb.enabled` / `usb.repair` | `true` / `true` | USB scanning and shortcut-virus repair |
| `privacy.enabled` / `privacy.alert_on` | `true` / `"unknown"` | Camera and microphone alerts |
| `clipboard.enabled` / `clipboard.kill` | `true` / `true` | Clipboard guard |
| `extensions.enabled` / `extensions.ignore` | `true` / `[]` | Weekly extension scan |
| `pup.enabled` / `pup.ignore` | `true` / `[]` | Adware checks |
| `idle_scan.enabled` / `idle_scan.interval_days` | `true` / `7` | Weekly idle full scan |
| `secrets.enabled` / `secrets.block_commits` | `true` / `true` | Secret scanning in commits |
| `typosquat.enabled` / `typosquat.allow` | `true` / `[]` | Look-alike package names |
| `checkup.ignore` | `[]` | Checkup items you chose to ignore |
| `behavior.enabled` / `behavior.launch_guard` | `true` / `true` | Behaviour monitor and pausing new unsigned programs until scanned |
| `runguard.enabled` / `runguard.timeout_ms` | `true` / `5000` | Run guard and the longest a developer tool is paused while its project is checked |
| `runguard.quarantine_files` / `runguard.extra_tools` / `runguard.ignore_dirs` | `false` / `[]` / `[]` | Quarantine the offending source file (off: block and alert), more tool names to guard, folder names the changed-file check skips |
| `snapshots.enabled` / `snapshots.keep` | `true` / `7` | Daily restore points and how many to keep |
| `snapshots.vault_dir` | empty | Vault folder on another drive |
| `winsec.enabled` | `true` | Keep the Windows protections you chose switched on |
| `apps.enabled` / `apps.ignore` | `true` / `[]` | Outdated and vulnerable app check |
| `remote.enabled` | `true` | Remote-access scam alert |
| `links.check_clipboard` | `true` | Flag scam links you copy |
| `dns_guard.enabled` | `false` | Local DNS guard |

Every section has more keys; `dwarpal config show --json` prints the full settings.

## Data directory

When the Windows service is installed, everything the service trusts lives in a folder only administrators and Windows can change. Your user folder keeps what the app and you write day to day.

```
%ProgramData%\Dwarpal\      Administrators and SYSTEM: full control, Users: read
├── config.json  signatures.json  hardened.json  migrated.json
├── db-manifest.json  db\                     Detection database (unless you picked another drive)
├── vault\objects\  vault\manifest.json       Known-good copies of protected files
├── quarantine\                               Files the service isolated
├── tripwire-state.json  tripwire\  stealer-arm.json  checkup-undo.json
├── persistence-state.json  pup-backups\  firewall-state.json  usb-state.json
└── web-blocklist.txt  web-state.json  extensions-cache.json

%LOCALAPPDATA%\Dwarpal\
├── alerts.jsonl  logs\dwarpal.log  heartbeats  ui-state.json
├── privacy.json  clipboard.json  pup-state.json  osv-cache.json
├── runguard-index.json  runguard-allow.json  runguard-log.jsonl   Run guard file index, allowances, blocks
├── quarantine-user\                          Files isolated without administrator rights
├── vault\self\                              Dwarpal's own backup copy
├── git-template\hooks\                      Global git hooks
└── webview\                                  The app's local WebView2 profile
```

Without the service, everything stays in `%LOCALAPPDATA%\Dwarpal`. Changing protected settings needs administrator rights: `dwarpal config apply <file>` replaces the settings from a JSON file, `dwarpal config show --json` prints them with the folder in use, and commands that need rights exit with code `5` when they don't have them. `--secure-root <DIR>` points the CLI at the protected folder; the service command line carries it. On the first protected start, settings, vault and state move over from the user folder; earlier quarantined files stay in the user store and are listed alongside the protected ones.

## Project layout

```
src/                 Engine library and CLI (crate `dwarpal`)
├── cli/             Argument definitions and command handlers
├── detection/       Signatures, scanner, hash database, YARA, feeds, Defender second opinion
├── protection/      Quarantine, vault, tripwire, behaviour monitor, restore points, stealer, persistence, USB, privacy, clipboard, extensions, adware, remote-access alert, idle scan
├── devguard/        Code rules, lockfile audits, installs, git hooks, secrets, look-alike names, archives
├── web/             Web Shield: blocklists, hosts file, download origin, scam link checker
├── firewall/        Self-healing layered firewall
├── dns/             DNS changer, lock and local DNS guard
├── platform/        Processes, service, security checkup, Windows protections, app updates, safe paths, autostart, browsers, game mode, registry
└── runtime/         Real-time engine, service mode and guardian
ui/                  Desktop app and tray (crate `dwarpal-ui`)
├── src/shell.rs     Native window, WebView2 surface, theme, resizing
├── src/win.rs       Win32 helpers
├── src/app/         Tray, alert monitor, commands
└── assets/          Logo, icons and the app's screens
installer/           Installer and uninstaller (crate `dwarpal-setup`)
scripts/package.ps1  Builds and signs dist\DwarpalSetup-<version>.exe and SHA256SUMS.txt
scripts/fp-test.ps1  Read-only false-positive scan of clean folders
docs/                Releasing and testing guides
tools/icongen/       Regenerates the logo and icons
tests/               Integration tests
```

## Testing

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

`scripts/fp-test.ps1` scans clean folders such as System32 and Program Files read-only and lists anything flagged. Measuring the real detection rate needs real malware, which must only ever be done in an isolated virtual machine; [docs/TESTING.md](docs/TESTING.md) describes the procedure.

The built-in `Dwarpal.SelfTest` signature matches a harmless marker (the words DWARPAL, SELFTEST, MALWARE and SIGNATURE joined by hyphens), and the EICAR test string is detected too. Test samples are assembled at runtime, so the repository never trips a scanner.

## Limitations

- **No kernel driver.** Dwarpal reacts within about a second of a file landing; it cannot block a file before it is written. An administrator who deliberately rewrites the service's permissions can stop it.
- **Stealer protection reacts after a file is opened.** The data may already be copied; Dwarpal stops the program and tells you what to change. Stealers injected into the real browser are not seen.
- **The ransomware tripwire acts after the first files are touched.** They are restored from the vault, so only protected folders come back.
- **The firewall is a policy manager**, not a packet filter. Escalation makes tampering noisy and costly, not impossible.
- **Web Shield works by domain.** It does not inspect pages, and blocklists always trail brand-new phishing sites by hours.
- **DevGuard is a strong filter, not a proof.** Git hooks run after git updates the working tree; use `dwarpal dev pull` to check incoming commits first.
- **The vault and restore points are not backups.** Put the vault on a second drive and keep a real offline backup too.
- **The behaviour monitor sees a process a moment after it starts.** It uses Windows event tracing, not a driver, so a fast program can run for a few milliseconds before it is paused.
- **The DNS guard and Windows protections change system settings.** Both can be undone, and the DNS guard is off until you switch it on.
- **Remote-session detection is best effort.** Zoom, Meet and WhatsApp screen sharing are not covered.

## License

MIT
