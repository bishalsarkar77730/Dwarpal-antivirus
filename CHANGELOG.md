# Changelog

## [0.4.3] - 2026-12-24

### Changed
- Running the setup on a PC where Dwarpal is already installed now just updates it. The program files are replaced, and settings, the Auth-Key, the database folder and the Run guard allow list are kept. `--reinstall` opens the full setup wizard instead.

### Fixed
- When abuse.ch limits downloads (HTTP 429), Dwarpal no longer shows a raw error:
  - It loads MalwareBazaar's recent list right away and shows a short note.
  - It waits as long as abuse.ch asks (`Retry-After`, or 3 hours if it doesn't say), then fetches the full list automatically.
  - Clicking **Update now** before then doesn't hit the limit again.
  - If the limit hits during a download, Dwarpal waits the requested time and resumes.

## [0.4.2] - 2026-12-24

### Fixed
- **Update now** for the detection database asks for administrator permission when the database folder is protected, instead of failing with "Access is denied".
- The MalwareBazaar hash list (about 235 MB) now downloads in full. abuse.ch closes each connection after about 30 seconds, so the download resumes where it stopped. The ETag check makes sure every piece comes from the same version of the file, and it starts over if the file changed.

## [0.4.1] - 2026-12-23

### Fixed
- Empty terminal windows no longer appear at startup or when opening pages. The engine and app now always hide the console window of the tools they run (`schtasks`, `git`, `cargo`, `go`, `powershell`).
- No more flicker the first time each page is opened. The page now appears once, with its data, instead of showing a loading state and then redrawing.
- Pages scroll again when the window is smaller than the content. Before, long pages were cut off at the bottom of the window.
- The installer's progress bar is thicker, and its percentage is shown in full. Before, it was cut in half.

## [0.4.0] - 2026-12-23

### Added
- **Detection database**: MalwareBazaar SHA-256 hashes (with a free abuse.ch Auth-Key) in a compact on-disk index, and about 2,900 YARA rules from YARA Forge, keeping only permissively licensed rules (boreal engine). Daily updates that skip while gaming, an integrity manifest for every database file, `dwarpal db update|status|location|auth-key`, and a user-chosen storage folder: nothing is downloaded before you pick one. The engine reloads new databases without restarting.
- **Ransomware tripwire**: hidden decoy documents and burst detection of mass encryption; the program responsible is identified, stopped and quarantined, files are restored from the vault, and decoys are put back. `dwarpal tripwire status|place|remove`.
- **Stealer protection**: Windows object-access auditing on browser credential stores, crypto wallets, Telegram and Discord sessions, SSH keys and developer credentials; unknown or unsigned readers are stopped and quarantined, with advice on what to change. `dwarpal stealer status|arm|disarm|targets`.
- **Startup program watch**: Run keys, Startup folders, scheduled tasks, services, Winlogon and debugger hijacks; malicious entries are removed and their programs quarantined. `dwarpal persistence`.
- **USB protection**: automatic low-priority scans of pen drives and USB disks, removal of the shortcut virus and autorun.inf launchers, and restoring folders the worm hid. `dwarpal usb`.
- **Camera and microphone alerts** for unknown or unsigned apps. `dwarpal privacy`.
- **Clipboard guard** for UPI IDs, bank account numbers with IFSC, and BTC, ETH, TRON, LTC, Solana, Monero and IBAN addresses, with checksum validation; swaps are reverted and the program stopped. `dwarpal clipboard`.
- **Security checkup**: 21 Windows settings checked in about a second, with one-click fixes that can be undone. `dwarpal checkup`.
- **Behaviour monitor**: stops ransomware preparation, document and browser exploits starting script tools, encoded PowerShell download cradles, abused Windows tools and fake system processes; pauses new unsigned programs from Downloads, Temp and USB until they are scanned. Games and anti-cheat are never touched. `dwarpal behavior`.
- **Run guard**: npm, python, cargo, go, gradle, dotnet, php, ruby, make, docker compose and other developer tools are paused at start while their project is checked with DevGuard; malicious projects are blocked with an alert naming the file and line. A per-project index of file sizes and times means only changed files are scanned again. New DevGuard rules for code that runs by itself (VS Code folder-open tasks and settings, npm pre-scripts, conftest.py, go:generate, Gradle and Maven exec, composer scripts, Makefile default targets, committed git hooks, risky compose mounts, .env injection), and `dwarpal dev install composer|go`. `dwarpal runguard status|check|allow|forget|log`.
- **Restore points**: daily Windows shadow copies kept by the service, single-file restore, an offer to restore from the last copy before a ransomware incident, and a vault folder that can move to a spare drive. `dwarpal snapshots`.
- **Windows protections**: attack surface reduction rules, Defender cloud protection, block at first sight, PUA blocking, exploit protection, the vulnerable driver blocklist and optional Controlled Folder Access, each undoable and kept on by the service. `dwarpal harden`.
- **App updates**: apps with known exploited security holes and every winget update, updated with one click. `dwarpal apps`.
- **Remote-access scam alert** for AnyDesk, TeamViewer, Quick Assist, Remote Desktop, Chrome Remote Desktop and RustDesk sessions, louder during banking. `dwarpal remote`.
- **Scam link checker** for SMS, WhatsApp and email text, offline, with copied scam links flagged too. `dwarpal link check`.
- **DNS guard**: a local resolver that blocks malware, phishing and look-alike domains for every app, with the real DNS kept as a fallback. Off by default. `dwarpal dns guard`.
- **Deep scan at restart**: restarts the PC into Microsoft Defender Offline to find hidden malware, with the result reported in Activity afterwards. `dwarpal scan --at-restart`.
- **Protection watchdog**: the tray restarts protection if it stops unexpectedly and alerts when Defender real-time or tamper protection is turned off.
- **Extension scan** for Chrome, Edge, Brave, Opera, Vivaldi, Firefox, VS Code, Cursor and Windsurf against known-malicious lists, risky permissions and obfuscated code. `dwarpal extensions`.
- **Adware cleanup**: 56 adware, toolbar, fake-optimizer and hijacker families, removal through the program's own uninstaller, and browser search and home-page reset. `dwarpal pup`.
- **Idle full scan**: weekly, only while you're away, on mains power and with no game running; resumable. `dwarpal idle-scan`.
- **Secret scanning**: a pre-commit hook blocks commits containing API keys, tokens, private keys or passwords. `dwarpal secrets scan|status`.
- **Look-alike package names**: installs and project scans compare names with the most popular npm, PyPI and crates.io packages.
- **Windows service**: protection runs as a LocalSystem service with automatic restart and a hardened DACL that ordinary programs can't stop. `dwarpal service install|uninstall|status`. The tray reports gaming and idle state to the service.
- **Protected data folder**: everything the service trusts lives in `%ProgramData%\Dwarpal`, which only administrators and Windows can change; changing protected settings needs administrator approval (`dwarpal config show|apply`). Privileged writes refuse junctions and symlinks, and validly signed Windows files are never quarantined.
- **App updates** from GitHub Releases, verified by SHA-256 and the publisher's signature, installed in place with `DwarpalSetup.exe --update`.
- **Code signing** in `scripts\package.ps1` (PFX, certificate store, or Microsoft Trusted Signing) and `SHA256SUMS.txt`.
- `scripts\fp-test.ps1`, `docs\TESTING.md` and `docs\RELEASING.md`, and `THIRD_PARTY_DATA.md` with every data source and its licence.

### Changed
- Heuristic-only detections are ignored for programs with a valid digital signature.
- The installer sets up the Windows service instead of a logon task, asks where to store the detection database, and removes the service, decoys and auditing on uninstall.
- The tray shows notifications for the new alert kinds.
- Lighter on games and sign-in. The engine and guardian now run at below-normal priority in background mode, and raise it only while stopping a threat. During a game:
  - Defender second-opinion checks are queued until the game closes.
  - Only programs, scripts and archives are scanned straight away, one at a time.
  - Other new files and archive unpacking wait until afterwards.
- Starting with Windows does almost no work. The browser-extension scan waits 10 minutes and for idle time, and the tray's status check waits 2.5 minutes. Startup CPU dropped from 32 to 1.5 CPU-seconds.
- Idle disk reads dropped from 34 KB/s to 0.1 KB/s:
  - Settings are cached until the file changes.
  - The guardian, vault and decoy checks compare size and timestamps first, with a full hash pass every 6 hours.
- The behaviour monitor uses about 0.03% of one core instead of 1.7%, checks half as often during games, and never opens anti-cheat processes in their normal install folders.
- Memory is bounded: about 36 MB private when idle, down from 48 MB.

## [0.3.0] - 2026-12-23

### Added
- **Desktop app** (`dwarpal-ui.exe`): native Windows app with tray icon, light and dark themes that follow Windows, Mica when transparency effects are on, resizable layout down to small windows, and a single-instance window that opens only once its first screen is ready.
- **Tray**: status icon (normal, paused, alert), notifications for threats and repairs that wait while a game runs, quick scan, pause and resume.
- **Logo and icons** for the app, engine, installer and tray.
- **Installer and uninstaller** (`scripts\package.ps1` builds `dist\DwarpalSetup-0.3.0.exe`): secure defaults (start with Windows, Web Shield, firewall, git clone scanning, Documents self-healing), Settings > Apps entry, silent mode, and a full undo on uninstall.
- **Threat response**: processes running a detected file are stopped before it is quarantined; alerts are typed (threat, suspicious, healed, dev, dns, firewall, web) and carry the quarantine id.
- **Trusted files**: `dwarpal quarantine restore --trust` and "Trust this file" in the app.
- **Web Shield**: `dwarpal web enable|disable|update|status|check`. Hosts-file blocklist of malware and phishing sites from public feeds, refreshed daily; repair of hosts-file redirects of banking, Microsoft, Google, GitHub, npm and antivirus sites; files downloaded from listed sites are quarantined.
- **Browser downloads**: Chrome, Edge, Brave, Opera, Vivaldi and Firefox download folders are watched automatically; partial downloads are skipped; archives are opened and each member is checked.
- **Microsoft Defender second opinion** (`defender_check`, on by default): new programs, scripts and archives are also scanned locally with `MpCmdRun.exe`, off the main thread.
- `DWARPAL_HOME` is honoured by the library, so the app and CLI can share a custom data folder.
- **DNS changer**: `dwarpal dns list|status|set|reset|unlock|test`. Presets for AdGuard (`adguard`, `dns.adguard.com`, `dns.adsguard.com`), AdGuard Family/Unfiltered, Cloudflare (plain, security, family), Google, Quad9 and OpenDNS, or custom addresses. Applies IPv4 and IPv6 servers to every connected Wi-Fi/Ethernet adapter, optional encrypted DNS (`--doh`), and a DNS lock that reverts hijacks while protection runs.
- `dwarpal status` shows the managed DNS.
- DevGuard detects obfuscated JavaScript payloads: javascript-obfuscator string-array rotation loops, string-table push/shift rotation, dense `parseInt(0x..)` arithmetic, heavy `_0x` identifiers, hex-string-to-bytes decoding, and code hidden off-screen after a long run of spaces on a normal-looking line.

### Changed
- OSV package lookups are now off by default; nothing leaves the PC unless you turn them on.
- Real-time scanning includes browser download folders.

## [0.2.0] - 2026-12-23

### Added
- **DevGuard** developer protection:
  - `dwarpal dev scan` for codebases and dependency folders, with supply-chain code rules, lockfile and manifest audits, script-friendly exit codes and `--json` output for CI.
  - `dwarpal dev pull`: scans incoming commits from git objects and merges only if they are safe.
  - `dwarpal dev install` for npm, pnpm, yarn, pip and cargo: installs with scripts disabled, verifies every new package, and only then lets install scripts run; flagged packages are removed and manifests restored.
  - Git hooks (`post-merge`, `post-checkout`, `post-rewrite`) that scan after every pull, merge, rebase and checkout; `--global` installs them into git's template directory for every future clone.
  - Real-time monitoring of developer projects (`dwarpal dev project add`).
  - OSV lookups for `MAL-` advisories with a 24 h cache, a built-in offline blocklist of known malicious packages, and typosquat detection. Package names and versions are sent to api.osv.dev unless `dev.osv_lookup` is `false` or `--offline` is used.
- **Self-healing layered firewall** (Windows): layers 0 Baseline, 1 Hardened and opt-in 2 Lockdown (`firewall.max_layer`). Registry change notifications give zero idle CPU and instant reaction; tampering is repaired and escalates one layer; cooldown steps back down; new inbound allow rules are reported. `dwarpal firewall enable|disable|status|plan|reset` (requires administrator).
- **Performance and gaming**: engine and guardian run in background priority mode; game mode detects full-screen apps and known games (including VALORANT) and defers sweeps and audits; Riot Games and Riot Vanguard folders are excluded by default; `netsh` runs without a console window.
- `dwarpal autostart enable|disable|status`: logon scheduled task with highest privileges and a 30 s delay.
- `dwarpal alerts` to show or clear recent security alerts.
- Integration tests for DevGuard (project scans, lockfile audit, typosquats, git pull flow, hooks).

### Changed
- Default `exclude` now contains `riot games` and `riot vanguard`.
- Source code no longer contains comments.

## [0.1.0] - 2026-12-23

### Added
- Hash, byte-pattern and heuristic (ASCII + UTF-16LE) detection.
- Parallel on-demand scanning with script-friendly exit codes.
- Real-time folder monitoring with automatic quarantine.
- Restorable quarantine with scrambled storage.
- Healing vault: automatic restore of modified, encrypted or deleted protected files.
- Guardian/engine mutual supervision with crash-loop back-off.
- Self-repair of the installed binary from a verified vault backup.
- Rotating file log, CI for Windows, Linux and macOS.
