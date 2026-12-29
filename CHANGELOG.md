# Changelog

## [Unreleased]

### Fixed
- Dwarpal recognises its own files when Windows gives their path in the short form (like `RUNNER~1`). Before, it could scan its own database or logs through such a path.

## [0.6.5] - 2026-12-29

### Fixed
- **Dwarpal no longer quarantines its own rule file.** A full scan could move `rules.yar` from the detection database to quarantine, which switched the YARA rules off. The database files are now never scanned or quarantined, and a missing one is downloaded again within the hour.
- The EICAR test text inside a bigger file, such as a test in your own code, is no longer a threat. The real test file (up to 128 bytes) is still caught.
- A Windows program with a valid Microsoft signature is no longer reported when a hash list wrongly contains it.
- A data file that cannot run by itself (`.pb`, `.dat`, `.db`, `.log` and similar) and is only known from a hash list now gives a warning and is not quarantined.
- Programs that ship inside the browser's own folder and are signed by its maker, like Edge's `platform_experiences_helper.exe`, no longer give a "read your saved passwords" alert.
- Scheduled tasks of Windows itself that run through a signed Windows library, like the SoftLanding tasks, no longer give "New startup program" alerts.

### Security
- Programs and scripts inside Dwarpal's own data folder are now scanned. Before, nothing in that folder was checked, and any program can write there.
- A startup entry counts as Dwarpal's own only if the file really is a Dwarpal program. A file that is just named like one is checked like any other.
- A scheduled task whose handler was redirected in the user's registry (a known way to hijack Windows tasks) now gives a warning.
- A program that is only named like a trusted one (`explorer.exe`, an antivirus, a backup tool) and sits outside the protected folders may read saved passwords only if its real maker signed it. Any other signature is no longer enough.
- A program named like an anti-cheat program is left alone only if its file has a valid signature.
- A program in Downloads, Temp or the desktop no longer counts as a game because of its name or folder name, so the internet watch and the behaviour monitor see it.
- Scripts stored in Dwarpal's data folder are checked like scripts anywhere else.
- An exclusion written as a name (like the built-in `riot games`) no longer hides a folder of that name in Downloads, Temp or the desktop. Elsewhere it hides a program only if the program has a valid signature. An exclusion written as a full path works as before.
- A program bigger than the scan size limit is no longer skipped: its first 16 MB are checked. Before, making a harmful program very big was enough to get it past the scan.

## [0.6.4] - 2026-12-26

### Added
- **Report false alarm** in Quarantine: writes a short report with the detection name and the file's fingerprint, without the file, its name or yours. Nothing is sent. You can copy it and post it on GitHub yourself. In a terminal: `dwarpal quarantine report <ID>`.
- **Report a problem** in Settings, and `dwarpal report`: the same for crashes and other problems.
- **Crash log**: when a part of Dwarpal crashes, the reason is written to `logs\crashes.jsonl` in the data folder. It stays on your PC.
- **New detection data is tested before it is used**: new YARA rules and file fingerprints are first checked against normal Windows programs, browsers and developer tools on your PC. The few that flag one are left out. If many do, the update is refused and the old data stays.

### Fixed
- USB drives with the Windows installer are no longer treated as infected when their `autorun.inf` has a part for each processor type.
- A USB drive whose `autorun.inf` starts a program with a valid signature from its maker now gives a warning, and nothing on it is removed. Unsigned programs, hidden ones and ones that load another file from the drive are still removed.
- All start commands in an `autorun.inf` are checked, not only the first one.

## [0.6.3] - 2026-12-26

### Added
- The code checks now find decoded text that is passed to a program through `ProcessStartInfo.Arguments` in C#, F# and VB.
- Run guard also recognises Python folders that only have a `requirements.txt`, a `Pipfile` or a `manage.py`.

### Changed
- Release programs no longer contain the user folder of the PC that built them. Packaging stops if one is found.

### Fixed
- Code that only names the folders of saved passwords, crypto wallets and keys now gives a warning and is no longer quarantined. Security tools have to name them, and cloning Dwarpal's own code put six of its files in quarantine. Code that also uses the network, starts programs or hides what it does is still blocked.
- `dwarpal runguard status` no longer lists projects whose folder was deleted. Projects on an unplugged drive stay in the list.

## [0.6.2] - 2026-12-24

### Added
- **Start over** for a paused full scan. The Scan page now says where the scan stopped and lets you continue or scan everything again from the beginning. New option: `dwarpal idle-scan run-now --fresh`.
- **Hidden code in more languages**: the code checks now find encoded or downloaded text that is run as code in PHP, Ruby, Java, Kotlin, Groovy, Scala, C#, F#, VB, Go, Dart, Vue, Svelte, Astro, HTML and EJS files, and when it is done in several steps in Python and JavaScript. PHP web shells are found too.

### Changed
- **Run guard reacts faster and stops everything**: when it finds bad code in a project, it now also stops every program that code had started, and programs started in the same project wait until the check is done. This fixes `npm run dev` and `npm start` leaving the bad program running. While a game runs, it keeps the slower, lighter pace.
- Run guard alerts now say how long the code had been running and what else was stopped.
- Run guard also covers Dart, Flutter, Perl, Lua, tsx, ts-node and nodemon.
- The number of checked files in a full scan updates about every second instead of every 30 seconds.

### Fixed
- A program that got the process number of an older, closed one is no longer mistaken for it.
- The app and the background service can no longer overwrite each other's full scan progress.
- Batch files that only take the drive letter from a folder path are no longer called a threat. This had quarantined harmless ASUS setup scripts.
- Rules their own authors mark as less certain now give a warning ("Looks a bit like ...") and no longer quarantine a file by themselves.
- Libraries made by Rust and C builds (`.rmeta`, `.rlib`, `.lib`, `.a`, `.pdb`) are no longer called suspicious just because they list Windows function names.

## [0.6.1] - 2026-12-24

### Fixed
- Starting a scan no longer shows "dwarpal.exe - Application Error (0xc0000142)". The Wi-Fi check added in 0.6.0 made the locked-down scan process load Windows' screen libraries, which it isn't allowed to use. It started with a weaker lock in the app and not at all in the background service, where files were checked inside Dwarpal itself.
- The background service no longer thinks a game is always running. It was holding back repair sweeps, Defender second checks, deep archive checks, internet use by app and automatic full scans. Real games and full-screen apps still pause them.
- Dwarpal now tells you when the scan process runs with anything less than its strictest lock.

## [0.6.0] - 2026-12-24

### Added
- **Panic button** on the Overview page: one click cuts the PC off the internet and home network, makes a restore point and lists what started in the last 30 minutes. The internet comes back with one click or by itself after 60 minutes. New command: `dwarpal panic`.
- **Internet use by app**: see which programs are online, who signed them and where they connect, and block any of them. You are warned once when a new, unsigned program from Downloads, the desktop or a temporary folder goes online. New command: `dwarpal net`.
- **Trap passwords**: a few hidden fake logins, a fake password list and a fake wallet sit where password stealers look. An unknown program that opens one is stopped. New command: `dwarpal traps`.
- **Fake keyboard alert**: tells you when an unknown keyboard is connected and warns if commands start right after, which is how attack USB sticks work. Nothing you type is recorded. New command: `dwarpal keyboard`.
- **Wi-Fi and router check**: shows how well your Wi-Fi is protected and warns when the DNS servers change to ones Dwarpal doesn't know. New command: `dwarpal network`.
- **Settings lock**: an optional PIN or password asked before protection is turned off or weakened. Off by default. New command: `dwarpal lock`.
- **Weekly summary** on the Activity page, with one quiet notification a week. New command: `dwarpal weekly`.
- **Leaked password check** on the Privacy page: see whether a password has turned up in a known data leak. Only the first 5 characters of its fingerprint are sent, and only after you agree. New command: `dwarpal password`.
- **APK check**: Android apps (.apk, .apks, .xapk) are checked for scam signs before you send them to a phone: reading SMS and OTPs, controlling the screen, or a fake bank name. It only warns. New command: `dwarpal apk`.
- **Office macro check**: warns about documents whose macros start by themselves and run or download programs, and about remote templates, data links that start programs, old Excel 4 macros and programs hidden inside. Ordinary macros are left alone.
- **QR code check** on the link page: choose or paste a picture of a QR code to see where it leads. Payment codes show who gets paid and how much. New command: `dwarpal link qr`.

### Changed
- **Stronger ransomware detection**: files encrypted behind an intact header, stored as text or overwritten with zeros now count. Mass renames, wiping, and packing files into an archive and then deleting them give a warning without stopping anything, because people do those too.

### Fixed
- Dwarpal's own program file no longer looks suspicious when it is scanned outside its install folder.

## [0.5.0] - 2026-12-24

### Added
- **Script scanning**: PowerShell, Windows Script Host, Office macros and other programs that use Windows' script interface (AMSI) now hand Dwarpal the real text of a script just before it runs, even if it was encoded or never saved to disk. Bad scripts are blocked. If Dwarpal doesn't answer in time, the script runs as normal. New command: `dwarpal scripts`.
- **Scan sandbox**: YARA rules and archive unpacking run in a separate locked-down process that can't open your files, use the network or start programs. If it crashes, it is restarted and you are told if a file could not be fully checked. Turn it off with `detection.sandbox`.
- **Signed updates**: the app installs an update only if it carries the owner's offline signature. An update with a missing or wrong signature is refused.
- **About 45 new behaviour rules**: renamed Windows tools, programs hidden behind double endings, look-alike system names, scripts started from download folders, copies of the password database, databases closed by unknown programs, and startup tasks that point into app data folders.
- **Detection lab** and **fuzz test** for developers. See `docs/TESTING.md`.

### Changed
- Compressed game saves in My Games and Saved Games no longer count as signs of ransomware. A renamed save still does.
- An unsigned program in Program Files, such as 7-Zip, that reads saved keys gives a warning. It used to be stopped.
- A Windows installation USB drive is no longer treated as infected when its `setup.exe` is signed by Microsoft.

### Fixed
- Malware found inside a damaged archive was sometimes dropped because the archive could not be read to the end.
- Files made to stall the scanner no longer do so: zip files with thousands of fake endings, very long lines, repeated variables, and code files with one non-English letter.
- Several crashes and memory spikes on broken input: secrets in non-English text, package lists, permission text, uninstall entries and damaged databases.

## [0.4.8] - 2026-12-24

### Added
- **Add lists** and `dwarpal db import` read the RAW zip files from MantaRay Forensics, which hold almost all VirusShare lists in one download. Keep the zips and any newer single lists in one folder and choose that folder. Nothing needs to be unzipped.
- A **Get the zip files** button opens MantaRay's download page.

### Changed
- The progress bar also moves while one large list file is being read.

## [0.4.7] - 2026-12-24

### Added
- **Bigger malware list (VirusShare)**: about 43 million more fingerprints of known malware. VirusShare doesn't allow programs to download its lists, so you save them from its website in your browser and add the folder under Protection, or with `dwarpal db import <folder>`. You can add some lists now and more later.
  - The list is searched on disk. All 520 lists take about 350 MB there and less than 1 MB of memory.
  - A file found only in this list gives a warning. It is never stopped, quarantined or deleted because of it.
  - The list can be switched off or removed at any time.
- Malware hashes from **ThreatFox** and **URLhaus**, using the abuse.ch Auth-Key you already saved. ThreatFox hashes with a high confidence count as malware. The others, and all URLhaus hashes, only give a warning.

## [0.4.6] - 2026-12-24

### Fixed
- **Fix** and **Undo** in the security checkup work for settings that belong to your account, such as AutoPlay. They were always refused once Dwarpal was installed. Undoing a fix that needs an administrator now asks for permission instead of failing.
- The PDF library `jspdf` is no longer reported as malware. The rules that look for web pages hiding a download now apply only to web pages, not to script files.
- The checkup headline counts the same settings as the score. Optional extras such as the DNS guard have their own group.
- **Password theft protection now covers files that had no Windows audit settings.** On those files adding the audit entry failed, so only a few of the saved password, cookie and key files were really guarded while the app showed a green tile.

### Changed
- The Shields tiles show what each shield is really doing instead of a fixed sentence: how many password files are guarded, whether the decoy files are intact, how many startup entries are known and when they were checked, the last USB scan, the last camera or microphone use, and since when the clipboard is watched. A shield that is on but not fully working turns yellow.
- Web Shield says how many sites are on the block list, not "blocked", which sounded like a count of blocked visits.

## [0.4.5] - 2026-12-24

### Added
- The detection database shows a progress bar while it downloads: the size of the list, how much is done, how much is left and the percentage. It also shows for automatic updates and after the app is reopened during a download.

### Changed
- Run guard alerts list every finding (up to 50) instead of the first 5.
- After an update, the Run guard checks each known project in full once, so old false alarms clear by themselves.

### Fixed
- Fewer false alarms:
  - "Reads credential files" looks only at code and `package.json` scripts, not at descriptions, documentation or `.d.ts` files.
  - Packages such as `print-js` are no longer reported as a typo of `sprintf-js`. Names two typos apart must now start with the same letter and share a long distinctive part.
  - Firewall notices skip the DNS rules Windows adds for Docker, WSL and Hyper-V, and rules that Windows ties to a single Store app, such as Armoury Crate. The whole rule is checked, not just its name.
- The same warning about a package name is no longer repeated after a restart or in another project while the first one is still in the activity list.

## [0.4.4] - 2026-12-24

### Fixed
- A see-through grey or white box no longer sits over the window after maximizing or resizing on PCs with Windows transparency effects on. The app and setup windows now always use a solid background.
- A database download still running after the app closes or crashes now shows as running when the app is opened again. **Update now** stays disabled until it finishes, and the page refreshes by itself.
- A download that was stopped by a crash no longer blocks new downloads for 3 hours. The lock is released as soon as the process that held it is gone.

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
