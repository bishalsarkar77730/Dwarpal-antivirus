# Changelog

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
