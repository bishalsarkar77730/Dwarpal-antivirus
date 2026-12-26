"use strict";

const BOOT = window.__DWARPAL_BOOT || {};
const ROOT = document.documentElement;
ROOT.dataset.backdrop = BOOT.backdrop || "solid";
ROOT.dataset.theme = BOOT.dark === false ? "light" : "dark";

const T = {
  en: {
    "nav.overview": "Overview",
    "nav.scan": "Scan",
    "nav.checkup": "Security checkup",
    "nav.activity": "Activity",
    "nav.quarantine": "Quarantine",
    "nav.shields": "Shields",
    "nav.protection": "Protection",
    "nav.privacy": "Privacy",
    "nav.network": "Web & Network",
    "nav.developer": "Developer",
    "nav.settings": "Settings",
    "sub.scan/usb": "USB drives",
    "sub.scan/extensions": "Extensions",
    "sub.scan/adware": "Adware and junk programs",
    "sub.scan/apps": "App updates",
    "sub.protection/startup": "Startup programs",
    "sub.network/links": "Check a link",
    "win.minimize": "Minimize",
    "win.maximize": "Maximize",
    "win.restore": "Restore down",
    "win.close": "Close window (Dwarpal keeps protecting from the tray)",
    "win.to_dark": "Switch to dark",
    "win.to_light": "Switch to light",
    "version": "Version {v}",
    "time.now": "just now",
    "time.min": "{n} min ago",
    "time.today": "Today {time}",
    "time.yesterday": "Yesterday {time}",
    "common.cancel": "Cancel",
    "common.close": "Close",
    "common.ok": "OK",
    "common.on": "On",
    "common.off": "Off",
    "common.paused": "Paused",
    "common.remove": "Remove",
    "common.show": "Show",
    "common.stop": "Stop",
    "common.add": "Add",
    "common.change": "Change...",
    "common.turn_on": "Turn on",
    "common.turn_off": "Turn off",
    "common.turned_on": "Turned on.",
    "common.turned_off": "Turned off.",
    "common.check_again": "Check again",
    "common.refresh": "Refresh",
    "common.open_settings": "Open Settings",
    "common.loading": "Loading...",
    "admin.hint": "Windows will ask for administrator permission",
    "unit.item.one": "{n} item", "unit.item.other": "{n} items",
    "unit.file.one": "{n} file", "unit.file.other": "{n} files",
    "unit.rpoint.one": "{n} restore point kept", "unit.rpoint.other": "{n} restore points kept",
    "unit.folder.one": "{n} folder", "unit.folder.other": "{n} folders",
    "unit.project.one": "{n} project", "unit.project.other": "{n} projects",
    "unit.alert.one": "{n} new alert", "unit.alert.other": "{n} new alerts",
    "unit.thing.one": "{n} thing needs a look", "unit.thing.other": "{n} things need a look",
    "unit.redirect.one": "{n} redirect", "unit.redirect.other": "{n} redirects",
    "unit.tamper.one": "{n} tampering attempt", "unit.tamper.other": "{n} tampering attempts",
    "unit.program.one": "{n} program", "unit.program.other": "{n} programs",
    "unit.extension.one": "{n} extension", "unit.extension.other": "{n} extensions",
    "unit.threat.one": "{n} threat", "unit.threat.other": "{n} threats",
    "unit.swap.one": "{n} swap blocked", "unit.swap.other": "{n} swaps blocked",
    "unit.finding.one": "{n} critical finding", "unit.finding.other": "{n} critical findings",
    "unit.decoy.one": "{n} decoy file", "unit.decoy.other": "{n} decoy files",
    "unit.trap.one": "{n} trap file", "unit.trap.other": "{n} trap files",
    "unit.guarded.one": "Guarding {n} file", "unit.guarded.other": "Guarding {n} files",

    "chrome.off": "Protection is off",
    "chrome.off.sub": "Turn it on from Overview.",
    "chrome.attention": "Needs your attention",
    "chrome.protected": "Protected",
    "chrome.gaming": "Game mode: heavy work waits for you.",
    "chrome.quiet": "Watching quietly in the background.",

    "ov.off": "Protection is off",
    "ov.on": "You're protected",
    "ov.off.line": "Real-time scanning and self-healing are paused. Turn them back on and Dwarpal picks up where it left off.",
    "ov.attention.line": "Dwarpal already dealt with it. Review what happened and decide what to keep.",
    "ov.gaming.line": "A game is running, so heavy work is waiting. New downloads are still checked.",
    "ov.on.line": "New files are checked the moment they land, and damaged files heal themselves.",
    "ov.turn_on": "Turn on protection",
    "ov.review": "Review alerts",
    "ov.quick": "Quick scan",
    "ov.fact.threats.one": "threat stopped",
    "ov.fact.threats.other": "threats stopped",
    "ov.fact.healed.one": "file repaired",
    "ov.fact.healed.other": "files repaired",
    "ov.fact.quarantine.one": "in quarantine",
    "ov.fact.quarantine.other": "in quarantine",
    "ov.shields": "Shields",
    "ov.recent": "Recent activity",
    "ov.view_all": "View all",
    "ov.empty": "No alerts",
    "ov.empty.sub": "Threats, repairs and blocked changes will show up here.",
    "sh.realtime": "Real-time scanning",
    "sh.realtime.on": "Watching {folders}",
    "sh.heal": "Self-healing",
    "sh.heal.on": "{files} in {folders}",
    "sh.heal.none": "No folders yet",
    "sh.ransom": "Ransomware",
    "sh.ransom.none": "No decoy files placed yet",
    "sh.ransom.damaged": "{n} of {total} decoy files intact",
    "sh.stealer": "Password theft",
    "sh.stealer.partial": "Guarding only {n} of {total} files",
    "sh.stealer.none": "No saved passwords or keys found",
    "sh.stealer.service": "Needs the Dwarpal service",
    "sh.startup": "Startup programs",
    "sh.startup.on": "{n} known · checked {when}",
    "sh.startup.first": "First check not finished yet",
    "sh.usb": "USB drives",
    "sh.usb.insert": "Checked when plugged in · none so far",
    "sh.usb.manual": "Checked only when you ask · none so far",
    "sh.usb.last": "{drive} checked {when} · {threats}",
    "sh.camera": "Camera and microphone",
    "sh.camera.unknown": "Alerts for unknown apps",
    "sh.camera.all": "Alerts for every app",
    "sh.camera.last": "Last used by {app} · {when}",
    "sh.clipboard": "Clipboard",
    "sh.clipboard.on": "No swaps found · on since {when}",
    "sh.clipboard.off": "Not running yet",
    "sh.remote": "Remote access scam alert",
    "sh.remote.on": "No one is connected",
    "sh.remote.wait": "Not running yet",
    "sh.remote.connected": "{tool} is connected",
    "sh.web": "Web Shield",
    "sh.web.on": "{n} dangerous sites on the block list",
    "sh.web.empty": "The block list is not downloaded yet",
    "sh.firewall": "Firewall",
    "sh.firewall.on": "Layer {n} · {name}",
    "sh.firewall.off": "Not managed",
    "sh.dns": "DNS",
    "sh.dns.auto": "Automatic, from your router",
    "sh.dns.locked": "{name} · locked",
    "sh.dev": "Developer guard",
    "sh.dev.clones": "Every git clone",
    "sh.dev.projects_clones": "{projects} · every clone",
    "sh.dev.none": "Not set up",

    "db.setup.title": "Choose where Dwarpal keeps its detection database (about {size})",
    "db.setup.sub": "Nothing is downloaded until you confirm. Any drive inside this PC works; one with plenty of free space is best, so you can give Dwarpal its own folder on a spare drive.",
    "db.free": "{size} free on this drive",
    "db.download": "Download now",
    "db.title": "Detection database",
    "db.summary": "{hashes} known-malware hashes and {rules} detection rules. Updated {when}.",
    "db.never": "Not downloaded yet.",
    "db.sandbox.fallback": "The separate, locked-down scan process isn't working, so files are checked inside Dwarpal itself. Protection still works.",
    "db.sandbox.reduced": "The scan process runs with less isolation than usual on this PC.",
    "db.disk": "{size} on disk",
    "db.update": "Update now",
    "db.updating": "Updating...",
    "db.step.starting": "Starting the download",
    "db.step.hashes": "Downloading known-malware hashes from abuse.ch",
    "db.step.recent": "Downloading the newest malware hashes from abuse.ch",
    "db.step.extra": "Downloading an extra hash list",
    "db.step.threatfox": "Downloading ThreatFox hashes from abuse.ch",
    "db.step.urlhaus": "Downloading the newest URLhaus files list from abuse.ch",
    "db.step.importing": "Reading your VirusShare lists",
    "db.step.saving": "Sorting and saving the VirusShare lists",
    "db.step.reading": "Saving the hashes",
    "db.step.rules": "Downloading detection rules",
    "db.step.checking": "Checking the detection rules",
    "db.progress": "{done} of {total} downloaded · {left} left",
    "db.progress.reading": "{done} of {total} read · {left} left",
    "db.progress.unknown": "{done} downloaded",
    "db.progress.wait": "This can take a moment.",
    "db.note": "Known-malware hashes and detection rules from public feeds. Dwarpal only downloads these lists; nothing about this PC is sent. The download is much bigger than the space used on disk, because Dwarpal keeps only the parts it needs to recognise malware.",
    "db.hashes": "Known-malware hashes",
    "db.hashes.sub": "Fingerprints of known malware from MalwareBazaar, ThreatFox and URLhaus by abuse.ch. Needs a free Auth-Key.",
    "db.vs": "Bigger malware list (VirusShare)",
    "db.vs.sub": "About 43 million more fingerprints, many of them older malware. A match only shows a warning and the file is never removed automatically, because VirusShare also contains harmless files.",
    "db.vs.none": "Download the lists in your browser, because VirusShare doesn't allow apps to do it. MantaRay offers almost all of them as RAW zip files, about 1.1 GB. Get newer single lists from virusshare.com. Keep everything in one folder without unzipping, then choose that folder here. The lists take about 350 MB on this PC.",
    "db.vs.some": "{lists} of {total} lists added · {count} fingerprints · {size} on disk",
    "db.vs.next": "Newest list you don't have yet: {name}",
    "db.vs.zips": "Get the zip files",
    "db.vs.site": "Open virusshare.com",
    "db.vs.add": "Add lists",
    "db.vs.remove": "Remove lists",
    "db.vs.remove.title": "Remove the VirusShare lists?",
    "db.vs.remove.body": "This deletes {size} from the database folder. To use the lists again, add them again from the files you downloaded.",
    "db.vs.removed": "VirusShare lists removed.",
    "db.yara": "Detection rules (YARA)",
    "db.yara.sub": "Community rules that recognise malware families. Threat names include the rule's author, as the rule license asks.",
    "db.key": "abuse.ch Auth-Key",
    "db.key.sub": "abuse.ch shares its hash lists only with a free key. Sign in at auth.abuse.ch (Google, GitHub and others work), copy your Auth-Key and paste it here.",
    "db.key.saved": "Auth-Key saved.",
    "db.key.placeholder": "Paste your Auth-Key",
    "db.key.save": "Save",
    "db.key.get": "Get a free key",
    "db.key.remove": "Remove key",
    "db.key.done": "Auth-Key saved. Updating the database.",
    "db.key.cleared": "Auth-Key removed.",
    "db.started": "Downloading the detection database in the background.",
    "db.moved": "Detection database moved.",
    "db.move.title": "Move the detection database?",
    "db.move.body": "It will be moved to {path}. Protection keeps running while it moves.",
    "db.move": "Move",

    "up.title": "Updates",
    "up.version": "Version {v}.",
    "up.unconfigured": "This copy was built without an update source, so it can't check for updates. Get new versions from where you downloaded Dwarpal.",
    "up.downloading": "Downloading version {v}... {p}%",
    "up.verifying": "Checking the download's checksum and digital signature...",
    "up.launching": "Starting the installer. Windows will ask for permission.",
    "up.checking": "Checking for updates...",
    "up.available": "Version {v} is available.",
    "up.nokey": "Version {v} is available, but this copy has no update key, so it can't install updates by itself.",
    "up.current": "You're up to date. Last checked {when}.",
    "up.never": "Not checked yet.",
    "up.install": "Update to {v}",
    "up.check": "Check now",
    "up.auto": "Automatically check for updates",
    "up.auto.sub": "Once a day Dwarpal asks GitHub whether a newer version exists. Nothing else is sent.",
    "up.latest": "You have the latest version.",
    "up.confirm.title": "Update to version {v}?",
    "up.confirm.body": "Dwarpal downloads the installer from GitHub and checks its checksum and digital signature. Windows then asks for permission, and the app closes while it updates. Your settings, quarantine and protected folders are kept.",
    "up.confirm": "Update",
    "up.installing": "Installing version {v}...",

    "scan.quick": "Quick scan",
    "scan.quick.sub": "Downloads, Desktop, browser download folders, Temp and the Startup folder: where most malware lands first. Usually under a minute.",
    "scan.quick.start": "Start quick scan",
    "scan.folder": "Scan a folder",
    "scan.folder.sub": "Pick any folder or drive, such as a project you just downloaded. Cloud-only OneDrive files are skipped so nothing gets downloaded.",
    "scan.folder.choose": "Choose folder...",
    "scan.usb": "USB drive",
    "scan.usb.sub": "Checks a USB stick for worms and the shortcut virus, and shows your hidden folders again.",
    "scan.usb.open": "Scan USB drive",
    "scan.finding": "Finding files...",
    "scan.scanning": "Scanning · {p}%",
    "scan.stopped": "Scan stopped",
    "scan.failed": "Scan failed",
    "scan.found": "Found {items}",
    "scan.clean": "Nothing found. You're clean.",
    "scan.progress": "{done} of {total} files · {found} found",
    "scan.checked": "{n} files checked.",
    "scan.checked_in": "{n} files checked in {s} s.",
    "scan.suspicious": "Suspicious (score {n})",
    "scan.quarantined": "Quarantined",
    "scan.quarantine": "Quarantine",
    "scan.moved": "Moved to quarantine.",
    "scan.not_moved": "Could not quarantine: {e}",
    "scan.done_found": "Scan finished: {items} found.",
    "scan.note": "Scans run at low priority on half your CPU cores, so games and apps stay smooth. Anything clearly malicious is moved to quarantine automatically; suspicious files wait for your decision.",
    "scan.more": "More checks",
    "scan.restart": "Deep scan at restart",
    "scan.restart.sub": "Finds hidden malware such as rootkits by scanning before Windows starts. Uses Microsoft Defender Offline and takes about 15 minutes.",
    "scan.restart.go": "Restart and scan",
    "scan.restart.title": "Restart and scan now?",
    "scan.restart.body": "Your PC restarts right away and Microsoft Defender scans it before Windows starts. It takes about 15 minutes. Save your work and close your apps first. The result appears in Activity when Windows is back.",
    "scan.restart.confirm": "Restart now",
    "scan.restart.started": "Windows is restarting to run the scan.",
    "full.title": "Full scan",
    "full.never": "Not run yet.",
    "full.never.auto": "Not run yet. It runs by itself while the PC is idle.",
    "full.never.auto.power": "Not run yet. It runs by itself while the PC is idle and plugged in.",
    "full.last": "Last finished {when}: {files}, {threats}.",
    "full.running": "Running · {files} checked",
    "full.starting": "Starting",
    "full.running.other": "Running in the background",
    "full.running.other.files": "Running in the background · {files} checked",
    "full.run": "Run now",
    "full.continue": "Continue",
    "full.fresh": "Start over",
    "full.fresh.title": "Start the full scan over?",
    "full.fresh.body": "{files} already checked will be scanned again from the beginning.",
    "full.stopped": "Paused at {files}. It continues where it stopped.",
    "full.auto": "It also continues by itself while the PC is idle.",
    "full.auto.power": "It also continues by itself while the PC is idle and plugged in.",
    "full.paused": "Full scan paused: {reason}. It continues where it stopped.",
    "full.done": "Full scan finished: {files}, {threats}.",
    "full.waiting": "Waiting: {reason}",
    "ext.title": "Browser and VS Code extensions",
    "ext.sub": "Checks installed extensions against known-bad lists and flags risky permissions.",
    "pup.title": "Adware and junk programs",
    "pup.sub": "Finds toolbars, fake PC optimizers and browser hijacks, and removes them cleanly.",
    "common.check": "Check",

    "usb.drives": "Connected drives",
    "usb.none": "No USB drive connected",
    "usb.none.sub": "Plug one in and it shows up here.",
    "usb.removable": "Removable drive",
    "usb.external": "External disk",
    "usb.nomedia": "No media",
    "usb.scan": "Scan",
    "usb.scanning": "Scanning {drive}...",
    "usb.stopped": "Scan of {drive} stopped",
    "usb.failed": "Scan of {drive} failed",
    "usb.done": "{drive} checked",
    "usb.history": "Recent USB scans",
    "usb.history.empty": "No USB drives scanned yet",
    "usb.history.empty.sub": "Drives are checked automatically when you plug them in.",
    "usb.unhidden": "Folders shown again: {names}",
    "usb.left": "Left in place",

    "ext.checking": "Checking your extensions...",
    "ext.checking.sub": "Reading every browser and VS Code profile. This can take up to a minute.",
    "ext.checked": "Checked {n}",
    "ext.attention": "Needs attention",
    "ext.review": "Worth a look",
    "ext.review.sub": "These have broad permissions. That's normal for many popular extensions; remove any you don't recognise.",
    "ext.clean": "No risky extensions found",
    "ext.clean.sub": "None of them are on the known-bad lists.",
    "ext.known_bad": "Known malicious",
    "ext.disabled": "Turned off",
    "ext.remove.title": "Remove {name}?",
    "ext.remove.body": "Close {app} first. The extension is moved to quarantine, so you can restore it later.",
    "ext.removed": "Extension removed.",

    "pup.checking": "Looking for adware and junk programs...",
    "pup.clean": "No adware or junk programs found",
    "pup.clean.sub": "Nothing to clean up.",
    "pup.checked": "Checked {n} installed programs",
    "pup.found": "Found {items}",
    "pup.remove": "Remove",
    "pup.reset": "Reset browser",
    "pup.keep": "Keep",
    "pup.cat.adware": "Adware",
    "pup.cat.toolbar": "Toolbar",
    "pup.cat.fake-optimizer": "Fake optimizer",
    "pup.cat.bundleware": "Bundleware",
    "pup.cat.browser-hijacker": "Browser hijacker",
    "pup.cat.scareware": "Scareware",
    "pup.cat.unwanted": "Unwanted program",
    "pup.conf.high": "high confidence",
    "pup.conf.medium": "medium confidence",
    "pup.conf.low": "low confidence",
    "pup.remove.title": "Remove {name}?",
    "pup.remove.body": "Dwarpal starts the program's own uninstaller. Finish its window, then Dwarpal removes what it leaves behind in startup and scheduled tasks.",
    "pup.removed": "{name} removed.",
    "pup.reset.title": "Reset {name}?",
    "pup.reset.body": "The search engine, home page and startup pages go back to the browser's defaults. Close the browser first. A backup is saved.",
    "pup.reset.done": "Browser settings reset.",
    "pup.kept": "Dwarpal won't report this again.",
    "apps.title": "App updates",
    "apps.sub": "Finds outdated apps, especially versions with known security holes, and updates them with winget.",
    "apps.checking": "Checking your apps for updates...",
    "apps.never": "Your apps haven't been checked yet",
    "apps.checked": "Checked {n} installed programs {when}",
    "apps.clean": "Your apps are up to date",
    "apps.clean.sub": "No updates found and no known-vulnerable versions installed.",
    "apps.risky.count.one": "{n} app has known security holes",
    "apps.risky.count.other": "{n} apps have known security holes",
    "apps.updates.count.one": "{n} update available",
    "apps.updates.count.other": "{n} updates available",
    "apps.risky_group": "Known security holes",
    "apps.risky_group.sub": "Attackers use these holes to break in. Update these first.",
    "apps.other": "Other updates",
    "apps.risky": "Security fix",
    "apps.versions": "{from} installed, {to} available",
    "apps.installed": "{v} installed",
    "apps.update": "Update",
    "apps.update_all": "Update all risky apps",
    "apps.queued": "Waiting",
    "apps.download": "Download page",
    "apps.updated": "Updated.",
    "apps.failed": "Not updated: {msg}",
    "apps.updating": "Updating {name}...",
    "apps.rescanning": "Checking the result...",
    "apps.update.title": "Update {name}?",
    "apps.update.body": "winget downloads the update from the app's publisher and installs it quietly. Close the app first. Windows may ask for permission.",
    "apps.update_all.title": "Update all risky apps?",
    "apps.update_all.body": "Every app with known security holes that winget can update is updated, one after another. Close those apps first. Windows may ask for permission.",
    "apps.update.started": "Update started.",
    "apps.kept": "Dwarpal won't report this app again.",
    "apps.nowinget": "winget (App Installer) isn't available, so only the built-in list of known-vulnerable versions was checked. Install App Installer from the Microsoft Store to see every update.",
    "apps.wingetfail": "winget couldn't be asked for updates: {error}",
    "apps.cached": "Updates come from the last winget check.",
    "apps.privacy": "The list of your apps stays on this PC. winget compares it with its downloaded catalogue; Dwarpal sends nothing anywhere.",
    "apps.open": "Open App updates",
    "apps.all_done": "App updates finished.",

    "act.all": "All",
    "act.threats": "Threats",
    "act.repairs": "Repairs",
    "act.privacy": "Privacy",
    "act.network": "Network",
    "act.developer": "Developer",
    "act.clear": "Clear history",
    "act.empty": "Nothing here",
    "act.empty.sub": "No events in this category yet.",
    "act.clear.title": "Clear activity history?",
    "act.clear.body": "This only clears the list. Quarantined files are not touched.",
    "act.clear.confirm": "Clear",
    "act.cleared": "History cleared.",

    "k.threat.blocked": "Threat blocked",
    "k.threat.found": "Threat found",
    "k.healed": "File repaired",
    "k.heal_failed": "Could not repair a file",
    "k.dns": "DNS change blocked",
    "k.web.redirect": "Website redirect blocked",
    "k.web": "Dangerous website blocked",
    "k.firewall": "Firewall tampering stopped",
    "k.firewall.notice": "Firewall notice",
    "k.dev": "Malicious code in a project",
    "k.dev.risky": "Risky code in a project",
    "k.suspicious": "Suspicious file",
    "k.unchecked": "File not fully checked",
    "k.ransomware": "Ransomware stopped",
    "k.ransomware.warn": "Ransomware warning",
    "k.stealer": "Password stealer stopped",
    "k.stealer.warn": "A program read your saved passwords",
    "k.trap": "A program opened a trap file",
    "k.behavior": "Dangerous program behaviour",
    "k.behavior.warn": "Unusual program behaviour",
    "k.script": "Dangerous script blocked",
    "k.script.warn": "Unusual script",
    "sc.title": "Script scanning",
    "sc.sub": "Checks PowerShell, JavaScript, VBScript and Office macros right before Windows runs them, even when they are hidden or never saved as a file.",
    "sc.line": "{n} scripts checked.",
    "sc.blocked": "{n} blocked.",
    "sc.off": "Not connected",
    "k.persistence": "New startup program",
    "k.persistence.bad": "Harmful startup program removed",
    "k.persistence.found": "Harmful startup program found",
    "k.usb": "USB drive checked",
    "k.usb.threat": "Threat found on a USB drive",
    "k.keyboard": "New keyboard connected",
    "k.keyboard.warn": "This keyboard may be fake",
    "k.network": "Network notice",
    "k.network.warn": "Network warning",
    "k.privacy.camera": "Camera turned on",
    "k.privacy.mic": "Microphone turned on",
    "k.clipboard": "Clipboard swap blocked",
    "k.remote": "Remote access started",
    "k.remote.bank": "Banking opened while someone was connected",
    "k.extension.removed": "Harmful extension removed",
    "k.extension.bad": "Harmful browser extension",
    "k.extension": "Risky browser extension",
    "k.extension.info": "Extension to review",
    "k.pup": "Unwanted program found",
    "k.pup.reset": "Browser settings reset",
    "k.pup.removed": "Unwanted program removed",
    "k.apps": "Outdated app with security holes",
    "k.offline.clean": "Scan at restart: nothing found",
    "k.offline.found": "Scan at restart found threats",
    "k.defender": "Microsoft Defender switched off",
    "k.watchdog": "Protection stopped unexpectedly",
    "k.winsec": "A Windows protection was switched off",
    "k.scan": "Full scan finished",
    "k.scan.threats": "Full scan found threats",
    "k.alert": "Security alert",
    "k.notice": "Notice",

    "q.loading": "Loading quarantine...",
    "q.empty": "Quarantine is empty",
    "q.empty.sub": "Files Dwarpal isolates will appear here, where they can't run.",
    "q.note": "Files here are scrambled and cannot run. They can't harm your PC while they sit here. Delete them, or restore one if you're sure it's safe.",
    "q.delete_all": "Delete all",
    "q.restore": "Restore",
    "q.delete": "Delete",
    "q.delete.title": "Delete permanently?",
    "q.delete.body": "The quarantined copy is erased. This can't be undone.",
    "q.deleted": "Deleted.",
    "q.deleted_all": "Deleted {files}.",
    "q.delete_all.title": "Empty quarantine?",
    "q.delete_all.body": "Every quarantined file is erased permanently.",
    "q.restore.title": "Restore {name}?",
    "q.restore.body": "Only do this if you're sure the file is safe, for example a tool you wrote yourself or something your antivirus vendor confirmed as a false alarm.",
    "q.trust": "Trust this file",
    "q.trust.hint": "Without this, Dwarpal will quarantine it again as soon as it's back.",
    "q.restored": "Restored to {path}",
    "q.report": "Report false alarm",

    "rp.false.title": "Report a false alarm",
    "rp.false.body": "If this file is safe, this report helps fix the detection for everyone. It has the detection name and the file's fingerprint, but not the file, its name or yours.",
    "rp.problem": "Report a problem",
    "rp.problem.sub": "Write a short report with your Windows and Dwarpal versions and the last crashes.",
    "rp.problem.body": "Write what went wrong at the top. File paths, your name and your PC's name are left out of the crash details.",
    "rp.problem.open": "Write report",
    "rp.text": "Report text",
    "rp.note": "Nothing is sent from here. GitHub opens in your browser, and you paste and post the report yourself. Everyone can read it there, so check the text first.",
    "rp.copy": "Copy",
    "rp.post": "Copy and open GitHub",
    "rp.copied": "Report copied.",
    "rp.copied.paste": "Report copied. Paste it on the GitHub page.",
    "rp.copy.failed": "Could not copy. Select the text and press Ctrl+C.",
    "q.secure": "Kept in the protected store",

    "pr.realtime": "Real-time protection",
    "pr.realtime.service": "Running as a Windows service at low priority.",
    "pr.realtime.on": "Running in the background at low priority.",
    "pr.realtime.off": "Paused. New files are not being checked.",
    "pr.pause": "Pause",
    "pr.autoq": "Quarantine threats automatically",
    "pr.autoq.sub": "Stops a running threat and moves the file to quarantine the moment it's found.",
    "pr.files.office": "Check Office files for risky macros",
    "pr.files.office.sub": "Finds macros and links in Word, Excel and PowerPoint files that run or download programs by themselves. Ordinary macros are left alone.",
    "pr.files.android": "Check Android apps",
    "pr.files.android.sub": "When an .apk file is downloaded or copied here, Dwarpal reads what it could do on a phone and warns you if it looks like a scam app.",
    "pr.defender": "Second opinion from Microsoft Defender",
    "pr.defender.sub": "New programs, scripts and archives you download are also checked by the Defender engine built into Windows. Runs on this PC, nothing is uploaded.",
    "pr.watched": "Watched folders",
    "pr.watched.sub": "New and changed files here are scanned instantly.",
    "pr.watched.empty": "No folders yet.",
    "pr.browsers": "Browser downloads (found automatically)",
    "pr.healing": "Self-healing folders",
    "pr.healing.sub": "If ransomware or anything else changes or deletes a file here, Dwarpal puts the original back.",
    "pr.healing.count": "{files} are covered.",
    "pr.healing.empty": "Add Documents or Pictures to make them self-healing.",
    "pr.group.theft": "Ransomware and password theft",
    "pr.ransom": "Ransomware protection",
    "pr.ransom.sub": "Hidden decoy files sit in your folders. If a program starts encrypting them, Dwarpal stops it and puts your files back.",
    "pr.ransom.state": "{decoys} in {folders}.",
    "pr.ransom.triggered": "Last stopped an attack {when}.",
    "pr.group.restore": "Restore points",
    "rp.title": "Restore points",
    "rp.sub": "Windows keeps earlier versions of your drives that ransomware can't change. Dwarpal makes one every day and keeps the newest {keep}, but never while you play or when the battery is below {battery}%.",
    "rp.last": "Last one {when}.",
    "rp.none": "No restore point yet.",
    "rp.next": "Next {when}.",
    "rp.waiting": "Waiting because {why}.",
    "rp.error": "The last attempt didn't work: {error}",
    "rp.policy": "A policy on this PC turns off System Restore, so Windows may refuse restore points.",
    "rp.off": "System Protection is off for {drives}. Turn it on so Windows keeps restore points safely.",
    "rp.unknown": "The Dwarpal service checks restore points. Install protection as a Windows service to see them here.",
    "rp.create": "Create now",
    "rp.created": "Restore point created.",
    "rp.create.none": "Windows didn't create a restore point. {error}",
    "rp.restore_file": "Restore a file",
    "rp.restore_folder": "Restore a folder",
    "rp.restore.title": "Restore {name}?",
    "rp.restore.body": "Dwarpal copies it from the newest restore point that has it. If it's still here, the current version is replaced.",
    "rp.restore.other": "Put the copy in another folder",
    "rp.restore.other.hint": "Your current files stay as they are.",
    "rp.restore.confirm": "Restore",
    "rp.restored": "Restored {files} from {when}.",
    "rp.skipped": "{files} could not be restored: {why}",
    "rp.offer": "After the last ransomware attack, {files} the vault doesn't hold can come back from the restore point of {when}.",
    "rp.offer.restore": "Restore them",
    "rp.vault": "Vault folder",
    "rp.vault.sub": "Known-good copies of your self-healing folders. A folder on a spare drive keeps them even if this drive fails. Only administrators and Windows can change it.",
    "rp.vault.used": "{files} protected, {size} used",
    "rp.vault.free": "{size} free on this drive",
    "rp.vault.drive": "{free} free of {total}",
    "rp.vault.system": "Windows drive",
    "rp.vault.use": "Use",
    "rp.vault.current": "In use",
    "rp.vault.choose": "Choose folder",
    "rp.vault.move.title": "Move the vault?",
    "rp.vault.move.body": "Every copy is moved to {path} and checked before the old folder is deleted. Self-healing keeps running.",
    "rp.vault.move": "Move",
    "rp.vault.moved": "Vault moved to {path}.",
    "pr.stealer": "Password and cookie theft",
    "pr.stealer.sub": "Stops programs other than your browser from reading saved passwords, cookies, crypto wallets, SSH keys and cloud logins.",
    "pr.stealer.active": "Guarding {n} files.",
    "pr.stealer.partial": "Guarding only {n} of {total} files. The others could not be protected.",
    "pr.stealer.blocked": "{n} blocked so far.",
    "pr.traps": "Trap passwords",
    "pr.traps.sub": "Hides a few fake password and wallet files where password stealers look. An unknown program that opens one is stopped.",
    "pr.traps.active": "{files} in place.",
    "pr.traps.partial": "{ready} of {files} in place.",
    "pr.traps.waiting": "Not working yet",
    "pr.traps.needs": "Needs theft protection",
    "bh.group": "Program behaviour",
    "bh.title": "Behaviour monitor",
    "bh.sub": "Watches every program that starts and stops the ones that act like ransomware or malware, such as deleting your restore points, running hidden downloads or posing as a Windows process. Games and anti-cheat are never touched.",
    "bh.active": "Watching with {n} rules.",
    "bh.stopped": "{n} stopped so far.",
    "bh.launch": "Check new programs before they run",
    "bh.launch.sub": "Programs started from {places} that aren't signed are paused for a moment and scanned first.",
    "bh.launch.places": "Downloads, Temp and USB drives",
    "bh.recent": "Recent actions",
    "bh.allow": "Allow this",
    "bh.allowed": "Allowed",
    "bh.allow.done": "Allowed. Dwarpal won't act on this again.",
    "bh.chain": "Started by: {chain}",
    "bh.a.alert": "Warned you",
    "bh.a.kill": "Stopped",
    "bh.a.quarantine": "Stopped and quarantined",
    "bh.a.log": "Logged",
    "bh.a.failed": "Could not stop it",
    "pr.group.startup": "Startup and USB drives",
    "pr.startup": "Startup programs",
    "pr.startup.sub": "Tells you when a program adds itself to Windows startup, and removes known-harmful ones.",
    "pr.startup.review": "Review startup programs",
    "pr.startup.review.sub": "See everything that starts with Windows.",
    "pr.usb": "USB drive protection",
    "pr.usb.sub": "Checks USB drives for worms and the shortcut virus.",
    "pr.usb.insert": "Scan drives when they're plugged in",
    "pr.usb.repair": "Fix the shortcut virus",
    "pr.usb.repair.sub": "Removes the fake shortcuts and shows your hidden folders again.",
    "pr.usb.scan": "Scan a USB drive",
    "pr.usb.scan.sub": "Check a drive that's plugged in now.",
    "pr.kb": "Fake keyboard alert",
    "pr.kb.sub": "Some USB sticks pretend to be a keyboard and type commands. Dwarpal tells you when an unknown keyboard is connected. It never records what you type.",
    "pr.kb.known": "Watching. {n} known.",
    "pr.kb.nocommands": "Turn on behaviour protection to also catch commands that start right after a keyboard is connected.",
    "pr.kb.inactive": "Not watching: {why}.",
    "pr.kb.mine": "It's mine",
    "pr.kb.mine.done": "Marked as yours.",
    "pr.kb.new": "Connected {when}. If you didn't plug it in, unplug it.",
    "pr.kb.risky": "Connected {when}. It could type commands on its own. If you don't know it, unplug it.",
    "pr.kb.typed": "A command started right after it was connected {when}. Unplug it if you didn't open anything.",
    "pr.group.full": "Full scan",
    "pr.full": "Full scan when the PC is idle",
    "pr.full.sub": "Scans every drive while you're away. It pauses as soon as you're back or a game starts.",
    "pr.full.power": "Only when plugged in",
    "pr.full.power.sub": "Never runs on battery.",
    "pr.full.next": "Next one is due {when} or later.",
    "ws.group": "Windows protections",
    "ws.title": "Built-in Windows protections",
    "ws.sub": "Windows has protections that are often switched off. Turn on the ones you want and Dwarpal keeps them on. Everything here can be put back exactly as it was.",
    "ws.loading": "Reading the Windows protection settings…",
    "ws.recommended": "Turn on recommended",
    "ws.recommended.title": "Turn on the recommended protections?",
    "ws.recommended.body": "Dwarpal turns on {names} and keeps them on. Programs you already use keep working. You can turn any of them off again here.",
    "ws.recommended.none": "The recommended protections are already on.",
    "ws.group.defender": "Microsoft Defender",
    "ws.group.asr": "Attack surface reduction rules",
    "ws.group.system": "System",
    "ws.state.on": "On in Windows now",
    "ws.state.off": "Off in Windows now",
    "ws.state.unknown": "Dwarpal can't read this right now",
    "ws.rec": "Recommended",
    "ws.affects": "May affect: {text}",
    "ws.unavailable": "Not available",
    "ws.reboot": "Takes effect after a restart.",
    "ws.on.title": "Turn on {name}?",
    "ws.on.body": "{desc} It may affect: {affects}",
    "ws.done.on": "{name} is on. Dwarpal keeps it on.",
    "ws.done.off": "{name} is back the way it was.",
    "ws.done.restart": "Restart the PC to finish.",
    "ws.unverified": "Windows didn't keep the change. If tamper protection is on, change it in Windows Security instead.",
    "ws.keep": "Keep chosen protections on",
    "ws.keep.sub": "The Dwarpal service checks every {n} minutes and turns back on anything you chose that was switched off. It waits while you play games.",
    "ws.cfa.dwarpal": "Allow Dwarpal through controlled folder access",
    "ws.cfa.dwarpal.sub": "Lets Dwarpal repair files in protected folders.",
    "ws.cfa.dev": "Allow developer tools",
    "ws.cfa.dev.sub": "Lets git, node, cargo, python and other tools found on this PC write to protected folders.",
    "ws.excl": "Folders the rules leave alone",
    "ws.excl.sub": "For example your project folder, if a rule gets in the way of your own scripts or builds.",
    "ws.excl.empty": "No folders excluded.",
    "ws.excl.added": "Folder excluded.",
    "ws.excl.removed": "Exclusion removed.",

    "pv.camera": "Camera and microphone alerts",
    "pv.camera.sub": "Windows records which apps use the camera and microphone. Dwarpal warns you when an unknown or unsigned app turns them on, which is how spyware and remote-control trojans give themselves away.",
    "pv.alert_on": "Alert me about",
    "pv.alert_on.sub": "Signed apps you use every day, like Teams and Zoom, count as known.",
    "pv.unknown": "Unknown apps",
    "pv.all": "Every app",
    "pv.now": "In use right now",
    "pv.recent": "Recent use",
    "pv.recent.empty": "No camera or microphone use recorded yet",
    "pv.recent.empty.sub": "Apps that turn them on will show up here.",
    "pv.allow": "Allow",
    "pv.allowed": "Allowed",
    "pv.allowed.title": "Allowed apps",
    "pv.allowed.sub": "Dwarpal never alerts for these.",
    "pv.allow.done": "Dwarpal won't alert for this app again.",
    "pv.forget.done": "Removed from allowed apps.",
    "pv.camera.dev": "Camera",
    "pv.microphone.dev": "Microphone",
    "pv.in_use": "In use",
    "pv.v.unknown": "Unknown app",
    "pv.clipboard": "Clipboard guard",
    "pv.clipboard.sub": "Some malware swaps a UPI ID, bank account number or crypto address in your clipboard right as you paste it. Dwarpal notices the swap, puts your original back and warns you.",
    "pv.clipboard.kill": "Stop the program that did it",
    "pv.clipboard.kill.sub": "Closes the program behind the swap and moves it to quarantine.",
    "pv.clipboard.stats": "{swaps} so far.",
    "pv.clipboard.last": "Last one {when}: {detail}",
    "pv.clipboard.none": "Nothing swapped so far.",
    "pv.remote": "Remote access scam alert",
    "pv.remote.sub": "A common scam: someone calls pretending to be your bank, a KYC desk or customer care, asks you to install AnyDesk, TeamViewer or a similar app, then watches while you open your bank. Dwarpal warns you when someone is connected, and loudly if a banking or UPI site is opened while they are.",
    "pv.remote.none": "No one is connected.",
    "pv.remote.connected": "{tool} is connected.",
    "pv.remote.idle": "Waiting for the Dwarpal app to start watching.",
    "pv.remote.session": "Warn when someone connects",
    "pv.remote.session.sub": "One warning per session. Tools you trust don't get it.",
    "pv.remote.bank": "Warn when banking during a session",
    "pv.remote.bank.sub": "Shows even while you're playing, and even for tools you trust.",
    "pv.remote.disconnect": "Disconnect",
    "pv.remote.closed": "Asked {tool} to end its session.",
    "pv.remote.trusted": "Trusted remote tools",
    "pv.remote.trusted.sub": "No connection warning for these. You're still warned if a banking site is opened while they're connected.",
    "pv.remote.until": "Until {when}",
    "pv.remote.always": "Until you remove it",
    "pv.remote.forget.done": "Removed from trusted tools.",

    "net.wifi": "Wi-Fi and router",
    "net.wifi.sub": "Checks how well your Wi-Fi is protected and whether the router or its DNS servers changed. Everything stays on this PC.",
    "net.wifi.check": "Check now",
    "net.wifi.checking": "Checking...",
    "net.wifi.failed": "The network could not be checked: {why}",
    "net.wifi.none": "This PC isn't connected to a network with a router.",
    "net.wifi.signin": "This network wants you to sign in or accept its terms in a browser first.",
    "net.wifi.accept": "I changed this",
    "net.wifi.accepted": "Dwarpal won't warn about these DNS servers again.",
    "net.wifi.public": "Public network",
    "net.wifi.private": "Private network",
    "net.wifi.company": "Company network",
    "net.wifi.auto": "Check when the network changes",
    "net.wifi.auto.sub": "Tells you when something looks wrong.",
    "net.wifi.inactive": "Not running: {why}.",
    "net.web": "Web Shield",
    "net.web.on": "On. {n} malware and phishing sites are blocked in every browser.",
    "net.web.on_updated": "On. {n} malware and phishing sites are blocked in every browser, list updated {when}.",
    "net.web.off": "Blocks known malware and phishing sites in every browser and app.",
    "net.web.update": "Update now",
    "net.web.note": "Works without any extension or proxy. The blocklists are downloaded to this PC and checked here, so the sites you visit are never sent anywhere. Files you download from a blocked site are stopped too, and if malware tries to redirect your bank, Google or Microsoft to a fake site, Dwarpal undoes it.",
    "net.web.repairs": "{n} undone so far.",
    "net.web.off.title": "Turn off Web Shield?",
    "net.web.off.body": "Known malware and phishing sites will open normally again.",
    "net.web.is_on": "Web Shield is on.",
    "net.web.is_off": "Web Shield is off.",
    "net.web.updated": "Blocklist updated.",
    "net.fw": "Self-healing firewall",
    "net.fw.on": "On. Repaired {n} so far.",
    "net.fw.quiet": "On. No tampering seen.",
    "net.fw.off": "Windows Firewall is running, but Dwarpal isn't guarding it yet.",
    "net.fw.note": "If anything switches the firewall off or deletes a rule, Dwarpal repairs it instantly and steps up one layer. Games like VALORANT keep working: Riot's apps are always allowed.",
    "net.fw.l0": "Baseline", "net.fw.l0.sub": "Blocks risky inbound ports and download tools malware abuses.",
    "net.fw.l1": "Hardened", "net.fw.l1.sub": "Shields up: no unsolicited inbound connections at all.",
    "net.fw.l2": "Lockdown", "net.fw.l2.sub": "Only approved apps may go online. Opt-in.",
    "net.fw.off.title": "Turn off the Dwarpal firewall?",
    "net.fw.off.body": "Dwarpal removes its rules, unblocks any apps you blocked and puts Windows Firewall back to its defaults. Windows Firewall itself stays on.",
    "net.fw.is_on": "Firewall protection is on.",
    "net.fw.is_off": "Firewall protection is off.",
    "net.dns": "DNS",
    "net.dns.using": "Using {name}.",
    "net.dns.using_enc": "Using {name} with encryption.",
    "net.dns.locked": "Locked against changes.",
    "net.dns.auto_list": "Automatic (from your router): {list}",
    "net.dns.auto": "Automatic (from your router).",
    "net.dns.test": "Test speed",
    "net.dns.reset": "Back to automatic",
    "net.dns.noreply": "no reply",
    "net.dns.ms": "{n} ms",
    "net.dns.doh": "Encrypt DNS (DNS over HTTPS)",
    "net.dns.doh.sub": "Stops your network or ISP from seeing or changing which sites you look up.",
    "net.dns.note": "AdGuard blocks ads, trackers and phishing sites for every app and browser on this PC. Changing DNS asks Windows for permission once.",
    "net.dns.switch.title": "Switch to {name}?",
    "net.dns.switch.body": "Your Wi-Fi and Ethernet adapters will use it right away, and Dwarpal will undo any program that tries to change it.",
    "net.dns.switch": "Switch DNS",
    "net.dns.switched": "DNS switched to {name}.",
    "net.dns.is_auto": "DNS is back to automatic.",
    "net.guard": "DNS guard",
    "net.guard.sub": "Blocks scam and malware sites and fake look-alikes of banks and shops for every app, not just the browser. Your DNS above stays as the backup, so the internet keeps working if the guard ever stops.",
    "net.guard.off": "Off.",
    "net.guard.today": "{q} lookups today, {b} blocked.",
    "net.guard.waiting": "Starts when protection is running.",
    "net.guard.test_mode": "Test mode: answering on port {port} only.",
    "net.guard.failed": "It stopped working {when} ({why}); normal DNS was restored.",
    "net.guard.top": "Most blocked today",
    "net.guard.on.title": "Turn on the DNS guard?",
    "net.guard.on.body": "Your Wi-Fi and Ethernet adapters will look up websites through Dwarpal on this PC, with your current DNS kept as the backup. Games and Windows updates are never blocked.",
    "net.guard.off.title": "Turn off the DNS guard?",
    "net.guard.off.body": "Your previous DNS settings will be put back. Apps outside the browser will be able to reach scam sites again.",
    "net.guard.is_on": "DNS guard is on.",
    "net.guard.is_off": "DNS guard is off. Your previous DNS is back.",
    "net.guard.open": "Open DNS settings",
    "k.dns.blocked": "Dangerous site blocked",
    "unit.lookup.one": "{n} blocked lookup", "unit.lookup.other": "{n} blocked lookups",
    "ln.title": "Check a link",
    "ln.entry": "Got a link by SMS, WhatsApp or email? Check it before you open it.",
    "ln.sub": "Paste a link or a whole message. Dwarpal checks it on this PC without opening it, so nothing is sent anywhere.",
    "ln.placeholder": "Paste a link or the whole message",
    "ln.check": "Check",
    "ln.enter": "Press Enter to check, Shift+Enter for a new line.",
    "ln.none": "No links found",
    "ln.none.sub": "Paste the message exactly as you received it.",
    "ln.not": "{domain} is not {real}",
    "ln.v.safe": "No warning signs",
    "ln.v.suspicious": "Be careful",
    "ln.v.dangerous": "Looks like a scam",
    "ln.do": "What to do",
    "ln.do.open": "Don't open the link, and don't install anything it offers.",
    "ln.do.otp": "Never share an OTP, PIN or password. Banks never ask for them.",
    "ln.do.bank": "If it's about your bank account, call the number printed on your card.",
    "ln.do.site": "Open cybercrime.gov.in",
    "ln.do.report": "Lost money? Call 1930, the national cyber fraud helpline, or report it at cybercrime.gov.in.",
    "ln.clip": "Warn when I copy a scam link",
    "ln.clip.sub": "If you copy a link that looks like a scam, Dwarpal shows one notification. Copied text is never stored.",
    "ln.clip.off": "Needs the clipboard guard, under Privacy, to be on.",
    "k.link": "Scam link copied",
    "k.apk": "Risky Android app",
    "k.apk.info": "Android app checked",
    "qr.title": "Check a QR code",
    "qr.sub": "Pick a photo or screenshot of a QR code to see what it does before you scan it. The picture stays on this PC and no link is opened.",
    "qr.pick": "Choose picture",
    "qr.paste": "Or press Ctrl+V here to paste a screenshot.",
    "qr.none": "No QR code to show",
    "qr.payee": "Pays to: {name}",
    "qr.noname": "no name given",
    "qr.id": "Payment ID: {id}",
    "qr.amount": "Amount: {amount}",
    "qr.amount.none": "Amount: not set, you would type it yourself",
    "qr.repeating": "This asks for permission to take money again and again.",
    "qr.note": "Message: {note}",
    "qr.v.pay": "Payment",
    "qr.v.info": "Not a link",
    "qr.pay": "Scanning a QR code is for paying, never for receiving money.",
    "qr.pay.sub": "If someone says this code will send you money, a refund or a prize, it's a scam. You never need to enter your UPI PIN to receive money.",
    "qr.big": "That picture is too large. Pick one under 20 MB.",
    "apk.title": "Check an Android app",
    "apk.sub": "Got an .apk file on WhatsApp, SMS or email? See what it could do on a phone before anyone installs it.",
    "apk.pick": "Choose file",
    "apk.r.nothing": "Nothing obvious",
    "apk.r.some": "Some risky permissions",
    "apk.r.risky": "Looks risky",
    "apk.r.malware": "Known malware",
    "apk.malware": "This file is known malware: {threat}. Delete it and don't install it.",
    "apk.unread": "This app could not be checked",
    "apk.unread.sub": "Some harmful apps are damaged on purpose so that they can't be checked.",
    "apk.noname": "App without a name",
    "apk.why": "Why it looks risky",
    "apk.can": "What it can do if you allow it",
    "apk.advice": "Don't install apps sent on WhatsApp, SMS or email. Get apps only from the Play Store.",

    "dev.hooks": "Scan every git clone and pull",
    "dev.hooks.sub": "Works for git, GitHub Desktop and the gh tool. Each new clone, pull and checkout is checked for malicious code before you run it, and each commit is checked for leaked secrets.",
    "dev.osv": "Check packages against the malware database",
    "dev.osv.sub": "Only package names and versions (like \"lodash 4.17.21\") are sent to Google's free OSV database to ask \"is this known malware?\" No code or files ever leave your PC.",
    "dev.secrets": "Secret scanning",
    "dev.secrets.sub": "Finds API keys, tokens, private keys and passwords in code ({n} built-in rules).",
    "dev.secrets.block": "Block commits that contain secrets",
    "dev.secrets.block.sub": "The pre-commit hook stops the commit and shows the file and line. Mark a false alarm with a dwarpal:allow-secret comment.",
    "dev.secrets.hook": "Pre-commit hook is installed for every new clone.",
    "dev.secrets.nohook": "Turn on \"Scan every git clone and pull\" to add the pre-commit hook.",
    "dev.typo": "Warn about look-alike package names",
    "dev.typo.sub": "Flags dependencies whose name is one or two letters off a popular package, like reqeusts instead of requests, in dwarpal dev install and project scans.",
    "dev.projects": "Projects",
    "dev.projects.add": "Add project",
    "dev.projects.sub": "Projects are watched live: new dependencies and changed files are checked as they appear, and git hooks are installed.",
    "dev.projects.empty": "No projects yet.",
    "dev.projects.result": "{files} files, {deps} packages: {critical} critical, {warnings} warnings",
    "dev.scan": "Scan",
    "dev.findings": "{name}: findings",
    "dev.findings.pill": "{critical} critical · {warnings} warnings",
    "dev.added": "Project added and git hooks installed.",
    "dev.removed": "Project removed.",
    "dev.clean": "{name} looks clean.",
    "dev.ext": "Check VS Code extensions",
    "dev.ext.sub": "Looks for malicious and risky editor extensions.",
    "rg.title": "Run guard",
    "rg.sub": "Checks a project before npm, python, cargo, go and other tools run its code",
    "rg.line": "Knows {projects}. After the first check, only changed files are looked at again.",
    "rg.none": "No project checked yet. The first time a tool runs in a project, the whole project is checked once.",
    "rg.recent": "Recently blocked or flagged",
    "rg.blocked": "Blocked {command} in {project}",
    "rg.warned": "Warning for {command} in {project}",
    "rg.allow": "Allow",
    "rg.allow.done": "Allowed. Dwarpal won't block this file unless it changes.",
    "k.runguard": "Malicious project code blocked",
    "k.runguard.warn": "Risky code in a project you ran",

    "ck.running": "Checking your Windows settings...",
    "ck.good": "Your Windows settings look good",
    "ck.issues.one": "{n} setting needs a look",
    "ck.issues.other": "{n} settings need a look",
    "ck.score": "{good} of {total} checks are fine.",
    "ck.checked": "Checked {when}.",
    "ck.recheck": "Check again",
    "ck.l.good": "Good",
    "ck.l.warning": "Could be better",
    "ck.l.risk": "Risky",
    "ck.l.unknown": "Couldn't check",
    "ck.attention": "Needs a look",
    "ck.fine": "Looks good",
    "ck.optional": "Optional extras",
    "ck.optional.sub": "Worth turning on, but they don't count toward the score.",
    "ck.unknown": "Couldn't check",
    "ck.ignored": "Ignored",
    "ck.ignored.sub": "These don't count toward the score.",
    "ck.now": "Now: {value}",
    "ck.what": "Fix: {summary}",
    "ck.after_restart": "Takes effect after a restart.",
    "ck.restart": "Restart needed",
    "ck.fix": "Fix",
    "ck.undo": "Undo",
    "ck.ignore": "Ignore",
    "ck.unignore": "Stop ignoring",
    "ck.fixed": "{name} fixed.",
    "ck.fixed.restart": "{name} changed. Restart your PC to finish.",
    "ck.unverified": "The change was made, but Windows still reports the old value. A restart may be needed.",
    "ck.manual": "Dwarpal can't change this one automatically. Windows Settings is open so you can change it there.",
    "ck.undone": "{name} is back the way it was.",
    "ck.ignored.done": "{name} won't count toward the score.",
    "ck.unignored.done": "{name} counts again.",
    "ck.confirm.title": "Fix {name}?",
    "ck.unknown.note": "Some settings can only be read by an administrator, so they show as Couldn't check.",

    "set.general": "General",
    "set.autostart": "Start with Windows",
    "set.autostart.sub": "Starts 30 seconds after you sign in, at background priority, so boot stays fast. Windows will ask for permission once.",
    "set.game": "Game mode",
    "set.game.sub": "When a full-screen game runs (VALORANT included), scheduled work waits and notifications hold until you're done.",
    "set.lowimpact": "Low-impact mode",
    "set.lowimpact.sub": "Runs Dwarpal at Windows background priority for CPU, disk and memory.",
    "set.service": "Windows service",
    "set.service.running": "Protection runs as a Windows service. It starts before you sign in and keeps going in the background.",
    "set.service.stopped": "The Dwarpal service is installed but not running. Turn protection on from Overview.",
    "set.service.none": "Protection runs in your account while you're signed in.",
    "set.service.hardened": "Protected from being stopped",
    "set.service.hardened.sub": "Only an administrator can pause Dwarpal or change its settings, so malware running as you can't switch it off.",
    "set.appearance": "Appearance",
    "set.appearance.sub": "Follow Windows, or pick light or dark. Saved on this PC only.",
    "set.system": "System",
    "set.light": "Light",
    "set.dark": "Dark",
    "set.trusted": "Trusted files",
    "set.trusted.sub": "Files you restored and marked as safe. Dwarpal won't flag these exact files again.",
    "set.untrust": "Stop trusting",
    "set.untrusted": "No longer trusted.",
    "set.data": "Data folder",
    "set.data.sub": "Settings, quarantine and logs are kept here.",
    "set.open": "Open",

    "pause.title": "Pause protection?",
    "pause.body": "New files won't be checked and damaged files won't heal until you turn it back on.",
    "pause.body.admin": "New files won't be checked and damaged files won't heal until you turn it back on. Windows will ask for administrator permission.",
    "pause.done": "Protection paused.",
    "start.done": "Protection is on.",
    "folder.protected": "Protected {files}.",
    "folder.added": "Folder added.",
    "folder.removed": "Removed.",

    "st.title": "{n} startup programs",
    "st.note": "These start when Windows starts. Ones added since Dwarpal started watching are marked New.",
    "st.accept": "Mark all as known",
    "st.accepted": "Every startup program is now marked as known.",
    "st.new": "New",
    "st.empty": "Nothing starts with Windows",
    "st.empty.sub": "No startup programs were found.",
    "st.cat.run": "Run at sign-in",
    "st.cat.winlogon": "Windows sign-in",
    "st.cat.ifeo": "Program redirects",
    "st.cat.service": "Services",
    "st.cat.task": "Scheduled tasks",
    "st.cat.startup-folder": "Startup folder",
    "unit.minute.one": "{n} minute", "unit.minute.other": "{n} minutes",
    "unit.connection.one": "{n} connection", "unit.connection.other": "{n} connections",
    "k.net": "Unknown program online",
    "k.panic": "Panic button",
    "chrome.offline": "Internet cut off",
    "chrome.offline.sub": "By the panic button.",
    "pn.title": "Panic button",
    "pn.sub": "Think something bad is running? Cut this PC off the internet right away, save a restore point and see what started recently. The internet comes back by itself after {time}.",
    "pn.go": "Cut the internet off",
    "pn.ask": "Cut the internet off?",
    "pn.ask.body": "Calls, downloads and online games will disconnect at once, and so will your printer and other devices on your home network. You can turn the internet back on with one click. It also comes back by itself after {time}.",
    "pn.on": "The internet is cut off",
    "pn.on.sub": "It comes back by itself at the latest: {when}. Dwarpal keeps protecting this PC.",
    "pn.off": "Turn the internet back on",
    "pn.done": "The internet is cut off.",
    "pn.back": "The internet is back on.",
    "pn.problem": "Problem: {why}.",
    "pn.copy.pending": "Making a restore point...",
    "pn.copy.done": "A restore point was made.",
    "pn.copy.failed": "No restore point was made: {why}",
    "pn.programs": "Started in the 30 minutes before",
    "pn.programs.none": "No programs were started in the 30 minutes before.",
    "pn.programs.more": "And {n} more.",
    "pn.startup": "New startup programs in the last day",
    "pn.events": "Unusual behaviour",
    "na.title": "Internet use by app",
    "na.sub": "Shows which programs are connected to the internet, and warns you once when a new, unsigned program from Downloads, the desktop or a temporary folder goes online. Games are left alone.",
    "na.stopped": "Protection is off, so there are no warnings right now.",
    "na.loading": "Checking which programs are online...",
    "na.none": "No program is using the internet right now.",
    "na.first": "First seen {when}",
    "na.udp": "Windows doesn't record where to",
    "na.more": "{n} more",
    "na.all": "Show all {n}",
    "na.less": "Show fewer",
    "na.games.one": "{n} game or excluded program is not shown.", "na.games.other": "{n} game or excluded programs are not shown.",
    "na.unknown": "Unknown",
    "na.blocked": "Blocked",
    "na.block": "Block",
    "na.unblock": "Unblock",
    "na.allow": "Allow",
    "na.blocked.title": "Blocked programs",
    "na.fwoff": "Windows Firewall is off, so blocked programs can still go online.",
    "na.ask": "Block {name}?",
    "na.ask.body": "It won't be able to use the internet or your home network until you unblock it.",
    "na.done": "{name} is blocked.",
    "na.undone": "{name} can use the internet again.",
    "na.allowed": "Dwarpal won't warn about {name} again.",
    "lock.title": "Settings lock",
    "lock.sub": "Ask for a PIN before protection is turned off or weakened: pausing protection, switching shields off, adding exclusions or trusted files, and restoring from quarantine. Turning protection on never asks.",
    "lock.limit": "This stops other people who use this PC. It doesn't stop an administrator, or malware that already has administrator rights.",
    "lock.loose": "Protection runs in your account, not as a Windows service, so someone who knows Dwarpal's files can get around the lock.",
    "lock.since": "On since {when}.",
    "lock.change": "Change PIN",
    "lock.forgot": "Forgot the PIN?",
    "lock.forgot.sub": "An administrator can remove the lock without it. Windows asks for permission, and it's recorded in Activity.",
    "lock.remove": "Remove lock",
    "lock.remove.title": "Remove the lock without the PIN?",
    "lock.remove.body": "Anyone who uses this PC can then change Dwarpal's settings, until you set a new PIN.",
    "lock.removed": "The settings lock was removed.",
    "lock.set.title": "Choose a PIN",
    "lock.set.body": "Use at least 6 digits, or a password with at least 8 characters. Dwarpal can't show it to you later.",
    "lock.change.title": "Change the PIN",
    "lock.current": "Current PIN",
    "lock.new": "New PIN",
    "lock.again": "New PIN again",
    "lock.differ": "The two PINs are not the same.",
    "lock.missing": "Fill in every box.",
    "lock.done.on": "The settings lock is on.",
    "lock.done.off": "The settings lock is off.",
    "lock.done.changed": "The PIN was changed.",
    "lock.ask.title": "Enter the PIN",
    "lock.ask.body": "Dwarpal's settings are locked, and this change makes protection weaker. Forgot the PIN? An administrator can remove the lock on the Settings page.",
    "lock.pin": "PIN",
    "lock.continue": "Continue",
    "lock.cancelled": "No PIN was entered, so nothing was changed.",
    "k.lock": "Settings lock",
    "wk.title": "The last seven days",
    "wk.sub": "From this PC's own records. Nothing is sent anywhere.",
    "wk.files": "files checked",
    "wk.quarantined": "moved to quarantine",
    "wk.serious": "serious alerts",
    "wk.repaired": "files repaired",
    "wk.sites": "site lookups blocked",
    "wk.scripts": "scripts blocked",
    "wk.since": "Files and sites are counted since {when}.",
    "wk.source": "Quarantine, alert, repair and script numbers come from the list below, so clearing it clears them too.",
    "wk.db": "Detection database updated {when}.",
    "wk.db.none": "The detection database has not been downloaded yet.",
    "wk.scan": "Last full scan {when}: {files}, {threats}.",
    "wk.scan.none": "No full scan has finished yet.",
    "wk.fine": "Nothing needs your attention.",
    "wk.open": "Open",
    "wk.a.off": "Protection is off",
    "wk.a.db_none": "The detection database has not been downloaded",
    "wk.a.db_old": "The detection database is {n} days old",
    "wk.a.scan_none": "No full scan has finished yet",
    "wk.a.scan_old": "The last full scan was {n} days ago",
    "wk.a.apps.one": "{n} outdated app has known security holes",
    "wk.a.apps.other": "{n} outdated apps have known security holes",
    "wk.a.dns": "The DNS guard stopped working",
    "wk.a.update": "A new version of Dwarpal is ready",
    "wk.notify": "Weekly notification",
    "wk.notify.sub": "One quiet notification a week. Never during a game or a full-screen app, and never right after Windows starts.",
    "lk.group": "Leaked passwords",
    "lk.title": "Check a password",
    "lk.sub": "See whether a password has turned up in a known data leak.",
    "lk.agree": "Agree and turn on",
    "lk.stop": "Turn this check off",
    "lk.placeholder": "Password to check",
    "lk.check": "Check",
    "lk.privacy": "Only the first 5 characters of the password's fingerprint are sent. The password is not saved.",
    "lk.found.one": "Seen {n} time in known leaks. Change it everywhere you use it, and pick a new password for each site.",
    "lk.found.other": "Seen {n} times in known leaks. Change it everywhere you use it, and pick a new password for each site.",
    "lk.clean": "Not found in the leaks this service knows. That doesn't prove it's strong. Keep it long, and use it on one site only.",
  },
};

const LANG = T[BOOT.lang] ? BOOT.lang : "en";
function t(key, vars) {
  let s = (T[LANG] && T[LANG][key]) ?? T.en[key] ?? key;
  if (vars) s = s.replace(/\{(\w+)\}/g, (m, k) => (vars[k] ?? m));
  return s;
}
function tn(key, n, vars) {
  const num = Number(n) || 0;
  return t(`${key}.${num === 1 ? "one" : "other"}`, Object.assign({ n: num.toLocaleString() }, vars));
}
function applyStatic() {
  document.querySelectorAll("[data-t]").forEach(el => { el.textContent = t(el.dataset.t); });
  document.querySelectorAll("[data-t-title]").forEach(el => { el.title = t(el.dataset.tTitle); });
  document.querySelectorAll("#nav a, .nav-end a").forEach(a => { const s = a.querySelector("span"); if (s) a.title = s.textContent; });
}

const pending = new Map();
let nextId = 1;
const S = {
  status: null, alerts: null, quarantine: null, dns: null, scan: null, dev: {}, page: "overview", sub: null, filter: "all", lastKey: "",
  checkup: null, reboot: {}, usb: null, usbJob: null, full: null, ext: null, pup: null, startup: null, privacy: null, details: null, devInfo: null, dbStatus: null, panic: null, net: null, wifi: null, netAll: false,
};

function request(cmd, args, hidden) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    window.ipc.postMessage(JSON.stringify(Object.assign({}, hidden, { id, cmd, args })));
  });
}
function replyError(data) {
  if (!data || !data.lock) return new Error(String(data));
  return Object.assign(new Error(data.message), { lock: data.lock });
}
let pinTurn = Promise.resolve();
function callWithPin(cmd, args, hidden, first) {
  const run = pinTurn.then(async () => {
    let note = first.lock === "refused" ? first.message : "";
    for (;;) {
      const v = await askHidden({ title: t("lock.ask.title"), body: t("lock.ask.body"), note, fields: [t("lock.pin")], confirm: t("lock.continue") });
      if (!v) throw new Error(t("lock.cancelled"));
      try { return await request(cmd, args, Object.assign({}, hidden, { pin: v[0] })); }
      catch (e) { if (!e.lock) throw e; note = e.message; }
    }
  });
  pinTurn = run.catch(() => {});
  return run;
}
function call(cmd, args = {}, hidden = null) {
  return request(cmd, args, hidden).catch(e => { if (e.lock) return callWithPin(cmd, args, hidden, e); throw e; });
}
function post(msg) { window.ipc.postMessage(JSON.stringify(msg)); }
function win(cmd) {
  if (cmd === "theme") return setTheme(ROOT.dataset.theme === "light" ? "dark" : "light");
  post({ cmd: "win." + cmd });
}

const systemLight = matchMedia("(prefers-color-scheme: light)");
S.theme = ["light", "dark"].includes(BOOT.theme) ? BOOT.theme : "system";
function setTheme(pref, animate = true) {
  S.theme = pref;
  const light = pref === "light" || (pref === "system" && systemLight.matches);
  if (animate) ROOT.classList.add("theming");
  ROOT.dataset.theme = light ? "light" : "dark";
  const b = document.getElementById("theme-btn");
  if (b) { b.innerHTML = icon(light ? "moon" : "sun").s; b.title = t(light ? "win.to_dark" : "win.to_light"); }
  post({ cmd: "win.theme", theme: pref, dark: !light });
  setTimeout(() => ROOT.classList.remove("theming"), 320);
  if (S.page === "settings") render();
}
systemLight.addEventListener("change", () => { if (S.theme === "system") setTheme("system"); });
function setMaximized(on) {
  ROOT.classList.toggle("maximized", on);
  const b = document.getElementById("max-btn");
  if (b) { b.innerHTML = icon(on ? "restore" : "max").s; b.title = t(on ? "win.restore" : "win.maximize"); }
}

const here = (page, sub = null) => S.page === page && S.sub === sub;

window.__dwarpalReceive = (msg) => {
  if (msg.type === "reply") {
    const p = pending.get(msg.id);
    if (!p) return;
    pending.delete(msg.id);
    msg.ok ? p.resolve(msg.data) : p.reject(replyError(msg.data));
  } else if (msg.type === "status") {
    S.status = Object.assign({}, S.status || {}, msg);
    if (msg.fresh && S.alerts) S.alerts = msg.fresh.slice().reverse().concat(S.alerts);
    if (msg.fresh && msg.fresh.some(a => a.quarantine_id)) S.quarantine = null;
    paintChrome();
    loadPanic();
    refreshIfChanged();
    if (here("scan") && S.fullJob?.phase !== "running") refreshFull();
    if (here("scan", "usb") && !S.usbJob?.live) call("usb.status").then(v => { const k = JSON.stringify(v.drives); if (k !== JSON.stringify(S.usb?.drives)) { S.usb = v; render(); } }).catch(() => {});
  } else if (msg.type === "scan") {
    S.scan = Object.assign({}, S.scan || {}, msg);
    if (here("scan")) render();
    if (msg.phase === "done" && msg.found) toast(t("scan.done_found", { items: tn("unit.item", msg.found) }), true);
  } else if (msg.type === "usb") {
    S.usbJob = Object.assign({}, msg, { live: msg.phase === "scanning" });
    if (!S.usbJob.live) call("usb.status").then(v => { S.usb = v; if (here("scan", "usb")) render(); }).catch(() => {});
    if (msg.phase === "done") toast(msg.summary, !msg.threats, !!msg.threats);
    if (msg.phase === "error") toast(msg.error, false, true);
    if (here("scan", "usb")) render();
  } else if (msg.type === "full") {
    S.fullJob = msg;
    if (msg.phase === "done") toast(t("full.done", { files: tn("unit.file", msg.files), threats: tn("unit.threat", msg.threats) }), !msg.threats, !!msg.threats);
    if (msg.phase === "paused") toast(t("full.paused", { reason: msg.reason }));
    if (msg.phase === "error") toast(msg.error, false, true);
    if (msg.phase !== "running") refreshFull();
    if (here("scan")) render();
  } else if (msg.type === "update") {
    S.update = msg.data;
    if (here("settings")) render();
  } else if (msg.type === "db") {
    toast(msg.text, msg.ok, !msg.ok);
    if (S.dbStatus) S.dbStatus.updating = false;
    if (S.page === "protection" || S.page === "overview") load(S.page);
  } else if (msg.type === "apps") {
    S.apps = Object.assign({}, S.apps || {}, { job: msg.job, scanning: msg.phase === "rescanning" });
    if (msg.phase === "result" && msg.job && msg.job.results && msg.job.results.length) {
      const last = msg.job.results[msg.job.results.length - 1];
      toast(last.ok ? `${last.id}: ${t("apps.updated")}` : `${last.id}: ${t("apps.failed", { msg: last.message || "" })}`, last.ok, !last.ok);
    }
    if (msg.phase === "done") { toast(t("apps.all_done"), true); loadApps(false); }
    if (here("scan", "apps")) render();
  } else if (msg.type === "route") {
    go(msg.route);
  } else if (msg.type === "win") {
    setMaximized(!!msg.maximized);
  }
};

class Raw { constructor(s) { this.s = s; } }
const raw = (s) => new Raw(s);
const esc = (v) => String(v ?? "").replace(/[&<>"'`]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" }[c]));
function html(strings, ...values) {
  let out = strings[0];
  values.forEach((v, i) => {
    if (v instanceof Raw) out += v.s;
    else if (Array.isArray(v)) out += v.map(x => (x instanceof Raw ? x.s : esc(x))).join("");
    else if (v === false || v === null || v === undefined) out += "";
    else out += esc(v);
    out += strings[i + 1];
  });
  return raw(out);
}
const icon = (name, cls = "ic") => raw(`<svg class="${cls}"><use href="#i-${name}"/></svg>`);
const $ = (sel, root = document) => root.querySelector(sel);
const uac = () => html`<span class="uac" title="${t("admin.hint")}">${icon("uac")}</span>`;
const adminIcon = (need) => (need ? icon("uac", "ic shield-admin") : "");

function shortPath(p, max = 70) {
  p = String(p || "");
  if (p.length <= max) return p;
  const keep = max - 3;
  return p.slice(0, Math.ceil(keep * 0.4)) + "..." + p.slice(p.length - Math.floor(keep * 0.6));
}
function baseName(p) { return String(p || "").split(/[\\/]/).filter(Boolean).pop() || p; }
function isPath(p) { return /^([a-z]:\\|\\\\)/i.test(String(p || "")); }
function bytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}
function when(v) {
  if (!v) return "";
  const d = new Date(String(v).replace(" ", "T"));
  if (isNaN(d)) return v;
  const s = (Date.now() - d) / 1000;
  if (s < 60 && s > -60) return t("time.now");
  if (s > 0 && s < 3600) return t("time.min", { n: Math.floor(s / 60) });
  const hm = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const today = new Date(); const y = new Date(Date.now() - 864e5);
  if (d.toDateString() === today.toDateString()) return t("time.today", { time: hm });
  if (d.toDateString() === y.toDateString()) return t("time.yesterday", { time: hm });
  return d.toLocaleDateString([], { day: "numeric", month: "short" }) + " " + hm;
}

function toast(text, good = false, bad = false) {
  if (!text) return;
  const el = document.createElement("div");
  el.className = "toast" + (bad ? " bad" : "");
  el.innerHTML = html`${icon(bad ? "alert" : good ? "check" : "shield")}<div>${text}</div>`.s;
  $("#toasts").appendChild(el);
  setTimeout(() => { el.classList.add("leave"); setTimeout(() => el.remove(), 220); }, bad ? 6500 : 3800);
}

function dialog({ title, body, confirm = t("common.ok"), danger = false, check = null, cancel = t("common.cancel"), admin = false }) {
  return new Promise((resolve) => {
    const m = $("#modal");
    m.innerHTML = html`<div class="dialog" role="dialog" aria-modal="true">
      <h2>${title}</h2><p>${body}</p>
      ${check ? html`<label class="check"><input type="checkbox" id="dlg-check"><span><b>${check.label}</b><br><span class="faint small">${check.hint}</span></span></label>` : ""}
      <div class="actions">
        <button class="btn ghost" data-dlg="no">${cancel}</button>
        <button class="btn ${danger ? "danger" : "primary"}" data-dlg="yes">${adminIcon(admin)}${confirm}</button>
      </div></div>`.s;
    m.hidden = false;
    const done = (ok) => { const c = $("#dlg-check"); m.hidden = true; m.innerHTML = ""; resolve(ok ? { ok: true, checked: !!(c && c.checked) } : null); };
    m.onclick = (e) => {
      const b = e.target.closest("[data-dlg]");
      if (b) done(b.dataset.dlg === "yes");
      else if (e.target === m) done(false);
    };
    setTimeout(() => $('[data-dlg="yes"]', m)?.focus(), 30);
  });
}

async function copyText(area) {
  try {
    await navigator.clipboard.writeText(area.value);
    return true;
  } catch (_) {
    area.focus();
    area.select();
    return document.execCommand("copy");
  }
}

function reportDialog({ title, body, text, kind }) {
  const m = $("#modal");
  m.innerHTML = html`<div class="dialog wide" role="dialog" aria-modal="true">
    <h2>${title}</h2><p>${body}</p>
    <textarea class="field area report" spellcheck="false" autocomplete="off" aria-label="${t("rp.text")}">${text}</textarea>
    <p class="faint small">${t("rp.note")}</p>
    <div class="actions">
      <button class="btn ghost" data-dlg="no">${t("common.close")}</button>
      <button class="btn" data-dlg="copy">${icon("copy")}${t("rp.copy")}</button>
      <button class="btn primary" data-dlg="post">${t("rp.post")}</button>
    </div></div>`.s;
  m.hidden = false;
  const area = $("textarea", m);
  const close = () => { m.hidden = true; m.innerHTML = ""; };
  m.onclick = async (e) => {
    const b = e.target.closest("[data-dlg]");
    if (!b) return;
    if (b.dataset.dlg === "no") { close(); return; }
    const post = b.dataset.dlg === "post";
    if (!(await copyText(area))) { toast(t("rp.copy.failed"), false, true); return; }
    toast(t(post ? "rp.copied.paste" : "rp.copied"), true);
    if (!post) return;
    try { await call("report.open", { kind }); close(); } catch (err) { toast(err.message || String(err), false, true); }
  };
  setTimeout(() => { area.focus(); area.setSelectionRange(0, 0); area.scrollTop = 0; }, 30);
}

function askHidden({ title, body, note = "", fields, confirm, admin = false, problem = null }) {
  return new Promise((resolve) => {
    const m = $("#modal");
    m.innerHTML = html`<div class="dialog" role="dialog" aria-modal="true">
      <h2>${title}</h2><p>${body}</p>
      <div class="fields">${fields.map(label => html`<label>${label}<input class="field" type="password" autocomplete="off" spellcheck="false" maxlength="128"></label>`)}
        <p class="wrong" role="alert">${note}</p></div>
      <div class="actions">
        <button class="btn ghost" data-dlg="no">${t("common.cancel")}</button>
        <button class="btn primary" data-dlg="yes">${adminIcon(admin)}${confirm}</button>
      </div></div>`.s;
    m.hidden = false;
    const boxes = [...m.querySelectorAll("input")];
    const done = (value) => { boxes.forEach(x => { x.value = ""; }); m.onclick = null; m.onkeydown = null; m.hidden = true; m.innerHTML = ""; resolve(value); };
    const submit = () => {
      const values = boxes.map(x => x.value);
      const wrong = values.some(v => !v) ? t("lock.missing") : problem ? problem(values) : "";
      if (!wrong) return done(values);
      $(".wrong", m).textContent = wrong;
      (boxes.find(x => !x.value) || boxes[boxes.length - 1]).focus();
    };
    m.onclick = (e) => {
      const b = e.target.closest("[data-dlg]");
      if (b) b.dataset.dlg === "yes" ? submit() : done(null);
    };
    m.onkeydown = (e) => { if (e.key === "Enter" && e.target.matches("input")) { e.preventDefault(); submit(); } };
    setTimeout(() => boxes[0].focus(), 30);
  });
}

async function act(btn, fn, okText) {
  if (btn) btn.classList.add("busy");
  try {
    const r = await fn();
    if (okText) toast(typeof okText === "function" ? okText(r) : okText, true);
    return r;
  } catch (e) {
    toast(e.message || String(e), false, true);
  } finally {
    if (btn && btn.isConnected) btn.classList.remove("busy");
  }
}

const PAGE_KEYS = ["overview", "scan", "checkup", "activity", "quarantine", "protection", "privacy", "network", "developer", "settings"];
const SUBS = ["scan/usb", "scan/extensions", "scan/adware", "scan/apps", "protection/startup", "network/links"];

function paintTitle() {
  const h = $("#title");
  if (S.sub) h.innerHTML = html`<span class="crumb" data-go="${S.page}">${t("nav." + S.page)}</span>${icon("chev")}<span>${t("sub." + S.page + "/" + S.sub)}</span>`.s;
  else h.textContent = t("nav." + S.page);
}

const NAV = { token: 0, seen: new Set(), pending: false, html: null };
function go(route) {
  route = route || "overview";
  const [page, arg] = route.split("/");
  S.page = PAGE_KEYS.includes(page) ? page : "overview";
  S.sub = SUBS.includes(`${S.page}/${arg}`) ? arg : null;
  S.leak = null;
  document.querySelectorAll("#nav a, .nav-end a").forEach(a => a.classList.toggle("on", a.dataset.go === S.page));
  const token = ++NAV.token;
  const key = S.sub ? `${S.page}/${S.sub}` : S.page;
  const first = !NAV.seen.has(key);
  NAV.seen.add(key);
  NAV.pending = first && S.booted;
  const show = () => {
    if (token !== NAV.token) return;
    NAV.pending = false;
    paintTitle();
    S.lastKey = "";
    S.enter = S.booted;
    render();
  };
  const loaded = load(S.page, S.sub);
  if (NAV.pending) Promise.race([loaded.catch(() => {}), new Promise(r => setTimeout(r, 400))]).then(show);
  else show();
  if (S.page === "activity" && S.status && S.status.unseen) call("alerts.seen").then(() => { S.status.unseen = 0; paintChrome(); });
  if (S.page === "scan" && arg === "quick" && !(S.scan && ["walking", "scanning"].includes(S.scan.phase))) startScan(null, "quick");
  if (here("scan", "extensions") && !S.ext) runExtensions();
  if (here("scan", "adware") && !S.pup) runPup();
  if (here("scan", "apps")) loadApps(false);
  if (here("overview") && arg === "panic") loaded.then(() => panicAsk());
  if (S.page === "checkup" && !S.checkup && !S.checkupBusy) runCheckup();
}

async function load(page, sub = null) {
  const jobs = [];
  const need = (cond, fn) => { if (cond) jobs.push(fn().catch(e => toast(e.message, false, true))); };
  const st = async () => { S.status = Object.assign({}, S.status, await call("status")); };
  need(["overview", "protection", "privacy", "developer", "settings"].includes(page) && !sub, st);
  need(page === "overview" || page === "protection", async () => { S.db = await call("db.location").catch(() => S.db); });
  need(page === "protection" && !sub, async () => { S.dbStatus = await call("db.status").catch(() => S.dbStatus); });
  need(page === "protection" && !sub, async () => { S.details = await call("protection.details"); });
  need(page === "protection" && !sub, async () => { S.snap = await call("snapshots.status").catch(() => S.snap); });
  need(page === "protection" && !sub, async () => { S.behavior = await call("behavior.status").catch(() => S.behavior); });
  need(page === "protection" && !sub, async () => { S.keyboards = await call("keyboard.status").catch(() => S.keyboards); });
  if (page === "protection" && !sub) loadWinsec(false);
  if (page === "network" && !sub) loadNet();
  if (page === "overview") loadPanic();
  need(page === "protection" && sub === "startup", async () => { S.startup = await call("persistence.list"); });
  need(page === "settings", async () => { S.update = await call("update.status").catch(() => S.update); });
  need(page === "overview" || page === "activity", async () => { S.alerts = await call("alerts.list"); });
  need(page === "quarantine", async () => { S.quarantine = await call("quarantine.list"); });
  need(page === "network", async () => { S.dns = await call("dns.overview"); });
  need(page === "network", async () => { S.guard = await call("dnsguard.status").catch(() => S.guard); });
  need(page === "network" && !sub, loadNetwork);
  need(page === "activity", async () => { S.week = await call("weekly.summary").catch(() => S.week); });
  need(page === "privacy", async () => { S.privacy = await call("privacy.status"); });
  need(page === "privacy", async () => { S.pwned = await call("pwned.status").catch(() => S.pwned); });
  need(page === "privacy", async () => { S.remote = await call("remote.status").catch(() => S.remote); });
  need(page === "developer", async () => { S.devInfo = await call("dev.status"); });
  need(page === "developer", async () => { S.runguard = await call("runguard.status").catch(() => S.runguard); });
  need(page === "scan" && (!sub || sub === "usb"), async () => { S.usb = await call("usb.status"); });
  need(page === "scan" && !sub, async () => { S.full = await call("full.status"); });
  await Promise.all(jobs);
  if (here(page, sub)) renderIfDifferent();
  paintChrome();
  watchDb();
}

function dbProgressView(ds) {
  const p = ds.progress || {};
  const known = p.total > 0;
  const done = known ? Math.min(p.done || 0, p.total) : p.done || 0;
  const pct = known ? Math.floor(done / p.total * 100) : 0;
  return {
    step: t(`db.step.${p.step || "starting"}`),
    known, pct,
    percent: known ? `${pct}%` : "",
    detail: known ? t(p.step === "importing" ? "db.progress.reading" : "db.progress", { done: bytes(done), total: bytes(p.total), left: bytes(p.total - done) })
      : done ? t("db.progress.unknown", { done: bytes(done) }) : t("db.progress.wait"),
  };
}
function dbProgress(ds) {
  const v = dbProgressView(ds);
  return html`<div class="db-progress" id="dbprog">
    <div class="db-progress-head"><span id="dbprog-step">${v.step}</span><b id="dbprog-pct">${v.percent}</b></div>
    <div class="progress ${v.known ? "" : "indeterminate"}" id="dbprog-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${v.pct}"><i style="${v.known ? `width:${v.pct}%` : ""}"></i></div>
    <p class="faint small" id="dbprog-detail">${v.detail}</p></div>`;
}
function paintDbProgress() {
  const bar = $("#dbprog-bar");
  if (!bar) return false;
  const v = dbProgressView(S.dbStatus || {});
  $("#dbprog-step").textContent = v.step;
  $("#dbprog-pct").textContent = v.percent;
  $("#dbprog-detail").textContent = v.detail;
  bar.classList.toggle("indeterminate", !v.known);
  bar.setAttribute("aria-valuenow", v.pct);
  bar.firstElementChild.style.width = v.known ? `${v.pct}%` : "";
  return true;
}

let DB_POLL = null;
function watchDb() {
  const updating = !!(S.dbStatus && S.dbStatus.updating);
  if (DB_POLL || !(updating || Date.now() < (S.dbExpect || 0)) || S.page !== "protection") return;
  DB_POLL = setTimeout(async () => {
    DB_POLL = null;
    if (S.page !== "protection") return;
    const was = !!(S.dbStatus && S.dbStatus.updating);
    S.dbStatus = await call("db.status").catch(() => S.dbStatus);
    if (was && S.dbStatus && !S.dbStatus.updating) S.db = await call("db.location").catch(() => S.db);
    const still = was && S.dbStatus && S.dbStatus.updating;
    if (S.page === "protection" && !S.sub && !(still && paintDbProgress())) renderIfDifferent();
    watchDb();
  }, 1000);
}

function pageKey() {
  const st = S.status || {};
  if (S.sub) return null;
  switch (S.page) {
    case "overview": return JSON.stringify([st.running, st.unseen, st.threats, st.healed, st.quarantined, st.gaming, st.firewall, st.dns, st.web, st.autostart, st.watch, st.protected, st.projects, st.settings, st.shields, st.remote, panicKey(st), (S.alerts || []).length, S.db && S.db.confirmed]);
    case "protection": return JSON.stringify([st.settings, st.watch, st.protected, st.running, st.service, S.db]);
    case "settings": return JSON.stringify([st.settings, st.trusted, st.autostart, st.service, st.lock, S.update]);
    case "privacy": return JSON.stringify([st.settings, st.remote]);
    case "developer": return JSON.stringify([st.projects, st.settings, st.globalHooks]);
    case "network": return JSON.stringify([st.firewall, st.dns, st.web, st.running]);
    case "quarantine": return JSON.stringify([st.quarantined]);
    default: return null;
  }
}
function refreshIfChanged() {
  if (S.page === "quarantine" && S.status && S.quarantine && S.status.quarantined !== S.quarantine.length) { load("quarantine"); return; }
  const k = pageKey();
  if (k !== null && k !== S.lastKey) { S.lastKey = k; render(); }
}

function paintChrome() {
  const st = S.status;
  $("#version").textContent = t("version", { v: BOOT.version || "" });
  if (!st) return;
  $("#nav-q").textContent = st.quarantined ? st.quarantined : "";
  $("#nav-a").textContent = st.unseen ? st.unseen : "";
  const issues = S.checkup ? S.checkup.checks.filter(c => !c.ignored && (c.status === "risk" || c.status === "warning")).length : 0;
  $("#nav-c").textContent = issues ? issues : "";
  const state = st.panic && st.panic.active ? ["warn", t("chrome.offline"), t("chrome.offline.sub")]
    : !st.running ? ["warn", t("chrome.off"), t("chrome.off.sub")]
    : st.unseen ? ["bad", t("chrome.attention"), tn("unit.alert", st.unseen) + "."]
    : ["", t("chrome.protected"), st.gaming ? t("chrome.gaming") : t("chrome.quiet")];
  $("#side-foot").innerHTML = html`<div class="mini"><div class="row"><span class="dot ${state[0]}"></span>${state[1]}</div><p>${state[2]}</p></div>`.s;
}

function render() {
  if (NAV.pending) return;
  const fn = S.sub ? SUBPAGES[`${S.page}/${S.sub}`] : PAGES[S.page];
  const page = $("#page");
  page.classList.toggle("enter", !!S.enter);
  S.enter = false;
  const out = fn ? fn().s : "";
  page.innerHTML = out;
  NAV.html = out;
  S.lastKey = pageKey() ?? "";
}
function renderIfDifferent() {
  if (NAV.pending) return;
  const fn = S.sub ? SUBPAGES[`${S.page}/${S.sub}`] : PAGES[S.page];
  const out = fn ? fn().s : "";
  if (out === NAV.html) { S.lastKey = pageKey() ?? ""; return; }
  S.lastKey = "";
  render();
}

const loading = (text) => html`<div class="glass card stack"><div class="progress indeterminate"><i></i></div>${text ? html`<p class="faint small">${text}</p>` : ""}</div>`;
const empty = (title, sub) => html`<div class="empty"><b>${title}</b>${sub}</div>`;
const setting = (key) => !!(S.status && S.status.settings && S.status.settings[key]);
const sw = (key, on = setting(key)) => html`<div class="switch ${on ? "on" : ""}" role="switch" tabindex="0" aria-checked="${on ? "true" : "false"}" data-setting="${key}"></div>`;
const adminHint = () => (S.status && S.status.hardened ? uac() : "");
function row({ ic, tone = "", title, sub, key, control, line, nested = false, admin = true }) {
  return html`<div class="setting ${nested ? "nested" : ""}">${ic ? html`<div class="badge-ic ${tone}">${icon(ic)}</div>` : ""}
    <div class="body"><div class="title">${title}${key && admin ? adminHint() : ""}</div>${sub ? html`<div class="sub">${sub}</div>` : ""}${line ? html`<div class="line">${line}</div>` : ""}</div>
    ${control !== undefined ? control : key ? sw(key) : ""}</div>`;
}
function linkRow(ic, title, sub, to) {
  return html`<div class="setting link" data-go="${to}" tabindex="0"><div class="badge-ic">${icon(ic)}</div>
    <div class="body"><div class="title">${title}</div><div class="sub">${sub}</div></div>${icon("chev")}</div>`;
}
async function loadNetwork() {
  try { S.wifi = await call("network.check"); S.wifiError = ""; }
  catch (e) { S.wifiError = e.message || String(e); }
}
function networkCard() {
  const n = S.wifi;
  const status = (n && n.status) || {};
  const report = (n && n.report) || {};
  const links = report.links || [];
  const on = setting("network.enabled");
  const badge = tone => icon(tone === "ok" ? "check" : tone === "warn" ? "alert" : "info");
  const linkView = l => html`<h3 class="group-title">${[l.adapter, l.category ? t("net.wifi." + l.category) : ""].filter(Boolean).join(" · ")}</h3>
    <div class="list">${l.lines.map(x => html`<div class="item"><div class="badge-ic ${x.tone === "info" ? "" : x.tone}">${badge(x.tone)}</div>
      <div class="body"><div class="sub" style="white-space:normal">${x.text}</div></div></div>`)}</div>
    ${l.can_accept ? html`<div class="actions"><button class="btn sm" data-act="net-accept">${adminHint()}${t("net.wifi.accept")}</button></div>` : ""}`;
  return html`<div class="glass card">
    <div class="section-head"><div><h2>${t("net.wifi")}</h2><p class="faint small" style="margin-top:2px">${t("net.wifi.sub")}</p></div>
      <button class="btn sm ghost" data-act="net-check">${icon("refresh")}${t("net.wifi.check")}</button></div>
    ${S.wifiError ? html`<div class="callout warn">${icon("alert")}<div>${t("net.wifi.failed", { why: S.wifiError })}</div></div>`
      : !n ? html`<p class="faint small">${t("net.wifi.checking")}</p>`
      : links.length ? links.map(linkView) : html`<p class="faint small">${t("net.wifi.none")}</p>`}
    ${report.sign_in ? html`<p class="faint small">${t("net.wifi.signin")}</p>` : ""}
    ${row({ title: t("net.wifi.auto"), sub: t("net.wifi.auto.sub"), key: "network.enabled", line: on && n && !status.active ? t("net.wifi.inactive", { why: status.message || "" }) : "" })}
  </div>`;
}
function keyboardRows() {
  const k = S.keyboards;
  const on = setting("keyboard.enabled");
  const line = !on || !k ? "" : !k.active ? t("pr.kb.inactive", { why: k.message || "" })
    : [t("pr.kb.known", { n: (k.known || []).length }), k.commands ? "" : t("pr.kb.nocommands")].filter(Boolean).join(" ");
  const risky = d => (d.signs || []).some(x => x === "storage" || x === "board");
  return html`${row({ ic: "usb", tone: on ? (!k ? "" : k.active ? "ok" : "warn") : "", title: t("pr.kb"), sub: t("pr.kb.sub"), key: "keyboard.enabled", line })}
    ${((k && k.review) || []).slice(0, 8).map(d => row({ title: d.name, sub: t(d.typed_commands ? "pr.kb.typed" : risky(d) ? "pr.kb.risky" : "pr.kb.new", { when: when(d.first_seen) }), nested: true,
      control: html`<button class="btn sm" data-act="kb-mine" data-id="${d.id}">${adminHint()}${t("pr.kb.mine")}</button>` }))}`;
}
function guardSection(g) {
  const on = !!(g && g.enabled);
  const s = (g && g.stats) || {};
  const line = !g ? "" : !on ? t("net.guard.off")
    : g.running && (g.active || g.port !== 53) ? (g.active ? t("net.guard.today", { q: (s.queries_today || 0).toLocaleString(), b: (s.blocked_today || 0).toLocaleString() }) : t("net.guard.test_mode", { port: g.port }))
    : t("net.guard.waiting");
  const top = on ? (g.top || []) : [];
  return html`<div class="setting"><div class="badge-ic ${on && g.active ? "ok" : ""}">${icon("shield")}</div>
      <div class="body"><div class="title">${t("net.guard")}</div><div class="sub">${t("net.guard.sub")}</div>${line ? html`<div class="line">${line}</div>` : ""}</div>
      <button class="btn ${on ? "" : "primary"}" data-act="dns-guard" data-on="${on ? "0" : "1"}">${adminIcon(true)}${on ? t("common.turn_off") : t("common.turn_on")}</button></div>
    ${on && g.failed ? html`<p class="faint small">${t("net.guard.failed", { when: when(g.failed), why: g.error || "" })}</p>` : ""}
    ${top.length ? html`<h3 class="group-title">${t("net.guard.top")}</h3><div class="glass rows list">${top.map(x => html`<div class="item">
      <div class="badge-ic warn">${icon("globe")}</div><div class="body"><div class="title">${x.domain}</div><div class="sub">${tn("unit.lookup", x.count)}</div></div></div>`)}</div>` : ""}`;
}

const panicKey = (st) => { const p = st.panic || {}; const r = (S.panic || {}).report || {}; return [p.active, p.started, p.problem, p.minutes, S.panicBusy, r.started, r.copy_state]; };
async function loadPanic() {
  const p = (S.status || {}).panic || {};
  if (!p.active) { S.panic = null; return; }
  const r = S.panic && S.panic.started === p.started ? S.panic.report : null;
  if (S.panicLoading || (r && r.copy_state !== "pending")) return;
  S.panicLoading = true;
  S.panic = await call("panic.status").catch(() => S.panic);
  S.panicLoading = false;
  refreshIfChanged();
}
function panicPrograms(list) {
  return list.map(p => html`<div class="item wrap"><div class="badge-ic ${p.signed ? "" : "warn"}">${icon(p.signed ? "apps" : "eye")}</div>
    <div class="body"><div class="title">${p.name}</div><div class="sub" title="${p.path}">${p.signer} · ${when(p.started)} · ${shortPath(p.path, 70)}</div></div>
    <button class="btn sm ghost" data-act="reveal" data-path="${p.path}">${t("set.open")}</button></div>`);
}
function panicLines(title, ic, list) {
  return list && list.length ? html`<p class="eyebrow" style="margin-top:12px">${title}</p><div class="list">${list.map(l => html`<div class="item">
    <div class="badge-ic">${icon(ic)}</div><div class="body"><div class="title">${l.title}</div><div class="sub" title="${l.detail}">${when(l.time)} · ${shortPath(l.detail, 80)}</div></div></div>`)}</div>` : "";
}
function panicCard(st) {
  const p = st.panic || {};
  const time = tn("unit.minute", p.minutes || 60);
  const problem = p.problem ? t("pn.problem", { why: p.problem }) : "";
  const busy = S.panicBusy ? "busy" : "";
  if (!p.active) return html`<div class="glass card">${row({ ic: "power", title: t("pn.title"), sub: t("pn.sub", { time }), line: problem,
    control: html`<button class="btn danger ${busy}" data-act="panic-on">${adminIcon(true)}${t("pn.go")}</button>` })}</div>`;
  const r = S.panic && S.panic.started === p.started ? S.panic.report : null;
  const copy = r && ["pending", "done", "failed"].includes(r.copy_state) ? t("pn.copy." + r.copy_state, { why: r.copy_text || "" }) : "";
  return html`<div class="glass card">
    ${row({ ic: "power", tone: "warn", title: t("pn.on"), sub: p.until_text ? t("pn.on.sub", { when: when(p.until_text) }) : "", line: [copy, problem].filter(Boolean).join(" "),
      control: html`<button class="btn primary" data-act="panic-off">${adminIcon(true)}${t("pn.off")}</button>` })}
    ${r ? html`<p class="eyebrow" style="margin-top:12px">${t("pn.programs")}</p>
      ${r.programs.length ? html`<div class="list">${panicPrograms(r.programs.slice(0, 15))}</div>` : html`<p class="faint small">${t("pn.programs.none")}</p>`}
      ${r.programs.length + r.more_programs > 15 ? html`<p class="faint small">${t("pn.programs.more", { n: r.more_programs + Math.max(0, r.programs.length - 15) })}</p>` : ""}
      ${panicLines(t("pn.startup"), "power", r.startup)}${panicLines(t("pn.events"), "pulse", r.events)}` : ""}</div>`;
}
async function panicAsk() {
  const p = (S.status || {}).panic || {};
  if (p.active) return panicOff(null);
  if (S.panicBusy) return;
  const ok = await dialog({ title: t("pn.ask"), body: t("pn.ask.body", { time: tn("unit.minute", p.minutes || 60) }), confirm: t("pn.go"), danger: true, admin: true });
  if (!ok) return;
  S.panicBusy = true;
  render();
  const r = await act(null, () => call("panic.on"), t("pn.done"));
  S.panicBusy = false;
  if (r) S.panic = r;
  await refreshStatus().catch(() => render());
}
async function panicOff(b) {
  const r = await act(b, () => call("panic.off"), t("pn.back"));
  if (r !== undefined) S.panic = null;
  await refreshStatus().catch(() => render());
}

let NET_POLL = null;
async function loadNet() {
  try { S.net = (await call("net.list")) || S.net; S.netError = null; }
  catch (e) { S.netError = e.message || String(e); }
  paintNet();
  watchNet();
}
function watchNet() {
  if (NET_POLL || !here("network") || document.hidden) return;
  NET_POLL = setTimeout(() => {
    NET_POLL = null;
    if (here("network") && !document.hidden) loadNet();
  }, 5000);
}
function paintNet() {
  const box = $("#net-apps");
  if (!box || box.querySelector(".busy")) return;
  const out = netApps().s;
  if (S.netHtml !== out || !box.firstElementChild) { box.innerHTML = out; S.netHtml = out; }
}
function netRow(a) {
  const flagged = a.warned && !a.allowed && !a.blocked;
  const btn = (act, label, cls) => html`<button class="btn sm ${cls}" data-act="${act}" data-path="${a.path}" data-name="${a.name}">${adminIcon(act !== "net-allow" || (S.status && S.status.hardened))}${label}</button>`;
  const to = a.remotes.slice(0, 3).map(r => `${r.address} (${r.what})`);
  const more = a.more + Math.max(0, a.remotes.length - 3);
  if (more) to.push(t("na.more", { n: more }));
  const facts = [a.signer, a.connections ? tn("unit.connection", a.connections) : "UDP", a.first_seen ? t("na.first", { when: when(a.first_seen) }) : ""].filter(Boolean);
  return html`<div class="item wrap"><div class="body"><div class="title">${a.name}${a.blocked ? html` <span class="pill bad">${t("na.blocked")}</span>` : flagged ? html` <span class="pill warn">${t("na.unknown")}</span>` : ""}</div>
      <div class="sub" title="${a.path}">${facts.join(" · ")}</div>
      <div class="sub" title="${a.remotes.map(r => r.address + ":" + r.port).join("\n")}">${a.connections ? to.join(", ") : t("na.udp")}</div></div>
    <div class="actions">${flagged ? btn("net-allow", t("na.allow"), "ghost") : ""}${a.blocked ? btn("net-unblock", t("na.unblock"), "") : a.refusal ? "" : btn("net-block", t("na.block"), flagged ? "danger" : "ghost")}</div></div>`;
}
function netApps() {
  const n = S.net;
  if (!n) return S.netError ? html`<p class="faint small">${S.netError}</p>` : html`<div class="progress indeterminate"><i></i></div><p class="faint small">${t("na.loading")}</p>`;
  const list = S.netAll ? n.apps : n.apps.slice(0, 8);
  const away = n.blocked.filter(b => !n.apps.some(a => a.path.toLowerCase() === b.path.toLowerCase()));
  return html`${n.blocked.length && !n.firewall_on ? html`<div class="callout warn">${icon("alert")}<div>${t("na.fwoff")}</div></div>` : ""}
    ${n.apps.length ? html`<div class="list">${list.map(netRow)}</div>` : html`<p class="faint small">${t("na.none")}</p>`}
    ${n.apps.length > 8 ? html`<button class="btn sm ghost" data-act="net-all">${S.netAll ? t("na.less") : t("na.all", { n: n.apps.length })}</button>` : ""}
    ${n.games_skipped ? html`<p class="faint small">${tn("na.games", n.games_skipped)}</p>` : ""}
    ${away.length ? html`<p class="eyebrow" style="margin-top:12px">${t("na.blocked.title")}</p><div class="list">${away.map(b => html`<div class="item"><div class="body"><div class="title">${b.name}</div><div class="sub" title="${b.path}">${shortPath(b.path, 80)}</div></div>
      <button class="btn sm" data-act="net-unblock" data-path="${b.path}" data-name="${b.name}">${adminIcon(true)}${t("na.unblock")}</button></div>`)}</div>` : ""}`;
}

function kindInfo(a) {
  const k = a.kind || "";
  const lv = a.level || "";
  const crit = lv === "critical";
  const warnOrBad = crit ? "bad" : lv === "warning" ? "warn" : "";
  if (k === "threat" || (!k && /quarantined as/.test(a.detail || ""))) return ["shield", "bad", t(a.quarantine_id ? "k.threat.blocked" : "k.threat.found")];
  if (k === "healed" || (!k && /^healed/.test(a.detail || ""))) return ["heal", "ok", t("k.healed")];
  if (k === "heal-failed") return ["alert", "bad", t("k.heal_failed")];
  if (k === "dns" && /^Blocked a lookup/.test(a.detail || "")) return ["shield", "warn", t("k.dns.blocked")];
  if (k === "dns") return ["globe", warnOrBad || "warn", t("k.dns")];
  if (k === "web") return ["globe", warnOrBad || "warn", t(/redirect|hosts/i.test(a.detail || "") ? "k.web.redirect" : "k.web")];
  if (k === "firewall") return ["flame", warnOrBad || "warn", t(crit ? "k.firewall" : "k.firewall.notice")];
  if (k === "dev") return ["code", warnOrBad || "warn", t(crit ? "k.dev" : "k.dev.risky")];
  if (k === "runguard") return ["code", crit ? "bad" : "warn", t(crit ? "k.runguard" : "k.runguard.warn")];
  if (k === "suspicious") return ["eye", "warn", t("k.suspicious")];
  if (k === "scan-incomplete") return ["eye", "warn", t("k.unchecked")];
  if (k === "ransomware") return ["filelock", crit ? "bad" : "warn", t(crit ? "k.ransomware" : "k.ransomware.warn")];
  if (k === "stealer" && !crit && /trap file/.test(a.subject || "")) return ["key", "warn", t("k.trap")];
  if (k === "stealer") return ["key", crit ? "bad" : "warn", t(crit ? "k.stealer" : "k.stealer.warn")];
  if (k === "behavior") return ["pulse", crit ? "bad" : "warn", t(crit ? "k.behavior" : "k.behavior.warn")];
  if (k === "script") return ["code", crit ? "bad" : "warn", t(crit ? "k.script" : "k.script.warn")];
  if (k === "persistence") return ["power", warnOrBad, t(crit ? (a.quarantine_id ? "k.persistence.bad" : "k.persistence.found") : "k.persistence")];
  if (k === "usb") return ["usb", warnOrBad || "ok", t(warnOrBad ? "k.usb.threat" : "k.usb")];
  if (k === "keyboard") return ["usb", warnOrBad, t(warnOrBad ? "k.keyboard.warn" : "k.keyboard")];
  if (k === "network") return ["globe", warnOrBad, t(warnOrBad ? "k.network.warn" : "k.network")];
  if (k === "privacy") return [/microphone/i.test(`${a.subject} ${a.detail}`) && !/camera/i.test(`${a.subject} ${a.detail}`) ? "mic" : "camera", "warn", t(/microphone/i.test(`${a.subject} ${a.detail}`) && !/camera/i.test(`${a.subject} ${a.detail}`) ? "k.privacy.mic" : "k.privacy.camera")];
  if (k === "clipboard") return ["clip", "bad", t("k.clipboard")];
  if (k === "link") return ["link", "warn", t("k.link")];
  if (k === "apk") return ["apps", warnOrBad, t(warnOrBad ? "k.apk" : "k.apk.info")];
  if (k === "remote") return ["monitor", crit ? "bad" : "warn", t(crit ? "k.remote.bank" : "k.remote")];
  if (k === "net") return ["globe", "warn", t("k.net")];
  if (k === "panic") return ["power", "", t("k.panic")];
  if (k === "extension") return ["puzzle", warnOrBad, t(crit ? (a.quarantine_id ? "k.extension.removed" : "k.extension.bad") : lv === "warning" ? "k.extension" : "k.extension.info")];
  if (k === "pup") return ["broom", lv === "info" ? "ok" : "warn", t(lv !== "info" ? "k.pup" : /backup/i.test(a.detail || "") ? "k.pup.reset" : "k.pup.removed")];
  if (k === "apps") return ["apps", "warn", t("k.apps")];
  if (k === "defender") return ["shield", "bad", t("k.defender")];
  if (k === "watchdog") return ["power", "warn", t("k.watchdog")];
  if (k === "winsec") return ["shield", "warn", t("k.winsec")];
  if (k === "lock") return ["lock", "warn", t("k.lock")];
  if (k === "offline-scan") return ["radar", crit ? "bad" : lv === "warning" ? "warn" : "ok", t(lv === "info" ? "k.offline.clean" : "k.offline.found")];
  if (k === "scan") return ["radar", lv === "warning" ? "warn" : "ok", t(lv === "warning" ? "k.scan.threats" : "k.scan")];
  return ["pulse", crit ? "bad" : "", t(crit ? "k.alert" : "k.notice")];
}
function subjectLabel(a) {
  const s = String(a.subject || "");
  if (isPath(s)) return baseName(s);
  const m = s.match(/^[^:\\]{3,40}:\s+(.+)$/);
  return m ? m[1] : s;
}
function alertRow(a) {
  const [ic, tone, title] = kindInfo(a);
  const label = subjectLabel(a);
  const detail = String(a.detail || "");
  return html`<div class="item alert" data-act="expand" tabindex="0">
    <div class="badge-ic ${tone}">${icon(ic)}</div>
    <div class="body"><div class="title">${title}${label && label !== title ? html` <span class="faint" style="font-weight:400">· ${label}</span>` : ""}</div>
    <div class="sub clip">${detail.split("\n")[0]}</div>
    <div class="full">${a.subject && label !== a.subject ? a.subject + "\n\n" : ""}${detail}</div></div>
    <span class="time">${when(a.time)}</span></div>`;
}

function dbSetupCard() {
  const d = S.db;
  const c = S.dbChoice || d.suggested || {};
  return html`<div class="glass card stack">
    <div><h2>${t("db.setup.title", { size: bytes(d.needed) })}</h2>
      <p class="faint small" style="margin-top:2px">${t("db.setup.sub")}</p></div>
    <div class="item"><div class="badge-ic">${icon("folder")}</div>
      <div class="body"><div class="title mono" title="${c.path}">${shortPath(c.path, 80)}</div><div class="sub">${c.free != null ? t("db.free", { size: bytes(c.free) }) : ""}</div></div></div>
    ${c.problem ? html`<div class="callout warn">${icon("alert")}<div>${c.problem}</div></div>` : ""}
    ${S.dbError ? html`<div class="callout warn">${icon("alert")}<div>${S.dbError}</div></div>` : ""}
    <div class="actions"><button class="btn" data-act="db-choose">${icon("folder")}${t("common.change")}</button>
      <button class="btn primary" data-act="db-confirm" ${c.ok ? "" : "disabled"}>${icon("download")}${t("db.download")}</button></div>
  </div>`;
}

function virusShareRow(ds) {
  const have = ds.virusshare_lists || 0;
  const total = ds.virusshare_total_lists || 0;
  const line = have
    ? html`${t("db.vs.some", { lists: have, total, count: (ds.virusshare_count || 0).toLocaleString(), size: bytes(ds.virusshare_bytes) })}${ds.virusshare_next != null ? html`<br>${t("db.vs.next", { name: `VirusShare_${String(ds.virusshare_next).padStart(5, "0")}.md5` })}` : ""}`
    : t("db.vs.none");
  const off = ds.updating ? "disabled" : "";
  return html`<div class="setting"><div class="body"><div class="title">${t("db.vs")}${adminHint()}</div><div class="sub">${t("db.vs.sub")}</div>
    <div class="sub">${line}</div>
    <div class="key-row"><button class="btn sm" data-act="db-lists-add" ${off}>${icon("folder")}${t("db.vs.add")}</button>
      <button class="btn sm ghost" data-act="uri" data-uri="https://sourceforge.net/projects/mantarayforensics/files/VirusShare_Hash_Sets/RAW/">${icon("link")}${t("db.vs.zips")}</button>
      <button class="btn sm ghost" data-act="uri" data-uri="https://virusshare.com/hashes">${icon("link")}${t("db.vs.site")}</button>
      ${have ? html`<button class="btn sm ghost" data-act="db-lists-remove" ${off}>${t("db.vs.remove")}</button>` : ""}</div></div>
    ${have ? sw("detection.virusshare") : ""}</div>`;
}

function sandboxLine(s) {
  if (!s || (s.mode !== "fallback" && s.mode !== "reduced")) return "";
  return html`<div class="callout ${s.mode === "fallback" ? "warn" : ""}" style="margin-top:12px">${icon(s.mode === "fallback" ? "alert" : "info")}<div>${t(`db.sandbox.${s.mode}`)}</div></div>`;
}

function dbCard() {
  const d = S.db;
  if (!d) return html``;
  if (!d.confirmed) return dbSetupCard();
  const ds = S.dbStatus || {};
  const updated = ds.updated || ds.version;
  const head = updated ? t("db.summary", { hashes: (ds.hash_count || 0).toLocaleString(), rules: (ds.yara_rules || 0).toLocaleString(), when: when(ds.updated) || "" }) : t("db.never");
  const size = d.exists ? t("db.disk", { size: bytes(d.size) }) : "";
  const free = d.free != null ? t("db.free", { size: bytes(d.free) }) : "";
  const showKey = ds.auth_key_needed || ds.auth_key_set || S.keyEdit;
  return html`<div class="glass card">
    <div class="section-head"><div><h2>${t("db.title")}</h2><p class="faint small" style="margin-top:2px">${head}</p></div>
      <div class="actions"><button class="btn sm ${ds.updating ? "busy" : ""}" data-act="db-update" ${ds.updating ? "disabled" : ""}>${icon("refresh")}${t("db.update")}</button>
      <button class="btn sm" data-act="db-change">${icon("folder")}${t("common.change")}</button></div></div>
    <div class="path" title="${d.dir}">${shortPath(d.dir, 90)}</div>
    <p class="faint small" style="margin-top:2px">${[size, free].filter(Boolean).join(" · ")}</p>
    ${ds.updating ? dbProgress(ds) : ""}
    ${row({ title: t("db.hashes"), sub: t("db.hashes.sub"), key: "detection.hashes" })}
    ${showKey ? html`<div class="setting nested"><div class="body"><div class="title">${t("db.key")}</div><div class="sub">${t("db.key.sub")}</div>
      ${ds.auth_key_set && !S.keyEdit ? html`<div class="key-row"><span class="pill ok">${icon("check")}${t("db.key.saved")}</span><button class="btn sm ghost" data-act="db-key-edit">${t("common.change")}</button><button class="btn sm ghost" data-act="db-key-clear">${t("db.key.remove")}</button></div>`
        : html`<div class="key-row"><input class="field" id="authkey" type="password" autocomplete="off" spellcheck="false" placeholder="${t("db.key.placeholder")}">
          <button class="btn primary" data-act="db-key-save">${t("db.key.save")}</button>
          <button class="btn ghost" data-act="uri" data-uri="https://auth.abuse.ch/">${icon("link")}${t("db.key.get")}</button></div>`}</div></div>` : ""}
    ${row({ title: t("db.yara"), sub: t("db.yara.sub"), key: "detection.yara" })}
    ${virusShareRow(ds)}
    <p class="faint small" style="margin-top:8px">${t("db.note")}</p>
    ${ds.notice && !ds.last_error ? html`<div class="callout" style="margin-top:12px">${icon("info")}<div>${ds.notice}</div></div>` : ""}
    ${ds.last_error ? html`<div class="callout warn" style="margin-top:12px">${icon("alert")}<div>${ds.last_error}</div></div>` : ""}
    ${sandboxLine(ds.sandbox)}
    ${S.dbError ? html`<div class="callout warn" style="margin-top:12px">${icon("alert")}<div>${S.dbError}</div></div>` : ""}
  </div>`;
}

async function loadWinsec(force) {
  if (!force && S.winsecAt && Date.now() - S.winsecAt < 30000) return;
  S.winsecAt = Date.now();
  try { S.winsec = await call("winsec.status"); S.winsecError = ""; }
  catch (e) { S.winsecError = e.message || String(e); }
  if (here("protection")) render();
}

function wsItem(i) {
  const lv = (i.availability && i.availability.level) || "available";
  const state = { on: t("ws.state.on"), off: t("ws.state.off"), unknown: t("ws.state.unknown") }[i.state] || "";
  const line = [
    state && i.value && !/^(on|off)$/i.test(i.value) ? `${state} (${i.value}).` : state ? `${state}.` : "",
    lv !== "available" && i.availability.reason ? i.availability.reason : "",
    i.needs_reboot && lv !== "unavailable" ? t("ws.reboot") : "",
  ].filter(Boolean).join(" ");
  const title = html`${i.label}${i.recommended ? html` <span class="pill">${t("ws.rec")}</span>` : ""}`;
  const sub = html`${i.description}<br><span class="faint">${t("ws.affects", { text: i.may_affect })}</span>`;
  const control = lv === "unavailable" ? html`<span class="pill">${t("ws.unavailable")}</span>` : sw(`winsec:${i.id}`, !!i.chosen);
  const r = S.winsec;
  const cfa = i.id === "cfa" && i.chosen ? html`
    ${row({ title: t("ws.cfa.dwarpal"), sub: t("ws.cfa.dwarpal.sub"), control: sw("winsec-opt:allow_dwarpal_apps", !!r.allow_dwarpal_apps), nested: true })}
    ${row({ title: t("ws.cfa.dev"), sub: t("ws.cfa.dev.sub"), control: sw("winsec-opt:allow_dev_tools", !!r.allow_dev_tools), nested: true })}` : "";
  return html`${row({ title, sub, line, control })}${cfa}`;
}

function winsecCard() {
  const r = S.winsec;
  const head = html`<div class="section-head"><div><h2>${t("ws.title")}</h2><p class="faint small" style="margin-top:2px">${t("ws.sub")}</p></div>
    ${r && r.defender && r.defender.active ? html`<div class="actions"><button class="btn sm" data-act="ws-recommended">${adminIcon(true)}${t("ws.recommended")}</button></div>` : ""}</div>`;
  if (!r) return html`<h3 class="group-title">${t("ws.group")}</h3><div class="glass card">${head}
    ${S.winsecError ? html`<div class="callout warn">${icon("alert")}<div>${S.winsecError}</div></div>` : loading(t("ws.loading"))}</div>`;
  const items = r.items || [];
  const group = (g) => items.filter(i => i.group === g);
  const excl = r.exclusions || [];
  return html`<h3 class="group-title">${t("ws.group")}</h3>
    <div class="glass card">${head}
      <p class="faint small">${r.edition}</p>
      ${r.defender && r.defender.message ? html`<div class="callout warn" style="margin-top:8px">${icon("info")}<div>${r.defender.message}</div></div>` : ""}
      ${row({ ic: "refresh", tone: r.guard_enabled && items.some(i => i.chosen) ? "ok" : "", title: t("ws.keep"), sub: t("ws.keep.sub", { n: r.interval_minutes }), control: sw("winsec-opt:enabled", !!r.guard_enabled) })}
      <p class="eyebrow" style="margin-top:12px">${t("ws.group.defender")}</p>
      ${group("defender").map(wsItem)}
      <p class="eyebrow" style="margin-top:12px">${t("ws.group.asr")}</p>
      ${group("asr").map(wsItem)}
      <div class="setting nested"><div class="body"><div class="title">${t("ws.excl")}</div><div class="sub">${t("ws.excl.sub")}</div>
        ${excl.length ? html`<div class="list">${excl.map(p => html`<div class="item"><div class="badge-ic">${icon("folder")}</div>
          <div class="body"><div class="title mono" title="${p}">${shortPath(p, 80)}</div></div>
          <button class="btn sm ghost" data-act="ws-excl-remove" data-path="${p}">${t("common.remove")}</button></div>`)}</div>` : html`<div class="line">${t("ws.excl.empty")}</div>`}</div>
        <button class="btn sm" data-act="ws-excl-add">${icon("plus")}${t("common.add")}</button></div>
      <p class="eyebrow" style="margin-top:12px">${t("ws.group.system")}</p>
      ${group("system").map(wsItem)}
      ${(r.notes || []).map(n => html`<p class="faint small" style="margin-top:8px">${n}</p>`)}
    </div>`;
}

function winsecDone(res, okText) {
  if (!res) return;
  if (res.status) { S.winsec = res.status; S.winsecAt = Date.now(); }
  const outs = (res.report && res.report.items) || [];
  const skipped = outs.find(o => o.skipped);
  const failed = outs.find(o => o.error);
  if (failed) toast(failed.error, false, true);
  else if (res.code === 3) toast(t("ws.unverified"), false, true);
  else if (skipped && outs.length === 1) toast(skipped.skipped, false, true);
  else if (okText) toast(outs.some(o => o.needs_reboot) && res.code === 0 ? `${okText} ${t("ws.done.restart")}` : okText, true);
  render();
}

async function winsecToggle(el) {
  const [kind, id] = el.dataset.setting.split(":");
  const on = !el.classList.contains("on");
  const r = S.winsec;
  if (!r) return;
  if (kind === "winsec-opt") {
    el.classList.add("busy");
    try { winsecDone(await call("winsec.option", { key: id, on }), on ? t("common.turned_on") : t("common.turned_off")); }
    catch (e) { toast(e.message, false, true); }
    finally { el.classList.remove("busy"); }
    return;
  }
  const i = (r.items || []).find(x => x.id === id);
  if (!i) return;
  if (on && !i.recommended) {
    const ok = await dialog({ title: t("ws.on.title", { name: i.label }), body: t("ws.on.body", { desc: i.description, affects: i.may_affect }), confirm: t("common.turn_on"), admin: true });
    if (!ok) return;
  }
  el.classList.add("busy");
  try { winsecDone(await call(on ? "winsec.apply" : "winsec.undo", { ids: [id] }), t(on ? "ws.done.on" : "ws.done.off", { name: i.label })); }
  catch (e) { toast(e.message, false, true); }
  finally { if (el.isConnected) el.classList.remove("busy"); }
}

const unixWhen = (u) => (u ? when(new Date(u * 1000).toISOString()) : "");

const BH_ACTIONS = { alert: "bh.a.alert", stopped: "bh.a.kill", "stopped and quarantined": "bh.a.quarantine", logged: "bh.a.log", allowed: "bh.allowed", "could not stop": "bh.a.failed" };

function runGuardCard() {
  const r = S.runguard;
  const on = setting("runguard.enabled");
  const watching = !!(r && r.watching);
  const control = html`<div class="actions">${on && r && !watching ? html`<span class="pill warn">${t("sh.stealer.service")}</span>` : ""}${sw("runguard.enabled")}</div>`;
  const line = on && r ? (r.projects ? t("rg.line", { projects: tn("unit.project", r.projects) }) : t("rg.none")) : "";
  const recent = on && r ? r.recent || [] : [];
  return html`<div class="glass card">
      ${row({ ic: "shield", tone: on ? (watching || !r ? "ok" : "warn") : "", title: t("rg.title"), sub: t("rg.sub"), key: "runguard.enabled", control, line })}
      ${recent.length ? html`<p class="eyebrow" style="margin-top:12px">${t("rg.recent")}</p>
        <div class="list">${recent.map(e => html`<div class="item wrap">
          <div class="badge-ic ${e.verdict === "critical" ? "bad" : "warn"}">${icon(e.verdict === "critical" ? "alert" : "eye")}</div>
          <div class="body"><div class="title">${t(e.verdict === "critical" ? "rg.blocked" : "rg.warned", { command: e.command, project: e.project })}</div>
            <div class="sub" title="${e.path}">${e.file ? e.file + (e.line ? ":" + e.line : "") + " · " : ""}${when(e.time)}</div>
            ${e.reason ? html`<div class="sub">${e.reason}</div>` : ""}</div>
          ${e.allowed ? html`<span class="pill ok">${t("bh.allowed")}</span>` : e.file ? html`<button class="btn sm ghost" data-act="rg-allow" data-path="${e.path}">${t("rg.allow")}</button>` : ""}</div>`)}</div>` : ""}
    </div>`;
}

function scriptRow() {
  const s = (S.details || {}).scripts;
  const on = setting("scripts.enabled");
  const active = !!(s && s.active);
  const why = s && !s.registered ? t("sc.off") : t("sh.stealer.service");
  const control = html`<div class="actions">${on && s && !active ? html`<span class="pill warn" title="${s.message}">${why}</span>` : ""}${sw("scripts.enabled")}</div>`;
  const line = on && active && s.checked ? [t("sc.line", { n: s.checked.toLocaleString() }), s.blocked ? t("sc.blocked", { n: s.blocked.toLocaleString() }) : ""].filter(Boolean).join(" ") : "";
  return row({ ic: "code", tone: on ? (active || !s ? "ok" : "warn") : "", title: t("sc.title"), sub: t("sc.sub"), key: "scripts.enabled", control, line });
}

function behaviorCard() {
  const b = S.behavior;
  const on = setting("behavior.enabled");
  const active = !!(b && b.active);
  const control = html`<div class="actions">${on && b && !active ? html`<span class="pill warn">${t("sh.stealer.service")}</span>` : ""}${sw("behavior.enabled")}</div>`;
  const line = on && active ? [t("bh.active", { n: b.rules }), b.stopped ? t("bh.stopped", { n: b.stopped }) : ""].filter(Boolean).join(" ") : "";
  const places = b && (b.places || []).length ? b.places.join(", ") : t("bh.launch.places");
  const recent = on && b ? b.recent || [] : [];
  const tone = (e) => (e.severity === "critical" ? "bad" : e.severity === "warning" ? "warn" : "");
  return html`<h3 class="group-title">${t("bh.group")}</h3>
    <div class="glass card">
      ${row({ ic: "pulse", tone: on ? (active || !b ? "ok" : "warn") : "", title: t("bh.title"), sub: t("bh.sub"), key: "behavior.enabled", control, line })}
      ${on ? row({ title: t("bh.launch"), sub: t("bh.launch.sub", { places }), key: "behavior.launch_guard", nested: true }) : ""}
      ${scriptRow()}
      ${recent.length ? html`<p class="eyebrow" style="margin-top:12px">${t("bh.recent")}</p>
        <div class="list">${recent.map(e => html`<div class="item wrap">
          <div class="badge-ic ${tone(e)}">${icon("pulse")}</div>
          <div class="body"><div class="title">${e.title}</div>
            <div class="sub" title="${e.image}">${e.name || baseName(e.image)} · ${when(e.time)} · ${t(BH_ACTIONS[e.action] || "bh.a.alert")}</div>
            <div class="sub">${e.explain}</div>
            ${e.chain ? html`<div class="sub faint" title="${e.chain}">${t("bh.chain", { chain: shortPath(e.chain, 90) })}</div>` : ""}</div>
          ${e.allowed ? html`<span class="pill ok">${t("bh.allowed")}</span>` : e.image ? html`<button class="btn sm ghost" data-act="bh-allow" data-rule="${e.rule}" data-image="${e.image}">${adminIcon(S.status && S.status.hardened)}${t("bh.allow")}</button>` : ""}</div>`)}</div>` : ""}
    </div>`;
}

function restoreCard() {
  const r = S.snap;
  if (!r) return html``;
  const st = r.state || {};
  const cfg = r.config || {};
  const inv = st.inventory || {};
  const last = r.last_snapshot;
  const known = !!st.listed_unix;
  const on = S.status && S.status.settings && "snapshots.enabled" in S.status.settings ? setting("snapshots.enabled") : !!r.enabled;
  const line = !on ? "" : [
    last ? t("rp.last", { when: unixWhen(last.created_unix) }) : t("rp.none"),
    (inv.snapshots || []).length ? tn("unit.rpoint", inv.snapshots.length) + "." : "",
    r.next_due_unix && !st.waiting ? t("rp.next", { when: unixWhen(r.next_due_unix) }) : "",
    st.waiting ? t("rp.waiting", { why: st.waiting }) : "",
  ].filter(Boolean).join(" ");
  const off = r.protection_off || [];
  const v = r.vault || {};
  const drives = v.drives || [];
  const offer = r.offer;
  return html`<h3 class="group-title">${t("pr.group.restore")}</h3>
    <div class="glass card">
      ${row({ ic: "history", tone: on && last ? "ok" : "", title: t("rp.title"), sub: t("rp.sub", { keep: cfg.keep || 7, battery: cfg.min_battery_percent || 30 }), key: "snapshots.enabled", line })}
      ${on && !known ? html`<div class="callout" style="margin-top:8px">${icon("info")}<div>${t("rp.unknown")}</div></div>` : ""}
      ${on && off.length ? html`<div class="callout warn" style="margin-top:8px">${icon("alert")}<div style="flex:1">${t("rp.off", { drives: off.join(", ") })}</div>
        <button class="btn sm" data-act="rp-protect" data-drive="${off[0]}" style="align-self:center">${adminIcon(true)}${t("common.turn_on")}</button></div>` : ""}
      ${on && inv.policy_off ? html`<div class="callout warn" style="margin-top:8px">${icon("alert")}<div>${t("rp.policy")}</div></div>` : ""}
      ${on && st.last_error ? html`<div class="callout warn" style="margin-top:8px">${icon("alert")}<div>${t("rp.error", { error: st.last_error })}</div></div>` : ""}
      ${offer ? html`<div class="callout" style="margin-top:8px">${icon("undo")}<div style="flex:1">${t("rp.offer", { files: tn("unit.file", offer.files.length), when: unixWhen(offer.snapshot.created_unix) })}</div>
        <button class="btn sm primary" data-act="rp-incident" style="align-self:center">${adminIcon(true)}${t("rp.offer.restore")}</button></div>` : ""}
      <div class="actions" style="margin-top:8px">
        <button class="btn sm" data-act="rp-create" ${on ? "" : "disabled"}>${adminIcon(true)}${t("rp.create")}</button>
        <button class="btn sm" data-act="rp-restore" data-kind="file">${adminIcon(true)}${t("rp.restore_file")}</button>
        <button class="btn sm" data-act="rp-restore" data-kind="folder">${adminIcon(true)}${t("rp.restore_folder")}</button>
      </div>
      <div class="section-head" style="margin-top:16px"><div><h2>${t("rp.vault")}</h2><p class="faint small" style="margin-top:2px">${t("rp.vault.sub")}</p></div>
        <button class="btn sm" data-act="rp-vault-choose">${icon("folder")}${t("rp.vault.choose")}</button></div>
      <div class="path" title="${v.dir}">${shortPath(v.dir, 90)}</div>
      <p class="faint small" style="margin-top:2px">${[t("rp.vault.used", { files: tn("unit.file", v.files || 0), size: bytes(v.size) }), v.free != null ? t("rp.vault.free", { size: bytes(v.free) }) : ""].filter(Boolean).join(" · ")}</p>
      ${drives.length ? html`<div class="list" style="margin-top:8px">${drives.map(d => html`<div class="item"><div class="badge-ic ${d.vault ? "ok" : ""}">${icon("drive")}</div>
        <div class="body"><div class="title">${d.letter}:${d.system ? " · " + t("rp.vault.system") : ""}</div><div class="sub">${t("rp.vault.drive", { free: bytes(d.free), total: bytes(d.total) })}</div></div>
        ${d.vault ? html`<span class="pill ok">${icon("check")}${t("rp.vault.current")}</span>` : html`<button class="btn sm ghost" data-act="rp-vault-use" data-path="${d.suggested}">${t("rp.vault.use")}</button>`}</div>`)}</div>` : ""}
      ${S.vaultError ? html`<div class="callout warn" style="margin-top:12px">${icon("alert")}<div>${S.vaultError}</div></div>` : ""}
    </div>`;
}

async function refreshSnap() {
  S.snap = await call("snapshots.status").catch(() => S.snap);
  if (here("protection")) render();
}

async function moveVault(b, path) {
  const c = await call("snapshots.vaultCheck", { path }).catch(e => ({ ok: false, problem: e.message }));
  if (!c.ok) { S.vaultError = c.problem; render(); return; }
  const ok = await dialog({ title: t("rp.vault.move.title"), body: t("rp.vault.move.body", { path: c.path }), confirm: t("rp.vault.move"), admin: !!(S.status && S.status.hardened) });
  if (!ok) return;
  b.classList.add("busy");
  try { await call("snapshots.vaultSet", { path: c.path }); S.vaultError = null; toast(t("rp.vault.moved", { path: shortPath(c.path, 50) }), true); }
  catch (e) { S.vaultError = e.message || String(e); }
  await refreshSnap();
}

function updatesCard() {
  const u = S.update;
  if (!u) return html``;
  const busy = u.phase && u.phase !== "idle";
  const line = !u.configured ? t("up.unconfigured")
    : u.phase === "downloading" ? t("up.downloading", { v: u.latest, p: u.progress })
    : u.phase === "verifying" ? t("up.verifying")
    : u.phase === "launching" ? t("up.launching")
    : u.checking ? t("up.checking")
    : u.available ? t(u.can_install ? "up.available" : "up.nokey", { v: u.latest })
    : u.checked ? t("up.current", { when: when(u.checked) })
    : t("up.never");
  return html`<div class="glass card">
    <div class="setting"><div class="badge-ic ${u.available ? "warn" : u.configured ? "ok" : ""}">${icon("download")}</div>
      <div class="body"><div class="title">${t("up.title")}</div><div class="sub">${t("up.version", { v: u.current })} ${line}</div></div>
      ${u.configured ? html`<div class="actions">${u.available && u.can_install ? html`<button class="btn primary ${busy ? "busy" : ""}" data-act="update-install" ${busy ? "disabled" : ""}>${t("up.install", { v: u.latest })}</button>` : ""}
        <button class="btn ${u.checking ? "busy" : ""}" data-act="update-check" ${busy ? "disabled" : ""}>${t("up.check")}</button></div>` : ""}</div>
    ${u.phase === "downloading" ? html`<div class="progress"><i style="width:${u.progress}%"></i></div>` : ""}
    ${u.error && !busy && !u.checking ? html`<div class="callout warn">${icon("alert")}<div>${u.error}</div></div>` : ""}
    ${u.configured ? row({ title: t("up.auto"), sub: t("up.auto.sub"), control: sw("autoUpdate", u.auto) }) : ""}
  </div>`;
}

function lockCard(st) {
  const k = st.lock || {};
  const admin = !!st.hardened;
  return html`<div class="glass card">
    ${row({ ic: "lock", tone: k.enabled ? "ok" : "", title: t("lock.title"), sub: t("lock.sub"), line: k.enabled && k.since ? t("lock.since", { when: when(k.since) }) : "",
      control: html`<div class="actions">${k.enabled ? html`<button class="btn" data-act="lock-change">${adminIcon(admin)}${t("lock.change")}</button>` : ""}
        <button class="btn ${k.enabled ? "" : "primary"}" data-act="${k.enabled ? "lock-off" : "lock-set"}">${adminIcon(admin)}${k.enabled ? t("common.turn_off") : t("common.turn_on")}</button></div>` })}
    ${k.enabled ? row({ title: t("lock.forgot"), sub: t("lock.forgot.sub"), nested: true, control: html`<button class="btn sm ghost" data-act="lock-reset">${adminIcon(true)}${t("lock.remove")}</button>` }) : ""}
    <p class="faint small" style="margin-top:8px">${t("lock.limit")}${k.protected ? "" : " " + t("lock.loose")}</p>
  </div>`;
}

function weekCard() {
  const w = S.week;
  if (!w) return "";
  const facts = [["files", w.files], ["quarantined", w.quarantined], ["serious", w.serious], ["repaired", w.repaired], ["sites", w.sites], ["scripts", w.scripts]].filter(([, n]) => n != null);
  const scan = w.full_scan;
  const label = (a) => a.id === "apps" ? tn("wk.a.apps", a.count) : t(`wk.a.${a.id}`, { n: a.count });
  const lines = [
    w.database ? t("wk.db", { when: when(w.database) }) : t("wk.db.none"),
    scan ? t("wk.scan", { when: when(scan.when), files: tn("unit.file", scan.files), threats: tn("unit.threat", scan.threats) }) : t("wk.scan.none"),
  ];
  const attention = w.attention || [];
  return html`<div class="glass card">
    <h2>${t("wk.title")}</h2><p class="faint small" style="margin-top:2px">${t("wk.sub")}</p>
    <div class="facts">${facts.map(([k, n]) => html`<span><b>${Number(n).toLocaleString()}</b> ${t("wk." + k)}</span>`)}</div>
    <p class="faint small" style="margin-top:8px">${lines.join(" ")}${w.counting_since ? " " + t("wk.since", { when: when(w.counting_since) }) : ""}</p>
    ${attention.length ? html`<div class="list" style="margin-top:8px">${attention.map(a => html`<div class="item multi"><div class="badge-ic warn">${icon("alert")}</div>
      <div class="body"><div class="title">${label(a)}</div></div><button class="btn sm" data-go="${a.route}">${t("wk.open")}</button></div>`)}</div>`
      : html`<p class="small" style="margin-top:8px">${t("wk.fine")}</p>`}
    ${row({ title: t("wk.notify"), sub: t("wk.notify.sub"), key: "weekly.enabled" })}
    <p class="faint small" style="margin-top:8px">${t("wk.source")}</p>
  </div>`;
}

function leakCard() {
  const p = S.pwned;
  if (!p) return "";
  const seen = S.leak ? S.leak.seen : null;
  return html`<h3 class="group-title">${t("lk.group")}</h3>
    <div class="glass card">
      ${row({ ic: "key", title: t("lk.title"), sub: t("lk.sub") })}
      ${p.agreed ? html`<div class="key-row"><input class="field" id="leakpw" type="password" autocomplete="off" spellcheck="false" maxlength="256" aria-label="${t("lk.placeholder")}" placeholder="${t("lk.placeholder")}">
          <button class="btn primary" data-act="leak-check">${t("lk.check")}</button></div>
        ${seen === null ? "" : seen > 0 ? html`<div class="callout warn" style="margin-top:12px">${icon("alert")}<div>${tn("lk.found", seen)}</div></div>`
          : html`<div class="callout" style="margin-top:12px">${icon("check")}<div>${t("lk.clean")}</div></div>`}
        <p class="faint small" style="margin-top:8px">${t("lk.privacy")}</p>
        <div class="key-row"><button class="btn sm ghost" data-act="leak-agree" data-on="0">${t("lk.stop")}</button></div>`
      : html`<div class="callout" style="margin-top:8px">${icon("info")}<div>${p.sent}</div></div>
        <div class="key-row"><button class="btn primary" data-act="leak-agree" data-on="1">${t("lk.agree")}</button></div>`}
    </div>`;
}

function remoteSection(st) {
  const on = setting("remote.enabled");
  const live = st.remote || {};
  const sessions = live.sessions || [];
  const r = S.remote || {};
  const reasons = (tool) => ((r.sessions || []).find(s => s.tool === tool) || {}).reasons || [];
  const line = !on ? "" : !live.watching ? t("pv.remote.idle") : sessions.length ? t("pv.remote.connected", { tool: sessions.map(s => s.name).join(", ") }) : t("pv.remote.none");
  const trusted = r.trusted || [];
  return html`<h3 class="group-title">${t("pv.remote")}</h3>
    <div class="glass card">
      ${row({ ic: "monitor", tone: on ? (sessions.length ? "warn" : "ok") : "", title: t("pv.remote"), sub: t("pv.remote.sub"), key: "remote.enabled", line })}
      ${on ? row({ title: t("pv.remote.session"), sub: t("pv.remote.session.sub"), key: "remote.alert_on_session", nested: true }) : ""}
      ${on ? row({ title: t("pv.remote.bank"), sub: t("pv.remote.bank.sub"), key: "remote.banking_alert", nested: true }) : ""}
    </div>
    ${on && sessions.length ? html`<div class="glass rows list" style="margin-top:8px">${sessions.map(s => html`<div class="item wrap">
      <div class="badge-ic warn">${icon("monitor")}</div>
      <div class="body"><div class="title">${s.name}</div><div class="sub">${reasons(s.tool).join(", ") || when(s.since)}</div></div>
      <button class="btn sm" data-act="rm-disconnect" data-tool="${s.tool}" data-name="${s.name}">${t("pv.remote.disconnect")}</button></div>`)}</div>` : ""}
    ${trusted.length ? html`<h3 class="group-title">${t("pv.remote.trusted")}</h3><p class="faint small" style="margin:-4px 0 8px">${t("pv.remote.trusted.sub")}</p>
      <div class="glass rows list">${trusted.map(x => html`<div class="item"><div class="badge-ic ok">${icon("check")}</div>
        <div class="body"><div class="title">${x.name}</div><div class="sub">${x.until ? t("pv.remote.until", { when: when(x.until_text) }) : t("pv.remote.always")}</div></div>
        <button class="btn sm ghost" data-act="rm-forget" data-tool="${x.tool}">${t("common.remove")}</button></div>`)}</div>` : ""}`;
}

function shieldRows(st) {
  const s = st.settings || {};
  const sh = st.shields || {};
  const fw = st.firewall || {};
  const dns = st.dns || {};
  const web = st.web || {};
  const prot = st.protected || { roots: [], files: 0 };
  const run = st.running;
  const stealerState = !s["stealer.enabled"] ? [t("common.off"), ""] : !run ? [t("common.paused"), ""] : !(sh.stealer && sh.stealer.active) ? [t("sh.stealer.service"), "warn"]
    : !sh.stealer.targets ? [t("sh.stealer.none"), ""] : sh.stealer.armed < sh.stealer.targets ? [t("sh.stealer.partial", { n: sh.stealer.armed, total: sh.stealer.targets }), "warn"]
    : [tn("unit.guarded", sh.stealer.armed), "ok"];
  const live = (key, state) => !s[key] ? [t("common.off"), ""] : !run ? [t("common.paused"), ""] : state();
  const ransomState = () => {
    const d = sh.tripwire || {};
    if (!d.decoys) return [t("sh.ransom.none"), "warn"];
    return d.intact < d.decoys ? [t("sh.ransom.damaged", { n: d.intact, total: d.decoys }), "warn"] : [tn("unit.decoy", d.decoys), "ok"];
  };
  const startupState = () => {
    const p = sh.persistence || {};
    return p.last ? [t("sh.startup.on", { n: (p.entries || 0).toLocaleString(), when: when(p.last) }), "ok"] : [t("sh.startup.first"), ""];
  };
  const usbState = () => {
    const last = sh.usb && sh.usb.last;
    if (last) return [t("sh.usb.last", { drive: last.drive, when: when(last.time), threats: tn("unit.threat", last.threats) }), last.threats ? "warn" : "ok"];
    return [t(s["usb.scan_on_insert"] ? "sh.usb.insert" : "sh.usb.manual"), "ok"];
  };
  const cameraLast = sh.privacy && sh.privacy.last;
  const cameraText = cameraLast ? t("sh.camera.last", { app: cameraLast.name || baseName(cameraLast.app), when: when(cameraLast.start) }) : t(s["privacy.alert_on"] === "all" ? "sh.camera.all" : "sh.camera.unknown");
  const clip = sh.clipboard || {};
  const clipState = !s["clipboard.enabled"] ? [t("common.off"), ""] : !clip.since ? [t("sh.clipboard.off"), ""] : [clip.blocked ? tn("unit.swap", clip.blocked) : t("sh.clipboard.on", { when: when(clip.since) }), "ok"];
  const remote = st.remote || {};
  const remoteState = !s["remote.enabled"] ? [t("common.off"), ""] : !remote.watching ? [t("sh.remote.wait"), ""]
    : (remote.connected || []).length ? [t("sh.remote.connected", { tool: remote.connected.join(", ") }), "warn"] : [t("sh.remote.on"), "ok"];
  const projects = (st.projects || []).length;
  return [
    ["radar", t("sh.realtime"), run ? t("sh.realtime.on", { folders: tn("unit.folder", (st.watch || []).length + (st.browsers || []).length) }) : t("common.paused"), run ? "ok" : "warn", "protection"],
    ["heal", t("sh.heal"), prot.files ? t("sh.heal.on", { files: tn("unit.file", prot.files), folders: tn("unit.folder", prot.roots.length) }) : t("sh.heal.none"), prot.files ? "ok" : "", "protection"],
    ["filelock", t("sh.ransom"), ...live("tripwire.enabled", ransomState), "protection"],
    ["key", t("sh.stealer"), ...stealerState, "protection"],
    ["power", t("sh.startup"), ...live("persistence.enabled", startupState), "protection/startup"],
    ["usb", t("sh.usb"), ...live("usb.enabled", usbState), "scan/usb"],
    ["camera", t("sh.camera"), s["privacy.enabled"] ? cameraText : t("common.off"), s["privacy.enabled"] ? "ok" : "", "privacy"],
    ["clip", t("sh.clipboard"), ...clipState, "privacy"],
    ["monitor", t("sh.remote"), ...remoteState, "privacy"],
    ["lock", t("sh.web"), !web.enabled ? t("common.off") : web.domains ? t("sh.web.on", { n: web.domains.toLocaleString() }) : t("sh.web.empty"), !web.enabled ? "" : web.domains ? "ok" : "warn", "network"],
    ["flame", t("sh.firewall"), fw.enabled ? t("sh.firewall.on", { n: fw.layer, name: t("net.fw.l" + fw.layer) }) : t("sh.firewall.off"), fw.enabled ? "ok" : "", "network"],
    ["globe", t("sh.dns"), dns.servers && dns.servers.length ? (dns.locked ? t("sh.dns.locked", { name: dns.label }) : dns.label) : t("sh.dns.auto"), dns.locked ? "ok" : "", "network"],
    ["code", t("sh.dev"), projects ? (st.globalHooks ? t("sh.dev.projects_clones", { projects: tn("unit.project", projects) }) : tn("unit.project", projects)) : st.globalHooks ? t("sh.dev.clones") : t("sh.dev.none"), projects || st.globalHooks ? "ok" : "", "developer"],
  ];
}

function scanPanel() {
  const sc = S.scan;
  if (!sc) return html``;
  const live = ["walking", "scanning"].includes(sc.phase);
  const pct = sc.total ? Math.round((sc.done / sc.total) * 100) : 0;
  const head = sc.phase === "walking" ? t("scan.finding") : sc.phase === "scanning" ? t("scan.scanning", { p: pct })
    : sc.phase === "cancelled" ? t("scan.stopped") : sc.phase === "error" ? t("scan.failed") : sc.found ? t("scan.found", { items: tn("unit.item", sc.found) }) : t("scan.clean");
  const results = sc.results || [];
  return html`<div class="glass card stack">
    <div class="section-head"><h2>${head}</h2>${live ? html`<button class="btn sm" data-act="scan-cancel">${icon("pause")}${t("common.stop")}</button>` : ""}</div>
    ${live ? html`<div class="progress ${sc.phase === "walking" ? "indeterminate" : ""}"><i style="width:${pct}%"></i></div>
      <div class="small faint num">${t("scan.progress", { done: (sc.done || 0).toLocaleString(), total: (sc.total || 0).toLocaleString(), found: sc.found || 0 })}</div>
      <div class="path" title="${sc.current || ""}">${shortPath(sc.current || "", 90)}</div>` : ""}
    ${sc.phase === "error" ? html`<div class="callout warn">${icon("alert")}<div>${sc.error}</div></div>` : ""}
    ${!live && sc.phase !== "error" ? html`<div class="small faint num">${sc.seconds ? t("scan.checked_in", { n: (sc.done || 0).toLocaleString(), s: sc.seconds.toFixed(1) }) : t("scan.checked", { n: (sc.done || 0).toLocaleString() })}</div>` : ""}
    ${results.length ? html`<div class="list">${results.map(r => {
      const q = r.outcome && r.outcome.action === "quarantined";
      return html`<div class="item multi">
        <div class="badge-ic ${r.kind === "malicious" ? "bad" : "warn"}">${icon(r.kind === "malicious" ? "shield" : "eye")}</div>
        <div class="body"><div class="title">${r.kind === "malicious" ? r.threat : t("scan.suspicious", { n: r.score })}</div>
        <div class="sub" title="${r.path}">${shortPath(r.path, 80)}</div>
        ${r.reasons ? html`<div class="sub">${r.reasons.join(" · ")}</div>` : ""}</div>
        ${q ? html`<span class="pill ok">${icon("check")}${t("scan.quarantined")}</span>`
          : html`<div class="actions"><button class="btn sm ghost" data-act="reveal" data-path="${r.path}">${t("common.show")}</button>
            <button class="btn sm danger" data-act="scan-q" data-path="${r.path}" data-threat="${r.threat || t("k.suspicious")}">${t("scan.quarantine")}</button></div>`}
      </div>`;
    })}</div>` : ""}
  </div>`;
}

function refreshFull() {
  return call("full.status").then(v => { S.full = v; if (here("scan")) renderIfDifferent(); }).catch(() => {});
}
function fullIdleText(key, f) {
  return f.enabled === false ? t(key) : t(f.require_ac_power === false ? `${key}.auto` : `${key}.auto.power`);
}
const fullStopped = (f) => t("full.stopped", { files: tn("unit.file", f.progress.files) });
function fullRow() {
  const f = S.full || {};
  const job = S.fullJob && S.fullJob.phase === "running" ? S.fullJob : null;
  const running = f.running || f.here || !!job;
  const p = (job && job.progress) || f.progress;
  const line = running ? (p ? t(f.here || job ? "full.running" : "full.running.other.files", { files: tn("unit.file", p.files || 0) }) : t(f.here || job ? "full.starting" : "full.running.other"))
    : f.paused ? fullStopped(f)
    : f.last_finished ? t("full.last", { when: when(f.last_finished), files: tn("unit.file", f.last_files || 0), threats: tn("unit.threat", f.last_threats || 0) })
    : fullIdleText("full.never", f);
  const more = running ? "" : f.paused ? (f.enabled ? t(f.require_ac_power ? "full.auto.power" : "full.auto") : "")
    : f.waiting_for ? t("full.waiting", { reason: f.waiting_for }) : "";
  return html`<div class="item wrap full-scan"><div class="badge-ic ${running ? "ok" : ""}">${icon("radar")}</div>
    <div class="body"><div class="title">${t("full.title")}</div><div class="sub">${line}</div>
      ${running && p && p.cursor ? html`<div class="path" title="${p.cursor}">${shortPath(p.cursor, 70)}</div>` : ""}
      ${more ? html`<div class="sub">${more}</div>` : ""}</div>
    ${running ? (f.here || job ? html`<button class="btn sm" data-act="full-stop">${icon("pause")}${t("common.stop")}</button>` : "")
      : f.paused ? html`<div class="actions"><button class="btn sm" data-act="full-run">${icon("play")}${t("full.continue")}</button>
        <button class="btn sm ghost" data-act="full-fresh">${icon("refresh")}${t("full.fresh")}</button></div>`
      : html`<button class="btn sm" data-act="full-run">${icon("play")}${t("full.run")}</button>`}</div>`;
}

function checkRow(c) {
  const tone = { good: "ok", warning: "warn", risk: "bad" }[c.status] || "";
  const ic = { good: "check", warning: "alert", risk: "alert" }[c.status] || "info";
  const fix = c.fix || {};
  const admin = !!(c.needs_admin || fix.needs_admin);
  const restart = S.reboot[c.id] || (c.undo_available && c.needs_reboot && c.status !== "good");
  const open = c.status !== "good" && !c.ignored;
  return html`<div class="item multi">
    <div class="badge-ic ${c.ignored ? "" : tone}">${icon(ic)}</div>
    <div class="body"><div class="title">${c.title}${restart ? html` <span class="pill warn">${t("ck.restart")}</span>` : ""}</div>
      ${c.status !== "good" && c.why ? html`<div class="sub">${c.why}</div>` : ""}
      ${c.value ? html`<div class="sub line">${t("ck.now", { value: c.value })}</div>` : ""}
      ${open && fix.summary ? html`<div class="sub">${t("ck.what", { summary: fix.summary })}${fix.needs_reboot ? " " + t("ck.after_restart") : ""}</div>` : ""}</div>
    <div class="actions">
      ${open && c.fixable ? html`<button class="btn sm primary" data-act="ck-fix" data-id="${c.id}">${adminIcon(admin)}${t("ck.fix")}</button>` : ""}
      ${open && !c.fixable && fix.link ? (fix.link.startsWith("dwarpal:") ? (fix.link === "dwarpal:network" ? html`<button class="btn sm" data-go="network">${icon("globe")}${t("net.guard.open")}</button>` : html`<button class="btn sm" data-go="${fix.link.slice(8)}">${icon("apps")}${t("apps.open")}</button>`) : html`<button class="btn sm" data-act="uri" data-uri="${fix.link}">${icon("link")}${t("common.open_settings")}</button>`) : ""}
      ${c.undo_available ? html`<button class="btn sm ghost" data-act="ck-undo" data-id="${c.id}">${icon("undo")}${t("ck.undo")}</button>` : ""}
      ${c.ignored ? html`<button class="btn sm ghost" data-act="ck-ignore" data-id="${c.id}" data-on="0">${t("ck.unignore")}</button>`
        : c.status !== "good" && !c.informational ? html`<button class="btn sm ghost" data-act="ck-ignore" data-id="${c.id}" data-on="1">${t("ck.ignore")}</button>` : ""}
    </div></div>`;
}

const PAGES = {
  overview() {
    const st = S.status;
    if (!st) return html``;
    const mood = !st.running ? "off" : st.unseen ? "bad" : "";
    const head = !st.running ? t("ov.off") : st.unseen ? tn("unit.thing", st.unseen) : t("ov.on");
    const line = !st.running ? t("ov.off.line") : st.unseen ? t("ov.attention.line") : st.gaming ? t("ov.gaming.line") : t("ov.on.line");
    const button = !st.running ? html`<button class="btn primary" data-act="start">${icon("play")}${t("ov.turn_on")}</button>`
      : st.unseen ? html`<button class="btn primary" data-go="activity">${t("ov.review")}</button>`
      : html`<button class="btn primary" data-go="scan/quick">${icon("radar")}${t("ov.quick")}</button>`;
    const recent = (S.alerts || []).slice(0, 5);
    const form = (key, n) => t(`${key}.${n === 1 ? "one" : "other"}`);
    const facts = [[st.threats || 0, "ov.fact.threats"], [st.healed || 0, "ov.fact.healed"], [st.quarantined || 0, "ov.fact.quarantine"]].map(([n, k]) => [n, form(k, n)]);
    return html`
      ${S.db && !S.db.confirmed ? dbSetupCard() : ""}
      <div class="glass status ${mood}">
        <div class="mark"><img src="logo.svg" alt=""><i></i></div>
        <div class="text"><h2>${head}</h2><p>${line}</p>
          <div class="facts">${facts.map(([n, label]) => html`<span><b>${n.toLocaleString()}</b> ${label}</span>`)}</div></div>
        <div class="actions">${button}</div>
      </div>
      ${panicCard(st)}
      <h3 class="group-title">${t("ov.shields")}</h3>
      <div class="glass rows shields">${shieldRows(st).map(([ic, name, sub, tone, to]) => html`<div class="item link" data-go="${to}" tabindex="0">
        <div class="badge-ic ${tone}">${icon(ic)}</div>
        <div class="body"><div class="title">${name}</div><div class="sub">${sub}</div></div>${icon("chev")}</div>`)}</div>
      <div class="section-head" style="margin:24px 0 8px"><h3 class="group-title" style="margin:0">${t("ov.recent")}</h3>${recent.length ? html`<button class="btn ghost sm" data-go="activity">${t("ov.view_all")}</button>` : ""}</div>
      <div class="glass ${recent.length ? "rows list" : ""}">${recent.length ? recent.map(alertRow) : empty(t("ov.empty"), t("ov.empty.sub"))}</div>`;
  },

  scan() {
    const live = S.scan && ["walking", "scanning"].includes(S.scan.phase);
    return html`
      <div class="choices">
        <div class="glass choice"><div class="badge-ic ok">${icon("bolt")}</div><h2>${t("scan.quick")}</h2>
          <p class="muted small">${t("scan.quick.sub")}</p>
          <div class="actions"><button class="btn primary" data-act="scan-quick" ${live ? "disabled" : ""}>${icon("play")}${t("scan.quick.start")}</button></div></div>
        <div class="glass choice"><div class="badge-ic">${icon("folder")}</div><h2>${t("scan.folder")}</h2>
          <p class="muted small">${t("scan.folder.sub")}</p>
          <div class="actions"><button class="btn" data-act="scan-custom" ${live ? "disabled" : ""}>${icon("folder")}${t("scan.folder.choose")}</button></div></div>
        <div class="glass choice"><div class="badge-ic">${icon("usb")}</div><h2>${t("scan.usb")}</h2>
          <p class="muted small">${t("scan.usb.sub")}</p>
          <div class="actions"><button class="btn" data-go="scan/usb">${icon("usb")}${t("scan.usb.open")}</button></div></div>
      </div>
      ${scanPanel()}
      <h3 class="group-title">${t("scan.more")}</h3>
      <div class="glass rows list">
        ${fullRow()}
        <div class="item link" data-go="scan/extensions" tabindex="0"><div class="badge-ic">${icon("puzzle")}</div>
          <div class="body"><div class="title">${t("ext.title")}</div><div class="sub">${t("ext.sub")}</div></div>${icon("chev")}</div>
        <div class="item link" data-go="scan/adware" tabindex="0"><div class="badge-ic">${icon("broom")}</div>
          <div class="body"><div class="title">${t("pup.title")}</div><div class="sub">${t("pup.sub")}</div></div>${icon("chev")}</div>
        <div class="item link" data-go="scan/apps" tabindex="0"><div class="badge-ic">${icon("apps")}</div>
          <div class="body"><div class="title">${t("apps.title")}</div><div class="sub">${t("apps.sub")}</div></div>${icon("chev")}</div>
        <div class="item link" data-go="network/links" tabindex="0"><div class="badge-ic">${icon("link")}</div>
          <div class="body"><div class="title">${t("ln.title")}</div><div class="sub">${t("ln.entry")}</div></div>${icon("chev")}</div>
        <div class="item"><div class="badge-ic">${icon("power")}</div>
          <div class="body"><div class="title">${t("scan.restart")}</div><div class="sub">${t("scan.restart.sub")}</div></div>
          <button class="btn sm" data-act="scan-restart">${t("scan.restart.go")}</button></div>
      </div>
      <div class="callout">${icon("shield")}<div>${t("scan.note")}</div></div>`;
  },

  checkup() {
    const c = S.checkup;
    if (!c) return loading(t("ck.running"));
    const sc = c.score || {};
    const active = c.checks.filter(x => !x.ignored);
    const weak = active.filter(x => x.status === "risk" || x.status === "warning");
    const optional = weak.filter(x => x.informational);
    const attention = weak.filter(x => !x.informational).sort((a, b) => (a.status === "risk" ? -1 : 0) - (b.status === "risk" ? -1 : 0));
    const unknown = active.filter(x => x.status === "unknown");
    const good = active.filter(x => x.status === "good");
    const ignored = c.checks.filter(x => x.ignored);
    const total = sc.total || 1;
    const seg = (n, cls) => (n ? html`<i class="${cls}" style="flex:${n}"></i>` : "");
    const group = (title, list, sub) => list.length ? html`<h3 class="group-title">${title}</h3>${sub ? html`<p class="faint small" style="margin:-4px 0 8px">${sub}</p>` : ""}<div class="glass rows list">${list.map(checkRow)}</div>` : "";
    return html`
      <div class="glass score">
        <div class="big">${sc.percent ?? 0}%</div>
        <div class="text"><h2>${attention.length ? tn("ck.issues", attention.length) : t("ck.good")}</h2>
          <div class="meter" role="img" aria-label="${t("ck.score", { good: sc.good || 0, total })}">${seg(sc.good, "ok")}${seg(sc.warning, "warn")}${seg(sc.risk, "bad")}${seg(sc.unknown, "unk")}</div>
          <div class="legend"><span><b>${sc.good || 0}</b> ${t("ck.l.good")}</span><span><b>${sc.warning || 0}</b> ${t("ck.l.warning")}</span><span><b>${sc.risk || 0}</b> ${t("ck.l.risk")}</span>${sc.unknown ? html`<span><b>${sc.unknown}</b> ${t("ck.l.unknown")}</span>` : ""}<span>${t("ck.checked", { when: when(c.generated) })}</span></div></div>
        <div class="actions"><button class="btn ${S.checkupBusy ? "busy" : ""}" data-act="ck-run">${icon("refresh")}${t("ck.recheck")}</button></div>
      </div>
      ${unknown.length && !c.elevated ? html`<div class="callout">${icon("info")}<div>${t("ck.unknown.note")}</div></div>` : ""}
      ${group(t("ck.attention"), attention)}
      ${group(t("ck.optional"), optional, t("ck.optional.sub"))}
      ${group(t("ck.unknown"), unknown)}
      ${group(t("ck.fine"), good)}
      ${group(t("ck.ignored"), ignored, t("ck.ignored.sub"))}`;
  },

  quarantine() {
    const q = S.quarantine;
    if (!q) return loading(t("q.loading"));
    if (!q.length) return html`<div class="glass">${empty(t("q.empty"), t("q.empty.sub"))}</div>`;
    return html`
      <div class="callout">${icon("lock")}<div>${t("q.note")}</div></div>
      <div class="glass card">
        <div class="section-head"><p class="eyebrow" style="margin:0">${tn("unit.item", q.length)}</p><button class="btn sm danger" data-act="q-delete-all">${icon("trash")}${t("q.delete_all")}</button></div>
        <div class="list">${q.map(e => {
          const secure = e.needs_admin === true || ["protected", "secure"].includes(String(e.store || "").toLowerCase());
          return html`<div class="item multi">
          <div class="badge-ic bad">${icon("box")}</div>
          <div class="body"><div class="title">${e.threat}</div>
            <div class="sub" title="${e.original_path}">${shortPath(e.original_path, 84)}</div>
            <div class="sub num">${bytes(e.size)} · ${when(e.quarantined_at)}${secure ? " · " + t("q.secure") : ""}</div></div>
          <div class="actions">
            <button class="btn sm ghost" data-act="q-report" data-id="${e.id}">${icon("flag")}${t("q.report")}</button>
            <button class="btn sm ghost" data-act="q-restore" data-id="${e.id}" data-name="${baseName(e.original_path)}" data-secure="${secure ? "1" : ""}">${secure ? adminIcon(true) : icon("undo")}${t("q.restore")}</button>
            <button class="btn sm danger" data-act="q-delete" data-id="${e.id}">${icon("trash")}${t("q.delete")}</button>
          </div></div>`;
        })}</div>
      </div>`;
  },

  activity() {
    const all = S.alerts;
    if (!all) return loading();
    const has = (a, list) => list.includes(a.kind);
    const groups = {
      all: () => true,
      threats: a => has(a, ["threat", "suspicious", "ransomware", "stealer", "behavior", "script", "usb", "keyboard", "extension", "pup", "persistence", "scan", "scan-incomplete", "apk"]) || /quarantined/.test(a.detail || ""),
      repairs: a => has(a, ["healed", "heal-failed"]) || /^healed/.test(a.detail || ""),
      privacy: a => has(a, ["privacy", "clipboard", "remote"]),
      network: a => has(a, ["dns", "firewall", "web", "link", "network"]),
      developer: a => has(a, ["dev", "runguard"]),
    };
    const list = all.filter(groups[S.filter] || groups.all);
    return html`
      ${weekCard()}
      <div class="section-head"><div class="chips">${Object.keys(groups).map(k => html`<button class="chip ${S.filter === k ? "on" : ""}" data-filter="${k}">${t("act." + k)}</button>`)}</div>
        ${all.length ? html`<button class="btn sm ghost" data-act="alerts-clear">${icon("trash")}${t("act.clear")}</button>` : ""}</div>
      <div class="glass ${list.length ? "rows list" : ""}">${list.length ? list.slice(0, 250).map(alertRow) : empty(t("act.empty"), t("act.empty.sub"))}</div>`;
  },

  protection() {
    const st = S.status;
    if (!st) return html``;
    const prot = st.protected || { roots: [], files: 0 };
    const svc = st.service || {};
    const det = S.details || {};
    const trip = det.tripwire || {};
    const stl = det.stealer || {};
    const idle = det.idle || {};
    const folderList = (kind, items, emptyText) => items.length
      ? html`<div class="list">${items.map(p => html`<div class="item"><div class="badge-ic">${icon("folder")}</div>
          <div class="body"><div class="title">${baseName(p)}</div><div class="sub" title="${p}">${shortPath(p, 80)}</div></div>
          <button class="btn sm ghost" data-act="folder-remove" data-kind="${kind}" data-path="${p}">${t("common.remove")}</button></div>`)}</div>`
      : html`<p class="faint small" style="padding:8px 0">${emptyText}</p>`;
    const tripLine = setting("tripwire.enabled") && trip.decoys ? [t("pr.ransom.state", { decoys: tn("unit.decoy", trip.decoys), folders: tn("unit.folder", trip.folders || 0) }), trip.last ? t("pr.ransom.triggered", { when: when(trip.last) }) : ""].filter(Boolean).join(" ") : "";
    const stealerLine = !setting("stealer.enabled") ? "" : stl.active ? [(stl.armed || 0) < (stl.targets || 0) ? t("pr.stealer.partial", { n: stl.armed || 0, total: stl.targets }) : t("pr.stealer.active", { n: (stl.armed || 0).toLocaleString() }), stl.runtime && stl.runtime.blocked ? t("pr.stealer.blocked", { n: stl.runtime.blocked }) : ""].filter(Boolean).join(" ") : "";
    const stealerControl = html`<div class="actions">${setting("stealer.enabled") && S.details && !stl.active ? html`<span class="pill warn">${t("sh.stealer.service")}</span>` : ""}${sw("stealer.enabled")}</div>`;
    const traps = det.traps || {};
    const trapFiles = traps.files || [];
    const trapReady = trapFiles.filter(f => f.intact).length;
    const trapLine = !setting("traps.enabled") || !traps.active ? "" : trapReady < trapFiles.length ? t("pr.traps.partial", { ready: trapReady, files: tn("unit.trap", trapFiles.length) }) : t("pr.traps.active", { files: tn("unit.trap", trapReady) });
    const trapControl = html`<div class="actions">${setting("traps.enabled") && S.details && !traps.active ? html`<span class="pill warn" title="${traps.message || ""}">${t(setting("stealer.enabled") ? "pr.traps.waiting" : "pr.traps.needs")}</span>` : ""}${sw("traps.enabled")}</div>`;
    const idleLine = !setting("idle_scan.enabled") ? "" : [idle.paused ? fullStopped(idle) : idle.last_finished ? t("full.last", { when: when(idle.last_finished), files: tn("unit.file", idle.last_files || 0), threats: tn("unit.threat", idle.last_threats || 0) }) : fullIdleText("full.never", idle), idle.next_due ? t("pr.full.next", { when: when(idle.next_due) }) : ""].filter(Boolean).join(" ");
    const running = st.running;
    return html`
      <div class="glass card">
        ${row({ ic: running ? "shield" : "pause", tone: running ? "ok" : "warn", title: t("pr.realtime"), sub: running ? (svc.running ? t("pr.realtime.service") : t("pr.realtime.on")) : t("pr.realtime.off"),
          control: html`<button class="btn ${running ? "" : "primary"}" data-act="${running ? "stop" : "start"}">${adminIcon(running && st.hardened)}${running ? t("pr.pause") : t("common.turn_on")}</button>` })}
        ${row({ title: t("pr.autoq"), sub: t("pr.autoq.sub"), key: "auto_quarantine" })}
        ${row({ title: t("pr.defender"), sub: t("pr.defender.sub"), key: "defender_check" })}
        ${row({ title: t("pr.files.office"), sub: t("pr.files.office.sub"), key: "file_checks.office" })}
        ${row({ title: t("pr.files.android"), sub: t("pr.files.android.sub"), key: "file_checks.android" })}
      </div>
      <div class="grid2">
        <div class="glass card"><div class="section-head"><h2>${t("pr.watched")}</h2><button class="btn sm" data-act="folder-add" data-kind="watch">${icon("plus")}${t("common.add")}</button></div>
          <p class="faint small">${t("pr.watched.sub")}</p>
          ${folderList("watch", st.watch || [], t("pr.watched.empty"))}
          ${(st.browsers || []).length ? html`<p class="eyebrow" style="margin-top:12px">${t("pr.browsers")}</p>
            <div class="list">${st.browsers.map(b => html`<div class="item"><div class="badge-ic ok">${icon("globe")}</div><div class="body"><div class="title">${b.browser}</div><div class="sub" title="${b.path}">${shortPath(b.path, 80)}</div></div></div>`)}</div>` : ""}
        </div>
        <div class="glass card"><div class="section-head"><h2>${t("pr.healing")}</h2><button class="btn sm" data-act="folder-add" data-kind="protect">${icon("plus")}${t("common.add")}</button></div>
          <p class="faint small">${t("pr.healing.sub")}${prot.files ? " " + t("pr.healing.count", { files: tn("unit.file", prot.files) }) : ""}</p>
          ${folderList("protect", prot.roots || [], t("pr.healing.empty"))}
        </div>
      </div>
      <h3 class="group-title">${t("pr.group.theft")}</h3>
      <div class="glass card">
        ${row({ ic: "filelock", tone: setting("tripwire.enabled") ? "ok" : "", title: t("pr.ransom"), sub: t("pr.ransom.sub"), key: "tripwire.enabled", line: tripLine })}
        ${row({ ic: "key", tone: setting("stealer.enabled") ? (stl.active || !S.details ? "ok" : "warn") : "", title: t("pr.stealer"), sub: t("pr.stealer.sub"), key: "stealer.enabled", control: stealerControl, line: stealerLine })}
        ${row({ ic: "key", tone: setting("traps.enabled") ? (traps.active || !S.details ? "ok" : "warn") : "", title: t("pr.traps"), sub: t("pr.traps.sub"), key: "traps.enabled", control: trapControl, line: trapLine })}
      </div>
      ${behaviorCard()}
      ${restoreCard()}
      <h3 class="group-title">${t("pr.group.startup")}</h3>
      <div class="glass card">
        ${row({ ic: "power", tone: setting("persistence.enabled") ? "ok" : "", title: t("pr.startup"), sub: t("pr.startup.sub"), key: "persistence.enabled" })}
        ${linkRow("list", t("pr.startup.review"), t("pr.startup.review.sub"), "protection/startup")}
        ${row({ ic: "usb", tone: setting("usb.enabled") ? "ok" : "", title: t("pr.usb"), sub: t("pr.usb.sub"), key: "usb.enabled" })}
        ${setting("usb.enabled") ? html`${row({ title: t("pr.usb.insert"), key: "usb.scan_on_insert", nested: true })}${row({ title: t("pr.usb.repair"), sub: t("pr.usb.repair.sub"), key: "usb.repair", nested: true })}` : ""}
        ${linkRow("radar", t("pr.usb.scan"), t("pr.usb.scan.sub"), "scan/usb")}
        ${keyboardRows()}
      </div>
      <h3 class="group-title">${t("pr.group.full")}</h3>
      <div class="glass card">
        ${row({ ic: "radar", tone: setting("idle_scan.enabled") ? "ok" : "", title: t("pr.full"), sub: t("pr.full.sub"), key: "idle_scan.enabled", line: idleLine })}
        ${setting("idle_scan.enabled") ? row({ title: t("pr.full.power"), sub: t("pr.full.power.sub"), key: "idle_scan.require_ac_power", nested: true }) : ""}
      </div>
      ${winsecCard()}
      ${dbCard()}`;
  },

  privacy() {
    const st = S.status;
    if (!st) return html``;
    const p = S.privacy || {};
    const allow = (p.allow || []).map(a => a.toLowerCase());
    const devIcon = (d) => (/mic/i.test(d) ? "mic" : "camera");
    const devName = (d) => t(/mic/i.test(d) ? "pv.microphone.dev" : "pv.camera.dev");
    const unknown = (v) => /^unknown/i.test(String(v || ""));
    const clip = p.clipboard || {};
    const recent = p.recent || [];
    const now = p.now || [];
    return html`
      <div class="glass card">
        ${row({ ic: "camera", tone: setting("privacy.enabled") ? "ok" : "", title: t("pv.camera"), sub: t("pv.camera.sub"), key: "privacy.enabled" })}
        ${setting("privacy.enabled") ? row({ title: t("pv.alert_on"), sub: t("pv.alert_on.sub"), nested: true, control: html`<div class="seg" role="radiogroup">${[["unknown", t("pv.unknown")], ["all", t("pv.all")]].map(([v, label]) => html`<button class="${st.settings["privacy.alert_on"] === v ? "on" : ""}" role="radio" aria-checked="${st.settings["privacy.alert_on"] === v ? "true" : "false"}" data-act="set" data-key="privacy.alert_on" data-value="${v}">${label}</button>`)}</div>` }) : ""}
      </div>
      ${now.length ? html`<h3 class="group-title">${t("pv.now")}</h3><div class="glass rows list">${now.map(u => html`<div class="item wrap">
        <div class="badge-ic ${u.allowed ? "ok" : "warn"}">${icon(devIcon(u.device))}</div>
        <div class="body"><div class="title">${u.name}</div><div class="sub" title="${u.app}">${devName(u.device)} · ${shortPath(u.app, 70)}</div></div>
        <span class="pill ${u.allowed ? "ok" : "warn"}">${t("pv.in_use")}</span></div>`)}</div>` : ""}
      <h3 class="group-title">${t("pv.recent")}</h3>
      <div class="glass ${recent.length ? "rows list" : ""}">${recent.length ? recent.map(r => {
        const allowed = allow.includes(String(r.app || "").toLowerCase()) || allow.includes(String(r.name || "").toLowerCase());
        return html`<div class="item wrap">
          <div class="badge-ic ${!allowed && unknown(r.verdict) ? "warn" : ""}">${icon(devIcon(r.device))}</div>
          <div class="body"><div class="title">${r.name || baseName(r.app)}</div><div class="sub" title="${r.app}">${devName(r.device)} · ${when(r.start)} · ${shortPath(r.app, 60)}</div></div>
          ${allowed ? html`<span class="pill ok">${t("pv.allowed")}</span>`
            : unknown(r.verdict) ? html`<span class="pill warn">${t("pv.v.unknown")}</span><button class="btn sm ghost" data-act="pv-allow" data-app="${r.app}">${t("pv.allow")}</button>` : ""}</div>`;
      }) : empty(t("pv.recent.empty"), t("pv.recent.empty.sub"))}</div>
      ${(p.allow || []).length ? html`<h3 class="group-title">${t("pv.allowed.title")}</h3><p class="faint small" style="margin:-4px 0 8px">${t("pv.allowed.sub")}</p>
        <div class="glass rows list">${p.allow.map(a => html`<div class="item"><div class="badge-ic ok">${icon("check")}</div>
          <div class="body"><div class="title">${baseName(a)}</div><div class="sub" title="${a}">${shortPath(a, 80)}</div></div>
          <button class="btn sm ghost" data-act="pv-forget" data-app="${a}">${t("common.remove")}</button></div>`)}</div>` : ""}
      <h3 class="group-title">${t("pv.clipboard")}</h3>
      <div class="glass card">
        ${row({ ic: "clip", tone: setting("clipboard.enabled") ? "ok" : "", title: t("pv.clipboard"), sub: t("pv.clipboard.sub"), key: "clipboard.enabled",
          line: setting("clipboard.enabled") ? (clip.swaps_blocked ? [t("pv.clipboard.stats", { swaps: tn("unit.swap", clip.swaps_blocked) }), clip.last_blocked ? t("pv.clipboard.last", { when: when(clip.last_blocked), detail: clip.last_detail || "" }) : ""].filter(Boolean).join(" ") : t("pv.clipboard.none")) : "" })}
        ${setting("clipboard.enabled") ? row({ title: t("pv.clipboard.kill"), sub: t("pv.clipboard.kill.sub"), key: "clipboard.kill", nested: true }) : ""}
      </div>
      ${remoteSection(st)}
      ${leakCard()}`;
  },

  network() {
    const st = S.status || {};
    const fw = st.firewall || {};
    const d = S.dns;
    const ms = S.dnsTest || {};
    const managed = d && d.managed && d.managed.servers.length ? d.managed : null;
    const currentId = d && d.adapters[0] && d.adapters[0].provider;
    const web = st.web || {};
    const webLine = web.enabled ? (web.updated ? t("net.web.on_updated", { n: (web.domains || 0).toLocaleString(), when: when(web.updated) }) : t("net.web.on", { n: (web.domains || 0).toLocaleString() })) : t("net.web.off");
    const dnsLine = managed ? [t(managed.doh ? "net.dns.using_enc" : "net.dns.using", { name: managed.label }), managed.locked ? t("net.dns.locked") : ""].filter(Boolean).join(" ")
      : d && d.adapters.length ? t("net.dns.auto_list", { list: d.adapters[0].dns.join(", ") }) : t("net.dns.auto");
    return html`
      <div class="glass card">
        <div class="section-head"><div><h2>${t("net.web")}</h2><p class="faint small" style="margin-top:2px">${webLine}</p></div>
          <div class="actions">${web.enabled ? html`<button class="btn sm ghost" data-act="web-update">${icon("refresh")}${t("net.web.update")}</button>` : ""}
          <button class="btn ${web.enabled ? "" : "primary"}" data-act="web" data-on="${web.enabled ? "0" : "1"}">${adminIcon(true)}${web.enabled ? t("common.turn_off") : t("common.turn_on")}</button></div></div>
        <p class="faint small">${t("net.web.note")}${web.repairs ? " " + t("net.web.repairs", { n: tn("unit.redirect", web.repairs) }) : ""}</p>
        ${linkRow("link", t("ln.title"), t("ln.entry"), "network/links")}
      </div>
      ${networkCard()}
      <div class="glass card">
        ${row({ ic: "globe", tone: setting("netwatch.enabled") && st.running ? "ok" : "", title: t("na.title"), sub: t("na.sub"), key: "netwatch.enabled", line: st.running ? "" : t("na.stopped") })}
        <div id="net-apps">${netApps()}</div>
      </div>
      <div class="glass card">
        <div class="section-head"><div><h2>${t("net.fw")}</h2><p class="faint small" style="margin-top:2px">${fw.enabled ? (fw.tamperEvents ? t("net.fw.on", { n: tn("unit.tamper", fw.tamperEvents) }) : t("net.fw.quiet")) : t("net.fw.off")}</p></div>
          <button class="btn ${fw.enabled ? "" : "primary"}" data-act="firewall" data-on="${fw.enabled ? "0" : "1"}">${adminIcon(true)}${fw.enabled ? t("common.turn_off") : t("common.turn_on")}</button></div>
        <div class="layers">${[0, 1, 2].map(i => html`<div class="layer ${fw.enabled && fw.layer === i ? "on" : ""} ${i > (fw.maxLayer ?? 1) ? "locked" : ""}"><b>${i} · ${t("net.fw.l" + i)}</b><span class="small">${t("net.fw.l" + i + ".sub")}</span></div>`)}</div>
        <p class="faint small" style="margin-top:12px">${t("net.fw.note")}</p>
      </div>
      <div class="glass card stack">
        <div class="section-head"><div><h2>${t("net.dns")}</h2><p class="faint small" style="margin-top:2px">${dnsLine}</p></div>
          <div class="actions"><button class="btn sm ghost" data-act="dns-test">${icon("bolt")}${t("net.dns.test")}</button>${managed ? html`<button class="btn sm" data-act="dns-reset">${adminIcon(true)}${t("net.dns.reset")}</button>` : ""}</div></div>
        ${d ? html`<div class="grid3">${d.providers.map(p => {
          const ms1 = ms[p.id];
          const on = (managed && managed.servers[0] === p.v4[0]) || (!managed && currentId === p.id);
          return html`<div class="glass provider ${on ? "on" : ""}" data-act="dns-pick" data-id="${p.id}" data-name="${p.name}" tabindex="0">
            <div class="name">${p.name}<span class="ms ${ms1 != null && ms1 < 40 ? "fast" : ""}">${ms1 === undefined ? "" : ms1 === null ? t("net.dns.noreply") : t("net.dns.ms", { n: ms1 })}</span></div>
            <div class="small faint">${p.description}</div><div class="path">${p.v4.join("  ")}</div></div>`;
        })}</div>` : html`<div class="progress indeterminate"><i></i></div>`}
        <label class="check" style="margin-top:0"><input type="checkbox" id="doh" ${S.doh ? "checked" : ""}><span><b>${t("net.dns.doh")}</b><br><span class="faint small">${t("net.dns.doh.sub")}</span></span></label>
        <p class="faint small">${t("net.dns.note")}</p>
        ${guardSection(S.guard)}
      </div>`;
  },

  developer() {
    const st = S.status || {};
    const projects = st.projects || [];
    const info = S.devInfo || {};
    const sec = info.secrets || {};
    return html`
      <div class="glass card">
        ${row({ ic: "code", tone: st.globalHooks ? "ok" : "", title: t("dev.hooks"), sub: t("dev.hooks.sub"), control: sw("globalHooks", st.globalHooks) })}
        ${row({ title: t("dev.osv"), sub: t("dev.osv.sub"), key: "osv_lookup" })}
        ${row({ title: t("dev.typo"), sub: t("dev.typo.sub"), key: "typosquat.enabled" })}
      </div>
      <div class="glass card">
        ${row({ ic: "key", tone: setting("secrets.enabled") ? "ok" : "", title: t("dev.secrets"), sub: t("dev.secrets.sub", { n: sec.rules || 0 }), key: "secrets.enabled",
          line: setting("secrets.enabled") && S.devInfo ? t(sec.commit_hook ? "dev.secrets.hook" : "dev.secrets.nohook") : "" })}
        ${setting("secrets.enabled") ? row({ title: t("dev.secrets.block"), sub: t("dev.secrets.block.sub"), key: "secrets.block_commits", nested: true }) : ""}
      </div>
      ${runGuardCard()}
      <div class="glass card">
        <div class="section-head"><h2>${t("dev.projects")}</h2><button class="btn sm" data-act="dev-add">${icon("plus")}${t("dev.projects.add")}</button></div>
        <p class="faint small">${t("dev.projects.sub")}</p>
        ${projects.length ? html`<div class="list">${projects.map(p => {
          const r = S.dev[p];
          return html`<div class="item wrap"><div class="badge-ic ${r && !r.busy ? (r.critical ? "bad" : r.warnings ? "warn" : "ok") : ""}">${icon("folder")}</div>
            <div class="body"><div class="title">${baseName(p)}</div><div class="sub" title="${p}">${r && !r.busy ? t("dev.projects.result", { files: r.files_scanned, deps: r.deps_checked, critical: r.critical, warnings: r.warnings }) : shortPath(p, 80)}</div></div>
            <div class="actions"><button class="btn sm ${r && r.busy ? "busy" : ""}" data-act="dev-scan" data-path="${p}">${icon("radar")}${t("dev.scan")}</button>
            <button class="btn sm ghost" data-act="dev-remove" data-path="${p}">${t("common.remove")}</button></div></div>`;
        })}</div>` : html`<p class="faint small" style="padding:8px 0">${t("dev.projects.empty")}</p>`}
      </div>
      ${Object.entries(S.dev).filter(([, r]) => r && !r.busy && r.findings && r.findings.length).map(([p, r]) => html`<div class="glass card">
        <div class="section-head"><h2>${t("dev.findings", { name: baseName(p) })}</h2><span class="pill ${r.critical ? "bad" : "warn"}">${t("dev.findings.pill", { critical: r.critical, warnings: r.warnings })}</span></div>
        <div class="list">${r.findings.slice(0, 60).map(f => html`<div class="item multi"><div class="badge-ic ${f.severity === "critical" ? "bad" : "warn"}">${icon(f.severity === "critical" ? "alert" : "eye")}</div>
          <div class="body"><div class="title" title="${f.subject}">${shortPath(f.subject, 80)}</div><div class="sub">${f.reasons.join(" · ")}</div></div><span class="pill">${f.score}</span></div>`)}</div></div>`)}
      <div class="glass rows list">${linkRow("puzzle", t("dev.ext"), t("dev.ext.sub"), "scan/extensions")}</div>`;
  },

  settings() {
    const st = S.status;
    if (!st) return html``;
    const svc = st.service || {};
    const svcLine = svc.installed ? t(svc.running ? "set.service.running" : "set.service.stopped") : t("set.service.none");
    return html`
      <div class="glass card">
        ${row({ title: t("set.autostart"), sub: t("set.autostart.sub"), control: sw("autostart", st.autostart) })}
        ${row({ title: t("set.game"), sub: t("set.game.sub"), key: "game_mode" })}
        ${row({ title: t("set.lowimpact"), sub: t("set.lowimpact.sub"), key: "background_priority" })}
      </div>
      <div class="glass card">
        ${row({ ic: "server", tone: svc.running ? "ok" : svc.installed ? "warn" : "", title: t("set.service"), sub: svcLine,
          line: svc.hardened ? t("set.service.hardened.sub") : "", control: svc.hardened ? html`<span class="pill ok">${icon("lock")}${t("set.service.hardened")}</span>` : "" })}
      </div>
      ${lockCard(st)}
      ${updatesCard()}
      <div class="glass card">${row({ ic: S.theme === "light" ? "sun" : S.theme === "dark" ? "moon" : "monitor", title: t("set.appearance"), sub: t("set.appearance.sub"),
        control: html`<div class="seg" role="radiogroup">${[["system", "monitor"], ["light", "sun"], ["dark", "moon"]].map(([k, ic]) => html`<button class="${S.theme === k ? "on" : ""}" role="radio" aria-checked="${S.theme === k ? "true" : "false"}" data-act="theme" data-theme="${k}">${icon(ic)}<span>${t("set." + k)}</span></button>`)}</div>` })}</div>
      ${(st.trusted || []).length ? html`<div class="glass card"><h2>${t("set.trusted")}</h2><p class="faint small">${t("set.trusted.sub")}</p>
        <div class="list">${st.trusted.map(h => html`<div class="item"><div class="badge-ic">${icon("check")}</div><div class="body"><div class="mono">${h.slice(0, 16)}...${h.slice(-8)}</div></div>
        <button class="btn sm ghost" data-act="untrust" data-sha="${h}">${t("set.untrust")}</button></div>`)}</div></div>` : ""}
      <div class="glass card">${row({ ic: "folder", title: t("set.data"), sub: t("set.data.sub"), line: html`<span class="path">${shortPath(st.home, 80)}</span>`,
        control: html`<button class="btn sm" data-act="reveal" data-path="${st.home}">${t("set.open")}</button>` })}
        ${row({ ic: "flag", title: t("rp.problem"), sub: t("rp.problem.sub"), control: html`<button class="btn sm" data-act="report-problem">${t("rp.problem.open")}</button>` })}</div>`;
  },
};

const LINK_TONE = { safe: "ok", suspicious: "warn", dangerous: "bad" };
function reasonLines(list) {
  return list.map(x => html`<div class="small ${x.level === "info" ? "faint" : "muted"}">${x.text}</div>`);
}
function linkResult(l) {
  const tone = LINK_TONE[l.verdict];
  return html`<div class="item multi">
    <div class="badge-ic ${tone}">${icon(l.verdict === "safe" ? "check" : "alert")}</div>
    <div class="body"><div class="title mono">${l.host}</div>
      ${l.imitates ? html`<div class="sub">${t("ln.not", { domain: l.domain, real: l.imitates.domain })}</div>` : ""}
      ${l.link !== l.host ? html`<div class="sub mono" title="${l.link}">${shortPath(l.link, 90)}</div>` : ""}
      <div class="line">${reasonLines(l.reasons)}</div></div>
    <span class="pill ${tone}">${t("ln.v." + l.verdict)}</span></div>`;
}
function linkAdvice() {
  return html`<div class="callout warn">${icon("alert")}<div><b>${t("ln.do")}</b><br>${t("ln.do.open")}<br>${t("ln.do.otp")}<br>${t("ln.do.bank")}<br>${t("ln.do.report")}<br><button class="btn ghost" data-act="uri" data-uri="https://cybercrime.gov.in/">${icon("link")}${t("ln.do.site")}</button></div></div>`;
}
function qrResult(c) {
  if (c.links) return c.links.links.map(l => linkResult(l));
  const p = c.payment;
  const tone = c.verdict === "safe" ? "" : LINK_TONE[c.verdict];
  const label = c.verdict === "safe" ? t(p ? "qr.v.pay" : "qr.v.info") : t("ln.v." + c.verdict);
  return html`<div class="item multi">
    <div class="badge-ic ${tone}">${icon(tone ? "alert" : "info")}</div>
    <div class="body"><div class="title">${c.title}</div>
      ${p ? html`<div class="sub">${t("qr.payee", { name: p.payee || t("qr.noname") })}</div>
        ${p.id ? html`<div class="sub">${t("qr.id", { id: p.id })}</div>` : ""}
        <div class="sub">${p.amount ? t("qr.amount", { amount: p.amount }) : t("qr.amount.none")}</div>
        ${p.repeating ? html`<div class="sub">${t("qr.repeating")}</div>` : ""}
        ${p.note ? html`<div class="sub">${t("qr.note", { note: p.note })}</div>` : ""}` : html`<div class="sub mono">${shortPath(c.text, 200)}</div>`}
      <div class="line">${reasonLines(c.reasons)}</div></div>
    <span class="pill ${tone}">${label}</span></div>`;
}
function qrCard() {
  const r = S.qrReport;
  const codes = (r && r.codes) || [];
  return html`<div class="glass card stack">
      <div><h2>${t("qr.title")}</h2><p class="faint small" style="margin-top:2px">${t("qr.sub")}</p></div>
      <div class="actions"><button class="btn" data-act="qr-pick">${icon("folder")}${t("qr.pick")}</button><span class="faint small">${t("qr.paste")}</span></div>
    </div>
    ${r && !codes.length ? html`<div class="glass">${empty(t("qr.none"), r.message)}</div>` : ""}
    ${codes.length ? html`<div class="glass rows list">${codes.flatMap(qrResult)}</div>` : ""}
    ${codes.some(c => c.payment) ? html`<div class="callout warn">${icon("alert")}<div><b>${t("qr.pay")}</b><br>${t("qr.pay.sub")}</div></div>` : ""}
    ${codes.some(c => c.links && c.verdict !== "safe") ? linkAdvice() : ""}`;
}
function apkCard() {
  const r = S.apkReport;
  const a = r && r.app;
  const level = !r ? "" : r.threat ? "malware" : a ? a.risk : "";
  const tone = { malware: "bad", risky: "bad", some: "warn" }[level] || "";
  return html`<div class="glass card stack">
      <div><h2>${t("apk.title")}</h2><p class="faint small" style="margin-top:2px">${t("apk.sub")}</p></div>
      <div class="actions"><button class="btn" data-act="apk-pick">${icon("folder")}${t("apk.pick")}</button></div>
    </div>
    ${r ? html`<div class="glass rows list"><div class="item multi">
      <div class="badge-ic ${a || r.threat ? tone : "warn"}">${icon(a && !tone ? "apps" : "alert")}</div>
      <div class="body"><div class="title">${a ? a.name || t("apk.noname") : t("apk.unread")}</div>
        <div class="sub">${a && a.package ? `${a.package} · ` : ""}${baseName(r.file)}</div>
        ${a && a.signer ? html`<div class="sub">${a.signer}</div>` : ""}
        ${r.threat ? html`<div class="line">${t("apk.malware", { threat: r.threat })}</div>` : ""}
        ${!a ? html`<div class="line">${r.error}. ${t("apk.unread.sub")}</div>` : ""}
        ${a && a.reasons.length ? html`<div class="line"><b>${t("apk.why")}</b>${a.reasons.map(x => html`<div class="small muted">${x}</div>`)}</div>` : ""}
        ${a && a.can.length ? html`<div class="line"><b>${t("apk.can")}</b>${a.can.map(x => html`<div class="small muted">${x}</div>`)}</div>` : ""}
        ${a && a.notes.length ? html`<div class="line">${a.notes.map(x => html`<div class="small faint">${x}</div>`)}</div>` : ""}</div>
      ${level ? html`<span class="pill ${tone}">${t("apk.r." + level)}</span>` : ""}</div></div>
    <div class="callout warn">${icon("alert")}<div>${(a && a.advice) || t("apk.advice")}</div></div>` : ""}`;
}
function showQr(r) {
  if (!r) return;
  S.qrReport = r;
  if (here("network", "links")) render();
}
async function pasteQr(file) {
  if (file.size > 20 * 1024 * 1024) { toast(t("qr.big"), false, true); return; }
  const url = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
  return call("links.qrPaste", { image: url.slice(url.indexOf(",") + 1) });
}

const SUBPAGES = {
  "network/links"() {
    const r = S.linkReport;
    const warned = r && r.links.some(l => l.verdict !== "safe");
    const guard = setting("clipboard.enabled");
    return html`
      <div class="glass card stack">
        <div><h2>${t("ln.title")}</h2><p class="faint small" style="margin-top:2px">${t("ln.sub")}</p></div>
        <textarea class="field area" id="linktext" rows="4" spellcheck="false" autocomplete="off" placeholder="${t("ln.placeholder")}">${S.linkText || ""}</textarea>
        <div class="actions"><button class="btn primary" data-act="link-check">${t("ln.check")}</button><span class="faint small">${t("ln.enter")}</span></div>
      </div>
      ${r && !r.links.length ? html`<div class="glass">${empty(t("ln.none"), t("ln.none.sub"))}</div>` : ""}
      ${r && r.links.length ? html`<div class="glass rows list">${r.links.map(l => linkResult(l))}</div>` : ""}
      ${warned ? linkAdvice() : ""}
      ${r && r.links.length ? html`<p class="faint small">${[r.blocklist.note, r.limits].filter(Boolean).join(" ")}</p>` : ""}
      ${qrCard()}
      ${apkCard()}
      <div class="glass card">${row({ ic: "clip", tone: guard && setting("links.check_clipboard") ? "ok" : "", title: t("ln.clip"), sub: t("ln.clip.sub"), key: "links.check_clipboard", line: guard ? "" : t("ln.clip.off") })}</div>`;
  },

  "scan/usb"() {
    const u = S.usb;
    if (!u) return loading();
    const job = S.usbJob;
    const live = !!(job && job.live) || u.running;
    const rep = job && job.report;
    const findings = (rep && rep.findings) || [];
    const kindLabel = (k) => String(k || "").replace(/-/g, " ");
    return html`
      <div class="glass card">
        <div class="section-head"><h2>${t("usb.drives")}</h2><button class="btn sm ghost" data-act="usb-refresh">${icon("refresh")}${t("common.refresh")}</button></div>
        ${u.drives.length ? html`<div class="list">${u.drives.map(d => html`<div class="item wrap"><div class="badge-ic">${icon("usb")}</div>
          <div class="body"><div class="title">${d.label ? `${d.label} (${d.name})` : d.name}</div><div class="sub">${d.media ? t(d.external ? "usb.external" : "usb.removable") : t("usb.nomedia")}</div></div>
          <button class="btn sm ${live && job && job.drive === d.name ? "busy" : ""}" data-act="usb-scan" data-drive="${d.letter}" ${live || !d.media ? "disabled" : ""}>${icon("radar")}${t("usb.scan")}</button></div>`)}</div>`
          : empty(t("usb.none"), t("usb.none.sub"))}
      </div>
      ${job ? html`<div class="glass card stack">
        <div class="section-head"><h2>${job.phase === "scanning" ? t("usb.scanning", { drive: job.drive }) : job.phase === "cancelled" ? t("usb.stopped", { drive: job.drive }) : job.phase === "error" ? t("usb.failed", { drive: job.drive }) : t("usb.done", { drive: job.drive })}</h2>
          ${job.live ? html`<button class="btn sm" data-act="usb-cancel">${icon("pause")}${t("common.stop")}</button>` : ""}</div>
        ${job.live ? html`<div class="progress indeterminate"><i></i></div>` : ""}
        ${job.phase === "error" ? html`<div class="callout warn">${icon("alert")}<div>${job.error}</div></div>` : ""}
        ${job.summary ? html`<p class="small faint">${job.summary}</p>` : ""}
        ${rep && rep.restored && rep.restored.length ? html`<div class="callout">${icon("check")}<div>${t("usb.unhidden", { names: rep.restored.map(baseName).join(", ") })}</div></div>` : ""}
        ${findings.length ? html`<div class="list">${findings.map(f => html`<div class="item multi">
          <div class="badge-ic ${f.kind === "suspicious" ? "warn" : "bad"}">${icon(f.kind === "suspicious" ? "eye" : "shield")}</div>
          <div class="body"><div class="title">${f.detail}</div><div class="sub" title="${f.path}">${kindLabel(f.kind)} · ${shortPath(f.path, 70)}</div></div>
          ${f.quarantine_id ? html`<span class="pill ok">${icon("check")}${t("scan.quarantined")}</span>` : f.action ? html`<span class="pill">${t("usb.left")}</span>` : ""}</div>`)}</div>` : ""}
      </div>` : ""}
      <h3 class="group-title">${t("usb.history")}</h3>
      <div class="glass ${u.scans.length ? "rows list" : ""}">${u.scans.length ? u.scans.map(r => html`<div class="item">
        <div class="badge-ic ${r.threats ? "bad" : "ok"}">${icon(r.threats ? "alert" : "check")}</div>
        <div class="body"><div class="title">${r.label ? `${r.label} (${r.drive})` : r.drive}</div><div class="sub">${r.summary}</div></div>
        <span class="time">${when(r.time)}</span></div>`) : empty(t("usb.history.empty"), t("usb.history.empty.sub"))}</div>`;
  },

  "scan/extensions"() {
    if (S.extBusy && !S.ext) return loading(t("ext.checking.sub"));
    const r = S.ext;
    if (!r) return loading();
    const list = r.findings || [];
    const bad = list.filter(f => f.level === "critical" || f.level === "warning");
    const review = list.filter(f => f.level === "info");
    const place = (f) => (f.profile ? `${f.app} (${f.profile})` : f.app);
    const extRow = (f) => html`<div class="item multi">
      <div class="badge-ic ${f.level === "critical" ? "bad" : f.level === "warning" ? "warn" : ""}">${icon("puzzle")}</div>
      <div class="body"><div class="title">${f.name}${f.known_bad ? html` <span class="pill bad">${t("ext.known_bad")}</span>` : ""}${f.enabled === false ? html` <span class="pill">${t("ext.disabled")}</span>` : ""}</div>
        <div class="sub">${place(f)}${f.version ? " · " + f.version : ""}</div>
        <div class="sub">${f.known_bad ? f.known_bad : f.reasons.slice(0, 3).join(" · ").replace(/`/g, "")}</div></div>
      ${f.known_bad ? html`<div class="actions"><button class="btn sm danger" data-act="ext-remove" data-id="${f.id}" data-name="${f.name}" data-app="${f.app}">${icon("trash")}${t("common.remove")}</button></div>` : ""}</div>`;
    return html`
      <div class="glass card"><div class="section-head"><div><h2>${t("ext.checked", { n: tn("unit.extension", r.extensions || 0) })}</h2>
        <p class="faint small" style="margin-top:2px">${t("ext.sub")}</p></div>
        <button class="btn ${S.extBusy ? "busy" : ""}" data-act="ext-run">${icon("refresh")}${t("common.check_again")}</button></div>
        ${r.lists && r.lists.last_error ? html`<div class="callout warn" style="margin-top:8px">${icon("alert")}<div>${r.lists.last_error}</div></div>` : ""}
        ${(r.notes || []).map(n => html`<p class="faint small" style="margin-top:6px">${n}</p>`)}</div>
      ${bad.length ? html`<h3 class="group-title">${t("ext.attention")}</h3><div class="glass rows list">${bad.map(extRow)}</div>` : ""}
      ${!bad.length ? html`<div class="glass">${empty(t("ext.clean"), t("ext.clean.sub"))}</div>` : ""}
      ${review.length ? html`<h3 class="group-title">${t("ext.review")}</h3><p class="faint small" style="margin:-4px 0 8px">${t("ext.review.sub")}</p><div class="glass rows list">${review.map(extRow)}</div>` : ""}`;
  },

  "scan/adware"() {
    if (S.pupBusy && !S.pup) return loading(t("pup.checking"));
    const r = S.pup;
    if (!r) return loading();
    const hits = r.hits || [];
    return html`
      <div class="glass card"><div class="section-head"><div><h2>${hits.length ? t("pup.found", { items: tn("unit.item", hits.length) }) : t("pup.checked", { n: r.programs_checked || 0 })}</h2>
        <p class="faint small" style="margin-top:2px">${t("pup.sub")}</p></div>
        <button class="btn ${S.pupBusy ? "busy" : ""}" data-act="pup-run">${icon("refresh")}${t("common.check_again")}</button></div></div>
      ${hits.length ? html`<div class="glass rows list">${hits.map(h => {
        const browser = h.kind === "browser" && h.browser;
        return html`<div class="item multi">
          <div class="badge-ic ${h.confidence === "high" ? "bad" : "warn"}">${icon(browser ? "globe" : "broom")}</div>
          <div class="body"><div class="title">${h.name}</div>
            <div class="sub">${t("pup.cat." + h.category)} · ${t("pup.conf." + h.confidence)}${h.publisher ? " · " + h.publisher : ""}</div>
            <div class="sub">${(h.reasons || []).join(" · ")}</div></div>
          <div class="actions">
            ${browser ? html`<button class="btn sm primary" data-act="pup-reset" data-browser="${h.browser.browser}" data-name="${h.browser.browser_name}">${t("pup.reset")}</button>`
              : html`<button class="btn sm primary" data-act="pup-remove" data-id="${h.id}" data-name="${h.name}">${t("pup.remove")}</button>`}
            <button class="btn sm ghost" data-act="pup-keep" data-id="${h.id}">${t("pup.keep")}</button></div></div>`;
      })}</div>` : html`<div class="glass">${empty(t("pup.clean"), t("pup.clean.sub"))}</div>`}`;
  },

  "scan/apps"() {
    const a = S.apps;
    if (!a || (a.scanning && !a.report)) return loading(t("apps.checking"));
    const r = a.report;
    const job = a.job || {};
    const list = (r && r.findings) || [];
    const risky = list.filter(f => f.severity === "critical");
    const other = list.filter(f => f.severity !== "critical");
    const canAll = a.winget && risky.some(f => f.winget_id) && !job.running;
    const current = job.running && job.current ? list.find(f => f.winget_id === job.current) : null;
    const head = !r ? t("apps.never") : risky.length ? tn("apps.risky.count", risky.length) : list.length ? tn("apps.updates.count", list.length) : t("apps.clean");
    return html`
      <div class="glass card"><div class="section-head"><div><h2>${head}</h2>
        <p class="faint small" style="margin-top:2px">${r ? t("apps.checked", { n: r.programs || 0, when: when(r.generated) }) : t("apps.sub")}</p></div>
        <div class="actions">
          ${canAll ? html`<button class="btn primary" data-act="apps-all">${t("apps.update_all")}</button>` : ""}
          <button class="btn ${a.scanning ? "busy" : ""}" data-act="apps-run" ${a.scanning || job.running ? "disabled" : ""}>${icon("refresh")}${t("common.check_again")}</button></div></div>
        ${job.running || a.scanning ? html`<div class="progress indeterminate" style="margin-top:12px"><i></i></div>
          <p class="faint small" style="margin-top:6px">${a.scanning && !job.running ? t("apps.rescanning") : t("apps.updating", { name: current ? current.app : job.current || "" })}</p>` : ""}
        ${!a.winget ? html`<div class="callout" style="margin-top:8px">${icon("info")}<div>${t("apps.nowinget")}</div></div>` : ""}
        ${r && r.winget === "failed" ? html`<div class="callout warn" style="margin-top:8px">${icon("alert")}<div>${t("apps.wingetfail", { error: r.winget_error || "" })}</div></div>` : ""}
        ${r && r.winget === "cached" ? html`<p class="faint small" style="margin-top:6px">${t("apps.cached")}</p>` : ""}</div>
      ${risky.length ? html`<h3 class="group-title">${t("apps.risky_group")}</h3><p class="faint small" style="margin:-4px 0 8px">${t("apps.risky_group.sub")}</p>
        <div class="glass rows list">${risky.map(f => appRow(a, f))}</div>` : ""}
      ${other.length ? html`<h3 class="group-title">${t("apps.other")}</h3><div class="glass rows list">${other.map(f => appRow(a, f))}</div>` : ""}
      ${r && !list.length ? html`<div class="glass">${empty(t("apps.clean"), t("apps.clean.sub"))}</div>` : ""}
      <div class="callout">${icon("lock")}<div>${t("apps.privacy")}</div></div>`;
  },

  "protection/startup"() {
    const list = S.startup;
    if (!list) return loading();
    if (!list.length) return html`<div class="glass">${empty(t("st.empty"), t("st.empty.sub"))}</div>`;
    const fresh = list.filter(e => e.new).length;
    const cats = [...new Set(list.map(e => e.category))];
    return html`
      <div class="callout">${icon("info")}<div>${t("st.note")}</div></div>
      <div class="section-head"><p class="eyebrow" style="margin:0">${t("st.title", { n: list.length })}</p>
        ${fresh ? html`<button class="btn sm" data-act="st-accept">${adminIcon(S.status && S.status.hardened)}${t("st.accept")}</button>` : ""}</div>
      ${cats.map(c => html`<h3 class="group-title">${T.en["st.cat." + c] ? t("st.cat." + c) : c}</h3>
        <div class="glass rows list">${list.filter(e => e.category === c).sort((a, b) => (b.new ? 1 : 0) - (a.new ? 1 : 0)).map(e => html`<div class="item multi">
          <div class="badge-ic ${e.new ? "warn" : ""}">${icon("power")}</div>
          <div class="body"><div class="title">${e.name}${e.new ? html` <span class="pill warn">${t("st.new")}</span>` : ""}</div>
            <div class="sub" title="${e.target || e.command}">${shortPath(e.target || e.command, 90)}</div>
            ${e.signature ? html`<div class="sub">${e.signature}</div>` : ""}</div></div>`)}</div>`)}`;
  },
};

async function startScan(btn, kind) {
  let args = { kind };
  if (kind === "custom") {
    const path = await call("pickFolder").catch(e => toast(e.message, false, true));
    if (!path) return;
    args.path = path;
  }
  S.scan = { phase: "walking" };
  if (!here("scan")) go("scan"); else render();
  await act(btn, () => call("scan.start", args));
}

async function runCheckup() {
  S.checkupBusy = true;
  if (here("checkup")) render();
  try { S.checkup = await call("checkup.run"); }
  catch (e) { toast(e.message, false, true); }
  finally { S.checkupBusy = false; paintChrome(); if (here("checkup")) render(); }
}

async function runExtensions() {
  S.extBusy = true;
  if (here("scan", "extensions")) render();
  try { S.ext = await call("extensions.scan"); }
  catch (e) { toast(e.message, false, true); }
  finally { S.extBusy = false; if (here("scan", "extensions")) render(); }
}

async function loadApps(scan) {
  if (scan) { S.apps = Object.assign({}, S.apps || {}, { scanning: true }); if (here("scan", "apps")) render(); }
  try {
    S.apps = await call(scan ? "apps.scan" : "apps.status");
    if (!scan && !S.apps.report && !S.apps.scanning) return loadApps(true);
  } catch (e) {
    toast(e.message, false, true);
    if (S.apps) S.apps.scanning = false;
  }
  if (here("scan", "apps")) render();
}

function appRow(a, f) {
  const job = a.job || {};
  const id = f.winget_id;
  const busy = !!(id && job.running && job.current === id);
  const waiting = !!(id && job.running && (job.queue || []).includes(id));
  const res = id && !busy ? (job.results || []).slice().reverse().find(x => x.id === id) : null;
  const crit = f.severity === "critical";
  const to = f.fixed || f.latest;
  return html`<div class="item multi">
    <div class="badge-ic ${crit ? "bad" : ""}">${icon(crit ? "alert" : "download")}</div>
    <div class="body"><div class="title">${f.app}${crit ? html` <span class="pill bad">${t("apps.risky")}</span>` : ""}</div>
      <div class="sub">${to ? t("apps.versions", { from: f.installed, to }) : t("apps.installed", { v: f.installed })}${f.cves && f.cves.length ? " · " + f.cves.join(", ") : ""}</div>
      ${f.risk ? html`<div class="sub">${f.risk}</div>` : ""}
      ${busy && job.line ? html`<div class="sub line">${job.line}</div>` : ""}
      ${res ? html`<div class="sub">${res.ok ? t("apps.updated") : t("apps.failed", { msg: res.message || "" })}</div>` : ""}</div>
    <div class="actions">
      ${id ? html`<button class="btn sm ${crit ? "primary" : ""} ${busy ? "busy" : ""}" data-act="apps-update" data-id="${id}" data-name="${f.app}" ${busy || waiting || !a.winget ? "disabled" : ""}>${waiting ? t("apps.queued") : t("apps.update")}</button>`
        : f.url ? html`<button class="btn sm" data-act="apps-download" data-url="${f.url}">${icon("link")}${t("apps.download")}</button>` : ""}
      <button class="btn sm ghost" data-act="apps-keep" data-app="${f.app}">${t("pup.keep")}</button></div></div>`;
}

async function runPup() {
  S.pupBusy = true;
  if (here("scan", "adware")) render();
  try { S.pup = await call("pup.scan"); }
  catch (e) { toast(e.message, false, true); }
  finally { S.pupBusy = false; if (here("scan", "adware")) render(); }
}

async function toggleSetting(el) {
  const key = el.dataset.setting;
  if (key.startsWith("winsec")) return winsecToggle(el);
  const on = !el.classList.contains("on");
  el.classList.add("busy");
  try {
    if (key === "autostart") await call("autostart.set", { on });
    else if (key === "globalHooks") await call("dev.globalHooks", { on });
    else if (key === "autoUpdate") S.update = await call("update.setAuto", { on });
    else { const settings = await call("settings.set", { key, value: on }); S.status = Object.assign({}, S.status, { settings }); }
    el.classList.toggle("on", on);
    toast(on ? t("common.turned_on") : t("common.turned_off"), true);
    render();
    S.status = Object.assign({}, S.status, await call("status"));
    if (S.page === "protection") S.details = await call("protection.details").catch(() => S.details);
    if (S.page === "developer") S.devInfo = await call("dev.status").catch(() => S.devInfo);
    render();
  } catch (e) { toast(e.message, false, true); }
  finally { el.classList.remove("busy"); }
}

async function checkupAction(b, verb) {
  const c = S.checkup && S.checkup.checks.find(x => x.id === b.dataset.id);
  if (!c) return;
  const fix = c.fix || {};
  if (verb === "fix" && fix.confirm) {
    const ok = await dialog({ title: t("ck.confirm.title", { name: c.title }), body: fix.confirm, confirm: t("ck.fix"), admin: !!(c.needs_admin || fix.needs_admin) });
    if (!ok) return;
  }
  const r = await act(b, () => call("checkup." + verb, { id: c.id }));
  if (!r) return;
  const rep = r.report || {};
  if (r.code === 4) {
    if (fix.link) call("open.uri", { uri: fix.link }).catch(() => {});
    toast(t("ck.manual"));
  } else if (r.code === 3) {
    toast(t("ck.unverified"));
  } else if (verb === "fix") {
    if (rep.needs_reboot) S.reboot[c.id] = true;
    toast(t(rep.needs_reboot ? "ck.fixed.restart" : "ck.fixed", { name: c.title }), true);
  } else {
    if (rep.needs_reboot) S.reboot[c.id] = true; else delete S.reboot[c.id];
    toast(t("ck.undone", { name: c.title }), true);
  }
  await runCheckup();
}

function lockDone(r) {
  if (!r) return;
  S.status = Object.assign({}, S.status, { lock: r });
  render();
}

async function refreshStatus() { S.status = Object.assign({}, S.status, await call("status")); render(); }

async function startFull(b, fresh) {
  S.fullJob = { phase: "running" };
  const r = await act(b, () => call("full.run", { fresh }));
  if (r === undefined) { S.fullJob = null; await refreshFull(); }
  else if (fresh && S.full) S.full = Object.assign({}, S.full, { progress: null });
  if (here("scan")) render();
}

const ACTIONS = {
  expand: (el) => el.classList.toggle("open"),
  start: (b) => act(b, () => call("protection.start"), t("start.done")).then(() => load(S.page)),
  stop: async (b) => {
    const admin = !!(S.status && S.status.hardened);
    const ok = await dialog({ title: t("pause.title"), body: t(admin ? "pause.body.admin" : "pause.body"), confirm: t("pr.pause"), danger: true, admin });
    if (ok) await act(b, () => call("protection.stop"), t("pause.done"));
    load(S.page);
  },
  set: async (b) => {
    try { const settings = await call("settings.set", { key: b.dataset.key, value: b.dataset.value }); S.status = Object.assign({}, S.status, { settings }); render(); }
    catch (e) { toast(e.message, false, true); }
  },
  uri: (b) => call("open.uri", { uri: b.dataset.uri }).catch(e => toast(e.message, false, true)),
  "scan-quick": (b) => startScan(b, "quick"),
  "scan-custom": (b) => startScan(b, "custom"),
  "scan-restart": async (b) => {
    const ok = await dialog({ title: t("scan.restart.title"), body: t("scan.restart.body"), confirm: t("scan.restart.confirm"), admin: true });
    if (!ok) return;
    b.classList.add("busy");
    try { await call("scan.restart"); toast(t("scan.restart.started"), true); }
    catch (e) { toast(e.message, false, true); }
    finally { if (b.isConnected) b.classList.remove("busy"); }
  },
  "scan-cancel": (b) => act(b, () => call("scan.cancel")),
  "scan-q": (b) => act(b, () => call("scan.quarantine", { path: b.dataset.path, threat: b.dataset.threat }), (r) => r.action === "quarantined" ? t("scan.moved") : t("scan.not_moved", { e: r.error })).then(r => {
    if (r && r.action === "quarantined" && S.scan && S.scan.results) { const x = S.scan.results.find(x => x.path === b.dataset.path); if (x) x.outcome = r; render(); }
  }),
  reveal: (b) => call("reveal", { path: b.dataset.path }),
  "full-run": (b) => startFull(b, false),
  "full-fresh": async (b) => {
    const files = S.full?.progress?.files || 0;
    if (files >= 10000 && !await dialog({ title: t("full.fresh.title"), body: t("full.fresh.body", { files: tn("unit.file", files) }), confirm: t("full.fresh") })) return;
    await startFull(b, true);
  },
  "full-stop": (b) => act(b, () => call("full.stop")),
  "usb-refresh": async (b) => { const v = await act(b, () => call("usb.status")); if (v) { S.usb = v; render(); } },
  "usb-scan": async (b) => {
    S.usbJob = { phase: "scanning", live: true, drive: b.dataset.drive + ":" };
    render();
    const r = await act(null, () => call("usb.scan", { drive: b.dataset.drive }));
    if (!r) { S.usbJob = null; render(); }
  },
  "usb-cancel": (b) => act(b, () => call("usb.cancel")),
  "ext-run": () => runExtensions(),
  "ext-remove": async (b) => {
    const ok = await dialog({ title: t("ext.remove.title", { name: b.dataset.name }), body: t("ext.remove.body", { app: b.dataset.app }), confirm: t("common.remove"), danger: true });
    if (!ok) return;
    const r = await act(b, () => call("extensions.remove", { id: b.dataset.id }), t("ext.removed"));
    if (r) runExtensions();
  },
  "pup-run": () => runPup(),
  "apps-run": () => loadApps(true),
  "apps-update": async (b) => {
    const ok = await dialog({ title: t("apps.update.title", { name: b.dataset.name }), body: t("apps.update.body"), confirm: t("apps.update") });
    if (!ok) return;
    const r = await act(b, () => call("apps.update", { id: b.dataset.id }), t("apps.update.started"));
    if (r) { S.apps = r; render(); }
  },
  "apps-all": async (b) => {
    const ok = await dialog({ title: t("apps.update_all.title"), body: t("apps.update_all.body"), confirm: t("apps.update_all") });
    if (!ok) return;
    const r = await act(b, () => call("apps.updateAll"), t("apps.update.started"));
    if (r) { S.apps = r; render(); }
  },
  "apps-keep": async (b) => { const r = await act(b, () => call("apps.ignore", { app: b.dataset.app }), t("apps.kept")); if (r) { S.apps = r; render(); } },
  "apps-download": (b) => act(b, () => call("apps.download", { url: b.dataset.url })),
  "pup-remove": async (b) => {
    const ok = await dialog({ title: t("pup.remove.title", { name: b.dataset.name }), body: t("pup.remove.body"), confirm: t("pup.remove"), danger: true });
    if (!ok) return;
    const r = await act(b, () => call("pup.remove", { id: b.dataset.id }), t("pup.removed", { name: b.dataset.name }));
    if (r !== undefined) runPup();
  },
  "pup-reset": async (b) => {
    const ok = await dialog({ title: t("pup.reset.title", { name: b.dataset.name }), body: t("pup.reset.body"), confirm: t("pup.reset") });
    if (!ok) return;
    const r = await act(b, () => call("pup.reset", { browser: b.dataset.browser }), t("pup.reset.done"));
    if (r) runPup();
  },
  "pup-keep": async (b) => { const r = await act(b, () => call("pup.ignore", { id: b.dataset.id }), t("pup.kept")); if (r !== undefined) runPup(); },
  "st-accept": async (b) => { const r = await act(b, () => call("persistence.accept"), t("st.accepted")); if (r !== undefined) load("protection", "startup"); },
  "pv-allow": async (b) => { const r = await act(b, () => call("privacy.allow", { app: b.dataset.app }), t("pv.allow.done")); if (r !== undefined) load("privacy"); },
  "rg-allow": async (b) => { const r = await act(b, () => call("runguard.allow", { path: b.dataset.path }), t("rg.allow.done")); if (r !== undefined) load("developer"); },
  "bh-allow": async (b) => { const r = await act(b, () => call("behavior.allow", { rule: b.dataset.rule, image: b.dataset.image }), t("bh.allow.done")); if (r !== undefined) load("protection"); },
  "panic-on": () => panicAsk(),
  "panic-off": (b) => panicOff(b),
  "net-all": () => { S.netAll = !S.netAll; paintNet(); },
  "net-block": async (b) => {
    const { path, name } = b.dataset;
    const ok = await dialog({ title: t("na.ask", { name }), body: t("na.ask.body"), confirm: t("na.block"), danger: true, admin: true });
    if (!ok) return;
    await act(b, () => call("net.block", { path }), t("na.done", { name }));
    loadNet();
  },
  "net-unblock": async (b) => { const { path, name } = b.dataset; await act(b, () => call("net.unblock", { path }), t("na.undone", { name })); loadNet(); },
  "net-allow": async (b) => { const { path, name } = b.dataset; await act(b, () => call("net.allow", { path }), t("na.allowed", { name })); loadNet(); },
  "rm-disconnect": (b) => act(b, () => call("remote.disconnect", { tool: b.dataset.tool }), (r) => r === "closed" ? t("pv.remote.closed", { tool: b.dataset.name }) : null),
  "rm-forget": async (b) => { const r = await act(b, () => call("remote.forget", { tool: b.dataset.tool }), t("pv.remote.forget.done")); if (r !== undefined) load("privacy"); },
  "pv-forget": async (b) => { const r = await act(b, () => call("privacy.forget", { app: b.dataset.app }), t("pv.forget.done")); if (r !== undefined) load("privacy"); },
  "ck-run": () => runCheckup(),
  "ck-fix": (b) => checkupAction(b, "fix"),
  "ck-undo": (b) => checkupAction(b, "undo"),
  "ck-ignore": async (b) => {
    const on = b.dataset.on === "1";
    const c = S.checkup && S.checkup.checks.find(x => x.id === b.dataset.id);
    const r = await act(b, () => call("checkup.ignore", { id: b.dataset.id, on }), t(on ? "ck.ignored.done" : "ck.unignored.done", { name: c ? c.title : b.dataset.id }));
    if (r !== undefined) runCheckup();
  },
  "q-report": async (b) => {
    const text = await act(b, () => call("report.falseAlarm", { id: b.dataset.id }));
    if (text) reportDialog({ title: t("rp.false.title"), body: t("rp.false.body"), text, kind: "false-alarm" });
  },
  "report-problem": async (b) => {
    const text = await act(b, () => call("report.problem"));
    if (text) reportDialog({ title: t("rp.problem"), body: t("rp.problem.body"), text, kind: "problem" });
  },
  "q-delete": async (b) => {
    const ok = await dialog({ title: t("q.delete.title"), body: t("q.delete.body"), confirm: t("q.delete"), danger: true });
    if (ok) { await act(b, () => call("quarantine.delete", { id: b.dataset.id }), t("q.deleted")); load("quarantine"); }
  },
  "q-delete-all": async (b) => {
    const ok = await dialog({ title: t("q.delete_all.title"), body: t("q.delete_all.body"), confirm: t("q.delete_all"), danger: true });
    if (ok) { await act(b, () => call("quarantine.deleteAll"), (n) => t("q.deleted_all", { files: tn("unit.file", n) })); load("quarantine"); }
  },
  "q-restore": async (b) => {
    const r = await dialog({ title: t("q.restore.title", { name: b.dataset.name }), body: t("q.restore.body"), confirm: t("q.restore"), admin: !!b.dataset.secure, check: { label: t("q.trust"), hint: t("q.trust.hint") } });
    if (r) { await act(b, () => call("quarantine.restore", { id: b.dataset.id, trust: r.checked }), (x) => t("q.restored", { path: shortPath(x.path, 50) })); load("quarantine"); }
  },
  "alerts-clear": async (b) => {
    const ok = await dialog({ title: t("act.clear.title"), body: t("act.clear.body"), confirm: t("act.clear.confirm") });
    if (ok) { await act(b, () => call("alerts.clear"), t("act.cleared")); load("activity"); }
  },
  "folder-add": (b) => act(b, () => call("folders.add", { kind: b.dataset.kind }), (r) => r ? (r.files !== undefined ? t("folder.protected", { files: tn("unit.file", r.files) }) : t("folder.added")) : null).then(() => load("protection")),
  "folder-remove": (b) => act(b, () => call("folders.remove", { kind: b.dataset.kind, path: b.dataset.path }), t("folder.removed")).then(() => load("protection")),
  untrust: (b) => act(b, () => call("trusted.remove", { sha: b.dataset.sha }), t("set.untrusted")).then(() => load("settings")),
  firewall: async (b) => {
    const on = b.dataset.on === "1";
    if (!on) { const ok = await dialog({ title: t("net.fw.off.title"), body: t("net.fw.off.body"), confirm: t("common.turn_off"), danger: true, admin: true }); if (!ok) return; }
    await act(b, () => call("firewall.set", { on }), on ? t("net.fw.is_on") : t("net.fw.is_off"));
    await refreshStatus();
  },
  theme: (b) => setTheme(b.dataset.theme),
  web: async (b) => {
    const on = b.dataset.on === "1";
    if (!on) { const ok = await dialog({ title: t("net.web.off.title"), body: t("net.web.off.body"), confirm: t("common.turn_off"), danger: true, admin: true }); if (!ok) return; }
    await act(b, () => call("web.set", { on }), on ? t("net.web.is_on") : t("net.web.is_off"));
    await refreshStatus();
  },
  "web-update": async (b) => { await act(b, () => call("web.update"), t("net.web.updated")); await refreshStatus(); },
  "dns-pick": async (b) => {
    const doh = !!$("#doh")?.checked;
    const ok = await dialog({ title: t("net.dns.switch.title", { name: b.dataset.name }), body: t("net.dns.switch.body"), confirm: t("net.dns.switch"), admin: true });
    if (!ok) return;
    await act(b, () => call("dns.set", { target: b.dataset.id, doh }), t("net.dns.switched", { name: b.dataset.name }));
    S.dns = await call("dns.overview"); await refreshStatus();
  },
  "dns-reset": async (b) => { await act(b, () => call("dns.reset"), t("net.dns.is_auto")); S.dns = await call("dns.overview"); await refreshStatus(); },
  "net-check": async (b) => { await act(b, loadNetwork); render(); },
  "net-accept": async (b) => { await act(b, () => call("network.accept"), t("net.wifi.accepted")); await loadNetwork(); render(); },
  "kb-mine": async (b) => { await act(b, () => call("keyboard.trust", { id: b.dataset.id }), t("pr.kb.mine.done")); S.keyboards = await call("keyboard.status").catch(() => S.keyboards); render(); },
  "dns-test": async (b) => { const r = await act(b, () => call("dns.test")); if (r) { S.dnsTest = r; render(); } },
  "dns-guard": async (b) => {
    const on = b.dataset.on === "1";
    const ok = await dialog({ title: t(on ? "net.guard.on.title" : "net.guard.off.title"), body: t(on ? "net.guard.on.body" : "net.guard.off.body"), confirm: on ? t("common.turn_on") : t("common.turn_off"), danger: !on, admin: true });
    if (!ok) return;
    await act(b, () => call("dnsguard.set", { on }), on ? t("net.guard.is_on") : t("net.guard.is_off"));
    S.guard = await call("dnsguard.status").catch(() => S.guard);
    S.dns = await call("dns.overview").catch(() => S.dns);
    if (here("network")) { S.lastKey = ""; render(); }
  },
  "update-check": async (b) => {
    const r = await act(b, () => call("update.check"));
    if (r) { S.update = r; toast(r.available ? t("up.available", { v: r.latest }) : t("up.latest"), true); render(); }
  },
  "update-install": async (b) => {
    const u = S.update || {};
    const ok = await dialog({ title: t("up.confirm.title", { v: u.latest }), body: t("up.confirm.body"), confirm: t("up.confirm"), admin: true });
    if (!ok) return;
    const r = await act(b, () => call("update.install"));
    if (r) toast(t("up.installing", { v: r.version }), true);
    S.update = await call("update.status").catch(() => S.update);
    if (here("settings")) render();
  },
  "rp-create": async (b) => {
    const r = await act(b, () => call("snapshots.create"));
    if (r) {
      const made = (r.created || []).length || /^a System/.test(r.restore_point || "");
      const why = (r.failed || []).map(f => f.join(": ")).concat(r.restore_point && !made ? [r.restore_point] : []).join(" ");
      toast(made ? t("rp.created") : t("rp.create.none", { error: why }), !!made, !made);
    }
    refreshSnap();
  },
  "rp-restore": async (b) => {
    const folder = b.dataset.kind === "folder";
    const path = await act(null, () => call(folder ? "snapshots.pickFolder" : "snapshots.pickFile"));
    if (!path) return;
    const r = await dialog({ title: t("rp.restore.title", { name: baseName(path) }), body: t("rp.restore.body"), confirm: t("rp.restore.confirm"), admin: true, check: { label: t("rp.restore.other"), hint: t("rp.restore.other.hint") } });
    if (!r) return;
    let to = null;
    if (r.checked) { to = await act(null, () => call("snapshots.pickTarget")); if (!to) return; }
    const x = await act(b, () => call("snapshots.restore", { path, to }));
    if (x && x.copy) toast(t("rp.restored", { files: tn("unit.file", x.copy.files + x.copy.unchanged), when: unixWhen(x.snapshot.created_unix) }), true);
    if (x && x.copy && x.copy.skipped.length) toast(t("rp.skipped", { files: tn("unit.file", x.copy.skipped.length), why: x.copy.skipped[0][1] }), false, true);
  },
  "rp-incident": async (b) => {
    const x = await act(b, () => call("snapshots.restoreIncident"));
    if (x && x.copy) toast(t("rp.restored", { files: tn("unit.file", x.copy.files), when: unixWhen(x.snapshot.created_unix) }), true);
    refreshSnap();
  },
  "rp-protect": async (b) => {
    const r = await act(b, () => call("snapshots.enableProtection", { drive: b.dataset.drive }));
    if (r) { S.snap = r; render(); }
  },
  "rp-vault-use": (b) => moveVault(b, b.dataset.path),
  "rp-vault-choose": async (b) => {
    const c = await act(b, () => call("snapshots.vaultPick"));
    if (!c) return;
    if (!c.ok) { S.vaultError = c.problem; render(); return; }
    await moveVault(b, c.path);
  },
  "db-choose": async (b) => {
    const r = await act(b, () => call("db.pick"));
    if (!r) return;
    S.dbChoice = r; S.dbError = null; render();
  },
  "db-confirm": async (b) => {
    const c = S.dbChoice || (S.db && S.db.suggested) || {};
    b.classList.add("busy");
    try {
      S.db = await call("db.confirm", { path: c.path });
      S.dbChoice = null; S.dbError = null;
      S.dbExpect = Date.now() + 60000;
      S.dbStatus = await call("db.status").catch(() => S.dbStatus);
      toast(t("db.started"), true);
      watchDb();
    } catch (e) { S.dbError = e.message || String(e); }
    render();
  },
  "db-change": async (b) => {
    const r = await act(b, () => call("db.pick"));
    if (!r) return;
    if (!r.ok) { S.dbError = r.problem; render(); return; }
    const ok = await dialog({ title: t("db.move.title"), body: t("db.move.body", { path: r.path }), confirm: t("db.move") });
    if (!ok) return;
    b.classList.add("busy");
    try { S.db = await call("db.setLocation", { path: r.path }); S.dbError = null; toast(t("db.moved"), true); }
    catch (e) { S.dbError = e.message || String(e); }
    render();
  },
  "db-update": async (b) => {
    const r = await act(b, () => call("db.update"));
    if (r !== undefined) { S.dbStatus = Object.assign({}, S.dbStatus, { updating: true, progress: null }); render(); watchDb(); }
  },
  "db-lists-add": async (b) => {
    const r = await act(b, () => call("db.importLists"));
    if (r) { S.dbStatus = Object.assign({}, S.dbStatus, { updating: true, progress: null }); render(); watchDb(); }
  },
  "db-lists-remove": async (b) => {
    const size = bytes((S.dbStatus || {}).virusshare_bytes);
    const ok = await dialog({ title: t("db.vs.remove.title"), body: t("db.vs.remove.body", { size }), confirm: t("db.vs.remove"), admin: true });
    if (!ok) return;
    const r = await act(b, () => call("db.removeLists"), t("db.vs.removed"));
    if (r === undefined) return;
    S.dbStatus = await call("db.status").catch(() => S.dbStatus);
    S.db = await call("db.location").catch(() => S.db);
    S.status = Object.assign({}, S.status, await call("status").catch(() => ({})));
    render();
  },
  "lock-set": async (b) => {
    const v = await askHidden({ title: t("lock.set.title"), body: t("lock.set.body"), fields: [t("lock.new"), t("lock.again")], confirm: t("common.turn_on"), admin: !!S.status?.hardened,
      problem: (x) => x[0] === x[1] ? "" : t("lock.differ") });
    if (v) lockDone(await act(b, () => call("lock.set", {}, { secret: v[0] }), t("lock.done.on")));
  },
  "lock-change": async (b) => {
    const v = await askHidden({ title: t("lock.change.title"), body: t("lock.set.body"), fields: [t("lock.current"), t("lock.new"), t("lock.again")], confirm: t("lock.change"), admin: !!S.status?.hardened,
      problem: (x) => x[1] === x[2] ? "" : t("lock.differ") });
    if (v) lockDone(await act(b, () => call("lock.change", {}, { pin: v[0], secret: v[1] }), t("lock.done.changed")));
  },
  "lock-off": async (b) => lockDone(await act(b, () => call("lock.off"), t("lock.done.off"))),
  "lock-reset": async (b) => {
    const ok = await dialog({ title: t("lock.remove.title"), body: t("lock.remove.body"), confirm: t("lock.remove"), danger: true, admin: true });
    if (ok) lockDone(await act(b, () => call("lock.reset"), t("lock.removed")));
  },
  "leak-agree": async (b) => {
    const r = await act(b, () => call("pwned.agree", { on: b.dataset.on === "1" }));
    if (r === undefined) return;
    S.pwned = r;
    S.leak = null;
    if (here("privacy")) { render(); $("#leakpw")?.focus(); }
  },
  "leak-check": async (b) => {
    const box = $("#leakpw");
    const secret = box ? box.value : "";
    if (!secret) { box?.focus(); return; }
    box.value = "";
    const r = await act(b, () => call("pwned.check", {}, { secret }));
    if (!here("privacy")) return;
    S.leak = r || null;
    render();
    $("#leakpw")?.focus();
  },
  "db-key-edit": () => { S.keyEdit = true; render(); setTimeout(() => $("#authkey")?.focus(), 30); },
  "db-key-save": async (b) => {
    const key = ($("#authkey")?.value || "").trim();
    if (!key) return;
    const r = await act(b, () => call("db.authKey", { key }), t("db.key.done"));
    if (r === undefined) return;
    S.keyEdit = false;
    S.dbStatus = await call("db.status").catch(() => S.dbStatus);
    render();
    if (S.db && S.db.confirmed) ACTIONS["db-update"](null);
  },
  "db-key-clear": async (b) => {
    const r = await act(b, () => call("db.authKey", { key: "" }), t("db.key.cleared"));
    if (r === undefined) return;
    S.dbStatus = await call("db.status").catch(() => S.dbStatus);
    render();
  },
  "ws-recommended": async (b) => {
    const r = S.winsec;
    if (!r) return;
    const todo = (r.items || []).filter(i => i.recommended && i.availability.level !== "unavailable" && !(i.chosen && i.state === "on"));
    if (!todo.length) { toast(t("ws.recommended.none"), true); return; }
    const ok = await dialog({ title: t("ws.recommended.title"), body: t("ws.recommended.body", { names: todo.map(i => i.label).join(", ") }), confirm: t("common.turn_on"), admin: true });
    if (!ok) return;
    winsecDone(await act(b, () => call("winsec.recommended")), t("common.turned_on"));
  },
  "ws-excl-add": async (b) => winsecDone(await act(b, () => call("winsec.exclude", { on: true })), t("ws.excl.added")),
  "ws-excl-remove": async (b) => winsecDone(await act(b, () => call("winsec.exclude", { path: b.dataset.path, on: false })), t("ws.excl.removed")),
  "dev-add": (b) => act(b, () => call("dev.add"), (r) => r ? t("dev.added") : null).then(() => load("developer")),
  "dev-remove": (b) => act(b, () => call("dev.remove", { path: b.dataset.path }), t("dev.removed")).then(() => { delete S.dev[b.dataset.path]; load("developer"); }),
  "link-check": async (b) => {
    const box = $("#linktext");
    S.linkText = box ? box.value : S.linkText;
    const text = (S.linkText || "").trim();
    if (!text) { box?.focus(); return; }
    const r = await act(b, () => call("links.check", { text }));
    if (r === undefined) return;
    S.linkReport = r;
    if (here("network", "links")) { render(); $("#linktext")?.focus(); }
  },
  "qr-pick": async (b) => showQr(await act(b, () => call("links.qr"))),
  "apk-pick": async (b) => {
    const r = await act(b, () => call("links.apk"));
    if (!r) return;
    S.apkReport = r;
    if (here("network", "links")) render();
  },
  "dev-scan": async (b) => {
    const p = b.dataset.path;
    S.dev[p] = { busy: true }; render();
    try {
      S.dev[p] = await call("dev.scan", { path: p });
      const crit = S.dev[p].critical;
      toast(crit ? `${baseName(p)}: ${tn("unit.finding", crit)}.` : t("dev.clean", { name: baseName(p) }), !crit, !!crit);
    } catch (e) { delete S.dev[p]; toast(e.message, false, true); }
    render();
  },
};

document.addEventListener("click", (e) => {
  const w = e.target.closest("[data-win]");
  if (w) return win(w.dataset.win);
  const a = e.target.closest("[data-act]");
  const nav = e.target.closest("[data-go]");
  if (nav && !(a && nav.contains(a))) return go(nav.dataset.go);
  const f = e.target.closest("[data-filter]");
  if (f) { S.filter = f.dataset.filter; return render(); }
  const sw1 = e.target.closest("[data-setting]");
  if (sw1) return toggleSetting(sw1);
  if (a && a.dataset.act === "expand" && e.target.closest(".full")) return;
  if (a && ACTIONS[a.dataset.act]) ACTIONS[a.dataset.act](a);
});
document.addEventListener("change", (e) => { if (e.target.id === "doh") S.doh = e.target.checked; });
document.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.id === "authkey") { e.preventDefault(); $('[data-act="db-key-save"]')?.click(); return; }
  if (e.key === "Enter" && e.target.id === "leakpw") { e.preventDefault(); $('[data-act="leak-check"]')?.click(); return; }
  if (e.key === "Enter" && !e.shiftKey && e.target.id === "linktext") { e.preventDefault(); $('[data-act="link-check"]')?.click(); return; }
  if ((e.key === "Enter" || e.key === " ") && e.target.matches("[data-setting],[data-act].provider,[data-act=expand],[data-go][tabindex]")) { e.preventDefault(); e.target.click(); }
  if (e.key === "Escape" && !$("#modal").hidden) $('[data-dlg="no"]')?.click();
});
document.addEventListener("mousedown", (e) => {
  if (e.button !== 0) return;
  const grip = e.target.closest("[data-edge]");
  if (grip) { e.preventDefault(); post({ cmd: "win.resize", edge: grip.dataset.edge }); return; }
  if (!e.target.closest("[data-drag]") || e.target.closest("button, .crumb")) return;
  if (e.detail === 2) win("maximize"); else if (e.detail === 1) win("drag");
});
document.addEventListener("contextmenu", (e) => { if (!e.target.closest("input, textarea")) e.preventDefault(); });
document.addEventListener("paste", (e) => {
  if (!here("network", "links")) return;
  const item = [...((e.clipboardData && e.clipboardData.items) || [])].find(i => i.kind === "file" && /^image\/(png|jpeg)$/.test(i.type));
  const file = item && item.getAsFile();
  if (!file) return;
  e.preventDefault();
  act($('[data-act="qr-pick"]'), () => pasteQr(file)).then(showQr);
});
document.addEventListener("input", (e) => { if (e.target.id === "linktext") S.linkText = e.target.value; });
document.addEventListener("visibilitychange", () => { document.body.classList.toggle("hidden", document.hidden); watchNet(); });

applyStatic();
setTheme(S.theme, false);
setMaximized(false);
const first = Promise.allSettled([
  call("status").then(v => { S.status = v; }),
  call("alerts.list").then(v => { S.alerts = v; }),
  call("quarantine.list").then(v => { S.quarantine = v; }),
  call("db.location").then(v => { S.db = v; }),
]);
Promise.race([first, new Promise(r => setTimeout(r, 4000))]).then(() => {
  paintChrome();
  go(BOOT.route || "overview");
  S.booted = true;
  let shown = false;
  const ready = () => { if (!shown) { shown = true; post({ cmd: "win.ready" }); } };
  const settle = (n) => n ? requestAnimationFrame(() => settle(n - 1)) : setTimeout(ready, 80);
  settle(3);
  setTimeout(ready, 900);
});
