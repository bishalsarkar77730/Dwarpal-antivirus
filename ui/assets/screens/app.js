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
    "sub.protection/startup": "Startup programs",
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
    "sh.ransom.on": "Decoy files in place",
    "sh.stealer": "Password theft",
    "sh.stealer.on": "Watching saved passwords and keys",
    "sh.stealer.service": "Needs the Dwarpal service",
    "sh.startup": "Startup programs",
    "sh.startup.on": "Watching for new ones",
    "sh.usb": "USB drives",
    "sh.usb.insert": "Checked when plugged in",
    "sh.camera": "Camera and microphone",
    "sh.camera.unknown": "Alerts for unknown apps",
    "sh.camera.all": "Alerts for every app",
    "sh.clipboard": "Clipboard",
    "sh.clipboard.on": "Watching for swapped details",
    "sh.web": "Web Shield",
    "sh.web.on": "{n} dangerous sites blocked",
    "sh.firewall": "Firewall",
    "sh.firewall.on": "Layer {n} · {name}",
    "sh.firewall.off": "Not managed",
    "sh.dns": "DNS",
    "sh.dns.auto": "Automatic",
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
    "db.disk": "{size} on disk",
    "db.update": "Update now",
    "db.updating": "Updating...",
    "db.note": "Known-malware hashes and detection rules from public feeds. Dwarpal only downloads these lists; nothing about this PC is sent.",
    "db.hashes": "Known-malware hashes",
    "db.hashes.sub": "Fingerprints of known malware from MalwareBazaar by abuse.ch. Needs a free Auth-Key.",
    "db.yara": "Detection rules (YARA)",
    "db.yara.sub": "Community rules that recognise malware families. Threat names include the rule's author, as the rule license asks.",
    "db.key": "abuse.ch Auth-Key",
    "db.key.sub": "MalwareBazaar shares its hash list only with a free key. Sign in at auth.abuse.ch (Google, GitHub and others work), copy your Auth-Key and paste it here.",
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
    "full.title": "Full scan",
    "full.never": "Not run yet. It runs by itself while the PC is idle and plugged in.",
    "full.last": "Last finished {when}: {files}, {threats}.",
    "full.running": "Running · {files} checked",
    "full.running.other": "Running in the background",
    "full.run": "Run now",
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
    "k.ransomware": "Ransomware stopped",
    "k.ransomware.warn": "Ransomware warning",
    "k.stealer": "Password stealer stopped",
    "k.stealer.warn": "A program read your saved passwords",
    "k.persistence": "New startup program",
    "k.persistence.bad": "Harmful startup program removed",
    "k.persistence.found": "Harmful startup program found",
    "k.usb": "USB drive checked",
    "k.usb.threat": "Threat found on a USB drive",
    "k.privacy.camera": "Camera turned on",
    "k.privacy.mic": "Microphone turned on",
    "k.clipboard": "Clipboard swap blocked",
    "k.extension.removed": "Harmful extension removed",
    "k.extension.bad": "Harmful browser extension",
    "k.extension": "Risky browser extension",
    "k.extension.info": "Extension to review",
    "k.pup": "Unwanted program found",
    "k.pup.reset": "Browser settings reset",
    "k.pup.removed": "Unwanted program removed",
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
    "q.secure": "Kept in the protected store",

    "pr.realtime": "Real-time protection",
    "pr.realtime.service": "Running as a Windows service at low priority.",
    "pr.realtime.on": "Running in the background at low priority.",
    "pr.realtime.off": "Paused. New files are not being checked.",
    "pr.pause": "Pause",
    "pr.autoq": "Quarantine threats automatically",
    "pr.autoq.sub": "Stops a running threat and moves the file to quarantine the moment it's found.",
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
    "pr.stealer": "Password and cookie theft",
    "pr.stealer.sub": "Stops programs other than your browser from reading saved passwords, cookies, crypto wallets, SSH keys and cloud logins.",
    "pr.stealer.active": "Guarding {n} files.",
    "pr.stealer.blocked": "{n} blocked so far.",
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
    "pr.group.full": "Full scan",
    "pr.full": "Full scan when the PC is idle",
    "pr.full.sub": "Scans every drive while you're away. It pauses as soon as you're back or a game starts.",
    "pr.full.power": "Only when plugged in",
    "pr.full.power.sub": "Never runs on battery.",
    "pr.full.next": "Next one is due {when} or later.",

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
    "net.fw.off.body": "Dwarpal removes its rules and puts Windows Firewall back to its defaults. Windows Firewall itself stays on.",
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
  checkup: null, reboot: {}, usb: null, usbJob: null, full: null, ext: null, pup: null, startup: null, privacy: null, details: null, devInfo: null, dbStatus: null,
};

function call(cmd, args = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    window.ipc.postMessage(JSON.stringify({ id, cmd, args }));
  });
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
    msg.ok ? p.resolve(msg.data) : p.reject(new Error(String(msg.data)));
  } else if (msg.type === "status") {
    S.status = Object.assign({}, S.status || {}, msg);
    if (msg.fresh && S.alerts) S.alerts = msg.fresh.slice().reverse().concat(S.alerts);
    if (msg.fresh && msg.fresh.some(a => a.quarantine_id)) S.quarantine = null;
    paintChrome();
    refreshIfChanged();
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
    if (msg.phase !== "running") call("full.status").then(v => { S.full = v; if (here("scan")) render(); }).catch(() => {});
    if (here("scan")) render();
  } else if (msg.type === "update") {
    S.update = msg.data;
    if (here("settings")) render();
  } else if (msg.type === "db") {
    toast(msg.text, msg.ok, !msg.ok);
    if (S.dbStatus) S.dbStatus.updating = false;
    if (S.page === "protection" || S.page === "overview") load(S.page);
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
const SUBS = ["scan/usb", "scan/extensions", "scan/adware", "protection/startup"];

function paintTitle() {
  const h = $("#title");
  if (S.sub) h.innerHTML = html`<span class="crumb" data-go="${S.page}">${t("nav." + S.page)}</span>${icon("chev")}<span>${t("sub." + S.page + "/" + S.sub)}</span>`.s;
  else h.textContent = t("nav." + S.page);
}

function go(route) {
  route = route || "overview";
  const [page, arg] = route.split("/");
  S.page = PAGE_KEYS.includes(page) ? page : "overview";
  S.sub = SUBS.includes(`${S.page}/${arg}`) ? arg : null;
  document.querySelectorAll("#nav a, .nav-end a").forEach(a => a.classList.toggle("on", a.dataset.go === S.page));
  paintTitle();
  S.lastKey = "";
  S.enter = S.booted;
  render();
  load(S.page, S.sub);
  if (S.page === "activity" && S.status && S.status.unseen) call("alerts.seen").then(() => { S.status.unseen = 0; paintChrome(); });
  if (S.page === "scan" && arg === "quick" && !(S.scan && ["walking", "scanning"].includes(S.scan.phase))) startScan(null, "quick");
  if (here("scan", "extensions") && !S.ext) runExtensions();
  if (here("scan", "adware") && !S.pup) runPup();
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
  need(page === "protection" && sub === "startup", async () => { S.startup = await call("persistence.list"); });
  need(page === "settings", async () => { S.update = await call("update.status").catch(() => S.update); });
  need(page === "overview" || page === "activity", async () => { S.alerts = await call("alerts.list"); });
  need(page === "quarantine", async () => { S.quarantine = await call("quarantine.list"); });
  need(page === "network", async () => { S.dns = await call("dns.overview"); });
  need(page === "privacy", async () => { S.privacy = await call("privacy.status"); });
  need(page === "developer", async () => { S.devInfo = await call("dev.status"); });
  need(page === "scan" && (!sub || sub === "usb"), async () => { S.usb = await call("usb.status"); });
  need(page === "scan" && !sub, async () => { S.full = await call("full.status"); });
  await Promise.all(jobs);
  if (here(page, sub)) { S.lastKey = ""; render(); }
  paintChrome();
}

function pageKey() {
  const st = S.status || {};
  if (S.sub) return null;
  switch (S.page) {
    case "overview": return JSON.stringify([st.running, st.unseen, st.threats, st.healed, st.quarantined, st.gaming, st.firewall, st.dns, st.web, st.autostart, st.watch, st.protected, st.projects, st.settings, st.shields, (S.alerts || []).length, S.db && S.db.confirmed]);
    case "protection": return JSON.stringify([st.settings, st.watch, st.protected, st.running, st.service, S.db]);
    case "settings": return JSON.stringify([st.settings, st.trusted, st.autostart, st.service, S.update]);
    case "privacy": return JSON.stringify([st.settings]);
    case "developer": return JSON.stringify([st.projects, st.settings, st.globalHooks]);
    case "network": return JSON.stringify([st.firewall, st.dns, st.web]);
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
  const state = !st.running ? ["warn", t("chrome.off"), t("chrome.off.sub")]
    : st.unseen ? ["bad", t("chrome.attention"), tn("unit.alert", st.unseen) + "."]
    : ["", t("chrome.protected"), st.gaming ? t("chrome.gaming") : t("chrome.quiet")];
  $("#side-foot").innerHTML = html`<div class="mini"><div class="row"><span class="dot ${state[0]}"></span>${state[1]}</div><p>${state[2]}</p></div>`.s;
}

function render() {
  const fn = S.sub ? SUBPAGES[`${S.page}/${S.sub}`] : PAGES[S.page];
  const page = $("#page");
  page.classList.toggle("enter", !!S.enter);
  S.enter = false;
  page.innerHTML = fn ? fn().s : "";
  S.lastKey = pageKey() ?? "";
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

function kindInfo(a) {
  const k = a.kind || "";
  const lv = a.level || "";
  const crit = lv === "critical";
  const warnOrBad = crit ? "bad" : lv === "warning" ? "warn" : "";
  if (k === "threat" || (!k && /quarantined as/.test(a.detail || ""))) return ["shield", "bad", t(a.quarantine_id ? "k.threat.blocked" : "k.threat.found")];
  if (k === "healed" || (!k && /^healed/.test(a.detail || ""))) return ["heal", "ok", t("k.healed")];
  if (k === "heal-failed") return ["alert", "bad", t("k.heal_failed")];
  if (k === "dns") return ["globe", warnOrBad || "warn", t("k.dns")];
  if (k === "web") return ["globe", warnOrBad || "warn", t(/redirect|hosts/i.test(a.detail || "") ? "k.web.redirect" : "k.web")];
  if (k === "firewall") return ["flame", warnOrBad || "warn", t(crit ? "k.firewall" : "k.firewall.notice")];
  if (k === "dev") return ["code", warnOrBad || "warn", t(crit ? "k.dev" : "k.dev.risky")];
  if (k === "suspicious") return ["eye", "warn", t("k.suspicious")];
  if (k === "ransomware") return ["filelock", crit ? "bad" : "warn", t(crit ? "k.ransomware" : "k.ransomware.warn")];
  if (k === "stealer") return ["key", crit ? "bad" : "warn", t(crit ? "k.stealer" : "k.stealer.warn")];
  if (k === "persistence") return ["power", warnOrBad, t(crit ? (a.quarantine_id ? "k.persistence.bad" : "k.persistence.found") : "k.persistence")];
  if (k === "usb") return ["usb", warnOrBad || "ok", t(warnOrBad ? "k.usb.threat" : "k.usb")];
  if (k === "privacy") return [/microphone/i.test(`${a.subject} ${a.detail}`) && !/camera/i.test(`${a.subject} ${a.detail}`) ? "mic" : "camera", "warn", t(/microphone/i.test(`${a.subject} ${a.detail}`) && !/camera/i.test(`${a.subject} ${a.detail}`) ? "k.privacy.mic" : "k.privacy.camera")];
  if (k === "clipboard") return ["clip", "bad", t("k.clipboard")];
  if (k === "extension") return ["puzzle", warnOrBad, t(crit ? (a.quarantine_id ? "k.extension.removed" : "k.extension.bad") : lv === "warning" ? "k.extension" : "k.extension.info")];
  if (k === "pup") return ["broom", lv === "info" ? "ok" : "warn", t(lv !== "info" ? "k.pup" : /backup/i.test(a.detail || "") ? "k.pup.reset" : "k.pup.removed")];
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
    ${row({ title: t("db.hashes"), sub: t("db.hashes.sub"), key: "detection.hashes" })}
    ${showKey ? html`<div class="setting nested"><div class="body"><div class="title">${t("db.key")}</div><div class="sub">${t("db.key.sub")}</div>
      ${ds.auth_key_set && !S.keyEdit ? html`<div class="key-row"><span class="pill ok">${icon("check")}${t("db.key.saved")}</span><button class="btn sm ghost" data-act="db-key-edit">${t("common.change")}</button><button class="btn sm ghost" data-act="db-key-clear">${t("db.key.remove")}</button></div>`
        : html`<div class="key-row"><input class="field" id="authkey" type="password" autocomplete="off" spellcheck="false" placeholder="${t("db.key.placeholder")}">
          <button class="btn primary" data-act="db-key-save">${t("db.key.save")}</button>
          <button class="btn ghost" data-act="uri" data-uri="https://auth.abuse.ch/">${icon("link")}${t("db.key.get")}</button></div>`}</div></div>` : ""}
    ${row({ title: t("db.yara"), sub: t("db.yara.sub"), key: "detection.yara" })}
    <p class="faint small" style="margin-top:8px">${t("db.note")}</p>
    ${ds.last_error ? html`<div class="callout warn" style="margin-top:12px">${icon("alert")}<div>${ds.last_error}</div></div>` : ""}
    ${S.dbError ? html`<div class="callout warn" style="margin-top:12px">${icon("alert")}<div>${S.dbError}</div></div>` : ""}
  </div>`;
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
    : u.available ? t("up.available", { v: u.latest })
    : u.checked ? t("up.current", { when: when(u.checked) })
    : t("up.never");
  return html`<div class="glass card">
    <div class="setting"><div class="badge-ic ${u.available ? "warn" : u.configured ? "ok" : ""}">${icon("download")}</div>
      <div class="body"><div class="title">${t("up.title")}</div><div class="sub">${t("up.version", { v: u.current })} ${line}</div></div>
      ${u.configured ? html`<div class="actions">${u.available ? html`<button class="btn primary ${busy ? "busy" : ""}" data-act="update-install" ${busy ? "disabled" : ""}>${t("up.install", { v: u.latest })}</button>` : ""}
        <button class="btn ${u.checking ? "busy" : ""}" data-act="update-check" ${busy ? "disabled" : ""}>${t("up.check")}</button></div>` : ""}</div>
    ${u.phase === "downloading" ? html`<div class="progress"><i style="width:${u.progress}%"></i></div>` : ""}
    ${u.error && !busy && !u.checking ? html`<div class="callout warn">${icon("alert")}<div>${u.error}</div></div>` : ""}
    ${u.configured ? row({ title: t("up.auto"), sub: t("up.auto.sub"), control: sw("autoUpdate", u.auto) }) : ""}
  </div>`;
}

function shieldRows(st) {
  const s = st.settings || {};
  const sh = st.shields || {};
  const fw = st.firewall || {};
  const dns = st.dns || {};
  const web = st.web || {};
  const prot = st.protected || { roots: [], files: 0 };
  const run = st.running;
  const engine = (key, onText) => !s[key] ? [t("common.off"), ""] : !run ? [t("common.paused"), ""] : [onText, "ok"];
  const stealerState = !s["stealer.enabled"] ? [t("common.off"), ""] : !run ? [t("common.paused"), ""] : sh.stealer && sh.stealer.active ? [t("sh.stealer.on"), "ok"] : [t("sh.stealer.service"), "warn"];
  const projects = (st.projects || []).length;
  return [
    ["radar", t("sh.realtime"), run ? t("sh.realtime.on", { folders: tn("unit.folder", (st.watch || []).length + (st.browsers || []).length) }) : t("common.paused"), run ? "ok" : "warn", "protection"],
    ["heal", t("sh.heal"), prot.files ? t("sh.heal.on", { files: tn("unit.file", prot.files), folders: tn("unit.folder", prot.roots.length) }) : t("sh.heal.none"), prot.files ? "ok" : "", "protection"],
    ["filelock", t("sh.ransom"), ...engine("tripwire.enabled", sh.tripwire && sh.tripwire.decoys ? tn("unit.decoy", sh.tripwire.decoys) : t("sh.ransom.on")), "protection"],
    ["key", t("sh.stealer"), ...stealerState, "protection"],
    ["power", t("sh.startup"), ...engine("persistence.enabled", t("sh.startup.on")), "protection/startup"],
    ["usb", t("sh.usb"), ...engine("usb.enabled", s["usb.scan_on_insert"] ? t("sh.usb.insert") : t("common.on")), "scan/usb"],
    ["camera", t("sh.camera"), s["privacy.enabled"] ? t(s["privacy.alert_on"] === "all" ? "sh.camera.all" : "sh.camera.unknown") : t("common.off"), s["privacy.enabled"] ? "ok" : "", "privacy"],
    ["clip", t("sh.clipboard"), s["clipboard.enabled"] ? (sh.clipboard && sh.clipboard.blocked ? tn("unit.swap", sh.clipboard.blocked) : t("sh.clipboard.on")) : t("common.off"), s["clipboard.enabled"] ? "ok" : "", "privacy"],
    ["lock", t("sh.web"), web.enabled ? t("sh.web.on", { n: (web.domains || 0).toLocaleString() }) : t("common.off"), web.enabled ? "ok" : "", "network"],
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

function fullRow() {
  const f = S.full || {};
  const job = S.fullJob && S.fullJob.phase === "running" ? S.fullJob : null;
  const running = f.running || f.here || !!job;
  const p = (job && job.progress) || f.progress;
  const line = running ? (p ? t("full.running", { files: tn("unit.file", p.files || 0) }) : t("full.running.other"))
    : f.last_finished ? t("full.last", { when: when(f.last_finished), files: tn("unit.file", f.last_files || 0), threats: tn("unit.threat", f.last_threats || 0) })
    : t("full.never");
  return html`<div class="item wrap"><div class="badge-ic ${running ? "ok" : ""}">${icon("radar")}</div>
    <div class="body"><div class="title">${t("full.title")}</div><div class="sub">${line}</div>
      ${running && p && p.cursor ? html`<div class="path" title="${p.cursor}">${shortPath(p.cursor, 70)}</div>` : ""}
      ${!running && f.waiting_for ? html`<div class="sub">${t("full.waiting", { reason: f.waiting_for })}</div>` : ""}</div>
    ${running ? (f.here || job ? html`<button class="btn sm" data-act="full-stop">${icon("pause")}${t("common.stop")}</button>` : "")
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
      ${open && !c.fixable && fix.link ? html`<button class="btn sm" data-act="uri" data-uri="${fix.link}">${icon("link")}${t("common.open_settings")}</button>` : ""}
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
      </div>
      <div class="callout">${icon("shield")}<div>${t("scan.note")}</div></div>`;
  },

  checkup() {
    const c = S.checkup;
    if (!c) return loading(t("ck.running"));
    const sc = c.score || {};
    const active = c.checks.filter(x => !x.ignored);
    const attention = active.filter(x => x.status === "risk" || x.status === "warning").sort((a, b) => (a.status === "risk" ? -1 : 0) - (b.status === "risk" ? -1 : 0));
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
      threats: a => has(a, ["threat", "suspicious", "ransomware", "stealer", "usb", "extension", "pup", "persistence", "scan"]) || /quarantined/.test(a.detail || ""),
      repairs: a => has(a, ["healed", "heal-failed"]) || /^healed/.test(a.detail || ""),
      privacy: a => has(a, ["privacy", "clipboard"]),
      network: a => has(a, ["dns", "firewall", "web"]),
      developer: a => has(a, ["dev"]),
    };
    const list = all.filter(groups[S.filter] || groups.all);
    return html`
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
    const stealerLine = !setting("stealer.enabled") ? "" : stl.active ? [t("pr.stealer.active", { n: (stl.armed || stl.targets || 0).toLocaleString() }), stl.runtime && stl.runtime.blocked ? t("pr.stealer.blocked", { n: stl.runtime.blocked }) : ""].filter(Boolean).join(" ") : "";
    const stealerControl = html`<div class="actions">${setting("stealer.enabled") && S.details && !stl.active ? html`<span class="pill warn">${t("sh.stealer.service")}</span>` : ""}${sw("stealer.enabled")}</div>`;
    const idleLine = !setting("idle_scan.enabled") ? "" : [idle.last_finished ? t("full.last", { when: when(idle.last_finished), files: tn("unit.file", idle.last_files || 0), threats: tn("unit.threat", idle.last_threats || 0) }) : t("full.never"), idle.next_due ? t("pr.full.next", { when: when(idle.next_due) }) : ""].filter(Boolean).join(" ");
    const running = st.running;
    return html`
      <div class="glass card">
        ${row({ ic: running ? "shield" : "pause", tone: running ? "ok" : "warn", title: t("pr.realtime"), sub: running ? (svc.running ? t("pr.realtime.service") : t("pr.realtime.on")) : t("pr.realtime.off"),
          control: html`<button class="btn ${running ? "" : "primary"}" data-act="${running ? "stop" : "start"}">${adminIcon(running && st.hardened)}${running ? t("pr.pause") : t("common.turn_on")}</button>` })}
        ${row({ title: t("pr.autoq"), sub: t("pr.autoq.sub"), key: "auto_quarantine" })}
        ${row({ title: t("pr.defender"), sub: t("pr.defender.sub"), key: "defender_check" })}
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
      </div>
      <h3 class="group-title">${t("pr.group.startup")}</h3>
      <div class="glass card">
        ${row({ ic: "power", tone: setting("persistence.enabled") ? "ok" : "", title: t("pr.startup"), sub: t("pr.startup.sub"), key: "persistence.enabled" })}
        ${linkRow("list", t("pr.startup.review"), t("pr.startup.review.sub"), "protection/startup")}
        ${row({ ic: "usb", tone: setting("usb.enabled") ? "ok" : "", title: t("pr.usb"), sub: t("pr.usb.sub"), key: "usb.enabled" })}
        ${setting("usb.enabled") ? html`${row({ title: t("pr.usb.insert"), key: "usb.scan_on_insert", nested: true })}${row({ title: t("pr.usb.repair"), sub: t("pr.usb.repair.sub"), key: "usb.repair", nested: true })}` : ""}
        ${linkRow("radar", t("pr.usb.scan"), t("pr.usb.scan.sub"), "scan/usb")}
      </div>
      <h3 class="group-title">${t("pr.group.full")}</h3>
      <div class="glass card">
        ${row({ ic: "radar", tone: setting("idle_scan.enabled") ? "ok" : "", title: t("pr.full"), sub: t("pr.full.sub"), key: "idle_scan.enabled", line: idleLine })}
        ${setting("idle_scan.enabled") ? row({ title: t("pr.full.power"), sub: t("pr.full.power.sub"), key: "idle_scan.require_ac_power", nested: true }) : ""}
      </div>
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
      </div>`;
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
      ${updatesCard()}
      <div class="glass card">${row({ ic: S.theme === "light" ? "sun" : S.theme === "dark" ? "moon" : "monitor", title: t("set.appearance"), sub: t("set.appearance.sub"),
        control: html`<div class="seg" role="radiogroup">${[["system", "monitor"], ["light", "sun"], ["dark", "moon"]].map(([k, ic]) => html`<button class="${S.theme === k ? "on" : ""}" role="radio" aria-checked="${S.theme === k ? "true" : "false"}" data-act="theme" data-theme="${k}">${icon(ic)}<span>${t("set." + k)}</span></button>`)}</div>` })}</div>
      ${(st.trusted || []).length ? html`<div class="glass card"><h2>${t("set.trusted")}</h2><p class="faint small">${t("set.trusted.sub")}</p>
        <div class="list">${st.trusted.map(h => html`<div class="item"><div class="badge-ic">${icon("check")}</div><div class="body"><div class="mono">${h.slice(0, 16)}...${h.slice(-8)}</div></div>
        <button class="btn sm ghost" data-act="untrust" data-sha="${h}">${t("set.untrust")}</button></div>`)}</div></div>` : ""}
      <div class="glass card">${row({ ic: "folder", title: t("set.data"), sub: t("set.data.sub"), line: html`<span class="path">${shortPath(st.home, 80)}</span>`,
        control: html`<button class="btn sm" data-act="reveal" data-path="${st.home}">${t("set.open")}</button>` })}</div>`;
  },
};

const SUBPAGES = {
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

async function runPup() {
  S.pupBusy = true;
  if (here("scan", "adware")) render();
  try { S.pup = await call("pup.scan"); }
  catch (e) { toast(e.message, false, true); }
  finally { S.pupBusy = false; if (here("scan", "adware")) render(); }
}

async function toggleSetting(el) {
  const key = el.dataset.setting;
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

async function refreshStatus() { S.status = Object.assign({}, S.status, await call("status")); render(); }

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
  "scan-cancel": (b) => act(b, () => call("scan.cancel")),
  "scan-q": (b) => act(b, () => call("scan.quarantine", { path: b.dataset.path, threat: b.dataset.threat }), (r) => r.action === "quarantined" ? t("scan.moved") : t("scan.not_moved", { e: r.error })).then(r => {
    if (r && r.action === "quarantined" && S.scan && S.scan.results) { const x = S.scan.results.find(x => x.path === b.dataset.path); if (x) x.outcome = r; render(); }
  }),
  reveal: (b) => call("reveal", { path: b.dataset.path }),
  "full-run": async (b) => {
    S.fullJob = { phase: "running" };
    const r = await act(b, () => call("full.run"));
    if (r === undefined) S.fullJob = null;
    render();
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
  "dns-test": async (b) => { const r = await act(b, () => call("dns.test")); if (r) { S.dnsTest = r; render(); } },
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
      toast(t("db.started"), true);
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
    if (r !== undefined) { S.dbStatus = Object.assign({}, S.dbStatus, { updating: true }); render(); }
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
  "dev-add": (b) => act(b, () => call("dev.add"), (r) => r ? t("dev.added") : null).then(() => load("developer")),
  "dev-remove": (b) => act(b, () => call("dev.remove", { path: b.dataset.path }), t("dev.removed")).then(() => { delete S.dev[b.dataset.path]; load("developer"); }),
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
document.addEventListener("contextmenu", (e) => { if (!e.target.closest("input")) e.preventDefault(); });
document.addEventListener("visibilitychange", () => document.body.classList.toggle("hidden", document.hidden));

applyStatic();
setTheme(S.theme, false);
setMaximized(false);
const first = Promise.allSettled([
  call("status").then(v => { S.status = v; }),
  call("alerts.list").then(v => { S.alerts = v; }),
  call("quarantine.list").then(v => { S.quarantine = v; }),
  call("db.location").then(v => { S.db = v; }),
]);
Promise.race([first, new Promise(r => setTimeout(r, 1500))]).then(() => {
  paintChrome();
  go(BOOT.route || "overview");
  S.booted = true;
  let shown = false;
  const ready = () => { if (!shown) { shown = true; post({ cmd: "win.ready" }); } };
  requestAnimationFrame(() => requestAnimationFrame(ready));
  setTimeout(ready, 600);
});
