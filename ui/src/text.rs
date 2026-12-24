const EN: &[(&str, &str)] = &[
    ("app.name", "Dwarpal"),
    ("app.start_failed", "Dwarpal could not start:\n\n{error}"),
    ("window.open_failed", "Dwarpal could not open its window"),
    ("tray.open", "Open Dwarpal"),
    ("tray.quick_scan", "Quick scan"),
    ("tray.pause", "Pause protection"),
    ("tray.resume", "Turn protection on"),
    ("tray.exit", "Close tray icon (protection keeps running)"),
    ("tray.tip.alerts.one", "Dwarpal - {n} alert needs your attention"),
    ("tray.tip.alerts.other", "Dwarpal - {n} alerts need your attention"),
    ("tray.tip.off", "Dwarpal - protection is off"),
    ("tray.tip.gaming", "Dwarpal - protected (game mode)"),
    ("tray.tip.on", "Dwarpal - you're protected"),
    ("note.threat.blocked", "Threat blocked"),
    ("note.threat.found", "Threat found"),
    ("note.healed", "File repaired"),
    ("note.healed.body", "{name} was changed and has been restored."),
    ("note.dns", "DNS change blocked"),
    ("note.firewall", "Firewall tampering stopped"),
    ("note.web", "Website redirect blocked"),
    ("note.dev", "Malicious code in a project"),
    ("note.ransomware", "Ransomware stopped"),
    ("note.stealer", "Password stealer stopped"),
    ("note.stealer.warning", "A program read your saved passwords"),
    ("note.behavior", "Dangerous program behaviour detected"),
    ("note.behavior.warning", "A program did something unusual"),
    ("note.runguard", "Malicious project code blocked"),
    ("note.runguard.warning", "Risky code in a project you ran"),
    ("note.persistence", "New startup program"),
    ("note.persistence.critical", "Harmful startup program removed"),
    ("note.usb", "USB drive checked"),
    ("note.usb.threat", "Threat found on a USB drive"),
    ("note.privacy", "Camera or microphone in use"),
    ("note.clipboard", "Clipboard swap blocked"),
    ("note.link", "Scam link copied"),
    ("note.remote", "Someone may be controlling this PC"),
    ("note.remote.critical", "Someone may be watching your banking"),
    ("remote.title", "Dwarpal"),
    ("remote.session.head", "Someone may be controlling this PC"),
    ("remote.bank.head", "Someone may be watching your banking"),
    ("remote.disconnect", "Disconnect {tool}"),
    ("remote.trust", "It's me, I trust this"),
    ("remote.trust.footer", "Trusting {tool} turns off this warning for {hours} hours. Only do this if you started the session yourself."),
    ("remote.fallback", "Choose Yes to disconnect {tool}, No if you started this yourself, or Cancel to close this message."),
    ("remote.manual", "Close {tool} yourself"),
    ("remote.manual.body", "Dwarpal couldn't end the {tool} session on its own. Open {tool} and choose Disconnect, or right-click its icon next to the clock and close it. If that doesn't work, turn off Wi-Fi or unplug the network cable until it's closed."),
    ("remote.unknown", "Dwarpal doesn't know that remote access tool."),
    ("note.extension", "Risky browser extension"),
    ("note.pup", "Unwanted program found"),
    ("note.scan", "Full scan finished"),
    ("note.apps", "Outdated app with known security holes"),
    ("note.defender", "Microsoft Defender was switched off"),
    ("note.winsec", "A Windows protection was switched off"),
    ("ws.unknown", "Dwarpal doesn't know that Windows protection."),
    ("ws.pick", "Choose a folder the attack surface reduction rules should leave alone"),
    ("watch.stopped", "Dwarpal protection stopped"),
    ("watch.stopped.restarted", "Protection stopped unexpectedly. Dwarpal started it again."),
    ("watch.stopped.failed", "Protection stopped unexpectedly and could not be restarted. Open Dwarpal and choose Turn on."),
    ("apps.done", "App updates finished"),
    ("apps.done.body", "{ok} updated, {failed} not updated. Open Dwarpal > Scan > App updates for details."),
    ("apps.busy", "Apps are already being checked."),
    ("apps.none_risky", "No app with known security holes can be updated with winget."),
    ("note.attention", "Dwarpal needs your attention"),
    ("note.many", "Dwarpal handled several events"),
    ("note.many.body", "{parts}. Open Dwarpal to review."),
    ("note.many.threats.one", "{n} threat blocked"),
    ("note.many.threats.other", "{n} threats blocked"),
    ("note.many.healed.one", "{n} file repaired"),
    ("note.many.healed.other", "{n} files repaired"),
    ("note.many.other.one", "{n} other alert"),
    ("note.many.other.other", "{n} other alerts"),
    ("note.while_gaming", "While you were playing: {body}"),
    ("toggle.paused", "Protection paused"),
    ("toggle.paused.body", "Real-time protection is off until you turn it back on."),
    ("toggle.on", "Protection is on"),
    ("toggle.on.body", "Dwarpal is watching your files again."),
    ("toggle.failed", "Could not change protection"),
    ("toggle.failed.body", "Open Dwarpal for details."),
    ("db.ready", "Detection database ready"),
    ("db.ready.body", "The detection database is downloaded and in use."),
    ("db.service.body", "The Dwarpal service downloads the detection database in the background."),
    ("db.failed", "Detection database not downloaded"),
    ("db.failed.body", "The detection database could not be downloaded: {error}"),
    ("db.updated.body", "The detection database is up to date."),
    ("update.available", "Dwarpal {version} is available"),
    ("update.available.body", "Open Dwarpal and choose Update in Settings."),
    ("update.no_source", "This build of Dwarpal has no update source, so it can't check for updates."),
    ("update.no_release", "No release has been published yet."),
    ("update.rate_limited", "GitHub is limiting requests right now. Try again in an hour."),
    ("update.http", "GitHub answered {code} while {what}."),
    ("update.offline", "Couldn't reach GitHub while {what}: {error}"),
    ("update.what.check", "checking for updates"),
    ("update.what.download", "downloading the update"),
    ("update.busy", "An update is already being installed."),
    ("update.newest", "Dwarpal {version} is already the newest version."),
    ("update.checksum", "The downloaded installer doesn't match its published checksum, so it was deleted."),
    ("elevate.cancelled", "The administrator prompt was cancelled, so nothing was changed."),
    ("elevate.failed", "Windows couldn't start the administrator prompt."),
    ("cli.missing", "dwarpal.exe was not found next to the app. Reinstall Dwarpal."),
    ("cli.failed", "The command failed (exit code {code})."),
    ("admin.needed", "This needs administrator rights."),
    ("location.network", "Network folders can't hold the detection database. Pick a folder on a drive inside this PC."),
    ("location.letter", "Pick a folder on a drive with a letter, such as D:."),
    ("location.removable", "{drive}: is a removable, network or optical drive. Pick a drive that's always connected to this PC."),
    ("location.windows", "The Windows folder can't be used. Pick another folder."),
    ("location.space", "{drive}: has {free} free. The database needs about {needed}, so keep at least {twice} free there."),
    ("location.unknown", "Dwarpal couldn't read the free space on {drive}:."),
    ("location.own", "That folder is Dwarpal's own data folder."),
    ("pick.scan", "Choose a folder to scan"),
    ("pick.project", "Choose a project folder to protect"),
    ("pick.protect", "Choose a folder to keep self-healing"),
    ("pick.watch", "Choose a folder to watch"),
    ("pick.db", "Choose where Dwarpal keeps its detection database"),
    ("pick.lists", "Choose the folder with your VirusShare lists"),
    ("db.lists.done", "The VirusShare lists were added."),
    ("db.lists.failed", "The VirusShare lists could not be added: {error}"),
    ("pick.vault", "Choose where Dwarpal keeps its self-healing vault"),
    ("pick.restore_file", "Choose the file to bring back from a restore point"),
    ("pick.restore_folder", "Choose the folder to bring back from a restore point"),
    ("pick.restore_to", "Choose where to put the restored copy"),
    ("vault.removable", "Pick a folder on a drive that's always connected to this PC, not a USB, network or optical drive."),
    ("vault.inside", "Pick a folder outside the current vault folder."),
    ("scan.busy", "A scan is already running."),
    ("scan.missing", "{path} doesn't exist."),
    ("usb.not_drive", "{drive} is not a connected drive."),
    ("full.busy", "A full scan is already running."),
    ("quarantine.gone", "That item is no longer in quarantine."),
    ("quarantine.exists", "A file already exists at {path}. Move it away first."),
    ("checkup.unknown", "Unknown check."),
    ("privacy.empty", "Nothing to allow."),
    ("uri.blocked", "That link can't be opened from Dwarpal."),
];

pub fn t(key: &str) -> &'static str {
    EN.iter().find(|(k, _)| *k == key).map(|(_, v)| *v).unwrap_or("")
}

pub fn tf(key: &str, args: &[(&str, &str)]) -> String {
    let mut out = t(key).to_string();
    for (name, value) in args {
        out = out.replace(&format!("{{{name}}}"), value);
    }
    out
}

pub fn tn(key: &str, n: usize) -> String {
    let form = if n == 1 { "one" } else { "other" };
    tf(&format!("{key}.{form}"), &[("n", &n.to_string())])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_unique_and_filled() {
        let mut seen = std::collections::HashSet::new();
        for (k, v) in EN {
            assert!(seen.insert(*k), "duplicate key {k}");
            assert!(!v.is_empty(), "empty text for {k}");
        }
    }

    #[test]
    fn formats_and_pluralises() {
        assert_eq!(tn("note.many.threats", 1), "1 threat blocked");
        assert_eq!(tn("note.many.threats", 3), "3 threats blocked");
        assert_eq!(tf("note.healed.body", &[("name", "a.txt")]), "a.txt was changed and has been restored.");
        assert_eq!(t("missing.key"), "");
    }
}
