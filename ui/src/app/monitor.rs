use super::commands;
use super::tray::TrayState;
use super::{AppEvent, Shared};
use dwarpal::alerts::Alert;
use dwarpal::config::Home;
use dwarpal::platform::perf::{self, GameDetector};
use dwarpal::platform::service;
use dwarpal::protection::idlescan;
use dwarpal_ui::text::{t, tf, tn};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_millis(1500);

pub fn start(shared: Arc<Shared>, delay: Duration) {
    thread::spawn(move || {
        thread::sleep(delay);
        run(&shared);
    });
}

fn is_threat(a: &Alert) -> bool {
    a.kind == "threat" || (a.kind.is_empty() && a.detail.starts_with("quarantined as"))
}

fn is_healed(a: &Alert) -> bool {
    a.kind == "healed" || (a.kind.is_empty() && a.detail.starts_with("healed"))
}

fn needs_attention(a: &Alert) -> bool {
    match a.level.as_str() {
        "critical" => true,
        "warning" => {
            matches!(
                a.kind.as_str(),
                "persistence"
                    | "privacy"
                    | "usb"
                    | "keyboard"
                    | "network"
                    | "extension"
                    | "pup"
                    | "stealer"
                    | "ransomware"
                    | "remote"
                    | "apps"
                    | "behavior"
                    | "script"
                    | "runguard"
                    | "net"
                    | "lock"
                    | "apk"
            )
        }
        _ => false,
    }
}

fn worth_notifying(a: &Alert) -> bool {
    needs_attention(a)
        || is_healed(a)
        || matches!(a.kind.as_str(), "usb" | "keyboard" | "network" | "scan" | "link" | "offline-scan" | "panic")
}

fn read_from(home: &Home, offset: u64) -> (Vec<Alert>, u64) {
    let path = home.alerts_file();
    let Ok(mut f) = File::open(&path) else { return (vec![], 0) };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = if len < offset { 0 } else { offset };
    if len == start {
        return (vec![], start);
    }
    let mut buf = Vec::new();
    if f.seek(SeekFrom::Start(start)).is_err() || f.read_to_end(&mut buf).is_err() {
        return (vec![], start);
    }
    let complete = buf.iter().rposition(|&b| b == b'\n').map(|i| i + 1).unwrap_or(0);
    let alerts = String::from_utf8_lossy(&buf[..complete])
        .lines()
        .filter_map(|l| serde_json::from_str::<Alert>(l).ok())
        .collect();
    (alerts, start + complete as u64)
}

fn file_name(subject: &str) -> String {
    Path::new(subject).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| subject.to_string())
}

fn first_line(text: &str) -> String {
    text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default().to_string()
}

fn single(a: &Alert) -> (String, String) {
    let critical = a.level == "critical";
    if is_threat(a) {
        let key = if a.quarantine_id.is_some() { "note.threat.blocked" } else { "note.threat.found" };
        return (t(key).into(), format!("{}: {}", file_name(&a.subject), a.detail));
    }
    if is_healed(a) {
        return (t("note.healed").into(), tf("note.healed.body", &[("name", &file_name(&a.subject))]));
    }
    let detail = first_line(&a.detail);
    match a.kind.as_str() {
        "dns" => (t("note.dns").into(), detail),
        "firewall" => (t("note.firewall").into(), detail),
        "web" => (t("note.web").into(), detail),
        "dev" => (t("note.dev").into(), format!("{}: {detail}", file_name(&a.subject))),
        "ransomware" if critical => (t("note.ransomware").into(), detail),
        "ransomware" => (t("note.ransomware.warning").into(), detail),
        "stealer" if critical => (t("note.stealer").into(), a.subject.clone()),
        "stealer" if a.subject.contains("trap file") => (t("note.trap").into(), a.subject.clone()),
        "stealer" => (t("note.stealer.warning").into(), a.subject.clone()),
        "behavior" if critical => (t("note.behavior").into(), detail),
        "behavior" => (t("note.behavior.warning").into(), detail),
        "script" if critical => (t("note.script").into(), detail),
        "script" => (t("note.script.warning").into(), detail),
        "runguard" if critical => (t("note.runguard").into(), a.subject.clone()),
        "runguard" => (t("note.runguard.warning").into(), a.subject.clone()),
        "persistence" if critical => (t("note.persistence.critical").into(), a.subject.clone()),
        "persistence" => (t("note.persistence").into(), a.subject.clone()),
        "usb" if critical || a.level == "warning" => (t("note.usb.threat").into(), a.subject.clone()),
        "usb" => (t("note.usb").into(), a.subject.clone()),
        "keyboard" if a.level == "warning" => (t("note.keyboard.warning").into(), detail),
        "keyboard" => (t("note.keyboard").into(), detail),
        "network" => (a.subject.clone(), detail),
        "privacy" => (t("note.privacy").into(), detail),
        "clipboard" => (t("note.clipboard").into(), detail),
        "link" => (t("note.link").into(), detail),
        "apk" => (t("note.apk").into(), detail),
        "remote" if critical => (t("note.remote.critical").into(), detail),
        "remote" => (t("note.remote").into(), detail),
        "net" => (t("note.net").into(), a.subject.clone()),
        "panic" => (t("note.panic").into(), detail),
        "extension" => (t("note.extension").into(), a.subject.clone()),
        "pup" => (t("note.pup").into(), a.subject.clone()),
        "scan" => (t("note.scan").into(), detail),
        "apps" => (t("note.apps").into(), a.subject.clone()),
        "defender" => (t("note.defender").into(), a.subject.clone()),
        "winsec" => (t("note.winsec").into(), a.subject.clone()),
        "lock" => (a.subject.clone(), detail),
        _ => (t("note.attention").into(), detail),
    }
}

fn summary(events: &[Alert]) -> (String, String, bool) {
    let threats = events.iter().filter(|a| is_threat(a)).count();
    let healed = events.iter().filter(|a| is_healed(a)).count();
    let other = events.len() - threats - healed;
    let alert = events.iter().any(needs_attention);
    if events.len() == 1 {
        let (title, body) = single(&events[0]);
        return (title, body, alert);
    }
    let mut parts = Vec::new();
    if threats > 0 {
        parts.push(tn("note.many.threats", threats));
    }
    if healed > 0 {
        parts.push(tn("note.many.healed", healed));
    }
    if other > 0 {
        parts.push(tn("note.many.other", other));
    }
    (t("note.many").into(), tf("note.many.body", &[("parts", &parts.join(", "))]), alert)
}

#[derive(Debug, Default)]
struct Heartbeat {
    last: Option<Instant>,
}

impl Heartbeat {
    fn due(&self, gaming: bool) -> bool {
        gaming && self.last.is_none_or(|t| t.elapsed() >= perf::HEARTBEAT_EVERY)
    }

    fn update(&mut self, home: &Home, gaming: bool) {
        if self.due(gaming) {
            if perf::write_heartbeat(home).is_ok() {
                self.last = Some(Instant::now());
            }
        } else if !gaming && self.last.take().is_some() {
            perf::clear_heartbeat(home);
        }
    }
}

fn run(shared: &Arc<Shared>) {
    let home = shared.home.clone();
    let seen = shared.load_seen();
    let (history, mut offset) = read_from(&home, 0);
    if let Ok(mut st) = shared.state.lock() {
        st.threats = history.iter().filter(|a| is_threat(a)).count();
        st.healed = history.iter().filter(|a| is_healed(a)).count();
        st.unseen = history.iter().filter(|a| needs_attention(a) && a.time > seen).count();
    }
    if shared.state.lock().map(|s| s.autostart.is_none()).unwrap_or(false) {
        let on = commands::autostart_on();
        if let Ok(mut st) = shared.state.lock() {
            st.autostart = Some(on);
        }
    }
    let cfg = home.load_config().unwrap_or_default();
    let mut games = GameDetector::new(&cfg.performance);
    let mut heartbeat = Heartbeat::default();
    let mut queued: Vec<Alert> = Vec::new();
    let mut tick: u64 = 0;
    loop {
        tick += 1;
        let (fresh, next) = read_from(&home, offset);
        if next < offset {
            if let Ok(mut st) = shared.state.lock() {
                st.threats = 0;
                st.healed = 0;
            }
        }
        offset = next;
        let running = service::protection_running(&home);
        let gaming = games.active();
        heartbeat.update(&home, gaming);
        super::tray::set_offline(dwarpal::firewall::panic::is_active(&home));
        if tick % 3 == 1 {
            if let Some(idle) = idlescan::session_idle_secs() {
                let _ = idlescan::write_idle_heartbeat(&home, idle);
            }
        }
        let (unseen, was_gaming) = match shared.state.lock() {
            Ok(mut st) => {
                st.threats += fresh.iter().filter(|a| is_threat(a)).count();
                st.healed += fresh.iter().filter(|a| is_healed(a)).count();
                st.unseen += fresh.iter().filter(|a| needs_attention(a)).count();
                let was = st.gaming;
                st.gaming = gaming;
                st.running = running;
                (st.unseen, was)
            }
            Err(_) => (0, false),
        };
        queued.extend(fresh.iter().filter(|a| worth_notifying(a)).cloned());
        if !queued.is_empty() && !gaming {
            let (title, mut body, alert) = summary(&queued);
            if was_gaming {
                body = tf("note.while_gaming", &[("body", &body)]);
            }
            if queued.iter().all(|a| a.kind == "apps") {
                shared.send(AppEvent::NotifyRoute { title, body, route: "scan/apps".into() });
            } else if queued.iter().all(|a| a.kind == "net") {
                shared.send(AppEvent::NotifyRoute { title, body, route: "network".into() });
            } else if queued.iter().all(|a| a.kind == "panic") {
                shared.send(AppEvent::NotifyRoute { title, body, route: "overview".into() });
            } else {
                shared.send(AppEvent::Notify { title, body, alert });
            }
            queued.clear();
        }
        let (state, tip) = if unseen > 0 {
            (TrayState::Alert, tn("tray.tip.alerts", unseen))
        } else if !running {
            (TrayState::Off, t("tray.tip.off").to_string())
        } else if gaming {
            (TrayState::Protected, t("tray.tip.gaming").to_string())
        } else {
            (TrayState::Protected, t("tray.tip.on").to_string())
        };
        shared.send(AppEvent::Tray(state, tip));
        if shared.window_open.load(Ordering::SeqCst) && (tick.is_multiple_of(2) || !fresh.is_empty()) {
            let mut status = commands::status(shared, false);
            status["type"] = "status".into();
            if !fresh.is_empty() {
                status["fresh"] = serde_json::json!(fresh);
            }
            shared.push(status);
        }
        if fs::metadata(home.stop_flag()).is_ok() && !running {
            thread::sleep(TICK * 2);
        } else {
            thread::sleep(TICK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(kind: &str, level: &str, detail: &str) -> Alert {
        Alert {
            time: "2026-12-23 10:00:00".into(),
            level: level.into(),
            source: "engine".into(),
            subject: r"C:\Users\x\Downloads\invoice.pdf.exe".into(),
            detail: detail.into(),
            kind: kind.into(),
            quarantine_id: if kind == "threat" { Some("id1".into()) } else { None },
        }
    }

    #[test]
    fn single_threat_summary_names_the_file() {
        let (title, body, alert) = summary(&[alert("threat", "critical", "Trojan.Test quarantined")]);
        assert_eq!(title, "Threat blocked");
        assert!(body.starts_with("invoice.pdf.exe"));
        assert!(alert);
    }

    #[test]
    fn mixed_events_are_grouped() {
        let events = [
            alert("threat", "critical", "a quarantined"),
            alert("threat", "critical", "b quarantined"),
            alert("healed", "warning", "healed (was modified)"),
        ];
        let (_, body, alert) = summary(&events);
        assert!(body.contains("2 threats blocked") && body.contains("1 file repaired"), "{body}");
        assert!(alert);
    }

    #[test]
    fn heartbeat_is_written_while_gaming_and_cleared_after() {
        let dir = std::env::temp_dir().join(format!("dwarpal-hb-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let home = Home::resolve(Some(dir.clone())).unwrap();
        let path = perf::heartbeat_path(&home);
        let mut hb = Heartbeat::default();
        hb.update(&home, false);
        assert!(!path.exists());
        hb.update(&home, true);
        assert!(path.exists());
        assert!(!hb.due(true));
        hb.update(&home, false);
        assert!(!path.exists());
        assert!(hb.due(true));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn new_kinds_get_their_own_titles() {
        let (title, body, alert) = summary(&[Alert {
            subject: "Password stealer stopped: evil.exe".into(),
            ..super::tests::alert(
                "stealer",
                "critical",
                "evil.exe read your cookies.\n\nWhat to do now:\n- change passwords",
            )
        }]);
        assert_eq!(title, "Password stealer stopped");
        assert_eq!(body, "Password stealer stopped: evil.exe");
        assert!(alert);
        let (title, body, _) = summary(&[super::tests::alert("clipboard", "critical", "UPI ID swapped\nmore")]);
        assert_eq!(title, "Clipboard swap blocked");
        assert_eq!(body, "UPI ID swapped");
        let link = super::tests::alert("link", "warning", "That link looks like a scam: sbi-kyc.in imitates SBI.");
        assert!(worth_notifying(&link) && !needs_attention(&link));
        let (title, body, alert) = summary(&[link]);
        assert_eq!(title, "Scam link copied");
        assert_eq!(body, "That link looks like a scam: sbi-kyc.in imitates SBI.");
        assert!(!alert);
    }

    #[test]
    fn only_risky_android_apps_notify() {
        let risky = alert("apk", "warning", "Android app: Help Desk looks risky.");
        assert!(needs_attention(&risky) && worth_notifying(&risky));
        assert_eq!(summary(&[risky]).0, "Risky Android app");
        assert!(!worth_notifying(&alert("apk", "info", "nothing obvious was found")));
    }

    #[test]
    fn heals_alone_are_not_alarming() {
        let (title, _, alert) = summary(&[alert("healed", "warning", "healed (was deleted)")]);
        assert_eq!(title, "File repaired");
        assert!(!alert);
        assert!(!needs_attention(&super::tests::alert("suspicious", "warning", "x")));
    }

    #[test]
    fn outdated_apps_and_defender_get_attention() {
        let apps = Alert { subject: "Outdated app: WinRAR 6.22".into(), ..alert("apps", "warning", "has holes") };
        assert!(needs_attention(&apps) && worth_notifying(&apps));
        let (title, body, _) = summary(std::slice::from_ref(&apps));
        assert_eq!(
            (title.as_str(), body.as_str()),
            ("Outdated app with known security holes", "Outdated app: WinRAR 6.22")
        );
        let def = Alert {
            subject: "Microsoft Defender real-time protection is off".into(),
            ..alert("defender", "critical", "x")
        };
        assert!(needs_attention(&def));
        assert_eq!(summary(&[def]).0, "Microsoft Defender was switched off");
        assert!(!needs_attention(&alert("watchdog", "warning", "x")));
    }

    #[test]
    fn network_and_panic_alerts_have_their_own_titles() {
        let net = Alert { subject: "Unknown program online: a.exe".into(), ..alert("net", "warning", "x") };
        assert!(needs_attention(&net) && worth_notifying(&net));
        assert_eq!(summary(&[net]).0, "Unknown program is using the internet");
        let back = alert("panic", "info", "The internet is back on.");
        assert!(worth_notifying(&back) && !needs_attention(&back));
        assert_eq!(summary(&[back]), ("Panic button".into(), "The internet is back on.".into(), false));
    }

    #[test]
    fn run_guard_alerts_need_attention() {
        let blocked = Alert { subject: "Blocked npm run dev in my-app".into(), ..alert("runguard", "critical", "x") };
        assert!(needs_attention(&blocked) && worth_notifying(&blocked));
        assert_eq!(summary(std::slice::from_ref(&blocked)).0.as_str(), "Malicious project code blocked");
        let warn = Alert { subject: "Warning for cargo run in tool".into(), ..alert("runguard", "warning", "x") };
        assert!(needs_attention(&warn));
        let (title, body, _) = summary(&[warn]);
        assert_eq!(
            (title.as_str(), body.as_str()),
            ("Risky code in a project you ran", "Warning for cargo run in tool")
        );
    }
}
