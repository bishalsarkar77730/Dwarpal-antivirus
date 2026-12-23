use super::commands;
use super::tray::TrayState;
use super::{AppEvent, Shared};
use dwarpal::alerts::Alert;
use dwarpal::config::Home;
use dwarpal::platform::perf::GameDetector;
use dwarpal::platform::process_alive;
use dwarpal::util::read_pid;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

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
    a.level == "critical" && matches!(a.kind.as_str(), "threat" | "heal-failed" | "dns" | "firewall" | "dev" | "web")
}

fn worth_notifying(a: &Alert) -> bool {
    needs_attention(a) || is_healed(a)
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

fn summary(events: &[Alert]) -> (String, String, bool) {
    let threats: Vec<&Alert> = events.iter().filter(|a| is_threat(a)).collect();
    let healed = events.iter().filter(|a| is_healed(a)).count();
    let other: Vec<&Alert> = events.iter().filter(|a| !is_threat(a) && !is_healed(a)).collect();
    let alert = events.iter().any(needs_attention);
    if events.len() == 1 {
        let a = &events[0];
        let (title, body) = if is_threat(a) {
            let blocked = a.quarantine_id.is_some();
            (
                if blocked { "Threat blocked" } else { "Threat found" },
                format!("{}: {}", file_name(&a.subject), a.detail),
            )
        } else if is_healed(a) {
            ("File repaired", format!("{} was changed and has been restored.", file_name(&a.subject)))
        } else {
            match a.kind.as_str() {
                "dns" => ("DNS change blocked", a.detail.clone()),
                "firewall" => ("Firewall tampering stopped", a.detail.clone()),
                "web" => ("Website redirect blocked", a.detail.clone()),
                "dev" => ("Malicious code in a project", format!("{}: {}", file_name(&a.subject), a.detail)),
                _ => ("Dwarpal needs your attention", a.detail.clone()),
            }
        };
        return (title.into(), body, alert);
    }
    let mut parts = Vec::new();
    if !threats.is_empty() {
        parts.push(format!("{} threat{} blocked", threats.len(), if threats.len() == 1 { "" } else { "s" }));
    }
    if healed > 0 {
        parts.push(format!("{healed} file{} repaired", if healed == 1 { "" } else { "s" }));
    }
    if !other.is_empty() {
        parts.push(format!("{} other alert{}", other.len(), if other.len() == 1 { "" } else { "s" }));
    }
    ("Dwarpal handled several events".into(), format!("{}. Open Dwarpal to review.", parts.join(", ")), alert)
}

fn alive(path: &Path) -> bool {
    read_pid(path).is_some_and(process_alive)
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
        let running = alive(&home.guardian_pid_file()) && alive(&home.engine_pid_file());
        let gaming = games.active();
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
                body = format!("While you were playing: {body}");
            }
            shared.send(AppEvent::Notify { title, body, alert });
            queued.clear();
        }
        let (state, tip) = if unseen > 0 {
            (
                TrayState::Alert,
                format!(
                    "Dwarpal - {unseen} alert{} need{} your attention",
                    if unseen == 1 { "" } else { "s" },
                    if unseen == 1 { "s" } else { "" }
                ),
            )
        } else if !running {
            (TrayState::Off, "Dwarpal - protection is off".to_string())
        } else if gaming {
            (TrayState::Protected, "Dwarpal - protected (game mode)".to_string())
        } else {
            (TrayState::Protected, "Dwarpal - you're protected".to_string())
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
    fn heals_alone_are_not_alarming() {
        let (title, _, alert) = summary(&[alert("healed", "warning", "healed (was deleted)")]);
        assert_eq!(title, "File repaired");
        assert!(!alert);
        assert!(!needs_attention(&super::tests::alert("suspicious", "warning", "x")));
    }
}
