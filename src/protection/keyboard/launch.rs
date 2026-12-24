use crate::protection::behavior::cmdline::stem;
use crate::protection::behavior::rules::Proc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const FILETIME_TO_UNIX_MS: u64 = 11_644_473_600_000;

static SINCE: AtomicU64 = AtomicU64::new(0);
static UNTIL: AtomicU64 = AtomicU64::new(0);
static WINDOW: AtomicU64 = AtomicU64::new(10_000);
static ROUTE: Mutex<Option<SyncSender<Event>>> = Mutex::new(None);

const PROGRAMS: &[&str] = &[
    "cmd",
    "powershell",
    "pwsh",
    "wt",
    "windowsterminal",
    "mshta",
    "wscript",
    "cscript",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "curl",
    "wsl",
    "bash",
];
const DESKTOP: &[&str] =
    &["explorer", "startmenuexperiencehost", "searchhost", "searchapp", "searchui", "shellexperiencehost"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub program: String,
    pub at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Arrived(u64),
    Launch(Launch),
}

#[derive(Debug)]
pub struct Route;

impl Route {
    pub fn open(tx: SyncSender<Event>, window_ms: u64) -> Self {
        set_window(window_ms);
        *ROUTE.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        Route
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        UNTIL.store(0, Ordering::SeqCst);
        SINCE.store(0, Ordering::SeqCst);
        *ROUTE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

pub fn set_window(ms: u64) {
    WINDOW.store(ms, Ordering::Relaxed);
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn arm() -> u64 {
    let now = now_ms();
    let _ = SINCE.compare_exchange(0, now, Ordering::SeqCst, Ordering::SeqCst);
    UNTIL.store(now.saturating_add(WINDOW.load(Ordering::Relaxed)), Ordering::SeqCst);
    now
}

pub fn armed_until() -> u64 {
    UNTIL.load(Ordering::SeqCst)
}

pub fn disarm(seen_until: u64) {
    if UNTIL.compare_exchange(seen_until, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
        SINCE.store(0, Ordering::SeqCst);
    }
}

pub fn unix_ms(filetime: u64) -> Option<u64> {
    (filetime / 10_000).checked_sub(FILETIME_TO_UNIX_MS)
}

pub fn from_desktop(p: &Proc) -> Option<String> {
    let name = p.name();
    let parent = stem(&p.parent_image);
    (PROGRAMS.contains(&name.as_str()) && DESKTOP.contains(&parent.as_str())).then_some(name)
}

pub fn note(p: &Proc) {
    let until = UNTIL.load(Ordering::Relaxed);
    if until == 0 {
        return;
    }
    let at = unix_ms(p.created).unwrap_or_else(now_ms);
    if at > until || at < SINCE.load(Ordering::Relaxed) {
        return;
    }
    let Some(program) = from_desktop(p) else { return };
    if let Some(tx) = ROUTE.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = tx.try_send(Event::Launch(Launch { program, at }));
    }
}

pub fn friendly(program: &str) -> &str {
    match program {
        "cmd" => "Command Prompt",
        "powershell" | "pwsh" => "PowerShell",
        "wt" | "windowsterminal" => "Terminal",
        "mshta" | "wscript" | "cscript" => "a script",
        "bash" | "wsl" => "a Linux shell",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    fn started(image: &str, parent: &str, at_ms: u64) -> Proc {
        Proc {
            pid: 4000,
            created: (at_ms + FILETIME_TO_UNIX_MS) * 10_000,
            image: image.into(),
            parent_image: parent.into(),
            ..Proc::default()
        }
    }

    const SHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    const EXPLORER: &str = r"C:\Windows\explorer.exe";

    #[test]
    fn only_programs_opened_from_the_desktop_count() {
        assert_eq!(from_desktop(&started(SHELL, EXPLORER, 1)).as_deref(), Some("powershell"));
        assert_eq!(from_desktop(&started(r"C:\Windows\System32\cmd.exe", r"C:\Apps\Code.exe", 1)), None);
        assert_eq!(from_desktop(&started(r"C:\Windows\System32\notepad.exe", EXPLORER, 1)), None);
        assert_eq!(from_desktop(&started(SHELL, "", 1)), None);
    }

    #[test]
    fn file_times_convert_without_overflow() {
        assert_eq!(unix_ms(0), None);
        assert_eq!(unix_ms(FILETIME_TO_UNIX_MS * 10_000), Some(0));
        assert!(unix_ms(u64::MAX).is_some());
    }

    #[test]
    fn launches_are_noted_only_while_a_new_keyboard_is_watched() {
        let (tx, rx) = sync_channel(8);
        let route = Route::open(tx, 10_000);
        note(&started(SHELL, EXPLORER, now_ms()));
        assert!(rx.try_recv().is_err());
        let at = arm();
        note(&started(SHELL, EXPLORER, at.saturating_sub(5_000)));
        note(&started(SHELL, EXPLORER, at + 60_000));
        assert!(rx.try_recv().is_err());
        note(&started(SHELL, EXPLORER, at + 2_000));
        assert_eq!(rx.try_recv().unwrap(), Event::Launch(Launch { program: "powershell".into(), at: at + 2_000 }));
        let until = armed_until();
        disarm(until + 1);
        assert_eq!(armed_until(), until);
        disarm(until);
        assert_eq!(armed_until(), 0);
        note(&started(SHELL, EXPLORER, at + 2_000));
        assert!(rx.try_recv().is_err());
        drop(route);
        assert!(ROUTE.lock().unwrap().is_none());
    }
}
