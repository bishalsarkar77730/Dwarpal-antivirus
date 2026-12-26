mod apps;
mod behavior;
pub mod commands;
mod devices;
mod dnsguard;
mod features;
mod links;
mod lock;
mod monitor;
mod net;
mod pwned;
mod remote;
mod runguard;
mod snapshots;
mod tray;
mod updater;
mod watchdog;
mod weekly;
mod winsec;

use anyhow::Result;
use dwarpal::config::{Config, Home};
use dwarpal::detection::SignatureFile;
use dwarpal::protection::lock::{clear_thread, hide, supply, wipe, Hidden};
use dwarpal::util::{read_json, write_json_atomic};
use dwarpal_ui::shell::{self, Asset, Spec, Surface};
use dwarpal_ui::win;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
use tray::{Tray, TrayState};

pub const WINDOW_CLASS: &str = tray::CLASS;

#[derive(Debug)]
pub enum AppEvent {
    Open(Option<String>),
    Ui(String),
    Reply(u64, bool, Value),
    Push(Value),
    Notify { title: String, body: String, alert: bool },
    NotifyRoute { title: String, body: String, route: String },
    Tray(TrayState, String),
    TrayAdd,
    QuickToggle,
    Reveal,
    Exit,
}

#[derive(Debug, Default)]
pub struct State {
    pub unseen: usize,
    pub threats: usize,
    pub healed: usize,
    pub gaming: bool,
    pub running: bool,
    pub autostart: Option<bool>,
    pub global_hooks: Option<bool>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct UiState {
    seen_until: String,
    #[serde(default)]
    theme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_update: Option<bool>,
    #[serde(default)]
    update_checked_at: u64,
    #[serde(default)]
    update_notified: String,
    #[serde(default)]
    leak_check_agreed: bool,
}

impl UiState {
    fn auto_update(&self) -> bool {
        self.auto_update.unwrap_or(true)
    }
}

#[derive(Debug)]
pub struct Shared {
    pub home: Home,
    proxy: Mutex<EventLoopProxy<AppEvent>>,
    pub hwnd: AtomicIsize,
    pub window_open: AtomicBool,
    pub scanning: AtomicBool,
    pub cancel: AtomicBool,
    pub usb_running: AtomicBool,
    pub usb_cancel: AtomicBool,
    pub full_running: AtomicBool,
    pub full_cancel: Arc<AtomicBool>,
    pub state: Mutex<State>,
    updates: Mutex<updater::Updates>,
    ui_lock: Mutex<()>,
}

impl Shared {
    pub fn send(&self, event: AppEvent) {
        if let Ok(p) = self.proxy.lock() {
            let _ = p.send_event(event);
        }
    }

    pub fn push(&self, value: Value) {
        if self.window_open.load(Ordering::SeqCst) {
            self.send(AppEvent::Push(value));
        }
    }

    fn ui_state_path(&self) -> std::path::PathBuf {
        self.home.root.join("ui-state.json")
    }

    pub fn load_seen(&self) -> String {
        let _guard = self.ui_lock.lock();
        match read_json::<UiState>(&self.ui_state_path()) {
            Ok(s) => s.seen_until,
            Err(_) => {
                let now = dwarpal::util::now();
                let _ = write_json_atomic(
                    &self.ui_state_path(),
                    &UiState { seen_until: now.clone(), ..UiState::default() },
                );
                now
            }
        }
    }

    fn ui_state(&self) -> UiState {
        read_json::<UiState>(&self.ui_state_path()).unwrap_or_default()
    }

    fn edit_ui_state(&self, change: impl FnOnce(&mut UiState)) {
        let _guard = self.ui_lock.lock();
        let mut st = self.ui_state();
        change(&mut st);
        let _ = write_json_atomic(&self.ui_state_path(), &st);
    }

    pub fn theme(&self) -> String {
        match self.ui_state().theme.as_str() {
            t @ ("light" | "dark") => t.to_string(),
            _ => "system".to_string(),
        }
    }

    fn set_theme(&self, theme: &str) {
        self.edit_ui_state(|st| st.theme = theme.to_string());
    }

    pub fn mark_seen(&self) {
        self.edit_ui_state(|st| st.seen_until = dwarpal::util::now());
        if let Ok(mut st) = self.state.lock() {
            st.unseen = 0;
        }
    }

    pub fn reset_counts(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.unseen = 0;
            st.threats = 0;
            st.healed = 0;
        }
    }
}

const ASSETS: &[Asset] = &[
    Asset {
        path: "/index.html",
        mime: "text/html; charset=utf-8",
        body: include_bytes!("../../assets/screens/index.html"),
    },
    Asset { path: "/app.css", mime: "text/css; charset=utf-8", body: include_bytes!("../../assets/screens/app.css") },
    Asset {
        path: "/app.js",
        mime: "text/javascript; charset=utf-8",
        body: include_bytes!("../../assets/screens/app.js"),
    },
    Asset { path: "/logo.svg", mime: "image/svg+xml", body: include_bytes!("../../assets/logo.svg") },
];

fn ensure_initialized(home: &Home) {
    if !home.can_write_secure() {
        return;
    }
    if !home.config_path().exists() {
        if let Err(e) = home.save_config(&Config::default()) {
            log::warn!("could not write the default config: {e:#}");
        }
    }
    if !home.signatures_path().exists() {
        if let Err(e) = home.write_secure_json(&home.signatures_path(), &SignatureFile::builtin()) {
            log::warn!("could not write the built-in signatures: {e:#}");
        }
    }
}

fn open_window(
    target: &EventLoopWindowTarget<AppEvent>,
    surface: &mut Option<Surface>,
    shared: &Arc<Shared>,
    tray: &Tray,
    route: Option<String>,
) {
    if let Some(s) = surface {
        s.bring_forward();
        if let Some(r) = route {
            s.send(&json!({ "type": "route", "route": r }));
        }
        return;
    }
    let proxy = shared.proxy.lock().map(|p| p.clone());
    let Ok(proxy) = proxy else { return };
    let theme = shared.theme();
    let dark = match theme.as_str() {
        "light" => false,
        "dark" => true,
        _ => !win::system_light(),
    };
    let spec = Spec {
        title: "Dwarpal",
        width: 1120.0,
        height: 720.0,
        min_width: 640.0,
        min_height: 480.0,
        dark,
        assets: ASSETS,
        boot: json!({ "route": route, "version": env!("CARGO_PKG_VERSION"), "theme": theme }),
        data_dir: shared.home.root.join("webview"),
    };
    match shell::open(target, spec, move |body| {
        let _ = proxy.send_event(AppEvent::Ui(body));
    }) {
        Ok(s) => {
            shared.hwnd.store(s.hwnd(), Ordering::SeqCst);
            shared.window_open.store(true, Ordering::SeqCst);
            *surface = Some(s);
            let shared = Arc::clone(shared);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(2500));
                shared.send(AppEvent::Reveal);
            });
        }
        Err(e) => {
            log::error!("could not open the window: {e:#}");
            tray.notify(dwarpal_ui::text::t("window.open_failed"), &format!("{e:#}"), true);
        }
    }
}

fn close_window(surface: &mut Option<Surface>, shared: &Shared) {
    shared.window_open.store(false, Ordering::SeqCst);
    shared.hwnd.store(0, Ordering::SeqCst);
    *surface = None;
}

fn take_hidden(msg: &mut Value, key: &str) -> Option<Hidden> {
    match msg.get_mut(key).map(Value::take) {
        Some(Value::String(text)) => Some(hide(text)),
        _ => None,
    }
}

fn dispatch(shared: &Arc<Shared>, body: &str, surface: &mut Option<Surface>) {
    let Ok(mut msg) = serde_json::from_str::<Value>(body) else { return };
    let (pin, secret) = (take_hidden(&mut msg, "pin"), take_hidden(&mut msg, "secret"));
    let cmd = msg["cmd"].as_str().unwrap_or_default().to_string();
    match cmd.as_str() {
        "win.drag" => {
            if let Some(s) = surface {
                s.drag();
            }
        }
        "win.minimize" => {
            if let Some(s) = surface {
                s.minimize();
            }
        }
        "win.close" => close_window(surface, shared),
        "win.ready" => {
            if let Some(s) = surface {
                s.reveal();
            }
        }
        "win.maximize" => {
            if let Some(s) = surface {
                let maximized = s.toggle_maximize();
                s.send(&json!({ "type": "win", "maximized": maximized }));
            }
        }
        "win.resize" => {
            if let Some(s) = surface {
                s.resize(msg["edge"].as_str().unwrap_or_default());
            }
        }
        "win.theme" => {
            let theme = match msg["theme"].as_str() {
                Some(t @ ("light" | "dark" | "system")) => t,
                _ => return,
            };
            shared.set_theme(theme);
            if let Some(s) = surface {
                s.set_dark(msg["dark"].as_bool().unwrap_or(true));
            }
        }
        _ => {
            let id = msg["id"].as_u64().unwrap_or(0);
            let args = msg["args"].clone();
            let shared = Arc::clone(shared);
            thread::spawn(move || {
                let done = if cmd == "pwned.check" {
                    pwned::check(&shared, secret)
                } else {
                    supply(pin, secret);
                    let done = commands::handle(&shared, &cmd, &args);
                    clear_thread();
                    done
                };
                let (ok, data) = match done {
                    Ok(v) => (true, v),
                    Err(e) => (false, lock::describe(&e)),
                };
                shared.send(AppEvent::Reply(id, ok, data));
            });
        }
    }
}

type Guard = fn(Home);

fn start_session_guards(home: &Home) {
    let guards: [(&str, Guard); 3] = [
        ("privacy", dwarpal::protection::privacy::guard),
        ("clipboard", dwarpal::protection::clipboard::guard),
        ("remote", remote::guard),
    ];
    for (name, guard) in guards {
        let home = home.clone();
        let spawned = thread::Builder::new().name(format!("dwarpal-{name}")).spawn(move || guard(home));
        if let Err(e) = spawned {
            log::warn!("could not start the {name} guard: {e}");
        }
    }
}

pub fn run(tray_only: bool, route: Option<String>) -> Result<()> {
    let home = Home::resolve(None)?;
    ensure_initialized(&home);
    dwarpal::crash::watch(&home, "app");
    win::dark_menus();
    let event_loop = EventLoopBuilder::<AppEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let shared = Arc::new(Shared {
        home,
        proxy: Mutex::new(proxy.clone()),
        hwnd: AtomicIsize::new(0),
        window_open: AtomicBool::new(false),
        scanning: AtomicBool::new(false),
        cancel: AtomicBool::new(false),
        usb_running: AtomicBool::new(false),
        usb_cancel: AtomicBool::new(false),
        full_running: AtomicBool::new(false),
        full_cancel: Arc::new(AtomicBool::new(false)),
        state: Mutex::new(State::default()),
        updates: Mutex::new(updater::Updates::default()),
        ui_lock: Mutex::new(()),
    });
    let mut tray = Tray::create(proxy)?;
    monitor::start(Arc::clone(&shared), if tray_only { Duration::from_secs(15) } else { Duration::ZERO });
    commands::warm_status(&shared, if tray_only { Duration::from_secs(150) } else { Duration::ZERO });
    updater::start(Arc::clone(&shared), if tray_only { Duration::from_secs(180) } else { Duration::from_secs(20) });
    start_session_guards(&shared.home);
    apps::start_session(&shared.home);
    watchdog::start(Arc::clone(&shared), if tray_only { Duration::from_secs(20) } else { Duration::from_secs(5) });
    weekly::start(Arc::clone(&shared));
    let mut surface: Option<Surface> = None;
    let mut first_route = (!tray_only).then(|| route.unwrap_or_default());
    let mut maximized = false;

    event_loop.run(move |event, target, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => {
                if let Some(r) = first_route.take() {
                    let r = (!r.is_empty()).then_some(r);
                    open_window(target, &mut surface, &shared, &tray, r);
                }
            }
            Event::UserEvent(ev) => match ev {
                AppEvent::Open(route) => open_window(target, &mut surface, &shared, &tray, route),
                AppEvent::Ui(mut body) => {
                    dispatch(&shared, &body, &mut surface);
                    wipe(&mut body);
                }
                AppEvent::Reply(id, ok, data) => {
                    if let Some(s) = &surface {
                        s.send(&json!({ "type": "reply", "id": id, "ok": ok, "data": data }));
                    }
                }
                AppEvent::Push(v) => {
                    if let Some(s) = &surface {
                        s.send(&v);
                    }
                }
                AppEvent::Notify { title, body, alert } => tray.notify(&title, &body, alert),
                AppEvent::NotifyRoute { title, body, route } => tray.notify_to(&title, &body, &route),
                AppEvent::Tray(state, tip) => tray.set(state, &tip),
                AppEvent::TrayAdd => tray.add(),
                AppEvent::QuickToggle => commands::quick_toggle(&shared),
                AppEvent::Reveal => {
                    if let Some(s) = &surface {
                        s.reveal();
                    }
                }
                AppEvent::Exit => {
                    close_window(&mut surface, &shared);
                    tray.remove();
                    *flow = ControlFlow::Exit;
                }
            },
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => close_window(&mut surface, &shared),
            Event::WindowEvent { event: WindowEvent::Resized(_), .. } => {
                if let Some(s) = &surface {
                    let now = s.is_maximized();
                    if now != maximized {
                        maximized = now;
                        s.send(&json!({ "type": "win", "maximized": now }));
                    }
                }
            }
            _ => {}
        }
    });
}
