use crate::install::{Installer, Updater};
use crate::plan::{InstallOptions, Launch, Layout, Mode, UninstallOptions};
use crate::uninstall::{self, Uninstaller};
use crate::{drives, payload, probe, sys};
use dwarpal_ui::shell::{self, Asset, Spec, Surface};
use dwarpal_ui::win;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};

const ASSETS: &[Asset] = &[
    Asset {
        path: "/index.html",
        mime: "text/html; charset=utf-8",
        body: include_bytes!("../assets/screens/index.html"),
    },
    Asset {
        path: "/app.css",
        mime: "text/css; charset=utf-8",
        body: include_bytes!("../../ui/assets/screens/app.css"),
    },
    Asset { path: "/setup.css", mime: "text/css; charset=utf-8", body: include_bytes!("../assets/screens/setup.css") },
    Asset {
        path: "/setup.js",
        mime: "text/javascript; charset=utf-8",
        body: include_bytes!("../assets/screens/setup.js"),
    },
    Asset { path: "/logo.svg", mime: "image/svg+xml", body: include_bytes!("../../ui/assets/logo.svg") },
];

#[derive(Debug)]
enum Ev {
    Ui(String),
    Push(Value),
    Docs(Value),
    Reveal,
    Finished,
}

fn boot(launch: &Launch, layout: &Layout) -> Value {
    let version = env!("CARGO_PKG_VERSION");
    let program_dir = layout.program_dir.display().to_string();
    match launch.mode {
        Mode::Install => {
            let git = probe::git().is_some();
            let db = drives::default_dir(layout);
            json!({
                "mode": "install",
                "version": version,
                "programDir": program_dir,
                "payload": payload::present(),
                "upgrade": layout.cli().is_file(),
                "git": git,
                "defaults": InstallOptions::recommended(git, false),
                "db": drives::describe(&db, layout),
            })
        }
        Mode::Update => json!({
            "mode": "update",
            "version": version,
            "programDir": program_dir,
            "payload": payload::present(),
        }),
        Mode::Uninstall => {
            let facts = uninstall::facts(layout);
            json!({
                "mode": "uninstall",
                "version": version,
                "programDir": program_dir,
                "dnsManaged": facts.dns_managed,
                "dnsLabel": facts.dns_label,
                "purge": UninstallOptions::default().purge,
                "dbDir": facts.db_dir.as_ref().filter(|d| d.exists()).map(|d| d.display().to_string()),
                "deleteDb": UninstallOptions::default().delete_db,
            })
        }
    }
}

fn work_dir(launch: &Launch) -> PathBuf {
    let relocated =
        std::env::current_exe().ok().and_then(|e| e.parent().map(PathBuf::from)).filter(|_| launch.relocated);
    match relocated {
        Some(dir) => dir.join("webview"),
        None => {
            let dir = std::env::temp_dir().join(format!("dwarpal-setup-{}", std::process::id()));
            sys::remove_later(dir.clone());
            dir
        }
    }
}

fn start_job(proxy: &EventLoopProxy<Ev>, job: impl FnOnce(&dyn Fn(Value)) + Send + 'static) {
    let proxy = proxy.clone();
    thread::spawn(move || {
        let emit = |v: Value| {
            let _ = proxy.send_event(Ev::Push(v));
        };
        job(&emit);
        let _ = proxy.send_event(Ev::Finished);
    });
}

struct Session {
    mode: Mode,
    layout: Layout,
    proxy: EventLoopProxy<Ev>,
    surface: Option<Surface>,
    busy: bool,
    started: bool,
    ready: bool,
    docs: Option<Value>,
}

impl Session {
    fn handle(&mut self, body: &str) -> bool {
        let Ok(msg) = serde_json::from_str::<Value>(body) else { return false };
        match msg["cmd"].as_str().unwrap_or_default() {
            "ready" => {
                self.ready = true;
                if let Some(docs) = self.docs.take() {
                    self.push(&docs);
                }
                if self.mode == Mode::Update && !self.started && payload::present() {
                    let updater = Updater::new(self.layout.clone());
                    self.begin();
                    start_job(&self.proxy, move |emit| {
                        updater.run(emit);
                    });
                }
            }
            "pickDb" if !self.started => {
                let start = msg["current"].as_str().map(PathBuf::from);
                let owner = self.surface.as_ref().map(|s| s.hwnd()).unwrap_or_default();
                if let Some(dir) = drives::pick_folder(owner, start.as_deref()) {
                    self.push(&drives::describe(&dir, &self.layout));
                }
            }
            "useDb" if !self.started => {
                if let Some(dir) = msg["dir"].as_str().filter(|d| !d.is_empty()) {
                    self.push(&drives::describe(Path::new(dir), &self.layout));
                }
            }
            "win.ready" => {
                if let Some(s) = &self.surface {
                    s.reveal();
                }
            }
            "win.drag" => {
                if let Some(s) = &self.surface {
                    s.drag();
                }
            }
            "win.minimize" => {
                if let Some(s) = &self.surface {
                    s.minimize();
                }
            }
            "win.close" | "exit" => return !self.busy,
            "open" => {
                let _ = win::launch_as_user(&self.layout.app());
                return !self.busy;
            }
            "install" if !self.started && payload::present() => {
                let options: InstallOptions = serde_json::from_value(msg["options"].clone()).unwrap_or_default();
                let db_dir = msg["dbDir"]
                    .as_str()
                    .filter(|d| !d.is_empty())
                    .map(PathBuf::from)
                    .filter(|d| drives::describe(d, &self.layout)["ok"] == true);
                let installer =
                    Installer { layout: self.layout.clone(), options, documents: probe::documents(), db_dir };
                self.begin();
                start_job(&self.proxy, move |emit| {
                    installer.run(emit);
                });
            }
            "uninstall" if !self.started => {
                let options: UninstallOptions = serde_json::from_value(msg["options"].clone()).unwrap_or_default();
                let facts = uninstall::facts(&self.layout);
                let uninstaller = Uninstaller { layout: self.layout.clone(), options, facts };
                self.begin();
                start_job(&self.proxy, move |emit| {
                    uninstaller.run(emit);
                });
            }
            _ => {}
        }
        false
    }

    fn begin(&mut self) {
        self.started = true;
        self.busy = true;
    }

    fn push(&self, value: &Value) {
        if let Some(s) = &self.surface {
            s.send(value);
        }
    }
}

fn alert(text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR};
    let text = win::wide(text);
    let title = win::wide("Dwarpal Setup");
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_ICONERROR);
    }
}

pub fn run(launch: Launch, layout: Layout) -> i32 {
    let event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let ipc_proxy = proxy.clone();
    let title = match launch.mode {
        Mode::Install => "Dwarpal Setup",
        Mode::Update => "Updating Dwarpal",
        Mode::Uninstall => "Remove Dwarpal",
    };
    let (width, height) = if launch.mode == Mode::Update { (460.0, 300.0) } else { (700.0, 680.0) };
    let dark = !win::system_light();
    let mut boot = boot(&launch, &layout);
    if let Some(obj) = boot.as_object_mut() {
        obj.insert("theme".into(), if dark { "dark" } else { "light" }.into());
    }
    let spec = Spec {
        title,
        width,
        height,
        min_width: width,
        min_height: height,
        dark,
        assets: ASSETS,
        boot,
        data_dir: work_dir(&launch),
    };
    let surface = match shell::open(&event_loop, spec, move |body| {
        let _ = ipc_proxy.send_event(Ev::Ui(body));
    }) {
        Ok(s) => s,
        Err(e) => {
            alert(&format!(
                "Dwarpal Setup could not open its window:\n\n{e:#}\n\nYou can run it with --silent instead."
            ));
            return 1;
        }
    };
    surface.window.set_resizable(false);
    surface.window.set_maximizable(false);
    let reveal_proxy = proxy.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(2500));
        let _ = reveal_proxy.send_event(Ev::Reveal);
    });
    if launch.mode == Mode::Install {
        let docs_proxy = proxy.clone();
        thread::spawn(move || {
            let (on, note) = probe::documents_choice();
            let _ = docs_proxy.send_event(Ev::Docs(json!({ "type": "docs", "on": on, "note": note })));
        });
    }
    let mut session = Session {
        mode: launch.mode,
        layout,
        proxy,
        surface: Some(surface),
        busy: false,
        started: false,
        ready: false,
        docs: None,
    };
    event_loop.run(move |event, _target, flow| {
        *flow = ControlFlow::Wait;
        let quit = match event {
            Event::UserEvent(Ev::Ui(body)) => session.handle(&body),
            Event::UserEvent(Ev::Push(v)) => {
                session.push(&v);
                false
            }
            Event::UserEvent(Ev::Docs(v)) => {
                if session.ready {
                    session.push(&v);
                } else {
                    session.docs = Some(v);
                }
                false
            }
            Event::UserEvent(Ev::Reveal) => {
                if let Some(s) = &session.surface {
                    s.reveal();
                }
                false
            }
            Event::UserEvent(Ev::Finished) => {
                session.busy = false;
                false
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => !session.busy,
            _ => false,
        };
        if quit {
            session.surface = None;
            sys::flush_cleanup();
            *flow = ControlFlow::Exit;
        }
    })
}
