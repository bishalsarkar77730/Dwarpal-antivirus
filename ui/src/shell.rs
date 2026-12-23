use crate::win::{cloak, set_transitions, style_window, transparency_enabled};
use anyhow::Result;
use std::borrow::Cow;
use std::path::PathBuf;
use tao::dpi::{LogicalSize, PhysicalPosition, PhysicalSize};
use tao::event_loop::EventLoopWindowTarget;
use tao::platform::windows::{IconExtWindows, WindowBuilderExtWindows, WindowExtWindows};
use tao::window::{Icon, ResizeDirection, Theme, Window, WindowBuilder};
use window_vibrancy::{apply_acrylic, apply_mica};
use wry::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use wry::http::{Request, Response, StatusCode};
use wry::{NewWindowResponse, WebContext, WebView, WebViewBuilder, WebViewBuilderExtWindows};

const BROWSER_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,CalculateNativeWinOcclusion";
const ORIGINS: [&str; 2] = ["http://dwarpal.localhost/", "dwarpal://localhost/"];
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
                   font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; \
                   frame-ancestors 'none'";

#[derive(Debug, Clone, Copy)]
pub struct Asset {
    pub path: &'static str,
    pub mime: &'static str,
    pub body: &'static [u8],
}

#[derive(Debug)]
pub struct Spec {
    pub title: &'static str,
    pub width: f64,
    pub height: f64,
    pub min_width: f64,
    pub min_height: f64,
    pub dark: bool,
    pub assets: &'static [Asset],
    pub boot: serde_json::Value,
    pub data_dir: PathBuf,
}

pub struct Surface {
    pub webview: WebView,
    pub window: Window,
    backdrop: &'static str,
    revealed: std::cell::Cell<bool>,
    dark: std::cell::Cell<bool>,
    _context: WebContext,
}

impl std::fmt::Debug for Surface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Surface").field("hwnd", &self.window.hwnd()).finish()
    }
}

impl Surface {
    pub fn hwnd(&self) -> isize {
        self.window.hwnd()
    }

    pub fn send(&self, payload: &serde_json::Value) {
        let script = format!("window.__dwarpalReceive&&window.__dwarpalReceive({payload})");
        let _ = self.webview.evaluate_script(&script);
    }

    pub fn reveal(&self) {
        if !self.revealed.replace(true) {
            uncloak_quietly(self.window.hwnd());
            self.window.set_focus();
        }
    }

    pub fn bring_forward(&self) {
        if !self.revealed.replace(true) {
            uncloak_quietly(self.window.hwnd());
        }
        self.window.set_visible(true);
        self.window.set_minimized(false);
        self.window.set_focus();
    }

    pub fn drag(&self) {
        let _ = self.window.drag_window();
    }

    pub fn minimize(&self) {
        self.window.set_minimized(true);
    }

    pub fn toggle_maximize(&self) -> bool {
        let next = !self.window.is_maximized();
        self.window.set_maximized(next);
        next
    }

    pub fn is_maximized(&self) -> bool {
        self.window.is_maximized()
    }

    pub fn resize(&self, edge: &str) {
        let dir = match edge {
            "n" => ResizeDirection::North,
            "s" => ResizeDirection::South,
            "e" => ResizeDirection::East,
            "w" => ResizeDirection::West,
            "ne" => ResizeDirection::NorthEast,
            "nw" => ResizeDirection::NorthWest,
            "se" => ResizeDirection::SouthEast,
            "sw" => ResizeDirection::SouthWest,
            _ => return,
        };
        if !self.window.is_maximized() {
            let _ = self.window.drag_resize_window(dir);
        }
    }

    pub fn set_dark(&self, dark: bool) {
        if self.dark.replace(dark) == dark {
            return;
        }
        if self.backdrop == "solid" {
            let _ = self.webview.set_background_color(solid_color(dark));
        }
        self.window.set_theme(Some(theme_of(dark)));
        style_window(self.window.hwnd(), dark);
        match self.backdrop {
            "mica" => {
                let _ = apply_mica(&self.window, Some(dark));
            }
            "acrylic" => {
                let _ = apply_acrylic(&self.window, Some(acrylic_tint(dark)));
            }
            _ => {}
        }
    }
}

fn uncloak_quietly(hwnd: isize) {
    set_transitions(hwnd, false);
    cloak(hwnd, false);
    set_transitions(hwnd, true);
}

fn theme_of(dark: bool) -> Theme {
    if dark {
        Theme::Dark
    } else {
        Theme::Light
    }
}

fn solid_color(dark: bool) -> (u8, u8, u8, u8) {
    if dark {
        (31, 32, 35, 255)
    } else {
        (243, 243, 243, 255)
    }
}

fn acrylic_tint(dark: bool) -> (u8, u8, u8, u8) {
    if dark {
        (14, 16, 24, 200)
    } else {
        (238, 242, 247, 200)
    }
}

pub fn trusted_origin(url: &str) -> bool {
    ORIGINS.iter().any(|o| url.starts_with(o))
}

fn serve(assets: &'static [Asset], req: Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    let path = req.uri().path();
    let path = if path == "/" { "/index.html" } else { path };
    match assets.iter().find(|a| a.path == path) {
        Some(a) => Response::builder()
            .header(CONTENT_TYPE, a.mime)
            .header(CACHE_CONTROL, "no-store")
            .header("Content-Security-Policy", CSP)
            .header("X-Content-Type-Options", "nosniff")
            .body(Cow::Borrowed(a.body))
            .unwrap_or_else(|_| Response::new(Cow::Borrowed(&[]))),
        None => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Cow::Borrowed(&b"not found"[..]))
            .unwrap_or_else(|_| Response::new(Cow::Borrowed(&[]))),
    }
}

fn fit_and_center(window: &Window, width: f64, height: f64) {
    if let Some(monitor) = window.current_monitor() {
        let area = monitor.size();
        let origin = monitor.position();
        let scale = window.scale_factor();
        let want = LogicalSize::new(width, height).to_physical::<u32>(scale);
        let fit = PhysicalSize::new(
            want.width.min((area.width as f64 * 0.94) as u32),
            want.height.min((area.height as f64 * 0.88) as u32),
        );
        if fit != window.inner_size() {
            window.set_inner_size(fit);
        }
        let size = window.outer_size();
        let x = origin.x + (area.width as i32 - size.width as i32) / 2;
        let y = origin.y + (area.height as i32 - size.height as i32) / 2;
        window.set_outer_position(PhysicalPosition::new(x, y.max(origin.y)));
    }
}

pub fn open<T: 'static>(
    target: &EventLoopWindowTarget<T>,
    spec: Spec,
    ipc: impl Fn(String) + 'static,
) -> Result<Surface> {
    let glass = transparency_enabled();
    let window = WindowBuilder::new()
        .with_title(spec.title)
        .with_theme(Some(theme_of(spec.dark)))
        .with_inner_size(LogicalSize::new(spec.width, spec.height))
        .with_min_inner_size(LogicalSize::new(spec.min_width, spec.min_height))
        .with_resizable(true)
        .with_maximizable(true)
        .with_decorations(false)
        .with_transparent(glass)
        .with_undecorated_shadow(true)
        .with_visible(false)
        .with_window_icon(Icon::from_resource(1, None).ok())
        .build(target)?;
    fit_and_center(&window, spec.width, spec.height);
    style_window(window.hwnd(), spec.dark);
    let backdrop = if glass && apply_mica(&window, Some(spec.dark)).is_ok() {
        "mica"
    } else if glass && apply_acrylic(&window, Some(acrylic_tint(spec.dark))).is_ok() {
        "acrylic"
    } else {
        "solid"
    };

    let mut boot = spec.boot;
    if let Some(obj) = boot.as_object_mut() {
        obj.insert("backdrop".into(), backdrop.into());
        obj.insert("dark".into(), spec.dark.into());
    }
    let boot_script = format!("window.__DWARPAL_BOOT={boot};");
    let assets = spec.assets;
    let mut context = WebContext::new(Some(spec.data_dir));
    let webview = WebViewBuilder::new_with_web_context(&mut context)
        .with_custom_protocol("dwarpal".into(), move |_id, req| serve(assets, req))
        .with_url("dwarpal://localhost/index.html")
        .with_transparent(backdrop != "solid")
        .with_background_color(if backdrop == "solid" { solid_color(spec.dark) } else { (0, 0, 0, 0) })
        .with_initialization_script(boot_script)
        .with_ipc_handler(move |req: Request<String>| {
            if trusted_origin(&req.uri().to_string()) {
                ipc(req.into_body());
            }
        })
        .with_navigation_handler(|url| trusted_origin(&url))
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_devtools(cfg!(debug_assertions))
        .with_additional_browser_args(BROWSER_ARGS)
        .with_hotkeys_zoom(false)
        .with_browser_accelerator_keys(false)
        .with_default_context_menus(false)
        .build(&window)?;
    cloak(window.hwnd(), true);
    window.set_visible(true);
    Ok(Surface {
        webview,
        window,
        backdrop,
        revealed: std::cell::Cell::new(false),
        dark: std::cell::Cell::new(spec.dark),
        _context: context,
    })
}
