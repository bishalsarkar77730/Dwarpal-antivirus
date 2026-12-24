use super::AppEvent;
use anyhow::{bail, Result};
use dwarpal_ui::text::t;
use dwarpal_ui::win::{wide, WM_DWARPAL_SHOW};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use tao::event_loop::EventLoopProxy;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_LARGE_ICON, NIIF_RESPECT_QUIET_TIME,
    NIIF_USER, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_BALLOONUSERCLICK, NIN_SELECT, NOTIFYICONDATAW,
    NOTIFYICON_VERSION_4,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, GetCursorPos, GetSystemMetrics,
    LoadImageW, PostMessageW, RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow, SetMenuDefaultItem,
    TrackPopupMenu, HICON, IMAGE_ICON, LR_DEFAULTCOLOR, MF_SEPARATOR, MF_STRING, SM_CXICON, SM_CXSMICON,
    TPM_BOTTOMALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CONTEXTMENU, WM_NULL, WNDCLASSEXW, WS_POPUP,
};

pub const CLASS: &str = "DwarpalTrayHost";
const WM_TRAY: u32 = WM_APP + 1;
const ID_OPEN: usize = 1;
const ID_SCAN: usize = 2;
const ID_TOGGLE: usize = 3;
const ID_EXIT: usize = 4;
const ID_PANIC: usize = 5;
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;

static PROXY: OnceLock<Mutex<EventLoopProxy<AppEvent>>> = OnceLock::new();
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static RUNNING: AtomicBool = AtomicBool::new(true);
static OFFLINE: AtomicBool = AtomicBool::new(false);
static CLICK_ROUTE: Mutex<String> = Mutex::new(String::new());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    Protected,
    Off,
    Alert,
}

#[derive(Debug)]
pub struct Tray {
    hwnd: HWND,
    small: [HICON; 3],
    large: [HICON; 3],
    state: TrayState,
    tip: String,
}

fn send(event: AppEvent) {
    if let Some(p) = PROXY.get() {
        if let Ok(p) = p.lock() {
            let _ = p.send_event(event);
        }
    }
}

pub fn set_offline(on: bool) {
    OFFLINE.store(on, Ordering::SeqCst);
}

fn fill(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

fn click_route() -> String {
    CLICK_ROUTE.lock().ok().map(|r| r.clone()).filter(|r| !r.is_empty()).unwrap_or_else(|| "activity".into())
}

fn set_click_route(route: &str) {
    if let Ok(mut r) = CLICK_ROUTE.lock() {
        *r = route.to_string();
    }
}

fn load_icon(id: u16, metric: i32) -> HICON {
    unsafe {
        let size = GetSystemMetrics(metric);
        LoadImageW(
            GetModuleHandleW(std::ptr::null()),
            id as usize as *const u16,
            IMAGE_ICON,
            size,
            size,
            LR_DEFAULTCOLOR,
        ) as HICON
    }
}

fn index(state: TrayState) -> usize {
    match state {
        TrayState::Protected => 0,
        TrayState::Off => 1,
        TrayState::Alert => 2,
    }
}

fn show_menu(hwnd: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let items: [(usize, &str); 4] = [
            (ID_OPEN, t("tray.open")),
            (ID_SCAN, t("tray.quick_scan")),
            (ID_TOGGLE, if RUNNING.load(Ordering::SeqCst) { t("tray.pause") } else { t("tray.resume") }),
            (ID_PANIC, if OFFLINE.load(Ordering::SeqCst) { t("tray.online") } else { t("tray.panic") }),
        ];
        for (id, label) in items {
            let text = wide(label);
            AppendMenuW(menu, MF_STRING, id, text.as_ptr());
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        let exit = wide(t("tray.exit"));
        AppendMenuW(menu, MF_STRING, ID_EXIT, exit.as_ptr());
        SetMenuDefaultItem(menu, ID_OPEN as u32, 0);
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        match cmd as usize {
            ID_OPEN => send(AppEvent::Open(None)),
            ID_SCAN => send(AppEvent::Open(Some("scan/quick".into()))),
            ID_PANIC => send(AppEvent::Open(Some("overview/panic".into()))),
            ID_TOGGLE => send(AppEvent::QuickToggle),
            ID_EXIT => send(AppEvent::Exit),
            _ => {}
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_TRAY {
        match (lparam as u32) & 0xFFFF {
            NIN_SELECT | NIN_KEYSELECT => send(AppEvent::Open(None)),
            WM_CONTEXTMENU => show_menu(hwnd),
            NIN_BALLOONUSERCLICK => send(AppEvent::Open(Some(click_route()))),
            _ => {}
        }
        return 0;
    }
    if msg == WM_DWARPAL_SHOW {
        send(AppEvent::Open(if wparam == 1 { Some("activity".into()) } else { None }));
        return 0;
    }
    let created = TASKBAR_CREATED.load(Ordering::SeqCst);
    if created != 0 && msg == created {
        send(AppEvent::TrayAdd);
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

impl Tray {
    pub fn create(proxy: EventLoopProxy<AppEvent>) -> Result<Self> {
        let _ = PROXY.set(Mutex::new(proxy));
        let class = wide(CLASS);
        let hwnd = unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
            let mut wc: WNDCLASSEXW = std::mem::zeroed();
            wc.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
            wc.lpfnWndProc = Some(wndproc);
            wc.hInstance = instance;
            wc.lpszClassName = class.as_ptr();
            RegisterClassExW(&wc);
            let msg = wide("TaskbarCreated");
            TASKBAR_CREATED.store(RegisterWindowMessageW(msg.as_ptr()), Ordering::SeqCst);
            let title = wide(t("app.name"));
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            bail!("could not create the tray window");
        }
        let tray = Tray {
            hwnd,
            small: [load_icon(1, SM_CXSMICON), load_icon(2, SM_CXSMICON), load_icon(3, SM_CXSMICON)],
            large: [load_icon(1, SM_CXICON), load_icon(2, SM_CXICON), load_icon(3, SM_CXICON)],
            state: TrayState::Protected,
            tip: t("app.name").into(),
        };
        tray.add();
        Ok(tray)
    }

    fn data(&self) -> NOTIFYICONDATAW {
        let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        d.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        d.hWnd = self.hwnd;
        d.uID = 1;
        d
    }

    pub fn add(&self) {
        let mut d = self.data();
        d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        d.uCallbackMessage = WM_TRAY;
        d.hIcon = self.small[index(self.state)];
        fill(&mut d.szTip, &self.tip);
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &d);
            Shell_NotifyIconW(NIM_ADD, &d);
            d.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            Shell_NotifyIconW(NIM_SETVERSION, &d);
        }
    }

    pub fn set(&mut self, state: TrayState, tip: &str) {
        RUNNING.store(state != TrayState::Off, Ordering::SeqCst);
        if state == self.state && tip == self.tip {
            return;
        }
        self.state = state;
        self.tip = tip.to_string();
        let mut d = self.data();
        d.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        d.hIcon = self.small[index(state)];
        fill(&mut d.szTip, tip);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &d);
        }
    }

    pub fn notify(&self, title: &str, body: &str, alert: bool) {
        set_click_route("activity");
        self.balloon(title, body, alert);
    }

    pub fn notify_to(&self, title: &str, body: &str, route: &str) {
        set_click_route(route);
        self.balloon(title, body, false);
    }

    fn balloon(&self, title: &str, body: &str, alert: bool) {
        let mut d = self.data();
        d.uFlags = NIF_INFO;
        fill(&mut d.szInfoTitle, title);
        fill(&mut d.szInfo, body);
        d.dwInfoFlags = NIIF_USER | NIIF_LARGE_ICON | NIIF_RESPECT_QUIET_TIME;
        d.hBalloonIcon = self.large[if alert { 2 } else { 0 }];
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &d);
        }
    }

    pub fn remove(&self) {
        let d = self.data();
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &d);
        }
    }
}
