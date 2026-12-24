use super::commands::{save_config, str_arg};
use super::Shared;
use anyhow::{bail, Result};
use dwarpal::config::Home;
use dwarpal::protection::remote::{self, tools, Disconnect, Prompt};
use dwarpal_ui::text::{t, tf};
use dwarpal_ui::win::wide;
use serde_json::{json, Value};
use std::ffi::c_void;
use std::sync::{Arc, Mutex};
use std::thread;
use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, SetForegroundWindow, SetWindowPos, HWND_TOPMOST, IDNO, IDYES, MB_ICONWARNING, MB_SETFOREGROUND,
    MB_TOPMOST, MB_YESNOCANCEL, SWP_NOMOVE, SWP_NOSIZE,
};

const ID_DISCONNECT: i32 = 1001;
const ID_TRUST: i32 = 1002;
const TDF_ALLOW_DIALOG_CANCELLATION: i32 = 0x0008;
const TDCBF_CLOSE_BUTTON: i32 = 0x0020;
const TDN_CREATED: u32 = 0;
const TD_WARNING_ICON: usize = 0xFFFF;
const TD_ERROR_ICON: usize = 0xFFFE;
const TD_INFORMATION_ICON: usize = 0xFFFD;

static OPEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[repr(C, packed(1))]
struct TdButton {
    id: i32,
    text: *const u16,
}

type TdCallback = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM, isize) -> i32;

#[repr(C, packed(1))]
struct TdConfig {
    size: u32,
    parent: HWND,
    instance: *mut c_void,
    flags: i32,
    common: i32,
    window_title: *const u16,
    main_icon: *const u16,
    main_instruction: *const u16,
    content: *const u16,
    buttons_len: u32,
    buttons: *const TdButton,
    default_button: i32,
    radios_len: u32,
    radios: *const TdButton,
    default_radio: i32,
    verification: *const u16,
    expanded: *const u16,
    expanded_label: *const u16,
    collapsed_label: *const u16,
    footer_icon: *const u16,
    footer: *const u16,
    callback: Option<TdCallback>,
    callback_data: isize,
    width: u32,
}

type TaskDialogIndirect = unsafe extern "system" fn(*const TdConfig, *mut i32, *mut i32, *mut i32) -> i32;

unsafe extern "system" fn on_event(hwnd: HWND, msg: u32, _w: WPARAM, _l: LPARAM, _data: isize) -> i32 {
    if msg == TDN_CREATED {
        unsafe {
            SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
            SetForegroundWindow(hwnd);
        }
    }
    0
}

fn task_dialog() -> Option<TaskDialogIndirect> {
    let name = wide("comctl32.dll");
    unsafe {
        let lib = LoadLibraryW(name.as_ptr());
        if lib.is_null() {
            return None;
        }
        let f = GetProcAddress(lib, c"TaskDialogIndirect".as_ptr() as *const u8)?;
        Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, TaskDialogIndirect>(f))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Choice {
    Disconnect,
    Trust,
    Close,
}

struct Dialog {
    icon: usize,
    head: String,
    body: String,
    footer: Option<String>,
    buttons: Vec<(i32, String)>,
}

fn show(d: &Dialog) -> Option<i32> {
    let f = task_dialog()?;
    let title = wide(t("remote.title"));
    let head = wide(&d.head);
    let body = wide(&d.body);
    let footer = d.footer.as_deref().map(wide);
    let labels: Vec<Vec<u16>> = d.buttons.iter().map(|(_, s)| wide(s)).collect();
    let buttons: Vec<TdButton> =
        d.buttons.iter().zip(&labels).map(|((id, _), l)| TdButton { id: *id, text: l.as_ptr() }).collect();
    let cfg = TdConfig {
        size: std::mem::size_of::<TdConfig>() as u32,
        parent: std::ptr::null_mut(),
        instance: std::ptr::null_mut(),
        flags: TDF_ALLOW_DIALOG_CANCELLATION,
        common: TDCBF_CLOSE_BUTTON,
        window_title: title.as_ptr(),
        main_icon: d.icon as *const u16,
        main_instruction: head.as_ptr(),
        content: body.as_ptr(),
        buttons_len: buttons.len() as u32,
        buttons: if buttons.is_empty() { std::ptr::null() } else { buttons.as_ptr() },
        default_button: buttons.first().map(|b| b.id).unwrap_or(0),
        radios_len: 0,
        radios: std::ptr::null(),
        default_radio: 0,
        verification: std::ptr::null(),
        expanded: std::ptr::null(),
        expanded_label: std::ptr::null(),
        collapsed_label: std::ptr::null(),
        footer_icon: std::ptr::null(),
        footer: footer.as_ref().map(|f| f.as_ptr()).unwrap_or(std::ptr::null()),
        callback: Some(on_event),
        callback_data: 0,
        width: 0,
    };
    let mut pressed = 0i32;
    let hr = unsafe { f(&cfg, &mut pressed, std::ptr::null_mut(), std::ptr::null_mut()) };
    (hr >= 0).then_some(pressed)
}

fn fallback(text: &str) -> Choice {
    let text = wide(text);
    let title = wide(t("remote.title"));
    let rc = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNOCANCEL | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };
    match rc {
        IDYES => Choice::Disconnect,
        IDNO => Choice::Trust,
        _ => Choice::Close,
    }
}

fn dialog_for(p: &Prompt) -> Dialog {
    let tool = [("tool", p.name.as_str())];
    let hours = p.trust_hours.to_string();
    let mut buttons = vec![(ID_DISCONNECT, tf("remote.disconnect", &tool))];
    let mut footer = None;
    if !p.trusted {
        buttons.push((ID_TRUST, t("remote.trust").to_string()));
        footer = Some(tf("remote.trust.footer", &[("tool", p.name.as_str()), ("hours", hours.as_str())]));
    }
    let (icon, head) = match p.site {
        Some(_) => (TD_ERROR_ICON, t("remote.bank.head")),
        None => (TD_WARNING_ICON, t("remote.session.head")),
    };
    Dialog { icon, head: head.to_string(), body: p.detail.clone(), footer, buttons }
}

fn ask(p: &Prompt, locked: bool) -> Choice {
    let mut d = dialog_for(p);
    if locked && d.footer.take().is_some() {
        d.buttons.retain(|(id, _)| *id != ID_TRUST);
        d.footer = Some(t("remote.trust.locked").to_string());
    }
    match show(&d) {
        Some(ID_DISCONNECT) => Choice::Disconnect,
        Some(ID_TRUST) => Choice::Trust,
        Some(_) => Choice::Close,
        None => {
            let mut text = format!("{}\n\n{}", d.head, d.body);
            text.push_str("\n\n");
            text.push_str(&tf("remote.fallback", &[("tool", p.name.as_str())]));
            fallback(&text)
        }
    }
}

fn manual_help(name: &str) {
    let d = Dialog {
        icon: TD_INFORMATION_ICON,
        head: tf("remote.manual", &[("tool", name)]),
        body: tf("remote.manual.body", &[("tool", name)]),
        footer: None,
        buttons: vec![],
    };
    if show(&d).is_none() {
        let text = wide(&format!("{}\n\n{}", d.head, d.body));
        let title = wide(t("remote.title"));
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_TOPMOST | MB_SETFOREGROUND) };
    }
}

fn prompt_key(p: &Prompt) -> String {
    format!("{}|{}", p.tool, p.site.as_deref().unwrap_or(""))
}

fn prompt(home: &Home, p: Prompt) {
    let key = prompt_key(&p);
    match OPEN.lock() {
        Ok(mut open) if !open.contains(&key) => open.push(key.clone()),
        _ => return,
    }
    let home = home.clone();
    let spawned = thread::Builder::new().name("dwarpal-remote-prompt".into()).spawn(move || {
        match ask(&p, dwarpal::protection::lock::applies(&home)) {
            Choice::Disconnect => {
                if remote::disconnect(&p.tool) == Disconnect::Manual {
                    manual_help(&p.name);
                }
            }
            Choice::Trust => {
                if let Err(e) = remote::trust(&home, &p.tool, p.trust_hours) {
                    log::warn!("remote: could not trust {}: {e:#}", p.name);
                }
            }
            Choice::Close => {}
        }
        if let Ok(mut open) = OPEN.lock() {
            open.retain(|k| *k != key);
        }
    });
    if let Err(e) = spawned {
        log::warn!("remote: could not show the warning: {e}");
    }
}

pub fn guard(home: Home) {
    remote::set_prompt(prompt);
    remote::guard(home);
}

fn tool_arg(args: &Value) -> Result<&'static str> {
    let raw = str_arg(args, "tool")?;
    match tools::canonical(raw) {
        Some((id, _)) => Ok(id),
        None => bail!("{}", t("remote.unknown")),
    }
}

pub fn handle(shared: &Arc<Shared>, cmd: &str, args: &Value) -> Result<Value> {
    let home = &shared.home;
    match cmd {
        "remote.status" => {
            let cfg = home.load_config()?.remote;
            let mut v = serde_json::to_value(remote::report(home)?)?;
            v["trust_hours"] = json!(cfg.trust_hours);
            Ok(v)
        }
        "remote.trust" => {
            super::lock::confirm(shared)?;
            let cfg = home.load_config()?.remote;
            let hours = args["hours"].as_u64().unwrap_or(cfg.trust_hours);
            Ok(serde_json::to_value(remote::trust(home, tool_arg(args)?, hours)?)?)
        }
        "remote.forget" => {
            let tool = tool_arg(args)?;
            let mine = remote::forget_trust(home, tool)?;
            let mut cfg = home.load_config()?;
            let mut scratch = remote::TrustFile::default();
            let (_, in_settings) = remote::forget_entry(&mut scratch, &mut cfg.remote, tool);
            if in_settings {
                save_config(shared, &cfg)?;
            }
            Ok(json!(mine || in_settings))
        }
        "remote.disconnect" => {
            let tool = tool_arg(args)?;
            Ok(json!(match remote::disconnect(tool) {
                Disconnect::Closed(_) | Disconnect::Rdp => "closed",
                Disconnect::Manual => {
                    let name = tools::display_name(tool);
                    thread::spawn(move || manual_help(&name));
                    "manual"
                }
            }))
        }
        _ => bail!("unknown command `{cmd}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(site: Option<&str>, trusted: bool) -> Prompt {
        Prompt {
            tool: "anydesk".into(),
            name: "AnyDesk".into(),
            site: site.map(str::to_string),
            detail: "detail".into(),
            trusted,
            trust_hours: 8,
        }
    }

    #[test]
    fn dialogs_offer_disconnect_and_trust() {
        let d = dialog_for(&p(None, false));
        assert_eq!(d.icon, TD_WARNING_ICON);
        assert_eq!(d.buttons[0], (ID_DISCONNECT, "Disconnect AnyDesk".to_string()));
        assert_eq!(d.buttons[1].0, ID_TRUST);
        assert!(d.footer.unwrap().contains("8 hours"));
        let bank = dialog_for(&p(Some("SBI"), true));
        assert_eq!(bank.icon, TD_ERROR_ICON);
        assert_eq!(bank.buttons.len(), 1);
        assert!(bank.footer.is_none());
        assert_ne!(prompt_key(&p(None, false)), prompt_key(&p(Some("SBI"), false)));
    }

    #[test]
    fn task_dialog_layout_matches_windows() {
        assert_eq!(std::mem::size_of::<TdButton>(), 12);
        assert_eq!(std::mem::size_of::<TdConfig>(), 160);
    }
}
