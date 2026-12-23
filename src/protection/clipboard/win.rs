use super::tracker::Owner;
use std::ffi::c_void;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;
use std::thread;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, GlobalFree, BOOL, HANDLE, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, EnumWindows, GetForegroundWindow, GetMessageW,
    GetWindowThreadProcessId, IsWindowVisible, TranslateMessage, HWND_MESSAGE, MSG, WM_CLIPBOARDUPDATE,
};

const CF_UNICODETEXT: u32 = 13;

#[repr(C)]
struct WndClassW {
    style: u32,
    wnd_proc: Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>,
    cls_extra: i32,
    wnd_extra: i32,
    instance: *mut c_void,
    icon: *mut c_void,
    cursor: *mut c_void,
    background: *mut c_void,
    menu_name: *const u16,
    class_name: *const u16,
}

#[repr(C)]
struct LastInputInfo {
    cb_size: u32,
    time: u32,
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassW(class: *const WndClassW) -> u16;
    fn AddClipboardFormatListener(hwnd: HWND) -> BOOL;
    fn GetClipboardOwner() -> HWND;
    fn GetClipboardSequenceNumber() -> u32;
    fn OpenClipboard(hwnd: HWND) -> BOOL;
    fn CloseClipboard() -> BOOL;
    fn EmptyClipboard() -> BOOL;
    fn GetClipboardData(format: u32) -> HANDLE;
    fn SetClipboardData(format: u32, mem: HANDLE) -> HANDLE;
    fn IsClipboardFormatAvailable(format: u32) -> BOOL;
    fn GetLastInputInfo(info: *mut LastInputInfo) -> BOOL;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub type Handler = fn();

thread_local! {
    static HANDLER: std::cell::Cell<Option<Handler>> = const { std::cell::Cell::new(None) };
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_CLIPBOARDUPDATE {
        if let Some(h) = HANDLER.with(|c| c.get()) {
            h();
        }
        return 0;
    }
    unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
}

pub fn listen(handler: Handler) -> anyhow::Result<HWND> {
    HANDLER.with(|c| c.set(Some(handler)));
    let class = wide("DwarpalClipboardGuard");
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        let wc = WndClassW {
            style: 0,
            wnd_proc: Some(wndproc),
            cls_extra: 0,
            wnd_extra: 0,
            instance,
            icon: ptr::null_mut(),
            cursor: ptr::null_mut(),
            background: ptr::null_mut(),
            menu_name: ptr::null(),
            class_name: class.as_ptr(),
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        anyhow::ensure!(!hwnd.is_null(), "could not create the clipboard listener window");
        anyhow::ensure!(AddClipboardFormatListener(hwnd) != 0, "could not register a clipboard listener");
        Ok(hwnd)
    }
}

pub fn pump() {
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    while unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

pub fn sequence() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

pub fn owner_pid() -> Option<u32> {
    window_pid(unsafe { GetClipboardOwner() })
}

pub fn foreground_pid() -> Option<u32> {
    window_pid(unsafe { GetForegroundWindow() })
}

fn window_pid(hwnd: HWND) -> Option<u32> {
    if hwnd.is_null() {
        return None;
    }
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    (pid != 0).then_some(pid)
}

pub fn input_age_ms() -> Option<u64> {
    let mut info = LastInputInfo { cb_size: std::mem::size_of::<LastInputInfo>() as u32, time: 0 };
    if unsafe { GetLastInputInfo(&mut info) } == 0 {
        return None;
    }
    Some(unsafe { GetTickCount() }.wrapping_sub(info.time) as u64)
}

pub fn image_path(pid: u32) -> Option<PathBuf> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(handle);
        ok.then(|| std::ffi::OsString::from_wide(&buf[..len as usize]).into())
    }
}

unsafe extern "system" fn find_visible(hwnd: HWND, lp: LPARAM) -> BOOL {
    let probe = unsafe { &mut *(lp as *mut (u32, bool)) };
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == probe.0 && unsafe { IsWindowVisible(hwnd) } != 0 {
        probe.1 = true;
        return 0;
    }
    1
}

pub fn has_visible_window(pid: u32) -> bool {
    let mut probe: (u32, bool) = (pid, false);
    unsafe { EnumWindows(Some(find_visible), &mut probe as *mut (u32, bool) as LPARAM) };
    probe.1
}

pub fn owner(pid: u32) -> Owner {
    Owner { pid, exe: image_path(pid), visible_window: has_visible_window(pid) }
}

fn open(hwnd: HWND) -> bool {
    for _ in 0..10 {
        if unsafe { OpenClipboard(hwnd) } != 0 {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    false
}

pub enum Text {
    Short(String),
    Long,
    None,
}

pub fn read_text(hwnd: HWND, max_chars: usize) -> Text {
    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 || !open(hwnd) {
        return Text::None;
    }
    let out = unsafe {
        let h = GetClipboardData(CF_UNICODETEXT);
        if h.is_null() {
            Text::None
        } else {
            let size_units = GlobalSize(h) / 2;
            let p = GlobalLock(h) as *const u16;
            if p.is_null() {
                Text::None
            } else {
                let limit = size_units.min(max_chars * 2 + 2);
                let units = std::slice::from_raw_parts(p, limit);
                let text = match units.iter().position(|&u| u == 0) {
                    Some(end) => {
                        let s = String::from_utf16_lossy(&units[..end]);
                        if s.chars().count() > max_chars {
                            Text::Long
                        } else {
                            Text::Short(s)
                        }
                    }
                    None => Text::Long,
                };
                GlobalUnlock(h);
                text
            }
        }
    };
    unsafe { CloseClipboard() };
    out
}

pub fn write_text(hwnd: HWND, text: &str) -> bool {
    let units: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    if !open(hwnd) {
        return false;
    }
    let ok = unsafe {
        EmptyClipboard();
        let mem = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2);
        if mem.is_null() {
            false
        } else {
            let p = GlobalLock(mem) as *mut u16;
            if p.is_null() {
                GlobalFree(mem);
                false
            } else {
                ptr::copy_nonoverlapping(units.as_ptr(), p, units.len());
                GlobalUnlock(mem);
                if SetClipboardData(CF_UNICODETEXT, mem).is_null() {
                    GlobalFree(mem);
                    false
                } else {
                    true
                }
            }
        }
    };
    unsafe { CloseClipboard() };
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noop() {}

    #[test]
    fn listener_window_registers_and_process_info_resolves() {
        let hwnd = listen(noop).expect("listener");
        assert!(!hwnd.is_null());
        let me = owner(std::process::id());
        assert!(me.exe.is_some_and(|p| p.is_file()));
        assert!(input_age_ms().is_some());
        let _ = sequence();
    }
}
