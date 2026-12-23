use super::detect::{Conn, Proc, Window};
use std::collections::HashSet;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetForegroundWindow, GetSystemMetrics, GetWindowRect, GetWindowTextW,
    GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostMessageW, SM_REMOTECONTROL, SM_REMOTESESSION, WM_CLOSE,
};

const SYSTEM_PROCESS_INFORMATION: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const WTS_CURRENT_SESSION: u32 = u32::MAX;

#[repr(C)]
struct MonitorInfo {
    size: u32,
    monitor: RECT,
    work: RECT,
    flags: u32,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(class: u32, info: *mut c_void, length: u32, returned: *mut u32) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn MonitorFromWindow(hwnd: HWND, flags: u32) -> *mut c_void;
    fn GetMonitorInfoW(monitor: *mut c_void, info: *mut MonitorInfo) -> BOOL;
}

#[link(name = "wtsapi32")]
extern "system" {
    fn WTSDisconnectSession(server: *mut c_void, session: u32, wait: BOOL) -> BOOL;
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap_or_default())).unwrap_or(0)
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    b.get(off..off + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap_or_default())).unwrap_or(0)
}

#[cfg(target_pointer_width = "64")]
fn parse_processes(buf: &[u8]) -> Vec<Proc> {
    const CREATE: usize = 32;
    const USER: usize = 40;
    const KERNEL: usize = 48;
    const NAME_LEN: usize = 56;
    const NAME_PTR: usize = 64;
    const PID: usize = 80;
    const PARENT: usize = 88;
    const SESSION: usize = 100;
    const ENTRY: usize = 256;
    let base = buf.as_ptr() as usize;
    let mut out = Vec::with_capacity(400);
    let mut off = 0usize;
    while off + ENTRY <= buf.len() {
        let e = &buf[off..];
        let len = (u32_at(e, NAME_LEN) & 0xffff) as usize;
        let ptr = u64_at(e, NAME_PTR) as usize;
        let name = if len > 0 && ptr >= base && ptr + len <= base + buf.len() {
            let start = ptr - base;
            let bytes = &buf[start..start + len];
            let units: Vec<u16> = (0..len / 2).map(|i| u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]])).collect();
            String::from_utf16_lossy(&units).to_lowercase()
        } else {
            String::new()
        };
        out.push(Proc {
            pid: u64_at(e, PID) as u32,
            parent: u64_at(e, PARENT) as u32,
            name,
            session: u32_at(e, SESSION),
            cpu: u64_at(e, USER).wrapping_add(u64_at(e, KERNEL)),
            created: u64_at(e, CREATE),
        });
        let next = u32_at(e, 0) as usize;
        if next == 0 {
            break;
        }
        off += next;
    }
    out
}

#[cfg(not(target_pointer_width = "64"))]
fn parse_processes(_buf: &[u8]) -> Vec<Proc> {
    Vec::new()
}

#[derive(Debug, Default)]
pub struct Buffers {
    procs: Vec<u64>,
    tcp: Vec<u64>,
}

pub fn processes(bufs: &mut Buffers) -> Vec<Proc> {
    if bufs.procs.is_empty() {
        bufs.procs = vec![0u64; 512 * 1024 / 8];
    }
    for _ in 0..5 {
        let bytes = bufs.procs.len() * 8;
        let mut needed = 0u32;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                bufs.procs.as_mut_ptr() as *mut c_void,
                bytes as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let want = (needed as usize).max(bytes) + 128 * 1024;
            bufs.procs = vec![0u64; want.div_ceil(8)];
            continue;
        }
        if status < 0 {
            return Vec::new();
        }
        let raw = unsafe { std::slice::from_raw_parts(bufs.procs.as_ptr() as *const u8, bytes) };
        return parse_processes(raw);
    }
    Vec::new()
}

fn port(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

fn table(buf: &mut Vec<u64>, family: u16) -> Option<usize> {
    for _ in 0..4 {
        let mut size = (buf.len() * 8) as u32;
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                family as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        match rc {
            0 => return Some(size as usize),
            122 => *buf = vec![0u64; (size as usize + 4096).div_ceil(8)],
            _ => return None,
        }
    }
    None
}

pub fn connections(bufs: &mut Buffers, pids: &HashSet<u32>) -> Vec<Conn> {
    let mut out = Vec::new();
    if pids.is_empty() {
        return out;
    }
    if bufs.tcp.is_empty() {
        bufs.tcp = vec![0u64; 64 * 1024 / 8];
    }
    if table(&mut bufs.tcp, AF_INET).is_some() {
        let base = bufs.tcp.as_ptr() as *const u8;
        let count = unsafe { *(base as *const u32) } as usize;
        let rows = unsafe { base.add(4) as *const MIB_TCPROW_OWNER_PID };
        for i in 0..count {
            let r = unsafe { std::ptr::read_unaligned(rows.add(i)) };
            if r.dwState as i32 != MIB_TCP_STATE_ESTAB || !pids.contains(&r.dwOwningPid) {
                continue;
            }
            out.push(Conn {
                pid: r.dwOwningPid,
                local_port: port(r.dwLocalPort),
                remote_port: port(r.dwRemotePort),
                remote: IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwRemoteAddr))),
            });
        }
    }
    if table(&mut bufs.tcp, AF_INET6).is_some() {
        let base = bufs.tcp.as_ptr() as *const u8;
        let count = unsafe { *(base as *const u32) } as usize;
        let rows = unsafe { base.add(4) as *const MIB_TCP6ROW_OWNER_PID };
        for i in 0..count {
            let r = unsafe { std::ptr::read_unaligned(rows.add(i)) };
            if r.dwState as i32 != MIB_TCP_STATE_ESTAB || !pids.contains(&r.dwOwningPid) {
                continue;
            }
            out.push(Conn {
                pid: r.dwOwningPid,
                local_port: port(r.dwLocalPort),
                remote_port: port(r.dwRemotePort),
                remote: IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
            });
        }
    }
    out
}

fn wide_text(buf: &[u16], n: i32) -> String {
    String::from_utf16_lossy(&buf[..(n.max(0) as usize).min(buf.len())])
}

pub fn window_pid(hwnd: HWND) -> u32 {
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    pid
}

pub fn window_title(hwnd: HWND) -> String {
    let mut buf = [0u16; 512];
    let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    wide_text(&buf, n)
}

fn cover(hwnd: HWND) -> u8 {
    unsafe {
        let mut r: RECT = std::mem::zeroed();
        if GetWindowRect(hwnd, &mut r) == 0 {
            return 0;
        }
        let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut info = MonitorInfo { size: std::mem::size_of::<MonitorInfo>() as u32, ..std::mem::zeroed() };
        if mon.is_null() || GetMonitorInfoW(mon, &mut info) == 0 {
            return 0;
        }
        let m = info.monitor;
        let ix = (r.right.min(m.right) - r.left.max(m.left)).max(0) as i64;
        let iy = (r.bottom.min(m.bottom) - r.top.max(m.top)).max(0) as i64;
        let area = ((m.right - m.left) as i64 * (m.bottom - m.top) as i64).max(1);
        ((ix * iy * 100) / area).clamp(0, 100) as u8
    }
}

struct Collect<'a> {
    pids: &'a HashSet<u32>,
    out: Vec<Window>,
}

unsafe extern "system" fn collect(hwnd: HWND, lp: LPARAM) -> BOOL {
    let c = unsafe { &mut *(lp as *mut Collect<'_>) };
    if unsafe { IsWindowVisible(hwnd) } == 0 {
        return 1;
    }
    let pid = window_pid(hwnd);
    if !c.pids.contains(&pid) {
        return 1;
    }
    let mut class = [0u16; 128];
    let n = unsafe { GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32) };
    c.out.push(Window {
        hwnd: hwnd as isize,
        pid,
        class: wide_text(&class, n).to_lowercase(),
        title: window_title(hwnd).to_lowercase(),
        minimized: unsafe { IsIconic(hwnd) } != 0,
        cover: cover(hwnd),
    });
    if c.out.len() > 64 {
        return 0;
    }
    1
}

pub fn windows(pids: &HashSet<u32>) -> Vec<Window> {
    if pids.is_empty() {
        return Vec::new();
    }
    let mut c = Collect { pids, out: Vec::new() };
    unsafe { EnumWindows(Some(collect), &mut c as *mut Collect<'_> as LPARAM) };
    c.out
}

pub fn remote_session() -> (bool, bool) {
    unsafe { (GetSystemMetrics(SM_REMOTESESSION) != 0, GetSystemMetrics(SM_REMOTECONTROL) != 0) }
}

pub fn foreground() -> Option<(u32, String)> {
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_null() {
        return None;
    }
    let pid = window_pid(hwnd);
    (pid != 0).then(|| (pid, window_title(hwnd)))
}

pub fn close(hwnd: isize) -> bool {
    unsafe { PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0) != 0 }
}

pub fn disconnect_rdp() -> bool {
    unsafe { WTSDisconnectSession(std::ptr::null_mut(), WTS_CURRENT_SESSION, 0) != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_snapshot_matches_toolhelp() {
        let mut bufs = Buffers::default();
        let procs = processes(&mut bufs);
        assert!(procs.len() > 10, "{}", procs.len());
        let me = procs.iter().find(|p| p.pid == std::process::id()).expect("own process listed");
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().to_lowercase();
        assert_eq!(me.name, name);
        assert!(me.cpu > 0 || me.created > 0);
        assert!(procs.iter().any(|p| p.name == "explorer.exe" || p.name == "csrss.exe"));
        let names = crate::platform::perf::running_process_names();
        let ours: HashSet<String> = procs.iter().map(|p| p.name.clone()).collect();
        let overlap = names.iter().filter(|n| ours.contains(*n)).count();
        assert!(overlap * 10 >= names.len() * 9, "{overlap} of {}", names.len());
    }

    #[test]
    fn tcp_table_reads_without_admin() {
        let mut bufs = Buffers::default();
        let all: HashSet<u32> = processes(&mut bufs).iter().map(|p| p.pid).collect();
        let conns = connections(&mut bufs, &all);
        for c in &conns {
            assert!(all.contains(&c.pid));
        }
        let none = connections(&mut bufs, &HashSet::new());
        assert!(none.is_empty());
    }
}
