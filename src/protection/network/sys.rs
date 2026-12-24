use super::judge::{self, Mac, Security};
use super::{Category, Facts, Link, Wifi};
use crate::platform::{service, winreg};
use crate::protection::persistence::reg;
use anyhow::{bail, Result};
use std::ffi::{c_void, CStr};
use std::net::{IpAddr, Ipv4Addr};
use std::ptr;
use std::sync::OnceLock;
use std::time::Duration;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_SUCCESS, HANDLE, HMODULE, WAIT_FAILED, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, FreeMibTable, GetIpForwardTable2, GetIpNetTable2, NotifyIpInterfaceChange,
    NotifyUnicastIpAddressChange, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_IPNET_ROW2,
    MIB_IPNET_TABLE2, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::WiFi::{
    wlan_interface_state_connected, wlan_intf_opcode_current_connection, WLAN_CONNECTION_ATTRIBUTES,
    WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST,
};
use windows_sys::Win32::Networking::WinSock::{
    NetworkConnectivityLevelHintConstrainedInternetAccess, AF_INET, AF_UNSPEC, NL_NETWORK_CONNECTIVITY_HINT,
    SOCKADDR_INET,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegNotifyChangeKeyValue, HKEY, KEY_NOTIFY, KEY_READ, REG_NOTIFY_CHANGE_LAST_SET,
    REG_NOTIFY_CHANGE_NAME,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects};

const TCPIP: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
const TCPIP6: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";
const CONSENT: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
const CONSENT_BUILD: u32 = 25_900;
const MAX_LINKS: usize = 3;
const MAX_ROWS: usize = 4096;
const MAX_SEEN: usize = 512;
const MAX_WLAN: usize = 16;
const MAX_CONNECTIONS: usize = 32;

fn guid_text(g: &GUID) -> String {
    let d = g.data4;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

fn system_library(name: &str) -> Option<HMODULE> {
    let module = unsafe { LoadLibraryExW(winreg::wide(name).as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    (!module.is_null()).then_some(module)
}

fn symbol(module: HMODULE, name: &CStr) -> Option<unsafe extern "system" fn() -> isize> {
    unsafe { GetProcAddress(module, name.as_ptr() as *const u8) }
}

type AnyFn = unsafe extern "system" fn() -> isize;
type OpenFn = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
type CloseFn = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;
type EnumFn = unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WLAN_INTERFACE_INFO_LIST) -> u32;
type QueryFn =
    unsafe extern "system" fn(HANDLE, *const GUID, i32, *const c_void, *mut u32, *mut *mut c_void, *mut i32) -> u32;
type FreeFn = unsafe extern "system" fn(*const c_void);
type HintFn = unsafe extern "system" fn(*mut NL_NETWORK_CONNECTIVITY_HINT) -> u32;

#[derive(Debug, Clone, Copy)]
struct WlanApi {
    open: OpenFn,
    close: CloseFn,
    list: EnumFn,
    query: QueryFn,
    free: FreeFn,
}

impl WlanApi {
    fn load() -> Option<Self> {
        let module = system_library("wlanapi.dll")?;
        let open = symbol(module, c"WlanOpenHandle")?;
        let close = symbol(module, c"WlanCloseHandle")?;
        let list = symbol(module, c"WlanEnumInterfaces")?;
        let query = symbol(module, c"WlanQueryInterface")?;
        let free = symbol(module, c"WlanFreeMemory")?;
        Some(unsafe {
            Self {
                open: std::mem::transmute::<AnyFn, OpenFn>(open),
                close: std::mem::transmute::<AnyFn, CloseFn>(close),
                list: std::mem::transmute::<AnyFn, EnumFn>(list),
                query: std::mem::transmute::<AnyFn, QueryFn>(query),
                free: std::mem::transmute::<AnyFn, FreeFn>(free),
            }
        })
    }

    fn get() -> Option<Self> {
        static API: OnceLock<Option<WlanApi>> = OnceLock::new();
        *API.get_or_init(Self::load)
    }
}

struct WlanSession {
    api: WlanApi,
    handle: HANDLE,
}

impl Drop for WlanSession {
    fn drop(&mut self) {
        unsafe { (self.api.close)(self.handle, ptr::null()) };
    }
}

fn allowed(path: &str) -> bool {
    reg::open(path, KEY_READ)
        .and_then(|k| k.value("Value"))
        .is_some_and(|v| v.text().is_some_and(|t| t.eq_ignore_ascii_case("Allow")))
}

fn build_number() -> u32 {
    reg::open(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", KEY_READ)
        .and_then(|k| k.value("CurrentBuildNumber"))
        .and_then(|v| v.text().and_then(|t| t.trim().parse().ok()))
        .unwrap_or(0)
}

fn may_ask() -> bool {
    if build_number() < CONSENT_BUILD {
        return true;
    }
    let machine = allowed(&format!(r"HKLM\{CONSENT}"));
    if service::in_service_mode() {
        return machine;
    }
    machine && allowed(&format!(r"HKCU\{CONSENT}")) && allowed(&format!(r"HKCU\{CONSENT}\NonPackaged"))
}

struct Radio {
    guid: String,
    wifi: Wifi,
    ssid: Option<Vec<u8>>,
}

fn unavailable(why: String) -> (Wifi, Option<Vec<u8>>) {
    (Wifi::Unavailable { why }, None)
}

impl WlanSession {
    fn open() -> Option<Self> {
        let api = WlanApi::get()?;
        let mut version = 0u32;
        let mut handle: HANDLE = ptr::null_mut();
        let rc = unsafe { (api.open)(2, ptr::null(), &mut version, &mut handle) };
        (rc == ERROR_SUCCESS).then(|| Self { api, handle })
    }

    fn interfaces(&self) -> Vec<WLAN_INTERFACE_INFO> {
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
        let rc = unsafe { (self.api.list)(self.handle, ptr::null(), &mut list) };
        if rc != ERROR_SUCCESS || list.is_null() {
            return vec![];
        }
        unsafe {
            let count = ((*list).dwNumberOfItems as usize).min(MAX_WLAN);
            let first = ptr::addr_of!((*list).InterfaceInfo) as *const WLAN_INTERFACE_INFO;
            let out = (0..count).map(|i| ptr::read_unaligned(first.add(i))).collect();
            (self.api.free)(list as *const c_void);
            out
        }
    }

    fn connection(&self, guid: &GUID) -> (Wifi, Option<Vec<u8>>) {
        let mut size = 0u32;
        let mut kind = 0i32;
        let mut data: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            (self.api.query)(
                self.handle,
                guid,
                wlan_intf_opcode_current_connection,
                ptr::null(),
                &mut size,
                &mut data,
                &mut kind,
            )
        };
        if rc == ERROR_ACCESS_DENIED {
            return (Wifi::Denied, None);
        }
        if rc != ERROR_SUCCESS || data.is_null() {
            return unavailable(format!("code {rc}"));
        }
        let found = (size as usize >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>())
            .then(|| unsafe { ptr::read_unaligned(data as *const WLAN_CONNECTION_ATTRIBUTES) });
        unsafe { (self.api.free)(data) };
        let Some(c) = found else { return unavailable("an incomplete answer".into()) };
        let sec = c.wlanSecurityAttributes;
        let (security, enterprise) = judge::security_of(sec.dot11AuthAlgorithm, sec.dot11CipherAlgorithm);
        let company = enterprise || sec.bOneXEnabled != 0;
        let name = c.wlanAssociationAttributes.dot11Ssid;
        let len = (name.uSSIDLength as usize).min(name.ucSSID.len());
        let private = !company && !security.shared_by_anyone() && security != Security::Unknown;
        let ssid = (private && len > 0).then(|| name.ucSSID[..len].to_vec());
        (Wifi::Connected { security, company }, ssid)
    }
}

fn radios() -> Vec<Radio> {
    let Some(session) = WlanSession::open() else { return vec![] };
    let list = session.interfaces();
    if list.is_empty() {
        return vec![];
    }
    let ask = may_ask();
    list.iter()
        .map(|i| {
            let (wifi, ssid) = if i.isState != wlan_interface_state_connected {
                unavailable("not connected".into())
            } else if ask {
                session.connection(&i.InterfaceGuid)
            } else {
                (Wifi::Denied, None)
            };
            Radio { guid: guid_text(&i.InterfaceGuid), wifi, ssid }
        })
        .collect()
}

const LIST_MANAGER: GUID = GUID::from_u128(0xdcb00c01_570f_4a9b_8d69_199fdba5723b);
const ILIST_MANAGER: GUID = GUID::from_u128(0xdcb00000_570f_4a9b_8d69_199fdba5723b);
const RELEASE: usize = 2;
const MANAGER_CONNECTIONS: usize = 9;
const ENUM_NEXT: usize = 8;
const CONNECTION_NETWORK: usize = 7;
const CONNECTION_ADAPTER: usize = 12;
const NETWORK_ID: usize = 11;
const NETWORK_CATEGORY: usize = 18;

struct Object(*mut c_void);

impl Object {
    unsafe fn method<F: Copy>(&self, slot: usize) -> F {
        unsafe {
            let table = *(self.0 as *const *const *const c_void);
            let entry = table.add(slot);
            std::mem::transmute_copy::<*const c_void, F>(&*entry)
        }
    }

    fn object(&self, slot: usize) -> Option<Object> {
        type Get = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
        let mut out: *mut c_void = ptr::null_mut();
        let hr = unsafe { self.method::<Get>(slot)(self.0, &mut out) };
        (hr >= 0 && !out.is_null()).then(|| Object(out))
    }

    fn guid(&self, slot: usize) -> Option<GUID> {
        type Get = unsafe extern "system" fn(*mut c_void, *mut GUID) -> i32;
        let mut out = GUID::from_u128(0);
        let hr = unsafe { self.method::<Get>(slot)(self.0, &mut out) };
        (hr >= 0).then_some(out)
    }

    fn number(&self, slot: usize) -> Option<i32> {
        type Get = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
        let mut out = 0i32;
        let hr = unsafe { self.method::<Get>(slot)(self.0, &mut out) };
        (hr >= 0).then_some(out)
    }

    fn next(&self) -> Option<Object> {
        type Next = unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> i32;
        let mut out: *mut c_void = ptr::null_mut();
        let mut got = 0u32;
        let hr = unsafe { self.method::<Next>(ENUM_NEXT)(self.0, 1, &mut out, &mut got) };
        (hr >= 0 && got == 1 && !out.is_null()).then(|| Object(out))
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        type Release = unsafe extern "system" fn(*mut c_void) -> u32;
        unsafe { self.method::<Release>(RELEASE)(self.0) };
    }
}

struct Apartment(bool);

impl Apartment {
    fn enter() -> Self {
        Self(unsafe { CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32) } >= 0)
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

struct Named {
    adapter: String,
    network: String,
    category: Option<Category>,
}

fn named_networks() -> Vec<Named> {
    let _apartment = Apartment::enter();
    let mut raw: *mut c_void = ptr::null_mut();
    let hr = unsafe { CoCreateInstance(&LIST_MANAGER, ptr::null_mut(), CLSCTX_ALL, &ILIST_MANAGER, &mut raw) };
    if hr < 0 || raw.is_null() {
        return vec![];
    }
    let manager = Object(raw);
    let Some(connections) = manager.object(MANAGER_CONNECTIONS) else { return vec![] };
    let mut out = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let Some(connection) = connections.next() else { break };
        let Some(adapter) = connection.guid(CONNECTION_ADAPTER) else { continue };
        let Some(network) = connection.object(CONNECTION_NETWORK) else { continue };
        let Some(id) = network.guid(NETWORK_ID) else { continue };
        let category = match network.number(NETWORK_CATEGORY) {
            Some(0) => Some(Category::Public),
            Some(1) => Some(Category::Private),
            Some(2) => Some(Category::Company),
            _ => None,
        };
        out.push(Named { adapter: guid_text(&adapter), network: guid_text(&id), category });
    }
    out
}

fn ipv4(a: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe { (a.si_family == AF_INET).then(|| IpAddr::V4(Ipv4Addr::from(a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))) }
}

fn gateways(index: u32) -> Vec<IpAddr> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != ERROR_SUCCESS || table.is_null() {
        return vec![];
    }
    let mut out: Vec<(u32, IpAddr)> = Vec::new();
    unsafe {
        let count = ((*table).NumEntries as usize).min(MAX_ROWS);
        let first = ptr::addr_of!((*table).Table) as *const MIB_IPFORWARD_ROW2;
        for i in 0..count {
            let row = &*first.add(i);
            if row.InterfaceIndex != index || row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let hop = ipv4(&row.NextHop).filter(|ip| !ip.is_unspecified());
            if let Some(ip) = hop.filter(|ip| !out.iter().any(|(_, o)| o == ip)) {
                out.push((row.Metric, ip));
            }
        }
        FreeMibTable(table as *const c_void);
    }
    out.sort_by_key(|(metric, _)| *metric);
    out.truncate(4);
    out.into_iter().map(|(_, ip)| ip).collect()
}

fn seen(index: u32) -> Vec<(IpAddr, Mac)> {
    let mut table: *mut MIB_IPNET_TABLE2 = ptr::null_mut();
    if unsafe { GetIpNetTable2(AF_INET, &mut table) } != ERROR_SUCCESS || table.is_null() {
        return vec![];
    }
    let mut out = Vec::new();
    unsafe {
        let count = ((*table).NumEntries as usize).min(MAX_ROWS);
        let first = ptr::addr_of!((*table).Table) as *const MIB_IPNET_ROW2;
        for i in 0..count {
            let row = &*first.add(i);
            if row.InterfaceIndex != index || row.PhysicalAddressLength != 6 || row.State <= 1 {
                continue;
            }
            let mut mac: Mac = [0; 6];
            mac.copy_from_slice(&row.PhysicalAddress[..6]);
            if let Some(ip) = ipv4(&row.Address).filter(|_| judge::usable(&mac) && out.len() < MAX_SEEN) {
                out.push((ip, mac));
            }
        }
        FreeMibTable(table as *const c_void);
    }
    out
}

fn text_of(values: &[(String, String)], name: &str) -> String {
    values.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()).unwrap_or_default()
}

fn set_here(values: &[(String, String)]) -> bool {
    !text_of(values, "NameServer").is_empty() || !text_of(values, "ProfileNameServer").is_empty()
}

fn automatic_v6(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v) if v.segments()[0] & 0xFFC0 != 0xFEC0)
}

fn needs_sign_in() -> bool {
    let Some(hint) = system_library("iphlpapi.dll").and_then(|m| symbol(m, c"GetNetworkConnectivityHint")) else {
        return false;
    };
    let mut out: NL_NETWORK_CONNECTIVITY_HINT = unsafe { std::mem::zeroed() };
    let rc = unsafe { std::mem::transmute::<AnyFn, HintFn>(hint)(&mut out) };
    rc == ERROR_SUCCESS && out.ConnectivityLevel == NetworkConnectivityLevelHintConstrainedInternetAccess
}

pub fn facts() -> Facts {
    let adapters: Vec<_> = crate::dns::adapters().into_iter().filter(|a| a.is_internet()).take(MAX_LINKS).collect();
    if adapters.is_empty() {
        return Facts::default();
    }
    let radios = radios();
    let named = named_networks();
    let links = adapters
        .into_iter()
        .map(|a| {
            let v4 = winreg::string_values(&format!(r"{TCPIP}\{}", a.guid));
            let v6 = winreg::string_values(&format!(r"{TCPIP6}\{}", a.guid));
            let mut router_dns = judge::parse_servers(&text_of(&v4, "DhcpNameServer"));
            if !set_here(&v6) {
                for ip in a.dns.iter().filter(|ip| automatic_v6(ip)).take(4) {
                    if !router_dns.contains(ip) {
                        router_dns.push(*ip);
                    }
                }
            }
            let radio = radios.iter().find(|r| r.guid.eq_ignore_ascii_case(&a.guid));
            let known = named.iter().find(|n| n.adapter.eq_ignore_ascii_case(&a.guid));
            let mut names = Vec::new();
            if let Some(n) = known {
                names.push(format!("windows:{}", n.network).into_bytes());
            }
            if let Some(ssid) = radio.and_then(|r| r.ssid.as_ref()) {
                let mut name = b"wifi:".to_vec();
                name.extend_from_slice(ssid);
                names.push(name);
            }
            Link {
                adapter: a.name,
                wifi: radio.map(|r| r.wifi.clone()).unwrap_or_default(),
                names,
                category: known.and_then(|n| n.category),
                gateways: gateways(a.if_index),
                seen: seen(a.if_index),
                router_dns,
                manual_dns: set_here(&v4) || set_here(&v6),
            }
        })
        .collect();
    Facts { links, sign_in: needs_sign_in() }
}

unsafe extern "system" fn on_interface(
    event: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    unsafe { SetEvent(event as HANDLE) };
}

unsafe extern "system" fn on_address(
    event: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    unsafe { SetEvent(event as HANDLE) };
}

#[derive(Debug)]
pub struct Changes {
    events: [HANDLE; 2],
    notices: Vec<HANDLE>,
    key: Option<HKEY>,
    armed: bool,
}

impl Changes {
    pub fn new() -> Result<Self> {
        let events = [(); 2].map(|()| unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) });
        let mut c = Self { events, notices: vec![], key: None, armed: false };
        if c.events.iter().any(|e| e.is_null()) {
            bail!("Windows couldn't create an event for network changes");
        }
        let ctx = c.events[0] as *const c_void;
        let mut handle: HANDLE = ptr::null_mut();
        let rc = unsafe { NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface), ctx, 0, &mut handle) };
        if rc != ERROR_SUCCESS {
            bail!("Windows didn't accept the request to be told about network changes (code {rc})");
        }
        c.notices.push(handle);
        let mut handle: HANDLE = ptr::null_mut();
        let rc = unsafe { NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_address), ctx, 0, &mut handle) };
        if rc != ERROR_SUCCESS {
            bail!("Windows didn't accept the request to be told about address changes (code {rc})");
        }
        c.notices.push(handle);
        c.key = winreg::open_key(TCPIP, KEY_NOTIFY);
        c.arm();
        Ok(c)
    }

    fn arm(&mut self) {
        if self.armed {
            return;
        }
        if let Some(key) = self.key {
            let filter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
            self.armed = unsafe { RegNotifyChangeKeyValue(key, 1, filter, self.events[1], 1) } == ERROR_SUCCESS;
        }
    }

    pub fn wait(&mut self, timeout: Duration) -> bool {
        self.arm();
        let ms = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        let rc = unsafe { WaitForMultipleObjects(2, self.events.as_ptr(), 0, ms) };
        if rc == WAIT_FAILED {
            std::thread::sleep(timeout);
            return false;
        }
        if rc == WAIT_OBJECT_0 + 1 {
            self.armed = false;
        }
        rc == WAIT_OBJECT_0 || rc == WAIT_OBJECT_0 + 1
    }
}

impl Drop for Changes {
    fn drop(&mut self) {
        unsafe {
            for n in &self.notices {
                CancelMibChangeNotify2(*n);
            }
            if let Some(key) = self.key {
                RegCloseKey(key);
            }
            for e in self.events.iter().filter(|e| !e.is_null()) {
                CloseHandle(*e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_are_written_like_the_registry_writes_them() {
        assert_eq!(guid_text(&LIST_MANAGER), "{DCB00C01-570F-4A9B-8D69-199FDBA5723B}");
    }

    #[test]
    fn reading_this_pc_works_and_changes_nothing() {
        for _ in 0..3 {
            named_networks();
            assert!(facts().links.len() <= MAX_LINKS);
        }
    }

    #[test]
    fn registry_settings_tell_manual_from_automatic() {
        let v = |n: &str, s: &str| (n.to_string(), s.to_string());
        assert!(!set_here(&[v("NameServer", " "), v("DhcpNameServer", "192.168.1.1")]));
        assert!(set_here(&[v("nameserver", "1.1.1.1")]));
        assert!(!automatic_v6(&"fec0:0:0:ffff::1".parse().unwrap()));
        assert!(automatic_v6(&"fe80::1".parse().unwrap()));
        assert!(!automatic_v6(&"10.0.0.1".parse().unwrap()));
    }
}
