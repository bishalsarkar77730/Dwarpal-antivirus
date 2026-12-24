use super::device::{self, Bus, Device};
use super::launch::{self, Event};
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::mpsc::SyncSender;
use windows_sys::core::GUID;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Child, CM_Get_DevNode_PropertyW, CM_Get_Device_IDW, CM_Get_Device_Interface_ListW,
    CM_Get_Device_Interface_List_SizeW, CM_Get_Parent, CM_Get_Sibling, CM_Locate_DevNodeW, CM_Register_Notification,
    CM_Unregister_Notification, CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_LOCATE_DEVNODE_NORMAL, CM_NOTIFY_ACTION,
    CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL, CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER, CM_NOTIFY_FILTER_0,
    CM_NOTIFY_FILTER_0_2, CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CR_BUFFER_SMALL, CR_SUCCESS, HCMNOTIFICATION,
};
use windows_sys::Win32::Devices::Properties::{
    DEVPKEY_Device_BusReportedDeviceDesc, DEVPKEY_Device_Class, DEVPKEY_Device_DeviceDesc, DEVPKEY_Device_Service,
    DEVPROPKEY, DEVPROP_TYPE_STRING,
};

const KEYBOARD: GUID = GUID::from_u128(0x884b96c3_56ef_11d1_bc8c_00a0c91405dd);
const MAX_LIST: u32 = 512 * 1024;
const MAX_KEYBOARDS: usize = 256;
const MAX_ANCESTORS: usize = 8;
const MAX_CHILDREN: usize = 64;
const MAX_DEPTH: usize = 4;

#[derive(Debug)]
pub struct Subscription {
    handle: HCMNOTIFICATION,
    ctx: *mut SyncSender<Event>,
}

unsafe extern "system" fn on_change(
    _handle: HCMNOTIFICATION,
    ctx: *const c_void,
    action: CM_NOTIFY_ACTION,
    _data: *const CM_NOTIFY_EVENT_DATA,
    _size: u32,
) -> u32 {
    if action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL && !ctx.is_null() {
        let at = launch::arm();
        let tx = unsafe { &*(ctx as *const SyncSender<Event>) };
        let _ = tx.try_send(Event::Arrived(at));
    }
    0
}

impl Subscription {
    pub fn new(tx: SyncSender<Event>) -> Result<Self> {
        let filter = CM_NOTIFY_FILTER {
            cbSize: std::mem::size_of::<CM_NOTIFY_FILTER>() as u32,
            Flags: 0,
            FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
            Reserved: 0,
            u: CM_NOTIFY_FILTER_0 { DeviceInterface: CM_NOTIFY_FILTER_0_2 { ClassGuid: KEYBOARD } },
        };
        let ctx = Box::into_raw(Box::new(tx));
        let mut handle: HCMNOTIFICATION = ptr::null_mut();
        let rc = unsafe { CM_Register_Notification(&filter, ctx as *const c_void, Some(on_change), &mut handle) };
        if rc != CR_SUCCESS {
            drop(unsafe { Box::from_raw(ctx) });
            bail!("Windows didn't accept the request to be told about new keyboards (code {rc})");
        }
        Ok(Self { handle, ctx })
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if unsafe { CM_Unregister_Notification(self.handle) } == CR_SUCCESS {
            drop(unsafe { Box::from_raw(self.ctx) });
        }
    }
}

fn links() -> Result<Vec<String>> {
    for _ in 0..5 {
        let mut len = 0u32;
        let rc = unsafe {
            CM_Get_Device_Interface_List_SizeW(&mut len, &KEYBOARD, ptr::null(), CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
        };
        if rc != CR_SUCCESS {
            bail!("Windows couldn't list the keyboards (code {rc})");
        }
        if len > MAX_LIST {
            bail!("Windows returned an unreasonably long keyboard list");
        }
        let mut buf = vec![0u16; len.max(2) as usize];
        let rc = unsafe {
            CM_Get_Device_Interface_ListW(
                &KEYBOARD,
                ptr::null(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        match rc {
            CR_SUCCESS => {
                return Ok(buf
                    .split(|&u| u == 0)
                    .filter(|s| !s.is_empty())
                    .take(MAX_KEYBOARDS)
                    .map(String::from_utf16_lossy)
                    .collect());
            }
            CR_BUFFER_SMALL => continue,
            _ => bail!("Windows couldn't list the keyboards (code {rc})"),
        }
    }
    bail!("the keyboard list kept changing")
}

fn locate(instance: &str) -> Option<u32> {
    let w: Vec<u16> = instance.encode_utf16().chain(Some(0)).collect();
    let mut node = 0u32;
    (unsafe { CM_Locate_DevNodeW(&mut node, w.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) } == CR_SUCCESS).then_some(node)
}

fn parent(node: u32) -> Option<u32> {
    let mut up = 0u32;
    (unsafe { CM_Get_Parent(&mut up, node, 0) } == CR_SUCCESS).then_some(up)
}

fn child(node: u32) -> Option<u32> {
    let mut down = 0u32;
    (unsafe { CM_Get_Child(&mut down, node, 0) } == CR_SUCCESS).then_some(down)
}

fn sibling(node: u32) -> Option<u32> {
    let mut next = 0u32;
    (unsafe { CM_Get_Sibling(&mut next, node, 0) } == CR_SUCCESS).then_some(next)
}

fn instance(node: u32) -> Option<String> {
    let mut buf = [0u16; 512];
    if unsafe { CM_Get_Device_IDW(node, buf.as_mut_ptr(), buf.len() as u32, 0) } != CR_SUCCESS {
        return None;
    }
    let end = buf.iter().position(|&u| u == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]).to_uppercase())
}

fn property(node: u32, key: &DEVPROPKEY) -> String {
    let mut buf = [0u16; 512];
    let mut size = std::mem::size_of_val(&buf) as u32;
    let mut kind = 0u32;
    let rc = unsafe { CM_Get_DevNode_PropertyW(node, key, &mut kind, buf.as_mut_ptr() as *mut u8, &mut size, 0) };
    if rc != CR_SUCCESS || kind != DEVPROP_TYPE_STRING {
        return String::new();
    }
    let used = (size as usize / 2).min(buf.len());
    let end = buf[..used].iter().position(|&u| u == 0).unwrap_or(used);
    String::from_utf16_lossy(&buf[..end])
}

#[derive(Debug, Clone, Copy, Default)]
struct Parts {
    storage: bool,
    mouse: bool,
}

fn parts(top: u32) -> Parts {
    let mut out = Parts::default();
    let mut left = MAX_CHILDREN;
    let mut stack: Vec<(u32, usize)> = child(top).map(|c| (c, 1)).into_iter().collect();
    while let Some((node, depth)) = stack.pop() {
        if left == 0 {
            break;
        }
        left -= 1;
        let class = property(node, &DEVPKEY_Device_Class);
        out.storage |= device::storage_service(&property(node, &DEVPKEY_Device_Service), &class);
        out.mouse |= class.eq_ignore_ascii_case("Mouse");
        if let Some(next) = sibling(node) {
            stack.push((next, depth));
        }
        if depth < MAX_DEPTH {
            if let Some(down) = child(node) {
                stack.push((down, depth + 1));
            }
        }
    }
    out
}

fn describe(link: &str, seen: &mut HashMap<u32, Parts>) -> Option<Device> {
    let id = device::instance_of(link)?;
    let node = locate(&id)?;
    let mut nodes = vec![node];
    let mut chain = vec![id];
    while nodes.len() <= MAX_ANCESTORS {
        let Some(up) = parent(nodes[nodes.len() - 1]) else { break };
        let Some(id) = instance(up) else { break };
        if id.starts_with(r"HTREE\") {
            break;
        }
        nodes.push(up);
        chain.push(id);
    }
    let bus = device::bus_of(&chain);
    let at = device::body_index(&chain).unwrap_or(0);
    let body = nodes[at];
    let (vendor, product) = device::ids_of(&chain[at]).unwrap_or_default();
    let mut name = property(body, &DEVPKEY_Device_BusReportedDeviceDesc);
    if name.trim().is_empty() && bus != Bus::Usb {
        name = property(node, &DEVPKEY_Device_DeviceDesc);
    }
    let has = if bus == Bus::Usb { *seen.entry(body).or_insert_with(|| parts(body)) } else { Parts::default() };
    Some(Device {
        vendor,
        product,
        serial: if bus == Bus::Usb { device::serial_of(&chain[at]) } else { String::new() },
        path: chain[at].clone(),
        name: device::display_name(&name, vendor, product),
        bus,
        storage: has.storage,
        mouse: has.mouse,
    })
}

pub fn present() -> Result<Vec<Device>> {
    let mut seen = HashMap::new();
    let mut out: Vec<Device> = Vec::new();
    for link in links()? {
        let Some(d) = describe(&link, &mut seen) else { continue };
        if !out.iter().any(|o| o.path == d.path) {
            out.push(d);
        }
    }
    Ok(out)
}
