use serde::{Deserialize, Serialize};

const MAX_NAME: usize = 60;
const MAX_SERIAL: usize = 64;
const MAX_PATH: usize = 400;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Bus {
    Usb,
    Bluetooth,
    Internal,
    #[default]
    Virtual,
}

impl Bus {
    pub fn label(self) -> &'static str {
        match self {
            Bus::Usb => "USB",
            Bus::Bluetooth => "Bluetooth",
            Bus::Internal => "built in",
            Bus::Virtual => "virtual",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Sign {
    Storage,
    Board,
    SecondKeyboard,
}

impl Sign {
    pub fn weight(self) -> u32 {
        match self {
            Sign::Storage | Sign::Board => 40,
            Sign::SecondKeyboard => 10,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Sign::Storage => "It is a keyboard and a storage drive in one device.",
            Sign::Board => "It is a programmable board that can type commands by itself.",
            Sign::SecondKeyboard => "Another keyboard is already connected.",
        }
    }
}

pub const SUSPICIOUS: u32 = 40;

pub fn score(signs: &[Sign]) -> u32 {
    signs.iter().map(|s| s.weight()).sum()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    pub vendor: u16,
    pub product: u16,
    pub serial: String,
    pub path: String,
    pub name: String,
    pub bus: Bus,
    pub storage: bool,
    pub mouse: bool,
}

impl Device {
    pub fn key(&self) -> String {
        match self.bus {
            Bus::Usb => format!("usb:{:04x}:{:04x}:{}", self.vendor, self.product, self.serial),
            other => format!("{}:{}", other.label(), self.path),
        }
    }

    pub fn same_model(&self, vendor: u16, product: u16) -> bool {
        self.bus == Bus::Usb && self.vendor == vendor && self.product == product
    }
}

pub fn id_of(key: &str) -> String {
    crate::util::sha256_bytes(key.as_bytes())[..12].to_string()
}

fn plain(text: &str, max: usize) -> String {
    let kept: String =
        text.chars().map(|c| if c.is_alphanumeric() || c.is_ascii_graphic() { c } else { ' ' }).take(max * 4).collect();
    kept.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(max).collect()
}

pub fn clean_name(text: &str) -> String {
    plain(text, MAX_NAME).trim_end().to_string()
}

pub fn instance_of(link: &str) -> Option<String> {
    let body = link.strip_prefix(r"\\?\").or_else(|| link.strip_prefix(r"\\.\"))?;
    let end = body.rfind("#{")?;
    let id = body[..end].replace('#', r"\").to_uppercase();
    (id.len() <= MAX_PATH && id.split('\\').count() == 3 && id.split('\\').all(|p| !p.is_empty())).then_some(id)
}

fn hex_after(text: &str, tag: &str) -> Option<u16> {
    let at = text.find(tag)? + tag.len();
    let digits = text.get(at..at + 4)?;
    digits.bytes().all(|b| b.is_ascii_hexdigit()).then(|| u16::from_str_radix(digits, 16).ok()).flatten()
}

pub fn ids_of(instance: &str) -> Option<(u16, u16)> {
    let up = instance.to_ascii_uppercase();
    Some((hex_after(&up, "VID_")?, hex_after(&up, "PID_")?))
}

fn enumerator(instance: &str) -> &str {
    instance.split('\\').next().unwrap_or_default()
}

pub fn bus_of(chain: &[String]) -> Bus {
    let Some(first) = chain.iter().map(|i| enumerator(i)).find(|e| !e.eq_ignore_ascii_case("HID")) else {
        return Bus::Virtual;
    };
    let e = first.to_ascii_uppercase();
    match e.as_str() {
        "USB" => Bus::Usb,
        "ACPI" | "PCI" => Bus::Internal,
        _ if e.starts_with("BTH") => Bus::Bluetooth,
        _ => Bus::Virtual,
    }
}

pub fn body_index(chain: &[String]) -> Option<usize> {
    let not_hid = chain.iter().position(|i| !enumerator(i).eq_ignore_ascii_case("HID"))?;
    if bus_of(chain) != Bus::Usb {
        return Some(not_hid);
    }
    let own = ids_of(&chain[not_hid]);
    let whole = |i: &String| enumerator(i).eq_ignore_ascii_case("USB") && !i.to_ascii_uppercase().contains("&MI_");
    chain[not_hid..].iter().position(|i| whole(i) && ids_of(i) == own).map(|n| n + not_hid).or(Some(not_hid))
}

pub fn serial_of(instance: &str) -> String {
    let last = instance.rsplit('\\').next().unwrap_or_default();
    if last.contains('&') {
        return String::new();
    }
    plain(last, MAX_SERIAL)
}

pub fn programmable(vendor: u16, product: u16) -> bool {
    match vendor {
        0x2341 | 0x2A03 | 0x1B4F | 0x239A | 0x2E8A | 0x303A => true,
        0x16C0 => (0x0482..=0x0488).contains(&product),
        0x16D0 => product == 0x0753,
        0x03EB => product == 0x2401,
        _ => false,
    }
}

fn maker(vendor: u16) -> Option<&'static str> {
    Some(match vendor {
        0x046D => "Logitech",
        0x045E => "Microsoft",
        0x413C => "Dell",
        0x03F0 => "HP",
        0x17EF => "Lenovo",
        0x05AC => "Apple",
        0x1532 => "Razer",
        0x1B1C => "Corsair",
        0x1038 => "SteelSeries",
        0x0B05 => "ASUS",
        0x2341 | 0x2A03 => "Arduino",
        0x239A => "Adafruit",
        0x2E8A => "Raspberry Pi",
        0x303A => "Espressif",
        _ => return None,
    })
}

pub fn display_name(reported: &str, vendor: u16, product: u16) -> String {
    let name = clean_name(reported);
    let vague = ["", "usb device", "usb keyboard", "keyboard", "usb input device", "usb composite device"];
    if !vague.contains(&name.to_lowercase().as_str()) {
        return name;
    }
    match maker(vendor) {
        Some(m) => format!("{m} keyboard"),
        None if vendor != 0 => format!("USB keyboard {vendor:04X}:{product:04X}"),
        None => "Keyboard".into(),
    }
}

pub fn storage_service(service: &str, class: &str) -> bool {
    ["USBSTOR", "UASPSTOR"].iter().any(|s| s.eq_ignore_ascii_case(service))
        || ["DiskDrive", "CDROM"].iter().any(|c| c.eq_ignore_ascii_case(class))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn interface_links_become_instance_ids() {
        let link = r"\\?\HID#VID_1A2C&PID_92F6&MI_00#8&1f2e3d4c&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}";
        assert_eq!(instance_of(link).as_deref(), Some(r"HID\VID_1A2C&PID_92F6&MI_00\8&1F2E3D4C&0&0000"));
        for bad in ["", r"\\?\", r"\\?\HID#x", r"\\?\#{", r"\\?\a#b#c#d#{x}", r"\\?\##c#{x}", "HID#a#b#{x}"] {
            assert_eq!(instance_of(bad), None, "{bad}");
        }
        assert_eq!(instance_of(&format!(r"\\?\HID#{}#b#{{x}}", "a".repeat(5000))), None);
    }

    #[test]
    fn ids_survive_broken_text() {
        assert_eq!(ids_of(r"USB\VID_046D&PID_C31C\5&1"), Some((0x046D, 0xC31C)));
        assert_eq!(ids_of(r"usb\vid_046d&pid_c31c\x"), Some((0x046D, 0xC31C)));
        for bad in ["", "VID_", "VID_04", "VID_+12F&PID_0001", "VID_046D", "VID_04\u{20ac}D&PID_0001"] {
            assert_eq!(ids_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_whole_usb_device_is_found_behind_its_interfaces() {
        let c = chain(&[
            r"HID\VID_046D&PID_C07E&MI_01&COL01\8&1&0&0000",
            r"USB\VID_046D&PID_C07E&MI_01\7&2&0&0001",
            r"USB\VID_046D&PID_C07E\0E7F3A",
            r"USB\ROOT_HUB30\4&3&0&0",
        ]);
        assert_eq!(bus_of(&c), Bus::Usb);
        assert_eq!(body_index(&c), Some(2));
        assert_eq!(serial_of(&c[2]), "0E7F3A");
        let simple = chain(&[
            r"HID\VID_413C&PID_2107\7&1&0&0000",
            r"USB\VID_413C&PID_2107\6&2&0&3",
            r"USB\VID_05E3&PID_0610\5&1",
        ]);
        assert_eq!(body_index(&simple), Some(1));
        assert_eq!(serial_of(&simple[1]), "");
    }

    #[test]
    fn other_buses_are_told_apart() {
        assert_eq!(bus_of(&chain(&[r"ACPI\MSFT0001\4&1&0"])), Bus::Internal);
        assert_eq!(bus_of(&chain(&[r"HID\ASUF1203&COL02\5&1", r"ACPI\ASUF1203\1"])), Bus::Internal);
        assert_eq!(bus_of(&chain(&[r"HID\{00001124}_VID&0002046D\8&1", r"BTHENUM\{00001124}\7&1"])), Bus::Bluetooth);
        assert_eq!(bus_of(&chain(&[r"HID\{00001812}\8&1", r"BTHLEDEVICE\{00001812}\7&1"])), Bus::Bluetooth);
        assert_eq!(bus_of(&chain(&[r"TERMINPUT_BUS\UMB\2&1"])), Bus::Virtual);
        assert_eq!(bus_of(&chain(&[r"ROOT\RDP_KBD\0000"])), Bus::Virtual);
        assert_eq!(bus_of(&chain(&[r"HID\VID_046D&PID_C232\2&1", r"ROOT\SYSTEM\0001"])), Bus::Virtual);
        assert_eq!(bus_of(&[]), Bus::Virtual);
        assert_eq!(body_index(&[]), None);
    }

    #[test]
    fn names_from_a_device_are_cleaned() {
        assert_eq!(clean_name("  Dell\u{0}KB216\r\n\tWired\u{202e} "), "Dell KB216 Wired");
        assert!(clean_name(&"x".repeat(100_000)).len() <= MAX_NAME);
        assert_eq!(display_name("USB Device", 0x046D, 1), "Logitech keyboard");
        assert_eq!(display_name("", 0x1234, 0xABCD), "USB keyboard 1234:ABCD");
        assert_eq!(display_name("", 0, 0), "Keyboard");
        assert_eq!(display_name("Gaming Keyboard X", 0x1234, 1), "Gaming Keyboard X");
    }

    #[test]
    fn boards_and_storage_are_recognised() {
        assert!(programmable(0x2341, 0x8036));
        assert!(programmable(0x16C0, 0x0486));
        assert!(!programmable(0x16C0, 0x27DB));
        assert!(!programmable(0x046D, 0xC31C));
        assert!(storage_service("usbstor", ""));
        assert!(storage_service("", "DiskDrive"));
        assert!(!storage_service("kbdhid", "Keyboard"));
        assert!(score(&[Sign::Storage]) >= SUSPICIOUS);
        assert!(score(&[Sign::SecondKeyboard]) < SUSPICIOUS);
    }
}
