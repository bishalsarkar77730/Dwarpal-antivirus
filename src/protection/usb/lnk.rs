use std::fs;
use std::io::Read;
use std::path::Path;

const HEADER_SIZE: usize = 0x4C;
const LINK_CLSID: [u8; 16] = [0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
const HAS_ID_LIST: u32 = 0x1;
const HAS_LINK_INFO: u32 = 0x2;
const HAS_NAME: u32 = 0x4;
const HAS_RELATIVE_PATH: u32 = 0x8;
const HAS_WORKING_DIR: u32 = 0x10;
const HAS_ARGUMENTS: u32 = 0x20;
const HAS_ICON: u32 = 0x40;
const IS_UNICODE: u32 = 0x80;
const ENV_BLOCK: u32 = 0xA000_0001;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shortcut {
    pub target: Option<String>,
    pub relative_path: Option<String>,
    pub working_dir: Option<String>,
    pub arguments: String,
    pub icon: Option<String>,
}

impl Shortcut {
    pub fn command_line(&self) -> String {
        let target = self.target.clone().or_else(|| self.relative_path.clone()).unwrap_or_default();
        let quoted = if target.contains(' ') { format!("\"{target}\"") } else { target };
        if self.arguments.is_empty() {
            quoted
        } else {
            format!("{quoted} {}", self.arguments)
        }
    }

    pub fn target_name(&self) -> String {
        let t = self.target.as_deref().or(self.relative_path.as_deref()).unwrap_or("");
        t.rsplit(['\\', '/']).next().unwrap_or("").to_ascii_lowercase()
    }
}

pub fn read(path: &Path) -> Option<Shortcut> {
    let mut data = Vec::new();
    fs::File::open(path).ok()?.take(1024 * 1024).read_to_end(&mut data).ok()?;
    parse(&data)
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn ansi_z(d: &[u8], at: usize) -> Option<String> {
    let bytes = d.get(at..)?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Some(bytes[..end].iter().map(|&b| b as char).collect())
}

fn utf16_z(d: &[u8], at: usize, max_units: usize) -> Option<String> {
    let bytes = d.get(at..)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .take(max_units)
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

pub fn parse(d: &[u8]) -> Option<Shortcut> {
    if u32_at(d, 0)? as usize != HEADER_SIZE || d.get(4..20)? != LINK_CLSID {
        return None;
    }
    let flags = u32_at(d, 0x14)?;
    let mut off = HEADER_SIZE;
    let mut id_target = None;
    if flags & HAS_ID_LIST != 0 {
        let size = u16_at(d, off)? as usize;
        id_target = id_list_path(d.get(off + 2..off + 2 + size)?);
        off += 2 + size;
    }
    let mut info_target = None;
    if flags & HAS_LINK_INFO != 0 {
        let size = u32_at(d, off)? as usize;
        info_target = link_info_path(d.get(off..off + size)?);
        off += size;
    }
    let unicode = flags & IS_UNICODE != 0;
    let mut next_string = |present: bool| -> Option<Option<String>> {
        if !present {
            return Some(None);
        }
        let count = u16_at(d, off)? as usize;
        off += 2;
        let s = if unicode {
            let bytes = d.get(off..off + count * 2)?;
            off += count * 2;
            String::from_utf16_lossy(
                &bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>(),
            )
        } else {
            let bytes = d.get(off..off + count)?;
            off += count;
            bytes.iter().map(|&b| b as char).collect()
        };
        Some(Some(s))
    };
    let _name = next_string(flags & HAS_NAME != 0)?;
    let relative_path = next_string(flags & HAS_RELATIVE_PATH != 0)?;
    let working_dir = next_string(flags & HAS_WORKING_DIR != 0)?;
    let arguments = next_string(flags & HAS_ARGUMENTS != 0)?.unwrap_or_default();
    let icon = next_string(flags & HAS_ICON != 0)?;
    let env_target = extra_env_target(d, off);
    let target = env_target.or(info_target).or(id_target).filter(|t| !t.is_empty());
    Some(Shortcut { target, relative_path, working_dir, arguments, icon })
}

fn link_info_path(info: &[u8]) -> Option<String> {
    let header = u32_at(info, 4)? as usize;
    let flags = u32_at(info, 8)?;
    if flags & 1 == 0 {
        return None;
    }
    if header >= 0x24 {
        let base_u = u32_at(info, 28)? as usize;
        let suffix_u = u32_at(info, 32)? as usize;
        if base_u > 0 {
            let base = utf16_z(info, base_u, 32_768)?;
            let suffix = if suffix_u > 0 { utf16_z(info, suffix_u, 32_768).unwrap_or_default() } else { String::new() };
            return Some(join(&base, &suffix));
        }
    }
    let base = ansi_z(info, u32_at(info, 16)? as usize)?;
    let suffix = ansi_z(info, u32_at(info, 24)? as usize).unwrap_or_default();
    Some(join(&base, &suffix))
}

fn join(base: &str, suffix: &str) -> String {
    if suffix.is_empty() || base.ends_with('\\') {
        format!("{base}{suffix}")
    } else {
        format!("{base}\\{suffix}")
    }
}

fn extra_env_target(d: &[u8], mut off: usize) -> Option<String> {
    while let Some(size) = u32_at(d, off) {
        let size = size as usize;
        if size < 8 {
            break;
        }
        if u32_at(d, off + 4)? == ENV_BLOCK {
            let unicode = utf16_z(d, off + 268, 260).unwrap_or_default();
            let ansi = ansi_z(d.get(off + 8..off + 268)?, 0).unwrap_or_default();
            let t = if unicode.is_empty() { ansi } else { unicode };
            return (!t.is_empty()).then_some(t);
        }
        off += size;
    }
    None
}

fn id_list_path(list: &[u8]) -> Option<String> {
    let mut off = 0;
    let mut parts: Vec<String> = Vec::new();
    while let Some(size) = u16_at(list, off) {
        let size = size as usize;
        if size < 3 {
            break;
        }
        let Some(item) = list.get(off + 2..off + size) else { break };
        off += size;
        let kind = item[0];
        if kind & 0x70 == 0x20 {
            let drive = ansi_z(item, 1).unwrap_or_default();
            if drive.len() >= 2 && drive.as_bytes()[1] == b':' {
                parts.clear();
                parts.push(drive.trim_end_matches('\\').to_string());
            }
        } else if kind & 0x70 == 0x30 {
            if let Some(name) = item_name(item) {
                parts.push(name);
            }
        }
    }
    (!parts.is_empty()).then(|| parts.join("\\"))
}

fn item_name(item: &[u8]) -> Option<String> {
    let unicode_primary = item[0] & 0x04 != 0;
    let short = if unicode_primary { utf16_z(item, 12, 260)? } else { ansi_z(item, 12)? };
    let short_lower = short.to_lowercase();
    let ext = short_lower.rsplit_once('.').map(|(_, e)| format!(".{e}"));
    let first = short_lower.chars().next();
    let fits = |s: &str| {
        let l = s.to_lowercase();
        l == short_lower
            || ext.as_ref().is_some_and(|e| l.ends_with(e.as_str()))
            || (short_lower.contains('~') && l.chars().next() == first)
    };
    let mut best = String::new();
    for i in 12 + short.len()..item.len().saturating_sub(4) {
        if let Some(s) = utf16_z(item, i, 260) {
            if s.chars().count() >= 3
                && s.len() > best.len()
                && is_name_like(&s)
                && s.chars().all(|c| !c.is_control())
                && fits(&s)
            {
                best = s;
            }
        }
    }
    let candidate = if best.is_empty() { short } else { best };
    (!candidate.is_empty()).then_some(candidate)
}

fn is_name_like(s: &str) -> bool {
    !s.is_empty() && !s.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
}

#[cfg(test)]
pub mod build {
    pub fn shortcut(target: &str, arguments: &str) -> Vec<u8> {
        let mut d = vec![0u8; super::HEADER_SIZE];
        d[0..4].copy_from_slice(&(super::HEADER_SIZE as u32).to_le_bytes());
        d[4..20].copy_from_slice(&super::LINK_CLSID);
        let flags = super::HAS_LINK_INFO | super::HAS_ARGUMENTS | super::IS_UNICODE;
        d[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        let mut base = target.as_bytes().to_vec();
        base.push(0);
        let header = 0x1Cu32;
        let base_off = header;
        let suffix_off = base_off + base.len() as u32;
        let total = suffix_off + 1;
        let mut info = Vec::new();
        info.extend(total.to_le_bytes());
        info.extend(header.to_le_bytes());
        info.extend(1u32.to_le_bytes());
        info.extend(0u32.to_le_bytes());
        info.extend(base_off.to_le_bytes());
        info.extend(0u32.to_le_bytes());
        info.extend(suffix_off.to_le_bytes());
        info.extend(&base);
        info.push(0);
        d.extend(info);
        let units: Vec<u16> = arguments.encode_utf16().collect();
        d.extend((units.len() as u16).to_le_bytes());
        for u in units {
            d.extend(u.to_le_bytes());
        }
        d.extend(0u32.to_le_bytes());
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_target_and_arguments() {
        let data = build::shortcut(r"C:\Windows\System32\cmd.exe", "/c start x.vbs & explorer Photos");
        let s = parse(&data).unwrap();
        assert_eq!(s.target.as_deref(), Some(r"C:\Windows\System32\cmd.exe"));
        assert_eq!(s.arguments, "/c start x.vbs & explorer Photos");
        assert_eq!(s.target_name(), "cmd.exe");
        assert!(s.command_line().starts_with(r"C:\Windows\System32\cmd.exe /c"));
    }

    #[test]
    fn rejects_non_shortcuts_and_truncated_data() {
        assert!(parse(b"hello").is_none());
        let data = build::shortcut(r"C:\x.exe", "abc");
        assert!(parse(&data[..HEADER_SIZE + 6]).is_none());
    }

    #[test]
    fn reads_drive_and_names_from_id_list() {
        let mut list = Vec::new();
        let drive = b"\x2fE:\\\0";
        list.extend(((drive.len() + 2) as u16).to_le_bytes());
        list.extend(drive);
        let mut item = vec![0x32u8, 0];
        item.extend([0u8; 10]);
        item.extend(b"RUNME~1.VBS\0");
        if !item.len().is_multiple_of(2) {
            item.push(0);
        }
        for u in "run me.vbs".encode_utf16() {
            item.extend(u.to_le_bytes());
        }
        item.extend([0u8; 6]);
        list.extend(((item.len() + 2) as u16).to_le_bytes());
        list.extend(&item);
        list.extend([0, 0]);
        assert_eq!(id_list_path(&list).as_deref(), Some(r"E:\run me.vbs"));
    }
}
