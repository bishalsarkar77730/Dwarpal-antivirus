use crate::protection::behavior::rules::in_risky_dir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hit {
    No,
    Place,
    Name,
}

fn plain(text: &str) -> String {
    text.trim().replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

fn is_place(entry: &str) -> bool {
    let b = entry.as_bytes();
    entry.starts_with(r"\\") || (b.len() > 2 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\")
}

pub fn hit(path: &str, entries: &[String]) -> Hit {
    let path = plain(path.strip_prefix(r"\\?\").unwrap_or(path));
    let mut found = Hit::No;
    for entry in entries.iter().map(|e| plain(e)).filter(|e| !e.is_empty()) {
        if is_place(&entry) {
            if path == entry || path.strip_prefix(entry.as_str()).is_some_and(|rest| rest.starts_with('\\')) {
                return Hit::Place;
            }
        } else if path.contains(entry.as_str()) {
            found = Hit::Name;
        }
    }
    found
}

pub fn applies(path: &str, entries: &[String]) -> bool {
    match hit(path, entries) {
        Hit::Place => true,
        Hit::Name => !in_risky_dir(path),
        Hit::No => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_not_enough_where_downloads_land() {
        let list = vec!["Riot Games".to_string(), r"E:\Work\Mine\".to_string(), " ".to_string()];
        assert_eq!(hit(r"C:\Riot Games\VALORANT\live\a.pak", &list), Hit::Name);
        assert!(applies(r"C:\Riot Games\VALORANT\live\a.pak", &list));
        for fake in [r"C:\Users\a\Downloads\Riot Games\x.exe", r"C:\Users\a\AppData\Local\Temp\riot games\x.dll"] {
            assert_eq!(hit(fake, &list), Hit::Name, "{fake}");
            assert!(!applies(fake, &list), "{fake}");
        }
        assert_eq!(hit(r"e:/work/MINE/target/x.exe", &list), Hit::Place);
        assert_eq!(hit(r"\\?\E:\Work\Mine", &list), Hit::Place);
        assert_eq!(hit(r"E:\Work\Mine2\x.exe", &list), Hit::No);
        assert_eq!(hit(r"C:\Users\a\Downloads\E:\Work\Mine\x.exe", &list), Hit::No);
        assert_eq!(hit(r"C:\Tools\x.exe", &list), Hit::No);
        assert_eq!(hit(r"C:\Tools\x.exe", &[]), Hit::No);
    }
}
