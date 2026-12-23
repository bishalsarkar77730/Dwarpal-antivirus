use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone)]
pub struct Version(Vec<u64>);

impl Version {
    pub fn parse(text: &str) -> Option<Version> {
        let start = text.find(|c: char| c.is_ascii_digit())?;
        let mut parts = Vec::new();
        let mut current = String::new();
        for c in text[start..].chars() {
            if c.is_ascii_digit() {
                current.push(c);
            } else if c == '.' && !current.is_empty() {
                parts.push(current.parse().ok()?);
                current.clear();
            } else {
                break;
            }
        }
        if !current.is_empty() {
            parts.push(current.parse().ok()?);
        }
        (!parts.is_empty()).then_some(Version(parts))
    }

    pub fn major(&self) -> u64 {
        self.0.first().copied().unwrap_or(0)
    }

    pub fn parts(&self) -> &[u64] {
        &self.0
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let len = self.0.len().max(other.0.len());
        for i in 0..len {
            let a = self.0.get(i).copied().unwrap_or(0);
            let b = other.0.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => continue,
                other => return other,
            }
        }
        Ordering::Equal
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text: Vec<String> = self.0.iter().map(u64::to_string).collect();
        f.write_str(&text.join("."))
    }
}

pub fn below_fix(installed: &Version, fixed: &[Version]) -> bool {
    let same: Vec<&Version> = fixed.iter().filter(|f| f.major() == installed.major()).collect();
    if let Some(floor) = same.iter().max() {
        return installed < *floor;
    }
    fixed.iter().max().is_some_and(|top| installed < top)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn parses_the_forms_installers_use() {
        assert_eq!(v("24.09").parts(), &[24, 9]);
        assert_eq!(v("7.13.0").parts(), &[7, 13, 0]);
        assert_eq!(v("3.0.21.0").parts(), &[3, 0, 21, 0]);
        assert_eq!(v("8.8.2 (64-bit)").parts(), &[8, 8, 2]);
        assert_eq!(v("ad 9.7.15").parts(), &[9, 7, 15]);
        assert_eq!(v("< 10.0.28000.1721").parts(), &[10, 0, 28000, 1721]);
        assert_eq!(v("18.3-2").parts(), &[18, 3]);
        assert_eq!(v("v2.45.1.windows.1").parts(), &[2, 45, 1]);
        assert_eq!(v("5.17.11 (34827)").parts(), &[5, 17, 11]);
        assert_eq!(v("0.81.0.0").parts(), &[0, 81, 0, 0]);
        assert!(Version::parse("Unknown").is_none());
        assert!(Version::parse("").is_none());
    }

    #[test]
    fn compares_with_padding_and_numeric_parts() {
        assert_eq!(v("7.13"), v("7.13.0"));
        assert_eq!(v("3.0.21"), v("3.0.21.0"));
        assert!(v("7.9") < v("7.13"));
        assert!(v("24.08") < v("24.09"));
        assert!(v("24.09") < v("25.00"));
        assert!(v("8.0.4510.10") < v("8.0.4610"));
        assert!(v("23.006.20320") > v("23.003.20284"));
        assert!(v("0.80") < v("0.81"));
        assert!(v("8.8.1 (64-bit)") < v("8.8.2"));
        assert_eq!(v("8.8.2 (64-bit)"), v("8.8.2"));
        assert_eq!(v("1.2.3").to_string(), "1.2.3");
    }

    #[test]
    fn branch_floors_pick_the_installed_line() {
        let fixes = [v("11.0.259311"), v("12.0.259312"), v("13.2.36225"), v("14.7.48796"), v("15.58.4")];
        assert!(below_fix(&v("15.40.8"), &fixes));
        assert!(!below_fix(&v("15.58.4"), &fixes));
        assert!(!below_fix(&v("14.7.48796"), &fixes));
        assert!(below_fix(&v("14.7.48000"), &fixes));
        assert!(below_fix(&v("10.0.1"), &fixes));
        assert!(!below_fix(&v("16.1.0"), &fixes));
        let acrobat = [v("20.005.30524"), v("23.006.20320")];
        assert!(below_fix(&v("22.003.20322"), &acrobat));
        assert!(!below_fix(&v("24.001.20604"), &acrobat));
        assert!(below_fix(&v("20.005.30500"), &acrobat));
        assert!(!below_fix(&v("20.005.30524"), &acrobat));
        assert!(!below_fix(&v("7.20"), &[v("6.23")]));
        assert!(below_fix(&v("6.22"), &[v("6.23")]));
        assert!(below_fix(&v("5.91"), &[v("6.23")]));
    }
}
