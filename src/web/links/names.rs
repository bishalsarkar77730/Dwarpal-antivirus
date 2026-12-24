use super::{Catalog, LinkCheckConfig, Place, Words};
use serde::{Deserialize, Serialize};

const THEMES: &[&str] = &[
    "kyc",
    "ekyc",
    "challan",
    "echallan",
    "penalty",
    "refund",
    "refunds",
    "reward",
    "rewards",
    "cashback",
    "lottery",
    "prize",
    "winner",
    "crorepati",
    "customercare",
    "helpdesk",
    "electricity",
    "bijli",
    "subsidy",
    "yojana",
    "kisan",
    "parcel",
    "courier",
    "customs",
    "reactivate",
    "blocked",
    "suspended",
];

const GENERAL: &[&str] = &["WhatsApp", "Instagram", "Facebook", "Google", "Microsoft", "Apple"];

const KNOWN_APPS: &[(&str, &[&str])] = &[
    ("IRCTC", &["cris.org.in.prs.ima"]),
    ("Punjab National Bank", &["com.version1"]),
    ("Kotak Mahindra Bank", &["com.msf.kbank.mobile"]),
    ("Axis Bank", &["com.axis.mobile"]),
    ("Union Bank of India", &["com.infrasoft.uboi"]),
    ("IndusInd Bank", &["com.fss.indus"]),
    ("Yes Bank", &["com.atomyes"]),
    ("Google Pay", &["com.google.android.apps.nbu.paisa.user"]),
    ("Vi (Vodafone Idea)", &["com.mventus.selfcare.activity"]),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Likeness {
    pub brand: String,
    pub site: String,
    pub misspelt: bool,
    pub same_package: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameLook {
    pub likeness: Option<Likeness>,
    pub themes: Vec<String>,
}

fn dashed(text: &str) -> String {
    text.to_lowercase().chars().map(|c| if c.is_alphanumeric() { c } else { '-' }).collect()
}

fn known_app(brand: &str, package: &str) -> bool {
    KNOWN_APPS.iter().any(|(b, list)| *b == brand && list.iter().any(|p| package.eq_ignore_ascii_case(p)))
}

pub fn look(cfg: &LinkCheckConfig, name: &str, package: &str) -> NameLook {
    let name: String = name.chars().take(200).collect();
    let package: String = package.chars().take(200).collect();
    let cat = Catalog::new(cfg);
    let mut words = Words::default();
    words.scan(&cat, &dashed(&name), Place::Name);
    let together: String = name.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect();
    let mut joined = Words::default();
    joined.scan(&cat, &together, Place::Path);
    words.brands.append(&mut joined.brands);
    words.scam.append(&mut joined.scam);

    let mut themes: Vec<String> = Vec::new();
    for w in words.scam {
        if THEMES.contains(&w.as_str()) && !themes.contains(&w) {
            themes.push(w);
        }
    }
    let special = |i: &usize| !GENERAL.contains(&cat.brands[*i].name.as_str());
    let named = words.brands.iter().map(|(i, _)| *i).find(special);
    let likeness = match (named, words.misspelt.first()) {
        (Some(i), _) => Some((i, false)),
        (None, Some((i, _, _))) => Some((*i, true)),
        (None, None) => None,
    };
    let likeness = likeness.map(|(i, misspelt)| {
        let mut inside = Words::default();
        inside.scan(&cat, &dashed(&package), Place::Path);
        let brand = cat.brands[i].name.clone();
        let same_package = inside.brands.iter().any(|(b, _)| *b == i) || known_app(&brand, &package);
        Likeness { site: cat.main_site(i).to_string(), brand, misspelt, same_package }
    });
    NameLook { likeness, themes }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brand(name: &str, package: &str) -> Option<(String, bool, bool)> {
        look(&LinkCheckConfig::default(), name, package).likeness.map(|l| (l.brand, l.misspelt, l.same_package))
    }

    #[test]
    fn names_of_known_brands_are_noticed() {
        assert_eq!(brand("SBI YONO", "com.sbi.lotusintouch"), Some(("SBI".into(), false, true)));
        assert_eq!(brand("SBI Reward Points", "com.app.helper"), Some(("SBI".into(), false, false)));
        assert_eq!(brand("Union Bank KYC", "com.x"), Some(("Union Bank of India".into(), false, false)));
        assert_eq!(brand("IRCTC Rail Connect", "cris.org.in.prs.ima"), Some(("IRCTC".into(), false, true)));
        assert_eq!(brand("Flipcart", "com.x"), Some(("Flipkart".into(), true, false)));
        assert_eq!(brand("BlueDart Tracking", "com.x"), Some(("Blue Dart".into(), false, false)));
    }

    #[test]
    fn ordinary_names_are_not() {
        for name in ["Skycast", "Chess", "Notes", "WhatsApp Status Saver", "Delivery Notes", "Canary Mail", ""] {
            assert_eq!(brand(name, "com.example.app"), None, "{name}");
        }
    }

    #[test]
    fn themes_come_from_whole_words() {
        let themes = |name: &str| look(&LinkCheckConfig::default(), name, "a.b").themes;
        assert_eq!(themes("PM Kisan Yojana"), ["kisan", "yojana"]);
        assert_eq!(themes("Customer Care 24x7"), ["customercare"]);
        assert!(themes("Skycast Update").is_empty());
    }
}
