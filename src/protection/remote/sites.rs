use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Site {
    pub name: String,
    pub keywords: Vec<String>,
}

const SITES: &[(&str, &[&str])] = &[
    ("SBI", &["onlinesbi", "state bank of india", "yono sbi", "sbi"]),
    ("HDFC Bank", &["hdfc bank", "hdfcbank", "hdfc"]),
    ("ICICI Bank", &["icici", "icicibank", "imobile"]),
    ("Axis Bank", &["axis bank", "axisbank"]),
    ("Kotak Mahindra Bank", &["kotak", "kotak811"]),
    ("Punjab National Bank", &["punjab national bank", "pnb", "netpnb", "pnbnetbanking"]),
    ("Bank of Baroda", &["bank of baroda", "bob world", "bobibanking", "baroda connect"]),
    ("Canara Bank", &["canara bank", "canarabank", "canara ai1"]),
    ("Union Bank of India", &["union bank of india", "union bank", "unionbankonline"]),
    ("IDFC FIRST Bank", &["idfc first", "idfcfirstbank", "idfc"]),
    ("IndusInd Bank", &["indusind"]),
    ("Yes Bank", &["yes bank", "yesbank", "yesonline"]),
    ("Federal Bank", &["federal bank", "federalbank", "fednet"]),
    ("AU Small Finance Bank", &["au small finance", "au bank", "aubank"]),
    ("Paytm", &["paytm"]),
    ("PhonePe", &["phonepe"]),
    ("Google Pay", &["google pay", "gpay"]),
    ("BHIM UPI", &["bhim", "npci"]),
    ("Amazon Pay", &["amazon pay"]),
    ("CRED", &["cred"]),
    ("MobiKwik", &["mobikwik"]),
    ("Income Tax e-Filing", &["income tax", "incometax", "e filing", "efiling"]),
    ("EPFO", &["epfo", "unified member portal", "epf passbook"]),
    ("UIDAI (Aadhaar)", &["uidai", "aadhaar", "myaadhaar"]),
    ("IRCTC", &["irctc"]),
    ("India Post", &["india post", "indiapost", "ippb"]),
    ("Zerodha", &["zerodha"]),
    ("Groww", &["groww"]),
    ("Upstox", &["upstox"]),
    ("a net banking site", &["netbanking", "net banking", "internet banking", "online banking", "upi pin"]),
];

pub const NOT_BANKING: &[&str] = &[
    "news",
    "breaking",
    "share price",
    "shares",
    "stock",
    "stocks",
    "sensex",
    "nifty",
    "results",
    "quarterly",
    "profit",
    "wikipedia",
    "youtube",
    "reddit",
    "quora",
    "twitter",
    "facebook",
    "instagram",
    "linkedin",
    "moneycontrol",
    "economic times",
    "livemint",
    "ndtv",
    "reuters",
    "bloomberg",
    "business standard",
    "hindustan times",
    "times of india",
    "the hindu",
    "india today",
    "google search",
    "bing",
    "duckduckgo",
    "recruitment",
    "vacancy",
    "careers",
    "jobs",
    "exam",
    "admit card",
    "syllabus",
];

pub const BROWSERS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
    "browser.exe",
    "arc.exe",
    "thorium.exe",
    "chromium.exe",
    "waterfox.exe",
    "librewolf.exe",
];

pub const PHONE_LINK_EXES: &[&str] = &["phoneexperiencehost.exe", "applicationframehost.exe"];
pub const PHONE_LINK: &str = "Phone Link";

pub fn default_sites() -> Vec<Site> {
    SITES
        .iter()
        .map(|(name, kws)| Site { name: name.to_string(), keywords: kws.iter().map(|k| k.to_string()).collect() })
        .collect()
}

pub fn default_not_banking() -> Vec<String> {
    NOT_BANKING.iter().map(|s| s.to_string()).collect()
}

pub fn default_browsers() -> Vec<String> {
    BROWSERS.iter().map(|s| s.to_string()).collect()
}

pub fn words(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push(' ');
    let mut space = true;
    for c in text.chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
            space = false;
        } else if !space {
            out.push(' ');
            space = true;
        }
    }
    if out.len() == 1 {
        return String::new();
    }
    if !space {
        out.push(' ');
    }
    out
}

fn has_phrase(haystack: &str, phrase: &str) -> bool {
    let p = words(phrase);
    !p.trim().is_empty() && haystack.contains(&p)
}

pub fn match_title<'a>(title: &str, sites: &'a [Site], not_banking: &[String]) -> Option<&'a str> {
    let hay = words(title);
    if not_banking.iter().any(|w| has_phrase(&hay, w)) {
        return None;
    }
    sites.iter().find(|s| s.keywords.iter().any(|k| has_phrase(&hay, k))).map(|s| s.name.as_str())
}

pub fn is_phone_link(exe: &str, title: &str) -> bool {
    PHONE_LINK_EXES.contains(&exe) && words(title).starts_with(&words(PHONE_LINK))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(title: &str) -> Option<String> {
        match_title(title, &default_sites(), &default_not_banking()).map(str::to_string)
    }

    #[test]
    fn real_banking_titles_match() {
        let cases = [
            ("State Bank of India - Personal Banking - Google Chrome", "SBI"),
            ("OnlineSBI - Google Chrome", "SBI"),
            ("Welcome to HDFC Bank NetBanking - Personal - Microsoft\u{200b} Edge", "HDFC Bank"),
            ("Login | ICICI Bank — Mozilla Firefox", "ICICI Bank"),
            ("Axis Bank Internet Banking - Brave", "Axis Bank"),
            ("Kotak Mahindra Bank - Net Banking Login - Google Chrome", "Kotak Mahindra Bank"),
            ("PNB ONE - Internet Banking - Google Chrome", "Punjab National Bank"),
            ("bob World Internet - Google Chrome", "Bank of Baroda"),
            ("Paytm: Secure Online Payments - Google Chrome", "Paytm"),
            ("PhonePe Business - Opera", "PhonePe"),
            ("Google Pay - Google Chrome", "Google Pay"),
            ("e-Filing Home Page, Income Tax Department, Government of India - Google Chrome", "Income Tax e-Filing"),
            ("Unified Member Portal - Google Chrome", "EPFO"),
            ("myAadhaar - Google Chrome", "UIDAI (Aadhaar)"),
            ("IRCTC Next Generation eTicketing System - Vivaldi", "IRCTC"),
            ("Kite - Zerodha's fast and elegant flagship trading platform - Google Chrome", "Zerodha"),
            ("Retail Internet Banking - Google Chrome", "a net banking site"),
        ];
        for (title, want) in cases {
            assert_eq!(check(title).as_deref(), Some(want), "{title}");
        }
    }

    #[test]
    fn news_and_lookalikes_do_not_match() {
        for title in [
            "SBI shares fall 3% after Q2 results - The Economic Times - Google Chrome",
            "HDFC Bank share price today - Moneycontrol - Google Chrome",
            "Paytm news: RBI action explained - NDTV - Google Chrome",
            "State Bank of India - Wikipedia - Google Chrome",
            "How to use YONO SBI - YouTube - Google Chrome",
            "sbi login - Google Search - Google Chrome",
            "SBI PO Recruitment 2026 - Google Chrome",
            "Credit card offers - Google Chrome",
            "Accredited courses - Google Chrome",
            "Google Chrome",
            "New Tab - Google Chrome",
            "Inbox (3) - Gmail - Google Chrome",
            "Paytmall - Google Chrome",
        ] {
            assert_eq!(check(title), None, "{title}");
        }
    }

    #[test]
    fn word_boundaries_and_custom_sites() {
        assert_eq!(words("  HDFC-Bank: NetBanking!! "), " hdfc bank netbanking ");
        assert_eq!(words(""), "");
        let sites = vec![Site { name: "My Co-op Bank".into(), keywords: vec!["coop-bank.in".into()] }];
        assert_eq!(match_title("Login | coop-bank.in - Firefox", &sites, &[]), Some("My Co-op Bank"));
        assert_eq!(match_title("coop bankers - Firefox", &sites, &[]), None);
        let empty = vec![Site { name: "Empty".into(), keywords: vec!["  ".into()] }];
        assert_eq!(match_title("anything", &empty, &[]), None);
    }

    #[test]
    fn phone_link_window() {
        assert!(is_phone_link("phoneexperiencehost.exe", "Phone Link"));
        assert!(is_phone_link("applicationframehost.exe", "Phone Link - Messages"));
        assert!(!is_phone_link("applicationframehost.exe", "Settings"));
        assert!(!is_phone_link("chrome.exe", "Phone Link"));
    }
}
