use super::{names, percent_decode, Findings, Level, LinkReport, Reason, Verdict};
use crate::config::{Config, Home};
use crate::detection::inspect::picture::{Codes, MAX_FILE};
use crate::detection::inspect::{clean, Source};
use crate::detection::sandbox::{Content, Options};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

pub const PAYING: &str =
    "Scanning a QR code is for PAYING, never for receiving money. If someone says this code sends you money, it is a scam.";

const PAY_SCHEMES: &[&str] = &["upi", "phonepe", "paytmmp", "tez", "gpay", "bhim", "credpay"];
const RECEIVE_WORDS: &[&str] =
    &["refund", "cashback", "reward", "rewards", "prize", "winner", "won", "lottery", "receive", "credited", "bonus"];
const MAX_FIELDS: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Payment,
    Link,
    Wifi,
    Text,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payment {
    pub payee: String,
    pub id: String,
    pub amount: String,
    pub note: String,
    pub repeating: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Code {
    pub kind: Kind,
    pub title: String,
    pub text: String,
    pub verdict: Verdict,
    pub payment: Option<Payment>,
    pub reasons: Vec<Reason>,
    pub links: Option<LinkReport>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrReport {
    pub verdict: Verdict,
    pub codes: Vec<Code>,
    pub message: String,
}

pub fn check_picture(home: &Home, cfg: &Config, picture: &mut dyn Source) -> Result<QrReport> {
    let options = Options {
        sandbox: cfg.detection.sandbox,
        max_bytes: MAX_FILE,
        timeout: Duration::from_millis(cfg.detection.yara_timeout_ms.max(100)),
    };
    let content = Content::new(home, &[], options, None);
    let codes: Codes = content.inspect(picture, "").map_err(|why| anyhow!("this picture can't be checked: {why}"))?;
    Ok(describe(home, cfg, &codes))
}

pub fn describe(home: &Home, cfg: &Config, found: &Codes) -> QrReport {
    let codes: Vec<Code> = found.codes.iter().map(|text| explain(home, cfg, text)).collect();
    let message = if !codes.is_empty() {
        String::new()
    } else if found.crowded {
        "The picture has too many QR-like patterns to check. Cut out just the QR code and try again.".into()
    } else if found.damaged {
        "There may be a QR code, but it can't be read. Try a sharper or closer picture.".into()
    } else {
        "No QR code was found in this picture. Try a sharper or closer picture.".into()
    };
    QrReport { verdict: codes.iter().map(|c| c.verdict).max().unwrap_or_default(), codes, message }
}

fn explain(home: &Home, cfg: &Config, text: &str) -> Code {
    let made = |kind, title: &str, reasons: Vec<Reason>| Code {
        kind,
        title: title.into(),
        text: text.to_string(),
        verdict: Findings { reasons: reasons.clone(), official: None, imitates: None }.verdict(),
        payment: None,
        reasons,
        links: None,
    };
    if let Some(p) = payment(text).or_else(|| shop_code(text)) {
        let reasons = payment_reasons(cfg, &p);
        return Code { payment: Some(p), ..made(Kind::Payment, "Payment request", reasons) };
    }
    if text.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("WIFI:")) {
        let name = text[5..].split(';').find_map(|p| p.strip_prefix("S:")).unwrap_or("a network");
        let why = format!("Connects to the Wi-Fi network \"{}\". Join only networks you trust.", clean(name, 60));
        return made(Kind::Wifi, "Wi-Fi network", vec![Reason { level: Level::Info, text: why }]);
    }
    let report = super::check(home, cfg, text);
    if report.links.is_empty() {
        let why = "This code holds plain text, not a web link.".to_string();
        return made(Kind::Text, "Text", vec![Reason { level: Level::Info, text: why }]);
    }
    Code { verdict: report.verdict, links: Some(report), ..made(Kind::Link, "Web link", vec![]) }
}

fn payment(text: &str) -> Option<Payment> {
    let (scheme, rest) = text.trim().split_once(':')?;
    if !PAY_SCHEMES.iter().any(|s| s.eq_ignore_ascii_case(scheme)) {
        return None;
    }
    let (action, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    for pair in query.split('&').take(MAX_FIELDS) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        fields.entry(key.to_ascii_lowercase()).or_insert_with(|| clean(&percent_decode(value), 100));
    }
    let mut take = |key: &str| fields.remove(key).unwrap_or_default();
    let currency = take("cu");
    let amount = money(&take("am"), &currency);
    let (id, payee, note) = (take("pa"), take("pn"), take("tn"));
    let mandate = action.to_ascii_lowercase().contains("mandate");
    let repeating = mandate || ["recur", "amrule", "recurvalue"].iter().any(|k| fields.contains_key(*k));
    Some(Payment { payee, id, amount, note, repeating })
}

fn money(amount: &str, currency: &str) -> String {
    let plain = amount.len() <= 12 && amount.parse::<f64>().is_ok_and(|v| v > 0.0 && v.is_finite());
    let digits = amount.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if amount.is_empty() || (!plain && amount.trim_matches(['0', '.']).is_empty()) {
        String::new()
    } else if plain && digits {
        let unit = if currency.is_empty() || currency.eq_ignore_ascii_case("INR") { "Rs" } else { currency };
        format!("{unit} {amount}")
    } else {
        format!("unclear (\"{}\")", clean(amount, 30))
    }
}

fn parts(text: &str) -> Vec<(u8, &str)> {
    let mut out = Vec::new();
    let mut rest = text;
    while out.len() < MAX_FIELDS {
        let (Some(tag), Some(len)) = (rest.get(..2), rest.get(2..4)) else { break };
        let (Ok(tag), Ok(len)) = (tag.parse::<u8>(), len.parse::<usize>()) else { break };
        let Some(value) = rest.get(4..4 + len) else { break };
        out.push((tag, value));
        rest = &rest[4 + len..];
    }
    out
}

fn shop_code(text: &str) -> Option<Payment> {
    if !text.starts_with("000201") {
        return None;
    }
    let all = parts(text);
    let first = |tag: u8| all.iter().find(|(t, _)| *t == tag).map(|(_, v)| clean(v, 100)).unwrap_or_default();
    let accounts = all.iter().filter(|(t, _)| (26..=51).contains(t));
    let id = accounts.flat_map(|(_, v)| parts(v)).map(|(_, v)| v).find(|v| v.contains('@')).unwrap_or("");
    let currency = first(53);
    let currency = if currency == "356" { "INR" } else { currency.as_str() };
    let (name, city) = (first(59), first(60));
    if name.is_empty() && id.is_empty() {
        return None;
    }
    let payee = if city.is_empty() { name } else { format!("{name}, {city}") };
    Some(Payment { payee, id: clean(id, 100), amount: money(&first(54), currency), ..Payment::default() })
}

fn payment_reasons(cfg: &Config, p: &Payment) -> Vec<Reason> {
    let mut f = Findings { reasons: vec![], official: None, imitates: None };
    f.add(Level::Warn, PAYING);
    let who = match (p.payee.is_empty(), p.id.is_empty()) {
        (false, _) => p.payee.as_str(),
        (true, false) => p.id.as_str(),
        (true, true) => "an unnamed payee",
    };
    if p.repeating {
        let what = if p.amount.is_empty() { "money".to_string() } else { format!("up to {}", p.amount) };
        f.add(Level::Danger, format!("Approving it lets {who} take {what} from your account again and again."));
    } else if p.amount.is_empty() {
        f.add(Level::Info, format!("Approving it pays {who}. You type the amount yourself."));
    } else {
        f.add(Level::Info, format!("Approving it takes {} from your account and pays {who}.", p.amount));
    }
    if p.id.is_empty() {
        f.add(Level::Warn, "It has no payee ID that can be shown.");
    } else if !p.id.contains('@') {
        f.add(Level::Warn, "The payee ID does not look like a normal UPI ID.");
    }
    let look = names::look(&cfg.links, &p.payee, "");
    let promise = p.note.to_lowercase();
    let promise = promise.split(|c: char| !c.is_alphanumeric()).any(|w| RECEIVE_WORDS.contains(&w));
    if let Some(l) = &look.likeness {
        f.add(
            if look.themes.is_empty() { Level::Warn } else { Level::Danger },
            format!(
                "The payee calls itself {}. Whoever makes a code can type any name, so check with {} first.",
                l.brand, l.site
            ),
        );
    } else if !look.themes.is_empty() {
        f.add(Level::Warn, format!("Scammers often use payee names like this ({}).", look.themes.join(", ")));
    }
    if promise {
        f.add(Level::Danger, format!("The note says \"{}\", but this code takes money from you.", p.note));
    }
    f.reasons
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::inspect::samples::qr_png;
    use std::io::Cursor;

    fn look(text: &str) -> Code {
        let home = Home { root: std::env::temp_dir().join("dwarpal-no-such-home") };
        explain(&home, &Config::default(), text)
    }

    #[test]
    fn payments_are_explained() {
        let c = look("upi://pay?pa=shop%40bank&pn=Ravi%20Stores&am=250.00&cu=INR&tn=Bill%2012");
        let p = c.payment.clone().unwrap();
        assert_eq!((p.payee.as_str(), p.id.as_str(), p.amount.as_str()), ("Ravi Stores", "shop@bank", "Rs 250.00"));
        assert_eq!((c.kind, c.verdict, p.repeating), (Kind::Payment, Verdict::Suspicious, false));
        assert!(c.reasons.iter().any(|r| r.text == PAYING));
        assert!(look("UPI://PAY?PA=a@b").payment.unwrap().amount.is_empty());
    }

    #[test]
    fn payments_dressed_as_refunds_are_dangerous() {
        assert_eq!(look("upi://pay?pa=a@b&pn=SBI%20Refund&am=9999").verdict, Verdict::Dangerous);
        assert_eq!(look("upi://pay?pa=a@b&pn=Ravi&am=9999&tn=You%20won%20a%20prize").verdict, Verdict::Dangerous);
        let c = look("upi://mandate?pa=a@b&pn=Ravi&am=500");
        assert!(c.payment.unwrap().repeating);
        assert_eq!(c.verdict, Verdict::Dangerous);
    }

    #[test]
    fn odd_amounts_are_not_shown_as_money() {
        assert_eq!(money("10", ""), "Rs 10");
        assert_eq!(money("10", "USD"), "USD 10");
        assert_eq!(money("", "INR"), "");
        assert_eq!(money("0.00", "INR"), "");
        assert_eq!(money("1e9", "INR"), "unclear (\"1e9\")");
        assert_eq!(money("-5", "INR"), "unclear (\"-5\")");
    }

    #[test]
    fn shop_codes_are_read() {
        let account = "0010A0000005240109shop@bank".to_string();
        let text = format!("00020126{:02}{account}5303356540510.005909TEA STALL6004PUNE", account.len());
        let p = look(&text).payment.unwrap();
        assert_eq!((p.payee.as_str(), p.id.as_str(), p.amount.as_str()), ("TEA STALL, PUNE", "shop@bank", "Rs 10.00"));
        assert!(shop_code("000201").is_none());
        assert!(shop_code("0002012699é").is_none());
    }

    #[test]
    fn links_go_to_the_link_checker() {
        let c = look("https://sbi-kyc-update.xyz/login");
        assert_eq!((c.kind, c.verdict), (Kind::Link, Verdict::Dangerous));
        assert_eq!(look("hello there").kind, Kind::Text);
        let w = look("WIFI:T:WPA;S:Cafe;P:x;;");
        assert!(w.kind == Kind::Wifi && w.reasons[0].text.contains("Cafe") && w.verdict == Verdict::Safe);
    }

    #[test]
    fn a_picture_is_read_without_the_scan_process() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        let mut cfg = Config::default();
        cfg.detection.sandbox = false;
        let mut picture = Cursor::new(qr_png("upi://pay?pa=shop@bank&pn=Shop", 5));
        let report = check_picture(&home, &cfg, &mut picture).unwrap();
        assert_eq!(report.codes.len(), 1);
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert!(check_picture(&home, &cfg, &mut Cursor::new(b"text")).is_err());
        let empty = describe(&home, &cfg, &Codes::default());
        assert!(empty.codes.is_empty() && !empty.message.is_empty());
    }
}
