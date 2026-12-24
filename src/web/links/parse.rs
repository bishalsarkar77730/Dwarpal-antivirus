use super::data::{AMBIGUOUS_TLDS, HOSTING, KNOWN_TLDS, SUFFIXES};
use super::punycode;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

pub const MAX_INPUT_CHARS: usize = 20_000;
pub const MAX_LINKS: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub raw: String,
    pub scheme: Option<String>,
    pub userinfo: Option<String>,
    pub host: String,
    pub ascii_host: String,
    pub port: Option<String>,
    pub path: String,
    pub ip: bool,
    pub idn: bool,
}

impl Link {
    pub fn labels(&self) -> Vec<&str> {
        self.host.split('.').collect()
    }

    pub fn key(&self) -> String {
        format!("{}|{}|{}", self.ascii_host, self.port.as_deref().unwrap_or(""), self.path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain {
    pub registrable: String,
    pub suffix: String,
    pub hosting: Option<String>,
}

impl Domain {
    pub fn core(&self) -> &str {
        self.registrable.split('.').next().unwrap_or("")
    }

    pub fn tld(&self) -> &str {
        self.suffix.rsplit('.').next().unwrap_or("")
    }
}

fn replace_ci(text: &str, pattern: &str, with: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut from = 0;
    while let Some(pos) = lower[from..].find(pattern) {
        let at = from + pos;
        out.push_str(&text[last..at]);
        out.push_str(with);
        last = at + pattern.len();
        from = last;
    }
    out.push_str(&text[last..]);
    out
}

fn fold_char(c: char) -> char {
    match c {
        '\u{3002}' | '\u{FF0E}' | '\u{FF61}' => '.',
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
        '\u{2044}' | '\u{2215}' => '/',
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}' => '\u{0}',
        _ => c,
    }
}

pub fn defang(text: &str) -> String {
    let folded: String = text.chars().map(fold_char).filter(|&c| c != '\u{0}').collect();
    let mut s = folded;
    for (pattern, with) in [
        ("[.]", "."),
        ("(.)", "."),
        ("{.}", "."),
        ("[dot]", "."),
        ("(dot)", "."),
        ("{dot}", "."),
        ("[:]", ":"),
        ("[://]", "://"),
        ("[/]", "/"),
        ("hxxps", "https"),
        ("hxxp", "http"),
        ("hxtps", "https"),
        ("hxtp", "http"),
        ("h**ps", "https"),
        ("h**p", "http"),
    ] {
        s = replace_ci(&s, pattern, with);
    }
    s
}

fn splits_token(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '<' | '>'
                | '"'
                | '`'
                | '|'
                | '\''
                | '\u{201C}'
                | '\u{201D}'
                | '\u{2018}'
                | '\u{2019}'
                | '\u{00AB}'
                | '\u{00BB}'
                | '\u{3001}'
                | '\u{FF0C}'
                | '^'
        )
}

fn host_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' || (!c.is_ascii() && c.is_alphanumeric())
}

fn authority_char(c: char) -> bool {
    host_char(c) || matches!(c, ':' | '@' | '[' | ']' | '%' | '~' | '+' | '=')
}

fn trim_trailing(s: &str) -> &str {
    let mut end = s.len();
    let (open, mut closed) = (s.matches('(').count(), s.matches(')').count());
    loop {
        let cur = &s[..end];
        let Some(c) = cur.chars().next_back() else { break };
        let drop = match c {
            '.' | ',' | ';' | ':' | '!' | '?' | ']' | '}' | '*' | '\u{2026}' | '\u{0964}' | '-' | '_' => true,
            ')' => open < closed,
            _ => false,
        };
        if !drop {
            break;
        }
        closed -= usize::from(c == ')');
        end -= c.len_utf8();
    }
    &s[..end]
}

fn scheme_start(lower: &str) -> Option<(usize, usize)> {
    ["https://", "http://", "ftp://"].iter().filter_map(|s| lower.find(s).map(|i| (i, s.len()))).min()
}

fn strip_www(host: &str) -> &str {
    let mut parts = host.splitn(2, '.');
    let first = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    let is_www = first.strip_prefix("www").is_some_and(|d| d.chars().all(|c| c.is_ascii_digit()));
    if is_www && rest.contains('.') {
        rest
    } else {
        host
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || (!c.is_ascii() && c.is_alphanumeric()))
}

fn parse_ipv4(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    if !host.is_empty() && host.len() <= 10 && host.bytes().all(|b| b.is_ascii_digit()) {
        return host.parse::<u32>().ok().map(Ipv4Addr::from);
    }
    if let Some(hex) = host.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16).ok().map(Ipv4Addr::from);
    }
    None
}

pub fn parse(candidate: &str) -> Option<Link> {
    let lower = candidate.to_ascii_lowercase();
    let (scheme, rest, has_scheme) = match lower.find("://") {
        Some(i) => {
            let scheme = &lower[..i];
            if !matches!(scheme, "http" | "https" | "ftp") {
                return None;
            }
            (Some(scheme.to_string()), &candidate[i + 3..], true)
        }
        None => (None, candidate, false),
    };
    let auth_end = rest.char_indices().find(|&(_, c)| !authority_char(c)).map(|(i, _)| i).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let after = &rest[auth_end..];
    let path = if after.starts_with(['/', '?', '#', '\\']) { trim_trailing(after) } else { "" };
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(i) => {
            if !has_scheme {
                return None;
            }
            (Some(authority[..i].to_string()), &authority[i + 1..])
        }
        None => (None, authority),
    };
    let hostport = trim_trailing(hostport);
    let (host_raw, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let end = inner.find(']')?;
        let port = inner[end + 1..].strip_prefix(':').filter(|p| !p.is_empty()).map(str::to_string);
        (inner[..end].to_string(), port)
    } else {
        match hostport.rfind(':') {
            Some(i) => {
                let p = &hostport[i + 1..];
                let port = (!p.is_empty()).then(|| p.to_string());
                (hostport[..i].to_string(), port)
            }
            None => (hostport.to_string(), None),
        }
    };
    if let Some(p) = &port {
        if !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 5 {
            return None;
        }
    }
    let host_trimmed = host_raw.trim_end_matches('.');
    if host_trimmed.is_empty() {
        return None;
    }
    if let Ok(IpAddr::V6(v6)) = host_trimmed.parse::<IpAddr>() {
        if !has_scheme {
            return None;
        }
        let text = v6.to_string();
        return Some(Link {
            raw: raw_of(candidate, rest, auth_end, path),
            scheme,
            userinfo,
            host: text.clone(),
            ascii_host: text,
            port,
            path: path.to_string(),
            ip: true,
            idn: false,
        });
    }
    let host_lower = host_trimmed.to_lowercase();
    if let Some(v4) = parse_ipv4(&host_lower) {
        let dotted = host_lower.matches('.').count() == 3;
        if !has_scheme && !(dotted && (!path.is_empty() || port.is_some())) {
            return None;
        }
        let text = v4.to_string();
        return Some(Link {
            raw: raw_of(candidate, rest, auth_end, path),
            scheme,
            userinfo,
            host: text.clone(),
            ascii_host: text,
            port,
            path: path.to_string(),
            ip: true,
            idn: false,
        });
    }
    let unicode = punycode::to_unicode(&host_lower);
    let host = strip_www(&unicode).to_string();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|l| valid_label(l)) || host.len() > 253 {
        return None;
    }
    let tld = *labels.last().unwrap_or(&"");
    if tld.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !has_scheme {
        let tld_ascii = punycode::label_to_ascii(tld);
        let known = KNOWN_TLDS.contains(&tld_ascii.as_str()) || tld_ascii.starts_with("xn--");
        if !known {
            return None;
        }
        if AMBIGUOUS_TLDS.contains(&tld) && path.is_empty() && labels.len() < 3 {
            return None;
        }
        let original_tld = host_trimmed.rsplit('.').next().unwrap_or("");
        let capitalised = original_tld.len() > 1
            && original_tld.chars().next().is_some_and(|c| c.is_ascii_uppercase())
            && original_tld.chars().skip(1).all(|c| c.is_ascii_lowercase());
        if capitalised && path.is_empty() {
            return None;
        }
    }
    let idn = !host.is_ascii();
    Some(Link {
        raw: raw_of(candidate, rest, auth_end, path),
        scheme,
        userinfo,
        ascii_host: punycode::to_ascii(&host),
        host,
        port,
        path: path.to_string(),
        ip: false,
        idn,
    })
}

fn raw_of(candidate: &str, rest: &str, auth_end: usize, path: &str) -> String {
    let prefix = candidate.len() - rest.len();
    let authority = trim_trailing(&rest[..auth_end]);
    let end = if path.is_empty() { prefix + authority.len() } else { prefix + auth_end + path.len() };
    candidate[..end].to_string()
}

fn candidate_of(token: &str) -> Option<&str> {
    let lower = token.to_ascii_lowercase();
    if let Some((i, _)) = scheme_start(&lower) {
        return Some(&token[i..]);
    }
    if let Some(i) = lower.find("www.") {
        if i == 0 || !token.as_bytes()[i - 1].is_ascii_alphanumeric() {
            return Some(&token[i..]);
        }
    }
    let start = token.char_indices().find(|&(_, c)| c.is_alphanumeric()).map(|(i, _)| i)?;
    Some(&token[start..])
}

pub fn extract(text: &str) -> (Vec<Link>, bool) {
    let mut truncated = false;
    let limited: String = if text.chars().count() > MAX_INPUT_CHARS {
        truncated = true;
        text.chars().take(MAX_INPUT_CHARS).collect()
    } else {
        text.to_string()
    };
    let clean = defang(&limited);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for token in clean.split(splits_token) {
        if token.is_empty() || !token.contains('.') && !token.contains("://") {
            continue;
        }
        let Some(candidate) = candidate_of(token) else { continue };
        let Some(link) = parse(candidate) else { continue };
        if seen.insert(link.key()) {
            if out.len() >= MAX_LINKS {
                truncated = true;
                break;
            }
            out.push(link);
        }
    }
    (out, truncated)
}

pub fn split_domain(host: &str, extra_hosting: &[String]) -> Domain {
    let labels: Vec<&str> = host.split('.').collect();
    let ascii = punycode::to_ascii(host);
    let ascii_labels: Vec<&str> = ascii.split('.').collect();
    let joined = |i: usize| labels[i..].join(".");
    for i in 0..labels.len() {
        let tail = ascii_labels[i..].join(".");
        if HOSTING.contains(&tail.as_str()) || extra_hosting.iter().any(|h| h.eq_ignore_ascii_case(&tail)) {
            let suffix = public_suffix(&labels);
            if i == 0 {
                return Domain { registrable: host.to_string(), suffix, hosting: None };
            }
            return Domain { registrable: joined(i - 1), suffix, hosting: Some(joined(i)) };
        }
        if SUFFIXES.contains(&tail.as_str()) {
            let registrable = if i == 0 { host.to_string() } else { joined(i - 1) };
            return Domain { registrable, suffix: joined(i), hosting: None };
        }
    }
    let suffix = labels.last().copied().unwrap_or("").to_string();
    let registrable = if labels.len() >= 2 { joined(labels.len() - 2) } else { host.to_string() };
    Domain { registrable, suffix, hosting: None }
}

fn public_suffix(labels: &[&str]) -> String {
    for i in 0..labels.len() {
        let tail = labels[i..].join(".");
        if SUFFIXES.contains(&tail.as_str()) {
            return tail;
        }
    }
    labels.last().copied().unwrap_or("").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(text: &str) -> Vec<String> {
        extract(text).0.into_iter().map(|l| l.host).collect()
    }

    #[test]
    fn accepts_messy_input() {
        assert_eq!(hosts("sbi-kyc-update.in"), vec!["sbi-kyc-update.in"]);
        assert_eq!(hosts("Open https://WWW.HDFCBank.com/personal."), vec!["hdfcbank.com"]);
        assert_eq!(hosts("hxxps://evil[.]example[.]top/login"), vec!["evil.example.top"]);
        assert_eq!(hosts("(see sbi-kyc.in), or paytm-refund.online!"), vec!["sbi-kyc.in", "paytm-refund.online"]);
        assert_eq!(hosts("link:https://bit.ly/3abc"), vec!["bit.ly"]);
        assert_eq!(hosts("\u{201C}www.onlinesbi.sbi\u{201D}"), vec!["onlinesbi.sbi"]);
        assert_eq!(hosts("ｓｂｉ-ｋｙｃ。ｉｎ"), vec!["sbi-kyc.in"]);
    }

    #[test]
    fn ignores_things_that_are_not_links() {
        assert!(hosts("Rs.5000 debited from A/c no.XX1234 on 12.03.2025 at 10.30 a.m.").is_empty());
        assert!(hosts("Mail me at ravi@sbi.co.in or call 1800.").is_empty());
        assert!(hosts("Please update now.Click the button").is_empty());
        assert!(hosts("version 1.2.3.4 is out, see report.pdf and photo.jpg").is_empty());
        assert!(hosts("open main.rs and notes.md").is_empty());
        assert!(hosts("upi://pay?pa=thief@ybl").is_empty());
    }

    #[test]
    fn keeps_paths_ports_and_userinfo() {
        let (links, _) = extract("http://user@192.168.1.5:8080/login?x=1).");
        let l = &links[0];
        assert!(l.ip);
        assert_eq!(l.host, "192.168.1.5");
        assert_eq!(l.port.as_deref(), Some("8080"));
        assert_eq!(l.userinfo.as_deref(), Some("user"));
        assert_eq!(l.path, "/login?x=1");
        let (links, _) = extract("https://www.onlinesbi.sbi@kyc-check.xyz/a");
        assert_eq!(links[0].host, "kyc-check.xyz");
        assert_eq!(links[0].userinfo.as_deref(), Some("www.onlinesbi.sbi"));
        assert_eq!(extract("http://3232235781/x").0[0].host, "192.168.1.5");
        assert!(extract("192.168.1.5").0.is_empty());
        assert_eq!(extract("192.168.1.5/login").0[0].host, "192.168.1.5");
    }

    #[test]
    fn decodes_punycode_and_dedupes() {
        let (links, _) = extract("http://xn--80ak6aa92e.com and http://аррӏе.com and HTTP://XN--80AK6AA92E.COM");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].host, "аррӏе.com");
        assert_eq!(links[0].ascii_host, "xn--80ak6aa92e.com");
        assert!(links[0].idn);
    }

    #[test]
    fn caps_the_number_of_links() {
        let text: String = (0..80).map(|i| format!("site{i}.com ")).collect();
        let (links, truncated) = extract(&text);
        assert_eq!(links.len(), MAX_LINKS);
        assert!(truncated);
    }

    #[test]
    fn splits_registrable_domains() {
        let d = split_domain("netbanking.hdfcbank.com", &[]);
        assert_eq!((d.registrable.as_str(), d.suffix.as_str()), ("hdfcbank.com", "com"));
        let d = split_domain("retail.onlinesbi.sbi", &[]);
        assert_eq!(d.registrable, "onlinesbi.sbi");
        let d = split_domain("sbi.bank.in", &[]);
        assert_eq!((d.registrable.as_str(), d.suffix.as_str(), d.core()), ("sbi.bank.in", "bank.in", "sbi"));
        let d = split_domain("www.incometax.gov.in", &[]);
        assert_eq!(d.registrable, "incometax.gov.in");
        let d = split_domain("epfo-claim.web.app", &[]);
        assert_eq!(d.registrable, "epfo-claim.web.app");
        assert_eq!(d.hosting.as_deref(), Some("web.app"));
        assert_eq!(d.tld(), "app");
        let d = split_domain("sbi.in.net", &[]);
        assert_eq!((d.registrable.as_str(), d.suffix.as_str()), ("sbi.in.net", "in.net"));
        let d = split_domain("onlinesbi.co.in.kyc-verify.xyz", &[]);
        assert_eq!(d.registrable, "kyc-verify.xyz");
        let d = split_domain("web.app", &[]);
        assert_eq!(d.hosting, None);
        let d = split_domain("shop.mybrand.example", &["mybrand.example".into()]);
        assert_eq!(d.hosting.as_deref(), Some("mybrand.example"));
    }

    #[test]
    fn strips_only_real_www_labels() {
        assert_eq!(hosts("www2.paytm.com"), vec!["paytm.com"]);
        assert_eq!(hosts("www.in"), vec!["www.in"]);
        assert_eq!(hosts("wwwsbi.co.in"), vec!["wwwsbi.co.in"]);
    }
}
