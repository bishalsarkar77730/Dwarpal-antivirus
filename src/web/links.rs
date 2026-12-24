pub mod clip;
mod data;
mod lookalike;
pub mod names;
mod parse;
mod punycode;
pub mod qr;
#[cfg(test)]
mod tests;

use crate::config::{Config, Home};
use data::{
    ABUSED_TLDS, BLOCKED_FILES, BRANDS, BRAND_TLDS, CHEAP_TLDS, FILLERS, HOSTING, INFRA, LOGIN_WORDS, OFFICIAL_TENANTS,
    PATH_HOSTING, PROGRAM_FILES, PSEUDO_SUFFIXES, RESTRICTED, SCAM_WORDS, SHORTENERS, SUFFIXES,
};
use lookalike::{homoglyph_with, latin_impostor, mixed_script, skeleton, tokens, typo_of, Dictionary, Kind};
pub use parse::{extract, Link};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

pub const LIMITS: &str = "Checked on this PC without opening the link. Dwarpal can't see where a shortened link leads, and brand-new scam sites may not be on any list yet.";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LinkCheckConfig {
    pub check_clipboard: bool,
    pub extra_official: BTreeMap<String, Vec<String>>,
    pub extra_shorteners: Vec<String>,
    pub allow: Vec<String>,
}

impl Default for LinkCheckConfig {
    fn default() -> Self {
        Self { check_clipboard: true, extra_official: BTreeMap::new(), extra_shorteners: vec![], allow: vec![] }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    #[default]
    Safe,
    Suspicious,
    Dangerous,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Safe => "No warning signs",
            Verdict::Suspicious => "Be careful",
            Verdict::Dangerous => "Looks like a scam",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Safe => 0,
            Verdict::Suspicious => 1,
            Verdict::Dangerous => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Warn,
    Danger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    pub level: Level,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub brand: String,
    pub domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkResult {
    pub link: String,
    pub host: String,
    pub domain: String,
    pub verdict: Verdict,
    pub official: Option<Site>,
    pub imitates: Option<Site>,
    pub reasons: Vec<Reason>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistUse {
    pub checked: bool,
    pub sites: usize,
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkReport {
    pub verdict: Verdict,
    pub links: Vec<LinkResult>,
    pub blocklist: BlocklistUse,
    pub truncated: bool,
    pub limits: String,
}

#[derive(Debug, Clone, Default)]
pub struct Blocklist {
    pub sites: usize,
    pub blocked: HashSet<String>,
}

struct Brand {
    name: String,
    domains: Vec<String>,
    cores: Vec<(String, String, String)>,
    global: bool,
}

struct Catalog {
    brands: Vec<Brand>,
    dict: Dictionary,
    strong: Vec<(String, usize)>,
    shorteners: Vec<String>,
    allow: Vec<String>,
}

fn clean_domain(d: &str) -> String {
    let d = d.trim().trim_end_matches('.').to_lowercase();
    let d = d.split_once("://").map(|(_, r)| r.to_string()).unwrap_or(d);
    let d = d.split(['/', '?', '#']).next().unwrap_or("").to_string();
    let d = d.strip_prefix("www.").map(str::to_string).unwrap_or(d);
    punycode::to_unicode(&d)
}

fn under(host: &str, domain: &str) -> bool {
    !domain.is_empty() && (host == domain || host.ends_with(&format!(".{domain}")))
}

fn official_tenant(host: &str) -> Option<Site> {
    OFFICIAL_TENANTS.iter().find_map(|(brand, tenants)| {
        tenants.iter().find(|t| under(host, t)).map(|t| Site { brand: brand.to_string(), domain: t.to_string() })
    })
}

impl Catalog {
    fn new(cfg: &LinkCheckConfig) -> Self {
        let mut brands: Vec<Brand> = BRANDS
            .iter()
            .map(|b| Brand {
                name: b.name.to_string(),
                domains: b.domains.iter().map(|d| d.to_string()).collect(),
                cores: vec![],
                global: b.global,
            })
            .collect();
        let mut dict = Dictionary::new();
        for w in FILLERS {
            dict.add(w, Kind::Filler);
        }
        for w in SCAM_WORDS {
            dict.add(w, Kind::Scam);
        }
        let mut strong = Vec::new();
        for (i, b) in BRANDS.iter().enumerate() {
            for w in b.strong {
                dict.add(w, Kind::Brand(i));
                if w.len() >= 5 {
                    strong.push((w.to_string(), i));
                }
            }
            for w in b.weak {
                dict.add(w, Kind::Brand(i));
            }
        }
        for (name, domains) in &cfg.extra_official {
            let domains: Vec<String> = domains.iter().map(|d| clean_domain(d)).filter(|d| d.contains('.')).collect();
            if domains.is_empty() || name.trim().is_empty() {
                continue;
            }
            let idx = match brands.iter().position(|b| b.name.eq_ignore_ascii_case(name.trim())) {
                Some(i) => i,
                None => {
                    brands.push(Brand { name: name.trim().to_string(), domains: vec![], cores: vec![], global: false });
                    brands.len() - 1
                }
            };
            for d in domains {
                let core = parse::split_domain(&d, &[]).core().replace('-', "");
                if core.len() >= 3 && core.is_ascii() {
                    dict.add(&core, Kind::Brand(idx));
                    if core.len() >= 5 {
                        strong.push((core, idx));
                    }
                }
                if !brands[idx].domains.contains(&d) {
                    brands[idx].domains.push(d);
                }
            }
        }
        for b in &mut brands {
            for d in &b.domains {
                let dom = parse::split_domain(d, &[]);
                if dom.registrable == *d && SHORTENERS.iter().all(|s| s != d) {
                    let core = dom.core().replace('-', "");
                    if core.len() >= 3 && !b.cores.iter().any(|(c, _, _)| *c == core) {
                        let skel = skeleton(&core);
                        b.cores.push((core, d.clone(), skel));
                    }
                }
            }
        }
        let shorteners = SHORTENERS
            .iter()
            .map(|s| s.to_string())
            .chain(cfg.extra_shorteners.iter().map(|s| clean_domain(s)))
            .collect();
        let allow = cfg.allow.iter().map(|a| clean_domain(a)).filter(|a| !a.is_empty()).collect();
        Self { brands, dict, strong, shorteners, allow }
    }

    fn official_for(&self, host: &str) -> Option<(usize, String)> {
        let mut best: Option<(usize, String)> = None;
        for (i, b) in self.brands.iter().enumerate() {
            for d in &b.domains {
                if under(host, d) && best.as_ref().is_none_or(|(_, bd)| d.len() > bd.len()) {
                    best = Some((i, d.clone()));
                }
            }
        }
        if best.is_none() {
            let tld = host.rsplit('.').next().unwrap_or("");
            if let Some((_, name)) = BRAND_TLDS.iter().find(|(t, _)| *t == tld) {
                let i = self.brands.iter().position(|b| b.name == *name)?;
                let reg = parse::split_domain(host, &[]).registrable;
                return Some((i, reg));
            }
        }
        best
    }

    fn main_site(&self, i: usize) -> &str {
        self.brands[i].domains.first().map(String::as_str).unwrap_or("")
    }

    fn site(&self, i: usize) -> Site {
        Site { brand: self.brands[i].name.clone(), domain: self.main_site(i).to_string() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Name,
    Sub,
    Path,
}

#[derive(Default)]
struct Words {
    brands: Vec<(usize, Place)>,
    misspelt: Vec<(usize, String, Place)>,
    scam: Vec<String>,
    login: bool,
}

impl Words {
    fn scan(&mut self, cat: &Catalog, text: &str, place: Place) {
        for token in tokens(text) {
            let token = token.to_lowercase();
            if LOGIN_WORDS.iter().any(|w| token.contains(w)) {
                self.login = true;
            }
            match cat.dict.split(&token) {
                Some(words) => {
                    for (w, kind) in words {
                        match kind {
                            Kind::Brand(i) => self.add_brand(i, place),
                            Kind::Scam => {
                                if !self.scam.contains(&w) {
                                    self.scam.push(w);
                                }
                            }
                            Kind::Filler => {}
                        }
                    }
                }
                None => {
                    let mut hit = false;
                    for (kw, i) in &cat.strong {
                        if token.contains(kw.as_str()) {
                            self.add_brand(*i, place);
                            hit = true;
                        }
                    }
                    if !hit && token.chars().count() >= 5 && place != Place::Path {
                        let skel = skeleton(&token);
                        'outer: for (i, b) in cat.brands.iter().enumerate() {
                            for (core, domain, core_skel) in &b.cores {
                                if core.len() >= 5
                                    && (typo_of(&token, core) || homoglyph_with(&token, &skel, core, core_skel))
                                {
                                    self.misspelt.push((i, domain.clone(), place));
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn add_brand(&mut self, i: usize, place: Place) {
        if !self.brands.iter().any(|(b, _)| *b == i) {
            self.brands.push((i, place));
        }
    }
}

struct Findings {
    reasons: Vec<Reason>,
    official: Option<Site>,
    imitates: Option<Site>,
}

impl Findings {
    fn add(&mut self, level: Level, text: impl Into<String>) {
        let text = text.into();
        if !self.reasons.iter().any(|r| r.text == text) {
            self.reasons.push(Reason { level, text });
        }
    }

    fn imitate(&mut self, site: Site) {
        if self.imitates.is_none() {
            self.imitates = Some(site);
        }
    }

    fn verdict(&self) -> Verdict {
        let score: u32 = self
            .reasons
            .iter()
            .map(|r| match r.level {
                Level::Info => 0,
                Level::Warn => 1,
                Level::Danger => 3,
            })
            .sum();
        if score >= 3 {
            Verdict::Dangerous
        } else if score >= 1 {
            Verdict::Suspicious
        } else {
            Verdict::Safe
        }
    }
}

fn file_extension(path: &str) -> Option<(String, String)> {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    let name = percent_decode(name);
    let (stem, ext) = name.rsplit_once('.')?;
    let ext = ext.to_ascii_lowercase();
    (!stem.is_empty() && !ext.is_empty() && ext.len() <= 5).then(|| (stem.to_string(), ext))
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn path_words(path: &str) -> Vec<String> {
    let path = path.split(['?', '#']).next().unwrap_or("");
    path.split('/')
        .filter(|s| !s.is_empty())
        .take(4)
        .map(|s| percent_decode(s).to_lowercase().replace(' ', "-"))
        .collect()
}

fn embedded_name(sub: &[&str]) -> Option<String> {
    if sub.is_empty() {
        return None;
    }
    let joined = sub.join(".");
    for i in 0..sub.len() {
        let tail = sub[i..].join(".");
        if i > 0 && (SUFFIXES.contains(&tail.as_str()) || matches!(tail.as_str(), "com" | "in" | "net" | "org")) {
            return Some(joined);
        }
    }
    None
}

fn analyse(link: &Link, cat: &Catalog, blocked: Option<bool>, dns: bool) -> LinkResult {
    let dom = parse::split_domain(&link.host, &[]);
    let mut f = Findings { reasons: vec![], official: None, imitates: None };
    let host = link.host.as_str();
    let http = link.scheme.as_deref() == Some("http");
    let done = |f: Findings, dom: &parse::Domain| {
        let mut reasons = f.reasons;
        if !reasons.iter().any(|r| r.level > Level::Info) && f.official.is_none() {
            reasons.push(Reason { level: Level::Info, text: "No warning signs found.".into() });
        }
        let verdict = Findings { reasons: reasons.clone(), official: None, imitates: None }.verdict();
        reasons.sort_by_key(|r| std::cmp::Reverse(r.level));
        LinkResult {
            link: link.raw.clone(),
            host: link.host.clone(),
            domain: if link.ip { link.host.clone() } else { dom.registrable.clone() },
            verdict,
            official: f.official,
            imitates: f.imitates,
            reasons,
        }
    };

    if let Some(a) = cat.allow.iter().find(|a| under(host, a)) {
        f.add(Level::Info, format!("You marked {a} as trusted."));
        f.official = Some(Site { brand: String::new(), domain: a.clone() });
        return done(f, &dom);
    }
    if blocked == Some(true) {
        f.add(Level::Danger, "On the Web Shield list of known malware and phishing sites.");
    }
    if link.ip {
        f.add(
            Level::Warn,
            "Uses a bare number (an IP address) instead of a site name. Banks, shops and government sites never send links like this.",
        );
    }
    if let Some(user) = &link.userinfo {
        let u = user.to_lowercase();
        let mentioned = cat
            .brands
            .iter()
            .enumerate()
            .find(|(_, b)| b.domains.iter().any(|d| u.contains(d.as_str())))
            .map(|(i, _)| i)
            .or_else(|| cat.strong.iter().find(|(kw, _)| u.contains(kw.as_str())).map(|(_, i)| *i));
        match mentioned {
            Some(i) => {
                f.add(
                    Level::Danger,
                    format!(
                        "Starts with \"{user}\" to look like {}, but everything before the @ is ignored. The site that opens is {host}.",
                        cat.brands[i].name
                    ),
                );
                f.imitate(cat.site(i));
            }
            None => f.add(
                Level::Warn,
                format!("Has an @ in the address. Everything before it is ignored; the site that opens is {host}."),
            ),
        }
    }
    if let Some(port) = &link.port {
        if port != "80" && port != "443" {
            f.add(Level::Warn, format!("Uses an unusual port ({port}), which real sites rarely do."));
        }
    }
    let file = file_extension(&link.path);

    let path_hosted = PATH_HOSTING.iter().find(|h| under(host, h)).copied();
    if let Some(site) = official_tenant(host).filter(|_| !link.ip && path_hosted.is_none()) {
        f.add(Level::Info, format!("This is the official {} site ({}).", site.brand, site.domain));
        if http {
            f.add(Level::Info, "Opens without https. Type the address yourself to be sure you reach the secure page.");
        }
        f.official = Some(site);
        return done(f, &dom);
    }
    let official =
        if link.ip || path_hosted.is_some() || dom.hosting.is_some() { None } else { cat.official_for(host) };
    if let Some((i, domain)) = official {
        f.add(Level::Info, format!("This is the official {} site ({domain}).", cat.brands[i].name));
        f.official = Some(Site { brand: cat.brands[i].name.clone(), domain });
        if host == "wa.me" || (under(host, "whatsapp.com") && link.path.starts_with("/send")) {
            let digits: String = link.path.chars().filter(char::is_ascii_digit).collect();
            if digits.len() >= 8 {
                f.add(
                    Level::Warn,
                    format!("Opens a WhatsApp chat with +{digits}. Scammers use this to move you into a private chat; only continue if you know the number."),
                );
            }
        }
        if http {
            f.add(Level::Info, "Opens without https. Type the address yourself to be sure you reach the secure page.");
        }
        if let Some((_, ext)) = &file {
            if BLOCKED_FILES.contains(&ext.as_str()) || PROGRAM_FILES.contains(&ext.as_str()) {
                f.add(
                    Level::Warn,
                    format!("Downloads a file (.{ext}) directly. Only install it if you went looking for it yourself."),
                );
            }
        }
        return done(f, &dom);
    }

    let restricted = if link.ip { None } else { RESTRICTED.iter().find(|(s, _)| dom.suffix == *s) };
    if let Some((_, text)) = restricted {
        f.add(Level::Info, *text);
    }
    let shortener = !link.ip && cat.shorteners.iter().any(|s| under(host, s));
    if shortener && !dns {
        f.add(
            Level::Warn,
            "Shortened link: the real destination is hidden. Don't open it unless you trust the sender.",
        );
    }
    if !dns && !link.ip && (under(host, "t.me") || under(host, "telegram.me")) {
        f.add(Level::Warn, "Opens a Telegram chat or channel. Job, task and investment scams often move people there.");
    }

    let labels = link.labels();
    let reg_labels = dom.registrable.split('.').count();
    let sub: Vec<&str> = if link.ip { vec![] } else { labels[..labels.len().saturating_sub(reg_labels)].to_vec() };
    let mut words = Words::default();
    let infra = INFRA.iter().any(|d| under(host, d)) || HOSTING.contains(&dom.registrable.as_str());
    let checks_name = !link.ip && restricted.is_none() && !shortener && path_hosted.is_none() && !infra;
    if checks_name {
        for label in &sub {
            words.scan(cat, label, Place::Sub);
        }
        words.scan(cat, dom.core(), Place::Name);
    }
    if path_hosted.is_some() {
        for w in path_words(&link.path) {
            words.scan(cat, &w, Place::Path);
        }
    } else if http {
        for w in path_words(&link.path) {
            if LOGIN_WORDS.iter().any(|l| w.contains(l)) {
                words.login = true;
            }
        }
    }

    let tld = dom.tld().to_string();
    let cheap = CHEAP_TLDS.contains(&tld.as_str()) && !infra;
    let abused = ABUSED_TLDS.contains(&tld.as_str()) && !infra;
    let pseudo = PSEUDO_SUFFIXES.contains(&dom.suffix.as_str());
    let mut named = false;

    if checks_name && dom.hosting.is_none() {
        let core = dom.core();
        let plain = core.replace('-', "");
        let core_skel = skeleton(core);
        'brands: for b in &cat.brands {
            for (bcore, bdomain, _) in &b.cores {
                if plain == *bcore {
                    if core.contains('-') {
                        f.add(
                            Level::Danger,
                            format!(
                                "Splits the name {bcore} with a dash to look like {bdomain}, the real {} site.",
                                b.name
                            ),
                        );
                    } else {
                        let common =
                            matches!(dom.suffix.as_str(), "com" | "in" | "co.in" | "org" | "net" | "org.in" | "net.in");
                        if b.global && !cheap && !pseudo {
                            f.add(
                                Level::Info,
                                format!(
                                    "Same name as {bdomain} with another country ending (.{}), which {} uses in many countries.",
                                    dom.suffix, b.name
                                ),
                            );
                            named = true;
                            break 'brands;
                        }
                        let level = if common && !cheap && !pseudo { Level::Warn } else { Level::Danger };
                        f.add(
                            level,
                            format!(
                                "Same name as {bdomain}, the real {} site, but a different ending (.{}).",
                                b.name, dom.suffix
                            ),
                        );
                    }
                    f.imitate(Site { brand: b.name.clone(), domain: bdomain.clone() });
                    named = true;
                    break 'brands;
                }
            }
        }
        if !named {
            'look: for b in &cat.brands {
                for (bcore, bdomain, bskel) in &b.cores {
                    let looks =
                        homoglyph_with(core, &core_skel, bcore, bskel) && (bcore.len() >= 4 || !core.is_ascii());
                    if looks || typo_of(&plain, bcore) {
                        f.add(
                            Level::Danger,
                            format!(
                                "Spelled to look like {bdomain}, the real {} site, but some letters are different.",
                                b.name
                            ),
                        );
                        f.imitate(Site { brand: b.name.clone(), domain: bdomain.clone() });
                        named = true;
                        break 'look;
                    }
                }
            }
        }
    }

    for label in &labels {
        if mixed_script(label) {
            f.add(Level::Danger, "Mixes letters from different alphabets, a trick used to copy real names.");
        } else if latin_impostor(label) && !named {
            f.add(Level::Warn, "Uses letters from another alphabet that look like English letters.");
        }
    }
    if link.idn {
        f.add(Level::Info, format!("Written with special characters; its plain form is {}.", link.ascii_host));
    }

    let embedded = if checks_name { embedded_name(&sub) } else { None };
    let scam = !words.scam.is_empty();
    if !named {
        if let Some((i, place)) = words.brands.first().copied() {
            let b = &cat.brands[i].name;
            let site = cat.main_site(i).to_string();
            match place {
                Place::Name if dom.hosting.is_some() => f.add(
                    if dns && !scam { Level::Warn } else { Level::Danger },
                    format!(
                        "Pretends to be {b} on a free website service ({}). The real {b} site is {site}.",
                        dom.hosting.as_deref().unwrap_or("")
                    ),
                ),
                Place::Name if scam || cheap || pseudo => {
                    f.add(Level::Danger, format!("Uses the name {b}, but isn't {b}'s site. The real one is {site}."))
                }
                Place::Name if dns => {}
                Place::Name => {
                    f.add(Level::Warn, format!("Uses the name {b}, but isn't one of {b}'s known sites ({site})."))
                }
                Place::Sub => match &embedded {
                    Some(fake) => f.add(
                        Level::Danger,
                        format!("Starts with {fake} to look like {b}, but the site is really {}.", dom.registrable),
                    ),
                    None if scam || cheap || pseudo || (dom.hosting.is_some() && !dns) || words.login => f.add(
                        Level::Danger,
                        format!("Puts {b} in front of a different site. The address is really {}.", dom.registrable),
                    ),
                    None if dns && dom.hosting.is_some() => f.add(
                        Level::Warn,
                        format!("Puts {b} in front of a different site. The address is really {}.", dom.registrable),
                    ),
                    None if dns => {}
                    None => f.add(
                        Level::Warn,
                        format!("Puts {b} in front of a different site. The address is really {}.", dom.registrable),
                    ),
                },
                Place::Path => f.add(
                    Level::Danger,
                    format!(
                        "Uses the name {b} on a free page or form ({host}). {b} never collects your details this way."
                    ),
                ),
            }
            f.imitate(cat.site(i));
            named = true;
        } else if let Some((i, domain, _)) = words.misspelt.first().cloned() {
            let b = &cat.brands[i].name;
            f.add(Level::Danger, format!("Contains a misspelling of {domain}, the real {b} site."));
            f.imitate(Site { brand: b.clone(), domain });
            named = true;
        }
    }
    if let (Some(fake), false, false) = (&embedded, named, dns) {
        f.add(
            Level::Warn,
            format!("Has another address inside it ({fake}) to look real. The site is really {}.", dom.registrable),
        );
    }
    let hosted = dom.hosting.is_some() || path_hosted.is_some();
    if scam && !dns && (words.scam.len() >= 2 || cheap || pseudo || named || hosted) {
        let many = words.scam.len() >= 3 || (words.scam.len() >= 2 && (cheap || pseudo || hosted));
        f.add(
            if many && !named { Level::Danger } else { Level::Warn },
            format!("Contains words common in scam links: {}.", words.scam.join(", ")),
        );
    }
    if abused && !link.ip {
        f.add(Level::Warn, format!("Ends in .{tld}, a cheap ending that scam sites use a lot."));
    }
    if pseudo {
        f.add(
            Level::Warn,
            format!("Ends in .{}, which looks like a country ending but anyone can buy it.", dom.suffix),
        );
    }
    if let Some(h) = &dom.hosting {
        f.add(Level::Info, format!("Hosted on {h}, a free website service anyone can use."));
    }
    if let Some(h) = path_hosted {
        f.add(Level::Info, format!("Made with {h}, a free tool anyone can use to make pages and forms."));
    }
    if sub.len() >= 4 && !dns && !infra {
        f.add(Level::Warn, format!("Has an unusually long chain of names in front of {}.", dom.registrable));
    }
    if http && words.login {
        f.add(Level::Warn, "Asks you to sign in or verify over an unencrypted (http) connection.");
    }
    if let Some((stem, ext)) = &file {
        let mut name_words = Words::default();
        name_words.scan(cat, &stem.to_lowercase().replace(' ', "-"), Place::Path);
        let lure = !name_words.brands.is_empty() || !name_words.scam.is_empty();
        if matches!(ext.as_str(), "apk" | "xapk" | "apks") {
            f.add(
                Level::Danger,
                "Downloads an Android app (.apk) directly. Real bank, UPI and government apps only come from the Play Store.",
            );
        } else if ext == "js" {
            f.add(Level::Warn, "Points straight at a script file (.js).");
        } else if BLOCKED_FILES.contains(&ext.as_str()) {
            f.add(Level::Danger, format!("Downloads a script or shortcut (.{ext}) that runs as soon as it's opened."));
        } else if PROGRAM_FILES.contains(&ext.as_str()) {
            f.add(
                if lure { Level::Danger } else { Level::Warn },
                format!("Downloads a program (.{ext}) directly. Only install it if you went looking for it yourself."),
            );
        }
        if let (Some(i), true) = (
            name_words.brands.first().map(|(i, _)| *i),
            BLOCKED_FILES.contains(&ext.as_str()) || PROGRAM_FILES.contains(&ext.as_str()),
        ) {
            f.imitate(cat.site(i));
        }
    }
    done(f, &dom)
}

fn candidates(link: &Link) -> Vec<String> {
    let mut out = Vec::new();
    if link.ip {
        return out;
    }
    let mut h = link.ascii_host.clone();
    loop {
        out.push(h.clone());
        match h.find('.') {
            Some(i) if h[i + 1..].contains('.') => h = h[i + 1..].to_string(),
            _ => return out,
        }
    }
}

pub fn load_blocklist(path: &Path, links: &[Link]) -> Option<Blocklist> {
    let wanted: HashSet<String> = links.iter().flat_map(candidates).collect();
    let file = File::open(path).ok()?;
    let mut sites = 0;
    let mut blocked = HashSet::new();
    for line in BufReader::new(file).lines() {
        let Ok(line) = line else { break };
        let d = line.trim();
        if d.is_empty() {
            continue;
        }
        sites += 1;
        if wanted.contains(d) {
            blocked.insert(d.to_string());
        }
    }
    (sites > 0).then_some(Blocklist { sites, blocked })
}

pub fn check_links(
    links: &[Link],
    truncated: bool,
    cfg: &LinkCheckConfig,
    blocklist: Option<&Blocklist>,
    note: &str,
) -> LinkReport {
    let cat = Catalog::new(cfg);
    let results: Vec<LinkResult> = links
        .iter()
        .map(|l| {
            let blocked = blocklist.map(|b| candidates(l).iter().any(|c| b.blocked.contains(c)));
            analyse(l, &cat, blocked, false)
        })
        .collect();
    LinkReport {
        verdict: results.iter().map(|r| r.verdict).max().unwrap_or_default(),
        links: results,
        blocklist: BlocklistUse {
            checked: blocklist.is_some(),
            sites: blocklist.map(|b| b.sites).unwrap_or(0),
            note: note.to_string(),
        },
        truncated,
        limits: LIMITS.to_string(),
    }
}

pub fn check_text(cfg: &LinkCheckConfig, input: &str, blocklist: Option<&Blocklist>) -> LinkReport {
    let (links, truncated) = extract(input);
    let note = match blocklist {
        Some(b) => format!("Checked against {} known malware and phishing sites from Web Shield.", b.sites),
        None => "Not checked against the Web Shield blocklist.".to_string(),
    };
    check_links(&links, truncated, cfg, blocklist, &note)
}

pub fn check(home: &Home, cfg: &Config, input: &str) -> LinkReport {
    let (links, truncated) = extract(input);
    let (list, note) = if !cfg.web.enabled {
        (None, "Not checked against the blocklist: Web Shield is off.".to_string())
    } else if links.is_empty() {
        (None, String::new())
    } else {
        match load_blocklist(&super::blocklist_path(home), &links) {
            Some(b) => {
                let note = format!("Checked against {} known malware and phishing sites from Web Shield.", b.sites);
                (Some(b), note)
            }
            None => (None, "Not checked against the blocklist: it hasn't been downloaded yet.".to_string()),
        }
    };
    check_links(&links, truncated, &cfg.links, list.as_ref(), &note)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainVerdict {
    pub level: Level,
    pub reason: String,
    pub brand: Option<String>,
}

const DOMAIN_CACHE_SIZE: usize = 4096;

struct DomainCache {
    key: u64,
    catalog: Arc<Catalog>,
    results: HashMap<String, Option<DomainVerdict>>,
}

static DOMAIN_CACHE: OnceLock<Mutex<Option<DomainCache>>> = OnceLock::new();

fn config_key(cfg: &LinkCheckConfig) -> u64 {
    let mut h = DefaultHasher::new();
    cfg.extra_official.hash(&mut h);
    cfg.extra_shorteners.hash(&mut h);
    cfg.allow.hash(&mut h);
    h.finish()
}

fn evaluate_domain(cat: &Catalog, name: &str) -> Option<DomainVerdict> {
    let link = parse::parse(&format!("https://{name}"))?;
    if link.ip || !link.path.is_empty() || link.port.is_some() {
        return None;
    }
    let r = analyse(&link, cat, None, true);
    if r.official.is_some() {
        return None;
    }
    let worst = r.reasons.iter().find(|x| x.level > Level::Info)?;
    Some(DomainVerdict { level: worst.level, reason: worst.text.clone(), brand: r.imitates.map(|s| s.brand) })
}

pub fn domain_verdict(cfg: &LinkCheckConfig, domain: &str) -> Option<DomainVerdict> {
    let name = domain.trim().trim_end_matches('.').to_lowercase();
    if name.is_empty() || name.len() > 253 || !name.contains('.') {
        return None;
    }
    let key = config_key(cfg);
    let lock = DOMAIN_CACHE.get_or_init(|| Mutex::new(None));
    let catalog = {
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if state.as_ref().is_none_or(|c| c.key != key) {
            *state = Some(DomainCache { key, catalog: Arc::new(Catalog::new(cfg)), results: HashMap::new() });
        }
        let cache = state.as_ref()?;
        if let Some(hit) = cache.results.get(&name) {
            return hit.clone();
        }
        cache.catalog.clone()
    };
    let result = evaluate_domain(&catalog, &name);
    let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(cache) = state.as_mut().filter(|c| c.key == key) {
        if cache.results.len() >= DOMAIN_CACHE_SIZE {
            cache.results.clear();
        }
        cache.results.insert(name, result.clone());
    }
    result
}
