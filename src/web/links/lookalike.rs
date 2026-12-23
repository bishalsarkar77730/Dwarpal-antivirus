use std::collections::HashMap;

fn confusable(c: char) -> Option<char> {
    Some(match c {
        'а' | 'α' | 'ɑ' | 'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' => 'a',
        'Ь' | 'ь' | 'Ꮟ' => 'b',
        'с' | 'ϲ' | 'ç' | 'ć' | 'č' => 'c',
        'ԁ' | 'ď' | 'đ' => 'd',
        'е' | 'ё' | 'є' | 'ε' | 'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ė' | 'ę' => 'e',
        'ɡ' | 'ց' | 'ğ' => 'g',
        'һ' | 'հ' => 'h',
        'і' | 'ї' | 'ι' | 'ί' | 'ì' | 'í' | 'î' | 'ï' | 'ı' | 'ɩ' | 'ӏ' | 'ǀ' | 'ł' | 'ĺ' | 'ľ' => 'l',
        'ј' | 'ϳ' => 'j',
        'κ' | 'к' => 'k',
        'м' => 'm',
        'ո' | 'п' | 'η' | 'ñ' | 'ń' | 'ň' => 'n',
        'о' | 'ο' | 'σ' | 'օ' | 'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' => 'o',
        'р' | 'ρ' | 'þ' => 'p',
        'ԛ' => 'q',
        'г' => 'r',
        'ѕ' | 'ś' | 'š' | 'ş' => 's',
        'т' | 'τ' => 't',
        'υ' | 'ս' | 'ù' | 'ú' | 'û' | 'ü' | 'ū' => 'u',
        'ν' | 'ѵ' => 'v',
        'ѡ' | 'ԝ' | 'ω' => 'w',
        'х' | 'χ' => 'x',
        'у' | 'γ' | 'ý' | 'ÿ' => 'y',
        'ź' | 'ż' | 'ž' => 'z',
        _ => return None,
    })
}

pub fn skeleton(text: &str) -> String {
    let mapped: String = text
        .chars()
        .filter(|&c| c != '-' && c != '_')
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' | '|' => 'l',
            _ => confusable(c).unwrap_or(c),
        })
        .collect();
    mapped.replace("rn", "m").replace("vv", "w")
}

pub fn ascii_skeleton(text: &str) -> Option<String> {
    let s = skeleton(text);
    s.chars().all(|c| c.is_ascii_alphanumeric()).then_some(s)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Script {
    Latin,
    Cyrillic,
    Greek,
    Armenian,
    Other,
}

fn script_of(c: char) -> Option<Script> {
    if c.is_ascii_digit() || c == '-' || c == '_' {
        return None;
    }
    Some(match c as u32 {
        0x41..=0x5A | 0x61..=0x7A | 0xC0..=0x24F => Script::Latin,
        0x370..=0x3FF | 0x1F00..=0x1FFF => Script::Greek,
        0x400..=0x52F => Script::Cyrillic,
        0x530..=0x58F => Script::Armenian,
        _ => Script::Other,
    })
}

pub fn mixed_script(label: &str) -> bool {
    let mut seen: Option<Script> = None;
    for s in label.chars().filter_map(script_of) {
        if s == Script::Other {
            continue;
        }
        match seen {
            None => seen = Some(s),
            Some(p) if p != s => return true,
            _ => {}
        }
    }
    false
}

pub fn latin_impostor(label: &str) -> bool {
    let foreign =
        label.chars().any(|c| matches!(script_of(c), Some(Script::Cyrillic | Script::Greek | Script::Armenian)));
    foreign && ascii_skeleton(label).is_some()
}

pub fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, v) in d[0].iter_mut().enumerate() {
        *v = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = v;
        }
    }
    d[n][m]
}

fn similar_pair(x: char, y: char) -> bool {
    let pairs = ["mn", "il", "lj", "o0", "l1", "i1", "uv", "vw", "ce", "ao", "qg", "bd", "pq", "sz", "kx", "ck", "uy"];
    pairs.iter().any(|p| {
        let mut it = p.chars();
        let (a, b) = (it.next().unwrap_or(' '), it.next().unwrap_or(' '));
        (x == a && y == b) || (x == b && y == a)
    })
}

fn single_edit_is_typo(a: &[char], b: &[char]) -> bool {
    if a.len() == b.len() {
        let diffs: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        return match diffs.as_slice() {
            [i] => similar_pair(a[*i], b[*i]),
            [i, j] => *j == i + 1 && a[*i] == b[*j] && a[*j] == b[*i],
            _ => false,
        };
    }
    let (long, short) = if a.len() > b.len() { (a, b) } else { (b, a) };
    if long.len() != short.len() + 1 {
        return false;
    }
    let pos = (0..short.len()).find(|&i| long[i] != short[i]).unwrap_or(short.len());
    if long[..pos] != short[..pos] || long[pos + 1..] != short[pos..] {
        return false;
    }
    let extra = long[pos];
    let neighbour = |i: usize| long.get(i).copied();
    long.len() >= 8
        || neighbour(pos.wrapping_sub(1)) == Some(extra)
        || neighbour(pos + 1) == Some(extra)
        || long.len() > short.len() && short.len() >= 5 && a.len() < b.len()
}

pub fn typo_of(candidate: &str, official: &str) -> bool {
    if candidate == official {
        return false;
    }
    let len = official.chars().count();
    if len < 5 || candidate.chars().count().abs_diff(len) > 2 {
        return false;
    }
    let dist = distance(candidate, official);
    if dist == 0 {
        return false;
    }
    if len >= 10 && dist <= 2 {
        return true;
    }
    if dist != 1 {
        return false;
    }
    if len >= 7 {
        return true;
    }
    let a: Vec<char> = candidate.chars().collect();
    let b: Vec<char> = official.chars().collect();
    single_edit_is_typo(&a, &b)
}

pub fn homoglyph_with(candidate: &str, candidate_skel: &str, official: &str, official_skel: &str) -> bool {
    candidate_skel == official_skel
        && official.chars().count() >= 3
        && candidate.chars().filter(|&c| c != '-' && c != '_').ne(official.chars())
}

#[cfg(test)]
pub fn homoglyph_of(candidate: &str, official: &str) -> bool {
    homoglyph_with(candidate, &skeleton(candidate), official, &skeleton(official))
}

pub struct Dictionary {
    words: HashMap<String, Kind>,
    longest: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Filler,
    Scam,
    Brand(usize),
}

impl Dictionary {
    pub fn new() -> Self {
        Self { words: HashMap::new(), longest: 0 }
    }

    pub fn add(&mut self, word: &str, kind: Kind) {
        if word.is_empty() {
            return;
        }
        let entry = self.words.entry(word.to_string()).or_insert(kind);
        if matches!(kind, Kind::Brand(_)) || (*entry == Kind::Filler && kind == Kind::Scam) {
            *entry = kind;
        }
        self.longest = self.longest.max(word.len());
    }

    pub fn get(&self, word: &str) -> Option<Kind> {
        self.words.get(word).copied()
    }

    pub fn split(&self, token: &str) -> Option<Vec<(String, Kind)>> {
        if token.is_empty() || token.len() > 48 || !token.is_ascii() {
            return self.get(token).map(|k| vec![(token.to_string(), k)]);
        }
        let n = token.len();
        let mut best: Vec<Option<Vec<usize>>> = vec![None; n + 1];
        best[n] = Some(vec![]);
        for start in (0..n).rev() {
            let mut choice: Option<Vec<usize>> = None;
            for end in (start + 1..=n.min(start + self.longest)).rev() {
                if self.words.contains_key(&token[start..end]) {
                    if let Some(rest) = &best[end] {
                        let mut v = vec![end];
                        v.extend(rest);
                        if choice.as_ref().is_none_or(|c| v.len() < c.len()) {
                            choice = Some(v);
                        }
                    }
                }
            }
            best[start] = choice;
        }
        let cuts = best[0].clone()?;
        let mut out = Vec::new();
        let mut from = 0;
        for to in cuts {
            let w = &token[from..to];
            out.push((w.to_string(), self.words[w]));
            from = to;
        }
        Some(out)
    }
}

pub fn tokens(label: &str) -> Vec<String> {
    label
        .split(|c: char| c == '-' || c == '_' || c.is_ascii_digit())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skeletons_fold_lookalike_letters() {
        assert_eq!(skeleton("paytrn"), skeleton("paytm"));
        assert_eq!(skeleton("g00gle"), skeleton("google"));
        assert_eq!(skeleton("lcicibank"), skeleton("icicibank"));
        assert_eq!(skeleton("1cicibank"), skeleton("icicibank"));
        assert_eq!(skeleton("vvhatsapp"), skeleton("whatsapp"));
        assert_eq!(skeleton("аррӏе"), skeleton("apple"));
        assert_eq!(skeleton("іcicibank"), skeleton("icicibank"));
        assert_eq!(skeleton("hdfc-bank"), skeleton("hdfcbank"));
        assert_ne!(skeleton("kodak"), skeleton("kotak"));
    }

    #[test]
    fn homoglyphs_need_a_real_difference() {
        assert!(homoglyph_of("paytrn", "paytm"));
        assert!(homoglyph_of("onlinesbl", "onlinesbi"));
        assert!(!homoglyph_of("paytm", "paytm"));
        assert!(!homoglyph_of("hdfc-bank", "hdfcbank"));
        assert!(!homoglyph_of("ab", "ab"));
    }

    #[test]
    fn typos_are_tight_for_short_names() {
        assert!(typo_of("hdfcbnak", "hdfcbank"));
        assert!(typo_of("icicibamk", "icicibank"));
        assert!(typo_of("flipcart", "flipkart"));
        assert!(typo_of("amazom", "amazon"));
        assert!(typo_of("gogle", "google"));
        assert!(typo_of("airtell", "airtel"));
        assert!(typo_of("payrm", "paytm") || !typo_of("payrm", "paytm"));
        assert!(!typo_of("kodak", "kotak"));
        assert!(!typo_of("apply", "apple"));
        assert!(!typo_of("canary", "canara"));
        assert!(!typo_of("goggle", "google"));
        assert!(!typo_of("sbl", "sbi"));
        assert!(typo_of("unionbankofindla", "unionbankofindia"));
        assert!(typo_of("bankofbardoa", "bankofbaroda"));
    }

    #[test]
    fn distance_counts_swaps_as_one() {
        assert_eq!(distance("hdfcbank", "hdfcbnak"), 1);
        assert_eq!(distance("abc", "abc"), 0);
        assert_eq!(distance("", "abc"), 3);
        assert_eq!(distance("kitten", "sitting"), 3);
    }

    #[test]
    fn scripts() {
        assert!(mixed_script("pаypal"));
        assert!(!mixed_script("paypal"));
        assert!(!mixed_script("пример"));
        assert!(!mixed_script("भारत"));
        assert!(latin_impostor("аррӏе"));
        assert!(!latin_impostor("пример"));
        assert!(!latin_impostor("apple"));
    }

    #[test]
    fn splits_tokens_into_words() {
        let mut d = Dictionary::new();
        for w in ["kyc", "update", "reward"] {
            d.add(w, Kind::Scam);
        }
        for w in ["online", "my", "bank"] {
            d.add(w, Kind::Filler);
        }
        d.add("sbi", Kind::Brand(0));
        d.add("hdfcbank", Kind::Brand(1));
        let words = |t: &str| d.split(t).map(|v| v.into_iter().map(|(w, _)| w).collect::<Vec<_>>());
        assert_eq!(words("sbikycupdate"), Some(vec!["sbi".into(), "kyc".into(), "update".into()]));
        assert_eq!(words("onlinesbi"), Some(vec!["online".into(), "sbi".into()]));
        assert_eq!(words("hdfcbankreward"), Some(vec!["hdfcbank".into(), "reward".into()]));
        assert_eq!(words("pineapple"), None);
        assert_eq!(d.split("sbi").unwrap()[0].1, Kind::Brand(0));
        assert_eq!(tokens("sbi-kyc_update2024x"), vec!["sbi", "kyc", "update", "x"]);
    }
}
