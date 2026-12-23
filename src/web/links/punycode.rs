const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;
const PREFIX: &str = "xn--";

fn adapt(delta: u32, points: u32, first: bool) -> u32 {
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + ((BASE - TMIN + 1) * delta) / (delta + SKEW)
}

fn threshold(k: u32, bias: u32) -> u32 {
    if k <= bias {
        TMIN
    } else if k >= bias + TMAX {
        TMAX
    } else {
        k - bias
    }
}

fn digit_value(b: u8) -> Option<u32> {
    match b {
        b'a'..=b'z' => Some((b - b'a') as u32),
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'0'..=b'9' => Some((b - b'0') as u32 + 26),
        _ => None,
    }
}

fn digit_char(d: u32) -> char {
    if d < 26 {
        (b'a' + d as u8) as char
    } else {
        (b'0' + (d - 26) as u8) as char
    }
}

pub fn decode(input: &str) -> Option<String> {
    let (basic, extended) = match input.rfind('-') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => ("", input),
    };
    if !basic.is_ascii() || !extended.is_ascii() {
        return None;
    }
    let mut out: Vec<char> = basic.chars().collect();
    let mut n = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut bytes = extended.bytes().peekable();
    while bytes.peek().is_some() {
        let old_i = i;
        let mut w: u32 = 1;
        let mut k = BASE;
        loop {
            let digit = digit_value(bytes.next()?)?;
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = threshold(k, bias);
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = out.len() as u32 + 1;
        bias = adapt(i - old_i, len, old_i == 0);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, char::from_u32(n)?);
        i += 1;
    }
    Some(out.into_iter().collect())
}

pub fn encode(input: &str) -> Option<String> {
    let points: Vec<u32> = input.chars().map(|c| c as u32).collect();
    let mut out: String = input.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    let mut handled = basic;
    if basic > 0 {
        out.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    while (handled as usize) < points.len() {
        let m = *points.iter().filter(|&&c| c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
        n = m;
        for &c in &points {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = threshold(k, bias);
                    if q < t {
                        break;
                    }
                    out.push(digit_char(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit_char(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n += 1;
    }
    Some(out)
}

pub fn label_to_unicode(label: &str) -> String {
    match label.get(..PREFIX.len()) {
        Some(p) if p.eq_ignore_ascii_case(PREFIX) => {
            decode(&label[PREFIX.len()..]).filter(|s| !s.is_empty()).unwrap_or_else(|| label.to_string())
        }
        _ => label.to_string(),
    }
}

pub fn label_to_ascii(label: &str) -> String {
    if label.is_ascii() {
        return label.to_string();
    }
    match encode(label) {
        Some(e) => format!("{PREFIX}{e}"),
        None => label.to_string(),
    }
}

pub fn to_unicode(host: &str) -> String {
    host.split('.').map(label_to_unicode).collect::<Vec<_>>().join(".")
}

pub fn to_ascii(host: &str) -> String {
    host.split('.').map(label_to_ascii).collect::<Vec<_>>().join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_vectors_round_trip() {
        for (plain, coded) in [
            ("münchen", "mnchen-3ya"),
            ("bücher", "bcher-kva"),
            ("пример", "e1afmkfd"),
            ("भारत", "h2brj9c"),
            ("аррӏе", "80ak6aa92e"),
        ] {
            assert_eq!(encode(plain).as_deref(), Some(coded), "{plain}");
            assert_eq!(decode(coded).as_deref(), Some(plain), "{coded}");
        }
    }

    #[test]
    fn hosts_convert_label_by_label() {
        assert_eq!(to_unicode("xn--80ak6aa92e.com"), "аррӏе.com");
        assert_eq!(to_ascii("аррӏе.com"), "xn--80ak6aa92e.com");
        assert_eq!(to_unicode("XN--mnchen-3ya.de"), "münchen.de");
        assert_eq!(to_ascii("plain.example.in"), "plain.example.in");
    }

    #[test]
    fn garbage_is_left_alone() {
        assert_eq!(decode("!!!"), None);
        assert_eq!(label_to_unicode("xn--"), "xn--");
        assert_eq!(label_to_unicode("xn--zzzzzzzzzzzzzzzzzzzzzzz"), "xn--zzzzzzzzzzzzzzzzzzzzzzz");
    }
}
