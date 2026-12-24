use anyhow::{bail, Result};
use sha1::{Digest, Sha1};
use std::io::Read;
use std::time::Duration;
use zeroize::Zeroizing;

const RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";
const AGENT: &str = "Dwarpal";
const PREFIX: usize = 5;
const SUFFIX: usize = 35;
const MAX_ANSWER: u64 = 512 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);
const ODD_ANSWER: &str =
    "The leak check service sent an answer Dwarpal doesn't understand, so the password was not checked";
const OFFLINE: &str = "The leak check service can't be reached. Check your internet connection and try again";

pub const WHAT_IS_SENT: &str =
    "Dwarpal turns the password into a SHA-1 fingerprint on this PC and sends only the first 5 of its 40 \
     characters to the free Pwned Passwords service (api.pwnedpasswords.com). Many different passwords share \
     those 5 characters. The service answers with every known match, and Dwarpal compares the rest here. \
     The password itself never leaves this PC and is not saved.";

fn fingerprint(password: &str) -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 20]);
    raw.copy_from_slice(Sha1::digest(password.as_bytes()).as_slice());
    Zeroizing::new(hex::encode_upper(raw.as_slice()))
}

fn parse_line(line: &str) -> Option<(&str, u64)> {
    let (suffix, count) = line.trim().split_once(':')?;
    if suffix.len() != SUFFIX || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    count.trim().replace(',', "").parse().ok().map(|n| (suffix, n))
}

fn times_seen(answer: &str, suffix: &str) -> Result<u64> {
    let mut lines = 0usize;
    let mut seen = 0u64;
    for (other, count) in answer.lines().filter_map(parse_line) {
        lines += 1;
        if other.eq_ignore_ascii_case(suffix) {
            seen = seen.max(count);
        }
    }
    if lines == 0 {
        bail!("{ODD_ANSWER}");
    }
    Ok(seen)
}

pub fn check_with(password: &str, fetch: impl FnOnce(&str) -> Result<String>) -> Result<u64> {
    if password.is_empty() {
        bail!("Type a password first");
    }
    let print = fingerprint(password);
    let (prefix, suffix) = print.split_at(PREFIX);
    times_seen(&fetch(prefix)?, suffix)
}

pub fn check(password: &str) -> Result<u64> {
    check_with(password, fetch)
}

fn fetch(prefix: &str) -> Result<String> {
    let agent = ureq::AgentBuilder::new().timeout(TIMEOUT).redirects(0).build();
    let answer = agent.get(&format!("{RANGE_URL}{prefix}")).set("User-Agent", AGENT).set("Add-Padding", "true").call();
    let response = match answer {
        Ok(r) if r.status() == 200 => r,
        Ok(_) => bail!("{ODD_ANSWER}"),
        Err(ureq::Error::Status(429 | 500..=599, _)) => {
            bail!("The leak check service is busy. Try again in a few minutes")
        }
        Err(ureq::Error::Status(..)) => bail!("{ODD_ANSWER}"),
        Err(ureq::Error::Transport(_)) => bail!("{OFFLINE}"),
    };
    let mut data = Vec::new();
    if response.into_reader().take(MAX_ANSWER + 1).read_to_end(&mut data).is_err() {
        bail!("{OFFLINE}");
    }
    if data.len() as u64 > MAX_ANSWER {
        bail!("{ODD_ANSWER}");
    }
    match String::from_utf8(data) {
        Ok(text) => Ok(text),
        Err(_) => bail!("{ODD_ANSWER}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "dwarpal made-up sample";

    fn split(password: &str) -> (String, String) {
        let print = fingerprint(password);
        (print[..PREFIX].to_string(), print[PREFIX..].to_string())
    }

    #[test]
    fn the_fingerprint_is_sha1_in_capitals() {
        assert_eq!(fingerprint("abc").as_str(), "A9993E364706816ABA3E25717850C26C9CD0D89D");
        assert_eq!(split(SAMPLE).1.len(), SUFFIX);
    }

    #[test]
    fn only_five_characters_are_sent() {
        let (prefix, suffix) = split(SAMPLE);
        let n = check_with(SAMPLE, |sent| {
            assert_eq!(sent, prefix);
            assert_eq!(sent.len(), 5);
            Ok(format!("{}:3\r\n{suffix}:1234\r\n{}:0", "0".repeat(35), "F".repeat(35)))
        });
        assert_eq!(n.unwrap(), 1234);
    }

    #[test]
    fn padding_and_strangers_are_not_a_match() {
        let (_, suffix) = split(SAMPLE);
        let pad = format!("{suffix}:0\r\n{}:9\r\n", "A".repeat(35));
        assert_eq!(check_with(SAMPLE, |_| Ok(pad)).unwrap(), 0);
        assert_eq!(check_with(SAMPLE, |_| Ok(format!("{}:9", "A".repeat(35)))).unwrap(), 0);
        let lower = format!("{}:7", suffix.to_lowercase());
        assert_eq!(check_with(SAMPLE, |_| Ok(lower)).unwrap(), 7);
    }

    #[test]
    fn a_strange_answer_is_never_reported_as_safe() {
        for bad in
            ["", "<html>blocked</html>", "short:1", "\u{0}\u{0}:::", ":", "GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG:1"]
        {
            assert!(check_with(SAMPLE, |_| Ok(bad.to_string())).is_err(), "{bad:?}");
        }
        assert!(check_with("", |_| panic!("nothing may be sent")).is_err());
    }

    #[test]
    fn errors_do_not_repeat_the_password() {
        let e = check_with(SAMPLE, |_| bail!("{OFFLINE}")).unwrap_err();
        assert!(!format!("{e:#}").contains(SAMPLE));
    }
}
