use crate::detection::yarapack::RuleChunk;
use anyhow::{bail, Result};
use boreal::compiler::{CompilerBuilder, CompilerParams};
use boreal::scanner::ScanParams;
use boreal::MetadataValue;
use std::fmt;
use std::path::Path;
use std::time::Duration;

pub const DISABLED: &[&str] = &[];

const MAX_AUTHOR: usize = 200;
const WEB_PAGE_RULES: &str = "ELCEEF_HTML_Smuggling_";
const BATCH_START_RULE: &str = "ELCEEF_BAT_Begin_Substring_Env";
const BATCH_START: usize = 128;
const MAX_PATH_CUTS: usize = 2;
const DRIVE_OR_SLASH: &[&str] = &["0,1%", "0,2%", "0,3%", "0,-1%"];
const SURE_SCORE: i64 = 70;
const SCRIPT_SOURCE_EXT: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "map", "json"];

fn is_script_source(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| SCRIPT_SOURCE_EXT.contains(&e.to_ascii_lowercase().as_str()))
}

fn only_trims_a_path(data: &[u8]) -> bool {
    let start = String::from_utf8_lossy(&data[..data.len().min(BATCH_START)]);
    let cuts: Vec<_> = start.split(":~").skip(1).collect();
    (1..=MAX_PATH_CUTS).contains(&cuts.len())
        && cuts.iter().all(|cut| DRIVE_OR_SLASH.iter().any(|known| cut.starts_with(known)))
}

fn skipped<'a>(path: &Path, data: &'a [u8]) -> impl Fn(&str) -> bool + 'a {
    let source = is_script_source(path);
    move |rule| (source && rule.starts_with(WEB_PAGE_RULES)) || (rule == BATCH_START_RULE && only_trims_a_path(data))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub threat: String,
    pub sure: bool,
}

pub struct YaraRules {
    scanner: boreal::Scanner,
    count: usize,
    max_bytes: u64,
}

impl fmt::Debug for YaraRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YaraRules").field("count", &self.count).field("max_bytes", &self.max_bytes).finish()
    }
}

fn compiler() -> boreal::Compiler {
    let mut c = CompilerBuilder::new().build();
    c.set_params(CompilerParams::default().disable_includes(true).fail_on_warnings(false));
    c
}

pub fn validate(imports: &[String], rules: &[RuleChunk]) -> (Vec<usize>, usize) {
    let head = imports.join("\n");
    let mut c = compiler();
    let mut good = Vec::with_capacity(rules.len());
    let mut rejected = 0;
    for (i, r) in rules.iter().enumerate() {
        match c.add_rules_str(format!("{head}\n{}", r.text)) {
            Ok(_) => good.push(i),
            Err(e) => {
                log::debug!("YARA rule {} rejected: {e:?}", r.name);
                rejected += 1;
            }
        }
    }
    (good, rejected)
}

impl YaraRules {
    pub fn compile(source: &str) -> Result<Self> {
        let mut c = compiler();
        if let Err(e) = c.add_rules_str(source) {
            bail!("YARA rules do not compile: {}", e);
        }
        let scanner = c.finalize();
        Ok(Self::wrap(scanner))
    }

    fn wrap(scanner: boreal::Scanner) -> Self {
        let count = scanner.rules().count();
        let mut this = Self { scanner, count, max_bytes: 32 * 1024 * 1024 };
        this.set_timeout(Duration::from_secs(5));
        this
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.scanner.set_scan_params(ScanParams::default().timeout_duration(Some(timeout)).string_max_nb_matches(100));
    }

    pub fn with_limits(mut self, max_bytes: u64, timeout: Duration) -> Self {
        self.max_bytes = max_bytes;
        self.set_timeout(timeout);
        self
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn scan(&self, data: &[u8]) -> Option<String> {
        self.examine_except(data, &|_| false).0.map(|m| m.threat)
    }

    pub fn scan_file_data(&self, path: &Path, data: &[u8]) -> Option<Match> {
        self.examine(path, data).0
    }

    pub fn examine(&self, path: &Path, data: &[u8]) -> (Option<Match>, bool) {
        self.examine_except(data, &skipped(path, data))
    }

    fn examine_except(&self, data: &[u8], skip: &dyn Fn(&str) -> bool) -> (Option<Match>, bool) {
        if data.len() as u64 > self.max_bytes || data.is_empty() {
            return (None, false);
        }
        let safe = crate::detection::petame::tame(data);
        let changed = matches!(safe, std::borrow::Cow::Owned(_));
        match self.scanner.scan_mem(&safe) {
            Ok(r) => (self.first_threat(r, skip), changed),
            Err((e, partial)) => {
                log::debug!("YARA scan stopped early: {e:?}");
                (self.first_threat(partial, skip), true)
            }
        }
    }

    pub fn sure_rules(&self, path: &Path, data: &[u8]) -> Vec<String> {
        if data.len() as u64 > self.max_bytes || data.is_empty() {
            return Vec::new();
        }
        let skip = skipped(path, data);
        let safe = crate::detection::petame::tame(data);
        let result = match self.scanner.scan_mem(&safe) {
            Ok(r) => r,
            Err((_, partial)) => partial,
        };
        let sure = result.rules.into_iter().filter(|r| r.matched && !skip(r.name) && self.is_sure(r.metadatas));
        sure.map(|r| r.name.to_string()).collect()
    }

    fn is_sure(&self, metadatas: &[boreal::Metadata]) -> bool {
        let score = metadatas.iter().find_map(|m| match m.value {
            MetadataValue::Integer(n) if self.scanner.get_string_symbol(m.name) == "score" => Some(n),
            _ => None,
        });
        score.is_none_or(|n| n >= SURE_SCORE)
    }

    fn first_threat(&self, result: boreal::scanner::ScanResult<'_>, skip: &dyn Fn(&str) -> bool) -> Option<Match> {
        let hits: Vec<_> = result.rules.into_iter().filter(|r| r.matched && !skip(r.name)).collect();
        let certain = hits.iter().position(|r| self.is_sure(r.metadatas));
        let rule = hits.get(certain.unwrap_or(0))?;
        let author = rule.metadatas.iter().find_map(|m| {
            if self.scanner.get_string_symbol(m.name) != "author" {
                return None;
            }
            match m.value {
                MetadataValue::Bytes(b) => Some(String::from_utf8_lossy(self.scanner.get_bytes_symbol(b)).into_owned()),
                _ => None,
            }
        });
        let author = author.map(|a| {
            a.trim().chars().take(MAX_AUTHOR).map(|c| if c.is_control() { ' ' } else { c }).collect::<String>()
        });
        let threat = match author.filter(|a| !a.trim().is_empty()) {
            Some(a) => format!("YARA.{} (rule by {})", rule.name, a.trim()),
            None => format!("YARA.{}", rule.name),
        };
        Some(Match { threat, sure: certain.is_some() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::yarapack;

    #[test]
    fn web_page_rules_do_not_apply_to_script_sources() {
        let page = "rule ELCEEF_HTML_Smuggling_A { strings: $a = \"MARK-PAGE\" condition: $a }\n";
        let other = "rule Other { strings: $a = \"MARK-OTHER\" condition: $a }\n";
        let rules = YaraRules::compile(&format!("{page}{other}")).unwrap();
        for name in ["jspdf.es.js", "jspdf.es.js.map", "a.MJS"] {
            assert_eq!(rules.scan_file_data(Path::new(name), b"MARK-PAGE"), None, "{name}");
            let found = rules.scan_file_data(Path::new(name), b"MARK-PAGE MARK-OTHER");
            assert_eq!(found, Some(Match { threat: "YARA.Other".into(), sure: true }));
        }
        for name in ["invoice.html", "invoice.htm", "mail.eml", "noext"] {
            assert!(rules.scan_file_data(Path::new(name), b"MARK-PAGE").is_some(), "{name}");
        }
    }

    const RULES: &str = "import \"pe\"\n\nrule Test_Marker\n{\n\tmeta:\n\t\tauthor = \"Alice\"\n\tstrings:\n\t\t$a = \"DWARPAL-YARA-TEST-MARKER\"\n\tcondition:\n\t\t$a\n}\n\nrule Test_Pe\n{\n\tcondition:\n\t\tuint16(0) == 0x5A4D and pe.number_of_sections > 200\n}\n";

    #[test]
    fn weak_rules_only_hint_and_never_hide_a_strong_one() {
        let rule = |name: &str, score: &str, mark: &str| {
            format!("rule {name} {{ meta: {score} strings: $a = \"{mark}\" condition: $a }}\n")
        };
        let source = [
            rule("Weak", "score = 65", "MARK-WEAK"),
            rule("Strong", "score = 75", "MARK-STRONG"),
            rule("Plain", "author = \"x\"", "MARK-PLAIN"),
        ];
        let rules = YaraRules::compile(&source.concat()).unwrap();
        let found = |data: &[u8]| rules.examine(Path::new("a.bin"), data).0.map(|m| (m.threat, m.sure));
        assert_eq!(found(b"MARK-WEAK"), Some(("YARA.Weak".into(), false)));
        assert_eq!(found(b"MARK-WEAK MARK-STRONG"), Some(("YARA.Strong".into(), true)));
        assert_eq!(found(b"MARK-PLAIN"), Some(("YARA.Plain (rule by x)".into(), true)));
        assert_eq!(found(b"nothing"), None);
    }

    #[test]
    fn taking_the_drive_letter_in_a_batch_file_is_normal() {
        let rule = format!("rule {BATCH_START_RULE} {{ strings: $a = \"echo off\" condition: $a }}\n");
        let rules = YaraRules::compile(&rule).unwrap();
        let found = |text: &str| rules.examine(Path::new("install.bat"), text.as_bytes()).0.is_some();
        assert!(!found("@echo off\r\nset cur_path=%~dp0\r\nset drv=%cur_path:~0,2%\r\n%drv%\r\n"));
        assert!(!found("@echo off\r\nset here=%~dp0\r\nset here=%here:~0,-1%\r\n"));
        assert!(found("@echo off\r\n%x:~14,1%%x:~0,1%%x:~7,1% a=b\r\n"));
        assert!(found("@echo off\r\n%a:~0,1%%b:~0,1%%c:~0,1% x\r\n"));
        assert!(found("@echo off\r\nset a=1\r\n"));
    }

    #[test]
    fn compiles_and_scans_with_limits() {
        let rules = YaraRules::compile(RULES).unwrap();
        assert_eq!(rules.count(), 2);
        assert_eq!(rules.scan(b"xx DWARPAL-YARA-TEST-MARKER yy").as_deref(), Some("YARA.Test_Marker (rule by Alice)"));
        assert_eq!(rules.scan(b"MZ clean bytes"), None);
        let small = YaraRules::compile(RULES).unwrap().with_limits(10, Duration::from_secs(1));
        assert_eq!(small.max_bytes(), 10);
        assert_eq!(small.scan(b"DWARPAL-YARA-TEST-MARKER"), None);
        assert!(YaraRules::compile("rule Broken { condition: nosuch.x }").is_err());
    }

    #[test]
    fn validation_drops_broken_rules_and_includes() {
        let chunks = vec![
            yarapack::RuleChunk {
                name: "Good".into(),
                repo: "r".into(),
                text: "rule Good { condition: true }\n".into(),
            },
            yarapack::RuleChunk {
                name: "Bad".into(),
                repo: "r".into(),
                text: "rule Bad { condition: nosuch.x }\n".into(),
            },
            yarapack::RuleChunk {
                name: "Inc".into(),
                repo: "r".into(),
                text: "include \"C:/x.yar\"\nrule Inc { condition: true }\n".into(),
            },
        ];
        let (good, rejected) = validate(&["import \"pe\"".into()], &chunks);
        assert_eq!(good, vec![0]);
        assert_eq!(rejected, 2);
    }
}
