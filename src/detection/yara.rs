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
const SCRIPT_SOURCE_EXT: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "map", "json"];

fn is_script_source(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| SCRIPT_SOURCE_EXT.contains(&e.to_ascii_lowercase().as_str()))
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
        self.scan_except(data, &|_| false)
    }

    pub fn scan_file_data(&self, path: &Path, data: &[u8]) -> Option<String> {
        self.examine(path, data).0
    }

    pub fn examine(&self, path: &Path, data: &[u8]) -> (Option<String>, bool) {
        let source = is_script_source(path);
        self.examine_except(data, &|rule| source && rule.starts_with(WEB_PAGE_RULES))
    }

    fn scan_except(&self, data: &[u8], skip: &dyn Fn(&str) -> bool) -> Option<String> {
        self.examine_except(data, skip).0
    }

    fn examine_except(&self, data: &[u8], skip: &dyn Fn(&str) -> bool) -> (Option<String>, bool) {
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

    fn first_threat(&self, result: boreal::scanner::ScanResult<'_>, skip: &dyn Fn(&str) -> bool) -> Option<String> {
        let rule = result.rules.into_iter().find(|r| r.matched && !skip(r.name))?;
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
        Some(match author.filter(|a| !a.trim().is_empty()) {
            Some(a) => format!("YARA.{} (rule by {})", rule.name, a.trim()),
            None => format!("YARA.{}", rule.name),
        })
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
            assert_eq!(rules.scan_file_data(Path::new(name), b"MARK-PAGE MARK-OTHER").as_deref(), Some("YARA.Other"));
        }
        for name in ["invoice.html", "invoice.htm", "mail.eml", "noext"] {
            assert!(rules.scan_file_data(Path::new(name), b"MARK-PAGE").is_some(), "{name}");
        }
    }

    const RULES: &str = "import \"pe\"\n\nrule Test_Marker\n{\n\tmeta:\n\t\tauthor = \"Alice\"\n\tstrings:\n\t\t$a = \"DWARPAL-YARA-TEST-MARKER\"\n\tcondition:\n\t\t$a\n}\n\nrule Test_Pe\n{\n\tcondition:\n\t\tuint16(0) == 0x5A4D and pe.number_of_sections > 200\n}\n";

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
