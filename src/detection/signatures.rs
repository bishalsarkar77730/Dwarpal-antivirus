use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashSig {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternSig {
    pub name: String,
    pub hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicSig {
    pub name: String,
    pub hex: String,
    pub score: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SignatureFile {
    pub version: u32,
    pub hashes: Vec<HashSig>,
    pub patterns: Vec<PatternSig>,
    pub heuristics: Vec<HeuristicSig>,
    pub packages: Vec<crate::devguard::intel::PackageSig>,
}

pub const TEST_FILE: &str = "EICAR-Test-File";
const TEST_FILE_MAX: usize = 128;

impl SignatureFile {
    pub fn builtin() -> Self {
        let pat = |name: &str, hex: &str| PatternSig { name: name.into(), hex: hex.into() };
        let heur = |name: &str, hex: &str, score| HeuristicSig { name: name.into(), hex: hex.into(), score };
        SignatureFile {
            version: 1,
            hashes: vec![],
            patterns: vec![
                pat(TEST_FILE, "45494341522d5354414e444152442d414e544956495255532d544553542d46494c45"),
                pat("Dwarpal.SelfTest", "4457415250414c2d53454c46544553542d4d414c574152452d5349474e4154555245"),
            ],
            heuristics: vec![
                heur("Ransom.ShadowCopyWipe", "76737361646d696e2064656c65746520736861646f7773", 45),
                heur("Ransom.WmicShadowWipe", "736861646f77636f70792064656c657465", 45),
                heur("Ransom.DisableRecovery", "7265636f76657279656e61626c6564206e6f", 40),
                heur("Ransom.Note", "796f75722066696c65732068617665206265656e20656e63727970746564", 40),
                heur("Inject.RemoteMemory", "5669727475616c416c6c6f634578", 10),
                heur("Inject.RemoteWrite", "577269746550726f636573734d656d6f7279", 15),
                heur("Inject.RemoteStart", "43726561746552656d6f7465546872656164", 20),
                heur("Script.EncodedCommand", "2d456e636f646564436f6d6d616e64", 20),
                heur("Script.DownloadString", "446f776e6c6f6164537472696e6728", 20),
                heur("Script.HiddenWindow", "2d57696e646f775374796c652048696464656e", 15),
                heur("Persist.RunKey", "43757272656e7456657273696f6e5c52756e", 15),
                heur("Cred.Dumper", "73656b75726c73613a3a", 45),
            ],
            packages: vec![],
        }
    }

    pub fn load_or_builtin(path: &Path) -> Result<Self> {
        if path.exists() {
            crate::util::read_json(path)
        } else {
            Ok(Self::builtin())
        }
    }
}

#[derive(Debug)]
pub struct SignatureDb {
    hashes: HashMap<String, String>,
    patterns: Option<AhoCorasick>,
    pattern_names: Vec<String>,
    heuristics: Option<AhoCorasick>,
    heuristic_meta: Vec<(String, u32)>,
}

impl SignatureDb {
    pub fn new(file: &SignatureFile) -> Result<Self> {
        let hashes = file.hashes.iter().map(|h| (h.sha256.trim().to_ascii_lowercase(), h.name.clone())).collect();

        let mut needles = Vec::new();
        let mut pattern_names = Vec::new();
        for p in &file.patterns {
            needles.push(hex::decode(p.hex.trim()).with_context(|| format!("bad hex in pattern {}", p.name))?);
            pattern_names.push(p.name.clone());
        }
        let patterns = if needles.is_empty() { None } else { Some(AhoCorasick::new(&needles)?) };

        let mut heur_needles = Vec::new();
        let mut heuristic_meta = Vec::new();
        for h in &file.heuristics {
            let ascii = hex::decode(h.hex.trim()).with_context(|| format!("bad hex in heuristic {}", h.name))?;
            let wide: Vec<u8> = ascii.iter().flat_map(|&b| [b, 0]).collect();
            heur_needles.push(ascii);
            heur_needles.push(wide);
            heuristic_meta.push((h.name.clone(), h.score));
        }
        let heuristics = if heur_needles.is_empty() {
            None
        } else {
            Some(AhoCorasickBuilder::new().ascii_case_insensitive(true).build(&heur_needles)?)
        };

        Ok(Self { hashes, patterns, pattern_names, heuristics, heuristic_meta })
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        (self.hashes.len(), self.pattern_names.len(), self.heuristic_meta.len())
    }

    pub fn lookup_hash(&self, sha256: &str) -> Option<&str> {
        self.hashes.get(sha256).map(String::as_str)
    }

    pub fn find_pattern(&self, data: &[u8]) -> Option<&str> {
        let ac = self.patterns.as_ref()?;
        ac.find_iter(data)
            .map(|m| self.pattern_names[m.pattern().as_usize()].as_str())
            .find(|name| *name != TEST_FILE || data.len() <= TEST_FILE_MAX)
    }

    pub fn heuristic_hits(&self, data: &[u8]) -> Vec<(&str, u32)> {
        let Some(ac) = self.heuristics.as_ref() else { return vec![] };
        let mut seen = vec![false; self.heuristic_meta.len()];
        for m in ac.find_overlapping_iter(data) {
            seen[m.pattern().as_usize() / 2] = true;
        }
        seen.iter()
            .enumerate()
            .filter(|(_, hit)| **hit)
            .map(|(i, _)| (self.heuristic_meta[i].0.as_str(), self.heuristic_meta[i].1))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_test_file_counts_only_as_a_file_of_its_own() {
        let db = SignatureDb::new(&SignatureFile::builtin()).unwrap();
        let file = SignatureFile::builtin();
        let mark = hex::decode(&file.patterns.iter().find(|p| p.name == TEST_FILE).unwrap().hex).unwrap();
        let own = [b"X5O!".as_slice(), &mark, b"!$H+H*\r\n"].concat();
        assert_eq!(db.find_pattern(&own), Some(TEST_FILE));
        let code = [b"const sample = '".as_slice(), &mark, b"';\n", " ".repeat(200).as_bytes()].concat();
        assert_eq!(db.find_pattern(&code), None);
        let selftest = hex::decode(&file.patterns.iter().find(|p| p.name != TEST_FILE).unwrap().hex).unwrap();
        assert!(db.find_pattern(&[code, selftest].concat()).is_some_and(|n| n != TEST_FILE));
    }

    #[test]
    fn rule_names_never_contain_what_they_look_for() {
        let file = SignatureFile::builtin();
        let rules =
            file.heuristics.iter().map(|h| (&h.name, &h.hex)).chain(file.patterns.iter().map(|p| (&p.name, &p.hex)));
        let phrases: Vec<String> =
            rules.clone().map(|(_, h)| String::from_utf8_lossy(&hex::decode(h).unwrap()).to_lowercase()).collect();
        for (name, _) in rules {
            assert!(!phrases.iter().any(|p| name.to_lowercase().contains(p.as_str())), "{name}");
        }
    }
}
