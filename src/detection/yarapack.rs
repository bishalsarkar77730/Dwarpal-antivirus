use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoInfo {
    pub name: String,
    pub url: String,
    pub license: String,
    pub included: bool,
    pub rules: usize,
}

#[derive(Debug, Clone)]
pub struct RuleChunk {
    pub name: String,
    pub repo: String,
    pub text: String,
}

#[derive(Debug, Default)]
pub struct Pack {
    pub imports: Vec<String>,
    pub rules: Vec<RuleChunk>,
    pub repos: Vec<RepoInfo>,
}

const PERMISSIVE: &[&str] = &[
    "detection rule license",
    "mit license",
    "bsd 2-clause",
    "bsd 3-clause",
    "2-clause bsd",
    "3-clause bsd",
    "apache license",
    "redistribution and use in source and binary forms",
];

const FORBIDDEN: &[&str] = &[
    "no license set",
    "non-commercial",
    "noncommercial",
    "non commercial",
    "by-nc",
    "gnu general public",
    "gnu affero",
    "gnu lesser",
    "gpl",
    "all rights reserved.\n\nyou may not",
    "commons clause",
    "elastic license",
    "business source",
];

const SECTION: &str = "/*\n * YARA Rule Set\n";

pub fn classify_license(text: &str) -> (bool, String) {
    let lower = text.to_lowercase().replace('\r', "");
    let label = text
        .lines()
        .map(|l| l.trim().trim_start_matches(['*', '#']).trim())
        .find(|l| !l.is_empty() && !l.to_lowercase().starts_with("copyright"))
        .unwrap_or("unknown")
        .chars()
        .take(80)
        .collect::<String>();
    if FORBIDDEN.iter().any(|f| lower.contains(f)) {
        return (false, label);
    }
    (PERMISSIVE.iter().any(|p| lower.contains(p)), label)
}

fn field<'a>(block: &'a str, key: &str) -> Option<&'a str> {
    block.lines().find_map(|l| l.trim().trim_start_matches('*').trim().strip_prefix(key)).map(str::trim)
}

fn rule_name(line: &str) -> Option<&str> {
    let mut words = line.split_whitespace();
    loop {
        match words.next()? {
            "private" | "global" => continue,
            "rule" => break,
            _ => return None,
        }
    }
    let name = words.next()?.trim_end_matches([':', '{']);
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some(name)
}

fn meta(rule: &str, key: &str) -> Option<String> {
    rule.lines().find_map(|l| {
        let (k, v) = l.trim().split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('"').to_string())
    })
}

pub fn author_of(rule_text: &str) -> Option<String> {
    meta(rule_text, "author").filter(|a| !a.is_empty())
}

fn split_rules(body: &str, repo: &str, out: &mut Vec<RuleChunk>) -> usize {
    let mut starts: Vec<(usize, String)> = Vec::new();
    let mut pos = 0;
    for line in body.split_inclusive('\n') {
        if let Some(n) = rule_name(line) {
            starts.push((pos, n.to_string()));
        }
        pos += line.len();
    }
    let mut count = 0;
    for (i, (s, name)) in starts.iter().enumerate() {
        let e = starts.get(i + 1).map(|x| x.0).unwrap_or(body.len());
        let text = body[*s..e].trim_end();
        let text = text.strip_suffix("/*").unwrap_or(text).trim_end();
        let licensed = meta(text, "license_url").is_none_or(|u| !u.eq_ignore_ascii_case("n/a"));
        if licensed {
            out.push(RuleChunk { name: name.clone(), repo: repo.to_string(), text: format!("{text}\n") });
            count += 1;
        }
    }
    count
}

pub fn parse(source: &str, disabled: &[String]) -> Pack {
    let source = source.replace("\r\n", "\n");
    let mut pack = Pack::default();
    let mut parts = source.split(SECTION);
    let head = parts.next().unwrap_or_default();
    pack.imports = head.lines().map(str::trim).filter(|l| l.starts_with("import \"")).map(str::to_string).collect();
    for part in parts {
        let (comment, body) = part.split_once("*/").unwrap_or((part, ""));
        let name = field(comment, "Repository Name:").unwrap_or("unknown").to_string();
        let url = field(comment, "Repository:").unwrap_or("").to_string();
        let license_text = comment.split_once("LICENSE").map(|x| x.1).unwrap_or("");
        let (ok, label) = classify_license(license_text);
        let mut kept = 0;
        if ok {
            let mut chunks = Vec::new();
            split_rules(body, &name, &mut chunks);
            chunks.retain(|c| !disabled.iter().any(|d| d.eq_ignore_ascii_case(&c.name)));
            kept = chunks.len();
            pack.rules.extend(chunks);
        }
        pack.repos.push(RepoInfo { name, url, license: label, included: ok, rules: kept });
    }
    pack
}

pub fn drop_rules(source: &str, disabled: &[String]) -> (String, usize) {
    let imports: Vec<String> =
        source.lines().map(str::trim).filter(|l| l.starts_with("import \"")).map(str::to_string).collect();
    let mut chunks = Vec::new();
    split_rules(source, "", &mut chunks);
    let before = chunks.len();
    chunks.retain(|c| !disabled.iter().any(|d| d.eq_ignore_ascii_case(&c.name)));
    let dropped = before - chunks.len();
    (render(&imports, &chunks.iter().collect::<Vec<_>>()), dropped)
}

pub fn render(imports: &[String], rules: &[&RuleChunk]) -> String {
    let mut out = String::with_capacity(rules.iter().map(|r| r.text.len() + 1).sum::<usize>() + 64);
    for i in imports {
        out.push_str(i);
        out.push('\n');
    }
    out.push('\n');
    for r in rules {
        out.push_str(&r.text);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACK: &str = "/*\n * YARA-Forge\n */\n\nimport \"pe\"\nimport \"hash\"\n\n\
/*\n * YARA Rule Set\n * Repository Name: Good\n * Repository: https://example.com/good\n *\n * LICENSE\n *\n * MIT License\n * Permission is hereby granted\n */\n\
rule GOOD_One : FILE\n{\n\tmeta:\n\t\tauthor = \"Alice\"\n\t\tlicense_url = \"https://example.com/LICENSE\"\n\tstrings:\n\t\t$a = \"x\"\n\tcondition:\n\t\t$a\n}\n\
private rule GOOD_Helper\n{\n\tcondition:\n\t\ttrue\n}\n\
rule GOOD_Noisy\n{\n\tmeta:\n\t\tauthor = \"Bob\"\n\tcondition:\n\t\tfalse\n}\n\
/*\n * YARA Rule Set\n * Repository Name: Unlicensed\n * Repository: https://example.com/none\n *\n * LICENSE\n *\n * NO LICENSE SET\n */\n\
rule BAD_One\n{\n\tcondition:\n\t\ttrue\n}\n\
/*\n * YARA Rule Set\n * Repository Name: Copyleft\n * Repository: https://example.com/gpl\n *\n * LICENSE\n *\n * GNU GENERAL PUBLIC LICENSE\n * Version 3\n */\n\
rule GPL_One\n{\n\tcondition:\n\t\ttrue\n}\n";

    #[test]
    fn keeps_only_commercial_licenses() {
        let pack = parse(PACK, &["good_noisy".into()]);
        assert_eq!(pack.imports, vec!["import \"pe\"", "import \"hash\""]);
        let names: Vec<&str> = pack.rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["GOOD_One", "GOOD_Helper"]);
        assert_eq!(pack.repos.len(), 3);
        assert!(pack.repos[0].included);
        assert!(!pack.repos[1].included);
        assert!(!pack.repos[2].included);
        assert_eq!(author_of(&pack.rules[0].text).as_deref(), Some("Alice"));
        let text = render(&pack.imports, &pack.rules.iter().collect::<Vec<_>>());
        assert!(text.contains("rule GOOD_One") && !text.contains("BAD_One") && !text.contains("GPL_One"));
    }

    #[test]
    fn drops_disabled_rules_from_rendered_source() {
        let pack = parse(PACK, &[]);
        let text = render(&pack.imports, &pack.rules.iter().collect::<Vec<_>>());
        let (out, n) = drop_rules(&text, &["GOOD_NOISY".into()]);
        assert_eq!(n, 1);
        assert!(out.starts_with("import \"pe\"\nimport \"hash\"\n"));
        assert!(
            out.contains("rule GOOD_One") && out.contains("private rule GOOD_Helper") && !out.contains("GOOD_Noisy")
        );
        assert_eq!(drop_rules(&text, &[]).0, text);
    }

    #[test]
    fn classifies_licenses() {
        assert!(classify_license("# Detection Rule License (DRL) 1.1\nPermission is hereby granted").0);
        assert!(classify_license("Apache License\nVersion 2.0").0);
        assert!(!classify_license("Creative Commons Attribution-NonCommercial 4.0 (CC BY-NC 4.0)").0);
        assert!(!classify_license("NO LICENSE SET").0);
        assert!(!classify_license("Some custom terms").0);
    }

    #[test]
    fn reads_rule_names() {
        assert_eq!(rule_name("rule Foo_1 : FILE"), Some("Foo_1"));
        assert_eq!(rule_name("private global rule Bar{"), Some("Bar"));
        assert_eq!(rule_name("  $rule = \"x\""), None);
        assert_eq!(rule_name("rules are fun"), None);
    }
}
