use super::host::{Fault, Trouble};
use super::{lock, Backend, Content, KNOWN_TROUBLE, MAX_ROUNDS};
use crate::detection::inspect::{Facts, Source};
use std::io::SeekFrom;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread {
    pub why: String,
    pub crashed: bool,
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

fn damaged(why: impl Into<String>) -> Unread {
    Unread { why: why.into(), crashed: false }
}

fn crashed(why: &str) -> Unread {
    Unread { why: why.into(), crashed: true }
}

impl Content {
    pub fn inspect<F: Facts>(self: &Arc<Self>, source: &mut dyn Source, sha: &str) -> Result<F, Unread> {
        let key = if sha.is_empty() { String::new() } else { format!("{}:{sha}", F::KIND.code()) };
        if lock(&self.refused).iter().any(|s| *s == key) {
            return Err(crashed(KNOWN_TROUBLE));
        }
        let size = source.seek(SeekFrom::End(0)).map_err(|e| damaged(e.to_string()))?;
        let mut last: Option<Fault> = None;
        for _ in 0..MAX_ROUNDS {
            match self.backend() {
                None => break,
                Some(Backend::Local(_)) if last.is_some() => break,
                Some(Backend::Local(_)) => return here(source),
                Some(Backend::Worker(w)) => match w.inspect(F::KIND, source, size, last.is_some()) {
                    Ok(Ok(json)) => return accept(&json),
                    Ok(Err(why)) => return Err(damaged(why)),
                    Err(f) if f.trouble == Trouble::Gone => {}
                    Err(f) if last.is_some() || matches!(f.trouble, Trouble::Stopping | Trouble::Busy) => {
                        if f.alone {
                            self.remember(&key);
                        }
                        last = Some(f);
                        break;
                    }
                    Err(f) => last = Some(f),
                },
            }
        }
        Err(crashed(last.map_or("the scan process is not available", Fault::text)))
    }
}

fn accept<F: Facts>(json: &[u8]) -> Result<F, Unread> {
    let mut facts: F = serde_json::from_slice(json).map_err(|_| crashed("the scan process sent an invalid answer"))?;
    facts.tidy();
    Ok(facts)
}

fn here<F: Facts>(source: &mut dyn Source) -> Result<F, Unread> {
    source.seek(SeekFrom::Start(0)).map_err(|e| damaged(e.to_string()))?;
    let read = catch_unwind(AssertUnwindSafe(|| F::read(source)));
    let read = read.map_err(|_| crashed("the file reader failed on this file"))?;
    let mut facts = read.map_err(|e| damaged(format!("{e:#}")))?;
    facts.tidy();
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::super::Options;
    use super::*;
    use crate::config::Home;
    use crate::detection::inspect::office::Document;
    use crate::detection::inspect::samples::{relation, zipped};
    use std::io::Cursor;
    use std::time::Duration;

    #[test]
    fn a_file_check_works_without_the_scan_process() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        let options = Options { sandbox: false, max_bytes: 1 << 20, timeout: Duration::from_secs(5) };
        let content = Content::new(&home, &[], options, None);
        let file = zipped(&[("word/_rels/a.rels", relation("attachedTemplate", "http://bad.example/"))]);
        let doc: Document = content.inspect(&mut Cursor::new(&file), "abc").unwrap();
        assert_eq!(doc.template_site, "bad.example");
        assert!(content.inspect::<Document>(&mut Cursor::new(b"PK nothing here"), "").is_err());
        content.remember("1:abc");
        assert_eq!(content.inspect::<Document>(&mut Cursor::new(&file), "abc"), Err(crashed(KNOWN_TROUBLE)));
    }

    #[test]
    fn answers_are_cleaned_again_after_the_trip() {
        let doc: Document = accept(b"{\"program\":\"a\\nb\",\"unknown\":1}").unwrap();
        assert_eq!(doc.program, "a b");
        assert!(accept::<Document>(b"{").is_err());
    }
}
