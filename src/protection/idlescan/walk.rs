use std::cmp::Ordering;
use std::ops::ControlFlow;
use std::path::{Component, Path};
use walkdir::{DirEntry, WalkDir};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Done,
    Ancestor,
    Todo,
}

fn key(name: &std::ffi::OsStr) -> String {
    name.to_string_lossy().to_lowercase()
}

fn rel_keys(root: &Path, path: &Path) -> Vec<String> {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(key(n)),
            _ => None,
        })
        .collect()
}

pub fn place(root: &Path, path: &Path, cursor: &Path) -> Place {
    let p = rel_keys(root, path);
    let c = rel_keys(root, cursor);
    if p.len() < c.len() && c.starts_with(&p) {
        return Place::Ancestor;
    }
    match p.cmp(&c) {
        Ordering::Greater => Place::Todo,
        _ => Place::Done,
    }
}

pub fn walk_from<S, V>(root: &Path, cursor: Option<&Path>, skip_dir: S, mut visit: V) -> ControlFlow<()>
where
    S: Fn(&Path) -> bool,
    V: FnMut(&DirEntry) -> ControlFlow<()>,
{
    let walker = WalkDir::new(root)
        .follow_links(false)
        .sort_by(|a, b| key(a.file_name()).cmp(&key(b.file_name())))
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() && skip_dir(e.path()) {
                return false;
            }
            match cursor {
                Some(c) => place(root, e.path(), c) != Place::Done,
                None => true,
            }
        });
    for entry in walker.filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        if let Some(c) = cursor {
            if place(root, entry.path(), c) != Place::Todo {
                continue;
            }
        }
        visit(&entry)?;
    }
    ControlFlow::Continue(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for f in ["a.txt", "B/c.txt", "B/d/e.txt", "B/d/f.txt", "B/z.txt", "c/g.txt", "c/skipme/h.txt", "Y.txt"] {
            let p = dir.path().join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, f).unwrap();
        }
        dir
    }

    fn collect(root: &Path, cursor: Option<&Path>, stop_after: Option<usize>) -> Vec<PathBuf> {
        let mut seen = Vec::new();
        let _ = walk_from(
            root,
            cursor,
            |d| d.file_name().is_some_and(|n| n == "skipme"),
            |e| {
                seen.push(e.path().to_path_buf());
                if stop_after.is_some_and(|n| seen.len() >= n) {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        seen
    }

    fn rel(root: &Path, v: &[PathBuf]) -> Vec<String> {
        v.iter().map(|p| p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/")).collect()
    }

    #[test]
    fn walks_in_a_stable_case_insensitive_order_and_skips_dirs() {
        let t = tree();
        let all = collect(t.path(), None, None);
        assert_eq!(rel(t.path(), &all), ["a.txt", "B/c.txt", "B/d/e.txt", "B/d/f.txt", "B/z.txt", "c/g.txt", "Y.txt"]);
    }

    #[test]
    fn resumes_after_the_cursor_without_repeating_or_missing_files() {
        let t = tree();
        let all = collect(t.path(), None, None);
        for stop in 1..all.len() {
            let first = collect(t.path(), None, Some(stop));
            let cursor = first.last().unwrap().clone();
            let rest = collect(t.path(), Some(&cursor), None);
            let mut joined = first.clone();
            joined.extend(rest);
            assert_eq!(joined, all, "resuming after {}", cursor.display());
        }
    }

    #[test]
    fn a_vanished_cursor_still_resumes_in_order() {
        let t = tree();
        let gone = t.path().join("B").join("d").join("e2.txt");
        let rest = collect(t.path(), Some(&gone), None);
        assert_eq!(rel(t.path(), &rest), ["B/d/f.txt", "B/z.txt", "c/g.txt", "Y.txt"]);
        assert_eq!(place(t.path(), &t.path().join("B"), &gone), Place::Ancestor);
        assert_eq!(place(t.path(), &t.path().join("a.txt"), &gone), Place::Done);
        assert_eq!(place(t.path(), &t.path().join("c"), &gone), Place::Todo);
    }
}
