use crate::detection::defender;
use std::collections::{HashSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};

const URGENT_EXT: &[&str] = &[
    "htm",
    "html",
    "svg",
    "url",
    "appref-ms",
    "xll",
    "wsh",
    "msc",
    "inf",
    "application",
    "py",
    "pyw",
    "xlam",
    "dotm",
    "ppam",
    "settingcontent-ms",
    "library-ms",
    "search-ms",
    "cab",
    "arj",
    "gz",
    "tgz",
    "tar",
    "xz",
    "bz2",
    "zst",
    "cpio",
    "apk",
    "deb",
    "rpm",
    "dmg",
    "pkg",
    "sh",
];
const MAGIC: &[&[u8]] = &[b"MZ", b"#!", b"PK\x03\x04", b"Rar!", b"7z\xBC\xAF", b"\x7FELF", b"<scr", b"<htm", b"<!DO"];

#[derive(Debug)]
pub struct Backlog {
    order: VecDeque<PathBuf>,
    set: HashSet<PathBuf>,
    cap: usize,
    dropped: u64,
}

impl Backlog {
    pub fn new(cap: usize) -> Self {
        Backlog { order: VecDeque::new(), set: HashSet::new(), cap: cap.max(1), dropped: 0 }
    }

    pub fn push(&mut self, path: PathBuf) -> bool {
        if self.set.contains(&path) {
            return false;
        }
        while self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
                self.dropped += 1;
            }
        }
        self.set.insert(path.clone());
        self.order.push_back(path);
        true
    }

    pub fn pop(&mut self) -> Option<PathBuf> {
        let path = self.order.pop_front()?;
        self.set.remove(&path);
        Some(path)
    }

    pub fn remove(&mut self, path: &Path) -> bool {
        if !self.set.remove(path) {
            return false;
        }
        self.order.retain(|p| p != path);
        true
    }

    pub fn drain(&mut self) -> Vec<PathBuf> {
        self.set.clear();
        self.order.drain(..).collect()
    }

    pub fn contains(&self, path: &Path) -> bool {
        self.set.contains(path)
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn shrink(&mut self) {
        if self.order.is_empty() {
            self.order.shrink_to(64);
            self.set.shrink_to(64);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    Now,
    AfterGame,
}

#[derive(Debug)]
pub struct ScanQueue {
    now: Backlog,
    later: Backlog,
}

impl ScanQueue {
    pub fn new(now_cap: usize, later_cap: usize) -> Self {
        ScanQueue { now: Backlog::new(now_cap), later: Backlog::new(later_cap) }
    }

    pub fn push(&mut self, path: PathBuf, urgency: Urgency) {
        match urgency {
            Urgency::Now => {
                self.later.remove(&path);
                self.now.push(path);
            }
            Urgency::AfterGame => {
                if !self.now.contains(&path) {
                    self.later.push(path);
                }
            }
        }
    }

    pub fn next(&mut self, gaming: bool) -> Option<PathBuf> {
        self.now.pop().or_else(|| if gaming { None } else { self.later.pop() })
    }

    pub fn has_work(&self, gaming: bool) -> bool {
        !self.now.is_empty() || (!gaming && !self.later.is_empty())
    }

    pub fn waiting(&self) -> usize {
        self.later.len()
    }

    pub fn dropped(&self) -> u64 {
        self.now.dropped() + self.later.dropped()
    }

    pub fn shrink(&mut self) {
        self.now.shrink();
        self.later.shrink();
    }
}

pub fn urgent_by_name(path: &Path) -> bool {
    if defender::is_risky(path) {
        return true;
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) => URGENT_EXT.iter().any(|u| u.eq_ignore_ascii_case(ext)),
        None => false,
    }
}

pub fn urgent_by_content(head: &[u8]) -> bool {
    MAGIC.iter().any(|m| head.len() >= m.len() && head[..m.len()].eq_ignore_ascii_case(m))
}

pub fn sniff(path: &Path) -> bool {
    let mut head = [0u8; 8];
    let Ok(mut f) = std::fs::File::open(path) else { return true };
    let n = f.read(&mut head).unwrap_or(0);
    urgent_by_content(&head[..n])
}

pub fn urgency(path: &Path, gaming: bool, watched_specially: bool) -> Urgency {
    if !gaming || watched_specially || urgent_by_name(path) || sniff(path) {
        Urgency::Now
    } else {
        Urgency::AfterGame
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn backlog_is_bounded_and_deduplicated() {
        let mut b = Backlog::new(3);
        assert!(b.push(p("a")));
        assert!(!b.push(p("a")));
        assert!(b.push(p("b")));
        assert!(b.push(p("c")));
        assert!(b.push(p("d")));
        assert_eq!(b.len(), 3);
        assert_eq!(b.dropped(), 1);
        assert!(!b.contains(Path::new("a")));
        assert!(b.remove(Path::new("c")));
        assert_eq!(b.drain(), vec![p("b"), p("d")]);
        assert!(b.is_empty());
        assert!(b.push(p("b")));
        assert_eq!(b.pop(), Some(p("b")));
        assert_eq!(b.pop(), None);
    }

    #[test]
    fn deferred_files_wait_until_the_game_closes() {
        let mut q = ScanQueue::new(10, 10);
        q.push(p("movie.mkv"), Urgency::AfterGame);
        q.push(p("setup.exe"), Urgency::Now);
        q.push(p("notes.txt"), Urgency::AfterGame);
        assert!(q.has_work(true));
        assert_eq!(q.next(true), Some(p("setup.exe")));
        assert_eq!(q.next(true), None);
        assert!(!q.has_work(true));
        assert_eq!(q.waiting(), 2);
        assert!(q.has_work(false));
        assert_eq!(q.next(false), Some(p("movie.mkv")));
        assert_eq!(q.next(false), Some(p("notes.txt")));
        assert_eq!(q.next(false), None);
    }

    #[test]
    fn an_urgent_event_promotes_a_waiting_file() {
        let mut q = ScanQueue::new(10, 10);
        q.push(p("x.dat"), Urgency::AfterGame);
        q.push(p("x.dat"), Urgency::Now);
        assert_eq!(q.waiting(), 0);
        q.push(p("x.dat"), Urgency::AfterGame);
        assert_eq!(q.waiting(), 0);
        assert_eq!(q.next(true), Some(p("x.dat")));
        assert_eq!(q.next(false), None);
    }

    #[test]
    fn the_deferred_queue_drops_oldest_when_full() {
        let mut q = ScanQueue::new(2, 2);
        for name in ["a.txt", "b.txt", "c.txt"] {
            q.push(p(name), Urgency::AfterGame);
        }
        assert_eq!(q.waiting(), 2);
        assert_eq!(q.dropped(), 1);
        assert_eq!(q.next(false), Some(p("b.txt")));
    }

    #[test]
    fn risky_names_and_contents_are_urgent() {
        assert!(urgent_by_name(Path::new(r"C:\d\Setup.EXE")));
        assert!(urgent_by_name(Path::new("run.ps1")));
        assert!(urgent_by_name(Path::new("page.HTML")));
        assert!(urgent_by_name(Path::new("bundle.tar")));
        assert!(!urgent_by_name(Path::new("movie.mkv")));
        assert!(!urgent_by_name(Path::new("README")));
        assert!(urgent_by_content(b"MZ\x90\x00"));
        assert!(urgent_by_content(b"#!/bin/sh"));
        assert!(urgent_by_content(b"PK\x03\x04rest"));
        assert!(urgent_by_content(b"<SCRIPT>"));
        assert!(!urgent_by_content(b"\x00\x00\x00\x20ftyp"));
        assert!(!urgent_by_content(b"M"));
    }

    #[test]
    fn only_harmless_files_wait_while_gaming() {
        let dir = tempfile::tempdir().unwrap();
        let movie = dir.path().join("clip.mp4");
        std::fs::write(&movie, b"\x00\x00\x00\x20ftypisom").unwrap();
        let hidden = dir.path().join("clip2.mp4");
        std::fs::write(&hidden, b"MZ\x90\x00\x03").unwrap();
        let tool = dir.path().join("tool.exe");
        std::fs::write(&tool, b"x").unwrap();
        assert_eq!(urgency(&movie, true, false), Urgency::AfterGame);
        assert_eq!(urgency(&movie, true, true), Urgency::Now);
        assert_eq!(urgency(&movie, false, false), Urgency::Now);
        assert_eq!(urgency(&hidden, true, false), Urgency::Now);
        assert_eq!(urgency(&tool, true, false), Urgency::Now);
        assert_eq!(urgency(&dir.path().join("gone.mp4"), true, false), Urgency::Now);
    }
}
