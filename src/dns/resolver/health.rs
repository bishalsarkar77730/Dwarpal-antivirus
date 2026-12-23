use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const WINDOW: Duration = Duration::from_secs(60);
pub const FRESH_FOR: Duration = Duration::from_secs(120);
const STEADY_MIN: u64 = 10;
const STEADY_SPAN: Duration = Duration::from_secs(45);
const FRESH_MIN: u64 = 4;
const FRESH_SPAN: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub at: Instant,
    pub ok: u64,
    pub failed: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Window {
    pub ok: u64,
    pub failed: u64,
    pub span: Duration,
    pub recent_ok: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upstream {
    Unknown,
    Healthy,
    Dead,
}

pub fn judge(w: Window, fresh: bool) -> Upstream {
    let total = w.ok + w.failed;
    let (min, span, num, den) = if fresh { (FRESH_MIN, FRESH_SPAN, 4, 5) } else { (STEADY_MIN, STEADY_SPAN, 9, 10) };
    if total >= min && w.recent_ok == 0 && w.span >= span && w.failed * den >= total * num {
        return Upstream::Dead;
    }
    if w.ok >= STEADY_MIN && w.failed * 2 < w.ok {
        return Upstream::Healthy;
    }
    Upstream::Unknown
}

#[derive(Debug, Default)]
pub struct Watch {
    samples: VecDeque<Sample>,
}

impl Watch {
    pub fn clear(&mut self) {
        self.samples.clear();
    }

    pub fn push(&mut self, s: Sample) {
        if self.samples.back().is_some_and(|b| s.ok < b.ok || s.failed < b.failed || s.at < b.at) {
            self.samples.clear();
        }
        self.samples.push_back(s);
        while self.samples.front().is_some_and(|f| s.at.duration_since(f.at) > WINDOW) {
            self.samples.pop_front();
        }
    }

    pub fn failing_now(&self) -> bool {
        let n = self.samples.len();
        n >= 2 && self.samples[n - 1].failed > self.samples[n - 2].failed
    }

    pub fn window(&self) -> Window {
        let n = self.samples.len();
        let (Some(first), Some(last)) = (self.samples.front(), self.samples.back()) else {
            return Window::default();
        };
        let prev = if n >= 2 { &self.samples[n - 2] } else { first };
        Window {
            ok: last.ok - first.ok,
            failed: last.failed - first.failed,
            span: last.at.duration_since(first.at),
            recent_ok: last.ok - prev.ok,
        }
    }
}
