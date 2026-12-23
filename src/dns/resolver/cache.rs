use super::packet::Query;
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

impl Key {
    pub fn of(q: &Query) -> Key {
        Key { name: q.question.name.clone(), qtype: q.question.qtype, qclass: q.question.qclass }
    }
}

#[derive(Debug)]
struct Entry {
    packet: Box<[u8]>,
    question_end: usize,
    ttl_offsets: Box<[usize]>,
    stored: Instant,
    expires: Instant,
    used: u64,
    blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub packet: Vec<u8>,
    pub blocked: bool,
}

#[derive(Debug)]
pub struct Cache {
    map: HashMap<Key, Entry>,
    cap: usize,
    tick: u64,
}

#[derive(Debug)]
pub struct Fresh<'a> {
    pub packet: Vec<u8>,
    pub question_end: usize,
    pub ttl_offsets: &'a [usize],
    pub ttl: u32,
    pub blocked: bool,
}

impl Cache {
    pub fn new(cap: usize) -> Cache {
        let cap = cap.max(16);
        Cache { map: HashMap::with_capacity(cap.min(4096)), cap, tick: 0 }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }

    pub fn get(&mut self, key: &Key, q: &Query, raw: &[u8], now: Instant) -> Option<Hit> {
        let entry = self.map.get_mut(key)?;
        if now >= entry.expires {
            self.map.remove(key);
            return None;
        }
        if entry.question_end != q.question_end || raw.len() < q.question_end {
            return None;
        }
        self.tick += 1;
        entry.used = self.tick;
        let elapsed = now.saturating_duration_since(entry.stored).as_secs().min(u32::MAX as u64) as u32;
        let mut packet = entry.packet.to_vec();
        for &off in entry.ttl_offsets.iter() {
            if let Some(b) = packet.get_mut(off..off + 4) {
                let ttl = u32::from_be_bytes([b[0], b[1], b[2], b[3]]).saturating_sub(elapsed);
                b.copy_from_slice(&ttl.to_be_bytes());
            }
        }
        packet[..2].copy_from_slice(&q.id.to_be_bytes());
        packet[2] = (packet[2] & !0x01) | u8::from(q.rd);
        packet[12..q.question_end].copy_from_slice(&raw[12..q.question_end]);
        Some(Hit { packet, blocked: entry.blocked })
    }

    pub fn insert(&mut self, key: Key, fresh: Fresh<'_>, now: Instant) {
        if fresh.ttl == 0 || fresh.packet.len() < fresh.question_end || fresh.question_end < 12 {
            return;
        }
        if self.map.len() >= self.cap && !self.map.contains_key(&key) {
            self.evict(now);
        }
        self.tick += 1;
        self.map.insert(
            key,
            Entry {
                packet: fresh.packet.into_boxed_slice(),
                question_end: fresh.question_end,
                ttl_offsets: fresh.ttl_offsets.into(),
                stored: now,
                expires: now + Duration::from_secs(fresh.ttl as u64),
                used: self.tick,
                blocked: fresh.blocked,
            },
        );
    }

    fn evict(&mut self, now: Instant) {
        self.map.retain(|_, e| now < e.expires);
        if self.map.len() < self.cap * 9 / 10 {
            return;
        }
        let mut ticks: Vec<u64> = self.map.values().map(|e| e.used).collect();
        let cut = ticks.len() / 4;
        let (_, nth, _) = ticks.select_nth_unstable(cut);
        let limit = *nth;
        self.map.retain(|_, e| e.used > limit);
    }
}
