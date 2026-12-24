use std::io::{self, BufReader, Read, Write};
use std::time::Duration;

const BUFFER: usize = 64 * 1024;
const JOIN_BELOW: usize = 32 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct Patience {
    pub soft: Duration,
    pub hard: Duration,
}

impl Patience {
    pub fn new(soft: Duration) -> Self {
        Self { soft, hard: (soft * 8).max(Duration::from_secs(120)) }
    }
}

impl Default for Patience {
    fn default() -> Self {
        Self::new(Duration::from_secs(10))
    }
}

pub trait Link: Read + Write + Send {
    fn be_patient(&mut self, patience: Patience);
}

pub trait Keeper: Send + Sync {
    fn kill(&self);
    fn exit_code(&self) -> Option<u32>;
    fn pid(&self) -> u32;
}

pub struct Wire<T: Read + Write> {
    inner: BufReader<T>,
}

impl<T: Read + Write> std::fmt::Debug for Wire<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wire").finish_non_exhaustive()
    }
}

pub fn garbled(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

impl<T: Read + Write> Wire<T> {
    pub fn new(inner: T) -> Self {
        Self { inner: BufReader::with_capacity(BUFFER, inner) }
    }

    pub fn send(&mut self, kind: u8, head: &[u8], data: &[u8]) -> io::Result<()> {
        let len = u32::try_from(head.len() + data.len()).map_err(|_| garbled("message too long"))?;
        let mut first = Vec::with_capacity(5 + head.len() + if data.len() <= JOIN_BELOW { data.len() } else { 0 });
        first.push(kind);
        first.extend_from_slice(&len.to_le_bytes());
        first.extend_from_slice(head);
        let out = self.inner.get_mut();
        if data.len() <= JOIN_BELOW {
            first.extend_from_slice(data);
            return out.write_all(&first);
        }
        out.write_all(&first)?;
        out.write_all(data)
    }

    pub fn receive(&mut self, limit: usize) -> io::Result<(u8, Vec<u8>)> {
        let mut head = [0u8; 5];
        self.inner.read_exact(&mut head)?;
        let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if len > limit {
            return Err(garbled("message longer than allowed"));
        }
        let mut body = Vec::with_capacity(len);
        (&mut self.inner).take(len as u64).read_to_end(&mut body)?;
        if body.len() != len {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok((head[0], body))
    }
}

impl Wire<Box<dyn Link>> {
    pub fn be_patient(&mut self, patience: Patience) {
        self.inner.get_mut().be_patient(patience);
    }
}
