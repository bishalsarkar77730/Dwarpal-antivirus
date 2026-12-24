use super::Hidden;
use anyhow::{bail, Result};

#[cfg(any(windows, test))]
const TOKEN_LEN: usize = 32;
#[cfg(any(windows, test))]
const MAX_PAYLOAD: usize = 1024;

#[cfg(any(windows, test))]
fn valid_token(token: &str) -> bool {
    token.len() == TOKEN_LEN && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(any(windows, test))]
fn frame(payload: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let Some(len) = u16::try_from(payload.len()).ok().filter(|n| usize::from(*n) <= MAX_PAYLOAD) else {
        bail!("the PIN is too long");
    };
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(payload.len() + 2));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload.as_bytes());
    Ok(out)
}

#[cfg(any(windows, test))]
fn read_frame(from: &mut impl std::io::Read) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut len = [0u8; 2];
    from.read_exact(&mut len)?;
    let len = usize::from(u16::from_le_bytes(len));
    if len > MAX_PAYLOAD {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut data = zeroize::Zeroizing::new(vec![0u8; len]);
    from.read_exact(data.as_mut_slice())?;
    Ok(data)
}

#[cfg(windows)]
pub use sys::{receive, Handoff};

#[cfg(windows)]
mod sys {
    use super::{frame, read_frame, valid_token, Hidden, TOKEN_LEN};
    use anyhow::{bail, Context, Result};
    use std::io;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::thread;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_OUTBOUND, SECURITY_IDENTIFICATION,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    pub const ADMINS_ONLY: &str = "D:P(A;;0x120089;;;SY)(A;;0x120089;;;BA)(A;;RC;;;OW)";
    const BUFFER: u32 = 2048;
    const POLL_MS: u32 = 200;
    const WRITE_POLLS: u32 = 50;
    const RECEIVE_WAIT: Duration = Duration::from_secs(10);

    struct Owned(HANDLE);

    unsafe impl Send for Owned {}

    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn name_of(token: &str) -> String {
        format!(r"\\.\pipe\dwarpal-pin-{token}")
    }

    fn create(name: &str, sddl: Option<&str>) -> Result<Owned> {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        if let Some(text) = sddl {
            let text: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                bail!("invalid pipe permissions: {}", io::Error::last_os_error());
            }
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER,
                BUFFER,
                0,
                &attrs,
            )
        };
        let error = io::Error::last_os_error();
        if !sd.is_null() {
            unsafe { LocalFree(sd as _) };
        }
        if handle == INVALID_HANDLE_VALUE {
            bail!("the PIN could not be passed on: {error}");
        }
        Ok(Owned(handle))
    }

    fn event() -> Result<Owned> {
        let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if h.is_null() {
            bail!("the PIN could not be passed on: {}", io::Error::last_os_error());
        }
        Ok(Owned(h))
    }

    fn settle(pipe: &Owned, op: &mut OVERLAPPED, polls: Option<u32>, stop: &AtomicBool) -> bool {
        let mut moved = 0u32;
        let mut left = polls;
        loop {
            if unsafe { WaitForSingleObject(op.hEvent, POLL_MS) } == WAIT_OBJECT_0 {
                return unsafe { GetOverlappedResult(pipe.0, op, &mut moved, 1) } != 0;
            }
            left = left.map(|n| n.saturating_sub(1));
            if stop.load(Ordering::SeqCst) || left == Some(0) {
                unsafe {
                    CancelIoEx(pipe.0, op);
                    GetOverlappedResult(pipe.0, op, &mut moved, 1);
                }
                return false;
            }
        }
    }

    fn serve(pipe: &Owned, event: &Owned, data: &[u8], stop: &AtomicBool) {
        let mut op: OVERLAPPED = unsafe { std::mem::zeroed() };
        op.hEvent = event.0;
        let connected = unsafe {
            ResetEvent(event.0);
            ConnectNamedPipe(pipe.0, &mut op) != 0
                || match GetLastError() {
                    ERROR_PIPE_CONNECTED => true,
                    ERROR_IO_PENDING => settle(pipe, &mut op, None, stop),
                    _ => false,
                }
        };
        if !connected {
            return;
        }
        let mut op: OVERLAPPED = unsafe { std::mem::zeroed() };
        op.hEvent = event.0;
        unsafe {
            ResetEvent(event.0);
            if WriteFile(pipe.0, data.as_ptr(), data.len() as u32, ptr::null_mut(), &mut op) != 0
                || GetLastError() == ERROR_IO_PENDING
            {
                settle(pipe, &mut op, Some(WRITE_POLLS), stop);
            }
        }
    }

    #[derive(Debug)]
    pub struct Handoff {
        token: String,
        stop: Arc<AtomicBool>,
        done: mpsc::Sender<()>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl Handoff {
        pub fn start(payload: &Hidden) -> Result<Self> {
            Self::start_with(payload, Some(ADMINS_ONLY))
        }

        pub(super) fn start_with(payload: &Hidden, sddl: Option<&str>) -> Result<Self> {
            let mut raw = [0u8; TOKEN_LEN / 2];
            getrandom::fill(&mut raw).map_err(|e| anyhow::anyhow!("Windows could not provide random numbers: {e}"))?;
            let token = hex::encode(raw);
            let data = frame(payload)?;
            let pipe = create(&name_of(&token), sddl)?;
            let event = event()?;
            let stop = Arc::new(AtomicBool::new(false));
            let (done, wait) = mpsc::channel::<()>();
            let flag = Arc::clone(&stop);
            let thread = thread::Builder::new().name("dwarpal-pin".into()).spawn(move || {
                let (pipe, event) = (pipe, event);
                serve(&pipe, &event, &data, &flag);
                let _ = wait.recv();
            })?;
            Ok(Handoff { token, stop, done, thread: Some(thread) })
        }

        pub fn token(&self) -> &str {
            &self.token
        }
    }

    impl Drop for Handoff {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = self.done.send(());
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    pub fn receive(token: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        use std::os::windows::fs::OpenOptionsExt;
        if !valid_token(token) {
            bail!("the PIN hand-over code is not valid");
        }
        let name = name_of(token);
        let (send, wait) = mpsc::channel();
        thread::Builder::new().name("dwarpal-pin".into()).spawn(move || {
            let data = std::fs::OpenOptions::new()
                .read(true)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(&name)
                .and_then(|mut pipe| read_frame(&mut pipe));
            let _ = send.send(data);
        })?;
        wait.recv_timeout(RECEIVE_WAIT)
            .ok()
            .context("the Dwarpal app did not pass the PIN in time")?
            .context("the PIN could not be read from the Dwarpal app")
    }
}

#[cfg(not(windows))]
#[derive(Debug)]
pub struct Handoff;

#[cfg(not(windows))]
impl Handoff {
    pub fn start(_payload: &Hidden) -> Result<Self> {
        bail!("this is only available on Windows")
    }

    pub fn token(&self) -> &str {
        ""
    }
}

#[cfg(not(windows))]
pub fn receive(_token: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    bail!("this is only available on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_tokens_are_accepted() {
        assert!(valid_token(&"0a".repeat(16)));
        for bad in
            ["", "abc", &"0A".repeat(16), &"..".repeat(16), &"0a".repeat(17), r"..\..\pipe\lsass0000000000000000"]
        {
            assert!(!valid_token(bad), "{bad}");
        }
    }

    #[test]
    fn frames_are_bounded() {
        let f = frame("204817\n\n").unwrap();
        assert_eq!(read_frame(&mut f.as_slice()).unwrap().as_slice(), b"204817\n\n");
        assert!(frame(&"x".repeat(MAX_PAYLOAD + 1)).is_err());
        assert!(read_frame(&mut [0xffu8, 0xff, 1, 2].as_slice()).is_err());
        assert!(read_frame(&mut [9u8, 0, 1].as_slice()).is_err());
        assert!(read_frame(&mut [1u8].as_slice()).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_pin_crosses_the_pipe_once() {
        let secret: Hidden = zeroize::Zeroizing::new("204817\n773102\n".to_string());
        let hand = Handoff::start_with(&secret, None).unwrap();
        assert_eq!(receive(hand.token()).unwrap().as_slice(), secret.as_bytes());
        assert!(receive(hand.token()).is_err());
        let token = hand.token().to_string();
        drop(hand);
        assert!(receive(&token).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn an_unused_hand_over_can_be_dropped() {
        let secret: Hidden = zeroize::Zeroizing::new("204817\n\n".to_string());
        let started = std::time::Instant::now();
        drop(Handoff::start(&secret).unwrap());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
