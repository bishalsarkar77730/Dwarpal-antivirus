use anyhow::Result;
use std::sync::mpsc::Receiver;

#[derive(Debug)]
pub struct Subscription {
    #[cfg(windows)]
    inner: win::Inner,
}

impl Subscription {
    #[cfg(windows)]
    pub fn start(channel: &str, query: &str, capacity: usize) -> Result<(Self, Receiver<String>)> {
        let (inner, rx) = win::Inner::start(channel, query, capacity)?;
        Ok((Self { inner }, rx))
    }

    #[cfg(not(windows))]
    pub fn start(_channel: &str, _query: &str, _capacity: usize) -> Result<(Self, Receiver<String>)> {
        anyhow::bail!("the Windows event log is not available on this platform")
    }

    pub fn dropped(&self) -> u64 {
        #[cfg(windows)]
        {
            self.inner.dropped()
        }
        #[cfg(not(windows))]
        {
            0
        }
    }
}

#[cfg(windows)]
mod win {
    use anyhow::{bail, Result};
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
    use std::sync::Mutex;

    type EvtHandle = isize;
    type Callback = unsafe extern "system" fn(action: i32, context: *const c_void, event: EvtHandle) -> u32;

    const EVT_SUBSCRIBE_TO_FUTURE_EVENTS: u32 = 1;
    const EVT_RENDER_EVENT_XML: u32 = 1;
    const ACTION_DELIVER: i32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[link(name = "wevtapi")]
    extern "system" {
        fn EvtSubscribe(
            session: EvtHandle,
            signal: *mut c_void,
            channel: *const u16,
            query: *const u16,
            bookmark: EvtHandle,
            context: *const c_void,
            callback: Option<Callback>,
            flags: u32,
        ) -> EvtHandle;
        fn EvtRender(
            context: EvtHandle,
            fragment: EvtHandle,
            flags: u32,
            size: u32,
            buffer: *mut c_void,
            used: *mut u32,
            props: *mut u32,
        ) -> i32;
        fn EvtClose(object: EvtHandle) -> i32;
    }

    #[derive(Debug)]
    struct Context {
        tx: Mutex<SyncSender<String>>,
        buf: Mutex<Vec<u16>>,
        dropped: AtomicU64,
    }

    #[derive(Debug)]
    pub struct Inner {
        handle: EvtHandle,
        context: *mut Context,
    }

    unsafe impl Send for Inner {}

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn render(event: EvtHandle, buf: &mut Vec<u16>) -> Option<String> {
        let mut used = 0u32;
        let mut props = 0u32;
        for _ in 0..2 {
            let size = (buf.len() * 2) as u32;
            let ok = unsafe {
                EvtRender(0, event, EVT_RENDER_EVENT_XML, size, buf.as_mut_ptr() as *mut c_void, &mut used, &mut props)
            };
            if ok != 0 {
                let chars = (used as usize / 2).min(buf.len());
                let text = String::from_utf16_lossy(&buf[..chars]);
                return Some(text.trim_end_matches('\0').to_string());
            }
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if err != ERROR_INSUFFICIENT_BUFFER || used as usize > 1 << 20 {
                return None;
            }
            buf.resize(used as usize / 2 + 1, 0);
        }
        None
    }

    unsafe extern "system" fn on_event(action: i32, context: *const c_void, event: EvtHandle) -> u32 {
        if action != ACTION_DELIVER || context.is_null() {
            return 0;
        }
        let ctx = unsafe { &*(context as *const Context) };
        let xml = {
            let Ok(mut buf) = ctx.buf.lock() else { return 0 };
            render(event, &mut buf)
        };
        if let Some(xml) = xml {
            if let Ok(tx) = ctx.tx.lock() {
                if let Err(TrySendError::Full(_)) = tx.try_send(xml) {
                    ctx.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        0
    }

    impl Inner {
        pub fn start(channel: &str, query: &str, capacity: usize) -> Result<(Self, Receiver<String>)> {
            Self::start_flags(channel, query, capacity, EVT_SUBSCRIBE_TO_FUTURE_EVENTS)
        }

        pub fn start_flags(
            channel: &str,
            query: &str,
            capacity: usize,
            flags: u32,
        ) -> Result<(Self, Receiver<String>)> {
            let (tx, rx) = sync_channel(capacity.max(16));
            let context = Box::into_raw(Box::new(Context {
                tx: Mutex::new(tx),
                buf: Mutex::new(vec![0u16; 4096]),
                dropped: AtomicU64::new(0),
            }));
            let c = wide(channel);
            let q = wide(query);
            let handle = unsafe {
                EvtSubscribe(
                    0,
                    ptr::null_mut(),
                    c.as_ptr(),
                    q.as_ptr(),
                    0,
                    context as *const c_void,
                    Some(on_event),
                    flags,
                )
            };
            if handle == 0 {
                let err = std::io::Error::last_os_error();
                drop(unsafe { Box::from_raw(context) });
                bail!("cannot subscribe to the {channel} event log: {err}");
            }
            Ok((Self { handle, context }, rx))
        }

        pub fn dropped(&self) -> u64 {
            unsafe { (*self.context).dropped.load(Ordering::Relaxed) }
        }
    }

    impl Drop for Inner {
        fn drop(&mut self) {
            unsafe {
                EvtClose(self.handle);
                drop(Box::from_raw(self.context));
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn delivers_rendered_xml_and_closes_cleanly() {
        let (inner, rx) = win::Inner::start_flags("Application", "*", 4, 2).unwrap();
        if let Ok(xml) = rx.recv_timeout(Duration::from_secs(5)) {
            assert!(xml.starts_with("<Event"), "{xml}");
            assert!(xml.contains("<EventID"));
            assert!(xml.len() > 100);
        }
        drop(inner);
        while rx.try_recv().is_ok() {}
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
    }

    #[test]
    fn security_channel_needs_rights() {
        if crate::platform::is_elevated() {
            return;
        }
        assert!(Subscription::start("Security", super::super::event::query(), 16).is_err());
    }
}
