use super::sources::{self, Category, UserScope};
use super::PersistenceConfig;
#[cfg(not(windows))]
use std::time::Duration;

#[cfg(windows)]
pub use win::Watch;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spec {
    Key { path: String, subtree: bool, category: Category },
    Dir { path: std::path::PathBuf, category: Category },
}

pub fn specs(cfg: &PersistenceConfig, scopes: &[UserScope]) -> Vec<Spec> {
    let mut out = Vec::new();
    let mut key = |path: String, subtree: bool, category: Category| out.push(Spec::Key { path, subtree, category });
    if sources::enabled(cfg, Category::Run) {
        for k in sources::registry_keys(cfg, scopes) {
            key(k, false, Category::Run);
        }
    }
    if cfg.watch_winlogon {
        key(format!(r"HKLM\{}", sources::WINLOGON), false, Category::Winlogon);
        for s in scopes {
            key(format!(r"{}\{}", s.hive, sources::WINLOGON), false, Category::Winlogon);
        }
    }
    if cfg.watch_ifeo {
        for k in sources::IFEO {
            key(k.to_string(), true, Category::Ifeo);
        }
    }
    if cfg.watch_services {
        key(sources::SERVICES.to_string(), false, Category::Service);
    }
    if cfg.watch_tasks {
        key(sources::TASK_TREE.to_string(), true, Category::Task);
    }
    for path in sources::startup_folders(cfg, scopes) {
        out.push(Spec::Dir { path, category: Category::StartupFolder });
    }
    out
}

#[cfg(not(windows))]
#[derive(Debug)]
pub struct Watch;

#[cfg(not(windows))]
impl Watch {
    pub fn new(_specs: &[Spec]) -> Self {
        Watch
    }
    pub fn len(&self) -> usize {
        0
    }
    pub fn is_empty(&self) -> bool {
        true
    }
    pub fn arm(&mut self) {}
    pub fn wait(&mut self, timeout: Duration) -> Vec<Category> {
        std::thread::sleep(timeout);
        vec![]
    }
}

#[cfg(windows)]
mod win {
    use super::super::reg::{self, wide, Key};
    use super::{Category, Spec};
    use std::ptr;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::{
        FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    };
    use windows_sys::Win32::System::Registry::{
        RegNotifyChangeKeyValue, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForMultipleObjects, WaitForSingleObject};

    #[derive(Debug)]
    enum Source {
        Key { key: Key, subtree: bool },
        Dir,
    }

    #[derive(Debug)]
    pub struct Watch {
        sources: Vec<Source>,
        handles: Vec<HANDLE>,
        categories: Vec<Category>,
        armed: Vec<bool>,
    }

    impl Watch {
        pub fn new(specs: &[Spec]) -> Self {
            let mut w = Watch { sources: vec![], handles: vec![], categories: vec![], armed: vec![] };
            for spec in specs {
                if w.handles.len() >= 60 {
                    break;
                }
                match spec {
                    Spec::Key { path, subtree, category } => {
                        let (key, subtree) = match reg::open(path, KEY_NOTIFY) {
                            Some(k) => (k, *subtree),
                            None => {
                                match path.rsplit_once('\\').and_then(|(parent, _)| reg::open(parent, KEY_NOTIFY)) {
                                    Some(k) => (k, false),
                                    None => continue,
                                }
                            }
                        };
                        let ev = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
                        if ev.is_null() {
                            continue;
                        }
                        w.sources.push(Source::Key { key, subtree });
                        w.handles.push(ev);
                        w.categories.push(*category);
                        w.armed.push(false);
                    }
                    Spec::Dir { path, category } => {
                        if !path.is_dir() {
                            continue;
                        }
                        let p = wide(&path.to_string_lossy());
                        let h = unsafe {
                            FindFirstChangeNotificationW(
                                p.as_ptr(),
                                0,
                                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
                            )
                        };
                        if h.is_null() || h == INVALID_HANDLE_VALUE {
                            continue;
                        }
                        w.sources.push(Source::Dir);
                        w.handles.push(h);
                        w.categories.push(*category);
                        w.armed.push(true);
                    }
                }
            }
            w
        }

        pub fn len(&self) -> usize {
            self.handles.len()
        }

        pub fn is_empty(&self) -> bool {
            self.handles.is_empty()
        }

        pub fn arm(&mut self) {
            for i in 0..self.handles.len() {
                if self.armed[i] {
                    continue;
                }
                self.armed[i] = match &self.sources[i] {
                    Source::Key { key, subtree } => {
                        let filter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
                        let rc = unsafe { RegNotifyChangeKeyValue(key.0, *subtree as i32, filter, self.handles[i], 1) };
                        rc == ERROR_SUCCESS
                    }
                    Source::Dir => unsafe { FindNextChangeNotification(self.handles[i]) != 0 },
                };
            }
        }

        pub fn wait(&mut self, timeout: Duration) -> Vec<Category> {
            if self.handles.is_empty() {
                std::thread::sleep(timeout);
                return vec![];
            }
            let rc = unsafe {
                WaitForMultipleObjects(self.handles.len() as u32, self.handles.as_ptr(), 0, timeout.as_millis() as u32)
            };
            let first = rc.wrapping_sub(WAIT_OBJECT_0) as usize;
            if first >= self.handles.len() {
                return vec![];
            }
            let mut fired = Vec::new();
            for i in 0..self.handles.len() {
                if i == first || unsafe { WaitForSingleObject(self.handles[i], 0) } == WAIT_OBJECT_0 {
                    self.armed[i] = false;
                    if !fired.contains(&self.categories[i]) {
                        fired.push(self.categories[i]);
                    }
                }
            }
            fired
        }
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            for (s, &h) in self.sources.iter().zip(&self.handles) {
                unsafe {
                    match s {
                        Source::Key { .. } => {
                            CloseHandle(h);
                        }
                        Source::Dir => {
                            FindCloseChangeNotification(h);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn notices_a_new_file_in_a_watched_folder() {
        let dir = tempfile::tempdir().unwrap();
        let specs = vec![Spec::Dir { path: dir.path().to_path_buf(), category: Category::StartupFolder }];
        let mut w = Watch::new(&specs);
        assert_eq!(w.len(), 1);
        w.arm();
        assert!(w.wait(Duration::from_millis(50)).is_empty());
        std::fs::write(dir.path().join("x.bat"), b"echo").unwrap();
        assert_eq!(w.wait(Duration::from_secs(5)), vec![Category::StartupFolder]);
    }
}
