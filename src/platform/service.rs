use crate::config::Home;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const SERVICE_NAME: &str = "Dwarpal";
pub const DISPLAY_NAME: &str = "Dwarpal Protection";
pub const DESCRIPTION: &str =
    "Dwarpal real-time protection: scans new files, heals protected folders and guards the firewall, DNS and hosts file.";

pub const HARDENED_SDDL: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLORCWD;;;BA)(A;;CCLCSWRPLORC;;;IU)(A;;CCLCSWLORC;;;AU)";
pub const NORMAL_SDDL: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

pub const RESTART_DELAYS_SECS: [u64; 3] = [5, 10, 30];
pub const FAILURE_RESET_SECS: u64 = 24 * 60 * 60;

static SERVICE_MODE: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    pub user_profile: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub roaming_app_data: Option<PathBuf>,
    pub downloads: Option<PathBuf>,
    pub desktop: Option<PathBuf>,
    pub documents: Option<PathBuf>,
}

impl ServiceConfig {
    pub fn capture_current_user() -> Self {
        Self {
            user_profile: dirs::home_dir(),
            local_app_data: dirs::data_local_dir(),
            roaming_app_data: dirs::config_dir(),
            downloads: dirs::download_dir(),
            desktop: dirs::desktop_dir(),
            documents: dirs::document_dir(),
        }
    }

    pub fn is_captured(&self) -> bool {
        self.user_profile.is_some()
    }

    fn pick(&self, recorded: &Option<PathBuf>, relative: &str, current: fn() -> Option<PathBuf>) -> Option<PathBuf> {
        recorded.clone().or_else(|| self.user_profile.as_ref().map(|p| p.join(relative))).or_else(|| {
            if in_service_mode() {
                None
            } else {
                current()
            }
        })
    }

    pub fn profile(&self) -> Option<PathBuf> {
        self.user_profile.clone().or_else(|| if in_service_mode() { None } else { dirs::home_dir() })
    }

    pub fn local_app_data(&self) -> Option<PathBuf> {
        self.pick(&self.local_app_data, r"AppData\Local", dirs::data_local_dir)
    }

    pub fn roaming_app_data(&self) -> Option<PathBuf> {
        self.pick(&self.roaming_app_data, r"AppData\Roaming", dirs::config_dir)
    }

    pub fn downloads(&self) -> Option<PathBuf> {
        self.pick(&self.downloads, "Downloads", dirs::download_dir)
    }

    pub fn desktop(&self) -> Option<PathBuf> {
        self.pick(&self.desktop, "Desktop", dirs::desktop_dir)
    }

    pub fn documents(&self) -> Option<PathBuf> {
        self.pick(&self.documents, "Documents", dirs::document_dir)
    }
}

pub fn set_service_mode(on: bool) {
    SERVICE_MODE.store(on, Ordering::SeqCst);
}

pub fn in_service_mode() -> bool {
    SERVICE_MODE.load(Ordering::SeqCst)
}

pub fn stop_requested(home: &Home) -> bool {
    !in_service_mode() && home.stop_flag().exists()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    Stopped,
    Starting,
    Stopping,
    Running,
    Paused,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Stopped => "stopped",
            State::Starting => "starting",
            State::Stopping => "stopping",
            State::Running => "running",
            State::Paused => "paused",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Status {
    pub state: State,
    pub pid: Option<u32>,
    pub automatic: Option<bool>,
    pub hardened: Option<bool>,
    pub command: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Started {
    Now,
    Already,
}

pub use crate::config::NeedsAdmin;

pub fn needs_admin(e: &anyhow::Error) -> bool {
    crate::config::needs_admin(e)
}

pub fn protection_running(home: &Home) -> bool {
    if query().is_some_and(|s| s.state == State::Running) {
        return true;
    }
    let alive = |p: &Path| crate::util::read_pid(p).is_some_and(crate::platform::process_alive);
    alive(&home.guardian_pid_file()) && alive(&home.engine_pid_file())
}

pub fn launch_args(home: &Path, secure: Option<&Path>) -> Vec<String> {
    let mut v = vec!["--home".into(), home.to_string_lossy().into_owned()];
    if let Some(s) = secure {
        v.push("--secure-root".into());
        v.push(s.to_string_lossy().into_owned());
    }
    v.push("service".into());
    v.push("run".into());
    v
}

pub fn safe_exe_location(exe: &Path, program_dirs: &[PathBuf]) -> bool {
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase();
    let exe = norm(exe);
    program_dirs.iter().map(|d| norm(d)).filter(|d| !d.is_empty()).any(|d| exe.starts_with(&format!("{d}\\")))
}

pub fn program_dirs() -> Vec<PathBuf> {
    ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "SystemRoot"]
        .iter()
        .filter_map(std::env::var_os)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .collect()
}

const STOP_RIGHTS: [&str; 7] = ["WP", "DT", "DC", "SD", "WO", "GA", "GW"];
const STOP_MASK: u32 = 0x20 | 0x40 | 0x02 | 0x0001_0000 | 0x0008_0000 | 0x1000_0000 | 0x4000_0000;

fn grants_control(rights: &str) -> bool {
    if let Some(hex) = rights.strip_prefix("0x").or_else(|| rights.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).map_or(true, |m| m & STOP_MASK != 0);
    }
    let bytes = rights.as_bytes();
    bytes.chunks(2).any(|pair| std::str::from_utf8(pair).is_ok_and(|code| STOP_RIGHTS.contains(&code)))
}

pub fn is_hardened(sddl: &str) -> bool {
    let Some(start) = sddl.find("D:") else { return false };
    let dacl = &sddl[start + 2..];
    let dacl = dacl.find("S:").map_or(dacl, |end| &dacl[..end]);
    let mut system_ace = false;
    for ace in dacl.split('(').skip(1) {
        let ace = ace.trim_end_matches(')');
        let parts: Vec<&str> = ace.split(';').collect();
        if parts.len() < 6 || parts[0] != "A" {
            continue;
        }
        let sid = parts[5];
        if sid == "SY" || sid == "S-1-5-18" {
            system_ace = true;
            continue;
        }
        if grants_control(parts[2]) {
            return false;
        }
    }
    system_ace
}

#[cfg(windows)]
pub use windows_impl::{install, query, run_dispatcher, start, stop, uninstall};

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use anyhow::{anyhow, bail, Context};
    use log::{error, info, warn};
    use std::ffi::{OsStr, OsString};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use windows_service::service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
        ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
    const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;
    const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;

    type Body = Box<dyn FnOnce(Arc<AtomicBool>) -> Result<()> + Send>;
    static BODY: Mutex<Option<Body>> = Mutex::new(None);

    fn os_code(e: &windows_service::Error) -> Option<i32> {
        match e {
            windows_service::Error::Winapi(io) => io.raw_os_error(),
            _ => None,
        }
    }

    fn wrap(e: windows_service::Error, what: &str) -> anyhow::Error {
        if os_code(&e) == Some(ERROR_ACCESS_DENIED) {
            anyhow::Error::new(NeedsAdmin).context(format!("{what}: access denied"))
        } else {
            anyhow!("{what}: {e}")
        }
    }

    fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
        ServiceManager::local_computer(None::<&str>, access).map_err(|e| wrap(e, "connecting to the service manager"))
    }

    fn open(access: ServiceAccess) -> Result<Option<Service>> {
        let scm = manager(ServiceManagerAccess::CONNECT)?;
        match scm.open_service(SERVICE_NAME, access) {
            Ok(s) => Ok(Some(s)),
            Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
            Err(e) => Err(wrap(e, "opening the Dwarpal service")),
        }
    }

    fn set_sddl(service: &Service, sddl: &str) -> Result<()> {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
        use windows_sys::Win32::System::Services::SetServiceObjectSecurity;
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
            {
                bail!("invalid security descriptor: {}", std::io::Error::last_os_error());
            }
            let ok = SetServiceObjectSecurity(service.raw_handle(), DACL_SECURITY_INFORMATION, sd);
            let err = std::io::Error::last_os_error();
            LocalFree(sd as _);
            if ok == 0 {
                if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
                    return Err(anyhow::Error::new(NeedsAdmin).context("changing the service permissions"));
                }
                bail!("changing the service permissions: {err}");
            }
        }
        Ok(())
    }

    fn get_sddl(service: &Service) -> Option<String> {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
        use windows_sys::Win32::System::Services::QueryServiceObjectSecurity;
        let mut needed = 0u32;
        unsafe {
            QueryServiceObjectSecurity(
                service.raw_handle(),
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
            if needed == 0 {
                return None;
            }
            let mut buf = vec![0u8; needed as usize];
            if QueryServiceObjectSecurity(
                service.raw_handle(),
                DACL_SECURITY_INFORMATION,
                buf.as_mut_ptr() as _,
                needed,
                &mut needed,
            ) == 0
            {
                return None;
            }
            let mut text: *mut u16 = std::ptr::null_mut();
            let mut len = 0u32;
            if ConvertSecurityDescriptorToStringSecurityDescriptorW(
                buf.as_mut_ptr() as _,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut len,
            ) == 0
            {
                return None;
            }
            let slice = std::slice::from_raw_parts(text, len as usize);
            let out = String::from_utf16_lossy(slice).trim_end_matches('\0').to_string();
            LocalFree(text as _);
            Some(out)
        }
    }

    fn relax() -> Result<bool> {
        let Some(service) = open(ServiceAccess::WRITE_DAC | ServiceAccess::READ_CONTROL)? else { return Ok(false) };
        set_sddl(&service, NORMAL_SDDL)?;
        Ok(true)
    }

    fn harden() -> Result<()> {
        let service = open(ServiceAccess::WRITE_DAC | ServiceAccess::READ_CONTROL)?
            .ok_or_else(|| anyhow!("the Dwarpal service is not installed"))?;
        set_sddl(&service, HARDENED_SDDL)
    }

    fn map_state(s: ServiceState) -> State {
        match s {
            ServiceState::Stopped => State::Stopped,
            ServiceState::StartPending | ServiceState::ContinuePending => State::Starting,
            ServiceState::StopPending | ServiceState::PausePending => State::Stopping,
            ServiceState::Running => State::Running,
            ServiceState::Paused => State::Paused,
        }
    }

    fn wait_for(service: &Service, done: impl Fn(ServiceState) -> bool, timeout: Duration) -> Result<ServiceState> {
        let deadline = Instant::now() + timeout;
        loop {
            let st = service.query_status().map_err(|e| wrap(e, "reading the service status"))?.current_state;
            if done(st) || Instant::now() >= deadline {
                return Ok(st);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    pub fn query() -> Option<Status> {
        let service =
            match open(ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG | ServiceAccess::READ_CONTROL) {
                Ok(Some(s)) => s,
                Ok(None) => return None,
                Err(_) => open(ServiceAccess::QUERY_STATUS).ok().flatten()?,
            };
        let status = service.query_status().ok()?;
        let config = service.query_config().ok();
        Some(Status {
            state: map_state(status.current_state),
            pid: status.process_id.filter(|p| *p != 0),
            automatic: config.as_ref().map(|c| c.start_type == ServiceStartType::AutoStart),
            hardened: get_sddl(&service).map(|s| is_hardened(&s)),
            command: config.map(|c| c.executable_path.to_string_lossy().into_owned()),
        })
    }

    fn info(exe: &Path, home: &Path, secure: Option<&Path>) -> ServiceInfo {
        ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(DISPLAY_NAME),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe.to_path_buf(),
            launch_arguments: launch_args(home, secure).into_iter().map(OsString::from).collect(),
            dependencies: vec![],
            account_name: None,
            account_password: None,
        }
    }

    pub fn install(exe: &Path, home: &Path, secure: Option<&Path>) -> Result<bool> {
        let wanted = ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::QUERY_CONFIG
            | ServiceAccess::QUERY_STATUS
            | ServiceAccess::START
            | ServiceAccess::WRITE_DAC
            | ServiceAccess::READ_CONTROL;
        let existed = relax()?;
        let service = if existed {
            let s = open(wanted)?.ok_or_else(|| anyhow!("the Dwarpal service disappeared"))?;
            s.change_config(&info(exe, home, secure)).map_err(|e| wrap(e, "updating the Dwarpal service"))?;
            s
        } else {
            let scm = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
            scm.create_service(&info(exe, home, secure), wanted).map_err(|e| wrap(e, "creating the Dwarpal service"))?
        };
        let configure = || -> Result<()> {
            service.set_description(DESCRIPTION).map_err(|e| wrap(e, "setting the description"))?;
            service.set_delayed_auto_start(true).map_err(|e| wrap(e, "setting delayed start"))?;
            let actions = RESTART_DELAYS_SECS
                .iter()
                .map(|s| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(*s) })
                .collect();
            service
                .update_failure_actions(ServiceFailureActions {
                    reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(FAILURE_RESET_SECS)),
                    reboot_msg: None,
                    command: None,
                    actions: Some(actions),
                })
                .map_err(|e| wrap(e, "setting recovery actions"))?;
            service
                .set_failure_actions_on_non_crash_failures(true)
                .map_err(|e| wrap(e, "setting recovery on errors"))?;
            Ok(())
        };
        let configured = configure();
        set_sddl(&service, HARDENED_SDDL)?;
        configured?;
        info!("service {SERVICE_NAME} {} for {}", if existed { "updated" } else { "installed" }, home.display());
        Ok(existed)
    }

    pub fn uninstall() -> Result<bool> {
        if !relax()? {
            return Ok(false);
        }
        let service = open(ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)?
            .ok_or_else(|| anyhow!("the Dwarpal service disappeared"))?;
        match service.stop() {
            Ok(_) => {
                wait_for(&service, |s| s == ServiceState::Stopped, Duration::from_secs(30))?;
            }
            Err(e) if os_code(&e) == Some(ERROR_SERVICE_NOT_ACTIVE) => {}
            Err(e) => warn!("could not stop the service before removing it: {e}"),
        }
        service.delete().map_err(|e| wrap(e, "deleting the Dwarpal service"))?;
        info!("service {SERVICE_NAME} removed");
        Ok(true)
    }

    pub fn start() -> Result<Started> {
        let service = open(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?
            .ok_or_else(|| anyhow!("the Dwarpal service is not installed"))?;
        let current = service.query_status().map_err(|e| wrap(e, "reading the service status"))?.current_state;
        if current == ServiceState::Running {
            return Ok(Started::Already);
        }
        if current == ServiceState::StopPending {
            wait_for(&service, |s| s == ServiceState::Stopped, Duration::from_secs(30))?;
        }
        match service.start::<&OsStr>(&[]) {
            Ok(()) => {}
            Err(e) if os_code(&e) == Some(ERROR_SERVICE_ALREADY_RUNNING) => return Ok(Started::Already),
            Err(e) => return Err(wrap(e, "starting the Dwarpal service")),
        }
        let st = wait_for(&service, |s| s != ServiceState::StartPending, Duration::from_secs(30))?;
        if st != ServiceState::Running {
            bail!("the Dwarpal service did not start (state {})", map_state(st).label());
        }
        Ok(Started::Now)
    }

    pub fn stop() -> Result<bool> {
        if !crate::platform::is_elevated() {
            return Err(anyhow::Error::new(NeedsAdmin));
        }
        if !relax()? {
            return Ok(false);
        }
        let result = (|| -> Result<bool> {
            let service = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?
                .ok_or_else(|| anyhow!("the Dwarpal service disappeared"))?;
            match service.stop() {
                Ok(_) => {}
                Err(e) if os_code(&e) == Some(ERROR_SERVICE_NOT_ACTIVE) => return Ok(true),
                Err(e) => return Err(wrap(e, "stopping the Dwarpal service")),
            }
            let st = wait_for(&service, |s| s == ServiceState::Stopped, Duration::from_secs(30))?;
            if st != ServiceState::Stopped {
                bail!("the Dwarpal service did not stop within 30 seconds");
            }
            Ok(true)
        })();
        let hardened = harden();
        let stopped = result?;
        hardened?;
        Ok(stopped)
    }

    define_windows_service!(ffi_service_main, service_main);

    fn report(handle: &service_control_handler::ServiceStatusHandle, state: ServiceState, code: u32, wait: u64) {
        let controls = if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        };
        let exit_code = if code == 0 { ServiceExitCode::Win32(0) } else { ServiceExitCode::ServiceSpecific(code) };
        let _ = handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: controls,
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::from_secs(wait),
            process_id: None,
        });
    }

    fn service_main(_arguments: Vec<OsString>) {
        let Some(body) = BODY.lock().ok().and_then(|mut b| b.take()) else { return };
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handler = move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                flag.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let handle = match service_control_handler::register(SERVICE_NAME, handler) {
            Ok(h) => h,
            Err(e) => return error!("could not register with the service manager: {e}"),
        };
        report(&handle, ServiceState::Running, 0, 0);
        info!("service started");
        let watched = stop.clone();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(stop)));
        let code = match outcome {
            Ok(Ok(())) if watched.load(Ordering::SeqCst) => 0,
            Ok(Ok(())) => {
                error!("protection ended without a stop request; the service manager will restart it");
                2
            }
            Ok(Err(e)) => {
                error!("protection failed: {e:#}");
                1
            }
            Err(_) => {
                error!("protection crashed; the service manager will restart it");
                3
            }
        };
        report(&handle, ServiceState::StopPending, 0, 5);
        info!("service stopped");
        report(&handle, ServiceState::Stopped, code, 0);
    }

    pub fn run_dispatcher(body: Body) -> Result<()> {
        set_service_mode(true);
        if let Ok(mut slot) = BODY.lock() {
            *slot = Some(body);
        }
        match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            Ok(()) => Ok(()),
            Err(e) if os_code(&e) == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) => {
                bail!("`dwarpal service run` is started by the Windows service manager; use `dwarpal start` instead")
            }
            Err(e) => Err(anyhow!("the service dispatcher failed: {e}")).context("running as a Windows service"),
        }
    }
}

#[cfg(not(windows))]
pub fn query() -> Option<Status> {
    None
}

#[cfg(not(windows))]
pub fn install(_exe: &Path, _home: &Path, _secure: Option<&Path>) -> Result<bool> {
    anyhow::bail!("Windows services are only available on Windows")
}

#[cfg(not(windows))]
pub fn uninstall() -> Result<bool> {
    Ok(false)
}

#[cfg(not(windows))]
pub fn start() -> Result<Started> {
    anyhow::bail!("Windows services are only available on Windows")
}

#[cfg(not(windows))]
pub fn stop() -> Result<bool> {
    Ok(false)
}

#[cfg(not(windows))]
pub fn run_dispatcher(_body: Box<dyn FnOnce(Arc<AtomicBool>) -> Result<()> + Send>) -> Result<()> {
    anyhow::bail!("Windows services are only available on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_sddl_lets_only_system_stop() {
        assert!(is_hardened(HARDENED_SDDL));
        assert!(!is_hardened(NORMAL_SDDL));
        assert!(!is_hardened("D:(A;;CCLCSWRPWPDTLOCRRC;;;BA)"));
        assert!(!is_hardened("D:(A;;CCLC;;;IU)"));
        assert!(!is_hardened("O:SYD:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;GA;;;BA)"));
        assert!(is_hardened("O:SYD:(A;;0xf01ff;;;SY)(A;;CCLCSWRPLORC;;;IU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"));
        assert!(!is_hardened("D:(A;;0xf01ff;;;SY)(A;;0x30;;;BA)"));
        assert!(is_hardened("D:(A;;0xf01ff;;;S-1-5-18)(A;;0x2009d;;;BA)"));
    }

    #[test]
    fn hardened_sddl_keeps_query_start_and_write_dac_for_admins() {
        let ba = HARDENED_SDDL.split('(').find(|a| a.ends_with(";;;BA)")).unwrap();
        for right in ["CC", "LC", "RP", "RC", "WD"] {
            assert!(ba.contains(right), "{right} missing for administrators");
        }
        let iu = HARDENED_SDDL.split('(').find(|a| a.ends_with(";;;IU)")).unwrap();
        assert!(iu.contains("RP") && iu.contains("LC") && !iu.contains("WD"));
    }

    #[test]
    fn service_command_line_carries_the_home_and_secure_root() {
        assert_eq!(
            launch_args(Path::new(r"C:\Users\ana\AppData\Local\Dwarpal"), None),
            ["--home", r"C:\Users\ana\AppData\Local\Dwarpal", "service", "run"]
        );
        assert_eq!(
            launch_args(Path::new(r"C:\Users\ana\AppData\Local\Dwarpal"), Some(Path::new(r"C:\ProgramData\Dwarpal"))),
            [
                "--home",
                r"C:\Users\ana\AppData\Local\Dwarpal",
                "--secure-root",
                r"C:\ProgramData\Dwarpal",
                "service",
                "run"
            ]
        );
    }

    #[test]
    fn service_binary_must_live_in_a_protected_folder() {
        let dirs = [PathBuf::from(r"C:\Program Files"), PathBuf::from(r"C:\Windows")];
        assert!(safe_exe_location(Path::new(r"C:\Program Files\Dwarpal\dwarpal.exe"), &dirs));
        assert!(safe_exe_location(Path::new(r"c:/program files/dwarpal/dwarpal.exe"), &dirs));
        assert!(!safe_exe_location(Path::new(r"C:\Program Files Evil\dwarpal.exe"), &dirs));
        assert!(!safe_exe_location(Path::new(r"C:\Users\ana\AppData\Local\Dwarpal\bin\dwarpal.exe"), &dirs));
        assert!(!safe_exe_location(Path::new(r"C:\Program Files\dwarpal.exe"), &[PathBuf::new()]));
    }

    #[test]
    fn user_folders_come_from_the_recorded_profile() {
        let cfg = ServiceConfig {
            user_profile: Some(PathBuf::from(r"C:\Users\ana")),
            downloads: Some(PathBuf::from(r"D:\Downloads")),
            ..ServiceConfig::default()
        };
        assert!(cfg.is_captured());
        assert_eq!(cfg.downloads(), Some(PathBuf::from(r"D:\Downloads")));
        assert_eq!(cfg.local_app_data(), Some(PathBuf::from(r"C:\Users\ana").join(r"AppData\Local")));
        assert_eq!(cfg.desktop(), Some(PathBuf::from(r"C:\Users\ana").join("Desktop")));
        assert!(!ServiceConfig::default().is_captured());
        let json: ServiceConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(json, ServiceConfig::default());
    }

    #[test]
    fn stop_file_is_ignored_only_in_service_mode() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home { root: dir.path().to_path_buf() };
        assert!(!stop_requested(&home));
        std::fs::write(home.stop_flag(), b"stop").unwrap();
        assert!(stop_requested(&home));
    }
}
