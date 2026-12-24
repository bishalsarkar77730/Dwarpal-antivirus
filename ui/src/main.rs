#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod app;

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(exe) = dwarpal_ui::win::sibling("dwarpal.exe") {
        if dwarpal::platform::safepath::link_kind(&exe) == dwarpal::platform::safepath::Link::Plain {
            dwarpal::detection::sandbox::use_worker(exe);
        }
    }
    let tray_only = args.iter().any(|a| a == "--tray");
    let route = args.iter().position(|a| a == "--open").and_then(|i| args.get(i + 1)).cloned();
    if !dwarpal_ui::win::first_instance("Local\\DwarpalDesktopApp") {
        if !tray_only {
            let wparam = usize::from(route.as_deref() == Some("activity"));
            dwarpal_ui::win::signal_window(app::WINDOW_CLASS, dwarpal_ui::win::WM_DWARPAL_SHOW, wparam);
        }
        return;
    }
    if let Err(e) = app::run(tray_only, route) {
        let text = dwarpal_ui::win::wide(&dwarpal_ui::text::tf("app.start_failed", &[("error", &format!("{e:#}"))]));
        let title = dwarpal_ui::win::wide(dwarpal_ui::text::t("app.name"));
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR,
            );
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("The Dwarpal desktop app is only available on Windows. Use the `dwarpal` command line tool instead.");
}
