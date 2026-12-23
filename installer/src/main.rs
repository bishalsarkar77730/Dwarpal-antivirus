#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() {
    std::process::exit(dwarpal_setup::run());
}

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "Dwarpal Setup is a Windows installer. On other systems, build and run the `dwarpal` command line tool directly."
    );
}
