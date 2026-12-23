#![warn(missing_debug_implementations, rust_2018_idioms)]

#[cfg(windows)]
pub mod shell;
#[cfg(windows)]
pub mod win;
