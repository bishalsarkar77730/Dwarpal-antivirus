#![warn(missing_debug_implementations, rust_2018_idioms)]

#[cfg(windows)]
pub mod shell;
pub mod text;
#[cfg(windows)]
pub mod win;
