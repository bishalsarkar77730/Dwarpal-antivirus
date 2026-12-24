#![forbid(unsafe_op_in_unsafe_fn)]
#![allow(clippy::missing_safety_doc)]

pub mod wire;

#[cfg(windows)]
pub mod client;
#[cfg(windows)]
pub mod provider;

pub const CLSID_TEXT: &str = "{5E1B1D0A-7C46-4D0E-9C55-3B0C6D1F7A42}";
pub const PIPE_NAME: &str = r"\\.\pipe\DwarpalScriptScan";
pub const DISPLAY_NAME: &str = "Dwarpal";
