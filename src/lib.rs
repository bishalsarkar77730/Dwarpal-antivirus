#![cfg_attr(not(windows), allow(dead_code, clippy::drop_non_drop, clippy::needless_bool))]
#![forbid(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations, rust_2018_idioms)]

pub mod alerts;
pub mod config;
pub mod crash;
pub mod detection;
pub mod devguard;
pub mod dns;
pub mod exclusion;
pub mod firewall;
pub mod logging;
pub mod migrate;
pub mod platform;
pub mod protection;
pub mod report;
pub mod runtime;
pub mod util;
pub mod web;
pub mod weekly;

#[cfg(all(test, windows))]
extern crate self as dwarpal;

#[cfg(all(test, windows))]
#[path = "../tests/lab/mod.rs"]
mod lab;
