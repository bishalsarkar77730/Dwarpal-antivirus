use crate::config::Home;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsbConfig {}

pub fn guard(_home: Home) {}
