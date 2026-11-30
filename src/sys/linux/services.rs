//! Windows services by process id. Not applicable on Linux (systemd units come with the daemon).

use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub display: String,
}

pub fn by_pid() -> Result<HashMap<u32, Vec<Service>>, String> {
    Ok(HashMap::new())
}

pub fn label(_services: &[Service]) -> Option<(String, String)> {
    None
}
