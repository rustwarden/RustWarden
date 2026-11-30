//! Remote and locked sessions.

use std::collections::BTreeMap;

pub fn remote_sessions() -> Result<BTreeMap<u32, String>, String> {
    Ok(BTreeMap::new())
}

pub fn is_locked() -> Option<bool> {
    None
}
