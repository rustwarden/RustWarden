//! Local accounts and scheduled tasks (Windows concepts; empty on Linux for now).

use std::collections::{BTreeMap, BTreeSet};

pub fn local_users() -> Result<BTreeMap<String, bool>, String> {
    Ok(BTreeMap::new())
}

pub fn scheduled_tasks() -> Result<BTreeSet<String>, String> {
    Ok(BTreeSet::new())
}
