//! Changes worth an alert: trusted certificates, startup entries, services, camera/microphone use.

use std::collections::{BTreeMap, BTreeSet};

pub fn root_certs() -> BTreeSet<String> {
    BTreeSet::new()
}

pub fn startup_entries() -> BTreeSet<String> {
    BTreeSet::new()
}

pub fn service_names() -> BTreeSet<String> {
    BTreeSet::new()
}

pub fn device_use() -> BTreeMap<String, u64> {
    BTreeMap::new()
}
