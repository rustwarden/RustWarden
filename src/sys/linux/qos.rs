//! Bandwidth limits and priorities. The daemon applies them (see `shaping`); this is the window's side.

use super::shaping::Limit;
use serde_json::{Value, json};
use std::collections::HashMap;

/// (bits per second, DSCP value).
pub type Policy = (u64, Option<u8>);

fn ask(method: &str, params: Value) -> Result<Value, String> {
    crate::daemon::request(std::path::Path::new(crate::daemon::CLIENT_SOCKET), method, params)
}

/// Every limit the daemon holds.
pub fn limits() -> Result<Vec<Limit>, String> {
    serde_json::from_value(ask("qos.list", json!({}))?).map_err(|e| format!("Unreadable answer from RustWarden's service ({e})"))
}

/// Adds a limit, replacing one of the same name.
pub fn set(limit: &Limit) -> Result<(), String> {
    ask("qos.set", json!({ "limit": limit })).map(|_| ())
}

pub fn list() -> Result<HashMap<String, Policy>, String> {
    Ok(limits()?.into_iter().map(|l| (l.name, (l.up, l.dscp))).collect())
}

/// An upload limit and priority, as the Windows policy is.
pub fn apply(name: &str, program: &str, bits_per_second: u64, dscp: Option<u8>) -> Result<(), String> {
    set(&Limit { name: name.to_owned(), program: program.to_owned(), up: bits_per_second, down: 0, dscp, mark: 0 })
}

pub fn remove(name: &str) -> Result<(), String> {
    ask("qos.remove", json!({ "name": name })).map(|_| ())
}

pub fn remove_all() -> Result<usize, String> {
    let all = limits()?;
    all.iter().try_for_each(|l| remove(&l.name)).map(|()| all.len())
}
