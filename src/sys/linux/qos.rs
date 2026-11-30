//! Bandwidth limits and priorities. Linux will use `tc` (see the porting plan).

use std::collections::HashMap;

/// (bits per second, DSCP value).
pub type Policy = (u64, Option<u8>);

const NOT_YET: &str = "Bandwidth limits aren't implemented on Linux yet";

pub fn list() -> Result<HashMap<String, Policy>, String> {
    Ok(HashMap::new())
}

pub fn apply(_name: &str, _program: &str, _bits_per_second: u64, _dscp: Option<u8>) -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn remove(_name: &str) -> Result<(), String> {
    Ok(())
}

pub fn remove_all() -> Result<usize, String> {
    Ok(0)
}
