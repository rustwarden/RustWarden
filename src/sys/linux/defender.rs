//! Microsoft Defender exclusions: not applicable on Linux.

pub fn add_exclusion(_folder: &str) -> Result<(), String> {
    Ok(())
}

pub fn remove_exclusion(_folder: &str) -> Result<(), String> {
    Ok(())
}
