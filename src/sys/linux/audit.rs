//! Windows Filtering Platform audit policy: no Linux counterpart (blocked connections come from the firewall log instead).

pub fn failure_audit_on() -> Option<bool> {
    Some(true)
}

pub fn set_failure_audit(_on: bool) -> Result<(), String> {
    Ok(())
}

pub fn blocked_since(_since: i64) -> Result<Vec<super::wfp::Blocked>, String> {
    Ok(Vec::new())
}
