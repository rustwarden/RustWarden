//! UPnP gateway discovery. Not implemented on Linux yet.

pub struct Gateway {
    pub location: String,
    pub local_ip: String,
}

pub fn discover() -> Result<Vec<Gateway>, String> {
    Ok(Vec::new())
}
