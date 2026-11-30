//! Secret protection. Windows uses DPAPI; Linux will use a key held by the daemon (see the porting plan).
//! Until that exists, secrets are not protected and `protect` says so by returning `None`.

pub fn protect(_data: &[u8]) -> Option<Vec<u8>> {
    None
}

pub fn unprotect(_data: &[u8]) -> Option<Vec<u8>> {
    None
}
