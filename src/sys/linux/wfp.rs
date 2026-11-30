//! Blocked-connection events. Windows reads Filtering Platform events; Linux will read the nftables log.

use std::net::IpAddr;
use std::sync::mpsc::SyncSender;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blocked {
    /// The program, as a path (empty when unknown).
    pub app: String,
    pub remote: IpAddr,
    /// IP protocol number (1 ICMP, 6 TCP, 17 UDP, 58 ICMPv6); 0 when unknown.
    pub proto: u8,
}

/// Whether the protocol number is ICMP or ICMPv6.
pub fn is_icmp(proto: u8) -> bool {
    proto == 1 || proto == 58
}

pub struct Subscription;

impl Subscription {
    pub fn start(_tx: SyncSender<Blocked>) -> Result<Self, String> {
        Err("Blocked-connection events aren't available on Linux yet".into())
    }
}

/// Windows NT device paths do not exist on Linux; paths pass through.
pub fn dos_path(nt: &str) -> Option<String> {
    Some(nt.to_owned())
}
