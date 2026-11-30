//! Network adapters, neighbours, routes and connectivity.

use std::net::IpAddr;

#[derive(Clone, Debug, Default)]
pub struct Adapter {
    pub name: String,
    pub if_index: u32,
    pub mac: [u8; 6],
    /// Unicast addresses with prefix length.
    pub addrs: Vec<(IpAddr, u8)>,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub up: bool,
    pub loopback: bool,
    /// A VPN / tunnel interface (traffic on it is the apps' own, before the VPN client encrypts it).
    pub tunnel: bool,
    /// A VM host's or container's virtual adapter, or a tunnel.
    pub virtual_nic: bool,
}

#[derive(Clone, Debug)]
pub struct Neighbor {
    pub if_index: u32,
    pub ip: IpAddr,
    pub mac: [u8; 6],
    pub resolved: bool,
}

pub fn is_virtual(_mac: &[u8; 6], tunnel: bool, text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    tunnel || ["docker", "veth", "virbr", "vmnet", "vboxnet", "br-", "lxc", "podman"].iter().any(|p| t.starts_with(p))
}

pub fn adapters() -> Result<Vec<Adapter>, String> {
    Ok(Vec::new())
}

pub fn neighbors() -> Result<Vec<Neighbor>, String> {
    Ok(Vec::new())
}

/// Single-address routes (VPN servers) with the interface they use.
pub fn host_routes() -> Result<Vec<(IpAddr, u32)>, String> {
    Ok(Vec::new())
}

pub fn fmt_mac(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// Whether the address is a MAC that identifies a unicast device (not broadcast/multicast/zero).
pub fn is_unicast_mac(mac: &[u8; 6]) -> bool {
    mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
}

/// The proxy configuration as one comparable string (none on Linux yet).
pub fn proxy_snapshot() -> String {
    String::new()
}

/// Seconds since the last keyboard or mouse input (unknown on Wayland: reported as 0).
pub fn idle_seconds() -> u64 {
    0
}

pub fn internet_connected() -> Option<bool> {
    None
}
