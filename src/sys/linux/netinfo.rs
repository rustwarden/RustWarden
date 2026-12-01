//! Network adapters, neighbours, routes and connectivity, read from `/sys/class/net`, `/proc/net`, `getifaddrs`
//! and (for per-link DNS) `resolvectl`. Tunnels (WireGuard, OpenVPN `tun`, PPP, Tailscale, PIA...) are recognised by
//! the kind of interface, so their traffic is counted once.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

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

// ARPHRD_* link types from <linux/if_arp.h>.
const ARPHRD_PPP: u32 = 512;
const ARPHRD_NONE: u32 = 65534;

/// Names VPN clients give their interfaces (checked as prefixes of the lower-case name).
const VPN_NAMES: &[&str] = &["tun", "wg", "tailscale", "ppp", "nordlynx", "proton", "mullvad", "pia", "utun", "zt", "vpn", "ipsec", "cscotun", "tap-vpn"];
/// Names of virtual machine, container and bridge interfaces.
const VIRTUAL_NAMES: &[&str] = &["docker", "veth", "virbr", "vmnet", "vboxnet", "br-", "lxc", "lxd", "podman", "vnet", "cni", "flannel", "cali", "kube", "weave"];

/// Whether an interface is a VPN tunnel, from its link type, `DEVTYPE` and name. A `tun` device with no link layer
/// (type 65534) is what OpenVPN, Tailscale, WireGuard clients and PIA create; WireGuard and PPP say so themselves.
pub fn is_tunnel_kind(name: &str, arphrd: u32, devtype: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let named = VPN_NAMES.iter().any(|p| n.starts_with(p));
    match devtype {
        "wireguard" | "ppp" => return true,
        _ => {}
    }
    // Docker/libvirt's `vnet` and `veth` are Ethernet devices; only a link-less tun or PPP, or a VPN name, counts.
    matches!(arphrd, ARPHRD_NONE | ARPHRD_PPP) || (named && !VIRTUAL_NAMES.iter().any(|p| n.starts_with(p)) && arphrd != 1)
}

/// Whether an interface belongs to a VM host, container or bridge (or is a tunnel).
pub fn is_virtual(_mac: &[u8; 6], tunnel: bool, text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    tunnel || VIRTUAL_NAMES.iter().any(|p| t.starts_with(p))
}

fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

fn parse_mac(s: &str) -> [u8; 6] {
    let mut mac = [0u8; 6];
    for (i, part) in s.split(':').enumerate().take(6) {
        mac[i] = u8::from_str_radix(part, 16).unwrap_or(0);
    }
    mac
}

fn prefix_len_v4(mask: u32) -> u8 {
    mask.count_ones() as u8
}

/// Unicast addresses of every interface, by interface name.
fn addresses() -> HashMap<String, Vec<(IpAddr, u8)>> {
    let mut out: HashMap<String, Vec<(IpAddr, u8)>> = HashMap::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a linked list that is read here and freed with freeifaddrs; every pointer is checked.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut at = head;
        while !at.is_null() {
            let a = &*at;
            at = a.ifa_next;
            if a.ifa_addr.is_null() || a.ifa_netmask.is_null() {
                continue;
            }
            let name = std::ffi::CStr::from_ptr(a.ifa_name).to_string_lossy().into_owned();
            match i32::from((*a.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let ip = Ipv4Addr::from(u32::from_be((*(a.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr));
                    let mask = u32::from_be((*(a.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr);
                    out.entry(name).or_default().push((IpAddr::V4(ip), prefix_len_v4(mask)));
                }
                libc::AF_INET6 => {
                    let ip = Ipv6Addr::from((*(a.ifa_addr as *const libc::sockaddr_in6)).sin6_addr.s6_addr);
                    let mask = (*(a.ifa_netmask as *const libc::sockaddr_in6)).sin6_addr.s6_addr;
                    out.entry(name).or_default().push((IpAddr::V6(ip), mask.iter().map(|b| b.count_ones() as u8).sum()));
                }
                _ => {}
            }
        }
        libc::freeifaddrs(head);
    }
    out
}

/// One line of `/proc/net/route` (IPv4).
#[derive(Debug, PartialEq, Eq)]
pub struct Route4 {
    pub iface: String,
    pub dest: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub flags: u32,
    pub mask: Ipv4Addr,
}

fn hex_ip4(s: &str) -> Option<Ipv4Addr> {
    // The kernel prints the address as a host-order word on a little-endian machine: bytes reversed.
    u32::from_str_radix(s, 16).ok().map(|w| Ipv4Addr::from(w.swap_bytes()))
}

pub fn parse_route4(text: &str) -> Vec<Route4> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 8).then_some(())?;
            Some(Route4 { iface: f[0].to_owned(), dest: hex_ip4(f[1])?, gateway: hex_ip4(f[2])?, flags: u32::from_str_radix(f[3], 16).ok()?, mask: hex_ip4(f[7])? })
        })
        .collect()
}

/// `RTF_UP` and `RTF_GATEWAY` from `<linux/route.h>`.
const RTF_UP: u32 = 1;
const RTF_GATEWAY: u32 = 2;

/// One line of `/proc/net/ipv6_route`: (destination, prefix length, next hop, interface).
pub fn parse_route6(text: &str) -> Vec<(Ipv6Addr, u8, Ipv6Addr, String)> {
    fn ip6(s: &str) -> Option<Ipv6Addr> {
        let n = u128::from_str_radix(s, 16).ok()?;
        (s.len() == 32).then(|| Ipv6Addr::from(n))
    }
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 10).then_some(())?;
            Some((ip6(f[0])?, u8::from_str_radix(f[1], 16).ok()?, ip6(f[4])?, f[9].to_owned()))
        })
        .collect()
}

/// Per-link DNS servers from `resolvectl dns`: lines like `Link 2 (enp5s0): 192.168.1.1 fe80::1`.
pub fn parse_resolvectl(text: &str) -> HashMap<String, Vec<IpAddr>> {
    text.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("Link ")?;
            let (head, servers) = rest.split_once("):")?;
            let name = head.split_once('(')?.1.to_owned();
            let ips = servers.split_whitespace().filter_map(|s| s.split(['%', '#']).next()?.parse().ok()).collect();
            Some((name, ips))
        })
        .collect()
}

fn link_dns() -> HashMap<String, Vec<IpAddr>> {
    // Only the window shows DNS servers. The root service just needs addresses, and its AppArmor profile runs nothing
    // but nft.
    if super::is_elevated() {
        return HashMap::new();
    }
    let Ok(out) = std::process::Command::new("resolvectl").arg("dns").stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output() else { return HashMap::new() };
    parse_resolvectl(&String::from_utf8_lossy(&out.stdout))
}

/// Servers named in resolv.conf (used when `resolvectl` isn't there).
fn resolv_conf_dns() -> Vec<IpAddr> {
    let text = read("/run/systemd/resolve/resolv.conf").or_else(|| read("/etc/resolv.conf")).unwrap_or_default();
    text.lines().filter_map(|l| l.trim().strip_prefix("nameserver")?.trim().split('%').next()?.parse().ok()).collect()
}

pub fn adapters() -> Result<Vec<Adapter>, String> {
    let dir = std::fs::read_dir("/sys/class/net").map_err(|e| format!("can't read the network interfaces ({e})"))?;
    let mut addrs = addresses();
    let routes4 = parse_route4(&read("/proc/net/route").unwrap_or_default());
    let routes6 = parse_route6(&read("/proc/net/ipv6_route").unwrap_or_default());
    let mut dns = link_dns();
    let fallback = if dns.is_empty() { resolv_conf_dns() } else { Vec::new() };
    let mut out = Vec::new();
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let p = entry.path();
        let num = |f: &str| read(p.join(f)).and_then(|s| s.strip_prefix("0x").map_or_else(|| s.parse::<u32>().ok(), |h| u32::from_str_radix(h, 16).ok())).unwrap_or(0);
        let arphrd = num("type");
        let flags = num("flags");
        let devtype = read(p.join("uevent")).and_then(|u| u.lines().find_map(|l| l.strip_prefix("DEVTYPE=").map(str::to_owned))).unwrap_or_default();
        let loopback = flags & 8 != 0; // IFF_LOOPBACK
        let state = read(p.join("operstate")).unwrap_or_default();
        let up = flags & 1 != 0 && !matches!(state.as_str(), "down" | "lowerlayerdown" | "notpresent");
        let tunnel = !loopback && is_tunnel_kind(&name, arphrd, &devtype);
        let mac = parse_mac(&read(p.join("address")).unwrap_or_default());
        let mut gateways: Vec<IpAddr> =
            routes4.iter().filter(|r| r.iface == name && r.flags & RTF_UP != 0 && r.flags & RTF_GATEWAY != 0 && r.dest.is_unspecified()).map(|r| IpAddr::V4(r.gateway)).collect();
        gateways.extend(routes6.iter().filter(|r| r.3 == name && r.1 == 0 && !r.2.is_unspecified()).map(|r| IpAddr::V6(r.2)));
        let mut servers = dns.remove(&name).unwrap_or_default();
        if servers.is_empty() && !gateways.is_empty() && !fallback.is_empty() {
            servers = fallback.clone();
        }
        out.push(Adapter {
            if_index: num("ifindex"),
            virtual_nic: !loopback && (is_virtual(&mac, tunnel, &name) || Path::new("/sys/devices/virtual/net").join(&name).exists() && arphrd == 1 && devtype.is_empty()),
            addrs: addrs.remove(&name).unwrap_or_default(),
            name,
            mac,
            gateways,
            dns: servers,
            up,
            loopback,
            tunnel,
        });
    }
    out.sort_by_key(|a| a.if_index);
    Ok(out)
}

fn if_index_of(name: &str) -> u32 {
    read(format!("/sys/class/net/{name}/ifindex")).and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// IPv4 neighbours from the kernel's ARP table.
pub fn neighbors() -> Result<Vec<Neighbor>, String> {
    let text = std::fs::read_to_string("/proc/net/arp").map_err(|e| format!("can't read the ARP table ({e})"))?;
    Ok(text
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 6).then_some(())?;
            let mac = parse_mac(f[3]);
            let flags = u32::from_str_radix(f[2].trim_start_matches("0x"), 16).ok()?;
            Some(Neighbor { if_index: if_index_of(f[5]), ip: f[0].parse().ok()?, mac, resolved: flags & 2 != 0 && mac != [0; 6] })
        })
        .collect())
}

/// Single-address routes (VPN servers) with the interface index they use.
pub fn host_routes() -> Result<Vec<(IpAddr, u32)>, String> {
    let r4 = parse_route4(&std::fs::read_to_string("/proc/net/route").map_err(|e| format!("can't read the routes ({e})"))?);
    let mut out: Vec<(IpAddr, u32)> =
        r4.iter().filter(|r| r.flags & RTF_UP != 0 && r.mask == Ipv4Addr::BROADCAST && !r.dest.is_unspecified()).map(|r| (IpAddr::V4(r.dest), if_index_of(&r.iface))).collect();
    if let Some(text) = read("/proc/net/ipv6_route") {
        out.extend(parse_route6(&text).into_iter().filter(|r| r.1 == 128).map(|r| (IpAddr::V6(r.0), if_index_of(&r.3))));
    }
    Ok(out)
}

pub fn fmt_mac(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// Whether the address is a MAC that identifies a unicast device (not broadcast/multicast/zero).
pub fn is_unicast_mac(mac: &[u8; 6]) -> bool {
    mac[0] & 1 == 0 && mac.iter().any(|b| *b != 0)
}

/// The proxy configuration as one comparable string: the environment variables and the desktop's setting.
pub fn proxy_snapshot() -> String {
    ["http_proxy", "https_proxy", "all_proxy", "no_proxy"].iter().filter_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()).map(|v| format!("{k}={v}"))).collect::<Vec<_>>().join(";")
}

/// Seconds since the last keyboard or mouse input. Wayland doesn't tell a client, so this reports 0 (never idle).
pub fn idle_seconds() -> u64 {
    0
}

/// Whether there is a default route: the closest cheap answer to "is the internet reachable".
pub fn internet_connected() -> Option<bool> {
    let routes = parse_route4(&read("/proc/net/route")?);
    Some(routes.iter().any(|r| r.flags & RTF_UP != 0 && r.dest.is_unspecified() && r.mask.is_unspecified()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpn_interfaces_are_tunnels_and_ordinary_ones_are_not() {
        // OpenVPN and Tailscale-style tun devices have no link layer (type 65534); PIA names them tun06 / wgpia0.
        assert!(is_tunnel_kind("tun06", ARPHRD_NONE, ""));
        assert!(is_tunnel_kind("tailscale0", ARPHRD_NONE, ""));
        assert!(is_tunnel_kind("wgpia0", ARPHRD_NONE, "wireguard"));
        assert!(is_tunnel_kind("ppp0", ARPHRD_PPP, "ppp"));
        assert!(is_tunnel_kind("nordlynx", 65534, ""));
        // Ethernet-type devices stay ordinary, including container and VM ones.
        assert!(!is_tunnel_kind("enp5s0", 1, ""));
        assert!(!is_tunnel_kind("wlp3s0", 1, "wlan"));
        assert!(!is_tunnel_kind("docker0", 1, "bridge"));
        assert!(!is_tunnel_kind("veth1a2b", 1, "veth"));
        assert!(!is_tunnel_kind("vnet3", 1, ""));
        assert!(is_virtual(&[0; 6], false, "docker0") && is_virtual(&[0; 6], false, "virbr0") && !is_virtual(&[0; 6], false, "enp5s0"));
    }

    #[test]
    fn routes_are_read_in_the_kernel_byte_order() {
        let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                    eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                    eth0\t0102A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
                    eth0\t0A0A0A0A\t0102A8C0\t0007\t0\t0\t0\tFFFFFFFF\t0\t0\t0\n";
        let r = parse_route4(text);
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].dest, r[0].gateway), (Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(192, 168, 2, 1)));
        assert_eq!(r[1].mask, Ipv4Addr::new(255, 255, 255, 0));
        // The VPN server's single-address route: mask 255.255.255.255.
        assert_eq!((r[2].dest, r[2].mask), (Ipv4Addr::new(10, 10, 10, 10), Ipv4Addr::BROADCAST));
    }

    #[test]
    fn ipv6_default_routes_have_a_zero_prefix() {
        let text = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 wlp3s0\n\
                    fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 wlp3s0\n";
        let r = parse_route6(text);
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].1, r[0].2, r[0].3.as_str()), (0, "fe80::1".parse().unwrap(), "wlp3s0"));
        assert_eq!(r[1].1, 0x40);
    }

    #[test]
    fn per_link_dns_is_read_from_resolvectl() {
        let text = "Global:\nLink 2 (enp5s0): 192.168.1.1 fe80::1%2\nLink 9 (wgpia0): 10.0.0.243 10.0.0.242\nLink 3 (docker0):\n";
        let m = parse_resolvectl(text);
        assert_eq!(m["enp5s0"], vec!["192.168.1.1".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]);
        assert_eq!(m["wgpia0"].len(), 2);
        assert!(m["docker0"].is_empty());
    }

    #[test]
    fn this_machines_adapters_include_a_loopback() {
        let ads = adapters().unwrap();
        let lo = ads.iter().find(|a| a.loopback).expect("lo");
        assert!(lo.up && !lo.tunnel && lo.addrs.iter().any(|(ip, _)| ip.is_loopback()));
    }
}
