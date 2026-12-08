//! TCP connection tables.
#![allow(dead_code)] // Mirrors the Windows module's API; not every item has a Linux caller.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Conn {
    pub pid: u32,
    pub remote: IpAddr,
    pub established: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    pub pid: u32,
    pub addr: IpAddr,
    pub port: u16,
}

impl Listener {
    /// Who can reach the port: every interface, this PC only, or one network address.
    pub fn scope(&self) -> &'static str {
        if self.addr.is_unspecified() {
            "all interfaces"
        } else if self.addr.is_loopback() {
            "this PC only"
        } else {
            "one network address"
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynRcvd,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
}

impl TcpState {
    /// The MIB_TCP_STATE number (1 closed .. 12 delete TCB); `None` for any other value.
    pub fn from_raw(n: u32) -> Option<Self> {
        Some(match n {
            1 => Self::Closed,
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynRcvd,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Closed => "Closed",
            Self::Listen => "Listening",
            Self::SynSent => "Connecting",
            Self::SynRcvd => "SYN received",
            Self::Established => "Established",
            Self::FinWait1 => "FIN wait 1",
            Self::FinWait2 => "FIN wait 2",
            Self::CloseWait => "Close wait",
            Self::Closing => "Closing",
            Self::LastAck => "Last ACK",
            Self::TimeWait => "Time wait",
            Self::DeleteTcb => "Deleting",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnRow {
    pub pid: u32,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: TcpState,
    pub bytes: Option<(u64, u64)>,
    pub started: Option<i64>,
}

/// One socket line of `/proc/net/tcp` or `tcp6`.
#[derive(Debug, PartialEq, Eq)]
pub struct Sock {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// The kernel's state number (1 established .. 10 listen).
    pub state: u8,
    pub inode: u64,
}

fn hex_addr(s: &str) -> Option<SocketAddr> {
    let (ip, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip: IpAddr = match ip.len() {
        // IPv4: one host-order word, so the bytes appear reversed.
        8 => Ipv4Addr::from(u32::from_str_radix(ip, 16).ok()?.swap_bytes()).into(),
        // IPv6: four host-order words.
        32 => {
            let mut b = [0u8; 16];
            for (i, chunk) in b.chunks_mut(4).enumerate() {
                // Each word is printed from a little-endian u32 whose memory bytes are the wire bytes.
                chunk.copy_from_slice(&u32::from_str_radix(&ip[i * 8..i * 8 + 8], 16).ok()?.to_le_bytes());
            }
            Ipv6Addr::from(b).into()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

pub fn parse_sockets(text: &str) -> Vec<Sock> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 10).then_some(())?;
            Some(Sock { local: hex_addr(f[1])?, remote: hex_addr(f[2])?, state: u8::from_str_radix(f[3], 16).ok()?, inode: f[9].parse().ok()? })
        })
        .collect()
}

/// The kernel's TCP state number as a `TcpState`.
fn state_of(n: u8) -> Option<TcpState> {
    Some(match n {
        1 => TcpState::Established,
        2 => TcpState::SynSent,
        3 => TcpState::SynRcvd,
        4 => TcpState::FinWait1,
        5 => TcpState::FinWait2,
        6 => TcpState::TimeWait,
        7 => TcpState::Closed,
        8 => TcpState::CloseWait,
        9 => TcpState::LastAck,
        10 => TcpState::Listen,
        11 => TcpState::Closing,
        _ => return None,
    })
}

fn all_sockets() -> Vec<Sock> {
    let mut out = parse_sockets(&std::fs::read_to_string("/proc/net/tcp").unwrap_or_default());
    // IPv6 may be disabled; that is not an error.
    out.extend(parse_sockets(&std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default()));
    out
}

/// How old the shared owner map may be for callers that only need a recent one.
const OWNERS_FRESH: Duration = Duration::from_millis(500);

/// Which process owns each socket inode. Other users' processes are only visible as root.
///
/// Building the map reads every descriptor of every process, which is costly on a desktop (browsers hold thousands).
/// Several loops want it, so one scan is shared: a map younger than half a second is reused.
pub fn owners() -> Arc<HashMap<u64, u32>> {
    owners_within(OWNERS_FRESH)
}

/// Like [`owners`], with the caller's own limit on how old the map may be (`Duration::ZERO` always scans). The lock is
/// held during the scan, so callers arriving together wait for one scan instead of each running their own.
pub fn owners_within(max_age: Duration) -> Arc<HashMap<u64, u32>> {
    cached_owners(|began| began.elapsed() < max_age)
}

/// For a socket that already existed at `since`: the cached map is reused only if its scan began at or after that
/// moment (so it must include the socket), otherwise it scans afresh. A map that merely looks young is not enough: a
/// connection made after the last scan began is missing from it, and a packet whose owner can't be found is judged as
/// an unknown program. Callers arriving together still share one scan.
pub fn owners_since(since: Instant) -> Arc<HashMap<u64, u32>> {
    cached_owners(|began| began >= since)
}

type OwnerCache = Mutex<Option<(Instant, Arc<HashMap<u64, u32>>)>>;

/// The shared map, rebuilt unless `reuse` accepts the moment the cached scan began.
fn cached_owners(reuse: impl Fn(Instant) -> bool) -> Arc<HashMap<u64, u32>> {
    static CACHE: OwnerCache = Mutex::new(None);
    cached_in(&CACHE, reuse, scan_owners)
}

/// The lock is held during the scan, so callers arriving together wait for one scan instead of each running their own.
fn cached_in(cache: &OwnerCache, reuse: impl Fn(Instant) -> bool, scan: impl FnOnce() -> HashMap<u64, u32>) -> Arc<HashMap<u64, u32>> {
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((began, map)) = cache.as_ref()
        && reuse(*began)
    {
        return map.clone();
    }
    let began = Instant::now();
    let map = Arc::new(scan());
    *cache = Some((began, map.clone()));
    map
}

/// Programs whose own AppArmor profile forbids the service to read them. Listing their descriptors can never succeed
/// and only writes an `apparmor="DENIED" operation="ptrace"` line to the audit log for every scan, and the service's
/// profile cannot allow it (the refusal is made by the other program's profile). They hold no connections to name.
fn refuses_to_be_read(comm: &str) -> bool {
    comm.trim_end() == "snap-confine"
}

fn scan_owners() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else { return map };
    for p in procs.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        if std::fs::read_to_string(p.path().join("comm")).is_ok_and(|c| refuses_to_be_read(&c)) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && let Some(inode) = target.to_str().and_then(|t| t.strip_prefix("socket:[")).and_then(|t| t.strip_suffix(']')).and_then(|t| t.parse::<u64>().ok())
            {
                map.entry(inode).or_insert(pid);
            }
        }
    }
    map
}

fn has_remote(s: &Sock) -> bool {
    s.state != 10 && s.state != 7
}

/// Connections that have a remote end (connected or connecting). Listeners are skipped.
pub fn tcp() -> Result<Vec<Conn>, String> {
    let owners = owners();
    Ok(all_sockets().into_iter().filter(|s| s.state == 1 || s.state == 2).map(|s| Conn { pid: owners.get(&s.inode).copied().unwrap_or(0), remote: s.remote.ip(), established: s.state == 1 }).collect())
}

/// A TCP port a process is listening on.
pub fn listeners() -> Result<Vec<Listener>, String> {
    let owners = owners();
    Ok(all_sockets().into_iter().filter(|s| s.state == 10).map(|s| Listener { pid: owners.get(&s.inode).copied().unwrap_or(0), addr: s.local.ip(), port: s.local.port() }).collect())
}

/// Every TCP connection that has a remote end (listeners are skipped), with the bytes the kernel has counted on it.
pub fn table(_elevated: bool) -> Result<Vec<ConnRow>, String> {
    let owners = owners();
    let counted: HashMap<(SocketAddr, SocketAddr), (u64, u64)> = super::etw::sockdiag::dump().unwrap_or_default().into_iter().map(|d| ((d.local, d.remote), (d.received, d.sent))).collect();
    Ok(all_sockets()
        .into_iter()
        .filter(has_remote)
        .filter_map(|s| {
            let bytes = counted.get(&(s.local, s.remote)).copied();
            Some(ConnRow { pid: owners.get(&s.inode).copied().unwrap_or(0), local: s.local, remote: s.remote, state: state_of(s.state)?, bytes, started: None })
        })
        .collect())
}

/// Whether a connection can be ended now: the daemon does it.
pub fn killable(r: &ConnRow) -> bool {
    r.state != TcpState::Listen && super::firewall::available()
}

/// Resets one connection (the application sees it drop).
pub fn kill(r: &ConnRow) -> Result<(), String> {
    let params = serde_json::json!({ "proto": 6, "local": r.local, "remote": r.remote });
    crate::daemon::request(std::path::Path::new(crate::daemon::CLIENT_SOCKET), "conn.kill", params).map(|_| ())
}

/// One UDP flow: (pid, local, remote, (received, sent) bytes when known).
pub type UdpFlowRow = (u32, SocketAddr, SocketAddr, Option<(u64, u64)>);

/// UDP flows with their program: (pid, local, remote, (received, sent) bytes), from the service, which reads connection
/// tracking. None when the service can't be asked.
pub fn udp_flows() -> Vec<UdpFlowRow> {
    #[derive(serde::Deserialize)]
    struct Flow {
        pid: u32,
        local: SocketAddr,
        remote: SocketAddr,
        bytes: (u64, u64),
    }
    if !super::firewall::available() {
        return Vec::new();
    }
    crate::daemon::request(std::path::Path::new(crate::daemon::CLIENT_SOCKET), "conn.udp", serde_json::json!({}))
        .ok()
        .and_then(|v| serde_json::from_value::<Vec<Flow>>(v).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|f| (f.pid, f.local, f.remote, Some(f.bytes)))
        .collect()
}

/// Whether [`end_udp`] can end a UDP flow: the service does it, with no driver.
pub const ENDS_UDP: bool = true;

/// Drops the UDP flow `local` <-> `remote` for a minute (UDP has no connection to close), through the service.
pub fn end_udp(local: SocketAddr, remote: SocketAddr) -> Result<(), String> {
    let params = serde_json::json!({ "proto": 17, "local": local, "remote": remote });
    crate::daemon::request(std::path::Path::new(crate::daemon::CLIENT_SOCKET), "conn.kill", params).map(|_| ())
}

const SOCK_DESTROY: u16 = 21;

/// The kernel's request to close one socket: a netlink header and an `inet_diag_req_v2` naming it.
fn destroy_request(proto: u8, local: SocketAddr, remote: SocketAddr) -> Vec<u8> {
    let mut m = Vec::with_capacity(72);
    m.extend_from_slice(&72u32.to_ne_bytes());
    m.extend_from_slice(&SOCK_DESTROY.to_ne_bytes());
    m.extend_from_slice(&5u16.to_ne_bytes()); // NLM_F_REQUEST | NLM_F_ACK
    m.extend_from_slice(&[0; 8]);
    m.extend_from_slice(&[if local.is_ipv4() { 2 } else { 10 }, proto, 0, 0]);
    m.extend_from_slice(&u32::MAX.to_ne_bytes()); // any state
    m.extend_from_slice(&local.port().to_be_bytes());
    m.extend_from_slice(&remote.port().to_be_bytes());
    for ip in [local.ip(), remote.ip()] {
        let mut bytes = [0u8; 16];
        match ip {
            IpAddr::V4(a) => bytes[..4].copy_from_slice(&a.octets()),
            IpAddr::V6(a) => bytes = a.octets(),
        }
        m.extend_from_slice(&bytes);
    }
    m.extend_from_slice(&[0; 4]); // any interface
    m.extend_from_slice(&[0xff; 8]); // INET_DIAG_NOCOOKIE
    m
}

/// Closes the socket with exactly these addresses, as the kernel lists them. Needs `CAP_NET_ADMIN`.
fn destroy_socket(proto: u8, local: SocketAddr, remote: SocketAddr) -> Result<(), String> {
    let request = destroy_request(proto, local, remote);
    // SAFETY: plain socket calls on an fd closed before returning; the buffers outlive each call.
    let code = unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 4 /* NETLINK_SOCK_DIAG */);
        if fd < 0 {
            return Err(format!("can't reach the kernel ({})", std::io::Error::last_os_error()));
        }
        let mut reply = [0u8; 256];
        let sent = libc::send(fd, request.as_ptr().cast(), request.len(), 0);
        let n = if sent < 0 { -1 } else { libc::recv(fd, reply.as_mut_ptr().cast(), reply.len(), 0) };
        let failed = std::io::Error::last_os_error();
        libc::close(fd);
        if n < 20 {
            return Err(format!("the kernel didn't answer ({failed})"));
        }
        i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]])
    };
    if code == 0 { Ok(()) } else { Err(format!("couldn't end the connection ({})", std::io::Error::from_raw_os_error(-code))) }
}

fn plain(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

/// Ends the TCP connections between these two ends, however the kernel files them (an IPv4 connection may belong to an
/// IPv6 socket). For the daemon.
pub fn destroy(local: SocketAddr, remote: SocketAddr) -> Result<(), String> {
    let found: Vec<_> = super::etw::sockdiag::dump()?.into_iter().filter(|d| plain(d.local) == plain(local) && plain(d.remote) == plain(remote)).collect();
    if found.is_empty() {
        return Err("That connection has already closed".into());
    }
    found.into_iter().try_for_each(|d| destroy_socket(6, d.local, d.remote))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_tcp_lines_are_parsed() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0\n\
   1: 0F02A8C0:C350 5DB8D822:01BB 01 00000000:00000000 02:000A7C5E 00000000  1000        0 22222 2 0000000000000000 20 4 30 10 -1\n";
        let s = parse_sockets(text);
        assert_eq!(s.len(), 2);
        assert_eq!((s[0].local, s[0].state, s[0].inode), ("127.0.0.1:8080".parse().unwrap(), 10, 11111));
        assert_eq!((s[1].local, s[1].remote, s[1].state), ("192.168.2.15:50000".parse().unwrap(), "34.216.184.93:443".parse().unwrap(), 1));
    }

    #[test]
    fn ipv6_addresses_are_read_in_wire_order() {
        // ::1 and 2001:db8::1 as the kernel prints them.
        assert_eq!(hex_addr("00000000000000000000000001000000:0050").unwrap(), "[::1]:80".parse().unwrap());
        assert_eq!(hex_addr("B80D0120000000000000000001000000:01BB").unwrap(), "[2001:db8::1]:443".parse().unwrap());
    }

    #[test]
    fn this_process_owns_its_listener() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        // The shared owner map may predate this listener (another test just built it), so build it afresh.
        owners_within(Duration::ZERO);
        let mine = listeners().unwrap().into_iter().find(|x| x.port == port).expect("listener visible");
        assert_eq!(mine.pid, std::process::id());
        assert_eq!(mine.scope(), "this PC only");
    }

    #[test]
    fn a_map_scanned_before_a_packet_arrived_is_not_reused_for_it() {
        // The packet-miss path used to accept any map under 250 ms old. A connection made after that scan began is
        // missing from it, its owner came back unknown, and a default-deny firewall dropped the first packet.
        let cache: OwnerCache = Mutex::new(None);
        let scans = std::cell::Cell::new(0u64);
        let scan = || {
            scans.set(scans.get() + 1);
            HashMap::from([(scans.get(), 1)])
        };
        let first = Instant::now();
        cached_in(&cache, |began| began >= first, scan);
        assert_eq!(scans.get(), 1);
        // A packet that arrived after that scan began needs a scan of its own...
        std::thread::sleep(Duration::from_millis(5));
        let later = Instant::now();
        assert!(cached_in(&cache, |began| began >= later, scan).contains_key(&2));
        assert_eq!(scans.get(), 2);
        // ...which then serves it, and every packet that arrived no later than the scan began, without another.
        cached_in(&cache, |began| began >= later, scan);
        cached_in(&cache, |began| began >= first, scan);
        assert_eq!(scans.get(), 2);
        // A map's age alone is no proof it knows a new socket, which is what `owners_since` is for.
        cached_in(&cache, |began| began.elapsed() < Duration::from_secs(60), scan);
        assert_eq!(scans.get(), 2);
    }

    #[test]
    fn owners_since_finds_a_socket_made_after_the_last_scan() {
        owners_within(Duration::ZERO);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&l);
        let target = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
        let inode: u64 = target.to_str().unwrap().trim_start_matches("socket:[").trim_end_matches(']').parse().unwrap();
        assert_eq!(owners_since(Instant::now()).get(&inode), Some(&std::process::id()));
    }

    #[test]
    fn snap_confine_is_not_scanned_but_ordinary_programs_are() {
        // Reading snap-confine's descriptors is refused by its AppArmor profile and audit-logged each time.
        assert!(refuses_to_be_read("snap-confine\n"));
        assert!(!refuses_to_be_read("snap\n"));
        assert!(!refuses_to_be_read("firefox\n"));
        // This process is scanned as before.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&l);
        let target = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
        let inode: u64 = target.to_str().unwrap().trim_start_matches("socket:[").trim_end_matches(']').parse().unwrap();
        assert_eq!(scan_owners().get(&inode), Some(&std::process::id()));
    }

    #[test]
    fn an_open_connection_is_in_the_table() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (_s, _) = l.accept().unwrap();
        owners_within(Duration::ZERO);
        let rows = table(false).unwrap();
        let row = rows.iter().find(|r| r.local == c.local_addr().unwrap()).expect("row");
        assert_eq!((row.state, row.pid), (TcpState::Established, std::process::id()));
    }
}

#[cfg(test)]
mod destroy_tests {
    use super::*;

    #[test]
    fn the_request_names_one_socket() {
        let m = destroy_request(6, "10.0.0.2:50000".parse().unwrap(), "1.2.3.4:443".parse().unwrap());
        assert_eq!((m.len(), m[16], m[17]), (72, 2, 6));
        assert_eq!(&m[24..28], [0xc3, 0x50, 0x01, 0xbb]);
        assert_eq!((&m[28..32], &m[44..48]), (&[10, 0, 0, 2][..], &[1, 2, 3, 4][..]));
        assert_eq!(&m[64..], [0xff; 8]);
        assert_eq!(destroy_request(6, "[::1]:1".parse().unwrap(), "[::1]:2".parse().unwrap())[16], 10);
    }
}
