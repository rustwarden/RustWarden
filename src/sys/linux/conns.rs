//! TCP connection tables.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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

/// Which process owns each socket inode. Other users' processes are only visible as root.
pub fn owners() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else { return map };
    for p in procs.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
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
    Ok(all_sockets()
        .into_iter()
        .filter(|s| s.state == 1 || s.state == 2)
        .map(|s| Conn { pid: owners.get(&s.inode).copied().unwrap_or(0), remote: s.remote.ip(), established: s.state == 1 })
        .collect())
}

/// A TCP port a process is listening on.
pub fn listeners() -> Result<Vec<Listener>, String> {
    let owners = owners();
    Ok(all_sockets().into_iter().filter(|s| s.state == 10).map(|s| Listener { pid: owners.get(&s.inode).copied().unwrap_or(0), addr: s.local.ip(), port: s.local.port() }).collect())
}

/// Every TCP connection that has a remote end (listeners are skipped). Per-connection byte counts need conntrack
/// accounting and come with the daemon, so `bytes` is `None` for now.
pub fn table(_elevated: bool) -> Result<Vec<ConnRow>, String> {
    let owners = owners();
    Ok(all_sockets()
        .into_iter()
        .filter(has_remote)
        .filter_map(|s| Some(ConnRow { pid: owners.get(&s.inode).copied().unwrap_or(0), local: s.local, remote: s.remote, state: state_of(s.state)?, bytes: None, started: None }))
        .collect())
}

/// Ending a connection needs `SOCK_DESTROY` (the daemon, later); until then the button is hidden.
pub fn killable(_r: &ConnRow) -> bool {
    false
}

pub fn kill(_r: &ConnRow) -> Result<(), String> {
    Err("Ending a connection isn't supported on Linux yet".into())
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
        let mine = listeners().unwrap().into_iter().find(|x| x.port == port).expect("listener visible");
        assert_eq!(mine.pid, std::process::id());
        assert_eq!(mine.scope(), "this PC only");
    }

    #[test]
    fn an_open_connection_is_in_the_table() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (_s, _) = l.accept().unwrap();
        let rows = table(false).unwrap();
        let row = rows.iter().find(|r| r.local == c.local_addr().unwrap()).expect("row");
        assert_eq!((row.state, row.pid), (TcpState::Established, std::process::id()));
    }
}
