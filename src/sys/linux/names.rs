//! Host names for the daemon: DNS answers and the server name a TLS connection asks for, which Windows gets from its
//! DNS events and its driver. nftables copies just those packets to a log group (NFLOG), read here over netlink.
//! Nothing is held back or changed.
//!
//! A second group carries what the network watch alerts need, which Windows reads in its driver: incoming connection
//! attempts (port scans and floods) and DHCP replies.

use super::etw::NetEvent;
use super::nfqueue::{attrs, message};
use crate::netpkt::{self, TCP, UDP};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// The log group RustWarden's nftables rules use.
pub const GROUP: u16 = 4243;
/// The log group for connection attempts and DHCP replies. (4244 is packet capture's.)
pub const WATCH_GROUP: u16 = 4245;

const NETLINK_NETFILTER: i32 = 12;
const PACKET: u16 = 4 << 8;
const CONFIG: u16 = (4 << 8) | 1;
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_IFINDEX_INDEV: u16 = 4;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLMSG_ERROR: u16 = 2;

/// The chains that copy name-bearing packets out: DNS answers arriving (from the network, or from the local resolver),
/// and the first packets sent on a new HTTPS connection. `ct original packets` needs the byte accounting to be on.
pub fn nft_script(table: &str) -> String {
    let chain = |name: &str, hook: &str, rule: &str| {
        format!(
            "table {table} {{\n  chain {name} {{\n    type filter hook {hook} priority -4; policy accept;\n  }}\n}}\nflush chain {table} {name}\nadd rule {table} {name} {rule} log group {GROUP}\n"
        )
    };
    chain("names_in", "input", "udp sport 53") + &chain("names_out", "output", "oifname != \"lo\" tcp dport 443 ct original packets 2-6")
}

/// The chains that copy out incoming connection attempts (before the firewall drops any) and DHCP replies (before
/// routing, as one can be addressed to an address this machine doesn't have yet). The limit keeps a flood from costing
/// much; it is well above what the flood alert needs.
pub fn watch_script(table: &str) -> String {
    let chain = |name: &str, hook: &str, rule: &str| {
        format!(
            "table {table} {{\n  chain {name} {{\n    type filter hook {hook} priority -150; policy accept;\n  }}\n}}\nflush chain {table} {name}\nadd rule {table} {name} {rule} log group {WATCH_GROUP}\n"
        )
    };
    chain("watch_syn", "input", "iifname != \"lo\" tcp flags & (syn | ack) == syn limit rate 1000/second burst 1000 packets") + &chain("watch_dhcp", "prerouting", "udp sport 67 udp dport 68")
}

/// Something one of the network watch alerts has to judge.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Watched {
    /// A port scan or a flood of connection attempts.
    Scan(crate::scandetect::Finding),
    /// A DHCP server answered on the interface with this index.
    Dhcp { interface: u32, offer: crate::netwatch::Offer },
    /// A program began a TLS connection with these fingerprints.
    Hello { path: String, ja4: String, ja3: String },
}

/// Judges the watch group's packets.
#[derive(Default)]
pub struct Watcher {
    scans: crate::scandetect::Detector,
}

impl Watcher {
    /// What one raw IP packet that arrived on `interface` at `now_ms` shows, if anything.
    pub fn read(&mut self, now_ms: u64, packet: &[u8], interface: u32) -> Option<Watched> {
        let p = netpkt::parse(packet)?;
        // SYN without ACK: someone is trying to connect.
        if p.proto == TCP && p.tcp_flags & 0x12 == 0x02 {
            return self.scans.syn(now_ms, p.src, p.dport).map(Watched::Scan);
        }
        if p.proto != UDP || p.sport != 67 || p.dport != 68 {
            return None;
        }
        // Only an offer or an acknowledgement says "I am a DHCP server"; the server's own id beats the packet's sender.
        let reply = crate::netwatch::dhcp_reply(packet.get(p.payload..)?).filter(|r| matches!(r.msg_type, 2 | 5))?;
        let std::net::IpAddr::V4(sender) = p.src else { return None };
        let offer = crate::netwatch::Offer { server: reply.server.unwrap_or(sender), gateway: reply.gateway, dns: reply.dns };
        Some(Watched::Dhcp { interface, offer })
    }
}

/// A DNS lookup's answer, or a server name, read out of packets.
#[derive(Default)]
pub struct Reader {
    /// The first part of a ClientHello too long for one packet, by connection, and whether its name was already read.
    partial: HashMap<(SocketAddr, SocketAddr), (Vec<u8>, bool)>,
    /// The fingerprints of the ClientHello the last packet completed, for the caller to take.
    pub hello: Option<Watched>,
}

/// Which program has a connection (protocol, this machine's end, the other end): its process id and path.
pub type Owner<'a> = dyn FnMut(u8, SocketAddr, SocketAddr) -> (u32, Option<String>) + 'a;

/// The system's resolver asks on programs' behalf; their own questions to it are what the log should show.
fn is_resolver(path: &str) -> bool {
    path.ends_with("/systemd-resolved")
}

impl Reader {
    /// What one raw IP packet says, if anything, and the program it concerns.
    pub fn read(&mut self, packet: &[u8], owner: &mut Owner) -> Option<(NetEvent, Option<String>)> {
        let p = netpkt::parse(packet)?;
        let payload = packet.get(p.payload..)?;
        if p.proto == UDP && p.sport == 53 {
            let m = crate::netparse::dns(payload).filter(|m| m.response)?;
            let (local, remote) = (SocketAddr::new(p.dst, p.dport), SocketAddr::new(p.src, p.sport));
            // An answer nobody here asked for (no such socket) could be forged to put names on addresses: left out.
            let (pid, path) = owner(UDP, local, remote);
            let log = pid != 0 && !path.as_deref().is_some_and(is_resolver);
            if pid == 0 || (!log && m.ips.is_empty()) {
                return None;
            }
            let event = NetEvent::Dns { pid: if log { pid } else { 0 }, name: m.question.0, qtype: m.question.1, status: u32::from(m.rcode), ips: m.ips, log };
            return Some((event, path.filter(|_| log)));
        }
        if p.proto != TCP || p.dport != 443 || payload.is_empty() {
            return None;
        }
        let (local, remote) = (SocketAddr::new(p.src, p.sport), SocketAddr::new(p.dst, p.dport));
        let (hello, named) = match self.partial.remove(&(local, remote)) {
            Some((mut first, named)) => {
                first.extend_from_slice(payload);
                (first, named)
            }
            None if payload.first() == Some(&0x16) => (payload.to_vec(), false),
            None => return None,
        };
        let name = if named { None } else { crate::netparse::sni(&hello) };
        let whole = hello.get(3..5).map(|l| 5 + usize::from(u16::from_be_bytes([l[0], l[1]])));
        // The fingerprints need the whole record, the name often only its start.
        let print = crate::tlsprint::parse(&hello);
        let more = print.is_none() && whole.is_some_and(|w| hello.len() < w && w <= 20_000);
        let found = (name.is_some() || print.is_some()).then(|| owner(TCP, local, remote));
        if more {
            if self.partial.len() >= 256 {
                self.partial.clear();
            }
            self.partial.insert((local, remote), (hello, named || name.is_some()));
        }
        let (pid, path) = found?;
        if let (Some(h), Some(path)) = (print, &path) {
            self.hello = Some(Watched::Hello { path: path.clone(), ja4: crate::tlsprint::ja4(&h), ja3: crate::tlsprint::ja3(&h) });
        }
        Some((NetEvent::Sni { pid, name: name?, ip: p.dst }, path))
    }
}

pub struct Log {
    fd: OwnedFd,
    buf: Vec<u8>,
}

impl Log {
    /// Takes the log group `group`. Root only.
    pub fn bind(group: u16) -> Result<Log, String> {
        let failed = |what: &str, e: std::io::Error| format!("can't read host names: {what} ({e})");
        // SAFETY: a plain socket call; the descriptor is owned from here on.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(failed("socket", std::io::Error::last_os_error()));
        }
        // SAFETY: `fd` is a fresh descriptor nothing else owns.
        let mut log = Log { fd: unsafe { OwnedFd::from_raw_fd(fd) }, buf: vec![0; 128 * 1024] };
        // Bind the group, then ask for whole packets.
        let bind = [1u8];
        let mode = [&0xffffu32.to_be_bytes()[..], &[2, 0]].concat();
        for attributes in [[(NFULA_CFG_CMD, &bind[..])], [(NFULA_CFG_MODE, &mode[..])]] {
            let m = message(CONFIG, NLM_F_REQUEST | NLM_F_ACK, group, &attributes);
            // SAFETY: the buffer is valid for its length.
            if unsafe { libc::send(log.fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) } < 0 {
                return Err(failed("setup", std::io::Error::last_os_error()));
            }
            let n = log.receive().map_err(|e| failed("setup", e))?;
            let reply = &log.buf[..n];
            let kind = reply.get(4..6).map(|k| u16::from_ne_bytes([k[0], k[1]]));
            let code = reply.get(16..20).and_then(|c| c.try_into().ok()).map_or(0, i32::from_ne_bytes);
            if kind == Some(NLMSG_ERROR) && code != 0 {
                return Err(failed("setup", std::io::Error::from_raw_os_error(-code)));
            }
        }
        Ok(log)
    }

    fn receive(&mut self) -> std::io::Result<usize> {
        // SAFETY: the buffer is valid for its length.
        let n = unsafe { libc::recv(self.fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
        usize::try_from(n).map_err(|_| std::io::Error::last_os_error())
    }

    /// Hands each logged packet to `take` until the socket fails.
    pub fn run(self, mut take: impl FnMut(&[u8])) -> Result<(), String> {
        self.run_from(|packet, _| take(packet))
    }

    /// [`Log::run`], also giving the index of the interface each packet arrived on (0 for one being sent).
    pub fn run_from(self, mut take: impl FnMut(&[u8], u32)) -> Result<(), String> {
        self.receive_while(|packet| {
            if let Some((packet, interface)) = packet {
                take(packet, interface);
            }
            true
        })
    }

    /// Hands each logged packet to `step`, and `None` at least once a second, until it says to stop or the socket fails.
    pub fn run_while(self, mut step: impl FnMut(Option<&[u8]>) -> bool) -> Result<(), String> {
        self.receive_while(|packet| step(packet.map(|p| p.0)))
    }

    fn receive_while(mut self, mut step: impl FnMut(Option<(&[u8], u32)>) -> bool) -> Result<(), String> {
        let second = libc::timeval { tv_sec: 1, tv_usec: 0 };
        // SAFETY: the option value is a timeval, passed with its size.
        unsafe { libc::setsockopt(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const second).cast(), size_of::<libc::timeval>() as u32) };
        loop {
            if !step(None) {
                return Ok(());
            }
            let n = match self.receive() {
                Ok(n) => n,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                // A burst overran the socket: those names are missed.
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::EINTR)) => continue,
                Err(e) => return Err(format!("stopped reading host names ({e})")),
            };
            for packet in packets(&self.buf[..n]) {
                if !step(Some(packet)) {
                    return Ok(());
                }
            }
        }
    }
}

/// The packets in one received buffer, each with the interface it arrived on.
fn packets(buf: &[u8]) -> impl Iterator<Item = (&[u8], u32)> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let len = u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?) as usize;
        let message = buf.get(at..at + len).filter(|m| m.len() >= 20)?;
        at += (len + 3) & !3;
        let logged = u16::from_ne_bytes([message[4], message[5]]) == PACKET;
        Some(
            logged
                .then(|| {
                    let payload = attrs(&message[20..]).find(|a| a.0 == NFULA_PAYLOAD)?.1;
                    let interface = attrs(&message[20..]).find(|a| a.0 == NFULA_IFINDEX_INDEV).and_then(|a| a.1.try_into().ok()).map_or(0, u32::from_be_bytes);
                    Some((payload, interface))
                })
                .flatten(),
        )
    })
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(proto: u8, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let transport = if proto == TCP { 20 } else { 8 };
        let total = (20 + transport + payload.len()) as u16;
        let mut p = vec![0x45, 0];
        p.extend(total.to_be_bytes());
        p.extend([0, 0, 0, 0, 64, proto, 0, 0]);
        p.extend([src, dst].concat());
        p.extend([sport.to_be_bytes(), dport.to_be_bytes()].concat());
        if proto == TCP {
            p.extend([0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        } else {
            p.extend([((8 + payload.len()) as u16).to_be_bytes(), [0, 0]].concat());
        }
        p.extend_from_slice(payload);
        p
    }

    /// An answer saying a.example is 1.2.3.4.
    fn answer() -> Vec<u8> {
        let mut d = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        d.extend(b"\x01a\x07example\x00\x00\x01\x00\x01");
        d.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        d
    }

    fn client_hello(name: &str) -> Vec<u8> {
        let n = name.len() as u16;
        let mut ext = vec![0, 0];
        ext.extend((n + 5).to_be_bytes());
        ext.extend((n + 3).to_be_bytes());
        ext.push(0);
        ext.extend(n.to_be_bytes());
        ext.extend(name.as_bytes());
        // An empty padding extension after it.
        ext.extend([0, 21, 0, 0]);
        let mut body = vec![3, 3];
        body.extend([0u8; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut record = vec![0x16, 3, 1];
        record.extend((body.len() as u16 + 4).to_be_bytes());
        record.extend([1, 0]);
        record.extend((body.len() as u16).to_be_bytes());
        record.extend(body);
        record
    }

    #[test]
    fn a_lookup_is_logged_for_the_program_that_asked_not_for_the_resolver() {
        let packet = ip(UDP, [127, 0, 0, 53], [127, 0, 0, 1], 53, 40000, &answer());
        let mut r = Reader::default();
        let mut web = |_, local: SocketAddr, _| {
            assert_eq!(local.port(), 40000);
            (7, Some("/usr/bin/web".to_owned()))
        };
        let (event, path) = r.read(&packet, &mut web).unwrap();
        assert!(matches!(event, NetEvent::Dns { pid: 7, log: true, ref name, qtype: 1, ref ips, .. } if name == "a.example" && ips.len() == 1));
        assert_eq!(path.as_deref(), Some("/usr/bin/web"));
        let (event, _) = r.read(&packet, &mut |_, _, _| (3, Some("/usr/lib/systemd/systemd-resolved".to_owned()))).unwrap();
        assert!(matches!(event, NetEvent::Dns { pid: 0, log: false, .. }));
        assert!(r.read(&packet, &mut |_, _, _| (0, None)).is_none(), "nobody asked");
    }

    #[test]
    fn a_server_name_is_read_even_across_two_packets() {
        let hello = client_hello("www.example.com");
        let mut r = Reader::default();
        let mut owner = |_, _, _| (9, None);
        let send = |data: &[u8]| ip(TCP, [10, 0, 0, 2], [1, 2, 3, 4], 50000, 443, data);
        let (event, _) = r.read(&send(&hello), &mut owner).unwrap();
        assert!(matches!(event, NetEvent::Sni { pid: 9, ref name, .. } if name == "www.example.com"));
        assert!(r.read(&send(&hello[..60]), &mut owner).is_none());
        assert!(r.read(&send(&hello[60..]), &mut owner).is_some());
        assert!(r.read(&send(b"\x17\x03\x03 data"), &mut owner).is_none() && r.partial.is_empty());
    }

    #[test]
    fn packets_are_taken_from_log_messages_and_the_rules_only_copy() {
        let m = message(PACKET, 0, GROUP, &[(NFULA_IFINDEX_INDEV, &3u32.to_be_bytes()), (NFULA_PAYLOAD, b"abc")]);
        let buf = [m.clone(), message(NLMSG_ERROR, 0, GROUP, &[]), m].concat();
        assert_eq!(packets(&buf).collect::<Vec<_>>(), [(&b"abc"[..], 3); 2]);
        let script = nft_script("inet t");
        assert!(script.contains("udp sport 53 log group 4243") && script.contains("ct original packets 2-6 log group 4243"));
        assert!(!script.contains("drop") && !script.contains("queue"));
    }

    #[test]
    fn attempts_on_many_ports_and_dhcp_offers_are_noticed() {
        let mut w = Watcher::default();
        let syn = |port| {
            let mut p = ip(TCP, [10, 0, 0, 9], [10, 0, 0, 2], 40000, port, b"");
            p[33] = 0x02;
            p
        };
        let found: Vec<_> = (1..=20).filter_map(|port| w.read(u64::from(port), &syn(port), 2)).collect();
        assert!(matches!(found[..], [Watched::Scan(crate::scandetect::Finding::PortScan { ports: 12, .. })]), "{found:?}");
        let mut offer = vec![0u8; 240];
        offer[0] = 2;
        offer[236..240].copy_from_slice(&[99, 130, 83, 99]);
        offer.extend([53, 1, 2, 255]);
        let seen = w.read(0, &ip(UDP, [10, 0, 0, 7], [255, 255, 255, 255], 67, 68, &offer), 2).unwrap();
        assert!(matches!(seen, Watched::Dhcp { interface: 2, offer } if offer.server.octets() == [10, 0, 0, 7]));
        let line = serde_json::to_string(&seen).unwrap();
        assert_eq!(serde_json::from_str::<Watched>(&line).unwrap(), seen);
        let script = watch_script("inet t");
        assert!(script.contains("hook prerouting") && script.contains("log group 4245") && !script.contains("drop"));
    }

    #[test]
    fn a_whole_client_hello_gives_its_fingerprints_once() {
        let hello = client_hello("www.example.com");
        let mut r = Reader::default();
        let mut owner = |_, _, _| (9, Some("/usr/bin/curl".to_owned()));
        let send = |data: &[u8]| ip(TCP, [10, 0, 0, 2], [1, 2, 3, 4], 50000, 443, data);
        // The name is in the part that arrives first; the fingerprints wait for the rest.
        assert!(r.read(&send(&hello[..hello.len() - 1]), &mut owner).is_some() && r.hello.is_none());
        assert!(r.read(&send(&hello[hello.len() - 1..]), &mut owner).is_none());
        assert!(matches!(r.hello.take(), Some(Watched::Hello { ref path, ref ja4, .. }) if path == "/usr/bin/curl" && ja4.starts_with('t')));
        assert!(r.partial.is_empty());
    }
}
