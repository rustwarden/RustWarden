//! New connections handed to the daemon by nftables' `queue` (NFQUEUE), over plain netlink. Each waits for a verdict.
//! The rules queue with `bypass`, so connections pass if the daemon isn't listening.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// The queue number RustWarden's nftables rules use.
pub const QUEUE: u16 = 4242;

const NETLINK_NETFILTER: i32 = 12;
const PACKET: u16 = 3 << 8;
const VERDICT: u16 = (3 << 8) | 1;
const CONFIG: u16 = (3 << 8) | 2;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_MARK: u16 = 3;
const NFQA_IFINDEX_INDEV: u16 = 5;
const NFQA_IFINDEX_OUTDEV: u16 = 6;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;
const LOCAL_OUT: u8 = 3;

/// A queued packet: the start of a connection.
#[derive(Debug, PartialEq)]
pub struct Packet {
    pub id: u32,
    pub outbound: bool,
    /// The interface it leaves or arrived by; 0 when not said.
    pub interface: u32,
    pub proto: u8,
    /// This machine's end and the other one. Ports are 0 for protocols without them.
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

/// (protocol, source, destination) of an IP packet.
fn headers(p: &[u8]) -> Option<(u8, SocketAddr, SocketAddr)> {
    let (mut proto, mut at, src, dst): (u8, usize, IpAddr, IpAddr) = match p.first()? >> 4 {
        4 => {
            let a = |i: usize| Some(Ipv4Addr::from(<[u8; 4]>::try_from(p.get(i..i + 4)?).ok()?).into());
            (*p.get(9)?, usize::from(p[0] & 15) * 4, a(12)?, a(16)?)
        }
        6 => {
            let a = |i: usize| Some(Ipv6Addr::from(<[u8; 16]>::try_from(p.get(i..i + 16)?).ok()?).into());
            let (mut next, mut at) = (*p.get(6)?, 40);
            // Extension headers come before the transport's: hop-by-hop, routing, fragment, authentication, options.
            while matches!(next, 0 | 43 | 44 | 51 | 60) {
                let length = match next {
                    44 => 8,
                    51 => (usize::from(*p.get(at + 1)?) + 2) * 4,
                    _ => (usize::from(*p.get(at + 1)?) + 1) * 8,
                };
                next = *p.get(at)?;
                at += length;
            }
            (next, at, a(8)?, a(24)?)
        }
        _ => return None,
    };
    // ICMPv6's number in an IPv4 packet or the reverse means nothing, so no mapping is needed.
    let (mut sport, mut dport) = (0, 0);
    if matches!(proto, 6 | 17) {
        sport = u16::from_be_bytes(p.get(at..at + 2)?.try_into().ok()?);
        at += 2;
        dport = u16::from_be_bytes(p.get(at..at + 2)?.try_into().ok()?);
    }
    proto = if proto == 136 { 17 } else { proto };
    Some((proto, SocketAddr::new(src, sport), SocketAddr::new(dst, dport)))
}

pub fn attrs(b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?));
        let kind = u16::from_ne_bytes(b.get(at + 2..at + 4)?.try_into().ok()?) & 0x3fff;
        let data = b.get(at + 4..at + len)?;
        at += (len + 3) & !3;
        Some((kind, data))
    })
}

/// A queued packet from a message's attributes. The id alone comes back when the packet can't be read, so that it still
/// gets a verdict.
fn packet(body: &[u8]) -> Option<Result<Packet, u32>> {
    let find = |kind| attrs(body).find(|a| a.0 == kind).map(|a| a.1);
    let header = find(NFQA_PACKET_HDR)?;
    let id = u32::from_be_bytes(header.get(..4)?.try_into().ok()?);
    let outbound = header.get(6) == Some(&LOCAL_OUT);
    let device = if outbound { NFQA_IFINDEX_OUTDEV } else { NFQA_IFINDEX_INDEV };
    let interface = find(device).and_then(|v| Some(u32::from_be_bytes(v.try_into().ok()?))).unwrap_or(0);
    let read = find(NFQA_PAYLOAD).and_then(headers).map(|(proto, src, dst)| {
        let (local, remote) = if outbound { (src, dst) } else { (dst, src) };
        Packet { id, outbound, interface, proto, local, remote }
    });
    Some(read.ok_or(id))
}

/// A netfilter netlink message: header, `nfgenmsg` naming the queue or log group, then attributes.
pub fn message(kind: u16, flags: u16, resource: u16, attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut m = vec![0u8; 16];
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&resource.to_be_bytes());
    for (kind, data) in attributes {
        let len = 4 + data.len();
        m.extend_from_slice(&(len as u16).to_ne_bytes());
        m.extend_from_slice(&kind.to_ne_bytes());
        m.extend_from_slice(data);
        m.resize((m.len() + 3) & !3, 0);
    }
    let len = m.len() as u32;
    m[0..4].copy_from_slice(&len.to_ne_bytes());
    m[4..6].copy_from_slice(&kind.to_ne_bytes());
    m[6..8].copy_from_slice(&flags.to_ne_bytes());
    m
}

pub struct Queue {
    number: u16,
    fd: OwnedFd,
    buf: Vec<u8>,
}

impl Queue {
    /// Takes the queue. Root only; fails if another process holds it.
    pub fn bind() -> Result<Queue, String> {
        // The first 128 bytes (the headers) are enough.
        Self::bind_group(QUEUE, 128)
    }

    /// Takes the queue `number`, copying the first `bytes` bytes of each packet.
    pub fn bind_group(number: u16, bytes: u32) -> Result<Queue, String> {
        let failed = |what: &str, e: std::io::Error| format!("can't watch new connections: {what} ({e})");
        // SAFETY: a plain socket call; the descriptor is owned from here on.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(failed("socket", std::io::Error::last_os_error()));
        }
        // SAFETY: `fd` is a fresh descriptor nothing else owns.
        let mut q = Queue { number, fd: unsafe { OwnedFd::from_raw_fd(fd) }, buf: vec![0; 128 * 1024] };
        // Bind the queue; say how much to copy; let packets through if the queue overflows.
        let command = [1u8, 0, 0, 0];
        let params = [&bytes.to_be_bytes()[..], &[2]].concat();
        let fail_open = 1u32.to_be_bytes();
        for attributes in [vec![(NFQA_CFG_CMD, &command[..])], vec![(NFQA_CFG_PARAMS, &params[..]), (NFQA_CFG_MASK, &fail_open[..]), (NFQA_CFG_FLAGS, &fail_open[..])]] {
            q.send(&message(CONFIG, NLM_F_REQUEST | NLM_F_ACK, number, &attributes)).map_err(|e| failed("setup", e))?;
            let n = q.receive().map_err(|e| failed("setup", e))?;
            let reply = &q.buf[..n];
            let kind = reply.get(4..6).map(|k| u16::from_ne_bytes([k[0], k[1]]));
            let code = reply.get(16..20).and_then(|c| c.try_into().ok()).map_or(0, i32::from_ne_bytes);
            if kind == Some(NLMSG_ERROR) && code != 0 {
                return Err(failed("setup", std::io::Error::from_raw_os_error(-code)));
            }
        }
        Ok(q)
    }

    fn send(&self, m: &[u8]) -> std::io::Result<()> {
        // SAFETY: the buffer is valid for its length.
        if unsafe { libc::send(self.fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn receive(&mut self) -> std::io::Result<usize> {
        // SAFETY: the buffer is valid for its length.
        let n = unsafe { libc::recv(self.fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
        usize::try_from(n).map_err(|_| std::io::Error::last_os_error())
    }

    fn verdict(&self, id: u32, allow: bool, mark: u32) -> std::io::Result<()> {
        // NF_DROP is 0 and NF_ACCEPT 1.
        let verdict = [u32::from(allow).to_be_bytes(), id.to_be_bytes()].concat();
        let mark_bytes = mark.to_be_bytes();
        let mut attributes = vec![(NFQA_VERDICT_HDR, &verdict[..])];
        if mark != 0 {
            attributes.push((NFQA_MARK, &mark_bytes[..]));
        }
        self.send(&message(VERDICT, NLM_F_REQUEST, self.number, &attributes))
    }

    /// Answers queued connections with `decide` (whether to let it go, and the mark to give it, 0 for none) until the
    /// socket fails. A packet that can't be read is let through.
    /// `decide` also gets the moment the packet was read from the kernel: whatever it learned about this machine after
    /// that moment covers the packet's connection, which existed before its first packet was sent.
    pub fn run(self, mut decide: impl FnMut(&Packet, std::time::Instant) -> (bool, u32)) -> Result<(), String> {
        self.answer(|body, received| match packet(body)? {
            Ok(p) => Some((p.id, decide(&p, received))),
            Err(id) => Some((id, (true, 0))),
        })
    }

    /// Like [`Queue::run`], deciding from each packet's bytes.
    pub fn run_payloads(self, mut allow: impl FnMut(&[u8]) -> bool) -> Result<(), String> {
        self.answer(|body, _| {
            let id = attrs(body).find(|a| a.0 == NFQA_PACKET_HDR).and_then(|a| a.1.get(..4)?.try_into().ok()).map(u32::from_be_bytes)?;
            let payload = attrs(body).find(|a| a.0 == NFQA_PAYLOAD).map_or(&[][..], |a| a.1);
            Some((id, (allow(payload), 0)))
        })
    }

    /// Gives each queued message the verdict `verdict_for` returns for it.
    fn answer(mut self, mut verdict_for: impl FnMut(&[u8], std::time::Instant) -> Option<(u32, (bool, u32))>) -> Result<(), String> {
        loop {
            let n = match self.receive() {
                Ok(n) => n,
                // A burst overran the socket: those connections were let through by the kernel.
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::EINTR)) => continue,
                Err(e) => return Err(format!("stopped watching new connections ({e})")),
            };
            let received = std::time::Instant::now();
            let mut at = 0;
            let mut verdicts = Vec::new();
            while at + 20 <= n {
                let len = u32::from_ne_bytes(self.buf[at..at + 4].try_into().unwrap_or_default()) as usize;
                if len < 20 || at + len > n {
                    break;
                }
                if u16::from_ne_bytes(self.buf[at + 4..at + 6].try_into().unwrap_or_default()) == PACKET {
                    verdicts.extend(verdict_for(&self.buf[at + 20..at + len], received));
                }
                at += (len + 3) & !3;
            }
            for (id, (allow, mark)) in verdicts {
                self.verdict(id, allow, mark).map_err(|e| format!("can't answer a new connection ({e})"))?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        p.extend([src, dst].concat());
        p.extend([sport.to_be_bytes(), dport.to_be_bytes()].concat());
        p
    }

    #[test]
    fn a_queued_packet_is_read_from_this_machines_point_of_view() {
        let header = |hook| [&7u32.to_be_bytes()[..], &[8, 0, hook]].concat();
        let body = |hook, device: u16| {
            let payload = ipv4(6, [10, 0, 0, 2], [1, 2, 3, 4], 50000, 443);
            message(PACKET, 0, QUEUE, &[(NFQA_PACKET_HDR, &header(hook)), (device, &2u32.to_be_bytes()), (NFQA_PAYLOAD, &payload)])[20..].to_vec()
        };
        let out = packet(&body(LOCAL_OUT, NFQA_IFINDEX_OUTDEV)).unwrap().unwrap();
        assert_eq!(out, Packet { id: 7, outbound: true, interface: 2, proto: 6, local: "10.0.0.2:50000".parse().unwrap(), remote: "1.2.3.4:443".parse().unwrap() });
        let inward = packet(&body(1, NFQA_IFINDEX_INDEV)).unwrap().unwrap();
        assert_eq!((inward.outbound, inward.local.port(), inward.remote.port()), (false, 443, 50000));
        // Unreadable, but still answered.
        let broken = message(PACKET, 0, QUEUE, &[(NFQA_PACKET_HDR, &header(LOCAL_OUT)), (NFQA_PAYLOAD, &[0x45, 0])]);
        assert_eq!(packet(&broken[20..]), Some(Err(7)));
    }

    #[test]
    fn ipv6_extension_headers_are_stepped_over() {
        let mut p = vec![0x60, 0, 0, 0, 0, 0, 0, 64];
        p.extend([[1u8; 16], [2u8; 16]].concat());
        p.extend([17, 0, 0, 0, 0, 0, 0, 0]); // hop-by-hop, then UDP
        p.extend([5353u16.to_be_bytes(), 53u16.to_be_bytes()].concat());
        let (proto, src, dst) = headers(&p).unwrap();
        assert_eq!((proto, src.port(), dst.port()), (17, 5353, 53));
        assert_eq!(headers(&ipv4(1, [1, 1, 1, 1], [2, 2, 2, 2], 0x0800, 0)).unwrap().2.port(), 0, "ICMP has no ports");
        assert_eq!(headers(&p[..30]), None);
    }

    #[test]
    fn a_verdict_message_names_the_queue_and_packet() {
        let m = message(VERDICT, NLM_F_REQUEST, QUEUE, &[(NFQA_VERDICT_HDR, &[0, 0, 0, 1, 0, 0, 0, 9])]);
        assert_eq!(m.len(), 32);
        assert_eq!(&m[16..20], [0, 0, 0x10, 0x92]);
        assert_eq!(&m[24..], [0, 0, 0, 1, 0, 0, 0, 9]);
    }
}
