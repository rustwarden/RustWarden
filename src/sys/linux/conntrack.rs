//! Traffic accounting from the kernel's connection tracking, for the root daemon. It counts TCP and UDP (so QUIC, DNS
//! and WireGuard too), and finished connections linger long enough for a one-second poll to see short ones.
//!
//! Ubuntu's kernel has no `/proc/net/nf_conntrack`, so the table is dumped over netlink (ctnetlink). Byte counts are
//! only kept while `nf_conntrack_acct` is on and some nftables rule uses `ct`; [`enable`] arranges both and [`restore`]
//! undoes them. The counts include the IP and transport headers.

use super::etw::NetEvent;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// RustWarden's nftables table (family and name): deleting it removes everything RustWarden added.
pub const TABLE: &str = "inet rustwarden";
const NFT: &str = "/usr/sbin/nft";
const ACCT: &str = "/proc/sys/net/netfilter/nf_conntrack_acct";
/// What `nf_conntrack_acct` was before [`enable`], kept on disk so a daemon that crashed still gets it back.
const ACCT_BEFORE: &str = "/run/rustwarden/conntrack_acct.before";

/// One tracked connection: the direction that started it, where the replies come from, and the bytes each way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtFlow {
    pub id: u32,
    pub proto: u8,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    /// Differs from `dst` when the destination was translated (a port forwarded to a container, say).
    pub reply_src: SocketAddr,
    pub orig_bytes: u64,
    pub reply_bytes: u64,
}

// ctnetlink message and attribute numbers (linux/netfilter/nfnetlink_conntrack.h).
const NETLINK_NETFILTER: i32 = 12;
const CT_NEW: u16 = 1 << 8;
const CT_GET: u16 = (1 << 8) | 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_ID: u16 = 12;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_COUNTERS_BYTES: u16 = 2;

/// The netlink attributes in `b`: (type without its flag bits, payload).
fn attrs(b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?));
        let kind = u16::from_ne_bytes(b.get(at + 2..at + 4)?.try_into().ok()?) & 0x3fff;
        let data = b.get(at + 4..at + len)?;
        at += (len + 3) & !3;
        Some((kind, data))
    })
}

fn attr(b: &[u8], kind: u16) -> Option<&[u8]> {
    attrs(b).find(|a| a.0 == kind).map(|a| a.1)
}

/// (protocol, source, destination) of a tuple attribute. `None` for protocols without ports.
fn tuple(b: &[u8]) -> Option<(u8, SocketAddr, SocketAddr)> {
    let (ip, proto) = (attr(b, CTA_TUPLE_IP)?, attr(b, CTA_TUPLE_PROTO)?);
    let address = |v4: u16, v6: u16| -> Option<IpAddr> {
        if let Some(a) = attr(ip, v4) {
            return Some(Ipv4Addr::from(<[u8; 4]>::try_from(a).ok()?).into());
        }
        Some(Ipv6Addr::from(<[u8; 16]>::try_from(attr(ip, v6)?).ok()?).into())
    };
    let port = |kind: u16| Some(u16::from_be_bytes(attr(proto, kind)?.try_into().ok()?));
    let number = *attr(proto, 1)?.first()?;
    Some((number, SocketAddr::new(address(1, 3)?, port(2)?), SocketAddr::new(address(2, 4)?, port(3)?)))
}

fn counted_bytes(msg: &[u8], kind: u16) -> u64 {
    attr(msg, kind).and_then(|c| attr(c, CTA_COUNTERS_BYTES)).and_then(|v| Some(u64::from_be_bytes(v.try_into().ok()?))).unwrap_or(0)
}

/// One connection from the attributes of a conntrack message (after its `nfgenmsg`).
fn flow(msg: &[u8]) -> Option<CtFlow> {
    let (proto, src, dst) = tuple(attr(msg, CTA_TUPLE_ORIG)?)?;
    if proto != TCP && proto != UDP {
        return None;
    }
    let (_, reply_src, _) = tuple(attr(msg, CTA_TUPLE_REPLY)?)?;
    let id = u32::from_be_bytes(attr(msg, CTA_ID)?.try_into().ok()?);
    Some(CtFlow { id, proto, src, dst, reply_src, orig_bytes: counted_bytes(msg, CTA_COUNTERS_ORIG), reply_bytes: counted_bytes(msg, CTA_COUNTERS_REPLY) })
}

/// Reads one received buffer into `out`. `Ok(true)` once the dump is complete.
pub fn parse(buf: &[u8], out: &mut Vec<CtFlow>) -> Result<bool, String> {
    let mut at = 0;
    while at + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap_or_default()) as usize;
        let kind = u16::from_ne_bytes(buf[at + 4..at + 6].try_into().unwrap_or_default());
        if len < 16 || at + len > buf.len() {
            break;
        }
        let body = &buf[at + 16..at + len];
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = body.get(..4).and_then(|c| c.try_into().ok()).map_or(0, i32::from_ne_bytes);
                return Err(format!("connection tracking refused the request ({})", std::io::Error::from_raw_os_error(-code)));
            }
            CT_NEW => out.extend(body.get(4..).and_then(flow)),
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok(false)
}

/// Every tracked TCP and UDP connection. Needs `CAP_NET_ADMIN`.
pub fn dump() -> Result<Vec<CtFlow>, String> {
    let failed = |what: &str| format!("connection tracking unavailable: {what} ({})", std::io::Error::last_os_error());
    // SAFETY: plain socket calls on an fd closed before returning; buffers outlive each call.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_NETFILTER);
        if fd < 0 {
            return Err(failed("socket"));
        }
        let timeout = libc::timeval { tv_sec: 2, tv_usec: 0 };
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const timeout).cast(), size_of::<libc::timeval>() as u32);
        // nlmsghdr (length, type, NLM_F_REQUEST | NLM_F_DUMP, sequence, port) and an nfgenmsg for every family.
        let mut req = [0u8; 20];
        req[0..4].copy_from_slice(&20u32.to_ne_bytes());
        req[4..6].copy_from_slice(&CT_GET.to_ne_bytes());
        req[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
        let result = (|| {
            if libc::send(fd, req.as_ptr().cast(), req.len(), 0) < 0 {
                return Err(failed("request"));
            }
            let mut all = Vec::new();
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0);
                if n <= 0 {
                    return Err(failed("reply"));
                }
                if parse(&buf[..n as usize], &mut all)? {
                    return Ok(all);
                }
            }
        })();
        libc::close(fd);
        result
    }
}

/// Owners noted as connections started (by the firewall's hook). A short connection's socket has gone before the next
/// poll, and so may its program.
#[derive(Default)]
struct Starts {
    connections: HashMap<(u8, SocketAddr, SocketAddr), (u32, Instant)>,
    paths: HashMap<u32, (String, Instant)>,
}

/// How long a start is remembered: well past the two minutes a finished connection stays in the table.
const REMEMBER: Duration = Duration::from_secs(600);

impl Starts {
    fn remember(&mut self, now: Instant, connection: (u8, SocketAddr, SocketAddr), pid: u32, path: &str) {
        // Pruned only when large, so a busy machine doesn't pay for it on every connection.
        if self.connections.len() >= 4096 {
            self.connections.retain(|_, v| now.duration_since(v.1) < REMEMBER);
            self.paths.retain(|_, v| now.duration_since(v.1) < REMEMBER);
        }
        self.connections.insert(connection, (pid, now));
        self.paths.insert(pid, (path.to_owned(), now));
    }
}

fn starts() -> std::sync::MutexGuard<'static, Starts> {
    static STARTS: std::sync::LazyLock<Mutex<Starts>> = std::sync::LazyLock::new(Default::default);
    STARTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Notes which program opened a connection.
pub fn remember(proto: u8, local: SocketAddr, remote: SocketAddr, pid: u32, path: &str) {
    starts().remember(Instant::now(), (proto, canonical(local), canonical(remote)), pid, path);
}

/// The program of a process: asked of the kernel, else as noted when it opened a connection.
pub fn path_of(pid: u32) -> Option<String> {
    super::apps::pid_path(pid).or_else(|| starts().paths.get(&pid).map(|p| p.0.clone()))
}

const CT_NEW_REQUEST: u16 = 1 << 8;
const CTA_MARK: u16 = 8;

fn attribute(kind: u16, data: &[u8]) -> Vec<u8> {
    let len = 4 + data.len();
    let mut a = [(len as u16).to_ne_bytes(), kind.to_ne_bytes()].concat();
    a.extend_from_slice(data);
    a.resize((len + 3) & !3, 0);
    a
}

const CT_DELETE_REQUEST: u16 = (1 << 8) | 2;

/// A ctnetlink request of `kind` about the tracked connection `f`, named by its original direction, with `extra` attributes.
fn flow_request(kind: u16, f: &CtFlow, extra: &[u8]) -> Vec<u8> {
    const NESTED: u16 = 0x8000;
    let (v4, mut ip) = (f.src.is_ipv4(), Vec::new());
    for (end, kinds) in [(f.src, (1, 3)), (f.dst, (2, 4))] {
        match end.ip() {
            IpAddr::V4(a) => ip.extend(attribute(kinds.0, &a.octets())),
            IpAddr::V6(a) => ip.extend(attribute(kinds.1, &a.octets())),
        }
    }
    let proto = [attribute(1, &[f.proto]), attribute(2, &f.src.port().to_be_bytes()), attribute(3, &f.dst.port().to_be_bytes())].concat();
    let tuple = [attribute(CTA_TUPLE_IP | NESTED, &ip), attribute(CTA_TUPLE_PROTO | NESTED, &proto)].concat();
    let mut body = vec![if v4 { 2 } else { 10 }, 0, 0, 0];
    body.extend(attribute(CTA_TUPLE_ORIG | NESTED, &tuple));
    body.extend_from_slice(extra);
    let mut m = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
    m.extend(kind.to_ne_bytes());
    m.extend(5u16.to_ne_bytes()); // NLM_F_REQUEST | NLM_F_ACK, without CREATE: only a connection that exists
    m.extend([0; 8]);
    m.extend(body);
    m
}

/// The request that sets the mark of the tracked connection `f`.
fn mark_request(f: &CtFlow, mark: u32) -> Vec<u8> {
    flow_request(CT_NEW_REQUEST, f, &attribute(CTA_MARK, &mark.to_be_bytes()))
}

/// The request that drops the tracked connection `f`.
fn delete_request(f: &CtFlow) -> Vec<u8> {
    flow_request(CT_DELETE_REQUEST, f, &[])
}

/// Sends one ctnetlink request and returns the kernel's answer: 0 when it was done, else a negative errno.
fn send_request(request: &[u8]) -> i32 {
    // SAFETY: plain socket calls on an fd closed before returning; the buffers outlive each call.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_NETFILTER);
        if fd < 0 {
            return -std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        }
        let mut reply = [0u8; 256];
        let mut answer = -libc::EIO;
        if libc::send(fd, request.as_ptr().cast(), request.len(), 0) >= 0 {
            let n = libc::recv(fd, reply.as_mut_ptr().cast(), reply.len(), 0);
            // An NLMSG_ERROR reply carries the errno (0 for an acknowledgement) right after the 16-byte header.
            if n >= 20 && u16::from_ne_bytes([reply[4], reply[5]]) == NLMSG_ERROR {
                answer = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
            }
        }
        libc::close(fd);
        answer
    }
}

/// Sets the mark of a connection already tracked. One that has just ended is left alone.
pub fn set_mark(f: &CtFlow, mark: u32) {
    send_request(&mark_request(f, mark));
}

/// Forgets a tracked connection, so its next packet is a new connection that the firewall judges again. That is how a
/// UDP flow (QUIC, a call, a game) is ended: it has no socket state to close, and its tracking entry would otherwise
/// keep it "established", and past the firewall, for as long as packets keep flowing. A flow already gone is not an error.
pub fn forget(f: &CtFlow) -> Result<(), String> {
    match send_request(&delete_request(f)) {
        0 => Ok(()),
        e if e == -libc::ENOENT => Ok(()),
        e => Err(format!("couldn't end the flow ({})", std::io::Error::from_raw_os_error(-e))),
    }
}

/// The program end of a tracked connection: (pid, local address, remote address), or `None` when no process owns it.
pub fn flow_owner(owners: &Owners, f: &CtFlow) -> Option<(u32, SocketAddr, SocketAddr)> {
    // Whichever end is a socket on this machine: the source of an outgoing flow, the (translated) destination of an incoming one.
    let out = owners.pid(f.proto, f.src, f.dst);
    if out != 0 {
        return Some((out, f.src, f.dst));
    }
    let inbound = owners.pid(f.proto, f.reply_src, f.src);
    (inbound != 0).then_some((inbound, f.reply_src, f.src))
}

/// Which process has each socket, by (protocol, local, remote).
#[derive(Default)]
pub struct Owners {
    connected: HashMap<(u8, SocketAddr, SocketAddr), u32>,
    /// Sockets that name no peer (UDP, and listening TCP), by protocol and local address (which may be "any").
    bound: HashMap<(u8, SocketAddr), u32>,
}

pub fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

impl Owners {
    pub fn add(&mut self, proto: u8, local: SocketAddr, remote: SocketAddr, pid: u32) {
        if remote.port() == 0 {
            self.bound.insert((proto, canonical(local)), pid);
        } else {
            self.connected.insert((proto, canonical(local), canonical(remote)), pid);
        }
    }

    /// The owning process, or 0 when no socket matches (the kernel's own traffic, or a connection already closed).
    /// Without a socket for the pair, the one waiting on the local address answers.
    pub fn pid(&self, proto: u8, local: SocketAddr, remote: SocketAddr) -> u32 {
        if let Some(pid) = self.connected.get(&(proto, local, remote)) {
            return *pid;
        }
        if let Some(start) = starts().connections.get(&(proto, local, remote)) {
            return start.0;
        }
        let any: [IpAddr; 2] = [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()];
        std::iter::once(local.ip()).chain(any).find_map(|ip| self.bound.get(&(proto, SocketAddr::new(ip, local.port()))).copied()).unwrap_or(0)
    }

    /// The sockets of this machine now. Other users' processes are only visible as root.
    pub fn read() -> Owners {
        Self::read_within(Duration::from_millis(500))
    }

    /// Like [`Owners::read`], from a socket scan no older than `max_age` (`Duration::ZERO` scans afresh).
    pub fn read_within(max_age: Duration) -> Owners {
        Self::from_inodes(&super::conns::owners_within(max_age))
    }

    /// For a socket that already existed at `since`: reuses a scan only if it began at or after that moment.
    pub fn read_since(since: Instant) -> Owners {
        Self::from_inodes(&super::conns::owners_since(since))
    }

    fn from_inodes(inodes: &std::collections::HashMap<u64, u32>) -> Owners {
        let mut o = Owners::default();
        for s in super::etw::sockdiag::dump().unwrap_or_default() {
            if let Some(pid) = inodes.get(&s.inode) {
                o.add(TCP, s.local, s.remote, *pid);
            }
        }
        // The socket dump leaves out listening TCP sockets (state 10); UDP isn't in it at all.
        for (file, proto) in [("/proc/net/tcp", TCP), ("/proc/net/tcp6", TCP), ("/proc/net/udp", UDP), ("/proc/net/udp6", UDP)] {
            for s in super::conns::parse_sockets(&std::fs::read_to_string(file).unwrap_or_default()) {
                if (proto == UDP || s.state == 10)
                    && let Some(pid) = inodes.get(&s.inode)
                {
                    o.add(proto, s.local, s.remote, *pid);
                }
            }
        }
        o
    }
}

/// What the tracker needs to know about this machine.
#[derive(Default)]
pub struct Machine {
    pub locals: HashSet<IpAddr>,
    /// VPN servers reached outside the tunnel. A tunnel's outer packets there belong to no process (WireGuard runs
    /// in the kernel) and would count the traffic a second time.
    pub vpn_servers: HashSet<IpAddr>,
}

impl Machine {
    fn read() -> Machine {
        let adapters = super::netinfo::adapters().unwrap_or_default();
        let outside: HashSet<u32> = adapters.iter().filter(|a| !a.tunnel).map(|a| a.if_index).collect();
        let tunnelled = adapters.iter().any(|a| a.tunnel && a.up);
        let routes = if tunnelled { super::netinfo::host_routes().unwrap_or_default() } else { Vec::new() };
        Machine { locals: adapters.iter().flat_map(|a| a.addrs.iter().map(|x| x.0)).collect(), vpn_servers: routes.into_iter().filter(|r| outside.contains(&r.1)).map(|r| r.0).collect() }
    }
}

struct Seen {
    orig: u64,
    reply: u64,
    /// The owners of the source and destination ends, once found.
    pids: [u32; 2],
}

/// Turns the connections' running totals into per-program traffic events.
#[derive(Default)]
pub struct Tracker {
    seen: HashMap<(u32, SocketAddr, SocketAddr, u8), Seen>,
}

impl Tracker {
    /// Events for the bytes moved since the last poll. The first poll only records what happened before RustWarden
    /// started. `owners` is asked for at most once, and only when a connection with new bytes has an unknown owner.
    pub fn events(&mut self, flows: Vec<CtFlow>, first_poll: bool, machine: &Machine, owners: impl FnOnce() -> Owners) -> Vec<NetEvent> {
        let mut read = Some(owners);
        let mut table: Option<Owners> = None;
        let mut out = Vec::new();
        let mut live = HashMap::with_capacity(flows.len());
        for f in flows {
            let key = (f.id, f.src, f.dst, f.proto);
            let mut seen = self.seen.remove(&key).unwrap_or_else(|| {
                let (orig, reply) = if first_poll { (f.orig_bytes, f.reply_bytes) } else { (0, 0) };
                Seen { orig, reply, pids: [0; 2] }
            });
            let (sent, answered) = (f.orig_bytes.saturating_sub(seen.orig), f.reply_bytes.saturating_sub(seen.reply));
            (seen.orig, seen.reply) = (f.orig_bytes, f.reply_bytes);
            if sent > 0 || answered > 0 {
                // The ends on this machine: (which end, its address, the other address, bytes out, bytes in). A forwarded
                // connection (containers, NAT) has neither.
                let from_here = machine.locals.contains(&f.src.ip()).then_some((0, f.src, f.dst, sent, answered));
                let to_here = (machine.locals.contains(&f.dst.ip()) && machine.locals.contains(&f.reply_src.ip())).then_some((1, f.reply_src, f.src, answered, sent));
                for (end, local, remote, up, down) in from_here.into_iter().chain(to_here) {
                    if seen.pids[end] == 0 {
                        let table = table.get_or_insert_with(|| read.take().map(|r| r()).unwrap_or_default());
                        seen.pids[end] = table.pid(f.proto, local, remote);
                    }
                    let (pid, udp) = (seen.pids[end], f.proto == UDP);
                    if pid == 0 && udp && machine.vpn_servers.contains(&remote.ip()) {
                        continue;
                    }
                    let (l, r) = ((local.ip(), local.port()), (remote.ip(), remote.port()));
                    for (mut left, send) in [(up, true), (down, false)] {
                        while left > 0 {
                            let bytes = left.min(u64::from(u32::MAX)) as u32;
                            let (src, dst) = if send { (l, r) } else { (r, l) };
                            out.push(NetEvent::Data { pid, bytes, udp, send, src, dst });
                            left -= u64::from(bytes);
                        }
                    }
                }
            }
            live.insert(key, seen);
        }
        self.seen = live;
        out
    }
}

/// RustWarden's nftables table as `nft list table` prints it, for a diagnostics bundle. Root only.
pub fn list_table() -> Result<String, String> {
    let out = std::process::Command::new(NFT).args(["list", "table"]).args(TABLE.split(' ')).output().map_err(|e| format!("can't run {NFT} ({e})"))?;
    if out.status.success() { Ok(String::from_utf8_lossy(&out.stdout).into_owned()) } else { Err(format!("nft: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}

pub fn nft(script: &str) -> Result<(), String> {
    let mut child = std::process::Command::new(NFT).args(["-f", "-"]).stdin(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().map_err(|e| format!("can't run {NFT} ({e})"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).map_err(|e| format!("can't write to nft ({e})"))?;
    }
    let done = child.wait_with_output().map_err(|e| format!("nft didn't finish ({e})"))?;
    if done.status.success() { Ok(()) } else { Err(format!("nft: {}", String::from_utf8_lossy(&done.stderr).trim())) }
}

const ACCOUNT_CHAINS: [(&str, &str); 2] = [("account_in", "input"), ("account_out", "output")];

/// The chains that make the kernel track connections: declared (a no-op when there), emptied, then given their rule.
fn table_script() -> String {
    ACCOUNT_CHAINS
        .iter()
        .map(|(name, hook)| {
            format!("table {TABLE} {{\n  chain {name} {{\n    type filter hook {hook} priority -150; policy accept;\n  }}\n}}\nflush chain {TABLE} {name}\nadd rule {TABLE} {name} ct state established counter\n")
        })
        .collect()
}

/// Turns on connection tracking and its byte counters. Root only.
pub fn enable() -> Result<(), String> {
    // Loading the table also loads the conntrack module, which creates the sysctl.
    nft(&table_script())?;
    let before = std::fs::read_to_string(ACCT).map_err(|e| format!("can't read {ACCT} ({e})"))?;
    if !std::path::Path::new(ACCT_BEFORE).exists() {
        std::fs::write(ACCT_BEFORE, before).map_err(|e| format!("can't save the old setting ({e})"))?;
    }
    std::fs::write(ACCT, "1").map_err(|e| format!("can't turn on byte counting ({e})"))
}

/// Undoes [`enable`]. Safe to call when nothing was enabled.
pub fn disable() {
    if let Ok(before) = std::fs::read_to_string(ACCT_BEFORE) {
        let _ = std::fs::write(ACCT, before);
        let _ = std::fs::remove_file(ACCT_BEFORE);
    }
    for (name, _) in ACCOUNT_CHAINS {
        let _ = nft(&format!("table {TABLE}\nflush chain {TABLE} {name}\ndelete chain {TABLE} {name}\n"));
    }
}

/// Where the queue chains sit: after connection tracking (-200) and before any address translation (-100), so a
/// program is judged by where it meant to connect, and can still be found by it, even when forced DNS redirects it.
const FILTER_PRIORITY: i32 = -110;

/// The chains that hand new connections to the daemon's queue, or empty ones when nothing could be refused.
fn filter_script(on: bool) -> String {
    [("filter_in", "input", "iifname"), ("filter_out", "output", "oifname")]
        .iter()
        .map(|(name, hook, device)| {
            let queue = format!("ct state new queue num {} bypass", super::nfqueue::QUEUE);
            let mut rule = if on { format!("add rule {TABLE} {name} {device} != \"lo\" {queue}\n") } else { String::new() };
            // Lookups to the local resolver too: their sockets close as soon as they're answered.
            if on && *name == "filter_out" {
                rule += &format!("add rule {TABLE} {name} oifname \"lo\" udp dport 53 {queue}\n");
            }
            format!("table {TABLE} {{\n  chain {name} {{\n    type filter hook {hook} priority {FILTER_PRIORITY}; policy accept;\n  }}\n}}\nflush chain {TABLE} {name}\n{rule}")
        })
        .collect()
}

/// Starts (or stops) sending new connections to the daemon.
pub fn set_filtering(on: bool) -> Result<(), String> {
    nft(&filter_script(on))
}

/// How long "End" on a UDP flow drops its packets, as on Windows: UDP has no connection to close.
pub const UDP_END_SECS: u32 = 60;
/// Before the queue (so a dropped flow's packets aren't each judged again) and after connection tracking.
const UDP_END_PRIORITY: i32 = -160;

/// The `nft` script that drops both directions of the UDP flow `local` <-> `remote` for [`UDP_END_SECS`]. The flow
/// goes into a set whose entries expire on their own, so nothing has to come back to lift the block; the set and its
/// chains are in RustWarden's table, which is removed with the rest of it.
pub fn udp_end_script(local: SocketAddr, remote: SocketAddr) -> Result<String, String> {
    let set = match (local.ip(), remote.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => "udp_end4",
        (IpAddr::V6(_), IpAddr::V6(_)) => "udp_end6",
        _ => return Err("That flow mixes IPv4 and IPv6 addresses.".into()),
    };
    let mut script = format!(
        "table {TABLE} {{\n  set udp_end4 {{ type ipv4_addr . inet_service . ipv4_addr . inet_service; flags timeout; }}\n  set udp_end6 {{ type ipv6_addr . inet_service . ipv6_addr . inet_service; flags timeout; }}\n"
    );
    for (chain, hook) in [("udp_end_in", "input"), ("udp_end_out", "output")] {
        script += &format!("  chain {chain} {{\n    type filter hook {hook} priority {UDP_END_PRIORITY}; policy accept;\n  }}\n");
    }
    script += &format!("}}\nflush chain {TABLE} udp_end_in\nflush chain {TABLE} udp_end_out\n");
    for (family, set_name) in [("ip", "udp_end4"), ("ip6", "udp_end6")] {
        // Elements are (local address, local port, remote address, remote port), so an incoming packet is matched turned round.
        script += &format!("add rule {TABLE} udp_end_out {family} saddr . udp sport . {family} daddr . udp dport @{set_name} drop\n");
        script += &format!("add rule {TABLE} udp_end_in {family} daddr . udp dport . {family} saddr . udp sport @{set_name} drop\n");
    }
    script += &format!("add element {TABLE} {set} {{ {} . {} . {} . {} timeout {UDP_END_SECS}s }}\n", local.ip(), local.port(), remote.ip(), remote.port());
    Ok(script)
}

/// Drops the UDP flow `local` <-> `remote` for [`UDP_END_SECS`]. Root only.
pub fn end_udp(local: SocketAddr, remote: SocketAddr) -> Result<(), String> {
    nft(&udp_end_script(local, remote)?)
}

/// One UDP flow with the program on this machine that owns it, for the window's Live Connections.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UdpFlow {
    pub pid: u32,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// (received, sent) bytes, when counting is on.
    pub bytes: (u64, u64),
}

/// The UDP flows in `flows` that a program on this machine owns, without loopback, multicast and broadcast ones
/// (discovery chatter, not conversations), at most 500.
pub fn udp_flows(flows: &[CtFlow], owners: &Owners) -> Vec<UdpFlow> {
    let chatter = |ip: IpAddr| ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() || matches!(ip, IpAddr::V4(a) if a.is_broadcast() || a.octets()[3] == 255);
    flows
        .iter()
        .filter(|f| f.proto == UDP)
        .filter_map(|f| {
            let (pid, local, remote) = flow_owner(owners, f)?;
            // Bytes the source sent go out when this machine started the flow, and come in when the remote did.
            let bytes = if local == f.src { (f.reply_bytes, f.orig_bytes) } else { (f.orig_bytes, f.reply_bytes) };
            (!chatter(remote.ip()) && remote.port() != 0).then_some(UdpFlow { pid, local: canonical(local), remote: canonical(remote), bytes })
        })
        .take(500)
        .collect()
}

/// Removes everything RustWarden added to nftables, and undoes [`enable`].
pub fn restore() {
    disable();
    // Declaring the table first makes deleting it work whether or not it exists.
    let _ = nft(&format!("table {TABLE}\ndelete table {TABLE}\n"));
}

/// Polls the table every second until `stop`, calling `emit` for each program's bytes. Returns an error when the table
/// can't be read, so the caller can fall back to the socket counters.
pub fn run_accounting(stop: &AtomicBool, mut emit: impl FnMut(NetEvent)) -> Result<(), String> {
    let mut tracker = Tracker::default();
    let mut machine = Machine::read();
    let mut machine_at = Instant::now();
    let mut first = true;
    while !stop.load(Ordering::Relaxed) {
        let flows = dump()?;
        if machine_at.elapsed() >= Duration::from_secs(10) {
            machine = Machine::read();
            machine_at = Instant::now();
        }
        tracker.events(flows, first, &machine, Owners::read).into_iter().for_each(&mut emit);
        first = false;
        std::thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nla(kind: u16, data: &[u8]) -> Vec<u8> {
        let len = 4 + data.len();
        let mut a = [(len as u16).to_ne_bytes(), kind.to_ne_bytes()].concat();
        a.extend_from_slice(data);
        a.resize((len + 3) & !3, 0);
        a
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut m = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        m.extend_from_slice(&kind.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(body);
        m
    }

    fn tuple_attr(kind: u16, src: ([u8; 4], u16), dst: ([u8; 4], u16)) -> Vec<u8> {
        const NESTED: u16 = 0x8000;
        let ip = [nla(1, &src.0), nla(2, &dst.0)].concat();
        let proto = [nla(1, &[UDP]), nla(2, &src.1.to_be_bytes()), nla(3, &dst.1.to_be_bytes())].concat();
        nla(kind | NESTED, &[nla(CTA_TUPLE_IP | NESTED, &ip), nla(CTA_TUPLE_PROTO | NESTED, &proto)].concat())
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ct(id: u32, proto: u8, src: &str, dst: &str, orig_bytes: u64, reply_bytes: u64) -> CtFlow {
        CtFlow { id, proto, src: addr(src), dst: addr(dst), reply_src: addr(dst), orig_bytes, reply_bytes }
    }

    fn machine() -> Machine {
        Machine { locals: ["10.0.0.2", "127.0.0.1"].iter().map(|a| a.parse().unwrap()).collect(), vpn_servers: HashSet::new() }
    }

    fn owned(list: &[(u8, &str, &str, u32)]) -> impl FnOnce() -> Owners {
        let mut o = Owners::default();
        for (proto, local, remote, pid) in list {
            o.add(*proto, addr(local), addr(remote), *pid);
        }
        move || o
    }

    #[test]
    fn a_dumped_connection_is_read_with_both_byte_counts() {
        let counters = |kind, bytes: u64| nla(kind, &[nla(1, &3u64.to_be_bytes()), nla(CTA_COUNTERS_BYTES, &bytes.to_be_bytes())].concat());
        let body = [
            vec![2, 0, 0, 0],
            tuple_attr(CTA_TUPLE_ORIG, ([10, 0, 0, 2], 40000), ([1, 1, 1, 1], 53)),
            tuple_attr(CTA_TUPLE_REPLY, ([1, 1, 1, 1], 53), ([10, 0, 0, 2], 40000)),
            counters(CTA_COUNTERS_ORIG, 120),
            counters(CTA_COUNTERS_REPLY, 4000),
            nla(CTA_ID, &7u32.to_be_bytes()),
        ]
        .concat();
        let mut out = Vec::new();
        let buf = [message(CT_NEW, &body), message(NLMSG_DONE, &[0; 4])].concat();
        assert_eq!(parse(&buf, &mut out), Ok(true));
        assert_eq!(out, vec![ct(7, UDP, "10.0.0.2:40000", "1.1.1.1:53", 120, 4000)]);
        // Cut short anywhere, it is ignored rather than misread.
        assert_eq!(parse(&buf[..30], &mut Vec::new()), Ok(false));
        assert!(parse(&message(NLMSG_ERROR, &(-1i32).to_ne_bytes()), &mut Vec::new()).is_err());
    }

    #[test]
    fn only_new_bytes_count_in_the_direction_the_connection_runs() {
        let (m, mut t) = (machine(), Tracker::default());
        let outgoing = |up, down| ct(1, TCP, "10.0.0.2:50000", "93.184.216.34:443", up, down);
        assert!(t.events(vec![outgoing(500, 900)], true, &m, Owners::default).is_empty(), "history from before start");
        let ev = t.events(vec![outgoing(600, 900)], false, &m, owned(&[(TCP, "10.0.0.2:50000", "93.184.216.34:443", 42)]));
        assert_eq!(ev, vec![NetEvent::Data { pid: 42, bytes: 100, udp: false, send: true, src: ("10.0.0.2".parse().unwrap(), 50000), dst: ("93.184.216.34".parse().unwrap(), 443) }]);
        // The owner is remembered after the socket has gone.
        let ev = t.events(vec![outgoing(600, 950)], false, &m, Owners::default);
        assert!(matches!(ev[..], [NetEvent::Data { pid: 42, bytes: 50, send: false, src: (_, 443), .. }]));
        // Someone connecting to this machine: their bytes are what it receives. A dual-stack socket still matches.
        let incoming = ct(2, TCP, "192.168.1.9:40000", "10.0.0.2:22", 70, 30);
        let ev = t.events(vec![incoming], false, &m, owned(&[(TCP, "[::ffff:10.0.0.2]:22", "[::ffff:192.168.1.9]:40000", 7)]));
        assert!(matches!(ev[..], [NetEvent::Data { pid: 7, bytes: 30, send: true, .. }, NetEvent::Data { pid: 7, bytes: 70, send: false, .. }]));
    }

    #[test]
    fn udp_matches_unconnected_sockets_and_loopback_counts_both_ends() {
        let (m, mut t) = (machine(), Tracker::default());
        let ev = t.events(vec![ct(1, UDP, "10.0.0.2:5353", "224.0.0.251:5353", 80, 0)], false, &m, owned(&[(UDP, "0.0.0.0:5353", "0.0.0.0:0", 9)]));
        assert!(matches!(ev[..], [NetEvent::Data { pid: 9, udp: true, bytes: 80, .. }]));
        let ev = t.events(vec![ct(2, TCP, "127.0.0.1:50000", "127.0.0.1:8080", 10, 20)], false, &m, Owners::default);
        assert_eq!(ev.len(), 4);
    }

    #[test]
    fn forwarded_traffic_and_a_vpns_outer_packets_are_left_out() {
        let (mut m, mut t) = (machine(), Tracker::default());
        let forwarded = ct(1, TCP, "172.17.0.2:40000", "93.184.216.34:443", 10, 10);
        let mut to_container = ct(2, TCP, "192.168.1.9:40000", "10.0.0.2:8080", 10, 10);
        to_container.reply_src = addr("172.17.0.2:80");
        assert!(t.events(vec![forwarded, to_container], false, &m, Owners::default).is_empty());
        m.vpn_servers.insert("203.0.113.5".parse().unwrap());
        let tunnel = ct(3, UDP, "10.0.0.2:51820", "203.0.113.5:51820", 1000, 1000);
        assert!(t.events(vec![tunnel.clone()], false, &m, Owners::default).is_empty());
        // A program's own traffic to the same address is still its traffic.
        let mut t = Tracker::default();
        assert_eq!(t.events(vec![tunnel], false, &m, owned(&[(UDP, "10.0.0.2:51820", "203.0.113.5:51820", 5)])).len(), 2);
    }

    #[test]
    fn a_connection_that_closed_before_the_poll_keeps_its_program() {
        let (local, remote) = ("10.0.0.2:41999", "198.51.100.7:443");
        remember(TCP, addr(local), addr(remote), 777_000_001, "/usr/bin/quick");
        let mut t = Tracker::default();
        let ev = t.events(vec![ct(99, TCP, local, remote, 10, 10)], false, &machine(), Owners::default);
        assert!(matches!(ev[..], [NetEvent::Data { pid: 777_000_001, .. }, NetEvent::Data { pid: 777_000_001, .. }]));
        assert_eq!(path_of(777_000_001).as_deref(), Some("/usr/bin/quick"));
    }

    #[test]
    fn a_mark_request_names_the_connection() {
        let m = mark_request(&ct(1, UDP, "10.0.0.2:40000", "1.1.1.1:53", 0, 0), 0x5257_0001);
        assert_eq!(u32::from_ne_bytes(m[..4].try_into().unwrap()) as usize, m.len());
        let body = &m[20..];
        assert_eq!(tuple(attr(body, CTA_TUPLE_ORIG).unwrap()), Some((UDP, addr("10.0.0.2:40000"), addr("1.1.1.1:53"))));
        assert_eq!(attr(body, CTA_MARK), Some(&0x5257_0001u32.to_be_bytes()[..]));
    }

    #[test]
    fn ending_a_udp_flow_drops_both_directions_for_a_minute_in_rustwardens_table() {
        let s = udp_end_script(addr("10.0.0.2:40000"), addr("1.1.1.1:443")).unwrap();
        assert!(s.contains("set udp_end4 { type ipv4_addr . inet_service . ipv4_addr . inet_service; flags timeout; }"));
        assert!(s.contains("hook output priority -160;") && s.contains("hook input priority -160;"));
        assert!(s.contains("add rule inet rustwarden udp_end_out ip saddr . udp sport . ip daddr . udp dport @udp_end4 drop"));
        assert!(s.contains("add rule inet rustwarden udp_end_in ip daddr . udp dport . ip saddr . udp sport @udp_end4 drop"));
        assert!(s.ends_with("add element inet rustwarden udp_end4 { 10.0.0.2 . 40000 . 1.1.1.1 . 443 timeout 60s }\n"));
        assert!(!s.contains("flush ruleset") && !s.contains("delete"));
        let v6 = udp_end_script(addr("[2001:db8::2]:5000"), addr("[2001:db8::9]:443")).unwrap();
        assert!(v6.contains("add element inet rustwarden udp_end6 { 2001:db8::2 . 5000 . 2001:db8::9 . 443 timeout 60s }"));
        assert!(udp_end_script(addr("10.0.0.2:1"), addr("[2001:db8::9]:443")).is_err());
    }

    #[test]
    fn udp_flows_are_listed_with_their_program_and_without_chatter() {
        let mut owners = Owners::default();
        owners.add(UDP, addr("10.0.0.2:40000"), addr("1.1.1.1:443"), 42);
        owners.add(UDP, addr("10.0.0.2:5353"), addr("224.0.0.251:5353"), 43);
        owners.add(TCP, addr("10.0.0.2:40001"), addr("1.1.1.1:443"), 44);
        let flows = [
            ct(1, UDP, "10.0.0.2:40000", "1.1.1.1:443", 100, 9000),
            ct(2, UDP, "10.0.0.2:5353", "224.0.0.251:5353", 1, 1),
            ct(3, TCP, "10.0.0.2:40001", "1.1.1.1:443", 1, 1),
            ct(4, UDP, "10.0.0.2:1", "9.9.9.9:53", 1, 1),
        ];
        assert_eq!(udp_flows(&flows, &owners), vec![UdpFlow { pid: 42, local: addr("10.0.0.2:40000"), remote: addr("1.1.1.1:443"), bytes: (9000, 100) }]);
    }

    #[test]
    fn a_delete_request_names_the_connection_and_nothing_else() {
        let m = delete_request(&ct(1, UDP, "[2001:db8::2]:40000", "[2001:db8::9]:443", 0, 0));
        assert_eq!(u32::from_ne_bytes(m[..4].try_into().unwrap()) as usize, m.len());
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), CT_DELETE_REQUEST);
        assert_eq!(m[16], 10, "an IPv6 flow is asked about in the IPv6 family");
        let body = &m[20..];
        assert_eq!(tuple(attr(body, CTA_TUPLE_ORIG).unwrap()), Some((UDP, addr("[2001:db8::2]:40000"), addr("[2001:db8::9]:443"))));
        assert_eq!(attr(body, CTA_MARK), None);
    }

    #[test]
    fn a_flow_is_owned_by_the_socket_at_whichever_end_is_local() {
        let mut owners = Owners::default();
        owners.add(UDP, addr("10.0.0.2:40000"), addr("1.1.1.1:443"), 42);
        owners.add(UDP, addr("10.0.0.2:5000"), addr("203.0.113.5:6000"), 43);
        assert_eq!(flow_owner(&owners, &ct(1, UDP, "10.0.0.2:40000", "1.1.1.1:443", 0, 0)), Some((42, addr("10.0.0.2:40000"), addr("1.1.1.1:443"))));
        // An incoming flow: the remote started it, and the reply comes from this machine's socket.
        let incoming = ct(2, UDP, "203.0.113.5:6000", "10.0.0.2:5000", 0, 0);
        assert_eq!(flow_owner(&owners, &incoming), Some((43, addr("10.0.0.2:5000"), addr("203.0.113.5:6000"))));
        assert_eq!(flow_owner(&owners, &ct(3, UDP, "10.0.0.2:1", "9.9.9.9:1", 0, 0)), None);
    }

    #[test]
    fn the_nft_scripts_touch_only_rustwardens_chains() {
        let s = table_script();
        assert!(s.contains("hook input priority -150; policy accept;") && s.contains("hook output"));
        assert!(!s.contains("flush ruleset") && !s.contains("delete table"));
        let on = filter_script(true);
        assert!(on.contains("hook output priority -110;"));
        assert!(on.contains("add rule inet rustwarden filter_out oifname != \"lo\" ct state new queue num 4242 bypass"));
        assert!(on.contains("flush chain inet rustwarden filter_in") && !filter_script(false).contains("queue"));
    }
}
