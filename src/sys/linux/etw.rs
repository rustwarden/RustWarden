//! Per-process network events. Windows gets them from ETW; Linux will get them from conntrack / eBPF.
#![allow(dead_code)] // Mirrors the Windows module's API; not every item has a Linux caller.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NetEvent {
    /// Payload bytes seen on a flow.
    Data { pid: u32, bytes: u32, udp: bool, send: bool, src: (IpAddr, u16), dst: (IpAddr, u16) },
    /// A finished DNS lookup.
    Dns { pid: u32, name: String, qtype: u16, status: u32, ips: Vec<IpAddr>, log: bool },
    /// The server name a program's TLS connection asked for.
    Sni { pid: u32, name: String, ip: IpAddr },
}

pub static DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

type SpawnHook = std::sync::Arc<dyn Fn(&std::path::Path) + Send + Sync>;
static SPAWN_HOOK: Mutex<Option<SpawnHook>> = Mutex::new(None);

pub fn set_spawn_hook(hook: Option<SpawnHook>) {
    *SPAWN_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = hook;
}

/// Decoding of Windows event payloads has no Linux use.
pub fn parse_kernel_network(_id: u16, _d: &[u8]) -> Option<NetEvent> {
    None
}

pub fn parse_dns(_id: u16, _pid: u32, _d: &[u8]) -> Option<NetEvent> {
    None
}

/// Feeds an event from another source into the collector's stream.
pub fn inject(_event: NetEvent) {}

pub fn cached_path(pid: u32) -> Option<String> {
    super::apps::pid_path(pid).or_else(|| PATHS.lock().unwrap_or_else(|e| e.into_inner()).get(&pid).cloned())
}

/// The programs the daemon has named: this user can't read them for other users' processes.
static PATHS: std::sync::LazyLock<Mutex<HashMap<u32, String>>> = std::sync::LazyLock::new(Default::default);

/// What the daemon saw for the network watch alerts, until [`take_watched`] collects it.
static WATCHED: Mutex<Vec<super::names::Watched>> = Mutex::new(Vec::new());

/// Takes in a `watch` event's data.
fn note_watched(data: serde_json::Value) {
    if let Ok(seen) = serde_json::from_value(data) {
        let mut watched = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
        // Nothing collecting them (Demo mode): old ones aren't worth keeping.
        if watched.len() >= 1024 {
            watched.clear();
        }
        watched.push(seen);
    }
}

pub fn take_watched() -> Vec<super::names::Watched> {
    std::mem::take(&mut *WATCHED.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Takes in a `proc` event's data.
fn note_program(data: &serde_json::Value) {
    if let (Some(pid), Some(path)) = (data["pid"].as_u64().and_then(|p| u32::try_from(p).ok()), data["path"].as_str()) {
        let mut paths = PATHS.lock().unwrap_or_else(|e| e.into_inner());
        // Starting again is harmless: the daemon repeats each name while the program has traffic.
        if paths.len() >= 8192 {
            paths.clear();
        }
        paths.insert(pid, path.to_owned());
    }
}

/// Parent of a process, from `/proc/<pid>/stat`.
pub fn parent_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may contain spaces: the fields start after the last ')'.
    let rest = &stat[stat.rfind(')')? + 2..];
    rest.split(' ').nth(1)?.parse().ok()
}

fn hook(cmd: &std::process::Command) {
    if let Some(h) = SPAWN_HOOK.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        h(std::path::Path::new(cmd.get_program()));
    }
}

pub fn spawn_own(cmd: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    hook(cmd);
    cmd.spawn()
}

pub fn spawn_user(cmd: &std::process::Command, pipes: super::proc::Pipes, window: bool) -> std::io::Result<super::proc::Child> {
    hook(cmd);
    super::proc::spawn(cmd, pipes, window)
}

/// TCP sockets and their byte counters from the kernel's `sock_diag` netlink interface (what `ss -ti` reads).
pub mod sockdiag {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const INET_DIAG_INFO: u16 = 2;
    /// Offsets of `tcpi_bytes_acked` and `tcpi_bytes_received` in `struct tcp_info` (Linux 4.1+).
    const BYTES_ACKED: usize = 120;
    const BYTES_RECEIVED: usize = 128;
    /// Every state that has a remote end: established, SYN sent/received, FIN waits, close wait, last ACK, closing.
    const STATES: u32 = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 8) | (1 << 9) | (1 << 11);

    #[derive(Debug, PartialEq, Eq, Clone)]
    pub struct DiagSock {
        pub local: SocketAddr,
        pub remote: SocketAddr,
        pub inode: u64,
        /// Payload bytes sent and acknowledged / received over the socket's life.
        pub sent: u64,
        pub received: u64,
    }

    /// The dump request for one address family (`AF_INET` or `AF_INET6`).
    pub fn request(family: u8) -> Vec<u8> {
        let mut b = Vec::with_capacity(72);
        b.extend_from_slice(&[0u8; 16]); // nlmsghdr, filled below
        b.extend_from_slice(&[family, 6 /* IPPROTO_TCP */, 1 << (INET_DIAG_INFO - 1), 0]);
        b.extend_from_slice(&STATES.to_ne_bytes());
        b.extend_from_slice(&[0u8; 48]); // an empty socket id matches everything
        let len = b.len() as u32;
        b[0..4].copy_from_slice(&len.to_ne_bytes());
        b[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        b[6..8].copy_from_slice(&0x301u16.to_ne_bytes()); // NLM_F_REQUEST | NLM_F_DUMP
        b
    }

    fn u16_at(b: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
    }
    fn u32_at(b: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
    }
    fn u64_at(b: &[u8], at: usize) -> Option<u64> {
        Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
    }

    fn addr(family: u8, words: &[u8], port_be: &[u8]) -> Option<SocketAddr> {
        let port = u16::from_be_bytes(port_be.try_into().ok()?);
        let ip: IpAddr = if family == 2 { Ipv4Addr::from(<[u8; 4]>::try_from(words.get(..4)?).ok()?).into() } else { Ipv6Addr::from(<[u8; 16]>::try_from(words.get(..16)?).ok()?).into() };
        Some(SocketAddr::new(ip, port))
    }

    /// Reads one received buffer. `done` is true once the kernel's last message (or an error) was seen.
    pub fn parse(buf: &[u8]) -> (Vec<DiagSock>, bool) {
        let (mut out, mut at, mut done) = (Vec::new(), 0usize, false);
        while at + 16 <= buf.len() {
            let len = u32_at(buf, at).unwrap_or(0) as usize;
            let kind = u16_at(buf, at + 4).unwrap_or(0);
            if len < 16 || at + len > buf.len() {
                break;
            }
            if kind == NLMSG_DONE || kind == NLMSG_ERROR {
                done = true;
                break;
            }
            let msg = &buf[at + 16..at + len];
            if kind == SOCK_DIAG_BY_FAMILY && msg.len() >= 72 {
                let family = msg[0];
                // inet_diag_msg: family, state, timer, retrans, then the socket id (ports, src, dst, ...).
                let (local, remote) = (addr(family, &msg[8..24], &msg[4..6]), addr(family, &msg[24..40], &msg[6..8]));
                let inode = u32_at(msg, 68).map(u64::from);
                let (mut sent, mut received) = (0, 0);
                // Attributes follow the 72-byte message, each `len, type, data`, padded to 4 bytes.
                let mut a = 72;
                while a + 4 <= msg.len() {
                    let alen = u16_at(msg, a).unwrap_or(0) as usize;
                    let atype = u16_at(msg, a + 2).unwrap_or(0);
                    if alen < 4 || a + alen > msg.len() {
                        break;
                    }
                    if atype == INET_DIAG_INFO {
                        let info = &msg[a + 4..a + alen];
                        sent = u64_at(info, BYTES_ACKED).unwrap_or(0);
                        received = u64_at(info, BYTES_RECEIVED).unwrap_or(0);
                    }
                    a += (alen + 3) & !3;
                }
                if let (Some(local), Some(remote), Some(inode)) = (local, remote, inode) {
                    out.push(DiagSock { local, remote, inode, sent, received });
                }
            }
            at += (len + 3) & !3;
        }
        (out, done)
    }

    /// Every TCP socket with a remote end, IPv4 then IPv6 (IPv6 may be disabled: not an error).
    pub fn dump() -> Result<Vec<DiagSock>, String> {
        // SAFETY: plain socket calls on an fd closed before returning; buffers outlive each call.
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 4 /* NETLINK_SOCK_DIAG */);
            if fd < 0 {
                return Err(format!("netlink sock_diag unavailable ({})", std::io::Error::last_os_error()));
            }
            let timeout = libc::timeval { tv_sec: 2, tv_usec: 0 };
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const timeout).cast(), size_of::<libc::timeval>() as u32);
            let mut all = Vec::new();
            let mut buf = vec![0u8; 256 * 1024];
            for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
                let req = request(family);
                if libc::send(fd, req.as_ptr().cast(), req.len(), 0) < 0 {
                    continue;
                }
                loop {
                    let n = libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0);
                    if n <= 0 {
                        break;
                    }
                    let (socks, done) = parse(&buf[..n as usize]);
                    all.extend(socks);
                    if done {
                        break;
                    }
                }
            }
            libc::close(fd);
            Ok(all)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{Read, Write};

        #[test]
        fn a_loopback_transfer_is_counted_against_its_socket() {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (mut s, _) = l.accept().unwrap();
            c.write_all(&[7u8; 10_000]).unwrap();
            let mut got = [0u8; 10_000];
            s.read_exact(&mut got).unwrap();
            // The sender's ACKs arrive asynchronously; poll briefly.
            let mut seen = None;
            for _ in 0..50 {
                seen = dump().unwrap().into_iter().find(|d| d.local == c.local_addr().unwrap() && d.remote == c.peer_addr().unwrap());
                if seen.as_ref().is_some_and(|d| d.sent >= 10_000) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let d = seen.expect("client socket in the dump");
            assert!(d.sent >= 10_000, "sent {}", d.sent);
            assert_eq!(
                d.inode,
                std::fs::read_link(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&c)))
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .trim_start_matches("socket:[")
                    .trim_end_matches(']')
                    .parse::<u64>()
                    .unwrap()
            );
            let server = dump().unwrap().into_iter().find(|d| d.local == c.peer_addr().unwrap()).expect("server socket");
            assert!(server.received >= 10_000);
        }

        #[test]
        fn a_truncated_buffer_is_ignored() {
            assert_eq!(parse(&[1, 2, 3]), (Vec::new(), false));
        }
    }
}

/// Turns the per-socket counters into per-program traffic events.
struct Tracker {
    /// (local, remote, inode) -> counters at the last poll.
    seen: HashMap<(SocketAddr, SocketAddr, u64), (u64, u64)>,
    owners: std::sync::Arc<HashMap<u64, u32>>,
    owners_at: Instant,
}

impl Tracker {
    fn new() -> Self {
        Tracker { seen: HashMap::new(), owners: Default::default(), owners_at: Instant::now() - Duration::from_secs(60) }
    }

    /// The pid that owns a socket, refreshing the inode map when an unknown socket shows up (at most twice a second).
    fn owner(&mut self, inode: u64) -> u32 {
        if !self.owners.contains_key(&inode) && self.owners_at.elapsed() >= Duration::from_millis(500) {
            self.owners = super::conns::owners();
            self.owners_at = Instant::now();
        }
        self.owners.get(&inode).copied().unwrap_or(0)
    }

    /// Events for the bytes moved since the previous poll. A socket seen for the first time counts from zero only when
    /// it is new (the first poll just records what already happened before RustWarden started).
    fn events(&mut self, socks: Vec<sockdiag::DiagSock>, first_poll: bool) -> Vec<NetEvent> {
        let mut out = Vec::new();
        let mut live = HashMap::new();
        for s in socks {
            let key = (s.local, s.remote, s.inode);
            let prev = self.seen.get(&key).copied().unwrap_or(if first_poll { (s.sent, s.received) } else { (0, 0) });
            live.insert(key, (s.sent, s.received));
            let (up, down) = (s.sent.saturating_sub(prev.0), s.received.saturating_sub(prev.1));
            if up == 0 && down == 0 {
                continue;
            }
            let pid = self.owner(s.inode);
            let (src, dst) = ((s.local.ip(), s.local.port()), (s.remote.ip(), s.remote.port()));
            // One event per direction, split so that no single event overflows its u32 byte count.
            for (bytes, send) in [(up, true), (down, false)] {
                let mut left = bytes;
                while left > 0 {
                    let n = left.min(u64::from(u32::MAX)) as u32;
                    out.push(if send { NetEvent::Data { pid, bytes: n, udp: false, send: true, src, dst } } else { NetEvent::Data { pid, bytes: n, udp: false, send: false, src: dst, dst: src } });
                    left -= u64::from(n);
                }
            }
        }
        self.seen = live;
        out
    }
}

/// Polls the kernel twice a second until `stop`, calling `emit` for each program's TCP bytes. This is the daemon's
/// accounting loop (root sees every user's sockets) and the window's fallback when no daemon is running.
/// UDP (QUIC, DNS, WireGuard) has no per-socket counters; the daemon will add it from conntrack.
pub fn run_accounting(stop: &std::sync::atomic::AtomicBool, mut emit: impl FnMut(NetEvent)) {
    let mut tracker = Tracker::new();
    let mut first = true;
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        if let Ok(socks) = sockdiag::dump() {
            tracker.events(socks, first).into_iter().for_each(&mut emit);
            first = false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// One event line from the daemon's stream: `{"event":"net","data":{..}}`.
#[derive(serde::Deserialize)]
struct Pushed {
    event: String,
    data: serde_json::Value,
}

/// Reads the daemon's event stream until `stop` or the connection ends. False when it could not connect.
fn follow_daemon(stop: &std::sync::atomic::AtomicBool, tx: &SyncSender<NetEvent>) -> bool {
    use std::io::{BufRead, BufReader, Write};
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(crate::daemon::CLIENT_SOCKET) else { return false };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    if stream.write_all(b"{\"id\":1,\"method\":\"subscribe\"}\n").is_err() {
        return false;
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut acknowledged = false;
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return acknowledged,
            Ok(_) if !acknowledged => {
                // The first line is the reply: a refusal (not an administrator) means "use the local fallback".
                if !line.contains("\"ok\":true") {
                    return false;
                }
                acknowledged = true;
            }
            Ok(_) => {
                let pushed = serde_json::from_str::<Pushed>(&line);
                if let Ok(p) = &pushed
                    && p.event == "proc"
                {
                    note_program(&p.data);
                }
                if let Ok(p) = &pushed
                    && p.event == "watch"
                {
                    note_watched(p.data.clone());
                }
                if let Ok(p) = pushed
                    && p.event == "net"
                    && let Ok(ev) = serde_json::from_value::<NetEvent>(p.data)
                    && tx.try_send(ev).is_err()
                {
                    DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => return acknowledged,
        }
    }
    true
}

/// The traffic feed: from the daemon when it is running (it sees every user's programs), else from this
/// process's own view of the kernel (only the user's own programs have a known owner).
pub struct EtwSession {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl EtwSession {
    pub fn start(tx: SyncSender<NetEvent>) -> Result<Self, String> {
        sockdiag::dump()?;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::Builder::new()
            .name("traffic-accounting".into())
            .spawn(move || {
                while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                    if !follow_daemon(&flag, &tx) {
                        // No daemon (or not allowed): account locally for a while, then try the daemon again.
                        let local_stop = std::sync::atomic::AtomicBool::new(false);
                        let started = Instant::now();
                        run_accounting_until(&local_stop, &flag, started, &tx);
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(EtwSession { stop, thread: Some(thread) })
    }
}

/// Local accounting for up to 30 seconds (so a daemon that starts later is picked up), or until `stop`.
fn run_accounting_until(local_stop: &std::sync::atomic::AtomicBool, stop: &std::sync::atomic::AtomicBool, started: Instant, tx: &SyncSender<NetEvent>) {
    let mut tracker = Tracker::new();
    let mut first = true;
    while !stop.load(std::sync::atomic::Ordering::Relaxed) && !local_stop.load(std::sync::atomic::Ordering::Relaxed) && started.elapsed() < Duration::from_secs(30) {
        if let Ok(socks) = sockdiag::dump() {
            for ev in tracker.events(socks, first) {
                if tx.try_send(ev).is_err() {
                    DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            first = false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sock(inode: u64, sent: u64, received: u64) -> sockdiag::DiagSock {
        sockdiag::DiagSock { local: "10.0.0.2:50000".parse().unwrap(), remote: "93.184.216.34:443".parse().unwrap(), inode, sent, received }
    }

    #[test]
    fn a_program_named_by_the_daemon_is_remembered() {
        note_program(&serde_json::json!({ "pid": 4_000_000_001u32, "path": "/usr/lib/systemd/systemd-resolved" }));
        assert_eq!(cached_path(4_000_000_001).as_deref(), Some("/usr/lib/systemd/systemd-resolved"));
        note_program(&serde_json::json!({ "pid": "x" }));
    }

    #[test]
    fn only_new_bytes_become_events_and_the_first_poll_is_a_baseline() {
        let mut t = Tracker::new();
        assert!(t.events(vec![sock(1, 5000, 9000)], true).is_empty(), "history from before start is not traffic");
        let ev = t.events(vec![sock(1, 5100, 9000)], false);
        assert_eq!(ev.len(), 1);
        assert!(matches!(&ev[0], NetEvent::Data { bytes: 100, send: true, udp: false, .. }));
        // A socket that appears after start counts from zero, in both directions.
        let ev = t.events(vec![sock(1, 5100, 9000), sock(2, 10, 20)], false);
        assert_eq!(ev.len(), 2);
        assert!(matches!(&ev[1], NetEvent::Data { bytes: 20, send: false, src: (_, 443), .. }));
    }
}
