//! Packet capture of one TCP connection, which the Windows build does with its driver. nftables copies the connection's
//! packets to a log group of their own; the daemon streams them to the window, which writes the file. Nothing is held
//! back. A record on the stream is a pcap record: seconds, microseconds, the length twice (little-endian), the packet.

use super::names::Log;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

/// The log group captures use.
const GROUP: u16 = 4244;

/// The chains that copy both directions of one connection, replacing any earlier capture's.
fn nft_script(table: &str, local: SocketAddr, remote: SocketAddr) -> String {
    let family = if local.is_ipv4() { "ip" } else { "ip6" };
    let end = |side: &str, a: SocketAddr| format!("{family} {side}addr {} tcp {side}port {}", a.ip(), a.port());
    [("capture_out", "output", local, remote), ("capture_in", "input", remote, local)]
        .iter()
        .map(|(chain, hook, from, to)| {
            format!(
                "table {table} {{\n  chain {chain} {{\n    type filter hook {hook} priority -6; policy accept;\n  }}\n}}\nflush chain {table} {chain}\nadd rule {table} {chain} {} {} log group {GROUP}\n",
                end("s", *from),
                end("d", *to)
            )
        })
        .collect()
}

/// Empties the capture chains.
fn stop_script(table: &str) -> String {
    ["capture_out", "capture_in"].iter().map(|chain| format!("table {table} {{\n  chain {chain} {{ }}\n}}\nflush chain {table} {chain}\n")).collect()
}

fn write_record(out: &mut impl Write, secs: u32, micros: u32, packet: &[u8]) -> std::io::Result<()> {
    let length = packet.len() as u32;
    for v in [secs, micros, length, length] {
        out.write_all(&v.to_le_bytes())?;
    }
    out.write_all(packet)
}

/// The next record from the stream: (seconds, microseconds, packet). `None` once it ends.
pub fn read_record(from: &mut impl Read) -> Option<(u32, u32, Vec<u8>)> {
    let mut head = [0u8; 16];
    from.read_exact(&mut head).ok()?;
    let word = |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    let length = usize::try_from(word(8)).ok().filter(|l| *l <= 0x40000)?;
    let mut packet = vec![0; length];
    from.read_exact(&mut packet).ok()?;
    Some((word(0), word(4), packet))
}

/// Whether the window has closed its end (it never sends anything more).
fn gone(stream: &UnixStream) -> bool {
    let mut byte = [0u8; 1];
    // SAFETY: a non-blocking peek into a one-byte buffer on an open descriptor.
    let n = unsafe { libc::recv(std::os::fd::AsRawFd::as_raw_fd(stream), byte.as_mut_ptr().cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
    n == 0
}

/// The daemon's side: sends the packets of one connection down `stream` until the window closes it. One at a time.
/// `ready` is told whether the capture could start, before any record is sent.
pub fn serve(stream: &mut UnixStream, local: SocketAddr, remote: SocketAddr, ready: impl FnOnce(&mut UnixStream, Result<(), String>)) {
    static BUSY: Mutex<()> = Mutex::new(());
    let Ok(_one) = BUSY.try_lock() else {
        return ready(stream, Err("Another capture is already running".into()));
    };
    let table = super::conntrack::TABLE;
    let started = if local.is_ipv4() == remote.is_ipv4() {
        Log::bind(GROUP).and_then(|log| super::conntrack::nft(&nft_script(table, local, remote)).map(|()| log))
    } else {
        Err("The two ends are different kinds of address".into())
    };
    let log = match started {
        Ok(log) => {
            ready(stream, Ok(()));
            log
        }
        Err(e) => return ready(stream, Err(e)),
    };
    let _ = log.run_while(|packet| {
        let Some(packet) = packet else { return !gone(stream) };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        write_record(stream, now.as_secs() as u32, now.subsec_micros(), packet).is_ok()
    });
    let _ = super::conntrack::nft(&stop_script(table));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_directions_of_the_one_connection_are_copied() {
        let s = nft_script("inet t", "10.0.0.2:50000".parse().unwrap(), "1.2.3.4:443".parse().unwrap());
        assert!(s.contains("add rule inet t capture_out ip saddr 10.0.0.2 tcp sport 50000 ip daddr 1.2.3.4 tcp dport 443 log group 4244"));
        assert!(s.contains("add rule inet t capture_in ip saddr 1.2.3.4 tcp sport 443 ip daddr 10.0.0.2 tcp dport 50000 log group 4244"));
        assert!(!s.contains("drop") && !stop_script("inet t").contains("add rule"));
        assert!(nft_script("t", "[::1]:1".parse().unwrap(), "[::2]:2".parse().unwrap()).contains("ip6 saddr ::1"));
    }

    #[test]
    fn records_survive_the_stream() {
        let mut buf = Vec::new();
        write_record(&mut buf, 5, 6, b"abc").unwrap();
        let mut from = &buf[..];
        assert_eq!(read_record(&mut from), Some((5, 6, b"abc".to_vec())));
        assert_eq!(read_record(&mut from), None);
        assert_eq!(read_record(&mut &buf[..17]), None, "cut short");
    }
}
