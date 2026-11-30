//! Blocked-connection events. Windows reads Filtering Platform events; Linux hears of them from the daemon.

use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::Duration;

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

/// A refused connection from one line of the daemon's event stream.
fn blocked(line: &str) -> Option<Blocked> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let d = (v["event"] == "blocked").then(|| &v["data"])?;
    Some(Blocked { app: d["app"].as_str()?.to_owned(), remote: d["remote"].as_str()?.parse().ok()?, proto: u8::try_from(d["proto"].as_u64()?).ok()? })
}

/// Follows the daemon's stream until `stop`, the connection ends or nobody listens any more.
fn follow(socket: &std::path::Path, stop: &AtomicBool, tx: &SyncSender<Blocked>) -> bool {
    let Ok(mut stream) = UnixStream::connect(socket) else { return true };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    if stream.write_all(b"{\"id\":1,\"method\":\"subscribe\"}\n").is_err() {
        return true;
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    while !stop.load(Ordering::Relaxed) {
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                // A full queue drops the event: the program will try again.
                if let Some(b) = blocked(&line)
                    && matches!(tx.try_send(b), Err(TrySendError::Disconnected(_)))
                {
                    return false;
                }
                line.clear();
            }
            // What was read of a line so far is kept for the next round.
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
    true
}

pub struct Subscription {
    stop: Arc<AtomicBool>,
}

impl Subscription {
    /// Sends every refused connection to `tx`, reconnecting whenever the daemon comes back.
    pub fn start(tx: SyncSender<Blocked>) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        std::thread::Builder::new()
            .name("blocked-events".into())
            .spawn(move || {
                while !flag.load(Ordering::Relaxed) && follow(std::path::Path::new(crate::daemon::CLIENT_SOCKET), &flag, &tx) {
                    std::thread::sleep(Duration::from_secs(1));
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Subscription { stop })
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Windows NT device paths do not exist on Linux; paths pass through.
pub fn dos_path(nt: &str) -> Option<String> {
    Some(nt.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_refused_connections_are_taken_from_the_stream() {
        let line = r#"{"event":"blocked","data":{"app":"/usr/bin/x","remote":"1.2.3.4","proto":6}}"#;
        assert_eq!(blocked(line), Some(Blocked { app: "/usr/bin/x".into(), remote: "1.2.3.4".parse().unwrap(), proto: 6 }));
        assert_eq!(blocked(r#"{"event":"net","data":{}}"#), None);
        assert_eq!(blocked("{"), None);
    }
}
