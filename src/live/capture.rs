//! Packet capture of one connection to a .pcap file. On Windows (Driver mode) a sniff-only WinDivert handle copies
//! the connection's packets; on Linux the daemon does. Traffic is never held back; packets are written as they arrive
//! and the capture ends at the size or time limit, or when stopped. Captures live in RustWarden's data folder.

use super::store::{Shared, lock};
use crate::data::LiveConn;
use crate::pcap::{self, CaptureStatus};
#[cfg(windows)]
use crate::sys::windivert::{self as wd, Address, Lib};
use std::io::BufWriter;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

struct Session {
    /// Ends the capture; its thread then finishes.
    stop: Box<dyn Fn() + Send>,
    thread: std::thread::JoinHandle<()>,
    packets: Arc<AtomicU64>,
    bytes: Arc<AtomicU64>,
    path: String,
    what: String,
}

#[derive(Default)]
pub struct Capture {
    session: Mutex<Option<Session>>,
}

fn dir() -> std::path::PathBuf {
    crate::settings::data_dir().join("captures")
}

impl Capture {
    pub fn status(&self) -> Option<CaptureStatus> {
        // A capture that hit its limit stays listed, marked finished, until it is stopped or another starts.
        lock(&self.session).as_ref().map(|s| CaptureStatus {
            path: s.path.clone(),
            packets: s.packets.load(Ordering::Relaxed),
            bytes: s.bytes.load(Ordering::Relaxed),
            what: if s.thread.is_finished() { format!("{} (finished)", s.what) } else { s.what.clone() },
        })
    }

    pub fn stop(&self) {
        if let Some(s) = lock(&self.session).take() {
            (s.stop)();
            let _ = s.thread.join();
        }
    }

    /// Starts capturing `conn`; returns the file being written.
    #[cfg(windows)]
    pub fn start(&self, shared: &Shared, conn: &LiveConn) -> Result<String, String> {
        if !shared.elevated {
            return Err("Capturing needs administrator rights. Use \"Restart as administrator\".".into());
        }
        if shared.settings().app_mode != crate::settings::AppMode::Driver {
            return Err("Capturing needs Driver mode.".into());
        }
        if crate::driver::state() != crate::driver::DriverState::Ready {
            return Err("The driver isn't installed. Install it in Settings.".into());
        }
        self.stop();
        std::fs::create_dir_all(dir()).map_err(|e| format!("Can't create the captures folder: {e}"))?;
        let name: String = conn.app.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        let path = dir().join(format!("{name}-{}.pcap", crate::clock::now_unix()));
        let file = std::fs::File::create(&path).map_err(|e| format!("Can't create the capture file: {e}"))?;
        let mut writer = pcap::Writer::new(BufWriter::new(file)).map_err(|e| format!("Can't write the capture file: {e}"))?;
        let lib = Lib::load(&crate::driver::dir().join("WinDivert.dll"))?;
        let handle = Arc::new(lib.open(&pcap::tcp_filter(conn.local, conn.remote), wd::LAYER_NETWORK, 0, wd::FLAG_SNIFF | wd::FLAG_RECV_ONLY)?);
        let (packets, bytes) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let (h, p, b) = (handle.clone(), packets.clone(), bytes.clone());
        let thread = std::thread::Builder::new()
            .name("driver-capture".into())
            .spawn(move || {
                let (mut buf, mut addr) = (vec![0u8; wd::MAX_PACKET], Address::zeroed());
                let began = crate::clock::now_unix();
                while let Ok(len) = h.recv(&mut buf, &mut addr) {
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                    if writer.packet(now.as_secs() as u32, now.subsec_micros(), &buf[..len]).is_err() {
                        break;
                    }
                    p.fetch_add(1, Ordering::Relaxed);
                    if b.fetch_add(len as u64, Ordering::Relaxed) + len as u64 >= pcap::MAX_BYTES || crate::clock::now_unix() - began >= pcap::MAX_SECS {
                        break;
                    }
                }
                let _ = writer.flush();
                h.shutdown();
            })
            .map_err(|e| e.to_string())?;
        let shown = path.to_string_lossy().into_owned();
        *lock(&self.session) = Some(Session { stop: Box::new(move || handle.shutdown()), thread, packets, bytes, path: shown.clone(), what: format!("{} to {}", conn.app, conn.remote) });
        Ok(shown)
    }

    /// Starts capturing `conn` through the daemon; returns the file being written.
    #[cfg(not(windows))]
    pub fn start(&self, _shared: &Shared, conn: &LiveConn) -> Result<String, String> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;
        self.stop();
        let mut stream = UnixStream::connect(crate::daemon::CLIENT_SOCKET).map_err(|_| crate::sys::FIREWALL_UNAVAILABLE.to_owned())?;
        let request = serde_json::json!({ "id": 1, "method": "capture", "params": { "local": conn.local, "remote": conn.remote } });
        stream.write_all(format!("{request}\n").as_bytes()).map_err(|e| format!("Can't ask for the capture: {e}"))?;
        let closer = stream.try_clone().map_err(|e| e.to_string())?;
        let mut from = BufReader::new(stream);
        let mut line = String::new();
        from.read_line(&mut line).map_err(|e| format!("Can't start the capture: {e}"))?;
        let reply: serde_json::Value = serde_json::from_str(&line).map_err(|_| "RustWarden's service didn't answer".to_owned())?;
        if reply["ok"].as_bool() != Some(true) {
            return Err(reply["error"].as_str().unwrap_or("The capture couldn't start").to_owned());
        }
        std::fs::create_dir_all(dir()).map_err(|e| format!("Can't create the captures folder: {e}"))?;
        let name: String = conn.app.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        let path = dir().join(format!("{name}-{}.pcap", crate::clock::now_unix()));
        let file = std::fs::File::create(&path).map_err(|e| format!("Can't create the capture file: {e}"))?;
        let mut writer = pcap::Writer::new(BufWriter::new(file)).map_err(|e| format!("Can't write the capture file: {e}"))?;
        let (packets, bytes) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let (p, b) = (packets.clone(), bytes.clone());
        let ender = closer.try_clone().map_err(|e| e.to_string())?;
        // The time limit must also end a capture that sees no more traffic.
        let timer = closer.try_clone().map_err(|e| e.to_string())?;
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(pcap::MAX_SECS as u64));
            let _ = timer.shutdown(Shutdown::Both);
        });
        let thread = std::thread::Builder::new()
            .name("capture".into())
            .spawn(move || {
                while let Some((secs, micros, packet)) = crate::sys::capture::read_record(&mut from) {
                    if writer.packet(secs, micros, &packet).is_err() {
                        break;
                    }
                    p.fetch_add(1, Ordering::Relaxed);
                    if b.fetch_add(packet.len() as u64, Ordering::Relaxed) + packet.len() as u64 >= pcap::MAX_BYTES {
                        break;
                    }
                }
                let _ = writer.flush();
                let _ = ender.shutdown(Shutdown::Both);
            })
            .map_err(|e| e.to_string())?;
        let shown = path.to_string_lossy().into_owned();
        let stop = Box::new(move || _ = closer.shutdown(Shutdown::Both));
        *lock(&self.session) = Some(Session { stop, thread, packets, bytes, path: shown.clone(), what: format!("{} to {}", conn.app, conn.remote) });
        Ok(shown)
    }
}
