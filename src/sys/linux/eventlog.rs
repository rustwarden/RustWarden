//! System log entries. Written to stderr for now; journald comes with the daemon.

pub fn write(important: bool, message: &str) {
    if important {
        eprintln!("rustwarden: {message}");
    }
}
