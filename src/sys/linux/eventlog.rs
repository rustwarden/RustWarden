//! Writes alerts to the system journal, over its own datagram socket. `journalctl -t RustWarden` shows them.

const JOURNAL: &str = "/run/systemd/journal/socket";

/// One entry in the journal's native format: a `NAME=value` line per field, so a value can't hold a line break.
fn entry(important: bool, message: &str) -> String {
    // Syslog priorities: 4 is a warning, 6 information.
    let priority = if important { 4 } else { 6 };
    format!("PRIORITY={priority}\nSYSLOG_IDENTIFIER=RustWarden\nMESSAGE={}\n", message.replace(['\n', '\r'], " "))
}

pub fn write(important: bool, message: &str) {
    // Tests raise alerts too, and have no business in the real journal.
    if cfg!(test) {
        return;
    }
    // A system without a journal has nowhere to put it.
    if let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() {
        let _ = socket.send_to(entry(important, message).as_bytes(), JOURNAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_cannot_add_journal_fields() {
        assert_eq!(entry(true, "a\nPRIORITY=0"), "PRIORITY=4\nSYSLOG_IDENTIFIER=RustWarden\nMESSAGE=a PRIORITY=0\n");
        assert!(entry(false, "x").starts_with("PRIORITY=6\n"));
    }
}
