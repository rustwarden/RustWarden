//! Whether the desktop will place popup windows. Wayland doesn't let an application do it, so RustWarden's GNOME Shell
//! extension (`assets/linux/gnome-extension`) does, and says it is there by owning a name on the session bus.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(super) const BUS_NAME: &str = "org.rustwarden.Popups";
pub(super) const OBJECT_PATH: &str = "/org/rustwarden/Popups";

/// `gdbus`'s answer to `NameHasOwner`.
fn owned(reply: &str) -> bool {
    reply.trim() == "(true,)"
}

/// Whether the extension is running now.
pub fn active() -> bool {
    let out = std::process::Command::new("gdbus")
        .args(["call", "--session", "--timeout", "2", "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus", "--method", "org.freedesktop.DBus.NameHasOwner", BUS_NAME])
        .stdin(std::process::Stdio::null())
        .output();
    out.is_ok_and(|o| owned(&String::from_utf8_lossy(&o.stdout)))
}

/// Whether the extension GNOME is running is this version's: an updated one is loaded only at the next sign-in.
pub fn up_to_date() -> bool {
    let out = std::process::Command::new("gdbus").args(["introspect", "--session", "--dest", BUS_NAME, "--object-path", OBJECT_PATH]).stdin(std::process::Stdio::null()).output();
    out.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("PickWindow"))
}

/// Whether popups may be windows of their own. Looked up in the background (the first answer is "no"), since the window
/// asks every frame. Tests never ask.
pub fn placed_by_shell() -> bool {
    static PLACED: AtomicBool = AtomicBool::new(false);
    static WATCH: std::sync::Once = std::sync::Once::new();
    if cfg!(test) {
        return false;
    }
    WATCH.call_once(|| {
        let _ = std::thread::Builder::new().name("popup-placer".into()).spawn(|| {
            loop {
                PLACED.store(active(), Ordering::Relaxed);
                std::thread::sleep(Duration::from_secs(3));
            }
        });
    });
    PLACED.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_yes_counts() {
        assert!(owned("(true,)\n"));
        assert!(!owned("(false,)\n") && !owned(""));
    }
}
