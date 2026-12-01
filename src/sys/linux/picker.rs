//! "Block an app by clicking it". Wayland doesn't let an application see other windows, so RustWarden's GNOME Shell
//! extension (`assets/linux/gnome-extension`) does the picking and answers with the process clicked.

#[derive(Clone, Debug, PartialEq)]
pub struct Pick {
    pub pid: u32,
    /// Full path of its exe.
    pub path: String,
}

/// Shown when GNOME still runs the extension from before an update: it only loads the new one at the next sign-in.
const LOG_OUT: &str = "Log out and back in once, so that GNOME loads RustWarden's updated extension. Then try again.";

/// Whether the picker can be offered: only the extension can see other windows.
pub fn available() -> bool {
    super::popups::placed_by_shell()
}

/// The process id in `gdbus`'s answer, "(uint32 1234,)".
fn picked_pid(reply: &str) -> Option<u32> {
    reply.trim().strip_prefix("(uint32 ")?.strip_suffix(",)")?.parse().ok()
}

fn failure(error: &str) -> String {
    if ["UnknownMethod", "UnknownObject", "UnknownInterface"].iter().any(|e| error.contains(e)) {
        LOG_OUT.into()
    } else {
        "RustWarden's GNOME extension didn't answer. Check that it is switched on.".into()
    }
}

fn run() -> Result<Option<Pick>, String> {
    // Longer than the extension waits for a click, so it is the one to give up.
    let out = std::process::Command::new("gdbus")
        .args(["call", "--session", "--timeout", "90", "--dest", super::popups::BUS_NAME, "--object-path", super::popups::OBJECT_PATH, "--method", "org.rustwarden.Popups.PickWindow"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("Couldn't ask GNOME to pick a window ({e})"))?;
    if !out.status.success() {
        return Err(failure(&String::from_utf8_lossy(&out.stderr)));
    }
    match picked_pid(&String::from_utf8_lossy(&out.stdout)) {
        Some(0) => Ok(None),
        Some(pid) => super::apps::pid_path(pid).map(|path| Some(Pick { pid, path })).ok_or_else(|| "Couldn't tell which program that window belongs to.".into()),
        None => Err(failure("")),
    }
}

/// Runs the picker on its own thread and calls `on_done` with the program clicked (`None` if cancelled).
pub fn start(on_done: impl FnOnce(Result<Option<Pick>, String>) + Send + 'static) {
    std::thread::spawn(move || on_done(run()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_is_read_and_an_old_extension_asks_for_a_new_sign_in() {
        assert_eq!(picked_pid("(uint32 4321,)\n"), Some(4321));
        assert_eq!(picked_pid("(uint32 0,)"), Some(0));
        assert_eq!(picked_pid("()"), None);
        assert_eq!(failure("Error: GDBus.Error:org.freedesktop.DBus.Error.UnknownMethod: No such interface"), LOG_OUT);
        assert!(failure("Error: GDBus.Error:org.freedesktop.DBus.Error.ServiceUnknown: gone").contains("didn't answer"));
        // The extension offers what is asked for here.
        let extension = include_str!("../../../assets/linux/gnome-extension/rustwarden-popups@rustwarden.github.io/extension.js");
        for part in [super::super::popups::BUS_NAME, super::super::popups::OBJECT_PATH, "<method name=\"PickWindow\">"] {
            assert!(extension.contains(part), "{part}");
        }
    }
}
