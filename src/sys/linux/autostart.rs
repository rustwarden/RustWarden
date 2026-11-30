//! Starting with the system and the single-instance guard. Windows uses a service and a scheduled task; Linux starts
//! the window from an XDG autostart entry (the `.deb` installs the daemon's systemd unit).

use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

const NOT_YET: &str = "Installing the background service isn't supported on Linux yet (the .deb package will do it)";

pub static MOVED_TO: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);
pub static SHOW: AtomicBool = AtomicBool::new(false);
pub const STOP_ASK_MS: u32 = 300_000;
pub static STOP_ASK: AtomicBool = AtomicBool::new(false);

pub fn service_installed() -> bool {
    false
}

pub fn install_service(_desktop: bool, _start_menu: bool) -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn uninstall_service() -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn install_elevated() -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn uninstall_elevated() -> Result<(), String> {
    Err(NOT_YET.into())
}

/// This user's runtime folder (emptied at logout), or the data folder where there is none.
fn runtime_dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(crate::settings::data_dir)
}

/// Where a later start asks the running window to come forward.
fn show_socket() -> PathBuf {
    runtime_dir().join("rustwarden-show.sock")
}

fn listen_for_show(path: &Path, on_show: impl Fn() + Send + 'static) {
    // Only the holder of the instance lock listens, so a socket already there was left by one that has gone.
    let _ = std::fs::remove_file(path);
    let Ok(listener) = UnixListener::bind(path) else { return };
    let _ = std::thread::Builder::new().name("show-requests".into()).spawn(move || listener.incoming().flatten().for_each(|_| on_show()));
}

/// Running window: lets a later launch bring it back from the tray.
pub fn watch_show(ctx: egui::Context) {
    listen_for_show(&show_socket(), move || {
        SHOW.store(true, Ordering::SeqCst);
        ctx.request_repaint();
    });
}

/// True if a RustWarden window is already running and was asked to show itself.
pub fn signal_show() -> bool {
    UnixStream::connect(show_socket()).is_ok()
}

/// An exclusive lock on `path`, held for as long as the file stays open.
fn lock(path: &Path) -> std::io::Result<Option<File>> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(path)?;
    // SAFETY: flock on a descriptor that is open for the whole call.
    let held = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    Ok(held.then_some(file))
}

/// Claims the one-window-per-session lock (held until the process exits or restarts). `patient` waits up to 10 s for
/// a predecessor that is still closing. If it stays taken, the running window is asked to come forward and this
/// returns false.
pub fn claim_instance(patient: bool) -> bool {
    static HELD: Mutex<Option<File>> = Mutex::new(None);
    let path = runtime_dir().join("rustwarden.lock");
    for _ in 0..if patient { 100 } else { 1 } {
        match lock(&path) {
            Ok(Some(file)) => {
                *HELD.lock().unwrap_or_else(|e| e.into_inner()) = Some(file);
                return true;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            // A folder that can't be written must not stop the program.
            Err(_) => return true,
        }
    }
    signal_show();
    false
}

pub fn ensure_service_running() {}

pub fn prepare_debug() -> Option<String> {
    None
}

pub fn run_service(_hidden: bool) -> bool {
    false
}

pub fn stop_start_service() -> bool {
    false
}

pub fn refresh_stale_service() -> bool {
    false
}

/// `$XDG_CONFIG_HOME/autostart/rustwarden.desktop`.
fn login_entry() -> PathBuf {
    crate::settings::config_dir().with_file_name("autostart").join("rustwarden.desktop")
}

/// A program path quoted for a desktop file's `Exec`: quoted, with the characters special inside quotes escaped, and
/// `%` doubled (it starts a field code).
fn quoted(path: &str) -> String {
    let mut out = String::from("\"");
    for c in path.chars() {
        match c {
            // Escaped for the quoting rule, and that backslash again for the file's string rule.
            '"' | '`' | '$' => out.extend(['\\', '\\', c]),
            '\\' => out.push_str("\\\\\\\\"),
            '%' => out.push_str("%%"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn entry_text(exe: &str, hidden: bool) -> String {
    let flag = if hidden { " --hidden" } else { "" };
    format!("[Desktop Entry]\nType=Application\nName=RustWarden\nIcon=rustwarden\nExec={}{flag}\nTerminal=false\n", quoted(exe))
}

/// Whether an entry is on, and whether it starts hidden. Desktops switch one off with `Hidden=true`.
fn read_entry(text: &str) -> (bool, bool) {
    let on = !text.lines().any(|l| l == "Hidden=true" || l == "X-GNOME-Autostart-enabled=false");
    (on, on && text.lines().any(|l| l.starts_with("Exec=") && l.ends_with(" --hidden")))
}

fn entry_state() -> (bool, bool) {
    std::fs::read_to_string(login_entry()).map_or((false, false), |t| read_entry(&t))
}

pub fn startup_enabled() -> bool {
    entry_state().0
}

/// The login entry starts the window hidden (it carries `--hidden`).
pub fn startup_hidden() -> bool {
    entry_state().1
}

fn write_entry(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    File::create(path)?.write_all(text.as_bytes())
}

pub fn set_startup(on: bool, hidden: bool) -> Result<(), String> {
    let path = login_entry();
    let done = if on {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe = exe.to_str().ok_or("The program's path isn't readable text")?;
        write_entry(&path, &entry_text(exe, hidden))
    } else {
        std::fs::remove_file(&path).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) })
    };
    done.map_err(|e| format!("Couldn't change the startup entry: {e}"))
}

pub fn remove_legacy_service() -> bool {
    false
}

pub fn adopt_legacy_entries(_exe: &Path) {}

pub fn answer_stop(_allow: bool) {}

pub fn authorize_stop() {}

pub fn watch_stop_ask(_ctx: egui::Context) {}

pub fn run_dispatcher() -> Result<(), String> {
    Err(NOT_YET.into())
}

/// The installed program, when a service points at it.
pub fn installed_exe() -> Option<std::path::PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rw-start-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_login_entry_says_whether_it_is_on_and_hidden() {
        assert_eq!(read_entry(&entry_text("/usr/bin/rustwarden", false)), (true, false));
        assert_eq!(read_entry(&entry_text("/usr/bin/rustwarden", true)), (true, true));
        assert_eq!(read_entry(&(entry_text("/usr/bin/rustwarden", true) + "Hidden=true\n")), (false, false));
        assert_eq!(quoted("/opt/my apps/rw"), "\"/opt/my apps/rw\"");
        assert_eq!(quoted("/a$b%c"), "\"/a\\\\$b%%c\"");
    }

    #[test]
    fn only_one_holder_gets_the_lock() {
        let path = temp("lock").join("rustwarden.lock");
        let first = lock(&path).unwrap();
        assert!(first.is_some());
        assert!(lock(&path).unwrap().is_none());
        drop(first);
        assert!(lock(&path).unwrap().is_some());
    }

    #[test]
    fn a_later_start_reaches_the_running_one() {
        let path = temp("show").join("show.sock");
        std::fs::write(&path, "left behind").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        listen_for_show(&path, move || _ = tx.send(()));
        UnixStream::connect(&path).unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    }
}
