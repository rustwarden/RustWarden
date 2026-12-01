//! Linux base helpers for `sys` (the counterpart of `win_base.rs`).

use std::path::PathBuf;
use std::sync::Mutex;

/// A system tool by its bare name (Linux resolves it through PATH; privileged code should use [`tool_path`]).
pub fn tool(name: &str) -> std::process::Command {
    // Callers name the Windows program ("curl.exe"); here it is the same tool without the ending.
    std::process::Command::new(name.strip_suffix(".exe").unwrap_or(name))
}

/// The window never restarts itself as root: the daemon does the privileged work, so nothing offers it.
pub const CAN_ELEVATE: bool = false;

/// Why the firewall can't be changed.
pub const FIREWALL_UNAVAILABLE: &str = "The firewall needs RustWarden's service to be running, and an administrator account.";

/// Whether this process runs as root.
pub fn is_elevated() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Nothing to do: Windows-only mitigation.
pub fn redirection_guard() {}

/// Opens a URL in the default browser (through the desktop's `xdg-open`).
pub fn open_url(url: &str) {
    if url.starts_with("https://") || url.starts_with("http://") {
        let _ = std::process::Command::new("xdg-open").arg(url).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
    }
}

pub fn restart_elevated() -> Result<(), String> {
    Err("Restarting with administrator rights isn't supported on Linux yet".into())
}

/// What to do before the process stops because it was told to.
static ON_STOP: Mutex<Option<Box<dyn Fn() + Send>>> = Mutex::new(None);

/// Sets what [`watch_stop_signals`] does before exiting, replacing what was set before.
pub fn on_stop(cleanup: impl Fn() + Send + 'static) {
    *ON_STOP.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(cleanup));
}

fn run_stop_cleanup() {
    if let Some(cleanup) = ON_STOP.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        cleanup();
    }
}

/// Leaves the stop signals (log out, shut down, Ctrl-C) to a thread that runs the [`on_stop`] work and exits. Call
/// before starting other threads: they inherit the blocked signals.
pub fn watch_stop_signals() {
    // SAFETY: the set is initialised by sigemptyset before use, and outlives each call that reads it.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaddset(&mut set, signal);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    let _ = std::thread::Builder::new().name("stop".into()).spawn(move || {
        let mut got = 0;
        // SAFETY: `set` and `got` are valid for the call.
        unsafe { libc::sigwait(&set, &mut got) };
        run_stop_cleanup();
        // Not `exit`: the graphics libraries' exit handlers crash when run while the window's threads still draw.
        // SAFETY: ends the process at once; everything worth keeping is already written.
        unsafe { libc::_exit(0) };
    });
}

/// The program to become once the window has closed, when a restart was asked for.
static RESTART: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Asks for a restart, which [`finish_restart`] carries out after the window closes. A copy started alongside would
/// be killed with this process when it runs as a systemd unit.
pub fn restart_app() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if !exe.exists() {
        return Err("Couldn't restart: the program file has been moved or replaced".into());
    }
    *RESTART.lock().unwrap_or_else(|e| e.into_inner()) = Some(exe);
    Ok(())
}

fn take_restart() -> Option<PathBuf> {
    RESTART.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Replaces this process with a fresh copy of the program if a restart was asked for. Call last.
pub fn finish_restart() {
    if let Some(exe) = take_restart() {
        // `exec` only returns when it failed.
        let error = std::os::unix::process::CommandExt::exec(std::process::Command::new(exe).arg("--elevated"));
        eprintln!("Couldn't restart: {error}");
    }
}

/// Started by the daemon hand-off (`--elevated`).
pub fn from_service() -> bool {
    std::env::args().any(|a| a == "--elevated")
}

/// Started by the login entry with "hide the window".
pub fn hidden_start() -> bool {
    std::env::args().any(|a| a == "--hidden")
}

/// No message box on Linux yet: the text goes to stderr.
pub fn message(title: &str, text: &str) {
    eprintln!("{title}: {text}");
    // A notification, which stays readable after this process has gone.
    if !cfg!(test) {
        let _ = std::process::Command::new("notify-send").args(["--app-name=RustWarden", "--icon=rustwarden", title, text]).stdin(std::process::Stdio::null()).status();
    }
}

pub fn runas_self(_skip_running_check: bool) -> Result<(), String> {
    Err("Restarting with administrator rights isn't supported on Linux yet".into())
}

/// COM is Windows-only.
pub fn com_init() {}

/// Region of the user's locale ("GB" for `en_GB.UTF-8`), used to place "home" on the map.
pub fn home_region() -> Option<[u8; 2]> {
    let loc = ["LC_ALL", "LC_MESSAGES", "LANG"].iter().find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))?;
    let region = loc.split('.').next()?.split('_').nth(1)?;
    crate::countries::parse_a2(region)
}

/// Asks which `*.ext` file to open. Waits for the answer.
pub fn open_dialog(title: &str, kind: &str, ext: &str) -> Option<PathBuf> {
    super::filedialog::open(title, &[(kind, &format!("*.{ext}"))])
}

/// Asks where to save. Waits for the answer.
pub fn save_dialog(title: &str, default_name: &str, kind: &str, ext: &str) -> Option<PathBuf> {
    super::filedialog::save(title, default_name, kind, ext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopping_runs_the_latest_cleanup() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static RAN: AtomicU32 = AtomicU32::new(0);
        on_stop(|| _ = RAN.fetch_add(1, Ordering::SeqCst));
        on_stop(|| _ = RAN.fetch_add(10, Ordering::SeqCst));
        run_stop_cleanup();
        assert_eq!(RAN.load(Ordering::SeqCst), 10);
        *ON_STOP.lock().unwrap() = None;
    }

    #[test]
    fn a_restart_waits_for_the_window_to_close() {
        assert!(take_restart().is_none());
        restart_app().unwrap();
        assert_eq!(take_restart(), Some(std::env::current_exe().unwrap()));
        assert!(take_restart().is_none(), "carried out once");
    }
}
