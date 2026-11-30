//! Linux base helpers for `sys` (the counterpart of `win_base.rs`).

use std::path::PathBuf;
use std::sync::Mutex;

/// A system tool by its bare name (Linux resolves it through PATH; privileged code should use [`tool_path`]).
pub fn tool(name: &str) -> std::process::Command {
    std::process::Command::new(name)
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
    fn a_restart_waits_for_the_window_to_close() {
        assert!(take_restart().is_none());
        restart_app().unwrap();
        assert_eq!(take_restart(), Some(std::env::current_exe().unwrap()));
        assert!(take_restart().is_none(), "carried out once");
    }
}
