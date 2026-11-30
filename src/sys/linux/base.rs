//! Linux base helpers for `sys` (the counterpart of `win_base.rs`).

use std::path::PathBuf;

/// A system tool by its bare name (Linux resolves it through PATH; privileged code should use [`tool_path`]).
pub fn tool(name: &str) -> std::process::Command {
    std::process::Command::new(name)
}

/// Whether this process runs as root.
/// The window never restarts itself as root: the daemon does the privileged work, so nothing offers it.
pub const CAN_ELEVATE: bool = false;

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

/// Starts a fresh copy of this program.
pub fn restart_app() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    std::process::Command::new(exe).arg("--elevated").spawn().map(|_| ()).map_err(|e| format!("Couldn't restart: {e}"))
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

pub fn open_dialog(_title: &str, _kind: &str, _ext: &str) -> Option<PathBuf> {
    None
}

pub fn save_dialog(_title: &str, _default_name: &str, _kind: &str, _ext: &str) -> Option<PathBuf> {
    None
}
