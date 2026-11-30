//! Starting with the system and the single-instance guard. Windows uses a service and a scheduled task;
//! Linux will use a systemd unit for the daemon and an XDG autostart entry for the window.

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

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

pub fn watch_show(_ctx: egui::Context) {}

pub fn signal_show() -> bool {
    false
}

/// Whether this process may carry on as the one window (always, until the single-instance lock exists).
pub fn claim_instance(_patient: bool) -> bool {
    true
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

pub fn startup_enabled() -> bool {
    false
}

pub fn startup_hidden() -> bool {
    false
}

pub fn set_startup(_on: bool, _hidden: bool) -> Result<(), String> {
    Err(NOT_YET.into())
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
