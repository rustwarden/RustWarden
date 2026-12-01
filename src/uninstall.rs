//! Settings > Other > Backup > Uninstall RustWarden: takes away what RustWarden put on this computer, then closes.
//! On Linux the package manager removes the package (after asking for an administrator's password), which stops the
//! service and lifts its blocking. On Windows RustWarden is one exe with nothing to uninstall it, so this removes its
//! rules, driver, service and startup entry itself and says which file to delete.

use crate::data::Backend;
use std::path::PathBuf;

/// The installed package's program.
#[cfg(not(windows))]
const PACKAGED: &str = "/usr/bin/rustwarden";

/// Whether this copy can remove itself: any Windows copy, and on Linux only the packaged one.
pub fn offered() -> bool {
    #[cfg(windows)]
    return true;
    #[cfg(not(windows))]
    std::env::current_exe().is_ok_and(|exe| exe == std::path::Path::new(PACKAGED))
}

/// The text of the confirmation.
pub fn warning(delete_data: bool) -> String {
    let what = if cfg!(windows) {
        "This removes RustWarden's firewall rules, bandwidth limits, driver, service and startup entry"
    } else {
        "This asks for an administrator's password, then removes the RustWarden package with its service, firewall rules, bandwidth limits, popup extension and startup entry"
    };
    let data = if delete_data {
        ", and deletes your settings, history, saved rules and downloads. Nothing can be brought back."
    } else {
        ". Your settings and history are kept, in case you install it again."
    };
    let rest = if cfg!(windows) { "RustWarden then closes and tells you which file to delete." } else { "RustWarden then closes." };
    let others = if cfg!(windows) { "Rules made by Windows, other programs or by hand" } else { "Rules made by other programs or by hand" };
    format!("{what}{data}\n\n{rest} {others} are not touched.")
}

/// Removes RustWarden. On success the caller shows the returned text and exits at once, so that nothing is saved again.
#[cfg(not(windows))]
pub fn run(_backend: &dyn Backend, delete_data: bool) -> Result<String, String> {
    if !offered() {
        return Err("This copy wasn't installed from the package, so there is nothing to uninstall.".into());
    }
    let mut command = std::process::Command::new("pkexec");
    command.arg(PACKAGED).arg("--uninstall");
    if delete_data {
        command.arg("--delete-data");
    }
    let out = command.stdin(std::process::Stdio::null()).output().map_err(|e| format!("Can't ask for permission to uninstall ({e})"))?;
    match out.status.code() {
        Some(0) => {}
        // pkexec: the password window was closed, or the password wasn't accepted.
        Some(126 | 127) => return Err("No permission was given, so nothing was removed.".into()),
        _ => return Err(String::from_utf8_lossy(&out.stderr).lines().rfind(|l| !l.trim().is_empty()).unwrap_or("The package couldn't be removed.").to_owned()),
    }
    // The user's own part, only once the package is gone, so that a refused password changes nothing.
    let _ = crate::sys::autostart::set_startup(false, false);
    crate::sys::setup::disable();
    if delete_data {
        delete(&user_folders());
    }
    Ok("RustWarden was uninstalled.".into())
}

/// `rustwarden --uninstall [--delete-data]`, run as root through pkexec.
#[cfg(not(windows))]
pub fn remove_package(delete_data: bool) -> Result<(), String> {
    if !crate::sys::is_elevated() {
        return Err("Uninstalling needs root.".into());
    }
    // Purging also deletes the service's saved rules.
    let action = if delete_data { "purge" } else { "remove" };
    let status = std::process::Command::new("/usr/bin/apt-get")
        .args([action, "--yes", "rustwarden"])
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdout(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("Can't run apt-get ({e})"))?;
    if status.success() { Ok(()) } else { Err("apt-get couldn't remove the package.".into()) }
}

#[cfg(windows)]
pub fn run(backend: &dyn Backend, delete_data: bool) -> Result<String, String> {
    if !crate::sys::is_elevated() {
        return Err("Uninstalling needs administrator rights: use Restart as administrator first.".into());
    }
    // The rules first: if they can't go, the program that can remove them stays.
    backend.restore_defaults().map_err(|e| format!("The firewall rules couldn't be removed, so nothing else was: {e}"))?;
    if crate::driver::state() != crate::driver::DriverState::Missing {
        backend.remove_driver().map_err(|e| format!("The driver couldn't be removed: {e}"))?;
    }
    crate::sys::autostart::set_startup(false, false).map_err(|e| format!("The startup entry couldn't be removed: {e}"))?;
    if crate::sys::autostart::service_installed() {
        crate::sys::autostart::uninstall_service().map_err(|e| format!("The service couldn't be removed: {e}"))?;
    }
    // Removing the service moves an installed exe out of Program Files.
    let moved = crate::sys::autostart::MOVED_TO.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let exe = moved.map_or_else(std::env::current_exe, Ok).map_err(|e| e.to_string())?;
    if delete_data {
        // The database is open until this process ends, so a second one deletes the folders just after.
        std::process::Command::new(&exe).arg("--finish-uninstall").spawn().map_err(|e| format!("Your data couldn't be deleted: {e}"))?;
    }
    Ok(format!("RustWarden was removed from this PC. It is one file: delete {} to finish.", exe.display()))
}

/// `RustWarden.exe --finish-uninstall`: deletes the data folders once the window that started this has closed.
#[cfg(windows)]
pub fn finish() -> i32 {
    let mut folders = user_folders();
    folders.push(crate::settings::admin_dir());
    for _ in 0..20 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if delete(&folders) {
            return 0;
        }
    }
    1
}

/// RustWarden's own folders in the user's profile.
fn user_folders() -> Vec<PathBuf> {
    vec![crate::settings::config_dir(), crate::settings::data_dir()]
}

/// Deletes the folders; true when none is left. Only folders named after RustWarden are ever deleted.
fn delete(folders: &[PathBuf]) -> bool {
    folders.iter().filter(|f| own(f)).fold(true, |all, f| {
        let _ = std::fs::remove_dir_all(f);
        !f.exists() && all
    })
}

/// A guard against deleting a whole profile folder when the environment doesn't say where RustWarden's is.
fn own(folder: &std::path::Path) -> bool {
    folder.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.eq_ignore_ascii_case("rustwarden"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_rustwardens_own_folders_are_deleted() {
        let root = std::env::temp_dir().join(format!("rw-uninstall-{}", std::process::id()));
        let (ours, other) = (root.join("rustwarden"), root.join("documents"));
        std::fs::create_dir_all(&ours).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        assert!(delete(&[ours.clone(), other.clone()]));
        assert!(!ours.exists() && other.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_warning_says_what_happens_to_your_data() {
        assert!(warning(false).contains("are kept") && warning(true).contains("deletes your settings"));
        assert_eq!(warning(false).contains("Windows"), cfg!(windows));
    }
}
