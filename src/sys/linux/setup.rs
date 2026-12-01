//! Finishing the installation in the user's own session: switching on the GNOME extension that places popups, and
//! offering to log out, which is when GNOME loads a newly installed extension. The package starts
//! `rustwarden --finish-setup` in each signed-in session; the window does the same the first time it runs.

use std::process::{Command, Stdio};

/// The extension's id (`assets/linux/gnome-extension`).
const EXTENSION: &str = "rustwarden-popups@rustwarden.github.io";
const SHELL: &str = "org.gnome.shell";

fn installed() -> bool {
    std::path::Path::new("/usr/share/gnome-shell/extensions").join(EXTENSION).is_dir()
}

fn on_gnome() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|d| d.split(':').any(|p| p.eq_ignore_ascii_case("GNOME")))
}

/// The strings in `gsettings`' output for a list: `['a', 'b']`, or `@as []` when empty.
fn listed(text: &str) -> Vec<String> {
    text.split('\'').skip(1).step_by(2).map(str::to_owned).collect()
}

/// The list as `gsettings set` takes it. Extension ids hold no quotes.
fn as_list(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|i| format!("'{i}'")).collect::<Vec<_>>().join(", "))
}

fn gsettings(args: &[&str]) -> Option<String> {
    let out = Command::new("gsettings").args(args).stdin(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Adds the extension to the user's enabled ones and takes it off the disabled ones.
fn enable() {
    for (key, wanted) in [("enabled-extensions", true), ("disabled-extensions", false)] {
        let Some(mut items) = gsettings(&["get", SHELL, key]).map(|t| listed(&t)) else { continue };
        if items.iter().any(|i| i == EXTENSION) == wanted {
            continue;
        }
        if wanted {
            items.push(EXTENSION.to_owned());
        } else {
            items.retain(|i| i != EXTENSION);
        }
        let _ = gsettings(&["set", SHELL, key, &as_list(&items)]);
    }
}

/// Takes the extension off the user's enabled ones, for uninstalling.
pub fn disable() {
    if let Some(mut items) = gsettings(&["get", SHELL, "enabled-extensions"]).map(|t| listed(&t))
        && items.iter().any(|i| i == EXTENSION)
    {
        items.retain(|i| i != EXTENSION);
        let _ = gsettings(&["set", SHELL, "enabled-extensions", &as_list(&items)]);
    }
    let _ = std::fs::remove_file(marker());
}

/// Asks whether to log out now. GNOME then asks to confirm, and lets programs with unsaved work object.
fn offer_logout() {
    let text = "Log out and back in to finish setting up RustWarden: GNOME then loads its extension, which shows alerts and connection prompts in the corner of the screen and lets you block an app by clicking it.\n\nSave your work first.";
    let yes = Command::new("zenity")
        .args(["--question", "--title=RustWarden", "--width=380", "--ok-label=Log out now", "--cancel-label=Later", &format!("--text={text}")])
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if yes {
        let _ = Command::new("gnome-session-quit").arg("--logout").stdin(Stdio::null()).status();
    }
}

fn marker() -> std::path::PathBuf {
    crate::settings::config_dir().join("extension-enabled")
}

/// Switches the extension on and, if GNOME hasn't loaded this version of it yet, offers to log out. Blocks while the question is open.
fn set_up() {
    enable();
    let _ = std::fs::create_dir_all(crate::settings::config_dir());
    let _ = std::fs::write(marker(), "");
    if !super::popups::up_to_date() {
        offer_logout();
    }
}

/// `rustwarden --finish-setup`, run by the package after installing: the process exit code.
pub fn finish() -> i32 {
    if installed() && on_gnome() {
        set_up();
    }
    0
}

/// The window's own first start, for an installation the package couldn't finish (nobody was signed in). Only once:
/// an extension the user switched off afterwards stays off.
pub fn first_run() {
    if installed() && on_gnome() && !marker().exists() {
        let _ = std::thread::Builder::new().name("setup".into()).spawn(set_up);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_extension_list_is_read_and_written_as_gsettings_does() {
        assert_eq!(listed("['a@x', 'b@y']\n"), ["a@x", "b@y"]);
        assert!(listed("@as []\n").is_empty());
        assert_eq!(as_list(&["a@x".into(), EXTENSION.into()]), format!("['a@x', '{EXTENSION}']"));
        assert_eq!(as_list(&[]), "[]");
        assert!(include_str!("../../../assets/linux/gnome-extension/rustwarden-popups@rustwarden.github.io/metadata.json").contains(EXTENSION));
    }
}
