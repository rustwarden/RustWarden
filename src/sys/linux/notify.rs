//! Desktop notifications through `notify-send` (libnotify), fire and forget.

pub fn balloon(title: &str, body: &str) {
    let _ = std::process::Command::new("notify-send").args(["--app-name=RustWarden", "--", title, body]).stdin(std::process::Stdio::null()).spawn();
}
