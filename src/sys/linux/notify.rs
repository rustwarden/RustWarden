//! Desktop notifications through `notify-send` (libnotify), fire and forget.

pub fn balloon(title: &str, body: &str) {
    let _ = std::process::Command::new("notify-send").args(["--app-name=RustWarden", "--icon=rustwarden", "--", title, body]).stdin(std::process::Stdio::null()).spawn();
}

/// A notification with buttons, `(id, label)`. `then` gets the id picked, or nothing if it was closed.
pub fn choose(title: &str, body: &str, actions: &[(&str, &str)], then: impl FnOnce(String) + Send + 'static) {
    let mut c = std::process::Command::new("notify-send");
    c.args(["--app-name=RustWarden", "--icon=rustwarden", "--urgency=critical"]);
    c.args(actions.iter().map(|(id, label)| format!("--action={id}={label}")));
    c.args(["--", title, body]).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    // With actions, notify-send waits for the answer and prints it.
    let _ = std::thread::Builder::new().name("notification".into()).spawn(move || {
        if let Ok(out) = c.output() {
            then(String::from_utf8_lossy(&out.stdout).trim().to_owned());
        }
    });
}
