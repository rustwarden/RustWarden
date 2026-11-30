//! "Pick a window" to choose a program. Not available on Linux (Wayland has no global window picking).

#[derive(Clone, Debug, PartialEq)]
pub struct Pick {
    pub pid: u32,
    /// Full path of its exe.
    pub path: String,
}

pub fn start(on_done: impl FnOnce(Option<Pick>) + Send + 'static) {
    on_done(None);
}
