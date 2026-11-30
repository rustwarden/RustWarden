//! File chooser for plugins. Not available on Linux yet; reading a chosen file works.

use std::path::{Path, PathBuf};

/// The most a plugin is given of a chosen file.
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// The `*.a;*.b` list for an `accept` string such as `.txt,.csv`.
pub fn patterns(accept: &str) -> String {
    let list: Vec<String> = accept.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| format!("*{}", if s.starts_with('.') { s.to_owned() } else { format!(".{s}") })).collect();
    if list.is_empty() { "*.*".into() } else { list.join(";") }
}

pub fn open(_title: &str, _filters: &[(&str, &str)]) -> Option<PathBuf> {
    None
}

pub fn open_async(ctx: &egui::Context, _title: &'static str, _filters: Vec<(String, String)>, _then: impl FnOnce(PathBuf) + Send + 'static) {
    ctx.request_repaint();
}

/// A file's name and its text, refusing anything large or binary.
pub fn read_text(path: &Path) -> Result<(String, String), String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() as usize > MAX_TEXT_BYTES {
        return Err("that file is too large".into());
    }
    let text = std::fs::read_to_string(path).map_err(|_| "that file isn't text".to_string())?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    Ok((name, text))
}
