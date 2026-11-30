//! File choosers, through `zenity` (part of the Ubuntu desktop).

use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

/// The most a plugin is given of a chosen file.
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// The `*.a;*.b` list for an `accept` string such as `.txt,.csv`.
pub fn patterns(accept: &str) -> String {
    let list: Vec<String> = accept.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| format!("*{}", if s.starts_with('.') { s.to_owned() } else { format!(".{s}") })).collect();
    if list.is_empty() { "*.*".into() } else { list.join(";") }
}

/// The arguments for one `zenity` file chooser. `save` is the suggested file name when saving.
fn arguments(title: &str, save: Option<&Path>, filters: &[(&str, &str)]) -> Vec<String> {
    let mut args = vec!["--file-selection".to_owned(), format!("--title={title}")];
    if let Some(suggested) = save {
        args.extend(["--save".to_owned(), format!("--filename={}", suggested.display())]);
    }
    // A filter is `Name | *.a *.b`; ours list patterns with semicolons.
    args.extend(filters.iter().map(|(name, patterns)| format!("--file-filter={name} | {}", patterns.replace("*.*", "*").replace(';', " "))));
    args
}

/// Runs the chooser and waits for the answer. None when cancelled, or when `zenity` isn't installed.
fn choose(args: &[String]) -> Option<PathBuf> {
    let out = std::process::Command::new("zenity").args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    let mut path = out.stdout;
    if path.last() == Some(&b'\n') {
        path.pop();
    }
    (out.status.success() && !path.is_empty()).then(|| PathBuf::from(std::ffi::OsString::from_vec(path)))
}

/// Shows the dialog and waits for the answer, so call it from a worker thread, never the UI thread.
pub fn open(title: &str, filters: &[(&str, &str)]) -> Option<PathBuf> {
    choose(&arguments(title, None, filters))
}

/// Asks where to save, starting in the home folder. A name typed without an extension gets `ext`.
pub fn save(title: &str, default_name: &str, kind: &str, ext: &str) -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    let pattern = format!("*.{ext}");
    let chosen = choose(&arguments(title, Some(&home.join(default_name)), &[(kind, &pattern), ("All files", "*")]))?;
    Some(with_extension(chosen, ext))
}

fn with_extension(path: PathBuf, ext: &str) -> PathBuf {
    if path.extension().is_some() { path } else { path.with_extension(ext) }
}

/// Runs the dialog on its own thread and calls `then` with the chosen file (never when cancelled); repaints afterwards.
pub fn open_async(ctx: &egui::Context, title: &'static str, filters: Vec<(String, String)>, then: impl FnOnce(PathBuf) + Send + 'static) {
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let f: Vec<(&str, &str)> = filters.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        if let Some(p) = open(title, &f) {
            then(p);
        }
        ctx.request_repaint();
    });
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_and_the_suggested_name_reach_the_chooser() {
        let args = arguments("Save graph", Some(Path::new("/home/a/x.png")), &[("PNG image", "*.png"), ("Either", "*.a;*.b")]);
        assert_eq!(args, ["--file-selection", "--title=Save graph", "--save", "--filename=/home/a/x.png", "--file-filter=PNG image | *.png", "--file-filter=Either | *.a *.b"]);
        assert_eq!(arguments("Open", None, &[("All", "*.*")])[2], "--file-filter=All | *");
        assert_eq!(with_extension("/tmp/a".into(), "csv"), PathBuf::from("/tmp/a.csv"));
        assert_eq!(with_extension("/tmp/a.json".into(), "csv"), PathBuf::from("/tmp/a.json"));
    }
}
