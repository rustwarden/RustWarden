//! Running programs and file details (path, version, signature, hash, icon).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionInfo {
    pub description: String,
    pub company: String,
    pub version: String,
}

/// The executable of a running process.
pub fn pid_path(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| stable_path(&p.to_string_lossy()))
}

/// The path a program keeps across updates, so its history and rules do too: a snap's revision folder reads as
/// `current`, and the mark the kernel adds once the file has been replaced is dropped.
fn stable_path(path: &str) -> String {
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    if let Some((name, rest)) = path.strip_prefix("/snap/").and_then(|p| p.split_once('/'))
        && let Some((revision, inside)) = rest.split_once('/')
        && revision.trim_start_matches('x').bytes().all(|b| b.is_ascii_digit())
    {
        return format!("/snap/{name}/current/{inside}");
    }
    path.to_owned()
}

/// Every running process that has a readable executable path.
pub fn running_paths() -> Vec<(u32, String)> {
    let Ok(dir) = std::fs::read_dir("/proc") else { return Vec::new() };
    dir.flatten().filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok()).filter_map(|pid| Some((pid, pid_path(pid)?))).collect()
}

/// What a desktop entry says about a program.
#[derive(Clone, Debug, Default, PartialEq)]
struct Entry {
    /// The entry's file name without `.desktop`.
    id: String,
    name: String,
    exec: String,
    icon: String,
    hidden: bool,
}

/// The program an `Exec` line starts: its first word, past any `env` and variable settings.
fn exec_program(exec: &str) -> Option<&str> {
    let mut words = exec.split_whitespace().map(|w| w.trim_matches('"'));
    words.find(|w| !(*w == "env" || w.ends_with("/env") || w.contains('=')))
}

/// The `[Desktop Entry]` group of a desktop file; None unless it starts a program.
fn parse_entry(id: &str, text: &str) -> Option<Entry> {
    let mut e = Entry { id: id.to_owned(), ..Entry::default() };
    let lines = text.lines().skip_while(|l| l.trim() != "[Desktop Entry]").skip(1).take_while(|l| !l.starts_with('['));
    for (key, value) in lines.filter_map(|l| l.split_once('=')) {
        match key.trim() {
            "Name" => e.name = value.trim().to_owned(),
            "Exec" => e.exec = value.trim().to_owned(),
            "Icon" => e.icon = value.trim().to_owned(),
            "NoDisplay" => e.hidden = value.trim() == "true",
            _ => {}
        }
    }
    (!e.exec.is_empty()).then_some(e)
}

/// The name of the snap a program belongs to.
fn snap_name(path: &str) -> Option<&str> {
    path.strip_prefix("/snap/")?.split_once('/').map(|p| p.0).filter(|n| *n != "bin")
}

/// Wrappers that start many different programs: an entry running one of these says nothing about the wrapper itself.
const WRAPPERS: [&str; 8] = ["sh", "bash", "env", "snap", "flatpak", "python3", "gjs", "pkexec"];

/// The entry for the program at `path`: the one whose command is that file, else a snap's own, else one whose command
/// has the same file name (a launcher script beside the real program). Entries meant to be seen come first.
fn find_entry<'a>(entries: &'a [(Option<PathBuf>, Entry)], path: &str) -> Option<&'a Entry> {
    let file = |p: &str| p.rsplit('/').next().unwrap_or(p).to_owned();
    let name = file(path);
    if WRAPPERS.contains(&name.as_str()) {
        return None;
    }
    type Keep<'a> = &'a dyn Fn(&(Option<PathBuf>, Entry)) -> bool;
    let best = |keep: Keep| entries.iter().filter(|e| keep(e)).min_by_key(|e| (e.1.hidden, e.1.id.len())).map(|e| &e.1);
    best(&|e| e.0.as_deref() == Some(Path::new(path)))
        .or_else(|| {
            let snap = snap_name(path)?;
            best(&|e| e.1.id == format!("{snap}_{snap}")).or_else(|| best(&|e| e.1.id.starts_with(&format!("{snap}_"))))
        })
        .or_else(|| best(&|e| exec_program(&e.1.exec).is_some_and(|p| file(p) == name)))
}

fn data_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = ["/usr/share", "/usr/local/share", "/var/lib/snapd/desktop", "/var/lib/flatpak/exports/share"].iter().map(PathBuf::from).collect();
    dirs.extend(std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")));
    dirs
}

/// The file a command name or path stands for, following links.
fn resolve_command(program: &str) -> Option<PathBuf> {
    let found = if program.starts_with('/') {
        PathBuf::from(program)
    } else {
        ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/games", "/snap/bin"].iter().map(|d| Path::new(d).join(program)).find(|p| p.exists())?
    };
    std::fs::canonicalize(found).ok()
}

fn read_entries() -> Vec<(Option<PathBuf>, Entry)> {
    data_dirs()
        .iter()
        .filter_map(|d| std::fs::read_dir(d.join("applications")).ok())
        .flatten()
        .flatten()
        .filter_map(|f| {
            let name = f.file_name().into_string().ok()?;
            let entry = parse_entry(name.strip_suffix(".desktop")?, &std::fs::read_to_string(f.path()).ok()?)?;
            let command = exec_program(&entry.exec).and_then(resolve_command);
            Some((command, entry))
        })
        .collect()
}

/// The installed desktop entry for a program, from a list read at most once a minute.
fn entry_for(path: &str) -> Option<Entry> {
    type Entries = Vec<(Option<PathBuf>, Entry)>;
    static CACHE: Mutex<Option<(Instant, Entries)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if cache.as_ref().is_none_or(|c| c.0.elapsed() > Duration::from_secs(60)) {
        *cache = Some((Instant::now(), read_entries()));
    }
    find_entry(&cache.as_ref()?.1, path).cloned()
}

fn output(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program).env("LC_ALL", "C").args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The package that installed a file. Merged `/usr` means a package may know it without the `/usr`.
fn package_of(path: &str) -> Option<String> {
    let owner = |p: &str| {
        let found = output("dpkg-query", &["-S", p])?;
        // "package[:arch][, other]: /path"
        found.lines().next()?.split_once(": ")?.0.split(',').next().map(str::to_owned)
    };
    // The search takes wildcards, which a path must not be read as.
    if path.contains(['*', '?', '[']) {
        return None;
    }
    owner(path).or_else(|| owner(path.strip_prefix("/usr").filter(|p| p.starts_with("/bin/") || p.starts_with("/sbin/") || p.starts_with("/lib"))?))
}

/// "Ubuntu Developers <someone@example.com>" without the address.
fn without_address(maintainer: &str) -> &str {
    maintainer.split(" <").next().unwrap_or(maintainer).trim()
}

/// The program's name (from its desktop entry), publisher and version (from its package or snap).
pub fn version_info(path: &str) -> VersionInfo {
    let mut info = VersionInfo { description: entry_for(path).map(|e| e.name).unwrap_or_default(), ..VersionInfo::default() };
    if let Some(snap) = snap_name(path) {
        let yaml = std::fs::read_to_string(format!("/snap/{snap}/current/meta/snap.yaml")).unwrap_or_default();
        info.version = yaml.lines().find_map(|l| l.strip_prefix("version:")).map(|v| v.trim().trim_matches(['\'', '"']).to_owned()).unwrap_or_default();
        info.company = "Snap Store".into();
    } else if let Some(package) = package_of(path)
        && let Some(found) = output("dpkg-query", &["-W", "-f=${Version}\t${Maintainer}", &package])
        && let Some((version, maintainer)) = found.split_once('\t')
    {
        (info.version, info.company) = (version.to_owned(), without_address(maintainer).to_owned());
    }
    info
}

/// Where Windows checks a signature: whether the file came from a package source that checks them (apt or snap).
pub fn has_valid_embedded_signature(path: &str) -> bool {
    snap_name(path).is_some() || package_of(path).is_some()
}

/// SHA-256 of the file as lower-case hex; empty when it can't be read.
pub fn hash_file(path: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else { return String::new() };
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return String::new(),
        }
    }
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The side of the icons handed to the window.
const ICON_SIDE: i32 = 48;

/// The image file for an entry's `Icon`: a path as given, else looked up by name in the icon themes.
fn icon_file(icon: &str) -> Option<PathBuf> {
    if icon.starts_with('/') {
        return Some(PathBuf::from(icon)).filter(|p| p.is_file());
    }
    let sizes = ["48x48", "64x64", "scalable", "96x96", "128x128", "256x256", "512x512", "32x32"];
    let themes = data_dirs().into_iter().flat_map(|d| ["hicolor", "Yaru"].map(|t| d.join("icons").join(t)));
    let themed = themes.flat_map(|t| sizes.iter().flat_map(move |s| ["png", "svg"].map(|x| t.join(s).join("apps").join(format!("{icon}.{x}")))));
    themed.chain(["png", "svg", "xpm"].map(|x| PathBuf::from(format!("/usr/share/pixmaps/{icon}.{x}")))).find(|p| p.is_file())
}

/// Rows of 3 or 4 byte pixels as straight RGBA, centred on a clear square.
fn to_square(pixels: &[u8], width: usize, height: usize, stride: usize, channels: usize, side: usize) -> Option<Vec<u8>> {
    if width > side || height > side || !matches!(channels, 3 | 4) {
        return None;
    }
    let mut out = vec![0u8; side * side * 4];
    let (left, top) = ((side - width) / 2, (side - height) / 2);
    for y in 0..height {
        for x in 0..width {
            let from = pixels.get(y * stride + x * channels..y * stride + x * channels + channels)?;
            let to = &mut out[((top + y) * side + left + x) * 4..][..4];
            to[..3].copy_from_slice(&from[..3]);
            to[3] = if channels == 4 { from[3] } else { 255 };
        }
    }
    Some(out)
}

/// The icon of the program at `path` as straight RGBA, with its side in pixels.
pub fn file_icon_rgba(path: &str) -> Option<(Vec<u8>, usize)> {
    let file = icon_file(&entry_for(path)?.icon)?;
    let image = gtk::gdk_pixbuf::Pixbuf::from_file_at_size(file, ICON_SIDE, ICON_SIDE).ok()?;
    let side = ICON_SIDE as usize;
    let size = |n: i32| usize::try_from(n).ok();
    let pixels = image.read_pixel_bytes();
    let square = to_square(&pixels, size(image.width())?, size(image.height())?, size(image.rowstride())?, size(image.n_channels())?, side)?;
    Some((square, side))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_programs_desktop_entry_is_found() {
        let entry = |id: &str, exec: &str| parse_entry(id, &format!("# c\n[Desktop Entry]\nName={id}\nExec={exec}\nIcon={id}\n[Desktop Action x]\nName=other\n")).unwrap();
        let list = vec![
            (Some(PathBuf::from("/usr/lib/claude/claude")), entry("claude", "claude %U")),
            (Some(PathBuf::from("/usr/bin/snap")), entry("firefox_firefox", "env BAMF=x /snap/bin/firefox %u")),
            (None, entry("editor", "\"/opt/ed/bin/editor\" --new")),
            (Some(PathBuf::from("/usr/bin/bash")), entry("script", "bash -c thing")),
        ];
        let id = |p: &str| find_entry(&list, p).map(|e| e.id.as_str());
        assert_eq!(id("/usr/lib/claude/claude"), Some("claude"));
        assert_eq!(id("/snap/firefox/current/usr/lib/firefox/firefox"), Some("firefox_firefox"));
        assert_eq!(id("/usr/lib/ed/editor"), Some("editor"));
        assert_eq!((id("/usr/bin/bash"), id("/usr/bin/nothing")), (None, None));
        assert_eq!(list[0].1.name, "claude", "an action's name isn't the program's");
        assert_eq!(exec_program("env A=1 /x/y --z"), Some("/x/y"));
        assert_eq!(without_address("Ubuntu Developers <a@b.c>"), "Ubuntu Developers");
    }

    #[test]
    fn pixels_are_centred_on_a_square() {
        // One opaque RGB pixel in a row padded to 4 bytes, onto a 3x3 square.
        let out = to_square(&[10, 20, 30, 0], 1, 1, 4, 3, 3).unwrap();
        assert_eq!(&out[16..20], [10, 20, 30, 255]);
        assert_eq!(out.iter().filter(|b| **b != 0).count(), 4);
        assert!(to_square(&[0; 64], 4, 4, 16, 4, 3).is_none());
    }

    #[test]
    fn a_program_keeps_its_path_across_updates() {
        assert_eq!(stable_path("/snap/firefox/8763/usr/lib/firefox/firefox"), "/snap/firefox/current/usr/lib/firefox/firefox");
        assert_eq!(stable_path("/snap/mine/x2/bin/mine (deleted)"), "/snap/mine/current/bin/mine");
        assert_eq!(stable_path("/snap/bin/thing"), "/snap/bin/thing");
        assert_eq!(stable_path("/usr/bin/curl (deleted)"), "/usr/bin/curl");
    }
}
