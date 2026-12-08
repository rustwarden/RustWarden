//! The desktop's colour scheme and accent colour, from GNOME's settings. The names match the Windows module's.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The window polls these every second; each answer is good for this long so that doesn't start a process each time.
const FRESH: Duration = Duration::from_secs(3);

/// Settings read lately: key -> (when, value).
type Cache = HashMap<&'static str, (Instant, Option<String>)>;

/// A setting under `org.gnome.desktop.interface`, without its quotes; None where there is no such desktop.
fn setting(key: &'static str) -> Option<String> {
    static CACHE: Mutex<Option<Cache>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let cache = cache.get_or_insert_with(HashMap::new);
    if let Some((at, value)) = cache.get(key)
        && at.elapsed() < FRESH
    {
        return value.clone();
    }
    let out = std::process::Command::new("gsettings").args(["get", "org.gnome.desktop.interface", key]).stdin(std::process::Stdio::null()).output();
    let value = out.ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().trim_matches('\'').to_owned());
    cache.insert(key, (Instant::now(), value.clone()));
    value
}

/// The colours of GNOME's named accents (libadwaita's palette).
fn accent_rgb(name: &str) -> Option<[u8; 3]> {
    let rgb: u32 = match name {
        "blue" => 0x3584e4,
        "teal" => 0x2190a4,
        "green" => 0x3a944a,
        "yellow" => 0xc88800,
        "orange" => 0xed5b00,
        "red" => 0xe62d42,
        "pink" => 0xd56199,
        "purple" => 0x9141ac,
        "slate" => 0x6f8396,
        _ => return None,
    };
    let [_, r, g, b] = rgb.to_be_bytes();
    Some([r, g, b])
}

/// Whether the desktop is set to the dark style; `None` when it can't be read.
pub fn windows_dark() -> Option<bool> {
    setting("color-scheme").map(|s| s == "prefer-dark")
}

/// The user's accent colour, if the desktop has one.
pub fn windows_accent() -> Option<[u8; 3]> {
    accent_rgb(&setting("accent-color")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gnome_accent_names_have_colours() {
        assert_eq!(accent_rgb("orange"), Some([0xed, 0x5b, 0x00]));
        assert_eq!(accent_rgb("mauve"), None);
    }
}
