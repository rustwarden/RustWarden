//! Setting the wallpaper to the traffic map, through GNOME's background settings.

use std::path::Path;

/// A file's `file://` address, with everything but the plainest characters percent-encoded.
fn file_uri(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut uri = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            uri.push(char::from(b));
        } else {
            uri += &format!("%{b:02X}");
        }
    }
    uri
}

fn set(key: &str, value: &str) -> Result<(), String> {
    let out = std::process::Command::new("gsettings").args(["set", "org.gnome.desktop.background", key, value]).stdin(std::process::Stdio::null()).output();
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!("The desktop refused the wallpaper: {}", String::from_utf8_lossy(&o.stderr).trim())),
        Err(e) => Err(format!("Couldn't set the wallpaper ({e})")),
    }
}

/// Shows `png` centred on the desktop; the bars around it get the colour `bg`.
pub fn set_wallpaper(png: &Path, bg: [u8; 3]) -> Result<(), String> {
    let uri = file_uri(png);
    set("picture-options", "centered")?;
    set("color-shading-type", "solid")?;
    set("primary-color", &format!("#{:02x}{:02x}{:02x}", bg[0], bg[1], bg[2]))?;
    // The light and the dark style each have their own picture.
    set("picture-uri", &uri)?;
    set("picture-uri-dark", &uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_becomes_a_file_address() {
        assert_eq!(file_uri(Path::new("/home/a b/map#1.png")), "file:///home/a%20b/map%231.png");
    }
}
