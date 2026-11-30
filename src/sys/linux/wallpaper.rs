//! Setting the wallpaper to the traffic map. Not on Linux.

pub fn set_wallpaper(_png: &std::path::Path, _bg: [u8; 3]) -> Result<(), String> {
    Err("Setting the wallpaper isn't supported on Linux".into())
}
