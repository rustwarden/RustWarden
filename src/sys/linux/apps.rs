//! Running programs and file details (path, version, signature, hash, icon).

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionInfo {
    pub description: String,
    pub company: String,
    pub version: String,
}

/// The executable of a running process.
pub fn pid_path(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned())
}

/// Every running process that has a readable executable path.
pub fn running_paths() -> Vec<(u32, String)> {
    let Ok(dir) = std::fs::read_dir("/proc") else { return Vec::new() };
    dir.flatten().filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok()).filter_map(|pid| Some((pid, pid_path(pid)?))).collect()
}

pub fn version_info(_path: &str) -> VersionInfo {
    VersionInfo::default()
}

/// Windows Authenticode has no Linux counterpart (package signatures are checked by apt).
pub fn has_valid_embedded_signature(_path: &str) -> bool {
    false
}

pub fn hash_file(_path: &str) -> String {
    String::new()
}

pub fn file_icon_rgba(_path: &str) -> Option<(Vec<u8>, usize)> {
    None
}
