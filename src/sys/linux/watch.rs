//! Changes worth an alert: trusted certificates, startup entries, services, camera/microphone use.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn entries(dir: &Path) -> impl Iterator<Item = (String, PathBuf)> {
    std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| Some((e.file_name().into_string().ok()?, e.path())))
}

fn user_config() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()).map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
}

/// Where systemd looks for unit files: the system's, then this user's.
pub fn unit_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = ["/etc/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/user", "/usr/lib/systemd/user"].iter().map(PathBuf::from).collect();
    dirs.extend(user_config().map(|c| c.join("systemd/user")));
    dirs
}

/// `name (SHA-256 start)` for each certificate file in `dir`: a replaced certificate shows up as a new one.
fn certificates(dir: &Path) -> BTreeSet<String> {
    entries(dir)
        .filter_map(|(name, path)| {
            let stem = name.strip_suffix(".pem")?;
            let hash = Sha256::digest(std::fs::read(path).ok()?);
            Some(format!("{stem} ({})", hash.iter().take(8).map(|b| format!("{b:02x}")).collect::<String>()))
        })
        .collect()
}

/// The trusted root certificates (the system store, including ones added by an administrator).
pub fn root_certs() -> BTreeSet<String> {
    certificates(Path::new("/etc/ssl/certs"))
}

/// `where: name=command` for a desktop autostart file; nothing for one that is switched off.
fn autostart_entry(place: &str, name: &str, text: &str) -> Option<String> {
    let value = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('='));
    if value("Hidden") == Some("true") {
        return None;
    }
    Some(format!("{place}: {}={}", name.strip_suffix(".desktop")?, value("Exec").unwrap_or("")))
}

/// Programs that start by themselves: desktop autostart files and units enabled by an administrator or the user.
pub fn startup_entries() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let config = user_config();
    let autostart = [("autostart", Some(PathBuf::from("/etc/xdg/autostart"))), ("user autostart", config.as_ref().map(|c| c.join("autostart")))];
    for (place, dir) in autostart.into_iter().filter_map(|(p, d)| Some((p, d?))) {
        out.extend(entries(&dir).filter_map(|(name, path)| autostart_entry(place, &name, &std::fs::read_to_string(path).ok()?)));
    }
    let enabled = [("systemd", Some(PathBuf::from("/etc/systemd/system"))), ("user systemd", config.map(|c| c.join("systemd/user")))];
    for (place, dir) in enabled.into_iter().filter_map(|(p, d)| Some((p, d?))) {
        for (target, path) in entries(&dir).filter(|(n, _)| n.ends_with(".wants") || n.ends_with(".requires")) {
            out.extend(entries(&path).map(|(unit, _)| format!("{place}: {unit} ({target})")));
        }
    }
    out
}

/// Names of every installed service.
pub fn service_names() -> BTreeSet<String> {
    unit_dirs().iter().flat_map(|d| entries(d)).filter_map(|(name, _)| name.strip_suffix(".service").map(str::to_owned)).collect()
}

/// The microphone and camera streams that are running now in `pw-dump` output: (device, program, pid).
fn pipewire_uses(dump: &serde_json::Value) -> Vec<(&'static str, String, Option<u32>)> {
    let nodes = dump.as_array().into_iter().flatten();
    nodes
        .filter_map(|n| {
            let info = &n["info"];
            let props = &info["props"];
            let device = match props["media.class"].as_str()? {
                "Stream/Input/Audio" => "microphone",
                "Stream/Input/Video" => "camera",
                _ => return None,
            };
            if info["state"].as_str() != Some("running") {
                return None;
            }
            let name = ["application.process.binary", "application.name", "node.name"].iter().find_map(|k| props[*k].as_str())?;
            let pid = &props["application.process.id"];
            let pid = pid.as_u64().or_else(|| pid.as_str()?.parse().ok()).and_then(|p| u32::try_from(p).ok());
            Some((device, name.to_owned(), pid))
        })
        .collect()
}

/// When a process started, in seconds since 1970: it only grows, which is how a new use is told from an old one.
fn started_at(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Field 22; the command name in parentheses may hold spaces, so count from the last ')'.
    let ticks: u64 = stat.get(stat.rfind(')')? + 2..)?.split(' ').nth(19)?.parse().ok()?;
    let boot: u64 = std::fs::read_to_string("/proc/stat").ok()?.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
    // SAFETY: sysconf has no preconditions.
    let per_second = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok().filter(|t| *t > 0)?;
    Some(boot + ticks / per_second)
}

/// Which programs are using the microphone or camera now: `microphone|program` or `camera|program` to when that
/// program started. Covers PipeWire streams and programs that open a camera device themselves.
pub fn device_use() -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let dump = std::process::Command::new("pw-dump").stdin(std::process::Stdio::null()).output().ok().filter(|o| o.status.success());
    if let Some(dump) = dump.and_then(|o| serde_json::from_slice(&o.stdout).ok()) {
        for (device, name, pid) in pipewire_uses(&dump) {
            out.insert(format!("{device}|{name}"), pid.and_then(started_at).unwrap_or(1));
        }
    }
    for (name, path) in entries(Path::new("/proc")) {
        let Ok(pid) = name.parse::<u32>() else { continue };
        let camera = entries(&path.join("fd")).any(|(_, fd)| std::fs::read_link(fd).is_ok_and(|t| t.to_str().is_some_and(|t| t.starts_with("/dev/video"))));
        if camera && let Some(exe) = super::apps::pid_path(pid) {
            // The media servers hold the camera on behalf of the streams counted above.
            if !(exe.ends_with("/pipewire") || exe.ends_with("/wireplumber")) {
                out.insert(format!("camera|{exe}"), started_at(pid).unwrap_or(1));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_certificate_reads_as_a_new_one() {
        let dir = std::env::temp_dir().join(format!("rw-certs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Test_Root.pem"), "one").unwrap();
        std::fs::write(dir.join("README"), "not a certificate").unwrap();
        let before = certificates(&dir);
        assert_eq!(before.len(), 1);
        std::fs::write(dir.join("Test_Root.pem"), "two").unwrap();
        let after = certificates(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(after.iter().next().unwrap().starts_with("Test_Root (") && before != after);
    }

    #[test]
    fn autostart_files_that_are_off_are_left_out() {
        let on = "[Desktop Entry]\nName=Thing\nExec=thing --now\n";
        assert_eq!(autostart_entry("autostart", "thing.desktop", on).as_deref(), Some("autostart: thing=thing --now"));
        assert_eq!(autostart_entry("autostart", "thing.desktop", &format!("{on}Hidden=true\n")), None);
        assert_eq!(autostart_entry("autostart", "thing.txt", on), None);
    }

    #[test]
    fn only_running_capture_streams_count_as_use() {
        let node = |class, state, binary| serde_json::json!({"info": {"state": state, "props": {"media.class": class, "application.process.binary": binary, "application.process.id": 42}}});
        let dump =
            serde_json::json!([node("Stream/Input/Audio", "running", "recorder"), node("Stream/Input/Video", "suspended", "cheese"), node("Stream/Output/Audio", "running", "player"), {"info": null}]);
        assert_eq!(pipewire_uses(&dump), vec![("microphone", "recorder".to_owned(), Some(42))]);
        assert!(started_at(std::process::id()).unwrap() > 1_600_000_000);
    }
}
