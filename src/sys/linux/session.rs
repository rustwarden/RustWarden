//! Remote and locked sessions, from systemd-logind.

use std::collections::{BTreeMap, HashMap};

fn loginctl(args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new("loginctl").args(args).stdin(std::process::Stdio::null()).output().map_err(|e| format!("can't run loginctl ({e})"))?;
    if !out.status.success() {
        return Err(format!("loginctl: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The `Key=value` lines of `loginctl show-session`.
fn properties(text: &str) -> HashMap<&str, &str> {
    text.lines().filter_map(|l| l.split_once('=')).collect()
}

/// A number for logind's session id ("12", or "c3" for sessions of its own making).
fn session_number(id: &str) -> Option<u32> {
    match id.strip_prefix('c') {
        Some(rest) => rest.parse::<u32>().ok().map(|n| n | 1 << 31),
        None => id.parse().ok(),
    }
}

/// Who a session belongs to, if it is a person logged in from elsewhere (SSH, remote desktop).
fn remote_user(show: &str) -> Option<String> {
    let p = properties(show);
    let live = p.get("Remote") == Some(&"yes") && p.get("Class").is_some_and(|c| c.starts_with("user")) && p.get("State") != Some(&"closing");
    let name = p.get("Name").filter(|_| live)?;
    Some(match p.get("RemoteHost").filter(|h| !h.is_empty()) {
        Some(host) => format!("{name} from {host}"),
        None => (*name).to_owned(),
    })
}

/// Active remote sessions: session number to user name (and where from).
pub fn remote_sessions() -> Result<BTreeMap<u32, String>, String> {
    let list = loginctl(&["list-sessions", "--no-legend"])?;
    Ok(list
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter_map(|id| {
            // A session that ends between the two calls is simply left out.
            let show = loginctl(&["show-session", id, "-p", "Remote", "-p", "Name", "-p", "Class", "-p", "State", "-p", "RemoteHost"]).ok()?;
            Some((session_number(id)?, remote_user(&show)?))
        })
        .collect())
}

/// Whether the user's desktop session is locked; None if it can't be told.
pub fn is_locked() -> Option<bool> {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() }.to_string();
    // The graphical session: a program started by the user's service manager has no session id of its own.
    let id = loginctl(&["show-user", &uid, "-p", "Display", "--value"]).ok()?;
    match loginctl(&["show-session", id.trim(), "-p", "LockedHint", "--value"]).ok()?.trim() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_remote_user_sessions_are_reported() {
        let ssh = "Name=sam\nRemote=yes\nRemoteHost=10.0.0.9\nClass=user\nState=active\n";
        assert_eq!(remote_user(ssh).as_deref(), Some("sam from 10.0.0.9"));
        assert_eq!(remote_user(&ssh.replace("Remote=yes", "Remote=no")), None);
        assert_eq!(remote_user(&ssh.replace("State=active", "State=closing")), None);
        assert_eq!(remote_user(&ssh.replace("Class=user", "Class=manager")), None);
        assert_eq!((session_number("12"), session_number("c3"), session_number("x")), (Some(12), Some((1 << 31) | 3), None));
    }
}
