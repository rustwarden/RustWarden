//! The firewall rules. The daemon keeps and applies them (see `fwengine` and `nfqueue`); this is the window's side.
#![allow(dead_code)] // Mirrors the Windows module's API; not every item has a Linux caller.

use serde_json::json;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const PROFILE_DOMAIN: i32 = 1;
pub const PROFILE_PRIVATE: i32 = 2;
pub const PROFILE_PUBLIC: i32 = 4;
pub const PROFILES: [i32; 3] = [PROFILE_DOMAIN, PROFILE_PRIVATE, PROFILE_PUBLIC];

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Rule {
    pub name: String,
    pub grouping: String,
    pub program: String,
    /// The service the rule is limited to; empty for the whole program.
    pub service: String,
    pub outbound: bool,
    pub block: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RuleSpec {
    pub name: String,
    pub description: String,
    pub grouping: String,
    pub program: Option<String>,
    pub outbound: bool,
    pub block: bool,
    pub enabled: bool,
    /// IP protocol number (6 TCP, 17 UDP) when ports are given.
    pub protocol: Option<i32>,
    pub local_ports: Option<String>,
    pub remote_ports: Option<String>,
    /// Remote address list ("1.2.3.4,5.6.7.8"); `None` means any.
    pub remote_addrs: Option<String>,
    pub service: Option<String>,
    /// Names of the network adapters the rule is limited to; `None` means all of them.
    pub interfaces: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProfileState {
    pub domain: bool,
    pub private: bool,
    pub public: bool,
    pub current: i32,
}

impl ProfileState {
    /// The firewall is on for every profile that is currently in use.
    pub fn active_profiles_on(&self) -> bool {
        let on = |bit: i32, enabled: bool| self.current & bit == 0 || enabled;
        on(PROFILE_DOMAIN, self.domain) && on(PROFILE_PRIVATE, self.private) && on(PROFILE_PUBLIC, self.public)
    }
}

/// Sends one `fw.*` request to the daemon, which holds the rules, and reads the answer as `T`.
fn ask<T: serde::de::DeserializeOwned>(method: &str, params: serde_json::Value) -> Result<T, String> {
    ask_at(std::path::Path::new(crate::daemon::CLIENT_SOCKET), method, params)
}

fn ask_at<T: serde::de::DeserializeOwned>(socket: &std::path::Path, method: &str, params: serde_json::Value) -> Result<T, String> {
    let reply = crate::daemon::request(socket, method, params)?;
    serde_json::from_value(reply).map_err(|e| format!("Unreadable answer from RustWarden's service ({e})"))
}

/// Whether the daemon answers and its firewall works. The window asks often, so an answer is good for two seconds.
pub fn available() -> bool {
    static LAST: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    match *last {
        Some((at, ok)) if at.elapsed() < Duration::from_secs(2) => ok,
        _ => {
            let ok = ask::<ProfileState>("fw.profile", json!({})).is_ok();
            *last = Some((Instant::now(), ok));
            ok
        }
    }
}

#[derive(serde::Deserialize)]
struct Group {
    rules: Vec<Rule>,
    total: usize,
}

/// Every rule whose group equals `group`, plus how many rules exist in total.
pub fn rules_in_group(group: &str) -> Result<(Vec<Rule>, usize), String> {
    ask::<Group>("fw.group", json!({ "group": group })).map(|g| (g.rules, g.total))
}

pub fn rules_named(prefix: &str) -> Result<Vec<Rule>, String> {
    ask("fw.named", json!({ "prefix": prefix }))
}

pub fn enabled_outbound_allows() -> Result<Vec<Rule>, String> {
    ask("fw.enabled", json!({ "block": false }))
}

pub fn enabled_outbound_blocks() -> Result<Vec<Rule>, String> {
    ask("fw.enabled", json!({ "block": true }))
}

pub fn adopt_rule(old_name: &str, new_name: &str, group: &str) -> Result<(), String> {
    ask("fw.adopt", json!({ "old": old_name, "new": new_name, "group": group }))
}

/// Whether the firewall can hold a rule for this program: any path will do here (Windows refuses some).
pub fn accepts_program(_path: &str) -> bool {
    true
}

pub fn add_rule(spec: &RuleSpec) -> Result<(), String> {
    ask("fw.add", json!({ "rule": spec }))
}

pub fn remove_rule(name: &str) -> Result<(), String> {
    ask("fw.remove", json!({ "name": name }))
}

pub fn set_rule_enabled(name: &str, enabled: bool) -> Result<(), String> {
    ask("fw.enable", json!({ "name": name, "enabled": enabled }))
}

pub fn restore_rule(name: &str, allow_ok: bool) -> Result<(), String> {
    ask("fw.restore", json!({ "name": name, "allow_ok": allow_ok }))
}

pub fn service_has_sid(_name: &str) -> Result<bool, String> {
    Ok(false)
}

pub fn profile_state() -> Result<ProfileState, String> {
    ask("fw.profile", json!({}))
}

/// RustWarden's own firewall is on whenever its service runs: there is nothing to switch on.
pub fn enable_windows_firewall() -> Result<(), String> {
    profile_state().map(|_| ())
}

pub fn default_outbound_blocked() -> Result<[bool; 3], String> {
    ask("fw.default", json!({}))
}

pub fn set_default_outbound_blocked(blocked: [bool; 3]) -> Result<(), String> {
    ask("fw.set_default", json!({ "blocked": blocked }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn rules_make_the_trip_to_the_daemon_and_back() {
        let dir = std::env::temp_dir().join(format!("rw-fwrpc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Mutex::new(crate::sys::fwengine::Store::load(&dir.join("fw.json")).unwrap());
        let socket = dir.join("s.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let handler: crate::daemon::Handler = Arc::new(move |m, p| store.lock().unwrap().call(m, p));
        std::thread::spawn(move || crate::daemon::serve(listener, Default::default(), handler, |_| true));
        let spec = RuleSpec {
            name: "n".into(),
            description: String::new(),
            grouping: "RustWarden".into(),
            program: Some("/a".into()),
            outbound: true,
            block: true,
            enabled: true,
            protocol: None,
            local_ports: None,
            remote_ports: None,
            remote_addrs: None,
            service: None,
            interfaces: None,
        };
        ask_at::<()>(&socket, "fw.add", json!({ "rule": spec })).unwrap();
        let group: Group = ask_at(&socket, "fw.group", json!({ "group": "RustWarden" })).unwrap();
        assert_eq!((group.rules.len(), group.rules[0].program.as_str(), group.total), (1, "/a", 7));
        assert_eq!(ask_at::<[bool; 3]>(&socket, "fw.default", json!({})).unwrap(), [false; 3]);
        assert!(ask_at::<()>(&socket, "fw.enable", json!({ "name": "missing", "enabled": true })).unwrap_err().contains("no firewall rule"));
        assert!(ask_at::<()>(&dir.join("nobody"), "fw.default", json!({})).unwrap_err().contains("isn't running"));
    }
}
