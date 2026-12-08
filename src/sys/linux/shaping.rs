//! The daemon's bandwidth limits. Each limited program's connections get a mark when they start (from the connection
//! hook); nftables then drops what goes over the program's rate, in each direction, and sets the priority's DSCP value.
//! TCP settles at the rate; unlike the Windows driver this caps by dropping, not by delaying.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// The upper half of every mark RustWarden sets, telling them apart from others' (a WireGuard tunnel's, say).
pub const MARK_BASE: u32 = 0x5257_0000;
const MARK_MASK: u32 = 0xffff_0000;

/// One program's limit. Rates are in bits per second; 0 means that direction isn't capped.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Limit {
    pub name: String,
    pub program: String,
    pub up: u64,
    pub down: u64,
    pub dscp: Option<u8>,
    /// The connection mark, chosen by the daemon.
    #[serde(default)]
    pub mark: u32,
}

/// A rate as an `nft` match for what is over it. The burst allows for the large segments the kernel hands over at once,
/// each of which would otherwise be over any smaller one.
fn over(bits: u64) -> String {
    let bytes = (bits / 8).max(1);
    format!("limit rate over {bytes} bytes/second burst {} bytes drop", (bytes / 4).max(131_072))
}

#[derive(Clone)]
pub struct Limits {
    limits: Vec<Limit>,
    path: PathBuf,
}

impl Limits {
    pub fn load(path: &Path) -> Result<Limits, String> {
        let limits = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("{} is damaged ({e})", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("can't read {} ({e})", path.display())),
        };
        Ok(Limits { limits, path: path.to_owned() })
    }

    fn save(&self) -> Result<(), String> {
        let write = || -> std::io::Result<()> {
            if let Some(dir) = self.path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let next = self.path.with_extension("new");
            std::fs::write(&next, serde_json::to_vec_pretty(&self.limits)?)?;
            std::fs::rename(next, &self.path)
        };
        write().map_err(|e| format!("Couldn't save the bandwidth limits: {e}"))
    }

    /// Saves `next` and makes it the limits; on failure nothing changes.
    fn replace(&mut self, next: Vec<Limit>) -> Result<(), String> {
        let before = std::mem::replace(&mut self.limits, next);
        self.save().inspect_err(|_| self.limits = before)
    }

    /// The mark for a new connection of `program`; 0 when it has no limit.
    pub fn mark_of(&self, program: &str) -> u32 {
        self.limits.iter().find(|l| l.program == program).map_or(0, |l| l.mark)
    }

    /// The `nft` script that puts the limits in `table`, replacing what was there.
    pub fn nft_script(&self, table: &str) -> String {
        let mut script = String::new();
        // After the connection hook (before this), which sets the packet's mark; it is copied to the connection.
        for (chain, hook, priority) in [("mark_in", "input", 1), ("mark_out", "output", 1), ("limit_in", "input", 2), ("limit_out", "output", 2)] {
            script += &format!("table {table} {{\n  chain {chain} {{\n    type filter hook {hook} priority {priority}; policy accept;\n  }}\n}}\nflush chain {table} {chain}\n");
        }
        for chain in ["mark_in", "mark_out"] {
            script += &format!("add rule {table} {chain} meta mark & {MARK_MASK:#010x} == {MARK_BASE:#010x} ct mark set meta mark\n");
        }
        for l in &self.limits {
            for (chain, bits) in [("limit_out", l.up), ("limit_in", l.down)] {
                if bits > 0 {
                    script += &format!("add rule {table} {chain} ct mark {:#010x} {}\n", l.mark, over(bits));
                }
            }
            if let Some(dscp) = l.dscp {
                for (family, key) in [("ipv4", "ip"), ("ipv6", "ip6")] {
                    script += &format!("add rule {table} limit_out meta nfproto {family} ct mark {:#010x} {key} dscp set {dscp}\n", l.mark);
                }
            }
        }
        script
    }

    /// Answers one `qos.*` request. A change returns the program whose open connections need their mark set.
    pub fn call(&mut self, method: &str, params: &Value) -> Result<(Value, Vec<String>), String> {
        match method {
            "qos.list" => Ok((json!(self.limits), Vec::new())),
            "qos.set" => {
                let mut limit: Limit = serde_json::from_value(params["limit"].clone()).map_err(|e| format!("unreadable limit ({e})"))?;
                if limit.name.is_empty() || !limit.program.starts_with('/') {
                    return Err("A limit needs a name and a program".into());
                }
                if limit.dscp.is_some_and(|d| d > 63) {
                    return Err("A DSCP value is at most 63".into());
                }
                let mut changed = vec![limit.program.clone()];
                // Edited on a copy, kept only once saved, so a failed save leaves the limits as they were on disk.
                let mut next = self.limits.clone();
                // Replacing keeps the mark, so connections already marked stay under the limit.
                let old = next.iter().position(|l| l.name == limit.name).map(|i| next.remove(i));
                limit.mark = match old {
                    Some(old) => {
                        changed.push(old.program);
                        old.mark
                    }
                    None => (1..=0xffff).map(|n| MARK_BASE | n).find(|m| !next.iter().any(|l| l.mark == *m)).ok_or("There are too many limits")?,
                };
                next.push(limit);
                self.replace(next)?;
                changed.dedup();
                Ok((Value::Null, changed))
            }
            "qos.remove" => {
                let name = params["name"].as_str().ok_or("'name' is missing")?;
                let (gone, kept): (Vec<Limit>, Vec<Limit>) = self.limits.iter().cloned().partition(|l| l.name == name);
                self.replace(kept)?;
                Ok((Value::Null, gone.into_iter().map(|l| l.program).collect()))
            }
            other => Err(format!("unknown request '{other}'")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(name: &str) -> Limits {
        let dir = std::env::temp_dir().join(format!("rw-qos-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Limits::load(&dir.join("limits.json")).unwrap()
    }

    fn set(l: &mut Limits, name: &str, program: &str, up: u64, down: u64, dscp: Option<u8>) -> Result<(Value, Vec<String>), String> {
        l.call("qos.set", &json!({ "limit": { "name": name, "program": program, "up": up, "down": down, "dscp": dscp } }))
    }

    #[test]
    fn a_change_that_cannot_be_saved_changes_nothing() {
        let mut l = limits("unsaved");
        set(&mut l, "a", "/usr/bin/a", 8_000_000, 0, None).unwrap();
        // A path under a file can never be written.
        let blocker = std::env::temp_dir().join(format!("rw-qos-blocker-{}", std::process::id()));
        std::fs::write(&blocker, b"x").unwrap();
        l.path = blocker.join("limits.json");
        assert!(set(&mut l, "b", "/usr/bin/b", 1_000, 0, None).is_err());
        assert!(set(&mut l, "a", "/usr/bin/other", 1_000, 0, None).is_err());
        assert!(l.call("qos.remove", &json!({ "name": "a" })).is_err());
        assert_eq!((l.mark_of("/usr/bin/a"), l.mark_of("/usr/bin/b"), l.mark_of("/usr/bin/other")), (0x5257_0001, 0, 0));
        let _ = std::fs::remove_file(blocker);
    }

    #[test]
    fn each_direction_is_capped_for_marked_connections() {
        let mut l = limits("nft");
        set(&mut l, "a", "/usr/bin/a", 8_000_000, 0, Some(8)).unwrap();
        set(&mut l, "b", "/usr/bin/b", 0, 800_000, None).unwrap();
        assert_eq!((l.mark_of("/usr/bin/a"), l.mark_of("/usr/bin/b"), l.mark_of("/x")), (0x5257_0001, 0x5257_0002, 0));
        let script = l.nft_script("inet t");
        assert!(script.contains("add rule inet t mark_out meta mark & 0xffff0000 == 0x52570000 ct mark set meta mark"));
        assert!(script.contains("add rule inet t limit_out ct mark 0x52570001 limit rate over 1000000 bytes/second burst 250000 bytes drop"));
        assert!(script.contains("add rule inet t limit_in ct mark 0x52570002 limit rate over 100000 bytes/second burst 131072 bytes drop"));
        assert!(script.contains("meta nfproto ipv6 ct mark 0x52570001 ip6 dscp set 8"));
        assert!(!script.contains("limit_in ct mark 0x52570001"));
    }

    #[test]
    fn replacing_keeps_the_mark_and_removing_frees_it() {
        let mut l = limits("keep");
        set(&mut l, "a", "/a", 1000, 0, None).unwrap();
        assert_eq!(set(&mut l, "a", "/moved", 2000, 0, None).unwrap().1, ["/moved", "/a"]);
        assert_eq!(l.mark_of("/moved"), 0x5257_0001);
        assert_eq!(Limits::load(&l.path).unwrap().limits, l.limits);
        assert_eq!(l.call("qos.remove", &json!({ "name": "a" })).unwrap().1, ["/moved"]);
        assert!(l.limits.is_empty() && set(&mut l, "x", "relative", 1, 1, None).is_err() && set(&mut l, "x", "/x", 1, 1, Some(64)).is_err());
    }
}
