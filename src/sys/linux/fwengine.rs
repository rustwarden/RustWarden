//! The daemon's firewall rules and the allow-or-block decision. It keeps what Windows Firewall keeps for the Windows
//! build: named, grouped rules, an on/off switch each, and the default for outgoing connections. A matching block rule
//! wins over any allow rule; without a match the default applies. Incoming connections are only ever stopped by a block
//! rule, and loopback is never filtered.

use super::firewall::{PROFILE_PRIVATE, ProfileState, Rule, RuleSpec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// The group of the rules every system needs, like Windows' built-in "Core Networking" allows.
pub const CORE_GROUP: &str = "Core networking";

/// A new connection to decide about.
#[derive(Clone, Debug)]
pub struct Conn<'a> {
    pub outbound: bool,
    /// The program's path; `None` when no process could be named.
    pub program: Option<&'a str>,
    /// IP protocol number.
    pub proto: u8,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub interface: Option<&'a str>,
}

/// The items of a comma-separated list, with `*` and `any` meaning no limit.
fn items(list: Option<&str>) -> Option<impl Iterator<Item = &str>> {
    let list = list?.trim();
    (!list.is_empty() && list != "*" && !list.eq_ignore_ascii_case("any")).then(|| list.split(',').map(str::trim))
}

/// A port or a range ("80", "1-52").
fn port_range(item: &str) -> Option<(u16, u16)> {
    let (a, b) = item.split_once('-').unwrap_or((item, item));
    Some((a.parse().ok()?, b.parse().ok()?)).filter(|r| r.0 <= r.1)
}

fn bits(ip: IpAddr) -> (u128, u32) {
    match ip {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

/// The first and last address of an address, a subnet ("10.0.0.0/8") or a range ("10.0.0.1-10.0.0.9"), and its family.
fn address_range(item: &str) -> Option<(u128, u128, u32)> {
    if let Some((a, b)) = item.split_once('-') {
        let ((a, wa), (b, wb)) = (bits(a.parse().ok()?), bits(b.parse().ok()?));
        return (wa == wb && a <= b).then_some((a, b, wa));
    }
    let (ip, prefix) = item.split_once('/').unwrap_or((item, ""));
    let (ip, width) = bits(ip.parse().ok()?);
    // A Windows-style dotted mask ("/255.255.255.255") counts its ones.
    let prefix = match prefix {
        "" => width,
        p => p.parse::<u32>().ok().or_else(|| p.parse::<std::net::Ipv4Addr>().ok().map(|m| u32::from(m).count_ones()))?,
    };
    let host = width.checked_sub(prefix)?;
    let mask = if host >= 128 { u128::MAX } else { (1u128 << host) - 1 };
    Some((ip & !mask, ip | mask, width))
}

fn contains_port(list: Option<&str>, port: u16) -> bool {
    items(list).is_none_or(|mut i| i.any(|item| port_range(item).is_some_and(|(a, b)| (a..=b).contains(&port))))
}

fn contains_address(list: Option<&str>, ip: IpAddr) -> bool {
    let (n, width) = bits(ip.to_canonical());
    items(list).is_none_or(|mut i| i.any(|item| address_range(item).is_some_and(|(a, b, w)| w == width && (a..=b).contains(&n))))
}

fn matches(r: &RuleSpec, c: &Conn) -> bool {
    // A rule limited to a Windows service can't be told apart here, so it matches nothing.
    r.enabled
        && r.outbound == c.outbound
        && r.service.as_deref().is_none_or(str::is_empty)
        && r.program.as_deref().is_none_or(|p| c.program == Some(p))
        && r.protocol.is_none_or(|p| p == i32::from(c.proto))
        && contains_port(r.local_ports.as_deref(), c.local.port())
        && contains_port(r.remote_ports.as_deref(), c.remote.port())
        && contains_address(r.remote_addrs.as_deref(), c.remote.ip())
        && r.interfaces.as_ref().is_none_or(|list| c.interface.is_some_and(|i| list.iter().any(|l| l == i)))
}

/// The name of the VPN kill switch's rules (`live::guard::KILL_PREFIX`).
const KILL_PREFIX: &str = "RustWarden guard vpn kill ";
/// The mark `wg-quick` puts on a WireGuard tunnel's own packets, which the kill switch must let out.
const WIREGUARD_MARK: u32 = 51820;

/// The `nft` match for one rule's addresses in one family: `None` when it names addresses but none of this family.
fn nft_addresses(list: Option<&str>, width: u32, side: &str) -> Option<String> {
    let Some(items) = items(list) else { return Some(String::new()) };
    let show = |n: u128| if width == 32 { std::net::Ipv4Addr::from(n as u32).to_string() } else { std::net::Ipv6Addr::from(n).to_string() };
    let set: Vec<String> = items.filter_map(address_range).filter(|r| r.2 == width).map(|(a, b, _)| if a == b { show(a) } else { format!("{}-{}", show(a), show(b)) }).collect();
    (!set.is_empty()).then(|| format!("{} {side} {{ {} }} ", if width == 32 { "ip" } else { "ip6" }, set.join(", ")))
}

/// A block rule that names no program as `nft` rules, which judge every packet and so stop open connections too.
fn nft_drops(table: &str, r: &RuleSpec) -> String {
    let (chain, device, address, remote_port, local_port) = if r.outbound { ("static_out", "oifname", "daddr", "dport", "sport") } else { ("static_in", "iifname", "saddr", "sport", "dport") };
    let mut matching = String::new();
    if let Some(list) = &r.interfaces {
        if list.is_empty() {
            return String::new();
        }
        matching += &format!("{device} {{ {} }} ", list.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(", "));
    }
    let ports = [(&r.remote_ports, remote_port), (&r.local_ports, local_port)];
    match r.protocol {
        Some(p) => matching += &format!("meta l4proto {p} "),
        None if ports.iter().any(|p| items(p.0.as_deref()).is_some()) => matching += "meta l4proto { 6, 17 } ",
        None => {}
    }
    for (list, side) in ports {
        if let Some(list) = items(list.as_deref()) {
            matching += &format!("th {side} {{ {} }} ", list.collect::<Vec<_>>().join(", "));
        }
    }
    if items(r.remote_addrs.as_deref()).is_none() {
        return format!("add rule {table} {chain} {matching}drop\n");
    }
    [32, 128].into_iter().filter_map(|w| nft_addresses(r.remote_addrs.as_deref(), w, address)).map(|a| format!("add rule {table} {chain} {matching}{a}drop\n")).collect()
}

/// Refuses a rule that could never match as written, rather than accepting a block that blocks nothing.
fn check(r: &RuleSpec) -> Result<(), String> {
    if r.name.trim().is_empty() {
        return Err("A firewall rule needs a name".into());
    }
    // Adapter names go into the nftables script; the kernel allows none of these in one anyway.
    if let Some(bad) = r.interfaces.iter().flatten().find(|i| i.is_empty() || i.len() > 15 || i.contains(|c: char| c == '"' || c == '\\' || c.is_whitespace() || c.is_control())) {
        return Err(format!("'{bad}' isn't a network adapter's name"));
    }
    for list in [&r.local_ports, &r.remote_ports] {
        if let Some(bad) = items(list.as_deref()).and_then(|mut i| i.find(|i| port_range(i).is_none())) {
            return Err(format!("'{bad}' isn't a port or a range of ports"));
        }
    }
    if let Some(bad) = items(r.remote_addrs.as_deref()).and_then(|mut i| i.find(|i| address_range(i).is_none())) {
        return Err(format!("'{bad}' isn't an address, subnet or range"));
    }
    Ok(())
}

/// What a system can't do without once outgoing connections are blocked by default: name lookups, address leases and
/// the clock.
fn core_rules() -> Vec<RuleSpec> {
    let rule = |name: &str, program: Option<&str>, protocol: u8, remote_ports: &str| RuleSpec {
        name: format!("{CORE_GROUP}: {name}"),
        description: "Keeps the system's own networking working while other outgoing connections are blocked.".into(),
        grouping: CORE_GROUP.into(),
        program: program.map(str::to_owned),
        outbound: true,
        block: false,
        enabled: true,
        protocol: Some(i32::from(protocol)),
        local_ports: None,
        remote_ports: Some(remote_ports.into()),
        remote_addrs: None,
        service: None,
        interfaces: None,
    };
    const RESOLVED: &str = "/usr/lib/systemd/systemd-resolved";
    vec![
        rule("DNS (UDP)", Some(RESOLVED), UDP, "53"),
        rule("DNS (TCP)", Some(RESOLVED), TCP, "53,853"),
        // DHCP clients use raw or short-lived sockets, so these go by port alone.
        rule("DHCP", None, UDP, "67,547"),
        rule("Time", Some("/usr/lib/systemd/systemd-timesyncd"), UDP, "123"),
        // Ubuntu keeps time with chrony, which also fetches its keys over TCP (NTS).
        rule("Time (chrony)", Some("/usr/sbin/chronyd"), UDP, "123"),
        rule("Time keys (chrony)", Some("/usr/sbin/chronyd"), TCP, "4460"),
    ]
}

#[derive(Clone, Serialize, Deserialize)]
struct Saved {
    rules: Vec<RuleSpec>,
    block_outbound: bool,
}

/// The rules and the default, kept in a file only root can write.
#[derive(Clone)]
pub struct Store {
    saved: Saved,
    path: PathBuf,
}

impl Store {
    /// Reads `path`. A missing file starts with the core rules; a damaged one is an error, so that it isn't overwritten.
    pub fn load(path: &Path) -> Result<Store, String> {
        let saved = match std::fs::read(path) {
            Ok(bytes) => {
                let mut saved: Saved = serde_json::from_slice(&bytes).map_err(|e| format!("{} is damaged ({e})", path.display()))?;
                // A newer version may need core rules the file was written without. Ones switched off stay as they are.
                let missing: Vec<RuleSpec> = core_rules().into_iter().filter(|c| !saved.rules.iter().any(|r| r.name == c.name)).collect();
                saved.rules.extend(missing);
                saved
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Saved { rules: core_rules(), block_outbound: false },
            Err(e) => return Err(format!("can't read {} ({e})", path.display())),
        };
        Ok(Store { saved, path: path.to_owned() })
    }

    fn save(&self) -> Result<(), String> {
        let write = || -> std::io::Result<()> {
            if let Some(dir) = self.path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            // Written beside and renamed over, so a crash leaves the old file or the new one.
            let next = self.path.with_extension("new");
            std::fs::write(&next, serde_json::to_vec_pretty(&self.saved)?)?;
            std::fs::rename(next, &self.path)
        };
        write().map_err(|e| format!("Couldn't save the firewall rules: {e}"))
    }

    /// Whether the connection may go ahead.
    pub fn allows(&self, c: &Conn) -> bool {
        if c.remote.ip().to_canonical().is_loopback() {
            return true;
        }
        let mut allowed = false;
        for r in self.saved.rules.iter().filter(|r| matches(r, c)) {
            if r.block {
                return false;
            }
            allowed = true;
        }
        allowed || !c.outbound || !self.saved.block_outbound
    }

    /// The `nft` script that puts the enabled program-less block rules in `table`, replacing what was there.
    pub fn nft_script(&self, table: &str) -> String {
        let mut script: String = [("static_in", "input"), ("static_out", "output")]
            .iter()
            .map(|(chain, hook)| format!("table {table} {{\n  chain {chain} {{\n    type filter hook {hook} priority -5; policy accept;\n  }}\n}}\nflush chain {table} {chain}\n"))
            .collect();
        let blocks: Vec<&RuleSpec> = self.saved.rules.iter().filter(|r| r.enabled && r.block && r.program.is_none() && r.service.as_deref().is_none_or(str::is_empty)).collect();
        if blocks.is_empty() {
            return script;
        }
        script += &format!("add rule {table} static_in iifname \"lo\" accept\nadd rule {table} static_out oifname \"lo\" accept\n");
        // The kill switch's blocks come last, after the tunnel's own packets have been let past them.
        let (kill, other): (Vec<_>, Vec<_>) = blocks.into_iter().partition(|r| r.name.starts_with(KILL_PREFIX));
        script.extend(other.iter().map(|r| nft_drops(table, r)));
        if !kill.is_empty() {
            script += &format!("add rule {table} static_out meta mark {WIREGUARD_MARK} accept\n");
            script.extend(kill.iter().map(|r| nft_drops(table, r)));
        }
        script
    }

    /// Whether a rule blocking this very program matches, whichever way the connection was made.
    pub fn program_blocked(&self, c: &Conn) -> bool {
        [true, false].iter().any(|outbound| {
            let c = Conn { outbound: *outbound, ..c.clone() };
            self.saved.rules.iter().any(|r| r.block && r.program.is_some() && matches(r, &c))
        })
    }

    fn listed(&self, keep: impl Fn(&RuleSpec) -> bool) -> Vec<Rule> {
        self.saved
            .rules
            .iter()
            .filter(|r| keep(r))
            .map(|r| Rule {
                name: r.name.clone(),
                grouping: r.grouping.clone(),
                program: r.program.clone().unwrap_or_default(),
                service: r.service.clone().unwrap_or_default(),
                outbound: r.outbound,
                block: r.block,
                enabled: r.enabled,
            })
            .collect()
    }

    /// Applies `change` to every rule called `name` and saves. An error if there is none.
    fn change(&mut self, name: &str, change: impl Fn(&mut RuleSpec) -> Result<(), String>) -> Result<(), String> {
        let mut found = false;
        for r in self.saved.rules.iter_mut().filter(|r| r.name == name) {
            change(r)?;
            found = true;
        }
        if !found {
            return Err(format!("There is no firewall rule called '{name}'"));
        }
        self.save()
    }

    /// Answers one `fw.*` request (the other end is `sys::firewall`).
    pub fn call(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        let text = |key: &str| params[key].as_str().ok_or_else(|| format!("'{key}' is missing"));
        let flag = |key: &str| params[key].as_bool().ok_or_else(|| format!("'{key}' is missing"));
        match method {
            "fw.group" => {
                let group = text("group")?;
                Ok(json!({ "rules": self.listed(|r| r.grouping == group), "total": self.saved.rules.len() }))
            }
            "fw.named" => {
                let prefix = text("prefix")?;
                Ok(json!(self.listed(|r| r.name.starts_with(prefix))))
            }
            "fw.enabled" => {
                let block = flag("block")?;
                Ok(json!(self.listed(|r| r.enabled && r.outbound && r.block == block)))
            }
            "fw.add" => {
                let spec: RuleSpec = serde_json::from_value(params["rule"].clone()).map_err(|e| format!("unreadable rule ({e})"))?;
                check(&spec)?;
                self.saved.rules.push(spec);
                self.save().map(|()| Value::Null)
            }
            // A rule that is already gone counts as removed.
            "fw.remove" => {
                let name = text("name")?;
                self.saved.rules.retain(|r| r.name != name);
                self.save().map(|()| Value::Null)
            }
            "fw.enable" => {
                let enabled = flag("enabled")?;
                self.change(text("name")?, |r| {
                    r.enabled = enabled;
                    Ok(())
                })
                .map(|()| Value::Null)
            }
            // Switches back on only what Block All switched off: never an incoming rule, and an allow only if asked.
            "fw.restore" => {
                let allow_ok = flag("allow_ok")?;
                self.change(text("name")?, |r| {
                    if !r.outbound || (!r.block && !allow_ok) {
                        return Err("That rule isn't one RustWarden switches back on".into());
                    }
                    r.enabled = true;
                    Ok(())
                })
                .map(|()| Value::Null)
            }
            "fw.adopt" => {
                let (new, group) = (text("new")?.to_owned(), text("group")?.to_owned());
                self.change(text("old")?, |r| {
                    (r.name, r.grouping) = (new.clone(), group.clone());
                    Ok(())
                })
                .map(|()| Value::Null)
            }
            "fw.profile" => {
                let on = ProfileState { domain: true, private: true, public: true, current: PROFILE_PRIVATE };
                Ok(json!(on))
            }
            "fw.default" => Ok(json!(vec![self.saved.block_outbound; 3])),
            // Linux has one set of rules, so the profile in use (private) decides.
            "fw.set_default" => {
                let blocked: [bool; 3] = serde_json::from_value(params["blocked"].clone()).map_err(|_| "'blocked' is missing".to_owned())?;
                self.saved.block_outbound = blocked[1];
                self.save().map(|()| Value::Null)
            }
            other => Err(format!("unknown request '{other}'")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("rw-fw-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::load(&dir.join("firewall.json")).unwrap()
    }

    fn conn<'a>(program: &'a str, remote: &str) -> Conn<'a> {
        Conn { outbound: true, program: Some(program), proto: TCP, local: "10.0.0.2:50000".parse().unwrap(), remote: remote.parse().unwrap(), interface: Some("ens33") }
    }

    fn add(s: &mut Store, rule: Value) -> Result<Value, String> {
        let mut spec = json!({ "name": "r", "description": "", "grouping": "RustWarden", "program": null, "outbound": true, "block": true, "enabled": true, "protocol": null,
            "local_ports": null, "remote_ports": null, "remote_addrs": null, "service": null, "interfaces": null });
        for (k, v) in rule.as_object().unwrap() {
            spec[k] = v.clone();
        }
        s.call("fw.add", &json!({ "rule": spec }))
    }

    #[test]
    fn a_block_beats_an_allow_and_otherwise_the_default_decides() {
        let mut s = store("order");
        let web = conn("/usr/bin/web", "93.184.216.34:443");
        assert!(s.allows(&web));
        s.call("fw.set_default", &json!({ "blocked": [true, true, true] })).unwrap();
        assert!(!s.allows(&web));
        add(&mut s, json!({ "name": "allow web", "program": "/usr/bin/web", "block": false })).unwrap();
        assert!(s.allows(&web));
        assert!(!s.allows(&conn("/usr/bin/other", "93.184.216.34:443")));
        add(&mut s, json!({ "name": "block web", "program": "/usr/bin/web" })).unwrap();
        assert!(!s.allows(&web));
        s.call("fw.enable", &json!({ "name": "block web", "enabled": false })).unwrap();
        assert!(s.allows(&web));
        // Incoming connections need a block rule to be stopped, and loopback is never filtered.
        assert!(s.allows(&Conn { outbound: false, ..web.clone() }));
        assert!(s.allows(&conn("/usr/bin/other", "127.0.0.1:80")) && s.allows(&conn("/usr/bin/other", "[::1]:80")));
    }

    #[test]
    fn name_lookups_survive_a_default_block() {
        let mut s = store("core");
        s.call("fw.set_default", &json!({ "blocked": [true, true, true] })).unwrap();
        let lookup = Conn { proto: UDP, ..conn("/usr/lib/systemd/systemd-resolved", "1.1.1.1:53") };
        assert!(s.allows(&lookup));
        assert!(!s.allows(&Conn { program: Some("/usr/bin/other"), ..lookup }));
    }

    #[test]
    fn ports_addresses_and_adapters_narrow_a_rule() {
        let mut s = store("narrow");
        add(&mut s, json!({ "remote_addrs": "10.0.0.0/8,192.168.1.5-192.168.1.9,fe80::/10", "remote_ports": "1-52,54-65535" })).unwrap();
        for (remote, allowed) in
            [("10.9.9.9:80", false), ("10.9.9.9:53", true), ("192.168.1.7:22", false), ("192.168.1.10:22", true), ("[fe80::1]:80", false), ("[2001:db8::1]:80", true), ("[::ffff:10.1.1.1]:80", false)]
        {
            assert_eq!(s.allows(&conn("/x", remote)), allowed, "{remote}");
        }
        s.call("fw.remove", &json!({ "name": "r" })).unwrap();
        add(&mut s, json!({ "interfaces": ["tun0"] })).unwrap();
        assert!(s.allows(&conn("/x", "1.2.3.4:80")));
        assert!(!s.allows(&Conn { interface: Some("tun0"), ..conn("/x", "1.2.3.4:80") }));
    }

    #[test]
    fn a_rule_that_could_never_match_is_refused() {
        let mut s = store("bad");
        for bad in [json!({ "remote_addrs": "example.com" }), json!({ "remote_ports": "http" }), json!({ "local_ports": "9-1" }), json!({ "name": " " })] {
            assert!(add(&mut s, bad.clone()).is_err(), "{bad}");
        }
        assert!(s.listed(|r| r.block).is_empty());
    }

    #[test]
    fn program_less_blocks_become_packet_rules() {
        let mut s = store("nft");
        assert!(!s.nft_script("inet t").contains("add rule"));
        add(&mut s, json!({ "name": "RustWarden guard vpn kill 1", "remote_addrs": "1.0.0.0-9.255.255.255,2001:db8::/32", "interfaces": ["ens33"] })).unwrap();
        add(&mut s, json!({ "name": "doh", "protocol": 6, "remote_ports": "443,853", "remote_addrs": "1.1.1.1" })).unwrap();
        add(&mut s, json!({ "name": "one program", "program": "/a" })).unwrap();
        let script = s.nft_script("inet t");
        let lines: Vec<&str> = script.lines().filter(|l| l.starts_with("add rule")).collect();
        assert_eq!(
            lines,
            [
                "add rule inet t static_in iifname \"lo\" accept",
                "add rule inet t static_out oifname \"lo\" accept",
                "add rule inet t static_out meta l4proto 6 th dport { 443, 853 } ip daddr { 1.1.1.1 } drop",
                "add rule inet t static_out meta mark 51820 accept",
                "add rule inet t static_out oifname { \"ens33\" } ip daddr { 1.0.0.0-9.255.255.255 } drop",
                "add rule inet t static_out oifname { \"ens33\" } ip6 daddr { 2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff } drop",
            ]
        );
        assert!(add(&mut s, json!({ "interfaces": ["a\" accept"] })).is_err());
    }

    #[test]
    fn rules_are_kept_and_listed_by_group_and_name() {
        let mut s = store("keep");
        add(&mut s, json!({ "name": "RustWarden block out: a", "program": "/a" })).unwrap();
        let again = Store::load(&s.path).unwrap();
        assert_eq!(again.listed(|r| r.grouping == "RustWarden").len(), 1);
        let reply = s.call("fw.group", &json!({ "group": "RustWarden" })).unwrap();
        assert_eq!((reply["rules"][0]["program"].as_str(), reply["total"].as_u64()), (Some("/a"), Some(7)));
        assert!(s.call("fw.restore", &json!({ "name": "Core networking: DHCP", "allow_ok": false })).is_err());
        s.call("fw.adopt", &json!({ "old": "RustWarden block out: a", "new": "b", "group": "g" })).unwrap();
        assert_eq!(s.call("fw.named", &json!({ "prefix": "b" })).unwrap()[0]["grouping"], "g");
        std::fs::write(&s.path, "not json").unwrap();
        assert!(Store::load(&s.path).is_err());
    }
}
