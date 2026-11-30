//! What Windows' Driver mode does to DNS and domains, done by the daemon: blocking by domain (a DNS query or TLS hello
//! naming one is dropped, through a second packet queue) and sending every program's DNS to one resolver (address
//! translation). Neither is saved: the window sends them while it runs and takes them back when it stops.

use super::conntrack;
use super::nfqueue::Queue;
use crate::domainblock::Matcher;
use crate::netpkt;
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// The packet queue domain blocking reads (the firewall's is [`super::nfqueue::QUEUE`]).
pub const QUEUE: u16 = 4246;

/// The chain that queues DNS queries and the first packets of HTTPS connections, empty unless `on`. Queries to the
/// local resolver are included, so a cached answer can't get round a block. `bypass`: with nobody reading, all pass.
fn domains_script(table: &str, on: bool) -> String {
    let mut script = format!("table {table} {{\n  chain domains {{\n    type filter hook output priority -3; policy accept;\n  }}\n}}\nflush chain {table} domains\n");
    if on {
        for rule in ["udp dport 53", "oifname != \"lo\" tcp dport 443 ct original packets 2-6"] {
            script += &format!("add rule {table} domains {rule} queue num {QUEUE} bypass\n");
        }
    }
    script
}

/// The chain that redirects plain DNS to `resolver`, empty without one. The local resolver's own address is left
/// alone; what it asks the network in turn is redirected.
fn dns_script(table: &str, resolver: Option<Ipv4Addr>) -> String {
    let mut script = format!("table {table} {{\n  chain dns_force {{\n    type nat hook output priority -100; policy accept;\n  }}\n}}\nflush chain {table} dns_force\n");
    if let Some(r) = resolver {
        for proto in ["udp", "tcp"] {
            script += &format!("add rule {table} dns_force ip daddr != 127.0.0.0/8 ip daddr != {r} {proto} dport 53 counter dnat ip to {r}\n");
        }
    }
    script
}

/// Whether the packet should be dropped: a TLS hello or a DNS query for a blocked name.
fn should_drop(m: &Matcher, packet: &[u8]) -> bool {
    let Some(p) = netpkt::parse(packet) else { return false };
    let payload = &packet[p.payload.min(packet.len())..];
    if p.proto == netpkt::TCP {
        crate::netparse::sni(payload).is_some_and(|host| m.blocks(&host))
    } else {
        p.dport == 53 && crate::netparse::dns(payload).filter(|d| !d.response).is_some_and(|d| m.blocks(&d.question.0))
    }
}

/// The window's side: blocks these domains (none lifts the block); returns how many packets were dropped so far.
pub fn set_domains(domains: &[&String]) -> Result<u64, String> {
    let reply = crate::daemon::request(std::path::Path::new(crate::daemon::CLIENT_SOCKET), "net.domains", json!({ "domains": domains }))?;
    Ok(reply["blocked"].as_u64().unwrap_or(0))
}

/// The window's side: sends plain DNS to `resolver`, or wherever it was aimed.
pub fn set_dns(resolver: Option<Ipv4Addr>) -> Result<(), String> {
    crate::daemon::request(std::path::Path::new(crate::daemon::CLIENT_SOCKET), "net.dns", json!({ "resolver": resolver })).map(|_| ())
}

#[derive(Default)]
pub struct NetRules {
    matcher: Arc<RwLock<Matcher>>,
    blocked: Arc<AtomicU64>,
    /// Set while a thread reads the domain queue.
    watching: Mutex<Option<Arc<AtomicBool>>>,
}

impl NetRules {
    /// `net.domains {"domains":[..]}` and `net.dns {"resolver":"1.1.1.1"|null}`.
    pub fn call(&self, method: &str, params: &Value) -> Result<Value, String> {
        match method {
            "net.domains" => {
                let domains: Vec<String> = serde_json::from_value(params["domains"].clone()).map_err(|_| "'domains' is missing".to_owned())?;
                let on = !domains.is_empty();
                *self.matcher.write().unwrap_or_else(|e| e.into_inner()) = Matcher::new(domains);
                if on {
                    self.watch()?;
                }
                conntrack::nft(&domains_script(conntrack::TABLE, on))?;
                Ok(json!({ "blocked": self.blocked.load(Ordering::Relaxed) }))
            }
            "net.dns" => {
                let resolver = match &params["resolver"] {
                    Value::Null => None,
                    v => Some(v.as_str().and_then(|s| s.parse::<Ipv4Addr>().ok()).ok_or("'resolver' isn't an IPv4 address")?),
                };
                conntrack::nft(&dns_script(conntrack::TABLE, resolver))?;
                Ok(Value::Null)
            }
            _ => Err(format!("unknown request '{method}'")),
        }
    }

    /// Starts reading the domain queue, unless a thread already does.
    fn watch(&self) -> Result<(), String> {
        let mut watching = self.watching.lock().unwrap_or_else(|e| e.into_inner());
        if watching.as_ref().is_some_and(|alive| alive.load(Ordering::Relaxed)) {
            return Ok(());
        }
        // Whole packets: the names are in the payload.
        let queue = Queue::bind_group(QUEUE, 0xffff)?;
        let alive = Arc::new(AtomicBool::new(true));
        let (matcher, blocked, flag) = (self.matcher.clone(), self.blocked.clone(), alive.clone());
        std::thread::Builder::new()
            .name("domains".into())
            .spawn(move || {
                let ended = queue.run_payloads(|packet| {
                    let drop = should_drop(&matcher.read().unwrap_or_else(|e| e.into_inner()), packet);
                    if drop {
                        blocked.fetch_add(1, Ordering::Relaxed);
                    }
                    !drop
                });
                if let Err(e) = ended {
                    eprintln!("domain blocking {e}");
                }
                flag.store(false, Ordering::Relaxed);
            })
            .map_err(|e| e.to_string())?;
        *watching = Some(alive);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip_packet(proto: u8, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0, 10, 0, 0, 2, 9, 9, 9, 9];
        p.extend(50000u16.to_be_bytes());
        p.extend(dport.to_be_bytes());
        if proto == netpkt::UDP {
            p.extend([0, 8, 0, 0]);
        } else {
            p.extend([0; 8]);
            p.extend([0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        }
        p.extend(payload);
        p
    }

    #[test]
    fn a_query_for_a_blocked_name_is_dropped_the_rest_pass() {
        let m = Matcher::new(["ads.example.com".to_owned()]);
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["x", "ads", "example", "com"] {
            q.push(l.len() as u8);
            q.extend(l.as_bytes());
        }
        q.extend([0, 0, 1, 0, 1]);
        assert!(should_drop(&m, &ip_packet(netpkt::UDP, 53, &q)));
        assert!(!should_drop(&Matcher::new(["other.net".to_owned()]), &ip_packet(netpkt::UDP, 53, &q)));
        assert!(!should_drop(&m, &ip_packet(netpkt::TCP, 443, b"not a hello")));
        assert!(!should_drop(&m, &[]));
    }

    #[test]
    fn the_chains_are_empty_unless_something_is_set() {
        assert!(!domains_script("inet t", false).contains("add rule"));
        assert!(domains_script("inet t", true).contains("udp dport 53 queue num 4246 bypass"));
        assert!(!dns_script("inet t", None).contains("add rule"));
        let on = dns_script("inet t", Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(on.contains("ip daddr != 127.0.0.0/8 ip daddr != 1.1.1.1 udp dport 53 counter dnat ip to 1.1.1.1") && on.contains("tcp dport 53"));
    }
}
