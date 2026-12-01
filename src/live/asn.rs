//! "AS15169 · Google LLC" for remote addresses, from a free service chosen in Settings:
//! Team Cymru's DNS interface (a DNS TXT lookup made by Windows) or any JSON web API (via `curl.exe`).
//! Lookups run on one background thread; the UI only reads the cache.

use super::net::{Locality, classify};
use super::store::Shared;
use crate::settings::{NetInfoSource, Settings};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Resolver {
    shared: Arc<Shared>,
    /// "" while a lookup is queued or when the service had no answer (kept until settings change).
    cache: Mutex<HashMap<IpAddr, String>>,
    queue: Mutex<Sender<IpAddr>>,
    /// Host name to address, rebuilt when `Shared::hostnames` grows, so names in the UI resolve too.
    names: Mutex<(usize, HashMap<String, IpAddr>)>,
    /// Lookups queued but not finished; past `MAX_PENDING` new addresses wait for a later call.
    pending: AtomicUsize,
}

const MAX_PENDING: usize = 500;

impl Resolver {
    pub fn new(shared: Arc<Shared>) -> (Arc<Self>, Receiver<IpAddr>) {
        let (tx, rx) = channel();
        (Arc::new(Self { shared, cache: Mutex::default(), queue: Mutex::new(tx), names: Mutex::default(), pending: AtomicUsize::new(0) }), rx)
    }

    /// Cached answer for an address or a host name seen earlier; queues a lookup on a miss.
    pub fn get(&self, host: &str) -> String {
        if self.shared.settings().net_info == NetInfoSource::Off {
            return String::new();
        }
        let Some(ip) = host.parse().ok().or_else(|| self.ip_of(host)) else { return String::new() };
        if classify(ip) != Locality::Wan {
            return String::new();
        }
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = cache.get(&ip) {
            return v.clone();
        }
        if self.pending.load(Ordering::Relaxed) >= MAX_PENDING {
            return String::new();
        }
        cache.insert(ip, String::new());
        self.pending.fetch_add(1, Ordering::Relaxed);
        let _ = self.queue.lock().unwrap_or_else(|e| e.into_inner()).send(ip);
        String::new()
    }

    /// Network names by AS number ("AS15169" -> "Google LLC") from the answers already held; nothing is looked up.
    pub fn as_names(&self) -> HashMap<String, String> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.values().filter_map(|v| v.split_once(" \u{b7} ")).map(|(n, name)| (n.to_owned(), name.to_owned())).collect()
    }

    pub fn clear(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn ip_of(&self, name: &str) -> Option<IpAddr> {
        let st = self.shared.state();
        let mut names = self.names.lock().unwrap_or_else(|e| e.into_inner());
        if names.0 != st.hostnames.len() {
            *names = (st.hostnames.len(), st.hostnames.iter().map(|(ip, n)| (n.clone(), *ip)).collect());
        }
        names.1.get(name).copied()
    }

    pub fn run(self: Arc<Self>, rx: Receiver<IpAddr>) {
        while !self.shared.stopping() {
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(ip) => {
                    let found = lookup(ip, &self.shared.settings());
                    self.pending.fetch_sub(1, Ordering::Relaxed);
                    self.cache.lock().unwrap_or_else(|e| e.into_inner()).insert(ip, found);
                    self.shared.repaint();
                    std::thread::sleep(Duration::from_millis(200)); // shortcut: fixed ~5/s, add a setting if a service rate-limits
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

/// Blocking lookup; "" when the service is off, unreachable or doesn't know the address.
pub fn lookup(ip: IpAddr, s: &Settings) -> String {
    if classify(ip) != Locality::Wan {
        return String::new();
    }
    match s.net_info {
        NetInfoSource::Off => None,
        NetInfoSource::TeamCymru => cymru(ip),
        NetInfoSource::Http => http(ip, &s.net_info_url),
    }
    .unwrap_or_default()
}

pub(super) fn run(program: &str, args: &[&str]) -> Option<String> {
    run_in(program, args, None)
}

/// A curl download of `url` with `args` before it. The address goes in on stdin (`-K -`), not the command line,
/// because it may carry a key and the command line shows in the process list.
pub(super) fn curl_url(args: &[&str], url: &str) -> Option<String> {
    let args: Vec<&str> = args.iter().copied().chain(["-K", "-"]).collect();
    run_in("curl.exe", &args, Some(&format!("{}url = {}\n", crate::sys::curl::PROTO, crate::sys::curl::quote(url))))
}

fn run_in(program: &str, args: &[&str], input: Option<&str>) -> Option<String> {
    use std::io::{Read, Write};
    let mut cmd = crate::sys::tool(program);
    cmd.args(args);
    // None of these need administrator rights, so they run without them.
    let pipes = crate::sys::proc::Pipes { stdin: input.is_some(), stdout: true, stderr: false };
    let mut child = crate::sys::etw::spawn_user(&cmd, pipes, false).ok()?;
    if let Some(input) = input {
        // Dropped at the end of the block, so curl sees the end of its config.
        child.stdin.take()?.write_all(input.as_bytes()).ok()?;
    }
    // Read while it runs: a list bigger than the pipe would otherwise stall curl until the deadline.
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut body = Vec::new();
        let _ = stdout.read_to_end(&mut body);
        body
    });
    // A hung helper must not stall the lookup thread for good.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.try_wait().ok()? {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let body = reader.join().ok()?;
    status.success().then(|| String::from_utf8_lossy(&body).into_owned())
}

fn cymru_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.{}.origin.asn.cymru.com", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(a) => {
            let nibbles: Vec<String> = a.octets().iter().rev().flat_map(|b| [format!("{:x}", b & 15), format!("{:x}", b >> 4)]).collect();
            format!("{}.origin6.asn.cymru.com", nibbles.join("."))
        }
    }
}

/// The first `nameserver` a resolv.conf names (on Ubuntu, systemd-resolved on this machine).
#[cfg(any(not(windows), test))]
fn nameserver(resolv_conf: &str) -> Option<IpAddr> {
    resolv_conf.lines().find_map(|l| l.strip_prefix("nameserver")?.trim().parse().ok())
}

/// The first string of a TXT record, asked of the system's resolver in this process (no helper program that Block All would have to let out).
#[cfg(not(windows))]
fn txt_lookup(name: &str) -> Option<String> {
    let resolver = nameserver(&std::fs::read_to_string("/etc/resolv.conf").ok()?)?;
    let socket = std::net::UdpSocket::bind(if resolver.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    // Connected, so only the resolver's own answers arrive.
    socket.connect((resolver, 53)).ok()?;
    let id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.subsec_nanos() as u16;
    socket.send(&crate::netparse::txt_query(id, name)?).ok()?;
    let mut answer = [0u8; 1500];
    let n = socket.recv(&mut answer).ok()?;
    crate::netparse::txt_answer(&answer[..n], id)
}

#[cfg(windows)]
fn txt_lookup(name: &str) -> Option<String> {
    use windows::Win32::NetworkManagement::Dns::{DNS_QUERY_STANDARD, DNS_RECORDA, DNS_TYPE_TEXT, DnsFree, DnsFreeRecordList, DnsQuery_A};
    use windows::core::PCSTR;
    let name = std::ffi::CString::new(name).ok()?;
    let mut records: *mut DNS_RECORDA = std::ptr::null_mut();
    unsafe {
        if DnsQuery_A(PCSTR(name.as_ptr().cast()), DNS_TYPE_TEXT, DNS_QUERY_STANDARD, None, &mut records, None).0 != 0 || records.is_null() {
            return None;
        }
        let mut found = None;
        let mut at = records;
        while !at.is_null() && found.is_none() {
            let rec = &*at;
            if rec.wType == DNS_TYPE_TEXT.0 && rec.Data.TXT.dwStringCount > 0 {
                found = rec.Data.TXT.pStringArray[0].to_string().ok();
            }
            at = rec.pNext;
        }
        DnsFree(Some(records as *const _), DnsFreeRecordList);
        found
    }
}

fn cymru(ip: IpAddr) -> Option<String> {
    let line = txt_lookup(&cymru_name(ip))?;
    // "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"; announced by several ASes: "15169 36040 | ..."
    let asn = line.split('|').next()?.split_whitespace().next()?.to_owned();
    let org = txt_lookup(&format!("AS{asn}.asn.cymru.com")).and_then(|t| t.rsplit('|').next().map(|s| s.trim().to_owned()));
    format_info(Some(&asn), org.as_deref())
}

/// Registration details for an address from the free RDAP service rdap.org, as text lines.
pub fn whois(ip: &str) -> String {
    let Ok(ip) = ip.parse::<IpAddr>() else { return "Not an IP address.".into() };
    let Some(body) = run("curl.exe", &["-sL", "--max-time", "10", &format!("https://rdap.org/ip/{ip}")]) else { return "The whois service couldn't be reached.".into() };
    let lines: Vec<String> = [("Network", "name"), ("Handle", "handle"), ("From", "startAddress"), ("To", "endAddress"), ("Type", "type"), ("Country", "country")]
        .iter()
        .filter_map(|(label, key)| json_val(&body, key).map(|v| format!("{label}: {v}")))
        .collect();
    if lines.is_empty() {
        "The whois service had no answer for this address.".into()
    } else {
        lines.join(
            "
",
        )
    }
}

fn http(ip: IpAddr, template: &str) -> Option<String> {
    let url = template.replace("{ip}", &ip.to_string());
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return None; // curl would also open file:// and the like
    }
    from_json(&curl_url(&["-s", "--max-time", "5"], &url)?)
}

/// The value of `key` nearest the top of the JSON document `text` (breadth first, so a top-level field beats one of
/// the same name nested deeper), as text: a string as it is, a number or boolean written out. `None` for invalid
/// JSON, a missing key, or a value that is null, an object or an array.
pub(super) fn json_val(text: &str, key: &str) -> Option<String> {
    let doc: serde_json::Value = serde_json::from_str(text).ok()?;
    json_find(&doc, key).and_then(|v| match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    })
}

/// The value of `key` nearest the top of `doc`, breadth first through objects and arrays.
pub(super) fn json_find<'a>(doc: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    let mut level = vec![doc];
    while !level.is_empty() {
        let mut next = Vec::new();
        for v in level {
            match v {
                serde_json::Value::Object(map) => {
                    if let Some(found) = map.get(key) {
                        return Some(found);
                    }
                    next.extend(map.values());
                }
                serde_json::Value::Array(items) => next.extend(items),
                _ => {}
            }
        }
        level = next;
    }
    None
}

fn from_json(text: &str) -> Option<String> {
    let org = ["org", "as_name", "as", "isp"].iter().find_map(|k| json_val(text, k));
    format_info(json_val(text, "asn").as_deref(), org.as_deref())
}

/// "AS15169 · Google LLC". The name may carry its own "AS15169 " prefix (ipinfo, ip-api).
fn format_info(asn: Option<&str>, org: Option<&str>) -> Option<String> {
    let org = org.map(str::trim).unwrap_or_default();
    let (from_org, name) = match org.strip_prefix("AS").filter(|r| r.starts_with(|c: char| c.is_ascii_digit())) {
        Some(r) => r.split_once(' ').unwrap_or((r, "")),
        None => ("", org),
    };
    let asn = asn.map(|a| a.trim_start_matches("AS")).filter(|a| !a.is_empty()).unwrap_or(from_org);
    if asn.is_empty() || !asn.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let name = name.trim();
    Some(if name.is_empty() { format!("AS{asn}") } else { format!("AS{asn} · {name}") })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cymru_names_are_reversed() {
        assert_eq!(cymru_name("8.8.4.0".parse().unwrap()), "0.4.8.8.origin.asn.cymru.com");
        let v6 = cymru_name("2001:db8::1".parse().unwrap());
        assert!(v6.starts_with("1.0.0.0.") && v6.ends_with("8.b.d.0.1.0.0.2.origin6.asn.cymru.com"), "{v6}");
    }

    #[test]
    fn the_resolver_is_read_from_resolv_conf() {
        assert_eq!(nameserver("# comment\noptions edns0\nnameserver 127.0.0.53\nnameserver 1.1.1.1\n"), Some("127.0.0.53".parse().unwrap()));
        assert_eq!(nameserver("search lan\n"), None);
    }

    #[test]
    #[ignore = "asks the real network"]
    fn live_team_cymru_lookup() {
        let found = cymru("8.8.8.8".parse().unwrap()).unwrap();
        assert!(found.contains("15169"), "{found}");
    }

    #[test]
    fn json_shapes() {
        assert_eq!(from_json(r#"{"ip":"8.8.8.8","org": "AS15169 Google LLC"}"#).unwrap(), "AS15169 · Google LLC");
        assert_eq!(from_json(r#"{"as":"AS15169 Google LLC","isp":"Google"}"#).unwrap(), "AS15169 · Google LLC");
        assert_eq!(from_json(r#"{"connection":{"asn":15169,"org":"Google LLC"}}"#).unwrap(), "AS15169 · Google LLC");
        assert_eq!(from_json(r#"{"asn":"AS15169","as_name":"Google LLC"}"#).unwrap(), "AS15169 · Google LLC");
        assert_eq!(from_json(r#"{"error":"nope"}"#), None);
        assert_eq!(from_json("not json"), None);
    }

    #[test]
    fn json_values_are_read_properly() {
        // A nested field of the same name listed first in the text doesn't beat the top-level one (RDAP's entities).
        let rdap = r#"{"entities":[{"handle":"ABUSE-1","roles":["abuse"]}],"handle":"NET-8-8-8-0-1","name":"GOGL"}"#;
        assert_eq!(json_val(rdap, "handle").as_deref(), Some("NET-8-8-8-0-1"));
        // Escaped quotes, commas and braces inside a string don't cut it short.
        assert_eq!(json_val(r#"{"org":"A \"B\", {C}"}"#, "org").as_deref(), Some("A \"B\", {C}"));
        assert_eq!(json_val(r#"{"n": 7, "b": true, "z": null, "o": {}}"#, "n").as_deref(), Some("7"));
        assert_eq!(json_val(r#"{"b": true}"#, "b").as_deref(), Some("true"));
        assert_eq!(json_val(r#"{"z": null}"#, "z"), None);
        assert_eq!(json_val(r#"{"o": {}}"#, "o"), None);
        // A key inside a string value is not a key.
        assert_eq!(json_val(r#"{"note":"\"asn\": 1"}"#, "asn"), None);
    }
}
