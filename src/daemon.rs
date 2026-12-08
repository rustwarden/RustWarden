//! The Linux privileged daemon (`rustwarden --daemon`, run as root by systemd).
//!
//! The window runs as the user and keeps all of RustWarden's logic; this process does the work that needs root
//! (traffic accounting for every user's programs, the firewall, bandwidth limits) behind the same `sys` functions the
//! Windows build calls directly. They talk over a unix socket with one JSON object per line:
//!
//! * request: `{"id":1,"method":"ping","params":{}}`, reply: `{"id":1,"ok":true,"result":{..}}` or `{"id":1,"ok":false,"error":".."}`
//! * `{"method":"subscribe"}` turns the connection into a stream of `{"event":"net","data":{..}}` lines.
//!
//! The socket is world-connectable but every connection is checked against the caller's real user id (`SO_PEERCRED`):
//! only root and members of an administrator group get an answer, like Windows' "Run as administrator".

use crate::sys::conntrack;
use crate::sys::etw::NetEvent;
use crate::sys::fwengine::{Conn, Store};
use crate::sys::names::{self, Log};
use crate::sys::nfqueue::Queue;
use crate::sys::shaping::Limits;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const SOCKET_DIR: &str = "/run/rustwarden";
pub const SOCKET: &str = "/run/rustwarden/rustwarden.sock";
/// Where the window looks for the daemon. Tests look nowhere, so that none of them can change a real daemon's rules.
pub const CLIENT_SOCKET: &str = if cfg!(test) { "/nonexistent/rustwarden.sock" } else { SOCKET };
/// Bumped when the messages change incompatibly, so an old window and a new daemon (or the reverse) say so.
pub const PROTOCOL: u32 = 1;
/// Groups whose members may use the daemon, besides root.
pub const ADMIN_GROUPS: &[&str] = &["sudo", "admin", "rustwarden"];

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    id: u64,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct Reply {
    id: u64,
    ok: bool,
    result: Value,
    error: Option<String>,
}

/// Answers one request; the daemon's real handler lives in [`handle`].
pub type Handler = Arc<dyn Fn(&str, &Value) -> Result<Value, String> + Send + Sync>;

/// Fan-out of events to every subscribed connection.
#[derive(Default)]
pub struct Hub {
    subscribers: Mutex<Vec<SyncSender<String>>>,
}

impl Hub {
    pub fn publish(&self, event: &str, data: Value) {
        let line = json!({ "event": event, "data": data }).to_string();
        // A full queue drops this event for that subscriber (it is slow); a closed one is forgotten.
        self.subscribers.lock().unwrap_or_else(|e| e.into_inner()).retain(|s| !matches!(s.try_send(line.clone()), Err(TrySendError::Disconnected(_))));
    }

    fn subscribe(&self) -> std::sync::mpsc::Receiver<String> {
        let (tx, rx) = sync_channel(8192);
        self.subscribers.lock().unwrap_or_else(|e| e.into_inner()).push(tx);
        rx
    }

    pub fn subscribers(&self) -> usize {
        self.subscribers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// The user id on the other end of a unix socket.
fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for the call and `len` is its real size.
    let rc = unsafe { libc::getsockopt(std::os::fd::AsRawFd::as_raw_fd(s), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) };
    (rc == 0).then_some(cred.uid)
}

/// How long an answer about a user is reused. The window connects for every request, about once a second, and each
/// look asks the system's user databases and the services behind them. Someone removed from the administrators is
/// refused after at most this long.
const ADMIN_FRESH: Duration = Duration::from_secs(30);

/// When each user was last looked up, and whether they were an administrator.
type Answers = Mutex<BTreeMap<u32, (Instant, bool)>>;

/// The answer for `uid` from `known` while it is fresh, else from `look`.
fn remembered(known: &Answers, uid: u32, now: Instant, look: impl FnOnce(u32) -> bool) -> bool {
    let fresh = |at: Instant| now.saturating_duration_since(at) < ADMIN_FRESH;
    if let Some(&(at, answer)) = known.lock().unwrap_or_else(|e| e.into_inner()).get(&uid)
        && fresh(at)
    {
        return answer;
    }
    // Not locked while looking: a slow user database mustn't hold up other callers.
    let answer = look(uid);
    let mut known = known.lock().unwrap_or_else(|e| e.into_inner());
    known.retain(|_, (at, _)| fresh(*at));
    known.insert(uid, (now, answer));
    answer
}

/// Whether this user may use the daemon: root, or a member of an administrator group.
pub fn is_admin(uid: u32) -> bool {
    static KNOWN: Answers = Mutex::new(BTreeMap::new());
    uid == 0 || remembered(&KNOWN, uid, Instant::now(), in_admin_group)
}

/// Asks the system's user databases whether this user is in an administrator group.
fn in_admin_group(uid: u32) -> bool {
    // SAFETY: getpwuid_r/getgrouplist/getgrgid_r write into the buffers given, whose sizes are passed.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0 as libc::c_char; 4096];
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        if libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut out) != 0 || out.is_null() {
            return false;
        }
        let mut groups = vec![0 as libc::gid_t; 256];
        let mut n = groups.len() as libc::c_int;
        if libc::getgrouplist(pwd.pw_name, pwd.pw_gid, groups.as_mut_ptr(), &mut n) < 0 {
            return false;
        }
        groups.truncate(n.max(0) as usize);
        groups.iter().any(|gid| {
            let mut grp: libc::group = std::mem::zeroed();
            let mut gbuf = vec![0 as libc::c_char; 4096];
            let mut gout: *mut libc::group = std::ptr::null_mut();
            libc::getgrgid_r(*gid, &mut grp, gbuf.as_mut_ptr(), gbuf.len(), &mut gout) == 0
                && !gout.is_null()
                && ADMIN_GROUPS.contains(&std::ffi::CStr::from_ptr(grp.gr_name).to_string_lossy().as_ref())
        })
    }
}

fn write_line(stream: &mut UnixStream, value: &impl Serialize) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    line.push(b'\n');
    stream.write_all(&line)
}

fn serve_connection(mut stream: UnixStream, hub: &Hub, handler: &Handler, allow: &(dyn Fn(u32) -> bool + Sync)) {
    let uid = peer_uid(&stream);
    if !uid.is_some_and(allow) {
        let _ = write_line(&mut stream, &Reply { id: 0, ok: false, result: Value::Null, error: Some("not allowed: only administrators may use RustWarden's service".into()) });
        return;
    }
    let Ok(read_half) = stream.try_clone() else { return };
    let mut reader = BufReader::new(read_half);
    loop {
        let line = match read_request(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) | Err(_) => return,
        };
        if line.len() > MAX_REQUEST {
            let _ = write_line(&mut stream, &Reply { id: 0, ok: false, result: Value::Null, error: Some("request too long".into()) });
            return;
        }
        let Ok(req) = serde_json::from_str::<Request>(&line) else {
            let _ = write_line(&mut stream, &Reply { id: 0, ok: false, result: Value::Null, error: Some("unreadable request".into()) });
            continue;
        };
        if req.method == "capture" {
            let address = |key: &str| serde_json::from_value::<std::net::SocketAddr>(req.params[key].clone()).ok();
            let reply = |s: &mut UnixStream, r: Result<(), String>| {
                let error = r.err();
                let _ = write_line(s, &Reply { id: req.id, ok: error.is_none(), result: Value::Null, error });
            };
            // From here the connection only carries packets, until the window closes it.
            match (address("local"), address("remote")) {
                (Some(local), Some(remote)) => crate::sys::capture::serve(&mut stream, local, remote, reply),
                _ => reply(&mut stream, Err("'local' and 'remote' are needed".into())),
            }
            return;
        }
        if req.method == "subscribe" {
            let _ = write_line(&mut stream, &Reply { id: req.id, ok: true, result: json!({ "protocol": PROTOCOL }), error: None });
            let rx = hub.subscribe();
            // From here the connection only carries events, until the client goes away.
            while let Ok(line) = rx.recv() {
                if stream.write_all(line.as_bytes()).and_then(|()| stream.write_all(b"\n")).is_err() {
                    return;
                }
            }
            return;
        }
        let reply = match handler(&req.method, &req.params) {
            Ok(result) => Reply { id: req.id, ok: true, result, error: None },
            Err(error) => Reply { id: req.id, ok: false, result: Value::Null, error: Some(error) },
        };
        if write_line(&mut stream, &reply).is_err() {
            return;
        }
    }
}

/// The longest request line read; a longer one ends the connection. Real requests are a few hundred bytes.
const MAX_REQUEST: usize = 1 << 20;
/// How many connections are served at once. The window keeps two or three open; more is a client gone wrong.
const MAX_CLIENTS: usize = 64;

/// One request line without its newline: `None` at the end of the stream. Reads at most one byte past
/// [`MAX_REQUEST`], so a client that never sends a newline can't make the service hold an endless line.
fn read_request(reader: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut line = Vec::new();
    let n = std::io::Read::take(&mut *reader, MAX_REQUEST as u64 + 1).read_until(b'\n', &mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    String::from_utf8(line).map(Some).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8"))
}

/// Accepts connections until the listener fails; each is served on its own thread, up to [`MAX_CLIENTS`] at once.
pub fn serve(listener: UnixListener, hub: Arc<Hub>, handler: Handler, allow: fn(u32) -> bool) {
    let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for mut conn in listener.incoming().flatten() {
        if open.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= MAX_CLIENTS {
            open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            let _ = write_line(&mut conn, &Reply { id: 0, ok: false, result: Value::Null, error: Some("too many connections".into()) });
            continue;
        }
        let (hub, handler, done) = (hub.clone(), handler.clone(), open.clone());
        let started = std::thread::Builder::new().name("daemon-client".into()).spawn(move || {
            serve_connection(conn, &hub, &handler, &allow);
            done.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        });
        if started.is_err() {
            open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Requests that need nothing but this program; the firewall's go to [`Firewall`].
pub fn handle(method: &str, _params: &Value) -> Result<Value, String> {
    match method {
        "ping" => Ok(json!({ "protocol": PROTOCOL, "version": env!("CARGO_PKG_VERSION") })),
        // The plugin folder is root's, so the window asks for changes to it. Only administrators get this far.
        "plugin.install" | "plugin.remove" => {
            let path = _params["path"].as_str().map(std::path::Path::new).ok_or("'path' is missing")?;
            if method == "plugin.install" { crate::plugins::wasm::manager::install_file(path) } else { crate::plugins::wasm::manager::remove_file(path) }.map(|()| Value::Null)
        }
        other => Err(format!("unknown request '{other}'")),
    }
}

/// How long a list of every socket's owner may answer for new connections.
const SOCKETS_FRESH: Duration = Duration::from_millis(500);

/// Requests that change the rules.
const FIREWALL_CHANGES: &[&str] = &["fw.add", "fw.remove", "fw.enable", "fw.restore", "fw.adopt", "fw.set_default"];

/// Closes the open connections of programs a rule now blocks, as Windows does when its rules change. TCP sockets are
/// closed; UDP flows have no socket state to close, so their tracking entry is dropped instead and their next packet is
/// judged again as a new connection (without this, an open QUIC, call or game flow kept going past a new block).
fn end_blocked(rules: &Store) {
    let owners = conntrack::Owners::read_within(Duration::ZERO);
    let blocked = |pid: u32, local, remote: std::net::SocketAddr, proto| {
        let Some(program) = (pid != 0).then(|| crate::sys::apps::pid_path(pid)).flatten() else { return false };
        let conn = Conn { outbound: true, program: Some(&program), proto, local, remote, interface: None };
        !remote.ip().is_loopback() && rules.program_blocked(&conn)
    };
    if let Ok(sockets) = crate::sys::etw::sockdiag::dump() {
        for s in sockets {
            let (local, remote) = (conntrack::canonical(s.local), conntrack::canonical(s.remote));
            if blocked(owners.pid(conntrack::TCP, local, remote), local, remote, conntrack::TCP) {
                let _ = crate::sys::conns::destroy(local, remote);
            }
        }
    }
    if let Ok(flows) = conntrack::dump() {
        for f in flows.iter().filter(|f| f.proto == conntrack::UDP) {
            if let Some((pid, local, remote)) = conntrack::flow_owner(&owners, f)
                && blocked(pid, conntrack::canonical(local), conntrack::canonical(remote), conntrack::UDP)
            {
                let _ = conntrack::forget(f);
            }
        }
    }
}

/// Puts the connections these programs already have under (or out from under) their limits.
fn mark_open_connections(limits: &Limits, programs: &[String]) {
    let Ok(flows) = conntrack::dump() else { return };
    let owners = conntrack::Owners::read_within(Duration::ZERO);
    for f in flows {
        let Some(program) = conntrack::flow_owner(&owners, &f).and_then(|(pid, ..)| conntrack::path_of(pid)) else { continue };
        if programs.contains(&program) {
            conntrack::set_mark(&f, limits.mark_of(&program));
        }
    }
}

fn address(params: &Value, key: &str) -> Result<std::net::SocketAddr, String> {
    serde_json::from_value::<std::net::SocketAddr>(params[key].clone()).map_err(|_| format!("'{key}' is missing"))
}

/// Ends one connection the window named: a TCP one is closed, a UDP flow has its packets dropped for a minute.
fn kill_connection(params: &Value) -> Result<Value, String> {
    let (local, remote) = (address(params, "local")?, address(params, "remote")?);
    if params["proto"].as_u64() == Some(u64::from(conntrack::UDP)) {
        return conntrack::end_udp(local, remote).map(|()| Value::Null);
    }
    crate::sys::conns::destroy(local, remote).map(|()| Value::Null)
}

/// The UDP flows programs on this machine have open, for Live Connections (the window can't read connection tracking).
fn udp_flows() -> Result<Value, String> {
    let flows = conntrack::dump()?;
    let owners = conntrack::Owners::read_within(Duration::from_secs(1));
    serde_json::to_value(conntrack::udp_flows(&flows, &owners)).map_err(|e| e.to_string())
}

/// The rules, shared by the requests that edit them and the thread that applies them to new connections.
#[derive(Clone)]
struct Firewall {
    rules: Arc<Mutex<Result<Store, String>>>,
    limits: Arc<Mutex<Result<Limits, String>>>,
    /// Taken by a change for as long as it is being applied, so changes are applied one at a time and in order. The
    /// queue thread never takes it: it only needs `rules` and `limits`, which a change holds just long enough to edit.
    applying: Arc<Mutex<()>>,
}

impl Firewall {
    fn new(rules: Result<Store, String>, limits: Result<Limits, String>) -> Firewall {
        Firewall { rules: Arc::new(Mutex::new(rules)), limits: Arc::new(Mutex::new(limits)), applying: Arc::default() }
    }

    fn call(&self, method: &str, params: &Value) -> Result<Value, String> {
        let _applying = self.applying.lock().unwrap_or_else(|e| e.into_inner());
        // Edit under the lock, then let it go before the slow part: ending blocked connections scans every process's
        // sockets, and `nft` is a program to run. While `rules` is held every new connection on the machine waits.
        let (reply, after) = {
            let mut rules = self.rules.lock().unwrap_or_else(|e| e.into_inner());
            let store = rules.as_mut().map_err(|e| e.clone())?;
            (store.call(method, params)?, FIREWALL_CHANGES.contains(&method).then(|| store.clone()))
        };
        if let Some(store) = after {
            if matches!(method, "fw.add" | "fw.enable" | "fw.restore") {
                end_blocked(&store);
            }
            conntrack::nft(&store.nft_script(conntrack::TABLE)).map_err(|e| format!("The rule is saved but couldn't be fully applied: {e}"))?;
        }
        Ok(reply)
    }

    fn limit(&self, method: &str, params: &Value) -> Result<Value, String> {
        let _applying = self.applying.lock().unwrap_or_else(|e| e.into_inner());
        let (reply, changed, after) = {
            let mut limits = self.limits.lock().unwrap_or_else(|e| e.into_inner());
            let store = limits.as_mut().map_err(|e| e.clone())?;
            let (reply, changed) = store.call(method, params)?;
            (reply, changed, (method != "qos.list").then(|| store.clone()))
        };
        if let Some(store) = after {
            conntrack::nft(&store.nft_script(conntrack::TABLE)).map_err(|e| format!("The limit is saved but couldn't be applied: {e}"))?;
            if !changed.is_empty() {
                mark_open_connections(&store, &changed);
            }
        }
        Ok(reply)
    }

    /// Gives every queued connection its verdict, reporting the refused outgoing ones. Ends only on failure.
    fn watch(&self, queue: Queue, hub: &Hub) -> Result<(), String> {
        // Reading every process's sockets is slow (tens of milliseconds), and a page opens dozens of connections at once, each
        // held until it has its verdict: reading for every one made pages load in pieces. One read serves a whole burst.
        let mut sockets: Option<(Instant, conntrack::Owners)> = None;
        queue.run(|p, received| {
            let pid = if matches!(p.proto, conntrack::TCP | conntrack::UDP) {
                let known = sockets.as_ref().filter(|(at, _)| at.elapsed() < SOCKETS_FRESH).map(|(at, o)| (*at, o.pid(p.proto, p.local, p.remote)));
                match known {
                    // Found; or not found in a list read after the packet arrived, whose socket therefore wasn't there.
                    Some((_, pid)) if pid != 0 => pid,
                    Some((at, _)) if at >= received => 0,
                    // Not found in an older list: the socket may be newer than it, and a stale list could also name the
                    // program that had the port before, so a miss reads afresh. "Afresh" means a scan that began after this
                    // packet arrived: a map that is merely young can predate the connection, leave its owner unknown, and
                    // get its first packet dropped by a default-deny firewall (the retransmit then finds the owner).
                    _ => {
                        let read = conntrack::Owners::read_since(received);
                        let pid = read.pid(p.proto, p.local, p.remote);
                        sockets = Some((Instant::now(), read));
                        pid
                    }
                }
            } else {
                0
            };
            let program = if pid == 0 { None } else { crate::sys::apps::pid_path(pid) };
            if let Some(path) = &program {
                conntrack::remember(p.proto, p.local, p.remote, pid, path);
            }
            let interface = interface_name(p.interface);
            let conn = Conn { outbound: p.outbound, program: program.as_deref(), proto: p.proto, local: p.local, remote: p.remote, interface: interface.as_deref() };
            let allowed = self.rules.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(true, |s| s.allows(&conn));
            if !allowed && p.outbound {
                hub.publish("blocked", json!({ "app": program.clone().unwrap_or_default(), "remote": p.remote.ip(), "proto": p.proto }));
            }
            let mark = match (&program, self.limits.lock().unwrap_or_else(|e| e.into_inner()).as_ref()) {
                (Some(path), Ok(limits)) => limits.mark_of(path),
                _ => 0,
            };
            (allowed, mark)
        })
    }
}

fn interface_name(index: u32) -> Option<String> {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: the buffer is IF_NAMESIZE long, as if_indextoname requires; on success it is NUL-terminated.
    unsafe { (!libc::if_indextoname(index, name.as_mut_ptr()).is_null()).then(|| std::ffi::CStr::from_ptr(name.as_ptr()).to_string_lossy().into_owned()) }
}

/// Loads the rules and starts applying them. A failure is reported to whoever asks about the firewall.
fn start_firewall(hub: Arc<Hub>) -> Firewall {
    let path = crate::settings::admin_dir().join("firewall.json");
    // The queue is taken before the rules that fill it are added.
    let limits = Limits::load(&crate::settings::admin_dir().join("limits.json"));
    let ready = Store::load(&path).and_then(|store| {
        let queue = Queue::bind()?;
        // Every new connection is looked at, with or without rules: that is when its program can still be named.
        conntrack::set_filtering(true)?;
        conntrack::nft(&store.nft_script(conntrack::TABLE))?;
        Ok((store, queue))
    });
    match ready {
        Ok((store, queue)) => {
            let limits = limits.and_then(|l| conntrack::nft(&l.nft_script(conntrack::TABLE)).map(|()| l));
            if let Err(e) = &limits {
                eprintln!("no bandwidth limits: {e}");
            }
            let firewall = Firewall::new(Ok(store), limits);
            let watcher = firewall.clone();
            let _ = std::thread::Builder::new().name("firewall".into()).spawn(move || {
                if let Err(e) = watcher.watch(queue, &hub) {
                    eprintln!("the firewall {e}");
                    *watcher.rules.lock().unwrap_or_else(|e| e.into_inner()) = Err(format!("The firewall {e}"));
                }
            });
            firewall
        }
        Err(e) => {
            eprintln!("no firewall: {e}");
            Firewall::new(Err(e.clone()), Err(e))
        }
    }
}

/// Publishes the host names seen in DNS answers and new HTTPS connections. Ends only on failure.
fn watch_names(log: Log, hub: &Hub) -> Result<(), String> {
    let mut reader = names::Reader::default();
    log.run(|packet| {
        let mut owner = |proto, local, remote| {
            // Noted when the connection started; read from the system for one older than the daemon.
            let pid = Some(conntrack::Owners::default().pid(proto, local, remote)).filter(|p| *p != 0).unwrap_or_else(|| conntrack::Owners::read().pid(proto, local, remote));
            (pid, (pid != 0).then(|| conntrack::path_of(pid)).flatten())
        };
        let read = reader.read(packet, &mut owner);
        if let Some(Ok(data)) = reader.hello.take().map(serde_json::to_value) {
            hub.publish("watch", data);
        }
        let Some((event, path)) = read else { return };
        if let (NetEvent::Dns { pid, .. } | NetEvent::Sni { pid, .. }, Some(path)) = (&event, path)
            && *pid != 0
        {
            hub.publish("proc", json!({ "pid": pid, "path": path }));
        }
        if let Ok(data) = serde_json::to_value(&event) {
            hub.publish("net", data);
        }
    })
}

/// Starts reading host names. Without it traffic is still counted, so a failure is only reported.
fn start_names(hub: Arc<Hub>) {
    // After the byte accounting is on, which one of the rules depends on.
    let ready = Log::bind(names::GROUP).and_then(|log| conntrack::nft(&names::nft_script(conntrack::TABLE)).map(|()| log));
    match ready {
        Ok(log) => {
            let _ = std::thread::Builder::new().name("names".into()).spawn(move || {
                if let Err(e) = watch_names(log, &hub) {
                    eprintln!("{e}");
                }
            });
        }
        Err(e) => eprintln!("no host names: {e}"),
    }
}

/// Publishes port scans, floods and DHCP replies for the window's network watch alerts.
fn start_watch(hub: Arc<Hub>) {
    let ready = Log::bind(names::WATCH_GROUP).and_then(|log| conntrack::nft(&names::watch_script(conntrack::TABLE)).map(|()| log));
    let log = match ready {
        Ok(log) => log,
        Err(e) => return eprintln!("no network watch: {e}"),
    };
    let _ = std::thread::Builder::new().name("watch".into()).spawn(move || {
        let (mut watcher, began) = (names::Watcher::default(), Instant::now());
        let ended = log.run_from(|packet, interface| {
            // With no window to tell, a scan stays unreported rather than being counted as already told.
            if hub.subscribers() == 0 {
                return;
            }
            if let Some(Ok(data)) = watcher.read(began.elapsed().as_millis() as u64, packet, interface).map(serde_json::to_value) {
                hub.publish("watch", data);
            }
        });
        if let Err(e) = ended {
            eprintln!("network watch {e}");
        }
    });
}

/// Publishes every program's traffic: from connection tracking (TCP and UDP), or from the TCP sockets' own counters
/// if the kernel won't give that.
fn account(hub: &Arc<Hub>) {
    let stop = std::sync::atomic::AtomicBool::new(false);
    // When each process's program was last sent: the window can't read it for other users' processes.
    let mut told = std::collections::HashMap::<u32, Instant>::new();
    let mut publish = move |ev: crate::sys::etw::NetEvent| {
        if hub.subscribers() == 0 {
            return;
        }
        if let crate::sys::etw::NetEvent::Data { pid, .. } = ev
            && pid != 0
            && told.get(&pid).is_none_or(|at| at.elapsed() >= Duration::from_secs(5))
            && let Some(path) = conntrack::path_of(pid)
        {
            hub.publish("proc", json!({ "pid": pid, "path": path }));
            told.insert(pid, Instant::now());
        }
        if let Ok(data) = serde_json::to_value(&ev) {
            hub.publish("net", data);
        }
    };
    if let Err(e) = crate::sys::conntrack::enable().and_then(|()| {
        eprintln!("counting traffic from connection tracking");
        start_names(hub.clone());
        start_watch(hub.clone());
        crate::sys::conntrack::run_accounting(&stop, &mut publish)
    }) {
        crate::sys::conntrack::disable();
        eprintln!("counting TCP sockets only: {e}");
        crate::sys::etw::run_accounting(&stop, &mut publish);
    }
}

/// Leaves the stop signals to a thread that runs `cleanup` and exits, so nothing the daemon changed is left behind.
/// Call before starting other threads: they inherit the blocked signals.
fn on_stop(cleanup: fn()) {
    // SAFETY: the set is initialised by sigemptyset before use, and outlives each call that reads it.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaddset(&mut set, signal);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    let _ = std::thread::Builder::new().name("stop".into()).spawn(move || {
        let mut got = 0;
        // SAFETY: `set` and `got` are valid for the call.
        unsafe { libc::sigwait(&set, &mut got) };
        cleanup();
        std::process::exit(0);
    });
}

/// The window's side of one request: sends it to the daemon at `socket` and waits for the reply.
pub fn request(socket: &std::path::Path, method: &str, params: Value) -> Result<Value, String> {
    const GONE: &str = "RustWarden's service isn't running, or you aren't an administrator";
    let mut stream = UnixStream::connect(socket).map_err(|_| GONE.to_owned())?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    write_line(&mut stream, &json!({ "id": 1, "method": method, "params": params })).map_err(|e| format!("Couldn't ask RustWarden's service ({e})"))?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).map_err(|e| format!("RustWarden's service didn't answer ({e})"))?;
    let reply: Value = serde_json::from_str(&line).map_err(|_| GONE.to_owned())?;
    if reply["ok"].as_bool() == Some(true) { Ok(reply["result"].clone()) } else { Err(reply["error"].as_str().unwrap_or(GONE).to_owned()) }
}

/// `rustwarden --daemon`: returns the process exit code.
pub fn run() -> i32 {
    if !crate::sys::is_elevated() {
        eprintln!("rustwarden --daemon must run as root (it is started by systemd)");
        return 1;
    }
    // Before any thread starts, so that they all leave the stop signals to this one.
    on_stop(|| {
        crate::sys::conntrack::restore();
        let _ = std::fs::remove_file(SOCKET);
    });
    let _ = std::fs::create_dir_all(SOCKET_DIR);
    let _ = std::fs::remove_file(SOCKET);
    let listener = match UnixListener::bind(SOCKET) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("can't listen on {SOCKET}: {e}");
            return 1;
        }
    };
    // Anyone may connect; `serve` checks who they are.
    let _ = std::fs::set_permissions(SOCKET, std::os::unix::fs::PermissionsExt::from_mode(0o666));
    let hub = Arc::new(Hub::default());
    // Before accounting starts: both add chains to the same table, and this reports whether filtering works.
    let firewall = start_firewall(hub.clone());
    let accounting = hub.clone();
    let _ = std::thread::Builder::new().name("accounting".into()).spawn(move || {
        account(&accounting);
    });
    eprintln!("rustwarden daemon {} listening on {SOCKET}", env!("CARGO_PKG_VERSION"));
    let net_rules = crate::sys::netrules::NetRules::default();
    let handler: Handler = Arc::new(move |method, params| match method {
        "conn.kill" => kill_connection(params),
        "conn.udp" => udp_flows(),
        "diag.nft" => conntrack::list_table().map(Value::String),
        m if m.starts_with("fw.") => firewall.call(m, params),
        m if m.starts_with("net.") => net_rules.call(m, params),
        m if m.starts_with("qos.") => firewall.limit(m, params),
        m => handle(m, params),
    });
    serve(listener, hub, handler, is_admin);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_lines_are_read_one_at_a_time_and_an_endless_one_is_cut_short() {
        let mut r = std::io::Cursor::new(b"{\"a\":1}\n{\"b\":2}".to_vec());
        assert_eq!(read_request(&mut r).unwrap().as_deref(), Some("{\"a\":1}"));
        assert_eq!(read_request(&mut r).unwrap().as_deref(), Some("{\"b\":2}"));
        assert_eq!(read_request(&mut r).unwrap(), None);
        let mut endless = std::io::Cursor::new(vec![b'x'; MAX_REQUEST * 2]);
        assert_eq!(read_request(&mut endless).unwrap().map(|l| l.len()), Some(MAX_REQUEST + 1));
    }

    fn temp_socket(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rw-daemon-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("s.sock")
    }

    fn start(name: &str, allow: fn(u32) -> bool) -> (std::path::PathBuf, Arc<Hub>) {
        let path = temp_socket(name);
        let hub = Arc::new(Hub::default());
        let listener = UnixListener::bind(&path).unwrap();
        let h = hub.clone();
        std::thread::spawn(move || serve(listener, h, Arc::new(handle), allow));
        (path, hub)
    }

    fn ask(path: &std::path::Path, line: &str) -> Value {
        let mut s = UnixStream::connect(path).unwrap();
        s.write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut reply = String::new();
        BufReader::new(s).read_line(&mut reply).unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    #[test]
    fn a_request_gets_its_reply_and_an_unknown_one_an_error() {
        let (path, _hub) = start("req", |_| true);
        let r = ask(&path, r#"{"id":7,"method":"ping"}"#);
        assert_eq!((r["id"].as_u64(), r["ok"].as_bool(), r["result"]["protocol"].as_u64()), (Some(7), Some(true), Some(1)));
        let r = ask(&path, r#"{"id":8,"method":"nope"}"#);
        assert_eq!((r["ok"].as_bool(), r["error"].as_str()), (Some(false), Some("unknown request 'nope'")));
    }

    #[test]
    fn a_caller_who_is_not_allowed_is_refused() {
        let (path, _hub) = start("deny", |_| false);
        let r = ask(&path, r#"{"id":1,"method":"ping"}"#);
        assert_eq!(r["ok"].as_bool(), Some(false));
        assert!(r["error"].as_str().unwrap().contains("not allowed"));
    }

    #[test]
    fn subscribers_receive_published_events() {
        let (path, hub) = start("sub", |_| true);
        let mut s = UnixStream::connect(&path).unwrap();
        s.write_all(b"{\"id\":1,\"method\":\"subscribe\"}\n").unwrap();
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(line.contains("\"ok\":true"));
        while hub.subscribers() == 0 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        hub.publish("net", json!({ "n": 1 }));
        line.clear();
        r.read_line(&mut line).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap(), json!({ "event": "net", "data": { "n": 1 } }));
    }

    #[test]
    fn root_and_admin_groups_are_recognised() {
        assert!(is_admin(0));
        // A uid that no account uses is never an administrator.
        assert!(!is_admin(4_000_000_000));
    }

    #[test]
    fn an_answer_about_a_user_is_reused_only_while_fresh() {
        let (known, start) = (Answers::default(), Instant::now());
        assert!(remembered(&known, 1000, start, |_| true));
        // Not looked up again, so a change isn't seen yet.
        assert!(remembered(&known, 1000, start + ADMIN_FRESH - Duration::from_secs(1), |_| panic!("looked up again")));
        // Another user gets their own answer.
        assert!(!remembered(&known, 1001, start, |_| false));
        assert!(!remembered(&known, 1001, start, |_| panic!("looked up again")));
        // Once stale it is looked up again, and the other stale answer is forgotten.
        assert!(!remembered(&known, 1000, start + ADMIN_FRESH, |_| false));
        assert_eq!(known.lock().unwrap().keys().copied().collect::<Vec<_>>(), [1000]);
    }
}
