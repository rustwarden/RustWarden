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

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};

pub const SOCKET_DIR: &str = "/run/rustwarden";
pub const SOCKET: &str = "/run/rustwarden/rustwarden.sock";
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

/// Whether this user may use the daemon: root, or a member of an administrator group.
pub fn is_admin(uid: u32) -> bool {
    if uid == 0 {
        return true;
    }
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
    for line in BufReader::new(read_half).lines() {
        let Ok(line) = line else { return };
        let Ok(req) = serde_json::from_str::<Request>(&line) else {
            let _ = write_line(&mut stream, &Reply { id: 0, ok: false, result: Value::Null, error: Some("unreadable request".into()) });
            continue;
        };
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

/// Accepts connections until the listener fails; each is served on its own thread.
pub fn serve(listener: UnixListener, hub: Arc<Hub>, handler: Handler, allow: fn(u32) -> bool) {
    for conn in listener.incoming().flatten() {
        let (hub, handler) = (hub.clone(), handler.clone());
        let _ = std::thread::Builder::new().name("daemon-client".into()).spawn(move || serve_connection(conn, &hub, &handler, &allow));
    }
}

/// The daemon's requests so far; the firewall and limits are added as the Linux `sys` modules gain their remote halves.
pub fn handle(method: &str, _params: &Value) -> Result<Value, String> {
    match method {
        "ping" => Ok(json!({ "protocol": PROTOCOL, "version": env!("CARGO_PKG_VERSION") })),
        other => Err(format!("unknown request '{other}'")),
    }
}

/// Publishes every program's traffic: from connection tracking (TCP and UDP), or from the TCP sockets' own counters
/// if the kernel won't give that.
fn account(hub: &Hub) {
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut publish = |ev: crate::sys::etw::NetEvent| {
        if hub.subscribers() > 0
            && let Ok(data) = serde_json::to_value(&ev)
        {
            hub.publish("net", data);
        }
    };
    if let Err(e) = crate::sys::conntrack::enable().and_then(|()| {
        eprintln!("counting traffic from connection tracking");
        crate::sys::conntrack::run_accounting(&stop, &mut publish)
    }) {
        crate::sys::conntrack::restore();
        eprintln!("counting TCP sockets only: {e}");
        crate::sys::etw::run_accounting(&stop, publish);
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
    let accounting = hub.clone();
    let _ = std::thread::Builder::new().name("accounting".into()).spawn(move || {
        account(&accounting);
    });
    eprintln!("rustwarden daemon {} listening on {SOCKET}", env!("CARGO_PKG_VERSION"));
    serve(listener, hub, Arc::new(handle), is_admin);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
