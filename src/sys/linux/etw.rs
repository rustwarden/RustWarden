//! Per-process network events. Windows gets them from ETW; Linux will get them from conntrack / eBPF.

use std::net::IpAddr;
use std::sync::mpsc::SyncSender;
use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetEvent {
    /// Payload bytes seen on a flow.
    Data { pid: u32, bytes: u32, udp: bool, send: bool, src: (IpAddr, u16), dst: (IpAddr, u16) },
    /// A finished DNS lookup.
    Dns { pid: u32, name: String, qtype: u16, status: u32, ips: Vec<IpAddr>, log: bool },
    /// The server name a program's TLS connection asked for.
    Sni { pid: u32, name: String, ip: IpAddr },
}

pub static DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

type SpawnHook = std::sync::Arc<dyn Fn(&std::path::Path) + Send + Sync>;
static SPAWN_HOOK: Mutex<Option<SpawnHook>> = Mutex::new(None);

pub fn set_spawn_hook(hook: Option<SpawnHook>) {
    *SPAWN_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = hook;
}

/// Decoding of Windows event payloads has no Linux use.
pub fn parse_kernel_network(_id: u16, _d: &[u8]) -> Option<NetEvent> {
    None
}

pub fn parse_dns(_id: u16, _pid: u32, _d: &[u8]) -> Option<NetEvent> {
    None
}

/// Feeds an event from another source into the collector's stream.
pub fn inject(_event: NetEvent) {}

pub fn cached_path(pid: u32) -> Option<String> {
    super::apps::pid_path(pid)
}

/// Parent of a process, from `/proc/<pid>/stat`.
pub fn parent_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may contain spaces: the fields start after the last ')'.
    let rest = &stat[stat.rfind(')')? + 2..];
    rest.split(' ').nth(1)?.parse().ok()
}

fn hook(cmd: &std::process::Command) {
    if let Some(h) = SPAWN_HOOK.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        h(std::path::Path::new(cmd.get_program()));
    }
}

pub fn spawn_own(cmd: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    hook(cmd);
    cmd.spawn()
}

pub fn spawn_user(cmd: &std::process::Command, pipes: super::proc::Pipes, window: bool) -> std::io::Result<super::proc::Child> {
    hook(cmd);
    super::proc::spawn(cmd, pipes, window)
}

pub struct EtwSession;

impl EtwSession {
    pub fn start(_tx: SyncSender<NetEvent>) -> Result<Self, String> {
        Err("Per-program traffic accounting isn't available on Linux yet".into())
    }
}
