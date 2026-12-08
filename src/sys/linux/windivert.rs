//! Packet-level access ("Driver mode"). Windows uses WinDivert; Linux will use NFQUEUE / AF_PACKET (no driver to install).
//! The types stay the same so the engines above this module compile unchanged.
#![allow(dead_code)] // Mirrors the Windows module's API; not every item has a Linux caller.

use std::path::Path;
use std::sync::Arc;

pub const LAYER_NETWORK: i32 = 0;
pub const LAYER_FLOW: i32 = 2;
pub const FLAG_SNIFF: u64 = 1;
pub const FLAG_RECV_ONLY: u64 = 4;
/// Matching packets are dropped; the handle never has to read them.
pub const FLAG_DROP: u64 = 2;
/// `WinDivertShutdown(how)`: stop receiving and sending.
const SHUTDOWN_BOTH: i32 = 3;
/// Stop new packets being queued; what is already queued can still be received.
const SHUTDOWN_RECV: i32 = 1;
/// `WINDIVERT_EVENT_*` from windivert.h (0 is a network packet, so a flow starts at 1).
pub const EVENT_FLOW_ESTABLISHED: u8 = 1;
pub const EVENT_FLOW_DELETED: u8 = 2;
/// The largest packet WinDivert hands over.
pub const MAX_PACKET: usize = 65_535;

#[derive(Clone, Copy)]
pub struct Address {
    timestamp: i64,
    bits: u32,
    reserved: u32,
    data: [u8; 64],
}

#[derive(Clone, Copy, Debug)]
pub struct FlowInfo {
    pub pid: u32,
    pub local: std::net::IpAddr,
    pub remote: std::net::IpAddr,
    pub lport: u16,
    pub rport: u16,
    pub proto: u8,
}

impl Address {
    pub fn zeroed() -> Self {
        Self { timestamp: 0, bits: 0, reserved: 0, data: [0; 64] }
    }

    pub fn event(&self) -> u8 {
        (self.bits >> 8) as u8
    }

    pub fn outbound(&self) -> bool {
        self.bits & (1 << 17) != 0
    }

    /// For the network layer: the index of the interface the packet came in on.
    pub fn if_idx(&self) -> u32 {
        u32::from_le_bytes([self.data[0], self.data[1], self.data[2], self.data[3]])
    }

    fn ipv6(&self) -> bool {
        self.bits & (1 << 20) != 0
    }

    /// For the flow layer. Addresses are stored in host byte order, IPv6 as four words with the last first.
    pub fn flow(&self) -> FlowInfo {
        let d = &self.data;
        let word = |at: usize| u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]]);
        let addr = |at: usize| {
            if self.ipv6() {
                let mut b = [0u8; 16];
                for i in 0..4 {
                    b[i * 4..i * 4 + 4].copy_from_slice(&word(at + (3 - i) * 4).to_be_bytes());
                }
                std::net::IpAddr::V6(b.into())
            } else {
                std::net::IpAddr::V4(word(at).into())
            }
        };
        FlowInfo { pid: word(16), local: addr(20), remote: addr(36), lport: u16::from_le_bytes([d[52], d[53]]), rport: u16::from_le_bytes([d[54], d[55]]), proto: d[56] }
    }
}

type OpenFn = unsafe extern "system" fn(*const u8, i32, i16, u64) -> isize;
type RecvFn = unsafe extern "system" fn(isize, *mut u8, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "system" fn(isize, *const u8, u32, *mut u32, *const Address) -> i32;
type ShutdownFn = unsafe extern "system" fn(isize, i32) -> i32;
type CloseFn = unsafe extern "system" fn(isize) -> i32;

pub struct Lib;

impl Lib {
    pub fn load(_dll: &Path) -> Result<Arc<Lib>, String> {
        Err("Driver mode isn't available on Linux yet".into())
    }

    pub fn open(self: &Arc<Self>, _filter: &str, _layer: i32, _priority: i16, _flags: u64) -> Result<Handle, String> {
        Err("Driver mode isn't available on Linux yet".into())
    }
}

pub struct Handle;

impl Handle {
    pub fn recv(&self, _buf: &mut [u8], _addr: &mut Address) -> Result<usize, u32> {
        Err(1)
    }

    pub fn send(&self, _packet: &[u8], _addr: &Address) -> Result<(), u32> {
        Err(1)
    }

    pub fn fix_checksums(&self, _packet: &mut [u8], _addr: &mut Address) {}

    pub fn shutdown_recv(&self) {}

    pub fn shutdown(&self) {}
}
