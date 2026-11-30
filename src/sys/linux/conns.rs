//! TCP connection tables.

use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Debug)]
pub struct Conn {
    pub pid: u32,
    pub remote: IpAddr,
    pub established: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    pub pid: u32,
    pub addr: IpAddr,
    pub port: u16,
}

impl Listener {
    /// Who can reach the port: every interface, this PC only, or one network address.
    pub fn scope(&self) -> &'static str {
        if self.addr.is_unspecified() {
            "all interfaces"
        } else if self.addr.is_loopback() {
            "this PC only"
        } else {
            "one network address"
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynRcvd,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
}

impl TcpState {
    /// The MIB_TCP_STATE number (1 closed .. 12 delete TCB); `None` for any other value.
    pub fn from_raw(n: u32) -> Option<Self> {
        Some(match n {
            1 => Self::Closed,
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynRcvd,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Closed => "Closed",
            Self::Listen => "Listening",
            Self::SynSent => "Connecting",
            Self::SynRcvd => "SYN received",
            Self::Established => "Established",
            Self::FinWait1 => "FIN wait 1",
            Self::FinWait2 => "FIN wait 2",
            Self::CloseWait => "Close wait",
            Self::Closing => "Closing",
            Self::LastAck => "Last ACK",
            Self::TimeWait => "Time wait",
            Self::DeleteTcb => "Deleting",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnRow {
    pub pid: u32,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: TcpState,
    pub bytes: Option<(u64, u64)>,
    pub started: Option<i64>,
}

pub fn tcp() -> Result<Vec<Conn>, String> {
    Ok(Vec::new())
}

pub fn listeners() -> Result<Vec<Listener>, String> {
    Ok(Vec::new())
}

pub fn table(_elevated: bool) -> Result<Vec<ConnRow>, String> {
    Ok(Vec::new())
}

pub fn killable(_r: &ConnRow) -> bool {
    false
}

pub fn kill(_r: &ConnRow) -> Result<(), String> {
    Err("Ending a connection isn't supported on Linux yet".into())
}
