//! Thin wrappers over the Win32 calls RustWarden needs. Each submodule is one OS
//! facility, so the collectors above them can be tested against small traits.

#[cfg(windows)]
mod win_base;
#[cfg(windows)]
pub use win_base::*;
#[cfg(not(windows))]
#[path = "linux/base.rs"]
mod base;
#[cfg(not(windows))]
pub use base::*;

#[cfg(windows)]
pub mod accent;
#[cfg(not(windows))]
#[path = "linux/accent.rs"]
pub mod accent;
#[cfg(windows)]
pub mod accounts;
#[cfg(not(windows))]
#[path = "linux/accounts.rs"]
pub mod accounts;
#[cfg(windows)]
pub mod apps;
#[cfg(not(windows))]
#[path = "linux/apps.rs"]
pub mod apps;
#[cfg(windows)]
pub mod audit;
#[cfg(not(windows))]
#[path = "linux/audit.rs"]
pub mod audit;
#[cfg(windows)]
pub mod autostart;
#[cfg(not(windows))]
#[path = "linux/autostart.rs"]
pub mod autostart;
/// Linux only: the daemon's packet capture.
#[cfg(not(windows))]
#[path = "linux/capture.rs"]
pub mod capture;
#[cfg(windows)]
pub mod conns;
#[cfg(not(windows))]
#[path = "linux/conns.rs"]
pub mod conns;
/// Linux only: the daemon's traffic accounting.
#[cfg(not(windows))]
#[path = "linux/conntrack.rs"]
pub mod conntrack;
#[cfg(windows)]
pub mod curl;
#[cfg(not(windows))]
#[path = "linux/curl.rs"]
pub mod curl;
#[cfg(windows)]
pub mod defender;
#[cfg(not(windows))]
#[path = "linux/defender.rs"]
pub mod defender;
#[cfg(windows)]
pub mod diag;
#[cfg(not(windows))]
#[path = "linux/diag.rs"]
pub mod diag;
#[cfg(windows)]
pub mod dpapi;
#[cfg(not(windows))]
#[path = "linux/dpapi.rs"]
pub mod dpapi;
#[cfg(windows)]
pub mod etw;
#[cfg(not(windows))]
#[path = "linux/etw.rs"]
pub mod etw;
#[cfg(windows)]
pub mod eventlog;
#[cfg(not(windows))]
#[path = "linux/eventlog.rs"]
pub mod eventlog;
#[cfg(windows)]
pub mod filedialog;
#[cfg(not(windows))]
#[path = "linux/filedialog.rs"]
pub mod filedialog;
#[cfg(windows)]
pub mod firewall;
#[cfg(not(windows))]
#[path = "linux/firewall.rs"]
pub mod firewall;
/// Linux only: the daemon's rules and decisions behind `firewall`.
#[cfg(not(windows))]
#[path = "linux/fwengine.rs"]
pub mod fwengine;
pub mod helper;
#[cfg(windows)]
pub mod icmp;
#[cfg(not(windows))]
#[path = "linux/icmp.rs"]
pub mod icmp;
#[cfg(windows)]
pub mod ifstats;
#[cfg(not(windows))]
#[path = "linux/ifstats.rs"]
pub mod ifstats;
#[cfg(windows)]
pub mod modal;
#[cfg(not(windows))]
#[path = "linux/modal.rs"]
pub mod modal;
/// Linux only: the daemon's reading of host names from DNS answers and TLS connections.
#[cfg(not(windows))]
#[path = "linux/names.rs"]
pub mod names;
#[cfg(windows)]
pub mod netinfo;
#[cfg(not(windows))]
#[path = "linux/netinfo.rs"]
pub mod netinfo;
#[cfg(not(windows))]
#[path = "linux/netrules.rs"]
pub mod netrules;
/// Linux only: the daemon's hook on new connections.
#[cfg(not(windows))]
#[path = "linux/nfqueue.rs"]
pub mod nfqueue;
#[cfg(windows)]
pub mod notify;
#[cfg(not(windows))]
#[path = "linux/notify.rs"]
pub mod notify;
#[cfg(windows)]
pub mod pdh;
#[cfg(not(windows))]
#[path = "linux/pdh.rs"]
pub mod pdh;
#[cfg(windows)]
pub mod picker;
#[cfg(not(windows))]
#[path = "linux/picker.rs"]
pub mod picker;
/// Linux only: whether the desktop places popup windows.
#[cfg(not(windows))]
#[path = "linux/popups.rs"]
pub mod popups;
#[cfg(windows)]
pub mod proc;
#[cfg(not(windows))]
#[path = "linux/proc.rs"]
pub mod proc;
#[cfg(windows)]
pub mod qos;
#[cfg(not(windows))]
#[path = "linux/qos.rs"]
pub mod qos;
#[cfg(windows)]
pub mod services;
#[cfg(not(windows))]
#[path = "linux/services.rs"]
pub mod services;
#[cfg(windows)]
pub mod session;
#[cfg(not(windows))]
#[path = "linux/session.rs"]
pub mod session;
#[cfg(not(windows))]
#[path = "linux/setup.rs"]
pub mod setup;
/// Linux only: the daemon's bandwidth limits behind `qos`.
#[cfg(not(windows))]
#[path = "linux/shaping.rs"]
pub mod shaping;
pub mod upnp;
#[cfg(windows)]
pub mod wallpaper;
#[cfg(not(windows))]
#[path = "linux/wallpaper.rs"]
pub mod wallpaper;
#[cfg(windows)]
pub mod watch;
#[cfg(not(windows))]
#[path = "linux/watch.rs"]
pub mod watch;
pub mod webview;
#[cfg(windows)]
pub mod wfp;
#[cfg(not(windows))]
#[path = "linux/wfp.rs"]
pub mod wfp;
#[cfg(windows)]
pub mod windivert;
#[cfg(not(windows))]
#[path = "linux/windivert.rs"]
pub mod windivert;
