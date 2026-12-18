//! Runs `curl` with a config on stdin, so a URL or header never appears on the command line.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

pub const PROTO: &str = "proto = \"=http,https\"\ngloboff\n";

/// A value as a quoted curl-config string.
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn run(config: &str, dir: Option<&Path>) -> Result<Output, String> {
    let mut cmd = Command::new("curl");
    cmd.args(["-q", "--config", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    // Spawned as RustWarden's own helper, so the firewall lets it out when asked to ("Let RustWarden's own downloads through").
    let mut child = crate::sys::etw::spawn_own(&mut cmd).map_err(|e| format!("couldn't run curl ({e})"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(PROTO.as_bytes()).and_then(|()| stdin.write_all(config.as_bytes()));
    }
    child.wait_with_output().map_err(|e| format!("curl failed ({e})"))
}
