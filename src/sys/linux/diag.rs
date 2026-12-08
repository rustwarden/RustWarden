//! What Linux can tell a diagnostics bundle (see `crate::diag`): the service's state and journal, RustWarden's
//! nftables table (read by the service, which alone may list it) and this boot's AppArmor refusals of RustWarden.
//! The journal is readable by administrators (the adm and systemd-journal groups); for others those parts say so.

type Part = (String, String);

/// The most journal lines kept for the service, and AppArmor lines kept.
const JOURNAL_LINES: &str = "400";
const DENIED_LINES: usize = 200;

fn run(program: &str, args: &[&str]) -> String {
    match super::tool(program).args(args).output() {
        Ok(o) => format!("> {program} {}\n{}{}", args.join(" "), String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
        Err(e) => format!("> {program} {}\ncouldn't run it: {e}\n", args.join(" ")),
    }
}

/// "Ubuntu 26.04 LTS, kernel 7.0.0-48-generic, wayland".
pub fn system() -> String {
    let os =
        std::fs::read_to_string("/etc/os-release").ok().and_then(|t| t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_owned()))).unwrap_or_else(|| "Linux".into());
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|k| k.trim().to_owned()).unwrap_or_default();
    let session = std::env::var("XDG_SESSION_TYPE").unwrap_or_else(|_| "unknown session".into());
    format!("{os}, kernel {kernel}, {session}")
}

/// AppArmor refusals of RustWarden's profiles, from kernel log lines.
fn denials(kernel_log: &str) -> String {
    let lines: Vec<&str> = kernel_log.lines().filter(|l| l.contains("apparmor=\"DENIED\"") && l.contains("rustwarden")).collect();
    if lines.is_empty() {
        return "No AppArmor refusals of RustWarden since this boot.\n".into();
    }
    lines[lines.len().saturating_sub(DENIED_LINES)..].iter().map(|l| format!("{l}\n")).collect()
}

pub fn parts() -> Vec<Part> {
    let service =
        format!("{}\n{}", run("systemctl", &["status", "rustwarden", "--no-pager", "--lines=0"]), run("journalctl", &["-u", "rustwarden", "-n", JOURNAL_LINES, "--no-pager", "-o", "short-iso"]));
    let nft = crate::daemon::request(std::path::Path::new(crate::daemon::CLIENT_SOCKET), "diag.nft", serde_json::json!({}))
        .map(|v| v.as_str().unwrap_or_default().to_owned())
        .unwrap_or_else(|e| format!("Couldn't read RustWarden's nftables table: {e}\n"));
    let kernel = std::process::Command::new("journalctl").args(["-k", "-b", "--no-pager", "-o", "short-iso"]).output();
    let apparmor = match kernel {
        Ok(o) if o.status.success() => denials(&String::from_utf8_lossy(&o.stdout)),
        Ok(o) => format!("Couldn't read the kernel log: {}\n", String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => format!("Couldn't run journalctl: {e}\n"),
    };
    vec![("service.txt".into(), service), ("nftables.txt".into(), nft), ("apparmor.txt".into(), apparmor)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_refusals_of_rustwarden_are_kept() {
        let log = "a kernel: audit: apparmor=\"DENIED\" operation=\"open\" profile=\"rustwarden-daemon\" name=\"/x\"\n\
                   b kernel: audit: apparmor=\"DENIED\" operation=\"open\" profile=\"snap.firefox\"\n\
                   c kernel: audit: apparmor=\"ALLOWED\" profile=\"rustwarden-daemon\"\n";
        assert_eq!(denials(log).lines().count(), 1);
        assert!(denials(log).starts_with("a kernel"));
        assert!(denials("").starts_with("No AppArmor refusals"));
    }
}
