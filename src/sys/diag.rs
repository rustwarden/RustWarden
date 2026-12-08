//! What Windows can tell a diagnostics bundle (see `crate::diag`): the Windows Firewall profiles and RustWarden's
//! service. Read-only commands, run without a window.

use std::os::windows::process::CommandExt;

type Part = (String, String);

fn run(program: &str, args: &[&str]) -> String {
    let mut c = super::tool(program);
    c.args(args).creation_flags(super::NO_WINDOW);
    match c.output() {
        Ok(o) => format!("> {program} {}\n{}{}", args.join(" "), String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
        Err(e) => format!("> {program} {}\ncouldn't run it: {e}\n", args.join(" ")),
    }
}

/// The Windows version line ("Microsoft Windows [Version 10.0.26100.4652]").
pub fn system() -> String {
    run("cmd", &["/c", "ver"]).lines().map(str::trim).rfind(|l| l.contains("Windows")).unwrap_or("Windows").to_owned()
}

pub fn parts() -> Vec<Part> {
    vec![
        ("windows-firewall.txt".into(), run("netsh", &["advfirewall", "show", "allprofiles"])),
        ("service.txt".into(), format!("{}\n{}", run("sc", &["query", "RustWarden"]), run("sc", &["qc", "RustWarden"]))),
    ]
}
