//! Local accounts and scheduled tasks (cron jobs and systemd timers).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The people's accounts and root from `/etc/passwd` text: name to whether it can log in. System accounts are left out.
fn parse_passwd(text: &str) -> BTreeMap<String, bool> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            let shell = f.get(6)?;
            (uid == 0 || (1000..60000).contains(&uid)).then(|| (f[0].to_owned(), !(shell.ends_with("/nologin") || shell.ends_with("/false"))))
        })
        .collect()
}

/// Local user accounts: name to whether the account is enabled.
pub fn local_users() -> Result<BTreeMap<String, bool>, String> {
    std::fs::read_to_string("/etc/passwd").map(|t| parse_passwd(&t)).map_err(|e| format!("can't read the user accounts ({e})"))
}

/// The files in `dir` whose name ends in `suffix`, as full paths. A missing folder has none.
fn files(dir: &Path, suffix: &str) -> impl Iterator<Item = String> {
    let suffix = suffix.to_owned();
    std::fs::read_dir(dir).into_iter().flatten().flatten().filter(move |e| e.file_name().to_str().is_some_and(|n| !n.starts_with('.') && n.ends_with(&suffix))).map(|e| e.path().display().to_string())
}

/// The entries of a crontab that run something (not comments or variable settings).
fn cron_lines(text: &str) -> impl Iterator<Item = String> {
    text.lines().map(str::trim).filter(|l| l.starts_with(|c: char| c == '*' || c == '@' || c.is_ascii_digit())).map(|l| format!("crontab: {l}"))
}

/// This user's crontab. `crontab -l` writes a line to the system log each time and the monitor asks every few seconds,
/// so an answer is kept for ten minutes.
fn own_crontab() -> BTreeSet<String> {
    static LAST: Mutex<Option<(Instant, BTreeSet<String>)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, entries)) = &*last
        && at.elapsed() < Duration::from_secs(600)
    {
        return entries.clone();
    }
    let out = std::process::Command::new("crontab").arg("-l").stdin(std::process::Stdio::null()).output();
    let entries: BTreeSet<String> = out.ok().filter(|o| o.status.success()).map_or_else(BTreeSet::new, |o| cron_lines(&String::from_utf8_lossy(&o.stdout)).collect());
    *last = Some((Instant::now(), entries.clone()));
    entries
}

/// Cron job files, systemd timers and this user's crontab entries.
pub fn scheduled_tasks() -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    for dir in ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"] {
        out.extend(files(Path::new(dir), ""));
    }
    for dir in super::watch::unit_dirs() {
        out.extend(files(&dir, ".timer"));
    }
    out.extend(own_crontab());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn people_and_root_are_listed_with_whether_they_can_log_in() {
        let text = "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\nsam:x:1000:1000::/home/sam:/bin/bash\nold:x:1001:1001::/home/old:/usr/sbin/nologin\nnobody:x:65534:65534::/:/usr/sbin/nologin\nbroken\n";
        let users = parse_passwd(text);
        assert_eq!(users, BTreeMap::from([("root".into(), true), ("sam".into(), true), ("old".into(), false)]));
    }

    #[test]
    fn only_crontab_entries_that_run_something_count() {
        let found: Vec<String> = cron_lines("# a comment\nMAILTO=me\n\n*/5 * * * * /bin/true\n@reboot /bin/false\n").collect();
        assert_eq!(found, ["crontab: */5 * * * * /bin/true", "crontab: @reboot /bin/false"]);
    }
}
