//! ICMP echo ("ping"), through the system's `ping`.
#![allow(dead_code)] // Mirrors the Windows module's API; not every item has a Linux caller.

pub const MAX_ADDRS: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Round {
    pub min: f32,
    pub avg: f32,
    pub max: f32,
    pub loss: f32,
}

/// The result of `ping -q`'s summary; everything lost when there is none.
fn parse(text: &str) -> Round {
    let loss = text.lines().find_map(|l| l.split(", ").find_map(|part| part.strip_suffix("% packet loss"))).and_then(|v| v.parse().ok()).unwrap_or(100.0);
    // "rtt min/avg/max/mdev = 0.021/0.030/0.041/0.008 ms"
    let times = text.lines().find_map(|l| l.split_once("min/avg/max")?.1.split_once("= ")).map(|(_, v)| v.split(['/', ' ']).map_while(|n| n.parse::<f32>().ok()).collect::<Vec<_>>());
    match times.as_deref() {
        Some([min, avg, max, ..]) => Round { min: *min, avg: *avg, max: *max, loss },
        _ => Round { loss, ..Round::default() },
    }
}

fn ping(address: &str, count: u32) -> Round {
    // An address that looks like an option is never passed on.
    if address.is_empty() || address.starts_with('-') {
        return Round { loss: 100.0, ..Round::default() };
    }
    let out = std::process::Command::new("ping").env("LC_ALL", "C").args(["-n", "-q", "-i", "0.2", "-W", "1", "-c", &count.to_string(), "--", address]).stdin(std::process::Stdio::null()).output();
    parse(&out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default())
}

/// `count` echoes to each address (at most `MAX_ADDRS` addresses, 1 to 10 echoes), several addresses at once.
pub fn round(addrs: &[String], count: u32) -> Vec<Round> {
    let count = count.clamp(1, 10);
    let addrs = &addrs[..addrs.len().min(MAX_ADDRS)];
    std::thread::scope(|s| {
        let running: Vec<_> = addrs.iter().map(|a| s.spawn(move || ping(a, count))).collect();
        running.into_iter().map(|t| t.join().unwrap_or(Round { loss: 100.0, ..Round::default() })).collect()
    })
}

/// One ICMP echo; the round trip in ms, or `None` when unresolved or unanswered.
pub fn echo(address: &str) -> Option<f32> {
    let r = ping(address, 1);
    (r.loss < 100.0).then_some(r.avg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summary_gives_the_times_and_loss() {
        let text = "PING 10.0.0.1 (10.0.0.1) 56(84) bytes of data.\n\n--- 10.0.0.1 ping statistics ---\n4 packets transmitted, 3 received, 25% packet loss, time 603ms\nrtt min/avg/max/mdev = 0.5/1.25/2.0/0.1 ms\n";
        assert_eq!(parse(text), Round { min: 0.5, avg: 1.25, max: 2.0, loss: 25.0 });
        assert_eq!(parse("1 packets transmitted, 0 received, 100% packet loss, time 0ms\n").loss, 100.0);
        assert_eq!(parse("ping: nowhere: Name or service not known\n").loss, 100.0);
        assert_eq!(echo("-f"), None);
    }
}
