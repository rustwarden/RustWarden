//! Per-interface byte counters, keyed by interface index, from `/proc/net/dev`.

use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub rx: u64,
    pub tx: u64,
}

/// `(interface, counters)` for each line of `/proc/net/dev`.
pub fn parse(text: &str) -> Vec<(String, Counters)> {
    text.lines()
        .skip(2)
        .filter_map(|l| {
            let (name, rest) = l.split_once(':')?;
            let f: Vec<u64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
            // Fields: 8 receive (bytes first), then 8 transmit (bytes first).
            (f.len() >= 9).then(|| (name.trim().to_owned(), Counters { rx: f[0], tx: f[8] }))
        })
        .collect()
}

pub fn read() -> Result<HashMap<u64, Counters>, String> {
    let text = std::fs::read_to_string("/proc/net/dev").map_err(|e| format!("can't read the interface counters ({e})"))?;
    Ok(parse(&text)
        .into_iter()
        .filter_map(|(name, c)| {
            let index: u64 = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).ok()?.trim().parse().ok()?;
            Some((index, c))
        })
        .collect())
}

/// Bytes since the previous reading. A counter that went backwards (adapter reset) counts as zero,
/// and an interface with no earlier reading (just came up) counts nothing: its counters hold bytes since boot.
pub fn delta(prev: &HashMap<u64, Counters>, now: &HashMap<u64, Counters>) -> Counters {
    now.iter().filter_map(|(k, n)| Some((prev.get(k)?, n))).fold(Counters::default(), |t, (p, n)| Counters { rx: t.rx + n.rx.saturating_sub(p.rx), tx: t.tx + n.tx.saturating_sub(p.tx) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_dev_lines_are_parsed() {
        let text = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:  1000  10 0 0 0 0 0 0   1000  10 0 0 0 0 0 0\nwgpia0: 5555  20 0 0 0 0 0 0   7777  30 0 0 0 0 0 0\n";
        let r = parse(text);
        assert_eq!(r[1], ("wgpia0".to_owned(), Counters { rx: 5555, tx: 7777 }));
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn delta_ignores_resets_and_new_interfaces() {
        let one = |rx, tx| HashMap::from([(1, Counters { rx, tx })]);
        assert_eq!(delta(&one(100, 50), &one(180, 10)), Counters { rx: 80, tx: 0 });
        let now = HashMap::from([(1, Counters { rx: 180, tx: 10 }), (2, Counters { rx: 9_000_000, tx: 9_000_000 })]);
        assert_eq!(delta(&one(100, 10), &now), Counters { rx: 80, tx: 0 });
    }
}
