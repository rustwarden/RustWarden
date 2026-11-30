//! Per-interface byte counters, keyed by interface index.

use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub rx: u64,
    pub tx: u64,
}

pub fn read() -> Result<HashMap<u64, Counters>, String> {
    Ok(HashMap::new())
}

/// Bytes since the previous reading. A counter that went backwards (adapter reset) counts as zero,
/// and an interface with no earlier reading (just came up) counts nothing: its counters hold bytes since boot.
pub fn delta(prev: &HashMap<u64, Counters>, now: &HashMap<u64, Counters>) -> Counters {
    now.iter().filter_map(|(k, n)| Some((prev.get(k)?, n))).fold(Counters::default(), |t, (p, n)| Counters { rx: t.rx + n.rx.saturating_sub(p.rx), tx: t.tx + n.tx.saturating_sub(p.tx) })
}
