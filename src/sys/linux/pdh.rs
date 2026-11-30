//! CPU, memory, disk and per-program sampling, read from `/proc` (the Windows build reads performance counters).

use std::collections::HashMap;
use std::time::Instant;

#[derive(Clone, Debug, Default)]
pub struct Sample {
    pub cpu_pct: f32,
    pub memory_used: f64,
    pub memory_total: f64,
    pub disk_read: f64,
    pub disk_write: f64,
    /// `None` when the machine has no GPU counters (Linux GPU counters are vendor specific and not read yet).
    pub gpu_pct: Option<f32>,
    pub gpu_memory: Option<f64>,
    /// Per program: name, CPU % of the whole machine, private memory in bytes, I/O bytes/sec and the written part of those.
    pub apps: Vec<(String, f32, f64, f64, f64)>,
}

/// (busy, total) jiffies from the first line of `/proc/stat`.
pub fn parse_cpu(stat: &str) -> Option<(u64, u64)> {
    let f: Vec<u64> = stat.lines().next()?.strip_prefix("cpu")?.split_whitespace().filter_map(|v| v.parse().ok()).collect();
    (f.len() >= 4).then_some(())?;
    // user nice system idle iowait irq softirq steal
    let idle = f[3] + f.get(4).copied().unwrap_or(0);
    let total: u64 = f.iter().take(8).sum();
    Some((total - idle, total))
}

/// (used, total) bytes from `/proc/meminfo`; used = total - available, like `free`.
pub fn parse_meminfo(text: &str) -> Option<(f64, f64)> {
    let kb = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.trim().strip_suffix("kB")?.trim().parse::<f64>().ok());
    let total = kb("MemTotal:")? * 1024.0;
    Some((total - kb("MemAvailable:")? * 1024.0, total))
}

/// Total (sectors read, sectors written) over whole disks in `/proc/diskstats`. Partitions, loop and ram devices are skipped.
pub fn parse_diskstats(text: &str, is_whole_disk: impl Fn(&str) -> bool) -> (u64, u64) {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let name = *f.get(2)?;
            (is_whole_disk(name) && !name.starts_with("loop") && !name.starts_with("ram") && !name.starts_with("zram")).then_some(())?;
            Some((f.get(5)?.parse::<u64>().ok()?, f.get(9)?.parse::<u64>().ok()?))
        })
        .fold((0, 0), |(r, w), (a, b)| (r + a, w + b))
}

/// (utime + stime jiffies, resident bytes, program name) from `/proc/<pid>/stat`.
pub fn parse_proc_stat(stat: &str, page: u64) -> Option<(u64, f64, String)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat[open + 1..close].to_owned();
    let f: Vec<&str> = stat[close + 2..].split(' ').collect();
    // After the command: state is f[0]; utime and stime are f[11], f[12]; rss pages f[21].
    let ticks = f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?;
    let rss = f.get(21)?.parse::<u64>().ok()? * page;
    Some((ticks, rss as f64, name))
}

pub struct Pdh {
    last: Option<Instant>,
    cpu: Option<(u64, u64)>,
    disk: Option<(u64, u64)>,
    /// Per pid: jiffies and io bytes at the last sample.
    procs: HashMap<u32, (u64, u64, u64)>,
}

impl Pdh {
    pub fn new() -> Result<Self, String> {
        Ok(Pdh { last: None, cpu: None, disk: None, procs: HashMap::new() })
    }

    pub fn sample(&mut self) -> Sample {
        let now = Instant::now();
        let secs = self.last.map_or(0.0, |t| now.duration_since(t).as_secs_f64()).max(0.001);
        let mut out = Sample::default();
        let cpu = std::fs::read_to_string("/proc/stat").ok().and_then(|s| parse_cpu(&s));
        let mut total_delta = 0u64;
        if let (Some((pb, pt)), Some((b, t))) = (self.cpu, cpu) {
            total_delta = t.saturating_sub(pt);
            if total_delta > 0 {
                out.cpu_pct = (b.saturating_sub(pb) as f64 / total_delta as f64 * 100.0) as f32;
            }
        }
        self.cpu = cpu;
        if let Some((used, total)) = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| parse_meminfo(&s)) {
            (out.memory_used, out.memory_total) = (used, total);
        }
        let disk = std::fs::read_to_string("/proc/diskstats").ok().map(|s| parse_diskstats(&s, |n| std::path::Path::new("/sys/block").join(n).exists()));
        if let (Some((pr, pw)), Some((r, w))) = (self.disk, disk) {
            // Sectors are 512 bytes whatever the device's block size.
            out.disk_read = r.saturating_sub(pr) as f64 * 512.0 / secs;
            out.disk_write = w.saturating_sub(pw) as f64 * 512.0 / secs;
        }
        self.disk = disk;
        out.apps = self.apps(total_delta, secs);
        self.last = Some(now);
        out
    }

    fn apps(&mut self, total_delta: u64, secs: f64) -> Vec<(String, f32, f64, f64, f64)> {
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
        let mut by_name: HashMap<String, (f32, f64, f64, f64)> = HashMap::new();
        let mut seen: HashMap<u32, (u64, u64, u64)> = HashMap::new();
        let Ok(dir) = std::fs::read_dir("/proc") else { return Vec::new() };
        for e in dir.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            let Some((ticks, rss, comm)) = std::fs::read_to_string(e.path().join("stat")).ok().and_then(|s| parse_proc_stat(&s, page)) else { continue };
            // io needs the same user or root; without it the program shows no disk activity.
            let (rd, wr) = std::fs::read_to_string(e.path().join("io")).ok().map_or((0, 0), |s| {
                let get = |k: &str| s.lines().find_map(|l| l.strip_prefix(k)?.trim().parse::<u64>().ok()).unwrap_or(0);
                (get("read_bytes:"), get("write_bytes:"))
            });
            let name = std::fs::read_link(e.path().join("exe")).ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or(comm);
            let (cpu, wrote, io) = match self.procs.get(&pid) {
                Some(&(pt, pr, pw)) if total_delta > 0 => {
                    (ticks.saturating_sub(pt) as f64 / total_delta as f64 * 100.0, wr.saturating_sub(pw) as f64 / secs, (rd.saturating_sub(pr) + wr.saturating_sub(pw)) as f64 / secs)
                }
                _ => (0.0, 0.0, 0.0),
            };
            seen.insert(pid, (ticks, rd, wr));
            let slot = by_name.entry(name).or_default();
            slot.0 += cpu as f32;
            slot.1 += rss;
            slot.2 += io;
            slot.3 += wrote;
        }
        self.procs = seen;
        by_name.into_iter().map(|(n, (c, m, io, w))| (n, c, m, io, w)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_busy_excludes_idle_and_iowait() {
        assert_eq!(parse_cpu("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 1 1 1\n"), Some((150, 1000)));
    }

    #[test]
    fn memory_used_is_total_minus_available() {
        let (used, total) = parse_meminfo("MemTotal:       16000000 kB\nMemFree: 100 kB\nMemAvailable:    4000000 kB\n").unwrap();
        assert_eq!((used, total), (12_000_000.0 * 1024.0, 16_000_000.0 * 1024.0));
    }

    #[test]
    fn only_whole_disks_count() {
        let text = "   8       0 sda 100 0 2000 0 50 0 4000 0 0 0 0\n   8       1 sda1 90 0 1900 0 40 0 3900 0 0 0 0\n   7       0 loop0 5 0 100 0 0 0 0 0 0 0 0\n";
        assert_eq!(parse_diskstats(text, |n| n == "sda" || n == "loop0"), (2000, 4000));
    }

    #[test]
    fn a_process_line_with_spaces_in_its_name_is_read() {
        let stat = "123 (Web Content) S 1 123 123 0 -1 4194560 100 0 0 0 40 10 0 0 20 0 5 0 1000 500000000 2500 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        assert_eq!(parse_proc_stat(stat, 4096), Some((50, 2500.0 * 4096.0, "Web Content".to_owned())));
    }

    #[test]
    fn sampling_this_machine_finds_this_program() {
        let mut p = Pdh::new().unwrap();
        p.sample();
        let s = p.sample();
        assert!(s.memory_total > 0.0 && s.cpu_pct >= 0.0);
        assert!(!s.apps.is_empty());
    }
}
