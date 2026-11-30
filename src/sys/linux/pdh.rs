//! CPU, memory, disk and GPU sampling. Windows reads performance counters; Linux will read `/proc`.

#[derive(Clone, Debug, Default)]
pub struct Sample {
    pub cpu_pct: f32,
    pub memory_used: f64,
    pub memory_total: f64,
    pub disk_read: f64,
    pub disk_write: f64,
    /// `None` when the machine has no GPU counters.
    pub gpu_pct: Option<f32>,
    pub gpu_memory: Option<f64>,
    /// Per program: name, CPU % of the whole machine, private memory in bytes, I/O bytes/sec and the written part of those.
    pub apps: Vec<(String, f32, f64, f64, f64)>,
}

pub struct Pdh;

impl Pdh {
    pub fn new() -> Result<Self, String> {
        Ok(Pdh)
    }

    pub fn sample(&mut self) -> Sample {
        Sample::default()
    }
}
