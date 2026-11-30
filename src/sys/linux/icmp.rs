//! ICMP echo ("ping"). Uses the system `ping` for now.

pub const MAX_ADDRS: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Round {
    pub min: f32,
    pub avg: f32,
    pub max: f32,
    pub loss: f32,
}

pub fn round(addrs: &[String], _count: u32) -> Vec<Round> {
    addrs.iter().map(|_| Round { loss: 100.0, ..Round::default() }).collect()
}

pub fn echo(_address: &str) -> Option<f32> {
    None
}
