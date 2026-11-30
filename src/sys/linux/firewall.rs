//! The firewall rule store. Linux will use nftables in a table owned by RustWarden (see the porting plan).

pub const PROFILE_DOMAIN: i32 = 1;
pub const PROFILE_PRIVATE: i32 = 2;
pub const PROFILE_PUBLIC: i32 = 4;
pub const PROFILES: [i32; 3] = [PROFILE_DOMAIN, PROFILE_PRIVATE, PROFILE_PUBLIC];

#[derive(Clone, Debug)]
pub struct Rule {
    pub name: String,
    pub grouping: String,
    pub program: String,
    /// The service the rule is limited to; empty for the whole program.
    pub service: String,
    pub outbound: bool,
    pub block: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub struct RuleSpec {
    pub name: String,
    pub description: String,
    pub grouping: String,
    pub program: Option<String>,
    pub outbound: bool,
    pub block: bool,
    pub enabled: bool,
    /// IP protocol number (6 TCP, 17 UDP) when ports are given.
    pub protocol: Option<i32>,
    pub local_ports: Option<String>,
    pub remote_ports: Option<String>,
    /// Remote address list ("1.2.3.4,5.6.7.8"); `None` means any.
    pub remote_addrs: Option<String>,
    pub service: Option<String>,
    /// Names of the network adapters the rule is limited to; `None` means all of them.
    pub interfaces: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProfileState {
    pub domain: bool,
    pub private: bool,
    pub public: bool,
    pub current: i32,
}

impl ProfileState {
    /// The firewall is on for every profile that is currently in use.
    pub fn active_profiles_on(&self) -> bool {
        let on = |bit: i32, enabled: bool| self.current & bit == 0 || enabled;
        on(PROFILE_DOMAIN, self.domain) && on(PROFILE_PRIVATE, self.private) && on(PROFILE_PUBLIC, self.public)
    }
}

const NOT_YET: &str = "The Linux firewall isn't implemented yet";

pub fn rules_in_group(_group: &str) -> Result<(Vec<Rule>, usize), String> {
    Ok((Vec::new(), 0))
}

pub fn rules_named(_prefix: &str) -> Result<Vec<Rule>, String> {
    Ok(Vec::new())
}

pub fn enabled_outbound_allows() -> Result<Vec<Rule>, String> {
    Ok(Vec::new())
}

pub fn enabled_outbound_blocks() -> Result<Vec<Rule>, String> {
    Ok(Vec::new())
}

pub fn adopt_rule(_old_name: &str, _new_name: &str, _group: &str) -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn add_rule(_spec: &RuleSpec) -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn remove_rule(_name: &str) -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn set_rule_enabled(_name: &str, _enabled: bool) -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn restore_rule(_name: &str, _allow_ok: bool) -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn service_has_sid(_name: &str) -> Result<bool, String> {
    Ok(false)
}

pub fn profile_state() -> Result<ProfileState, String> {
    Ok(ProfileState::default())
}

pub fn enable_windows_firewall() -> Result<(), String> {
    Err(NOT_YET.into())
}

pub fn default_outbound_blocked() -> Result<[bool; 3], String> {
    Ok([false; 3])
}

pub fn set_default_outbound_blocked(_blocked: [bool; 3]) -> Result<(), String> {
    Err(NOT_YET.into())
}
