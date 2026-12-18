//! Tamper protection: an optional password that guards Settings, Exit and Restart.
//!
//! Stored as `pbkdf2$iterations$salt$digest` (hex, PBKDF2-HMAC-SHA256) and sealed with DPAPI by `settings::secret`.
//! This keeps casual users out of the app; an administrator can still end the process or the service.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// PBKDF2-HMAC-SHA256 iterations for new hashes.
const ITERATIONS: u32 = 600_000;
/// Rounds of the older home-made scheme, still accepted so existing passwords keep working.
const LEGACY_ROUNDS: u32 = 50_000;

fn legacy_digest(salt: &[u8], password: &str) -> Vec<u8> {
    let mut d = Sha256::digest([salt, password.as_bytes()].concat()).to_vec();
    for _ in 0..LEGACY_ROUNDS {
        d = Sha256::digest([&d[..], salt].concat()).to_vec();
    }
    d
}

fn pbkdf2(salt: &[u8], password: &str, iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut out);
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// A random 16-byte salt from the operating system's random numbers.
fn salt() -> [u8; 16] {
    let mut out = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut out);
    out
}

/// `pbkdf2$<iterations>$<salt>$<digest>`, hex.
pub fn hash(password: &str) -> String {
    let salt = salt();
    format!("pbkdf2${ITERATIONS}${}${}", hex(&salt), hex(&pbkdf2(&salt, password, ITERATIONS)))
}

fn copy_path() -> std::path::PathBuf {
    crate::settings::admin_dir().join("tamper.dat")
}

/// Keeps a copy of the password hash in Program Files (sealed for this user), or removes it when the password is removed.
/// Only an elevated run can write there; without administrator rights the config file alone holds the password.
pub fn remember(hash: &str) {
    if hash.is_empty() {
        // One file per PC, sealed per user: a copy another Windows user sealed isn't ours to remove.
        if recall().is_empty() && copy_path().exists() {
            return;
        }
        let _ = std::fs::remove_file(copy_path());
    } else if let Some(sealed) = crate::settings::secret::seal(hash) {
        let _ = std::fs::create_dir_all(crate::settings::admin_dir()).and_then(|()| std::fs::write(copy_path(), sealed));
    }
}

/// The hash `remember` kept, or empty.
pub fn recall() -> String {
    let text = std::fs::read_to_string(copy_path()).unwrap_or_default();
    let hash = crate::settings::secret::open(text.trim());
    if hash.starts_with("dpapi:") { String::new() } else { hash }
}

/// False for an empty or unreadable stored value, so a damaged setting never unlocks anything.
/// Accepts the current `pbkdf2$...` form and the older `salt:digest` form; compares in constant time.
pub fn verify(stored: &str, password: &str) -> bool {
    let (salt, want, got) = if let Some(rest) = stored.strip_prefix("pbkdf2$") {
        let mut parts = rest.split('$');
        let (Some(iters), Some(salt), Some(want), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return false };
        let Ok(iters) = iters.parse::<u32>() else { return false };
        // A stored count is trusted only within sane bounds, so a damaged setting can't hang the UI.
        if !(1..=10_000_000).contains(&iters) {
            return false;
        }
        let Some(salt) = unhex(salt) else { return false };
        let got = pbkdf2(&salt, password, iters).to_vec();
        (salt, want, got)
    } else {
        let Some((salt, want)) = stored.split_once(':') else { return false };
        let Some(salt) = unhex(salt) else { return false };
        let got = legacy_digest(&salt, password);
        (salt, want, got)
    };
    let Some(want) = unhex(want) else { return false };
    !salt.is_empty() && want.len() == got.len() && bool::from(want.ct_eq(&got))
}

#[cfg(test)]
mod tests {
    #[test]
    fn accepts_only_the_right_password() {
        let stored = super::hash("hunter2");
        assert!(super::verify(&stored, "hunter2"));
        assert!(!super::verify(&stored, "hunter3"));
        assert!(!super::verify(&stored, ""));
    }

    #[test]
    fn same_password_gets_different_salts_and_junk_never_verifies() {
        assert_ne!(super::hash("a"), super::hash("a"));
        assert!(!super::verify("", ""));
        assert!(!super::verify("zz:00", "x"));
        assert!(!super::verify("dpapi:abcd", "x"));
        assert!(!super::verify("pbkdf2$0$00$00", "x"));
        assert!(!super::verify("pbkdf2$99999999999$00$00", "x"));
        assert!(!super::verify("pbkdf2$1000$zz$00", "x"));
    }

    #[test]
    fn hashes_made_by_the_older_scheme_still_verify() {
        let salt = [7u8; 16];
        let old = format!("{}:{}", super::hex(&salt), super::hex(&super::legacy_digest(&salt, "hunter2")));
        assert!(super::verify(&old, "hunter2"));
        assert!(!super::verify(&old, "hunter3"));
        assert!(super::hash("x").starts_with("pbkdf2$"));
    }
}
