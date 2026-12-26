//! Secret protection for tokens and webhook addresses (the Windows build uses DPAPI).
//!
//! A random 256-bit key lives in `secret.key` in the user's config folder, readable by that user only (mode 0600),
//! and the secret is sealed with ChaCha20-Poly1305. Like DPAPI this ties a secret to one user on one machine: a
//! copied config.toml is useless without the key file. A later version can move the key into the desktop's
//! Secret Service or the daemon.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const NONCE_LEN: usize = 12;

fn key_path() -> PathBuf {
    crate::settings::config_dir().join("secret.key")
}

/// The key, created on first use. `None` when it can't be read or written, or its permissions are too open.
fn load_key(path: &Path) -> Option<[u8; 32]> {
    match read_key(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        read => return read.ok(),
    }
    create_key(path).ok()?;
    // Whoever created it, the file now holds the one key everyone uses.
    read_key(path).ok()
}

fn read_key(path: &Path) -> std::io::Result<[u8; 32]> {
    // A key other users can read protects nothing.
    if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    std::fs::read(path)?.try_into().map_err(|_| std::io::ErrorKind::InvalidData.into())
}

/// Puts a new key at `path`, unless another thread or process got there first. The key is written to a file of its own
/// and then linked into place, so nobody can read it half-written, and an existing key is never replaced.
fn create_key(path: &Path) -> std::io::Result<()> {
    let dir = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    std::fs::create_dir_all(dir)?;
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let tmp = dir.join(format!("secret.key.{:016x}.tmp", OsRng.next_u64()));
    let made =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).and_then(|mut f| f.write_all(&key).and_then(|()| f.sync_all())).and_then(|()| std::fs::hard_link(&tmp, path));
    let _ = std::fs::remove_file(&tmp);
    match made {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

pub fn protect_with(path: &Path, data: &[u8]) -> Option<Vec<u8>> {
    let key = load_key(path)?;
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let sealed = ChaCha20Poly1305::new(Key::from_slice(&key)).encrypt(Nonce::from_slice(&nonce), data).ok()?;
    Some([nonce.as_slice(), &sealed].concat())
}

/// `None` when the data was sealed with another key, or is damaged.
pub fn unprotect_with(path: &Path, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() <= NONCE_LEN {
        return None;
    }
    let key = load_key(path)?;
    let (nonce, sealed) = data.split_at(NONCE_LEN);
    ChaCha20Poly1305::new(Key::from_slice(&key)).decrypt(Nonce::from_slice(nonce), sealed).ok()
}

pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
    protect_with(&key_path(), data)
}

pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
    unprotect_with(&key_path(), data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_key(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rustwarden-dpapi-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("secret.key")
    }

    #[test]
    fn round_trips_and_the_key_is_private() {
        let key = temp_key("rt");
        let sealed = protect_with(&key, b"hunter2").unwrap();
        assert!(!sealed.windows(7).any(|w| w == b"hunter2"));
        assert_eq!(unprotect_with(&key, &sealed).unwrap(), b"hunter2");
        assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn another_key_or_damage_fails() {
        let (a, b) = (temp_key("a"), temp_key("b"));
        let sealed = protect_with(&a, b"token").unwrap();
        assert!(unprotect_with(&b, &sealed).is_none());
        let mut damaged = sealed.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(unprotect_with(&a, &damaged).is_none());
        assert!(unprotect_with(&a, b"short").is_none());
    }

    #[test]
    fn an_open_key_file_is_refused() {
        let key = temp_key("open");
        protect_with(&key, b"x").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(protect_with(&key, b"x").is_none());
    }

    #[test]
    fn a_first_use_race_ends_with_one_key() {
        for round in 0..50 {
            let key = temp_key(&format!("race{round}"));
            let start = std::sync::Barrier::new(16);
            let sealed: Vec<_> = std::thread::scope(|s| {
                let racers: Vec<_> = (0..16)
                    .map(|_| {
                        s.spawn(|| {
                            start.wait();
                            protect_with(&key, b"token")
                        })
                    })
                    .collect();
                racers.into_iter().map(|r| r.join().unwrap()).collect()
            });
            for data in sealed {
                assert_eq!(unprotect_with(&key, &data.expect("sealed")).as_deref(), Some(&b"token"[..]));
            }
            let dir = key.parent().unwrap();
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1, "temporary files left behind");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_damaged_key_file_is_kept() {
        let key = temp_key("damaged");
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        std::fs::write(&key, b"short").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(protect_with(&key, b"x").is_none());
        assert_eq!(std::fs::read(&key).unwrap(), b"short");
    }
}
