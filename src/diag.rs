//! Settings > Other > Diagnostics: one .zip to attach to a bug report. It holds RustWarden's version and system
//! details, the ends of its own logs, the state of its firewall as the backend sees it and, per system, what only the
//! system can tell (Windows Firewall profiles and the service; on Linux the service's journal, its nftables table and
//! AppArmor refusals). It is written where the user chooses and never sent anywhere. Settings and secrets are left
//! out; logs do name programs and addresses, which the dialog says.

use std::io::Write;

/// The most kept from the end of each log, so a bundle stays small enough to attach.
pub const LOG_TAIL: usize = 256 * 1024;

/// A file in the bundle: its name and text.
pub type Part = (String, String);

/// Everything in the bundle: the common parts around the backend's (which, in Live mode, include the system's).
pub fn collect(settings: &crate::settings::Settings, backend: Vec<Part>) -> Vec<Part> {
    let mut parts = vec![("about.txt".to_owned(), about(settings))];
    parts.extend(backend);
    parts.extend(logs(&crate::settings::data_dir()));
    parts
}

fn about(s: &crate::settings::Settings) -> String {
    let mut t = String::new();
    let mut line = |k: &str, v: String| t.push_str(&format!("{k}: {v}\n"));
    line("RustWarden", env!("CARGO_PKG_VERSION").to_owned());
    line("Made", crate::clock::fmt_stamp(crate::clock::now_unix()));
    line("System", format!("{} {}", std::env::consts::OS, std::env::consts::ARCH));
    line("Details", crate::sys::diag::system());
    line("Mode", format!("{:?}", s.mode));
    line("Elevated", crate::sys::is_elevated().to_string());
    line("Data folder", crate::settings::data_dir().display().to_string());
    t
}

/// The `.log` and `.log.old` files in `dir`, newest lines last, each cut to its last [`LOG_TAIL`] bytes.
fn logs(dir: &std::path::Path) -> Vec<Part> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut names: Vec<String> = entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".log") || n.ends_with(".log.old")).collect();
    names.sort();
    names.into_iter().filter_map(|n| std::fs::read(dir.join(&n)).ok().map(|b| (format!("logs/{n}"), tail(&String::from_utf8_lossy(&b), LOG_TAIL)))).collect()
}

/// The last `max` bytes of `text`, starting on a whole line.
pub fn tail(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let rest = &text[start..];
    let rest = rest.find('\n').map_or(rest, |i| &rest[i + 1..]);
    format!("[… earlier lines left out]\n{rest}")
}

/// Writes `parts` as a .zip at `path`.
pub fn save(path: &std::path::Path, parts: &[Part]) -> Result<(), String> {
    let bytes = zip(parts);
    let mut f = std::fs::File::create(path).map_err(|e| e.to_string())?;
    f.write_all(&bytes).map_err(|e| e.to_string())
}

/// A plain (stored, uncompressed) zip archive: every system opens it, and it needs no library.
pub fn zip(parts: &[Part]) -> Vec<u8> {
    let (time, date) = dos_time(crate::clock::now_unix());
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, text) in parts {
        let (name, data) = (name.as_bytes(), text.as_bytes());
        let (crc, size, offset) = (crc32(data), data.len() as u32, out.len() as u32);
        // Version 2.0, flag bit 11 (UTF-8 names), stored.
        let common = |v: &mut Vec<u8>| {
            for n in [20u16, 0x0800, 0, time, date] {
                v.extend_from_slice(&n.to_le_bytes());
            }
            for n in [crc, size, size] {
                v.extend_from_slice(&n.to_le_bytes());
            }
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
        };
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        common(&mut out);
        out.extend_from_slice(name);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        common(&mut central);
        // Comment length, disk, internal and external attributes, then where the entry starts.
        for n in [0u16, 0, 0] {
            central.extend_from_slice(&n.to_le_bytes());
        }
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let (start, len) = (out.len() as u32, central.len() as u32);
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    for n in [0u16, 0, parts.len() as u16, parts.len() as u16] {
        out.extend_from_slice(&n.to_le_bytes());
    }
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// The zip format's CRC-32 (IEEE, reflected).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// MS-DOS time and date of a Unix time (UTC; zip has no time zone).
fn dos_time(ts: i64) -> (u16, u16) {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let time = (((secs / 3600) << 11) | ((secs % 3600 / 60) << 5) | ((secs % 60) / 2)) as u16;
    let date = (((year - 1980).clamp(0, 127) << 9) | (month << 5) | day) as u16;
    (time, date)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checksum_is_the_zip_one() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn dos_dates_count_from_1980() {
        // 2026-12-08 13:45:30 UTC.
        let (time, date) = dos_time(1_796_737_530);
        assert_eq!((date >> 9, (date >> 5) & 15, date & 31), (46, 12, 8));
        assert_eq!((time >> 11, (time >> 5) & 63, (time & 31) * 2), (13, 45, 30));
    }

    #[test]
    fn an_archive_lists_every_part_where_it_is() {
        let parts = vec![("about.txt".to_owned(), "hello\n".to_owned()), ("logs/a.log".to_owned(), "x".repeat(1000))];
        let z = zip(&parts);
        let end = z.len() - 22;
        assert_eq!(&z[end..end + 4], &0x0605_4b50u32.to_le_bytes());
        assert_eq!(u16::from_le_bytes([z[end + 10], z[end + 11]]), 2);
        let start = u32::from_le_bytes(z[end + 16..end + 20].try_into().unwrap()) as usize;
        assert_eq!(&z[start..start + 4], &0x0201_4b50u32.to_le_bytes());
        // The first entry's data follows its 30-byte header and name.
        assert_eq!(&z[0..4], &0x0403_4b50u32.to_le_bytes());
        assert_eq!(&z[30..39], b"about.txt");
        assert_eq!(&z[39..45], b"hello\n");
        assert_eq!(u32::from_le_bytes(z[14..18].try_into().unwrap()), crc32(b"hello\n"));
    }

    #[test]
    fn a_long_log_keeps_its_last_whole_lines() {
        let text: String = (0..1000).map(|i| format!("line {i}\n")).collect();
        let t = tail(&text, 100);
        assert!(t.starts_with("[… earlier lines left out]\nline "));
        assert!(t.ends_with("line 999\n"));
        assert!(t.len() < 140);
        assert_eq!(tail("short\n", 100), "short\n");
    }

    #[test]
    fn logs_are_read_from_the_data_folder_and_nothing_else() {
        let dir = std::env::temp_dir().join(format!("rw-diag-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("rustwarden.log"), "a\n").unwrap();
        std::fs::write(dir.join("lists.log.old"), "b\n").unwrap();
        std::fs::write(dir.join("threats.txt"), "no\n").unwrap();
        let got: Vec<String> = logs(&dir).into_iter().map(|(n, _)| n).collect();
        assert_eq!(got, ["logs/lists.log.old", "logs/rustwarden.log"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
