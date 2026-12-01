//! Offline IP-to-country lookup with a MaxMind database the user supplies (GeoLite2 or
//! GeoIP2, country or city edition). RustWarden does not bundle one: MaxMind's licence
//! terms for GeoLite2 require each user to accept them and download their own copy.

use super::net::{Locality, classify};
use crate::data::Country;
use maxminddb::{Reader, path};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

/// Where the database is looked for when the settings don't name one.
pub fn default_db_path() -> PathBuf {
    crate::settings::data_dir().join("GeoLite2-Country.mmdb")
}

/// Where the city-level database lives; used for the map when `Settings::geoip_city` is on.
pub fn city_db_path() -> PathBuf {
    crate::settings::data_dir().join("dbip-city-lite.mmdb")
}

/// Where the optional DB-IP "IP to ASN Lite" database lives; only destination rules by AS number use it.
pub fn asn_db_path() -> PathBuf {
    crate::settings::data_dir().join("dbip-asn-lite.mmdb")
}

/// A database RustWarden can download, as the download confirmation describes it.
pub struct DbInfo {
    pub name: &'static str,
    /// The DB-IP edition: "country", "city" or "asn".
    pub edition: &'static str,
    pub used_for: &'static str,
    /// Rough download size, which also weights the overall progress bar.
    pub mb: u32,
}

pub const DATABASES: [DbInfo; 3] = [
    DbInfo { name: "Country database", edition: "country", used_for: "flags and countries", mb: 5 },
    DbInfo { name: "City database", edition: "city", used_for: "the city map", mb: 120 },
    DbInfo { name: "ASN database", edition: "asn", used_for: "AS number rules", mb: 8 },
];

pub fn db_path(edition: &str) -> PathBuf {
    match edition {
        "city" => city_db_path(),
        "asn" => asn_db_path(),
        _ => default_db_path(),
    }
}

/// Every network the ASN database at `path` assigns to `asn`, as (address, prefix length).
pub fn asn_networks(path: &std::path::Path, asn: u32) -> Result<Vec<(IpAddr, u8)>, String> {
    let reader = Reader::open_readfile(path).map_err(|e| format!("can't read {}: {e}", path.display()))?;
    let all = reader.networks(Default::default()).map_err(|e| format!("can't read {}: {e}", path.display()))?;
    Ok(all
        .filter_map(Result::ok)
        .filter(|l| l.decode_path::<u32>(&path!["autonomous_system_number"]).ok().flatten() == Some(asn))
        .filter_map(|l| l.network().ok().map(|n| (n.network(), n.prefix())))
        .collect())
}

/// Downloads the free DB-IP "IP to Country Lite" or "IP to City Lite" (`edition` "country" or "city";
/// CC BY 4.0, no account needed) to `dest`. Tries this month's release, then the two before. Blocking: run it off the UI thread.
/// Uses the system's own downloader (PowerShell on Windows, `curl` on Linux) so the app needs no HTTP client of its own.
/// `progress` is kept at 0..=100 for a progress bar.
pub fn download_dbip(dest: &std::path::Path, edition: &str, progress: &std::sync::atomic::AtomicU32) -> Result<(), String> {
    // Downloaded beside the real file and only swapped in once `verify` passes, so a bad file never replaces a good one.
    let part = dest.with_extension("mmdb.part");
    // The downloader runs with the user's normal rights (see `proc`), so a link planted in this folder gains nothing; this process then checks the file.
    let r = fetch(&part, edition, progress).and_then(|()| verify(&part, edition));
    match r {
        Ok(()) => std::fs::rename(&part, dest).map_err(|e| format!("can't save {}: {e}", dest.display())),
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(e)
        }
    }
}

/// Checks that `path` is the DB-IP database `edition` ("country", "city" or "asn"): it must open as a MaxMind DB
/// whose type names that edition and that holds data. A wrong, truncated or HTML-error file fails here.
pub fn verify(path: &std::path::Path, edition: &str) -> Result<(), String> {
    let reader = Reader::open_readfile(path).map_err(|e| format!("the downloaded file is not a valid database ({e})"))?;
    let kind = reader.metadata().database_type.to_ascii_lowercase();
    if !kind.contains("dbip") || !kind.contains(edition) {
        return Err(format!("the downloaded file is a \"{}\" database, not the {edition} one", reader.metadata().database_type));
    }
    if reader.metadata().node_count == 0 {
        return Err("the downloaded database is empty".into());
    }
    Ok(())
}

/// This month and the two before it, as DB-IP names its releases ("2026-12").
#[cfg(any(not(windows), test))]
fn release_months(unix_secs: u64) -> [String; 3] {
    let (year, month, _) = crate::clock::civil_from_days((unix_secs / 86_400) as i64);
    let now = year * 12 + i64::from(month) - 1;
    [0, 1, 2].map(|back| format!("{}-{:02}", (now - back).div_euclid(12), (now - back).rem_euclid(12) + 1))
}

/// Downloads the newest release there is and unpacks it into `dest`.
#[cfg(not(windows))]
fn fetch(dest: &std::path::Path, edition: &str, progress: &std::sync::atomic::AtomicU32) -> Result<(), String> {
    use std::sync::atomic::Ordering::Relaxed;
    progress.store(0, Relaxed);
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("can't create {}: {e}", dir.display()))?;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut last = String::new();
    for month in release_months(now) {
        match fetch_release(&format!("https://download.db-ip.com/free/dbip-{edition}-lite-{month}.mmdb.gz"), dest, progress) {
            Ok(()) => {
                progress.store(100, Relaxed);
                return Ok(());
            }
            Err(e) => last = e,
        }
    }
    Err(format!("download failed: {last}"))
}

#[cfg(not(windows))]
fn curl(args: &[&str], url: &str) -> Result<crate::sys::proc::Child, String> {
    let mut cmd = crate::sys::tool("curl");
    cmd.args(["-q", "-sS", "-f", "--proto", "=https", "--connect-timeout", "30"]).args(args).arg(url);
    let pipes = crate::sys::proc::Pipes { stdin: false, stdout: true, stderr: true };
    crate::sys::etw::spawn_user(&cmd, pipes, false).map_err(|e| format!("can't start curl: {e}"))
}

#[cfg(not(windows))]
fn curl_error(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr).lines().find(|l| !l.trim().is_empty()).unwrap_or("curl failed").trim().to_owned()
}

/// One release: asks its size for the progress bar, then unpacks it as it arrives.
#[cfg(not(windows))]
fn fetch_release(url: &str, dest: &std::path::Path, progress: &std::sync::atomic::AtomicU32) -> Result<(), String> {
    use std::io::Read;
    let head = curl(&["-I", "--max-time", "60"], url)?.wait_with_output().map_err(|e| format!("can't run curl: {e}"))?;
    if !head.status.success() {
        return Err(curl_error(&head.stderr));
    }
    let size = String::from_utf8_lossy(&head.stdout).lines().filter_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse::<u64>().ok()).next_back().unwrap_or(0);
    // Gives up on a transfer that has stalled for a minute, however long a slow one takes.
    let mut child = curl(&["--speed-limit", "1", "--speed-time", "60"], url)?;
    let body = child.stdout.take().ok_or("curl has no output")?;
    let unpacked = std::fs::File::create(dest).and_then(|mut file| std::io::copy(&mut flate2::read::GzDecoder::new(Counted { inner: body, got: 0, size, progress }), &mut file));
    // A failed write leaves curl with nobody reading; it must not be left running.
    if unpacked.is_err() {
        let _ = child.kill();
    }
    let mut error = Vec::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_end(&mut error);
    }
    let status = child.wait().map_err(|e| format!("can't run curl: {e}"))?;
    // curl's own complaint says more than "unexpected end of file".
    if !status.success() && !error.is_empty() {
        return Err(curl_error(&error));
    }
    unpacked.map(|_| ()).map_err(|e| format!("can't unpack the database: {e}"))
}

/// Counts the bytes read, as a share of `size`, into the progress bar. It stops at 99: unpacking isn't finished yet.
#[cfg(not(windows))]
struct Counted<'a, R> {
    inner: R,
    got: u64,
    size: u64,
    progress: &'a std::sync::atomic::AtomicU32,
}

#[cfg(not(windows))]
impl<R: std::io::Read> std::io::Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.got += n as u64;
        if let Some(share) = (self.got * 99).checked_div(self.size) {
            self.progress.store(share.min(99) as u32, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(n)
    }
}

#[cfg(windows)]
fn fetch(dest: &std::path::Path, edition: &str, progress: &std::sync::atomic::AtomicU32) -> Result<(), String> {
    use std::io::BufRead;
    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$dest = $env:CC_GEO_DEST
New-Item -ItemType Directory -Force -Path (Split-Path $dest) | Out-Null
$gz = "$dest.gz"; $tmp = "$dest.tmp"
$last = $null
foreach ($back in 0, 1, 2) {
    $month = (Get-Date).AddMonths(-$back).ToString('yyyy-MM')
    try {
        $resp = [Net.HttpWebRequest]::Create("https://download.db-ip.com/free/dbip-${env:CC_GEO_EDITION}-lite-$month.mmdb.gz").GetResponse()
        $len = $resp.ContentLength; $s = $resp.GetResponseStream(); $f = [IO.File]::Create($gz)
        $buf = New-Object byte[] 262144; $got = 0; $shown = -1
        while (($n = $s.Read($buf, 0, $buf.Length)) -gt 0) {
            $f.Write($buf, 0, $n); $got += $n
            if ($len -gt 0) { $p = [int](90 * $got / $len); if ($p -ne $shown) { $shown = $p; "P $p" } }
        }
        $f.Close(); $s.Close(); $resp.Close()
        $in = [IO.File]::OpenRead($gz); $z = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
        $out = [IO.File]::Create($tmp); $z.CopyTo($out); $out.Close(); $z.Close(); $in.Close()
        Move-Item -Force $tmp $dest; Remove-Item -Force $gz
        "P 100"
        exit 0
    } catch { $last = $_.Exception.Message }
}
Write-Error $last
exit 1
"#;
    let mut cmd = crate::sys::tool("powershell");
    // The script travels in an environment variable: the command line of a program started with the user's rights is limited to 1024 characters.
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", "Invoke-Expression $env:CC_GEO_SCRIPT"]).env("CC_GEO_SCRIPT", SCRIPT).env("CC_GEO_DEST", dest).env("CC_GEO_EDITION", edition);
    progress.store(0, std::sync::atomic::Ordering::Relaxed);
    let mut child = crate::sys::etw::spawn_user(&cmd, crate::sys::proc::Pipes::OUT, false).map_err(|e| format!("can't start PowerShell: {e}"))?;
    if let Some(stdout) = child.stdout.take() {
        for line in std::io::BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(p) = line.strip_prefix("P ").and_then(|p| p.trim().parse().ok()) {
                progress.store(p, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    let out = child.wait_with_output().map_err(|e| format!("can't start PowerShell: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr);
        Err(format!("download failed: {}", msg.lines().find(|l| !l.trim().is_empty()).unwrap_or("unknown error").trim()))
    }
}

/// Background check: re-downloads each database already on disk once it is older than the update interval
/// (Settings > Countries & Network), if the setting is still on. A loaded database is only swapped on restart.
pub fn spawn_auto_update() {
    std::thread::spawn(|| {
        // Sleeps in one-second steps so exiting the app ends the thread (and starts no download).
        let nap = |secs: u64| {
            for _ in 0..secs {
                if QUIT.load(std::sync::atomic::Ordering::Relaxed) {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            !QUIT.load(std::sync::atomic::Ordering::Relaxed)
        };
        if !nap(60) {
            return;
        }
        loop {
            let s = crate::settings::Settings::load();
            let every = u64::from(s.geo_update_hours.max(1)) * 3600;
            if s.geo_auto_update {
                for (path, edition) in [(default_db_path(), "country"), (city_db_path(), "city")] {
                    let old = std::fs::metadata(&path).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|age| age.as_secs() >= every);
                    if old {
                        let _ = download_dbip(&path, edition, &Default::default());
                    }
                }
            }
            if !nap(every.min(6 * 3600)) {
                return;
            }
        }
    });
}

/// Set when the app exits, to stop the auto-update thread.
pub static QUIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    /// Private, link-local or multicast address.
    Local,
    Country([u8; 2]),
    /// A public address the database doesn't know, or no database.
    Unknown,
}

impl Place {
    pub fn country(self) -> Country {
        match self {
            Place::Local => Country::Local,
            Place::Country(code) => Country::from_a2(code),
            Place::Unknown => Country::Other,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Place::Local => "Local Network",
            Place::Country(code) => Country::from_a2(code).name(),
            Place::Unknown => "Unknown",
        }
    }

    /// "LOCAL", the alpha-2 code, or "" — how alerts store it.
    pub fn code(self) -> String {
        match self {
            Place::Local => "LOCAL".into(),
            Place::Country(code) => String::from_utf8_lossy(&code).into_owned(),
            Place::Unknown => String::new(),
        }
    }
}

/// The database at `path`, read into memory once and shared by every worker that opens it: the city edition is
/// about 125 MB, and five workers each holding their own copy was most of the app's memory. A file replaced on disk
/// (a new download) has a new size or time, so it is read afresh; the old copy goes when its last holder reopens.
fn shared_reader(path: &std::path::Path) -> Result<Arc<Reader<Vec<u8>>>, String> {
    type Open = Vec<(PathBuf, Option<(u64, std::time::SystemTime)>, Weak<Reader<Vec<u8>>>)>;
    static OPEN: Mutex<Open> = Mutex::new(Vec::new());
    let stamp = std::fs::metadata(path).ok().and_then(|m| Some((m.len(), m.modified().ok()?)));
    // Held while reading, so two workers starting together don't both load the file.
    let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
    open.retain(|(_, _, w)| w.strong_count() > 0);
    if let Some(r) = open.iter().filter(|(p, s, _)| p == path && *s == stamp && stamp.is_some()).find_map(|(_, _, w)| w.upgrade()) {
        return Ok(r);
    }
    let r = Arc::new(Reader::open_readfile(path).map_err(|e| e.to_string())?);
    open.push((path.to_owned(), stamp, Arc::downgrade(&r)));
    Ok(r)
}

pub struct Geo {
    reader: Option<Arc<Reader<Vec<u8>>>>,
    pub path: PathBuf,
    pub error: Option<String>,
}

impl Geo {
    pub fn open(configured: Option<&str>) -> Self {
        let path = configured.map(PathBuf::from).unwrap_or_else(default_db_path);
        match shared_reader(&path) {
            Ok(reader) => Self { reader: Some(reader), path, error: None },
            Err(e) => {
                let error = if path.exists() { Some(format!("can't read {}: {e}", path.display())) } else { None };
                Self { reader: None, path, error }
            }
        }
    }

    /// The open database is the downloaded city edition.
    pub fn city_db(&self) -> bool {
        self.reader.is_some() && self.path == city_db_path()
    }

    pub fn available(&self) -> bool {
        self.reader.is_some()
    }

    /// A database file showed up where there was none. A file that exists but can't be read is not retried here.
    pub fn appeared(&self) -> bool {
        self.reader.is_none() && self.error.is_none() && self.path.exists()
    }

    pub fn place(&self, ip: IpAddr) -> Place {
        match classify(ip) {
            Locality::Local | Locality::Loopback => return Place::Local,
            Locality::Wan => {}
        }
        let Some(reader) = &self.reader else { return Place::Unknown };
        let code = reader.lookup(ip).ok().and_then(|r| r.decode_path::<String>(&path!["country", "iso_code"]).ok().flatten()).and_then(|c| crate::countries::parse_a2(&c));
        code.map_or(Place::Unknown, Place::Country)
    }

    /// Every network the database places in `code`, as (address, prefix length). Walks the whole
    /// database (about 0.3 s), so callers keep the result.
    pub fn country_networks(&self, code: [u8; 2]) -> Vec<(IpAddr, u8)> {
        let Some(reader) = &self.reader else { return Vec::new() };
        let Ok(all) = reader.networks(Default::default()) else { return Vec::new() };
        let want = String::from_utf8_lossy(&code).into_owned();
        all.filter_map(Result::ok)
            .filter(|l| l.decode_path::<String>(&path!["country", "iso_code"]).ok().flatten().is_some_and(|c| c.eq_ignore_ascii_case(&want)))
            .filter_map(|l| l.network().ok().map(|n| (n.network(), n.prefix())))
            .collect()
    }

    /// City name from a city edition, for the map labels.
    pub fn city(&self, ip: IpAddr) -> Option<String> {
        self.reader.as_ref()?.lookup(ip).ok()?.decode_path::<String>(&path!["city", "names", "en"]).ok().flatten()
    }

    /// (lon, lat) for the map: the database's own coordinates when it has them (city editions),
    /// otherwise the country's centre from the built-in table.
    pub fn position(&self, ip: IpAddr, place: Place) -> Option<(f32, f32)> {
        if let Some(reader) = &self.reader
            && let Ok(r) = reader.lookup(ip)
        {
            let lat = r.decode_path::<f64>(&path!["location", "latitude"]).ok().flatten();
            let lon = r.decode_path::<f64>(&path!["location", "longitude"]).ok().flatten();
            if let (Some(lat), Some(lon)) = (lat, lon) {
                return Some((lon as f32, lat as f32));
            }
        }
        match place {
            Place::Country(code) => crate::countries::by_a2(code).map(|e| (e.lon, e.lat)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn releases_are_tried_newest_first_across_a_new_year() {
        // 2027-01-15.
        assert_eq!(super::release_months(1_800_000_000), ["2027-01", "2026-12", "2026-11"]);
    }

    #[test]
    #[ignore = "downloads from db-ip.com"]
    fn live_download() {
        let dir = std::env::temp_dir().join(format!("rw-geo-{}", std::process::id()));
        for edition in ["country", "asn", "city"] {
            let (dest, progress) = (dir.join(format!("{edition}.mmdb")), std::sync::atomic::AtomicU32::new(0));
            super::download_dbip(&dest, edition, &progress).unwrap();
            assert_eq!(progress.load(std::sync::atomic::Ordering::Relaxed), 100);
            println!("{edition}: {} bytes", std::fs::metadata(&dest).unwrap().len());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn verify_refuses_a_file_that_is_not_a_database() {
        let path = std::env::temp_dir().join("rustwarden-not-a-db.mmdb");
        std::fs::write(&path, "<html>rate limited</html>").unwrap();
        assert!(super::verify(&path, "country").is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn country_networks_cover_addresses_the_database_places_there() {
        // Needs the user's country database; passes without one.
        let g = Geo::open(None);
        if !g.available() {
            return;
        }
        let nets = g.country_networks(*b"DE");
        assert!(nets.len() > 1000);
        let mut set = crate::destrules::RangeSet::new();
        for (ip, prefix) in &nets {
            set.add_net(*ip, *prefix);
        }
        set.tidy();
        let (ip, _) = nets[0];
        assert_eq!(g.place(ip), Place::Country(*b"DE"));
        assert!(set.contains(ip));
    }

    use super::*;

    #[test]
    fn workers_opening_the_same_database_share_one_copy() {
        // Needs the user's country database; passes without one.
        let a = Geo::open(None);
        let b = Geo::open(None);
        let (Some(ra), Some(rb)) = (&a.reader, &b.reader) else { return };
        assert!(Arc::ptr_eq(ra, rb));
    }

    #[test]
    fn without_a_database_public_addresses_are_unknown_and_private_are_local() {
        let geo = Geo { reader: None, path: PathBuf::new(), error: None };
        assert_eq!(geo.place("192.168.1.1".parse().unwrap()), Place::Local);
        assert_eq!(geo.place("8.8.8.8".parse().unwrap()), Place::Unknown);
        assert_eq!(Place::Unknown.label(), "Unknown");
        assert_eq!(Place::Local.country(), Country::Local);
        assert_eq!(Place::Country(*b"DE").country(), Country::Germany);
        assert_eq!(Place::Country(*b"JP").code(), "JP");
    }

    #[test]
    fn missing_file_is_not_an_error_message() {
        let geo = Geo::open(Some(r"Z:\nope\missing.mmdb"));
        assert!(!geo.available());
        assert!(geo.error.is_none());
    }
}
