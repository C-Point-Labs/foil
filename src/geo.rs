//! Where connections go, looked up offline.
//!
//! Remote addresses are placed with a local copy of DB-IP's free "IP to City
//! Lite" database (CC BY 4.0), which `download` fetches on request (from the
//! window, `foil --geoip` or `bin/install --geoip`). No lookup ever leaves
//! the machine: no DNS, no web service. Without the database every
//! connection folds into one "Unknown location" place. A new database is
//! picked up without a restart. Where this machine is (`home`) comes from
//! the system time zone.

use crate::model::{GeoPoint, Peer, Place};
use crate::net::Snapshot;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const UNKNOWN: &str = "Unknown location";

/// What the database knows about one address.
#[derive(Debug, Clone, PartialEq)]
pub struct Located {
    /// "Frankfurt am Main, DE", or just the country when the city is unknown.
    pub label: String,
    pub at: Option<GeoPoint>,
}

pub trait Locate {
    fn locate(&self, ip: IpAddr) -> Option<Located>;
}

type Reader = maxminddb::Reader<maxminddb::Mmap>;

/// The database file, followed: when it is replaced (by `download`) or
/// appears, the next lookup after a few seconds uses the new one.
pub struct GeoDb {
    path: PathBuf,
    loaded: Mutex<Loaded>,
}

struct Loaded {
    reader: Option<Arc<Reader>>,
    /// Inode and modification time of the file `reader` came from.
    stamp: Option<(u64, i64, i64)>,
    checked: Instant,
}

/// How often the file is looked at again.
const RECHECK: Duration = Duration::from_secs(5);

fn stamp(path: &Path) -> Option<(u64, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.ino(), m.mtime(), m.mtime_nsec()))
}

fn open_reader(path: &Path) -> Option<Arc<Reader>> {
    // SAFETY: the file is only ever replaced by rename (`download`,
    // bin/install), never rewritten in place, so mapped bytes cannot change
    // under us; an old mapping keeps the old file alive.
    unsafe { maxminddb::Reader::open_mmap(path) }
        .ok()
        .map(Arc::new)
}

/// Whether the city database is there, for the window to offer it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbState {
    Missing,
    /// There is a file, but it is not a database Foil can read.
    Unreadable,
    /// Built `age_days` ago; DB-IP publishes a new one every month.
    Installed {
        age_days: u64,
    },
}

/// The state of the database at `db_path()`.
pub fn db_state() -> DbState {
    state_at(&db_path())
}

pub fn state_at(path: &Path) -> DbState {
    if std::fs::symlink_metadata(path).is_err() {
        return DbState::Missing;
    }
    match open_reader(path) {
        None => DbState::Unreadable,
        Some(r) => DbState::Installed {
            age_days: age_of(r.metadata().build_epoch).as_secs() / 86_400,
        },
    }
}

/// How long ago a database was built.
fn age_of(build_epoch: u64) -> Duration {
    let built = std::time::UNIX_EPOCH + Duration::from_secs(build_epoch);
    std::time::SystemTime::now()
        .duration_since(built)
        .unwrap_or_default()
}

/// `$XDG_DATA_HOME/foil/dbip-city-lite.mmdb`, or `FOIL_GEOIP`.
pub fn db_path() -> PathBuf {
    if let Some(p) = std::env::var_os("FOIL_GEOIP") {
        return PathBuf::from(p);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or(home.join(".local/share"))
        .join("foil/dbip-city-lite.mmdb")
}

impl GeoDb {
    /// Follow the database at `path`, whether or not it is there yet.
    pub fn at(path: PathBuf) -> GeoDb {
        GeoDb {
            loaded: Mutex::new(Loaded {
                reader: open_reader(&path),
                stamp: stamp(&path),
                checked: Instant::now(),
            }),
            path,
        }
    }

    /// Open the file again now (after a download, say). True when a
    /// database is loaded afterwards.
    pub fn reload(&self) -> bool {
        let mut l = self.loaded.lock().unwrap_or_else(|e| e.into_inner());
        l.stamp = stamp(&self.path);
        l.reader = open_reader(&self.path);
        l.checked = Instant::now();
        l.reader.is_some()
    }

    /// The reader, opened again when the file changed (checked at most
    /// every `RECHECK`).
    fn reader(&self) -> Option<Arc<Reader>> {
        let mut l = self.loaded.lock().unwrap_or_else(|e| e.into_inner());
        if l.checked.elapsed() >= RECHECK {
            l.checked = Instant::now();
            let now = stamp(&self.path);
            if now != l.stamp {
                l.stamp = now;
                l.reader = open_reader(&self.path);
            }
        }
        l.reader.clone()
    }

    pub fn is_loaded(&self) -> bool {
        self.reader().is_some()
    }

    /// Whether the database is there and how old, from the one this
    /// follows (no second opening of the file).
    pub fn state(&self) -> DbState {
        match self.reader() {
            Some(r) => DbState::Installed {
                age_days: age_of(r.metadata().build_epoch).as_secs() / 86_400,
            },
            None if std::fs::symlink_metadata(&self.path).is_ok() => DbState::Unreadable,
            None => DbState::Missing,
        }
    }

    /// "DBIP-City-Lite 2026-12" style description, for `--self-check`.
    pub fn describe(&self) -> String {
        let Some(reader) = self.reader() else {
            return "not installed".into();
        };
        let m = reader.metadata();
        let built = std::time::UNIX_EPOCH + std::time::Duration::from_secs(m.build_epoch);
        let age = std::time::SystemTime::now()
            .duration_since(built)
            .unwrap_or_default();
        format!(
            "{} (built {})",
            m.database_type,
            crate::status::human_age(age)
        )
    }
}

/// The city of a name from the database, which adds the district to many:
/// "Toronto (Old Toronto)" and "Toronto" are one place on the map.
fn whole_city(name: &str) -> &str {
    // The one city that is another without what is in its brackets.
    if name == "Frankfurt (Oder)" {
        return name;
    }
    match name.split_once(" (") {
        Some((city, _)) if !city.trim().is_empty() => city.trim(),
        _ => name,
    }
}

impl Locate for GeoDb {
    fn locate(&self, ip: IpAddr) -> Option<Located> {
        let reader = self.reader()?;
        let city: maxminddb::geoip2::City = reader.lookup(ip).ok()?.decode().ok()??;
        let country = city.country.iso_code;
        let name = city.city.names.english.map(whole_city);
        let label = match (name, country) {
            (Some(n), Some(c)) => format!("{n}, {c}"),
            (Some(n), None) => n.to_string(),
            (None, Some(c)) => city.country.names.english.unwrap_or(c).to_string(),
            (None, None) => return None,
        };
        let at = match (city.location.latitude, city.location.longitude) {
            (Some(lat), Some(lon)) => Some(GeoPoint {
                lat: lat as f32,
                lon: lon as f32,
            }),
            _ => None,
        };
        Some(Located { label, at })
    }
}

/// Addresses on the public internet. Private, loopback, link-local,
/// carrier-grade NAT, multicast and documentation ranges are never looked up
/// and never shown as places.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 198 && (o[1] & 0xFE) == 18) // 198.18.0.0/15 benchmarking
        || o[0] >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xFE00) == 0xFC00 // fc00::/7 unique local
        || (s[0] & 0xFFC0) == 0xFE80 // fe80::/10 link-local
        || (s[0] == 0x2001 && s[1] == 0x0DB8)) // documentation
        && (s[0] & 0xE000) == 0x2000 // only global unicast is public
}

/// Show an address without its port, IPv4-mapped IPv6 as plain IPv4.
pub fn fmt_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        v4 => v4.to_string(),
    }
}

/// Fold established connections to public addresses into places, busiest first.
pub fn places(snap: &Snapshot, db: Option<&dyn Locate>) -> Vec<Place> {
    let mut cache: HashMap<IpAddr, Option<Located>> = HashMap::new();
    let mut by_label: HashMap<String, (Option<GeoPoint>, Vec<Peer>)> = HashMap::new();
    for s in snap.established().filter(|s| is_public(s.remote)) {
        let found = cache
            .entry(s.remote)
            .or_insert_with(|| db.and_then(|d| d.locate(s.remote)))
            .clone();
        let (label, at) = match found {
            Some(l) => (l.label, l.at),
            None => (UNKNOWN.to_string(), None),
        };
        let acc = by_label.entry(label).or_insert_with(|| (at, Vec::new()));
        acc.0 = acc.0.or(at);
        acc.1.push(Peer {
            address: fmt_ip(s.remote),
            port: s.remote_port,
            proto: match s.proto {
                crate::net::Proto::Tcp => "tcp",
                crate::net::Proto::Udp => "udp",
            },
            program: s.process.clone().unwrap_or_else(|| "system".into()),
            pid: s.pid,
            // The data layer adds these (`live`): they need /proc and a clock.
            exe: None,
            seen_secs: 0,
        });
    }
    let mut out: Vec<Place> = by_label
        .into_iter()
        .map(|(label, (at, peers))| crate::model::place_of(&label, at, peers))
        .collect();
    out.sort_by(|a, b| {
        b.connections
            .cmp(&a.connections)
            .then_with(|| a.label.cmp(&b.label))
    });
    out
}

// ---------------------------------------------------------------- download

/// DB-IP's page that names the current monthly file and its SHA-1.
pub const DOWNLOAD_PAGE: &str = "https://db-ip.com/db/download/ip-to-city-lite";
/// Where the files themselves are; any other link on the page is ignored.
const FILE_PREFIX: &str = "https://download.db-ip.com/free/";

/// How far a download is: compressed bytes received of `total` (when the
/// server says).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadProgress {
    pub received: u64,
    pub total: Option<u64>,
}

impl DownloadProgress {
    pub fn fraction(&self) -> Option<f32> {
        self.total
            .filter(|t| *t > 0)
            .map(|t| (self.received as f32 / t as f32).min(1.0))
    }
}

/// Download the current DB-IP city database to `db_path()`: https only,
/// into a temporary file beside it, checked against the SHA-1 that DB-IP
/// publishes, then put in place by rename (a running Foil keeps reading the
/// old one until it notices). Reports progress through `progress`; stops
/// with the error "Stopped" when `cancel` is set. Nothing is left behind
/// when it fails. Errors are sentences for the window. Blocks: call from a
/// worker thread.
pub fn download(
    progress: &dyn Fn(DownloadProgress),
    cancel: &AtomicBool,
) -> Result<PathBuf, String> {
    let dest = db_path();
    download_to(DOWNLOAD_PAGE, FILE_PREFIX, &dest, &LIMITS, progress, cancel)?;
    Ok(dest)
}

/// Only https, except a loopback stub in tests.
fn allowed(url: &str) -> bool {
    url.starts_with("https://") || (cfg!(test) && url.starts_with("http://127.0.0.1:"))
}

/// The `.mmdb.gz` link under `prefix` and the SHA-1 of the unpacked file
/// from DB-IP's download page. The page lists more files than this one (a
/// CSV, in whichever order): every link is looked at, and the checksum is
/// the last one named before the link, as each file's card has it.
pub fn parse_download_page(page: &str, prefix: &str) -> Option<(String, String)> {
    let stem = format!("{prefix}dbip-city-lite-");
    let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    let mut from = 0;
    while let Some(i) = page[from..].find(&stem) {
        let start = from + i;
        from = start + stem.len();
        // dbip-city-lite-YYYY-MM.mmdb.gz
        let Some(name) = page.get(start + prefix.len()..start + prefix.len() + 30) else {
            continue;
        };
        let b = name.as_bytes();
        let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
        if !(digits(15..19) && b[19] == b'-' && digits(20..22) && &name[22..] == ".mmdb.gz") {
            continue;
        }
        let before = &page[..start];
        let Some(named) = before.rfind("SHA1SUM") else {
            continue;
        };
        // The first run of exactly forty hex digits after that name.
        let bytes = before.as_bytes();
        let mut k = named;
        while k < bytes.len() {
            if hex(bytes[k]) {
                let end = (k..bytes.len())
                    .find(|&j| !hex(bytes[j]))
                    .unwrap_or(bytes.len());
                if end - k == 40 {
                    return Some((format!("{prefix}{name}"), before[k..end].to_string()));
                }
                k = end;
            } else {
                k += 1;
            }
        }
    }
    None
}

/// The year and month `secs` after 1970 falls in (UTC).
fn year_month(secs: u64) -> (i64, u32) {
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month as u32)
}

/// Where DB-IP keeps this month's file and last month's, by the name it has
/// given them for years: for when its page cannot be read.
fn monthly_files(prefix: &str, now: u64) -> [String; 2] {
    let (y, m) = year_month(now);
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    [
        format!("{prefix}dbip-city-lite-{y:04}-{m:02}.mmdb.gz"),
        format!("{prefix}dbip-city-lite-{py:04}-{pm:02}.mmdb.gz"),
    ]
}

/// A city database Foil can read: what a download with no published
/// checksum to hold it against is checked by.
fn readable_database(path: &Path) -> bool {
    maxminddb::Reader::open_readfile(path).is_ok_and(|r| {
        r.metadata()
            .database_type
            .to_ascii_lowercase()
            .contains("city")
    })
}

/// Counts what is read and stops when cancelled.
struct Counting<'a, R> {
    inner: R,
    received: u64,
    total: Option<u64>,
    reported: u64,
    progress: &'a dyn Fn(DownloadProgress),
    cancel: &'a AtomicBool,
    /// When it has taken too long.
    until: Instant,
}

impl<R: std::io::Read> std::io::Read for Counting<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.until {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        if self.cancel.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("Stopped"));
        }
        let n = self.inner.read(buf)?;
        self.received += n as u64;
        if n == 0 || self.received - self.reported >= 256 * 1024 {
            self.reported = self.received;
            (self.progress)(DownloadProgress {
                received: self.received,
                total: self.total,
            });
        }
        Ok(n)
    }
}

/// Removes a file when dropped, unless disarmed.
struct Cleanup(Option<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// How much one download may take.
struct Limits {
    /// Bytes on disk, unpacked.
    size: u64,
    time: Duration,
}

/// The database is about 125 MB: far more than that is not one, and an hour
/// is enough on a slow line.
const LIMITS: Limits = Limits {
    size: 1024 * 1024 * 1024,
    time: Duration::from_secs(3600),
};

fn download_to(
    page_url: &str,
    prefix: &str,
    dest: &Path,
    limits: &Limits,
    progress: &dyn Fn(DownloadProgress),
    cancel: &AtomicBool,
) -> Result<(), String> {
    let until = Instant::now() + limits.time;
    use std::io::Read;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::AtomicU64;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let unreachable =
        |e: ureq::Error| format!("Could not download the map database from db-ip.com: {e}");
    if !allowed(page_url) {
        return Err("Foil only downloads over https.".into());
    }
    let agent = ureq::AgentBuilder::new()
        .https_only(!cfg!(test))
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(60))
        .user_agent(concat!("foil/", env!("CARGO_PKG_VERSION")))
        .build();
    // DB-IP's page names the file and its checksum. When the page cannot
    // be read (it changes now and then), the file is still where it has
    // always been: this month's, or last month's early in a month.
    let named = agent
        .get(page_url)
        .call()
        .ok()
        .and_then(|r| r.into_string().ok())
        .and_then(|page| parse_download_page(&page, prefix));
    let candidates: Vec<(String, Option<String>)> = match named {
        Some((url, sha1)) => vec![(url, Some(sha1))],
        None => monthly_files(prefix, crate::scan::now())
            .into_iter()
            .map(|u| (u, None))
            .collect(),
    };
    if candidates.iter().any(|(u, _)| !allowed(u)) {
        return Err("Foil only downloads over https.".into());
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("Stopped".into());
    }
    let dir = dest.parent().unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(
        ".geoip.{}.{}.part",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("Could not write in {}: {e}", dir.display()))?;
    let mut cleanup = Cleanup(Some(tmp.clone()));
    let mut found = None;
    let mut last = None;
    for (url, sha1) in candidates {
        match agent.get(&url).call() {
            Ok(r) => {
                found = Some((r, sha1));
                break;
            }
            // Not there (yet): the next one.
            Err(ureq::Error::Status(404, _)) => {
                last = Some("DB-IP has no city database where Foil looks for it. Try again later; Foil works without it.".to_string())
            }
            Err(e) => {
                last = Some(unreachable(e));
                break;
            }
        }
    }
    let Some((response, sha1)) = found else {
        return Err(last.unwrap_or_else(|| "Could not reach db-ip.com.".into()));
    };
    let total = response
        .header("Content-Length")
        .and_then(|v| v.parse().ok());
    progress(DownloadProgress { received: 0, total });
    let mut unpack = flate2::read::GzDecoder::new(Counting {
        inner: response.into_reader(),
        received: 0,
        total,
        reported: 0,
        progress,
        cancel,
        until,
    });
    // One byte past the limit tells a database that just fits from one that
    // does not.
    let copied = std::io::copy(&mut (&mut unpack).take(limits.size + 1), &mut file);
    match copied.and_then(|n| file.sync_all().map(|()| n)) {
        Ok(n) if n > limits.size => {
            return Err(
                "What DB-IP sent is far too large for a city database, so Foil stopped; nothing changed."
                    .into(),
            );
        }
        Ok(_) => {}
        Err(_) if cancel.load(Ordering::Relaxed) => return Err("Stopped".into()),
        Err(_) if Instant::now() >= until => {
            return Err(
                "The download took too long and was stopped; nothing changed. Try again on a faster connection."
                    .into(),
            );
        }
        Err(e) => return Err(format!("The download broke off: {e}")),
    }
    drop(file);
    // The unpacker stops at the end of the gzip stream, maybe before the
    // last progress report.
    progress(DownloadProgress {
        received: unpack.get_ref().received,
        total,
    });
    let sound = match &sha1 {
        Some(sha1) => sha1_file(&tmp).as_deref() == Some(sha1.as_str()),
        None => readable_database(&tmp),
    };
    if !sound {
        return Err(if sha1.is_some() {
            "The downloaded database does not match DB-IP's checksum; nothing changed.".into()
        } else {
            "What DB-IP sent is not a city database Foil can read; nothing changed.".into()
        });
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
        .and_then(|()| std::fs::rename(&tmp, dest))
        .map_err(|e| format!("Could not put the database in place: {e}"))?;
    cleanup.0 = None;
    Ok(())
}

/// SHA-1 via coreutils, as DB-IP publishes it.
fn sha1_file(path: &Path) -> Option<String> {
    let out = std::process::Command::new("sha1sum")
        .arg("--")
        .arg(path)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let hash = text.split_whitespace().next()?;
    (out.status.success() && hash.len() == 40).then(|| hash.to_string())
}

// ---------------------------------------------------------------- home

/// Where this machine is, from the system time zone's main city in
/// `zone1970.tab`. No network request. `None` when the zone is unknown or UTC.
pub fn home() -> Option<GeoPoint> {
    let zone = time_zone()?;
    [
        "/usr/share/zoneinfo/zone1970.tab",
        "/usr/share/zoneinfo/zone.tab",
    ]
    .iter()
    .find_map(|f| zone_point(&std::fs::read_to_string(f).ok()?, &zone))
}

fn time_zone() -> Option<String> {
    if let Ok(tz) = std::env::var("TZ") {
        let tz = tz.trim_start_matches(':');
        if !tz.is_empty() && !tz.starts_with('/') {
            return Some(tz.to_string());
        }
    }
    let link = std::fs::read_link("/etc/localtime").ok()?;
    let s = link.to_string_lossy();
    Some(s.split_once("zoneinfo/")?.1.to_string())
}

/// Find `zone` in a zone.tab-style table and parse its ISO 6709 coordinates.
pub fn zone_point(table: &str, zone: &str) -> Option<GeoPoint> {
    table.lines().filter(|l| !l.starts_with('#')).find_map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        (f.get(2) == Some(&zone)).then(|| parse_iso6709(f.get(1)?))?
    })
}

/// `+5222+00454` (±DDMM±DDDMM) or `+404251-0740023` (±DDMMSS±DDDMMSS).
fn parse_iso6709(s: &str) -> Option<GeoPoint> {
    let split = s.get(1..)?.find(['+', '-'])? + 1;
    let part = |p: &str, deg: usize| -> Option<f32> {
        let sign = if p.starts_with('-') { -1.0 } else { 1.0 };
        let d = p.get(1..)?;
        let num = |r: std::ops::Range<usize>| d.get(r)?.parse::<f32>().ok();
        let v = num(0..deg)?
            + num(deg..deg + 2)? / 60.0
            + num(deg + 2..deg + 4).unwrap_or(0.0) / 3600.0;
        Some(sign * v)
    };
    Some(GeoPoint {
        lat: part(&s[..split], 2)?,
        lon: part(&s[split..], 3)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Proto, Socket};

    fn conn(remote: &str, process: &str) -> Socket {
        Socket {
            proto: Proto::Tcp,
            local: "192.168.1.5".parse().unwrap(),
            local_port: 40000,
            remote: remote.parse().unwrap(),
            remote_port: 443,
            state: 0x01,
            uid: 1000,
            inode: 1,
            process: Some(process.into()),
            pid: Some(1),
            shielded: false,
            server: false,
        }
    }

    struct Fake;
    impl Locate for Fake {
        fn locate(&self, ip: IpAddr) -> Option<Located> {
            match ip.to_string().as_str() {
                "5.5.5.5" => None,
                s if s.starts_with("8.8.") => Some(Located {
                    label: "Mountain View, US".into(),
                    at: Some(GeoPoint {
                        lat: 37.4,
                        lon: -122.1,
                    }),
                }),
                _ => Some(Located {
                    label: "Frankfurt am Main, DE".into(),
                    at: Some(GeoPoint {
                        lat: 50.1,
                        lon: 8.7,
                    }),
                }),
            }
        }
    }

    fn snap() -> Snapshot {
        Snapshot {
            sockets: vec![
                conn("8.8.8.8", "firefox"),
                conn("8.8.4.4", "firefox"),
                conn("8.8.8.8", "node"),
                conn("1.1.1.1", "ssh"),
                conn("::ffff:9.9.9.9", "ssh"),
                conn("192.168.1.1", "firefox"),
                conn("127.0.0.1", "firefox"),
                conn("fe80::1", "firefox"),
                conn("100.100.1.1", "tailscaled"),
            ],
        }
    }

    #[test]
    fn private_addresses_are_never_places() {
        for ip in [
            "10.0.0.1",
            "172.16.4.4",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:192.168.1.1",
            "2001:db8::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "2a00:1450:4001::1", "::ffff:1.1.1.1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn folds_by_city_with_database() {
        let p = places(&snap(), Some(&Fake));
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].label, "Mountain View, US");
        assert_eq!(p[0].connections, 3);
        assert_eq!(p[0].addresses, ["8.8.8.8", "8.8.4.4"]);
        assert_eq!(p[0].programs, ["firefox", "node"]);
        assert_eq!(p[0].program_connections.len(), 2);
        assert_eq!(p[1].label, "Frankfurt am Main, DE");
        assert_eq!(
            p[1].addresses,
            ["1.1.1.1", "9.9.9.9"],
            "mapped v4 shown plainly"
        );
        assert!(p.iter().all(|p| p.at.is_some()));
    }

    #[test]
    fn a_district_is_not_a_place_of_its_own() {
        for (name, city) in [
            ("San Francisco (Financial District)", "San Francisco"),
            ("San Francisco (South Beach)", "San Francisco"),
            ("Toronto (Old Toronto)", "Toronto"),
            ("Toronto", "Toronto"),
            ("Frankfurt am Main (Innenstadt I)", "Frankfurt am Main"),
            ("Frankfurt (Oder)", "Frankfurt (Oder)"),
            ("(Unnamed)", "(Unnamed)"),
        ] {
            assert_eq!(whole_city(name), city);
        }
    }

    #[test]
    fn without_database_everything_is_unknown() {
        let p = places(&snap(), None);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].label, UNKNOWN);
        assert_eq!(p[0].at, None);
        assert_eq!(p[0].connections, 5, "only the public connections");
        let mut s = snap();
        s.sockets.push(conn("5.5.5.5", "x"));
        assert!(
            places(&s, Some(&Fake))
                .iter()
                .any(|p| p.label == UNKNOWN && p.at.is_none())
        );
    }

    #[test]
    fn real_database_when_installed() {
        let db = GeoDb::at(db_path());
        if !db.is_loaded() {
            eprintln!("no GeoIP database installed; skipped");
            return;
        }
        let l = db
            .locate("8.8.8.8".parse().unwrap())
            .expect("8.8.8.8 is placed");
        assert!(
            l.label.ends_with(", US") || l.label.contains("United States"),
            "{l:?}"
        );
        assert!(l.at.is_some());
        assert!(db.locate("192.168.1.1".parse().unwrap()).is_none());
    }

    /// A tiny web server on 127.0.0.1 that answers `routes` (path, body)
    /// for a few requests, then stops. Returns its base URL.
    fn stub(routes: Vec<(String, Vec<u8>)>) -> String {
        use std::io::{BufRead, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().take(8).flatten() {
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                loop {
                    let mut l = String::new();
                    if reader.read_line(&mut l).unwrap() == 0 || l == "\r\n" {
                        break;
                    }
                }
                let path = first.split(' ').nth(1).unwrap_or("").to_string();
                let mut out = stream;
                match routes.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => {
                        let _ = write!(
                            out,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = out.write_all(body);
                    }
                    None => {
                        let _ = out.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
            }
        });
        base
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    fn sha1_of(bytes: &[u8]) -> String {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), bytes).unwrap();
        sha1_file(tmp.path()).unwrap()
    }

    fn page(link: &str, sha1: &str) -> Vec<u8> {
        format!(
            "<dl><dd>CSV</dd><dt>SHA1SUM</dt><dd class=\"small\">{}</dd></dl>\n\
             <dl><dt>Format</dt>\n<dd>MMDB</dd>\n<dt>MD5SUM</dt><dd class=\"small\">0123</dd>\n\
             <dt>SHA1SUM</dt>\n\t<dd class=\"small\">{sha1}</dd></dl>\n\
             <a href='{link}'>Download</a>",
            "f".repeat(40)
        )
        .into_bytes()
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".part"))
            .collect()
    }

    #[test]
    fn reads_the_link_and_checksum_from_the_download_page() {
        let p = String::from_utf8(page(
            "https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz",
            "a7403d07372b8165fa2012ad9fb8ef6aea0b4a1e",
        ))
        .unwrap();
        assert_eq!(
            parse_download_page(&p, FILE_PREFIX),
            Some((
                "https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz".into(),
                "a7403d07372b8165fa2012ad9fb8ef6aea0b4a1e".into()
            )),
            "the MMDB checksum, not the CSV one"
        );
        assert_eq!(parse_download_page(&p, "https://evil.example/"), None);
        let odd = p.replace("2026-12.mmdb.gz", "latest.mmdb.gz");
        assert_eq!(parse_download_page(&odd, FILE_PREFIX), None);
        assert!(!allowed("http://db-ip.com/x") && allowed("https://db-ip.com/x"));
    }

    #[test]
    fn the_database_is_found_whatever_the_page_lists_first() {
        let p = "https://download.db-ip.com/free/";
        // As the page is since late 2026: the CSV's card before the MMDB's.
        let page = format!(
            "<dd>CSV</dd><dt>SHA1SUM</dt>\n<dd class=\"small\">{csv}</dd></dl>\n\
             <a href='{p}dbip-city-lite-2026-12.csv.gz' class='btn'>CSV</a>\n\
             <dd>MMDB</dd><dt>MD5SUM</dt><dd class=\"small\">183283800cfbcb2f374b8a511161c295</dd>\n\
             <dt>SHA1SUM</dt>\n<dd class=\"small\">{mmdb}</dd></dl>\n\
             <a href='{p}dbip-city-lite-2026-12.mmdb.gz' class='btn'>MMDB</a>",
            csv = "34c215775b442c5e292d0fcf30444ba6aa3b9046",
            mmdb = "a7403d07372b8165fa2012ad9fb8ef6aea0b4a1e",
        );
        assert_eq!(
            parse_download_page(&page, p),
            Some((
                format!("{p}dbip-city-lite-2026-12.mmdb.gz"),
                "a7403d07372b8165fa2012ad9fb8ef6aea0b4a1e".into()
            ))
        );
        // No MMDB link, or no checksum before it: nothing is made up.
        assert_eq!(
            parse_download_page(&page.replace(".mmdb.gz", ".zip.gz"), p),
            None
        );
        assert_eq!(
            parse_download_page(&page.replace("SHA1SUM", "SHA256"), p),
            None
        );
    }

    #[test]
    fn the_monthly_file_is_where_it_always_was() {
        let p = "https://download.db-ip.com/free/";
        // 23 December 2026, and 3 January 2027.
        assert_eq!(year_month(1_798_056_000), (2026, 12));
        assert_eq!(
            monthly_files(p, 1_798_056_000),
            [
                format!("{p}dbip-city-lite-2026-12.mmdb.gz"),
                format!("{p}dbip-city-lite-2026-11.mmdb.gz")
            ]
        );
        assert_eq!(
            monthly_files(p, 1_799_000_000)[1],
            format!("{p}dbip-city-lite-2026-12.mmdb.gz")
        );
        assert_eq!(year_month(0), (1970, 1));
        assert_eq!(year_month(951_782_400), (2000, 2));
        // Not a database: refused, whatever it is called.
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("x.mmdb");
        std::fs::write(&f, b"not a database").unwrap();
        assert!(!readable_database(&f));
    }

    #[test]
    fn downloads_checks_and_puts_the_database_in_place() {
        let db = b"pretend this is an mmdb".repeat(50_000);
        let gz = gzip(&db);
        let file = "/free/dbip-city-lite-2026-12.mmdb.gz";
        // The stub's address is only known once it runs; serve the page
        // from a second stub that links to the first.
        let files = stub(vec![(file.into(), gz.clone())]);
        let pages = stub(vec![(
            "/page".into(),
            page(&format!("{files}{file}"), &sha1_of(&db)),
        )]);
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("foil/dbip-city-lite.mmdb");
        let seen = Mutex::new(Vec::new());
        download_to(
            &format!("{pages}/page"),
            &format!("{files}/free/"),
            &dest,
            &LIMITS,
            &|p| seen.lock().unwrap().push(p),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), db);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let last = *seen.lock().unwrap().last().unwrap();
        assert_eq!(last.received, gz.len() as u64);
        assert_eq!(last.fraction(), Some(1.0));
        assert!(leftovers(dest.parent().unwrap()).is_empty());
    }

    #[test]
    fn a_wrong_checksum_or_a_cancel_changes_nothing() {
        let db = b"mmdb".repeat(1000);
        let file = "/free/dbip-city-lite-2026-11.mmdb.gz";
        let files = stub(vec![(file.into(), gzip(&db))]);
        let pages = stub(vec![(
            "/page".into(),
            page(&format!("{files}{file}"), &"0".repeat(40)),
        )]);
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dbip-city-lite.mmdb");
        std::fs::write(&dest, "the old one").unwrap();
        let err = download_to(
            &format!("{pages}/page"),
            &format!("{files}/free/"),
            &dest,
            &LIMITS,
            &|_| {},
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(err.contains("checksum"), "{err}");
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "the old one");
        assert!(leftovers(tmp.path()).is_empty());

        let err = download_to(
            &format!("{pages}/page"),
            &format!("{files}/free/"),
            &dest,
            &LIMITS,
            &|_| {},
            &AtomicBool::new(true),
        )
        .unwrap_err();
        assert_eq!(err, "Stopped");
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "the old one");
        assert!(leftovers(tmp.path()).is_empty());

        let gone = download_to(
            &format!("{pages}/nothing"),
            "x",
            &dest,
            &LIMITS,
            &|_| {},
            &AtomicBool::new(false),
        );
        // No page, and no file where the monthly one would be: a sentence,
        // and the old database stays.
        assert!(gone.is_err());
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "the old one");
        assert!(leftovers(tmp.path()).is_empty());
    }

    #[test]
    fn a_database_that_unpacks_too_large_or_takes_too_long_changes_nothing() {
        // A small file that unpacks to 20 MB of nothing.
        let db = vec![0; 20_000_000];
        let gz = gzip(&db);
        assert!(gz.len() < 100_000);
        let file = "/free/dbip-city-lite-2026-12.mmdb.gz";
        let files = stub(vec![(file.into(), gz)]);
        let pages = stub(vec![(
            "/page".into(),
            page(&format!("{files}{file}"), &sha1_of(&db)),
        )]);
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dbip-city-lite.mmdb");
        std::fs::write(&dest, "the old one").unwrap();
        let get = |size: u64, time: Duration| {
            download_to(
                &format!("{pages}/page"),
                &format!("{files}/free/"),
                &dest,
                &Limits { size, time },
                &|_| {},
                &AtomicBool::new(false),
            )
        };
        let old = || {
            assert_eq!(std::fs::read(&dest).unwrap(), b"the old one");
            assert!(leftovers(tmp.path()).is_empty());
        };
        let large = get(db.len() as u64 - 1, LIMITS.time).unwrap_err();
        assert!(large.contains("too large"), "{large}");
        old();
        let slow = get(LIMITS.size, Duration::ZERO).unwrap_err();
        assert!(slow.contains("took too long"), "{slow}");
        old();
        // Exactly as large as allowed is fine.
        get(db.len() as u64, LIMITS.time).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), db);
    }

    #[test]
    fn database_state_and_following_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("db.mmdb");
        assert_eq!(state_at(&p), DbState::Missing);
        let db = GeoDb::at(p.clone());
        assert!(!db.is_loaded());
        assert_eq!(db.state(), DbState::Missing);
        assert_eq!(db.locate("8.8.8.8".parse().unwrap()), None);
        std::fs::write(&p, "not a database").unwrap();
        assert_eq!(state_at(&p), DbState::Unreadable);
        assert!(!db.reload());
        assert_eq!(db.state(), DbState::Unreadable);
        // With a real database installed, following it picks it up.
        if let DbState::Installed { .. } = db_state() {
            std::fs::remove_file(&p).unwrap();
            std::os::unix::fs::symlink(db_path(), &p).unwrap();
            assert!(db.reload());
            assert!(db.locate("8.8.8.8".parse().unwrap()).is_some());
        }
    }

    #[test]
    fn home_from_zone_table() {
        let tab = "# comment\nNL,BE,LU\t+5054+00420\tEurope/Brussels\n\
                   US\t+404251-0740023\tAmerica/New_York\tEastern (most areas)\n";
        let b = zone_point(tab, "Europe/Brussels").unwrap();
        assert!((b.lat - 50.9).abs() < 0.01 && (b.lon - 4.333).abs() < 0.01);
        let ny = zone_point(tab, "America/New_York").unwrap();
        assert!((ny.lat - 40.714).abs() < 0.01 && (ny.lon + 74.006).abs() < 0.01);
        assert_eq!(zone_point(tab, "Etc/UTC"), None);
        // A damaged table: no place, and no crash.
        for bad in ["", "+", "+5054", "é", "é+00420", "+50é4+00420", "++", "+-"] {
            assert_eq!(parse_iso6709(bad), None, "{bad:?}");
            assert_eq!(zone_point(&format!("NL\t{bad}\tX/Y\n"), "X/Y"), None);
        }
    }
}
