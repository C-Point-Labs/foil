//! Where connections go, looked up offline.
//!
//! Remote addresses are placed with a local copy of DB-IP's free "IP to City
//! Lite" database (CC BY 4.0), which `bin/install` downloads on request. No
//! lookup ever leaves the machine: no DNS, no web service. Without the
//! database every connection folds into one "Unknown location" place.
//! Where this machine is (`home`) comes from the system time zone.

use crate::model::{GeoPoint, Place};
use crate::net::Snapshot;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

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

pub struct GeoDb {
    reader: maxminddb::Reader<maxminddb::Mmap>,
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
    pub fn open(path: &Path) -> Option<GeoDb> {
        // SAFETY: the file is only ever replaced by rename (bin/install), never
        // rewritten in place, so the mapped bytes cannot change under us.
        let reader = unsafe { maxminddb::Reader::open_mmap(path) }.ok()?;
        Some(GeoDb { reader })
    }

    /// "DBIP-City-Lite 2026-12" style description, for `--self-check`.
    pub fn describe(&self) -> String {
        let m = self.reader.metadata();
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

impl Locate for GeoDb {
    fn locate(&self, ip: IpAddr) -> Option<Located> {
        let city: maxminddb::geoip2::City = self.reader.lookup(ip).ok()?.decode().ok()??;
        let country = city.country.iso_code;
        let name = city.city.names.english;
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
    struct Acc {
        at: Option<GeoPoint>,
        addresses: HashMap<String, usize>,
        programs: HashMap<String, usize>,
        n: usize,
    }
    let mut cache: HashMap<IpAddr, Option<Located>> = HashMap::new();
    let mut by_label: HashMap<String, Acc> = HashMap::new();
    for s in snap.established().filter(|s| is_public(s.remote)) {
        let found = cache
            .entry(s.remote)
            .or_insert_with(|| db.and_then(|d| d.locate(s.remote)))
            .clone();
        let (label, at) = match found {
            Some(l) => (l.label, l.at),
            None => (UNKNOWN.to_string(), None),
        };
        let acc = by_label.entry(label).or_insert_with(|| Acc {
            at,
            addresses: HashMap::new(),
            programs: HashMap::new(),
            n: 0,
        });
        acc.at = acc.at.or(at);
        acc.n += 1;
        *acc.addresses.entry(fmt_ip(s.remote)).or_default() += 1;
        *acc.programs
            .entry(s.process.clone().unwrap_or_else(|| "system".into()))
            .or_default() += 1;
    }
    let ranked = |m: HashMap<String, usize>| {
        let mut v: Vec<(String, usize)> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    };
    let mut out: Vec<Place> = by_label
        .into_iter()
        .map(|(label, a)| {
            let (programs, program_connections) = ranked(a.programs)
                .into_iter()
                .map(|(k, n)| (k, n.min(u32::MAX as usize) as u32))
                .unzip();
            Place {
                label,
                at: a.at,
                addresses: ranked(a.addresses).into_iter().map(|(k, _)| k).collect(),
                programs,
                program_connections,
                connections: a.n,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.connections
            .cmp(&a.connections)
            .then_with(|| a.label.cmp(&b.label))
    });
    out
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
    let split = s[1..].find(['+', '-'])? + 1;
    let part = |p: &str, deg: usize| -> Option<f32> {
        let sign = if p.starts_with('-') { -1.0 } else { 1.0 };
        let d = &p[1..];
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
        let Some(db) = GeoDb::open(&db_path()) else {
            eprintln!("no GeoIP database installed; skipped");
            return;
        };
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

    #[test]
    fn home_from_zone_table() {
        let tab = "# comment\nNL,BE,LU\t+5054+00420\tEurope/Brussels\n\
                   US\t+404251-0740023\tAmerica/New_York\tEastern (most areas)\n";
        let b = zone_point(tab, "Europe/Brussels").unwrap();
        assert!((b.lat - 50.9).abs() < 0.01 && (b.lon - 4.333).abs() < 0.01);
        let ny = zone_point(tab, "America/New_York").unwrap();
        assert!((ny.lat - 40.714).abs() < 0.01 && (ny.lon + 74.006).abs() < 0.01);
        assert_eq!(zone_point(tab, "Etc/UTC"), None);
    }
}
