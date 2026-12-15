//! Words and numbers as the window shows them.

use crate::model::{Model, ScanState};
use gtk::glib;

/// 11641 → "11,641".
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A short duration: "40 s", "21 min", "5 h", "3 days".
pub fn short(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs} s"),
        60..=5399 => format!("{} min", (secs + 30) / 60),
        5400..=129_599 => format!("{} h", (secs + 1800) / 3600),
        _ => format!("{} days", (secs + 43_200) / 86_400),
    }
}

/// A duration in words: "77 minutes", "2 hours", "1 day".
pub fn long(secs: u64) -> String {
    let (n, unit) = match secs {
        0..=59 => (secs, "second"),
        60..=5399 => ((secs + 30) / 60, "minute"),
        5400..=129_599 => ((secs + 1800) / 3600, "hour"),
        _ => ((secs + 43_200) / 86_400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

pub fn ago(secs: u64) -> String {
    if secs < 60 {
        "just now".into()
    } else {
        format!("{} ago", short(secs))
    }
}

/// Local wall-clock time `secs` ago, "21:40".
pub fn clock(secs_ago: u64) -> String {
    glib::DateTime::now_local()
        .and_then(|t| t.add_seconds(-(secs_ago as f64)))
        .and_then(|t| t.format("%H:%M"))
        .map(|s| s.to_string())
        .unwrap_or_else(|_| "--:--".into())
}

/// Milliseconds as "89 s" / "1.2 s" / "4 min".
pub fn took(ms: u64) -> String {
    match ms {
        0..10_000 => format!("{:.1} s", ms as f64 / 1000.0),
        10_000..600_000 => format!("{} s", (ms + 500) / 1000),
        _ => short(ms / 1000),
    }
}

pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn total_files(m: &Model) -> u64 {
    m.folders.iter().map(|f| f.files).sum()
}

pub fn net_summary(m: &Model) -> String {
    let mut parts = vec![plural(m.connections, "connection", "connections")];
    // Counted only when the setting is on; never placed on the globe.
    if let Some(n) = m.local_connections {
        parts.push(format!("{n} local"));
    }
    parts.push(plural(m.places.len(), "place", "places"));
    parts.join(" · ")
}

/// Files per tick on the disc's outer ring: about 20, rounded to a nice
/// number so the ring never has more than about 600 ticks.
pub fn files_per_tick(total: u64) -> u64 {
    let raw = (total as f64 / 600.0).max(20.0);
    let mag = 10f64.powf(raw.log10().floor());
    let nice = [1.0, 2.0, 5.0, 10.0]
        .iter()
        .map(|k| k * mag)
        .find(|v| *v >= raw)
        .unwrap_or(10.0 * mag);
    nice.max(20.0) as u64
}

/// Some folder's files are still being counted (in the background).
pub fn counting(m: &Model) -> bool {
    m.folders.iter().any(|f| !f.counted)
}

pub fn files_summary(m: &Model) -> String {
    let total = total_files(m);
    let tick = format!("1 tick ≈ {} files", thousands(files_per_tick(total)));
    let threats = super::disc::open_threats(m).len();
    let head = match &m.scan {
        ScanState::Running { fraction, current } => match fraction {
            Some(f) => format!("scanning {current} · {}%", (f * 100.0).round()),
            None => format!("scanning {current}"),
        },
        ScanState::Never => format!("{} files · not scanned yet", thousands(total)),
        _ if threats > 0 => format!(
            "{} · {} files",
            plural(threats, "threat", "threats"),
            thousands(total)
        ),
        _ => format!("{} files · clean", thousands(total)),
    };
    if counting(m) && !matches!(m.scan, ScanState::Running { .. }) {
        // Counts not known yet are not zero.
        let mut parts = Vec::new();
        if threats > 0 {
            parts.push(plural(threats, "threat", "threats"));
        }
        parts.push("counting files…".to_string());
        if matches!(m.scan, ScanState::Never) {
            parts.push("not scanned yet".into());
        }
        return parts.join(" · ");
    }
    format!("{head} · {tick}")
}

pub fn time_summary(m: &Model) -> String {
    let t = &m.timeline;
    let mut parts = Vec::new();
    if !t.recording {
        parts.push("History is off".to_string());
    }
    if let Some(i) = super::timeline::peak(&t.connections) {
        let ago = (t.connections.len() - 1 - i) as u64 * t.bucket_secs;
        parts.push(format!("busiest at {}", clock(ago)));
    }
    parts.push(plural(t.scans.len(), "scan", "scans"));
    let opened = m
        .open_ports
        .iter()
        .filter(|p| p.open_for_secs < 24 * 3600)
        .count();
    parts.push(format!("{} opened", plural(opened, "port", "ports")));
    parts.join(" · ")
}

/// "/home/me/Music" as "~/Music".
pub fn home_short(path: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    match path.strip_prefix(&home) {
        Some(rest) if !home.is_empty() && (rest.is_empty() || rest.starts_with('/')) => {
            format!("~{rest}")
        }
        _ => path.to_string(),
    }
}

/// What "Scan now" does, in one line, with the real folder names.
pub fn scan_tip(m: &Model) -> String {
    if matches!(m.scan, ScanState::Running { .. }) {
        return "Stops the scan. What was checked so far stays checked.".into();
    }
    let names: Vec<&str> = m
        .folders
        .iter()
        .filter(|f| !f.removed)
        .map(|f| f.label.trim_start_matches("~/"))
        .collect();
    let list = match names.len() {
        0 => "your folders".to_string(),
        1..=4 => {
            let (last, rest) = names.split_last().expect("not empty");
            if rest.is_empty() {
                last.to_string()
            } else {
                format!("{} and {last}", rest.join(", "))
            }
        }
        _ => format!("{}, …", names[..3].join(", ")),
    };
    let how_long = match m.scan {
        ScanState::Done { took_ms, .. } if took_ms > 0 => {
            let secs = took_ms.div_ceil(1000);
            if secs < 90 {
                format!(
                    " Takes about {}.",
                    plural(secs as usize, "second", "seconds")
                )
            } else {
                let min = (secs + 30) / 60;
                format!(
                    " Takes about {}.",
                    plural(min as usize, "minute", "minutes")
                )
            }
        }
        _ => String::new(),
    };
    format!("Checks {list} for malware.{how_long}")
}

/// What a well-known remote port is usually for, in plain words.
pub fn port_use(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "file transfer",
        22 => "remote login",
        25 | 465 | 587 => "sending mail",
        53 => "name lookup",
        80 => "web",
        110 | 995 => "fetching mail",
        123 => "clock",
        143 | 993 => "mail",
        443 => "secure web",
        853 => "secure name lookup",
        1194 => "VPN",
        3478 | 19302 => "calls",
        5222 | 5223 => "chat",
        6881..=6889 | 51413 => "torrents",
        8080 | 8443 => "web",
        22000 | 21027 | 22067 => "syncthing",
        51820 => "VPN",
        _ => return None,
    })
}

/// A remote port with its plain meaning: "443 · secure web".
pub fn port_words(port: u16) -> String {
    match port_use(port) {
        Some(u) => format!("{port} · {u}"),
        None => port.to_string(),
    }
}

/// A file size: "68 bytes", "471 KB", "1.2 MB".
pub fn bytes(n: u64) -> String {
    match n {
        0..1000 => plural(n as usize, "byte", "bytes"),
        1000..1_000_000 => format!("{} KB", (n + 500) / 1000),
        1_000_000..1_000_000_000 => format!("{:.1} MB", n as f64 / 1e6),
        _ => format!("{:.1} GB", n as f64 / 1e9),
    }
}

/// A value as a notice quotes it: whole when short, else its start and
/// end around "…", on one line.
pub fn quote(s: &str) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let n = one.chars().count();
    if n <= 48 {
        return one;
    }
    let head: String = one.chars().take(30).collect();
    let tail: String = one.chars().skip(n - 15).collect();
    format!("{head}…{tail}")
}

/// One line for the end of a scan: what it looked at and what it found.
pub fn scan_summary(m: &Model) -> String {
    let files = thousands(total_files(m));
    match super::disc::open_threats(m).len() {
        0 => format!("Scan finished: {files} files, nothing found."),
        n => format!(
            "Scan finished: {} found in {files} files.",
            plural(n, "threat", "threats")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_ports_and_sizes_read_in_plain_words() {
        assert_eq!(port_words(443), "443 · secure web");
        assert_eq!(port_words(51413), "51413 · torrents");
        assert_eq!(port_words(4711), "4711");
        assert_eq!(bytes(68), "68 bytes");
        assert_eq!(bytes(1), "1 byte");
        assert_eq!(bytes(482_304), "482 KB");
        assert_eq!(bytes(12_400_000), "12.4 MB");
    }

    #[test]
    fn a_long_value_is_quoted_by_its_ends() {
        assert_eq!(quote("203.0.113.9"), "203.0.113.9");
        let q = quote("/home/demo/Downloads/installers/a-very-long-name/invoice.pdf.exe");
        assert!(q.starts_with("/home/demo/Downloads/installer"), "{q}");
        assert!(q.ends_with("invoice.pdf.exe"), "{q}");
        assert_eq!(quote("two\nlines"), "two lines");
    }

    #[test]
    fn the_end_of_a_scan_says_what_it_found() {
        assert_eq!(
            scan_summary(&crate::model::demo()),
            "Scan finished: 11,641 files, nothing found."
        );
        assert_eq!(
            scan_summary(&super::super::demo::model("threats")),
            "Scan finished: 3 threats found in 11,641 files."
        );
    }

    #[test]
    fn numbers_read_naturally() {
        assert_eq!(thousands(11641), "11,641");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_000_000), "1,000,000");
        assert_eq!(short(21 * 60), "21 min");
        assert_eq!(long(77 * 60), "77 minutes");
        assert_eq!(long(3600 * 2), "2 hours");
        assert_eq!(took(89_100), "89 s");
        assert_eq!(files_per_tick(11_641), 20);
        assert_eq!(files_per_tick(100_000), 200);
    }

    #[test]
    fn demo_summaries_match_the_mockup() {
        let m = crate::model::demo();
        assert_eq!(net_summary(&m), "63 connections · 7 places");
        let mut l = m.clone();
        l.local_connections = Some(4);
        assert_eq!(net_summary(&l), "63 connections · 4 local · 7 places");
        l.timeline.recording = false;
        assert!(time_summary(&l).starts_with("History is off · "));
        assert_eq!(
            files_summary(&m),
            "11,641 files · clean · 1 tick ≈ 20 files"
        );
    }
}
