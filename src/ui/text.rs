//! Words and numbers as the window shows them.

use crate::model::{Model, ScanState};
use crate::scan::files;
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
    // Counted only when the setting is on; never placed on the map.
    if let Some(n) = m.local_connections {
        parts.push(format!("{n} local"));
    }
    parts.push(plural(m.places.len(), "place", "places"));
    parts.join(" · ")
}

/// Some folder's files are still being counted (in the background). A
/// folder outside the list is never counted: only what was scanned in it
/// is known.
pub fn counting(m: &Model) -> bool {
    m.folders.iter().any(|f| !f.counted && !f.outside)
}

/// `files_summary` a fact to a line, for the name beside the files sheet.
/// During a scan the folder stands on a line of its own, under how far the
/// scan is: a folder can have any name, and beside the sheet a long line
/// has the least room.
pub fn files_lines(m: &Model) -> Vec<String> {
    let folder = match &m.scan {
        ScanState::Running { .. } => m
            .scan_progress
            .folder
            .as_deref()
            .and_then(|path| m.folders.iter().find(|f| f.path == path))
            .map(|f| f.label.clone()),
        _ => None,
    };
    let summary = files_summary(m);
    let Some(folder) = folder else {
        return summary.split(" · ").map(String::from).collect();
    };
    // "scanning ~/Documents · 34%": the folder out of the first fact.
    let mut facts = summary.split(" · ");
    let head = facts.next().unwrap_or_default();
    let phase = head
        .strip_suffix(folder.as_str())
        .unwrap_or(head)
        .trim_end();
    let rest: Vec<&str> = facts.collect();
    let first = std::iter::once(phase)
        .chain(rest)
        .collect::<Vec<_>>()
        .join(" · ");
    vec![first, folder]
}

pub fn files_summary(m: &Model) -> String {
    let total = total_files(m);
    let threats = super::strata::open_threats(m).len();
    let head = match &m.scan {
        ScanState::Running { fraction, .. } => {
            // The folder by its name, never a long file path.
            let p = &m.scan_progress;
            let folder = p
                .folder
                .as_deref()
                .and_then(|path| m.folders.iter().find(|f| f.path == path))
                .map(|f| format!(" {}", f.label))
                .unwrap_or_default();
            match p.fraction().or(fraction.map(|f| f as f64)) {
                Some(f) => format!("{}{folder} · {}%", scan_phase(m), (f * 100.0).floor()),
                None => format!("{}{folder}", scan_phase(m)),
            }
        }
        ScanState::Never => format!("{} · not scanned yet", files(total)),
        // The last scan did not get to its end: nothing says these are clean.
        _ if threats == 0 && scan_failed(m) => {
            format!("{} · last scan failed", files(total))
        }
        _ if threats > 0 => format!(
            "{} · {}",
            plural(threats, "threat", "threats"),
            files(total)
        ),
        // Nor that those the scan left out are.
        _ if m.scan_warnings.left_out() > 0 => format!(
            "{} · {} not scanned",
            files(total),
            thousands(m.scan_warnings.left_out())
        ),
        _ => format!("{} · clean", files(total)),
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
    head
}

fn scan_failed(m: &Model) -> bool {
    m.verdict
        .checks
        .iter()
        .any(|c| c.kind == crate::status::Kind::ScanFailed)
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
    parts.push(match t.scans.len() {
        // Nothing to count yet is not a zero.
        0 => "no scans yet".into(),
        n => plural(n, "scan", "scans"),
    });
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
        .filter(|f| !f.outside)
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

/// A few words for the end of a scan: what it found, in how many files.
/// What it left out is not among them, and stands beside it
/// (`Warnings::short`).
pub fn scan_summary(m: &Model) -> String {
    let looked_at = m.scan_warnings.looked_at(total_files(m));
    if looked_at == 0 && m.scan_warnings.left_out() > 0 {
        return "No file could be scanned".into();
    }
    let files = files(looked_at);
    match super::strata::open_threats(m).len() {
        0 => format!("Nothing found in {files}"),
        n => format!("{} found in {files}", plural(n, "threat", "threats")),
    }
}

/// What stands beside it: what the scan left out, and the scan's own page
/// (only when the timeline has it: not while no history is kept).
pub fn scan_more(m: &Model) -> super::inspector::More {
    let ended = match m.scan {
        ScanState::Done { age_secs, .. } => Some(age_secs),
        _ => None,
    };
    let page = (m.timeline.scans.last())
        .filter(|s| ended.is_some_and(|e| s.ago_secs.abs_diff(e) <= 2))
        .map(|s| super::Target::Scan(super::timeline::scan_time(m.now, s)));
    super::inspector::More {
        // No check in front of a scan that did not look at every file.
        good: super::strata::open_threats(m).is_empty()
            && total_files(m) > 0
            && m.scan_warnings.left_out() == 0,
        beside: m.scan_warnings.short(),
        page,
    }
}

/// What a scan of chosen folders says the moment it is asked for:
/// "Scanning ~/Downloads…". A scan of the folder list says nothing: the
/// scan button shows it.
pub fn scanning(action: &crate::model::Action) -> Option<String> {
    let (paths, full) = action.scan_request()?;
    let (first, more) = paths.split_first()?;
    let mut what = home_short(first);
    if !more.is_empty() {
        what = format!("{what} and {} more", more.len());
    }
    Some(if full {
        format!("Scanning every file in {what} again…")
    } else {
        format!("Scanning {what}…")
    })
}

/// How long a scan still needs, roughly: "about 2 min left".
pub fn time_left(secs: u64) -> String {
    match secs {
        0..=44 => "less than a minute left".into(),
        45..=5399 => format!("about {} min left", (secs + 30) / 60),
        _ => {
            let min = (secs + 30) / 60;
            match min % 60 {
                0 => format!("about {} h left", min / 60),
                r => format!("about {} h {r} min left", min / 60),
            }
        }
    }
}

/// The step a running scan is in, in a word.
pub fn scan_phase(m: &Model) -> &'static str {
    use crate::model::ScanPhase;
    match m.scan_progress.phase {
        ScanPhase::Counting => "counting files",
        ScanPhase::Finishing => "finishing",
        ScanPhase::Scanning | ScanPhase::Unknown => "scanning",
    }
}

/// Where a running scan is: "~/Documents › projects/report.pdf". Empty
/// when no scan runs; shortened in the middle by the label showing it.
pub fn scan_where(m: &Model) -> String {
    if !matches!(m.scan, ScanState::Running { .. }) {
        return String::new();
    }
    let p = &m.scan_progress;
    let folder = p.folder.as_deref().map(|path| {
        let label = m
            .folders
            .iter()
            .find(|f| f.path == path)
            .map_or(path, |f| f.label.as_str());
        (path, label)
    });
    match (folder, p.file.as_deref()) {
        (Some((path, label)), Some(file)) => match file.strip_prefix(path) {
            Some(rest) => format!("{label} › {}", rest.trim_start_matches('/')),
            None => file.to_string(),
        },
        (Some((_, label)), None) => label.to_string(),
        (None, Some(file)) => file.to_string(),
        (None, None) => match &m.scan {
            // Older scanners report what they do in words.
            ScanState::Running { current, .. } if !current.is_empty() => current.clone(),
            _ => scan_phase(m).to_string(),
        },
    }
}

/// The scanner as the window names it: never the program's own name.
pub fn scanner_name(program: &str) -> &str {
    match program {
        "clamd" => "ClamAV, the fast scanner",
        "clamscan" => "ClamAV, the slower scanner",
        _ => "ClamAV",
    }
}

/// Files a running scan left out so far because there is nothing to
/// scan in them or they are too large: "3 skipped". Empty when none.
pub fn scan_skipped(m: &Model) -> String {
    match (&m.scan, m.scan_progress.skipped) {
        (ScanState::Running { .. }, Some(n)) if n > 0 => format!("{} skipped", thousands(n)),
        _ => String::new(),
    }
}

/// The Scan button while a scan runs: "Stop · 34%".
pub fn scan_button(m: &Model) -> String {
    match (&m.scan, m.scan_progress.fraction()) {
        (ScanState::Running { .. }, Some(f)) => {
            format!("Stop · {}%", (f * 100.0).floor().min(99.0))
        }
        (
            ScanState::Running {
                fraction: Some(f), ..
            },
            None,
        ) => {
            format!("Stop · {}%", (*f as f64 * 100.0).floor().min(99.0))
        }
        (ScanState::Running { .. }, None) => "Stop".into(),
        _ => "Scan now".into(),
    }
}

/// `name` stands in `text` as a word of its own: not inside a longer word
/// or number. Both in lower case.
pub fn has_word(text: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let edge = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
    text.match_indices(name).any(|(i, _)| {
        edge(text[..i].chars().next_back()) && edge(text[i + name.len()..].chars().next())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_of_a_chosen_folder_says_so_at_once() {
        use crate::model::Action;
        let one = vec!["/srv/films".to_string()];
        assert_eq!(
            scanning(&Action::Scan(one.clone())).as_deref(),
            Some("Scanning /srv/films…")
        );
        assert_eq!(
            scanning(&Action::ScanEverything(one)).as_deref(),
            Some("Scanning every file in /srv/films again…")
        );
        let two = vec!["/srv/films".to_string(), "/srv/music".to_string()];
        assert_eq!(
            scanning(&Action::Scan(two)).as_deref(),
            Some("Scanning /srv/films and 1 more…")
        );
        // The folder list: the scan button shows it.
        assert_eq!(scanning(&Action::Scan(Vec::new())), None);
        assert_eq!(scanning(&Action::StopScan), None);
    }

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
    fn a_folder_outside_the_list_is_not_waited_for() {
        // A file in ~/Music was scanned from the file manager and flagged:
        // its folder is shown, and nothing will ever count it.
        let mut m = crate::model::demo();
        assert!(!counting(&m));
        let before = files_summary(&m);
        m.folders.push(crate::model::Folder {
            label: "~/Music".into(),
            path: "/home/demo/Music".into(),
            files: 0,
            counted: false,
            default: false,
            outside: true,
            threats: Vec::new(),
            children: Vec::new(),
        });
        assert!(!counting(&m));
        assert_eq!(files_summary(&m), before);
        // A folder of the list that has no count yet is.
        m.folders[0].counted = false;
        assert!(counting(&m));
        assert!(files_summary(&m).contains("counting files…"));
    }

    #[test]
    fn the_end_of_a_scan_says_what_it_left_out_in_a_few_words() {
        let mut m = crate::model::demo();
        m.scan_warnings = crate::scan::Warnings {
            unchanged: 8_210,
            too_large: 38,
            unreadable: vec!["/usr/bin/cupsd".into()],
            unreadable_count: 1,
            ..Default::default()
        };
        // Only what was looked at counts as fine, and there is no check.
        assert_eq!(scan_summary(&m), "Nothing found in 11,602 files");
        assert!(!scan_more(&m).good);
        assert_eq!(files_lines(&m), ["11,641 files", "39 not scanned"]);
        let short = m.scan_warnings.short();
        let words: Vec<&str> = short.iter().map(|(w, _)| w.as_str()).collect();
        assert_eq!(words, ["8,210 unchanged", "38 too large", "1 unreadable"]);
        // The whole story of each is a hover away.
        assert!(short[0].1.contains("so not scanned again"));
        assert!(short[2].1.contains("/usr/bin/cupsd"));
        assert!(crate::scan::Warnings::default().short().is_empty());
        m.scan_warnings.too_large = 11_640;
        assert_eq!(scan_summary(&m), "No file could be scanned");
        // Unchanged files are no reason to doubt it.
        m.scan_warnings = crate::scan::Warnings {
            unchanged: 8_210,
            ..Default::default()
        };
        assert_eq!(scan_summary(&m), "Nothing found in 11,641 files");
        assert!(scan_more(&m).good);
    }

    #[test]
    fn a_running_scan_says_how_far_where_and_how_long_still() {
        assert_eq!(time_left(20), "less than a minute left");
        assert_eq!(time_left(118), "about 2 min left");
        assert_eq!(time_left(4_200), "about 70 min left");
        assert_eq!(time_left(7_200), "about 2 h left");
        assert_eq!(time_left(9_000), "about 2 h 30 min left");
        let m = super::super::demo::model("scan");
        assert_eq!(scan_button(&m), "Stop · 34%");
        assert_eq!(
            scan_where(&m),
            "~/Documents › projects/atlas/reports/2024-q3-final-draft (copy).pdf"
        );
        assert_eq!(files_summary(&m), "scanning ~/Documents · 34%");
        assert_eq!(files_lines(&m), ["scanning · 34%", "~/Documents"]);
        // Idle: the button scans, and there is nowhere to name.
        let m = crate::model::demo();
        assert_eq!(scan_button(&m), "Scan now");
        assert_eq!(scan_where(&m), "");
    }

    #[test]
    fn files_left_out_show_quietly_only_while_a_scan_runs_and_only_when_there_are_some() {
        let mut m = super::super::demo::model("scan");
        m.scan_progress.skipped = Some(0);
        assert_eq!(scan_skipped(&m), "");
        m.scan_progress.skipped = Some(1_204);
        assert_eq!(scan_skipped(&m), "1,204 skipped");
        let mut idle = crate::model::demo();
        idle.scan_progress.skipped = Some(5);
        assert_eq!(scan_skipped(&idle), "");
    }

    #[test]
    fn the_scanner_is_named_in_plain_words() {
        assert_eq!(scanner_name("clamd"), "ClamAV, the fast scanner");
        assert_eq!(scanner_name("clamscan"), "ClamAV, the slower scanner");
        assert_eq!(scanner_name("anything"), "ClamAV");
    }

    #[test]
    fn before_the_first_scan_nothing_reads_as_zero() {
        let m = super::super::demo::model("first");
        assert!(
            time_summary(&m).contains("no scans yet"),
            "{}",
            time_summary(&m)
        );
        assert!(!time_summary(&m).contains("0 scans"));
        assert!(files_summary(&m).contains("not scanned yet"));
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
            "Nothing found in 11,641 files"
        );
        assert_eq!(
            scan_summary(&super::super::demo::model("threats")),
            "3 threats found in 11,641 files"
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
    }

    #[test]
    fn demo_summaries_match_the_mockup() {
        let mut m = crate::model::demo();
        assert_eq!(net_summary(&m), "63 connections · 7 places");
        let mut l = m.clone();
        l.local_connections = Some(4);
        assert_eq!(net_summary(&l), "63 connections · 4 local · 7 places");
        l.timeline.recording = false;
        assert!(time_summary(&l).starts_with("History is off · "));
        assert_eq!(files_summary(&m), "11,641 files · clean");
        assert_eq!(files_lines(&m), ["11,641 files", "clean"]);
        // A scan that failed looked at nothing: never "clean".
        let mut failed = m.verdict.checks[0].clone();
        failed.kind = crate::status::Kind::ScanFailed;
        m.verdict.checks.push(failed);
        assert_eq!(files_summary(&m), "11,641 files · last scan failed");
    }
}
