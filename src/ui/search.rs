//! Search in the side panel: everything Foil shows by name, path, address
//! or port number, as rows that open the same pages the window opens.
//!
//! Pure: a model and the words typed in, rows out. The window only shows
//! them (`App::search_page`).

use super::Target;
use super::attention::file_name;
use super::glyph::Glyph;
use super::inspector::{Row, Tone, check_row};
use super::text::{home_short, plural, thousands};
use crate::firewall::Target as Block;
use crate::model::{Folder, Model};
use crate::status::Kind;

/// At most this many rows: a search narrows, it does not list everything.
pub const MAX: usize = 40;

/// How well a text matches: lower is better. `None`: not at all.
fn rank(hay: &str, q: &str) -> Option<u8> {
    let hay = hay.to_lowercase();
    if hay == q {
        Some(0)
    } else if hay.starts_with(q) {
        Some(1)
    } else if hay
        .match_indices(q)
        .any(|(i, _)| !hay[..i].ends_with(|c: char| c.is_alphanumeric()))
    {
        // At the start of a word or a path part: "down" in "~/Downloads".
        Some(2)
    } else if hay.contains(q) {
        Some(3)
    } else {
        None
    }
}

/// The best rank of any of the texts.
fn best<'a>(texts: impl IntoIterator<Item = &'a str>, q: &str) -> Option<u8> {
    texts.into_iter().filter_map(|t| rank(t, q)).min()
}

/// Every folder Foil scans, with the folders listed inside it.
fn all_folders(m: &Model) -> impl Iterator<Item = &Folder> {
    m.folders
        .iter()
        .filter(|f| !f.outside)
        .flat_map(|f| std::iter::once(f).chain(f.children.iter()))
}

/// Words a check is also found by, besides what its row says: "scanner"
/// finds the scanner's check whatever its state.
fn check_words(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Scanner | Kind::ScannerMissing | Kind::SlowScanner => {
            &["virus scanner", "scanner", "clamav", "antivirus"]
        }
        Kind::Signatures | Kind::NoSignatures | Kind::OldSignatures => {
            &["virus signatures", "signatures", "update"]
        }
        Kind::Scan | Kind::NoScan | Kind::ScanFailed | Kind::OldScan => &["scan", "last scan"],
        Kind::Firewall | Kind::FirewallOff | Kind::FirewallMissing | Kind::FirewallUnreadable => {
            &["firewall", "ufw"]
        }
        Kind::FirewallOther => &["firewall", "ufw", "firewalld", "nftables", "iptables"],
        Kind::MapMissing | Kind::MapUnreadable | Kind::MapOld => {
            &["map", "city database", "places"]
        }
        Kind::Watch | Kind::WatchStopped | Kind::WatchPaused | Kind::WatchOff => &[
            "background watch",
            "watch",
            "new files",
            "steam",
            "games",
            "real-time",
        ],
        Kind::SuspiciousPrograms => &[
            "programs",
            "processes",
            "running",
            "malware",
            "miner",
            "suspicious",
        ],
        Kind::Ports | Kind::OpenPorts | Kind::Threats => &[],
    }
}

/// What matches `query`, best first; within the same match, threats, then
/// checks (the scanner, the signatures, the firewall, the map), quarantine,
/// ports, places, addresses, folders and changes Foil made.
/// Case does not matter; an empty query finds nothing.
pub fn find(m: &Model, query: &str) -> Vec<Row> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<(u8, Row)> = Vec::new();
    let mut add = |r: Option<u8>, row: Row| {
        if let Some(r) = r {
            hits.push((r, row));
        }
    };
    // The running programs: the page, and each program by name or file,
    // as the last look found them.
    add(
        best(["running programs", "processes", "programs", "tasks"], &q),
        Row {
            glyph: "·",
            icon: None,
            tone: Tone::Muted,
            label: "Running programs".into(),
            sub: "see every program and check any".into(),
            target: Target::Programs,
            button: None,
        },
    );
    for p in &m.processes.programs {
        let file = p.path().map(file_name).unwrap_or_default();
        add(
            best([p.name.as_str(), file, p.path().unwrap_or_default()], &q),
            Row {
                glyph: if p.counts() { "■" } else { "·" },
                icon: None,
                tone: if p.counts() { Tone::Bad } else { Tone::Muted },
                label: format!("{} · {}", p.name, p.pid),
                sub: format!("running program · {}", p.user),
                target: Target::Process(p.key.clone()),
                button: None,
            },
        );
    }
    for f in all_folders(m) {
        for t in f.threats.iter().filter(|t| !t.quarantined) {
            add(
                best([file_name(&t.path), t.path.as_str(), &t.signature], &q),
                Row {
                    glyph: "■",
                    icon: None,
                    tone: Tone::Bad,
                    label: file_name(&t.path).to_string(),
                    sub: format!("threat · {} · in {}", t.signature, home_short(&f.path)),
                    target: Target::Folder(f.path.clone()),
                    button: None,
                },
            );
        }
    }
    // Threats and open ports are found by themselves, above and below.
    for c in m
        .verdict
        .checks
        .iter()
        .filter(|c| !matches!(c.kind, Kind::Threats | Kind::OpenPorts | Kind::Ports))
    {
        let row = check_row(m, c);
        let what = if c.kind.setup() { "set up" } else { "check" };
        add(
            best(
                [row.label.as_str(), &c.text]
                    .into_iter()
                    .chain(check_words(c.kind).iter().copied()),
                &q,
            ),
            Row {
                sub: if row.sub.is_empty() {
                    what.to_string()
                } else {
                    format!("{what} · {}", row.sub)
                },
                // Its page has the fix.
                button: None,
                ..row
            },
        );
    }
    for e in &m.quarantine {
        let mut texts = vec![e.name(), e.original.as_str(), &e.signature];
        if let Some(h) = &e.sha256 {
            texts.push(h);
        }
        add(
            best(texts, &q),
            Row {
                glyph: "·",
                icon: Some(Glyph::Threat),
                tone: Tone::Muted,
                label: e.name().to_string(),
                sub: if e.signature.is_empty() {
                    "in quarantine".into()
                } else {
                    format!("in quarantine · {}", e.signature)
                },
                target: Target::Quarantined(e.id.clone()),
                button: None,
            },
        );
    }
    for p in &m.open_ports {
        let port = p.port.to_string();
        let mut texts = vec![port.as_str(), &p.program, &p.bound];
        if let Some(exe) = &p.exe {
            texts.push(exe);
        }
        add(
            best(texts, &q),
            Row {
                glyph: if p.expected { "·" } else { "▲" },
                icon: p.expected.then_some(Glyph::Port),
                tone: if p.expected { Tone::Muted } else { Tone::Warn },
                label: format!("{} · {}", p.port, p.program),
                sub: format!("open port · {}", p.proto),
                target: Target::Port(p.key.clone()),
                button: None,
            },
        );
    }
    for p in &m.places {
        add(
            best(
                std::iter::once(p.label.as_str()).chain(p.programs.iter().map(String::as_str)),
                &q,
            ),
            Row {
                glyph: "·",
                icon: Some(Glyph::Place),
                tone: Tone::Muted,
                label: p.label.clone(),
                sub: format!(
                    "place · {} · {}",
                    plural(p.connections, "connection", "connections"),
                    p.programs.join(", ")
                ),
                target: Target::Place(p.label.clone()),
                button: None,
            },
        );
    }
    for p in &m.places {
        for a in &p.addresses {
            let programs: Vec<&str> = {
                let mut v: Vec<&str> = p
                    .peers
                    .iter()
                    .filter(|x| x.address == *a)
                    .map(|x| x.program.as_str())
                    .collect();
                v.dedup();
                v
            };
            add(
                rank(a, &q),
                Row {
                    glyph: "·",
                    icon: Some(Glyph::Place),
                    tone: Tone::Muted,
                    label: a.clone(),
                    sub: if programs.is_empty() {
                        format!("address in {}", p.label)
                    } else {
                        format!("address in {} · {}", p.label, programs.join(", "))
                    },
                    target: Target::Address(a.clone()),
                    button: None,
                },
            );
        }
    }
    for f in all_folders(m) {
        add(
            best([f.label.as_str(), &f.path], &q),
            Row {
                glyph: "·",
                icon: Some(Glyph::Folder),
                tone: Tone::Muted,
                label: home_short(&f.path),
                sub: if f.counted {
                    format!("folder · {} files", thousands(f.files))
                } else {
                    "folder".into()
                },
                target: Target::Folder(f.path.clone()),
                button: None,
            },
        );
    }
    for c in &m.protection.changes {
        let (words, target) = match c.target {
            Block::Address(ip) => {
                let ip = ip.to_string();
                (ip.clone(), Target::Address(ip))
            }
            Block::Port(n, p) => (
                format!("{n}/{}", p.name()),
                // The port's page while it is open; otherwise the
                // overview, which lists every change Foil made.
                m.open_ports
                    .iter()
                    .find(|o| o.port == n)
                    .map_or(Target::Port(String::new()), |o| Target::Port(o.key.clone())),
            ),
        };
        add(
            best([c.label.as_str(), &words], &q),
            Row {
                glyph: "·",
                icon: Some(Glyph::Flag),
                tone: Tone::Muted,
                label: c.label.clone(),
                sub: format!("changed by Foil · {}", c.detail),
                target,
                button: None,
            },
        );
    }
    // Stable: the same rank keeps the order above.
    hits.sort_by_key(|(r, _)| *r);
    hits.into_iter().take(MAX).map(|(_, r)| r).collect()
}

/// The line under the search field: what was found, or that nothing was.
pub fn summary(query: &str, found: usize) -> String {
    let q = query.trim();
    if q.is_empty() {
        "Type a name, a path, an address or a port number.".into()
    } else if found == 0 {
        format!("Nothing matches “{q}”.")
    } else if found >= MAX {
        format!("The first {MAX} matches for “{q}”. Type more to narrow it down.")
    } else {
        format!("{} for “{q}”.", plural(found, "match", "matches"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> Model {
        super::super::demo::model("threat")
    }

    fn labels(rows: &[Row]) -> Vec<&str> {
        rows.iter().map(|r| r.label.as_str()).collect()
    }

    #[test]
    fn nothing_typed_finds_nothing_and_says_what_can_be_typed() {
        assert!(find(&demo(), "").is_empty());
        assert!(find(&demo(), "   ").is_empty());
        assert_eq!(
            summary(" ", 0),
            "Type a name, a path, an address or a port number."
        );
    }

    #[test]
    fn a_port_number_finds_its_open_port_first() {
        let rows = find(&demo(), "5432");
        assert_eq!(rows[0].label, "5432 · postgres");
        assert_eq!(rows[0].target, Target::Port("tcp/5432/postgres".into()));
        assert_eq!(rows[0].sub, "open port · tcp");
    }

    #[test]
    fn case_does_not_matter_for_names_and_places() {
        let lower = find(&demo(), "london");
        let upper = find(&demo(), "LONDON");
        assert_eq!(lower, upper);
        assert_eq!(lower[0].label, "London, GB");
        assert_eq!(lower[0].target, Target::Place("London, GB".into()));
    }

    #[test]
    fn a_program_name_finds_the_ports_and_places_it_uses() {
        let rows = find(&demo(), "syncthing");
        assert!(
            rows.iter()
                .any(|r| r.target == Target::Port("tcp/8384/syncthing".into()))
        );
        assert!(
            rows.iter()
                .any(|r| matches!(&r.target, Target::Place(_)) && r.sub.contains("syncthing")),
            "{:?}",
            labels(&rows)
        );
    }

    #[test]
    fn a_path_finds_its_folder_and_the_threat_in_it() {
        let rows = find(&demo(), "/home/demo/downloads/installers");
        let l = labels(&rows);
        assert!(l.contains(&"invoice.pdf.exe"), "{l:?}");
        let t = rows.iter().find(|r| r.label == "invoice.pdf.exe").unwrap();
        assert_eq!(t.tone, Tone::Bad);
        assert!(t.sub.starts_with("threat · "), "{}", t.sub);
        assert!(matches!(&t.target, Target::Folder(p) if p.ends_with("installers")));
        let rows = find(&demo(), "downloads");
        assert!(
            rows.iter()
                .any(|r| r.target == Target::Folder("/home/demo/Downloads".into()))
        );
    }

    #[test]
    fn an_address_finds_its_own_page() {
        let m = demo();
        let a = m.places[0].addresses[0].clone();
        let rows = find(&m, &a);
        assert_eq!(rows[0].label, a);
        assert_eq!(rows[0].target, Target::Address(a.clone()));
        assert!(
            rows[0]
                .sub
                .starts_with(&format!("address in {}", m.places[0].label))
        );
    }

    #[test]
    fn files_in_quarantine_are_found_by_name_signature_and_hash() {
        let m = demo();
        let id = m.quarantine[0].id.clone();
        for q in ["old-invoice", "EICAR", "275a021b"] {
            let rows = find(&m, q);
            assert!(
                rows.iter()
                    .any(|r| r.target == Target::Quarantined(id.clone())),
                "{q}: {:?}",
                labels(&rows)
            );
        }
    }

    #[test]
    fn changes_foil_made_are_found_by_what_they_block() {
        let mut m = demo();
        m.protection.changes = vec![crate::protect::Changed {
            target: Block::address("203.0.113.7").unwrap(),
            label: "203.0.113.7".into(),
            detail: "Blocked until you remove it".into(),
        }];
        let rows = find(&m, "203.0.113");
        let c = rows
            .iter()
            .find(|r| r.sub.starts_with("changed by Foil"))
            .unwrap();
        assert_eq!(c.target, Target::Address("203.0.113.7".into()));
    }

    #[test]
    fn whole_names_come_before_parts_of_names() {
        assert_eq!(rank("ssh", "ssh"), Some(0));
        assert_eq!(rank("sshd", "ssh"), Some(1));
        assert_eq!(rank("~/Downloads", "down"), Some(2));
        assert_eq!(rank("Unknown", "know"), Some(3));
        assert_eq!(rank("node", "ssh"), None);
        // The program "ssh" itself, the place where it connects, then the
        // port of sshd.
        let rows = find(&demo(), "ssh");
        assert_eq!(labels(&rows), ["ssh · 51022", "Helsinki, FI", "22 · sshd"]);
    }

    #[test]
    fn the_checks_and_what_can_be_set_up_are_found_and_open_their_page() {
        let m = super::super::demo::model("signatures-old");
        for (q, kind) in [
            ("signatures", Kind::OldSignatures),
            ("firewall", Kind::Firewall),
            ("scanner", Kind::Scanner),
            ("clamav", Kind::Scanner),
        ] {
            let rows = find(&m, q);
            assert_eq!(
                rows[0].target,
                Target::Check(kind),
                "{q}: {:?}",
                labels(&rows)
            );
            assert!(super::super::inspector::detail(&m, &rows[0].target).is_some());
        }
        let m = super::super::demo::model("no-map");
        let rows = find(&m, "map");
        assert_eq!(rows[0].target, Target::Check(Kind::MapMissing));
        assert!(rows[0].sub.starts_with("set up · "), "{}", rows[0].sub);
        let m = super::super::demo::model("scanner-missing");
        let rows = find(&m, "scanner");
        assert_eq!(rows[0].target, Target::Check(Kind::ScannerMissing));
        assert_eq!(rows[0].tone, Tone::Bad);
        let m = super::super::demo::model("firewall-off");
        assert_eq!(
            find(&m, "firewall")[0].target,
            Target::Check(Kind::FirewallOff)
        );
    }

    #[test]
    fn no_match_says_so_in_a_sentence() {
        assert!(find(&demo(), "zzzz-nothing").is_empty());
        assert_eq!(summary("zzzz", 0), "Nothing matches “zzzz”.");
        assert_eq!(summary("a", 1), "1 match for “a”.");
        assert_eq!(summary("a", 3), "3 matches for “a”.");
        assert!(summary("a", MAX).starts_with("The first 40 matches"));
    }

    #[test]
    fn a_search_never_lists_more_than_the_cap() {
        assert!(find(&demo(), "e").len() <= MAX);
    }
}
