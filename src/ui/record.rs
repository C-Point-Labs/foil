//! Two pages that say in full what Foil does, and the two rows of the
//! overview that open them:
//!
//! - "What Foil did": every scan with what set it off and what it left
//!   out, and every file moved to quarantine or put back, newest first.
//! - "What Foil checks, and what it does not": how each check works, how
//!   far it reaches on this computer right now, and where it stops.
//!
//! Nothing here reads the computer: the pages are what the model says,
//! spelled out.

use super::Target;
use super::inspector::{Detail, Row, Said, Told, Tone};
use super::text::{ago, plural, scanner_name};
use crate::model::{Did, Model, ScanState};
use crate::scan::thousands;
use crate::status::Level;
use crate::watch::State;
use gtk::glib;

/// How many entries of its record Foil keeps.
const KEPT: usize = crate::activity::KEEP;

// ----------------------------------------------------------- what Foil did

/// The local day a moment is in, as a number that grows by one per day.
fn day_of(t: u64) -> Option<(i32, i32)> {
    let at = glib::DateTime::from_unix_local(t as i64).ok()?;
    Some((at.year(), at.day_of_year()))
}

/// The heading of a day in the record: "Today", "Yesterday", "Monday 14
/// December", and with the year when it is another one.
fn day_name(t: u64, now: u64) -> String {
    let local = |secs: u64| glib::DateTime::from_unix_local(secs as i64).ok();
    let (Some(at), Some(today)) = (local(t), local(now)) else {
        return String::new();
    };
    let same = |a: &glib::DateTime, b: &glib::DateTime| {
        a.year() == b.year() && a.day_of_year() == b.day_of_year()
    };
    if same(&at, &today) {
        return "Today".into();
    }
    if today
        .add_days(-1)
        .is_ok_and(|yesterday| same(&at, &yesterday))
    {
        return "Yesterday".into();
    }
    let format = if at.year() == today.year() {
        "%A %-d %B"
    } else {
        "%A %-d %B %Y"
    };
    at.format(format).map(|s| s.to_string()).unwrap_or_default()
}

/// The time of day of a moment, "14:05".
fn time_of(t: u64) -> String {
    glib::DateTime::from_unix_local(t as i64)
        .and_then(|at| at.format("%H:%M"))
        .map(|s| s.to_string())
        .unwrap_or_default()
}

fn said(d: &Did) -> Said {
    Said {
        head: time_of(d.time),
        tone: match d.level {
            Level::Bad => Tone::Bad,
            Level::Warn => Tone::Warn,
            Level::Ok => Tone::Muted,
        },
        text: d.text.clone(),
        sub: d.details.clone(),
    }
}

/// The sign before a line of the record and the colour it is drawn in, so
/// the kinds of thing that happened are told apart at a glance: a scan
/// that found nothing, a first connection, something you did, the watch.
/// Read from the sentence, which `activity` writes.
pub fn mark_of(text: &str, tone: Tone) -> (super::glyph::Glyph, &'static str) {
    use super::glyph::Glyph;
    match tone {
        Tone::Bad => return (Glyph::Threat, "bad"),
        Tone::Warn => return (Glyph::Threat, "warn"),
        Tone::Plain | Tone::Muted => {}
    }
    let has = |s: &str| text.contains(s);
    if has("connected to the internet") {
        (Glyph::Place, "net")
    } else if has("opened port") {
        (Glyph::Port, "net")
    } else if text.starts_with("The background watch") {
        (Glyph::Recentre, "quiet")
    } else if has(" back in ") && text.starts_with("You put") {
        (Glyph::Undo, "you")
    } else if has("to quarantine") {
        (Glyph::Flag, "you")
    } else if has("from quarantine for good") {
        (Glyph::Remove, "you")
    } else if text.starts_with("You stopped") {
        (Glyph::Removed, "you")
    } else if text.starts_with("Checked") || text.starts_with("Scanned") {
        (Glyph::Expected, "ok")
    } else {
        (Glyph::NotCounted, "quiet")
    }
}

/// The record, a day at a time, newest first. What happened more than once
/// in a day in the same words (the watch starting again) is one line, with
/// the other times in its details.
fn days(list: &[Did], now: u64) -> Vec<Told> {
    /// A day, what was said in it, and for each thing the other times.
    type Day = (Option<(i32, i32)>, Told, Vec<Vec<String>>);
    let mut out: Vec<Day> = Vec::new();
    for d in list {
        let day = day_of(d.time);
        if out.last().is_none_or(|(last, ..)| *last != day) {
            out.push((
                day,
                Told {
                    head: day_name(d.time, now),
                    items: Vec::new(),
                    dated: true,
                },
                Vec::new(),
            ));
        }
        let Some((_, told, again)) = out.last_mut() else {
            continue;
        };
        match told.items.iter().position(|s| s.text == d.text) {
            Some(i) => again[i].push(time_of(d.time)),
            None => {
                told.items.push(said(d));
                again.push(Vec::new());
            }
        }
    }
    out.into_iter()
        .map(|(_, mut told, again)| {
            for (s, at) in told.items.iter_mut().zip(again) {
                if !at.is_empty() {
                    s.sub.push(format!("Also at {}.", at.join(", ")));
                }
            }
            told
        })
        .collect()
}

/// One thing Foil did, as the timeline's mark opens it: when, the sentence,
/// and what the sentence leaves out.
pub fn did_page(m: &Model, at: u64) -> Option<Detail> {
    let d = m.activity.iter().find(|d| d.time == at)?;
    let s = said(d);
    Some(Detail {
        kind: "Foil's record".into(),
        tone: s.tone,
        title: format!("{} · {}", time_of(d.time), day_name(d.time, m.now)),
        text: d.text.clone(),
        note: (!d.details.is_empty()).then(|| d.details.join(" ")),
        actions: vec![super::inspector::Act {
            label: "The whole record".into(),
            key: "o",
            tone: Tone::Plain,
            cmd: super::inspector::Cmd::Show(Target::Activity),
        }],
        ..Default::default()
    })
}

pub fn activity_page(m: &Model) -> Detail {
    let n = m.activity.len();
    Detail {
        kind: "Foil's record".into(),
        tone: Tone::Muted,
        title: "What Foil did".into(),
        text: match (n, m.settings.keep_history) {
            (0, false) => "Foil keeps no record while History is off in Settings.".into(),
            (0, true) => {
                "Nothing yet. Every scan is listed here, with what set it off and what it left out."
                    .into()
            }
            _ => "Scans, first connections and what you moved. Newest first.".into(),
        },
        note: (n > 0).then(|| {
            format!("The latest {KEPT} are kept, on this computer only. Settings clears them.")
        }),
        told: days(&m.activity, m.now),
        ..Default::default()
    }
}

// ------------------------------------------------------- what Foil checks

fn item(head: &str, tone: Tone, text: impl Into<String>, sub: Vec<String>) -> Said {
    Said {
        head: head.into(),
        tone,
        text: text.into(),
        sub,
    }
}

fn folders(n: usize) -> String {
    plural(n, "folder", "folders")
}

/// The folders of the list, as "Scan now" counts them.
fn listed(m: &Model) -> usize {
    m.folders.iter().filter(|f| !f.outside).count()
}

fn files(m: &Model) -> Told {
    let watch = m.watch_state();
    let mut items = Vec::new();

    items.push(match (&m.scanner, m.signature_age_secs) {
        (None, _) => item(
            "The scanner",
            Tone::Bad,
            "No virus scanner is installed, so no file is checked. Foil can install ClamAV for you: Review, at the top of the window, leads to it.",
            vec![],
        ),
        (Some(s), age) => item(
            "The scanner",
            Tone::Muted,
            format!(
                "{}. A file is a threat when it matches one of ClamAV's signatures{}.",
                scanner_name(s),
                match age {
                    Some(a) => format!(", last updated {}", ago(a)),
                    None => ", which have not been downloaded yet".into(),
                }
            ),
            vec![
                "A file over the size you set under Files in the settings (at most 2 GB, which is all ClamAV can take), and one Foil cannot read, is not scanned. Every scan says how many it left out.".into(),
            ],
        ),
    });

    // Without a scanner none of what follows happens: the page says what
    // will, once there is one, and claims nothing for now.
    if m.scanner.is_none() {
        items.push(item(
            "Once there is a scanner",
            Tone::Muted,
            match watch {
                State::Running => format!(
                    "The background watch checks files about two seconds after they arrive in your folders, each game after Steam installs or updates it, and all {} once a day.",
                    folders(listed(m))
                ),
                State::Paused(_) => format!(
                    "The background watch is paused. Once you resume it, it checks files as they arrive in your folders, each game after Steam installs or updates it, and all {} once a day.",
                    folders(listed(m))
                ),
                State::Stopped => format!(
                    "All {} are scanned when you choose Scan now. Files are not checked as they arrive until the background watch runs again: Review, at the top of the window, leads to the row that starts it.",
                    folders(listed(m))
                ),
                State::Off => format!(
                    "All {} are scanned when you choose Scan now. Files are not checked as they arrive: the background watch is off. It is in Settings.",
                    folders(listed(m))
                ),
            },
            vec![],
        ));
        return Told {
            dated: false,
            head: "Files".into(),
            items,
        };
    }

    items.push(match (watch, &m.watch) {
        (State::Running, Some(info)) => item(
            "Files that arrive or change",
            Tone::Muted,
            "Checked about two seconds after they come to rest, also while this window is closed.",
            {
                let mut sub = vec![info.sentence()];
                sub.push(
                    "Not watched: folders a program marks as its cache, the inside of version control folders and node_modules, and Foil's own folders. The daily scan covers what is in your list."
                        .into(),
                );
                if m.settings.quarantine_new {
                    sub.push(
                        "A file flagged on arrival is moved to quarantine at once, as set in Settings. It can be put back from there."
                            .into(),
                    );
                } else {
                    sub.push(
                        "A file flagged on arrival stays where it is: Foil tells you, with a button that moves it to quarantine."
                            .into(),
                    );
                }
                sub
            },
        ),
        (State::Paused(since), _) => item(
            "Files that arrive or change",
            Tone::Muted,
            format!(
                "Not checked right now: you paused the background watch, {}. Foil remembers what comes in, the games Steam installs too, and checks it when you resume. Review, at the top of the window, leads to the row that does that.",
                crate::activity::when(since, m.now)
            ),
            vec![],
        ),
        (State::Stopped, _) | (State::Running, None) => item(
            "Files that arrive or change",
            Tone::Warn,
            "Not checked right now: the background watch is switched on but not running. Review, at the top of the window, leads to the row that starts it.",
            vec![],
        ),
        (State::Off, _) => item(
            "Files that arrive or change",
            Tone::Muted,
            "Not checked when they arrive: the background watch is off. They are checked by the next scan you start. The watch is in Settings.",
            vec![],
        ),
    });

    if let (State::Running, Some(info)) = (watch, &m.watch) {
        items.push(item(
            "Games from Steam",
            Tone::Muted,
            if info.libraries == 0 {
                "No Steam library was found. Once there is one, each game is checked after Steam installs or updates it.".to_string()
            } else {
                format!(
                    "Each of the {} in {} is checked after Steam installs or updates it.",
                    plural(info.games, "game", "games"),
                    if info.libraries == 1 {
                        "your Steam library".to_string()
                    } else {
                        format!("your {} Steam libraries", info.libraries)
                    }
                )
            },
            vec![
                "Games that were already there when Foil first looked are not checked one by one: add the library to your folders to have them scanned."
                    .into(),
            ],
        ));
    }

    let last = match &m.scan {
        ScanState::Done { age_secs, .. } => format!("The last one finished {}.", ago(*age_secs)),
        ScanState::Running { .. } => "One is running now.".into(),
        ScanState::Never => "There has not been one yet.".into(),
    };
    items.push(item(
        "The folders in your list",
        Tone::Muted,
        match watch {
            State::Running => format!(
                "All {} are scanned once a day, a few minutes after you log in at the earliest. On battery the scan waits for the charger, six days at most; the very first scan does not wait. {last}",
                folders(listed(m))
            ),
            _ => format!(
                "All {} are scanned when you choose Scan now. {last}",
                folders(listed(m))
            ),
        },
        vec![
            "A file found clean before and unchanged since is not scanned again; \"Scan everything again\" checks them all."
                .into(),
        ],
    ));

    if !m.menus.is_empty() {
        items.push(item(
            "Anything else",
            Tone::Muted,
            format!(
                "Right-click a file or folder in {} and choose Scan With Foil.",
                m.menus.join(" or ")
            ),
            vec![],
        ));
    }
    Told {
        dated: false,
        head: "Files".into(),
        items,
    }
}

fn network(m: &Model) -> Told {
    // Paused, it still reads the network.
    let running = matches!(m.watch_state(), State::Running | State::Paused(_));
    Told {
        dated: false,
        head: "Network".into(),
        items: vec![
            item(
                "Connections",
                Tone::Muted,
                "Foil reads from the system which program is connected to which address. It sees that they talk, not what is said.",
                vec![if running {
                    "Read every few seconds while this window is open, and once a minute while it is closed, so the 24 hours on the timeline have no gaps.".into()
                } else {
                    "Read every few seconds while this window is open. While it is closed nothing is read, so the timeline has gaps.".into()
                }],
            ),
            item(
                "Open ports",
                Tone::Muted,
                "A port other devices on your network can reach is listed until it is closed or you mark it as expected.",
                if running {
                    vec!["While this window is closed, a port that opens is told with a notification.".into()]
                } else {
                    vec![]
                },
            ),
            first_connections(m),
            item(
                "Firewall",
                Tone::Muted,
                "Foil reads whether the firewall is on and what it lets in. It changes it only when you choose to block an address or close a port, and the network sheet lists every change it made: lay it flat (1) and press i.",
                vec![],
            ),
        ],
    }
}

fn programs(_m: &Model) -> Told {
    Told {
        dated: false,
        head: "Running programs".into(),
        items: vec![item(
            "Signs of malware",
            Tone::Muted,
            "When you open Running programs, Foil lists every running program and looks for what malware on Linux does and desktop programs do not: running from a file that was deleted or from memory only, from a temporary folder, posing as a kernel thread or a system program, mining crypto currency, a shell controlled from another computer, libraries forced into it, a program file in the system folders that no package installed.",
            vec![
                "Every few seconds while Foil's window is on screen, and once a minute by the background watch, for the mark in the bar.".into(),
                "Of other users' programs (system services) it sees only the name and the command line. Foil decides from these signs alone; an agent you ask only explains.".into(),
            ],
        )],
    }
}

/// A program's first connection to the internet: what the watch does with
/// it under the settings as they are, and where that stops.
fn first_connections(m: &Model) -> Said {
    let head = "First connections";
    match m.watch_state() {
        State::Running | State::Paused(_) => {
            let s = &m.settings;
            let told = s.notifications && s.first_connections;
            item(
                head,
                Tone::Muted,
                match (s.keep_history, told) {
                    (true, true) => "A program connected to the internet that Foil never saw connect before is listed under What Foil did and told with a notification, once per program.",
                    (true, false) => "A program connected to the internet that Foil never saw connect before is listed under What Foil did, once per program. No notification: that is off in Settings.",
                    (false, true) => "A program connected to the internet that Foil has not seen connect since the background watch started is told with a notification. It is not listed: History is off in Settings.",
                    (false, false) => "Not listed and not told: History and the notification for it are off in Settings.",
                },
                vec![
                    "Foil looks once a minute and knows a program by its name. A connection that opens and closes in between is not seen, and two programs of one name count as one.".into(),
                    "Programs of the system and of other people on this computer count as one: Foil may not read their names.".into(),
                    "The programs connected when Foil first looked were noted without a word.".into(),
                ],
            )
        }
        State::Stopped => item(
            head,
            Tone::Muted,
            "Not noticed right now: the background watch is not running.",
            vec![],
        ),
        State::Off => item(
            head,
            Tone::Muted,
            "Not noticed: the background watch is off. It is in Settings.",
            vec![],
        ),
    }
}

fn limits() -> Told {
    let no = |text: &str| item("", Tone::Muted, text, vec![]);
    Told {
        dated: false,
        head: "What Foil does not do".into(),
        items: vec![
            no(
                "It does not stop a file from being opened before it is checked: a new file is checked moments after it arrives, not before.",
            ),
            no(
                "It finds what ClamAV's signatures know. A threat too new or too rare to have one is not found, so \"no threats\" means nothing known was found.",
            ),
            no("It does not look inside connections, and it blocks none by itself."),
            no(
                "It does not read the memory of running programs, and stops none by itself. A program hidden by a rootkit in the kernel is not seen at all.",
            ),
            no(
                "It does not check folders outside your list unless you ask, nor the files of other people on this computer.",
            ),
            no(
                "It deletes nothing by itself: quarantine keeps a file until you delete it or put it back.",
            ),
        ],
    }
}

fn kept() -> Told {
    Told {
        dated: false,
        head: "What leaves this computer, and what stays".into(),
        items: vec![
            item(
                "Sent",
                Tone::Muted,
                "Nothing about your files, programs or connections, unless you ask for a second opinion. Files are scanned here.",
                vec![
                    "A second opinion sends the details of what you ask about to the agent you chose, never file contents. An agent that opens in a terminal can read your files itself.".into(),
                ],
            ),
            item(
                "Downloaded",
                Tone::Muted,
                "The city database, virus signatures, software you let Foil install, and Foil itself.",
                vec![
                    "The city database for the map comes from db-ip.com: when Foil is installed or updated without one, unless you left it out, and when you ask.".into(),
                    "ClamAV's own updater gets new virus signatures from clamav.net by itself, once it is switched on. Setting up the scanner here does that.".into(),
                    "ClamAV and the ufw firewall come from your system's package servers, when you let Foil install them.".into(),
                    "Check for updates asks GitHub which Foil is the newest. An update gets its source there, and the Rust libraries it is built from at crates.io.".into(),
                    "With Anthropic's ant program and no Claude API key, Foil asks that program now and then whether you are signed in. What it sends for that is up to ant.".into(),
                ],
            ),
            item(
                "Kept",
                Tone::Muted,
                format!(
                    "The last scan's result, which files were clean when last checked, 24 hours of connection counts, the names of the programs Foil has seen connect to the internet, and the latest {KEPT} things Foil did."
                ),
                vec![
                    "All in your home folder. History in Settings stops or clears the record.".into(),
                ],
            ),
        ],
    }
}

pub fn coverage_page(m: &Model) -> Detail {
    Detail {
        kind: "How Foil works".into(),
        tone: Tone::Muted,
        title: "What Foil checks, and what it does not".into(),
        text: "Foil tells you and waits: nothing is deleted, blocked, stopped or sent anywhere unless you say so.".into(),
        told: vec![files(m), programs(m), network(m), limits(), kept()],
        ..Default::default()
    }
}

// ------------------------------------------------------ the overview's rows

/// The two rows at the end of the overview, under "Foil".
pub fn rows(m: &Model) -> Vec<Row> {
    let did = match m.activity.first() {
        Some(d) => format!(
            "{} · {}",
            crate::activity::when(d.time, m.now),
            d.text.trim_end_matches('.')
        ),
        None if m.settings.keep_history => "Nothing yet".into(),
        None => "History is off".into(),
    };
    let checks = match (m.watch_state(), &m.watch) {
        _ if m.scanner.is_none() => "No files: no virus scanner".into(),
        (State::Running, Some(info)) if info.folders > 0 => format!(
            "Watching {}",
            if info.folders == 1 {
                "1 folder".to_string()
            } else {
                format!("{} folders", thousands(info.folders as u64))
            }
        ),
        (State::Paused(since), _) => {
            format!("Paused since {}", crate::activity::when(since, m.now))
        }
        (State::Running, _) => "Background watch is running".into(),
        (State::Stopped, _) => "Background watch is not running".into(),
        (State::Off, _) => "Only while this window is open".into(),
    };
    let row = |label: &str, sub: String, tone: Tone, target: Target| Row {
        glyph: "·",
        icon: None,
        tone,
        label: label.into(),
        sub,
        target,
        button: None,
    };
    vec![
        row(
            "What Foil did",
            did,
            match m.activity.first().map(|d| d.level) {
                Some(Level::Bad) => Tone::Bad,
                Some(Level::Warn) => Tone::Warn,
                _ => Tone::Muted,
            },
            Target::Activity,
        ),
        row("What Foil checks", checks, Tone::Muted, Target::Coverage),
        programs_row(m),
    ]
}

/// The running programs, always on the overview: opens the page that lists
/// every one. Foil reads them while its window is on screen, so the row
/// says what the last look found.
fn programs_row(m: &Model) -> Row {
    let p = &m.processes;
    let counted = p.counted().count();
    let (sub, tone) = match counted {
        _ if p.time == 0 => ("See every program and check any".to_string(), Tone::Muted),
        0 if !p.preload_all.is_empty() => {
            ("A library is forced into every program".into(), Tone::Bad)
        }
        0 => (
            format!(
                "{} · none looked suspicious",
                plural(p.running, "program", "programs")
            ),
            Tone::Muted,
        ),
        n => (
            format!(
                "{n} looked suspicious · {}",
                crate::activity::when(p.time, m.now)
            ),
            Tone::Bad,
        ),
    };
    Row {
        glyph: "·",
        icon: None,
        tone,
        label: "Running programs".into(),
        sub,
        target: Target::Programs,
        button: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_of_line_has_its_sign() {
        use super::super::glyph::Glyph;
        let of = |t: &str| mark_of(t, Tone::Muted);
        assert_eq!(
            of("Scanned your folders: 12 files, no threats."),
            (Glyph::Expected, "ok")
        );
        assert_eq!(
            of("Checked a.pdf, new or changed in ~/Downloads: no threats."),
            (Glyph::Expected, "ok")
        );
        assert_eq!(
            of("brave connected to the internet, the first time Foil saw it do so."),
            (Glyph::Place, "net")
        );
        assert_eq!(
            of("node opened port 3000 to your network."),
            (Glyph::Port, "net")
        );
        assert_eq!(
            of("The background watch started, on 12 folders."),
            (Glyph::Recentre, "quiet")
        );
        assert_eq!(
            of("You moved t3 (moved by you) to quarantine."),
            (Glyph::Flag, "you")
        );
        assert_eq!(of("You put t3 back in ~/Downloads."), (Glyph::Undo, "you"));
        assert_eq!(
            of("You deleted t3 from quarantine for good."),
            (Glyph::Remove, "you")
        );
        // What went wrong is marked as that, whatever the words.
        assert_eq!(
            mark_of("Scanned x: 1 threat.", Tone::Bad),
            (Glyph::Threat, "bad")
        );
        assert_eq!(
            mark_of("A scan of your folders was stopped.", Tone::Warn),
            (Glyph::Threat, "warn")
        );
    }

    #[test]
    fn the_running_programs_always_have_a_row() {
        let mut m = model::demo();
        m.processes = Default::default();
        let r = programs_row(&m);
        assert_eq!(r.label, "Running programs");
        assert_eq!(r.sub, "See every program and check any");
        assert_eq!(r.target, Target::Programs);
        let m = crate::ui::demo::model("process");
        let r = programs_row(&m);
        assert!(r.sub.starts_with("1 looked suspicious"), "{}", r.sub);
        assert_eq!(r.tone, Tone::Bad);
        assert!(rows(&m).iter().any(|r| r.label == "Running programs"));
    }
    use crate::model;

    /// A local moment as seconds since 1970, whatever the time zone.
    fn at(day: i32, hour: i32, minute: i32) -> u64 {
        glib::DateTime::from_local(2026, 12, day, hour, minute, 0.0)
            .unwrap()
            .to_unix() as u64
    }

    fn did(time: u64, text: &str, level: Level) -> Did {
        Did {
            time,
            text: text.into(),
            details: vec![],
            level,
        }
    }

    #[test]
    fn the_record_reads_a_day_at_a_time_newest_first() {
        let now = at(17, 12, 0);
        let mut m = model::demo();
        m.now = now;
        m.activity = vec![
            did(at(17, 11, 40), "A.", Level::Ok),
            did(at(17, 0, 5), "B.", Level::Bad),
            did(at(16, 23, 55), "C.", Level::Warn),
            did(at(14, 9, 0), "D.", Level::Ok),
        ];
        let d = activity_page(&m);
        assert_eq!(d.title, "What Foil did");
        let heads: Vec<&str> = d.told.iter().map(|t| t.head.as_str()).collect();
        assert_eq!(heads, ["Today", "Yesterday", "Monday 14 December"]);
        assert_eq!(d.told[0].items.len(), 2);
        assert_eq!(d.told[0].items[0].head, "11:40");
        assert_eq!(d.told[0].items[0].text, "A.");
        // A threat and a scan that did not finish carry their mark.
        assert_eq!(d.told[0].items[1].tone, Tone::Bad);
        assert_eq!(d.told[1].items[0].tone, Tone::Warn);
        assert_eq!(d.told[1].items[0].head, "23:55");
        assert_eq!(
            d.note.as_deref(),
            Some("The latest 300 are kept, on this computer only. Settings clears them.")
        );
    }

    #[test]
    fn a_day_in_another_year_is_named_with_its_year() {
        let now = at(17, 12, 0);
        let last_year = glib::DateTime::from_local(2025, 12, 31, 10, 0, 0.0)
            .unwrap()
            .to_unix() as u64;
        assert_eq!(day_name(last_year, now), "Wednesday 31 December 2025");
        assert_eq!(day_name(at(17, 0, 0), now), "Today");
        assert_eq!(day_name(at(16, 0, 0), now), "Yesterday");
        assert_eq!(day_name(at(15, 23, 59), now), "Tuesday 15 December");
    }

    #[test]
    fn an_empty_record_says_why_it_is_empty() {
        let mut m = model::demo();
        m.activity.clear();
        let d = activity_page(&m);
        assert!(d.text.starts_with("Nothing yet."), "{}", d.text);
        assert_eq!(d.note, None);
        assert!(d.told.is_empty());
        m.settings.keep_history = false;
        assert_eq!(
            activity_page(&m).text,
            "Foil keeps no record while History is off in Settings."
        );
        assert_eq!(rows(&m)[0].sub, "History is off");
    }

    /// Every sentence of the page, in one text.
    fn all(d: &Detail) -> String {
        let mut out = vec![d.text.clone()];
        for t in &d.told {
            out.push(t.head.clone());
            for s in &t.items {
                out.push(s.head.clone());
                out.push(s.text.clone());
                out.extend(s.sub.iter().cloned());
            }
        }
        out.join("\n")
    }

    #[test]
    fn the_coverage_page_says_how_far_the_running_watch_reaches() {
        let m = model::demo();
        let d = coverage_page(&m);
        let heads: Vec<&str> = d.told.iter().map(|t| t.head.as_str()).collect();
        assert_eq!(
            heads,
            [
                "Files",
                "Running programs",
                "Network",
                "What Foil does not do",
                "What leaves this computer, and what stays"
            ]
        );
        let text = all(&d);
        assert!(
            text.contains("Checked about two seconds after they come to rest"),
            "{text}"
        );
        assert!(text.contains(&m.watch.as_ref().unwrap().sentence()));
        assert!(!text.contains(".."), "{text}");
        assert!(text.contains("Each of the 38 games in your Steam library"));
        assert!(text.contains("are scanned once a day"));
        assert!(text.contains("once a minute while it is closed"));
        assert!(text.contains("Right-click a file or folder in Folio and choose Scan With Foil."));
        // A first connection is listed and told, unless Settings say otherwise.
        assert!(text.contains(
            "is listed under What Foil did and told with a notification, once per program."
        ));
        assert!(text.contains("knows a program by its name"));
        let mut quiet = m.clone();
        quiet.settings.first_connections = false;
        assert!(all(&coverage_page(&quiet)).contains("No notification: that is off in Settings."));
        quiet.settings.keep_history = false;
        assert!(all(&coverage_page(&quiet)).contains("Not listed and not told"));
        quiet.settings.first_connections = true;
        assert!(all(&coverage_page(&quiet)).contains("It is not listed: History is off"));
        // By default a flagged file is left where it is.
        assert!(text.contains("stays where it is"));
        let mut moved = m.clone();
        moved.settings.quarantine_new = true;
        assert!(all(&coverage_page(&moved)).contains("is moved to quarantine at once"));
    }

    #[test]
    fn the_coverage_page_does_not_claim_what_is_switched_off() {
        let mut m = model::demo();
        m.settings.watch = false;
        m.watch = None;
        m.menus.clear();
        let text = all(&coverage_page(&m));
        assert!(
            text.contains("Not checked when they arrive: the background watch is off."),
            "{text}"
        );
        assert!(text.contains("are scanned when you choose Scan now."));
        assert!(!text.contains("once a day"));
        assert!(!text.contains("Games from Steam"));
        assert!(!text.contains("Right-click"));
        assert!(text.contains("While it is closed nothing is read"));
        assert!(text.contains("Not noticed: the background watch is off."));
        assert!(!text.contains("never saw connect before"));
        assert_eq!(rows(&m)[1].sub, "Only while this window is open");

        // Wanted but not running: said as a problem, not as a choice.
        m.settings.watch = true;
        let d = coverage_page(&m);
        let arriving = d.told[0]
            .items
            .iter()
            .find(|s| s.head == "Files that arrive or change")
            .unwrap();
        assert_eq!(arriving.tone, Tone::Warn);
        assert!(arriving.text.contains("switched on but not running"));
        assert_eq!(rows(&m)[1].sub, "Background watch is not running");

        // Without a scanner nothing is checked, and the page says so first.
        m.scanner = None;
        let d = coverage_page(&m);
        assert_eq!(d.told[0].items[0].tone, Tone::Bad);
        assert!(
            d.told[0].items[0]
                .text
                .starts_with("No virus scanner is installed")
        );
    }

    #[test]
    fn without_a_scanner_the_page_claims_no_check_of_any_file() {
        let mut m = model::demo();
        m.scanner = None;
        let files = &coverage_page(&m).told[0];
        assert_eq!(files.head, "Files");
        let heads: Vec<&str> = files.items.iter().map(|s| s.head.as_str()).collect();
        assert_eq!(heads, ["The scanner", "Once there is a scanner"]);
        // What the watch will do, as a promise for later and not as a fact.
        let later = &files.items[1].text;
        assert!(
            later.starts_with("The background watch checks files"),
            "{later}"
        );
        assert!(later.contains("once a day"));
        assert_eq!(rows(&m)[1].sub, "No files: no virus scanner");

        // The watch off: only what Scan now will do.
        m.settings.watch = false;
        m.watch = None;
        let later = coverage_page(&m).told[0].items[1].text.clone();
        assert!(later.contains("when you choose Scan now"), "{later}");
        assert!(later.contains("the background watch is off"));
        assert!(!later.contains("once a day"));
        assert_eq!(rows(&m)[1].sub, "No files: no virus scanner");
    }

    #[test]
    fn the_overviews_rows_say_the_latest_and_what_is_watched() {
        let m = model::demo();
        let r = rows(&m);
        assert_eq!(r[0].label, "What Foil did");
        assert_eq!(r[0].target, Target::Activity);
        assert!(
            r[0].sub.ends_with(
                " · Checked invoice-december.pdf, new or changed in ~/Downloads: no threats"
            ),
            "{}",
            r[0].sub
        );
        assert_eq!(r[1].label, "What Foil checks");
        assert_eq!(r[1].sub, "Watching 214 folders");
        assert_eq!(r[1].target, Target::Coverage);
    }
}
