//! Foil's state in one small file, for the bar and for scripts:
//! `$XDG_STATE_HOME/foil/status.json` (0600). The same verdict as the
//! window's, whether the background watch runs, what it is doing now, and
//! the latest thing Foil did. `foil --status` prints it.
//!
//! Written by whichever Foil knows something new: the background watch
//! every minute and around each check, the window and the command line
//! after a scan. Only when something changed, so a program that follows
//! the file is woken for a reason.

use crate::net::Snapshot;
use crate::scan::{self, ScanReport};
use crate::status::{self, Verdict};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub fn path() -> PathBuf {
    scan::state_dir().join("status.json")
}

/// The file is written again after this long even when nothing changed,
/// so a reader can tell a Foil that still looks from one that stopped.
const HEARTBEAT_SECS: u64 = 600;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Latest {
    /// Seconds since 1970.
    pub t: u64,
    /// "14:05", "Mon 14:05", "3 Dec 14:05".
    pub when: String,
    pub text: String,
    /// "ok", "warn" or "bad".
    pub level: String,
}

/// How each of the window's sheets stands: "ok", "warn" or "bad". The
/// bar's mark shows which one needs a look.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sheets {
    pub network: String,
    pub programs: String,
    pub files: String,
}

impl Default for Sheets {
    fn default() -> Sheets {
        Sheets::of(&[])
    }
}

impl Sheets {
    /// The worst check on each sheet.
    pub fn of(checks: &[status::Check]) -> Sheets {
        let worst = |sheet| {
            checks
                .iter()
                .filter(|c| c.kind.sheet() == Some(sheet))
                .map(|c| c.level)
                .max()
                .unwrap_or(status::Level::Ok)
                .css()
                .to_string()
        };
        Sheets {
            network: worst(status::Sheet::Network),
            programs: worst(status::Sheet::Programs),
            files: worst(status::Sheet::Files),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// The format's version.
    pub v: u32,
    /// When this was written (seconds since 1970).
    pub t: u64,
    /// "ok", "warn" or "bad".
    pub level: String,
    /// "Protected", "Worth a look" or "Action needed".
    pub headline: String,
    /// The verdict in one sentence.
    pub sentence: String,
    /// Each thing that needs attention, in the verdict's words.
    pub attention: Vec<String>,
    /// Which sheet each of those is on.
    #[serde(default)]
    pub sheets: Sheets,
    /// Threats that are still where they were found.
    pub threats: usize,
    /// "on" (running), "paused", "stopped" (wanted, not running) or "off".
    pub watch: String,
    /// Since when it is paused: "19:02", "Fri 01:30".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<String>,
    /// What the watch covers, in one sentence, while it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watching: Option<String>,
    /// What the watch is doing right now: "Checking new files".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy: Option<String>,
    /// When the folder list was last scanned; 0 when never.
    pub last_scan: u64,
    /// The latest thing Foil did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<Latest>,
}

/// The verdict as every Foil gives it: the window's checks and the
/// background watch's.
pub fn verdict(
    snap: &Snapshot,
    report: Option<&ScanReport>,
    programs: &crate::procs::Report,
) -> Verdict {
    let v = status::evaluate(
        scan::detect_engine(),
        scan::signature_age(),
        report,
        snap,
        crate::firewall::read().status,
        scan::now(),
    );
    let mut checks = v.checks;
    checks.push(status::watch_check(crate::watch::state()));
    // The watch looks at the running programs every minute, so the bar's
    // mark knows of a suspicious one while the window is closed.
    checks.extend(status::programs_check(programs));
    Verdict::of(checks)
}

/// Put together from what was read. Pure, for tests.
pub fn status_of(
    v: &Verdict,
    report: Option<&ScanReport>,
    watch: crate::watch::State,
    watching: Option<String>,
    busy: Option<String>,
    latest: Option<Latest>,
    now: u64,
) -> Status {
    use crate::watch::State;
    Status {
        v: 1,
        t: now,
        level: v.level.css().into(),
        headline: v.headline.into(),
        sentence: v.sentence(),
        attention: v
            .checks
            .iter()
            .filter(|c| c.needs_attention())
            .map(|c| c.text.clone())
            .collect(),
        sheets: Sheets::of(&v.checks),
        threats: report.map_or(0, |r| r.findings.iter().filter(|f| !f.quarantined).count()),
        watch: match watch {
            State::Running => "on",
            State::Paused(_) => "paused",
            State::Stopped => "stopped",
            State::Off => "off",
        }
        .into(),
        paused: match watch {
            State::Paused(since) => Some(crate::activity::when(since, now)),
            _ => None,
        },
        watching: watching.filter(|_| watch == State::Running),
        busy: busy.filter(|_| watch == State::Running),
        last_scan: report.filter(|r| r.of_the_list()).map_or(0, |r| r.time),
        latest,
    }
}

fn latest(home: &Path, now: u64) -> Option<Latest> {
    let e = crate::activity::recent(&crate::activity::path(), 1).pop()?;
    Some(Latest {
        t: e.t,
        when: crate::activity::when(e.t, now),
        text: e.sentence(home),
        level: e.level().css().into(),
    })
}

/// What this Foil is doing, when it is the background watch.
static BUSY: Mutex<Option<Option<String>>> = Mutex::new(None);

fn compute(snap: &Snapshot, programs: &crate::procs::Report) -> Status {
    let report = scan::load_report();
    let now = scan::now();
    let v = verdict(snap, report.as_ref(), programs);
    // The watch says what it is doing; any other Foil leaves that as the
    // watch last wrote it.
    let mine = BUSY.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let busy = match mine {
        Some(b) => b,
        None => read(&path()).and_then(|s| s.busy),
    };
    status_of(
        &v,
        report.as_ref(),
        crate::watch::state(),
        crate::watch::info().map(|i| i.sentence()),
        busy,
        latest(&crate::headless::home(), now),
        now,
    )
}

pub fn read(path: &Path) -> Option<Status> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Whether `new` is worth writing over `old`: something other than the
/// time changed, or the old one is past its heartbeat.
pub fn worth_writing(old: Option<&Status>, new: &Status) -> bool {
    let Some(old) = old else { return true };
    let mut same_time = new.clone();
    same_time.t = old.t;
    // The latest entry's "when" moves from "14:05" to "Mon 14:05" by
    // itself; that alone is no news.
    if let (Some(a), Some(b)) = (&mut same_time.latest, &old.latest)
        && a.t == b.t
    {
        a.when = b.when.clone();
    }
    same_time != *old || new.t >= old.t + HEARTBEAT_SECS
}

fn write(status: &Status) {
    let p = path();
    if worth_writing(read(&p).as_ref(), status)
        && let Ok(bytes) = serde_json::to_vec_pretty(status)
    {
        let _ = crate::expected::write_private(&p, &bytes);
    }
}

/// Read the machine and write the file, when it has news.
pub fn refresh() {
    write(&compute(&crate::net::snapshot(), &crate::procs::latest()));
}

/// The same, with a network reading already taken.
pub fn refresh_with(snap: &Snapshot) {
    write(&compute(snap, &crate::procs::latest()));
    remember();
}

/// The file as `refresh_with` or `refresh_busy` left it: which one it is and
/// when it was written.
type Left = Option<(u64, i64, i64)>;
static LEFT: Mutex<Left> = Mutex::new(None);

fn left(path: &Path) -> Left {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.ino(), m.mtime(), m.mtime_nsec()))
}

fn remember() {
    *LEFT.lock().unwrap_or_else(|e| e.into_inner()) = left(&path());
}

/// Whether nobody wrote the file since: what `was` left is still there.
fn untouched(was: Left, path: &Path) -> bool {
    was.is_some() && was == left(path)
}

/// The background watch starts: whatever an earlier one was doing when it
/// ended, this one is not. Written with the first reading.
pub fn forget_busy() {
    *BUSY.lock().unwrap_or_else(|e| e.into_inner()) = Some(None);
}

/// How old the network and the programs may be for `refresh_busy`: the
/// watch reads them every minute.
const OF_THE_MINUTE: std::time::Duration = std::time::Duration::from_secs(90);

/// The background watch started or ended a check. That changes nothing about
/// the network or the running programs: what `snap`, the last reading of the
/// minute, says is still said, and only the files are news. Unless another
/// Foil wrote the file since: then something was changed (a port blocked, a
/// program marked as expected), and the machine is read afresh.
pub fn refresh_busy(doing: Option<String>, snap: Option<&Snapshot>) {
    *BUSY.lock().unwrap_or_else(|e| e.into_inner()) = Some(doing);
    let was = *LEFT.lock().unwrap_or_else(|e| e.into_inner());
    match snap {
        Some(snap) if untouched(was, &path()) => {
            write(&compute(snap, &crate::procs::latest_within(OF_THE_MINUTE)));
            remember();
        }
        // Not remembered: the reading of this minute stays too old.
        _ => refresh(),
    }
}

/// `foil --status [--json]`: the file's content, read afresh. Exit 0 when
/// protected, 1 when something needs attention.
pub fn cli(args: &[String]) -> std::process::ExitCode {
    let status = compute(&crate::net::snapshot(), &crate::procs::latest());
    write(&status);
    // Often read by a script that wants one line of it (`| head -1`).
    if args.iter().any(|a| a == "--json") {
        crate::headless::say_json(&status);
    } else {
        crate::headless::say(&lines(&status, crate::scan::can_scan()));
    }
    if status.level == "ok" {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}

/// The status as a few lines of plain words. A watch that runs without a
/// scanner to scan with is said as that: it is on and checks no files.
pub fn lines(s: &Status, can_scan: bool) -> Vec<String> {
    let mut out = vec![format!("{}.", s.sentence)];
    out.push(match (s.watch.as_str(), &s.watching) {
        ("on", _) if !can_scan => {
            "The background watch is on, but it checks no files until the virus scanner is set up."
                .into()
        }
        ("on", Some(w)) => format!("The background watch is on. {w}"),
        ("on", None) => "The background watch is on.".into(),
        ("paused", _) => format!(
            "The background watch is paused since {}: what comes in is checked when you resume.",
            s.paused.as_deref().unwrap_or("a while")
        ),
        ("stopped", _) => {
            "The background watch is switched on but not running. Foil can start it: open Foil."
                .into()
        }
        _ => "The background watch is off: Foil only checks while its window is open.".into(),
    });
    if let Some(b) = &s.busy {
        out.push(format!("Right now: {}.", b.to_lowercase()));
    }
    if let Some(l) = &s.latest {
        out.push(format!("Latest, {}: {}", l.when, l.text));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{Kind, Level};
    use crate::watch::State;

    fn verdict_with(scan_ok: bool) -> Verdict {
        let mut checks = vec![status::watch_check(State::Running)];
        if !scan_ok {
            checks.push(status::scan_check(None, 0));
        }
        Verdict::of(checks)
    }

    #[test]
    fn a_status_another_foil_wrote_is_noticed() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("status.json");
        assert!(!untouched(left(&p), &p), "there is none yet");
        crate::expected::write_private(&p, b"{}").unwrap();
        let mine = left(&p);
        assert!(untouched(mine, &p));
        assert!(!untouched(None, &p));
        crate::expected::write_private(&p, b"{} ").unwrap();
        assert!(!untouched(mine, &p));
    }

    #[test]
    fn the_file_says_what_the_window_says() {
        let s = status_of(
            &verdict_with(false),
            None,
            State::Running,
            Some("Watching 1 folder of your list.".into()),
            Some("Checking new files".into()),
            None,
            1000,
        );
        assert_eq!(s.level, "warn");
        assert_eq!(s.headline, "Worth a look");
        assert_eq!(s.sentence, "Worth a look: no scan yet");
        assert_eq!(s.attention, vec!["No scan yet".to_string()]);
        // No scan is about the files; the other sheets are all right.
        assert_eq!(
            (
                s.sheets.network.as_str(),
                s.sheets.programs.as_str(),
                s.sheets.files.as_str()
            ),
            ("ok", "ok", "warn")
        );
        assert_eq!((s.watch.as_str(), s.last_scan, s.threats), ("on", 0, 0));
        assert_eq!(s.busy.as_deref(), Some("Checking new files"));
        assert_eq!(
            lines(&s, true),
            vec![
                "Worth a look: no scan yet.".to_string(),
                "The background watch is on. Watching 1 folder of your list.".into(),
                "Right now: checking new files.".into(),
            ]
        );
        // On, with nothing to scan with: not said as watching.
        assert_eq!(
            lines(&s, false)[1],
            "The background watch is on, but it checks no files until the virus scanner is set up."
        );
        // A watch that is not running is doing nothing, whatever was left
        // in the file.
        let s = status_of(
            &verdict_with(true),
            None,
            State::Stopped,
            Some("x".into()),
            Some("Checking new files".into()),
            None,
            1000,
        );
        assert_eq!(
            (s.busy, s.watching, s.watch.as_str()),
            (None, None, "stopped")
        );
        // Paused: a choice, so no part of the verdict, and it says since when.
        let paused = status_of(
            &Verdict::of(vec![status::watch_check(State::Paused(400))]),
            None,
            State::Paused(400),
            None,
            Some("Checking new files".into()),
            None,
            1000,
        );
        let since = crate::activity::when(400, 1000);
        assert_eq!(
            (paused.level.as_str(), paused.watch.as_str(), &paused.busy),
            ("ok", "paused", &None)
        );
        assert_eq!(paused.paused.as_deref(), Some(since.as_str()));
        assert_eq!(
            lines(&paused, true)[1],
            format!(
                "The background watch is paused since {since}: what comes in is checked when you resume."
            )
        );
        let off = status_of(&verdict_with(true), None, State::Off, None, None, None, 1);
        assert!(lines(&off, true)[1].contains("only checks while its window is open"));
    }

    #[test]
    fn written_when_there_is_news_or_after_a_while() {
        let a = status_of(
            &verdict_with(true),
            None,
            State::Running,
            None,
            None,
            Some(Latest {
                t: 5,
                when: "14:05".into(),
                text: "Scanned your folders: 3 files, no threats.".into(),
                level: "ok".into(),
            }),
            1000,
        );
        assert!(worth_writing(None, &a));
        let mut later = a.clone();
        later.t = 1060;
        // The same entry, a day later named differently: no news.
        later.latest.as_mut().unwrap().when = "Mon 14:05".into();
        assert!(!worth_writing(Some(&a), &later));
        later.t = 1000 + HEARTBEAT_SECS;
        assert!(worth_writing(Some(&a), &later));
        let mut busy = a.clone();
        busy.t = 1001;
        busy.busy = Some("Checking Terraria".into());
        assert!(worth_writing(Some(&a), &busy));

        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("status.json");
        assert_eq!(read(&p), None);
        crate::expected::write_private(&p, &serde_json::to_vec(&busy).unwrap()).unwrap();
        assert_eq!(read(&p), Some(busy));
    }

    #[test]
    fn the_watch_counts_only_when_it_is_wanted_and_not_running() {
        let running = status::watch_check(State::Running);
        assert_eq!((running.kind, running.level), (Kind::Watch, Level::Ok));
        let stopped = status::watch_check(State::Stopped);
        assert_eq!(
            (stopped.kind, stopped.level),
            (Kind::WatchStopped, Level::Warn)
        );
        // Off is a choice: offered quietly, never part of the verdict.
        let off = status::watch_check(State::Off);
        assert_eq!((off.kind, off.level), (Kind::WatchOff, Level::Ok));
        assert!(Kind::WatchOff.setup());
        assert_eq!(Verdict::of(vec![off]).level, Level::Ok);
    }
}
