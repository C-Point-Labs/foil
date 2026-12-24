//! Foil in the file manager: "Scan With Foil" on what was right-clicked.
//!
//! One scan for every file manager (`headless::scan`, on record as asked
//! for from the file manager's menu), told the way each one can show it:
//!
//! - **Folio** runs Foil as a plugin's commands (`integrate` writes the
//!   plugin) and reads one JSON value from standard output:
//!   - `foil --folio scan PATH…`: scan the selection and say how it went
//!     in Folio's status bar.
//!   - `foil --folio places`: Folio's poll. A folder with a threat still
//!     in it gets "1 threat" in the sidebar; a clean one says nothing.
//!   - `foil --folio details PATH`: the row about a file in the details
//!     column: "Threat: …", "No threats, checked as it is now" or "Not
//!     checked yet".
//!
//!   The text is an English template with its values, which Folio
//!   translates from the plugin's catalog (`integrations/folio/i18n`).
//! - **Nautilus**, and any file manager that can run a command on the
//!   selection, runs `foil --menu PATH…`: the same scan, told with a
//!   desktop notification, since such an entry has no place of its own to
//!   say how it went. A scan that takes a while says so first.
//!
//! Either way a threat opens Foil's window on the folder that holds it,
//! and a missing virus scanner opens Foil on the row that installs it.

use crate::activity::{self, End, Why};
use crate::desk::{self, Urgency};
use crate::headless;
use crate::scan::{self, ScanReport, Scope};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// A scan from the menu that is not over after this long says it is at
/// work, so a right-click on a large folder is not met with silence.
const SAY_SCANNING_AFTER: Duration = Duration::from_millis(1500);

// ------------------------------------------------------------------- scan

/// How a scan asked for in the file manager went.
#[derive(Debug, Clone, PartialEq)]
pub enum Went {
    /// One threat: the file, what the scanner calls it, the folder it is in.
    Threat {
        name: String,
        signature: String,
        folder: String,
    },
    Threats(u64),
    /// It did not happen, with why.
    Failed(String),
    /// The one file that was chosen is over the scanner's size limit.
    TooLarge,
    /// The one file that was chosen could not be read.
    Unreadable,
    /// The one thing that was chosen is no file: a socket, a device.
    NothingToScan,
    /// The one file that was chosen was found clean before and is as it was.
    Unchanged,
    /// The one file that was chosen: no threats.
    CleanFile,
    /// No files in what was chosen.
    Empty,
    /// No threats: files scanned or known clean, and files left out
    /// (too large or unreadable).
    Clean {
        checked: u64,
        left_out: u64,
    },
}

pub fn went(s: &activity::Scan, home: &Path) -> Went {
    // One path that is one file, not a folder that holds one.
    let one_file = s.path_count == 1
        && s.files <= 1
        && s.paths.len() == 1
        && std::fs::symlink_metadata(&s.paths[0]).map_or(true, |m| !m.is_dir());
    match s.end {
        End::Threats => match (s.threat_count, s.threats.first()) {
            (1, Some(t)) => Went::Threat {
                name: activity::file_name(&t.path),
                signature: t.signature.clone(),
                folder: Path::new(&t.path)
                    .parent()
                    .map_or_else(String::new, |d| activity::tilde(d, home)),
            },
            (count, _) => Went::Threats(count as u64),
        },
        End::Failed | End::Stopped => Went::Failed(
            s.note
                .clone()
                .unwrap_or_else(|| "The scanner stopped with an error.".into()),
        ),
        End::Clean if one_file && s.too_large > 0 => Went::TooLarge,
        End::Clean if one_file && s.unreadable > 0 => Went::Unreadable,
        End::Clean if one_file && (s.special > 0 || s.files == 0) => Went::NothingToScan,
        End::Clean if one_file && s.unchanged > 0 => Went::Unchanged,
        End::Clean if one_file => Went::CleanFile,
        End::Clean => {
            let left_out = s.too_large + s.unreadable;
            match (s.files.saturating_sub(left_out), left_out) {
                (0, 0) => Went::Empty,
                (checked, left_out) => Went::Clean { checked, left_out },
            }
        }
    }
}

impl Went {
    /// A threat, or a scan that did not happen (or did not look at the one
    /// file it was asked about): never shown as good news.
    pub fn bad(&self) -> bool {
        matches!(
            self,
            Went::Threat { .. }
                | Went::Threats(_)
                | Went::Failed(_)
                | Went::TooLarge
                | Went::Unreadable
        )
    }

    /// For Folio's status bar: an English template and its values, as
    /// `notice` for good news and `error` for the rest. `what` names what
    /// was scanned.
    pub fn folio(&self, what: &str) -> Value {
        let n = scan::thousands;
        let said: Vec<String> = match self {
            Went::Threat {
                name, signature, ..
            } => vec![
                "Threat found: %1 (%2). Foil is open on it.".into(),
                name.clone(),
                signature.clone(),
            ],
            Went::Threats(count) => vec![
                "%1 threats found in %2. Foil is open on them.".into(),
                n(*count),
                what.into(),
            ],
            Went::Failed(why) => vec![
                "Foil could not scan %1: %2".into(),
                what.into(),
                why.clone(),
            ],
            Went::TooLarge => vec![
                "%1 is over the scanner's size limit, so it was not scanned.".into(),
                what.into(),
            ],
            Went::Unreadable => vec![
                "%1 could not be read, so it was not scanned.".into(),
                what.into(),
            ],
            Went::NothingToScan => vec!["%1 holds nothing to scan.".into(), what.into()],
            Went::Unchanged => vec![
                "No threats in %1. It has not changed since Foil last found it clean.".into(),
                what.into(),
            ],
            Went::CleanFile => vec!["No threats in %1.".into(), what.into()],
            Went::Empty => vec!["%1 holds no files to scan.".into(), what.into()],
            Went::Clean {
                checked: 1,
                left_out: 0,
            } => vec!["No threats in %1: 1 file checked.".into(), what.into()],
            Went::Clean {
                checked,
                left_out: 0,
            } => vec![
                "No threats in %1: %2 files checked.".into(),
                what.into(),
                n(*checked),
            ],
            Went::Clean { checked, left_out } => vec![
                "No threats in %1: %2 checked, %3 not scanned (too large or unreadable).".into(),
                what.into(),
                n(*checked),
                n(*left_out),
            ],
        };
        if self.bad() {
            json!({ "error": said })
        } else {
            json!({ "notice": said })
        }
    }

    /// For a desktop notification: its title, its body, and how much it
    /// asks of the person. `what` names what was scanned.
    pub fn note(&self, what: &str) -> (String, String, Urgency) {
        let n = scan::thousands;
        match self {
            Went::Threat {
                name,
                signature,
                folder,
            } => (
                format!("Threat found: {name}"),
                format!("{signature}, in {folder}. It is still there. Foil is open on it."),
                Urgency::Critical,
            ),
            Went::Threats(count) => (
                format!("{} threats found in {what}", n(*count)),
                "They are still there. Foil is open on them.".into(),
                Urgency::Critical,
            ),
            Went::Failed(why) => (
                format!("Could not scan {what}"),
                why.clone(),
                Urgency::Normal,
            ),
            Went::TooLarge => (
                format!("{what} was not scanned"),
                "It is over the scanner's size limit, so Foil cannot say whether it is safe."
                    .into(),
                Urgency::Normal,
            ),
            Went::Unreadable => (
                format!("{what} was not scanned"),
                "Foil could not read it, so it cannot say whether it is safe.".into(),
                Urgency::Normal,
            ),
            Went::NothingToScan => (
                format!("{what}: nothing to scan"),
                "It is not a file with content of its own.".into(),
                Urgency::Low,
            ),
            Went::Unchanged => (
                format!("{what}: no threats"),
                "It has not changed since Foil last found it clean.".into(),
                Urgency::Low,
            ),
            Went::CleanFile => (
                format!("{what}: no threats"),
                "Foil scanned it just now.".into(),
                Urgency::Low,
            ),
            Went::Empty => (
                format!("{what}: nothing to scan"),
                "There are no files in it.".into(),
                Urgency::Low,
            ),
            Went::Clean {
                checked,
                left_out: 0,
            } => (
                format!("{what}: no threats"),
                format!("Foil checked {}.", scan::files(*checked)),
                Urgency::Low,
            ),
            Went::Clean { checked, left_out } => (
                format!("{what}: no threats"),
                format!(
                    "Foil checked {}. {} {} not scanned: too large or unreadable.",
                    scan::files(*checked),
                    scan::files(*left_out),
                    if *left_out == 1 { "was" } else { "were" }
                ),
                Urgency::Low,
            ),
        }
    }
}

/// What was chosen, as full paths: a file manager's script may name files
/// from the folder it runs in.
fn full_paths<P: AsRef<Path>>(paths: &[P]) -> Vec<PathBuf> {
    paths
        .iter()
        .map(|p| std::path::absolute(p).unwrap_or_else(|_| p.as_ref().to_path_buf()))
        .collect()
}

/// Scan what was chosen in the file manager, as every scan goes.
fn scan_chosen<P: AsRef<Path>>(paths: &[P]) -> headless::Done {
    let done = headless::scan(
        headless::Request {
            targets: full_paths(paths),
            full: false,
            scope: Scope::Chosen,
            why: Why::Menu,
            name: None,
        },
        &|_| {},
        &AtomicBool::new(false),
    );
    crate::beacon::refresh();
    done
}

/// What stands in the way of every scan, and Foil's window can set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Missing {
    Scanner,
    Signatures,
}

impl Missing {
    /// What is missing now, if anything.
    fn now() -> Option<Missing> {
        if scan::detect_engine().is_none() {
            Some(Missing::Scanner)
        } else if !scan::can_scan() {
            Some(Missing::Signatures)
        } else {
            None
        }
    }

    /// The page of Foil's window that sets it up.
    fn page(self) -> &'static str {
        match self {
            Missing::Scanner => "check:ScannerMissing",
            Missing::Signatures => "check:NoSignatures",
        }
    }

    /// For a desktop notification: a title and what to do.
    fn note(self) -> (&'static str, &'static str) {
        match self {
            Missing::Scanner => (
                "Foil has no virus scanner yet",
                "Nothing was scanned. Foil is open on it: it can install the scanner for you there.",
            ),
            Missing::Signatures => (
                "Foil's scanner has no virus signatures yet",
                "Nothing was scanned. Foil is open on it: it can download them for you there.",
            ),
        }
    }

    /// For Folio, in one sentence (in its catalogs).
    fn folio(self) -> &'static str {
        match self {
            Missing::Scanner => {
                "Foil has no virus scanner yet. Foil is open: it can install one there."
            }
            Missing::Signatures => {
                "Foil's scanner has no virus signatures yet. Foil is open: it can download them there."
            }
        }
    }
}

/// A threat, or nothing to scan with: Foil's window says what to do, so it
/// opens there. What is missing, when the scan failed for want of it.
fn open_foil_when_needed(done: &headless::Done) -> Option<Missing> {
    match done.entry.end {
        End::Threats => {
            let dir = done
                .entry
                .threats
                .first()
                .and_then(|t| Path::new(&t.path).parent().map(Path::to_path_buf));
            desk::open_window(&match dir {
                Some(dir) => format!("folder:{}", dir.display()),
                None => String::new(),
            });
            None
        }
        End::Failed => {
            let missing = Missing::now()?;
            desk::open_window(missing.page());
            Some(missing)
        }
        _ => None,
    }
}

// ------------------------------------------------------------------- menu

/// `foil --menu PATH…`: what a file manager's "Scan With Foil" entry runs.
/// Exit 0 when clean, 1 on a threat, 2 when it could not scan.
pub fn menu_cli(paths: &[std::ffi::OsString]) -> ExitCode {
    if paths.is_empty() {
        crate::err!("foil: --menu takes the files and folders to scan");
        return ExitCode::from(3);
    }
    let chosen = paths.to_vec();
    let shown: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let name = chosen_name(&shown, &headless::home());
    scan_and_tell(&name, move || scan_chosen(&chosen))
}

/// `foil --scan-list`: "Scan My Folders Now" in the menu of the bar's
/// mark. The folders of Foil's list, told as `--menu` tells it. The scan
/// is a program of the session (`--here`: this process), so whoever asked
/// is not kept waiting and its end does not end the scan.
pub fn list_cli(args: &[String]) -> ExitCode {
    match args {
        [] => {
            return if desk::start_apart(&["--scan-list".into(), "--here".into()]) {
                ExitCode::SUCCESS
            } else {
                crate::err!("foil: could not start the scan");
                ExitCode::from(2)
            };
        }
        [here] if here == "--here" => {}
        _ => {
            crate::err!("foil: --scan-list takes nothing else; foil --scan PATH… scans a folder");
            return ExitCode::from(3);
        }
    }
    // Nothing to scan with: Foil opens on what sets it up, and no failed
    // scan is left behind.
    if let Some(missing) = Missing::now() {
        desk::open_window(missing.page());
        let (title, body) = missing.note();
        desk::tell(None, title, body, Urgency::Normal);
        return ExitCode::from(2);
    }
    // One scan of the list at a time, the watch's daily one included.
    let Some(lock) = headless::list_lock() else {
        desk::tell(
            None,
            "Foil is already scanning your folders",
            "Open Foil to see how far it is.",
            Urgency::Low,
        );
        return ExitCode::SUCCESS;
    };
    scan_and_tell("your folders", move || {
        let done = headless::scan(
            headless::Request {
                targets: headless::listed().0,
                full: false,
                scope: Scope::List,
                why: Why::Asked,
                name: None,
            },
            &|_| {},
            &AtomicBool::new(false),
        );
        drop(lock);
        crate::beacon::refresh();
        done
    })
}

/// Run `scan`, of what `name` says, and tell how it went in a desktop
/// notification.
fn scan_and_tell(name: &str, scan: impl FnOnce() -> headless::Done + Send + 'static) -> ExitCode {
    let home = headless::home();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(scan());
    });
    // Quick scans just answer; one that takes a while says it is at work,
    // and its answer takes that notification's place.
    let mut shown = None;
    let done = match rx.recv_timeout(SAY_SCANNING_AFTER) {
        Ok(done) => done,
        Err(_) => {
            shown = desk::tell(
                None,
                &format!("Scanning {name}…"),
                "Foil tells you here when it is done.",
                Urgency::Low,
            );
            match rx.recv() {
                Ok(done) => done,
                Err(_) => {
                    desk::tell(
                        shown,
                        "The scan stopped",
                        "Foil's scan ended before it was done. Open Foil to scan again.",
                        Urgency::Normal,
                    );
                    return ExitCode::from(2);
                }
            }
        }
    };
    let w = went(&done.entry, &home);
    let (title, body, urgency) = match open_foil_when_needed(&done) {
        Some(missing) => {
            let (title, body) = missing.note();
            (title.to_string(), body.to_string(), Urgency::Normal)
        }
        None => w.note(&done.entry.subject(&home)),
    };
    crate::out!("{title}. {body}");
    desk::tell(shown, &title, &body, urgency);
    match done.entry.end {
        End::Clean if !w.bad() => ExitCode::SUCCESS,
        End::Threats => ExitCode::from(1),
        _ => ExitCode::from(2),
    }
}

/// What was right-clicked, in a few words, before anything is known of it.
fn chosen_name(paths: &[String], home: &Path) -> String {
    match paths {
        [one] => {
            let p = Path::new(one);
            if p.is_dir() {
                activity::tilde(p, home)
            } else {
                activity::file_name(one)
            }
        }
        many => format!("{} items", scan::thousands(many.len() as u64)),
    }
}

// ------------------------------------------------------------------ folio

/// `foil --folio scan PATH… | places | details PATH`.
pub fn folio_cli(args: &[String]) -> ExitCode {
    let out = match args.first().map(String::as_str) {
        Some("scan") if args.len() > 1 => {
            let home = headless::home();
            let done = scan_chosen(&args[1..]);
            match open_foil_when_needed(&done) {
                Some(missing) => json!({ "error": missing.folio() }),
                None => went(&done.entry, &home).folio(&done.entry.subject(&home)),
            }
        }
        Some("scan") => json!({ "error": "Nothing was selected to scan." }),
        Some("places") => places(scan::load_report().as_ref(), &headless::home(), stamp()),
        Some("details") => match args.get(1) {
            Some(p) => details(
                Path::new(p),
                scan::load_report().as_ref(),
                &crate::scan_cache::path(),
            ),
            None => json!([]),
        },
        _ => {
            crate::err!("foil: --folio takes scan, places or details");
            return ExitCode::from(3);
        }
    };
    headless::say_json_line(&out);
    ExitCode::SUCCESS
}

/// Something that changes whenever a scan's result or the record of clean
/// files does, so Folio asks about its files again.
fn stamp() -> String {
    let of = |p: PathBuf| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_millis())
    };
    format!(
        "{}-{}",
        of(scan::report_path()),
        of(crate::scan_cache::path())
    )
}

/// Folio's poll: a status on every folder that holds a threat which is
/// still there, and nothing on the rest.
pub fn places(report: Option<&ScanReport>, home: &Path, stamp: String) -> Value {
    let mut counts: std::collections::BTreeMap<PathBuf, u64> = Default::default();
    if let Some(r) = report {
        for f in r.findings.iter().filter(|f| !f.quarantined) {
            let file = f.fs_path();
            // The folders a sidebar may show that hold it: every scanned
            // folder it is inside, and the one directly in the home folder.
            let mut marks: Vec<PathBuf> = r
                .paths
                .iter()
                .map(PathBuf::from)
                .chain(r.extra.iter().map(|e| PathBuf::from(&e.path)))
                .filter(|p| file.starts_with(p) && file != *p)
                .collect();
            if let Ok(rest) = file.strip_prefix(home)
                && let Some(first) = rest.components().next()
                && rest.components().count() > 1
            {
                marks.push(home.join(first));
            }
            marks.sort();
            marks.dedup();
            for m in marks {
                *counts.entry(m).or_default() += 1;
            }
        }
    }
    let places: Vec<Value> = counts
        .into_iter()
        .map(|(path, n)| {
            json!({
                "path": path.display().to_string(),
                "status": if n == 1 {
                    json!("1 threat")
                } else {
                    json!(["%1 threats", scan::thousands(n)])
                },
                "tone": "error",
            })
        })
        .collect();
    json!({ "places": places, "state": stamp })
}

/// The row about one file or folder in Folio's details column.
pub fn details(path: &Path, report: Option<&ScanReport>, cache: &Path) -> Value {
    let row = |value: String| json!([["Foil", value]]);
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return json!([]);
    };
    let open = || {
        report
            .into_iter()
            .flat_map(|r| r.findings.iter())
            .filter(|f| !f.quarantined)
    };
    if meta.is_dir() {
        return match open().filter(|f| f.fs_path().starts_with(path)).count() {
            0 => json!([]),
            1 => row("1 threat inside".into()),
            n => row(format!("{} threats inside", scan::thousands(n as u64))),
        };
    }
    if !meta.is_file() {
        return json!([]);
    }
    if let Some(f) = open().find(|f| f.fs_path() == path) {
        return row(format!("Threat: {}", f.signature));
    }
    if crate::scan_cache::knows(cache, path) {
        row("No threats, checked as it is now".into())
    } else {
        row("Not checked yet".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Finding;

    fn scan_of(paths: &[&str], files: u64) -> activity::Scan {
        activity::Scan {
            why: Why::Menu,
            list: false,
            paths: paths.iter().map(|p| p.to_string()).collect(),
            path_count: paths.len(),
            name: None,
            // As many files as paths: single files. More or fewer: folders.
            dirs: if files == paths.len() as u64 {
                0
            } else {
                paths.len()
            },
            files,
            unchanged: 0,
            too_large: 0,
            unreadable: 0,
            special: 0,
            threats: vec![],
            threat_count: 0,
            engine: "clamd".into(),
            ms: 40,
            end: End::Clean,
            note: None,
        }
    }

    /// What Folio and the notification say of `s`.
    fn both(s: &activity::Scan) -> (Value, (String, String, Urgency)) {
        let home = Path::new("/home/u");
        let w = went(s, home);
        let what = s.subject(home);
        (w.folio(&what), w.note(&what))
    }

    #[test]
    fn good_news_says_what_was_checked_and_what_was_left_out() {
        let one = scan_of(&["/home/u/Downloads/setup.exe"], 1);
        let (folio, note) = both(&one);
        assert_eq!(folio, json!({"notice": ["No threats in %1.", "setup.exe"]}));
        assert_eq!(
            note,
            (
                "setup.exe: no threats".into(),
                "Foil scanned it just now.".into(),
                Urgency::Low
            )
        );

        let mut same = one.clone();
        same.unchanged = 1;
        let (folio, note) = both(&same);
        assert_eq!(
            folio,
            json!({"notice": [
                "No threats in %1. It has not changed since Foil last found it clean.",
                "setup.exe"
            ]})
        );
        assert_eq!(note.1, "It has not changed since Foil last found it clean.");

        let mut folder = scan_of(&["/home/u/Games"], 320);
        let (folio, note) = both(&folder);
        assert_eq!(
            folio,
            json!({"notice": ["No threats in %1: %2 files checked.", "~/Games", "320"]})
        );
        assert_eq!(
            (note.0.as_str(), note.1.as_str()),
            ("~/Games: no threats", "Foil checked 320 files.")
        );

        folder.too_large = 3;
        folder.unreadable = 1;
        let (folio, note) = both(&folder);
        assert_eq!(
            folio,
            json!({"notice": [
                "No threats in %1: %2 checked, %3 not scanned (too large or unreadable).",
                "~/Games",
                "316",
                "4"
            ]})
        );
        assert_eq!(
            note.1,
            "Foil checked 316 files. 4 files were not scanned: too large or unreadable."
        );

        // A folder that is there and holds no files: told as a folder, not
        // as a file that is nothing to scan.
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("Empty");
        std::fs::create_dir(&empty).unwrap();
        let s = scan_of(&[empty.to_str().unwrap()], 0);
        let w = went(&s, tmp.path());
        assert_eq!(w, Went::Empty);
        assert_eq!(
            w.folio(&s.subject(tmp.path())),
            json!({"notice": ["%1 holds no files to scan.", "~/Empty"]})
        );
        assert_eq!(w.note(&s.subject(tmp.path())).0, "~/Empty: nothing to scan");

        let (folio, note) = both(&scan_of(&["/mnt/usb/a.exe", "/mnt/usb/b.exe"], 2));
        assert_eq!(
            folio,
            json!({"notice": ["No threats in %1: %2 files checked.", "2 files in /mnt/usb", "2"]})
        );
        assert_eq!(note.0, "2 files in /mnt/usb: no threats");
    }

    #[test]
    fn a_file_that_was_not_scanned_is_never_called_clean() {
        let mut big = scan_of(&["/home/u/Downloads/film.mkv"], 1);
        big.too_large = 1;
        let (folio, note) = both(&big);
        assert_eq!(
            folio,
            json!({"error": [
                "%1 is over the scanner's size limit, so it was not scanned.",
                "film.mkv"
            ]})
        );
        assert_eq!(note.0, "film.mkv was not scanned");
        assert_eq!(note.2, Urgency::Normal);
        assert!(went(&big, Path::new("/home/u")).bad());

        let mut locked = scan_of(&["/home/u/Downloads/locked.bin"], 1);
        locked.unreadable = 1;
        let (folio, note) = both(&locked);
        assert_eq!(
            folio,
            json!({"error": ["%1 could not be read, so it was not scanned.", "locked.bin"]})
        );
        assert!(note.1.contains("cannot say whether it is safe"));

        let mut failed = scan_of(&["/home/u/Downloads/a"], 1);
        failed.end = End::Failed;
        failed.note = Some("The fast scanner could not be reached.".into());
        let (folio, note) = both(&failed);
        assert_eq!(
            folio,
            json!({"error": [
                "Foil could not scan %1: %2",
                "a",
                "The fast scanner could not be reached."
            ]})
        );
        assert_eq!(
            (note.0.as_str(), note.1.as_str()),
            ("Could not scan a", "The fast scanner could not be reached.")
        );
    }

    #[test]
    fn a_threat_is_told_with_its_name_and_where_it_is() {
        let mut bad = scan_of(&["/home/u/Downloads/eicar.com"], 1);
        bad.end = End::Threats;
        bad.threat_count = 1;
        bad.threats = vec![activity::Flagged {
            path: "/home/u/Downloads/eicar.com".into(),
            signature: "Win.Test.EICAR_HDB-1".into(),
        }];
        let (folio, note) = both(&bad);
        assert_eq!(
            folio,
            json!({"error": [
                "Threat found: %1 (%2). Foil is open on it.",
                "eicar.com",
                "Win.Test.EICAR_HDB-1"
            ]})
        );
        assert_eq!(note.0, "Threat found: eicar.com");
        assert!(
            note.1
                .starts_with("Win.Test.EICAR_HDB-1, in ~/Downloads. It is still there."),
            "{}",
            note.1
        );
        assert_eq!(note.2, Urgency::Critical);

        let mut many = scan_of(&["/home/u/Games"], 40);
        many.end = End::Threats;
        many.threat_count = 3;
        let (folio, note) = both(&many);
        assert_eq!(
            folio,
            json!({"error": ["%1 threats found in %2. Foil is open on them.", "3", "~/Games"]})
        );
        assert_eq!(note.0, "3 threats found in ~/Games");
    }

    #[test]
    fn what_was_right_clicked_has_a_name_before_it_is_scanned() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        std::fs::create_dir_all(home.join("Games")).unwrap();
        let folder = home.join("Games").display().to_string();
        assert_eq!(chosen_name(&[folder], home), "~/Games");
        assert_eq!(
            chosen_name(&["/mnt/usb/setup.exe".to_string()], home),
            "setup.exe"
        );
        assert_eq!(
            chosen_name(&["/a".to_string(), "/b".to_string()], home),
            "2 items"
        );
    }

    fn report(paths: &[&str], findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            time: 1,
            paths: paths.iter().map(|p| p.to_string()).collect(),
            engine: "clamd".into(),
            outcome: scan::Outcome::Infected,
            findings,
            errors: vec![],
            duration_ms: 1,
            folders: vec![],
            warnings: Default::default(),
            extra: vec![],
        }
    }

    #[test]
    fn a_folder_with_a_threat_still_in_it_is_marked_and_a_clean_one_is_not() {
        let home = Path::new("/home/u");
        assert_eq!(
            places(None, home, "s".into()),
            json!({"places": [], "state": "s"})
        );
        let mut held = Finding::new(b"/home/u/Documents/old.exe", "X");
        held.quarantined = true;
        let r = report(
            &["/home/u/Downloads", "/home/u/Documents", "/mnt/usb"],
            vec![
                Finding::new(b"/home/u/Downloads/installers/a.exe", "X"),
                Finding::new(b"/home/u/Downloads/b.exe", "X"),
                Finding::new(b"/mnt/usb/c.exe", "X"),
                held,
            ],
        );
        assert_eq!(
            places(Some(&r), home, "s".into()),
            json!({"places": [
                {"path": "/home/u/Downloads", "status": ["%1 threats", "2"], "tone": "error"},
                {"path": "/mnt/usb", "status": "1 threat", "tone": "error"},
            ], "state": "s"})
        );
        // Found by a scan of a folder that is not in the list: the folder
        // in the home folder that holds it carries the mark.
        let r = report(&[], vec![Finding::new(b"/home/u/Games/x/y.exe", "X")]);
        assert_eq!(
            places(Some(&r), home, "s".into())["places"][0]["path"],
            "/home/u/Games"
        );
    }

    #[test]
    fn says_how_one_file_stands() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let bad = dir.join("sub/bad.exe");
        let fine = dir.join("fine.txt");
        let new = dir.join("new.txt");
        for f in [&bad, &fine, &new] {
            std::fs::write(f, "x").unwrap();
        }
        let cache = tmp.path().join("scan-cache");
        let stamp = crate::folders::FileStamp::of(&std::fs::metadata(&fine).unwrap());
        crate::scan_cache::merge(
            &cache,
            "v1",
            &[],
            [(fine.as_os_str().as_encoded_bytes(), stamp)],
        )
        .unwrap();
        let r = report(
            &[],
            vec![Finding::new(
                bad.as_os_str().as_encoded_bytes(),
                "Win.Test.EICAR_HDB-1",
            )],
        );
        assert_eq!(
            details(&bad, Some(&r), &cache),
            json!([["Foil", "Threat: Win.Test.EICAR_HDB-1"]])
        );
        assert_eq!(
            details(&fine, Some(&r), &cache),
            json!([["Foil", "No threats, checked as it is now"]])
        );
        assert_eq!(
            details(&new, Some(&r), &cache),
            json!([["Foil", "Not checked yet"]])
        );
        // Changed since: what Foil knew no longer counts.
        std::fs::write(&fine, "changed, and longer").unwrap();
        assert_eq!(
            details(&fine, Some(&r), &cache),
            json!([["Foil", "Not checked yet"]])
        );
        assert_eq!(
            details(&dir, Some(&r), &cache),
            json!([["Foil", "1 threat inside"]])
        );
        assert_eq!(details(&dir.join("sub"), None, &cache), json!([]));
        assert_eq!(details(&dir.join("gone"), Some(&r), &cache), json!([]));
    }
}
