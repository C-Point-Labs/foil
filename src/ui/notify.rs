//! Desktop notifications, while the window is not what the person looks at:
//! a scan that finished or failed, a threat found on the way, and something
//! Foil set up in the background (the virus scanner, its signatures, the
//! firewall, the city database) that finished or failed.
//!
//! Pure: what to say and whether to say it. The window sends them
//! (`App::notify`), each opening the window on the page it is about.

use super::Target;
use super::attention::file_name;
use super::text::plural;
use crate::firewall::software::Job as Software;
use crate::model::Model;
use crate::setup::{Job, Task};
use crate::status::{Fix, Kind};

/// The scan's notification on the desktop: a newer one replaces it, so a
/// threat found during a scan gives way to how the scan ended.
pub const ID: &str = "scan";
/// What was set up: its own, so it does not replace how a scan went.
pub const SETUP_ID: &str = "setup";

#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    /// Which notification it replaces: `ID` or `SETUP_ID`.
    pub id: &'static str,
    pub title: String,
    pub body: String,
    /// The page the window opens on; `None`: the overview.
    pub target: Option<Target>,
    /// Shown with more weight: something was found or went wrong.
    pub urgent: bool,
}

/// Whether to tell the desktop at all: only when the person allowed it and
/// is not looking at Foil's window already (it says the same thing there).
pub fn should_notify(enabled: bool, looking: bool) -> bool {
    enabled && !looking
}

/// Every open threat with the folder it is listed under, in list order.
fn threats(m: &Model) -> Vec<(&str, &str)> {
    let mut v: Vec<(&str, &str)> = Vec::new();
    for f in m.folders.iter().filter(|f| !f.outside) {
        for (folder, t) in f.threats.iter().map(|t| (f.path.as_str(), t)).chain(
            f.children
                .iter()
                .flat_map(|c| c.threats.iter().map(|t| (c.path.as_str(), t))),
        ) {
            if !t.quarantined && !v.iter().any(|(_, p)| *p == t.path) {
                v.push((folder, t.path.as_str()));
            }
        }
    }
    v
}

/// The paths of the open threats, to tell new ones from known ones.
pub fn threat_paths(m: &Model) -> Vec<String> {
    threats(m).into_iter().map(|(_, p)| p.to_string()).collect()
}

/// "Downloads", "Downloads and Documents", "3 folders".
fn where_(folders: &[&str]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for f in folders {
        let n = file_name(f);
        if !names.contains(&n) {
            names.push(n);
        }
    }
    match names.as_slice() {
        [one] => one.to_string(),
        [a, b] => format!("{a} and {b}"),
        many => format!("{} folders", many.len()),
    }
}

/// A scan finished: "Scan finished: nothing found", or "2 threats found in
/// Downloads", opening on the folder.
pub fn scan_finished(m: &Model) -> Note {
    let found = threats(m);
    if found.is_empty() {
        let w = &m.scan_warnings;
        let checked = w.looked_at(super::text::total_files(m));
        return Note {
            id: ID,
            title: "Scan finished: nothing found".into(),
            body: match w.left_out() {
                0 => format!("{} checked.", plural(checked as usize, "file", "files")),
                n => format!(
                    "{} checked, {} not scanned.",
                    plural(checked as usize, "file", "files"),
                    crate::scan::thousands(n)
                ),
            },
            target: None,
            urgent: false,
        };
    }
    let folders: Vec<&str> = found.iter().map(|(f, _)| *f).collect();
    Note {
        id: ID,
        title: format!(
            "{} found in {}",
            plural(found.len(), "threat", "threats"),
            where_(&folders)
        ),
        body: "Open Foil to quarantine or review them.".into(),
        target: Some(Target::Folder(folders[0].to_string())),
        urgent: true,
    }
}

/// A scan of chosen folders that found nothing, in the words of the record
/// of what Foil did ("Scanned ~/Downloads: 2 files, no threats."): how
/// many files the whole list holds is not what it checked.
pub fn chosen_scan_clean(said: &str) -> Note {
    Note {
        id: ID,
        title: "Scan finished: nothing found".into(),
        body: said.to_string(),
        target: None,
        urgent: false,
    }
}

/// A scan that did not finish.
pub fn scan_failed(reason: &str) -> Note {
    Note {
        id: ID,
        title: "Scan failed".into(),
        body: reason.to_string(),
        target: None,
        urgent: true,
    }
}

/// Threats that were not there before, found during a scan: one note for
/// all of them. `None` when nothing is new.
pub fn new_threats(before: &[String], m: &Model) -> Option<Note> {
    let new: Vec<(&str, &str)> = threats(m)
        .into_iter()
        .filter(|(_, p)| !before.iter().any(|b| b == p))
        .collect();
    let (folder, path) = *new.first()?;
    let folders: Vec<&str> = new.iter().map(|(f, _)| *f).collect();
    Some(Note {
        id: ID,
        title: match new.len() {
            1 => format!("Threat found in {}", where_(&folders)),
            n => format!("{n} threats found in {}", where_(&folders)),
        },
        body: match new.len() {
            1 => format!("{} was flagged by the scanner.", file_name(path)),
            _ => "The scanner flagged them. Open Foil to review them.".into(),
        },
        target: Some(Target::Folder(folder.to_string())),
        urgent: true,
    })
}

/// Something set up in the background has ended: how it went, decided by
/// the state its row is left in (`Task::finished`), never by its words.
/// Done: what is in place now, opening the overview. Failed: why, opening
/// the page of the check it was to fix, which offers it again. Stopped or
/// cancelled by the person: nothing.
pub fn setup_ended(job: Job, result: &Result<Option<String>, String>, m: &Model) -> Option<Note> {
    let what = match job {
        Job::Map => (
            "Places are on the map",
            "Could not download the city database",
        ),
        Job::Helper(Software::SetUpScanner) => (
            "The virus scanner is set up",
            "Could not set up the virus scanner",
        ),
        Job::Helper(Software::UpdateSignatures) => (
            "The virus signatures are up to date",
            "Could not update the virus signatures",
        ),
        Job::Helper(Software::InstallFirewall) => {
            ("The firewall is on", "Could not install the firewall")
        }
    };
    match (Task::finished(result), result) {
        (Task::Failed(why), _) => Some(Note {
            id: SETUP_ID,
            title: what.1.into(),
            body: why,
            target: m
                .verdict
                .checks
                .iter()
                .find(|c| fixed_by(c.kind) == Some(job))
                .map(|c| Target::Check(c.kind)),
            urgent: true,
        }),
        (Task::Idle, Ok(line)) => Some(Note {
            id: SETUP_ID,
            title: what.0.into(),
            body: line.clone().unwrap_or_else(|| job.done().into()),
            target: None,
            urgent: false,
        }),
        _ => None,
    }
}

/// The background job that fixes a check, when one does.
fn fixed_by(kind: Kind) -> Option<Job> {
    match kind.fix()? {
        Fix::Map => Some(Job::Map),
        Fix::Helper(j) => Some(Job::Helper(j)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Threat;

    #[test]
    fn a_setup_that_ends_says_how_it_went_and_a_stopped_one_says_nothing() {
        let m = super::super::demo::model("scanner-missing");
        let job = Job::Helper(Software::SetUpScanner);
        let n = setup_ended(job, &Ok(Some("The virus scanner is set up.".into())), &m).unwrap();
        assert_eq!(n.title, "The virus scanner is set up");
        assert_eq!((n.id, n.target, n.urgent), (SETUP_ID, None, false));
        let n = setup_ended(job, &Err("The download did not finish.".into()), &m).unwrap();
        assert_eq!(n.title, "Could not set up the virus scanner");
        assert_eq!(n.body, "The download did not finish.");
        assert_eq!(n.target, Some(Target::Check(Kind::ScannerMissing)));
        assert!(n.urgent);
        // Cancelled at the password prompt: the person did that.
        assert_eq!(
            setup_ended(job, &Err(crate::firewall::CANCELLED.into()), &m),
            None
        );
        let m = super::super::demo::model("no-map");
        let n = setup_ended(Job::Map, &Err("No connection.".into()), &m).unwrap();
        assert_eq!(n.target, Some(Target::Check(Kind::MapMissing)));
        assert_eq!(setup_ended(Job::Map, &Err("Stopped".into()), &m), None);
    }

    #[test]
    fn foil_says_nothing_when_you_look_at_it_or_turned_it_off() {
        assert!(should_notify(true, false));
        assert!(!should_notify(true, true));
        assert!(!should_notify(false, false));
        assert!(!should_notify(false, true));
    }

    #[test]
    fn a_clean_scan_says_nothing_was_found_and_opens_the_overview() {
        let m = crate::model::demo();
        let n = scan_finished(&m);
        assert_eq!(n.title, "Scan finished: nothing found");
        assert!(n.body.ends_with("files checked."), "{}", n.body);
        assert_eq!((n.target, n.urgent), (None, false));
    }

    #[test]
    fn a_scan_that_left_files_out_says_so() {
        let mut m = crate::model::demo();
        m.scan_warnings.too_large = 41;
        let n = scan_finished(&m);
        assert_eq!(n.body, "11600 files checked, 41 not scanned.");
    }

    #[test]
    fn threats_are_counted_by_folder_and_open_the_first_folder() {
        let m = super::super::demo::model("threat");
        let n = scan_finished(&m);
        assert_eq!(n.title, "1 threat found in installers");
        assert!(n.urgent);
        assert!(matches!(&n.target, Some(Target::Folder(p)) if p.ends_with("installers")));
        let m = super::super::demo::model("threats");
        let n = scan_finished(&m);
        assert!(n.title.starts_with("3 threats found in "), "{}", n.title);
    }

    #[test]
    fn folders_are_named_once_then_counted() {
        assert_eq!(where_(&["/a/Downloads", "/a/Downloads"]), "Downloads");
        assert_eq!(
            where_(&["/a/Downloads", "/a/Documents"]),
            "Downloads and Documents"
        );
        assert_eq!(where_(&["/a/x", "/a/y", "/a/z"]), "3 folders");
    }

    #[test]
    fn only_threats_not_seen_before_are_new() {
        let mut m = crate::model::demo();
        assert_eq!(new_threats(&[], &m), None);
        let path = format!("{}/setup.exe", m.folders[1].path);
        m.folders[1].threats.push(Threat {
            path,
            signature: "Win.Test".into(),
            quarantined: false,
            size: None,
            sha256: None,
        });
        let before = Vec::new();
        let n = new_threats(&before, &m).unwrap();
        assert_eq!(
            n.title,
            format!("Threat found in {}", file_name(&m.folders[1].path))
        );
        assert_eq!(n.body, "setup.exe was flagged by the scanner.");
        assert_eq!(n.target, Some(Target::Folder(m.folders[1].path.clone())));
        assert_eq!(new_threats(&threat_paths(&m), &m), None);
        // A quarantined file is not a threat any more.
        m.folders[1].threats[0].quarantined = true;
        assert!(threat_paths(&m).is_empty());
    }

    #[test]
    fn a_scan_of_one_folder_says_what_it_scanned() {
        let n = chosen_scan_clean("Scanned ~/Downloads: 2 files, no threats.");
        assert_eq!(n.title, "Scan finished: nothing found");
        assert_eq!(n.body, "Scanned ~/Downloads: 2 files, no threats.");
        assert!(!n.urgent && n.target.is_none());
    }

    #[test]
    fn a_failed_scan_gives_the_reason() {
        let n = scan_failed("The scanner stopped.");
        assert_eq!(
            (n.title.as_str(), n.body.as_str(), n.urgent),
            ("Scan failed", "The scanner stopped.", true)
        );
    }
}
