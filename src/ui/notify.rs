//! Desktop notifications, while the window is not what the person looks at:
//! a scan that finished or failed, and a threat found on the way.
//!
//! Pure: what to say and whether to say it. The window sends them
//! (`App::notify`), each opening the window on the page it is about.

use super::Target;
use super::attention::file_name;
use super::text::plural;
use crate::model::Model;

/// The one notification Foil keeps on the desktop: a newer one replaces it,
/// so a threat found during a scan gives way to how the scan ended.
pub const ID: &str = "scan";

#[derive(Debug, Clone, PartialEq)]
pub struct Note {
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
    for f in m.folders.iter().filter(|f| !f.removed) {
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
        return Note {
            title: "Scan finished: nothing found".into(),
            body: format!(
                "{} checked.",
                plural(super::text::total_files(m) as usize, "file", "files")
            ),
            target: None,
            urgent: false,
        };
    }
    let folders: Vec<&str> = found.iter().map(|(f, _)| *f).collect();
    Note {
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

/// A scan that did not finish.
pub fn scan_failed(reason: &str) -> Note {
    Note {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Threat;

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
    fn a_failed_scan_gives_the_reason() {
        let n = scan_failed("The scanner stopped.");
        assert_eq!(
            (n.title.as_str(), n.body.as_str(), n.urgent),
            ("Scan failed", "The scanner stopped.", true)
        );
    }
}
