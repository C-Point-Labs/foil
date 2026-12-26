//! Files the user says are no threat, though the scanner flags them.
//!
//! Stored in `$XDG_CONFIG_HOME/foil/no-threat.json` (directory 0700, file
//! 0600). It is this one file with these contents: once it changes, or the
//! same thing turns up at another place, the scanner's word counts again. A
//! missing or unreadable list means nothing is marked, so everything is
//! flagged; an unreadable one is kept as `no-threat.json.bak`.

use crate::expected::{config_dir, with_lock, write_private};
use crate::scan::{Finding, load_report_at, report_path, sha256_file};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Marked {
    /// What the scanner said, with the SHA-256 of the contents it is about.
    #[serde(flatten)]
    pub finding: Finding,
    /// Unix seconds when it was marked.
    pub since: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    files: Vec<Marked>,
}

pub fn path() -> PathBuf {
    config_dir().join("no-threat.json")
}

/// The marked files, the newest first.
pub fn load() -> Vec<Marked> {
    load_from(&path())
}

fn load_from(path: &Path) -> Vec<Marked> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    match serde_json::from_slice::<File>(&bytes) {
        Ok(f) => f.files,
        Err(_) => {
            let _ = std::fs::rename(path, path.with_extension("json.bak"));
            Vec::new()
        }
    }
}

fn save(path: &Path, files: Vec<Marked>) -> std::io::Result<()> {
    write_private(path, &serde_json::to_vec_pretty(&File { files })?)
}

/// Whether the file at `path` is one of `marked`, by its place and its
/// contents as they are now. Only a file at a marked place is read.
pub fn covers(marked: &[Marked], path: &Path) -> bool {
    let mut here = marked
        .iter()
        .filter(|m| m.finding.fs_path() == path)
        .filter_map(|m| m.finding.sha256.as_ref())
        .peekable();
    here.peek().is_some() && sha256_file(path).is_some_and(|now| here.any(|h| *h == now))
}

/// Mark a finding of the last scan as no threat: it leaves the saved result,
/// and scans no longer report it. Returns what it was flagged as.
pub fn mark(path: &str) -> std::io::Result<String> {
    mark_in(&report_path(), &self::path(), path)
}

fn mark_in(report_path: &Path, list: &Path, path: &str) -> std::io::Result<String> {
    let refuse = |why: &str| std::io::Error::other(why.to_string());
    with_lock(report_path, || {
        let report =
            load_report_at(report_path).ok_or_else(|| refuse("there is no scan result"))?;
        let mut finding = report
            .findings
            .iter()
            .find(|f| f.path == path && !f.quarantined)
            .cloned()
            .ok_or_else(|| refuse("it is not a finding of the last scan"))?;
        let place = finding.fs_path();
        let now = sha256_file(&place).ok_or_else(|| refuse("the file could not be read"))?;
        // What was judged is what the scanner saw, not what is there since.
        if finding.sha256.as_ref().is_some_and(|then| *then != now) {
            return Err(refuse("it has changed since that scan. Scan it again"));
        }
        finding.sha256 = Some(now);
        let signature = finding.signature.clone();
        let mut files = load_from(list);
        files.retain(|m| m.finding.fs_path() != place);
        files.insert(
            0,
            Marked {
                finding,
                since: crate::scan::now(),
            },
        );
        save(list, files)?;
        crate::scan::save_without(report_path, report, |f| f.fs_path() == place)?;
        Ok(signature)
    })
}

/// Flag a marked file again: it is a threat in the saved result at once,
/// when it is still there as it was.
pub fn unmark(path: &str) -> std::io::Result<()> {
    unmark_in(&report_path(), &self::path(), path)
}

fn unmark_in(report_path: &Path, list: &Path, path: &str) -> std::io::Result<()> {
    with_lock(report_path, || {
        let (gone, keep): (Vec<Marked>, Vec<Marked>) = load_from(list)
            .into_iter()
            .partition(|m| m.finding.path == path);
        let Some(m) = gone.first() else {
            return Err(std::io::Error::other("it is not marked as no threat"));
        };
        let same = covers(&gone, &m.finding.fs_path());
        save(list, keep)?;
        if same {
            crate::scan::save_with(report_path, load_report_at(report_path), m.finding.clone())?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Outcome;

    #[test]
    fn a_marked_file_is_no_threat_until_it_changes_or_is_flagged_again() {
        let tmp = tempfile::tempdir().unwrap();
        let (report, list) = (tmp.path().join("last.json"), tmp.path().join("no.json"));
        let bad = tmp.path().join("bad.exe");
        let path = bad.to_str().unwrap();
        std::fs::write(&bad, "x").unwrap();
        let mut finding = Finding::new(path.as_bytes(), "Eicar");
        finding.sha256 = sha256_file(&bad);
        crate::scan::save_with(&report, None, finding).unwrap();
        // Not a finding: nothing to mark.
        assert!(mark_in(&report, &list, "/etc/hostname").is_err());

        assert_eq!(mark_in(&report, &list, path).unwrap(), "Eicar");
        assert_eq!(load_report_at(&report), None, "nothing else was known");
        let marked = load_from(&list);
        assert!(covers(&marked, &bad));
        // The same contents at another place were not judged.
        let copy = tmp.path().join("copy.exe");
        std::fs::copy(&bad, &copy).unwrap();
        assert!(!covers(&marked, &copy));

        // Flagged again: a threat at once.
        unmark_in(&report, &list, path).unwrap();
        assert!(load_from(&list).is_empty());
        let r = load_report_at(&report).unwrap();
        assert_eq!(r.outcome, Outcome::Infected);
        assert_eq!(r.findings[0].signature, "Eicar");
        assert!(unmark_in(&report, &list, path).is_err());

        // Other contents under its name are judged anew.
        mark_in(&report, &list, path).unwrap();
        std::fs::write(&bad, "y").unwrap();
        assert!(!covers(&load_from(&list), &bad));
        unmark_in(&report, &list, path).unwrap();
        assert_eq!(load_report_at(&report), None, "that was about the old one");
    }

    #[test]
    fn a_file_that_changed_since_the_scan_is_not_marked() {
        let tmp = tempfile::tempdir().unwrap();
        let (report, list) = (tmp.path().join("last.json"), tmp.path().join("no.json"));
        let bad = tmp.path().join("bad.exe");
        std::fs::write(&bad, "x").unwrap();
        let mut finding = Finding::new(bad.to_str().unwrap().as_bytes(), "Eicar");
        finding.sha256 = sha256_file(&bad);
        crate::scan::save_with(&report, None, finding).unwrap();
        std::fs::write(&bad, "something else").unwrap();
        assert!(mark_in(&report, &list, bad.to_str().unwrap()).is_err());
        assert!(load_from(&list).is_empty());
        assert_eq!(load_report_at(&report).unwrap().findings.len(), 1);
    }

    #[test]
    fn an_unreadable_list_marks_nothing_and_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let list = tmp.path().join("no-threat.json");
        std::fs::write(&list, "{ broken").unwrap();
        assert!(load_from(&list).is_empty());
        assert!(tmp.path().join("no-threat.json.bak").exists());
    }
}
