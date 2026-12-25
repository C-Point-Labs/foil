//! The files the last scan left out, for a second opinion: where each one
//! is, whose it is, why it was left out and which package it is from. Looked
//! up when the question is asked, and never by opening a file.

use crate::scan::Warnings;
use std::time::{Duration, Instant};

/// Files in one question at most; the rest are only counted.
pub const MOST: usize = 40;

/// How long finding the packages may take in all.
const LOOKUP: Duration = Duration::from_secs(3);

/// Which package a file is from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Package {
    From(String),
    /// No package put it there.
    None,
    /// The package manager is not there or did not answer in time.
    Unknown,
}

/// What the disk says about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub size: u64,
    pub owner: String,
    /// "0700".
    pub permissions: String,
    pub folder: bool,
    pub days_since_change: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub path: String,
    pub why: String,
    /// None: the disk did not say.
    pub facts: Option<Facts>,
    /// It was there during the scan and is not any more.
    pub gone: bool,
    pub package: Package,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub files: Vec<File>,
    /// How many the scan left out in all.
    pub total: u64,
    /// The user Foil runs as, to hold against a file's owner.
    pub user: String,
}

/// Look up what the scan with these `warnings` left out. Asks the package
/// manager: not for the main thread.
pub fn look(warnings: &Warnings) -> Skipped {
    use std::os::unix::fs::MetadataExt;
    let until = Instant::now() + LOOKUP;
    Skipped {
        files: files(
            warnings,
            crate::settings::current().largest_bytes(),
            crate::scan::now(),
            |path| crate::uninstall::package_of(path, until),
        ),
        total: warnings.left_out(),
        user: std::fs::metadata("/proc/self")
            .map(|m| crate::net::user_name(m.uid()))
            .unwrap_or_default(),
    }
}

fn files(
    w: &Warnings,
    largest: u64,
    now: u64,
    package: impl Fn(&str) -> Result<Option<String>, ()>,
) -> Vec<File> {
    // Room for both kinds, however many there are of one.
    let half = MOST / 2;
    let unreadable = w
        .unreadable
        .len()
        .min(half.max(MOST.saturating_sub(w.oversized.len())));
    let large = w.oversized.len().min(MOST - unreadable);
    let unreadable = w.unreadable[..unreadable].iter().map(|p| (p, false));
    let large = w.oversized[..large].iter().map(|p| (p, true));
    unreadable
        .chain(large)
        .map(|(path, too_large)| {
            let meta = std::fs::symlink_metadata(path);
            // A name that is no UTF-8 is kept with marks in it, and cannot
            // be looked up by them.
            let gone = !path.contains('\u{fffd}')
                && (meta.as_ref()).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
            let facts = meta.ok().map(|m| facts(&m, now));
            let why = why(too_large, facts.as_ref(), largest);
            File {
                path: path.clone(),
                why,
                gone,
                package: match package(path) {
                    _ if facts.as_ref().is_some_and(|f| f.folder) => Package::Unknown,
                    Ok(Some(name)) => Package::From(name),
                    Ok(None) => Package::None,
                    Err(()) => Package::Unknown,
                },
                facts,
            }
        })
        .collect()
}

fn facts(m: &std::fs::Metadata, now: u64) -> Facts {
    use std::os::unix::fs::MetadataExt;
    Facts {
        size: m.len(),
        owner: crate::net::user_name(m.uid()),
        permissions: format!("{:04o}", m.mode() & 0o7777),
        folder: m.is_dir(),
        days_since_change: now.saturating_sub(m.mtime().max(0) as u64) / 86_400,
    }
}

fn why(too_large: bool, f: Option<&Facts>, largest: u64) -> String {
    match (too_large, f) {
        (true, Some(f)) if f.size > largest => format!(
            "larger than the largest file Foil scans, now {} MB",
            largest / (1024 * 1024)
        ),
        (true, _) => "over the scanner's limits: too large when it was scanned, or an archive with more in it than the scanner unpacks".into(),
        (false, Some(f)) if f.folder => {
            "Foil could not open this folder, so nothing in it was scanned".into()
        }
        (false, _) => "Foil could not read it".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_described_without_opening_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let at = |n: &str| tmp.path().join(n).display().to_string();
        std::fs::write(at("closed"), "secret").unwrap();
        std::fs::set_permissions(at("closed"), std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::create_dir(at("folder")).unwrap();
        let big = std::fs::File::create(at("big.iso")).unwrap();
        big.set_len(200 << 20).unwrap();
        std::fs::write(at("deep.zip"), "x").unwrap();
        let w = Warnings {
            unreadable: vec![at("closed"), at("folder"), at("went"), at("odd\u{fffd}")],
            unreadable_count: 4,
            oversized: vec![at("big.iso"), at("deep.zip")],
            too_large: 2,
            ..Default::default()
        };
        let all = files(&w, 100 << 20, crate::scan::now(), |p| {
            match p.rsplit('/').next().unwrap() {
                "closed" => Ok(Some("cups".into())),
                "big.iso" => Err(()),
                _ => Ok(None),
            }
        });
        let by = |n: &str| all.iter().find(|f| f.path == at(n)).unwrap();
        let closed = by("closed").facts.as_ref().unwrap();
        assert_eq!((closed.size, &*closed.permissions), (6, "0000"));
        assert_eq!(closed.days_since_change, 0);
        assert_eq!(by("closed").package, Package::From("cups".into()));
        assert_eq!(by("closed").why, "Foil could not read it");
        assert!(by("folder").why.contains("nothing in it was scanned"));
        assert!(by("went").gone && by("went").facts.is_none());
        assert!(!by("odd\u{fffd}").gone, "its real name is not known");
        assert!(by("big.iso").why.ends_with("now 100 MB"));
        assert_eq!(by("big.iso").package, Package::Unknown);
        assert!(by("deep.zip").why.contains("than the scanner unpacks"));
        assert_eq!(by("deep.zip").package, Package::None);
    }

    #[test]
    fn a_long_list_keeps_room_for_both_kinds() {
        let list = |n: usize, k: &str| (0..n).map(|i| format!("/none/{k}{i}")).collect::<Vec<_>>();
        for (unread, large, want) in [
            (200, 200, (20, 20)),
            (200, 3, (37, 3)),
            (1, 200, (1, 39)),
            (2, 3, (2, 3)),
            (0, 0, (0, 0)),
        ] {
            let w = Warnings {
                unreadable: list(unread, "u"),
                oversized: list(large, "l"),
                ..Default::default()
            };
            let all = files(&w, 0, 0, |_| Ok(None));
            let u = all.iter().filter(|f| f.path.contains("/u")).count();
            assert_eq!((u, all.len() - u), want, "{unread} and {large}");
        }
    }
}
