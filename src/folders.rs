//! File counts per scanned folder, taken when a scan runs and kept with its
//! report, so refreshing the window never walks the disk.
//!
//! The walk never follows symbolic links, does not cross into other
//! filesystems and stops after `MAX_FILES` files.

use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const MAX_FILES: u64 = 250_000;
/// Label of the entry for files directly inside a target.
pub const LOOSE: &str = "other";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FolderCount {
    pub path: String,
    pub files: u64,
    /// First-level subfolders (name, files), largest first, plus `LOOSE` for
    /// files directly inside when there are subfolders. Empty when there are
    /// no subfolders.
    pub children: Vec<(String, u64)>,
    /// The walk stopped at `MAX_FILES`; counts are lower bounds.
    #[serde(default)]
    pub capped: bool,
}

/// Count regular files under `target`, listing them into `list` when given.
/// `budget` is shared across targets and decremented per file.
pub fn count(target: &Path, budget: &mut u64, mut list: Option<&mut Vec<PathBuf>>) -> FolderCount {
    let mut out = FolderCount {
        path: target.display().to_string(),
        files: 0,
        children: Vec::new(),
        capped: false,
    };
    let Ok(meta) = std::fs::symlink_metadata(target) else {
        return out;
    };
    if meta.is_file() {
        out.files = 1;
        if let Some(l) = list {
            l.push(target.to_path_buf());
        }
        return out;
    }
    if !meta.is_dir() {
        return out;
    }
    let dev = meta.dev();
    let mut loose = 0;
    let mut subdirs = Vec::new();
    for entry in read_sorted(target) {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_file() {
            if *budget == 0 {
                out.capped = true;
                break;
            }
            *budget -= 1;
            loose += 1;
            if let Some(l) = list.as_deref_mut() {
                l.push(entry.path());
            }
        } else if ft.is_dir() {
            subdirs.push(entry);
        }
    }
    let mut children: Vec<(String, u64)> = Vec::new();
    for entry in subdirs {
        let mut n = 0;
        out.capped |= walk(&entry.path(), dev, budget, &mut n, list.as_deref_mut());
        children.push((entry.file_name().to_string_lossy().into_owned(), n));
    }
    out.files = loose + children.iter().map(|c| c.1).sum::<u64>();
    if !children.is_empty() {
        if loose > 0 {
            children.push((LOOSE.into(), loose));
        }
        children.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.children = children;
    }
    out
}

fn read_sorted(dir: &Path) -> Vec<std::fs::DirEntry> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .map(|r| r.flatten().collect())
        .unwrap_or_default();
    v.sort_by_key(|e| e.file_name());
    v
}

/// Depth-first count; returns true when the budget ran out.
fn walk(
    dir: &Path,
    dev: u64,
    budget: &mut u64,
    n: &mut u64,
    mut list: Option<&mut Vec<PathBuf>>,
) -> bool {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        match std::fs::symlink_metadata(&d) {
            Ok(m) if m.is_dir() && m.dev() == dev => {}
            _ => continue,
        }
        for entry in read_sorted(&d) {
            // DirEntry::file_type does not follow symlinks.
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_file() {
                if *budget == 0 {
                    return true;
                }
                *budget -= 1;
                *n += 1;
                if let Some(l) = list.as_deref_mut() {
                    l.push(entry.path());
                }
            } else if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "x").unwrap();
    }

    #[test]
    fn counts_children_and_loose_files() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        for f in ["a/1", "a/2", "a/deep/3", "b/1", "loose"] {
            touch(&t.join(f));
        }
        std::os::unix::fs::symlink("/usr", t.join("link")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", t.join("a/passwd")).unwrap();
        let mut budget = MAX_FILES;
        let mut list = Vec::new();
        let c = count(t, &mut budget, Some(&mut list));
        assert_eq!(c.files, 5, "symlinks are not followed or counted");
        assert_eq!(
            c.children,
            vec![("a".into(), 3), ("b".into(), 1), (LOOSE.into(), 1)]
        );
        assert_eq!(c.children.iter().map(|c| c.1).sum::<u64>(), c.files);
        assert_eq!(list.len(), 5);
        assert!(!c.capped);
    }

    #[test]
    fn flat_folder_has_no_children_and_cap_holds() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..10 {
            touch(&tmp.path().join(format!("f{i}")));
        }
        let mut budget = 4;
        let c = count(tmp.path(), &mut budget, None);
        assert_eq!(c.files, 4);
        assert!(c.capped);
        assert!(c.children.is_empty());
        let mut budget = 100;
        assert_eq!(
            count(&tmp.path().join("missing"), &mut budget, None).files,
            0
        );
    }
}
