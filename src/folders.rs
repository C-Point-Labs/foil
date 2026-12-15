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

// ---------------------------------------------------------------- the list

/// The folders "Scan now" covers: Foil's defaults (`scan::default_targets`)
/// with the user's changes.
///
/// `~/.config/foil/folders.json` stores only the changes, so defaults added
/// in a later Foil still reach everyone: `added` (canonical paths) and
/// `removed` (default paths the user took out). No file: the defaults.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Saved {
    #[serde(default)]
    pub added: Vec<String>,
    #[serde(default)]
    pub removed: Vec<String>,
}

/// One folder in the list.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub path: PathBuf,
    /// Came with Foil (not added by the user).
    pub default: bool,
}

pub fn list_path() -> PathBuf {
    crate::expected::config_dir().join("folders.json")
}

impl Saved {
    pub fn is_customised(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty()
    }

    /// Read the saved changes. A missing file means none. An unreadable file
    /// is kept as `folders.json.bak` and the defaults apply; the sentence
    /// says so.
    pub fn load(path: &Path) -> (Saved, Option<String>) {
        let Ok(bytes) = std::fs::read(path) else {
            return (Saved::default(), None);
        };
        match serde_json::from_slice(&bytes) {
            Ok(s) => (s, None),
            Err(_) => {
                let bak = path.with_extension("json.bak");
                let _ = std::fs::rename(path, &bak);
                (
                    Saved::default(),
                    Some(format!(
                        "Your folder list could not be read, so Foil scans its default folders. The old file is kept as {}.",
                        bak.display()
                    )),
                )
            }
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if !self.is_customised() {
            return match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        crate::expected::write_private(path, &serde_json::to_vec_pretty(self)?)
    }

    /// The folders to scan, defaults first, then the added ones in order.
    /// Folders that no longer exist are left out.
    pub fn targets(&self, home: &Path) -> Vec<Target> {
        let defaults = crate::scan::default_targets(home)
            .into_iter()
            .filter(|p| !self.removed.iter().any(|r| Path::new(r) == p))
            .map(|path| Target {
                path,
                default: true,
            });
        let added = self
            .added
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .map(|path| Target {
                path,
                default: false,
            });
        defaults.chain(added).collect()
    }

    /// Add a folder. `Ok(Some(warning))` when it was added but deserves a
    /// word (the whole home folder). Errors are sentences for the window.
    pub fn add(&mut self, home: &Path, path: &str) -> Result<Option<String>, String> {
        let raw = Path::new(path);
        let dir = raw
            .canonicalize()
            .map_err(|_| format!("{path} does not exist."))?;
        if !dir.is_dir() {
            return Err(format!("{path} is not a folder."));
        }
        let shown = dir.display().to_string();
        if dir == Path::new("/") {
            return Err("Foil does not scan the whole system; pick a folder.".into());
        }
        for sys in ["/proc", "/sys", "/dev", "/run"] {
            if dir.starts_with(sys) {
                return Err(format!(
                    "{shown} is a system folder of live kernel data, not files to scan."
                ));
            }
        }
        if std::fs::read_dir(&dir).is_err() {
            return Err(format!("You cannot read {shown}, so Foil cannot scan it."));
        }
        let home_c = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
        let whole_home = dir == home_c;
        let current = self.targets(home);
        let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        let mut inside = Vec::new();
        for t in &current {
            let c = canon(&t.path);
            if c == dir {
                return Err(format!("{shown} is already in the list."));
            }
            if dir.starts_with(&c) {
                return Err(format!(
                    "{shown} is inside {}, which is already scanned.",
                    t.path.display()
                ));
            }
            if c.starts_with(&dir) {
                inside.push(t.clone());
            }
        }
        // The home folder takes the place of the folders inside it; any
        // other folder that holds listed ones is refused.
        if !inside.is_empty() && !whole_home {
            let names: Vec<String> = inside
                .iter()
                .map(|t| t.path.display().to_string())
                .collect();
            return Err(format!(
                "{shown} holds {}, already in the list. Remove {} first.",
                crate::status::name_list(&names),
                if names.len() == 1 { "it" } else { "them" }
            ));
        }
        for t in &inside {
            if t.default {
                self.removed.push(t.path.display().to_string());
            } else {
                self.added.retain(|a| Path::new(a) != t.path);
            }
        }
        // Re-adding a default folder just undoes its removal.
        match crate::scan::default_targets(home)
            .into_iter()
            .find(|d| canon(d) == dir)
        {
            Some(d) => self.removed.retain(|r| Path::new(r) != d),
            None => self.added.push(shown),
        }
        Ok(whole_home.then(|| {
            "Scanning your whole home folder can take a long time; it replaces the folders inside it."
                .to_string()
        }))
    }

    /// Take a folder out of the list.
    pub fn remove(&mut self, home: &Path, path: &str) -> Result<(), String> {
        let p = Path::new(path);
        let t = self
            .targets(home)
            .into_iter()
            .find(|t| t.path == p)
            .ok_or_else(|| format!("{path} is not in the list."))?;
        if t.default {
            self.removed.push(t.path.display().to_string());
        } else {
            self.added.retain(|a| Path::new(a) != p);
        }
        Ok(())
    }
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

    fn home_with(dirs: &[&str]) -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        for d in dirs {
            std::fs::create_dir_all(home.path().join(d)).unwrap();
        }
        home
    }

    fn paths(s: &Saved, home: &Path) -> Vec<(String, bool)> {
        s.targets(home)
            .into_iter()
            .map(|t| {
                let p = t
                    .path
                    .strip_prefix(home)
                    .unwrap_or(&t.path)
                    .display()
                    .to_string();
                (p, t.default)
            })
            .collect()
    }

    #[test]
    fn add_remove_and_reset() {
        let home = home_with(&["Downloads", "Documents", "Code/app", "Code/lib"]);
        let h = home.path().canonicalize().unwrap();
        let mut s = Saved::default();
        assert_eq!(
            paths(&s, &h),
            [("Downloads".into(), true), ("Documents".into(), true)]
        );
        let code = h.join("Code").display().to_string();
        assert_eq!(s.add(&h, &code), Ok(None));
        assert!(
            s.add(&h, &code)
                .unwrap_err()
                .contains("already in the list")
        );
        let app = h.join("Code/app").display().to_string();
        assert!(s.add(&h, &app).unwrap_err().contains("inside"));
        s.remove(&h, &h.join("Downloads").display().to_string())
            .unwrap();
        assert_eq!(
            paths(&s, &h),
            [("Documents".into(), true), ("Code".into(), false)]
        );
        assert!(s.is_customised());
        // Re-adding a default only undoes its removal.
        s.add(&h, &h.join("Downloads").display().to_string())
            .unwrap();
        assert!(s.removed.is_empty());
        s.remove(&h, &code).unwrap();
        assert!(!s.is_customised(), "back to the defaults");
        assert!(s.remove(&h, "/nowhere").is_err());
    }

    #[test]
    fn refuses_system_missing_parents_and_unreadable() {
        let home = home_with(&["Downloads", "Code/app"]);
        let h = home.path().canonicalize().unwrap();
        let mut s = Saved::default();
        for p in ["/", "/proc", "/sys/kernel", "/dev", "/run"] {
            assert!(s.add(&h, p).is_err(), "{p}");
        }
        assert!(
            s.add(&h, "/no/such/dir")
                .unwrap_err()
                .contains("does not exist")
        );
        s.add(&h, &h.join("Code/app").display().to_string())
            .unwrap();
        let err = s
            .add(&h, &h.join("Code").display().to_string())
            .unwrap_err();
        assert!(err.contains("holds") && err.contains("app"), "{err}");
        let file = h.join("f");
        std::fs::write(&file, "x").unwrap();
        assert!(
            s.add(&h, &file.display().to_string())
                .unwrap_err()
                .contains("not a folder")
        );
        // Symlinks are canonicalised, so a link to a listed folder is a duplicate.
        std::os::unix::fs::symlink(h.join("Downloads"), h.join("dl")).unwrap();
        assert!(s.add(&h, &h.join("dl").display().to_string()).is_err());
    }

    #[test]
    fn whole_home_replaces_the_folders_inside_with_a_warning() {
        let home = home_with(&["Downloads", "Code"]);
        let h = home.path().canonicalize().unwrap();
        let mut s = Saved::default();
        s.add(&h, &h.join("Code").display().to_string()).unwrap();
        let warn = s.add(&h, &h.display().to_string()).unwrap().unwrap();
        assert!(warn.contains("long time"));
        assert_eq!(paths(&s, &h), [(String::new(), false)], "home only");
    }

    #[test]
    fn saved_list_round_trips_and_survives_corruption() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("foil/folders.json");
        assert_eq!(Saved::load(&p), (Saved::default(), None));
        let s = Saved {
            added: vec!["/srv/data".into()],
            removed: vec!["/home/me/Desktop".into()],
        };
        s.save(&p).unwrap();
        assert_eq!(Saved::load(&p), (s, None));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        Saved::default().save(&p).unwrap();
        assert!(!p.exists(), "no changes, no file");
        std::fs::write(&p, "{broken").unwrap();
        let (s, problem) = Saved::load(&p);
        assert_eq!(s, Saved::default());
        assert!(problem.unwrap().contains("folders.json.bak"));
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("foil/folders.json.bak")).unwrap(),
            "{broken"
        );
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
