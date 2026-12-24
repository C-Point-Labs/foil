//! File counts per scanned folder, taken when a scan runs and kept with its
//! report, so refreshing the window never walks the disk.
//!
//! The walk never follows symbolic links, skips Foil's quarantine and stops
//! after `MAX_FILES` files. It enters nested filesystems that hold files
//! (btrfs subvolumes, a mounted data disk) but not pseudo filesystems
//! (proc, sysfs, tmpfs…) or network shares.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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

/// What identifies one state of a file: size, modification time, inode and
/// change time. Anyone can set the modification time back after writing to a
/// file (`touch -d`); the change time is the kernel's own and moves with
/// every write. Taken during the walk; the scan cache compares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub size: u64,
    pub mtime: i64,
    pub nsec: i64,
    pub ino: u64,
    pub ctime: i64,
    pub ctime_nsec: i64,
    /// Whether anyone may run it. Changing that moves the change time, so
    /// it never differs alone.
    pub exec: bool,
}

impl FileStamp {
    pub fn of(m: &std::fs::Metadata) -> FileStamp {
        FileStamp {
            size: m.len(),
            mtime: m.mtime(),
            nsec: m.mtime_nsec(),
            ino: m.ino(),
            ctime: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
            exec: m.mode() & 0o111 != 0,
        }
    }
}

/// The files a walk found, for a scan.
#[derive(Debug, Default)]
pub struct Listing {
    /// Regular files, with their stamp.
    pub files: Vec<(PathBuf, FileStamp)>,
    /// Sockets, pipes and device files: never sent to the scanner.
    pub special: u64,
    /// Files that could not be looked at and folders that could not be
    /// opened, with whether it is a folder. Each counts as one file, so
    /// what is in there is never taken for scanned.
    pub unread: Vec<(PathBuf, bool)>,
}

impl Listing {
    fn push(&mut self, path: PathBuf, meta: Option<std::fs::Metadata>) {
        match meta {
            Some(m) => self.files.push((path, FileStamp::of(&m))),
            None => self.unread.push((path, false)),
        }
    }
}

/// Count regular files under `target`, listing them into `list` when given.
/// `budget` is shared across targets and decremented per file. Foil's
/// quarantine folder is never counted.
pub fn count(target: &Path, budget: &mut u64, list: Option<&mut Listing>) -> FolderCount {
    count_except(
        target,
        budget,
        list,
        &crate::quarantine::Quarantine::default().skip_paths(),
        &|_, _| {},
    )
}

/// `count`, never entering the folders in `skip`, calling `tick(budget
/// left, folder)` for every folder it enters so a long walk can show
/// progress.
pub fn count_except(
    target: &Path,
    budget: &mut u64,
    list: Option<&mut Listing>,
    skip: &[PathBuf],
    tick: &dyn Fn(u64, &Path),
) -> FolderCount {
    let walker = Walker {
        skip: skip.to_vec(),
        mounts: std::fs::read_to_string("/proc/self/mountinfo")
            .map(|t| parse_mountinfo(&t))
            .unwrap_or_default(),
        tick,
    };
    walker.count(target, budget, list)
}

/// Filesystem types the walk enters when a folder inside a target is a
/// mount point of its own. Anything else (proc, sysfs, tmpfs, nfs, cifs,
/// sshfs…) is pseudo or remote, and left alone.
const DATA_FILESYSTEMS: &[&str] = &[
    "btrfs", "ext2", "ext3", "ext4", "xfs", "f2fs", "bcachefs", "zfs", "jfs", "reiserfs", "nilfs2",
    "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "hfsplus", "udf", "iso9660",
];

/// Filesystem type per mounted device, from `/proc/self/mountinfo`, keyed
/// by (major, minor) device number.
pub fn parse_mountinfo(text: &str) -> HashMap<(u64, u64), String> {
    text.lines()
        .filter_map(|l| {
            let (left, right) = l.split_once(" - ")?;
            let (major, minor) = left.split(' ').nth(2)?.split_once(':')?;
            let fstype = right.split(' ').next()?;
            Some((
                (major.parse().ok()?, minor.parse().ok()?),
                fstype.to_string(),
            ))
        })
        .collect()
}

/// (major, minor) of a Linux `st_dev`.
pub fn dev_numbers(dev: u64) -> (u64, u64) {
    (
        ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff),
        (dev & 0xff) | ((dev >> 12) & !0xff),
    )
}

/// Whether the walk may enter a directory on another device than its
/// parent: yes for a btrfs subvolume (a device of its own that is not
/// mounted) and for a mounted data filesystem, no for pseudo and network
/// filesystems.
pub fn may_cross(fstype: Option<&str>) -> bool {
    fstype.is_none_or(|t| DATA_FILESYSTEMS.contains(&t))
}

struct Walker<'a> {
    /// Folders never entered (the quarantine).
    skip: Vec<PathBuf>,
    /// Filesystem type per mounted device.
    mounts: HashMap<(u64, u64), String>,
    tick: &'a dyn Fn(u64, &Path),
}

fn is_special(ft: &std::fs::FileType) -> bool {
    use std::os::unix::fs::FileTypeExt;
    ft.is_socket() || ft.is_fifo() || ft.is_block_device() || ft.is_char_device()
}

impl Walker<'_> {
    fn skipped(&self, p: &Path) -> bool {
        self.skip.iter().any(|s| s == p)
    }

    fn count(
        &self,
        target: &Path,
        budget: &mut u64,
        mut list: Option<&mut Listing>,
    ) -> FolderCount {
        let mut out = FolderCount {
            path: target.display().to_string(),
            files: 0,
            children: Vec::new(),
            capped: false,
        };
        // The target itself may be a link (`~/Downloads` on another disk):
        // it was asked for by name, so it is followed. Links inside are not.
        let meta = match std::fs::metadata(target) {
            Ok(m) => m,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    out.files = 1;
                    if let Some(l) = list {
                        l.unread.push((target.to_path_buf(), true));
                    }
                }
                return out;
            }
        };
        if meta.is_file() {
            out.files = 1;
            if let Some(l) = list {
                l.push(target.to_path_buf(), Some(meta));
            }
            return out;
        }
        if !meta.is_dir() || self.skipped(target) {
            return out;
        }
        (self.tick)(*budget, target);
        let dev = meta.dev();
        let mut loose = 0;
        let mut subdirs = Vec::new();
        let (entries, whole) = read_sorted(target);
        if !whole {
            loose += 1;
            if let Some(l) = list.as_deref_mut() {
                l.unread.push((target.to_path_buf(), true));
            }
        }
        for entry in entries {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_file() {
                if *budget == 0 {
                    out.capped = true;
                    break;
                }
                *budget -= 1;
                loose += 1;
                if let Some(l) = list.as_deref_mut() {
                    l.push(entry.path(), entry.metadata().ok());
                }
            } else if ft.is_dir() && !self.skipped(&entry.path()) {
                subdirs.push(entry);
            } else if is_special(&ft)
                && let Some(l) = list.as_deref_mut()
            {
                l.special += 1;
            }
        }
        let mut children: Vec<(String, u64)> = Vec::new();
        for entry in subdirs {
            let mut n = 0;
            out.capped |= self.walk(&entry.path(), dev, budget, &mut n, list.as_deref_mut());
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

    /// Depth-first count of `dir`, whose parent is on device `parent_dev`;
    /// returns true when the budget ran out.
    fn walk(
        &self,
        dir: &Path,
        parent_dev: u64,
        budget: &mut u64,
        n: &mut u64,
        mut list: Option<&mut Listing>,
    ) -> bool {
        let mut stack = vec![(dir.to_path_buf(), parent_dev)];
        while let Some((d, parent_dev)) = stack.pop() {
            let dev = match std::fs::symlink_metadata(&d) {
                Ok(m) if m.is_dir() => m.dev(),
                _ => continue,
            };
            if dev != parent_dev
                && !may_cross(self.mounts.get(&dev_numbers(dev)).map(String::as_str))
            {
                continue;
            }
            (self.tick)(*budget, &d);
            let (entries, whole) = read_sorted(&d);
            if !whole {
                *n += 1;
                if let Some(l) = list.as_deref_mut() {
                    l.unread.push((d.clone(), true));
                }
            }
            for entry in entries {
                // DirEntry::file_type does not follow symlinks.
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_file() {
                    if *budget == 0 {
                        return true;
                    }
                    *budget -= 1;
                    *n += 1;
                    if let Some(l) = list.as_deref_mut() {
                        l.push(entry.path(), entry.metadata().ok());
                    }
                } else if ft.is_dir() {
                    let p = entry.path();
                    if !self.skipped(&p) {
                        stack.push((p, dev));
                    }
                } else if is_special(&ft)
                    && let Some(l) = list.as_deref_mut()
                {
                    l.special += 1;
                }
            }
        }
        false
    }
}

/// What is in `dir`, by name, and whether that is all of it: false when the
/// folder could not be read (one that is gone holds nothing).
fn read_sorted(dir: &Path) -> (Vec<std::fs::DirEntry>, bool) {
    let mut v = Vec::new();
    let mut whole = true;
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for e in entries {
                match e {
                    Ok(e) => v.push(e),
                    Err(_) => whole = false,
                }
            }
        }
        Err(e) => whole = e.kind() == std::io::ErrorKind::NotFound,
    }
    v.sort_by_key(|e| e.file_name());
    (v, whole)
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
        std::os::unix::net::UnixListener::bind(t.join("b/socket")).unwrap();
        let mut budget = MAX_FILES;
        let mut list = Listing::default();
        let dirs = std::cell::Cell::new(0);
        let c = count_except(t, &mut budget, Some(&mut list), &[], &|_, _| {
            dirs.set(dirs.get() + 1)
        });
        assert_eq!(dirs.get(), 4, "a tick per folder");
        assert_eq!(list.special, 1, "the socket is seen, not listed");
        assert_eq!(list.files[0].1.size, 1, "with its stamp");
        let list = list.files;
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
    fn a_folder_that_cannot_be_opened_is_noted_and_a_linked_target_is_followed() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        touch(&t.join("real/sub/a"));
        std::os::unix::fs::symlink(t.join("real"), t.join("link")).unwrap();
        let look = |p: &Path| {
            let mut list = Listing::default();
            let c = count_except(p, &mut 100, Some(&mut list), &[], &|_, _| {});
            (c.files, list)
        };
        let (n, list) = look(&t.join("link"));
        assert_eq!(n, 1);
        assert_eq!(list.files[0].0, t.join("link/sub/a"));
        let closed = t.join("real/sub");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root opens everything.
        if std::fs::read_dir(&closed).is_err() {
            for (target, at) in [
                (t.join("real"), closed.clone()),
                (closed.clone(), closed.clone()),
            ] {
                let (n, list) = look(&target);
                assert_eq!(list.unread, [(at, true)]);
                assert_eq!((n, list.files.len()), (1, 0));
            }
        }
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn a_file_written_over_with_its_time_put_back_has_another_stamp() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("f");
        std::fs::write(&p, "good").unwrap();
        let stamp = || FileStamp::of(&std::fs::metadata(&p).unwrap());
        let before = stamp();
        assert_eq!(before, stamp());
        let was = std::fs::metadata(&p).unwrap().modified().unwrap();
        // The kernel's clock for this moves every few milliseconds.
        std::thread::sleep(std::time::Duration::from_millis(30));
        std::fs::write(&p, "evil").unwrap();
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        f.set_modified(was).unwrap();
        let after = stamp();
        assert_eq!(
            (after.size, after.mtime, after.nsec, after.ino),
            (before.size, before.mtime, before.nsec, before.ino),
            "all that can be put back is"
        );
        assert_ne!(after, before);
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
    fn the_quarantine_is_never_counted_or_listed() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        for f in ["Downloads/a", "foil/quarantine/1-eicar.com", "foil/keep"] {
            touch(&t.join(f));
        }
        let w = Walker {
            skip: vec![t.join("foil/quarantine")],
            mounts: HashMap::new(),
            tick: &|_, _| {},
        };
        let mut budget = MAX_FILES;
        let mut list = Listing::default();
        let c = w.count(t, &mut budget, Some(&mut list));
        assert_eq!(c.files, 2);
        assert!(
            list.files
                .iter()
                .all(|(p, _)| !p.starts_with(t.join("foil/quarantine")))
        );
        let mut budget = MAX_FILES;
        assert_eq!(
            w.count(&t.join("foil/quarantine"), &mut budget, None).files,
            0
        );
    }

    #[test]
    fn reads_filesystem_types_per_device() {
        let text = "\
22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,subvol=/@
23 22 0:22 / /proc rw,nosuid shared:5 - proc proc rw
40 22 8:1 / /home/me/My\\040Disk rw shared:9 - ext4 /dev/sda1 rw
41 22 0:36 / /home/me/nas rw shared:10 - nfs4 server:/x rw
42 22 0:37 / /home/me/odd rw shared:11 opt:1 - fuse.sshfs host: rw
";
        let m = parse_mountinfo(text);
        assert_eq!(m[&(0, 21)], "btrfs");
        assert_eq!(m[&(8, 1)], "ext4");
        assert_eq!(m[&(0, 37)], "fuse.sshfs", "optional fields");
        assert_eq!(dev_numbers(0x801), (8, 1));
        assert_eq!(dev_numbers(0x16), (0, 22));
        assert!(
            may_cross(None),
            "a btrfs subvolume is no mount point of its own"
        );
        assert!(may_cross(Some("ext4")) && may_cross(Some("btrfs")));
        for t in ["proc", "sysfs", "tmpfs", "nfs4", "cifs", "fuse.sshfs"] {
            assert!(!may_cross(Some(t)), "{t}");
        }
    }

    #[test]
    fn walks_into_a_nested_filesystem_only_when_it_holds_data() {
        // A real second data filesystem cannot be made in a test; /proc is
        // a pseudo one and must never be entered from a folder on /.
        let w = Walker {
            skip: vec![],
            mounts: std::fs::read_to_string("/proc/self/mountinfo")
                .map(|t| parse_mountinfo(&t))
                .unwrap_or_default(),
            tick: &|_, _| {},
        };
        let mut n = 0;
        let mut budget = 10;
        let root_dev = std::fs::metadata("/").unwrap().dev();
        assert!(!w.walk(Path::new("/proc"), root_dev, &mut budget, &mut n, None));
        assert_eq!(n, 0, "proc is not walked");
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
