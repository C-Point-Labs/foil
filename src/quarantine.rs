//! Foil's quarantine: detected files moved out of reach, read-only and
//! never executable, with a private index so each one can be put back where
//! it came from or deleted for good.
//!
//! The folder (`~/.local/share/foil/quarantine`, or `FOIL_QUARANTINE_DIR`)
//! is 0700; every file in it is 0400. `index.json` (0600) records, per file,
//! the original path (bytes-exact), SHA-256, signature, size, original mode
//! and when it was quarantined. Changes to the index hold `index.json.lock`.
//! Scans never look inside the folder (see `folders::count` and
//! `scan::command_for`).

use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const INDEX: &str = "index.json";

/// What a file is recorded as when no scan flagged it: its owner moved it
/// here from a running program's page.
pub const BY_HAND: &str = "moved by you";

/// One quarantined file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Its file name inside the quarantine; what `restore` and `delete` take.
    pub id: String,
    /// Where it came from, as shown. Empty when Foil does not know (a file
    /// quarantined by a Foil from before the index).
    pub original: String,
    /// The exact bytes of the original path when they are not valid UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_raw: Option<Vec<u8>>,
    pub signature: String,
    #[serde(default)]
    pub sha256: Option<String>,
    pub size: u64,
    /// Unix seconds when it was quarantined.
    pub time: u64,
    /// Permission bits it had, given back on restore.
    pub mode: u32,
}

impl Entry {
    /// The original path, bytes-exact; `None` when unknown.
    pub fn original_path(&self) -> Option<PathBuf> {
        use std::os::unix::ffi::OsStringExt;
        match &self.original_raw {
            Some(raw) => Some(PathBuf::from(std::ffi::OsString::from_vec(raw.clone()))),
            None if self.original.is_empty() => None,
            None => Some(PathBuf::from(&self.original)),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Index {
    #[serde(default)]
    entries: Vec<Entry>,
    /// Files deleted from here while a program still ran from them: without
    /// this Foil would take its own deletion for a program that hides.
    /// Forgotten once nothing runs from them any more.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    gone: Vec<Gone>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Gone {
    entry: Entry,
    /// Unix seconds when it was deleted.
    deleted: u64,
}

/// What Foil itself did with the program file of a program that still runs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Held {
    /// Its name inside the quarantine.
    pub id: String,
    /// Where it came from; `None` when Foil does not know any more.
    pub original: Option<String>,
    /// What the scanner flagged it as; `None` when no scan did.
    pub flagged: Option<String>,
    /// The user moved it here from the program's page. False together with
    /// no `flagged`: Foil does not know any more why it is here.
    pub by_hand: bool,
    /// Unix seconds when it was moved; 0 when not known.
    pub moved: u64,
    /// It was deleted from the quarantine since.
    pub deleted: bool,
    /// Unix seconds when, if Foil knows.
    pub deleted_at: Option<u64>,
}

impl Held {
    fn of(e: &Entry, deleted: bool, deleted_at: Option<u64>) -> Held {
        let by_hand = e.signature == BY_HAND;
        Held {
            id: e.id.clone(),
            original: (!e.original.is_empty()).then(|| e.original.clone()),
            flagged: (!by_hand && !e.signature.is_empty()).then(|| e.signature.clone()),
            by_hand,
            moved: e.time,
            deleted,
            deleted_at,
        }
    }
}

/// The quarantine's index, read once to look up many programs.
#[derive(Debug, Default)]
pub struct Lookup {
    dirs: Vec<PathBuf>,
    index: Index,
}

impl Lookup {
    /// What Foil did with the file behind `exe` (`/proc/<pid>/exe` as the
    /// kernel reads it, " (deleted)" included); `None` for any other
    /// program.
    pub fn held(&self, exe: &str) -> Option<Held> {
        let (path, deleted) = match exe.strip_suffix(" (deleted)") {
            Some(p) => (p, true),
            None => (exe, false),
        };
        // Moved within one filesystem, the kernel follows the file here.
        let inside = self
            .dirs
            .iter()
            .find_map(|d| Path::new(path).strip_prefix(d).ok()?.to_str())
            .filter(|id| plain_id(id));
        let is = |e: &Entry| match inside {
            Some(id) => e.id == id,
            // Copied here from another filesystem, the program runs from
            // the original, which that move deleted.
            None => deleted && e.original == path,
        };
        if let Some(e) = self.index.entries.iter().rev().find(|e| is(e)) {
            return Some(Held::of(e, deleted && inside.is_some(), None));
        }
        if let Some(g) = self.index.gone.iter().rev().find(|g| is(&g.entry)) {
            return Some(Held::of(&g.entry, true, Some(g.deleted)));
        }
        // Deleted by a Foil that kept no note of it: its name still says
        // that it was here, and since when.
        let id = inside?;
        Some(Held {
            id: id.to_string(),
            original: None,
            flagged: None,
            by_hand: false,
            moved: id
                .split_once('-')
                .and_then(|(t, _)| t.parse().ok())
                .unwrap_or(0),
            deleted,
            deleted_at: None,
        })
    }
}

/// The quarantine folder.
#[derive(Debug, Clone)]
pub struct Quarantine {
    dir: PathBuf,
}

impl Default for Quarantine {
    /// `FOIL_QUARANTINE_DIR`, or `~/.local/share/foil/quarantine`.
    fn default() -> Quarantine {
        let dir = std::env::var_os("FOIL_QUARANTINE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_default()
                    .join(".local/share/foil/quarantine")
            });
        Quarantine { dir }
    }
}

/// Moves a file; `rename` is a parameter so tests can act as if the two
/// places were on different filesystems.
type Rename<'a> = dyn Fn(&Path, &Path) -> std::io::Result<()> + 'a;

impl Quarantine {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn at(dir: impl Into<PathBuf>) -> Quarantine {
        Quarantine { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The folder as written and as resolved, for scans to leave out.
    pub fn skip_paths(&self) -> Vec<PathBuf> {
        let mut v = vec![self.dir.clone()];
        if let Ok(c) = self.dir.canonicalize()
            && c != self.dir
        {
            v.push(c);
        }
        v
    }

    /// Whether `path` lies inside the quarantine.
    pub fn holds(&self, path: &Path) -> bool {
        self.skip_paths().iter().any(|d| path.starts_with(d))
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join(INDEX)
    }

    fn load(&self) -> Index {
        std::fs::read(self.index_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// The index, to look up which running programs' files are here.
    pub fn lookup(&self) -> Lookup {
        Lookup {
            dirs: self.skip_paths(),
            index: self.load(),
        }
    }

    fn save(&self, index: &Index) -> std::io::Result<()> {
        crate::expected::write_private(&self.index_path(), &serde_json::to_vec_pretty(index)?)
    }

    fn create_dir(&self) -> std::io::Result<()> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))
    }

    /// Every quarantined file, newest first. Files without an index entry
    /// (from an older Foil) are listed too, with an unknown origin.
    pub fn list(&self) -> Vec<Entry> {
        let index = self.load();
        let mut out: Vec<Entry> = index
            .entries
            .into_iter()
            .filter(|e| self.dir.join(&e.id).is_file())
            .collect();
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !plain_id(&name) || out.iter().any(|e| e.id == name) {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_file() {
                continue;
            }
            out.push(Entry {
                id: name,
                original: String::new(),
                original_raw: None,
                signature: String::new(),
                sha256: None,
                size: meta.len(),
                time: meta.mtime().max(0) as u64,
                mode: 0o600,
            });
        }
        out.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| a.id.cmp(&b.id)));
        out
    }

    /// Move `path` (a regular file, never a link) into the quarantine,
    /// read-only, and record it. `sha256` is computed when not given.
    pub fn add(
        &self,
        path: &Path,
        signature: &str,
        sha256: Option<String>,
    ) -> std::io::Result<Entry> {
        self.add_with(path, signature, sha256, &|a, b| std::fs::rename(a, b))
    }

    fn add_with(
        &self,
        path: &Path,
        signature: &str,
        sha256: Option<String>,
        rename: &Rename,
    ) -> std::io::Result<Entry> {
        use std::os::unix::ffi::OsStrExt;
        // From here on it is this one file, whatever happens to its name.
        let file = Pinned::open(path)?;
        let meta = file.meta.clone();
        if !meta.is_file() {
            return Err(std::io::Error::other(
                "only regular files can be quarantined",
            ));
        }
        self.create_dir()?;
        crate::expected::with_lock(&self.index_path(), || {
            let sha256 = sha256.or_else(|| crate::scan::sha256_file(&file.path()));
            let mode = meta.mode() & 0o7777;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".into());
            let time = crate::scan::now();
            let dest = reserve(&self.dir, time, &name)?;
            // Strip execute and write bits before moving, so it is never runnable.
            if let Err(e) = file.chmod(0o400) {
                let _ = std::fs::remove_file(&dest);
                return Err(e);
            }
            if let Err(e) = take(&file, path, &dest, rename) {
                let _ = file.chmod(mode);
                return Err(e);
            }
            let raw = path.as_os_str().as_bytes();
            let entry = Entry {
                id: dest
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                original: path.to_string_lossy().into_owned(),
                original_raw: std::str::from_utf8(raw).is_err().then(|| raw.to_vec()),
                signature: signature.to_string(),
                sha256,
                size: meta.len(),
                time,
                mode,
            };
            let mut index = self.load();
            index.entries.retain(|e| e.id != entry.id);
            index.entries.push(entry.clone());
            if let Err(e) = self.save(&index) {
                // Unrecorded, it could never be restored: put it back.
                if move_into(&dest, path, rename).is_ok() {
                    let _ = Pinned::open(path).and_then(|f| f.chmod(mode));
                }
                return Err(e);
            }
            Ok(entry)
        })
    }

    /// Put a quarantined file back where it came from, with its old
    /// permissions. Refuses when something already exists there or its
    /// folder is gone; nothing is overwritten. Returns where it went.
    pub fn restore(&self, id: &str) -> std::io::Result<PathBuf> {
        self.restore_with(id, &|a, b| std::fs::rename(a, b))
    }

    fn restore_with(&self, id: &str, rename: &Rename) -> std::io::Result<PathBuf> {
        crate::expected::with_lock(&self.index_path(), || {
            let mut index = self.load();
            let entry = index
                .entries
                .iter()
                .find(|e| e.id == id)
                .cloned()
                .ok_or_else(|| {
                    std::io::Error::other(if plain_id(id) && self.dir.join(id).is_file() {
                        UNKNOWN_ORIGIN
                    } else {
                        "That file is not in the quarantine."
                    })
                })?;
            let Some(original) = entry.original_path() else {
                return Err(std::io::Error::other(UNKNOWN_ORIGIN));
            };
            let held = self.dir.join(&entry.id);
            if !held.is_file() {
                return Err(std::io::Error::other("The quarantined file is gone."));
            }
            if let Some(parent) = original.parent()
                && !parent.is_dir()
            {
                return Err(std::io::Error::other(folder_gone(parent)));
            }
            // Claim the name first, so nothing that appears meanwhile is
            // overwritten.
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&original)
            {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    return Err(std::io::Error::other(already_there(&original)));
                }
                Err(e) => return Err(e),
            }
            if let Err(e) = move_into(&held, &original, rename) {
                let _ = std::fs::remove_file(&original);
                return Err(e);
            }
            Pinned::open(&original)?.chmod(entry.mode)?;
            index.entries.retain(|e| e.id != entry.id);
            self.save(&index)?;
            Ok(original)
        })
    }

    /// Why `restore` would refuse `entry` now, in the sentence it would
    /// use: Foil does not know where it came from, its folder is gone, or
    /// something else is at its old place. `None` when it can go back.
    pub fn restore_blocker(&self, entry: &Entry) -> Option<String> {
        let Some(original) = entry.original_path() else {
            return Some(UNKNOWN_ORIGIN.into());
        };
        if let Some(parent) = original.parent()
            && !parent.is_dir()
        {
            return Some(folder_gone(parent));
        }
        if std::fs::symlink_metadata(&original).is_ok() {
            return Some(already_there(&original));
        }
        None
    }

    /// Delete every quarantined file for good; how many went. Stops at the
    /// first that cannot be deleted.
    pub fn delete_all(&self) -> std::io::Result<usize> {
        let ids: Vec<String> = self.list().into_iter().map(|e| e.id).collect();
        for id in &ids {
            self.delete(id)?;
        }
        Ok(ids.len())
    }

    /// Delete a quarantined file for good. A program that still runs from it
    /// is remembered, so Foil can say what became of its file.
    pub fn delete(&self, id: &str) -> std::io::Result<()> {
        if !plain_id(id) {
            return Err(std::io::Error::other("That file is not in the quarantine."));
        }
        crate::expected::with_lock(&self.index_path(), || {
            let mut index = self.load();
            let known = index.entries.iter().any(|e| e.id == id);
            let exes = running_exes(Path::new("/proc"));
            let look = self.lookup();
            let runs = |id: &str| {
                exes.iter()
                    .any(|x| look.held(x).is_some_and(|h| h.id == id))
            };
            let still = runs(id);
            match std::fs::remove_file(self.dir.join(id)) {
                Err(e) if e.kind() == ErrorKind::NotFound && !known => {
                    return Err(std::io::Error::other("That file is not in the quarantine."));
                }
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            if known {
                index.gone.retain(|g| runs(&g.entry.id));
                if still && let Some(e) = index.entries.iter().find(|e| e.id == id) {
                    index.gone.push(Gone {
                        entry: e.clone(),
                        deleted: crate::scan::now(),
                    });
                }
                index.entries.retain(|e| e.id != id);
                self.save(&index)?;
            }
            Ok(())
        })
    }
}

/// The program file of every process Foil may read, as the kernel has it.
fn running_exes(proc: &Path) -> Vec<String> {
    std::fs::read_dir(proc)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(|c: char| c.is_ascii_digit())
        })
        .filter_map(|e| std::fs::read_link(e.path().join("exe")).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

const UNKNOWN_ORIGIN: &str =
    "Foil does not know where this file came from, so it cannot put it back.";

fn folder_gone(parent: &Path) -> String {
    format!(
        "The folder {} no longer exists, so Foil cannot put the file back.",
        parent.display()
    )
}

fn already_there(original: &Path) -> String {
    format!(
        "There is already a file at {}; Foil does not overwrite it.",
        original.display()
    )
}

/// A quarantined file's name: `{time}-…`, no folders (so never the index,
/// its lock or a temporary file).
fn plain_id(id: &str) -> bool {
    id.starts_with(|c: char| c.is_ascii_digit()) && !id.contains('/')
}

/// The file name in a quarantined file's name: "t3" of "1798122949-t3".
pub fn name_in(id: &str) -> &str {
    let rest = id.split_once('-').map_or(id, |x| x.1);
    // `{time}-{n}-{name}` when two had one name in one second.
    match rest.split_once('-') {
        Some((n, name)) if n.chars().all(|c| c.is_ascii_digit()) => name,
        _ => rest,
    }
}

/// Claim a new name `{time}-{name}` (or `{time}-{n}-{name}` when taken) in
/// `dir` by creating it empty, so two files never land on one name.
fn reserve(dir: &Path, time: u64, name: &str) -> std::io::Result<PathBuf> {
    // Keep within the 255-byte name limit.
    let mut name = name.to_string();
    while name.len() > 200 {
        name.pop();
    }
    for n in 0..10_000u32 {
        let candidate = if n == 0 {
            dir.join(format!("{time}-{name}"))
        } else {
            dir.join(format!("{time}-{n}-{name}"))
        };
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(_) => return Ok(candidate),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no free name in the quarantine"))
}

const O_PATH: i32 = 0o10000000;
/// "Do not follow a link"; its number differs per processor.
const O_NOFOLLOW: i32 = if cfg!(any(target_arch = "aarch64", target_arch = "arm")) {
    0o100000
} else {
    0o400000
};

/// One file, held on to by a descriptor: a name can come to mean another
/// file (or a link to one) at any moment, this cannot. Opened without
/// reading, so a file its owner may not read can be held too.
struct Pinned {
    file: std::fs::File,
    meta: std::fs::Metadata,
}

impl Pinned {
    /// What is at `path` itself: a link is opened as the link it is.
    fn open(path: &Path) -> std::io::Result<Pinned> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_PATH | O_NOFOLLOW)
            .open(path)?;
        let meta = file.metadata()?;
        Ok(Pinned { file, meta })
    }

    /// A path that leads to exactly this file, whatever it is called now.
    fn path(&self) -> PathBuf {
        use std::os::fd::AsRawFd;
        // By number, not "self": sha256sum, a process of its own, reads it.
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.file.as_raw_fd()
        ))
    }

    /// Set its permissions. Never a link's: that would be its target's.
    fn chmod(&self, mode: u32) -> std::io::Result<()> {
        if !self.meta.is_file() {
            return Err(changed());
        }
        std::fs::set_permissions(self.path(), std::fs::Permissions::from_mode(mode))
    }

    /// Whether `path` is this file (and no link to it).
    fn is_at(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path)
            .is_ok_and(|m| (m.dev(), m.ino()) == (self.meta.dev(), self.meta.ino()))
    }
}

fn changed() -> std::io::Error {
    std::io::Error::other(
        "The file was replaced by another one while Foil was moving it, so Foil left it alone. Scan again.",
    )
}

/// Move `file`, last seen at `path`, onto `dest` (a placeholder), and make
/// sure that it is this file that arrived. When not, everything is put back
/// and the placeholder is gone.
fn take(file: &Pinned, path: &Path, dest: &Path, rename: &Rename) -> std::io::Result<()> {
    let drop_dest = |e| {
        let _ = std::fs::remove_file(dest);
        Err(e)
    };
    if !file.is_at(path) {
        return drop_dest(changed());
    }
    match rename(path, dest) {
        Ok(()) if file.is_at(dest) => file.chmod(0o400),
        Ok(()) => {
            // Something else took the name just before: back with it, unless
            // the name is taken again. Then it stays here, listed.
            if std::fs::symlink_metadata(path).is_err() {
                let _ = std::fs::rename(dest, path);
            }
            Err(changed())
        }
        Err(e) if crosses(&e) => {
            let copied = std::fs::copy(file.path(), dest)
                .and_then(|_| std::fs::File::open(dest)?.sync_all())
                .and_then(|()| Pinned::open(dest)?.chmod(0o400))
                .and_then(|()| {
                    if file.is_at(path) {
                        std::fs::remove_file(path)
                    } else {
                        Err(changed())
                    }
                });
            copied.or_else(drop_dest)
        }
        Err(e) => drop_dest(e),
    }
}

/// The two places are on different filesystems.
fn crosses(e: &std::io::Error) -> bool {
    e.kind() == ErrorKind::CrossesDevices || e.raw_os_error() == Some(18)
}

/// Move `from` onto `to` (a placeholder this module created). Across
/// filesystems: copy, flush, then remove the original; when the original
/// cannot be removed, the copy is taken back and the move fails.
fn move_into(from: &Path, to: &Path, rename: &Rename) -> std::io::Result<()> {
    match rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if crosses(&e) => {
            std::fs::copy(from, to)?;
            std::fs::File::open(to)?.sync_all()?;
            if let Err(e) = std::fs::remove_file(from) {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(to);
                return Err(e);
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn setup() -> (tempfile::TempDir, Quarantine) {
        let tmp = tempfile::tempdir().unwrap();
        let q = Quarantine::at(tmp.path().join("q"));
        (tmp, q)
    }

    fn cross_device(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::from_raw_os_error(18))
    }

    #[test]
    fn quarantine_moves_locks_and_records_the_file() {
        let (tmp, q) = setup();
        let f = tmp.path().join("bad.sh");
        std::fs::write(&f, "echo hi").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = q.add(&f, "Eicar", None).unwrap();
        assert!(!f.exists());
        let held = q.dir().join(&e.id);
        assert_eq!(mode(&held), 0o400);
        assert_eq!(mode(q.dir()), 0o700);
        assert_eq!(mode(&q.dir().join(INDEX)), 0o600);
        assert_eq!(e.original_path(), Some(f.clone()));
        assert_eq!(e.mode, 0o755);
        assert_eq!(e.size, 7);
        assert_eq!(e.signature, "Eicar");
        assert_eq!(e.sha256.as_deref().map(str::len), Some(64));
        assert_eq!(q.list(), vec![e]);
    }

    #[test]
    fn two_files_with_one_name_in_one_second_both_survive() {
        let (tmp, q) = setup();
        let mut ids = Vec::new();
        for (dir, body) in [("a", "first"), ("b", "second"), ("c", "third")] {
            let f = tmp.path().join(dir).join("setup.exe");
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, body).unwrap();
            ids.push(q.add(&f, "X", Some("h".into())).unwrap().id);
        }
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 3, "unique names: {ids:?}");
        let mut bodies: Vec<String> = ids
            .iter()
            .map(|id| std::fs::read_to_string(q.dir().join(id)).unwrap())
            .collect();
        bodies.sort();
        assert_eq!(bodies, ["first", "second", "third"]);
        assert_eq!(q.list().len(), 3);
    }

    #[test]
    fn restore_puts_it_back_with_its_mode_and_never_overwrites() {
        let (tmp, q) = setup();
        let f = tmp.path().join("tool");
        std::fs::write(&f, "#!/bin/sh").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o750)).unwrap();
        let e = q.add(&f, "X", None).unwrap();

        std::fs::write(&f, "a new file with that name").unwrap();
        let err = q.restore(&e.id).unwrap_err().to_string();
        assert!(err.contains("already a file"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            "a new file with that name"
        );
        assert!(q.dir().join(&e.id).exists(), "still quarantined");

        std::fs::remove_file(&f).unwrap();
        assert_eq!(q.restore(&e.id).unwrap(), f);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "#!/bin/sh");
        assert_eq!(mode(&f), 0o750);
        assert!(q.list().is_empty());
        assert!(q.restore(&e.id).is_err(), "only once");
    }

    #[test]
    fn restore_refuses_when_the_folder_is_gone() {
        let (tmp, q) = setup();
        let d = tmp.path().join("gone");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("f"), "x").unwrap();
        let e = q.add(&d.join("f"), "X", None).unwrap();
        std::fs::remove_dir(&d).unwrap();
        let err = q.restore(&e.id).unwrap_err().to_string();
        assert!(err.contains("no longer exists"), "{err}");
        assert_eq!(q.list().len(), 1);
    }

    #[test]
    fn delete_removes_for_good() {
        let (tmp, q) = setup();
        let f = tmp.path().join("f");
        std::fs::write(&f, "x").unwrap();
        let e = q.add(&f, "X", None).unwrap();
        q.delete(&e.id).unwrap();
        assert!(!q.dir().join(&e.id).exists());
        assert!(q.list().is_empty());
        assert!(q.delete(&e.id).is_err());
        for bad in ["../f", "index.json", ".index.json.lock", ""] {
            assert!(q.delete(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn across_filesystems_it_copies_then_removes_both_ways() {
        let (tmp, q) = setup();
        let f = tmp.path().join("far");
        std::fs::write(&f, "payload").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = q.add_with(&f, "X", None, &cross_device).unwrap();
        assert!(!f.exists());
        let held = q.dir().join(&e.id);
        assert_eq!(std::fs::read_to_string(&held).unwrap(), "payload");
        assert_eq!(mode(&held), 0o400);
        assert_eq!(q.restore_with(&e.id, &cross_device).unwrap(), f);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "payload");
        assert_eq!(mode(&f), 0o644);
        assert!(!held.exists());
    }

    #[test]
    fn a_failed_move_leaves_the_file_where_it_was() {
        let (tmp, q) = setup();
        let f = tmp.path().join("stay");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        let refuse = |_: &Path, _: &Path| -> std::io::Result<()> {
            Err(std::io::Error::from(ErrorKind::PermissionDenied))
        };
        assert!(q.add_with(&f, "X", None, &refuse).is_err());
        assert_eq!(mode(&f), 0o640, "mode given back");
        assert!(q.list().is_empty(), "no placeholder left: {:?}", q.list());
    }

    #[test]
    fn a_real_second_filesystem_when_there_is_one() {
        // /dev/shm is tmpfs on most systems; skip when it is the same
        // filesystem as the temporary folder.
        let shm = Path::new("/dev/shm");
        let (tmp, _) = setup();
        let Ok(far) = tempfile::tempdir_in(shm) else {
            return;
        };
        if std::fs::metadata(far.path()).unwrap().dev()
            == std::fs::metadata(tmp.path()).unwrap().dev()
        {
            return;
        }
        let q = Quarantine::at(tmp.path().join("q"));
        let f = far.path().join("x");
        std::fs::write(&f, "far away").unwrap();
        let e = q.add(&f, "X", None).unwrap();
        assert!(!f.exists());
        assert_eq!(q.restore(&e.id).unwrap(), f);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "far away");
    }

    #[test]
    fn non_utf8_paths_are_kept_exactly() {
        use std::os::unix::ffi::OsStrExt;
        let (tmp, q) = setup();
        let f = tmp.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9.exe"));
        std::fs::write(&f, "x").unwrap();
        let e = q.add(&f, "X", None).unwrap();
        assert_eq!(e.original_raw.as_deref(), Some(f.as_os_str().as_bytes()));
        assert_eq!(q.restore(&e.id).unwrap(), f);
        assert!(f.exists());
    }

    #[test]
    fn files_from_before_the_index_are_listed_but_not_restorable() {
        let (_tmp, q) = setup();
        q.create_dir().unwrap();
        std::fs::write(q.dir().join("1700000000-old.exe"), "x").unwrap();
        let l = q.list();
        assert_eq!(l.len(), 1);
        assert!(l[0].original.is_empty());
        assert!(q.restore_blocker(&l[0]).is_some());
        let err = q.restore("1700000000-old.exe").unwrap_err().to_string();
        assert!(err.contains("does not know"), "{err}");
        q.delete("1700000000-old.exe").unwrap();
        assert!(q.list().is_empty());
    }

    #[test]
    fn the_window_learns_why_a_file_cannot_go_back_before_it_tries() {
        let (tmp, q) = setup();
        let f = tmp.path().join("doc.exe");
        std::fs::write(&f, "x").unwrap();
        let e = q.add(&f, "X", None).unwrap();
        assert_eq!(q.restore_blocker(&e), None);
        std::fs::write(&f, "another file with that name").unwrap();
        let why = q.restore_blocker(&e).unwrap();
        assert!(why.starts_with("There is already a file at"), "{why}");
        // The same sentence restore itself refuses with.
        assert_eq!(q.restore(&e.id).unwrap_err().to_string(), why);
        let unknown = Entry {
            original: String::new(),
            ..e.clone()
        };
        assert!(
            q.restore_blocker(&unknown)
                .unwrap()
                .contains("does not know")
        );
    }

    #[test]
    fn delete_all_empties_the_quarantine_and_says_how_many() {
        let (tmp, q) = setup();
        for n in ["a", "b", "c"] {
            let f = tmp.path().join(n);
            std::fs::write(&f, n).unwrap();
            q.add(&f, "X", Some("h".into())).unwrap();
        }
        assert_eq!(q.delete_all().unwrap(), 3);
        assert!(q.list().is_empty());
        assert_eq!(q.delete_all().unwrap(), 0);
    }

    #[test]
    fn refuses_links_and_folders() {
        let (tmp, q) = setup();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
        assert!(q.add(&link, "X", None).is_err());
        assert!(q.add(tmp.path(), "X", None).is_err());
    }

    #[test]
    fn a_link_put_in_the_files_place_never_reaches_what_it_points_to() {
        let (tmp, q) = setup();
        let f = tmp.path().join("bad");
        let precious = tmp.path().join("precious");
        std::fs::write(&precious, "mine").unwrap();
        std::fs::set_permissions(&precious, std::fs::Permissions::from_mode(0o640)).unwrap();
        // The name turns into a link right before the move, on one
        // filesystem and across two.
        let swap = || {
            std::fs::rename(&f, tmp.path().join("moved-away")).unwrap();
            std::os::unix::fs::symlink(&precious, &f).unwrap();
        };
        let near = |a: &Path, b: &Path| {
            swap();
            std::fs::rename(a, b)
        };
        let far = |a: &Path, b: &Path| {
            swap();
            cross_device(a, b)
        };
        let ways: [&Rename; 2] = [&near, &far];
        for rename in ways {
            std::fs::write(&f, "bad").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
            let e = q.add_with(&f, "X", None, rename).unwrap_err();
            assert!(e.to_string().contains("replaced"), "{e}");
            assert_eq!(std::fs::read_to_string(&precious).unwrap(), "mine");
            assert_eq!(mode(&precious), 0o640, "its permissions stay");
            assert!(f.is_symlink(), "the link is back where it was");
            assert_eq!(mode(&tmp.path().join("moved-away")), 0o755);
            assert!(q.list().is_empty(), "{:?}", q.list());
            std::fs::remove_file(&f).unwrap();
            std::fs::remove_file(tmp.path().join("moved-away")).unwrap();
        }
    }

    #[test]
    fn a_file_its_owner_may_not_read_goes_too() {
        let (tmp, q) = setup();
        let f = tmp.path().join("tool");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o111)).unwrap();
        let e = q.add(&f, "X", None).unwrap();
        assert_eq!((e.mode, mode(&q.dir().join(&e.id))), (0o111, 0o400));
        q.restore(&e.id).unwrap();
        assert_eq!(mode(&f), 0o111);
    }
}
