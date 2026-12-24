//! Files a scan found clean, so the next scan can skip the unchanged ones.
//!
//! `$XDG_STATE_HOME/foil/scan-cache` (0600) holds, per file, its size,
//! modification time, inode and change time when it was scanned clean, and
//! the version of the signatures it was scanned with. A file whose stamp still matches is
//! skipped; any change scans it again. New signatures make the whole cache
//! void. Findings, unreadable files and errors are never cached. At most
//! `MAX_ENTRIES` files are kept. A full scan ignores the cache.
//!
//! A scan only changes what it covered: a finished scan of a folder
//! replaces that folder's files, and everything else stays, so scanning one
//! file or one folder never makes the next scan of the others start over.
//! A scan of single files, or one that was stopped, only adds lines; the
//! next finished scan of a folder writes the file afresh. Several Foil
//! processes may share it (the window, `foil --scan`, the background
//! watch): every change holds `.scan-cache.lock`.
//!
//! Format: a first line `foil-scan-cache 2 <version>`, then one line per
//! file, `size mtime nsec ino ctime nsec path`, with `\` and newlines in the
//! path written as `\\` and `\n`. A later line for the same path wins. A
//! file in another format (1 had no change time) is void as a whole.

use crate::folders::FileStamp;
use std::collections::HashMap;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const MAX_ENTRIES: usize = crate::folders::MAX_FILES as usize;
const MAGIC: &str = "foil-scan-cache 2";

pub fn path() -> PathBuf {
    crate::scan::state_dir().join("scan-cache")
}

#[derive(Debug, Default)]
pub struct ScanCache {
    entries: HashMap<Vec<u8>, FileStamp>,
}

impl ScanCache {
    /// The cache at `path` when it was written for signatures `version`;
    /// empty otherwise (missing, unreadable, or older signatures).
    pub fn load(path: &Path, version: &str) -> ScanCache {
        let Ok(bytes) = std::fs::read(path) else {
            return ScanCache::default();
        };
        let mut lines = bytes.split(|b| *b == b'\n');
        let header = lines.next().unwrap_or_default();
        if header != format!("{MAGIC} {version}").as_bytes() {
            return ScanCache::default();
        }
        let mut entries = HashMap::new();
        for line in lines {
            if let Some((p, s)) = parse_line(line) {
                entries.insert(p, s);
            }
            if entries.len() >= MAX_ENTRIES {
                break;
            }
        }
        ScanCache { entries }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether `path` was scanned clean as it is now.
    pub fn unchanged(&self, path: &Path, now: &FileStamp) -> bool {
        self.entries.get(path.as_os_str().as_bytes()) == Some(now)
    }
}

/// Whether the file at `path` is on record as scanned clean in the state
/// it is in now, whichever signatures that was with. Reads the record line
/// by line and keeps nothing: for a question about one file.
pub fn knows(cache: &Path, path: &Path) -> bool {
    use std::io::BufRead;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let Ok(file) = std::fs::File::open(cache) else {
        return false;
    };
    let now = FileStamp::of(&meta);
    let want = path.as_os_str().as_bytes();
    let mut lines = std::io::BufReader::new(file).split(b'\n');
    match lines.next() {
        Some(Ok(header)) if header.starts_with(MAGIC.as_bytes()) => {}
        _ => return false,
    }
    // A path with a backslash or a newline is written differently.
    let plain = !want.iter().any(|b| matches!(b, b'\\' | b'\n'));
    // A later line for the same file wins.
    let mut known = false;
    for line in lines.map_while(Result::ok) {
        if (!plain || line.ends_with(want))
            && let Some((p, s)) = parse_line(&line)
            && p == want
        {
            known = s == now;
        }
    }
    known
}

fn header(version: &str) -> Vec<u8> {
    format!("{MAGIC} {version}\n").into_bytes()
}

fn write_line(out: &mut Vec<u8>, path: &[u8], s: &FileStamp) {
    out.extend_from_slice(
        format!(
            "{} {} {} {} {} {} ",
            s.size, s.mtime, s.nsec, s.ino, s.ctime, s.ctime_nsec
        )
        .as_bytes(),
    );
    for b in path {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b => out.push(*b),
        }
    }
    out.push(b'\n');
}

/// `path` is `root` or lies inside it.
fn inside(path: &[u8], root: &[u8]) -> bool {
    let root = root.strip_suffix(b"/").unwrap_or(root);
    path.strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
}

/// Take in what a scan found clean, with the stamps the files had when
/// listed. `replaced` are the folders the scan went through to the end:
/// what was on record inside them makes way for `clean` (so files that are
/// gone are forgotten); everything else on record stays. Without one (a
/// scan of single files, or a stopped scan) the clean files are only
/// added. Signatures other than `version` on record start it afresh. At
/// most `MAX_ENTRIES` are kept, the files of this scan first.
pub fn merge<'a>(
    path: &Path,
    version: &str,
    replaced: &[PathBuf],
    clean: impl IntoIterator<Item = (&'a [u8], FileStamp)>,
) -> std::io::Result<()> {
    crate::expected::with_lock(path, || {
        let head = header(version);
        let same_version = std::fs::File::open(path).is_ok_and(|f| {
            use std::io::Read;
            let mut have = vec![0; head.len()];
            std::io::BufReader::new(f).read_exact(&mut have).is_ok() && have == head
        });
        if replaced.is_empty() && same_version {
            use std::io::Write;
            let mut out = Vec::new();
            for (p, s) in clean {
                write_line(&mut out, p, &s);
            }
            if out.is_empty() {
                return Ok(());
            }
            return std::fs::OpenOptions::new()
                .append(true)
                .open(path)?
                .write_all(&out);
        }
        let kept = if same_version {
            ScanCache::load(path, version).entries
        } else {
            HashMap::new()
        };
        let clean: Vec<(&[u8], FileStamp)> = clean.into_iter().collect();
        let roots: Vec<&[u8]> = replaced.iter().map(|r| r.as_os_str().as_bytes()).collect();
        let mut out = head;
        let mut written: std::collections::HashSet<&[u8]> = Default::default();
        // A file listed twice (two targets hold it) is written once.
        for (p, s) in clean.iter().rev() {
            if written.len() < MAX_ENTRIES && written.insert(*p) {
                write_line(&mut out, p, s);
            }
        }
        for (p, s) in &kept {
            if written.len() >= MAX_ENTRIES {
                break;
            }
            if !roots.iter().any(|r| inside(p, r)) && written.insert(&p[..]) {
                write_line(&mut out, p, s);
            }
        }
        crate::expected::write_private(path, &out)
    })
}

fn parse_line(line: &[u8]) -> Option<(Vec<u8>, FileStamp)> {
    let mut parts = line.splitn(7, |b| *b == b' ');
    let mut num = || std::str::from_utf8(parts.next()?).ok();
    let size = num()?.parse().ok()?;
    let mtime = num()?.parse().ok()?;
    let nsec = num()?.parse().ok()?;
    let ino = num()?.parse().ok()?;
    let ctime = num()?.parse().ok()?;
    let ctime_nsec = num()?.parse().ok()?;
    let raw = parts.next()?;
    let mut p = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match (raw[i], raw.get(i + 1)) {
            (b'\\', Some(b'\\')) => {
                p.push(b'\\');
                i += 2;
            }
            (b'\\', Some(b'n')) => {
                p.push(b'\n');
                i += 2;
            }
            (b, _) => {
                p.push(b);
                i += 1;
            }
        }
    }
    (!p.is_empty()).then_some((
        p,
        FileStamp {
            size,
            mtime,
            nsec,
            ino,
            ctime,
            ctime_nsec,
        },
    ))
}

/// "1.5.5/28212" from `ClamAV 1.5.5/28212/Tue Dec 15 07:27:45 2026`: the
/// engine and signature versions, without the date.
pub fn parse_version(text: &str) -> Option<String> {
    let rest = text.trim().strip_prefix("ClamAV ")?;
    let mut parts = rest.splitn(3, '/');
    let engine = parts.next()?;
    let db = parts.next()?.trim();
    (!db.is_empty() && db.bytes().all(|b| b.is_ascii_digit())).then(|| format!("{engine}/{db}"))
}

/// The signature version the engine scans with now: `clamdscan --version`
/// asks the running daemon (which may have loaded newer signatures than
/// it started with), `clamscan --version` reads them from disk. `None`
/// when it cannot be told, and then nothing is skipped.
pub fn signature_version(engine: crate::scan::Engine) -> Option<String> {
    let program = match engine {
        crate::scan::Engine::Daemon => "clamdscan",
        crate::scan::Engine::Standalone => "clamscan",
    };
    let out = std::process::Command::new(program)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    parse_version(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(size: u64, mtime: i64) -> FileStamp {
        FileStamp {
            size,
            mtime,
            nsec: 5,
            ino: 77,
            ctime: 9,
            ctime_nsec: 6,
        }
    }

    #[test]
    fn a_clean_file_is_skipped_until_it_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let odd = b"/d/odd\nname\\x".to_vec();
        merge(
            &p,
            "1.5.5/28212",
            &[],
            [(&b"/d/a.pdf"[..], stamp(10, 100)), (&odd[..], stamp(3, 7))],
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let c = ScanCache::load(&p, "1.5.5/28212");
        assert_eq!(c.len(), 2);
        assert!(c.unchanged(Path::new("/d/a.pdf"), &stamp(10, 100)), "hit");
        assert!(
            !c.unchanged(Path::new("/d/a.pdf"), &stamp(10, 101)),
            "new mtime"
        );
        assert!(
            !c.unchanged(Path::new("/d/a.pdf"), &stamp(11, 100)),
            "new size"
        );
        let mut other_inode = stamp(10, 100);
        other_inode.ino = 78;
        assert!(
            !c.unchanged(Path::new("/d/a.pdf"), &other_inode),
            "replaced"
        );
        let mut rewritten = stamp(10, 100);
        rewritten.ctime_nsec = 7;
        assert!(
            !c.unchanged(Path::new("/d/a.pdf"), &rewritten),
            "written over, its modification time put back"
        );
        assert!(!c.unchanged(Path::new("/d/b.pdf"), &stamp(10, 100)), "miss");
        use std::os::unix::ffi::OsStrExt;
        assert!(
            c.unchanged(Path::new(std::ffi::OsStr::from_bytes(&odd)), &stamp(3, 7)),
            "newlines and backslashes survive"
        );
    }

    #[test]
    fn new_signatures_void_the_whole_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        merge(&p, "1.5.5/28212", &[], [(&b"/d/a"[..], stamp(1, 1))]).unwrap();
        assert_eq!(ScanCache::load(&p, "1.5.5/28213").len(), 0);
        assert_eq!(ScanCache::load(&p, "1.5.5/28212").len(), 1);
        std::fs::write(&p, "garbage").unwrap();
        assert_eq!(ScanCache::load(&p, "1.5.5/28212").len(), 0);
        assert_eq!(ScanCache::load(&tmp.path().join("none"), "x").len(), 0);
    }

    #[test]
    fn a_record_without_change_times_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let file = tmp.path().join("5 6 name");
        std::fs::write(&file, "x").unwrap();
        // As the format before wrote it.
        let old = format!("foil-scan-cache 1 v/1\n1 100 5 77 {}\n", file.display());
        std::fs::write(&p, &old).unwrap();
        assert_eq!(ScanCache::load(&p, "v/1").len(), 0);
        assert!(!knows(&p, &file));
        // Also when a scan only adds to it.
        merge(&p, "v/1", &[], [entry("/d/new", 1)]).unwrap();
        let now = std::fs::read_to_string(&p).unwrap();
        assert!(now.starts_with("foil-scan-cache 2 v/1\n"), "{now}");
        assert_eq!(ScanCache::load(&p, "v/1").len(), 1);
    }

    #[test]
    fn the_cache_is_capped() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let names: Vec<Vec<u8>> = (0..MAX_ENTRIES + 10)
            .map(|i| format!("/d/{i}").into_bytes())
            .collect();
        merge(&p, "v/1", &[], names.iter().map(|n| (&n[..], stamp(1, 1)))).unwrap();
        assert_eq!(ScanCache::load(&p, "v/1").len(), MAX_ENTRIES);
    }

    fn entry(path: &str, size: u64) -> (&[u8], FileStamp) {
        (path.as_bytes(), stamp(size, 1))
    }

    #[test]
    fn a_scan_of_one_folder_keeps_what_is_on_record_for_the_others() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let all = [
            PathBuf::from("/home/me/Downloads"),
            "/home/me/Documents".into(),
        ];
        merge(
            &p,
            "v/1",
            &all,
            [
                entry("/home/me/Downloads/a.pdf", 1),
                entry("/home/me/Downloads/gone.zip", 2),
                entry("/home/me/Documents/notes.md", 3),
                entry("/home/me/Downloads2/b", 4),
            ],
        )
        .unwrap();
        // Only Downloads is scanned again; gone.zip is no longer there.
        merge(
            &p,
            "v/1",
            &all[..1],
            [
                entry("/home/me/Downloads/a.pdf", 1),
                entry("/home/me/Downloads/new.iso", 5),
            ],
        )
        .unwrap();
        let c = ScanCache::load(&p, "v/1");
        let has = |path: &str, size| c.unchanged(Path::new(path), &stamp(size, 1));
        assert!(
            has("/home/me/Documents/notes.md", 3),
            "another folder stays"
        );
        assert!(
            has("/home/me/Downloads2/b", 4),
            "a name that only starts alike"
        );
        assert!(has("/home/me/Downloads/a.pdf", 1));
        assert!(has("/home/me/Downloads/new.iso", 5));
        assert!(!has("/home/me/Downloads/gone.zip", 2), "forgotten");
        assert_eq!(c.len(), 4);
    }

    #[test]
    fn single_files_and_stopped_scans_only_add_to_the_record() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let docs = [PathBuf::from("/d")];
        merge(&p, "v/1", &docs, [entry("/d/a", 1), entry("/d/b", 2)]).unwrap();
        let before = std::fs::read(&p).unwrap();
        // One file, scanned on its own after it changed.
        merge(&p, "v/1", &[], [entry("/d/a", 9)]).unwrap();
        let after = std::fs::read(&p).unwrap();
        assert!(
            after.starts_with(&before),
            "a line added, nothing rewritten"
        );
        let c = ScanCache::load(&p, "v/1");
        assert_eq!(c.len(), 2);
        assert!(
            c.unchanged(Path::new("/d/a"), &stamp(9, 1)),
            "the later line"
        );
        assert!(!c.unchanged(Path::new("/d/a"), &stamp(1, 1)));
        assert!(c.unchanged(Path::new("/d/b"), &stamp(2, 1)));
        // Nothing clean: nothing written.
        merge(&p, "v/1", &[], []).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), after);
        // The next finished scan of the folder writes it afresh.
        merge(&p, "v/1", &docs, [entry("/d/a", 9)]).unwrap();
        assert_eq!(std::fs::read(&p).unwrap().split(|b| *b == b'\n').count(), 3);
        // New signatures: what was on record is void, also when only adding.
        merge(&p, "v/2", &[], [entry("/e/x", 1)]).unwrap();
        assert_eq!(ScanCache::load(&p, "v/1").len(), 0);
        assert_eq!(ScanCache::load(&p, "v/2").len(), 1);
    }

    #[test]
    fn says_whether_one_file_was_checked_as_it_is_now() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("scan-cache");
        let file = tmp.path().join("a.pdf");
        let odd = tmp.path().join("odd\\name");
        std::fs::write(&file, "one").unwrap();
        std::fs::write(&odd, "x").unwrap();
        assert!(!knows(&cache, &file), "no record yet");
        let of = |p: &Path| FileStamp::of(&std::fs::metadata(p).unwrap());
        let other = tmp.path().join("b.pdf");
        merge(
            &cache,
            "v/1",
            &[],
            [
                (file.as_os_str().as_bytes(), stamp(1, 1)),
                (file.as_os_str().as_bytes(), of(&file)),
                (odd.as_os_str().as_bytes(), of(&odd)),
            ],
        )
        .unwrap();
        assert!(knows(&cache, &file));
        assert!(knows(&cache, &odd), "a backslash in the name");
        assert!(!knows(&cache, &other), "never scanned");
        std::fs::write(&file, "changed, and longer").unwrap();
        assert!(!knows(&cache, &file), "changed since");
        assert!(!knows(&cache, &tmp.path().join("gone")));
    }

    #[test]
    fn reads_the_signature_version() {
        assert_eq!(
            parse_version("ClamAV 1.5.5/28212/Tue Dec 15 07:27:45 2026\n"),
            Some("1.5.5/28212".into())
        );
        assert_eq!(parse_version("ClamAV 1.5.5\n"), None, "no signatures named");
        assert_eq!(parse_version("ERROR: Could not connect"), None);
    }
}
