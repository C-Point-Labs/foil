//! Files a scan found clean, so the next scan can skip the unchanged ones.
//!
//! `$XDG_STATE_HOME/foil/scan-cache` (0600) holds, per file, its size,
//! modification time, inode and change time when it was scanned clean, the
//! day of that scan and the version of the signatures it was scanned with.
//! A file whose stamp still matches and that was scanned with the
//! signatures of now is skipped; any change scans it again. Findings,
//! unreadable files and errors are never cached. A large file the scanner
//! could not look at whole is on record as that (`Mark::cut_short`). At most `MAX_ENTRIES`
//! files are kept. A full scan ignores the cache.
//!
//! New signatures come every day, and scanning everything again for them
//! every day is most of the work a scan does. So an unchanged file that was
//! scanned with older signatures is scanned again at once only when it is
//! the kind malware comes as (`risky`): a program, a script, an archive, a
//! document that can carry code, or anything changed in the last
//! `RECENT_DAYS`. The others, and every large file (`scan::LARGE`), take
//! turns over `SPREAD_DAYS` (`turn`), so
//! every file has met the signatures of at most that many days ago.
//!
//! A scan only changes what it covered: a finished scan of a folder
//! replaces that folder's files, and everything else stays, so scanning one
//! file or one folder never makes the next scan of the others start over.
//! A scan of single files, or one that was stopped, only adds lines; the
//! next finished scan of a folder writes the file afresh. Several Foil
//! processes may share it (the window, `foil --scan`, the background
//! watch): every change holds `.scan-cache.lock`.
//!
//! Format: a first line `foil-scan-cache 3`, then one line per file,
//! `size mtime nsec ino ctime nsec exec day signatures path`, with `\` and
//! newlines in the path written as `\\` and `\n`. A later line for the same
//! path wins. A file in another format (2 had one signature version for
//! the whole file) is void as a whole.

use crate::folders::FileStamp;
use std::borrow::Cow;
use std::collections::HashMap;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const MAX_ENTRIES: usize = crate::folders::MAX_FILES as usize;
const MAGIC: &str = "foil-scan-cache 3";
/// Within this many days every unchanged file meets new signatures.
pub const SPREAD_DAYS: u32 = 3;
/// A file changed this recently is scanned with every new set.
pub const RECENT_DAYS: u32 = 30;
const DAY_SECS: u64 = 86_400;

pub fn path() -> PathBuf {
    crate::scan::state_dir().join("scan-cache")
}

/// The day of `secs` since the epoch.
pub fn day_of(secs: u64) -> u32 {
    (secs / DAY_SECS) as u32
}

/// When a file was scanned clean, and with which signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub day: u32,
    pub signatures: Arc<str>,
}

/// What the signatures of a file start with that was not looked at whole;
/// then the size limit it was scanned with and the signatures themselves.
const CUT_SHORT: &str = "cut:";

impl Mark {
    /// For a file the scanner did not look at whole, with files up to
    /// `largest` bytes and signatures `version`.
    pub fn cut_short(day: u32, largest: u64, version: &str) -> Mark {
        let version: String = version.split_whitespace().collect();
        Mark {
            day,
            signatures: format!("{CUT_SHORT}{largest}:{version}").into(),
        }
    }

    /// The limit and the signatures of a file not looked at whole.
    fn limit(&self) -> Option<(u64, &str)> {
        let (largest, version) = self.signatures.strip_prefix(CUT_SHORT)?.split_once(':')?;
        Some((largest.parse().ok()?, version))
    }
}

/// How a file stands in the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Known {
    /// Not on record, or changed since.
    No,
    /// Scanned clean as it is now, with the signatures of now.
    Current,
    /// Scanned clean as it is now, with older signatures.
    Older(Mark),
    /// As it is now, the scanner could not look at it whole: neither clean
    /// nor worth unpacking again at every scan.
    CutShort(Mark),
}

#[derive(Debug, Default)]
pub struct ScanCache {
    version: String,
    entries: HashMap<Vec<u8>, (FileStamp, Mark)>,
}

/// Go through the record line by line, without ever holding all of it: a
/// record of a whole home folder is tens of megabytes. Nothing when it is
/// missing or in another format.
fn each_line(path: &Path, mut f: impl FnMut(&[u8])) {
    use std::io::BufRead;
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let mut file = std::io::BufReader::with_capacity(64 * 1024, file);
    let mut line = Vec::new();
    let mut first = true;
    loop {
        line.clear();
        if !matches!(file.read_until(b'\n', &mut line), Ok(1..)) {
            return;
        }
        let text = line.strip_suffix(b"\n").unwrap_or(&line);
        if std::mem::take(&mut first) {
            if text != MAGIC.as_bytes() {
                return;
            }
        } else {
            f(text);
        }
    }
}

/// The files on record that `wanted` says yes to, by path.
fn read_entries(
    path: &Path,
    wanted: impl Fn(&[u8]) -> bool,
) -> HashMap<Vec<u8>, (FileStamp, Mark)> {
    let mut entries = HashMap::new();
    // A handful of versions for all the lines: each is kept once.
    let mut versions: Vec<Arc<str>> = Vec::new();
    each_line(path, |line| {
        if let Some((p, s, day, v)) = parse_line(line)
            && wanted(&p)
        {
            let signatures = match versions.iter().find(|k| &***k == v) {
                Some(k) => k.clone(),
                None => {
                    versions.push(Arc::from(v));
                    versions[versions.len() - 1].clone()
                }
            };
            if entries.len() < MAX_ENTRIES || entries.contains_key(&*p) {
                entries.insert(p.into_owned(), (s, Mark { day, signatures }));
            }
        }
    });
    entries
}

impl ScanCache {
    /// The record at `path`, to be asked about signatures `version`. Empty
    /// when it is missing, unreadable or in an older format.
    #[cfg(test)]
    pub fn load(path: &Path, version: &str) -> ScanCache {
        ScanCache {
            version: version.to_string(),
            entries: read_entries(path, |_| true),
        }
    }

    /// The same, of these files only: a file that just arrived is one line
    /// of a record of tens of thousands.
    pub fn load_for<'a>(
        path: &Path,
        version: &str,
        files: impl IntoIterator<Item = &'a Path>,
    ) -> ScanCache {
        let files: std::collections::HashSet<&[u8]> =
            (files.into_iter().map(|p| p.as_os_str().as_bytes())).collect();
        ScanCache {
            version: version.to_string(),
            entries: read_entries(path, |p| files.contains(p)),
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// How `path`, as it is `now`, stands in the record.
    pub fn known(&self, path: &Path, now: &FileStamp) -> Known {
        match self.entries.get(path.as_os_str().as_bytes()) {
            Some((s, _)) if s != now => Known::No,
            Some((_, m)) if m.signatures.starts_with(CUT_SHORT) => Known::CutShort(m.clone()),
            Some((_, m)) if *m.signatures == *self.version => Known::Current,
            Some((_, m)) => Known::Older(m.clone()),
            None => Known::No,
        }
    }

    /// What a scan at `secs` does with `path`: `Current` is skipped,
    /// `Older` is left for its turn, `No` is scanned. An unchanged file
    /// scanned with older signatures is scanned when it is risky or its
    /// turn has come. One that was not looked at whole is tried again when
    /// files may be larger now, up to `largest` bytes, and with new
    /// signatures when its turn has come.
    pub fn for_scan(&self, path: &Path, now: &FileStamp, secs: u64, largest: u64) -> Known {
        let bytes = path.as_os_str().as_bytes();
        match self.known(path, now) {
            Known::Older(m) if risky(bytes, now, secs) || turn(bytes, m.day, day_of(secs)) => {
                Known::No
            }
            Known::CutShort(m)
                if m.limit().is_none_or(|(had, version)| {
                    largest > had || (version != self.version && turn(bytes, m.day, day_of(secs)))
                }) =>
            {
                Known::No
            }
            known => known,
        }
    }

    /// Whether `path` was scanned clean as it is now, with the signatures
    /// of now.
    #[cfg(test)]
    pub fn unchanged(&self, path: &Path, now: &FileStamp) -> bool {
        self.known(path, now) == Known::Current
    }
}

/// Endings of what malware comes as: programs and scripts, archives and
/// disk images, and documents that can carry code.
const RISKY_ENDINGS: &[&str] = &[
    "exe", "dll", "scr", "com", "pif", "cpl", "msi", "msp", "sys", "drv", "ocx", "bat", "cmd",
    "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "jar", "class", "apk", "dex",
    "elf", "so", "ko", "bin", "run", "sh", "bash", "py", "pl", "rb", "php", "appimage", "deb",
    "rpm", "dmg", "pkg", "app", "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst", "cab",
    "arj", "lzh", "ace", "iso", "img", "vhd", "vhdx", "doc", "docm", "docx", "dot", "dotm", "xls",
    "xlsm", "xlsb", "xlsx", "xlt", "xltm", "xlam", "ppt", "pptm", "pptx", "pps", "ppsm", "rtf",
    "pdf", "odt", "ods", "odp", "one", "chm", "hwp", "swf", "html", "htm", "svg", "eml", "msg",
];

/// Whether new signatures should see this unchanged file at once, without
/// waiting for its turn: one that can be run, one of a kind malware comes
/// as, or one changed in the last `RECENT_DAYS`. Never a large one.
pub fn risky(path: &[u8], stamp: &FileStamp, now: u64) -> bool {
    // One large file takes as long as thousands of others: these take turns,
    // whatever they are.
    if stamp.size > crate::scan::LARGE {
        return false;
    }
    if stamp.exec {
        return true;
    }
    let since = now.saturating_sub(RECENT_DAYS as u64 * DAY_SECS) as i64;
    if stamp.mtime >= since || stamp.ctime >= since {
        return true;
    }
    let name = path.rsplit(|b| *b == b'/').next().unwrap_or(path);
    let mut parts = name.rsplitn(2, |b| *b == b'.');
    let (Some(ending), Some(_)) = (parts.next(), parts.next()) else {
        return false;
    };
    RISKY_ENDINGS
        .iter()
        .any(|e| e.as_bytes().eq_ignore_ascii_case(ending))
}

/// Whether it is the turn of an unchanged file, last scanned on `day`, to
/// meet the signatures of `today`: a third of them each day, by name, and
/// in any case after `SPREAD_DAYS` (a computer that was off on its day).
pub fn turn(path: &[u8], day: u32, today: u32) -> bool {
    let name = path.iter().fold(0x811c_9dc5u32, |h, b| {
        (h ^ *b as u32).wrapping_mul(0x0100_0193)
    });
    today.saturating_sub(day) >= SPREAD_DAYS || name % SPREAD_DAYS == today % SPREAD_DAYS
}

/// How the record stands, for the settings.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    /// Files on record as scanned clean.
    pub files: usize,
    /// Of those, scanned with the signatures of now.
    pub current: usize,
}

pub fn standing(path: &Path, version: Option<&str>) -> Standing {
    use std::hash::{BuildHasher, RandomState};
    // Per file only whether it counts and is current; a later line for the
    // same file wins.
    let key = RandomState::new();
    let mut files: HashMap<u64, (bool, bool)> = HashMap::new();
    each_line(path, |line| {
        if let Some((p, _, _, v)) = parse_line(line) {
            let how = (!v.starts_with(CUT_SHORT), Some(v) == version);
            files.insert(key.hash_one(&*p), how);
        }
    });
    let clean = files.values().filter(|(clean, _)| *clean);
    Standing {
        files: clean.clone().count(),
        current: clean.filter(|(_, current)| *current).count(),
    }
}

/// Forget every file, so the next scan looks at all of them again.
pub fn clear(path: &Path) -> std::io::Result<()> {
    crate::expected::with_lock(path, || match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    })
}

/// Whether the file at `path` is on record as scanned clean in the state
/// it is in now, whichever signatures that was with. Reads the record line
/// by line and keeps nothing: for a question about one file.
pub fn knows(cache: &Path, path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let now = FileStamp::of(&meta);
    let want = path.as_os_str().as_bytes();
    // A path with a backslash or a newline is written differently.
    let plain = !want.iter().any(|b| matches!(b, b'\\' | b'\n'));
    // A later line for the same file wins.
    let mut known = false;
    each_line(cache, |line| {
        if (!plain || line.ends_with(want))
            && let Some((p, s, _, v)) = parse_line(line)
            && *p == *want
        {
            known = s == now && !v.starts_with(CUT_SHORT);
        }
    });
    known
}

fn write_line(out: &mut Vec<u8>, path: &[u8], s: &FileStamp, day: u32, signatures: &str) {
    out.extend_from_slice(
        format!(
            "{} {} {} {} {} {} {} {} {} ",
            s.size, s.mtime, s.nsec, s.ino, s.ctime, s.ctime_nsec, s.exec as u8, day, signatures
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

/// `merge_at` today, with no file waiting for its turn.
#[cfg(test)]
pub fn merge<'a>(
    path: &Path,
    version: &str,
    replaced: &[PathBuf],
    clean: impl IntoIterator<Item = (&'a [u8], FileStamp)>,
) -> std::io::Result<()> {
    let today = day_of(crate::scan::now());
    merge_at(path, version, today, replaced, clean, [])
}

/// Take in what a scan found clean with signatures `version` on day
/// `today`, with the stamps the files had when listed. `waiting` are the
/// unchanged files it left for their turn: they stay on record as they
/// were. `replaced` are the folders the scan went through to the end: what
/// was on record inside them makes way for `clean` and `waiting` (so files
/// that are gone are forgotten); everything else on record stays. Without
/// one (a scan of single files, or a stopped scan) the clean files are
/// only added. At most `MAX_ENTRIES` are kept, the files of this scan
/// first.
pub fn merge_at<'a>(
    path: &Path,
    version: &str,
    today: u32,
    replaced: &[PathBuf],
    clean: impl IntoIterator<Item = (&'a [u8], FileStamp)>,
    waiting: impl IntoIterator<Item = (&'a [u8], FileStamp, Mark)>,
) -> std::io::Result<()> {
    // The version is one word of a line.
    let version: String = version.split_whitespace().collect();
    crate::expected::with_lock(path, || {
        let same_format = std::fs::File::open(path).is_ok_and(|f| {
            use std::io::Read;
            let mut have = vec![0; MAGIC.len() + 1];
            std::io::BufReader::new(f).read_exact(&mut have).is_ok()
                && have == format!("{MAGIC}\n").as_bytes()
        });
        if replaced.is_empty() && same_format {
            use std::io::Write;
            let mut out = Vec::new();
            for (p, s) in clean {
                write_line(&mut out, p, &s, today, &version);
            }
            for (p, s, m) in waiting {
                if m.signatures.starts_with(CUT_SHORT) {
                    write_line(&mut out, p, &s, m.day, &m.signatures);
                }
            }
            if out.is_empty() {
                return Ok(());
            }
            return std::fs::OpenOptions::new()
                .append(true)
                .open(path)?
                .write_all(&out);
        }
        let clean: Vec<(&[u8], FileStamp)> = clean.into_iter().collect();
        let waiting: Vec<(&[u8], FileStamp, Mark)> = waiting.into_iter().collect();
        let roots: Vec<&[u8]> = replaced.iter().map(|r| r.as_os_str().as_bytes()).collect();
        // What this scan went through makes way for what it found.
        let kept = read_entries(path, |p| !roots.iter().any(|r| inside(p, r)));
        let mut out = format!("{MAGIC}\n").into_bytes();
        let mut written: std::collections::HashSet<&[u8]> = Default::default();
        // A file listed twice (two targets hold it) is written once.
        for (p, s) in clean.iter().rev() {
            if written.len() < MAX_ENTRIES && written.insert(*p) {
                write_line(&mut out, p, s, today, &version);
            }
        }
        for (p, s, m) in &waiting {
            if written.len() < MAX_ENTRIES && written.insert(*p) {
                write_line(&mut out, p, s, m.day, &m.signatures);
            }
        }
        for (p, (s, m)) in &kept {
            if written.len() >= MAX_ENTRIES {
                break;
            }
            if written.insert(&p[..]) {
                write_line(&mut out, p, s, m.day, &m.signatures);
            }
        }
        crate::expected::write_private(path, &out)
    })
}

/// A path as it was before `write_line` wrote it.
fn unescaped(raw: &[u8]) -> Vec<u8> {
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
    p
}

fn parse_line(line: &[u8]) -> Option<(Cow<'_, [u8]>, FileStamp, u32, &str)> {
    let mut parts = line.splitn(10, |b| *b == b' ');
    let mut word = || std::str::from_utf8(parts.next()?).ok();
    let size = word()?.parse().ok()?;
    let mtime = word()?.parse().ok()?;
    let nsec = word()?.parse().ok()?;
    let ino = word()?.parse().ok()?;
    let ctime = word()?.parse().ok()?;
    let ctime_nsec = word()?.parse().ok()?;
    let exec = match word()? {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    let day = word()?.parse().ok()?;
    let signatures = word()?;
    let raw = parts.next()?;
    let p = if raw.contains(&b'\\') {
        Cow::Owned(unescaped(raw))
    } else {
        Cow::Borrowed(raw)
    };
    (!p.is_empty() && !signatures.is_empty()).then_some((
        p,
        FileStamp {
            size,
            mtime,
            nsec,
            ino,
            ctime,
            ctime_nsec,
            exec,
        },
        day,
        signatures,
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
            exec: false,
        }
    }

    #[test]
    fn a_scan_of_one_file_takes_only_that_file_from_the_record() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let odd = "/d/odd\nname\\x";
        let files = [
            (&b"/d/a.pdf"[..], stamp(10, 100)),
            (&b"/d/b.pdf"[..], stamp(20, 100)),
            (odd.as_bytes(), stamp(3, 7)),
        ];
        merge(&p, "1.5.5/1", &[], files).unwrap();
        // Scanned again since: the later line counts.
        merge(&p, "1.5.5/1", &[], [(&b"/d/a.pdf"[..], stamp(11, 200))]).unwrap();
        let some = [Path::new("/d/a.pdf"), Path::new(odd), Path::new("/d/new")];
        let c = ScanCache::load_for(&p, "1.5.5/1", some);
        assert_eq!(c.len(), 2);
        assert!(c.unchanged(Path::new("/d/a.pdf"), &stamp(11, 200)));
        assert!(!c.unchanged(Path::new("/d/a.pdf"), &stamp(10, 100)));
        assert!(c.unchanged(Path::new(odd), &stamp(3, 7)));
        // The settings count every file once.
        let all = standing(&p, Some("1.5.5/1"));
        assert_eq!((all.files, all.current), (3, 3));
        assert_eq!(standing(&p, Some("1.5.5/2")).current, 0);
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
    fn new_signatures_see_the_risky_files_at_once_and_the_others_in_turn() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        merge_at(
            &p,
            "1.5.5/28212",
            100,
            &[],
            [(&b"/d/a"[..], stamp(1, 1))],
            [],
        )
        .unwrap();
        let a = Path::new("/d/a");
        assert_eq!(
            ScanCache::load(&p, "1.5.5/28212").known(a, &stamp(1, 1)),
            Known::Current
        );
        let newer = ScanCache::load(&p, "1.5.5/28213");
        let Known::Older(mark) = newer.known(a, &stamp(1, 1)) else {
            panic!("scanned with older signatures");
        };
        assert_eq!((mark.day, &*mark.signatures), (100, "1.5.5/28212"));
        assert_eq!(newer.known(a, &stamp(2, 1)), Known::No, "changed since");
        std::fs::write(&p, "garbage").unwrap();
        assert_eq!(ScanCache::load(&p, "1.5.5/28212").len(), 0);
        assert_eq!(ScanCache::load(&tmp.path().join("none"), "x").len(), 0);

        // What malware comes as does not wait.
        let now = 400 * DAY_SECS;
        let old = stamp(1, 1);
        assert!(!risky(b"/d/notes.txt", &old, now));
        assert!(!risky(b"/d/photo.JPG", &old, now));
        assert!(!risky(b"/d/.hidden", &old, now));
        assert!(!risky(b"/d.zip/plain", &old, now));
        for name in ["/d/setup.EXE", "/d/a.tar.gz", "/d/invoice.pdf", "/d/x.docm"] {
            assert!(risky(name.as_bytes(), &old, now), "{name}");
        }
        let mut program = old;
        program.exec = true;
        assert!(risky(b"/d/tool", &program, now), "can be run");
        let recent = (now - 5 * DAY_SECS) as i64;
        assert!(
            risky(b"/d/notes.txt", &stamp(1, recent), now),
            "changed lately"
        );
        let mut renamed = old;
        renamed.ctime = recent;
        assert!(risky(b"/d/notes.txt", &renamed, now), "moved here lately");
        // Except a large one, which takes turns whatever it is.
        let mut large = stamp(crate::scan::LARGE + 1, recent);
        large.exec = true;
        assert!(!risky(b"/d/setup.exe", &large, now));

        // The others: each on one day in `SPREAD_DAYS`, none later.
        for name in [&b"/d/a"[..], b"/d/b", b"/home/me/notes.txt"] {
            let turns = (0..SPREAD_DAYS)
                .filter(|d| turn(name, 1000, 1000 + d))
                .count();
            assert_eq!(turns, 1, "one day of its own");
            assert!(turn(name, 1000, 1000 + SPREAD_DAYS), "never later");
        }
        let days: std::collections::HashSet<u32> = (0..60)
            .map(|i| format!("/d/{i}"))
            .map(|n| {
                (0..SPREAD_DAYS)
                    .find(|d| turn(n.as_bytes(), 1000, 1000 + d))
                    .unwrap()
            })
            .collect();
        assert_eq!(days.len(), SPREAD_DAYS as usize, "spread over the days");
    }

    #[test]
    fn a_file_left_for_its_turn_stays_on_record_as_it_was() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let d = [PathBuf::from("/d")];
        merge_at(
            &p,
            "v/1",
            100,
            &d,
            [entry("/d/a", 1), entry("/d/b", 2), entry("/d/gone", 3)],
            [],
        )
        .unwrap();
        assert_eq!(
            standing(&p, Some("v/1")),
            Standing {
                files: 3,
                current: 3
            }
        );
        // The next day, new signatures: a is scanned, b waits, gone is gone.
        let c = ScanCache::load(&p, "v/2");
        let Known::Older(mark) = c.known(Path::new("/d/b"), &stamp(2, 1)) else {
            panic!()
        };
        merge_at(
            &p,
            "v/2",
            101,
            &d,
            [entry("/d/a", 1)],
            [(&b"/d/b"[..], stamp(2, 1), mark)],
        )
        .unwrap();
        assert_eq!(
            standing(&p, Some("v/2")),
            Standing {
                files: 2,
                current: 1
            }
        );
        assert_eq!(standing(&p, None).current, 0);
        let c = ScanCache::load(&p, "v/2");
        assert_eq!(c.known(Path::new("/d/a"), &stamp(1, 1)), Known::Current);
        assert_eq!(
            c.known(Path::new("/d/b"), &stamp(2, 1)),
            Known::Older(Mark {
                day: 100,
                signatures: "v/1".into()
            })
        );
        clear(&p).unwrap();
        assert_eq!(standing(&p, Some("v/2")), Standing::default());
        clear(&p).unwrap();
    }

    #[test]
    fn a_scan_after_new_signatures_takes_what_is_risky_or_due() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let day = 1000;
        // Three plain files, one for each day, and a program.
        let plain: Vec<String> = (0..40).map(|i| format!("/d/{i}.txt")).collect();
        let mut tool = stamp(1, 1);
        tool.exec = true;
        merge_at(
            &p,
            "v/1",
            day,
            &[],
            plain
                .iter()
                .map(|n| (n.as_bytes(), stamp(1, 1)))
                .chain([(&b"/d/tool"[..], tool), (&b"/d/a.zip"[..], stamp(1, 1))]),
            [],
        )
        .unwrap();
        let at = |d: u32| (day + d) as u64 * DAY_SECS;
        let same = ScanCache::load(&p, "v/1");
        let new = ScanCache::load(&p, "v/2");
        assert_eq!(
            same.for_scan(Path::new("/d/tool"), &tool, at(1), 0),
            Known::Current
        );
        assert_eq!(
            new.for_scan(Path::new("/d/tool"), &tool, at(1), 0),
            Known::No
        );
        assert_eq!(
            new.for_scan(Path::new("/d/a.zip"), &stamp(1, 1), at(1), 0),
            Known::No
        );
        assert_eq!(
            new.for_scan(Path::new("/d/new"), &stamp(1, 1), at(1), 0),
            Known::No
        );
        let scanned = |d| {
            plain
                .iter()
                .filter(|n| new.for_scan(Path::new(n), &stamp(1, 1), at(d), 0) == Known::No)
                .count()
        };
        let (one, two) = (scanned(1), scanned(2));
        assert!(
            one > 0 && one < plain.len(),
            "some of them the first day: {one}"
        );
        assert!(two > 0 && two < plain.len(), "others the second: {two}");
        assert_eq!(scanned(SPREAD_DAYS), plain.len(), "all of them by then");
        // The same signatures: nothing is scanned again, however long ago.
        assert!(
            plain.iter().all(|n| {
                same.for_scan(Path::new(n), &stamp(1, 1), at(90), 0) == Known::Current
            })
        );
    }

    #[test]
    fn a_file_not_looked_at_whole_is_never_clean_and_not_tried_every_time() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let big = tmp.path().join("big.zip");
        std::fs::write(&big, "x").unwrap();
        let s = FileStamp::of(&std::fs::symlink_metadata(&big).unwrap());
        let name = big.as_os_str().as_bytes();
        let mark = Mark::cut_short(1000, 500, "v/1");
        // Written by a scan of a folder, and added by one of a single file.
        for replaced in [vec![tmp.path().to_path_buf()], vec![]] {
            merge_at(&p, "v/1", 1000, &replaced, [], [(name, s, mark.clone())]).unwrap();
            let at = |v: &str, day: u32, largest| {
                ScanCache::load(&p, v).for_scan(&big, &s, day as u64 * DAY_SECS, largest)
            };
            assert_eq!(at("v/1", 1100, 500), Known::CutShort(mark.clone()));
            assert_eq!(at("v/1", 1000, 501), Known::No, "a higher limit");
            assert_eq!(at("v/2", 1000 + SPREAD_DAYS, 500), Known::No, "its turn");
            assert!(!knows(&p, &big));
            assert_eq!(standing(&p, Some("v/1")), Standing::default());
        }
    }

    #[test]
    fn a_record_in_an_older_format_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let file = tmp.path().join("5 6 name");
        std::fs::write(&file, "x").unwrap();
        // As the formats before wrote it.
        for old in [
            format!("foil-scan-cache 1 v/1\n1 100 5 77 {}\n", file.display()),
            format!("foil-scan-cache 2 v/1\n1 100 5 77 9 6 {}\n", file.display()),
        ] {
            std::fs::write(&p, &old).unwrap();
            assert_eq!(ScanCache::load(&p, "v/1").len(), 0);
            assert!(!knows(&p, &file));
            // Also when a scan only adds to it.
            merge(&p, "v/1", &[], [entry("/d/new", 1)]).unwrap();
            let now = std::fs::read_to_string(&p).unwrap();
            assert!(now.starts_with("foil-scan-cache 3\n"), "{now}");
            assert_eq!(ScanCache::load(&p, "v/1").len(), 1);
        }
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
        // New signatures: what was on record stays, with the old ones.
        merge(&p, "v/2", &[], [entry("/e/x", 1)]).unwrap();
        let c = ScanCache::load(&p, "v/2");
        assert_eq!(c.len(), 2);
        assert!(c.unchanged(Path::new("/e/x"), &stamp(1, 1)));
        assert!(!c.unchanged(Path::new("/d/a"), &stamp(9, 1)));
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
