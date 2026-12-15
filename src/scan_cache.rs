//! Files a scan found clean, so the next scan can skip the unchanged ones.
//!
//! `$XDG_STATE_HOME/foil/scan-cache` (0600) holds, per file, its size,
//! modification time and inode when it was scanned clean, and the version of
//! the signatures it was scanned with. A file whose stamp still matches is
//! skipped; any change scans it again. New signatures make the whole cache
//! void. Findings, unreadable files and errors are never cached. At most
//! `MAX_ENTRIES` files are kept. A full scan ignores the cache.
//!
//! Format: a first line `foil-scan-cache 1 <version>`, then one line per
//! file, `size mtime nsec ino path`, with `\` and newlines in the path
//! written as `\\` and `\n`.

use crate::folders::FileStamp;
use std::collections::HashMap;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const MAX_ENTRIES: usize = crate::folders::MAX_FILES as usize;
const MAGIC: &str = "foil-scan-cache 1";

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

/// Write the cache: the files found clean, with the stamps they had when
/// listed. At most `MAX_ENTRIES` are kept.
pub fn save<'a>(
    path: &Path,
    version: &str,
    clean: impl IntoIterator<Item = (&'a [u8], FileStamp)>,
) -> std::io::Result<()> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC.as_bytes());
    out.push(b' ');
    out.extend_from_slice(version.as_bytes());
    out.push(b'\n');
    for (p, s) in clean.into_iter().take(MAX_ENTRIES) {
        out.extend_from_slice(format!("{} {} {} {} ", s.size, s.mtime, s.nsec, s.ino).as_bytes());
        for b in p {
            match b {
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b => out.push(*b),
            }
        }
        out.push(b'\n');
    }
    crate::expected::write_private(path, &out)
}

fn parse_line(line: &[u8]) -> Option<(Vec<u8>, FileStamp)> {
    let mut parts = line.splitn(5, |b| *b == b' ');
    let mut num = || std::str::from_utf8(parts.next()?).ok();
    let size = num()?.parse().ok()?;
    let mtime = num()?.parse().ok()?;
    let nsec = num()?.parse().ok()?;
    let ino = num()?.parse().ok()?;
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
        }
    }

    #[test]
    fn a_clean_file_is_skipped_until_it_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let odd = b"/d/odd\nname\\x".to_vec();
        save(
            &p,
            "1.5.5/28212",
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
        save(&p, "1.5.5/28212", [(&b"/d/a"[..], stamp(1, 1))]).unwrap();
        assert_eq!(ScanCache::load(&p, "1.5.5/28213").len(), 0);
        assert_eq!(ScanCache::load(&p, "1.5.5/28212").len(), 1);
        std::fs::write(&p, "garbage").unwrap();
        assert_eq!(ScanCache::load(&p, "1.5.5/28212").len(), 0);
        assert_eq!(ScanCache::load(&tmp.path().join("none"), "x").len(), 0);
    }

    #[test]
    fn the_cache_is_capped() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("scan-cache");
        let names: Vec<Vec<u8>> = (0..MAX_ENTRIES + 10)
            .map(|i| format!("/d/{i}").into_bytes())
            .collect();
        save(&p, "v/1", names.iter().map(|n| (&n[..], stamp(1, 1)))).unwrap();
        assert_eq!(ScanCache::load(&p, "v/1").len(), MAX_ENTRIES);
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
