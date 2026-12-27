//! Virus scanning with ClamAV.
//!
//! Foil runs as the logged-in user and never needs root: it uses the clamd
//! daemon (`clamdscan --fdpass`) when it is running, and falls back to the
//! standalone `clamscan` otherwise, also when the daemon's socket is there
//! but nobody answers on it.

use crate::quarantine::Quarantine;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// At most this many unreadable files are named in a report (all are counted).
pub const MAX_LISTED: usize = 200;
/// At most this many scanner error lines are kept.
const MAX_ERRORS: usize = 50;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// As shown. Bytes that are not valid UTF-8 appear as U+FFFD; file
    /// operations use `fs_path`.
    pub path: String,
    pub signature: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub quarantined: bool,
    /// The exact bytes of the path, only when they are not valid UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_path: Option<Vec<u8>>,
}

impl Finding {
    /// A finding for the path as the scanner printed it, byte for byte.
    pub fn new(path: &[u8], signature: &str) -> Finding {
        Finding {
            path: String::from_utf8_lossy(path).into_owned(),
            signature: signature.to_string(),
            sha256: None,
            size: None,
            quarantined: false,
            raw_path: std::str::from_utf8(path).is_err().then(|| path.to_vec()),
        }
    }

    /// The file on disk, bytes-exact.
    pub fn fs_path(&self) -> PathBuf {
        use std::os::unix::ffi::OsStringExt;
        match &self.raw_path {
            Some(raw) => PathBuf::from(std::ffi::OsString::from_vec(raw.clone())),
            None => PathBuf::from(&self.path),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// Every file was scanned (or is unchanged since it was) and is fine.
    Clean,
    /// Nothing was found, but not every file was scanned: some could not be
    /// read or are too large (`Warnings::left_out`). Never called clean.
    Incomplete,
    Infected,
    Failed,
}

/// What else a scan's result should say: files it could not read, folders
/// that were gone, and files it did not need to send to the scanner.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Warnings {
    /// Files the scanner could not read (removed while scanning, still
    /// being downloaded, or not yours to read); at most `MAX_LISTED`.
    #[serde(default)]
    pub unreadable: Vec<String>,
    /// How many files could not be read in all.
    #[serde(default)]
    pub unreadable_count: u64,
    /// How many of those are folders that could not be opened: nothing in
    /// them was scanned.
    #[serde(default)]
    pub unreadable_folders: u64,
    /// Folders in the list that no longer exist, so were not scanned.
    #[serde(default)]
    pub missing: Vec<String>,
    /// Files skipped because they were found clean before and have not
    /// changed since (same size, times and inode, same signatures).
    #[serde(default)]
    pub unchanged: u64,
    /// Files over the scanner's size limit, or with more in them than it
    /// unpacks: not scanned, or not whole.
    #[serde(default)]
    pub too_large: u64,
    /// Which those are; at most `MAX_LISTED`.
    #[serde(default)]
    pub oversized: Vec<String>,
    /// Sockets, pipes and device files, which hold nothing to scan.
    #[serde(default)]
    pub special: u64,
    /// Files the scanner flagged that the user marked as no threat
    /// (`no_threat`): not among the findings.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub no_threat: u64,
    /// How long the large files took, in milliseconds. For the background
    /// watch, not part of a saved result.
    #[serde(skip)]
    pub large_ms: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Warnings {
    pub fn is_empty(&self) -> bool {
        *self == Warnings::default()
    }

    /// Files that are there and were not scanned.
    pub fn left_out(&self) -> u64 {
        self.unreadable_count + self.too_large
    }

    /// Of `total` files in the folders, those that were scanned or are known
    /// to be clean. A folder that could not be opened is no file of them.
    pub fn looked_at(&self, total: u64) -> u64 {
        total.saturating_sub(self.left_out().saturating_sub(self.unreadable_folders))
    }

    /// What was left out, in a word or two each, with its sentence: for a
    /// line that has no room for the sentences.
    pub fn short(&self) -> Vec<(String, String)> {
        let of = |w: Warnings, words: String| (words, w.sentences().join(" "));
        let mut out = Vec::new();
        if self.unchanged > 0 {
            let w = Warnings {
                unchanged: self.unchanged,
                ..Default::default()
            };
            out.push(of(w, format!("{} unchanged", thousands(self.unchanged))));
        }
        if self.no_threat > 0 {
            let w = Warnings {
                no_threat: self.no_threat,
                ..Default::default()
            };
            out.push(of(
                w,
                format!("{} marked no threat", thousands(self.no_threat)),
            ));
        }
        if self.too_large > 0 {
            let w = Warnings {
                too_large: self.too_large,
                ..Default::default()
            };
            out.push(of(w, format!("{} too large", thousands(self.too_large))));
        }
        if self.unreadable_count > 0 {
            let w = Warnings {
                unreadable: self.unreadable.clone(),
                unreadable_count: self.unreadable_count,
                unreadable_folders: self.unreadable_folders,
                ..Default::default()
            };
            out.push(of(
                w,
                format!("{} unreadable", thousands(self.unreadable_count)),
            ));
        }
        if !self.missing.is_empty() {
            let w = Warnings {
                missing: self.missing.clone(),
                ..Default::default()
            };
            out.push(of(w, format!("{} missing", self.missing.len())));
        }
        out
    }

    /// Plain sentences for the window, one per kind of warning.
    pub fn sentences(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.unchanged > 0 {
            out.push(unchanged_sentence(self.unchanged));
        }
        match self.no_threat {
            0 => {}
            1 => {
                out.push("1 file matches a virus signature, but you marked it as no threat.".into())
            }
            n => out.push(format!(
                "{} files match virus signatures, but you marked them as no threat.",
                thousands(n)
            )),
        }
        if self.too_large > 0 {
            out.push(format!(
                "{} over the scanner's size limit, so skipped.",
                files(self.too_large)
            ));
        }
        match self.special {
            0 => {}
            1 => {
                out.push("1 socket, pipe or device file skipped: it holds nothing to scan.".into())
            }
            n => out.push(format!(
                "{} sockets, pipes or device files skipped: they hold nothing to scan.",
                thousands(n)
            )),
        }
        match self.unreadable_count {
            0 => {}
            1 if self.unreadable_folders > 0 => out.push(format!(
                "1 folder could not be opened, so nothing in it was scanned: {}.",
                self.unreadable.first().map_or("", String::as_str)
            )),
            1 => out.push(format!(
                "1 file could not be read: {}. It may have been removed during the scan, still be downloading, or belong to another user.",
                self.unreadable.first().map_or("", String::as_str)
            )),
            n => out.push(format!(
                "{n} files could not be read. They may have been removed during the scan, still be downloading, or belong to another user.{}",
                match self.unreadable_folders {
                    0 => String::new(),
                    1 => " 1 of them is a folder, and nothing in it was scanned.".into(),
                    f => format!(" {f} of them are folders, and nothing in those was scanned."),
                }
            )),
        }
        match self.missing.as_slice() {
            [] => {}
            [one] => out.push(format!("{one} no longer exists, so it was not scanned.")),
            many => out.push(format!(
                "{} no longer exist, so they were not scanned.",
                crate::status::name_list(many)
            )),
        }
        out
    }
}

/// "1 file" / "11,641 files".
/// "900 files unchanged since they were last found clean, so not scanned
/// again.", and "1 file … since it was …".
pub fn unchanged_sentence(n: u64) -> String {
    format!(
        "{} unchanged since {} last found clean, so not scanned again.",
        files(n),
        if n == 1 { "it was" } else { "they were" }
    )
}

pub fn files(n: u64) -> String {
    if n == 1 {
        "1 file".into()
    } else {
        format!("{} files", thousands(n))
    }
}

/// 11641 as "11,641".
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Unix seconds.
    pub time: u64,
    pub paths: Vec<String>,
    pub engine: String,
    pub outcome: Outcome,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
    pub duration_ms: u64,
    /// File counts per scanned folder, taken during the scan.
    #[serde(default)]
    pub folders: Vec<crate::folders::FolderCount>,
    #[serde(default, skip_serializing_if = "Warnings::is_empty")]
    pub warnings: Warnings,
    /// In the saved result only: folders outside `paths` that were scanned
    /// on their own (from the file manager, or as their files arrived) and
    /// hold a finding. Kept while a finding in them is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<crate::folders::FolderCount>,
}

impl ScanReport {
    /// Whether the folder list was ever scanned. A saved result that only
    /// holds what a scan of chosen files found has no time.
    /// A result without a scan of the folder list: it only holds what
    /// scans of chosen files found.
    fn of_no_scan(engine: &str) -> ScanReport {
        ScanReport {
            time: 0,
            paths: vec![],
            engine: engine.to_string(),
            outcome: Outcome::Clean,
            findings: vec![],
            errors: vec![],
            duration_ms: 0,
            folders: vec![],
            warnings: Warnings::default(),
            extra: vec![],
        }
    }

    pub fn of_the_list(&self) -> bool {
        self.time > 0
    }
}

/// What a scan covered, which decides how its result joins the saved one
/// (see `merged`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The folder list, as "Scan now": it becomes the last scan.
    List,
    /// Chosen files or folders: only what was found in them changes.
    Chosen,
}

impl Scope {
    /// No paths named means the folder list.
    pub fn of(paths: &[String]) -> Scope {
        if paths.is_empty() {
            Scope::List
        } else {
            Scope::Chosen
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// The clamd daemon, via `clamdscan --fdpass`. Fast: signatures stay loaded.
    Daemon,
    /// Standalone `clamscan`. Slower: loads signatures every run.
    Standalone,
}

impl Engine {
    pub fn label(self) -> &'static str {
        match self {
            Engine::Daemon => "clamd",
            Engine::Standalone => "clamscan",
        }
    }
}

/// Which engine is usable right now, if any. The daemon is chosen when its
/// socket exists; `run_with` still falls back to `clamscan` when it turns
/// out not to answer.
pub fn detect_engine() -> Option<Engine> {
    if which("clamdscan").is_some() && clamd_socket().is_some_and(|s| s.exists()) {
        Some(Engine::Daemon)
    } else if which("clamscan").is_some() {
        Some(Engine::Standalone)
    } else {
        None
    }
}

/// Whether a scan can work at all: a scanner is installed and both sets of
/// virus signatures are there (while they are still being downloaded for
/// the first time, one of them is missing).
pub fn can_scan() -> bool {
    let dir = std::env::var("FOIL_CLAMAV_DB").unwrap_or_else(|_| "/var/lib/clamav".into());
    let one_of = |base: &str| {
        ["cvd", "cld"]
            .iter()
            .any(|ext| Path::new(&dir).join(format!("{base}.{ext}")).is_file())
    };
    detect_engine().is_some() && one_of("main") && one_of("daily")
}

/// Whether the fast scanner answers now: it says nothing while it still
/// loads its signatures.
pub fn daemon_answers() -> bool {
    use std::io::{Read, Write};
    let wait = Some(std::time::Duration::from_millis(300));
    let ask = || -> std::io::Result<bool> {
        let path = clamd_socket().ok_or(std::io::ErrorKind::NotFound)?;
        let mut s = std::os::unix::net::UnixStream::connect(path)?;
        s.set_read_timeout(wait)?;
        s.set_write_timeout(wait)?;
        s.write_all(b"zPING\0")?;
        let mut answer = [0; 4];
        s.read_exact(&mut answer)?;
        Ok(&answer == b"PONG")
    };
    ask().unwrap_or(false)
}

/// The clamd socket from `clamd.conf`.
pub fn clamd_socket() -> Option<PathBuf> {
    let conf = std::env::var("FOIL_CLAMD_CONF").unwrap_or_else(|_| "/etc/clamav/clamd.conf".into());
    let text = std::fs::read_to_string(conf).ok()?;
    parse_local_socket(&text)
}

pub fn parse_local_socket(conf: &str) -> Option<PathBuf> {
    conf.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| {
            l.strip_prefix("LocalSocket")
                .filter(|r| r.starts_with(char::is_whitespace))
        })
        .map(|r| PathBuf::from(r.trim()))
}

pub fn which(program: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")?
        .to_str()?
        .split(':')
        .map(|d| Path::new(d).join(program))
        .find(|p| p.is_file())
}

/// Folders scanned by "Scan now": where downloads and autostarted code live.
pub fn default_targets(home: &Path) -> Vec<PathBuf> {
    [
        "Downloads",
        "Documents",
        "Desktop",
        ".local/bin",
        ".config/autostart",
        ".local/share/applications",
    ]
    .iter()
    .map(|p| home.join(p))
    .filter(|p| p.exists())
    .collect()
}

/// The command line for a scan of `targets`, leaving out the folders in
/// `exclude` where the engine allows it (clamdscan cannot; its findings
/// there are dropped afterwards). `None` without targets: a scanner given
/// no path scans the current folder, which is never wanted. Arguments are
/// passed directly, never via a shell.
pub fn command_for(engine: Engine, targets: &[PathBuf], exclude: &[PathBuf]) -> Option<Command> {
    if targets.is_empty() {
        return None;
    }
    let mut cmd = match engine {
        Engine::Daemon => {
            let mut c = Command::new("clamdscan");
            c.args(["--fdpass", "--multiscan", "--no-summary"]);
            c
        }
        Engine::Standalone => {
            let mut c = Command::new("clamscan");
            c.args([
                "--recursive",
                "--no-summary",
                "--max-filesize=100M",
                "--max-scansize=400M",
            ]);
            for d in exclude {
                c.arg(format!(
                    "--exclude-dir=^{}/?$",
                    regex_escape(&d.to_string_lossy())
                ));
            }
            c
        }
    };
    cmd.arg("--");
    cmd.args(targets);
    Some(cmd)
}

/// `s` as a POSIX extended regular expression that matches only itself.
fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if r"\.^$|?*+()[]{}".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// What one line of scanner output says.
#[derive(Debug, PartialEq)]
pub enum Line<'a> {
    /// A file was scanned and is fine.
    Ok(&'a [u8]),
    /// A file matched a signature.
    Found(&'a [u8], String),
    /// A file could not be read: gone, no permission, still being written.
    Unreadable(&'a [u8]),
    /// Something else went wrong.
    Error(String),
    Other,
}

/// Classify one line of clamscan or clamdscan output (stdout or stderr). A
/// name may end in a space and may itself read as a result ("x: OK"), so
/// nothing is trimmed off it and what the line starts with goes first.
pub fn classify(line: &[u8]) -> Line<'_> {
    if let Some(path) = line.strip_prefix(b"ERROR: Can't access file ") {
        return Line::Unreadable(path);
    }
    let message = [&b"ERROR"[..], b"WARNING", b"LibClamAV"]
        .iter()
        .any(|m| line.starts_with(m));
    if !message && let Some(result) = result_line(line) {
        return result;
    }
    if message && let Some(at) = find(line, b"lstat() failed on: ") {
        return Line::Unreadable(&line[at + b"lstat() failed on: ".len()..]);
    }
    let body = line
        .strip_suffix(b" ERROR")
        .unwrap_or(line)
        .trim_ascii_end();
    let body = body
        .strip_prefix(b"WARNING: ")
        .or_else(|| body.strip_prefix(b"ERROR: "))
        .unwrap_or(body);
    for why in [
        &b": Can't access file"[..],
        b": Failed to open file",
        b": Access denied",
        b": Permission denied.",
        b": Permission denied",
        b": No such file or directory",
        b": Can't open directory.",
        b": lstat() failed",
    ] {
        if let Some(path) = body.strip_suffix(why)
            && !path.is_empty()
        {
            return Line::Unreadable(path);
        }
    }
    if line.ends_with(b" ERROR") || line.starts_with(b"ERROR") || line.starts_with(b"WARNING") {
        return Line::Error(String::from_utf8_lossy(line).into_owned());
    }
    Line::Other
}

/// `PATH: OK` or `PATH: Signature FOUND`.
fn result_line(line: &[u8]) -> Option<Line<'_>> {
    for ok in [&b": OK"[..], b": Empty file"] {
        if let Some(path) = line.strip_suffix(ok) {
            return Some(Line::Ok(path));
        }
    }
    let rest = line.strip_suffix(b" FOUND")?;
    let at = rest.windows(2).rposition(|w| w == b": ")?;
    Some(Line::Found(
        &rest[..at],
        String::from_utf8_lossy(&rest[at + 2..]).into_owned(),
    ))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// What a scan's output added up to. Keeps only findings, errors and the
/// first unreadable files; every clean file is only counted.
#[derive(Debug, Default)]
pub struct Tally {
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
    pub unreadable: Vec<String>,
    pub unreadable_count: u64,
    seen_unreadable: HashSet<Vec<u8>>,
    /// Files with a result (clean, found or unreadable).
    pub done: u64,
}

impl Tally {
    /// Take in one line; returns the file it was about when it is a
    /// per-file result (for progress).
    #[cfg(test)]
    pub fn add(&mut self, line: &[u8]) -> Option<String> {
        let l = classify(line);
        self.take(&l);
        match l {
            Line::Ok(p) | Line::Found(p, _) | Line::Unreadable(p) => {
                Some(String::from_utf8_lossy(p).into_owned())
            }
            _ => None,
        }
    }

    /// Take in one classified line; true when it is a new result for a
    /// file (clean, found or unreadable).
    pub fn take(&mut self, line: &Line) -> bool {
        match line {
            Line::Ok(_) => {
                self.done += 1;
                true
            }
            Line::Found(path, sig) => {
                let f = Finding::new(path, sig);
                let new = !self
                    .findings
                    .iter()
                    .any(|x| x.fs_path() == f.fs_path() && x.signature == f.signature);
                if new {
                    self.done += 1;
                    self.findings.push(f);
                }
                new
            }
            Line::Unreadable(path) => {
                // clamscan reports a vanished file twice.
                let new = self.seen_unreadable.insert(path.to_vec());
                if new {
                    self.done += 1;
                    self.unreadable_count += 1;
                    if self.unreadable.len() < MAX_LISTED {
                        self.unreadable
                            .push(String::from_utf8_lossy(path).into_owned());
                    }
                }
                new
            }
            Line::Error(e) => {
                if self.errors.len() < MAX_ERRORS && !self.errors.contains(e) {
                    self.errors.push(e.clone());
                }
                false
            }
            Line::Other => false,
        }
    }

    /// The daemon could not be reached and nothing was scanned.
    pub fn daemon_unreachable(&self) -> bool {
        self.done == 0
            && self.findings.is_empty()
            && self
                .errors
                .iter()
                .any(|e| e.to_lowercase().contains("connect"))
    }
}

/// Parse a scanner's whole output; see `classify`.
#[cfg(test)]
pub fn parse_output(stdout: &[u8], stderr: &[u8]) -> Tally {
    let mut t = Tally::default();
    for line in stdout
        .split(|b| *b == b'\n')
        .chain(stderr.split(|b| *b == b'\n'))
    {
        t.add(line);
    }
    t
}

/// The outcome of a scan from the scanner's exit code (0 clean, 1 virus
/// found, 2 error; `None` when killed by a signal) and what its output
/// said. `unreadable` files explain an exit 2; with any file `left_out`
/// (those, and the ones too large to scan) a scan that found nothing is
/// incomplete, never clean. Returns an error sentence to add, if any.
pub fn conclude(
    code: Option<i32>,
    findings: usize,
    errors: &[String],
    unreadable: u64,
    left_out: u64,
    engine: &str,
) -> (Outcome, Option<String>) {
    match code {
        _ if findings > 0 => (Outcome::Infected, None),
        Some(0) if left_out == 0 => (Outcome::Clean, None),
        Some(0) => (Outcome::Incomplete, None),
        Some(2) if errors.is_empty() && unreadable > 0 => (Outcome::Incomplete, None),
        Some(2) if errors.is_empty() => (
            Outcome::Failed,
            Some(format!("{engine} exited with an error")),
        ),
        Some(2) => (Outcome::Failed, None),
        Some(1) => (
            Outcome::Failed,
            Some(format!(
                "{engine} reported a threat but Foil could not read which file"
            )),
        ),
        Some(c) => (
            Outcome::Failed,
            Some(format!("{engine} exited with code {c}")),
        ),
        None => (
            Outcome::Failed,
            Some(format!("{engine} stopped unexpectedly")),
        ),
    }
}

// ---------------------------------------------------------------- progress

/// What a running scan is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Walking the folders to see what there is to scan.
    Counting,
    /// The scanner is at work.
    Scanning,
    /// Hashing findings and saving the result.
    Finishing,
}

/// One scanned folder's share of the work.
#[derive(Debug, Clone, PartialEq)]
pub struct FolderProgress {
    /// The folder as in the folder list (`Folder.path` in the model).
    pub path: String,
    /// Files with a result, skipped ones included.
    pub done: u64,
    pub total: u64,
}

/// Progress of a running scan. Sent at most about ten times a second.
#[derive(Debug, Clone, PartialEq)]
pub struct Progress {
    pub phase: Phase,
    /// `files_done / files_total`, 0.0..=1.0, once the files are counted
    /// and the scanner reports per file.
    pub fraction: Option<f32>,
    /// The file being scanned (its name, shortened in the middle), or what
    /// Foil is doing.
    pub current: String,
    /// The folder of that file, shortened in the middle.
    pub folder: Option<String>,
    /// The whole path of the file last scanned, control characters made
    /// visible; for a window that shortens it itself.
    pub file: Option<String>,
    /// The scanned folder that file (or, while counting, the folder being
    /// counted) is in, as in `folders`.
    pub root: Option<String>,
    /// "clamd" or "clamscan", once known.
    pub engine: Option<&'static str>,
    /// The standalone scanner is in use: it loads every signature first and
    /// scans one file at a time, so it is many times slower than clamd.
    pub slow_scanner: bool,
    /// While counting: files found so far.
    pub counted: u64,
    /// Files with a result so far, including those skipped as unchanged,
    /// too large or unreadable.
    pub files_done: u64,
    /// Every file in the scanned folders, once counted.
    pub files_total: Option<u64>,
    pub bytes_done: u64,
    pub bytes_total: Option<u64>,
    /// Files actually scanned per second, over the last few seconds.
    pub files_per_sec: Option<f32>,
    /// Seconds left, once enough has been scanned to say.
    pub eta_secs: Option<u64>,
    /// Threats found so far.
    pub threats: u64,
    /// Files skipped because they are unchanged since they were found clean.
    pub unchanged: u64,
    /// Files skipped as too large, and sockets, pipes and devices.
    pub skipped: u64,
    /// Files the scanner could not read.
    pub unreadable: u64,
    /// Per scanned folder, in the order of the folder list.
    pub folders: Vec<FolderProgress>,
}

impl Progress {
    /// Before anything is known.
    pub fn starting() -> Progress {
        Progress {
            phase: Phase::Counting,
            fraction: None,
            current: "Starting".into(),
            folder: None,
            file: None,
            root: None,
            engine: None,
            slow_scanner: false,
            counted: 0,
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            files_per_sec: None,
            eta_secs: None,
            threats: 0,
            unchanged: 0,
            skipped: 0,
            unreadable: 0,
            folders: Vec::new(),
        }
    }

    /// One line for a terminal: "Scanning 3,200 of 11,641 files (27%),
    /// 480 files/s, about 18 s left".
    pub fn line(&self) -> String {
        let mut s = match self.phase {
            Phase::Counting => format!("Counting files: {} so far", thousands(self.counted)),
            Phase::Finishing => "Finishing".to_string(),
            Phase::Scanning => match self.files_total {
                Some(t) => format!("Scanning {} of {}", thousands(self.files_done), files(t)),
                None => format!("Scanning: {} so far", files(self.files_done)),
            },
        };
        if self.phase == Phase::Scanning {
            if let Some(f) = self.fraction {
                s.push_str(&format!(" ({:.0}%)", f * 100.0));
            }
            if let Some(r) = self.files_per_sec {
                s.push_str(&format!(", {r:.0} files/s"));
            }
            if let Some(e) = self.eta_secs {
                s.push_str(&format!(", about {} left", short_duration(e)));
            }
            if self.threats > 0 {
                s.push_str(&format!(
                    ", {} found",
                    if self.threats == 1 {
                        "1 threat".to_string()
                    } else {
                        format!("{} threats", self.threats)
                    }
                ));
            }
        }
        if self.slow_scanner {
            s.push_str(" [slower scanner: the fast one is not running]");
        }
        s
    }
}

/// 75 → "1 min 15 s".
fn short_duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min {} s", secs / 60, secs % 60),
        _ => format!("{} h {} min", secs / 3600, secs % 3600 / 60),
    }
}

/// `s` with control characters made visible and at most `max` characters,
/// cut in the middle: "/home/me/Docu…/report.pdf".
pub fn shorten_middle(s: &str, max: usize) -> String {
    let clean: Vec<char> = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if clean.len() <= max || max < 3 {
        return clean.into_iter().collect();
    }
    let keep = max - 1;
    let head = keep / 2;
    let tail = keep - head;
    let mut out: String = clean[..head].iter().collect();
    out.push('…');
    out.extend(&clean[clean.len() - tail..]);
    out
}

/// Files per second over the last few seconds.
#[derive(Debug, Default)]
struct Rate {
    samples: std::collections::VecDeque<(f64, u64)>,
}

impl Rate {
    const WINDOW: f64 = 5.0;

    fn push(&mut self, t: f64, n: u64) {
        self.samples.push_back((t, n));
        while self.samples.len() > 2 && self.samples[1].0 <= t - Self::WINDOW {
            self.samples.pop_front();
        }
    }

    fn per_sec(&self) -> Option<f32> {
        let (t0, n0) = *self.samples.front()?;
        let (t1, n1) = *self.samples.back()?;
        let dt = t1 - t0;
        (dt >= 1.0).then(|| (n1.saturating_sub(n0)) as f32 / dt as f32)
    }
}

/// How a file came to have a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Done {
    Clean,
    Found,
    Unreadable,
    Unchanged,
    Skipped,
}

/// Keeps the numbers for `Progress` while a scan runs.
struct Meter {
    p: Progress,
    /// Each scanned folder's path bytes, for finding a file's folder.
    roots: Vec<Vec<u8>>,
    /// Files the scanner itself gave a result for (for the rate).
    scanned: u64,
    rate: Rate,
    per_file: bool,
    /// The large files are being scanned: how fast the others went says
    /// nothing about how long these take.
    large: bool,
}

impl Meter {
    fn new(folders: &[(PathBuf, u64)], bytes_total: u64, engine: Engine) -> Meter {
        use std::os::unix::ffi::OsStrExt;
        let mut p = Progress::starting();
        p.phase = Phase::Scanning;
        p.current = "Starting the scanner".into();
        p.engine = Some(engine.label());
        p.slow_scanner = engine == Engine::Standalone;
        p.files_total = Some(folders.iter().map(|f| f.1).sum());
        p.bytes_total = Some(bytes_total);
        p.folders = folders
            .iter()
            .map(|(path, total)| FolderProgress {
                path: path.display().to_string(),
                done: 0,
                total: *total,
            })
            .collect();
        Meter {
            p,
            roots: folders
                .iter()
                .map(|(path, _)| path.as_os_str().as_bytes().to_vec())
                .collect(),
            scanned: 0,
            rate: Rate::default(),
            per_file: true,
            large: false,
        }
    }

    /// The others are done; `n` large files are next, one at a time.
    fn large_files(&mut self, n: u64) {
        self.large = true;
        self.p.current = if n == 1 {
            "Checking 1 large file".into()
        } else {
            format!("Checking {} large files", thousands(n))
        };
        self.p.folder = None;
        self.p.file = None;
        self.p.root = None;
    }

    fn set_engine(&mut self, engine: Engine) {
        self.p.engine = Some(engine.label());
        self.p.slow_scanner = engine == Engine::Standalone;
    }

    /// The scanned folder `path` lies in: the longest root it starts with.
    fn folder_of(&self, path: &[u8]) -> Option<usize> {
        self.roots
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                path.starts_with(r)
                    && (path.len() == r.len() || r.ends_with(b"/") || path[r.len()] == b'/')
            })
            .max_by_key(|(_, r)| r.len())
            .map(|(i, _)| i)
    }

    /// A result for the file at `path` of `size` bytes.
    fn done(&mut self, path: &[u8], size: u64, how: Done) {
        self.p.files_done += 1;
        self.p.bytes_done += size;
        match how {
            Done::Clean => {}
            Done::Found => self.p.threats += 1,
            Done::Unreadable => self.p.unreadable += 1,
            Done::Unchanged => self.p.unchanged += 1,
            Done::Skipped => self.p.skipped += 1,
        }
        if matches!(how, Done::Clean | Done::Found | Done::Unreadable) {
            self.scanned += 1;
            let shown = String::from_utf8_lossy(path);
            let (dir, name) = shown.rsplit_once('/').unwrap_or(("", &shown));
            self.p.current = shorten_middle(name, 60);
            self.p.folder = (!dir.is_empty()).then(|| shorten_middle(dir, 60));
            self.p.file = Some(shorten_middle(&shown, usize::MAX));
        }
        let root = self.folder_of(path);
        if let Some(i) = root {
            self.p.folders[i].done += 1;
        }
        if matches!(how, Done::Clean | Done::Found | Done::Unreadable) {
            self.p.root = root.map(|i| self.p.folders[i].path.clone());
        }
    }

    /// The progress at `t` seconds into the scan.
    fn snapshot(&mut self, t: f64) -> Progress {
        self.rate.push(t, self.scanned);
        let mut p = self.p.clone();
        let total = p.files_total.unwrap_or(0);
        p.fraction =
            (self.per_file && total > 0).then(|| (p.files_done as f32 / total as f32).min(1.0));
        p.files_per_sec = self.rate.per_sec().filter(|_| !self.large);
        p.eta_secs = match p.files_per_sec {
            Some(r) if self.per_file && r > 0.0 && self.scanned >= 20 => {
                Some((total.saturating_sub(p.files_done) as f32 / r).ceil() as u64)
            }
            _ => None,
        };
        p
    }
}

// ---------------------------------------------------------------- clamd

/// What clamd's configuration says about how it scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClamdLimits {
    /// Scans clamd runs at once.
    pub max_threads: usize,
    /// Files larger than this are not scanned (`None`: no limit).
    pub max_file_size: Option<u64>,
}

impl Default for ClamdLimits {
    fn default() -> ClamdLimits {
        // clamd's own defaults.
        ClamdLimits {
            max_threads: 10,
            max_file_size: Some(100 * 1024 * 1024),
        }
    }
}

/// `MaxThreads` and `MaxFileSize` from `clamd.conf` text; clamd's defaults
/// for what it does not set. With `--fdpass` the stream limit does not
/// apply.
pub fn parse_limits(conf: &str) -> ClamdLimits {
    let mut l = ClamdLimits::default();
    for line in conf.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some("MaxThreads"), Some(v)) => {
                if let Ok(n) = v.parse::<usize>() {
                    l.max_threads = n.max(1);
                }
            }
            (Some("MaxFileSize"), Some(v)) => {
                if let Some(n) = parse_size(v) {
                    l.max_file_size = (n > 0).then_some(n);
                }
            }
            _ => {}
        }
    }
    l
}

/// "100M", "25m", "2K", "1G" or plain bytes.
fn parse_size(v: &str) -> Option<u64> {
    let v = v.trim();
    let (num, unit) = match v.char_indices().last()? {
        (i, c) if c.is_ascii_alphabetic() => (&v[..i], c.to_ascii_uppercase()),
        _ => (v, 'B'),
    };
    let n: u64 = num.parse().ok()?;
    let mul = match unit {
        'B' => 1,
        'K' => 1024,
        'M' => 1024 * 1024,
        'G' => 1024 * 1024 * 1024,
        _ => return None,
    };
    n.checked_mul(mul)
}

fn clamd_limits() -> ClamdLimits {
    let conf = std::env::var("FOIL_CLAMD_CONF").unwrap_or_else(|_| "/etc/clamav/clamd.conf".into());
    std::fs::read_to_string(conf)
        .map(|t| parse_limits(&t))
        .unwrap_or_default()
}

/// What the fast scanner takes when nobody set it otherwise (`MaxFileSize`),
/// in bytes. A file over this is a large one: checked by itself, in turns.
pub const LARGE: u64 = 100 * 1024 * 1024;

/// ClamAV cannot scan a file of 2 GB or more, whatever its settings say.
const CEILING: u64 = 2000 * 1024 * 1024;

/// What a large file's contents may come to, unpacked and all.
const LARGE_UNPACKED: &str = "4000M";

/// How many files are unpacked from a large one.
const LARGE_FILES: u32 = 1_000_000;

/// What clamscan adds, with exit code 2, about a file that is over the size
/// limit itself: one that grew after it was listed.
const GREW: &[u8] = b": Virus(es) detected ERROR";

/// How long one large file may take, in milliseconds.
const LARGE_MILLIS: u32 = 10 * 60 * 1000;

/// The scanner's answer for a file it did not look at whole: too large, or
/// too much once unpacked. Not a threat, and not clean.
fn over_a_limit(signature: &str) -> bool {
    signature.starts_with("Heuristics.Limits.Exceeded")
}

/// The scanner for files over the fast scanner's own limit: the stand-alone
/// one, which takes its limits from here and needs no change to the
/// system's settings. It says so when it did not look at a file whole.
fn large_file_command(largest: u64, unpack_in: &Path) -> Command {
    let mut c = Command::new("clamscan");
    c.args(["--no-summary", "--alert-exceeds-max=yes"]);
    c.arg(format!("--max-filesize={largest}"));
    c.arg(format!("--max-scansize={LARGE_UNPACKED}"));
    c.arg(format!("--max-files={LARGE_FILES}"));
    c.arg(format!("--max-scantime={LARGE_MILLIS}"));
    c.arg(format!("--tempdir={}", unpack_in.display()));
    c
}

/// Where large files are unpacked while they are scanned: on disk, for
/// `/tmp` is often memory. Deleted when the scan is over, also one that was
/// stopped, which leaves the scanner no time to clean up.
struct Unpack(PathBuf);

impl Unpack {
    const NAME: &str = "large-files.";

    /// The one folder all of it is in, which no scan enters.
    fn home() -> PathBuf {
        state_dir().join("unpack")
    }

    fn new(within: &Path) -> std::io::Result<Unpack> {
        use std::os::unix::fs::DirBuilderExt;
        static MADE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        std::fs::create_dir_all(within)?;
        // What a Foil that was ended halfway left behind.
        for e in std::fs::read_dir(within)?.flatten() {
            let name = e.file_name();
            let whose = name
                .to_str()
                .and_then(|n| n.strip_prefix(Self::NAME))
                .and_then(|n| n.split('.').next())
                .and_then(|n| n.parse::<u32>().ok());
            if whose.is_some_and(|pid| !Path::new(&format!("/proc/{pid}")).exists()) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        let dir = within.join(format!(
            "{}{}.{}",
            Self::NAME,
            std::process::id(),
            MADE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Unpack(dir))
    }
}

impl Drop for Unpack {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// At least this many files per clamdscan process.
const MIN_PER_WORKER: usize = 64;

/// How many clamdscan processes to run side by side: one per processor,
/// at most clamd's `MaxThreads`, and no more than the files call for.
pub fn workers(cpus: usize, max_threads: usize, files: usize) -> usize {
    cpus.min(max_threads)
        .min(files.div_ceil(MIN_PER_WORKER))
        .max(1)
}

/// `items` in `n` contiguous parts whose sizes differ by at most one.
pub fn split_chunks<T>(items: &[T], n: usize) -> Vec<&[T]> {
    let n = n.clamp(1, items.len().max(1));
    let base = items.len() / n;
    let extra = items.len() % n;
    let mut out = Vec::with_capacity(n);
    let mut at = 0;
    for i in 0..n {
        let len = base + usize::from(i < extra);
        out.push(&items[at..at + len]);
        at += len;
    }
    out
}

/// One exit code for several scanner processes: a signal or an unknown
/// code wins, then the highest of 0 (clean), 1 (found), 2 (error).
pub fn merge_codes(codes: &[Option<i32>]) -> Option<i32> {
    if codes.iter().any(Option::is_none) {
        return None;
    }
    let codes: Vec<i32> = codes.iter().flatten().copied().collect();
    if let Some(odd) = codes.iter().find(|c| !(0..=2).contains(*c)) {
        return Some(*odd);
    }
    Some(codes.into_iter().max().unwrap_or(0))
}

// ------------------------------------------------------- names and output

/// A folder or file to scan: as it was asked for and is reported, and where
/// it really is. The scanner is only given real paths: clamdscan answers
/// "OK" for a symbolic link without looking at what it leads to, and prints
/// a path without the links in it.
#[derive(Debug, Clone, PartialEq)]
struct Place {
    shown: PathBuf,
    real: PathBuf,
}

impl Place {
    fn of(abs: PathBuf) -> Place {
        let real = abs.canonicalize().unwrap_or_else(|_| abs.clone());
        // What a link to one file leads to is what is scanned, flagged and
        // moved to quarantine, so that is what the report names.
        let link_to_file = abs.is_symlink() && !real.is_dir();
        let winding = abs
            .components()
            .any(|c| c == std::path::Component::ParentDir);
        Place {
            shown: if link_to_file || winding {
                real.clone()
            } else {
                abs
            },
            real,
        }
    }
}

/// `path` with the longest `from` it lies in replaced by its `to`.
fn rebase<'a>(path: &Path, roots: impl Iterator<Item = (&'a Path, &'a Path)>) -> PathBuf {
    roots
        .filter_map(|(from, to)| Some((from, to, path.strip_prefix(from).ok()?)))
        .max_by_key(|(from, ..)| from.as_os_str().len())
        .map_or_else(
            || path.to_path_buf(),
            |(_, to, rest)| {
                if rest.as_os_str().is_empty() {
                    to.to_path_buf()
                } else {
                    to.join(rest)
                }
            },
        )
}

fn real_path(places: &[Place], shown: &Path) -> PathBuf {
    rebase(shown, places.iter().map(|p| (&*p.shown, &*p.real)))
}

fn shown_path(places: &[Place], real: &Path) -> PathBuf {
    rebase(real, places.iter().map(|p| (&*p.real, &*p.shown)))
}

/// Longer paths do not fit on a line of the scanner's file list (it reads
/// 1,024 bytes at a time).
const MAX_LIST_LINE: usize = 1000;

/// Whether a path can go in a file list, which is one path per line and
/// loses a carriage return at the end. Any other path is given to the
/// scanner as an argument of its own, see `answers`.
fn fits_in_list(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let b = path.as_os_str().as_bytes();
    b.len() < MAX_LIST_LINE && !b.iter().any(u8::is_ascii_control)
}

/// `paths` in parts that each fit on one command line.
fn argument_parts(paths: &[PathBuf]) -> Vec<&[PathBuf]> {
    const FILES: usize = 200;
    const BYTES: usize = 100_000;
    let mut out = Vec::new();
    let (mut from, mut bytes) = (0, 0);
    for (i, p) in paths.iter().enumerate() {
        let len = p.as_os_str().len() + 1;
        if i > from && (i - from == FILES || bytes + len > BYTES) {
            out.push(&paths[from..i]);
            (from, bytes) = (i, 0);
        }
        bytes += len;
    }
    if from < paths.len() {
        out.push(&paths[from..]);
    }
    out
}

/// What the scanner printed (stdout) about the files it was given as
/// arguments, in the order they were given. Names here may hold line breaks
/// and anything that looks like a result, so the output is not read by the
/// line: each answer has to start with the exact path it is about.
/// `Unreadable` for a file without an answer, or with any other than fine
/// or found.
fn answers<'a>(out: &[u8], given: &'a [PathBuf]) -> Vec<Line<'a>> {
    use std::os::unix::ffi::OsStrExt;
    let mut rest = out;
    given
        .iter()
        .map(|p| {
            let path = p.as_os_str().as_bytes();
            let Some(said) = rest.strip_prefix(path).and_then(|r| r.strip_prefix(b": ")) else {
                return Line::Unreadable(path);
            };
            let end = said.iter().position(|b| *b == b'\n').unwrap_or(said.len());
            rest = said.get(end + 1..).unwrap_or_default();
            match &said[..end] {
                b"OK" | b"Empty file" => Line::Ok(path),
                v => match v.strip_suffix(b" FOUND") {
                    Some(sig) => Line::Found(path, String::from_utf8_lossy(sig).into_owned()),
                    None => Line::Unreadable(path),
                },
            }
        })
        .collect()
}

/// Puts results back together when the scanner walks the folders itself and
/// a name with a line break spreads one over several lines. A line that
/// does not start as a result does (with a scanned folder, or as a message)
/// belongs to the one before; so does one that together with it names a
/// file that is there.
struct Joiner {
    roots: Vec<Vec<u8>>,
    held: Option<Vec<u8>>,
}

impl Joiner {
    fn new(roots: &[PathBuf]) -> Joiner {
        use std::os::unix::ffi::OsStrExt;
        Joiner {
            roots: roots
                .iter()
                .map(|r| r.as_os_str().as_bytes().to_vec())
                .collect(),
            held: None,
        }
    }

    /// Take in a line; returns the result before it, once that is whole.
    fn push(&mut self, line: &[u8]) -> Option<Vec<u8>> {
        use std::os::unix::ffi::OsStrExt;
        if let Some(held) = &mut self.held {
            let mut joined = held.clone();
            joined.push(b'\n');
            joined.extend_from_slice(line);
            let starts = self.roots.iter().any(|r| line.starts_with(r))
                || [&b"ERROR: "[..], b"WARNING: ", b"LibClamAV"]
                    .iter()
                    .any(|m| line.starts_with(m));
            let there = || match classify(&joined) {
                Line::Ok(p) | Line::Found(p, _) | Line::Unreadable(p) => {
                    std::fs::symlink_metadata(std::ffi::OsStr::from_bytes(p)).is_ok()
                }
                _ => false,
            };
            if !starts || there() {
                *held = joined;
                return None;
            }
        }
        self.held.replace(line.to_vec())
    }
}

/// The lists of files written for one run of the scanner, deleted when it
/// is over, however it ends.
#[derive(Default)]
struct Lists(Vec<PathBuf>);

impl Drop for Lists {
    fn drop(&mut self) {
        for l in &self.0 {
            let _ = std::fs::remove_file(l);
        }
    }
}

/// The scanner, set to say one thing about every file it is given.
fn per_file_command(engine: Engine) -> Command {
    match engine {
        Engine::Daemon => {
            let mut c = Command::new("clamdscan");
            c.args(["--fdpass", "--no-summary"]);
            c
        }
        Engine::Standalone => {
            let mut c = Command::new("clamscan");
            c.args(["--no-summary", "--max-filesize=100M", "--max-scansize=400M"]);
            c
        }
    }
}

// ---------------------------------------------------------------- the scan

/// How much a scan looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reach {
    /// Every file again, also those found clean before and unchanged since.
    pub full: bool,
    /// Files up to this many bytes. Those over the fast scanner's own limit
    /// go to the stand-alone scanner, after the others.
    pub largest: u64,
}

/// Run a scan, reporting progress and stopping early when `stop` is set.
/// Counts the files per target first (kept in the report), then scans
/// what changed since the last clean result (everything when `reach.full`). A
/// stopped scan ends with the error "Stopped after N of M files." and keeps
/// what it found. Targets that no longer exist are left out and named in
/// `warnings.missing`; without any target left the scan fails without
/// running a scanner. The caller records the report in the history
/// (`History::record_report`). Call from a worker thread.
pub fn run_with(
    targets: &[PathBuf],
    reach: Reach,
    progress: &dyn Fn(Progress),
    stop: &AtomicBool,
) -> ScanReport {
    run_in(
        targets,
        &Quarantine::default(),
        detect_engine,
        reach,
        &crate::scan_cache::path(),
        progress,
        stop,
    )
}

fn run_in(
    targets: &[PathBuf],
    quarantine: &Quarantine,
    detect: impl FnOnce() -> Option<Engine>,
    reach: Reach,
    cache_path: &Path,
    progress: &dyn Fn(Progress),
    stop: &AtomicBool,
) -> ScanReport {
    use crate::folders::{FileStamp, Listing};
    use std::os::unix::ffi::OsStrExt;
    let started = std::time::Instant::now();
    let mut warnings = Warnings::default();
    let mut places: Vec<Place> = Vec::new();
    for t in targets {
        let abs = std::path::absolute(t).unwrap_or_else(|_| t.clone());
        match std::fs::metadata(&abs) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warnings.missing.push(t.display().to_string());
            }
            // One that is there but cannot be looked at is counted as such.
            _ => places.push(Place::of(abs)),
        }
    }
    let present: Vec<PathBuf> = places.iter().map(|p| p.shown.clone()).collect();
    let paths: Vec<String> = present.iter().map(|p| p.display().to_string()).collect();
    let failed = |engine: &str, errors: Vec<String>, folders, warnings| ScanReport {
        time: now(),
        paths: paths.clone(),
        engine: engine.into(),
        outcome: Outcome::Failed,
        findings: vec![],
        errors,
        duration_ms: started.elapsed().as_millis() as u64,
        folders,
        warnings,
        extra: vec![],
    };
    if present.is_empty() {
        let why = match warnings.missing.as_slice() {
            [] => "There are no folders to scan.".to_string(),
            [one] => format!("There are no folders to scan: {one} no longer exists."),
            many => format!(
                "There are no folders to scan: {} no longer exist.",
                crate::status::name_list(many)
            ),
        };
        return failed("none", vec![why], vec![], warnings);
    }
    let Some(mut engine) = detect() else {
        return failed(
            "none",
            vec!["ClamAV is not installed, so Foil cannot scan.".into()],
            vec![],
            warnings,
        );
    };

    // Counting: never a long silent phase.
    let throttle = std::cell::Cell::new(None::<std::time::Instant>);
    let due = || {
        let now = std::time::Instant::now();
        let ok = throttle
            .get()
            .is_none_or(|t| now.duration_since(t) >= Duration::from_millis(100));
        if ok {
            throttle.set(Some(now));
        }
        ok
    };
    let tick = |left: u64, dir: &Path| {
        if due() {
            let mut p = Progress::starting();
            p.engine = Some(engine.label());
            p.slow_scanner = engine == Engine::Standalone;
            p.current = "Counting files".into();
            p.counted = crate::folders::MAX_FILES - left;
            p.folder = Some(shorten_middle(&dir.to_string_lossy(), 60));
            p.root = present
                .iter()
                .filter(|t| dir.starts_with(t))
                .max_by_key(|t| t.as_os_str().len())
                .map(|t| t.display().to_string());
            progress(p);
        }
    };
    tick(crate::folders::MAX_FILES, &present[0]);
    let mut skip = quarantine.skip_paths();
    skip.push(Unpack::home());
    skip.extend(Unpack::home().canonicalize());
    let mut budget = crate::folders::MAX_FILES;
    let mut listing = Listing::default();
    let folders: Vec<_> = present
        .iter()
        .map(|t| crate::folders::count_except(t, &mut budget, Some(&mut listing), &skip, &tick))
        .collect();
    let complete = !folders.iter().any(|f| f.capped);
    if stop.load(Ordering::Relaxed) {
        return failed(
            engine.label(),
            vec!["Stopped while counting files.".into()],
            folders,
            warnings,
        );
    }

    // What needs the scanner: not unchanged files, not oversized ones.
    // Large ones wait for a scanner of their own, when it can be told by
    // name what to scan.
    let limits = match engine {
        Engine::Daemon => clamd_limits(),
        Engine::Standalone => ClamdLimits::default(),
    };
    let own_limit = |l: ClamdLimits| l.max_file_size.unwrap_or(CEILING).min(CEILING);
    let largest = if complete && which("clamscan").is_some() {
        reach.largest.min(CEILING)
    } else {
        0
    };
    let mut large: Vec<(u64, PathBuf)> = Vec::new();
    let version = complete
        .then(|| crate::scan_cache::signature_version(engine))
        .flatten();
    let cache = match (&version, reach.full) {
        (Some(v), false) => {
            let files = listing.files.iter().map(|(p, _)| p.as_path());
            crate::scan_cache::ScanCache::load_for(cache_path, v, files)
        }
        _ => Default::default(),
    };
    let bytes_total = listing.files.iter().map(|(_, s)| s.size).sum();
    let mut meter = Meter::new(
        &present
            .iter()
            .cloned()
            .zip(folders.iter().map(|f| f.files))
            .collect::<Vec<_>>(),
        bytes_total,
        engine,
    );
    meter.per_file = complete || engine == Engine::Standalone;
    let mut clean: Vec<(Vec<u8>, FileStamp)> = Vec::new();
    // Unchanged files, scanned with older signatures, whose turn with the
    // new ones is another day: they stay on record as they were.
    let mut waiting: Vec<(Vec<u8>, FileStamp, crate::scan_cache::Mark)> = Vec::new();
    let began = now();
    let today = crate::scan_cache::day_of(began);
    // By their real paths, which is how the scanner names them.
    let mut to_scan: Vec<PathBuf> = Vec::new();
    // Every file that needs a result, with whether it has one. What is left
    // without one when the scanner is done was not scanned.
    let mut pending: std::collections::HashMap<Vec<u8>, (FileStamp, bool)> = Default::default();
    let too_large = |w: &mut Warnings, meter: &mut Meter, path: &Path, size: u64| {
        meter.done(path.as_os_str().as_bytes(), size, Done::Skipped);
        w.too_large += 1;
        if w.oversized.len() < MAX_LISTED {
            w.oversized.push(path.display().to_string());
        }
    };
    for (p, s) in listing.files {
        let bytes = p.as_os_str().as_bytes();
        use crate::scan_cache::Known;
        let known = cache.for_scan(&p, &s, began, largest);
        if known == Known::Current {
            meter.done(bytes, s.size, Done::Unchanged);
            clean.push((bytes.to_vec(), s));
        } else if let Known::Older(mark) = known {
            meter.done(bytes, s.size, Done::Unchanged);
            waiting.push((bytes.to_vec(), s, mark));
        } else if let Known::CutShort(mark) = known {
            too_large(&mut warnings, &mut meter, &p, s.size);
            waiting.push((bytes.to_vec(), s, mark));
        } else if s.size > own_limit(limits).max(largest) {
            too_large(&mut warnings, &mut meter, &p, s.size);
        } else {
            let real = real_path(&places, &p);
            let new = pending
                .insert(real.as_os_str().as_bytes().to_vec(), (s, false))
                .is_none();
            if new && s.size > own_limit(limits) {
                large.push((s.size, real));
            } else if new {
                to_scan.push(real);
            } else {
                // Inside two of the folders: scanned once, counted in both.
                meter.done(bytes, s.size, Done::Unchanged);
                meter.p.unchanged -= 1;
            }
        }
    }
    drop(cache);
    warnings.unchanged = meter.p.unchanged;
    warnings.special = listing.special;
    meter.p.skipped += listing.special;
    // Folders the walk could not open, files it could not look at.
    let mut unread = Tally::default();
    for (p, is_folder) in &listing.unread {
        let path = p.as_os_str().as_bytes();
        if unread.take(&Line::Unreadable(path)) {
            warnings.unreadable_folders += u64::from(*is_folder);
            meter.done(path, 0, Done::Unreadable);
        }
    }
    progress(meter.snapshot(started.elapsed().as_secs_f64()));

    let mut tally = Tally::default();
    let marked = crate::no_threat::load();
    let mut codes: Vec<Option<i32>> = Vec::new();
    // Set while the large files are scanned, after all the others.
    let mut unpack: Option<Unpack> = None;
    // The scanner did not look at some file whole.
    let mut cut_short = false;
    let mut large_since = None;
    let (code, stopped) = loop {
        let scanner = || match &unpack {
            Some(u) => large_file_command(largest, &u.0),
            None => per_file_command(engine),
        };
        // Told by name, the scanner reports per file and leaves out what
        // needs no scan; when the walk was capped it walks the folders
        // itself.
        let mut lists = Lists::default();
        let mut by_argument: Vec<PathBuf> = Vec::new();
        let cmds: Vec<Command> = if complete {
            let (listed, odd): (Vec<PathBuf>, Vec<PathBuf>) =
                to_scan.iter().cloned().partition(|p| fits_in_list(p));
            by_argument = odd;
            // A name that another one starts with comes after it, so the
            // answer to the longer one is never read as that of the shorter.
            by_argument
                .sort_unstable_by(|a, b| b.as_os_str().as_bytes().cmp(a.as_os_str().as_bytes()));
            let parts = match engine {
                Engine::Daemon if unpack.is_none() => {
                    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
                    split_chunks(&listed, workers(cpus, limits.max_threads, listed.len()))
                }
                _ => vec![&listed[..]],
            };
            let mut cmds = Vec::new();
            for part in parts.into_iter().filter(|p| !p.is_empty()) {
                let list = match write_file_list(part) {
                    Ok(l) => l,
                    // What was found among the others is not lost with it.
                    Err(e) if unpack.is_some() => {
                        tally
                            .errors
                            .push(format!("Could not write the list of large files: {e}"));
                        continue;
                    }
                    Err(e) => {
                        return failed(
                            engine.label(),
                            vec![format!("Could not write the list of files to scan: {e}")],
                            folders,
                            warnings,
                        );
                    }
                };
                let mut c = scanner();
                c.arg(format!("--file-list={}", list.display()));
                lists.0.push(list);
                cmds.push(c);
            }
            cmds
        } else {
            let real: Vec<PathBuf> = places.iter().map(|p| p.real.clone()).collect();
            command_for(engine, &real, &skip).into_iter().collect()
        };
        let in_large = unpack.is_some();
        let mut take = |tally: &mut Tally, l: &Line| {
            let (path, how) = match l {
                Line::Ok(p) => (*p, Done::Clean),
                Line::Found(p, _) => (*p, Done::Found),
                Line::Unreadable(p) => (*p, Done::Unreadable),
                Line::Error(e) if in_large && e.as_bytes().ends_with(GREW) => return,
                _ => {
                    tally.take(l);
                    return;
                }
            };
            let entry = pending.get_mut(path);
            // The scanner stumbled over a name that is not one of the files
            // it was given; the file that is meant stays without a result.
            if complete && entry.is_none() && how != Done::Found {
                return;
            }
            let shown = shown_path(&places, Path::new(std::ffi::OsStr::from_bytes(path)));
            if let Line::Found(_, sig) = l
                && over_a_limit(sig)
            {
                cut_short = true;
                let size = entry.map_or(0, |(stamp, answered)| {
                    *answered = true;
                    if in_large && let Some(v) = &version {
                        let mark = crate::scan_cache::Mark::cut_short(today, largest, v);
                        waiting.push((shown.as_os_str().as_bytes().to_vec(), *stamp, mark));
                    }
                    stamp.size
                });
                too_large(&mut warnings, &mut meter, &shown, size);
                return;
            }
            let shown = shown.as_os_str().as_bytes();
            if tally.take(&match l {
                Line::Ok(_) => Line::Ok(shown),
                Line::Found(_, sig) => Line::Found(shown, sig.clone()),
                _ => Line::Unreadable(shown),
            }) {
                let mut size = 0;
                if let Some((stamp, answered)) = entry {
                    *answered = true;
                    size = stamp.size;
                    if how == Done::Clean {
                        clean.push((shown.to_vec(), *stamp));
                    }
                }
                // Not counted as a threat while the scan runs either.
                let found = how == Done::Found;
                let place = Path::new(std::ffi::OsStr::from_bytes(shown));
                let how = match found && crate::no_threat::covers(&marked, place) {
                    true => Done::Clean,
                    false => how,
                };
                meter.done(shown, size, how);
            }
            if due() {
                progress(meter.snapshot(started.elapsed().as_secs_f64()));
            }
        };
        let mut joiner = Joiner::new(&places.iter().map(|p| p.real.clone()).collect::<Vec<_>>());
        let mut result = stream_all(cmds, stop, |from, line| {
            if complete || from == Source::Stderr {
                take(&mut tally, &classify(line));
            } else if let Some(whole) = joiner.push(line) {
                take(&mut tally, &classify(&whole));
            }
        });
        if let Some(last) = joiner.held.take() {
            take(&mut tally, &classify(&last));
        }
        drop(lists);
        // The files a list cannot name, one command after the other.
        for part in argument_parts(&by_argument) {
            let Ok(Some(given)) = &mut result else { break };
            if tally.daemon_unreachable() {
                break;
            }
            let mut c = scanner();
            c.arg("--").args(part);
            let mut out = Vec::new();
            match stream_all(vec![c], stop, |from, line| match from {
                Source::Stdout => {
                    out.extend_from_slice(line);
                    out.push(b'\n');
                }
                // Paths are only taken from the answers.
                Source::Stderr => {
                    if let l @ Line::Error(_) = classify(line) {
                        take(&mut tally, &l);
                    }
                }
            }) {
                Ok(Some(more)) => given.extend(more),
                other => result = other,
            }
            if matches!(result, Ok(Some(_))) && !tally.daemon_unreachable() {
                for l in answers(&out, part) {
                    take(&mut tally, &l);
                }
            }
        }
        match result {
            Ok(None) => break (None, true),
            Ok(Some(_))
                if engine == Engine::Daemon
                    && unpack.is_none()
                    && tally.daemon_unreachable()
                    && which("clamscan").is_some() =>
            {
                // The socket is there but clamd does not answer (stopped,
                // or still loading its signatures): scan without it.
                engine = Engine::Standalone;
                tally = Tally::default();
                meter.set_engine(engine);
                // Shown in the window: plain words.
                meter.p.current =
                    "Starting the slower scanner: the fast one does not answer".into();
                // Its size limit may be lower than clamd's was.
                let max = own_limit(ClamdLimits::default());
                to_scan.retain(|p| {
                    let Some((s, answered)) = pending.get_mut(p.as_os_str().as_bytes()) else {
                        return true;
                    };
                    if s.size <= max {
                        return true;
                    }
                    if s.size <= largest {
                        large.push((s.size, p.clone()));
                        return false;
                    }
                    *answered = true;
                    too_large(&mut warnings, &mut meter, &shown_path(&places, p), s.size);
                    false
                });
                progress(meter.snapshot(started.elapsed().as_secs_f64()));
            }
            Ok(Some(given)) if unpack.is_some() => {
                // One that was ended (it needs a lot of memory) did not
                // answer for every file, which is said below.
                codes.extend(given.into_iter().filter(Option::is_some));
                break (merge_codes(&codes), false);
            }
            Ok(Some(given)) => {
                codes.extend(given);
                if large.is_empty() {
                    break (merge_codes(&codes), false);
                }
                match Unpack::new(&Unpack::home()) {
                    Ok(u) => unpack = Some(u),
                    Err(e) => {
                        tally.errors.push(format!(
                            "Could not make a folder to unpack large files in: {e}"
                        ));
                        break (merge_codes(&codes), false);
                    }
                }
                // The small ones first, so it is seen to move.
                large.sort_unstable();
                to_scan = large.iter().map(|(_, p)| p.clone()).collect();
                meter.large_files(to_scan.len() as u64);
                large_since = Some(std::time::Instant::now());
                progress(meter.snapshot(started.elapsed().as_secs_f64()));
            }
            // What was found among the others is not lost with it.
            Err(e) if unpack.is_some() => {
                tally.errors.push(format!("clamscan: {e}"));
                break (merge_codes(&codes), false);
            }
            Err(e) => {
                return failed(
                    engine.label(),
                    vec![format!("{}: {e}", engine.label())],
                    folders,
                    warnings,
                );
            }
        }
    };
    drop(unpack);
    warnings.large_ms = large_since.map_or(0, |t| t.elapsed().as_millis() as u64);
    // A file it did not look at whole is no threat, though the scanner's
    // exit code says so.
    let code = match code {
        Some(1 | 2)
            if cut_short
                && tally.findings.is_empty()
                && tally.errors.is_empty()
                && tally.unreadable_count == 0 =>
        {
            Some(0)
        }
        Some(1) if cut_short && tally.findings.is_empty() => Some(0),
        c => c,
    };
    // A large file without an answer: the scanner could not cope with it.
    if !stopped {
        for (size, p) in &large {
            if let Some((_, answered)) = pending.get_mut(p.as_os_str().as_bytes())
                && !*answered
            {
                *answered = true;
                too_large(&mut warnings, &mut meter, &shown_path(&places, p), *size);
            }
        }
    }
    // What explains an exit with an error: files the scanner named.
    let named_unreadable = tally.unreadable_count;
    if !stopped {
        // Whatever the reason, a file without a result was not scanned.
        let mut without: Vec<_> = pending
            .iter()
            .filter(|(_, (_, answered))| complete && !answered)
            .map(|(p, (s, _))| {
                let real = Path::new(std::ffi::OsStr::from_bytes(p));
                (shown_path(&places, real), s.size)
            })
            .collect();
        without.sort_unstable();
        for (p, size) in without {
            let path = p.as_os_str().as_bytes();
            if tally.take(&Line::Unreadable(path)) {
                meter.done(path, size, Done::Unreadable);
            }
        }
    }
    for (p, _) in &listing.unread {
        tally.take(&Line::Unreadable(p.as_os_str().as_bytes()));
    }
    meter.p.phase = Phase::Finishing;
    meter.p.current = "Finishing".into();
    progress(meter.snapshot(started.elapsed().as_secs_f64()));

    // Clean files are remembered, also from a stopped scan; never findings.
    // A folder scanned to the end replaces what was on record inside it;
    // what is on record for everything else stays.
    if let Some(v) = &version {
        let finished: Vec<PathBuf> = if stopped {
            Vec::new()
        } else {
            present.iter().filter(|p| p.is_dir()).cloned().collect()
        };
        let _ = crate::scan_cache::merge_at(
            cache_path,
            v,
            today,
            &finished,
            clean.iter().map(|(p, s)| (&p[..], *s)),
            waiting.iter().map(|(p, s, m)| (&p[..], *s, m.clone())),
        );
    }
    let duration_ms = started.elapsed().as_millis() as u64;
    let Tally {
        mut findings,
        mut errors,
        unreadable,
        unreadable_count,
        ..
    } = tally;
    // clamdscan cannot leave the quarantine out; what it found there is
    // already dealt with.
    findings.retain(|f| {
        let p = f.fs_path();
        !quarantine.holds(&p) && !quarantine.holds(&real_path(&places, &p))
    });
    let flagged = findings.len();
    // As the list is now: one may have been marked while the scan ran.
    let marked = crate::no_threat::load();
    findings.retain(|f| !crate::no_threat::covers(&marked, &f.fs_path()));
    warnings.no_threat = (flagged - findings.len()) as u64;
    // The scanner says there is a threat: it is one the user knows about.
    let code = match code {
        Some(1) if warnings.no_threat > 0 && findings.is_empty() => Some(0),
        c => c,
    };
    for f in &mut findings {
        let p = f.fs_path();
        if let Ok(meta) = std::fs::metadata(&p) {
            f.size = Some(meta.len());
        }
        f.sha256 = sha256_file(&p);
    }
    let outcome = if stopped {
        errors.insert(
            0,
            format!(
                "Stopped after {} of {}.",
                thousands(meter.p.files_done),
                files(meter.p.files_total.unwrap_or(0))
            ),
        );
        if findings.is_empty() {
            Outcome::Failed
        } else {
            Outcome::Infected
        }
    } else {
        let (outcome, extra) = conclude(
            code,
            findings.len(),
            &errors,
            named_unreadable,
            unreadable_count + warnings.too_large,
            engine.label(),
        );
        errors.extend(extra);
        outcome
    };
    warnings.unreadable = unreadable;
    warnings.unreadable_count = unreadable_count;
    ScanReport {
        time: now(),
        paths,
        engine: engine.label().into(),
        outcome,
        findings,
        errors,
        duration_ms,
        folders,
        warnings,
        extra: vec![],
    }
}

/// A list of files for the scanner, private to the user, in the state dir.
/// Refuses a path that would not come back out of it as it went in.
fn write_file_list(list: &[PathBuf]) -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    static WRITTEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if !list.iter().all(|p| fits_in_list(p)) {
        return Err(std::io::Error::other("a name does not fit on a line"));
    }
    let mut bytes = Vec::new();
    for p in list {
        bytes.extend_from_slice(p.as_os_str().as_bytes());
        bytes.push(b'\n');
    }
    let path = state_dir().join(format!(
        "scan-list.{}.{}",
        std::process::id(),
        WRITTEN.fetch_add(1, Ordering::Relaxed)
    ));
    crate::expected::write_private(&path, &bytes)?;
    Ok(path)
}

/// Where a line of the scanner's output came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Stdout,
    Stderr,
}

/// Run `cmds` side by side, calling `line` for every line any of them
/// prints on stdout or stderr, as raw bytes. Returns their exit codes
/// (`None` for one killed by a signal), or `Ok(None)` when stopped: then
/// every process is killed at once.
fn stream_all(
    cmds: Vec<Command>,
    stop: &AtomicBool,
    mut line: impl FnMut(Source, &[u8]),
) -> std::io::Result<Option<Vec<Option<i32>>>> {
    use std::io::BufRead;
    use std::process::Stdio;
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel::<(Source, Vec<u8>)>();
    let mut children = Vec::new();
    let kill_all = |children: &mut Vec<std::process::Child>| {
        for c in children.iter_mut() {
            let _ = c.kill();
        }
        for c in children.iter_mut() {
            let _ = c.wait();
        }
    };
    for mut cmd in cmds {
        let mut child = match cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                kill_all(&mut children);
                return Err(e);
            }
        };
        let out = child.stdout.take().expect("piped");
        let err = child.stderr.take().expect("piped");
        for (from, r) in [
            (
                Source::Stdout,
                Box::new(out) as Box<dyn std::io::Read + Send>,
            ),
            (Source::Stderr, Box::new(err)),
        ] {
            let tx = tx.clone();
            std::thread::spawn(move || {
                for l in std::io::BufReader::new(r)
                    .split(b'\n')
                    .map_while(Result::ok)
                {
                    if tx.send((from, l)).is_err() {
                        break;
                    }
                }
            });
        }
        children.push(child);
    }
    drop(tx);
    loop {
        if stop.load(Ordering::Relaxed) {
            kill_all(&mut children);
            return Ok(None);
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok((from, l)) => line(from, &l),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let mut codes = Vec::new();
    for mut c in children {
        codes.push(c.wait()?.code());
    }
    Ok(Some(codes))
}

/// SHA-256 via coreutils, so Foil needs no crypto dependency.
pub fn sha256_file(path: &Path) -> Option<String> {
    let out = Command::new("sha256sum")
        .arg("--")
        .arg(path)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let hash = text.split_whitespace().next()?;
    (out.status.success() && hash.len() == 64).then(|| hash.to_string())
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Age of the newest signature database, or None if there are none.
pub fn signature_age() -> Option<Duration> {
    let dir = std::env::var("FOIL_CLAMAV_DB").unwrap_or_else(|_| "/var/lib/clamav".into());
    ["daily.cld", "daily.cvd", "main.cld", "main.cvd"]
        .iter()
        .filter_map(|f| {
            std::fs::metadata(Path::new(&dir).join(f))
                .ok()?
                .modified()
                .ok()
        })
        .max()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
}

// ---------------------------------------------------------------- state

pub fn state_dir() -> PathBuf {
    if let Ok(d) = std::env::var("FOIL_STATE_DIR") {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or(home.join(".local/state"))
        .join("foil")
}

pub fn report_path() -> PathBuf {
    state_dir().join("last-scan.json")
}

/// Save a scan's result for the dashboard: joined with the result saved
/// before (see `merged`), under the report's lock, with findings that were
/// quarantined while this scan ran marked.
pub fn save_report(report: &ScanReport, scope: Scope, stopped: bool) -> std::io::Result<()> {
    save_report_in(
        &report_path(),
        &Quarantine::default(),
        report,
        scope,
        stopped,
    )
}

pub fn save_report_in(
    path: &Path,
    q: &Quarantine,
    report: &ScanReport,
    scope: Scope,
    stopped: bool,
) -> std::io::Result<()> {
    crate::expected::with_lock(path, || {
        let mut new = report.clone();
        mark_quarantined(&mut new, &q.list());
        match merged(
            load_report_at(path).as_ref(),
            &new,
            scope,
            stopped,
            &on_disk,
        ) {
            Some(r) => crate::expected::write_private(path, &serde_json::to_vec_pretty(&r)?),
            None => Ok(()),
        }
    })
}

/// How a path stands on disk, for `merged`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDisk {
    Gone,
    File,
    Folder,
}

/// Never follows a symbolic link, like the scan itself.
pub fn on_disk(p: &Path) -> OnDisk {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => OnDisk::Folder,
        Ok(_) => OnDisk::File,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => OnDisk::Gone,
        // Out of reach now (its folder was closed), not gone.
        Err(_) => OnDisk::File,
    }
}

/// The saved result after a scan: `new` joined with `old`, the result
/// saved before. `None`: there is nothing to save and `old` stays.
///
/// A threat Foil knows about never drops out because another scan did not
/// look at it. A finding from before stays unless this scan found the file
/// again (the new finding takes its place), the file is gone, or this scan
/// checked it and found it clean. Checked means: inside what was scanned,
/// by a scan that ran to its end without an error and could read the file.
///
/// A scan of the folder list (`Scope::List`) becomes the last scan, with
/// its time, folders, counts and warnings; files quarantined before drop
/// out of the result then. A scan of chosen files or folders
/// (`Scope::Chosen`) and a scan that was stopped leave the last scan as it
/// is and change only the findings, and the count of a listed folder they
/// counted. Without a result saved before and without a finding there is
/// nothing to save; a chosen scan that failed changes nothing.
///
/// A folder outside the list that was scanned on its own, or was taken
/// out of the list, is kept in `extra` with its count while it holds a
/// finding, so the window can show where that finding is.
pub fn merged(
    old: Option<&ScanReport>,
    new: &ScanReport,
    scope: Scope,
    stopped: bool,
    on_disk: &dyn Fn(&Path) -> OnDisk,
) -> Option<ScanReport> {
    let failed = new.outcome == Outcome::Failed;
    // Every file inside `new.paths` got a result.
    let complete = !stopped && !failed && new.errors.is_empty();
    let becomes_last = scope == Scope::List && !stopped;
    if !becomes_last && new.findings.is_empty() && (failed || old.is_none()) {
        return None;
    }
    let mut out = match (becomes_last, old) {
        (true, _) => new.clone(),
        (false, Some(o)) => o.clone(),
        (false, None) => ScanReport::of_no_scan(&new.engine),
    };
    let w = &new.warnings;
    let all_named = w.unreadable_count as usize <= w.unreadable.len()
        && w.too_large as usize <= w.oversized.len();
    // The file itself, or a folder it is in.
    let unread = |f: &Finding| {
        !all_named
            || (w.unreadable.iter().chain(&w.oversized)).any(|p| Path::new(&f.path).starts_with(p))
    };
    let scanned = |p: &Path| new.paths.iter().any(|r| p.starts_with(r));
    out.findings = new.findings.clone();
    for f in old.map_or(&[][..], |o| &o.findings) {
        let p = f.fs_path();
        if new.findings.iter().any(|n| n.fs_path() == p) {
            continue;
        }
        let checked = complete && scanned(&p);
        let keep = if f.quarantined {
            // In the quarantine, not at its place: nothing to check.
            if becomes_last { !complete } else { !checked }
        } else {
            on_disk(&p) != OnDisk::Gone && !(checked && !unread(f))
        };
        if keep {
            out.findings.push(f.clone());
        }
    }
    if !becomes_last {
        for c in &new.folders {
            if let Some(mine) = out.folders.iter_mut().find(|x| x.path == c.path) {
                *mine = c.clone();
            }
        }
    }
    // Folders outside the list that hold a finding, the newest count first.
    let listed = |p: &Path| out.paths.iter().any(|r| p.starts_with(r));
    let mut roots: Vec<&crate::folders::FolderCount> = Vec::new();
    if !becomes_last {
        roots.extend(
            new.folders
                .iter()
                .filter(|c| on_disk(Path::new(&c.path)) == OnDisk::Folder),
        );
    }
    if let Some(o) = old {
        roots.extend(&o.extra);
        if becomes_last {
            // Taken out of the list since.
            roots.extend(&o.folders);
        }
    }
    let mut extra: Vec<crate::folders::FolderCount> = Vec::new();
    for r in roots {
        let root = Path::new(&r.path);
        let holds = out.findings.iter().any(|f| {
            let p = f.fs_path();
            p.starts_with(root) && !listed(&p)
        });
        if holds && !listed(root) && !extra.iter().any(|e| e.path == r.path) {
            extra.push(r.clone());
        }
    }
    // A folder inside another one that is kept is part of it.
    let kept: Vec<PathBuf> = extra.iter().map(|e| PathBuf::from(&e.path)).collect();
    extra.retain(|e| {
        let me = Path::new(&e.path);
        !kept.iter().any(|k| k != me && me.starts_with(k))
    });
    out.extra = extra;
    out.outcome = match out.outcome {
        // The last scan of the list failed; a finding does not undo that.
        Outcome::Failed => Outcome::Failed,
        _ if !out.findings.is_empty() => Outcome::Infected,
        _ if out.warnings.left_out() > 0 => Outcome::Incomplete,
        _ => Outcome::Clean,
    };
    Some(out)
}

/// A file quarantined (from the previous report) while this scan ran is
/// one of its findings, but already gone: mark it.
fn mark_quarantined(r: &mut ScanReport, entries: &[crate::quarantine::Entry]) {
    let start = r.time.saturating_sub(r.duration_ms / 1000 + 1);
    for f in r.findings.iter_mut().filter(|f| !f.quarantined) {
        let p = f.fs_path();
        if std::fs::symlink_metadata(&p).is_err()
            && entries
                .iter()
                .any(|e| e.time >= start && e.original_path().as_deref() == Some(&p))
        {
            f.quarantined = true;
        }
    }
}

pub fn load_report() -> Option<ScanReport> {
    load_report_at(&report_path())
}

pub fn load_report_at(path: &Path) -> Option<ScanReport> {
    without_by_hand(serde_json::from_slice(&std::fs::read(path).ok()?).ok()?)
}

/// The report without files their owner moved to quarantine and put back: no
/// scan flagged those. Foil 0.6.2 and older saved them as threats, and as
/// most lie outside the folder list, no later scan ever took them out.
fn without_by_hand(r: ScanReport) -> Option<ScanReport> {
    without(r, |f| f.signature == crate::quarantine::BY_HAND)
}

/// The report without the findings `gone` names. `None` when nothing else
/// was in it.
fn without(mut r: ScanReport, gone: impl Fn(&Finding) -> bool) -> Option<ScanReport> {
    let before = r.findings.len();
    r.findings.retain(|f| !gone(f));
    if r.findings.len() == before {
        return Some(r);
    }
    if r.findings.is_empty() {
        if !r.of_the_list() {
            return None;
        }
        r.outcome = match r.outcome {
            Outcome::Infected if r.warnings.left_out() > 0 => Outcome::Incomplete,
            Outcome::Infected => Outcome::Clean,
            other => other,
        };
    }
    // Folders outside the list are kept only for a finding in them.
    let findings = &r.findings;
    r.extra
        .retain(|c| findings.iter().any(|f| f.fs_path().starts_with(&c.path)));
    Some(r)
}

/// Save `report` without the findings `gone` names. Under the report's lock,
/// which the caller holds.
pub fn save_without(
    path: &Path,
    report: ScanReport,
    gone: impl Fn(&Finding) -> bool,
) -> std::io::Result<()> {
    match without(report, gone) {
        Some(r) => crate::expected::write_private(path, &serde_json::to_vec_pretty(&r)?),
        None => std::fs::remove_file(path),
    }
}

/// Save `report` (or a new one) with `finding` in it as a threat. Under the
/// report's lock, which the caller holds.
pub fn save_with(path: &Path, report: Option<ScanReport>, finding: Finding) -> std::io::Result<()> {
    let mut r = report.unwrap_or_else(|| ScanReport::of_no_scan(""));
    let place = finding.fs_path();
    r.findings.retain(|f| f.fs_path() != place);
    r.findings.push(finding);
    if r.outcome != Outcome::Failed {
        r.outcome = Outcome::Infected;
    }
    crate::expected::write_private(path, &serde_json::to_vec_pretty(&r)?)
}

/// Quarantine a file from the last scan's findings and mark it in the saved
/// report. Refuses paths that are not an open finding. Returns the
/// quarantine entry (see `quarantine::Quarantine` to list, restore or
/// delete it).
pub fn quarantine_finding(path: &str) -> std::io::Result<crate::quarantine::Entry> {
    quarantine_finding_in(&report_path(), &Quarantine::default(), path)
}

/// Load, quarantine and save under the report's lock, so a scan finishing
/// meanwhile is never overwritten by the older report.
pub fn quarantine_finding_in(
    report_path: &Path,
    q: &Quarantine,
    path: &str,
) -> std::io::Result<crate::quarantine::Entry> {
    crate::expected::with_lock(report_path, || {
        let mut report = load_report_at(report_path)
            .ok_or_else(|| std::io::Error::other("there is no scan result"))?;
        let finding = report
            .findings
            .iter_mut()
            .find(|f| f.path == path && !f.quarantined)
            .ok_or_else(|| std::io::Error::other("not a finding of the last scan"))?;
        let entry = q.add(
            &finding.fs_path(),
            &finding.signature,
            finding.sha256.clone(),
        )?;
        finding.quarantined = true;
        crate::expected::write_private(report_path, &serde_json::to_vec_pretty(&report)?)?;
        Ok(entry)
    })
}

/// Quarantine a file no scan flagged, because its owner asks: the program
/// file of a running program, wherever it runs from (a home folder, `/tmp`).
/// Only a regular file that this user owns; never a link, never anything
/// of the system's or of another user.
pub fn quarantine_own(path: &str) -> std::io::Result<crate::quarantine::Entry> {
    quarantine_own_in(&Quarantine::default(), Path::new(path))
}

pub fn quarantine_own_in(q: &Quarantine, path: &Path) -> std::io::Result<crate::quarantine::Entry> {
    use std::os::unix::fs::MetadataExt;
    let refuse = |why: &str| Err(std::io::Error::other(why.to_string()));
    if !path.is_absolute() {
        return refuse("its place is not known");
    }
    if q.holds(path) {
        return refuse("it is in the quarantine already");
    }
    let meta = std::fs::symlink_metadata(path)?;
    let me = std::fs::metadata("/proc/self")?.uid();
    if !meta.is_file() || meta.uid() != me {
        return refuse("it is not a file of your own");
    }
    q.add(path, crate::quarantine::BY_HAND, None)
}

/// Put a quarantined file back where it was, and show it in the saved
/// report as a threat again when a scan flagged it; one its owner moved by
/// hand is no threat, there or back. Returns where it went. Refuses, in a
/// sentence, when it cannot go back.
pub fn restore_quarantined(id: &str) -> std::io::Result<PathBuf> {
    restore_quarantined_in(&report_path(), &Quarantine::default(), id)
}

/// Restore and mark under the report's lock, like `quarantine_finding_in`.
pub fn restore_quarantined_in(
    report_path: &Path,
    q: &Quarantine,
    id: &str,
) -> std::io::Result<PathBuf> {
    crate::expected::with_lock(report_path, || {
        use std::os::unix::ffi::OsStrExt;
        // What it was flagged as, for a result that no longer names it.
        let signature = q
            .list()
            .into_iter()
            .find(|e| e.id == id)
            .map(|e| e.signature)
            .filter(|s| s != crate::quarantine::BY_HAND);
        let back = q.restore(id)?;
        let mut report = load_report_at(report_path);
        let known = report
            .as_mut()
            .and_then(|r| r.findings.iter_mut().find(|f| f.fs_path() == back));
        let changed = match (known, signature) {
            (Some(f), _) => std::mem::replace(&mut f.quarantined, false),
            // A scan of the list since then dropped it from the result. Back
            // at its place it is a threat Foil knows about again: the window
            // shows it, and the background watch does not take a file the
            // person put back for one that just arrived.
            (None, Some(signature)) => {
                let r = report.get_or_insert_with(|| ScanReport::of_no_scan(""));
                r.findings
                    .push(Finding::new(back.as_os_str().as_bytes(), &signature));
                if r.outcome != Outcome::Failed {
                    r.outcome = Outcome::Infected;
                }
                true
            }
            (None, None) => false,
        };
        if let (true, Some(report)) = (changed, &report) {
            crate::expected::write_private(report_path, &serde_json::to_vec_pretty(report)?)?;
        }
        Ok(back)
    })
}

#[cfg(test)]
mod tests {
    /// Unchanged files are skipped, and large ones scanned.
    const QUICK: Reach = Reach {
        full: false,
        largest: CEILING,
    };

    use super::*;

    #[test]
    fn only_a_file_of_your_own_goes_to_quarantine_by_hand() {
        let tmp = tempfile::tempdir().unwrap();
        let q = Quarantine::at(tmp.path().join("q"));
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let tool = bin.join("tool");
        std::fs::write(&tool, b"#!/bin/sh\n").unwrap();
        // The system's file, a folder, a link, a place not known: refused.
        assert!(quarantine_own_in(&q, Path::new("/usr/bin/env")).is_err());
        assert!(quarantine_own_in(&q, &bin).is_err());
        let link = bin.join("link");
        std::os::unix::fs::symlink(&tool, &link).unwrap();
        assert!(quarantine_own_in(&q, &link).is_err());
        assert!(quarantine_own_in(&q, Path::new("bin/tool")).is_err());
        assert!(tool.exists());
        // The file itself: moved, recorded as moved by hand, and it comes back.
        let e = quarantine_own_in(&q, &tool).unwrap();
        assert!(!tool.exists());
        assert_eq!(e.signature, crate::quarantine::BY_HAND);
        assert_eq!(q.restore(&e.id).unwrap(), tool);
        assert!(tool.exists());
    }

    #[test]
    fn a_file_put_back_is_a_threat_again_in_the_saved_result() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("last-scan.json");
        let q = Quarantine::at(tmp.path().join("q"));
        let bad = tmp.path().join("bad.exe");
        std::fs::write(&bad, "x").unwrap();
        let r = report(
            now(),
            vec![Finding::new(bad.to_str().unwrap().as_bytes(), "Eicar")],
        );
        save_report_in(&p, &q, &r, Scope::List, false).unwrap();
        let e = quarantine_finding_in(&p, &q, bad.to_str().unwrap()).unwrap();
        assert!(load_report_at(&p).unwrap().findings[0].quarantined);
        assert_eq!(restore_quarantined_in(&p, &q, &e.id).unwrap(), bad);
        assert!(bad.exists());
        assert!(!load_report_at(&p).unwrap().findings[0].quarantined);
        assert!(q.list().is_empty());
        // Gone from the quarantine: nothing to put back.
        assert!(restore_quarantined_in(&p, &q, &e.id).is_err());
    }

    #[test]
    fn a_file_moved_by_hand_and_put_back_is_no_threat() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("last-scan.json");
        let q = Quarantine::at(tmp.path().join("q"));
        let tool = tmp.path().join("tool");
        std::fs::write(&tool, "x").unwrap();
        // With a result, and without one: nothing is made of it.
        for saved in [Some(report(now(), vec![])), None] {
            let _ = std::fs::remove_file(&p);
            if let Some(r) = &saved {
                save_report_in(&p, &q, r, Scope::List, false).unwrap();
            }
            let e = quarantine_own_in(&q, &tool).unwrap();
            assert_eq!(restore_quarantined_in(&p, &q, &e.id).unwrap(), tool);
            assert_eq!(load_report_at(&p), saved);
        }
    }

    #[test]
    fn a_threat_an_older_foil_made_of_a_file_put_back_is_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("last-scan.json");
        let q = Quarantine::at(tmp.path().join("q"));
        let by_hand = Finding::new(b"/home/me/tool", crate::quarantine::BY_HAND);
        let real = Finding::new(b"/home/me/bad.exe", "Eicar");
        let write = |r: &ScanReport| std::fs::write(&p, serde_json::to_vec(r).unwrap()).unwrap();
        let mut old = report(now(), vec![by_hand.clone()]);
        old.outcome = Outcome::Infected;
        write(&old);
        let r = load_report_at(&p).unwrap();
        assert!(r.findings.is_empty());
        assert_eq!(r.outcome, Outcome::Clean);
        // Files the scan left out are still said.
        old.warnings.too_large = 1;
        write(&old);
        assert_eq!(load_report_at(&p).unwrap().outcome, Outcome::Incomplete);
        // A real threat beside it stays one.
        old.findings.push(real.clone());
        write(&old);
        let r = load_report_at(&p).unwrap();
        assert_eq!(r.findings, vec![real]);
        assert_eq!(r.outcome, Outcome::Infected);
        // The only thing in a result without a scan of the list.
        old.findings = vec![by_hand];
        old.time = 0;
        write(&old);
        assert_eq!(load_report_at(&p), None);
        // The next scan writes it without.
        save_report_in(&p, &q, &report(now(), vec![]), Scope::List, false).unwrap();
        assert!(
            !std::fs::read_to_string(&p)
                .unwrap()
                .contains("moved by you")
        );
    }

    #[test]
    fn a_file_put_back_after_the_result_forgot_it_is_a_threat_foil_knows() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("last-scan.json");
        let q = Quarantine::at(tmp.path().join("q"));
        let bad = tmp.path().join("bad.exe");
        let path = bad.to_str().unwrap();
        std::fs::write(&bad, "x").unwrap();
        let r = report(now(), vec![Finding::new(path.as_bytes(), "Eicar")]);
        save_report_in(&p, &q, &r, Scope::List, false).unwrap();
        let e = quarantine_finding_in(&p, &q, path).unwrap();
        // The next scan of the list no longer names what is in quarantine.
        save_report_in(&p, &q, &report(now(), vec![]), Scope::List, false).unwrap();
        assert!(load_report_at(&p).unwrap().findings.is_empty());
        assert_eq!(restore_quarantined_in(&p, &q, &e.id).unwrap(), bad);
        let after = load_report_at(&p).unwrap();
        assert_eq!(after.findings.len(), 1);
        let f = &after.findings[0];
        assert_eq!((f.path.as_str(), f.signature.as_str()), (path, "Eicar"));
        assert!(!f.quarantined);
        assert_eq!(after.outcome, Outcome::Infected);
        // Also without any result on disk: the first thing Foil knows then.
        let e = quarantine_finding_in(&p, &q, path).unwrap();
        std::fs::remove_file(&p).unwrap();
        restore_quarantined_in(&p, &q, &e.id).unwrap();
        let only = load_report_at(&p).unwrap();
        assert!(!only.of_the_list());
        assert_eq!(only.findings.len(), 1);
        assert!(!only.findings[0].quarantined);
    }

    #[test]
    fn parses_findings_and_errors() {
        let out = b"/home/me/Downloads/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n\
                   /home/me/Downloads/odd: name.txt: Eicar-Signature FOUND\n\
                   /home/me/Downloads/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n\
                   /home/me/Downloads/fine.txt: OK\n";
        let err = b"ERROR: Could not lookup something\nWARNING: something\n";
        let t = parse_output(out, err);
        assert_eq!(t.findings.len(), 2, "duplicates are merged");
        assert_eq!(t.findings[0].path, "/home/me/Downloads/eicar.com");
        assert_eq!(t.findings[0].signature, "Win.Test.EICAR_HDB-1");
        assert_eq!(
            t.findings[1].path, "/home/me/Downloads/odd: name.txt",
            "colons in names survive"
        );
        assert_eq!(t.errors.len(), 2);
        assert_eq!(t.done, 3);
    }

    #[test]
    fn clean_output_has_no_findings() {
        let t = parse_output(b"", b"");
        assert!(t.findings.is_empty() && t.errors.is_empty() && t.done == 0);
    }

    #[test]
    fn recognises_every_way_a_file_cannot_be_read() {
        // As printed by clamdscan 1.5 (file list and paths) and clamscan.
        let out = b"/d/ok.txt: OK\n\
                    /d/noread.txt: Failed to open file\n\
                    /d/gone.txt: No such file or directory\n\
                    /d/secret: Access denied\n\
                    d/locked: Can't open directory.\n\
                    /d/x: Permission denied. ERROR\n";
        let err = b"ERROR: Can't access file /d/vanished.part\n\
                    WARNING: /d/gone.txt: Can't access file\n\
                    ERROR: lstat() failed on: /d/link\n";
        let t = parse_output(out, err);
        assert!(t.errors.is_empty(), "{:?}", t.errors);
        assert_eq!(t.unreadable_count, 7, "{:?}", t.unreadable);
        assert!(t.unreadable.contains(&"/d/vanished.part".to_string()));
        assert!(t.unreadable.contains(&"/d/link".to_string()));
        assert_eq!(
            t.unreadable.iter().filter(|p| *p == "/d/gone.txt").count(),
            1,
            "reported twice, counted once"
        );
        assert_eq!(t.done, 8);
    }

    #[test]
    fn only_findings_and_errors_are_kept_and_unreadable_names_are_capped() {
        let mut t = Tally::default();
        for i in 0..10_000 {
            t.add(format!("/d/{i}: OK").as_bytes());
        }
        for i in 0..(MAX_LISTED + 50) {
            t.add(format!("/d/u{i}: Failed to open file").as_bytes());
        }
        assert_eq!(t.done, 10_000 + MAX_LISTED as u64 + 50);
        assert_eq!(t.unreadable.len(), MAX_LISTED);
        assert_eq!(t.unreadable_count, MAX_LISTED as u64 + 50);
    }

    #[test]
    fn non_utf8_finding_keeps_its_exact_bytes() {
        let mut t = Tally::default();
        t.add(b"/d/caf\xe9.exe: Eicar FOUND");
        t.add(b"/d/plain.exe: Eicar FOUND");
        let f = &t.findings[0];
        assert_eq!(f.path, "/d/caf\u{FFFD}.exe");
        assert_eq!(
            f.fs_path().as_os_str().as_encoded_bytes(),
            b"/d/caf\xe9.exe"
        );
        assert_eq!(t.findings[1].raw_path, None, "only when needed");
        let json = serde_json::to_string(&t.findings[1]).unwrap();
        assert!(!json.contains("raw_path"), "{json}");
        let back: Finding = serde_json::from_str(&serde_json::to_string(f).unwrap()).unwrap();
        assert_eq!(back.fs_path(), f.fs_path());
    }

    #[test]
    fn exit_codes_map_to_outcomes() {
        let none: &[String] = &[];
        let err = ["ERROR: something broke".to_string()];
        assert_eq!(
            conclude(Some(0), 0, none, 0, 0, "clamd"),
            (Outcome::Clean, None)
        );
        assert_eq!(
            conclude(Some(1), 2, none, 0, 0, "clamd").0,
            Outcome::Infected
        );
        assert_eq!(
            conclude(Some(2), 1, &err, 0, 0, "clamd").0,
            Outcome::Infected,
            "a finding counts even when something else failed"
        );
        assert_eq!(
            conclude(Some(2), 0, none, 3, 3, "clamd"),
            (Outcome::Incomplete, None),
            "unreadable files only: nothing found, but never called clean"
        );
        assert_eq!(
            conclude(Some(2), 0, &err, 3, 3, "clamd"),
            (Outcome::Failed, None)
        );
        let (o, why) = conclude(Some(2), 0, none, 0, 0, "clamd");
        assert_eq!(o, Outcome::Failed);
        assert!(why.unwrap().contains("exited with an error"));
        let (o, why) = conclude(Some(1), 0, none, 0, 0, "clamscan");
        assert_eq!(o, Outcome::Failed, "exit 1 without a finding is not clean");
        assert!(why.unwrap().contains("threat"));
        assert_eq!(
            conclude(Some(40), 0, none, 0, 0, "clamscan").0,
            Outcome::Failed
        );
        assert_eq!(conclude(None, 0, none, 0, 0, "clamscan").0, Outcome::Failed);
    }

    #[test]
    fn an_unanswered_daemon_is_noticed() {
        let t = parse_output(
            b"",
            b"ERROR: Could not connect to clamd on LocalSocket /run/clamav/clamd.ctl: Connection refused\n",
        );
        assert!(t.daemon_unreachable());
        let t = parse_output(b"/x: OK\n", b"ERROR: Could not connect to clamd\n");
        assert!(!t.daemon_unreachable(), "it did scan something");
    }

    /// One command through `stream_all`.
    fn stream(
        cmd: &mut Command,
        stop: &AtomicBool,
        mut line: impl FnMut(&[u8]),
    ) -> std::io::Result<Option<Option<i32>>> {
        let cmd = std::mem::replace(cmd, Command::new("true"));
        Ok(stream_all(vec![cmd], stop, |_, l| line(l))?.map(|c| c[0]))
    }

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    }

    #[test]
    fn stream_reports_both_outputs_and_the_exit_code() {
        let mut lines = Vec::new();
        let code = stream(
            &mut sh("echo '/a: OK'; echo 'ERROR: Can'\\''t access file /b' >&2; exit 2"),
            &AtomicBool::new(false),
            |l| lines.push(String::from_utf8_lossy(l).into_owned()),
        )
        .unwrap();
        assert_eq!(code, Some(Some(2)));
        lines.sort();
        assert_eq!(lines, ["/a: OK", "ERROR: Can't access file /b"]);

        let mut t = Tally::default();
        let code = stream(
            &mut sh("printf '/x: Eicar FOUND\\n'; exit 1"),
            &AtomicBool::new(false),
            |l| {
                t.add(l);
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            conclude(code, t.findings.len(), &t.errors, 0, 0, "x").0,
            Outcome::Infected
        );
        let killed = stream(&mut sh("kill -9 $$"), &AtomicBool::new(false), |_| {}).unwrap();
        assert_eq!(killed, Some(None), "killed by a signal: no code");
    }

    #[test]
    fn stream_stops_when_asked() {
        let stop = AtomicBool::new(true);
        assert_eq!(stream(&mut sh("sleep 5"), &stop, |_| {}).unwrap(), None);
    }

    #[test]
    fn reads_local_socket() {
        let conf =
            "# LocalSocket /nope\nLocalSocketGroup clamav\nLocalSocket /run/clamav/clamd.ctl\n";
        assert_eq!(
            parse_local_socket(conf),
            Some(PathBuf::from("/run/clamav/clamd.ctl"))
        );
        assert_eq!(parse_local_socket("#LocalSocket /x\n"), None);
    }

    #[test]
    fn command_never_uses_a_shell_and_ends_options() {
        let cmd = command_for(
            Engine::Daemon,
            &[PathBuf::from("-rf"), PathBuf::from("/tmp/a b")],
            &[],
        )
        .unwrap();
        assert_eq!(cmd.get_program(), "clamdscan");
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(args.contains(&"--fdpass".to_string()));
        let dashdash = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(&args[dashdash + 1..], ["-rf", "/tmp/a b"]);
    }

    #[test]
    fn no_targets_means_no_command() {
        assert!(command_for(Engine::Daemon, &[], &[]).is_none());
        assert!(command_for(Engine::Standalone, &[], &[]).is_none());
    }

    #[test]
    fn clamscan_leaves_the_quarantine_out() {
        let cmd = command_for(
            Engine::Standalone,
            &[PathBuf::from("/home/me")],
            &[PathBuf::from("/home/me/.local/share/foil/quarantine")],
        )
        .unwrap();
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(
            args.contains(&r"--exclude-dir=^/home/me/\.local/share/foil/quarantine/?$".to_string()),
            "{args:?}"
        );
        assert_eq!(regex_escape("a+b(c)"), r"a\+b\(c\)");
    }

    #[test]
    fn empty_or_vanished_targets_fail_without_running_a_scanner() {
        let tmp = tempfile::tempdir().unwrap();
        let q = Quarantine::at(tmp.path().join("q"));
        let never = || -> Option<Engine> { panic!("no scanner may run") };
        let cache = tmp.path().join("scan-cache");
        let stop = AtomicBool::new(false);
        let r = run_in(&[], &q, never, QUICK, &cache, &|_| {}, &stop);
        assert_eq!(r.outcome, Outcome::Failed);
        assert_eq!(r.errors, ["There are no folders to scan."]);
        assert!(r.paths.is_empty());

        let gone = tmp.path().join("Downloads");
        let r = run_in(
            std::slice::from_ref(&gone),
            &q,
            never,
            QUICK,
            &cache,
            &|_| {},
            &stop,
        );
        assert_eq!(r.outcome, Outcome::Failed);
        assert!(r.errors[0].contains("no longer exists"), "{:?}", r.errors);
        assert_eq!(r.warnings.missing, [gone.display().to_string()]);

        let r = run_in(
            &[tmp.path().to_path_buf(), gone],
            &q,
            || None,
            QUICK,
            &cache,
            &|_| {},
            &stop,
        );
        assert_eq!(
            r.paths,
            [tmp.path().display().to_string()],
            "the rest is scanned"
        );
        assert_eq!(r.warnings.missing.len(), 1);
        assert!(r.errors[0].contains("not installed"));
    }

    #[test]
    fn warnings_read_as_sentences() {
        let w = Warnings {
            unreadable: vec!["/d/a.part".into()],
            unreadable_count: 1,
            missing: vec![],
            ..Default::default()
        };
        assert_eq!(w.sentences().len(), 1);
        assert!(w.sentences()[0].contains("/d/a.part"));
        let w = Warnings {
            unreadable: vec!["/a".into(), "/b".into()],
            unreadable_count: 900,
            missing: vec!["~/Old".into(), "~/Gone".into()],
            unchanged: 10_900,
            special: 2,
            ..Default::default()
        };
        let s = w.sentences();
        assert!(s[0].starts_with("10,900 files unchanged"), "{s:?}");
        assert!(s[1].starts_with("2 sockets, pipes or device files skipped"));
        assert!(s[2].starts_with("900 files could not be read"));
        assert!(s[3].contains("no longer exist"));
        assert!(Warnings::default().is_empty());
        assert!(
            !Warnings {
                unchanged: 1,
                ..Default::default()
            }
            .is_empty(),
            "skipped files are always written down"
        );
        assert_eq!(thousands(11_641), "11,641");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_000_000), "1,000,000");
        assert_eq!(files(1), "1 file");
    }

    #[test]
    fn work_is_split_into_even_chunks_one_per_processor_within_clamds_threads() {
        assert_eq!(workers(32, 10, 18_356), 10, "capped by MaxThreads");
        assert_eq!(workers(4, 10, 18_356), 4, "one per processor");
        assert_eq!(workers(32, 10, 100), 2, "no more than the files call for");
        assert_eq!(workers(32, 10, 1), 1);
        assert_eq!(workers(32, 10, 0), 1);
        let items: Vec<u32> = (0..23).collect();
        let parts = split_chunks(&items, 5);
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [5, 5, 5, 4, 4]
        );
        assert_eq!(parts.concat(), items, "every file once, in order");
        assert_eq!(split_chunks(&items[..2], 10).len(), 2, "never empty parts");
        assert_eq!(split_chunks::<u32>(&[], 4), vec![&[] as &[u32]]);
    }

    #[test]
    fn exit_codes_of_parallel_scanners_merge() {
        assert_eq!(merge_codes(&[Some(0), Some(0)]), Some(0));
        assert_eq!(merge_codes(&[Some(0), Some(1), Some(0)]), Some(1));
        assert_eq!(merge_codes(&[Some(1), Some(2)]), Some(2));
        assert_eq!(merge_codes(&[Some(2), Some(40)]), Some(40), "odd codes win");
        assert_eq!(merge_codes(&[Some(0), None]), None, "a signal wins");
        assert_eq!(merge_codes(&[]), Some(0));
    }

    #[test]
    fn reads_clamds_thread_and_size_limits() {
        let l =
            parse_limits("# MaxThreads 99\nMaxThreads 6\nMaxFileSize 25M\nStreamMaxLength 10M\n");
        assert_eq!(l.max_threads, 6);
        assert_eq!(l.max_file_size, Some(25 * 1024 * 1024));
        assert_eq!(parse_limits(""), ClamdLimits::default());
        assert_eq!(
            parse_limits("MaxFileSize 0\n").max_file_size,
            None,
            "no limit"
        );
        assert_eq!(parse_size("4096"), Some(4096));
        assert_eq!(parse_size("2k"), Some(2048));
        assert_eq!(parse_size("1G"), Some(1 << 30));
        assert_eq!(parse_size("lots"), None);
    }

    #[test]
    fn progress_counts_files_bytes_folders_rate_and_time_left() {
        let folders = [
            (PathBuf::from("/home/me/Downloads"), 100),
            (PathBuf::from("/home/me/Downloads2"), 50),
        ];
        let mut m = Meter::new(&folders, 1_500, Engine::Daemon);
        m.done(b"/home/me/Downloads/a", 10, Done::Unchanged);
        m.done(b"/home/me/Downloads2/b", 10, Done::Skipped);
        let p = m.snapshot(0.0);
        assert_eq!((p.files_done, p.files_total), (2, Some(150)));
        assert_eq!((p.unchanged, p.skipped), (1, 1));
        assert_eq!(p.folders[0].done, 1, "Downloads2 is not inside Downloads");
        assert_eq!(p.folders[1].done, 1);
        assert_eq!(p.files_per_sec, None, "not yet");
        assert_eq!(p.eta_secs, None);
        // 40 files a second for two seconds.
        for i in 0..80 {
            let how = match i {
                0 => Done::Found,
                1 => Done::Unreadable,
                _ => Done::Clean,
            };
            m.done(format!("/home/me/Downloads/sub/f{i}").as_bytes(), 10, how);
            if i == 39 {
                m.snapshot(1.0);
            }
        }
        let p = m.snapshot(2.0);
        assert_eq!(p.files_done, 82);
        assert_eq!(p.bytes_done, 820);
        assert_eq!((p.threats, p.unreadable), (1, 1));
        assert_eq!(p.folders[0].done, 81);
        assert_eq!(p.files_per_sec, Some(40.0));
        assert_eq!(p.eta_secs, Some(2), "68 files left at 40 a second");
        assert!((p.fraction.unwrap() - 82.0 / 150.0).abs() < 1e-6);
        assert_eq!(p.current, "f79");
        assert_eq!(p.folder.as_deref(), Some("/home/me/Downloads/sub"));
        assert_eq!(p.file.as_deref(), Some("/home/me/Downloads/sub/f79"));
        assert_eq!(p.root.as_deref(), Some("/home/me/Downloads"));
        assert!(
            p.line().contains("Scanning 82 of 150 files (55%)"),
            "{}",
            p.line()
        );
        assert!(p.line().contains("1 threat found"));
        // The rate looks at the last few seconds only.
        m.snapshot(10.0);
        assert_eq!(m.snapshot(12.0).files_per_sec, Some(0.0));
    }

    #[test]
    fn the_slow_scanner_says_so() {
        let mut m = Meter::new(&[(PathBuf::from("/x"), 1)], 1, Engine::Daemon);
        assert!(!m.snapshot(0.0).slow_scanner);
        m.set_engine(Engine::Standalone);
        let p = m.snapshot(0.1);
        assert!(p.slow_scanner && p.engine == Some("clamscan"));
        assert!(p.line().contains("slower scanner"));
    }

    #[test]
    fn long_names_are_shortened_in_the_middle_and_made_safe() {
        assert_eq!(shorten_middle("short.pdf", 60), "short.pdf");
        let s = shorten_middle("/home/me/Documents/a/very/long/folder/name/report.pdf", 20);
        assert_eq!(s.chars().count(), 20);
        assert!(s == "/home/me/…report.pdf", "{s}");
        assert_eq!(shorten_middle("evil\nname\u{1b}[2J", 60), "evil?name?[2J");
        assert_eq!(short_duration(75), "1 min 15 s");
        assert_eq!(short_duration(3700), "1 h 1 min");
    }

    #[test]
    fn stopping_kills_every_scanner_at_once() {
        let stop = AtomicBool::new(false);
        let started = std::time::Instant::now();
        let mut seen = 0;
        let r = stream_all(
            vec![
                sh("echo one; sleep 30"),
                sh("echo two; sleep 30"),
                sh("sleep 30"),
            ],
            &stop,
            |_, _| {
                seen += 1;
                if seen == 2 {
                    stop.store(true, Ordering::Relaxed);
                }
            },
        )
        .unwrap();
        assert_eq!(r, None);
        assert!(started.elapsed() < Duration::from_secs(5), "promptly");
    }

    #[test]
    fn parallel_streams_deliver_every_line_and_every_code() {
        let mut lines = Vec::new();
        let codes = stream_all(
            vec![
                sh("for i in 1 2 3; do echo /a/$i: OK; done"),
                sh("echo /b/x: Eicar FOUND; exit 1"),
            ],
            &AtomicBool::new(false),
            |_, l| lines.push(l.to_vec()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(lines.len(), 4);
        assert_eq!(codes, [Some(0), Some(1)]);
        assert_eq!(merge_codes(&codes), Some(1));
    }

    #[test]
    fn stopping_while_counting_scans_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let q = Quarantine::at(tmp.path().join("q"));
        let r = run_in(
            &[tmp.path().to_path_buf()],
            &q,
            || Some(Engine::Daemon),
            QUICK,
            &tmp.path().join("cache"),
            &|_| {},
            &AtomicBool::new(true),
        );
        assert_eq!(r.outcome, Outcome::Failed);
        assert!(r.errors[0].starts_with("Stopped"), "{:?}", r.errors);
    }

    // ------------------------------------------------ names out of the ordinary

    fn os(b: &[u8]) -> PathBuf {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(b))
    }

    #[test]
    fn a_file_list_only_takes_names_that_come_back_out_as_they_went_in() {
        for fine in [
            &b"/d/-lead"[..],
            b"/d/trail ",
            b"/d/ lead",
            b"/d/bad\xe9.exe",
            b"/d/x: OK",
            b"/d/y FOUND",
        ] {
            assert!(fits_in_list(&os(fine)), "{fine:?}");
        }
        let long = [&b"/d/"[..], &[b'a'; 1100][..]].concat();
        for odd in [
            &b"/d/b\nclean.txt: OK"[..],
            b"/d/cr\r",
            b"/d/\x1b[2K",
            &long,
        ] {
            assert!(!fits_in_list(&os(odd)), "{odd:?}");
            assert!(
                write_file_list(&[os(b"/d/a"), os(odd)]).is_err(),
                "never written as if it were two files"
            );
        }
    }

    #[test]
    fn names_given_as_arguments_come_in_parts_that_fit() {
        let many: Vec<PathBuf> = (0..450)
            .map(|i| os(format!("/d/{i}\n").as_bytes()))
            .collect();
        let parts = argument_parts(&many);
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [200, 200, 50]
        );
        assert_eq!(parts.concat(), many);
        let long: Vec<PathBuf> = (0..60).map(|_| os(&[b'a'; 4000])).collect();
        assert!(argument_parts(&long).iter().all(|p| p.len() <= 25));
        assert_eq!(argument_parts(&long).concat().len(), 60);
        assert!(argument_parts(&[]).is_empty());
    }

    #[test]
    fn answers_are_read_by_the_exact_name_they_are_about() {
        // In the order `run_in` gives them: the longer name first.
        let given = [
            os(b"/d/spoof\n/d/good: OK"),
            os(b"/d/gone\nx"),
            os(b"/d/closed\nx"),
            os(b"/d/cr\r"),
            os(b"/d/b\nclean.txt: OK"),
            os(b"/d/b\nclean.txt"),
        ];
        let out = b"/d/spoof\n/d/good: OK: Eicar FOUND\n\
                    /d/closed\nx: Failed to open file\n\
                    /d/cr\r: Empty file\n\
                    /d/b\nclean.txt: OK: Eicar-Test-Signature FOUND\n\
                    /d/b\nclean.txt: OK\n";
        assert_eq!(
            answers(out, &given),
            [
                Line::Found(b"/d/spoof\n/d/good: OK", "Eicar".into()),
                Line::Unreadable(b"/d/gone\nx"),
                Line::Unreadable(b"/d/closed\nx"),
                Line::Ok(b"/d/cr\r"),
                Line::Found(b"/d/b\nclean.txt: OK", "Eicar-Test-Signature".into()),
                Line::Ok(b"/d/b\nclean.txt"),
            ]
        );
        assert!(
            answers(b"", &given)
                .iter()
                .all(|l| matches!(l, Line::Unreadable(_))),
            "no answer is never taken for a good one"
        );
    }

    #[test]
    fn a_name_that_reads_as_a_result_is_still_a_name() {
        assert_eq!(classify(b"/d/x: OK: OK"), Line::Ok(b"/d/x: OK"));
        assert_eq!(
            classify(b"/d/x: OK: Eicar FOUND"),
            Line::Found(b"/d/x: OK", "Eicar".into())
        );
        assert_eq!(classify(b"/d/trail : OK"), Line::Ok(b"/d/trail "));
        assert_eq!(
            classify(b"ERROR: Can't access file /d/z: Sig FOUND"),
            Line::Unreadable(b"/d/z: Sig FOUND")
        );
        assert_eq!(
            classify(b"ERROR: Can't access file /d/z: OK"),
            Line::Unreadable(b"/d/z: OK")
        );
        assert_eq!(
            classify(b"ERROR: Can't access file /d/trail "),
            Line::Unreadable(b"/d/trail ")
        );
    }

    #[test]
    fn a_result_spread_over_lines_is_put_together_again() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        // A name that ends as a result does before the line break.
        std::fs::write(root.join("a: OK\nb"), "x").unwrap();
        let r = root.display();
        let mut j = Joiner::new(std::slice::from_ref(&root));
        let mut out = Vec::new();
        for l in format!(
            "{r}/one: OK\n{r}/b\nclean.txt: OK: Eicar FOUND\n{r}/a: OK\nb: OK\nWARNING: x\n{r}/two: OK"
        )
        .split('\n')
        {
            out.extend(j.push(l.as_bytes()));
        }
        out.extend(j.held.take());
        let out: Vec<String> = out
            .into_iter()
            .map(|l| String::from_utf8(l).unwrap())
            .collect();
        assert_eq!(
            out,
            [
                format!("{r}/one: OK"),
                format!("{r}/b\nclean.txt: OK: Eicar FOUND"),
                format!("{r}/a: OK\nb: OK"),
                "WARNING: x".to_string(),
                format!("{r}/two: OK"),
            ]
        );
    }

    #[test]
    fn a_scan_with_files_left_out_is_never_clean() {
        let left_out = |unreadable, too_large| Warnings {
            unreadable: vec!["/home/me/Downloads/a".into(); unreadable as usize],
            unreadable_count: unreadable,
            too_large,
            oversized: vec!["/home/me/Downloads/big.iso".into(); too_large as usize],
            ..Default::default()
        };
        assert_eq!(conclude(Some(0), 0, &[], 0, 1, "x").0, Outcome::Incomplete);
        for w in [left_out(1, 0), left_out(0, 1)] {
            let new = ScanReport {
                outcome: Outcome::Incomplete,
                warnings: w,
                ..scan_of(2000, &LIST, vec![])
            };
            let r = merged(None, &new, Scope::List, false, &all_there).unwrap();
            assert_eq!(r.outcome, Outcome::Incomplete);
            // Nor is a threat cleared that this scan did not look at.
            let old = scan_of(
                1000,
                &LIST,
                vec![
                    found("/home/me/Downloads/a"),
                    found("/home/me/Downloads/big.iso"),
                ],
            );
            let r = merged(Some(&old), &new, Scope::List, false, &all_there).unwrap();
            assert_eq!(r.findings.len(), 1);
            assert_eq!(r.outcome, Outcome::Infected);
        }
        let folder = Warnings {
            unreadable: vec!["/d/closed".into()],
            unreadable_count: 1,
            unreadable_folders: 1,
            ..Default::default()
        };
        assert_eq!(
            folder.sentences(),
            ["1 folder could not be opened, so nothing in it was scanned: /d/closed."]
        );
    }

    #[test]
    fn a_path_through_a_link_goes_to_the_scanner_as_it_really_is() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path().canonicalize().unwrap();
        std::fs::create_dir(t.join("disk")).unwrap();
        std::fs::write(t.join("disk/f"), "x").unwrap();
        std::os::unix::fs::symlink(t.join("disk"), t.join("Downloads")).unwrap();
        std::os::unix::fs::symlink(t.join("disk/f"), t.join("f")).unwrap();
        let places = [Place::of(t.join("Downloads"))];
        assert_eq!(
            real_path(&places, &t.join("Downloads/a/b")),
            t.join("disk/a/b")
        );
        assert_eq!(
            shown_path(&places, &t.join("disk/a/b")),
            t.join("Downloads/a/b")
        );
        assert_eq!(shown_path(&places, &t.join("else")), t.join("else"));
        assert_eq!(Place::of(t.join("f")).shown, t.join("disk/f"));
        assert_eq!(Place::of(t.join("disk/../f")).shown, t.join("disk/f"));
    }

    const EICAR: &str = concat!(
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );

    /// Scan `targets` with a scanner that is really there.
    fn scan_for_real(targets: &[PathBuf], cache: &Path) -> ScanReport {
        run_in(
            targets,
            &Quarantine::at(cache.with_file_name("q")),
            detect_engine,
            QUICK,
            cache,
            &|_| {},
            &AtomicBool::new(false),
        )
    }

    /// With a running clamd, as below: every odd name is scanned and named.
    #[test]
    fn with_clamd_files_with_odd_names_are_scanned() {
        if detect_engine() != Some(Engine::Daemon)
            || crate::scan_cache::signature_version(Engine::Daemon).is_none()
        {
            eprintln!("no clamd running; skipped");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path().canonicalize().unwrap();
        let cache = t.join("scan-cache");
        let names: [&[u8]; 12] = [
            b"b\nclean.txt: OK",
            b"\nlead",
            b"end\n",
            b"-lead",
            b"trail ",
            b"cr\r",
            b"bad\xe9.exe",
            b"x: OK",
            b"y FOUND",
            b"z: Sig FOUND",
            b"q: Permission denied",
            b"esc\x1b[2K\rx",
        ];
        for (i, name) in names.iter().enumerate() {
            // Each on its own, so none hides behind another's finding.
            let dir = t.join(format!("d{i}"));
            std::fs::create_dir(&dir).unwrap();
            let file = dir.join(os(name));
            std::fs::write(&file, EICAR).unwrap();
            let r = scan_for_real(std::slice::from_ref(&dir), &cache);
            assert_eq!(r.outcome, Outcome::Infected, "{name:?}: {r:?}");
            assert_eq!(r.findings.len(), 1, "{name:?}: {r:?}");
            assert_eq!(r.findings[0].fs_path(), file);
            assert_eq!(r.warnings.left_out(), 0, "{name:?}: {r:?}");
            // Harmless: clean, and known as that.
            std::fs::write(&file, "nothing to see").unwrap();
            let r = scan_for_real(std::slice::from_ref(&dir), &cache);
            assert_eq!(r.outcome, Outcome::Clean, "{name:?}: {r:?}");
            assert_eq!(scan_for_real(&[dir], &cache).warnings.unchanged, 1);
        }
        // Written over by a threat of the same size, its time put back.
        let sly = t.join("sly");
        std::fs::create_dir(&sly).unwrap();
        std::fs::write(sly.join("f"), "a".repeat(EICAR.len())).unwrap();
        let was = std::fs::metadata(sly.join("f"))
            .unwrap()
            .modified()
            .unwrap();
        let r = scan_for_real(std::slice::from_ref(&sly), &cache);
        assert_eq!(r.outcome, Outcome::Clean);
        std::fs::write(sly.join("f"), EICAR).unwrap();
        let f = std::fs::File::options()
            .write(true)
            .open(sly.join("f"))
            .unwrap();
        f.set_modified(was).unwrap();
        assert_eq!(scan_for_real(&[sly], &cache).outcome, Outcome::Infected);
        // A folder that is a link to one with a threat in it.
        std::fs::write(t.join("d0/e"), EICAR).unwrap();
        std::os::unix::fs::symlink(t.join("d0"), t.join("Downloads")).unwrap();
        let r = scan_for_real(&[t.join("Downloads")], &cache);
        assert_eq!(r.outcome, Outcome::Infected, "{r:?}");
        assert_eq!(r.findings[0].fs_path(), t.join("Downloads/e"));
        // Not readable, with a name that says otherwise.
        use std::os::unix::fs::PermissionsExt;
        let locked = t.join("d1/a\nb: OK");
        std::fs::write(&locked, EICAR).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&locked).is_err() {
            let r = scan_for_real(&[t.join("d1")], &cache);
            assert_eq!(r.outcome, Outcome::Incomplete, "{r:?}");
            assert_eq!(r.warnings.unreadable, [locked.display().to_string()]);
        }
    }

    /// With a running clamd: the real thing, end to end. Skipped elsewhere
    /// (CI has no ClamAV).
    #[test]
    fn with_clamd_unchanged_files_are_skipped_findings_never_and_a_stop_is_truthful() {
        if detect_engine() != Some(Engine::Daemon)
            || crate::scan_cache::signature_version(Engine::Daemon).is_none()
        {
            eprintln!("no clamd running; skipped");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("scan");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for i in 0..300 {
            std::fs::write(dir.join(format!("sub/f{i}.txt")), format!("file {i}")).unwrap();
        }
        std::fs::write(
            dir.join("eicar.com"),
            concat!(
                r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
                "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            ),
        )
        .unwrap();
        let q = Quarantine::at(tmp.path().join("q"));
        let cache = tmp.path().join("scan-cache");
        let run = |full: bool, stop: &AtomicBool, progress: &dyn Fn(Progress)| {
            run_in(
                std::slice::from_ref(&dir),
                &q,
                detect_engine,
                Reach {
                    full,
                    largest: CEILING,
                },
                &cache,
                progress,
                stop,
            )
        };
        let no = AtomicBool::new(false);
        let last = Mutex::new(None::<Progress>);
        let first = run(false, &no, &|p| *last.lock().unwrap() = Some(p));
        assert_eq!(first.outcome, Outcome::Infected, "{first:?}");
        assert_eq!(first.warnings.unchanged, 0);
        let p = last.lock().unwrap().clone().unwrap();
        assert_eq!(p.phase, Phase::Finishing);
        assert_eq!(p.files_done, 301);
        assert_eq!(p.folders[0].done, 301);

        let second = run(false, &no, &|_| {});
        assert_eq!(second.warnings.unchanged, 300, "the clean files only");
        assert_eq!(
            second.outcome,
            Outcome::Infected,
            "the finding is scanned again"
        );

        std::fs::write(dir.join("sub/f7.txt"), "changed, and longer").unwrap();
        let third = run(false, &no, &|_| {});
        assert_eq!(third.warnings.unchanged, 299);

        let full = run(true, &no, &|_| {});
        assert_eq!(full.warnings.unchanged, 0, "a full scan ignores the record");

        let stop = AtomicBool::new(false);
        std::fs::remove_file(&cache).unwrap();
        let stopped = run(false, &stop, &|p| {
            // As the scanner starts.
            if p.phase == Phase::Scanning {
                stop.store(true, Ordering::Relaxed);
            }
        });
        assert!(
            stopped.errors[0].starts_with("Stopped after ")
                && stopped.errors[0].ends_with("of 301 files."),
            "{:?}",
            stopped.errors
        );
    }

    /// A tar with a small file in it and then `pad` empty bytes in another,
    /// which take no room on disk.
    fn tar(at: &Path, name: &str, content: &str, pad: u64) {
        let header = |name: &str, size: u64| {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..107].copy_from_slice(b"0000644");
            h[108..115].copy_from_slice(b"0000000");
            h[116..123].copy_from_slice(b"0000000");
            h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
            h[136..147].copy_from_slice(b"00000000000");
            h[148..156].copy_from_slice(b"        ");
            h[156] = b'0';
            h[257..265].copy_from_slice(b"ustar\x0000");
            let sum: u32 = h.iter().map(|b| *b as u32).sum();
            h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            h
        };
        let mut out = header(name, content.len() as u64).to_vec();
        out.extend_from_slice(content.as_bytes());
        out.resize(out.len().next_multiple_of(512), 0);
        out.extend_from_slice(&header("pad", pad));
        let size = (out.len() as u64 + pad).next_multiple_of(512) + 1024;
        std::fs::write(at, &out).unwrap();
        let f = std::fs::File::options().write(true).open(at).unwrap();
        f.set_len(size).unwrap();
    }

    /// With a running clamd, as above: a file made too large for the fast
    /// scanner is scanned all the same, and one over the limit is said.
    #[test]
    fn with_clamd_a_threat_cannot_hide_in_a_large_file() {
        if detect_engine() != Some(Engine::Daemon)
            || crate::scan_cache::signature_version(Engine::Daemon).is_none()
        {
            eprintln!("no clamd running; skipped");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path().canonicalize().unwrap();
        let cache = t.join("scan-cache");
        let dir = t.join("d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("small.txt"), "nothing to see").unwrap();
        // One in a list, and one whose name does not fit in it.
        let (bad, fine) = (dir.join("bad.tar"), dir.join("fi\nne.tar"));
        tar(&bad, "eicar.com", EICAR, LARGE + 1);
        tar(&fine, "a.txt", "nothing to see", LARGE + 1);
        let scan = |largest| {
            run_in(
                std::slice::from_ref(&dir),
                &Quarantine::at(t.join("q")),
                detect_engine,
                Reach {
                    full: false,
                    largest,
                },
                &cache,
                &|_| {},
                &AtomicBool::new(false),
            )
        };
        let r = scan(LARGE);
        assert_eq!(r.outcome, Outcome::Incomplete, "{r:?}");
        assert_eq!(r.warnings.too_large, 2);
        let r = scan(CEILING);
        assert_eq!(r.outcome, Outcome::Infected, "{r:?}");
        assert_eq!(r.findings.len(), 1, "{r:?}");
        assert_eq!(r.findings[0].fs_path(), bad);
        assert_eq!(r.warnings.left_out(), 0, "{r:?}");
        // The clean one is known now; without the other all is well.
        std::fs::remove_file(&bad).unwrap();
        let r = scan(CEILING);
        assert_eq!(r.outcome, Outcome::Clean, "{r:?}");
        assert_eq!(r.warnings.unchanged, 2);
        // Not one unpacked file is left behind.
        let left = std::fs::read_dir(Unpack::home()).map_or(0, |d| {
            let mine = format!("{}{}.", Unpack::NAME, std::process::id());
            d.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(&mine))
                .count()
        });
        assert_eq!(left, 0);
    }

    #[test]
    fn a_file_not_looked_at_whole_is_told_from_a_threat() {
        assert!(over_a_limit("Heuristics.Limits.Exceeded.MaxScanSize"));
        assert!(over_a_limit("Heuristics.Limits.Exceeded.MaxScanTime"));
        assert!(!over_a_limit("Heuristics.Phishing.Email"));
        assert!(!over_a_limit("Eicar-Test-Signature"));
        let c = large_file_command(500, Path::new("/x"));
        let args: Vec<_> = c.get_args().map(|a| a.to_str().unwrap()).collect();
        assert!(args.contains(&"--alert-exceeds-max=yes"), "{args:?}");
        assert!(args.contains(&"--max-filesize=500"), "{args:?}");
        assert!(args.contains(&"--max-files=1000000"), "{args:?}");
        let grew = b"/d/a.iso: Virus(es) detected ERROR";
        assert!(matches!(classify(grew), Line::Error(e) if e.as_bytes().ends_with(GREW)));
    }

    #[test]
    fn what_large_files_were_unpacked_to_is_deleted_also_after_a_crash() {
        let tmp = tempfile::tempdir().unwrap();
        // No process has this number: Linux stops at 4,194,304.
        let old = tmp.path().join("large-files.4999999.0");
        std::fs::create_dir(&old).unwrap();
        std::fs::write(old.join("x"), "x").unwrap();
        std::fs::create_dir(tmp.path().join("large-files.other")).unwrap();
        let u = Unpack::new(tmp.path()).unwrap();
        assert!(!old.exists());
        assert!(tmp.path().join("large-files.other").exists());
        let dir = u.0.clone();
        std::fs::write(dir.join("part"), "x").unwrap();
        drop(u);
        assert!(!dir.exists());
    }

    #[test]
    fn while_large_files_are_scanned_no_time_is_guessed() {
        let mut m = Meter::new(&[("/d".into(), 100)], 100, Engine::Daemon);
        m.snapshot(0.0);
        for i in 0..60 {
            m.done(format!("/d/{i}").as_bytes(), 1, Done::Clean);
        }
        assert!(m.snapshot(2.0).eta_secs.is_some());
        m.large_files(40);
        let p = m.snapshot(3.0);
        assert_eq!((p.eta_secs, p.files_per_sec), (None, None));
        assert_eq!(p.current, "Checking 40 large files");
        assert!(p.file.is_none() && p.folder.is_none());
    }

    use std::sync::Mutex;

    #[test]
    fn default_targets_only_existing() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join("Downloads")).unwrap();
        assert_eq!(
            default_targets(home.path()),
            vec![home.path().join("Downloads")]
        );
    }

    fn report(time: u64, findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            time,
            paths: vec!["/x".into()],
            engine: "clamd".into(),
            outcome: if findings.is_empty() {
                Outcome::Clean
            } else {
                Outcome::Infected
            },
            findings,
            errors: vec![],
            duration_ms: 5,
            folders: vec![],
            warnings: Warnings::default(),
            extra: vec![],
        }
    }

    #[test]
    fn report_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("last-scan.json");
        let q = Quarantine::at(tmp.path().join("q"));
        let r = report(1, vec![]);
        save_report_in(&p, &q, &r, Scope::List, false).unwrap();
        assert_eq!(load_report_at(&p), Some(r));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("warnings"), "empty warnings are not written");
    }

    #[test]
    fn quarantine_finding_marks_the_report_and_refuses_strangers() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("last-scan.json");
        let q = Quarantine::at(tmp.path().join("q"));
        let bad = tmp.path().join("eicar.com");
        std::fs::write(&bad, "x").unwrap();
        let f = Finding::new(bad.to_str().unwrap().as_bytes(), "Eicar");
        save_report_in(&p, &q, &report(now(), vec![f]), Scope::List, false).unwrap();
        assert!(quarantine_finding_in(&p, &q, "/etc/passwd").is_err());
        let e = quarantine_finding_in(&p, &q, bad.to_str().unwrap()).unwrap();
        assert_eq!(e.original_path(), Some(bad.clone()));
        assert!(!bad.exists());
        assert!(load_report_at(&p).unwrap().findings[0].quarantined);
        assert!(
            quarantine_finding_in(&p, &q, bad.to_str().unwrap()).is_err(),
            "only once"
        );
    }

    #[test]
    fn quarantine_racing_a_scan_never_loses_either() {
        for scan_saves_first in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join("last-scan.json");
            let q = Quarantine::at(tmp.path().join("q"));
            let bad = tmp.path().join("eicar.com");
            let other = tmp.path().join("new.exe");
            std::fs::write(&bad, "x").unwrap();
            std::fs::write(&other, "y").unwrap();
            let finding = |p: &Path| Finding::new(p.to_str().unwrap().as_bytes(), "Eicar");
            save_report_in(
                &p,
                &q,
                &report(now() - 100, vec![finding(&bad)]),
                Scope::List,
                false,
            )
            .unwrap();
            // The scan started before the quarantine and found both files.
            let newer = report(now(), vec![finding(&bad), finding(&other)]);
            let (a, b) = std::thread::scope(|s| {
                let a = s.spawn(|| {
                    if scan_saves_first {
                        save_report_in(&p, &q, &newer, Scope::List, false).unwrap();
                    }
                    quarantine_finding_in(&p, &q, bad.to_str().unwrap()).map(|_| ())
                });
                let b = s.spawn(|| {
                    if !scan_saves_first {
                        save_report_in(&p, &q, &newer, Scope::List, false).unwrap();
                    }
                });
                (a.join().unwrap(), b.join())
            });
            b.unwrap();
            assert!(a.is_ok(), "{a:?}");
            let saved = load_report_at(&p).unwrap();
            assert_eq!(saved.findings.len(), 2, "the newer scan is kept");
            assert!(saved.findings[0].quarantined, "and knows the file is gone");
            assert!(!saved.findings[1].quarantined);
            assert_eq!(q.list().len(), 1);
        }
    }

    // ------------------------------------------------ joining results

    fn found(path: &str) -> Finding {
        Finding::new(path.as_bytes(), "Eicar")
    }

    fn held(path: &str) -> Finding {
        Finding {
            quarantined: true,
            ..found(path)
        }
    }

    fn count(path: &str, files: u64) -> crate::folders::FolderCount {
        crate::folders::FolderCount {
            path: path.into(),
            files,
            children: vec![],
            capped: false,
        }
    }

    /// A scan of `paths` (each a folder holding 10 files) at `time`.
    fn scan_of(time: u64, paths: &[&str], findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            paths: paths.iter().map(|p| p.to_string()).collect(),
            folders: paths.iter().map(|p| count(p, 10)).collect(),
            ..report(time, findings)
        }
    }

    /// Everything is there; a path with a dot in its last part is a file.
    fn all_there(p: &Path) -> OnDisk {
        if p.extension().is_some() {
            OnDisk::File
        } else {
            OnDisk::Folder
        }
    }

    fn paths(r: &ScanReport) -> Vec<&str> {
        r.findings.iter().map(|f| f.path.as_str()).collect()
    }

    const LIST: [&str; 2] = ["/home/me/Downloads", "/home/me/Documents"];

    #[test]
    fn a_scan_of_one_folder_changes_only_what_was_found_in_it() {
        let old = scan_of(
            1000,
            &LIST,
            vec![
                found("/home/me/Downloads/a.exe"),
                found("/home/me/Documents/b.exe"),
            ],
        );
        // Downloads alone, later: a.exe is clean now, c.exe is new.
        let mut new = scan_of(
            2000,
            &["/home/me/Downloads"],
            vec![found("/home/me/Downloads/c.exe")],
        );
        new.folders[0].files = 12;
        new.duration_ms = 77;
        let r = merged(Some(&old), &new, Scope::Chosen, false, &all_there).unwrap();
        assert_eq!(
            paths(&r),
            ["/home/me/Downloads/c.exe", "/home/me/Documents/b.exe"],
            "the threat in Documents stays, the one that is clean now goes"
        );
        assert_eq!((r.time, r.duration_ms), (1000, 5), "still the last scan");
        assert_eq!(r.paths, LIST);
        assert_eq!(r.folders[0].files, 12, "the folder was counted again");
        assert_eq!(r.folders[1].files, 10);
        assert_eq!(r.outcome, Outcome::Infected);
        assert!(r.extra.is_empty(), "a listed folder is not an extra one");

        // One file from the file manager, found clean: only it is settled.
        let one = scan_of(3000, &["/home/me/Documents/b.exe"], vec![]);
        let r = merged(Some(&r), &one, Scope::Chosen, false, &all_there).unwrap();
        assert_eq!(paths(&r), ["/home/me/Downloads/c.exe"]);
        assert_eq!(r.folders[1].files, 10, "a file is not a folder's count");
    }

    #[test]
    fn a_clean_scan_of_one_file_never_reads_as_a_clean_scan_of_everything() {
        let clean = scan_of(2000, &["/home/me/Games/setup.exe"], vec![]);
        assert_eq!(
            merged(None, &clean, Scope::Chosen, false, &all_there),
            None,
            "nothing saved before, nothing found: nothing to save"
        );
        let old = scan_of(1000, &LIST, vec![]);
        let r = merged(Some(&old), &clean, Scope::Chosen, false, &all_there).unwrap();
        assert_eq!(r, old, "the last scan is still the one of the list");
    }

    #[test]
    fn a_threat_found_before_any_scan_of_the_list_is_kept_without_a_time() {
        let new = scan_of(
            2000,
            &["/home/me/Games/Portal"],
            vec![found("/home/me/Games/Portal/bin/crack.exe")],
        );
        let r = merged(None, &new, Scope::Chosen, false, &all_there).unwrap();
        assert!(!r.of_the_list(), "the folder list was never scanned");
        assert_eq!(r.outcome, Outcome::Infected);
        assert!(r.paths.is_empty() && r.folders.is_empty());
        assert_eq!(r.extra, [count("/home/me/Games/Portal", 10)]);
        // The first scan of the list keeps it: it never looked there.
        let list = scan_of(3000, &LIST, vec![]);
        let r = merged(Some(&r), &list, Scope::List, false, &all_there).unwrap();
        assert!(r.of_the_list());
        assert_eq!(paths(&r), ["/home/me/Games/Portal/bin/crack.exe"]);
        assert_eq!(r.outcome, Outcome::Infected, "not a clean result");
        assert_eq!(r.extra.len(), 1);
        // Scanned again once the file is dealt with: the folder goes too.
        let again = scan_of(4000, &["/home/me/Games/Portal"], vec![]);
        let r = merged(Some(&r), &again, Scope::Chosen, false, &all_there).unwrap();
        assert!(r.findings.is_empty() && r.extra.is_empty());
        assert_eq!(r.outcome, Outcome::Clean);
    }

    #[test]
    fn a_scan_of_the_list_starts_afresh_but_keeps_open_threats_elsewhere() {
        let mut old = scan_of(
            1000,
            &["/home/me/Downloads", "/home/me/Old"],
            vec![
                found("/home/me/Downloads/a.exe"),
                held("/home/me/Downloads/q.exe"),
                found("/home/me/Old/b.exe"),
                found("/home/me/Old/deleted.exe"),
                found("/mnt/usb/c.exe"),
                held("/mnt/usb/q.exe"),
            ],
        );
        old.extra = vec![count("/mnt/usb", 40)];
        // ~/Old was taken out of the list; a.exe is found again.
        let new = scan_of(2000, &LIST, vec![found("/home/me/Downloads/a.exe")]);
        let disk = |p: &Path| match p.to_str().unwrap() {
            "/home/me/Old/deleted.exe" => OnDisk::Gone,
            _ => all_there(p),
        };
        let r = merged(Some(&old), &new, Scope::List, false, &disk).unwrap();
        assert_eq!(
            paths(&r),
            [
                "/home/me/Downloads/a.exe",
                "/home/me/Old/b.exe",
                "/mnt/usb/c.exe"
            ],
            "open threats outside the list stay; quarantined and deleted files go"
        );
        assert_eq!((r.time, r.paths.len()), (2000, 2));
        assert_eq!(
            r.extra,
            [count("/mnt/usb", 40), count("/home/me/Old", 10)],
            "each with the count it had"
        );
    }

    #[test]
    fn a_scan_that_did_not_reach_a_threat_never_clears_it() {
        let old = scan_of(
            1000,
            &LIST,
            vec![
                found("/home/me/Downloads/a.exe"),
                held("/home/me/Downloads/q.exe"),
            ],
        );
        // Failed: the scanner was gone.
        let failed = ScanReport {
            outcome: Outcome::Failed,
            errors: vec!["clamd: no such file".into()],
            ..scan_of(2000, &LIST, vec![])
        };
        let r = merged(Some(&old), &failed, Scope::List, false, &all_there).unwrap();
        assert_eq!(r.outcome, Outcome::Failed, "the last scan did fail");
        assert_eq!(r.findings.len(), 2, "and what was known is still known");
        assert_eq!(
            merged(Some(&old), &failed, Scope::Chosen, false, &all_there),
            None,
            "a chosen scan that failed changes nothing"
        );
        // Stopped before it got there.
        let stopped = ScanReport {
            outcome: Outcome::Failed,
            errors: vec!["Stopped after 3 of 20 files.".into()],
            ..scan_of(2000, &LIST, vec![])
        };
        assert_eq!(
            merged(Some(&old), &stopped, Scope::List, true, &all_there),
            None
        );
        // Stopped after it found something new: that is added, no more.
        let stopped = ScanReport {
            errors: vec!["Stopped after 3 of 20 files.".into()],
            ..scan_of(2000, &LIST, vec![found("/home/me/Documents/new.exe")])
        };
        let r = merged(Some(&old), &stopped, Scope::List, true, &all_there).unwrap();
        assert_eq!(r.time, 1000, "a stopped scan is not the last scan");
        assert_eq!(r.findings.len(), 3);
        assert!(r.errors.is_empty(), "nor are its errors the last scan's");
        // The scanner could not read the file this time.
        let mut blind = scan_of(2000, &LIST, vec![]);
        blind.warnings.unreadable = vec!["/home/me/Downloads/a.exe".into()];
        blind.warnings.unreadable_count = 1;
        let r = merged(Some(&old), &blind, Scope::List, false, &all_there).unwrap();
        assert_eq!(paths(&r), ["/home/me/Downloads/a.exe"]);
        // More unreadable files than are named: any of them could be it.
        blind.warnings.unreadable = vec![];
        blind.warnings.unreadable_count = 900;
        let r = merged(Some(&old), &blind, Scope::List, false, &all_there).unwrap();
        assert_eq!(paths(&r), ["/home/me/Downloads/a.exe"]);
    }

    #[test]
    fn folders_outside_the_list_are_shown_once_and_only_while_they_hold_a_threat() {
        let old = scan_of(1000, &LIST, vec![]);
        let game = scan_of(2000, &["/games/Portal"], vec![found("/games/Portal/a.exe")]);
        let r = merged(Some(&old), &game, Scope::Chosen, false, &all_there).unwrap();
        assert_eq!(r.extra, [count("/games/Portal", 10)]);
        // The folder around it, scanned later: one entry, the outer one.
        let mut all = scan_of(3000, &["/games"], vec![found("/games/Portal/a.exe")]);
        all.folders[0].files = 500;
        let r = merged(Some(&r), &all, Scope::Chosen, false, &all_there).unwrap();
        assert_eq!(r.extra, [count("/games", 500)]);
        assert_eq!(r.findings.len(), 1, "found again, listed once");
        // A single file is no folder: its finding stands on its own.
        let file = scan_of(
            4000,
            &["/tmp/setup.exe", "/home/me/Downloads/x.exe"],
            vec![found("/tmp/setup.exe"), found("/home/me/Downloads/x.exe")],
        );
        let r = merged(Some(&old), &file, Scope::Chosen, false, &all_there).unwrap();
        assert_eq!(r.findings.len(), 2);
        assert!(r.extra.is_empty());
        // A folder that holds a listed one: only what is outside the list
        // makes it an extra folder.
        let home = scan_of(5000, &["/home/me"], vec![found("/home/me/Downloads/x.exe")]);
        let r = merged(Some(&old), &home, Scope::Chosen, false, &all_there).unwrap();
        assert!(r.extra.is_empty(), "the threat shows under Downloads");
    }

    #[test]
    fn saving_joins_with_the_result_on_disk_and_marks_what_was_quarantined_meanwhile() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("last-scan.json");
        let q = Quarantine::at(tmp.path().join("q"));
        let list = tmp.path().join("Downloads");
        let other = tmp.path().join("Games");
        std::fs::create_dir_all(&list).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let bad = other.join("crack.exe");
        std::fs::write(&bad, "x").unwrap();
        let at = |p: &Path| p.to_str().unwrap().to_string();
        // Nothing on disk, a clean chosen scan: still nothing on disk.
        let clean = scan_of(now(), &[&at(&other)], vec![]);
        save_report_in(&p, &q, &clean, Scope::Chosen, false).unwrap();
        assert_eq!(load_report_at(&p), None);
        let first = scan_of(now(), &[&at(&list)], vec![]);
        save_report_in(&p, &q, &first, Scope::List, false).unwrap();
        let game = scan_of(now(), &[&at(&other)], vec![found(&at(&bad))]);
        save_report_in(&p, &q, &game, Scope::Chosen, false).unwrap();
        let saved = load_report_at(&p).unwrap();
        assert_eq!(saved.paths, [at(&list)]);
        assert_eq!(saved.extra[0].path, at(&other));
        // It can be quarantined like any finding, and put back.
        let e = quarantine_finding_in(&p, &q, &at(&bad)).unwrap();
        assert!(load_report_at(&p).unwrap().findings[0].quarantined);
        restore_quarantined_in(&p, &q, &e.id).unwrap();
        // Deleted by hand: the next scan of the list lets go of it.
        std::fs::remove_file(&bad).unwrap();
        save_report_in(&p, &q, &first, Scope::List, false).unwrap();
        let saved = load_report_at(&p).unwrap();
        assert!(saved.findings.is_empty() && saved.extra.is_empty());
        assert_eq!(saved.outcome, Outcome::Clean);
    }

    #[test]
    fn findings_inside_the_quarantine_are_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let q = Quarantine::at(tmp.path().join("q"));
        assert!(q.holds(&tmp.path().join("q/1-eicar.com")));
        assert!(!q.holds(&tmp.path().join("qq/1-eicar.com")));
    }
}
