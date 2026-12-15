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
    Clean,
    Infected,
    Failed,
}

/// What did not go perfectly in a scan that still finished.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Warnings {
    /// Files the scanner could not read (removed while scanning, still
    /// being downloaded, or not yours to read); at most `MAX_LISTED`.
    #[serde(default)]
    pub unreadable: Vec<String>,
    /// How many files could not be read in all.
    #[serde(default)]
    pub unreadable_count: u64,
    /// Folders in the list that no longer exist, so were not scanned.
    #[serde(default)]
    pub missing: Vec<String>,
}

impl Warnings {
    pub fn is_empty(&self) -> bool {
        self.unreadable_count == 0 && self.missing.is_empty()
    }

    /// Plain sentences for the window, one per kind of warning.
    pub fn sentences(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.unreadable_count {
            0 => {}
            1 => out.push(format!(
                "1 file could not be read: {}. It may have been removed during the scan, still be downloading, or belong to another user.",
                self.unreadable.first().map_or("", String::as_str)
            )),
            n => out.push(format!(
                "{n} files could not be read. They may have been removed during the scan, still be downloading, or belong to another user."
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

/// Classify one line of clamscan or clamdscan output (stdout or stderr).
pub fn classify(line: &[u8]) -> Line<'_> {
    let line = line.trim_ascii();
    for ok in [&b": OK"[..], b": Empty file"] {
        if let Some(path) = line.strip_suffix(ok) {
            return Line::Ok(path);
        }
    }
    if let Some(rest) = line.strip_suffix(b" FOUND")
        && let Some(at) = rest.windows(2).rposition(|w| w == b": ")
    {
        return Line::Found(
            &rest[..at],
            String::from_utf8_lossy(&rest[at + 2..]).into_owned(),
        );
    }
    if let Some(path) = line.strip_prefix(b"ERROR: Can't access file ") {
        return Line::Unreadable(path);
    }
    if let Some(at) = find(line, b"lstat() failed") {
        let after = &line[at..];
        if let Some(on) = find(after, b"on: ") {
            return Line::Unreadable(after[on + 4..].trim_ascii());
        }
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
    pub fn add(&mut self, line: &[u8]) -> Option<String> {
        match classify(line) {
            Line::Ok(path) => {
                self.done += 1;
                Some(String::from_utf8_lossy(path).into_owned())
            }
            Line::Found(path, sig) => {
                let f = Finding::new(path, &sig);
                if !self
                    .findings
                    .iter()
                    .any(|x| x.fs_path() == f.fs_path() && x.signature == f.signature)
                {
                    self.done += 1;
                    self.findings.push(f);
                }
                Some(String::from_utf8_lossy(path).into_owned())
            }
            Line::Unreadable(path) => {
                // clamscan reports a vanished file twice.
                if self.seen_unreadable.insert(path.to_vec()) {
                    self.done += 1;
                    self.unreadable_count += 1;
                    if self.unreadable.len() < MAX_LISTED {
                        self.unreadable
                            .push(String::from_utf8_lossy(path).into_owned());
                    }
                }
                Some(String::from_utf8_lossy(path).into_owned())
            }
            Line::Error(e) => {
                if self.errors.len() < MAX_ERRORS && !self.errors.contains(&e) {
                    self.errors.push(e);
                }
                None
            }
            Line::Other => None,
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
/// said. An exit 2 caused only by files that could not be read is a clean
/// scan with warnings. Returns an error sentence to add, if any.
pub fn conclude(
    code: Option<i32>,
    findings: usize,
    errors: &[String],
    unreadable: u64,
    engine: &str,
) -> (Outcome, Option<String>) {
    match code {
        _ if findings > 0 => (Outcome::Infected, None),
        Some(0) => (Outcome::Clean, None),
        Some(2) if errors.is_empty() && unreadable > 0 => (Outcome::Clean, None),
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

/// Run a scan synchronously (call from a worker thread).
pub fn run(targets: &[PathBuf]) -> ScanReport {
    run_with(targets, &|_| {}, &AtomicBool::new(false))
}

/// Progress of a running scan.
#[derive(Debug, Clone, PartialEq)]
pub struct Progress {
    /// 0.0..=1.0 once the files are counted and the scanner reports per file.
    pub fraction: Option<f32>,
    /// The file just scanned, or what Foil is doing.
    pub current: String,
}

/// Run a scan, reporting progress and stopping early when `stop` is set.
/// Counts the files per target first (kept in the report), then scans. A
/// stopped scan returns `Outcome::Failed` with the error "Stopped". Targets
/// that no longer exist are left out and named in `warnings.missing`;
/// without any target left the scan fails without running a scanner. The
/// caller records the report in the history (`History::record_report`).
/// Call from a worker thread.
pub fn run_with(targets: &[PathBuf], progress: &dyn Fn(Progress), stop: &AtomicBool) -> ScanReport {
    run_in(
        targets,
        &Quarantine::default(),
        detect_engine,
        progress,
        stop,
    )
}

fn run_in(
    targets: &[PathBuf],
    quarantine: &Quarantine,
    detect: impl FnOnce() -> Option<Engine>,
    progress: &dyn Fn(Progress),
    stop: &AtomicBool,
) -> ScanReport {
    let started = std::time::Instant::now();
    let mut warnings = Warnings::default();
    let mut present = Vec::new();
    for t in targets {
        let abs = std::path::absolute(t).unwrap_or_else(|_| t.clone());
        if std::fs::symlink_metadata(&abs).is_ok() {
            present.push(abs);
        } else {
            warnings.missing.push(t.display().to_string());
        }
    }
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
    progress(Progress {
        fraction: None,
        current: "Counting files".into(),
    });
    let skip = quarantine.skip_paths();
    let mut budget = crate::folders::MAX_FILES;
    let mut list = Vec::new();
    let folders: Vec<_> = present
        .iter()
        .map(|t| crate::folders::count_except(t, &mut budget, Some(&mut list), &skip))
        .collect();
    let total: u64 = folders.iter().map(|f| f.files).sum();
    let complete = !folders.iter().any(|f| f.capped);

    let (tally, code) = loop {
        // clamd reports per file only for a file list; use one when the
        // walk saw everything and every name fits on a line.
        let list_file = (engine == Engine::Daemon
            && complete
            && !list.is_empty()
            && list
                .iter()
                .all(|p| !p.as_os_str().as_encoded_bytes().contains(&b'\n')))
        .then(|| write_file_list(&list).ok())
        .flatten();
        let cmd = match &list_file {
            Some(f) => {
                let mut c = Command::new("clamdscan");
                c.args(["--fdpass", "--multiscan", "--no-summary"])
                    .arg(format!("--file-list={}", f.display()));
                Some(c)
            }
            None => command_for(engine, &present, &skip),
        };
        let Some(mut cmd) = cmd else {
            return failed(
                engine.label(),
                vec!["There are no folders to scan.".into()],
                folders,
                warnings,
            );
        };
        let per_file = list_file.is_some() || engine == Engine::Standalone;
        let mut tally = Tally::default();
        let result = stream(&mut cmd, stop, |line| {
            if let Some(current) = tally.add(line) {
                progress(Progress {
                    fraction: (per_file && total > 0)
                        .then(|| (tally.done as f32 / total as f32).min(1.0)),
                    current,
                });
            }
        });
        if let Some(f) = list_file {
            let _ = std::fs::remove_file(f);
        }
        match result {
            Ok(None) => return failed(engine.label(), vec!["Stopped".into()], folders, warnings),
            Ok(Some(_))
                if engine == Engine::Daemon
                    && tally.daemon_unreachable()
                    && which("clamscan").is_some() =>
            {
                // The socket is there but clamd does not answer (stopped,
                // or still loading its signatures): scan without it.
                engine = Engine::Standalone;
                progress(Progress {
                    fraction: None,
                    current: "Starting the scanner".into(),
                });
            }
            Ok(Some(code)) => break (tally, code),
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
    findings.retain(|f| !quarantine.holds(&f.fs_path()));
    for f in &mut findings {
        let p = f.fs_path();
        if let Ok(meta) = std::fs::metadata(&p) {
            f.size = Some(meta.len());
        }
        f.sha256 = sha256_file(&p);
    }
    let (outcome, extra) = conclude(
        code,
        findings.len(),
        &errors,
        unreadable_count,
        engine.label(),
    );
    errors.extend(extra);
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
    }
}

/// The list of files for clamdscan, private to the user, in the state dir.
fn write_file_list(list: &[PathBuf]) -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = Vec::new();
    for p in list {
        bytes.extend_from_slice(p.as_os_str().as_bytes());
        bytes.push(b'\n');
    }
    let path = state_dir().join(format!("scan-list.{}", std::process::id()));
    crate::expected::write_private(&path, &bytes)?;
    Ok(path)
}

/// Run `cmd`, calling `line` for every line it prints on stdout or stderr,
/// as raw bytes. Returns its exit code (`None` when killed by a signal), or
/// `Ok(None)` when stopped (the child is killed).
fn stream(
    cmd: &mut Command,
    stop: &AtomicBool,
    mut line: impl FnMut(&[u8]),
) -> std::io::Result<Option<Option<i32>>> {
    use std::io::BufRead;
    use std::process::Stdio;
    use std::sync::mpsc;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let out = child.stdout.take().expect("piped");
    let err = child.stderr.take().expect("piped");
    let pump = |r: Box<dyn std::io::Read + Send>, tx: mpsc::Sender<Vec<u8>>| {
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(r)
                .split(b'\n')
                .map_while(Result::ok)
            {
                if tx.send(l).is_err() {
                    break;
                }
            }
        })
    };
    pump(Box::new(out), tx.clone());
    pump(Box::new(err), tx);
    loop {
        if stop.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(l) => line(&l),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let status = child.wait()?;
    Ok(Some(status.code()))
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

/// Save the dashboard's last scan. Holds the report's lock, and marks
/// findings that were quarantined while this scan ran.
pub fn save_report(report: &ScanReport) -> std::io::Result<()> {
    save_report_in(&report_path(), &Quarantine::default(), report)
}

pub fn save_report_in(path: &Path, q: &Quarantine, report: &ScanReport) -> std::io::Result<()> {
    crate::expected::with_lock(path, || {
        let mut r = report.clone();
        mark_quarantined(&mut r, &q.list());
        crate::expected::write_private(path, &serde_json::to_vec_pretty(&r)?)
    })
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
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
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

#[cfg(test)]
mod tests {
    use super::*;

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
            conclude(Some(0), 0, none, 0, "clamd"),
            (Outcome::Clean, None)
        );
        assert_eq!(conclude(Some(1), 2, none, 0, "clamd").0, Outcome::Infected);
        assert_eq!(
            conclude(Some(2), 1, &err, 0, "clamd").0,
            Outcome::Infected,
            "a finding counts even when something else failed"
        );
        assert_eq!(
            conclude(Some(2), 0, none, 3, "clamd"),
            (Outcome::Clean, None),
            "unreadable files only: a clean scan with warnings"
        );
        assert_eq!(
            conclude(Some(2), 0, &err, 3, "clamd"),
            (Outcome::Failed, None)
        );
        let (o, why) = conclude(Some(2), 0, none, 0, "clamd");
        assert_eq!(o, Outcome::Failed);
        assert!(why.unwrap().contains("exited with an error"));
        let (o, why) = conclude(Some(1), 0, none, 0, "clamscan");
        assert_eq!(o, Outcome::Failed, "exit 1 without a finding is not clean");
        assert!(why.unwrap().contains("threat"));
        assert_eq!(
            conclude(Some(40), 0, none, 0, "clamscan").0,
            Outcome::Failed
        );
        assert_eq!(conclude(None, 0, none, 0, "clamscan").0, Outcome::Failed);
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
            conclude(code, t.findings.len(), &t.errors, t.unreadable_count, "x").0,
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
        let stop = AtomicBool::new(false);
        let r = run_in(&[], &q, never, &|_| {}, &stop);
        assert_eq!(r.outcome, Outcome::Failed);
        assert_eq!(r.errors, ["There are no folders to scan."]);
        assert!(r.paths.is_empty());

        let gone = tmp.path().join("Downloads");
        let r = run_in(std::slice::from_ref(&gone), &q, never, &|_| {}, &stop);
        assert_eq!(r.outcome, Outcome::Failed);
        assert!(r.errors[0].contains("no longer exists"), "{:?}", r.errors);
        assert_eq!(r.warnings.missing, [gone.display().to_string()]);

        let r = run_in(
            &[tmp.path().to_path_buf(), gone],
            &q,
            || None,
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
        };
        assert_eq!(w.sentences().len(), 1);
        assert!(w.sentences()[0].contains("/d/a.part"));
        let w = Warnings {
            unreadable: vec!["/a".into(), "/b".into()],
            unreadable_count: 900,
            missing: vec!["~/Old".into(), "~/Gone".into()],
        };
        let s = w.sentences();
        assert!(s[0].starts_with("900 files could not be read"));
        assert!(s[1].contains("no longer exist"));
        assert!(Warnings::default().is_empty());
    }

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
        }
    }

    #[test]
    fn report_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("last-scan.json");
        let q = Quarantine::at(tmp.path().join("q"));
        let r = report(1, vec![]);
        save_report_in(&p, &q, &r).unwrap();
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
        save_report_in(&p, &q, &report(now(), vec![f])).unwrap();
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
            save_report_in(&p, &q, &report(now() - 100, vec![finding(&bad)])).unwrap();
            // The scan started before the quarantine and found both files.
            let newer = report(now(), vec![finding(&bad), finding(&other)]);
            let (a, b) = std::thread::scope(|s| {
                let a = s.spawn(|| {
                    if scan_saves_first {
                        save_report_in(&p, &q, &newer).unwrap();
                    }
                    quarantine_finding_in(&p, &q, bad.to_str().unwrap()).map(|_| ())
                });
                let b = s.spawn(|| {
                    if !scan_saves_first {
                        save_report_in(&p, &q, &newer).unwrap();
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

    #[test]
    fn findings_inside_the_quarantine_are_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let q = Quarantine::at(tmp.path().join("q"));
        assert!(q.holds(&tmp.path().join("q/1-eicar.com")));
        assert!(!q.holds(&tmp.path().join("qq/1-eicar.com")));
    }
}
