//! Scans that run without the window: `foil --scan`, the file manager's
//! "Scan with Foil" and the background watch. One path for all three, so
//! each leaves the same traces: the saved result (joined with what was
//! known, `scan::merged`), the timeline, and the record of what Foil did.

use crate::activity::{self, Why};
use crate::scan::{self, Progress, ScanReport, Scope};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

/// Lines for the terminal, written in one go. A reader that stopped
/// reading (`foil --activity | head`) is no failure: what is left is
/// dropped, as with any command-line tool, where `println!` would end the
/// program with a report of the failed print.
pub fn say(lines: &[String]) {
    use std::io::Write;
    let mut text = lines.join("\n");
    text.push('\n');
    let _ = std::io::stdout().lock().write_all(text.as_bytes());
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// The folders in Foil's list, as "Scan now" scans them, and what is wrong
/// with the saved list when it could not be read.
pub fn listed() -> (Vec<PathBuf>, Option<String>) {
    let (saved, problem) = crate::folders::Saved::load(&crate::folders::list_path());
    let targets = saved.targets(&home()).into_iter().map(|t| t.path).collect();
    (targets, problem)
}

/// One scan of the folder list at a time, across every Foil (the window,
/// the command line, the background watch): held for as long as the scan
/// runs, let go when dropped.
pub struct ListScan(#[allow(dead_code)] Option<std::fs::File>);

fn list_lock_file() -> Option<std::fs::File> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = scan::state_dir();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .ok()?;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join(".list-scan.lock"))
        .ok()
}

/// Begin a scan of the folder list; `None` while another Foil is at it.
pub fn list_lock() -> Option<ListScan> {
    // Without a place for the lock there is nobody to wait for either.
    let Some(f) = list_lock_file() else {
        return Some(ListScan(None));
    };
    match f.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => None,
        _ => Some(ListScan(Some(f))),
    }
}

pub struct Request {
    pub targets: Vec<PathBuf>,
    /// Scan every file again, ignoring the record of unchanged ones.
    pub full: bool,
    pub scope: Scope,
    pub why: Why,
    /// What is scanned, when it has a name of its own: a game.
    pub name: Option<String>,
}

pub struct Done {
    pub report: ScanReport,
    pub stopped: bool,
    /// The scan as written in the record of what Foil did.
    pub entry: activity::Scan,
    /// Why the result could not be saved, when it could not.
    pub save_error: Option<String>,
}

/// Nothing was scanned because nothing asked for was still there: files
/// that came and went before Foil got to them. Not worth a word.
pub fn nothing_left(r: &ScanReport) -> bool {
    r.paths.is_empty() && !r.warnings.missing.is_empty()
}

/// Run a scan to its end and leave its traces. Call from a worker thread.
pub fn scan(req: Request, progress: &dyn Fn(Progress), stop: &AtomicBool) -> Done {
    let report = scan::run_with(&req.targets, req.full, progress, stop);
    let stopped = stop.load(Ordering::Relaxed);
    let mut entry = activity::Scan::of(&report, req.why, req.scope, stopped);
    if let Some(name) = req.name {
        entry = entry.named(name);
    }
    // Files that were gone again before a check of new files could start
    // are no scan at all.
    let vanished = matches!(req.why, Why::Arrived | Why::Game) && nothing_left(&report);
    let mut save_error = None;
    if !vanished {
        activity::record(activity::What::Scan(entry.clone()));
        save_error = scan::save_report(&report, req.scope, stopped)
            .err()
            .map(|e| e.to_string());
        // On the timeline: scans of the folder list, and any scan that
        // found something. A window that is open picks this up through
        // `History::refresh`.
        if !stopped
            && crate::settings::current().keep_history
            && (req.scope == Scope::List || !report.findings.is_empty())
        {
            let _ = crate::history::History::open_default().record_report(&report);
        }
    }
    Done {
        report,
        stopped,
        entry,
        save_error,
    }
}
