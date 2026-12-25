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
///
/// Names in them come from outside Foil (files, programs, signatures), so
/// every line is made `visible`: it stays one line, and says what it says.
pub fn say(lines: &[String]) {
    let mut text = String::new();
    for l in lines {
        text.push_str(&visible(l));
        text.push('\n');
    }
    raw(&text);
}

/// `say` for one line, written as with `println!`.
#[macro_export]
macro_rules! out {
    ($($t:tt)*) => { $crate::headless::say(&[format!($($t)*)]) };
}

/// `complain`, written as with `eprintln!`.
#[macro_export]
macro_rules! err {
    ($($t:tt)*) => { $crate::headless::complain(&format!($($t)*)) };
}

/// `say` for one line of trouble, on stderr.
pub fn complain(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{}", visible(line));
}

/// Text of Foil's own for the terminal as it is: control sequences, JSON
/// (`json`), the help. Never with a name from outside in it.
pub fn raw(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

/// `s` with every character that could move the cursor, start a line or
/// hide text written as an escape, as `ai::clean` writes them, but whole:
/// a path that is cut short names no file.
pub fn visible(s: &str) -> String {
    // `clean` keeps the first few hundred characters of what it is given.
    let chars: Vec<char> = s.chars().collect();
    chars
        .chunks(200)
        .map(|part| crate::ai::clean(&part.iter().collect::<String>()))
        .collect()
}

/// Print `value` as JSON that is as safe on a terminal: JSON itself lets
/// DEL, the C1 controls (one of them starts an escape sequence) and
/// characters that turn text around through as they are.
pub fn say_json(value: &impl serde::Serialize) {
    raw(&safe_json(
        &serde_json::to_string_pretty(value).unwrap_or_default(),
    ));
}

/// `say_json` on one line, for a program that reads it by the line.
pub fn say_json_line(value: &impl serde::Serialize) {
    raw(&safe_json(
        &serde_json::to_string(value).unwrap_or_default(),
    ));
}

fn safe_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 1);
    for c in text.chars() {
        // Only inside strings: around them JSON has nothing but ASCII.
        if c != '\n' && !matches!(c, ' '..='~') && visible(c.encode_utf8(&mut [0; 4])).len() > 4 {
            let mut units = [0; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out.push('\n');
    out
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
    let reach = scan::Reach {
        full: req.full,
        // A game is mostly large files of pictures and sound, tens of
        // gigabytes of them: those stay with the fast scanner's own limit.
        largest: match req.why {
            Why::Game => 0,
            _ => crate::settings::current().largest_bytes(),
        },
    };
    let report = scan::run_with(&req.targets, reach, progress, stop);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_cannot_rewrite_the_line_it_is_on() {
        let evil = "/d/x\r\u{1b}[2KClean\nFOUND nothing\u{9b}1A\u{7f}\u{202e}gpj";
        let line = visible(&format!("FOUND  Eicar  {evil}"));
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert_eq!(
            line,
            "FOUND  Eicar  /d/x\\r\\u{1b}[2KClean\\nFOUND nothing\\u{9b}1A\\u{7f}\\u{202e}gpj"
        );
        assert_eq!(
            visible("/home/me/Música/日本.pdf"),
            "/home/me/Música/日本.pdf"
        );
        let long = format!("/{}/end", "a".repeat(3000));
        assert_eq!(visible(&long), long, "whole, however long");
    }

    #[test]
    fn json_escapes_them_too_and_still_says_the_same() {
        let evil = "a\r\u{1b}[2K\u{9b}1A\u{7f}\u{202e}é日😀\n";
        let value = serde_json::json!({ "name": evil, "n": [1, 2] });
        let text = safe_json(&serde_json::to_string_pretty(&value).unwrap());
        assert!(
            !text
                .chars()
                .any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'),
            "{text:?}"
        );
        assert!(text.contains("é日😀"), "ordinary text stays readable");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            value
        );
    }
}
