//! Foil updating itself from its window: the same `foil --update` as in a
//! terminal, run in the background, with each step said as it starts and
//! the new Foil opened in place of this one at the end.
//!
//! Nothing here needs a password. The one part of an install that does (the
//! firewall helper, when it changed) is left out when nobody can be asked,
//! and Foil sets it up from its window the first time it is needed.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// How an update ended well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// This Foil is the newest: nothing was built.
    Newest,
    /// A newer Foil is in place, at `exe`; this one still runs.
    Installed { version: String, exe: PathBuf },
}

/// The commit this Foil was built from, when `bin/install` built it.
pub fn commit() -> Option<&'static str> {
    option_env!("FOIL_COMMIT").filter(|c| !c.is_empty())
}

/// When that commit was made, in seconds since 1970.
pub fn built() -> Option<u64> {
    option_env!("FOIL_BUILT").and_then(|t| t.trim().parse().ok())
}

/// The build's date in this computer's time: "24 Dec 00:41", with the year
/// in place of the time when it is not this year's ("24 Dec 2025"), or
/// always with both when `full`. Empty when the time cannot be told.
pub fn date(built: u64, now: u64, full: bool) -> String {
    let local = |secs: u64| gtk::glib::DateTime::from_unix_local(secs as i64).ok();
    let (Some(at), Some(today)) = (local(built), local(now)) else {
        return String::new();
    };
    let format = if full {
        "%-e %b %Y %H:%M"
    } else if at.year() == today.year() {
        "%-e %b %H:%M"
    } else {
        "%-e %b %Y"
    };
    at.format(format).map(|s| s.to_string()).unwrap_or_default()
}

/// This Foil's version, as people see it: the date of its build ("24 Dec
/// 2026 15:36"). The number in Cargo.toml stays the same from one push to
/// the next and says nothing, so it is only what a Foil built by hand has.
pub fn version() -> String {
    built()
        .map(|t| date(t, crate::scan::now(), true))
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| format!("{} (built by hand)", env!("CARGO_PKG_VERSION")))
}

/// What the foot says when this Foil is the newest.
pub fn newest_line() -> String {
    "Up to date".into()
}

/// This Foil's name in the foot of Settings: "Foil · 24 Dec 15:41".
pub fn name_line() -> String {
    match built()
        .map(|t| date(t, crate::scan::now(), false))
        .filter(|d| !d.is_empty())
    {
        Some(when) => format!("Foil · {when}"),
        None => "Foil".into(),
    }
}

/// Under the name, until something was asked: "build 8ff9f79".
pub fn build_line() -> String {
    match commit() {
        Some(c) => format!("build {}", &c[..c.len().min(7)]),
        None => "built by hand".into(),
    }
}

/// How far an update is, 0 to 1, for the bar: each step has its share of
/// the whole, and within a step the bar moves on with the time, slower and
/// slower, so it never stands still and never claims the step is done.
pub fn progress(step: &str, secs_in_step: f64) -> f64 {
    // (where the step starts, where it ends, seconds it usually takes)
    let (from, to, usual) = match step {
        "Looking for a newer Foil" => (0.0, 0.04, 2.0),
        "Getting the newest" => (0.04, 0.12, 4.0),
        "Building the helper" => (0.12, 0.22, 8.0),
        "Building Foil" => (0.22, 0.9, 45.0),
        "Installing" => (0.9, 0.97, 4.0),
        "Getting the city database" => (0.97, 1.0, 6.0),
        _ => (0.0, 0.04, 2.0),
    };
    from + (to - from) * (1.0 - (-secs_in_step.max(0.0) / usual).exp())
}

/// The newest commit of `listing` (what `git ls-remote` printed), when it
/// is another than `have`: a newer Foil is there to get.
pub fn newer(listing: &str, have: Option<&str>) -> Result<Option<String>, String> {
    let head: String = listing
        .split_whitespace()
        .next()
        .unwrap_or("")
        .chars()
        .take(12)
        .collect();
    if head.len() < 12 || !head.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("GitHub did not say which Foil is the newest.".into());
    }
    Ok((have != Some(head.as_str())).then_some(head))
}

/// Ask GitHub which Foil is the newest: one anonymous question, only when
/// the person asks. `Some` holds the commit of a newer one.
pub fn check() -> Result<Option<String>, String> {
    let repo = std::env::var("FOIL_REPO")
        .unwrap_or_else(|_| "https://github.com/C-Point-Labs/foil.git".into());
    let branch = std::env::var("FOIL_REF").unwrap_or_else(|_| "main".into());
    let out = Command::new("timeout")
        .args([
            "20",
            "git",
            "ls-remote",
            &repo,
            &format!("refs/heads/{branch}"),
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| "Foil could not ask GitHub: git is not on this computer.".to_string())?;
    if !out.status.success() {
        return Err("GitHub could not be reached. Check the connection and try again.".into());
    }
    newer(&String::from_utf8_lossy(&out.stdout), commit())
}

/// What a line of the update's output means for the person waiting.
pub fn step_of(line: &str) -> Option<&'static str> {
    // A step's line is bold in a terminal: the words are what counts.
    let line = line.trim();
    let line = line.strip_prefix("\u{1b}[1m").unwrap_or(line);
    if line.starts_with("Updating Foil's source") || line.starts_with("Getting Foil's source") {
        Some("Getting the newest")
    } else if line.starts_with("1/3") {
        Some("Building the helper")
    } else if line.starts_with("2/3") {
        Some("Building Foil")
    } else if line.starts_with("3/3") {
        Some("Installing")
    } else if line.starts_with("Getting the city database") {
        Some("Getting the city database")
    } else {
        None
    }
}

/// The version an update's output says is in place now.
fn installed_version(lines: &[String]) -> Option<String> {
    lines
        .iter()
        .rev()
        .find_map(|l| l.trim().strip_prefix("Now installed: "))
        .map(str::to_string)
}

/// The sentence to show when the update failed: what it last said.
fn reason(errors: &[String], lines: &[String]) -> String {
    let last = |v: &[String]| {
        v.iter()
            .rev()
            .map(|l| l.trim())
            .find(|l| !l.is_empty())
            .map(str::to_string)
    };
    last(errors)
        .or_else(|| last(lines))
        .unwrap_or_else(|| "The update stopped without saying why.".into())
}

/// Update Foil, blocking (call it off the main thread). `step` is told what
/// is being done as each part starts.
pub fn run(step: &dyn Fn(&'static str)) -> Result<Outcome, String> {
    let exe = std::env::current_exe()
        .ok()
        .filter(|p| p.is_file())
        .ok_or("Foil could not find its own program file.")?;
    step("Looking for a newer Foil");
    // In a session of its own, so nothing in it can ask for a password on
    // the terminal Foil may have been started from, where nobody would
    // see the question: the update goes on without that step instead.
    let start = |mut c: Command| {
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };
    let mut apart = Command::new("setsid");
    apart.arg("--wait").arg(&exe).arg("--update");
    let mut plain = Command::new(&exe);
    plain.arg("--update");
    let mut child = start(apart)
        .or_else(|_| start(plain))
        .map_err(|e| format!("Foil could not start its update: {e}."))?;
    let stderr = child.stderr.take();
    let errors = std::thread::spawn(move || -> Vec<String> {
        stderr
            .map(|e| BufReader::new(e).lines().map_while(Result::ok).collect())
            .unwrap_or_default()
    });
    let mut lines = Vec::new();
    if let Some(out) = child.stdout.take() {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if let Some(s) = step_of(&line) {
                step(s);
            }
            lines.push(line);
        }
    }
    let status = child
        .wait()
        .map_err(|e| format!("The update could not be followed: {e}."))?;
    let errors = errors.join().unwrap_or_default();
    if !status.success() {
        return Err(reason(&errors, &lines));
    }
    if lines.iter().any(|l| l.starts_with("Foil is up to date")) {
        return Ok(Outcome::Newest);
    }
    match installed_version(&lines) {
        Some(version) => Ok(Outcome::Installed { version, exe }),
        None => Err(reason(&errors, &lines)),
    }
}

/// Open the Foil at `exe` as soon as this one has ended. The caller ends
/// this Foil right after: a second window of the same Foil would only bring
/// the old one to the front.
pub fn open_after_this_one(exe: &std::path::Path) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"n=0; while kill -0 "$1" 2>/dev/null && [ "$n" -lt 100 ]; do sleep 0.1; n=$((n+1)); done; exec "$2""#)
        .arg("foil-restart")
        .arg(std::process::id().to_string())
        .arg(exe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Its own group: it outlives this Foil.
        .process_group(0)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Foil could not open itself again: {e}. Open it from the launcher."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bar_only_moves_forward() {
        let steps = [
            "Looking for a newer Foil",
            "Getting the newest",
            "Building the helper",
            "Building Foil",
            "Installing",
            "Getting the city database",
        ];
        let mut last = 0.0;
        for s in steps {
            for t in [0.0, 1.0, 30.0, 600.0] {
                let p = progress(s, t);
                assert!(p >= last && p <= 1.0, "{s} at {t}: {p} after {last}");
                last = p;
            }
        }
    }

    #[test]
    fn each_step_of_the_update_is_said_in_plain_words() {
        assert_eq!(
            step_of("Updating Foil's source in /home/a/.local/src/foil"),
            Some("Getting the newest")
        );
        assert_eq!(
            step_of("1/3  Building the firewall helper"),
            Some("Building the helper")
        );
        assert_eq!(
            step_of("\u{1b}[1m2/3  Building Foil (a first build…)\u{1b}[0m"),
            Some("Building Foil")
        );
        assert_eq!(
            step_of("3/3  Installing (built in 12 s)"),
            Some("Installing")
        );
        assert_eq!(step_of("   Compiling foil v0.1.0"), None);
    }

    #[test]
    fn a_build_is_named_by_its_date() {
        // 24 December 2026, 12:00 UTC: the same day in every time zone
        // but the far ones, so only the parts that hold everywhere.
        let (built, now) = (1_798_113_600, 1_798_200_000);
        let short = date(built, now, false);
        assert!(short.contains("Dec") && !short.contains("2026"), "{short}");
        assert!(date(built, now, true).contains("Dec 2026"));
        // Another year: the year, not the time.
        let later = now + 400 * 86_400;
        let old = date(built, later, false);
        assert!(old.ends_with("2026") && !old.contains(':'), "{old}");
    }

    #[test]
    fn a_newer_foil_is_one_with_another_commit() {
        let listing = "f08bbb4d4ac9860454920c311a7a0c76cb0e8604\trefs/heads/main\n";
        assert_eq!(newer(listing, Some("f08bbb4d4ac9")), Ok(None));
        assert_eq!(
            newer(listing, Some("2a1acaa6cf8b")),
            Ok(Some("f08bbb4d4ac9".into()))
        );
        // A Foil that does not know its own commit can always be updated.
        assert_eq!(newer(listing, None), Ok(Some("f08bbb4d4ac9".into())));
        assert!(newer("", Some("f08bbb4d4ac9")).is_err());
        assert!(newer("not a commit at all\n", None).is_err());
    }

    #[test]
    fn the_end_of_an_update_is_read_from_what_it_said() {
        let said: Vec<String> = [
            "Bar: Foil's mark is up to date.",
            "Now installed: foil 0.1.0 (f08bbb4d4ac9)",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            installed_version(&said).as_deref(),
            Some("foil 0.1.0 (f08bbb4d4ac9)")
        );
        assert_eq!(installed_version(&[]), None);
        // A failure says what the update last said, errors first.
        let errors = vec!["error: could not compile `foil`".to_string(), String::new()];
        assert_eq!(reason(&errors, &said), "error: could not compile `foil`");
        assert_eq!(
            reason(&[], &said),
            "Now installed: foil 0.1.0 (f08bbb4d4ac9)"
        );
        assert!(reason(&[], &[]).contains("without saying why"));
    }
}
