//! Foil updating itself from its window: the same `foil --update` as in a
//! terminal, run in the background, with each step said as it starts and
//! the new Foil opened in place of this one at the end.
//!
//! Nothing here needs a password. The one part of an install that does (the
//! firewall helper, when it changed) is left out when nobody can be asked,
//! and Foil sets it up from its window the first time it is needed.

use std::cmp::Ordering;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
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
/// in place of the time when it is not this year's ("24 Dec 2025"). Empty
/// when the time cannot be told.
pub fn date(built: u64, now: u64) -> String {
    let local = |secs: u64| gtk::glib::DateTime::from_unix_local(secs as i64).ok();
    let (Some(at), Some(today)) = (local(built), local(now)) else {
        return String::new();
    };
    let format = if at.year() == today.year() {
        "%-e %b %H:%M"
    } else {
        "%-e %b %Y"
    };
    at.format(format).map(|s| s.to_string()).unwrap_or_default()
}

/// This Foil's version number: "0.1.0".
pub const NUMBER: &str = env!("CARGO_PKG_VERSION");

/// This Foil in one line: the number, then the commit it was built from in
/// brackets: "0.1.0 (2b7f918e7252)". `bin/get` looks for that commit, in
/// those brackets, to know that there is nothing to build.
pub fn version() -> String {
    match commit() {
        Some(c) => format!("{NUMBER} ({c})"),
        None => format!("{NUMBER} (built by hand)"),
    }
}

/// What the foot says when this Foil is the newest.
pub fn newest_line() -> String {
    "Up to date".into()
}

/// This Foil's name in the foot of Settings: "Foil 0.1.0".
pub fn name_line() -> String {
    format!("Foil {NUMBER}")
}

/// Under the name, until something was asked: "build 8ff9f79 · 24 Dec 15:41".
pub fn build_line() -> String {
    let Some(c) = commit() else {
        return "built by hand".into();
    };
    let build = format!("build {}", &c[..c.len().min(7)]);
    match built()
        .map(|t| date(t, crate::scan::now()))
        .filter(|d| !d.is_empty())
    {
        Some(when) => format!("{build} · {when}"),
        None => build,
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

/// A version number as releases carry it: 0.2.0, or 0.2.0-rc.1 for a trial.
/// Ordered as semver orders them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    number: [u64; 3],
    trial: Option<String>,
}

impl Version {
    /// `None` for anything that is not three plain numbers, with or without
    /// a trial's name behind them.
    pub fn parse(text: &str) -> Option<Version> {
        let (number, trial) = match text.split_once('-') {
            Some((_, "")) => return None,
            Some((n, t)) => (n, Some(t.to_string())),
            None => (text, None),
        };
        let mut parts = number.split('.').map(|p| {
            p.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| p.parse::<u64>().ok())
                .flatten()
        });
        let number = [parts.next()??, parts.next()??, parts.next()??];
        parts.next().is_none().then_some(Version { number, trial })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        // Within a trial's name: numbers by their value and before words,
        // and the shorter of two that start the same comes first.
        let trials = |a: &str, b: &str| {
            let (mut a, mut b) = (a.split('.'), b.split('.'));
            loop {
                let order = match (a.next(), b.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, _) => Ordering::Less,
                    (_, None) => Ordering::Greater,
                    (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
                        (Ok(x), Ok(y)) => x.cmp(&y),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        (Err(_), Err(_)) => x.cmp(y),
                    },
                };
                if order != Ordering::Equal {
                    return order;
                }
            }
        };
        self.number
            .cmp(&other.number)
            .then_with(|| match (&self.trial, &other.trial) {
                (None, None) => Ordering::Equal,
                (None, _) => Ordering::Greater,
                (_, None) => Ordering::Less,
                (Some(a), Some(b)) => trials(a, b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A Foil that can be had: its commit, and its number when it is a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub number: Option<String>,
    pub commit: String,
}

impl Offer {
    /// "Foil 0.2.0 is out", for the foot of Settings.
    pub fn line(&self) -> String {
        match &self.number {
            Some(n) => format!("Foil {n} is out"),
            None => "A newer Foil is out".into(),
        }
    }
}

/// How a listing's newest Foil stands to this one.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Standing {
    /// This one is it, or is past it.
    Newest,
    Newer(Offer),
    /// The same number and another commit: a development version from
    /// before that release or from after it. Only the source can tell.
    Unsure(Offer),
}

/// Read `listing` (what `git ls-remote` printed) for a Foil with this
/// `number` and `commit`. `asked` is the branch or tag somebody named
/// (`FOIL_REF`): then only that one counts, by its commit. Otherwise it is
/// the highest release (`bin/get` picks the same one), and main while there
/// is no release.
fn standing(
    listing: &str,
    asked: Option<&str>,
    number: &str,
    commit: Option<&str>,
) -> Result<Standing, String> {
    let refs: Vec<(&str, &str)> = listing
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .filter(|(c, _)| c.len() >= 12 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    let find = |name: &str| refs.iter().find(|(_, n)| *n == name).map(|(c, _)| *c);
    // A tag with a message is an object of its own; the commit it stands
    // for is listed under its name with ^{} behind it.
    let tag = |name: &str| {
        let name = format!("refs/tags/{name}");
        find(&format!("{name}^{{}}")).or_else(|| find(&name))
    };
    let offer = |c: &str, number: Option<String>| Offer {
        number,
        commit: c[..12].to_string(),
    };
    let release = match asked {
        Some(_) => None,
        None => refs
            .iter()
            .filter_map(|(_, n)| n.strip_prefix("refs/tags/v"))
            .filter_map(|n| Some((Version::parse(n)?, n)))
            .filter(|(v, _)| v.trial.is_none())
            .max_by(|a, b| a.0.cmp(&b.0)),
    };
    if let Some((newest, name)) = release {
        let c = tag(&format!("v{name}")).ok_or(UNSAID)?;
        let offer = offer(c, Some(name.to_string()));
        if commit == Some(offer.commit.as_str()) {
            return Ok(Standing::Newest);
        }
        return Ok(match Version::parse(number).map(|have| newest.cmp(&have)) {
            Some(Ordering::Less) => Standing::Newest,
            Some(Ordering::Equal) => Standing::Unsure(offer),
            Some(Ordering::Greater) | None => Standing::Newer(offer),
        });
    }
    let name = asked.unwrap_or("main");
    let c = tag(name)
        .filter(|_| asked.is_some())
        .or_else(|| find(&format!("refs/heads/{name}")))
        .ok_or(UNSAID)?;
    let offer = offer(c, None);
    Ok(if commit == Some(offer.commit.as_str()) {
        Standing::Newest
    } else {
        Standing::Newer(offer)
    })
}

const UNSAID: &str = "GitHub did not say which Foil is the newest.";

/// git, never asking anything, for at most 20 seconds.
fn git(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("timeout")
        .args(["20", "git"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
}

/// Where to ask for the newest Foil, the way `bin/get` does: the repository
/// somebody named (`FOIL_REPO`), else where the source in `src` came from
/// (which can be a copy of one's own, with other releases), else GitHub.
fn repository(named: Option<String>, src: Option<&Path>) -> String {
    named.unwrap_or_else(|| {
        match src {
            Some(src) if src.join(".git").is_dir() => "origin",
            _ => "https://github.com/C-Point-Labs/foil.git",
        }
        .into()
    })
}

/// What `repo` has under the branch or tag `name`, and its releases.
/// "origin" is the one of the source in `src`.
fn list(repo: &str, src: Option<&Path>, name: &str) -> std::io::Result<std::process::Output> {
    let (head, tag) = (format!("refs/heads/{name}"), format!("refs/tags/{name}"));
    let commit = format!("{tag}^{{}}");
    let ask = ["ls-remote", repo, &head, &tag, &commit, "refs/tags/v*"];
    match src.and_then(Path::to_str) {
        Some(src) if repo == "origin" => git(&[&["-C", src], &ask[..]].concat()),
        _ => git(&ask),
    }
}

/// Whether the source in `src` shows that the release `offer` of `repo` lies
/// behind `commit`, or on another line, and so has nothing for a Foil built
/// from it. A release that cannot be compared is worth offering: `bin/get`
/// looks again before it changes anything.
fn past(src: &Path, repo: &str, offer: &Offer, commit: &str) -> bool {
    let Some(src) = src.to_str() else {
        return false;
    };
    let name = format!("refs/tags/v{}", offer.number.as_deref().unwrap_or_default());
    let ok = |args: &[&str]| git(&[&["-C", src], args].concat()).is_ok_and(|o| o.status.success());
    ok(&["cat-file", "-e", &format!("{commit}^{{commit}}")])
        && ok(&["fetch", "--quiet", "--no-write-fetch-head", repo, &name])
        && !ok(&["merge-base", "--is-ancestor", commit, &offer.commit])
}

/// Ask GitHub which Foil is the newest: one anonymous question, only when
/// the person asks. `Some` holds a newer one.
pub fn check() -> Result<Option<Offer>, String> {
    let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let src = var("FOIL_SRC")
        .map(PathBuf::from)
        .or_else(|| var("HOME").map(|home| PathBuf::from(home).join(".local/src/foil")));
    let repo = repository(var("FOIL_REPO"), src.as_deref());
    let asked = var("FOIL_REF");
    let name = asked.as_deref().unwrap_or("main");
    let out = list(&repo, src.as_deref(), name)
        .map_err(|_| "Foil could not ask GitHub: git is not on this computer.".to_string())?;
    if !out.status.success() {
        return Err("GitHub could not be reached. Check the connection and try again.".into());
    }
    let listing = String::from_utf8_lossy(&out.stdout);
    Ok(
        match standing(&listing, asked.as_deref(), NUMBER, commit())? {
            Standing::Newest => None,
            Standing::Newer(offer) => Some(offer),
            Standing::Unsure(offer) => {
                let past = src
                    .zip(commit())
                    .is_some_and(|(src, commit)| past(&src, &repo, &offer, commit));
                (!past).then_some(offer)
            }
        },
    )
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
        let short = date(built, now);
        assert!(short.contains("Dec") && !short.contains("2026"), "{short}");
        // Another year: the year, not the time.
        let later = now + 400 * 86_400;
        let old = date(built, later);
        assert!(old.ends_with("2026") && !old.contains(':'), "{old}");
    }

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap_or_else(|| panic!("{text} is a version"))
    }

    #[test]
    fn versions_are_ordered_by_number_and_trials_come_first() {
        let rising = [
            "0.1.0",
            "0.2.0-alpha",
            "0.2.0-alpha.1",
            "0.2.0-beta",
            "0.2.0-rc.2",
            "0.2.0-rc.10",
            "0.2.0",
            "0.2.9",
            "0.2.10",
            "0.10.0",
            "1.0.0",
            "10.0.0",
        ];
        for pair in rising.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        for bad in [
            "", "1", "1.2", "1.2.3.4", "1.2.x", "1..3", "+1.2.3", "1.2.3-",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
        // The number this Foil carries is one that can be compared.
        v(NUMBER);
    }

    const MAIN: &str = "aaaaaaaaaaaa0000000000000000000000000000\trefs/heads/main\n";

    /// `git ls-remote` with main and these tags, each with a message: the
    /// tag's own object, then the commit it stands for.
    fn listing(tags: &[(&str, char)]) -> String {
        let mut out = MAIN.to_string();
        for (name, c) in tags {
            let commit = c.to_string().repeat(40);
            out += &format!("{}\trefs/tags/{name}\n", "e".repeat(40));
            out += &format!("{commit}\trefs/tags/{name}^{{}}\n");
        }
        out
    }

    fn offer(number: Option<&str>, c: char) -> Offer {
        Offer {
            number: number.map(str::to_string),
            commit: c.to_string().repeat(12),
        }
    }

    #[test]
    fn the_newest_release_is_the_highest_number_that_is_no_trial() {
        let l = listing(&[
            ("v0.9.0", '1'),
            ("v0.10.0", '2'),
            ("v0.11.0-rc.1", '3'),
            ("vnext", '4'),
            ("v1", '5'),
        ]);
        let newest = Standing::Newer(offer(Some("0.10.0"), '2'));
        assert_eq!(
            standing(&l, None, "0.9.0", Some("111111111111")),
            Ok(newest)
        );
        // The release itself, and a Foil past it.
        for (number, commit) in [
            ("0.10.0", "222222222222"),
            ("0.11.0-rc.1", "333333333333"),
            ("0.11.0", "999999999999"),
        ] {
            assert_eq!(
                standing(&l, None, number, Some(commit)),
                Ok(Standing::Newest),
                "{number}"
            );
        }
        // A trial is followed by its release.
        assert_eq!(
            standing(&l, None, "0.10.0-rc.1", Some("999999999999")),
            Ok(Standing::Newer(offer(Some("0.10.0"), '2')))
        );
        // The same number from another commit, or from nobody knows which.
        for commit in [Some("999999999999"), None] {
            assert_eq!(
                standing(&l, None, "0.10.0", commit),
                Ok(Standing::Unsure(offer(Some("0.10.0"), '2')))
            );
        }
        // A tag without a message has only its commit.
        let plain = format!("{MAIN}{}\trefs/tags/v0.2.0\n", "7".repeat(40));
        assert_eq!(
            standing(&plain, None, "0.1.0", None),
            Ok(Standing::Newer(offer(Some("0.2.0"), '7')))
        );
    }

    #[test]
    fn without_a_release_main_is_the_newest() {
        for l in [listing(&[]), listing(&[("v0.1.0-rc.1", '1')])] {
            assert_eq!(
                standing(&l, None, "0.1.0", Some("aaaaaaaaaaaa")),
                Ok(Standing::Newest)
            );
            for commit in [Some("999999999999"), None] {
                assert_eq!(
                    standing(&l, None, "0.1.0", commit),
                    Ok(Standing::Newer(offer(None, 'a')))
                );
            }
        }
        assert!(standing("", None, "0.1.0", None).is_err());
        assert!(standing("not a commit\trefs/heads/main\n", None, "0.1.0", None).is_err());
    }

    #[test]
    fn a_branch_or_tag_asked_for_by_name_is_the_one_that_counts() {
        let l = listing(&[("v0.1.0", '1'), ("v0.2.0", '2')]);
        let ask = |name| standing(&l, Some(name), "0.2.0", Some("222222222222"));
        assert_eq!(ask("main"), Ok(Standing::Newer(offer(None, 'a'))));
        assert_eq!(ask("v0.1.0"), Ok(Standing::Newer(offer(None, '1'))));
        assert_eq!(ask("v0.2.0"), Ok(Standing::Newest));
        assert!(ask("gone").is_err());
    }

    #[test]
    fn what_the_foot_says_names_the_release() {
        assert_eq!(offer(Some("0.2.0"), '1').line(), "Foil 0.2.0 is out");
        assert_eq!(offer(None, '1').line(), "A newer Foil is out");
        assert_eq!(name_line(), format!("Foil {NUMBER}"));
        assert!(version().starts_with(NUMBER), "{}", version());
    }

    #[test]
    fn the_source_tells_a_foil_from_before_a_release_from_one_after_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (theirs, src) = (tmp.path().join("theirs"), tmp.path().join("src"));
        let run = |dir: &std::path::Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@localhost"])
                .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let commit = |note: &str| {
            run(&theirs, &["commit", "-q", "--allow-empty", "-m", note]);
            run(&theirs, &["rev-parse", "HEAD"])[..12].to_string()
        };
        std::fs::create_dir(&theirs).unwrap();
        run(&theirs, &["init", "-q", "-b", "main"]);
        // The source as bin/get leaves it: the last commit and no more.
        let url = format!("file://{}", theirs.display());
        let get = || {
            let _ = std::fs::remove_dir_all(&src);
            let to = src.to_str().unwrap();
            run(tmp.path(), &["clone", "-q", "--depth", "1", &url, to]);
        };
        commit("first");
        let before = commit("before");
        get();
        let release = Offer {
            number: Some("0.1.0".into()),
            commit: commit("release"),
        };
        run(&theirs, &["tag", "-a", "v0.1.0", "-m", "v0.1.0"]);
        assert!(!past(&src, "origin", &release, &before));
        let after = commit("after");
        get();
        assert!(past(&src, "origin", &release, &after));
        // Without the source, or without this commit in it: worth offering.
        assert!(!past(&src, "origin", &release, "123456789012"));
        assert!(!past(&tmp.path().join("gone"), "origin", &release, &after));
        // The releases are those of where the source came from, unless
        // another repository is named.
        assert_eq!(repository(None, Some(&src)), "origin");
        assert_eq!(repository(Some(url.clone()), Some(&src)), url);
        for none in [None, Some(tmp.path())] {
            assert!(repository(None, none).starts_with("https://github.com/"));
        }
        for repo in ["origin", &url] {
            let out = list(repo, Some(&src), "main").unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(said.contains("refs/heads/main"), "{repo}: {out:?}");
            assert!(said.contains("refs/tags/v0.1.0^{}"), "{repo}: {out:?}");
        }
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
