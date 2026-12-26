//! What Foil did, in the order it did it: every scan with what set it off,
//! what it covered, what it left out and what it found, and every file
//! that went into the quarantine or came out of it.
//!
//! `$XDG_STATE_HOME/foil/activity.jsonl` (directory 0700, file 0600), one
//! entry per line, the newest last. At most `KEEP` entries stay; older ones
//! are dropped when writing. Nothing is recorded while "Keep a history" is
//! off in Settings, and clearing the history clears this too.
//!
//! Every Foil process writes here (the window, `foil --scan`, a scan from
//! the file manager, the background watch); each write holds
//! `.activity.jsonl.lock`.

use crate::scan::{Outcome, ScanReport, Scope, files, thousands, unchanged_sentence};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Entries kept.
pub const KEEP: usize = 300;
/// The file is written afresh once it holds this many more than `KEEP`.
const SLACK: usize = 100;
/// Paths and threats named per scan; all are counted.
const MAX_NAMED: usize = 12;

pub fn path() -> PathBuf {
    crate::scan::state_dir().join("activity.jsonl")
}

/// What set a scan off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Why {
    /// You asked: "Scan now" or a folder's own scan in the window, or
    /// `foil --scan`.
    Asked,
    /// You asked from the file manager's menu.
    Menu,
    /// Files arrived or changed in a folder Foil watches.
    Arrived,
    /// Steam installed or updated a game.
    Game,
    /// The background watch's own scan of the folder list, once a day.
    Daily,
}

/// How a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum End {
    Clean,
    Threats,
    Failed,
    Stopped,
}

/// One file a scan flagged.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Flagged {
    pub path: String,
    pub signature: String,
}

/// One scan, as it ran.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scan {
    pub why: Why,
    /// The folder list (true) or chosen files and folders.
    pub list: bool,
    /// What was scanned; at most `MAX_NAMED` are named.
    pub paths: Vec<String>,
    /// How many paths in all.
    pub path_count: usize,
    /// A name for it, when it has one: the game.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// How many of the paths are folders; the others are single files.
    #[serde(default)]
    pub dirs: usize,
    /// Files in those paths.
    pub files: u64,
    /// Left out because they were found clean before and did not change.
    #[serde(default)]
    pub unchanged: u64,
    /// Left out because they are over the scanner's size limit.
    #[serde(default)]
    pub too_large: u64,
    /// Could not be read.
    #[serde(default)]
    pub unreadable: u64,
    /// Sockets, pipes and device files: nothing to scan.
    #[serde(default)]
    pub special: u64,
    /// What it flagged; at most `MAX_NAMED` are named.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub threats: Vec<Flagged>,
    #[serde(default)]
    pub threat_count: usize,
    /// "clamd" or "clamscan".
    pub engine: String,
    pub ms: u64,
    pub end: End,
    /// Why it failed or where it stopped, in plain words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Scan {
    /// A scan's own report as an entry.
    pub fn of(r: &ScanReport, why: Why, scope: Scope, stopped: bool) -> Scan {
        Scan::of_with(r, why, scope, stopped, &|p| Path::new(p).is_dir())
    }

    /// `of`, with what tells a folder from a single file.
    fn of_with(
        r: &ScanReport,
        why: Why,
        scope: Scope,
        stopped: bool,
        is_dir: &dyn Fn(&str) -> bool,
    ) -> Scan {
        let end = match (stopped, r.outcome) {
            (true, _) => End::Stopped,
            // What was left out is in the counts, and said with them.
            (false, Outcome::Clean | Outcome::Incomplete) => End::Clean,
            (false, Outcome::Infected) => End::Threats,
            (false, Outcome::Failed) => End::Failed,
        };
        let mut paths = r.paths.clone();
        paths.extend(r.warnings.missing.iter().cloned());
        Scan {
            why,
            list: scope == Scope::List,
            dirs: match scope {
                // The list holds folders, also one that is not there now.
                Scope::List => paths.len(),
                Scope::Chosen => paths.iter().filter(|p| is_dir(p)).count(),
            },
            path_count: paths.len(),
            paths: paths.into_iter().take(MAX_NAMED).collect(),
            name: None,
            files: r.folders.iter().map(|f| f.files).sum(),
            unchanged: r.warnings.unchanged,
            too_large: r.warnings.too_large,
            unreadable: r.warnings.unreadable_count,
            special: r.warnings.special,
            threat_count: r.findings.len(),
            threats: r
                .findings
                .iter()
                .take(MAX_NAMED)
                .map(|f| Flagged {
                    path: f.path.clone(),
                    signature: f.signature.clone(),
                })
                .collect(),
            engine: r.engine.clone(),
            ms: r.duration_ms,
            end,
            note: match end {
                End::Failed => Some(crate::status::scan_failure(&r.errors)),
                End::Stopped => r.errors.first().cloned(),
                _ => None,
            },
        }
    }

    pub fn named(mut self, name: impl Into<String>) -> Scan {
        self.name = Some(name.into());
        self
    }

    /// Files the scanner actually looked at.
    pub fn checked(&self) -> u64 {
        self.files
            .saturating_sub(self.unchanged)
            .saturating_sub(self.too_large)
            .saturating_sub(self.unreadable)
    }

    /// Every path is a single file (so the count of files says nothing
    /// the paths do not).
    fn only_files(&self) -> bool {
        self.dirs == 0
    }

    /// Where the paths are, when they are all in one folder.
    fn shared_folder(&self) -> Option<&Path> {
        let mut parents = self.paths.iter().map(|p| Path::new(p).parent());
        let first = parents.next()??;
        (self.path_count == self.paths.len() && parents.all(|p| p == Some(first))).then_some(first)
    }

    /// What was scanned, in a few words: "your folders", "Portal 2",
    /// "setup.exe", "~/Games", "3 files in ~/Downloads", "4 items".
    pub fn subject(&self, home: &Path) -> String {
        if let Some(n) = &self.name {
            return n.clone();
        }
        if self.list {
            return "your folders".into();
        }
        match self.paths.as_slice() {
            [] => "nothing".into(),
            [one] if self.path_count == 1 && self.only_files() => file_name(one),
            [one] if self.path_count == 1 => tilde(Path::new(one), home),
            _ => self.several("", home),
        }
    }

    /// "3 files in ~/Downloads" / "2 folders in ~" / "4 new or changed
    /// items".
    fn several(&self, kind: &str, home: &Path) -> String {
        let noun = match self.dirs {
            0 => "files",
            n if n == self.path_count => "folders",
            _ => "items",
        };
        let n = thousands(self.path_count as u64);
        match self.shared_folder() {
            Some(dir) => format!("{n} {kind}{noun} in {}", tilde(dir, home)),
            None => format!("{n} {kind}{noun}"),
        }
    }

    /// One sentence: "Scanned your folders: 18,356 files, no threats."
    pub fn sentence(&self, home: &Path) -> String {
        let what = self.subject(home);
        let lead = match self.why {
            Why::Asked => format!("Scanned {what}"),
            Why::Menu => format!("Scanned {what} from the file manager"),
            Why::Arrived => match self.paths.as_slice() {
                [one] if self.path_count == 1 => match Path::new(one).parent() {
                    Some(dir) if self.only_files() => {
                        format!("Checked {what}, new or changed in {}", tilde(dir, home))
                    }
                    _ => format!("Checked {what}, new or changed"),
                },
                _ => format!("Checked {}", self.several("new or changed ", home)),
            },
            Why::Game => format!("Checked {what} after Steam installed or updated it"),
            Why::Daily => format!("Scanned {what}, as every day"),
        };
        // Single files by name or number need no count of files.
        let count = if self.only_files() {
            String::new()
        } else {
            format!("{}, ", files(self.files))
        };
        match self.end {
            End::Clean => match self.too_large + self.unreadable {
                0 => format!("{lead}: {count}no threats."),
                n if n >= self.files => {
                    format!("{lead}: {count}none scanned, too large or unreadable.")
                }
                n => format!(
                    "{lead}: {count}no threats found, but {} not scanned.",
                    if n == 1 {
                        "1 file was".to_string()
                    } else {
                        format!("{} were", files(n))
                    }
                ),
            },
            End::Threats => format!("{lead}: {count}{}.", self.threat_words()),
            End::Failed => format!(
                "Could not scan {what}: {}",
                self.note
                    .as_deref()
                    .unwrap_or("The scanner stopped with an error.")
            ),
            End::Stopped => {
                let found = match self.threat_count {
                    0 => String::new(),
                    _ => format!(" It had found {}.", self.threat_words()),
                };
                format!("A scan of {what} was stopped before it was done.{found}")
            }
        }
    }

    /// "1 threat, eicar.com (Eicar-Signature)" / "3 threats".
    fn threat_words(&self) -> String {
        match (self.threat_count, self.threats.first()) {
            (1, Some(t)) => format!("1 threat, {} ({})", file_name(&t.path), t.signature),
            (n, _) => format!("{n} threats"),
        }
    }

    /// What the sentence leaves out, each as a sentence of its own: how
    /// many files the scanner looked at and what it skipped and why, how
    /// long it took, and with which scanner.
    pub fn details(&self) -> Vec<String> {
        let mut out = Vec::new();
        if matches!(self.end, End::Clean | End::Threats) && self.files > 0 {
            out.push(format!(
                "The scanner looked at {} of {}.",
                thousands(self.checked()),
                files(self.files)
            ));
        }
        if self.unchanged > 0 {
            out.push(unchanged_sentence(self.unchanged));
        }
        if self.too_large > 0 {
            out.push(format!(
                "{} over the scanner's size limit, so not scanned.",
                files(self.too_large)
            ));
        }
        if self.unreadable > 0 {
            out.push(format!("{} could not be read.", files(self.unreadable)));
        }
        if self.special > 0 {
            out.push(format!(
                "{} skipped: sockets, pipes and device files hold nothing to scan.",
                thousands(self.special)
            ));
        }
        if self.end == End::Stopped
            && let Some(n) = &self.note
        {
            out.push(n.clone());
        }
        let scanner = match self.engine.as_str() {
            "clamd" => "ClamAV's fast scanner",
            "clamscan" => "ClamAV's slower scanner",
            _ => "",
        };
        if !scanner.is_empty() {
            out.push(format!("Took {} with {scanner}.", took(self.ms)));
        }
        out
    }
}

/// The last part of a path: "setup.exe".
pub(crate) fn file_name(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map_or(p.to_string(), |n| n.to_string_lossy().into_owned())
}

/// 850 → "under a second", 4200 → "4 s", 75_000 → "1 min 15 s".
pub fn took(ms: u64) -> String {
    match ms / 1000 {
        0 => "under a second".into(),
        s @ 1..60 => format!("{s} s"),
        s => format!("{} min {} s", s / 60, s % 60),
    }
}

pub(crate) fn tilde(p: &Path, home: &Path) -> String {
    match p.strip_prefix(home) {
        Ok(rest) if !home.as_os_str().is_empty() && rest.as_os_str().is_empty() => "~".into(),
        Ok(rest) if !home.as_os_str().is_empty() => format!("~/{}", rest.display()),
        _ => p.display().to_string(),
    }
}

/// What happened.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "lowercase")]
pub enum What {
    Scan(Scan),
    /// A flagged file was moved to the quarantine: by you, or by the
    /// background watch when that is switched on.
    Quarantined {
        path: String,
        signature: String,
        #[serde(default)]
        by_watch: bool,
    },
    /// A quarantined file was put back where it was.
    Restored {
        path: String,
    },
    /// You marked a flagged file as no threat.
    NoThreat {
        path: String,
        signature: String,
    },
    /// You had Foil flag such a file again.
    FlaggedAgain {
        path: String,
    },
    /// A quarantined file was deleted for good.
    Deleted {
        name: String,
    },
    /// You had Foil stop a program: it was gone when this was written.
    Stopped {
        program: String,
        /// The services stopped with it, which would have started it again.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        services: Vec<String>,
    },
    /// The background watch started: how many folders it watches, and
    /// whether there were more than it takes on.
    Watching {
        folders: usize,
        #[serde(default)]
        capped: bool,
    },
    /// You paused the background watch.
    Paused,
    /// You ended that pause.
    Resumed,
    /// A port was first seen open to the network by the background watch.
    Port {
        program: String,
        port: u16,
    },
    /// The background watch saw a program connected to the internet that
    /// Foil had no note of (`outbound`).
    Connected {
        program: String,
        /// One address it reached, and the port there.
        address: String,
        port: u16,
        /// Where that address is, when the city database knows.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        place: Option<String>,
        /// How many other addresses it was connected to at that moment.
        #[serde(default)]
        others: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Unix seconds.
    pub t: u64,
    #[serde(flatten)]
    pub what: What,
}

impl Entry {
    /// One sentence for the window and for `foil --activity`.
    pub fn sentence(&self, home: &Path) -> String {
        let name = file_name;
        match &self.what {
            What::Scan(s) => s.sentence(home),
            What::Quarantined {
                path,
                signature,
                by_watch: false,
            } => format!("You moved {} ({signature}) to quarantine.", name(path)),
            What::Quarantined {
                path, signature, ..
            } => format!(
                "Foil moved {} ({signature}) to quarantine as soon as it was flagged.",
                name(path)
            ),
            What::Restored { path } => format!(
                "You put {} back in {}.",
                name(path),
                Path::new(path)
                    .parent()
                    .map_or_else(|| "its folder".into(), |d| tilde(d, home))
            ),
            What::NoThreat { path, signature } => {
                format!("You marked {} ({signature}) as no threat.", name(path))
            }
            What::FlaggedAgain { path } => format!("You had Foil flag {} again.", name(path)),
            What::Deleted { name } => format!("You deleted {name} from quarantine for good."),
            What::Stopped { program, services } if services.is_empty() => {
                format!("You stopped {program}.")
            }
            What::Stopped { program, services } => {
                format!("You stopped {program}, with {}.", services.join(" and "))
            }
            What::Watching {
                folders,
                capped: false,
            } => format!(
                "The background watch started, on {}.",
                folder_words(*folders)
            ),
            What::Watching { folders, .. } => format!(
                "The background watch started, on {}: as many as it watches at once. The daily scan covers the rest.",
                folder_words(*folders)
            ),
            What::Paused => "You paused the background watch.".into(),
            What::Resumed => "You ended the pause of the background watch.".into(),
            What::Port { program, port } if program == "system" => {
                format!("A system service opened port {port} to your network.")
            }
            What::Port { program, port } => {
                format!("{program} opened port {port} to your network.")
            }
            What::Connected {
                program,
                address,
                port,
                place,
                others,
            } => {
                let lead = if program == "system" {
                    "A system service connected to the internet, the first time Foil saw one do so."
                        .to_string()
                } else {
                    format!(
                        "{program} connected to the internet, the first time Foil saw it do so."
                    )
                };
                let at = match place {
                    Some(place) => format!("{address} in {place}"),
                    None => address.clone(),
                };
                let more = match others {
                    0 => String::new(),
                    1 => ", and 1 other address".into(),
                    n => format!(", and {} other addresses", thousands(*n as u64)),
                };
                format!("{lead} It reached {at}, on port {port}{more}.")
            }
        }
    }

    /// Whether it deserves a mark: a threat, or a scan that did not finish.
    pub fn level(&self) -> crate::status::Level {
        use crate::status::Level;
        match &self.what {
            What::Scan(s) => match s.end {
                End::Threats => Level::Bad,
                End::Failed => Level::Warn,
                End::Stopped if s.threat_count > 0 => Level::Bad,
                End::Clean | End::Stopped => Level::Ok,
            },
            What::Port { .. } => Level::Warn,
            _ => Level::Ok,
        }
    }
}

fn folder_words(n: usize) -> String {
    if n == 1 {
        "1 folder".into()
    } else {
        format!("{} folders", thousands(n as u64))
    }
}

/// Write down what happened, now. Nothing while the history is off in
/// Settings; a failure to write is not worth stopping for.
pub fn record(what: What) {
    if crate::settings::current().keep_history {
        let _ = record_in(
            &path(),
            &Entry {
                t: crate::scan::now(),
                what,
            },
        );
    }
}

pub fn record_in(path: &Path, entry: &Entry) -> std::io::Result<()> {
    crate::expected::with_lock(path, || {
        let mut line = serde_json::to_vec(entry)?;
        line.push(b'\n');
        let have = std::fs::read(path).unwrap_or_default();
        let lines = have.iter().filter(|b| **b == b'\n').count();
        if lines < KEEP + SLACK {
            return std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .open(path)?
                .write_all(&line);
        }
        // The newest `KEEP - 1` and this one.
        let mut kept: Vec<&[u8]> = have
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .collect();
        kept.drain(..kept.len().saturating_sub(KEEP - 1));
        let mut out = Vec::new();
        for l in kept {
            out.extend_from_slice(l);
            out.push(b'\n');
        }
        out.extend_from_slice(&line);
        crate::expected::write_private(path, &out)
    })
}

/// The newest `n` entries, newest first. Lines that cannot be read (from a
/// newer Foil, or torn) are left out.
pub fn recent(path: &Path, n: usize) -> Vec<Entry> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .rev()
        .filter_map(|l| serde_json::from_str(l).ok())
        .take(n)
        .collect()
}

/// Forget everything written down.
pub fn clear(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// When something happened, for a list read from the newest down: "14:05"
/// today, "Mon 14:05" within a week, "3 Dec 14:05" before that. Local time.
pub fn when(t: u64, now: u64) -> String {
    let local = |secs: u64| gtk::glib::DateTime::from_unix_local(secs as i64).ok();
    let (Some(at), Some(today)) = (local(t), local(now)) else {
        return String::new();
    };
    let same_day = at.year() == today.year() && at.day_of_year() == today.day_of_year();
    let format = if same_day {
        "%H:%M"
    } else if now.saturating_sub(t) < 6 * 86_400 {
        "%a %H:%M"
    } else {
        "%-d %b %H:%M"
    };
    at.format(format).map(|s| s.to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Finding, Warnings};

    fn report(paths: &[&str], files: u64, findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            time: 5000,
            paths: paths.iter().map(|p| p.to_string()).collect(),
            engine: "clamd".into(),
            outcome: if findings.is_empty() {
                Outcome::Clean
            } else {
                Outcome::Infected
            },
            findings,
            errors: vec![],
            duration_ms: 4200,
            folders: vec![crate::folders::FolderCount {
                path: paths.first().unwrap_or(&"").to_string(),
                files,
                children: vec![],
                capped: false,
            }],
            warnings: Warnings::default(),
            extra: vec![],
        }
    }

    fn home() -> &'static Path {
        Path::new("/home/me")
    }

    /// An entry for paths that are not on this disk: one without an
    /// extension is a folder.
    fn entry(r: &ScanReport, why: Why, scope: Scope, stopped: bool) -> Scan {
        Scan::of_with(r, why, scope, stopped, &|p| {
            Path::new(p).extension().is_none()
        })
    }

    #[test]
    fn every_scan_reads_as_one_sentence_that_says_why_it_ran() {
        let list = report(
            &["/home/me/Downloads", "/home/me/Documents"],
            18_356,
            vec![],
        );
        let s = |r: &ScanReport, why, scope| entry(r, why, scope, false).sentence(home());
        assert_eq!(
            s(&list, Why::Asked, Scope::List),
            "Scanned your folders: 18,356 files, no threats."
        );
        assert_eq!(
            s(&list, Why::Daily, Scope::List),
            "Scanned your folders, as every day: 18,356 files, no threats."
        );
        let one = report(&["/home/me/Downloads/setup.exe"], 1, vec![]);
        assert_eq!(
            s(&one, Why::Menu, Scope::Chosen),
            "Scanned setup.exe from the file manager: no threats."
        );
        let folder = report(&["/home/me/Games"], 320, vec![]);
        assert_eq!(
            s(&folder, Why::Menu, Scope::Chosen),
            "Scanned ~/Games from the file manager: 320 files, no threats."
        );
        let arrived = report(
            &["/home/me/Downloads/a.zip", "/home/me/Downloads/b.pdf"],
            2,
            vec![],
        );
        assert_eq!(
            s(&arrived, Why::Arrived, Scope::Chosen),
            "Checked 2 new or changed files in ~/Downloads: no threats."
        );
        assert_eq!(
            s(&one, Why::Arrived, Scope::Chosen),
            "Checked setup.exe, new or changed in ~/Downloads: no threats."
        );
        assert_eq!(
            s(&folder, Why::Arrived, Scope::Chosen),
            "Checked ~/Games, new or changed: 320 files, no threats."
        );
        // Folders picked together in the file manager are folders, however
        // many files they hold; with a file among them they are items.
        let picked = report(&["/mnt/usb/a", "/mnt/usb/b"], 2, vec![]);
        assert_eq!(
            s(&picked, Why::Menu, Scope::Chosen),
            "Scanned 2 folders in /mnt/usb from the file manager: 2 files, no threats."
        );
        let mixed = report(&["/mnt/usb/a", "/mnt/usb/b.txt"], 55, vec![]);
        assert_eq!(
            s(&mixed, Why::Menu, Scope::Chosen),
            "Scanned 2 items in /mnt/usb from the file manager: 55 files, no threats."
        );
        // A folder that holds one file is still a folder.
        let small = report(&["/home/me/Documents"], 1, vec![]);
        assert_eq!(
            s(&small, Why::Menu, Scope::Chosen),
            "Scanned ~/Documents from the file manager: 1 file, no threats."
        );
        let game = report(&["/games/steamapps/common/Portal 2"], 3_412, vec![]);
        assert_eq!(
            entry(&game, Why::Game, Scope::Chosen, false)
                .named("Portal 2")
                .sentence(home()),
            "Checked Portal 2 after Steam installed or updated it: 3,412 files, no threats."
        );
    }

    #[test]
    fn a_threat_a_failure_and_a_stop_are_each_said_plainly() {
        let bad = report(
            &["/home/me/Downloads"],
            40,
            vec![Finding::new(
                b"/home/me/Downloads/eicar.com",
                "Eicar-Signature",
            )],
        );
        let s = entry(&bad, Why::Asked, Scope::Chosen, false);
        assert_eq!(
            s.sentence(home()),
            "Scanned ~/Downloads: 40 files, 1 threat, eicar.com (Eicar-Signature)."
        );
        let e = Entry {
            t: 1,
            what: What::Scan(s),
        };
        assert_eq!(e.level(), crate::status::Level::Bad);

        let failed = ScanReport {
            outcome: Outcome::Failed,
            errors: vec!["ERROR: Could not connect to clamd".into()],
            ..report(&["/home/me/Downloads"], 40, vec![])
        };
        let s = entry(&failed, Why::Menu, Scope::Chosen, false);
        assert_eq!(
            s.sentence(home()),
            "Could not scan ~/Downloads: The fast scanner could not be reached."
        );
        assert!(!s.sentence(home()).contains("ERROR"), "never raw output");

        let stopped = ScanReport {
            outcome: Outcome::Failed,
            errors: vec!["Stopped after 3,200 of 18,356 files.".into()],
            ..report(&["/home/me/Downloads"], 18_356, vec![])
        };
        let s = entry(&stopped, Why::Asked, Scope::List, true);
        assert_eq!(
            s.sentence(home()),
            "A scan of your folders was stopped before it was done."
        );
        assert!(
            s.details()
                .contains(&"Stopped after 3,200 of 18,356 files.".to_string())
        );
    }

    #[test]
    fn the_details_account_for_every_file_that_was_not_looked_at() {
        let mut r = report(&["/home/me/Downloads"], 1000, vec![]);
        r.warnings = Warnings {
            unchanged: 900,
            too_large: 7,
            unreadable_count: 3,
            special: 2,
            ..Default::default()
        };
        let s = Scan::of(&r, Why::Daily, Scope::List, false);
        assert_eq!(s.checked(), 90);
        assert_eq!(
            s.details(),
            [
                "The scanner looked at 90 of 1,000 files.",
                "900 files unchanged since they were last found clean, so not scanned again.",
                "7 files over the scanner's size limit, so not scanned.",
                "3 files could not be read.",
                "2 skipped: sockets, pipes and device files hold nothing to scan.",
                "Took 4 s with ClamAV's fast scanner.",
            ]
        );
        assert_eq!(took(850), "under a second");
        assert_eq!(took(75_000), "1 min 15 s");
    }

    #[test]
    fn what_happened_to_a_threat_is_written_down_too() {
        let e = |what| Entry { t: 1, what }.sentence(home());
        assert_eq!(
            e(What::Quarantined {
                path: "/home/me/Downloads/eicar.com".into(),
                signature: "Eicar".into(),
                by_watch: false
            }),
            "You moved eicar.com (Eicar) to quarantine."
        );
        assert_eq!(
            e(What::Quarantined {
                path: "/home/me/Downloads/eicar.com".into(),
                signature: "Eicar".into(),
                by_watch: true
            }),
            "Foil moved eicar.com (Eicar) to quarantine as soon as it was flagged."
        );
        assert_eq!(
            e(What::Restored {
                path: "/home/me/Downloads/eicar.com".into()
            }),
            "You put eicar.com back in ~/Downloads."
        );
        assert_eq!(
            e(What::NoThreat {
                path: "/home/me/Downloads/eicar.com".into(),
                signature: "Eicar".into()
            }),
            "You marked eicar.com (Eicar) as no threat."
        );
        assert_eq!(
            e(What::Stopped {
                program: "lerd".into(),
                services: vec![]
            }),
            "You stopped lerd."
        );
        let stopped = What::Stopped {
            program: "t3".into(),
            services: vec!["t3code.service".into()],
        };
        assert_eq!(e(stopped.clone()), "You stopped t3, with t3code.service.");
        let line = serde_json::to_string(&Entry {
            t: 1,
            what: stopped.clone(),
        })
        .unwrap();
        assert_eq!(serde_json::from_str::<Entry>(&line).unwrap().what, stopped);
        assert_eq!(
            e(What::Watching {
                folders: 412,
                capped: false
            }),
            "The background watch started, on 412 folders."
        );
        assert_eq!(
            e(What::Watching {
                folders: 20_000,
                capped: true
            }),
            "The background watch started, on 20,000 folders: as many as it watches at once. The daily scan covers the rest."
        );
        assert_eq!(
            e(What::Port {
                program: "postgres".into(),
                port: 5432
            }),
            "postgres opened port 5432 to your network."
        );
    }

    #[test]
    fn a_first_connection_names_the_program_and_where_it_went() {
        let e = |program: &str, place: Option<&str>, others| {
            Entry {
                t: 0,
                what: What::Connected {
                    program: program.into(),
                    address: "8.8.8.8".into(),
                    port: 443,
                    place: place.map(String::from),
                    others,
                },
            }
            .sentence(Path::new("/home/me"))
        };
        assert_eq!(
            e("curl", Some("Mountain View, US"), 0),
            "curl connected to the internet, the first time Foil saw it do so. It reached 8.8.8.8 in Mountain View, US, on port 443."
        );
        // Without the city database: the address alone.
        assert_eq!(
            e("curl", None, 2),
            "curl connected to the internet, the first time Foil saw it do so. It reached 8.8.8.8, on port 443, and 2 other addresses."
        );
        assert_eq!(
            e("system", None, 1),
            "A system service connected to the internet, the first time Foil saw one do so. It reached 8.8.8.8, on port 443, and 1 other address."
        );
        // Read back as written, and an entry from before the place was
        // known still reads.
        let entry = Entry {
            t: 7,
            what: What::Connected {
                program: "curl".into(),
                address: "8.8.8.8".into(),
                port: 443,
                place: None,
                others: 0,
            },
        };
        let line = serde_json::to_string(&entry).unwrap();
        assert_eq!(
            line,
            r#"{"t":7,"k":"connected","program":"curl","address":"8.8.8.8","port":443,"others":0}"#
        );
        assert_eq!(serde_json::from_str::<Entry>(&line).unwrap(), entry);
        // Worth reading, not a warning: most programs that connect are yours.
        assert_eq!(entry.level(), crate::status::Level::Ok);
    }

    #[test]
    fn the_log_keeps_the_newest_entries_and_survives_lines_it_cannot_read() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("foil/activity.jsonl");
        assert!(recent(&p, 10).is_empty(), "no file yet");
        let entry = |t| Entry {
            t,
            what: What::Restored {
                path: format!("/d/{t}"),
            },
        };
        for t in 0..(KEEP + SLACK + 5) as u64 {
            record_in(&p, &entry(t)).unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let all = recent(&p, usize::MAX);
        assert!(
            all.len() <= KEEP + SLACK && all.len() >= KEEP,
            "{}",
            all.len()
        );
        assert_eq!(all[0].t, (KEEP + SLACK + 4) as u64, "newest first");
        let three = recent(&p, 3);
        assert_eq!(three.len(), 3);
        assert!(three[0].t > three[1].t);
        // A line from a newer Foil, and a torn one.
        let mut text = std::fs::read_to_string(&p).unwrap();
        text.push_str("{\"t\":9,\"k\":\"somethingnew\"}\n{\"t\":10,\"k\":\"rest");
        std::fs::write(&p, text).unwrap();
        assert_eq!(recent(&p, 1)[0].t, (KEEP + SLACK + 4) as u64);
        clear(&p).unwrap();
        assert!(recent(&p, 10).is_empty());
        clear(&p).unwrap();
    }

    #[test]
    fn a_scan_entry_round_trips_through_its_line() {
        let r = report(
            &["/home/me/Downloads"],
            40,
            vec![Finding::new(b"/home/me/Downloads/eicar.com", "Eicar")],
        );
        let e = Entry {
            t: 77,
            what: What::Scan(Scan::of(&r, Why::Arrived, Scope::Chosen, false)),
        };
        let line = serde_json::to_string(&e).unwrap();
        assert!(line.contains("\"k\":\"scan\"") && line.contains("\"why\":\"arrived\""));
        assert_eq!(serde_json::from_str::<Entry>(&line).unwrap(), e);
    }

    #[test]
    fn says_when_in_as_few_words_as_tell_it_apart() {
        let now = crate::scan::now();
        let clock = |s: &str| s.len() == 5 && s.as_bytes()[2] == b':';
        // Today: the time alone. (Just now, so the day cannot have turned.)
        assert!(clock(&when(now, now)), "{}", when(now, now));
        // This week: the day and the time.
        let week = when(now - 3 * 86_400, now);
        assert!(week.len() > 5 && clock(&week[week.len() - 5..]), "{week}");
        assert_eq!(week.split(' ').count(), 2, "{week}");
        // Before that: the date and the time.
        let old = when(now - 30 * 86_400, now);
        assert_eq!(old.split(' ').count(), 3, "{old}");
        assert!(old.as_bytes()[0].is_ascii_digit(), "{old}");
    }
}
