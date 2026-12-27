//! The background watch: Foil while its window is closed.
//!
//! `foil --watch` runs as a service of the user's own (`foil-watch.service`
//! in systemd's user manager), written and started by Foil itself
//! (`enable`): from `bin/install`, and from the switch in Settings. It never
//! asks for the password and can do nothing the window cannot:
//!
//! - Files that arrive or change in the folders of Foil's list are checked
//!   a moment after they come to rest (`Planner`).
//! - A game is checked when Steam has installed or updated it (`steam`).
//! - The folder list is scanned once a day (`daily_due`).
//! - Once a minute the network is read, so the 24-hour record has no gaps
//!   while the window is closed, and a port newly open to the network is
//!   told (`newly_open`), and so is a program connected to the internet
//!   that Foil never saw connect before (`outbound`).
//!
//! Every scan goes the way all scans go (`headless::scan`): into the saved
//! result, the record of what Foil did, and the timeline. A threat is told
//! on the desktop at once, with a click that opens Foil on it.
//!
//! What it leaves alone, on purpose: folders a program marks as its cache
//! (`CACHEDIR.TAG`), the inside of version control folders and
//! `node_modules` (thousands of files change there in seconds, none of
//! them a download), and anything past `MAX_DIRS` folders. The daily scan
//! covers those. It never scans for more than a fifth of the time
//! (`COOL_FACTOR`).

use crate::activity::{self, What, Why};
use crate::desk::{Desk, Note, Urgency};
use crate::headless;
use crate::scan::{self, Scope};
use crate::steam;
use gtk::prelude::*;
use gtk::{gio, glib};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const UNIT: &str = "foil-watch.service";

/// A file is checked once nothing has changed it for this long.
const QUIET_MS: u64 = 1500;
/// More files than this at once are checked as the folders they are in.
const MANY: usize = 256;
/// Most changed paths kept in memory while they wait.
const KEPT: usize = 4 * MANY;
/// After a check that took a while, the next waits this many times as
/// long: the watch scans at most a fifth of the time.
const COOL_FACTOR: u64 = 4;
const MAX_COOL_MS: u64 = 10 * 60_000;
/// Folders watched at most; those nearest the top of each listed folder
/// come first.
pub const MAX_DIRS: usize = 20_000;
/// A game's manifest must rest this long: Steam rewrites it as it works.
const MANIFEST_QUIET_MS: u64 = 3000;
/// No scan of the folder list in the first minutes after login.
const START_DELAY_SECS: u64 = 300;
const DAY_SECS: u64 = 86_400;
/// After a scan of the list that did not finish, the next try waits.
const RETRY_SECS: u64 = 6 * 3600;
/// On battery the daily scan waits for the charger, up to this age.
const BATTERY_LIMIT_SECS: u64 = 6 * DAY_SECS;
/// The service is started afresh when the watch has not said it is alive
/// for this long; it says so every minute.
const WATCHDOG_SECS: u64 = 300;
/// How long the watch leaves a scanner alone after it first became usable:
/// while Foil sets one up, its fast scanner is still loading.
const SETTLE_SECS: u64 = 180;
/// A check that lasts longer than this is shown in the bar while it runs.
const TELL_AFTER: Duration = Duration::from_secs(1);

// ------------------------------------------------------------------ state

/// Whether the watch runs, as the window and the bar say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Switched off in Settings.
    Off,
    /// Wanted, but not running.
    Stopped,
    /// It runs, and checks no files since this moment (seconds since
    /// 1970): the user paused it (`pause`).
    Paused(u64),
    Running,
}

fn lock_path() -> PathBuf {
    scan::state_dir().join("watch.lock")
}

fn info_path() -> PathBuf {
    scan::state_dir().join("watch.json")
}

/// A watch holds its lock for as long as it lives.
fn alive() -> bool {
    let Ok(f) = std::fs::File::open(lock_path()) else {
        return false;
    };
    match f.try_lock_shared() {
        Ok(()) => {
            let _ = f.unlock();
            false
        }
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(std::fs::TryLockError::Error(_)) => false,
    }
}

pub fn state() -> State {
    if !crate::settings::current().watch {
        State::Off
    } else if alive() {
        crate::pause::since().map_or(State::Running, State::Paused)
    } else {
        State::Stopped
    }
}

/// What a running watch covers, as it wrote it down when it started and
/// whenever that changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    /// Since when it runs (seconds since 1970).
    pub since: u64,
    /// Folders of the list it watches.
    pub roots: usize,
    /// Folders watched in all, those inside them included.
    pub folders: usize,
    /// There were more folders than `MAX_DIRS`.
    #[serde(default)]
    pub capped: bool,
    /// Steam libraries it follows.
    #[serde(default)]
    pub libraries: usize,
    /// Games in them.
    #[serde(default)]
    pub games: usize,
    /// Since when its checks are paused. Read from the pause itself, not
    /// from what the watch wrote.
    #[serde(skip)]
    pub paused: Option<u64>,
}

/// What the running watch covers; `None` when none runs.
pub fn info() -> Option<Info> {
    if !alive() {
        return None;
    }
    // Running, whatever became of its note.
    let info: Info = std::fs::read(info_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    Some(Info {
        paused: crate::pause::since(),
        ..info
    })
}

impl Info {
    /// "Watching 1,284 folders in 6 of your list, and 38 games in 1 Steam
    /// library."
    pub fn sentence(&self) -> String {
        let n = |n: usize| scan::thousands(n as u64);
        let mut s = match (self.roots, self.folders) {
            (0, _) => "No folder of your list is there to watch".to_string(),
            (1, 1) => "Watching 1 folder of your list".to_string(),
            (r, f) if f <= r => format!("Watching the {} folders of your list", n(r)),
            (1, f) => format!(
                "Watching 1 folder of your list and the {} inside it",
                n(f - 1)
            ),
            (r, f) => format!(
                "Watching the {} folders of your list and the {} inside them",
                n(r),
                n(f - r)
            ),
        };
        if self.libraries > 0 {
            s.push_str(&format!(
                ", and {} in {}",
                match self.games {
                    1 => "1 game".to_string(),
                    g => format!("{} games", n(g)),
                },
                match self.libraries {
                    1 => "1 Steam library".to_string(),
                    l => format!("{} Steam libraries", n(l)),
                }
            ));
        }
        s.push('.');
        if self.capped {
            s.push_str(&format!(
                " That is as many folders as Foil watches at once ({}); the daily scan covers the rest.",
                n(MAX_DIRS)
            ));
        }
        s
    }
}

// ---------------------------------------------------------------- service

fn unit_dir() -> PathBuf {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| headless::home().join(".config"));
    config.join("systemd/user")
}

/// `exe` as systemd reads a program in `ExecStart`: quoted, with the
/// characters it would act on spelled out.
fn exec_word(exe: &Path) -> String {
    let mut out = String::from("\"");
    for c in exe.to_string_lossy().chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The service that runs the watch: started with the session, started
/// again when it fails or stops answering (`ping_watchdog`), and at the
/// lowest priority for the processor and the disk, so it never competes
/// with what the person is doing. However it ends, Foil's status is
/// written once more (`--watch ended`), so the bar never shows a watch
/// that is no longer there.
pub fn unit_text(exe: &Path) -> String {
    format!(
        "# Written by Foil. Switch the background watch off in Foil's settings\n\
         # (or with: foil --watch off) and this file goes away.\n\
         [Unit]\n\
         Description=Foil background watch: checks new files, games Steam installs, and the network\n\
         \n\
         [Service]\n\
         ExecStart={exe} --watch\n\
         ExecStopPost={exe} --watch ended\n\
         Restart=on-failure\n\
         RestartSec=30\n\
         WatchdogSec={WATCHDOG_SECS}\n\
         Nice=15\n\
         IOSchedulingClass=idle\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        exe = exec_word(exe)
    )
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|_| "systemd's user services are not available here.".to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(err
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("systemd refused.")
        .trim()
        .to_string())
}

/// Start the watch and keep it starting with every login. Safe to call
/// again: a watch already running is started afresh, so it runs this Foil.
pub fn enable() -> Result<(), String> {
    let exe = crate::desk::own_program()
        .ok_or("Foil could not find its own program to start the watch with.")?;
    let dir = unit_dir();
    let path = dir.join(UNIT);
    let text = unit_text(&exe);
    let failed = |e: String| format!("Could not start the background watch: {e}");
    if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
        std::fs::create_dir_all(&dir).map_err(|e| failed(e.to_string()))?;
        std::fs::write(&path, text).map_err(|e| failed(e.to_string()))?;
    }
    systemctl(&["daemon-reload"]).map_err(failed)?;
    systemctl(&["enable", UNIT]).map_err(failed)?;
    systemctl(&["restart", UNIT]).map_err(failed)?;
    // Started is not yet watching: wait until it holds its lock, so what
    // is said next (here, on the bar, in the window) is true.
    for _ in 0..40 {
        if alive() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(failed(
        "it was started but is not running; the system's log for foil-watch says why".into(),
    ))
}

/// Stop the watch and take its service away.
pub fn disable() -> Result<(), String> {
    let path = unit_dir().join(UNIT);
    if path.exists() {
        // Whatever systemd says: the file goes, and with it the service.
        let _ = systemctl(&["disable", "--now", UNIT]);
        std::fs::remove_file(&path)
            .map_err(|e| format!("Could not stop the background watch: {e}"))?;
        let _ = systemctl(&["daemon-reload"]);
    }
    Ok(())
}

/// Pause the checks until `resume`. Only a watch that runs can be paused.
pub fn pause() -> Result<(), String> {
    match state() {
        State::Off => {
            return Err("The background watch is off: there is nothing to pause.".into());
        }
        State::Stopped => {
            return Err("The background watch is not running: there is nothing to pause.".into());
        }
        State::Running | State::Paused(_) => {}
    }
    if crate::pause::begin()? {
        activity::record(What::Paused);
    }
    crate::beacon::refresh();
    Ok(())
}

/// End a pause: the watch checks what came in meanwhile. True when there
/// was one.
pub fn resume() -> Result<bool, String> {
    let was = crate::pause::end()?;
    if was {
        activity::record(What::Resumed);
    }
    crate::beacon::refresh();
    Ok(was)
}

/// `foil --watch [on|off|status|pause|resume]`.
pub fn cli(args: &[String]) -> ExitCode {
    let set = |on: bool| {
        // Switched on or off, it is no longer paused.
        crate::pause::end()?;
        crate::settings::update(|s| s.set(crate::settings::Setting::Watch(on)))
            .and_then(|()| if on { enable() } else { disable() })
    };
    match args.first().map(String::as_str) {
        None => run(),
        Some("on") => match set(true) {
            Ok(()) => {
                crate::out!("Foil's background watch is on. It starts with every login.");
                ExitCode::SUCCESS
            }
            Err(e) => {
                crate::err!("foil: {e}");
                ExitCode::from(2)
            }
        },
        Some("off") => match set(false) {
            Ok(()) => {
                crate::out!(
                    "Foil's background watch is off. Foil now only checks while its window is open."
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                crate::err!("foil: {e}");
                ExitCode::from(2)
            }
        },
        Some("pause") => match pause() {
            Ok(()) => {
                crate::out!(
                    "Foil checks no files until you resume (foil --watch resume). What comes in is checked then."
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                crate::err!("foil: {e}");
                ExitCode::from(2)
            }
        },
        Some("resume") => match resume() {
            Ok(was) => {
                crate::out!(
                    "{}",
                    if was {
                        "Foil checks files again, those that came in meanwhile first."
                    } else {
                        "Foil's background watch was not paused."
                    }
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                crate::err!("foil: {e}");
                ExitCode::from(2)
            }
        },
        // What the service runs after the watch ended, however it ended:
        // the status file says so.
        Some("ended") => {
            if !alive() {
                let _ = std::fs::remove_file(info_path());
            }
            crate::beacon::refresh();
            ExitCode::SUCCESS
        }
        Some("status") => {
            for line in facts() {
                crate::out!("{line}");
            }
            match state() {
                State::Running | State::Paused(_) => ExitCode::SUCCESS,
                _ => ExitCode::from(1),
            }
        }
        Some(other) => {
            crate::err!("foil: --watch takes on, off, status, pause or resume, not {other}");
            ExitCode::from(3)
        }
    }
}

/// The watch in a few lines, for `foil --watch status` and `--self-check`.
pub fn facts() -> Vec<String> {
    match (state(), info()) {
        (State::Off, _) => vec![
            "watch:    off: Foil only checks while its window is open (Foil can turn it on: open Foil)"
                .into(),
        ],
        (State::Stopped, _) => vec![
            "watch:    not running, though it is switched on (Foil can start it: open Foil)".into(),
        ],
        (State::Paused(since), _) => vec![format!(
            "watch:    paused since {}: it checks no files (foil --watch resume ends the pause)",
            activity::when(since, scan::now())
        )],
        (State::Running, Some(i)) if i.since == 0 => vec!["watch:    running".into()],
        (State::Running, None) => vec!["watch:    running".into()],
        (State::Running, Some(i)) => vec![
            format!(
                "watch:    running since {}",
                activity::when(i.since, scan::now())
            ),
            format!("  {}", i.sentence()),
        ],
    }
}

// ---------------------------------------------------------------- planner

/// Which files to check, and when: what changed, once it has come to rest,
/// never more often than the last check's length allows.
#[derive(Debug, Default)]
pub struct Planner {
    /// Each path that changed, with when it last did (milliseconds).
    pending: BTreeMap<PathBuf, u64>,
    not_before: u64,
    /// The same for large files, which take long enough to hold up all the
    /// others: only these wait for how long the last ones took.
    large_not_before: u64,
}

impl Planner {
    /// `path` (a file, or a folder that is new as a whole) changed.
    pub fn touch(&mut self, path: PathBuf, now: u64) {
        self.pending.insert(path, now);
    }

    /// Keep what waits from growing without end: a pause can last for days
    /// over a busy folder. Past `KEPT` paths they become the folders they
    /// are in, and when those are still many, the roots. Nothing that
    /// changed goes unchecked: a folder is checked with everything in it.
    pub fn bound(&mut self, roots: &[PathBuf]) {
        let inside = |p: &Path| top_of(p, roots);
        let root = |p: &Path| {
            roots
                .iter()
                .filter(|r| p.starts_with(r))
                .min_by_key(|r| r.as_os_str().len())
                .cloned()
        };
        if self.pending.len() > KEPT {
            self.gather(|p| Some(inside(p)));
        }
        if self.pending.len() > KEPT {
            // What is in no root any more is not watched either.
            self.gather(root);
        }
    }

    /// Replace each path by what `into` makes of it. The oldest change
    /// counts, so a folder in which something always changes still gets its
    /// turn; what changes after that is added anew.
    fn gather(&mut self, into: impl Fn(&Path) -> Option<PathBuf>) {
        for (p, t) in std::mem::take(&mut self.pending) {
            if let Some(p) = into(&p) {
                let at = self.pending.entry(p).or_insert(t);
                *at = t.min(*at);
            }
        }
    }

    /// Nothing can be checked: forget what changed.
    pub fn clear(&mut self) {
        self.pending.clear();
    }

    /// `path` is gone: nothing left to check in it.
    pub fn forget(&mut self, path: &Path) {
        self.pending.retain(|p, _| !p.starts_with(path));
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// What to check now: every path at rest, or, when those are many, the
    /// folders they are in (each directly inside a root). Nothing while
    /// the last check's pause lasts or while everything still changes.
    pub fn due(&mut self, now: u64, roots: &[PathBuf]) -> Vec<PathBuf> {
        if now < self.not_before {
            return Vec::new();
        }
        let settled: Vec<PathBuf> = self
            .pending
            .iter()
            .filter(|(_, t)| now >= **t + QUIET_MS)
            .filter(|(p, _)| now >= self.large_not_before || !is_large(p))
            .map(|(p, _)| p.clone())
            .collect();
        for p in &settled {
            self.pending.remove(p);
        }
        let targets: BTreeSet<PathBuf> = if settled.len() > MANY {
            settled.iter().map(|p| top_of(p, roots)).collect()
        } else {
            settled.into_iter().collect()
        };
        // A folder covers what is in it. Sorted, a folder comes right
        // before everything inside it.
        let mut out: Vec<PathBuf> = Vec::new();
        for t in targets {
            if !out.last().is_some_and(|last| t.starts_with(last)) {
                out.push(t);
            }
        }
        out
    }

    /// A check that took `took_ms`, of which `large_ms` for large files,
    /// ended at `now`.
    pub fn finished(&mut self, now: u64, took_ms: u64, large_ms: u64) {
        let pause = |ms: u64| ms.saturating_mul(COOL_FACTOR).min(MAX_COOL_MS);
        self.not_before = now + pause(took_ms.saturating_sub(large_ms));
        self.large_not_before = self.large_not_before.max(now + pause(large_ms));
    }
}

fn is_large(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() > scan::LARGE)
}

/// The folder (or file) directly inside a root that holds `path`.
fn top_of(path: &Path, roots: &[PathBuf]) -> PathBuf {
    let root = roots
        .iter()
        .filter(|r| path.starts_with(r))
        .max_by_key(|r| r.as_os_str().len());
    match root.and_then(|r| Some((r, path.strip_prefix(r).ok()?.components().next()?))) {
        Some((r, first)) => r.join(first),
        None => path.to_path_buf(),
    }
}

// ---------------------------------------------------------------- folders

/// Folders too busy to watch as their files change, by name: the inside of
/// version control, and what a package manager unpacks.
fn busy_name(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(".git" | ".hg" | ".svn" | ".jj" | "node_modules")
    )
}

/// A folder its program marks as a cache (the Cache Directory Tagging
/// convention: cargo's `target`, and many more).
fn cache_tagged(dir: &Path) -> bool {
    use std::io::Read;
    const SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
    let mut head = [0u8; 43];
    std::fs::File::open(dir.join("CACHEDIR.TAG"))
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && head == *SIGNATURE
}

/// The folders to watch for `roots`: each root and the folders in it,
/// nearest the top first, at most `cap`; whether there were more. Links
/// are never followed, and `skip` (Foil's own folders) is left out with
/// everything in it.
pub fn folders_to_watch(roots: &[PathBuf], skip: &[PathBuf], cap: usize) -> (Vec<PathBuf>, bool) {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut level: VecDeque<PathBuf> = roots
        .iter()
        .filter(|r| r.is_dir() && !skip.iter().any(|s| r.starts_with(s)))
        .cloned()
        .collect();
    while let Some(dir) = level.pop_front() {
        if !seen.insert(dir.clone()) {
            continue;
        }
        if out.len() >= cap {
            return (out, true);
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            out.push(dir);
            continue;
        };
        for e in entries.flatten() {
            if !e.file_type().is_ok_and(|t| t.is_dir()) || busy_name(&e.file_name()) {
                continue;
            }
            let p = e.path();
            if skip.iter().any(|s| p.starts_with(s)) || cache_tagged(&p) {
                continue;
            }
            level.push_back(p);
        }
        out.push(dir);
    }
    (out, false)
}

/// Whether a folder inside a watched one would be watched too.
fn watchable(dir: &Path, skip: &[PathBuf]) -> bool {
    !dir.file_name().is_some_and(busy_name)
        && !skip.iter().any(|s| dir.starts_with(s))
        && !cache_tagged(dir)
}

/// Foil's own folders: never watched, whatever the list holds.
fn own_folders() -> Vec<PathBuf> {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| headless::home().join(".cache"));
    vec![
        crate::quarantine::Quarantine::default().dir().to_path_buf(),
        scan::state_dir(),
        crate::expected::config_dir(),
        cache,
    ]
}

// ------------------------------------------------------------ the scanner

/// Whether the watch can check files now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ready {
    /// No scanner, or no virus signatures yet: nothing can be checked, so
    /// nothing is tried and no failure is written down. The window's row
    /// for the scanner says what is missing.
    No,
    /// A scanner became usable a moment ago: what changes waits for it.
    Soon,
    Yes,
}

/// `able`: a scan can work now. `since`: when the watch first saw that
/// (0: at its own start, so there is nothing to wait for). `answers`: the
/// fast scanner is loaded, so there is nothing to wait for either.
pub fn readiness(able: bool, answers: bool, since: Option<u64>, now: u64) -> (Ready, Option<u64>) {
    if !able {
        return (Ready::No, None);
    }
    // Once it answered it stays usable: 0, as at the watch's own start.
    let since = if answers { 0 } else { since.unwrap_or(now) };
    let ready = if since == 0 || now >= since + SETTLE_SECS {
        Ready::Yes
    } else {
        Ready::Soon
    };
    (ready, Some(since))
}

// ------------------------------------------------------------- daily scan

/// Whether the watch should scan the folder list now. `last` is the last
/// scan of the list that finished, `tried` the last that was started
/// (by anyone, however it ended); `started` is when the watch began.
pub fn daily_due(
    last: Option<u64>,
    tried: Option<u64>,
    now: u64,
    started: u64,
    on_battery: bool,
) -> bool {
    if now < started + START_DELAY_SECS {
        return false;
    }
    let age = last.map(|t| now.saturating_sub(t));
    if age.is_some_and(|a| a < DAY_SECS) {
        return false;
    }
    // One that failed or was stopped is not tried again at once.
    if tried.is_some_and(|t| last.is_none_or(|l| t > l) && now < t + RETRY_SECS) {
        return false;
    }
    // On the battery only what cannot wait: the very first scan, and one
    // that is long overdue.
    !on_battery || age.is_none_or(|a| a >= BATTERY_LIMIT_SECS)
}

/// Running on the battery, as the kernel says it: a battery that is
/// discharging. A desktop has none.
pub fn on_battery(power: &Path) -> bool {
    let Ok(dir) = std::fs::read_dir(power) else {
        return false;
    };
    dir.flatten().any(|e| {
        let read = |f: &str| std::fs::read_to_string(e.path().join(f)).unwrap_or_default();
        read("type").trim() == "Battery" && read("status").trim() == "Discharging"
    })
}

// ------------------------------------------------------------------ ports

/// Ports open to the network now that were not at the last look, the ones
/// marked as expected left out. Nothing at the first look: what was open
/// before the watch started is the window's to show.
pub fn newly_open(
    before: Option<&BTreeSet<String>>,
    now: &BTreeSet<String>,
    expected: &BTreeSet<String>,
) -> Vec<String> {
    let Some(before) = before else {
        return Vec::new();
    };
    now.iter()
        .filter(|k| !before.contains(*k) && !expected.contains(*k))
        .cloned()
        .collect()
}

/// "tcp/5432/postgres" as its program and port.
fn port_of(key: &str) -> Option<(String, u16)> {
    let mut parts = key.splitn(3, '/');
    let (_proto, port, program) = (parts.next()?, parts.next()?, parts.next()?);
    Some((program.to_string(), port.parse().ok()?))
}

// ------------------------------------------------------------------ notes

/// What a click on a notification means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Click {
    /// Open Foil's window on a page (`ui`'s target links; empty: the
    /// overview).
    Show(String),
    /// Move this flagged file to quarantine.
    Quarantine(String),
}

fn name_of(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map_or(path.to_string(), |n| n.to_string_lossy().into_owned())
}

fn folder_of(path: &str, home: &Path) -> String {
    let dir = Path::new(path).parent().unwrap_or(Path::new("/"));
    match dir.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "your home folder".into(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => dir.display().to_string(),
    }
}

/// Threats a background check found: `moved` when Foil quarantined them
/// itself (the setting), `left` otherwise.
/// `runs`: a program started from one of the files it moved still runs.
pub fn threat_note(
    new: &[scan::Finding],
    moved: bool,
    runs: bool,
    home: &Path,
) -> Option<Note<Click>> {
    let first = new.first()?;
    if moved && runs {
        return Some(Note {
            title: format!("Threat still running: {}", name_of(&first.path)),
            body: "Foil moved what it found to quarantine, but a program that started from it still runs. Open Foil to stop it.".into(),
            urgency: Urgency::Critical,
            open: Click::Show("programs".into()),
            buttons: Vec::new(),
        });
    }
    let page = |path: &str| {
        Click::Show(format!(
            "folder:{}",
            Path::new(path).parent().unwrap_or(Path::new("/")).display()
        ))
    };
    Some(match new {
        [one] => Note {
            title: format!("Threat found: {}", name_of(&one.path)),
            body: if moved {
                format!(
                    "{}, in {}. Foil moved it to quarantine. You can put it back.",
                    one.signature,
                    folder_of(&one.path, home)
                )
            } else {
                format!(
                    "{}, in {}. It is still there: open Foil to decide.",
                    one.signature,
                    folder_of(&one.path, home)
                )
            },
            urgency: Urgency::Critical,
            open: if moved {
                Click::Show(String::new())
            } else {
                page(&one.path)
            },
            buttons: if moved {
                Vec::new()
            } else {
                vec![(
                    "Move to quarantine".to_string(),
                    Click::Quarantine(one.path.clone()),
                )]
            },
        },
        many => Note {
            title: format!("{} threats found", many.len()),
            body: if moved {
                format!(
                    "{} and {} more. Foil moved them to quarantine. You can put them back.",
                    name_of(&first.path),
                    many.len() - 1
                )
            } else {
                format!(
                    "{} and {} more. They are still there: open Foil to decide.",
                    name_of(&first.path),
                    many.len() - 1
                )
            },
            urgency: Urgency::Critical,
            open: if moved {
                Click::Show(String::new())
            } else {
                page(&first.path)
            },
            buttons: Vec::new(),
        },
    })
}

/// After **Move to quarantine** on a notification.
fn moved_note(name: &str, runs: bool) -> Note<Click> {
    Note {
        title: format!("{name} is in quarantine"),
        body: if runs {
            "But a program that started from it still runs. Open Foil to stop it."
        } else {
            "It cannot be started there. You can put it back or delete it for good from Foil."
        }
        .into(),
        urgency: if runs {
            Urgency::Critical
        } else {
            Urgency::Low
        },
        open: Click::Show(if runs { "programs" } else { "" }.into()),
        buttons: Vec::new(),
    }
}

/// How the check of a game went, when it found nothing: the good news,
/// with what was left out, or why it could not be checked.
pub fn game_note(game: &str, entry: &activity::Scan) -> Option<Note<Click>> {
    let open = Click::Show("activity".into());
    match entry.end {
        activity::End::Clean => {
            // Two lines of a notification; "What Foil did", which a click
            // opens, says which kind was left out.
            let left_out = entry.too_large + entry.unreadable;
            let body = if left_out == 0 {
                format!(
                    "Foil checked {} after Steam installed or updated it.",
                    scan::files(entry.files)
                )
            } else {
                format!(
                    "Foil checked {}. {} {} not scanned: too large or unreadable.",
                    scan::files(entry.files),
                    scan::files(left_out),
                    if left_out == 1 { "was" } else { "were" }
                )
            };
            Some(Note {
                title: format!("{game}: no threats"),
                body,
                urgency: Urgency::Low,
                open,
                buttons: Vec::new(),
            })
        }
        activity::End::Failed => Some(Note {
            title: format!("Could not check {game}"),
            body: entry
                .note
                .clone()
                .unwrap_or_else(|| "The scanner stopped with an error.".into()),
            urgency: Urgency::Normal,
            open,
            buttons: Vec::new(),
        }),
        // Threats have their own note; a stopped check is Foil shutting down.
        activity::End::Threats | activity::End::Stopped => None,
    }
}

pub fn port_note(key: &str) -> Option<Note<Click>> {
    let (program, port) = port_of(key)?;
    Some(Note {
        title: if program == "system" {
            format!("A system service opened port {port}")
        } else {
            format!("{program} opened port {port}")
        },
        body: "Other devices on your network can reach it now. Open Foil to see what it is.".into(),
        urgency: Urgency::Normal,
        open: Click::Show(format!("port:{key}")),
        buttons: Vec::new(),
    })
}

/// What is said in a notification's two lines, about.
const BODY_FITS: usize = 90;

/// Programs seen connected to the internet for the first time: one note
/// for one program, one for all of them when there are more. `place` is
/// where the first one's address is, when the city database knows.
pub fn first_note(
    fresh: &[(String, crate::outbound::Reach)],
    place: Option<&str>,
) -> Option<Note<Click>> {
    let (first, reach) = fresh.first()?;
    let (title, body) = match fresh {
        [_] => {
            let address = crate::geo::fmt_ip(reach.address);
            let said = |at: &str| format!("The first time Foil saw that. It reached {at}.");
            (
                if first == "system" {
                    "A system service connected to the internet".to_string()
                } else {
                    format!("{first} connected to the internet")
                },
                // The place says more than the address, when both fit.
                match place.map(|p| said(&format!("{address} in {p}"))) {
                    Some(both) if both.chars().count() <= BODY_FITS => both,
                    _ => said(&address),
                },
            )
        }
        [_, (second, _)] => (
            "2 programs connected to the internet".to_string(),
            format!("{first} and {second}: the first time Foil saw them do so."),
        ),
        [_, (second, _), rest @ ..] => (
            format!("{} programs connected to the internet", fresh.len()),
            format!(
                "{first}, {second} and {} more: the first time Foil saw them do so.",
                rest.len()
            ),
        ),
        [] => return None,
    };
    Some(Note {
        title,
        body,
        urgency: Urgency::Low,
        open: Click::Show("activity".into()),
        buttons: Vec::new(),
    })
}

// ---------------------------------------------------------------- running

/// Tell systemd the watch is alive: its service is started afresh when it
/// has not said so for `WATCHDOG_SECS`. Nothing when systemd did not start it.
fn ping_watchdog() {
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(to) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(socket) = UnixDatagram::unbound() else {
        return;
    };
    let _ = match to.as_encoded_bytes().strip_prefix(b"@") {
        // A name instead of a file, as systemd may give it.
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            SocketAddr::from_abstract_name(name)
                .and_then(|addr| socket.send_to_addr(b"WATCHDOG=1", &addr))
        }
        None => socket.send_to(b"WATCHDOG=1", Path::new(&to)),
    };
}

fn now_ms() -> u64 {
    glib::monotonic_time().max(0) as u64 / 1000
}

enum Job {
    Arrived(Vec<PathBuf>),
    Game(steam::Game),
    Daily,
}

struct Watcher {
    main: glib::MainLoop,
    home: PathBuf,
    started: u64,
    planner: RefCell<Planner>,
    /// The folders of the list, as watched.
    roots: RefCell<Vec<PathBuf>>,
    skip: Vec<PathBuf>,
    monitors: RefCell<HashMap<PathBuf, gio::FileMonitor>>,
    capped: Cell<bool>,
    /// Steam's `steamapps` folders, each with its monitor.
    libraries: RefCell<HashMap<PathBuf, gio::FileMonitor>>,
    /// Manifests that changed, with when (milliseconds).
    manifests: RefCell<BTreeMap<PathBuf, u64>>,
    known: RefCell<steam::Known>,
    /// Games and the daily scan, waiting for their turn.
    jobs: RefCell<VecDeque<Job>>,
    scanning: Cell<bool>,
    quitting: Cell<bool>,
    stop: Arc<AtomicBool>,
    /// Since when no check is started (`pause`); `None` when not paused.
    paused: Cell<Option<u64>>,
    /// The check under way was stopped for a pause: it is done again.
    interrupted: Cell<bool>,
    _pause: RefCell<Option<gio::FileMonitor>>,
    ticking: Cell<bool>,
    desk: RefCell<Option<Desk<Click>>>,
    /// The network as read this minute.
    network: RefCell<Option<crate::net::Snapshot>>,
    /// How many checks were started.
    checks: Cell<u64>,
    /// The ports open to the network at the last look.
    ports: RefCell<Option<BTreeSet<String>>>,
    /// The programs seen connected to the internet.
    outbound: RefCell<crate::outbound::Tracker>,
    history: RefCell<crate::history::History>,
    /// When a scan of the list was last started here (seconds).
    tried: Cell<Option<u64>>,
    /// Whether files can be checked, as of the last look, and since when a
    /// scanner is usable.
    ready: Cell<Ready>,
    able_since: Cell<Option<u64>>,
    minutes: Cell<u64>,
    /// Foil's own config changed: read it again after a moment.
    reread: Cell<bool>,
    _config: RefCell<Option<gio::FileMonitor>>,
}

/// `foil --watch`: watch until told to stop.
pub fn run() -> ExitCode {
    if !crate::settings::current().watch {
        crate::out!("The background watch is switched off in Foil's settings.");
        return ExitCode::SUCCESS;
    }
    // One watch at a time. A look at the lock by another Foil lasts a
    // moment: try again before believing there is another watch.
    let dir = scan::state_dir();
    let lock = std::fs::DirBuilder::new()
        .recursive(true)
        .create(&dir)
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(lock_path())
        });
    let lock = match lock {
        Ok(f) => f,
        Err(e) => {
            crate::err!("foil: could not start the background watch: {e}");
            return ExitCode::from(2);
        }
    };
    let mut held = false;
    for _ in 0..10 {
        if lock.try_lock().is_ok() {
            held = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    if !held {
        crate::out!("Foil's background watch is already running.");
        return ExitCode::SUCCESS;
    }

    // A file manager that came after Foil was installed gets its entry.
    for name in crate::integrate::keep_up() {
        crate::out!("Added \"Scan With Foil\" to {name}, which is new on this computer.");
        if crate::settings::current().notifications {
            crate::desk::tell(
                None,
                &format!("Scan With Foil is in {name} now"),
                &format!(
                    "{name} is new on this computer. Right-click a file or folder there to have Foil check it."
                ),
                Urgency::Low,
            );
        }
    }

    let main = glib::MainLoop::new(None, false);
    let w = Rc::new(Watcher {
        main: main.clone(),
        home: headless::home(),
        started: scan::now(),
        planner: RefCell::default(),
        roots: RefCell::default(),
        skip: own_folders(),
        monitors: RefCell::default(),
        capped: Cell::new(false),
        libraries: RefCell::default(),
        manifests: RefCell::default(),
        known: RefCell::default(),
        jobs: RefCell::default(),
        scanning: Cell::new(false),
        quitting: Cell::new(false),
        stop: Arc::new(AtomicBool::new(false)),
        paused: Cell::new(crate::pause::since()),
        interrupted: Cell::new(false),
        _pause: RefCell::new(None),
        ticking: Cell::new(false),
        desk: RefCell::new(None),
        network: RefCell::new(None),
        checks: Cell::new(0),
        ports: RefCell::new(None),
        outbound: RefCell::default(),
        history: RefCell::new(crate::history::History::open_default()),
        tried: Cell::new(None),
        ready: Cell::new(Ready::No),
        // Usable as the watch starts: nothing is being set up right now.
        able_since: Cell::new(scan::can_scan().then_some(0)),
        minutes: Cell::new(0),
        reread: Cell::new(false),
        _config: RefCell::new(None),
    });
    let weak = Rc::downgrade(&w);
    *w.desk.borrow_mut() = Desk::connect(move |click| {
        if let Some(w) = weak.upgrade() {
            w.clicked(click);
        }
    });
    w.watch_config();
    w.watch_pause();
    w.watch_folders();
    w.steam_start();
    w.write_info();
    let (folders, capped) = (w.monitors.borrow().len(), w.capped.get());
    activity::record(What::Watching { folders, capped });
    // Whatever an earlier watch was doing when it ended, this one is not.
    crate::beacon::forget_busy();
    w.minute();

    for signal in [2, 15] {
        let weak = Rc::downgrade(&w);
        glib::unix_signal_add_local(signal, move || {
            if let Some(w) = weak.upgrade() {
                w.quit();
            }
            glib::ControlFlow::Break
        });
    }
    let weak = Rc::downgrade(&w);
    glib::timeout_add_seconds_local(60, move || match weak.upgrade() {
        Some(w) => {
            w.minute();
            glib::ControlFlow::Continue
        }
        None => glib::ControlFlow::Break,
    });
    main.run();
    let _ = std::fs::remove_file(info_path());
    drop(w);
    let _ = lock.unlock();
    crate::beacon::refresh();
    ExitCode::SUCCESS
}

impl Watcher {
    /// Stop: at once, or as soon as the check under way has stopped and
    /// written down how far it got.
    fn quit(&self) {
        self.quitting.set(true);
        self.stop.store(true, Ordering::Relaxed);
        if !self.scanning.get() {
            self.main.quit();
        }
    }

    fn write_info(&self) {
        let info = Info {
            since: self.started,
            roots: self.roots.borrow().iter().filter(|r| r.is_dir()).count(),
            folders: self.monitors.borrow().len(),
            capped: self.capped.get(),
            libraries: self.libraries.borrow().len(),
            games: self
                .libraries
                .borrow()
                .keys()
                .map(|l| steam::games(l).len())
                .sum(),
            paused: None,
        };
        // Written only when it says something else: the window follows it.
        if let Ok(bytes) = serde_json::to_vec(&info)
            && std::fs::read(info_path()).ok().as_deref() != Some(&bytes[..])
        {
            let _ = crate::expected::write_private(&info_path(), &bytes);
        }
    }

    // ----------------------------------------------------------- config

    /// Follow Foil's own settings and folder list: a change in the window
    /// takes effect here within a second or two.
    fn watch_config(self: &Rc<Self>) {
        let dir = crate::expected::config_dir();
        let _ = std::fs::create_dir_all(&dir);
        let Ok(monitor) = gio::File::for_path(&dir)
            .monitor_directory(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE)
        else {
            return;
        };
        let weak = Rc::downgrade(self);
        monitor.connect_changed(move |_, file, _, _| {
            let Some(w) = weak.upgrade() else { return };
            let name = file.basename().unwrap_or_default();
            if (name.as_os_str() == "settings.json" || name.as_os_str() == "folders.json")
                && !w.reread.replace(true)
            {
                let weak = Rc::downgrade(&w);
                glib::timeout_add_local_once(Duration::from_millis(1500), move || {
                    if let Some(w) = weak.upgrade() {
                        w.reread.set(false);
                        w.config_changed();
                    }
                });
            }
        });
        self._config.replace(Some(monitor));
    }

    fn config_changed(self: &Rc<Self>) {
        crate::settings::reload();
        if !crate::settings::current().watch {
            self.quit();
            return;
        }
        let (listed, _) = headless::listed();
        if listed != *self.roots.borrow() {
            self.watch_folders();
            self.write_info();
        }
    }

    // ------------------------------------------------------------ pause

    /// Follow the pause: it takes hold, and ends, at once.
    fn watch_pause(self: &Rc<Self>) {
        let Ok(monitor) = gio::File::for_path(crate::pause::path())
            .monitor_file(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE)
        else {
            // The next minute sees it.
            return;
        };
        let weak = Rc::downgrade(self);
        monitor.connect_changed(move |_, _, _, _| {
            if let Some(w) = weak.upgrade() {
                w.look_at_pause();
            }
        });
        self._pause.replace(Some(monitor));
    }

    /// A pause that began stops the check under way, which is done again
    /// afterwards; one that ended lets everything that waits have its turn.
    fn look_at_pause(self: &Rc<Self>) {
        let paused = crate::pause::since();
        let was = self.paused.replace(paused);
        if was.is_some() == paused.is_some() {
            return;
        }
        if let Some(since) = was {
            // What came in is kept in memory. Paused by an earlier watch
            // (before a restart), this one does not know all of it: the
            // list is scanned, which skips what is known and unchanged.
            if since < self.started {
                self.jobs.borrow_mut().push_back(Job::Daily);
            }
            self.arm();
        } else if self.scanning.get() && !self.quitting.get() {
            self.interrupted.set(true);
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    /// A check that was stopped for a pause waits for its turn again.
    fn put_back(&self, job: Job) {
        match job {
            Job::Arrived(paths) => {
                let now = now_ms();
                let mut planner = self.planner.borrow_mut();
                for p in paths {
                    planner.touch(p, now);
                }
                planner.bound(&self.roots.borrow());
            }
            job => self.jobs.borrow_mut().push_front(job),
        }
    }

    // ---------------------------------------------------------- folders

    /// Watch the folders of the list as it is now.
    fn watch_folders(self: &Rc<Self>) {
        let (roots, _) = headless::listed();
        let (dirs, capped) = folders_to_watch(&roots, &self.skip, MAX_DIRS);
        self.capped.set(capped);
        let wanted: BTreeSet<&PathBuf> = dirs.iter().collect();
        self.monitors.borrow_mut().retain(|p, _| wanted.contains(p));
        for d in &dirs {
            self.watch_dir(d);
        }
        self.roots.replace(roots);
    }

    fn watch_dir(self: &Rc<Self>, dir: &Path) -> bool {
        if self.monitors.borrow().contains_key(dir) {
            return true;
        }
        if self.monitors.borrow().len() >= MAX_DIRS {
            self.capped.set(true);
            return false;
        }
        let Ok(monitor) = gio::File::for_path(dir)
            .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        else {
            return false;
        };
        let weak = Rc::downgrade(self);
        monitor.connect_changed(move |_, file, other, event| {
            if let Some(w) = weak.upgrade() {
                w.changed(file, other, event);
            }
        });
        self.monitors
            .borrow_mut()
            .insert(dir.to_path_buf(), monitor);
        true
    }

    /// A folder appeared in a watched one: watch it and what is in it.
    fn watch_tree(self: &Rc<Self>, dir: &Path) {
        if !watchable(dir, &self.skip) {
            return;
        }
        let room = MAX_DIRS.saturating_sub(self.monitors.borrow().len());
        let (dirs, capped) = folders_to_watch(&[dir.to_path_buf()], &self.skip, room);
        if capped {
            self.capped.set(true);
        }
        for d in &dirs {
            self.watch_dir(d);
        }
    }

    fn unwatch_tree(&self, dir: &Path) {
        self.monitors
            .borrow_mut()
            .retain(|p, _| !p.starts_with(dir));
    }

    /// Something in a watched folder changed.
    fn changed(
        self: &Rc<Self>,
        file: &gio::File,
        other: Option<&gio::File>,
        event: gio::FileMonitorEvent,
    ) {
        use gio::FileMonitorEvent as E;
        let Some(path) = file.path() else { return };
        // `whole`: the path itself is new here (created, moved in or
        // renamed), so a folder is taken with everything in it.
        let arrived = |p: PathBuf, whole: bool| {
            // Links are never followed; pipes and sockets hold nothing.
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                return;
            };
            if meta.is_dir() {
                if !whole || !watchable(&p, &self.skip) {
                    return;
                }
                self.watch_tree(&p);
            } else if !meta.is_file() {
                return;
            }
            let mut planner = self.planner.borrow_mut();
            planner.touch(p, now_ms());
            planner.bound(&self.roots.borrow());
            drop(planner);
            self.arm();
        };
        match event {
            E::Created | E::MovedIn => arrived(path, true),
            E::Changed | E::ChangesDoneHint => arrived(path, false),
            E::Renamed => {
                self.planner.borrow_mut().forget(&path);
                self.unwatch_tree(&path);
                if let Some(to) = other.and_then(|o| o.path()) {
                    arrived(to, true);
                }
            }
            E::Deleted | E::MovedOut => {
                self.planner.borrow_mut().forget(&path);
                self.unwatch_tree(&path);
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------ steam

    fn steam_start(self: &Rc<Self>) {
        self.steam_libraries();
        let games: Vec<steam::Game> = self
            .libraries
            .borrow()
            .keys()
            .flat_map(|l| steam::games(l))
            .collect();
        if self.libraries.borrow().is_empty() {
            // No Steam here (yet): whatever it brings later is new.
            if let Some(k) = steam::Known::load(&steam::known_path()) {
                self.known.replace(k);
            }
            return;
        }
        let (known, check) = steam::at_start(
            steam::Known::load(&steam::known_path()),
            &games,
            scan::now(),
        );
        let _ = known.save(&steam::known_path());
        self.known.replace(known);
        for g in check {
            self.jobs.borrow_mut().push_back(Job::Game(g));
        }
        self.arm();
    }

    /// Follow every Steam library there is now.
    fn steam_libraries(self: &Rc<Self>) {
        let now = steam::libraries(&self.home);
        self.libraries.borrow_mut().retain(|p, _| now.contains(p));
        for lib in now {
            if self.libraries.borrow().contains_key(&lib) {
                continue;
            }
            let Ok(monitor) = gio::File::for_path(&lib)
                .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
            else {
                continue;
            };
            let weak = Rc::downgrade(self);
            monitor.connect_changed(move |_, file, other, event| {
                if let Some(w) = weak.upgrade() {
                    w.steam_changed(file, other, event);
                }
            });
            // A library that appears while the watch runs: the games
            // already in it are taken as they are, new ones are checked.
            if self.minutes.get() > 0 {
                let mut known = self.known.borrow_mut();
                for g in steam::games(&lib).iter().filter(|g| g.ready) {
                    if !known.builds.contains_key(&g.id) {
                        known.note(g);
                    }
                }
                let _ = known.save(&steam::known_path());
            }
            self.libraries.borrow_mut().insert(lib, monitor);
        }
    }

    fn steam_changed(
        self: &Rc<Self>,
        file: &gio::File,
        other: Option<&gio::File>,
        event: gio::FileMonitorEvent,
    ) {
        use gio::FileMonitorEvent as E;
        let named = |f: &gio::File| -> Option<(PathBuf, String)> {
            let p = f.path()?;
            let n = p.file_name()?.to_str()?.to_string();
            Some((p, n))
        };
        let landed = match event {
            E::Created | E::MovedIn | E::Changed | E::ChangesDoneHint => named(file),
            E::Renamed => other.and_then(named),
            E::Deleted | E::MovedOut => {
                // Uninstalled: installed again later, it is checked again.
                if let Some((_, n)) = named(file)
                    && steam::is_manifest(&n)
                    && let Some(id) = n
                        .strip_prefix("appmanifest_")
                        .and_then(|r| r.strip_suffix(".acf"))
                    && self.known.borrow_mut().builds.remove(id).is_some()
                {
                    let _ = self.known.borrow().save(&steam::known_path());
                }
                None
            }
            _ => None,
        };
        let Some((path, name)) = landed else { return };
        if name == "libraryfolders.vdf" {
            self.steam_libraries();
            self.write_info();
        } else if steam::is_manifest(&name) {
            self.manifests.borrow_mut().insert(path, now_ms());
            self.arm();
        }
    }

    /// Manifests Steam has stopped rewriting: a game it is done with, under
    /// a build Foil has not checked, waits for its check.
    fn settle_manifests(&self, now: u64) {
        let settled: Vec<PathBuf> = self
            .manifests
            .borrow()
            .iter()
            .filter(|(_, t)| now >= **t + MANIFEST_QUIET_MS)
            .map(|(p, _)| p.clone())
            .collect();
        if !settled.is_empty() {
            // A game came or changed: what the watch covers says so.
            self.write_info();
        }
        for p in settled {
            self.manifests.borrow_mut().remove(&p);
            let Some(game) = steam::manifest(&p) else {
                continue;
            };
            let queued = self
                .jobs
                .borrow()
                .iter()
                .any(|j| matches!(j, Job::Game(g) if g.id == game.id));
            if self.known.borrow().due(&game) && !queued {
                self.jobs.borrow_mut().push_back(Job::Game(game));
            }
        }
    }

    // ---------------------------------------------------------- checking

    /// Look every half second while something waits; not at all otherwise.
    fn arm(self: &Rc<Self>) {
        if self.ticking.replace(true) {
            return;
        }
        let weak = Rc::downgrade(self);
        glib::timeout_add_local(Duration::from_millis(500), move || {
            let Some(w) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            w.pump();
            let idle = w.planner.borrow().is_empty()
                && w.manifests.borrow().is_empty()
                && w.jobs.borrow().is_empty();
            // While a check runs, its end looks again, and so does the end
            // of a pause; without a scanner
            // the next minute does.
            if idle || w.scanning.get() || w.paused.get().is_some() || w.ready.get() != Ready::Yes {
                w.ticking.set(false);
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        });
    }

    /// Start the next check, when one is due and none runs.
    fn pump(self: &Rc<Self>) {
        if self.scanning.get() || self.quitting.get() || self.paused.get().is_some() {
            return;
        }
        let now = now_ms();
        self.settle_manifests(now);
        // A file came in: a scanner set up since the last minute counts.
        if self.ready.get() != Ready::Yes {
            self.look_for_scanner();
        }
        match self.ready.get() {
            Ready::Yes => {}
            // What changed and the games that wait are kept for it.
            Ready::Soon => return,
            Ready::No => {
                // Games wait for a scanner; files are covered by the first
                // scan of the folders once there is one.
                self.planner.borrow_mut().clear();
                return;
            }
        }
        // New files first: they are what the person just brought in.
        let arrived = self.planner.borrow_mut().due(now, &self.roots.borrow());
        let job = if !arrived.is_empty() {
            Some(Job::Arrived(arrived))
        } else if now >= self.planner.borrow().not_before {
            self.jobs.borrow_mut().pop_front()
        } else {
            None
        };
        if let Some(job) = job {
            self.start(job);
        }
    }

    fn start(self: &Rc<Self>, job: Job) {
        let mut list_lock = None;
        let request = match &job {
            Job::Arrived(paths) => {
                let there: Vec<PathBuf> = paths
                    .iter()
                    .filter(|p| {
                        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() || m.is_dir())
                    })
                    .cloned()
                    .collect();
                if there.is_empty() {
                    return;
                }
                headless::Request {
                    targets: there,
                    full: false,
                    scope: Scope::Chosen,
                    why: Why::Arrived,
                    name: None,
                }
            }
            Job::Game(g) => {
                if !std::fs::symlink_metadata(&g.dir).is_ok_and(|m| m.is_dir()) {
                    // Nothing of it on disk (a tool without files): done.
                    self.known.borrow_mut().note(g);
                    let _ = self.known.borrow().save(&steam::known_path());
                    return;
                }
                headless::Request {
                    targets: vec![g.dir.clone()],
                    full: false,
                    scope: Scope::Chosen,
                    why: Why::Game,
                    name: Some(g.name.clone()),
                }
            }
            Job::Daily => {
                // Another Foil is scanning the list: its result will do.
                let Some(lock) = headless::list_lock() else {
                    return;
                };
                list_lock = Some(lock);
                self.tried.set(Some(scan::now()));
                headless::Request {
                    targets: headless::listed().0,
                    full: false,
                    scope: Scope::List,
                    why: Why::Daily,
                    name: None,
                }
            }
        };
        // What was known before, to tell what this check finds anew.
        let before: BTreeSet<String> = scan::load_report()
            .map(|r| {
                r.findings
                    .into_iter()
                    .filter(|f| !f.quarantined)
                    .map(|f| f.path)
                    .collect()
            })
            .unwrap_or_default();
        self.scanning.set(true);
        let doing = match &job {
            Job::Arrived(_) => "Checking new files".to_string(),
            Job::Game(g) => format!("Checking {}", g.name),
            Job::Daily => "Scanning your folders".to_string(),
        };
        // Most checks are one small file and over at once: only one that
        // takes a while is worth telling the bar about.
        let check = self.checks.get() + 1;
        self.checks.set(check);
        let weak = Rc::downgrade(self);
        glib::timeout_add_local_once(TELL_AFTER, move || {
            if let Some(w) = weak.upgrade()
                && w.scanning.get()
                && w.checks.get() == check
            {
                crate::beacon::refresh_busy(Some(doing), w.network.borrow().as_ref());
            }
        });
        let stop = self.stop.clone();
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let done = gio::spawn_blocking(move || {
                let done = headless::scan(request, &|_| {}, &stop);
                drop(list_lock);
                done
            })
            .await;
            let Some(w) = weak.upgrade() else { return };
            w.scanning.set(false);
            if let Ok(done) = done {
                w.finished(&job, done, before);
            }
            if w.interrupted.replace(false) && !w.quitting.get() {
                w.stop.store(false, Ordering::Relaxed);
                w.put_back(job);
            }
            crate::beacon::refresh_busy(None, w.network.borrow().as_ref());
            crate::memory::give_back();
            if w.quitting.get() {
                w.main.quit();
            } else {
                w.arm();
            }
        });
    }

    fn finished(&self, job: &Job, done: headless::Done, before: BTreeSet<String>) {
        self.planner.borrow_mut().finished(
            now_ms(),
            done.report.duration_ms,
            done.report.warnings.large_ms,
        );
        if headless::nothing_left(&done.report) && !matches!(job, Job::Daily) {
            return;
        }
        let settings = crate::settings::current();
        let new: Vec<scan::Finding> = done
            .report
            .findings
            .iter()
            .filter(|f| !f.quarantined && !before.contains(&f.path))
            .cloned()
            .collect();
        let mut moved = false;
        let mut runs = false;
        if settings.quarantine_new && !new.is_empty() {
            moved = true;
            for f in &new {
                match scan::quarantine_finding(&f.path) {
                    Ok(e) => {
                        activity::record(What::Quarantined {
                            path: f.path.clone(),
                            signature: f.signature.clone(),
                            by_watch: true,
                        });
                        let q = crate::quarantine::Quarantine::default();
                        runs |= crate::protect::still_runs(&q, &e.id);
                    }
                    Err(_) => moved = false,
                }
            }
        }
        if let Job::Game(g) = job
            && !done.stopped
            && done.report.outcome != scan::Outcome::Failed
        {
            self.known.borrow_mut().note(g);
            let _ = self.known.borrow().save(&steam::known_path());
        }
        if !settings.notifications {
            return;
        }
        let note = threat_note(&new, moved, runs, &self.home).or_else(|| match job {
            // Stopped for a pause: it is done again, and told then.
            Job::Game(g) if !done.stopped => game_note(&g.name, &done.entry),
            _ => None,
        });
        if let (Some(note), Some(desk)) = (note, self.desk.borrow().as_ref()) {
            desk.send(&note);
        }
    }

    /// A notification or one of its buttons was clicked.
    fn clicked(&self, click: Click) {
        match click {
            Click::Show(page) => {
                crate::desk::open_window(&page);
            }
            Click::Quarantine(path) => {
                let name = name_of(&path);
                let note = match scan::quarantine_finding(&path) {
                    Ok(e) => {
                        activity::record(What::Quarantined {
                            path: path.clone(),
                            signature: e.signature,
                            by_watch: false,
                        });
                        let q = crate::quarantine::Quarantine::default();
                        moved_note(&name, crate::protect::still_runs(&q, &e.id))
                    }
                    Err(e) => Note {
                        title: format!("Could not quarantine {name}"),
                        body: format!("{e}. Open Foil to see what it says about the file."),
                        urgency: Urgency::Normal,
                        open: Click::Show(String::new()),
                        buttons: Vec::new(),
                    },
                };
                if let Some(desk) = self.desk.borrow().as_ref() {
                    desk.send(&note);
                }
                crate::beacon::refresh();
            }
        }
    }

    // ------------------------------------------------------- the minute

    /// Look again whether files can be checked.
    fn look_for_scanner(&self) {
        let able = scan::can_scan();
        let waits = able && self.ready.get() != Ready::Yes;
        let (ready, since) = readiness(
            able,
            waits && scan::daemon_answers(),
            self.able_since.get(),
            scan::now(),
        );
        self.ready.set(ready);
        self.able_since.set(since);
    }

    /// Programs connected to the internet that Foil never saw connect:
    /// each into the record, and told when that is wanted.
    fn first_connections(&self, snap: &crate::net::Snapshot, settings: &crate::settings::Settings) {
        let fresh = self.outbound.borrow_mut().look(
            &crate::outbound::path(),
            settings.keep_history,
            &crate::outbound::connected(snap),
        );
        if fresh.is_empty() {
            return;
        }
        // The city database is opened only now, and only when it is there.
        let db = crate::geo::GeoDb::at(crate::geo::db_path());
        let place = |reach: &crate::outbound::Reach| {
            use crate::geo::Locate;
            db.locate(reach.address).map(|l| l.label)
        };
        for (program, reach) in &fresh {
            activity::record(What::Connected {
                program: program.clone(),
                address: crate::geo::fmt_ip(reach.address),
                port: reach.port,
                place: place(reach),
                others: reach.others,
            });
        }
        if settings.notifications
            && settings.first_connections
            && let (Some(note), Some(desk)) = (
                first_note(&fresh, place(&fresh[0].1).as_deref()),
                self.desk.borrow().as_ref(),
            )
        {
            desk.send(&note);
        }
    }

    /// Once a minute: the network on record, new ports and first
    /// connections told, the daily scan when it is time, and Steam
    /// libraries that appeared.
    fn minute(self: &Rc<Self>) {
        ping_watchdog();
        self.look_at_pause();
        self.look_for_scanner();
        let settings = crate::settings::current();
        let minute = self.minutes.get();
        self.minutes.set(minute + 1);
        let now = scan::now();
        let snap = crate::net::snapshot();
        let keys: BTreeSet<String> = crate::live::unique_exposed(&snap)
            .iter()
            .map(crate::expected::key)
            .collect();
        if settings.keep_history {
            let places = crate::geo::places(&snap, None);
            let connections: usize = places.iter().map(|p| p.connections).sum();
            let by: Vec<(String, u32)> = crate::model::program_totals(&places, &[])
                .into_iter()
                .map(|p| (p.name, p.connections.min(u32::MAX as usize) as u32))
                .collect();
            let mut h = self.history.borrow_mut();
            // What the window recorded meanwhile, so nothing is said twice.
            h.refresh();
            let _ = h.record_connections(now, connections, &by);
            let _ = h.record_ports(now, &keys.iter().cloned().collect::<Vec<_>>());
            if let Some(age) = scan::signature_age() {
                let _ = h.record_signatures(now, now.saturating_sub(age.as_secs()));
            }
        }
        let fresh = newly_open(
            self.ports.borrow().as_ref(),
            &keys,
            &crate::expected::load(),
        );
        self.ports.replace(Some(keys));
        for key in fresh {
            if let Some((program, port)) = port_of(&key) {
                activity::record(What::Port { program, port });
            }
            if settings.notifications
                && let (Some(note), Some(desk)) = (port_note(&key), self.desk.borrow().as_ref())
            {
                desk.send(&note);
            }
        }
        self.first_connections(&snap, &settings);
        if minute % 10 == 9 {
            // Libraries that appeared, and games that went.
            self.steam_libraries();
            self.write_info();
        }
        let report = scan::load_report();
        let last = report
            .as_ref()
            .filter(|r| r.of_the_list() && r.outcome != scan::Outcome::Failed)
            .map(|r| r.time);
        let tried = activity::recent(&activity::path(), 60)
            .into_iter()
            .find_map(|e| match e.what {
                What::Scan(s) if s.list => Some(e.t),
                _ => None,
            })
            .into_iter()
            .chain(self.tried.get())
            .chain(report.as_ref().filter(|r| r.of_the_list()).map(|r| r.time))
            .max();
        let queued = self.jobs.borrow().iter().any(|j| matches!(j, Job::Daily));
        if !queued
            && self.paused.get().is_none()
            && !self.scanning.get()
            && self.ready.get() == Ready::Yes
            && daily_due(
                last,
                tried,
                now,
                self.started,
                on_battery(Path::new("/sys/class/power_supply")),
            )
        {
            self.jobs.borrow_mut().push_back(Job::Daily);
        }
        self.arm();
        crate::beacon::refresh_with(&snap);
        self.network.replace(Some(snap));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn a_file_is_checked_once_it_has_come_to_rest() {
        let roots = [p("/home/u/Downloads")];
        let mut plan = Planner::default();
        plan.touch(p("/home/u/Downloads/setup.exe"), 1000);
        // Still being written a second later: not yet.
        assert_eq!(plan.due(2000, &roots), Vec::<PathBuf>::new());
        plan.touch(p("/home/u/Downloads/setup.exe"), 2000);
        assert_eq!(plan.due(3000, &roots), Vec::<PathBuf>::new());
        assert_eq!(
            plan.due(2000 + QUIET_MS, &roots),
            vec![p("/home/u/Downloads/setup.exe")]
        );
        // Checked: not again until it changes again.
        assert!(plan.is_empty());
        assert_eq!(plan.due(60_000, &roots), Vec::<PathBuf>::new());
    }

    #[test]
    fn a_file_that_went_away_is_not_checked() {
        let roots = [p("/d")];
        let mut plan = Planner::default();
        plan.touch(p("/d/a.crdownload"), 0);
        plan.touch(p("/d/sub/b"), 0);
        plan.touch(p("/d/subway"), 0);
        plan.forget(Path::new("/d/a.crdownload"));
        // A folder that went takes its files along, not its neighbours.
        plan.forget(Path::new("/d/sub"));
        assert_eq!(plan.due(QUIET_MS, &roots), vec![p("/d/subway")]);
    }

    #[test]
    fn a_new_folder_covers_the_files_in_it() {
        let roots = [p("/d")];
        let mut plan = Planner::default();
        plan.touch(p("/d/game"), 0);
        plan.touch(p("/d/game/bin/run.exe"), 0);
        plan.touch(p("/d/game.zip"), 0);
        plan.touch(p("/d/other.txt"), 0);
        assert_eq!(
            plan.due(QUIET_MS, &roots),
            vec![p("/d/game"), p("/d/game.zip"), p("/d/other.txt")]
        );
    }

    #[test]
    fn many_files_at_once_are_checked_as_their_folders() {
        let roots = [p("/home/u/Documents"), p("/home/u/Documents/work")];
        let mut plan = Planner::default();
        for i in 0..MANY {
            plan.touch(p(&format!("/home/u/Documents/photos/2026/{i}.jpg")), 0);
        }
        plan.touch(p("/home/u/Documents/letter.odt"), 0);
        // The longest root that holds a path decides what "inside it" is.
        plan.touch(p("/home/u/Documents/work/a/b/c.txt"), 0);
        plan.touch(p("/elsewhere/x"), 0);
        assert_eq!(
            plan.due(QUIET_MS, &roots),
            vec![
                p("/elsewhere/x"),
                p("/home/u/Documents/letter.odt"),
                p("/home/u/Documents/photos"),
                p("/home/u/Documents/work/a"),
            ]
        );
        assert!(plan.is_empty());
    }

    #[test]
    fn a_long_pause_over_a_busy_folder_keeps_little_and_loses_nothing() {
        let roots = [p("/home/u/Documents"), p("/home/u/Downloads")];
        let mut plan = Planner::default();
        let mut most = 0;
        let mut touch = |path: String, now: u64, plan: &mut Planner| {
            plan.touch(p(&path), now);
            plan.bound(&roots);
            most = most.max(plan.pending.len());
        };
        touch("/home/u/Downloads/setup.exe".into(), 0, &mut plan);
        // A build that writes new files for as long as the pause lasts.
        for i in 0..50_000 {
            let f = format!("/home/u/Documents/work/target/{i}.o");
            touch(f, i, &mut plan);
        }
        // Few enough places: the rest is still known by name.
        assert!(plan.pending.contains_key(&p("/home/u/Downloads/setup.exe")));
        // Files straight in a root, as many: the root itself.
        for i in 0..50_000 {
            touch(format!("/home/u/Downloads/{i}.part"), 50_000, &mut plan);
        }
        assert!(most <= KEPT, "{most} paths were kept");
        let due = plan.due(50_000 + QUIET_MS, &roots);
        for changed in [
            "/home/u/Downloads/setup.exe",
            "/home/u/Downloads/49999.part",
            "/home/u/Documents/work/target/7.o",
            "/home/u/Documents/work/target/49999.o",
        ] {
            assert!(
                due.iter().any(|d| p(changed).starts_with(d)),
                "{changed} is not covered by {due:?}"
            );
        }
        assert!(plan.is_empty());
    }

    #[test]
    fn the_watch_scans_at_most_a_fifth_of_the_time() {
        let roots = [p("/d")];
        let mut plan = Planner::default();
        // A check that took 30 s: the next starts no sooner than 2 min on.
        plan.finished(100_000, 30_000, 0);
        plan.touch(p("/d/a"), 100_000);
        assert_eq!(plan.due(200_000, &roots), Vec::<PathBuf>::new());
        assert!(!plan.is_empty(), "it waits; it is not dropped");
        assert_eq!(plan.due(220_000, &roots), vec![p("/d/a")]);
        // A quick check costs no wait worth the name.
        plan.finished(300_000, 40, 0);
        plan.touch(p("/d/b"), 300_000);
        assert_eq!(plan.due(300_000 + QUIET_MS, &roots), vec![p("/d/b")]);
        // However long a check took, the pause ends within ten minutes.
        plan.finished(0, 3_600_000, 0);
        plan.touch(p("/d/c"), 0);
        assert_eq!(plan.due(MAX_COOL_MS, &roots), vec![p("/d/c")]);
    }

    #[test]
    fn a_large_file_holds_up_only_large_files() {
        let tmp = tempfile::tempdir().unwrap();
        let roots = [tmp.path().to_path_buf()];
        let (big, small) = (tmp.path().join("big.iso"), tmp.path().join("setup.exe"));
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(scan::LARGE + 1).unwrap();
        std::fs::write(&small, "x").unwrap();
        let mut plan = Planner::default();
        plan.finished(100_000, 90_100, 90_000);
        plan.touch(big.clone(), 100_000);
        plan.touch(small.clone(), 100_000);
        assert_eq!(plan.due(102_000, &roots), vec![small]);
        assert!(!plan.is_empty(), "the large one waits");
        assert_eq!(plan.due(460_000, &roots), vec![big]);
    }

    #[test]
    fn watches_folders_from_the_top_down_and_leaves_caches_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Projects");
        for d in [
            "app/src/deep/deeper",
            "app/.git/objects",
            "app/node_modules/left-pad",
            "app/target/debug",
            "notes",
            "quarantine/held",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(
            root.join("app/target/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n# cargo\n",
        )
        .unwrap();
        // A file of that name that is not the tag marks nothing.
        std::fs::write(root.join("notes/CACHEDIR.TAG"), "my notes").unwrap();
        std::fs::write(root.join("app/readme"), "x").unwrap();
        // A link to a folder is never followed.
        std::os::unix::fs::symlink(tmp.path(), root.join("link")).unwrap();
        let skip = [root.join("quarantine")];
        let rel = |dirs: &[PathBuf]| -> Vec<String> {
            dirs.iter()
                .map(|d| d.strip_prefix(&root).unwrap().display().to_string())
                .collect()
        };
        let (all, capped) = folders_to_watch(std::slice::from_ref(&root), &skip, 100);
        assert!(!capped);
        let mut names = rel(&all);
        assert_eq!(names[0], "", "the listed folder itself first");
        names.sort();
        assert_eq!(
            names,
            [
                "",
                "app",
                "app/src",
                "app/src/deep",
                "app/src/deep/deeper",
                "notes"
            ]
        );
        // With room for three: the three nearest the top.
        let (some, capped) = folders_to_watch(std::slice::from_ref(&root), &skip, 3);
        assert!(capped);
        let mut names = rel(&some);
        names.sort();
        assert_eq!(names, ["", "app", "notes"]);
        // A folder that is gone, or Foil's own, is not watched.
        assert_eq!(
            folders_to_watch(&[root.join("nope"), root.join("quarantine")], &skip, 9),
            (vec![], false)
        );
        assert!(!watchable(&root.join("app/target"), &skip));
        assert!(!watchable(&root.join("app/.git"), &skip));
        assert!(!watchable(&root.join("quarantine/held"), &skip));
        assert!(watchable(&root.join("notes"), &skip));
    }

    #[test]
    fn the_list_is_scanned_once_a_day_and_not_right_after_login() {
        let start = 1_000_000;
        let now = start + 3600;
        let due = |last, tried, now, battery| daily_due(last, tried, now, start, battery);
        // Never scanned: yes, but not in the first minutes of a session.
        assert!(due(None, None, now, false));
        assert!(!due(None, None, start + 60, false));
        // Scanned today: no. Yesterday: yes.
        assert!(!due(Some(now - 3600), None, now, false));
        assert!(due(Some(now - DAY_SECS), None, now, false));
        // On the battery it waits for the charger, but not for a week, and
        // not with the very first scan: a laptop may never see a charger
        // while it is awake.
        assert!(!due(Some(now - 2 * DAY_SECS), None, now, true));
        assert!(due(Some(now - 6 * DAY_SECS), None, now, true));
        assert!(due(None, None, now, true));
        // A scan someone stopped an hour ago is not started again at once;
        // the same try from before the last finished scan does not count.
        assert!(!due(Some(now - 2 * DAY_SECS), Some(now - 3600), now, false));
        assert!(due(
            Some(now - 2 * DAY_SECS),
            Some(now - RETRY_SECS),
            now,
            false
        ));
        assert!(due(
            Some(now - DAY_SECS),
            Some(now - DAY_SECS - 60),
            now,
            false
        ));
        assert!(!due(None, Some(now - 60), now, false));
    }

    #[test]
    fn without_a_scanner_nothing_is_tried_and_a_new_one_gets_time_to_start() {
        // Usable when the watch starts: checks begin at once.
        assert_eq!(readiness(true, false, Some(0), 50), (Ready::Yes, Some(0)));
        // No scanner (or no signatures yet): nothing to try.
        assert_eq!(readiness(false, false, None, 50), (Ready::No, None));
        assert_eq!(readiness(false, false, Some(0), 50), (Ready::No, None));
        // It appears while the watch runs (Foil is setting it up): wait
        // until its fast scanner has had time to load.
        assert_eq!(
            readiness(true, false, None, 1000),
            (Ready::Soon, Some(1000))
        );
        assert_eq!(
            readiness(true, false, Some(1000), 1000 + SETTLE_SECS - 1),
            (Ready::Soon, Some(1000))
        );
        assert_eq!(
            readiness(true, false, Some(1000), 1000 + SETTLE_SECS),
            (Ready::Yes, Some(1000))
        );
        // It answers already: a file that arrives now is checked now, and
        // the next look does not take that back.
        assert_eq!(readiness(true, true, None, 1000), (Ready::Yes, Some(0)));
        // What changed meanwhile is kept or dropped as said above.
        let mut planner = Planner::default();
        planner.touch(p("/home/u/Downloads/a"), 0);
        planner.clear();
        assert!(planner.is_empty());
    }

    #[test]
    fn a_battery_that_is_discharging_means_on_battery() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!on_battery(tmp.path()), "a desktop has none");
        let supply = |name: &str, kind: &str, status: &str| {
            let d = tmp.path().join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("type"), format!("{kind}\n")).unwrap();
            std::fs::write(d.join("status"), format!("{status}\n")).unwrap();
        };
        supply("AC", "Mains", "");
        supply("BAT0", "Battery", "Charging");
        assert!(!on_battery(tmp.path()));
        supply("BAT0", "Battery", "Discharging");
        assert!(on_battery(tmp.path()));
    }

    #[test]
    fn a_port_is_new_when_it_was_closed_at_the_last_look_and_is_not_expected() {
        let set =
            |keys: &[&str]| -> BTreeSet<String> { keys.iter().map(|k| k.to_string()).collect() };
        let now = set(&["tcp/22/sshd", "tcp/5432/postgres", "udp/5353/avahi-daemon"]);
        // The first look tells nothing: these were open before the watch.
        assert_eq!(newly_open(None, &now, &set(&[])), Vec::<String>::new());
        assert_eq!(
            newly_open(
                Some(&set(&["tcp/22/sshd"])),
                &now,
                &set(&["udp/5353/avahi-daemon"])
            ),
            vec!["tcp/5432/postgres".to_string()]
        );
        assert_eq!(
            newly_open(Some(&now), &now, &set(&[])),
            Vec::<String>::new()
        );
        assert_eq!(
            port_of("tcp/5432/postgres"),
            Some(("postgres".to_string(), 5432))
        );
        assert_eq!(port_of("tcp/x/postgres"), None);
        let note = port_note("tcp/8080/system").unwrap();
        assert_eq!(note.title, "A system service opened port 8080");
        assert_eq!(note.open, Click::Show("port:tcp/8080/system".into()));
    }

    #[test]
    fn a_first_connection_is_told_in_two_lines_at_low_urgency() {
        let reach = |address: &str| crate::outbound::Reach {
            address: address.parse().unwrap(),
            port: 443,
            others: 0,
        };
        let one = |name: &str, address: &str| vec![(name.to_string(), reach(address))];
        assert_eq!(first_note(&[], None), None);
        let n = first_note(&one("curl", "8.8.8.8"), Some("Mountain View, US")).unwrap();
        assert_eq!(n.title, "curl connected to the internet");
        assert_eq!(
            n.body,
            "The first time Foil saw that. It reached 8.8.8.8 in Mountain View, US."
        );
        assert_eq!(n.urgency, Urgency::Low);
        assert_eq!(n.open, Click::Show("activity".into()));
        assert!(n.buttons.is_empty());
        // Without the city database: the address.
        let n = first_note(&one("system", "8.8.8.8"), None).unwrap();
        assert_eq!(n.title, "A system service connected to the internet");
        assert_eq!(n.body, "The first time Foil saw that. It reached 8.8.8.8.");
        // The longest address there is, with a place: the address alone
        // still fits two lines.
        let long = "2001:4860:4860:1234:5678:9abc:def0:8888";
        let n = first_note(&one("curl", long), Some("San Pedro de Macoris, DO")).unwrap();
        assert_eq!(
            n.body,
            format!("The first time Foil saw that. It reached {long}.")
        );
        assert!(n.body.chars().count() <= BODY_FITS, "{}", n.body);
        // Several in one look: one note for all of them.
        let mut many = one("curl", "8.8.8.8");
        many.extend(one("wget", "8.8.4.4"));
        let n = first_note(&many, Some("Mountain View, US")).unwrap();
        assert_eq!(n.title, "2 programs connected to the internet");
        assert_eq!(n.body, "curl and wget: the first time Foil saw them do so.");
        many.extend(one("ssh", "9.9.9.9"));
        many.extend(one("git-remote-http", "9.9.9.10"));
        let n = first_note(&many, None).unwrap();
        assert_eq!(n.title, "4 programs connected to the internet");
        assert_eq!(
            n.body,
            "curl, wget and 2 more: the first time Foil saw them do so."
        );
    }

    fn finding(path: &str) -> scan::Finding {
        scan::Finding::new(path.as_bytes(), "Win.Test.EICAR_HDB-1")
    }

    #[test]
    fn a_threat_is_told_with_where_it_is_and_what_can_be_done() {
        let home = Path::new("/home/u");
        assert_eq!(threat_note(&[], false, false, home), None);
        let one = [finding("/home/u/Downloads/eicar.com")];
        let n = threat_note(&one, false, false, home).unwrap();
        assert_eq!(n.title, "Threat found: eicar.com");
        assert_eq!(
            n.body,
            "Win.Test.EICAR_HDB-1, in ~/Downloads. It is still there: open Foil to decide."
        );
        assert_eq!(n.urgency, Urgency::Critical);
        assert_eq!(n.open, Click::Show("folder:/home/u/Downloads".into()));
        assert_eq!(
            n.buttons,
            vec![(
                "Move to quarantine".to_string(),
                Click::Quarantine("/home/u/Downloads/eicar.com".into())
            )]
        );
        // Moved by Foil itself (the setting): said so, nothing left to press.
        let n = threat_note(&one, true, false, home).unwrap();
        assert!(n.body.contains("Foil moved it to quarantine"), "{}", n.body);
        assert!(n.buttons.is_empty());
        let three = [
            finding("/home/u/a.exe"),
            finding("/mnt/usb/b.exe"),
            finding("/mnt/usb/c.exe"),
        ];
        // Moved, but what started from it is not gone: that is the news.
        let n = threat_note(&one, true, true, home).unwrap();
        assert!(n.title.starts_with("Threat still running"));
        assert_eq!(n.open, Click::Show("programs".into()));
        assert!(moved_note("x", true).body.contains("still runs"));
        assert!(!moved_note("x", false).body.contains("still runs"));
        let n = threat_note(&three, false, false, home).unwrap();
        assert_eq!(n.title, "3 threats found");
        assert!(n.body.starts_with("a.exe and 2 more."), "{}", n.body);
        assert!(n.buttons.is_empty(), "one button cannot mean three files");
        assert_eq!(folder_of("/home/u/x", home), "your home folder");
    }

    #[test]
    fn a_checked_game_is_told_with_what_was_left_out() {
        let mut entry = activity::Scan {
            why: Why::Game,
            list: false,
            paths: vec!["/lib/steamapps/common/Terraria".into()],
            path_count: 1,
            name: Some("Terraria".into()),
            dirs: 1,
            files: 1204,
            unchanged: 0,
            too_large: 3,
            unreadable: 0,
            special: 0,
            threats: vec![],
            threat_count: 0,
            engine: "clamd".into(),
            ms: 9000,
            end: activity::End::Clean,
            note: None,
        };
        let n = game_note("Terraria", &entry).unwrap();
        assert_eq!(n.title, "Terraria: no threats");
        assert_eq!(
            n.body,
            "Foil checked 1,204 files. 3 files were not scanned: too large or unreadable."
        );
        assert_eq!(n.urgency, Urgency::Low);
        entry.end = activity::End::Failed;
        entry.note = Some("The fast scanner could not be reached.".into());
        let n = game_note("Terraria", &entry).unwrap();
        assert_eq!(
            (n.title.as_str(), n.body.as_str()),
            (
                "Could not check Terraria",
                "The fast scanner could not be reached."
            )
        );
        entry.end = activity::End::Threats;
        assert_eq!(game_note("Terraria", &entry), None);
    }

    #[test]
    fn the_service_runs_this_foil_whatever_its_path_holds() {
        let text = unit_text(Path::new("/home/u/.local/bin/foil"));
        assert!(
            text.contains("ExecStart=\"/home/u/.local/bin/foil\" --watch\n"),
            "{text}"
        );
        // However it ends, the status file hears of it; a watch that stops
        // answering is started afresh.
        assert!(text.contains("ExecStopPost=\"/home/u/.local/bin/foil\" --watch ended\n"));
        assert!(text.contains("WatchdogSec=300\n"));
        assert!(text.contains("WantedBy=default.target"));
        assert!(text.contains("Restart=on-failure"));
        assert_eq!(
            exec_word(Path::new("/opt/my apps/100%/a\"b$c\\d/foil")),
            "\"/opt/my apps/100%%/a\\\"b$$c\\\\d/foil\""
        );
    }

    #[test]
    fn says_what_the_watch_covers() {
        let mut i = Info {
            since: 0,
            roots: 6,
            folders: 1284,
            capped: false,
            libraries: 1,
            games: 38,
            paused: None,
        };
        assert_eq!(
            i.sentence(),
            "Watching the 6 folders of your list and the 1,278 inside them, and 38 games in 1 Steam library."
        );
        i.libraries = 0;
        i.roots = 1;
        i.folders = 1;
        assert_eq!(i.sentence(), "Watching 1 folder of your list.");
        i.folders = MAX_DIRS;
        i.capped = true;
        assert_eq!(
            i.sentence(),
            "Watching 1 folder of your list and the 19,999 inside it. That is as many folders as Foil watches at once (20,000); the daily scan covers the rest."
        );
        i.roots = 0;
        i.folders = 0;
        i.capped = false;
        assert_eq!(i.sentence(), "No folder of your list is there to watch.");
    }
}
