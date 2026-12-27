//! The view model: everything the window draws, as plain data.
//!
//! This is the contract between the data layer and the interface. The data
//! layer builds a `Model` from the live machine (`live`); the interface only
//! reads a `Model` and never talks to the scanner, the network tables or the
//! disk itself. `demo` is a fixed model matching the design mock-up, used by
//! the interface while it is being built, by `FOIL_DEMO=1`, and by tests.

pub use crate::protect::{Confirm, Protection};
pub use crate::settings::{AgentChoice, Language, Motion, Setting, Settings};
use crate::status::Level;

/// One sentence for the top of the window, and how serious it is.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub level: Level,
    pub text: String,
    /// Every check behind it (`status`), each with its kind and level: the
    /// sentence's links, the attention count, the review and the
    /// inspector's rows come from these.
    pub checks: Vec<crate::status::Check>,
}

/// A point on the map, in degrees.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoPoint {
    pub lat: f32,
    pub lon: f32,
}

/// A place this machine is talking to: every connection whose remote address
/// resolves to the same city is folded into one `Place`.
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    /// "Frankfurt, DE". "Unknown location" when the address cannot be placed.
    pub label: String,
    /// `None` when the address cannot be placed; such places are listed
    /// beside the map instead of drawn on it.
    pub at: Option<GeoPoint>,
    /// Remote addresses, most connections first.
    pub addresses: Vec<String>,
    /// Local programs talking to this place, most connections first.
    pub programs: Vec<String>,
    /// Connections per program, parallel to `programs`.
    pub program_connections: Vec<u32>,
    pub connections: usize,
    /// Every connection to this place, most-used address first.
    pub peers: Vec<Peer>,
}

/// One connection from a program on this machine to an address of a place.
#[derive(Debug, Clone, PartialEq)]
pub struct Peer {
    /// The remote address, "203.0.113.9" or "2001:db8::7".
    pub address: String,
    /// The remote port, 443 for most web traffic.
    pub port: u16,
    /// "tcp" or "udp".
    pub proto: &'static str,
    /// The local program, "system" when Foil may not look (another user's).
    pub program: String,
    pub pid: Option<u32>,
    /// The program's executable, when Foil may read it.
    pub exe: Option<String>,
    /// Seconds since Foil, in this run, first saw a connection to this address.
    pub seen_secs: u64,
}

/// A program with connections to the internet now or on the timeline.
#[derive(Debug, Clone, PartialEq)]
pub struct ProgramTotal {
    pub name: String,
    /// Connections now (0 for a program only on the timeline).
    pub connections: usize,
    /// Its colour slot, 0..`PROGRAM_SLOTS`. Kept for the life of the
    /// process once given, so colours do not hop when ranks swap; `None`
    /// when every slot is taken (draw it as "other").
    pub slot: Option<u8>,
}

/// Colour slots for programs.
pub const PROGRAM_SLOTS: u8 = 6;

/// A port other machines on the network can reach.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenPort {
    /// Stable identity for `Action::SetExpected`, e.g. "tcp/5432/postgres".
    pub key: String,
    pub port: u16,
    /// "tcp" or "udp".
    pub proto: &'static str,
    pub program: String,
    /// The user marked this as expected; it no longer counts against the verdict.
    pub expected: bool,
    /// Seconds since Foil first saw it open, within the kept history.
    pub open_for_secs: u64,
    /// One plain sentence about what this program usually is, when known.
    pub hint: Option<String>,
    /// The process listening, when Foil may see it (not for other users').
    pub pid: Option<u32>,
    /// Its executable, when Foil may read it.
    pub exe: Option<String>,
    /// The local address it listens on: "0.0.0.0" or "::" for every one.
    pub bound: String,
    /// The user it runs as: "ada", "root".
    pub user: String,
}

/// A scanned folder and its first level of subfolders.
#[derive(Debug, Clone, PartialEq)]
pub struct Folder {
    /// As shown: "~/Documents".
    pub label: String,
    /// The real path, for scanning.
    pub path: String,
    pub files: u64,
    /// False while the files are not counted yet (then `files` is 0 and
    /// `children` is empty): before the first scan, or for a moment after
    /// start when the last scan report has no counts.
    pub counted: bool,
    /// Came with Foil rather than added by the user. False for children.
    pub default: bool,
    /// Not in the folder list: taken out of it, or never in it and scanned
    /// on its own (from the file manager, or by the background watch). It
    /// is shown only while a threat found in it is still there. False for
    /// children.
    pub outside: bool,
    pub threats: Vec<Threat>,
    /// First-level subfolders, largest first; loose files are one entry
    /// labelled "other". Their `children` are empty.
    pub children: Vec<Folder>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Threat {
    pub path: String,
    pub signature: String,
    pub quarantined: bool,
    /// Bytes, when the scanner reported it.
    pub size: Option<u64>,
    /// SHA-256 of the file, when the scanner reported it.
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ScanState {
    /// No scan has ever run.
    Never,
    /// The last scan finished `age_secs` ago and took `took_ms`.
    Done { age_secs: u64, took_ms: u64 },
    /// A scan is running. `fraction` is 0.0..=1.0 when known.
    Running {
        fraction: Option<f32>,
        current: String,
    },
}

/// What a scan is doing and how far it got, as the scanner reports it
/// (`live::scan_progress`). While a scan runs it is that scan's; after it
/// ends it keeps the last scan's totals until the next one starts. A count
/// is unknown (`None`) where the scanner cannot say, e.g. files done while
/// it walks folders itself: the window then leaves it out rather than
/// guess, and shows no time estimate.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScanProgress {
    pub phase: ScanPhase,
    /// Files checked so far, and how many the scan will check.
    pub files_done: Option<u64>,
    pub files_total: Option<u64>,
    /// Bytes checked so far, and how many in all.
    pub bytes_done: Option<u64>,
    pub bytes_total: Option<u64>,
    /// The folder being scanned (its path, as in `Folder::path`).
    pub folder: Option<String>,
    /// The file being scanned (a full path).
    pub file: Option<String>,
    /// How fast it goes now.
    pub files_per_sec: Option<f64>,
    /// Seconds until it is done, once there is enough to tell.
    pub secs_left: Option<u64>,
    /// Threats found by this scan so far.
    pub threats_found: Option<usize>,
    /// Files left out because they did not change since the last scan.
    pub unchanged_skipped: Option<u64>,
    /// Files that could not be read (permissions, gone mid-scan).
    pub unreadable: Option<u64>,
    /// Files left out because they hold nothing to scan (sockets, pipes,
    /// device files) or are over the scanner's size limit.
    pub skipped: Option<u64>,
    /// Each folder's own progress, in the order they are scanned.
    pub folders: Vec<FolderProgress>,
    pub scanner: ScannerKind,
}

/// The step a scan is in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ScanPhase {
    #[default]
    Unknown,
    /// Counting the files, before any is checked.
    Counting,
    Scanning,
    /// Every file checked; writing the result.
    Finishing,
}

/// Which scanner does the work.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ScannerKind {
    #[default]
    Unknown,
    /// The ClamAV daemon: signatures stay loaded, fast.
    Daemon,
    /// Standalone `clamscan`: loads the signatures every run, slow.
    Fallback,
}

/// One folder's part of a running scan.
#[derive(Debug, Clone, PartialEq)]
pub struct FolderProgress {
    /// As in `Folder::path`.
    pub path: String,
    pub files_done: u64,
    /// `None` while its files are not counted yet.
    pub files_total: Option<u64>,
}

impl ScanProgress {
    /// 0.0..=1.0 of the files, when both counts are known.
    pub fn fraction(&self) -> Option<f64> {
        let (d, t) = (self.files_done?, self.files_total?);
        (t > 0).then(|| (d as f64 / t as f64).min(1.0))
    }

    /// One folder's part, 0.0..=1.0, when known.
    pub fn folder_fraction(&self, path: &str) -> Option<f64> {
        let f = self.folders.iter().find(|f| f.path == path)?;
        let t = f.files_total?;
        Some(if t == 0 {
            1.0
        } else {
            (f.files_done as f64 / t as f64).min(1.0)
        })
    }
}

/// One finished scan on the timeline.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanEvent {
    pub ago_secs: u64,
    pub files: u64,
    pub took_ms: u64,
    pub threats: usize,
}

/// The last 24 hours. Foil only records while it runs, so samples can be missing.
#[derive(Debug, Clone, PartialEq)]
pub struct Timeline {
    /// Seconds each bucket covers; the mock-up uses 360 (six minutes).
    pub bucket_secs: u64,
    /// Connection count per bucket, oldest first, ending now. `None` where
    /// Foil was not running.
    pub connections: Vec<Option<u32>>,
    pub scans: Vec<ScanEvent>,
    /// The programs named per bucket: at most five, busiest over the 24
    /// hours first (ties by name), so the set does not change from bucket
    /// to bucket. Same names as `Place.programs`.
    pub programs: Vec<String>,
    /// Per bucket, parallel to `connections`: the count per entry of
    /// `programs`, then one more for "other" (everything else, and samples
    /// from before Foil kept the split). Empty where `connections` is `None`.
    pub by_program: Vec<Vec<u32>>,
    /// Seconds ago of each signature update Foil noticed.
    pub signature_updates: Vec<u64>,
    /// False when the user switched history off (Settings): nothing new is
    /// recorded, and what is shown is what was kept before.
    pub recording: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Model {
    pub verdict: Verdict,
    /// When this model was read, in seconds since 1970: the timeline's "now",
    /// so a moment on it can be named by its time.
    pub now: u64,
    /// The city database is installed, so places can go on the map.
    pub geo_db: bool,
    /// Where this machine is, when known (from the system time zone, without
    /// any network request). `None` puts this computer in the middle of the map.
    pub home: Option<GeoPoint>,
    pub places: Vec<Place>,
    /// Every program in `places` and on the timeline: most connections now
    /// first, ties by name.
    pub programs: Vec<ProgramTotal>,
    pub connections: usize,
    /// Connections to this machine and the home network, counted only when
    /// `settings.show_local` is on (`None` otherwise). Never located or listed.
    pub local_connections: Option<usize>,
    pub open_ports: Vec<OpenPort>,
    /// Listeners that only this machine can reach.
    pub local_listeners: usize,
    /// The folders "Scan now" covers, in list order (defaults first), then
    /// folders outside the list that hold a threat a scan found.
    pub folders: Vec<Folder>,
    /// The user changed the folder list (`Action::ResetFolders` undoes it).
    pub folders_customised: bool,
    pub scan: ScanState,
    /// How far the running scan got (or the last one's totals).
    pub scan_progress: ScanProgress,
    /// What the last finished scan left out or could not do (unchanged,
    /// too large or unreadable files, folders that were gone).
    pub scan_warnings: crate::scan::Warnings,
    /// "clamd" / "clamscan"; `None` when no scanner is installed.
    pub scanner: Option<String>,
    pub signature_age_secs: Option<u64>,
    pub timeline: Timeline,
    /// Whether the agent in use answers inside Foil, or the question opens
    /// in a terminal through `omarchy agent`.
    pub agent_inline: bool,
    /// The current question to the agent.
    pub agent: AgentState,
    /// Every agent Foil knows, the one in use marked, for Settings and for
    /// naming it ("Ask Codex").
    pub agents: Vec<AgentInfo>,
    /// The last answer per subject in this run of Foil, oldest first, so a
    /// reselected item can show its answer again.
    pub answers: Vec<(Subject, String)>,
    /// The preferences in force. `Action::SetSetting` changes one.
    pub settings: Settings,
    /// The firewall, and every block Foil added to it.
    pub protection: Protection,
    /// Files in Foil's quarantine, newest first.
    pub quarantine: Vec<Quarantined>,
    /// Files the scanner flags that the user marked as no threat, newest
    /// first.
    pub no_threat: Vec<NoThreat>,
    /// What Foil is setting up in the background (the city database, the
    /// virus scanner), and how far it got.
    pub setup: crate::setup::Setup,
    /// What the background watch covers while it runs; `None` when it does
    /// not run. With `settings.watch`, that is its state (`watch_state`).
    pub watch: Option<crate::watch::Info>,
    /// What Foil did, newest first: every scan with what set it off and
    /// what it left out, and every file quarantined or put back.
    pub activity: Vec<Did>,
    /// The file managers that have "Scan With Foil" in their right-click
    /// menu, by name ("Folio", "Files").
    pub menus: Vec<String>,
    /// Omarchy's own system update can be started from here.
    pub updater: bool,
    /// How the last scan asked for in this window went, when it was of
    /// chosen folders and not of the whole list.
    pub chosen_scan: Option<ChosenScan>,
    /// The running programs, and those with a sign of malware (`procs`).
    pub processes: crate::procs::Report,
}

impl Model {
    /// Whether `new` shows the same as this one: nothing happened but that
    /// time passed, and programs used a little more or less of the processor
    /// and the memory. The window is drawn again for what happened; for the
    /// clock, once a minute will do.
    pub fn looks_like(&self, new: &Model) -> bool {
        let still = |m: &Model| {
            let mut m = m.clone();
            m.now = 0;
            m.signature_age_secs = m.signature_age_secs.map(|_| 0);
            for peer in m.places.iter_mut().flat_map(|p| &mut p.peers) {
                peer.seen_secs = 0;
            }
            for port in &mut m.open_ports {
                port.open_for_secs = 0;
            }
            for scan in &mut m.timeline.scans {
                scan.ago_secs = 0;
            }
            m.timeline.signature_updates.fill(0);
            m.processes.time = 0;
            for p in &mut m.processes.programs {
                p.cpu = p.cpu.round();
                p.memory_kb = 0;
            }
            // Listed by how busy they are, down to what nobody can see.
            m.processes.programs.sort_by_key(|p| p.pid);
            m
        };
        still(self) == still(new)
    }
}

/// A finished scan of chosen folders, in the words of the record of what
/// Foil did: they name what was scanned, where the totals of the folder
/// list would claim more.
#[derive(Debug, Clone, PartialEq)]
pub struct ChosenScan {
    /// "Scanned ~/Downloads: 2 files, no threats."
    pub text: String,
    /// The threats it found.
    pub found: usize,
    /// Whether it looked at every file: not when some were too large or
    /// unreadable.
    pub whole: bool,
    /// What it left out (`Warnings::short`).
    pub beside: Vec<(String, String)>,
}

/// One thing Foil did (`activity`), for the window.
#[derive(Debug, Clone, PartialEq)]
pub struct Did {
    /// When, in seconds since 1970.
    pub time: u64,
    /// One sentence: "Checked setup.exe, new or changed in ~/Downloads: no
    /// threats."
    pub text: String,
    /// What the sentence leaves out, each a sentence of its own: how many
    /// files the scanner looked at, what it skipped and why, how long it
    /// took.
    pub details: Vec<String>,
    pub level: Level,
}

impl Verdict {
    /// The verdict over `checks`, in the words of `status::Verdict`.
    pub fn of(checks: Vec<crate::status::Check>) -> Verdict {
        let v = crate::status::Verdict::of(checks);
        Verdict {
            level: v.level,
            text: v.sentence(),
            checks: v.checks,
        }
    }
}

impl Model {
    /// Whether the background watch runs, is wanted but does not, or is
    /// switched off.
    pub fn watch_state(&self) -> crate::watch::State {
        use crate::watch::State;
        match (self.settings.watch, &self.watch) {
            (false, _) => State::Off,
            (true, Some(i)) => i.paused.map_or(State::Running, State::Paused),
            (true, None) => State::Stopped,
        }
    }
}

/// A flagged file the user marked as no threat (`no_threat`).
#[derive(Debug, Clone, PartialEq)]
pub struct NoThreat {
    pub path: String,
    /// What the scanner flags it as.
    pub signature: String,
    /// When it was marked, in seconds since 1970.
    pub since: u64,
}

/// A file Foil moved into its quarantine.
#[derive(Debug, Clone, PartialEq)]
pub struct Quarantined {
    /// Its name inside the quarantine: what `Action::Restore` and
    /// `Action::DeleteQuarantined` take.
    pub id: String,
    /// Where it was, as shown. Empty when Foil does not know.
    pub original: String,
    /// What the scanner flagged it as; empty when Foil does not know.
    pub signature: String,
    pub sha256: Option<String>,
    /// Bytes.
    pub size: u64,
    /// When it was moved, in seconds since 1970.
    pub time: u64,
    /// Why it cannot be put back now (something else is at its old place,
    /// its folder is gone), in one plain sentence.
    pub blocked: Option<String>,
}

impl Quarantined {
    /// Its own file name: from where it was, else from its name in the
    /// quarantine without the time Foil put in front.
    pub fn name(&self) -> &str {
        match self.original.rsplit('/').next() {
            Some(n) if !n.is_empty() => n,
            _ => crate::quarantine::name_in(&self.id),
        }
    }
}

/// An agent that can give the second opinion.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentInfo {
    /// As in `AgentChoice::Use`: "claude", "anthropic", "endpoint", "codex",
    /// "opencode", "omarchy".
    pub id: &'static str,
    /// For display: "Claude Code", "Codex", "qwen3 at localhost:11434".
    pub name: String,
    /// Can be asked now.
    pub available: bool,
    /// Answers inside Foil; false: opens in a terminal.
    pub inline: bool,
    /// Why it is not available, or for one that is not inline, why not.
    pub unavailable_reason: Option<String>,
    /// The one a question goes to now.
    pub in_use: bool,
}

/// The current question to the agent and how far it got.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum AgentState {
    #[default]
    Idle,
    /// Claude is writing; `text` is the answer so far (empty at first).
    Asking {
        subject: Subject,
        text: String,
    },
    Answered {
        subject: Subject,
        text: String,
    },
    /// `message` in plain words ("Codex is not installed."); `fix` says what
    /// to do about it, when there is something to do.
    Failed {
        subject: Subject,
        message: String,
        fix: Option<String>,
        /// The fix is signing in, which Foil can open in a terminal.
        sign_in: Option<crate::ai::SignIn>,
    },
}

impl AgentState {
    /// What the question in hand is about, if there is one.
    pub fn subject(&self) -> Option<&Subject> {
        match self {
            AgentState::Idle => None,
            AgentState::Asking { subject, .. }
            | AgentState::Answered { subject, .. }
            | AgentState::Failed { subject, .. } => Some(subject),
        }
    }
}

/// What the interface can ask for. `perform` carries one out (blocking: call
/// it off the main thread); while it runs, `revision` goes up whenever the
/// model changed (scan progress), and the interface re-reads it with `live`.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Scan these paths; an empty list means the default folders.
    Scan(Vec<String>),
    /// Scan these paths (empty: the default folders) and check every file,
    /// also those the scanner would skip as unchanged since the last scan.
    ScanEverything(Vec<String>),
    StopScan,
    /// Mark an open port as expected, or flag it again.
    SetExpected {
        key: String,
        expected: bool,
    },
    /// Mark a running program as expected, by `procs::Program::identity`,
    /// or flag it again.
    ExpectProgram {
        identity: String,
        expected: bool,
    },
    /// Open a terminal with the package manager's own command to remove
    /// this package (`uninstall`).
    Uninstall {
        package: String,
    },
    Quarantine {
        path: String,
    },
    /// Mark a finding of the last scan as no threat, or (false) flag it
    /// again.
    SetNoThreat {
        path: String,
        on: bool,
    },
    /// Stop everything that still runs from a file in the quarantine, by
    /// its id, and check that it is gone (`protect::stop_held`).
    StopHeld {
        id: String,
    },
    Explain(Subject),
    /// Stop the question Claude is answering.
    CancelExplain,
    /// Add a folder to the scan list. Refused (as a sentence) when it is
    /// missing, unreadable, a system folder, already listed, inside a listed
    /// folder or holding one. `perform` returns `Ok(Some(warning))` for the
    /// whole home folder, which replaces the folders inside it.
    AddFolder {
        path: String,
    },
    /// Take a folder out of the scan list (its threats stay visible until the
    /// next scan).
    RemoveFolder {
        path: String,
    },
    /// Back to Foil's default folders.
    ResetFolders,
    /// Change one preference; saved and in force at once. A value outside
    /// the allowed choices is refused with a sentence.
    SetSetting(Setting),
    /// Every preference back to its default.
    ResetSettings,
    /// Forget the 24-hour history.
    ClearHistory,
    /// Forget every port marked as expected.
    ResetExpected,
    /// Forget which files were found clean, so the next scan looks at
    /// every file again.
    ForgetScanned,
    /// Read the network and the firewall again now, not at the next interval.
    Refresh,
    /// End the pause of the background watch.
    ResumeWatch,
    /// Block an address, close a port, turn the firewall on, stop a
    /// program, or take a block out again. Show `confirm` first: the user
    /// approves the plain-words consequence, and firewall changes then ask
    /// for the password. Never sent on an agent's say-so.
    Protect(crate::protect::Act),
    /// Put a quarantined file back where it came from. Refused (as a
    /// sentence) when something else is there now or its folder is gone.
    /// `perform` returns where it went.
    Restore {
        id: String,
    },
    /// Delete a quarantined file for good.
    DeleteQuarantined {
        id: String,
    },
    /// Delete every quarantined file for good.
    DeleteAllQuarantined,
    /// Set something up in the background: the city database (no
    /// password), or one of the helper's software requests (after its
    /// confirmation, like `Protect`). Blocks until it is done; how far it
    /// got is in `Model::setup` meanwhile.
    SetUp(crate::setup::Job),
    /// Stop the city database download.
    StopSetUp(crate::setup::Job),
    /// Open Omarchy's own system update in its window: `job` could not be
    /// done because the system is behind, and is offered again afterwards.
    UpdateSystem(crate::setup::Job),
}

impl Action {
    /// `foil --scan [--full] [PATH…]` as the window's action: `--full` is
    /// "Scan everything again".
    pub fn scan_from_args(args: &[String]) -> Action {
        let paths = args.iter().filter(|a| *a != "--full").cloned().collect();
        if args.iter().any(|a| a == "--full") {
            Action::ScanEverything(paths)
        } else {
            Action::Scan(paths)
        }
    }

    /// For a scan: its paths (empty: the folder list) and whether it checks
    /// every file again, ignoring the record of unchanged ones.
    pub fn scan_request(&self) -> Option<(&[String], bool)> {
        match self {
            Action::Scan(p) => Some((p, false)),
            Action::ScanEverything(p) => Some((p, true)),
            _ => None,
        }
    }
}

/// What a question to Claude is about. Only names and numbers leave the machine.
#[derive(Debug, Clone, PartialEq)]
pub enum Subject {
    Overview,
    Port {
        key: String,
    },
    Place {
        label: String,
    },
    /// One remote address (asked about as a place with only that address).
    Address {
        address: String,
    },
    Threat {
        path: String,
    },
    /// A file in the quarantine, by its id.
    Quarantined {
        id: String,
    },
    /// A running program, by `procs::Program::key`.
    Process {
        key: String,
    },
    /// Several running programs at once, by key; none: every one.
    Programs {
        keys: Vec<String>,
    },
    /// The files the scan of the folder list that ran at this time left out.
    LeftOut {
        scan: u64,
    },
}

/// The model of the live machine (`demo` when `FOIL_DEMO=1`). Reads /proc and
/// a few small files; cheap enough to call every few seconds.
pub fn live() -> Model {
    if is_demo() {
        return demo();
    }
    crate::live::get().model()
}

/// Carry out an action. Blocking (a scan runs to its end; call from a worker
/// thread). Returns Claude's answer for `Explain` when it answers inline,
/// `Ok(None)` otherwise (also when the question was handed to `omarchy
/// agent`), or one sentence saying what went wrong.
pub fn perform(action: Action) -> Result<Option<String>, String> {
    crate::live::get().perform(action)
}

/// What a `Protect` action would do, in plain words with the exact firewall
/// rule, or the sentence why Foil refuses it. Changes nothing; blocking
/// (it asks Foil's helper), so call it off the main thread.
pub fn confirm(act: &crate::protect::Act) -> Result<Confirm, String> {
    if is_demo() {
        return Ok(crate::protect::sample(act));
    }
    crate::protect::confirm(act)
}

/// `FOIL_DEMO` is set to a variant ("1", "threat", …): the window shows the
/// fixed demo and plays actions out on it. Empty or "0" is the real
/// machine, also for what a confirmation shows, so what is confirmed is
/// what runs.
pub fn is_demo() -> bool {
    demo_value(std::env::var("FOIL_DEMO").ok().as_deref())
}

fn demo_value(v: Option<&str>) -> bool {
    v.is_some_and(|v| !v.is_empty() && v != "0")
}

/// Goes up by one whenever the model changed because of an action or scan
/// progress. Poll it from a main-loop timer.
pub fn revision() -> u64 {
    crate::live::get().revision() + crate::setup::revision()
}

/// The fixed model behind the design mock-up (`design/strata/Strata.dc.html`).
pub fn demo() -> Model {
    // Documentation addresses only (RFC 5737, RFC 3849).
    let exe = |program: &str| match program {
        "firefox" => (Some(2817), Some("/usr/lib/firefox/firefox")),
        "node" => (Some(40211), Some("/usr/bin/node")),
        "transmission" => (Some(3302), Some("/usr/bin/transmission-gtk")),
        "syncthing" => (Some(1544), Some("/home/demo/.local/bin/syncthing")),
        "ssh" => (Some(51022), Some("/usr/bin/ssh")),
        _ => (None, None),
    };
    let place = |label: &str, lat: f32, lon: f32, conns: &[(&str, u16, &str, usize, u64)]| {
        let mut peers = Vec::new();
        for (address, port, program, n, seen_secs) in conns {
            let (pid, exe) = exe(program);
            for _ in 0..*n {
                peers.push(Peer {
                    address: address.to_string(),
                    port: *port,
                    proto: "tcp",
                    program: program.to_string(),
                    pid,
                    exe: exe.map(String::from),
                    seen_secs: *seen_secs,
                });
            }
        }
        place_of(label, Some(GeoPoint { lat, lon }), peers)
    };
    let port = |port: u16,
                proto: &'static str,
                program: &str,
                open_for_secs: u64,
                hint: &str,
                user: &str,
                bound: &str| {
        // Foil sees the process only for the user's own programs.
        let (pid, exe) = match (user, program) {
            ("demo", "node") => (Some(40377), Some("/usr/bin/node")),
            ("demo", p) => exe(p),
            _ => (None, None),
        };
        OpenPort {
            key: format!("{proto}/{port}/{program}"),
            port,
            proto,
            program: program.into(),
            expected: false,
            open_for_secs,
            hint: Some(hint.into()),
            pid,
            exe: exe.map(String::from),
            bound: bound.into(),
            user: user.into(),
        }
    };
    let folder = |label: &str, files: u64, children: &[(&str, u64)]| Folder {
        label: label.into(),
        path: label.replace('~', "/home/demo"),
        files,
        counted: true,
        default: true,
        outside: false,
        threats: Vec::new(),
        children: children
            .iter()
            .map(|(name, files)| Folder {
                label: name.to_string(),
                path: format!("{}/{name}", label.replace('~', "/home/demo")),
                files: *files,
                counted: true,
                default: false,
                outside: false,
                threats: Vec::new(),
                children: Vec::new(),
            })
            .collect(),
    };
    let day = 24 * 3600;
    let connections: Vec<Option<u32>> = (0..240u32)
        .map(|i| {
            let hour = i as f32 / 10.0;
            let busy = if hour < 8.5 {
                0.12
            } else {
                0.5 + 0.5 * ((hour - 8.5) / 15.5 * std::f32::consts::PI).sin()
            };
            let noise =
                0.55 + 0.45 * ((i as f32 * 12.9898).sin() * (i as f32 * 4.1414).cos()).abs();
            Some(if (212..=215).contains(&i) {
                71
            } else {
                (6.0 + 46.0 * busy * noise) as u32
            })
        })
        .collect();
    let mut m = Model {
        now: DEMO_NOW,
        geo_db: true,
        // Built from the model below (`verdict_of`).
        verdict: Verdict {
            level: Level::Warn,
            text: String::new(),
            checks: Vec::new(),
        },
        home: Some(GeoPoint {
            lat: 52.4,
            lon: 4.9,
        }),
        places: vec![
            place(
                "London, GB",
                51.5,
                -0.1,
                &[
                    ("198.51.100.20", 443, "firefox", 8, 3 * 3600),
                    ("198.51.100.21", 443, "firefox", 4, 50 * 60),
                    ("198.51.100.35", 443, "node", 6, 41 * 60),
                ],
            ),
            place(
                "São Paulo, BR",
                -23.5,
                -46.6,
                &[
                    ("203.0.113.9", 51413, "transmission", 6, 2 * 3600),
                    ("203.0.113.44", 6881, "transmission", 4, 25 * 60),
                    ("203.0.113.9", 22000, "syncthing", 6, 2 * 3600),
                ],
            ),
            place(
                "Ashburn, US",
                39.0,
                -77.5,
                &[
                    ("2001:db8:4::1a", 443, "firefox", 5, 3 * 3600),
                    ("198.51.100.77", 443, "firefox", 4, 9 * 60),
                ],
            ),
            place(
                "Dublin, IE",
                53.3,
                -6.3,
                &[("198.51.100.140", 443, "node", 8, 41 * 60)],
            ),
            place(
                "San Francisco, US",
                37.8,
                -122.4,
                &[("203.0.113.80", 443, "firefox", 6, 70 * 60)],
            ),
            place(
                "Frankfurt, DE",
                50.1,
                8.7,
                &[("203.0.113.120", 22067, "syncthing", 5, 2 * 3600)],
            ),
            place(
                "Helsinki, FI",
                60.2,
                24.9,
                &[("198.51.100.201", 22, "ssh", 1, 12 * 60)],
            ),
        ],
        connections: 63,
        local_connections: None,
        open_ports: vec![
            port(
                22,
                "tcp",
                "sshd",
                day,
                "sshd lets you log in to this machine from another one.",
                "root",
                "0.0.0.0",
            ),
            port(
                3000,
                "tcp",
                "node",
                41 * 60,
                "A development server. It is usually meant for this machine only.",
                "demo",
                "0.0.0.0",
            ),
            port(
                5432,
                "tcp",
                "postgres",
                day,
                "A database. Other devices on your Wi-Fi can reach its login.",
                "postgres",
                "0.0.0.0",
            ),
            port(
                8384,
                "tcp",
                "syncthing",
                2 * 3600,
                "The syncthing settings page, reachable from your network.",
                "demo",
                "0.0.0.0",
            ),
            port(
                51413,
                "udp",
                "transmission",
                2 * 3600,
                "Used for torrents. It is open on purpose while it runs.",
                "demo",
                "::",
            ),
        ],
        local_listeners: 50,
        folders_customised: false,
        folders: vec![
            folder(
                "~/Documents",
                9880,
                &[
                    ("archive", 3293),
                    ("work", 2635),
                    ("photos", 1976),
                    ("notes", 1317),
                    ("other", 659),
                ],
            ),
            folder(
                "~/Downloads",
                1204,
                &[("installers", 516), ("pdf", 344), ("other", 344)],
            ),
            folder("/tmp", 408, &[("build", 272), ("cache", 136)]),
            folder("~/.local/bin", 112, &[]),
            folder("~/Desktop", 37, &[]),
        ],
        scan: ScanState::Done {
            age_secs: 21 * 60,
            took_ms: 89_100,
        },
        scan_progress: ScanProgress::default(),
        scan_warnings: Default::default(),
        scanner: Some("clamd".into()),
        signature_age_secs: Some(77 * 60),
        timeline: Timeline {
            bucket_secs: 360,
            programs: ["firefox", "node", "syncthing", "transmission", "ssh"]
                .map(String::from)
                .to_vec(),
            by_program: connections
                .iter()
                .map(|c| match c {
                    None => Vec::new(),
                    Some(c) => {
                        let part = |pct: u32| c * pct / 100;
                        let named = [part(40), part(20), part(15), part(15), 0];
                        let mut row = named.to_vec();
                        row.push(c - named.iter().sum::<u32>());
                        row
                    }
                })
                .collect(),
            connections,
            scans: vec![
                ScanEvent {
                    ago_secs: 16 * 3600,
                    files: 11_602,
                    took_ms: 94_000,
                    threats: 0,
                },
                ScanEvent {
                    ago_secs: 8 * 3600,
                    files: 11_629,
                    took_ms: 91_000,
                    threats: 0,
                },
                ScanEvent {
                    ago_secs: 21 * 60,
                    files: 11_641,
                    took_ms: 89_100,
                    threats: 0,
                },
            ],
            signature_updates: (0..24).map(|h| h * 3600 + 17 * 60).collect(),
            recording: true,
        },
        agent_inline: false,
        agent: AgentState::Idle,
        agents: Vec::new(),
        answers: Vec::new(),
        settings: Settings::default(),
        protection: Protection::sample(),
        programs: Vec::new(),
        quarantine: Vec::new(),
        no_threat: Vec::new(),
        setup: Default::default(),
        watch: Some(crate::watch::Info {
            since: DEMO_NOW - 9 * 3600,
            roots: 6,
            folders: 214,
            capped: false,
            libraries: 1,
            games: 38,
            paused: None,
        }),
        activity: vec![
            Did {
                time: DEMO_NOW - 14 * 60,
                text: "Checked invoice-december.pdf, new or changed in ~/Downloads: no threats."
                    .into(),
                details: vec!["Took under a second with ClamAV's fast scanner.".into()],
                level: Level::Ok,
            },
            Did {
                time: DEMO_NOW - 3 * 3600,
                text:
                    "Checked Terraria after Steam installed or updated it: 1,204 files, no threats."
                        .into(),
                details: vec![
                    "The scanner looked at 1,201 of 1,204 files.".into(),
                    "3 files over the scanner's size limit, so not scanned.".into(),
                    "Took 41 s with ClamAV's fast scanner.".into(),
                ],
                level: Level::Ok,
            },
            Did {
                time: DEMO_NOW - 8 * 3600,
                text: "Scanned your folders, as every day: 18,356 files, no threats.".into(),
                details: vec![
                    "The scanner looked at 212 of 18,356 files.".into(),
                    "18,144 files unchanged since they were last found clean, so not scanned again."
                        .into(),
                    "Took 6 s with ClamAV's fast scanner.".into(),
                ],
                level: Level::Ok,
            },
            Did {
                time: DEMO_NOW - 9 * 3600,
                text: "The background watch started, on 214 folders.".into(),
                details: Vec::new(),
                level: Level::Ok,
            },
        ],
        menus: vec!["Folio".into()],
        updater: false,
        chosen_scan: None,
        processes: crate::procs::Report {
            time: DEMO_NOW,
            running: 312,
            partly: 41,
            packages: true,
            programs: crate::procs::sample(DEMO_NOW),
            ..Default::default()
        },
    };
    m.programs = program_totals(&m.places, &m.timeline.programs);
    for (i, p) in m.programs.iter_mut().enumerate() {
        p.slot = u8::try_from(i).ok().filter(|i| *i < PROGRAM_SLOTS);
    }
    m.verdict = verdict_of(&m);
    m
}

/// The verdict from what a model itself shows, with the same checks and
/// words as the live one (`status::evaluate_with`): for the demo, which has
/// no scan report or network reading behind it.
pub fn verdict_of(m: &Model) -> Verdict {
    use crate::status::{self, OpenPort as Open};
    let engine = m.scanner.as_deref().map(|s| match s {
        "clamd" => crate::scan::Engine::Daemon,
        _ => crate::scan::Engine::Standalone,
    });
    let mut checks = vec![status::scanner_check(engine)];
    if engine.is_some() {
        checks.push(status::signatures_check(
            m.signature_age_secs.map(std::time::Duration::from_secs),
        ));
    }
    let mut threats: Vec<String> = Vec::new();
    for f in &m.folders {
        for t in f
            .threats
            .iter()
            .chain(f.children.iter().flat_map(|c| c.threats.iter()))
        {
            if !t.quarantined && !threats.contains(&t.path) {
                threats.push(t.path.clone());
            }
        }
    }
    // While a scan runs, the demo's last one counts as just now.
    let age = match &m.scan {
        ScanState::Never => None,
        ScanState::Done { age_secs, .. } => Some(*age_secs),
        ScanState::Running { .. } => Some(0),
    };
    checks.push(match (age, threats.is_empty()) {
        (_, false) => status::threats_check(threats),
        (None, true) => status::scan_check(None, m.now),
        (Some(age), true) => {
            let report = crate::scan::ScanReport {
                time: m.now.saturating_sub(age),
                paths: Vec::new(),
                engine: String::new(),
                outcome: crate::scan::Outcome::Clean,
                findings: Vec::new(),
                errors: Vec::new(),
                duration_ms: 0,
                folders: Vec::new(),
                warnings: Default::default(),
                extra: vec![],
            };
            status::scan_check(Some(&report), m.now)
        }
    });
    let mut open: Vec<Open> = Vec::new();
    for p in m.open_ports.iter().filter(|p| !p.expected) {
        if !open.iter().any(|o| o.key == p.key) {
            open.push(Open {
                key: p.key.clone(),
                port: p.port,
                program: (p.program != "system").then(|| p.program.clone()),
            });
        }
    }
    open.sort_by_key(|o| o.port);
    checks.push(status::ports_check(&open));
    checks.push(status::firewall_check(m.protection.firewall));
    checks.push(status::watch_check(m.watch_state()));
    checks.extend(status::programs_check(&m.processes));
    if !m.geo_db {
        checks.extend(status::map_check(&crate::geo::DbState::Missing));
    }
    let v = status::Verdict::of(checks);
    Verdict {
        level: v.level,
        text: v.sentence(),
        checks: v.checks,
    }
}

/// The demo's "now": 15 December 2026, 16:00 UTC.
pub const DEMO_NOW: u64 = 1_797_350_400;

/// A place from its connections: addresses and programs ranked by how many
/// connections each has (ties by name), as the data layer ranks them.
pub fn place_of(label: &str, at: Option<GeoPoint>, peers: Vec<Peer>) -> Place {
    fn ranked<'a>(keys: impl Iterator<Item = &'a str>) -> Vec<(String, usize)> {
        let mut n: std::collections::HashMap<&str, usize> = Default::default();
        for k in keys {
            *n.entry(k).or_default() += 1;
        }
        let mut v: Vec<(String, usize)> = n.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    }
    let addresses: Vec<String> = ranked(peers.iter().map(|p| p.address.as_str()))
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    let (programs, program_connections) = ranked(peers.iter().map(|p| p.program.as_str()))
        .into_iter()
        .map(|(k, n)| (k, n.min(u32::MAX as usize) as u32))
        .unzip();
    let mut peers = peers;
    // Most-used address first, then by program and port, so the list and
    // the pages built from it are stable.
    peers.sort_by(|a, b| {
        let rank = |x: &Peer| addresses.iter().position(|a| *a == x.address);
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.program.cmp(&b.program))
            .then_with(|| a.port.cmp(&b.port))
    });
    Place {
        label: label.into(),
        at,
        connections: peers.len(),
        addresses,
        programs,
        program_connections,
        peers,
    }
}

/// Connections now per program over `places`, plus `also` (the timeline's
/// programs) at 0 when not connected now: most first, ties by name. Slots
/// are left empty.
pub fn program_totals(places: &[Place], also: &[String]) -> Vec<ProgramTotal> {
    let mut now: std::collections::HashMap<&str, usize> = Default::default();
    for p in places {
        for (name, n) in p.programs.iter().zip(&p.program_connections) {
            *now.entry(name).or_default() += *n as usize;
        }
    }
    for name in also {
        now.entry(name).or_default();
    }
    let mut v: Vec<ProgramTotal> = now
        .into_iter()
        .map(|(name, connections)| ProgramTotal {
            name: name.to_string(),
            connections,
            slot: None,
        })
        .collect();
    v.sort_by(|a, b| {
        b.connections
            .cmp(&a.connections)
            .then_with(|| a.name.cmp(&b.name))
    });
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_happens_has_the_window_drawn_again() {
        let old = demo();
        assert!(!old.processes.programs.is_empty() && !old.places.is_empty());
        // Two seconds went by.
        let mut new = old.clone();
        new.now += 2;
        new.processes.time += 2;
        for s in &mut new.timeline.scans {
            s.ago_secs += 2;
        }
        for p in &mut new.places[0].peers {
            p.seen_secs += 2;
        }
        for p in &mut new.processes.programs {
            p.cpu = p.cpu.round() + 0.2;
            p.memory_kb += 512;
        }
        new.processes.programs.reverse();
        let mut rounded = old.clone();
        for p in &mut rounded.processes.programs {
            p.cpu = p.cpu.round();
        }
        assert!(old != new && rounded.looks_like(&new));
        // Something happened in them.
        let mut busy = new.clone();
        busy.processes.programs[0].cpu += 40.0;
        assert!(!rounded.looks_like(&busy));
        let mut gone = new.clone();
        gone.places[0].connections += 1;
        assert!(!rounded.looks_like(&gone));
        let mut ended = new;
        ended.processes.programs.pop();
        assert!(!rounded.looks_like(&ended));
    }

    #[test]
    fn scan_full_is_the_windows_scan_everything_again() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let a = Action::scan_from_args(&args(&["--full", "/x"]));
        assert_eq!(a, Action::ScanEverything(args(&["/x"])));
        assert_eq!(a.scan_request(), Some((&args(&["/x"])[..], true)));
        let a = Action::scan_from_args(&[]);
        assert_eq!(a.scan_request(), Some((&[][..], false)));
        assert_eq!(Action::StopScan.scan_request(), None);
    }

    #[test]
    fn foil_demo_means_the_same_to_the_window_and_to_a_confirmation() {
        for on in ["1", "threat", "scan"] {
            assert!(demo_value(Some(on)), "{on}");
        }
        // "0" and empty are the real machine: no sample commands shown for
        // an action that then runs for real.
        for off in [None, Some(""), Some("0")] {
            assert!(!demo_value(off), "{off:?}");
        }
    }

    #[test]
    fn demo_is_consistent() {
        let m = demo();
        assert_eq!(
            m.places.iter().map(|p| p.connections).sum::<usize>(),
            m.connections
        );
        assert_eq!(
            m.timeline.connections.len() as u64 * m.timeline.bucket_secs,
            24 * 3600
        );
        for f in &m.folders {
            if !f.children.is_empty() {
                assert_eq!(
                    f.children.iter().map(|c| c.files).sum::<u64>(),
                    f.files,
                    "{}",
                    f.label
                );
            }
        }
    }
}
