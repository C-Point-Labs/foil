//! What the user can do about what Foil shows: block an address, close a
//! port, turn the firewall on, stop a program, and take each block out
//! again; and set up what Foil stands on (the virus scanner, the firewall).
//! This is the layer between the window and `firewall`.
//!
//! Every action has a `confirm` text that says in plain words what will
//! happen, with the exact firewall rule or program steps, before anything is
//! done. Firewall changes and setting up software ask for the password
//! (through Foil's helper); stopping one of the user's own programs does not.

use crate::firewall::software::Step;
use crate::firewall::{self, Life, Request, Status, Target};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// Block addresses (nothing here can reach them) or ports (no other
    /// computer can reach them); `keep`: until removed, else until restart.
    Block {
        targets: Vec<Target>,
        keep: bool,
    },
    /// Take out blocks Foil added.
    Unblock(Vec<Target>),
    UnblockAll,
    FirewallOn,
    /// Set up software through the helper: the virus scanner, its
    /// signatures, the firewall. Runs in the background; the window shows
    /// each step (`setup`).
    Software(crate::firewall::software::Job),
    /// Stop one of the user's own programs: its processes that hold a
    /// network connection or an open port right now.
    StopProgram {
        name: String,
    },
    /// Stop exactly these processes of one of the user's own programs
    /// (the ones behind one port or connection). Each must still be that
    /// program and still hold a network socket.
    Stop {
        name: String,
        pids: Vec<u32>,
    },
    /// Stop exactly one of the user's own processes, a program Foil found
    /// suspicious: it must still be the same process (its name and start
    /// time), whether or not it holds a socket.
    StopProcess {
        name: String,
        pid: u32,
        /// Clock ticks after boot, from `/proc/<pid>/stat`.
        start: u64,
    },
    /// Hold one of the user's own processes still: it keeps its memory and
    /// its connections and uses no processor until resumed. Checked like
    /// `StopProcess`.
    PauseProcess {
        name: String,
        pid: u32,
        start: u64,
    },
    /// Let a paused process run again.
    ResumeProcess {
        name: String,
        pid: u32,
        start: u64,
    },
}

/// What the confirmation shows before an action runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Confirm {
    /// "Block 203.0.113.7?"
    pub question: String,
    /// What happens, in plain sentences.
    pub consequences: Vec<String>,
    /// The exact firewall commands, for those who want to see them.
    pub commands: Vec<String>,
    /// The button: "Block", "Stop lerd".
    pub confirm: String,
    /// The password will be asked.
    pub password: bool,
    /// Foil cannot undo this.
    pub irreversible: bool,
}

/// The firewall and Foil's changes to it, for the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protection {
    pub firewall: Status,
    /// False only when Foil was installed without its helper; then the
    /// firewall rows explain instead of act.
    pub can_change: bool,
    /// Every block Foil added, read from the firewall itself.
    pub changes: Vec<Changed>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    pub target: Target,
    /// "203.0.113.7" / "Port 7073 (tcp)".
    pub label: String,
    /// "Blocked until restart" / "Blocked until you remove it".
    pub detail: String,
}

impl Protection {
    /// A firewall that is on, with nothing changed: for the demo and tests.
    pub fn sample() -> Protection {
        Protection {
            firewall: Status::On,
            can_change: true,
            changes: Vec::new(),
        }
    }
}

/// The confirmation without asking the helper: for the demo.
pub fn sample(act: &Act) -> Confirm {
    match (request(act), act) {
        (Some(r), _) => words(act, &firewall::sample(&r)),
        (
            None,
            Act::StopProgram { name } | Act::Stop { name, .. } | Act::StopProcess { name, .. },
        ) => stop_words(name, 1),
        (None, Act::PauseProcess { name, .. }) => pause_words(name),
        (None, Act::ResumeProcess { name, .. }) => resume_words(name),
        (None, _) => Confirm::default(),
    }
}

/// One of Foil's blocks, as the "Changes Foil made" list shows it.
pub fn changed(target: Target, keep: bool) -> Changed {
    Changed {
        target,
        label: firewall::describe(target),
        detail: if keep {
            "Blocked until you remove it"
        } else {
            "Blocked until restart"
        }
        .into(),
    }
}

pub fn protection(fw: &firewall::Firewall) -> Protection {
    Protection {
        firewall: fw.status,
        can_change: firewall::helper() != firewall::Helper::Absent,
        changes: fw
            .changes()
            .into_iter()
            .map(|c| changed(c.target, c.life == Life::Keep))
            .collect(),
    }
}

fn request(act: &Act) -> Option<Request> {
    Some(match act {
        Act::Block { targets, keep } => Request::Block {
            keep: *keep,
            targets: targets.clone(),
        },
        Act::Unblock(targets) => Request::Remove(targets.clone()),
        Act::UnblockAll => Request::RemoveAll,
        Act::FirewallOn => Request::FirewallOn,
        Act::Software(job) => Request::Software(*job),
        Act::StopProgram { .. }
        | Act::Stop { .. }
        | Act::StopProcess { .. }
        | Act::PauseProcess { .. }
        | Act::ResumeProcess { .. } => return None,
    })
}

/// The program and the processes a stop is about (`None`: every process of
/// it that holds a socket).
fn stopping(act: &Act) -> Option<(&str, Option<&[u32]>)> {
    match act {
        Act::StopProgram { name } => Some((name, None)),
        Act::Stop { name, pids } => Some((name, Some(pids))),
        _ => None,
    }
}

/// What `act` would do, or the sentence why Foil refuses it. Changes nothing.
pub fn confirm(act: &Act) -> Result<Confirm, String> {
    match request(act) {
        Some(r) => {
            let preview = firewall::preview(&r)?;
            let mut c = words(act, &preview);
            if let Act::Block { targets, .. } = act
                && containers(targets)
            {
                container_caveat(&mut c);
            }
            Ok(c)
        }
        None => {
            if let Act::StopProcess { name, pid, start } = act {
                exactly(Path::new("/proc"), name, *pid, *start)?;
                return Ok(stop_words(name, 1));
            }
            if let Act::PauseProcess { name, pid, start } = act {
                exactly(Path::new("/proc"), name, *pid, *start)?;
                return Ok(pause_words(name));
            }
            if let Act::ResumeProcess { name, pid, start } = act {
                exactly(Path::new("/proc"), name, *pid, *start)?;
                return Ok(resume_words(name));
            }
            let (name, pids) = stopping(act).ok_or("Nothing to do.")?;
            let procs = running(Path::new("/proc"), name, pids, &holders(name))?;
            Ok(stop_words(name, procs.len()))
        }
    }
}

/// One of these ports may be a container's, which a firewall rule on this
/// computer does not close (Docker forwards it past ufw's input rules).
fn containers(targets: &[Target]) -> bool {
    let ports: Vec<(u16, firewall::Proto)> = targets
        .iter()
        .filter_map(|t| match t {
            Target::Port(n, p) => Some((*n, *p)),
            Target::Address(_) => None,
        })
        .collect();
    if ports.is_empty() {
        return false;
    }
    let fw = firewall::read();
    let snap = crate::net::snapshot();
    snap.listening().any(|s| {
        let proto = match s.proto {
            crate::net::Proto::Tcp => firewall::Proto::Tcp,
            crate::net::Proto::Udp => firewall::Proto::Udp,
        };
        ports.contains(&(s.local_port, proto)) && fw.container(s)
    })
}

/// For a port that may be a container's: say what closing it does and does
/// not do, instead of promising other computers are kept out.
fn container_caveat(c: &mut Confirm) {
    if let Some(first) = c.consequences.first_mut() {
        *first = "This port may belong to a container. Docker lets other computers reach a container's port past this firewall rule, so they may still get in; Foil cannot promise they are kept out.".into();
    }
    c.question = c
        .question
        .replace(" to other computers?", "? It may belong to a container.");
}

/// Carry out `act`, blocking: for a firewall change the password prompt
/// appears first. `Ok(Some(note))` when something was left as it is.
pub fn perform(act: &Act) -> Result<Option<String>, String> {
    if let Act::Software(job) = act {
        // With its steps shown as they come.
        return crate::setup::run(crate::setup::Job::Helper(*job));
    }
    match request(act) {
        Some(r) => {
            let notes = firewall::apply(&r)?;
            Ok((!notes.is_empty()).then(|| notes.join(" ")))
        }
        None => {
            if let Act::StopProcess { name, pid, start } = act {
                let proc = Path::new("/proc");
                let p = exactly(proc, name, *pid, *start)?;
                return report(name, &signal(proc, &[p], std::time::Duration::from_secs(3)))
                    .map(|()| None);
            }
            if let Act::PauseProcess { name, pid, start }
            | Act::ResumeProcess { name, pid, start } = act
            {
                let proc = Path::new("/proc");
                let p = exactly(proc, name, *pid, *start)?;
                let pause = matches!(act, Act::PauseProcess { .. });
                return hold(proc, name, p, pause).map(|()| None);
            }
            let (name, pids) = stopping(act).ok_or("Nothing to do.")?;
            stop(name, pids).map(|()| None)
        }
    }
}

/// One line for after `act` was carried out.
pub fn done(act: &Act) -> String {
    match act {
        Act::Block { targets, .. } => match targets.as_slice() {
            [Target::Port(n, _), ..] => format!("Closed port {n} to other computers."),
            many => format!("Blocked {}.", list(many)),
        },
        Act::Unblock(targets) => format!("Removed the block on {}.", list(targets)),
        Act::UnblockAll => "Removed every block Foil added.".into(),
        Act::FirewallOn => "The firewall is on.".into(),
        Act::Software(job) => crate::setup::Job::Helper(*job).done().into(),
        Act::StopProgram { name } | Act::Stop { name, .. } | Act::StopProcess { name, .. } => {
            format!("Stopped {name}.")
        }
        Act::PauseProcess { name, .. } => format!("Paused {name}."),
        Act::ResumeProcess { name, .. } => format!("{name} runs again."),
    }
}

/// What takes `act` back, when something does.
pub fn undo(act: &Act) -> Option<Act> {
    match act {
        Act::Block { targets, .. } => Some(Act::Unblock(targets.clone())),
        Act::PauseProcess { name, pid, start } => Some(Act::ResumeProcess {
            name: name.clone(),
            pid: *pid,
            start: *start,
        }),
        _ => None,
    }
}

fn list(targets: &[Target]) -> String {
    match targets {
        [one] => firewall::describe(*one),
        [Target::Port(n, _), rest @ ..]
            if rest
                .iter()
                .all(|t| matches!(t, Target::Port(m, _) if m == n)) =>
        {
            format!("port {n}")
        }
        many if many.iter().all(|t| matches!(t, Target::Address(_))) => {
            format!("{} addresses", many.len())
        }
        many => format!("{} blocks", many.len()),
    }
}

/// The confirmation for a firewall change, from the helper's dry run.
fn words(act: &Act, preview: &firewall::Preview) -> Confirm {
    let mut c = Confirm {
        commands: preview.commands.clone(),
        consequences: Vec::new(),
        password: !preview.commands.is_empty(),
        ..Confirm::default()
    };
    let lasts = |keep: bool| {
        if keep {
            "It stays until you remove it under \"Changes Foil made\"."
        } else {
            "It ends when the computer restarts, or sooner when you remove it under \"Changes Foil made\"."
        }
    };
    match act {
        Act::Block { targets, keep } if matches!(targets.first(), Some(Target::Port(..))) => {
            let ports = match targets.as_slice() {
                [Target::Port(n, _), rest @ ..]
                    if rest
                        .iter()
                        .all(|t| matches!(t, Target::Port(m, _) if m == n)) =>
                {
                    format!("port {n}")
                }
                many => format!("{} ports", many.len()),
            };
            c.question = format!("Close {ports} to other computers?");
            c.confirm = "Close port".into();
            c.consequences = vec![
                format!("Other computers can no longer connect to {ports} here."),
                "The program keeps running and still works on this computer itself.".into(),
                lasts(*keep).into(),
            ];
        }
        Act::Block { targets, keep } => {
            let what = list(targets);
            c.question = format!("Block {what}?");
            c.confirm = "Block".into();
            // `ss` closes TCP connections; other traffic that is already
            // flowing (UDP: calls, QUIC) stops only when the helper can also
            // make the firewall forget it (conntrack).
            let all_cut =
                !preview.cut.is_empty() && preview.cut.iter().all(|ip| preview.flows.contains(ip));
            c.consequences = vec![
                format!("No program on this computer can reach {what} any more."),
                if all_cut {
                    "Connections that are open now are closed.".into()
                } else {
                    "Open TCP connections (most web pages) are closed now. Other traffic that is already flowing, such as a call or a stream, may go on until it ends; new connections are blocked.".into()
                },
                lasts(*keep).into(),
            ];
            if targets.len() > 1 {
                c.consequences.push(
                    "This blocks the addresses Foil sees now, not the whole place: a program can still reach it through an address that is not on this list.".into(),
                );
            }
        }
        Act::Unblock(targets) => {
            let what = list(targets);
            c.question = format!("Remove the block on {what}?");
            c.confirm = "Remove block".into();
            c.consequences = vec![format!(
                "{what} can be reached again, as before Foil blocked it."
            )];
        }
        Act::UnblockAll => {
            c.question = "Remove every block Foil added?".into();
            c.confirm = "Remove all".into();
            c.consequences = vec![
                "The firewall goes back to how it was before Foil changed it. Your own rules are not touched.".into(),
            ];
        }
        Act::FirewallOn => {
            c.question = "Turn the firewall on?".into();
            c.confirm = "Turn on".into();
            c.consequences = vec![
                "Other computers can then only connect to what a firewall rule allows.".into(),
                "Programs on this computer keep working. Foil never turns the firewall off.".into(),
            ];
        }
        Act::Software(job) => {
            software_words(*job, &preview.steps, &mut c);
            // Waiting for the scanner runs nothing, but is a step.
            c.password = !preview.steps.is_empty();
        }
        Act::StopProgram { .. }
        | Act::Stop { .. }
        | Act::StopProcess { .. }
        | Act::PauseProcess { .. }
        | Act::ResumeProcess { .. } => {}
    }
    c.consequences.extend(preview.notes.iter().cloned());
    if preview.set_up && c.password {
        c.consequences.push(if matches!(act, Act::Software(_)) {
            "First use: Foil sets up its helper, the small program that does this for it, so your password is asked twice this once.".into()
        } else {
            "First use: Foil sets up its firewall helper, so your password is asked twice this once.".into()
        });
    }
    if !c.password {
        c.consequences.push("Nothing needs to change.".into());
    }
    c
}

/// What setting up software does, step by step, in plain words.
fn software_words(job: crate::firewall::software::Job, steps: &[Step], c: &mut Confirm) {
    use crate::firewall::software::Job;
    let has = |s: Step| steps.contains(&s);
    let (question, confirm) = match job {
        Job::SetUpScanner if has(Step::InstallClamav) => ("Install the virus scanner?", "Install"),
        Job::SetUpScanner if has(Step::Signatures) => {
            ("Download the virus signatures?", "Download")
        }
        Job::SetUpScanner => ("Start the fast scanner?", "Start"),
        Job::UpdateSignatures => ("Update the virus signatures?", "Update"),
        Job::InstallFirewall if has(Step::InstallUfw) => {
            ("Install the firewall and turn it on?", "Install")
        }
        Job::InstallFirewall => ("Turn the firewall on?", "Turn on"),
    };
    c.question = question.into();
    c.confirm = confirm.into();
    for s in steps {
        c.consequences.push(
            match (s, job) {
                (Step::PackageLists, _) => "This computer has no list of available software yet, because it has not been updated since it was installed. Foil downloads that list first (a few MB); nothing that is installed changes.",
                (Step::InstallClamav, _) => "Foil installs ClamAV, the free virus scanner, from Arch Linux's own software servers (about 30 MB to download).",
                (Step::Signatures, Job::UpdateSignatures) => "It downloads the newest virus signatures from ClamAV's servers: usually a few MB.",
                (Step::Signatures, _) => "It downloads the virus signatures, what the scanner recognises viruses by, from ClamAV's servers: about 170 MB, which can take several minutes.",
                (Step::Services, _) => "It starts ClamAV's two background services: one keeps the signatures up to date by itself, the other makes scans much faster. Both start with the computer from now on.",
                (Step::WaitScanner, _) => "The fast scanner then takes a minute or so to load the signatures.",
                (Step::InstallUfw, _) => "Foil installs ufw, the firewall Omarchy uses, from Arch Linux's own software servers (well under 1 MB).",
                (Step::FirewallOn, _) => "It turns the firewall on: other computers can then only connect to what a firewall rule allows. Programs on this computer keep working.",
                (Step::FirewallService, _) => "The firewall starts with the computer from now on. Foil never turns it off.",
            }
            .into(),
        );
    }
    if !steps.is_empty() {
        c.consequences.push(
            "You can keep using Foil meanwhile; the list shows how far it got, and the verdict updates by itself when it is done.".into(),
        );
    }
}

fn stop_words(name: &str, copies: usize) -> Confirm {
    Confirm {
        question: format!("Stop {name}?"),
        consequences: vec![
            if copies == 1 {
                format!("{name} closes now, with its connections.")
            } else {
                format!("All {copies} running parts of {name} close now, with their connections.")
            },
            "Anything not saved in it is lost.".into(),
            "It may start again by itself or at the next login. Foil cannot undo this; start the program again to get it back.".into(),
        ],
        commands: Vec::new(),
        confirm: format!("Stop {name}"),
        password: false,
        irreversible: true,
    }
}

fn pause_words(name: &str) -> Confirm {
    Confirm {
        question: format!("Pause {name}?"),
        consequences: vec![
            format!("{name} stands still: it uses no processor, and sends and answers nothing."),
            "It keeps its memory, its open files and its connections, and nothing in it is lost. Its window stops responding until you resume it.".into(),
            "Resume lets it run on from where it was. A restart of the computer ends it like any other program.".into(),
        ],
        commands: Vec::new(),
        confirm: format!("Pause {name}"),
        password: false,
        irreversible: false,
    }
}

fn resume_words(name: &str) -> Confirm {
    Confirm {
        question: format!("Resume {name}?"),
        consequences: vec![format!(
            "{name} runs on from where it was paused, with its connections."
        )],
        commands: Vec::new(),
        confirm: format!("Resume {name}"),
        password: false,
        irreversible: false,
    }
}

/// Hold a process still (SIGSTOP) or let it run again (SIGCONT), and check
/// that it took.
fn hold(proc: &Path, name: &str, p: Proc, pause: bool) -> Result<(), String> {
    let sent = Command::new("/usr/bin/kill")
        .arg(if pause { "-STOP" } else { "-CONT" })
        .arg("--")
        .arg(p.pid.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let verb = if pause { "pause" } else { "resume" };
    if !sent {
        return Err(format!("Could not {verb} {name} (process {}).", p.pid));
    }
    // The kernel changes its state at once; give it a moment all the same.
    let until = std::time::Instant::now() + std::time::Duration::from_millis(500);
    loop {
        match stat(proc, p.pid) {
            Some((_, state, start)) if start == p.start => {
                if (state == 'T') == pause {
                    return Ok(());
                }
            }
            _ => return Err(format!("{name} is not running any more.")),
        }
        if std::time::Instant::now() >= until {
            return Err(format!("{name} (process {}) did not {verb}.", p.pid));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Programs the desktop itself stands on: stopping one ends the session,
/// locks the user out of the screen or leaves them without a prompt. A
/// trailing `*`: every name that starts so; around: every name with it.
const SESSION: &[&str] = &[
    "systemd",
    "(sd-pam)",
    "Hyprland",
    "Xwayland",
    "dbus-broker",
    "dbus-daemon",
    "dbus-broker-launch",
    "foil",
    "pipewire",
    "pipewire-pulse",
    "wireplumber",
    "uwsm",
    "sddm",
    "login",
    "xdg-desktop-portal*",
    "xdg-document-portal",
    "xdg-permission-store",
    "gnome-keyring-daemon",
    "hypridle",
    "hyprlock",
    "hyprpaper",
    "waybar",
    "mako",
    "walker",
    "elephant",
    "swayosd-server",
    "quickshell",
    "qs",
    "*polkit*",
    "gpg-agent",
    "ssh-agent",
];

/// The kernel keeps 15 bytes of a program's name (`/proc/<pid>/comm`).
fn comm(name: &str) -> &str {
    let mut end = name.len().min(15);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// `name`, as the kernel shows it, is one of the desktop's own programs.
fn session(name: &str) -> bool {
    SESSION.iter().any(|entry| {
        if let Some(part) = entry.strip_prefix('*').and_then(|e| e.strip_suffix('*')) {
            name.to_ascii_lowercase().contains(part)
        } else if let Some(prefix) = entry.strip_suffix('*') {
            name.starts_with(comm(prefix))
        } else {
            name == *entry || name == comm(entry)
        }
    })
}

/// One process, as it was when Foil picked it: the start time tells it
/// from a later process that got the same number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Proc {
    pid: u32,
    start: u64,
}

/// The name, state and start time (clock ticks after boot) of a process,
/// from `/proc/<pid>/stat`. `None` when it is gone.
fn stat(proc: &Path, pid: u32) -> Option<(String, char, u64)> {
    let text = std::fs::read_to_string(proc.join(pid.to_string()).join("stat")).ok()?;
    // "pid (name) S ppid …": the name may itself hold spaces and brackets.
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let name = text.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    let state = rest.first()?.chars().next()?;
    // Field 22 of the line; the first after the name is field 3.
    let start = rest.get(19)?.parse().ok()?;
    Some((name, state, start))
}

/// Still the same process, and not just a finished one waiting to be
/// collected.
fn alive(proc: &Path, p: Proc) -> bool {
    stat(proc, p.pid)
        .is_some_and(|(_, state, start)| start == p.start && state != 'Z' && state != 'X')
}

/// The processes of this program that hold a network socket now.
fn holders(name: &str) -> Vec<u32> {
    let snap = crate::net::snapshot_from(Path::new("/proc"));
    let mut pids: Vec<u32> = snap
        .sockets
        .iter()
        .filter(|s| s.process.as_deref() == Some(name))
        .filter_map(|s| s.pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// The user's own processes to stop: `pids` when given, else every one of
/// `holders`; each still named `name`, still holding a socket (in
/// `holders`), and not Foil itself. Refuses names Foil cannot or should not
/// stop.
fn running(
    proc: &Path,
    name: &str,
    pids: Option<&[u32]>,
    holders: &[u32],
) -> Result<Vec<Proc>, String> {
    if name.is_empty() || name == "system" {
        return Err("This belongs to the system, not to you, so Foil cannot stop it.".into());
    }
    if session(name) {
        return Err(format!(
            "{name} is part of the desktop itself. Stopping it would end your session."
        ));
    }
    let me = std::fs::metadata(proc.join("self")).map(|m| m.uid()).ok();
    let own = std::process::id();
    let mut out: Vec<Proc> = Vec::new();
    for &pid in pids.unwrap_or(holders) {
        if pid <= 1 || pid == own || !holders.contains(&pid) {
            continue;
        }
        let mine = std::fs::metadata(proc.join(pid.to_string()))
            .map(|m| m.uid())
            .ok()
            == me;
        if let Some((n, state, start)) = stat(proc, pid)
            && mine
            && n == name
            && state != 'Z'
            && !out.iter().any(|p| p.pid == pid)
        {
            out.push(Proc { pid, start });
        }
    }
    if out.is_empty() {
        return Err(format!("{name} is not running as you any more."));
    }
    out.sort_unstable_by_key(|p| p.pid);
    Ok(out)
}

/// The one process a `StopProcess` is about: still running as this user,
/// still named `name` and started at `start`, not Foil itself, and not part
/// of the desktop.
fn exactly(proc: &Path, name: &str, pid: u32, start: u64) -> Result<Proc, String> {
    if session(name) {
        return Err(format!(
            "{name} is part of the desktop itself. Stopping it would end your session."
        ));
    }
    let me = std::fs::metadata(proc.join("self")).map(|m| m.uid()).ok();
    let mine = std::fs::metadata(proc.join(pid.to_string()))
        .map(|m| m.uid())
        .ok()
        == me;
    match stat(proc, pid) {
        _ if pid <= 1 || pid == std::process::id() => Err(format!("Foil cannot stop {name}.")),
        Some((n, state, s)) if n == name && s == start && state != 'Z' => {
            if mine {
                Ok(Proc { pid, start })
            } else {
                Err(format!(
                    "{name} runs as another user, so only the administrator can stop it."
                ))
            }
        }
        _ => Err(format!("{name} is not running any more.")),
    }
}

/// What became of each process asked to stop.
#[derive(Debug, Default, PartialEq, Eq)]
struct Stopped {
    /// Gone now (also those that were gone before the signal).
    gone: Vec<u32>,
    /// Still running after the wait.
    running: Vec<u32>,
    /// The signal could not be sent, and they still run.
    refused: Vec<u32>,
}

/// Ask each process to stop (SIGTERM), checking right before that it is
/// still the same one, then wait up to `wait` for them to go.
fn signal(proc: &Path, procs: &[Proc], wait: std::time::Duration) -> Stopped {
    let mut out = Stopped::default();
    let mut sent = Vec::new();
    for &p in procs {
        if !alive(proc, p) {
            // Exited, or the number now belongs to another process.
            out.gone.push(p.pid);
            continue;
        }
        let ok = Command::new("/usr/bin/kill")
            .arg("-TERM")
            .arg("--")
            .arg(p.pid.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            sent.push(p);
        } else if alive(proc, p) {
            out.refused.push(p.pid);
        } else {
            out.gone.push(p.pid);
        }
    }
    let until = std::time::Instant::now() + wait;
    while sent.iter().any(|p| alive(proc, *p)) && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    for p in sent {
        if alive(proc, p) {
            out.running.push(p.pid);
        } else {
            out.gone.push(p.pid);
        }
    }
    out.gone.sort_unstable();
    out
}

/// The outcome in plain words: `Ok` only when every process is gone.
fn report(name: &str, s: &Stopped) -> Result<(), String> {
    let list = |pids: &[u32]| {
        pids.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut said = Vec::new();
    if !s.refused.is_empty() {
        said.push(format!(
            "Could not stop {name} (process {}).",
            list(&s.refused)
        ));
    }
    if !s.running.is_empty() {
        said.push(format!(
            "{name} (process {}) was asked to stop but is still running; it may need a moment to close, or close it in its own window.",
            list(&s.running)
        ));
    }
    if said.is_empty() {
        return Ok(());
    }
    if !s.gone.is_empty() {
        said.insert(0, format!("Stopped process {}.", list(&s.gone)));
    }
    Err(said.join(" "))
}

fn stop(name: &str, pids: Option<&[u32]>) -> Result<(), String> {
    let proc = Path::new("/proc");
    let procs = running(proc, name, pids, &holders(name))?;
    report(
        name,
        &signal(proc, &procs, std::time::Duration::from_secs(3)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{Preview, Proto};

    fn ip(s: &str) -> Target {
        Target::address(s).unwrap()
    }

    #[test]
    fn a_pause_can_be_taken_back_and_a_stop_cannot() {
        let pause = Act::PauseProcess {
            name: "tool".into(),
            pid: 4242,
            start: 9,
        };
        let c = sample(&pause);
        assert_eq!(c.question, "Pause tool?");
        assert!(!c.irreversible && !c.password);
        assert!(
            c.consequences
                .iter()
                .any(|s| s.contains("nothing in it is lost"))
        );
        assert_eq!(
            undo(&pause),
            Some(Act::ResumeProcess {
                name: "tool".into(),
                pid: 4242,
                start: 9,
            })
        );
        assert_eq!(done(&pause), "Paused tool.");
        let stop = Act::StopProcess {
            name: "tool".into(),
            pid: 4242,
            start: 9,
        };
        assert!(sample(&stop).irreversible);
        assert_eq!(undo(&stop), None);
    }

    #[test]
    fn a_process_of_ones_own_is_held_still_and_let_go() {
        // A real child of the test: paused, seen as paused, resumed.
        let mut child = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
        let proc = Path::new("/proc");
        let (name, _, start) = stat(proc, child.id()).unwrap();
        let p = exactly(proc, &name, child.id(), start).unwrap();
        hold(proc, &name, p, true).unwrap();
        assert_eq!(stat(proc, child.id()).unwrap().1, 'T');
        hold(proc, &name, p, false).unwrap();
        assert_ne!(stat(proc, child.id()).unwrap().1, 'T');
        child.kill().unwrap();
        child.wait().unwrap();
        // Gone: there is nothing to hold any more.
        assert!(hold(proc, &name, p, true).is_err());
    }

    #[test]
    fn a_block_says_what_stops_and_how_long() {
        let p = Preview {
            commands: vec!["ufw prepend deny out to 203.0.113.7 comment foil:boot:x".into()],
            cut: vec!["203.0.113.7".into()],
            flows: vec!["203.0.113.7".into()],
            notes: vec![],
            set_up: false,
            steps: vec![],
        };
        let c = words(
            &Act::Block {
                targets: vec![ip("203.0.113.7")],
                keep: false,
            },
            &p,
        );
        assert_eq!(c.question, "Block 203.0.113.7?");
        assert!(c.password && !c.irreversible);
        assert!(c.consequences[0].contains("No program on this computer can reach 203.0.113.7"));
        assert!(c.consequences.iter().any(|s| s.contains("restarts")));
        assert_eq!(c.commands, p.commands);
        let kept = words(
            &Act::Block {
                targets: vec![ip("203.0.113.7")],
                keep: true,
            },
            &p,
        );
        assert!(
            kept.consequences
                .iter()
                .any(|s| s.contains("until you remove it"))
        );
    }

    #[test]
    fn a_place_block_admits_it_is_not_the_whole_place() {
        let p = Preview {
            commands: vec!["a".into(), "b".into()],
            ..Preview::default()
        };
        let c = words(
            &Act::Block {
                targets: vec![ip("203.0.113.7"), ip("203.0.113.8")],
                keep: true,
            },
            &p,
        );
        assert_eq!(c.question, "Block 2 addresses?");
        assert!(
            c.consequences
                .iter()
                .any(|s| s.contains("not the whole place"))
        );
    }

    #[test]
    fn a_port_block_says_the_program_keeps_working() {
        let p = Preview {
            commands: vec!["a".into(), "b".into()],
            ..Preview::default()
        };
        let both = vec![
            Target::Port(7073, Proto::Tcp),
            Target::Port(7073, Proto::Udp),
        ];
        let c = words(
            &Act::Block {
                targets: both,
                keep: true,
            },
            &p,
        );
        assert_eq!(c.question, "Close port 7073 to other computers?");
        assert!(c.consequences[1].contains("keeps running"));
    }

    #[test]
    fn nothing_to_change_asks_no_password() {
        let p = Preview {
            notes: vec!["203.0.113.7 is already blocked.".into()],
            ..Preview::default()
        };
        let c = words(
            &Act::Block {
                targets: vec![ip("203.0.113.7")],
                keep: true,
            },
            &p,
        );
        assert!(!c.password);
        assert_eq!(c.consequences.last().unwrap(), "Nothing needs to change.");
    }

    #[test]
    fn stopping_says_it_cannot_be_undone() {
        let c = stop_words("lerd", 1);
        assert!(c.irreversible && !c.password);
        assert!(c.consequences.iter().any(|s| s.contains("cannot undo")));
        assert!(stop_words("steam", 3).consequences[0].contains("All 3"));
    }

    #[test]
    fn without_conntrack_a_block_does_not_promise_every_connection_closes() {
        let act = Act::Block {
            targets: vec![ip("203.0.113.7")],
            keep: true,
        };
        let tcp_only = Preview {
            commands: vec!["a".into()],
            cut: vec!["203.0.113.7".into()],
            ..Preview::default()
        };
        let c = words(&act, &tcp_only);
        assert!(
            !c.consequences
                .iter()
                .any(|s| s.starts_with("Connections that are open now are closed"))
        );
        assert!(c.consequences[1].contains("call or a stream"));
        let all = Preview {
            flows: vec!["203.0.113.7".into()],
            ..tcp_only
        };
        assert_eq!(
            words(&act, &all).consequences[1],
            "Connections that are open now are closed."
        );
    }

    #[test]
    fn closing_a_container_port_promises_nothing_it_cannot_keep() {
        let p = Preview {
            commands: vec!["a".into()],
            ..Preview::default()
        };
        let mut c = words(
            &Act::Block {
                targets: vec![Target::Port(8080, Proto::Tcp)],
                keep: false,
            },
            &p,
        );
        container_caveat(&mut c);
        assert_eq!(c.question, "Close port 8080? It may belong to a container.");
        assert!(
            !c.consequences
                .iter()
                .any(|s| s.contains("can no longer connect"))
        );
        assert!(c.consequences[0].contains("Docker"));
    }

    /// A fake /proc: `self`, and processes with a name and start time.
    fn fake_proc(procs: &[(&str, &str, u64)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("self")).unwrap();
        for (pid, name, start) in procs {
            let d = dir.path().join(pid);
            std::fs::create_dir_all(&d).unwrap();
            // Fields 3 to 22, the name holding a space and a bracket.
            let mut fields = vec!["S".to_string()];
            fields.extend((4..22).map(|i| i.to_string()));
            fields.push(start.to_string());
            std::fs::write(
                d.join("stat"),
                format!("{pid} ({name}) {} 0 0\n", fields.join(" ")),
            )
            .unwrap();
        }
        dir
    }

    #[test]
    fn a_stat_line_is_read_whatever_the_name_holds() {
        let dir = fake_proc(&[("4242", "Web Content)", 987_654)]);
        assert_eq!(
            stat(dir.path(), 4242),
            Some(("Web Content)".into(), 'S', 987_654))
        );
        assert_eq!(stat(dir.path(), 4243), None);
    }

    #[test]
    fn only_the_processes_behind_the_socket_are_stopped() {
        let dir = fake_proc(&[
            ("1", "node", 1),
            ("4242", "node", 100),
            ("4243", "node", 200),
            ("4244", "node", 300),
            ("5000", "steam", 400),
        ]);
        let pids =
            |r: Result<Vec<Proc>, String>| r.map(|v| v.iter().map(|p| p.pid).collect::<Vec<_>>());
        // 4244 is a node process with no socket: never touched.
        let holders = [1, 4242, 4243, 5000];
        assert_eq!(
            pids(running(dir.path(), "node", None, &holders)),
            Ok(vec![4242, 4243])
        );
        // Named exactly: only that one, and only if it still holds a socket
        // and is still that program.
        assert_eq!(
            running(dir.path(), "node", Some(&[4243]), &holders),
            Ok(vec![Proc {
                pid: 4243,
                start: 200
            }])
        );
        assert!(running(dir.path(), "node", Some(&[4244]), &holders).is_err());
        assert!(running(dir.path(), "node", Some(&[5000]), &holders).is_err());
        assert!(running(dir.path(), "node", Some(&[1]), &holders).is_err());
        assert!(
            running(dir.path(), "postgres", None, &holders)
                .unwrap_err()
                .contains("not running")
        );
        assert!(
            running(dir.path(), "system", None, &holders)
                .unwrap_err()
                .contains("belongs to the system")
        );
    }

    #[test]
    fn the_desktops_own_programs_are_never_stopped() {
        for name in [
            "Hyprland",
            "Xwayland",
            "foil",
            "systemd",
            "xdg-desktop-por",
            "gnome-keyring-d",
            "hypridle",
            "hyprlock",
            "waybar",
            "mako",
            "walker",
            "hyprpolkitagent",
            "polkit-gnome-au",
            "gpg-agent",
            "ssh-agent",
            "dbus-broker-lau",
        ] {
            assert!(session(name), "{name}");
            assert!(
                running(Path::new("/nonexistent"), name, None, &[2])
                    .unwrap_err()
                    .contains("end your session"),
                "{name}"
            );
        }
        for name in ["node", "python3", "lerd", "steam", "xdg-open", "makoctl"] {
            assert!(!session(name), "{name}");
        }
        assert_eq!(comm("gnome-keyring-daemon"), "gnome-keyring-d");
    }

    fn sleeper() -> (std::process::Child, Proc) {
        let child = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        let (_, _, start) = stat(Path::new("/proc"), pid).unwrap();
        (child, Proc { pid, start })
    }

    #[test]
    fn stopping_a_process_that_already_went_is_not_a_failure() {
        let proc = Path::new("/proc");
        let mut gone = Command::new("/usr/bin/true").spawn().unwrap();
        let pid = gone.id();
        gone.wait().unwrap();
        let (mut child, alive_one) = sleeper();
        let s = signal(
            proc,
            &[Proc { pid, start: 1 }, alive_one],
            std::time::Duration::from_secs(5),
        );
        child.wait().unwrap();
        let mut both = vec![pid, alive_one.pid];
        both.sort_unstable();
        assert_eq!(
            s,
            Stopped {
                gone: both,
                ..Stopped::default()
            }
        );
        assert_eq!(report("sleep", &s), Ok(()));
    }

    #[test]
    fn a_number_now_used_by_another_process_is_not_signalled() {
        let (mut child, p) = sleeper();
        // Same number, another start: not the process Foil picked.
        let s = signal(
            Path::new("/proc"),
            &[Proc {
                start: p.start + 1,
                ..p
            }],
            std::time::Duration::from_millis(10),
        );
        assert_eq!(s.gone, [p.pid]);
        assert!(
            alive(Path::new("/proc"), p),
            "the other process was left alone"
        );
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn what_did_not_stop_is_said_per_process() {
        let s = Stopped {
            gone: vec![10],
            running: vec![11],
            refused: vec![12],
        };
        let said = report("node", &s).unwrap_err();
        assert!(said.contains("Stopped process 10."));
        assert!(said.contains("node (process 11) was asked to stop but is still running"));
        assert!(said.contains("Could not stop node (process 12)."));
    }

    #[test]
    fn setting_up_software_says_each_step_its_size_and_the_password() {
        use crate::firewall::software::Job;
        let ask = |job: Job, steps: Vec<Step>| {
            let p = Preview {
                commands: steps.iter().filter_map(|s| s.command_line()).collect(),
                steps,
                ..Preview::default()
            };
            words(&Act::Software(job), &p)
        };
        let all = ask(
            Job::SetUpScanner,
            vec![
                Step::InstallClamav,
                Step::Signatures,
                Step::Services,
                Step::WaitScanner,
            ],
        );
        assert_eq!(all.question, "Install the virus scanner?");
        assert_eq!(all.confirm, "Install");
        assert!(all.password);
        assert_eq!(
            all.commands,
            [
                "/usr/bin/pacman -S --needed --noconfirm clamav",
                "/usr/bin/freshclam",
                "/usr/bin/systemctl enable --now clamav-freshclam.service clamav-daemon.service",
            ]
        );
        let said = all.consequences.join(" ");
        for words in [
            "about 30 MB",
            "about 170 MB",
            "start with the computer",
            "keep using Foil",
        ] {
            assert!(said.contains(words), "{words}: {said}");
        }
        // A computer that never updated: the list of software comes first,
        // and the confirmation says so.
        let fresh = ask(
            Job::SetUpScanner,
            vec![
                Step::PackageLists,
                Step::InstallClamav,
                Step::Signatures,
                Step::Services,
                Step::WaitScanner,
            ],
        );
        assert_eq!(fresh.question, "Install the virus scanner?");
        assert_eq!(fresh.commands[0], "/usr/bin/pacman -Sy");
        assert!(fresh.consequences[0].contains("no list of available software yet"));
        let sigs = ask(
            Job::SetUpScanner,
            vec![Step::Signatures, Step::Services, Step::WaitScanner],
        );
        assert_eq!(sigs.question, "Download the virus signatures?");
        let start = ask(Job::SetUpScanner, vec![Step::Services, Step::WaitScanner]);
        assert_eq!(start.question, "Start the fast scanner?");
        assert!(start.password);
        let update = ask(Job::UpdateSignatures, vec![Step::Signatures]);
        assert_eq!(update.question, "Update the virus signatures?");
        assert!(update.consequences[0].contains("a few MB"));
        let fw = ask(
            Job::InstallFirewall,
            vec![Step::InstallUfw, Step::FirewallOn, Step::FirewallService],
        );
        assert_eq!(fw.question, "Install the firewall and turn it on?");
        assert!(fw.consequences.join(" ").contains("never turns it off"));
        // Nothing left to do: nothing to confirm, no password.
        let none = ask(Job::SetUpScanner, vec![]);
        assert!(!none.password);
        assert!(
            none.consequences
                .contains(&"Nothing needs to change.".to_string())
        );
        // No consequence tells the person to type a command.
        for c in [all, sigs, start, update, fw] {
            for line in c.consequences {
                assert!(!line.contains("sudo") && !line.contains("run "), "{line}");
            }
        }
    }
}
