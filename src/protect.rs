//! What the user can do about what Foil shows: block an address, close a
//! port, turn the firewall on, stop a program, and take each block out
//! again. This is the layer between the window and `firewall`.
//!
//! Every action has a `confirm` text that says in plain words what will
//! happen, with the exact firewall rule, before anything is done. Firewall
//! changes ask for the password (through Foil's helper); stopping one of the
//! user's own programs does not.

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
    /// Stop every running copy of one of the user's own programs.
    StopProgram {
        name: String,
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
        (None, Act::StopProgram { name }) => stop_words(name, 1),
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
        Act::StopProgram { .. } => return None,
    })
}

/// What `act` would do, or the sentence why Foil refuses it. Changes nothing.
pub fn confirm(act: &Act) -> Result<Confirm, String> {
    match request(act) {
        Some(r) => {
            let preview = firewall::preview(&r)?;
            Ok(words(act, &preview))
        }
        None => {
            let Act::StopProgram { name } = act else {
                unreachable!()
            };
            let pids = running(Path::new("/proc"), name)?;
            Ok(stop_words(name, pids.len()))
        }
    }
}

/// Carry out `act`, blocking: for a firewall change the password prompt
/// appears first. `Ok(Some(note))` when something was left as it is.
pub fn perform(act: &Act) -> Result<Option<String>, String> {
    match request(act) {
        Some(r) => {
            let notes = firewall::apply(&r)?;
            Ok((!notes.is_empty()).then(|| notes.join(" ")))
        }
        None => {
            let Act::StopProgram { name } = act else {
                unreachable!()
            };
            stop(name).map(|()| None)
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
        Act::StopProgram { name } => format!("Stopped {name}."),
    }
}

/// What takes `act` back, when something does.
pub fn undo(act: &Act) -> Option<Act> {
    match act {
        Act::Block { targets, .. } => Some(Act::Unblock(targets.clone())),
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
            c.consequences = vec![
                format!("No program on this computer can reach {what} any more."),
                "Connections that are open now are closed.".into(),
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
        Act::StopProgram { .. } => {}
    }
    c.consequences.extend(preview.notes.iter().cloned());
    if preview.set_up && c.password {
        c.consequences.push(
            "First use: Foil sets up its firewall helper, so your password is asked twice this once.".into(),
        );
    }
    if !c.password {
        c.consequences.push("Nothing needs to change.".into());
    }
    c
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

/// Programs the desktop itself stands on: stopping one ends the session.
const SESSION: &[&str] = &[
    "systemd",
    "Hyprland",
    "dbus-broker",
    "dbus-daemon",
    "dbus-broker-lau",
    "foil",
    "pipewire",
    "wireplumber",
    "uwsm",
    "sddm",
    "login",
];

/// The user's own running processes with this name. Refuses names Foil
/// cannot or should not stop.
fn running(proc: &Path, name: &str) -> Result<Vec<u32>, String> {
    if name.is_empty() || name == "system" {
        return Err("This belongs to the system, not to you, so Foil cannot stop it.".into());
    }
    if SESSION.contains(&name) {
        return Err(format!(
            "{name} is part of the desktop itself. Stopping it would end your session."
        ));
    }
    let me = std::fs::metadata(proc.join("self")).map(|m| m.uid()).ok();
    let own = std::process::id();
    let mut pids = Vec::new();
    for entry in std::fs::read_dir(proc).into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let mine = entry.metadata().map(|m| m.uid()).ok() == me;
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if mine && pid != own && pid > 1 && comm.trim_end() == name {
            pids.push(pid);
        }
    }
    if pids.is_empty() {
        return Err(format!("{name} is not running as you any more."));
    }
    pids.sort_unstable();
    Ok(pids)
}

fn stop(name: &str) -> Result<(), String> {
    let pids = running(Path::new("/proc"), name)?;
    let ok = Command::new("/usr/bin/kill")
        .arg("-TERM")
        .arg("--")
        .args(pids.iter().map(u32::to_string))
        .status()
        .is_ok_and(|s| s.success());
    if ok {
        Ok(())
    } else {
        Err(format!("Could not stop {name}."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{Preview, Proto};

    fn ip(s: &str) -> Target {
        Target::address(s).unwrap()
    }

    #[test]
    fn a_block_says_what_stops_and_how_long() {
        let p = Preview {
            commands: vec!["ufw prepend deny out to 203.0.113.7 comment foil:boot:x".into()],
            cut: vec!["203.0.113.7".into()],
            notes: vec![],
            set_up: false,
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
    fn only_the_users_own_ordinary_programs_can_be_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let put = |pid: &str, comm: &str| {
            std::fs::create_dir_all(dir.path().join(pid)).unwrap();
            std::fs::write(dir.path().join(pid).join("comm"), format!("{comm}\n")).unwrap();
        };
        put("self", "foil");
        put("1", "lerd");
        put("4242", "lerd");
        put("4243", "lerd");
        put("5000", "steam");
        std::fs::create_dir_all(dir.path().join("not-a-pid")).unwrap();
        assert_eq!(running(dir.path(), "lerd"), Ok(vec![4242, 4243]));
        assert!(
            running(dir.path(), "postgres")
                .unwrap_err()
                .contains("not running")
        );
        assert!(
            running(dir.path(), "system")
                .unwrap_err()
                .contains("belongs to the system")
        );
        assert!(
            running(dir.path(), "Hyprland")
                .unwrap_err()
                .contains("end your session")
        );
        assert!(running(dir.path(), "foil").is_err());
    }
}
