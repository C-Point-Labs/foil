//! Programs that have connected to the internet, so the background watch
//! can say when one does for the first time.
//!
//! Once a minute the watch reads which program has an established
//! connection to a public address (`connected`). A program Foil has no note
//! of is told once (`Tracker::look`) and noted in `programs.json` in Foil's
//! state folder: the names of the programs, nothing else. The first look
//! only takes note of what is connected at that moment and tells nothing.
//!
//! Where this stops: a program is known by its name, as the system gives
//! it, so two programs of one name are one. Programs of the system and of
//! other people on this computer have no name Foil may read and count as
//! one ("system"). A connection that opens and closes between two looks is
//! not seen. Only connections count (TCP), as on the map.
//!
//! The note is written only while "Keep a history" is on; without it the
//! watch remembers for as long as it runs. Clearing the history clears the
//! note, and the next look is a first look again.

use crate::net::Snapshot;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Names kept at most. A program can give itself any name; past this many
/// the note starts over, as at the first look.
pub const MAX_PROGRAMS: usize = 5000;
/// A name is at most this long in the note and in what is told.
const MAX_NAME: usize = 32;

pub fn path() -> PathBuf {
    crate::scan::state_dir().join("programs.json")
}

/// Where a program is connected now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    /// One address it is connected to (the lowest, so it is the same one
    /// however the system lists them), with the port there.
    pub address: IpAddr,
    pub port: u16,
    /// How many other public addresses it is connected to.
    pub others: usize,
}

/// A name as Foil writes it: no control characters, not endless.
fn clean(name: &str) -> String {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect();
    if name.trim().is_empty() {
        "?".into()
    } else {
        name.trim().to_string()
    }
}

/// Every program with an established connection to a public address, by
/// name; "system" for the ones Foil may not look at.
pub fn connected(snap: &Snapshot) -> BTreeMap<String, Reach> {
    let mut by: BTreeMap<String, BTreeSet<(IpAddr, u16)>> = BTreeMap::new();
    for s in snap
        .established()
        .filter(|s| crate::geo::is_public(s.remote))
    {
        let name = s.process.as_deref().map_or("system".into(), clean);
        by.entry(name)
            .or_default()
            .insert((s.remote, s.remote_port));
    }
    by.into_iter()
        .filter_map(|(name, to)| {
            let (address, port) = *to.first()?;
            let addresses: BTreeSet<IpAddr> = to.iter().map(|(a, _)| *a).collect();
            Some((
                name,
                Reach {
                    address,
                    port,
                    others: addresses.len() - 1,
                },
            ))
        })
        .collect()
}

/// The programs Foil has seen connected to the internet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    #[serde(default)]
    pub programs: BTreeSet<String>,
}

impl Seen {
    /// `None` when there is no note (yet, or since the history was cleared).
    pub fn load(path: &Path) -> Option<Seen> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        crate::expected::write_private(path, &serde_json::to_vec(self)?)
    }
}

/// Forget which programs were seen: with the rest of the history.
pub fn clear(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// What the watch knows between its looks.
#[derive(Debug, Default)]
pub struct Tracker {
    /// `None` until the first look.
    seen: Option<Seen>,
    /// The note was on disk at the last look.
    on_disk: bool,
}

impl Tracker {
    /// One look: the programs connected `now` that Foil has no note of,
    /// each with where it is connected. They are noted, in the file at
    /// `path` too when `keep` (the history is kept). Nothing at the first
    /// look.
    pub fn look(
        &mut self,
        path: &Path,
        keep: bool,
        now: &BTreeMap<String, Reach>,
    ) -> Vec<(String, Reach)> {
        let file = Seen::load(path);
        if file.is_none() && self.on_disk {
            // The history was cleared: what was noted is forgotten.
            self.seen = None;
        }
        self.on_disk = file.is_some();
        if let Some(file) = &file {
            // With what this watch saw while no history was kept.
            self.seen
                .get_or_insert_with(Seen::default)
                .programs
                .extend(file.programs.iter().cloned());
        }
        let names = || now.keys().cloned().collect::<BTreeSet<String>>();
        let fresh: Vec<(String, Reach)> = match &mut self.seen {
            None => {
                self.seen = Some(Seen { programs: names() });
                Vec::new()
            }
            Some(seen) => {
                let fresh: Vec<(String, Reach)> = now
                    .iter()
                    .filter(|(name, _)| !seen.programs.contains(*name))
                    .map(|(name, reach)| (name.clone(), reach.clone()))
                    .collect();
                seen.programs.extend(fresh.iter().map(|(n, _)| n.clone()));
                if seen.programs.len() > MAX_PROGRAMS {
                    seen.programs = names();
                    Vec::new()
                } else {
                    fresh
                }
            }
        };
        if keep
            && self.seen != file
            && let Some(seen) = &self.seen
        {
            self.on_disk = seen.save(path).is_ok() || self.on_disk;
        }
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach(address: &str) -> Reach {
        Reach {
            address: address.parse().unwrap(),
            port: 443,
            others: 0,
        }
    }

    fn now(programs: &[&str]) -> BTreeMap<String, Reach> {
        programs
            .iter()
            .map(|p| (p.to_string(), reach("8.8.8.8")))
            .collect()
    }

    fn told(fresh: &[(String, Reach)]) -> Vec<&str> {
        fresh.iter().map(|(n, _)| n.as_str()).collect()
    }

    #[test]
    fn the_first_look_takes_note_and_tells_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("foil/programs.json");
        let mut t = Tracker::default();
        assert!(t.look(&p, true, &now(&["firefox", "steam"])).is_empty());
        assert_eq!(
            Seen::load(&p).unwrap().programs,
            ["firefox", "steam"].map(String::from).into()
        );
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Also when nothing is connected at that moment: the note is there,
        // so what connects next is new.
        let q = tmp.path().join("empty/programs.json");
        let mut t = Tracker::default();
        assert!(t.look(&q, true, &now(&[])).is_empty());
        assert_eq!(told(&t.look(&q, true, &now(&["curl"]))), ["curl"]);
    }

    #[test]
    fn a_program_is_told_once_however_often_it_connects() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("programs.json");
        let mut t = Tracker::default();
        t.look(&p, true, &now(&["firefox"]));
        let fresh = t.look(&p, true, &now(&["curl", "firefox"]));
        assert_eq!(fresh, vec![("curl".to_string(), reach("8.8.8.8"))]);
        // Still connected, gone, and back again: nothing more.
        assert!(t.look(&p, true, &now(&["curl", "firefox"])).is_empty());
        assert!(t.look(&p, true, &now(&[])).is_empty());
        assert!(t.look(&p, true, &now(&["curl"])).is_empty());
        // Nor after the watch started again: the note is on disk.
        let mut again = Tracker::default();
        assert!(again.look(&p, true, &now(&["curl", "firefox"])).is_empty());
        assert_eq!(told(&again.look(&p, true, &now(&["ssh"]))), ["ssh"]);
    }

    #[test]
    fn without_a_history_nothing_is_written_and_clearing_it_starts_over() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("programs.json");
        let mut t = Tracker::default();
        assert!(t.look(&p, false, &now(&["firefox"])).is_empty());
        assert_eq!(told(&t.look(&p, false, &now(&["curl"]))), ["curl"]);
        assert!(!p.exists(), "no history: remembered only while it runs");
        assert!(t.look(&p, false, &now(&["curl"])).is_empty());
        // The history is kept again: what it saw meanwhile is noted.
        assert!(t.look(&p, true, &now(&["curl"])).is_empty());
        assert_eq!(
            Seen::load(&p).unwrap().programs,
            ["curl", "firefox"].map(String::from).into()
        );
        // Cleared (the file is gone): the next look is a first look.
        clear(&p).unwrap();
        clear(&p).unwrap();
        assert!(t.look(&p, true, &now(&["wget"])).is_empty());
        assert_eq!(
            Seen::load(&p).unwrap().programs,
            ["wget"].map(String::from).into()
        );
        assert_eq!(told(&t.look(&p, true, &now(&["curl"]))), ["curl"]);
    }

    #[test]
    fn the_note_does_not_grow_without_end() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("programs.json");
        let mut t = Tracker::default();
        t.look(&p, true, &now(&[]));
        let many: Vec<String> = (0..=MAX_PROGRAMS).map(|i| format!("p{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            t.look(&p, true, &now(&many[..MAX_PROGRAMS])).len(),
            MAX_PROGRAMS
        );
        // One name more than Foil keeps: it starts over and tells nothing.
        assert!(t.look(&p, true, &now(&many[MAX_PROGRAMS..])).is_empty());
        assert_eq!(Seen::load(&p).unwrap().programs.len(), 1);
    }

    #[test]
    fn reads_who_is_connected_to_the_internet_from_the_sockets() {
        let socket =
            |process: Option<&str>, remote: &str, port: u16, state: u8| crate::net::Socket {
                proto: crate::net::Proto::Tcp,
                local: "192.168.1.20".parse().unwrap(),
                local_port: 50_000,
                remote: remote.parse().unwrap(),
                remote_port: port,
                state,
                uid: 1000,
                inode: 1,
                process: process.map(String::from),
                pid: Some(7),
                shielded: false,
                server: false,
            };
        let snap = Snapshot {
            sockets: vec![
                socket(Some("curl"), "8.8.8.8", 443, 0x01),
                socket(Some("curl"), "8.8.8.8", 80, 0x01),
                socket(Some("curl"), "5.5.5.5", 443, 0x01),
                // The home network and this computer are not the internet.
                socket(Some("syncthing"), "192.168.1.9", 22000, 0x01),
                socket(Some("psql"), "127.0.0.1", 5432, 0x01),
                // Still being set up: not a connection yet.
                socket(Some("wget"), "8.8.8.8", 443, 0x02),
                // Another user's program has no name Foil may read.
                socket(None, "9.9.9.9", 853, 0x01),
                socket(Some("odd\nname\u{1b}[0m"), "8.8.8.8", 443, 0x01),
            ],
        };
        let who = connected(&snap);
        assert_eq!(
            who.keys().map(String::as_str).collect::<Vec<_>>(),
            ["curl", "oddname[0m", "system"]
        );
        assert_eq!(
            who["curl"],
            Reach {
                address: "5.5.5.5".parse().unwrap(),
                port: 443,
                others: 1,
            }
        );
        assert_eq!(who["system"].port, 853);
    }
}
