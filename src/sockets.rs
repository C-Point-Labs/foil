//! Which process holds which network socket.
//!
//! The kernel tells it one way only: the links in `/proc/<pid>/fd`, one for
//! every file a process has open. A desktop has tens of thousands of those
//! and a few hundred network sockets, and reading them all takes longer than
//! everything else a look at the network does. So what was found is kept
//! (`Holders`), and at the next look only
//!
//! - what is known is read again, one link for each socket: a socket that
//!   was closed since is never passed on as still held;
//! - processes that are new are read whole;
//! - a new connection is looked for, first with the processes that hold
//!   others (a browser opens its next one), then everywhere.
//!
//! A new socket that listens has everything read again: more than one
//! process can hold it. What this cannot see is a socket handed from one
//! running process to another, so everything is read again every `RESYNC`
//! too. The signs of a remote shell do not go through here: `procs` reads
//! the files of shells and interpreters itself, at every look.

use crate::net::Socket;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long what is known is followed before everything is read again.
const RESYNC: Duration = Duration::from_secs(600);

/// The network sockets each process holds, as inodes, by process id.
pub type Held = BTreeMap<u32, Vec<u64>>;

#[derive(Default)]
struct Holders {
    /// When everything was last read; `None`: never.
    walked: Option<Instant>,
    /// The processes there were at the last look.
    pids: HashSet<u32>,
    /// Per process, the number of each open file that is a network socket,
    /// with its inode.
    held: BTreeMap<u32, Vec<(u32, u64)>>,
    /// The sockets there were at the last look.
    known: HashSet<u64>,
    /// Of those, the ones no process Foil may look into holds.
    nobody: HashSet<u64>,
}

/// What a look needs to know of a socket.
#[derive(Clone, Copy)]
struct Want {
    /// It listens, or takes what anyone sends: several processes may hold it.
    shared: bool,
    /// It was made by the user Foil runs as.
    own: bool,
}

/// Who holds `sockets`, as far as Foil may look into the processes. `proc`
/// is `/proc`, or a folder like it in a test.
pub fn held(proc: &Path, sockets: &[Socket]) -> Held {
    use std::os::unix::fs::MetadataExt;
    static HOLDERS: Mutex<Option<Holders>> = Mutex::new(None);
    // Root may look into every process.
    let me = std::fs::metadata("/proc/self")
        .ok()
        .map(|m| m.uid())
        .filter(|uid| *uid != 0);
    let now = Instant::now();
    if proc == Path::new("/proc") {
        let mut h = HOLDERS.lock().unwrap_or_else(|e| e.into_inner());
        let h = h.get_or_insert_default();
        h.look(proc, sockets, me, now);
        h.inodes()
    } else {
        let mut h = Holders::default();
        h.look(proc, sockets, me, now);
        h.inodes()
    }
}

/// The inode behind a link in `/proc/<pid>/fd`, when it is a socket.
pub fn inode_of(link: &Path) -> Option<u64> {
    std::fs::read_link(link)
        .ok()?
        .to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The numbers a folder's entries are named by: process ids, open files.
fn numbers(dir: &Path) -> impl Iterator<Item = u32> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
}

impl Holders {
    fn inodes(&self) -> Held {
        let inodes = |fds: &Vec<(u32, u64)>| {
            let mut v: Vec<u64> = fds.iter().map(|(_, i)| *i).collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        self.held.iter().map(|(p, fds)| (*p, inodes(fds))).collect()
    }

    /// `me`: the user Foil runs as; `None` for one who may see everything.
    fn look(&mut self, proc: &Path, sockets: &[Socket], me: Option<u32>, now: Instant) {
        // A socket without an inode has no process any more (a closed
        // connection counting down) or never had one (the kernel's own).
        let wanted: HashMap<u64, Want> = sockets
            .iter()
            .filter(|s| s.inode != 0)
            .map(|s| {
                let want = Want {
                    shared: s.takes_from_anyone(),
                    own: me.is_none_or(|me| s.uid == me),
                };
                (s.inode, want)
            })
            .collect();
        let pids: HashSet<u32> = numbers(proc).collect();
        let current = self
            .walked
            .is_some_and(|t| now.saturating_duration_since(t) < RESYNC);
        if !(current && self.follow(proc, &wanted, &pids)) {
            self.held.clear();
            for pid in &pids {
                self.read(proc, *pid, &wanted);
            }
            self.walked = Some(now);
        }
        let mut nobody: HashSet<u64> = wanted.keys().copied().collect();
        for (_, inode) in self.held.values().flatten() {
            nobody.remove(inode);
        }
        self.nobody = nobody;
        self.known = wanted.into_keys().collect();
        self.pids = pids;
    }

    /// Take in the network sockets one process holds now.
    fn read(&mut self, proc: &Path, pid: u32, wanted: &HashMap<u64, Want>) {
        let dir = proc.join(pid.to_string()).join("fd");
        let fds: Vec<(u32, u64)> = numbers(&dir)
            .filter_map(|fd| Some((fd, inode_of(&dir.join(fd.to_string()))?)))
            .filter(|(_, inode)| wanted.contains_key(inode))
            .collect();
        if fds.is_empty() {
            self.held.remove(&pid);
        } else {
            self.held.insert(pid, fds);
        }
    }

    /// Bring what is known up to date. False when only reading everything
    /// can tell who holds what.
    fn follow(&mut self, proc: &Path, wanted: &HashMap<u64, Want>, pids: &HashSet<u32>) -> bool {
        if (wanted.iter()).any(|(i, w)| w.shared && !self.known.contains(i)) {
            return false;
        }
        // Also one that just closed its last connection: programs that
        // connect do so again.
        let likely: Vec<u32> = self.held.keys().rev().copied().collect();
        self.held.retain(|pid, fds| {
            let dir = proc.join(pid.to_string()).join("fd");
            fds.retain(|(fd, inode)| {
                wanted.contains_key(inode) && inode_of(&dir.join(fd.to_string())) == Some(*inode)
            });
            !fds.is_empty()
        });
        let new: Vec<u32> = pids.difference(&self.pids).copied().collect();
        for pid in new {
            self.read(proc, pid, wanted);
        }
        let mut missing: HashSet<u64> = wanted
            .keys()
            .filter(|i| !self.nobody.contains(i))
            .copied()
            .collect();
        for (_, inode) in self.held.values().flatten() {
            missing.remove(inode);
        }
        for pid in likely {
            if missing.is_empty() {
                break;
            }
            self.read(proc, pid, wanted);
            for (_, inode) in self.held.get(&pid).into_iter().flatten() {
                missing.remove(inode);
            }
        }
        // A connection another user made is that user's program's: Foil may
        // not look into it, and looking everywhere would not find it.
        !missing.iter().any(|i| wanted[i].own)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Proto;
    use std::os::unix::fs::symlink;

    const ME: u32 = 1000;

    fn socket(inode: u64, state: u8, uid: u32) -> Socket {
        Socket {
            proto: Proto::Tcp,
            local: "192.168.1.5".parse().unwrap(),
            local_port: 40_000,
            remote: "203.0.113.9".parse().unwrap(),
            remote_port: 443,
            state,
            uid,
            inode,
            process: None,
            pid: None,
            shielded: false,
            server: false,
        }
    }
    fn connection(inode: u64) -> Socket {
        socket(inode, 0x01, ME)
    }
    fn listener(inode: u64) -> Socket {
        socket(inode, 0x0A, ME)
    }

    struct Proc(tempfile::TempDir);

    impl Proc {
        fn new() -> Proc {
            Proc(tempfile::tempdir().unwrap())
        }
        fn open(&self, pid: u32, fd: u32, inode: u64) {
            let dir = self.0.path().join(format!("{pid}/fd"));
            std::fs::create_dir_all(&dir).unwrap();
            symlink(format!("socket:[{inode}]"), dir.join(fd.to_string())).unwrap();
        }
        fn close(&self, pid: u32, fd: u32) {
            std::fs::remove_file(self.0.path().join(format!("{pid}/fd/{fd}"))).unwrap();
        }
        fn end(&self, pid: u32) {
            std::fs::remove_dir_all(self.0.path().join(pid.to_string())).unwrap();
        }
    }

    fn look(h: &mut Holders, p: &Proc, sockets: &[Socket], now: Instant) -> Vec<(u32, Vec<u64>)> {
        h.look(p.0.path(), sockets, Some(ME), now);
        h.inodes().into_iter().collect()
    }

    #[test]
    fn what_is_known_is_followed_without_reading_everything() {
        let (p, mut h, t) = (Proc::new(), Holders::default(), Instant::now());
        p.open(10, 3, 100);
        p.open(20, 4, 200);
        p.open(20, 5, 9999); // not to the network
        let first = [connection(100), connection(200)];
        assert_eq!(
            look(&mut h, &p, &first, t),
            [(10, vec![100]), (20, vec![200])]
        );
        // The same browser opens another connection, and closes one.
        p.close(20, 4);
        p.open(20, 7, 201);
        let next = [connection(100), connection(201)];
        assert_eq!(
            look(&mut h, &p, &next, t + Duration::from_secs(2)),
            [(10, vec![100]), (20, vec![201])]
        );
        // A program that just started, and one that ended.
        p.end(10);
        p.open(30, 3, 300);
        let last = [connection(201), connection(300)];
        assert_eq!(
            look(&mut h, &p, &last, t + Duration::from_secs(4)),
            [(20, vec![201]), (30, vec![300])]
        );
        assert_eq!(h.walked, Some(t), "none of that took reading everything");
    }

    #[test]
    fn a_program_that_connects_for_the_first_time_is_found() {
        let (p, mut h, t) = (Proc::new(), Holders::default(), Instant::now());
        p.open(10, 3, 100);
        p.open(20, 3, 9999);
        look(&mut h, &p, &[connection(100)], t);
        p.open(20, 4, 200);
        let now = t + Duration::from_secs(2);
        assert_eq!(
            look(&mut h, &p, &[connection(100), connection(200)], now),
            [(10, vec![100]), (20, vec![200])]
        );
    }

    #[test]
    fn a_new_listener_is_shown_with_everyone_who_holds_it() {
        let (p, mut h, t) = (Proc::new(), Holders::default(), Instant::now());
        p.open(10, 3, 9999);
        look(&mut h, &p, &[], t);
        // A server opened a port, then started a worker that shares it.
        p.open(10, 4, 100);
        p.open(11, 4, 100);
        let now = t + Duration::from_secs(2);
        assert_eq!(
            look(&mut h, &p, &[listener(100)], now),
            [(10, vec![100]), (11, vec![100])]
        );
        // The server hands over and ends: the worker still has it.
        p.end(10);
        assert_eq!(
            look(&mut h, &p, &[listener(100)], now + Duration::from_secs(2)),
            [(11, vec![100])]
        );
    }

    #[test]
    fn a_number_used_again_for_another_file_is_not_taken_for_the_socket() {
        let (p, mut h, t) = (Proc::new(), Holders::default(), Instant::now());
        p.open(10, 3, 100);
        p.open(11, 3, 9999);
        look(&mut h, &p, &[connection(100)], t);
        // Handed to another process and closed; the number is in use again.
        p.close(10, 3);
        p.open(10, 3, 9999);
        p.open(11, 4, 100);
        let now = t + Duration::from_secs(2);
        assert_eq!(look(&mut h, &p, &[connection(100)], now), [(11, vec![100])]);
    }

    #[test]
    fn other_users_connections_do_not_have_everything_read_again() {
        let (p, mut h, t) = (Proc::new(), Holders::default(), Instant::now());
        p.open(10, 3, 100);
        look(&mut h, &p, &[connection(100), socket(500, 0x01, 0)], t);
        let now = t + Duration::from_secs(2);
        let sockets = [connection(100), socket(501, 0x01, 0), socket(0, 0x06, 0)];
        assert_eq!(look(&mut h, &p, &sockets, now), [(10, vec![100])]);
        assert_eq!(h.walked, Some(t));
        // One of the user's own that nobody turns out to hold is looked for
        // once, not at every look.
        let sockets = [connection(100), connection(600)];
        look(&mut h, &p, &sockets, now);
        assert_eq!(h.walked, Some(now));
        look(&mut h, &p, &sockets, now + Duration::from_secs(2));
        assert_eq!(h.walked, Some(now));
        // And now and then everything is read again.
        let later = now + RESYNC;
        look(&mut h, &p, &sockets, later);
        assert_eq!(h.walked, Some(later));
    }
}
