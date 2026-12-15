//! Network monitoring from `/proc/net`.
//!
//! Read-only and unprivileged: Foil can name the process behind every socket
//! the user owns; sockets of other users (system services) show as "system".

use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Socket {
    pub proto: Proto,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    /// Kernel state code (TCP: 0x0A = listen, 0x01 = established).
    pub state: u8,
    pub uid: u32,
    pub inode: u64,
    pub process: Option<String>,
    pub pid: Option<u32>,
    /// The firewall keeps other computers out of this listener, so it does
    /// not count as open to the network (`firewall::shield` sets this).
    pub shielded: bool,
}

impl Socket {
    pub fn is_listening(&self) -> bool {
        match self.proto {
            Proto::Tcp => self.state == 0x0A,
            // UDP has no listen state. An unconnected socket on a port below
            // the ephemeral range is a server; above it, usually a client.
            Proto::Udp => {
                self.remote_port == 0
                    && self.remote.is_unspecified()
                    && self.local_port < ephemeral_low()
            }
        }
    }

    pub fn is_established(&self) -> bool {
        self.proto == Proto::Tcp && self.state == 0x01
    }

    /// Listening on every interface (0.0.0.0 or ::), so reachable from the
    /// network unless a firewall blocks it. Binds to one specific address
    /// (loopback, a container bridge) are not counted.
    pub fn is_exposed(&self) -> bool {
        self.is_listening() && self.local.is_unspecified() && !self.shielded
    }

    /// Listening on every interface, whatever the firewall does with it.
    pub fn is_bound_to_all(&self) -> bool {
        self.is_listening() && self.local.is_unspecified()
    }

    pub fn process_label(&self) -> String {
        match (&self.process, self.pid) {
            (Some(n), Some(p)) => format!("{n} ({p})"),
            (Some(n), None) => n.clone(),
            _ if self.uid == 0 => "system (root)".into(),
            _ => "system".into(),
        }
    }
}

/// First port of the kernel's ephemeral (client) port range.
fn ephemeral_low() -> u16 {
    static LOW: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
    *LOW.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse().ok())
            .unwrap_or(32768)
    })
}

pub fn fmt_addr(ip: &IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => format!("{v4}:{port}"),
            None => format!("[{v6}]:{port}"),
        },
    }
}

/// Parse an address like `0100007F:0035` (v4) or a 32-hex-digit v6 address.
fn parse_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(addr, 16).ok()?.swap_bytes(),
        )),
        32 => {
            // Four 32-bit words, each in host (little-endian) byte order.
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let word = u32::from_str_radix(&addr[i * 8..i * 8 + 8], 16).ok()?;
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some((ip, port))
}

/// Parse the text of a `/proc/net/{tcp,tcp6,udp,udp6}` file.
pub fn parse_proc_net(text: &str, proto: Proto) -> Vec<Socket> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                return None;
            }
            let (local, local_port) = parse_addr(f[1])?;
            let (remote, remote_port) = parse_addr(f[2])?;
            Some(Socket {
                proto,
                local,
                local_port,
                remote,
                remote_port,
                state: u8::from_str_radix(f[3], 16).ok()?,
                uid: f[7].parse().ok()?,
                inode: f[9].parse().ok()?,
                process: None,
                pid: None,
                shielded: false,
            })
        })
        .collect()
}

/// Map socket inodes to (pid, process name) for processes we may inspect.
fn socket_owners(proc_root: &Path) -> HashMap<u64, (u32, String)> {
    let mut owners = HashMap::new();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return owners;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        let mut name = None;
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let t = target.to_string_lossy();
            if let Some(inode) = t.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
                && let Ok(inode) = inode.parse()
            {
                let n = name.get_or_insert_with(|| {
                    std::fs::read_to_string(entry.path().join("comm"))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|_| "?".into())
                });
                owners.insert(inode, (pid, n.clone()));
            }
        }
    }
    owners
}

/// The executable of a process, when this user may read it (own processes).
pub fn exe_of(pid: u32) -> Option<String> {
    exe_in(Path::new("/proc"), pid)
}

fn exe_in(proc_root: &Path, pid: u32) -> Option<String> {
    let p = std::fs::read_link(proc_root.join(pid.to_string()).join("exe")).ok()?;
    let s = p.to_string_lossy();
    // A program replaced while it runs (an update) reads "… (deleted)".
    Some(s.trim_end_matches(" (deleted)").to_string())
}

/// The name of the user with this id, from /etc/passwd; the number when
/// the user is not listed there.
pub fn user_name(uid: u32) -> String {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    user_in(&passwd, uid)
}

fn user_in(passwd: &str, uid: u32) -> String {
    passwd
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let id: u32 = f.nth(1)?.parse().ok()?;
            (id == uid && !name.is_empty()).then(|| name.to_string())
        })
        .unwrap_or_else(|| uid.to_string())
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Snapshot {
    pub sockets: Vec<Socket>,
}

impl Snapshot {
    /// Listening sockets, one per protocol/address/port (SO_REUSEPORT
    /// servers open several sockets on the same port).
    pub fn listening(&self) -> impl Iterator<Item = &Socket> {
        let mut seen = std::collections::HashSet::new();
        self.sockets
            .iter()
            .filter(|s| s.is_listening())
            .filter(move |s| seen.insert((s.proto, s.local, s.local_port)))
    }
    pub fn exposed(&self) -> impl Iterator<Item = &Socket> {
        self.listening().filter(|s| s.is_exposed())
    }
    pub fn established(&self) -> impl Iterator<Item = &Socket> {
        self.sockets.iter().filter(|s| s.is_established())
    }
}

/// Take a snapshot of all sockets on this machine.
pub fn snapshot() -> Snapshot {
    let mut snap = snapshot_from(Path::new("/proc"));
    crate::firewall::read().shield(&mut snap);
    snap
}

pub fn snapshot_from(proc_root: &Path) -> Snapshot {
    let mut sockets = Vec::new();
    for (file, proto) in [
        ("tcp", Proto::Tcp),
        ("tcp6", Proto::Tcp),
        ("udp", Proto::Udp),
        ("udp6", Proto::Udp),
    ] {
        if let Ok(text) = std::fs::read_to_string(proc_root.join("net").join(file)) {
            sockets.extend(parse_proc_net(&text, proto));
        }
    }
    let owners = socket_owners(proc_root);
    for s in &mut sockets {
        if let Some((pid, name)) = owners.get(&s.inode) {
            s.pid = Some(*pid);
            s.process = Some(name.clone());
        }
    }
    // Stable order: exposed listeners first, then by port.
    sockets.sort_by_key(|s| (!s.is_exposed(), !s.is_listening(), s.local_port));
    Snapshot { sockets }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22345 1 0000000000000000 100 0 0 10 0\n\
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000 100 0 0 10 0\n\
   2: 0F02000A:A2C4 5DB8D822:01BB 01 00000000:00000000 02:000A7F4E 00000000  1000        0 33333 2 0000000000000000 20 4 30 10 -1\n";

    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 44444 1 0000000000000000 100 0 0 10 0\n\
   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn parses_ipv4() {
        let s = parse_proc_net(TCP, Proto::Tcp);
        assert_eq!(s.len(), 3);
        assert_eq!(fmt_addr(&s[0].local, s[0].local_port), "127.0.0.1:631");
        assert!(s[0].is_listening() && !s[0].is_exposed());
        assert_eq!(fmt_addr(&s[1].local, s[1].local_port), "0.0.0.0:22");
        assert!(s[1].is_exposed());
        assert!(s[2].is_established());
        assert_eq!(fmt_addr(&s[2].local, s[2].local_port), "10.0.2.15:41668");
        assert_eq!(
            fmt_addr(&s[2].remote, s[2].remote_port),
            "34.216.184.93:443"
        );
        assert_eq!(s[2].uid, 1000);
        assert_eq!(s[2].inode, 33333);
    }

    #[test]
    fn parses_ipv6() {
        let s = parse_proc_net(TCP6, Proto::Tcp);
        assert_eq!(fmt_addr(&s[0].local, s[0].local_port), "[::1]:8080");
        assert!(!s[0].is_exposed());
        assert_eq!(fmt_addr(&s[1].local, s[1].local_port), "[::]:80");
        assert!(s[1].is_exposed());
    }

    #[test]
    fn udp_servers_vs_clients_and_reuseport() {
        let udp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
   1: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 100 2 0000000000000000 0\n\
   2: 00000000:A2A9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 101 2 0000000000000000 0\n\
   3: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 102 2 0000000000000000 0\n\
   4: 010011AC:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 103 2 0000000000000000 0\n";
        let snap = Snapshot {
            sockets: parse_proc_net(udp, Proto::Udp),
        };
        assert!(
            !snap.sockets[1].is_listening(),
            "ephemeral port is a client"
        );
        assert_eq!(snap.listening().count(), 2, "reuseport duplicates collapse");
        assert_eq!(
            snap.exposed().count(),
            1,
            "172.17.0.1 bridge bind is not exposed"
        );
    }

    #[test]
    fn ignores_garbage_lines() {
        assert!(parse_proc_net("header\nnot a socket line\n", Proto::Udp).is_empty());
    }

    #[test]
    fn snapshot_from_fake_proc_names_processes() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("net")).unwrap();
        std::fs::write(root.path().join("net/tcp"), TCP).unwrap();
        let p = root.path().join("4242");
        std::fs::create_dir_all(p.join("fd")).unwrap();
        std::fs::write(p.join("comm"), "sshd\n").unwrap();
        std::os::unix::fs::symlink("socket:[11111]", p.join("fd/3")).unwrap();
        let snap = snapshot_from(root.path());
        assert_eq!(snap.sockets.len(), 3);
        let first = &snap.sockets[0];
        assert!(first.is_exposed(), "exposed listeners sort first");
        assert_eq!(first.process_label(), "sshd (4242)");
        assert_eq!(snap.exposed().count(), 1);
        assert_eq!(snap.listening().count(), 2);
        assert_eq!(snap.established().count(), 1);
    }

    #[test]
    fn a_user_is_named_from_passwd_or_by_number() {
        let passwd =
            "root:x:0:0::/root:/bin/bash\npostgres:x:971:971::/var/lib/postgres:/usr/bin/nologin\n";
        assert_eq!(user_in(passwd, 0), "root");
        assert_eq!(user_in(passwd, 971), "postgres");
        assert_eq!(user_in(passwd, 1234), "1234");
    }

    #[test]
    fn an_executable_is_read_from_proc_without_the_deleted_mark() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("77")).unwrap();
        std::os::unix::fs::symlink("/usr/bin/node (deleted)", root.path().join("77/exe")).unwrap();
        assert_eq!(exe_in(root.path(), 77).as_deref(), Some("/usr/bin/node"));
        assert_eq!(exe_in(root.path(), 78), None);
    }

    #[test]
    fn real_proc_does_not_panic() {
        let _ = snapshot();
    }
}
