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
    /// Other computers cannot reach this listener, so it does not count as
    /// open to the network: the firewall keeps them out (`firewall::shield`
    /// sets this), or it listens only on a network for containers here.
    pub shielded: bool,
    /// An unconnected UDP socket on a client port that is known to be a
    /// server all the same: it belongs to the system, has stayed open
    /// across readings, or a firewall rule lets others in to its port
    /// (`snapshot` sets this).
    pub server: bool,
}

impl Socket {
    pub fn is_listening(&self) -> bool {
        match self.proto {
            Proto::Tcp => self.state == 0x0A,
            // UDP has no listen state. An unconnected socket on a port below
            // the ephemeral range is a server; above it, usually a client,
            // unless Foil found out it is a server (`server`).
            Proto::Udp => {
                self.unconnected_udp() && (self.local_port < ephemeral_low() || self.server)
            }
        }
    }

    fn unconnected_udp(&self) -> bool {
        self.proto == Proto::Udp && self.remote_port == 0 && self.remote.is_unspecified()
    }

    pub fn is_established(&self) -> bool {
        self.proto == Proto::Tcp && self.state == 0x01
    }

    /// Listening where other computers can reach it, unless the firewall
    /// keeps them out.
    pub fn is_exposed(&self) -> bool {
        self.listens_to_network() && !self.shielded
    }

    /// Listening on an address other computers can send to: every
    /// interface (0.0.0.0 or ::), or one address on the local network or the
    /// internet. Not this computer's own (loopback) or link-local ones.
    /// Whatever the firewall does with it.
    pub fn listens_to_network(&self) -> bool {
        self.is_listening() && reachable_bind(self.local)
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

/// An address a listener can be bound to that other computers can reach.
fn reachable_bind(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => reachable_bind(IpAddr::V4(v4)),
            None => !v6.is_loopback() && !v6.is_unicast_link_local(),
        },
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
                server: false,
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
    let fw = crate::firewall::read();
    let mut snap = snapshot_from(Path::new("/proc"));
    {
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        let next = mark_servers(
            &mut snap.sockets,
            seen.as_ref().unwrap_or(&HashMap::new()),
            std::time::Instant::now(),
            |port| fw.names_port(port, crate::firewall::Proto::Udp),
        );
        *seen = Some(next);
    }
    fw.shield(&mut snap);
    snap.order();
    snap
}

/// When each unconnected UDP socket on a client port was first seen, by
/// inode: one that stays is a server.
static SEEN: std::sync::Mutex<Option<HashMap<u64, std::time::Instant>>> =
    std::sync::Mutex::new(None);

/// How long an unconnected UDP socket must stay open to count as a server.
/// A client's lasts a moment (one name lookup); a server's, as long as it
/// runs.
const STAYS: std::time::Duration = std::time::Duration::from_secs(5);

/// Mark unconnected UDP sockets on client ports, bound where the network
/// can reach them, as servers when a firewall rule lets others in to their
/// port or they were already there in an earlier reading at least `STAYS`
/// ago. Returns the first sightings to keep for the next reading.
fn mark_servers(
    sockets: &mut [Socket],
    seen: &HashMap<u64, std::time::Instant>,
    now: std::time::Instant,
    named: impl Fn(u16) -> bool,
) -> HashMap<u64, std::time::Instant> {
    let mut next = HashMap::new();
    for s in sockets
        .iter_mut()
        .filter(|s| s.unconnected_udp() && reachable_bind(s.local))
    {
        // Kernel sockets (WireGuard) have no inode to follow, and belong
        // to the system, which `snapshot_from` already counts.
        let first = (s.inode != 0).then(|| {
            *next
                .entry(s.inode)
                .or_insert(*seen.get(&s.inode).unwrap_or(&now))
        });
        let stayed = first.is_some_and(|f| now.saturating_duration_since(f) >= STAYS);
        if stayed || named(s.local_port) {
            s.server = true;
        }
    }
    next
}

/// Interfaces for containers and virtual machines on this computer.
fn bridge(iface: &str) -> bool {
    // Docker names a network of its own "br-" and twelve hex digits.
    let docker_net = iface
        .strip_prefix("br-")
        .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    docker_net
        || [
            "docker", "virbr", "podman", "cni", "lxcbr", "lxdbr", "incusbr",
        ]
        .iter()
        .any(|p| iface.starts_with(p))
}

/// This computer's own addresses, from `/proc/net/fib_trie` (IPv4) and
/// `/proc/net/if_inet6`. `None` when they cannot be read.
fn own_addresses(proc_root: &Path) -> Option<Vec<IpAddr>> {
    let trie = std::fs::read_to_string(proc_root.join("net/fib_trie")).ok()?;
    let mut out = Vec::new();
    let mut last = None;
    for line in trie.lines() {
        let line = line.trim_start();
        if let Some(addr) = line.strip_prefix("|-- ") {
            last = addr.trim().parse::<Ipv4Addr>().ok();
        } else if line.starts_with("/32 host LOCAL")
            && let Some(ip) = last
        {
            out.push(IpAddr::V4(ip));
        }
    }
    let v6 = std::fs::read_to_string(proc_root.join("net/if_inet6")).unwrap_or_default();
    out.extend(v6.lines().filter_map(|l| {
        let hex = l.split_whitespace().next()?;
        Some(IpAddr::V6(Ipv6Addr::from(
            u128::from_str_radix(hex, 16).ok()?,
        )))
    }));
    (!out.is_empty()).then_some(out)
}

/// The IPv4 networks of container and VM bridges, from `/proc/net/route`.
fn bridge_nets(route: &str) -> Vec<(u32, u32)> {
    route
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if !bridge(f.first()?) {
                return None;
            }
            let hex = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::swap_bytes);
            let (net, mask) = (hex(f.get(1)?)?, hex(f.get(7)?)?);
            (mask != 0).then_some((net, mask))
        })
        .collect()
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
    let bridges =
        bridge_nets(&std::fs::read_to_string(proc_root.join("net/route")).unwrap_or_default());
    let own = own_addresses(proc_root);
    for s in &mut sockets {
        if let Some((pid, name)) = owners.get(&s.inode) {
            s.pid = Some(*pid);
            s.process = Some(name.clone());
        }
        // Another user's (a system service's) unconnected UDP socket is a
        // server: the system does not make passing client sockets bound to
        // the network.
        if s.unconnected_udp() && s.process.is_none() && reachable_bind(s.local) {
            s.server = true;
        }
        // Bound to this computer's address on a container network: only
        // those containers can reach it.
        if let IpAddr::V4(v4) = s.local {
            let ip = u32::from(v4);
            if bridges.iter().any(|(net, mask)| ip & mask == *net) {
                s.shielded = true;
            }
        }
        // Bound to an address no network card here has (a service set to
        // listen on a container network that is not up): nobody can reach
        // it.
        let local = match s.local {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(s.local, IpAddr::V4),
            v4 => v4,
        };
        if !local.is_unspecified() && own.as_ref().is_some_and(|own| !own.contains(&local)) {
            s.shielded = true;
        }
    }
    let mut snap = Snapshot { sockets };
    snap.order();
    snap
}

impl Snapshot {
    /// Stable order: exposed listeners first, then by port.
    fn order(&mut self) {
        self.sockets
            .sort_by_key(|s| (!s.is_exposed(), !s.is_listening(), s.local_port));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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

    const UDP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
   1: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 100 2 0000000000000000 0\n\
   2: 00000000:A2A9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 101 2 0000000000000000 0\n\
   3: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 102 2 0000000000000000 0\n\
   4: 010011AC:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 103 2 0000000000000000 0\n\
   5: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 0 2 0000000000000000 0\n\
   6: 00000000:D045 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 105 2 0000000000000000 0\n\
   7: 0100007F:D046 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 106 2 0000000000000000 0\n";

    const ROUTE: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
wlp194s0\t00000000\t01B2A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
wlp194s0\t00B2A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";

    /// A fake /proc with these UDP sockets and routes, where the user owns
    /// inodes 101 (port 41641) and 105 (localsend on 53317).
    fn udp_proc() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("net")).unwrap();
        std::fs::write(root.path().join("net/udp"), UDP).unwrap();
        std::fs::write(root.path().join("net/route"), ROUTE).unwrap();
        for (pid, name, inode) in [("4242", "tailscaled", 101), ("4300", "localsend", 105)] {
            let p = root.path().join(pid);
            std::fs::create_dir_all(p.join("fd")).unwrap();
            std::fs::write(p.join("comm"), format!("{name}\n")).unwrap();
            std::os::unix::fs::symlink(format!("socket:[{inode}]"), p.join("fd/3")).unwrap();
        }
        root
    }

    #[test]
    fn udp_servers_vs_clients_and_reuseport() {
        let root = udp_proc();
        let snap = snapshot_from(root.path());
        let port = |p: u16| snap.sockets.iter().find(|s| s.local_port == p).unwrap();
        assert!(
            !port(41641).is_listening(),
            "a user's high port is a client"
        );
        assert!(
            !port(53317).is_listening(),
            "until it stays or a rule names it"
        );
        assert_eq!(
            snap.exposed().map(|s| s.local_port).collect::<Vec<_>>(),
            [53, 51820],
            "reuseport duplicates collapse; 172.17.0.1 is on Docker's bridge"
        );
        assert!(
            port(51820).is_listening(),
            "a kernel (WireGuard) socket is a server"
        );
        assert!(
            !port(53318).listens_to_network(),
            "loopback is this computer only"
        );
    }

    #[test]
    fn a_high_port_udp_server_counts_once_it_stays_or_a_rule_names_it() {
        let root = udp_proc();
        let t0 = std::time::Instant::now();
        let mut first = snapshot_from(root.path());
        let seen = mark_servers(&mut first.sockets, &HashMap::new(), t0, |_| false);
        assert_eq!(first.exposed().count(), 2, "nothing new on the first look");
        // A moment later, the same sockets: not long enough to tell.
        let mut soon = snapshot_from(root.path());
        let seen = mark_servers(
            &mut soon.sockets,
            &seen,
            t0 + Duration::from_secs(2),
            |_| false,
        );
        assert_eq!(soon.exposed().count(), 2);
        // Still there five seconds on: servers.
        let mut later = snapshot_from(root.path());
        let seen = mark_servers(&mut later.sockets, &seen, t0 + STAYS, |_| false);
        later.order();
        assert_eq!(
            later.exposed().map(|s| s.local_port).collect::<Vec<_>>(),
            [53, 41641, 51820, 53317]
        );
        // A socket that went is forgotten; a new one starts over.
        assert!(seen.contains_key(&105) && !seen.contains_key(&106));
        // A firewall rule for the port says so at once.
        let mut named = snapshot_from(root.path());
        mark_servers(&mut named.sockets, &HashMap::new(), t0, |p| p == 53317);
        assert!(
            named
                .sockets
                .iter()
                .any(|s| s.local_port == 53317 && s.is_listening())
        );
        assert!(
            !named
                .sockets
                .iter()
                .any(|s| s.local_port == 41641 && s.is_listening())
        );
    }

    #[test]
    fn a_listener_on_an_address_no_card_here_has_is_unreachable() {
        let root = udp_proc();
        let trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     \
                    |-- 127.0.0.1\n        /32 host LOCAL\n     |-- 192.168.178.15\n        /32 host LOCAL\n";
        std::fs::write(root.path().join("net/fib_trie"), trie).unwrap();
        // No route for Docker's bridge either: it is not up.
        std::fs::write(root.path().join("net/route"), "Iface\n").unwrap();
        assert_eq!(
            own_addresses(root.path()),
            Some(vec![
                "127.0.0.1".parse().unwrap(),
                "192.168.178.15".parse().unwrap()
            ])
        );
        let snap = snapshot_from(root.path());
        // 172.17.0.1:53 is a name server for containers that are not running.
        assert_eq!(
            snap.exposed().map(|s| s.local_port).collect::<Vec<_>>(),
            [53, 51820]
        );
        assert!(
            snap.sockets
                .iter()
                .any(|s| s.local_port == 53 && s.shielded)
        );
    }

    #[test]
    fn a_listener_on_one_network_address_is_reachable() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0FB2A8C0:1BA1 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0\n\
   1: 0100FEA9:1BA2 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2 1 0\n";
        let tcp6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: B80D0120000000000000000015000000:1BA3 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3 1 0\n\
   1: 000080FE000000000000000001000000:1BA4 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4 1 0\n";
        let mut s = parse_proc_net(tcp, Proto::Tcp);
        s.extend(parse_proc_net(tcp6, Proto::Tcp));
        let shown: Vec<String> = s
            .iter()
            .filter(|s| s.is_exposed())
            .map(|s| fmt_addr(&s.local, s.local_port))
            .collect();
        // The LAN and a global IPv6 address; not link-local ones.
        assert_eq!(shown, ["192.168.178.15:7073", "[2001:db8::15]:7075"]);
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
