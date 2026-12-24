//! The blocks Foil refuses because they would cut the user off: this
//! computer itself, the router, the name servers, and a remote login in use.
//!
//! The facts are read from the system once (`Facts::gather`); the decisions
//! are plain functions over them, so every refusal is tested.

use crate::rules::{Proto, Target, plain};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// The routers the default routes go through.
    pub gateways: Vec<IpAddr>,
    /// The name servers in use.
    pub dns: Vec<IpAddr>,
    /// The ports the SSH server answers on.
    pub ssh_ports: Vec<u16>,
    /// The other ends of remote logins to this computer that are open now.
    pub ssh_peers: Vec<IpAddr>,
    /// The asked-for addresses that are this computer's own.
    pub own: Vec<IpAddr>,
    /// Another firewall than ufw is at work here, by name
    /// (`rules::other_firewall`); the caller fills it in.
    pub other_firewall: Option<&'static str>,
}

/// Why a target may not be blocked, as one sentence; `Ok` when it may.
pub fn check(target: Target, facts: &Facts) -> Result<(), String> {
    match target {
        Target::Address(ip) => address(ip, facts),
        Target::Port(port, proto) => {
            if proto == Proto::Tcp && facts.ssh_ports.contains(&port) && !facts.ssh_peers.is_empty()
            {
                return Err(format!(
                    "Port {port} carries a remote login that is open right now. Blocking it could lock that person out."
                ));
            }
            Ok(())
        }
    }
}

fn address(ip: IpAddr, facts: &Facts) -> Result<(), String> {
    let this_computer = ip.is_loopback() || ip.is_unspecified() || facts.own.contains(&ip);
    if this_computer {
        return Err(format!(
            "{ip} is this computer itself. Blocking it would break programs here."
        ));
    }
    let shared = match ip {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_multicast() || v6.is_unicast_link_local(),
    };
    if shared {
        return Err(format!(
            "{ip} is an address every device on your network shares. Blocking it would break finding devices and getting an address."
        ));
    }
    if facts.gateways.contains(&ip) {
        return Err(format!(
            "{ip} is your router. Blocking it would cut this computer off from the network."
        ));
    }
    if facts.dns.contains(&ip) {
        return Err(format!(
            "{ip} looks up names for this computer. Blocking it would make most of the internet unreachable."
        ));
    }
    if facts.ssh_peers.contains(&ip) {
        return Err(format!(
            "{ip} has a remote login to this computer open right now. Blocking it could lock that person out."
        ));
    }
    Ok(())
}

impl Facts {
    /// Read the facts from this machine. Everything read is world-readable,
    /// so a dry run as the normal user decides the same as the real run.
    pub fn gather(targets: &[Target]) -> Facts {
        let read = |p: &str| fs::read_to_string(p).unwrap_or_default();
        let mut gateways = gateways_v4(&read("/proc/net/route"));
        gateways.extend(gateways_v6(&read("/proc/net/ipv6_route")));
        let mut dns = name_servers(&read("/etc/resolv.conf"));
        dns.extend(name_servers(&read("/run/systemd/resolve/resolv.conf")));

        let mut config = read("/etc/ssh/sshd_config");
        if let Ok(dir) = fs::read_dir("/etc/ssh/sshd_config.d") {
            for entry in dir.flatten() {
                config.push('\n');
                config.push_str(&fs::read_to_string(entry.path()).unwrap_or_default());
            }
        }
        let ssh_ports = ssh_ports(&config);
        let mut ssh_peers = peers(&read("/proc/net/tcp"), &ssh_ports);
        ssh_peers.extend(peers(&read("/proc/net/tcp6"), &ssh_ports));

        // An address is this computer's own exactly when a socket can be
        // bound to it.
        let own = targets
            .iter()
            .filter_map(|t| match t {
                Target::Address(ip) if UdpSocket::bind((*ip, 0)).is_ok() => Some(*ip),
                _ => None,
            })
            .collect();
        Facts {
            gateways,
            dns,
            ssh_ports,
            ssh_peers,
            own,
            other_firewall: None,
        }
    }
}

/// Default gateways from `/proc/net/route`.
fn gateways_v4(table: &str) -> Vec<IpAddr> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(f.get(3)?, 16).ok()?;
            // 0x2: the route goes through a gateway.
            if *f.get(1)? != "00000000" || flags & 0x2 == 0 {
                return None;
            }
            let gw = u32::from_str_radix(f.get(2)?, 16).ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(gw.swap_bytes())))
        })
        .collect()
}

/// Default gateways from `/proc/net/ipv6_route`.
fn gateways_v6(table: &str) -> Vec<IpAddr> {
    table
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.first()?.bytes().any(|b| b != b'0') || *f.get(1)? != "00" {
                return None;
            }
            let hop = u128::from_str_radix(f.get(4)?, 16).ok()?;
            (hop != 0).then(|| IpAddr::V6(Ipv6Addr::from(hop)))
        })
        .collect()
}

fn name_servers(resolv: &str) -> Vec<IpAddr> {
    resolv
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            let addr = words.next()?;
            let addr = addr.split('%').next()?;
            addr.parse().ok().map(plain)
        })
        .collect()
}

/// 22 unless the configuration names other ports, and every port a
/// `ListenAddress host:port` line names.
fn ssh_ports(config: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut listen = Vec::new();
    for line in config.lines() {
        let mut words = line.split_whitespace();
        let (Some(key), Some(value)) = (words.next(), words.next()) else {
            continue;
        };
        if key.eq_ignore_ascii_case("port") {
            ports.extend(value.parse::<u16>().ok());
        } else if key.eq_ignore_ascii_case("listenaddress") {
            listen.extend(listen_port(value));
        }
    }
    if ports.is_empty() {
        ports.push(22);
    }
    for p in listen {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports
}

/// The port of a `ListenAddress` value: "host:port", "[v6]:port". A bare
/// address (also a bare IPv6 address, full of colons) names no port.
fn listen_port(value: &str) -> Option<u16> {
    let port = match value.strip_prefix('[') {
        Some(rest) => rest.split_once("]:")?.1,
        None => {
            let (host, port) = value.split_once(':')?;
            if port.contains(':') || host.is_empty() {
                return None;
            }
            port
        }
    };
    port.parse().ok()
}

/// The remote ends of established connections to one of `ports` here, from
/// `/proc/net/tcp` or `/proc/net/tcp6`.
fn peers(table: &str, ports: &[u16]) -> Vec<IpAddr> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            // 01: established.
            if *f.get(3)? != "01" {
                return None;
            }
            let (_, local_port) = f.get(1)?.rsplit_once(':')?;
            if !ports.contains(&u16::from_str_radix(local_port, 16).ok()?) {
                return None;
            }
            let (addr, _) = f.get(2)?.rsplit_once(':')?;
            proc_addr(addr)
        })
        .collect()
}

/// An address as /proc/net/tcp* writes it: 32-bit words in host order.
fn proc_addr(hex: &str) -> Option<IpAddr> {
    if !hex.is_ascii() {
        return None;
    }
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(hex, 16).ok()?.swap_bytes(),
        ))),
        32 => {
            let mut bytes = [0u8; 16];
            for word in 0..4 {
                let w = u32::from_str_radix(&hex[word * 8..word * 8 + 8], 16).ok()?;
                bytes[word * 4..word * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            Some(plain(IpAddr::V6(Ipv6Addr::from(bytes))))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn facts() -> Facts {
        Facts {
            gateways: vec![ip("192.168.178.1"), ip("fe80::1")],
            dns: vec![ip("9.9.9.9")],
            ssh_ports: vec![22],
            ssh_peers: vec![ip("192.168.178.40")],
            own: vec![ip("192.168.178.15")],
            other_firewall: None,
        }
    }

    fn refused(s: &str) -> String {
        check(Target::Address(ip(s)), &facts()).expect_err(s)
    }

    #[test]
    fn an_ordinary_address_may_be_blocked() {
        for ok in ["203.0.113.7", "2001:db8::1", "192.168.178.99", "8.8.8.8"] {
            assert_eq!(check(Target::Address(ip(ok)), &facts()), Ok(()), "{ok}");
        }
    }

    #[test]
    fn never_this_computer() {
        for own in [
            "127.0.0.1",
            "127.0.0.53",
            "::1",
            "0.0.0.0",
            "::",
            "192.168.178.15",
        ] {
            assert!(refused(own).contains("this computer itself"), "{own}");
        }
    }

    #[test]
    fn never_the_router_the_name_server_or_a_remote_login() {
        assert!(refused("192.168.178.1").contains("your router"));
        assert!(refused("9.9.9.9").contains("looks up names"));
        assert!(refused("192.168.178.40").contains("remote login"));
    }

    #[test]
    fn never_an_address_the_whole_network_shares() {
        for shared in [
            "224.0.0.251",
            "255.255.255.255",
            "169.254.1.1",
            "ff02::1",
            "fe80::1",
        ] {
            assert!(refused(shared).contains("every device"), "{shared}");
        }
    }

    #[test]
    fn the_ssh_port_only_while_someone_is_logged_in() {
        let port = Target::Port(22, Proto::Tcp);
        assert!(check(port, &facts()).is_err());
        let quiet = Facts {
            ssh_peers: vec![],
            ..facts()
        };
        assert_eq!(check(port, &quiet), Ok(()));
        assert_eq!(check(Target::Port(22, Proto::Udp), &facts()), Ok(()));
        assert_eq!(check(Target::Port(7073, Proto::Tcp), &facts()), Ok(()));
    }

    #[test]
    fn reads_the_default_gateways() {
        let v4 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
                  wlp194s0\t00000000\t01B2A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
                  wlp194s0\t00B2A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(gateways_v4(v4), [ip("192.168.178.1")]);
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000258 00000002 00000000 00000003 wlp194s0\n\
                  fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 wlp194s0\n\
                  00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        assert_eq!(gateways_v6(v6), [ip("fe80::1")]);
    }

    #[test]
    fn reads_the_name_servers() {
        let resolv = "# comment\nnameserver 127.0.0.53\nnameserver fe80::1%wlan0\nnameserver ::ffff:9.9.9.9\noptions edns0\nnameserver\n";
        assert_eq!(
            name_servers(resolv),
            [ip("127.0.0.53"), ip("fe80::1"), ip("9.9.9.9")]
        );
    }

    #[test]
    fn reads_the_ssh_ports() {
        assert_eq!(ssh_ports("#Port 22\nPasswordAuthentication no\n"), [22]);
        assert_eq!(ssh_ports("Port 2222\n  port 22\n"), [2222, 22]);
    }

    #[test]
    fn a_port_named_with_the_listen_address_counts_too() {
        let config = "ListenAddress 192.168.178.15:2222\n\
                      ListenAddress [2001:db8::1]:2200\n\
                      ListenAddress ::\n\
                      ListenAddress 0.0.0.0\n\
                      listenaddress host.lan:2201 rdomain x\n";
        assert_eq!(ssh_ports(config), [22, 2222, 2200, 2201]);
        assert_eq!(
            ssh_ports("Port 2022\nListenAddress 10.0.0.1:2022\n"),
            [2022]
        );
    }

    #[test]
    fn reads_who_is_logged_in_remotely() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue\n\
                   0: 0FB2A8C0:0016 28B2A8C0:D431 01 00000000:00000000 00:00000000 00000000     0        0 1 1 0\n\
                   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0\n\
                   2: 0FB2A8C0:C350 0771CB00:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1 1 0\n";
        assert_eq!(peers(tcp, &[22]), [ip("192.168.178.40")]);
        let tcp6 = "  sl  local_address                         remote_address                        st\n\
                    0: 0000000000000000FFFF00000FB2A8C0:0016 0000000000000000FFFF000028B2A8C0:D431 01 0\n\
                    1: B80D0120000000000000000001000000:0016 B80D0120000000000000000002000000:D431 01 0\n";
        assert_eq!(
            peers(tcp6, &[22]),
            [ip("192.168.178.40"), ip("2001:db8::2")]
        );
    }
}
