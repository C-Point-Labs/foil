//! The one-glance verdict shown at the top of the window.

use crate::firewall::Status as Firewall;
use crate::net::Snapshot;
use crate::scan::{Engine, Outcome, ScanReport};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Warn,
    Bad,
}

impl Level {
    pub fn css(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Warn => "warn",
            Level::Bad => "bad",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    pub level: Level,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub level: Level,
    pub headline: &'static str,
    pub checks: Vec<Check>,
}

impl Verdict {
    /// One sentence naming what needs attention: "Worth a look: postgres on
    /// port 5432 is open to your network".
    pub fn sentence(&self) -> String {
        match self.level {
            Level::Ok => format!("{}: nothing needs your attention", self.headline),
            _ => format!(
                "{}: {}",
                self.headline,
                self.subline().replace("  ·  ", "; ")
            ),
        }
    }

    pub fn subline(&self) -> String {
        let worst: Vec<&str> = self
            .checks
            .iter()
            .filter(|c| c.level == self.level)
            .map(|c| c.text.as_str())
            .collect();
        if self.level == Level::Ok {
            self.checks
                .iter()
                .map(|c| c.text.as_str())
                .collect::<Vec<_>>()
                .join("  ·  ")
        } else {
            worst.join("  ·  ")
        }
    }
}

pub const STALE_SIGNATURES: Duration = Duration::from_secs(3 * 24 * 3600);
pub const STALE_SCAN_SECS: u64 = 7 * 24 * 3600;

pub fn human_age(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=89 => "just now".into(),
        90..=5399 => format!("{} min ago", (s + 30) / 60),
        5400..=129_599 => format!("{} h ago", (s + 1800) / 3600),
        _ => format!("{} days ago", (s + 43_200) / 86_400),
    }
}

/// The verdict, with the ports the user marked as expected (from disk) ignored.
pub fn evaluate(
    engine: Option<Engine>,
    signature_age: Option<Duration>,
    scan: Option<&ScanReport>,
    net: &Snapshot,
    firewall: Firewall,
    now: u64,
) -> Verdict {
    evaluate_with(
        engine,
        signature_age,
        scan,
        net,
        firewall,
        now,
        &crate::expected::load(),
    )
}

/// The firewall, as one check: without a working firewall Foil cannot say
/// the computer is protected, whatever else is fine.
pub fn firewall_check(fw: Firewall) -> Check {
    match fw {
        Firewall::On => Check {
            level: Level::Ok,
            text: "Firewall on".into(),
        },
        Firewall::Off => Check {
            level: Level::Warn,
            text: "The firewall is off".into(),
        },
        Firewall::Missing => Check {
            level: Level::Warn,
            text: "No firewall is installed, so nothing keeps other computers out".into(),
        },
        Firewall::Unreadable => Check {
            level: Level::Warn,
            text: "Foil cannot read the firewall's settings, so it cannot tell what gets in".into(),
        },
    }
}

/// Join names as "a", "a and b", "a, b and c", "a, b, c and 2 more".
pub fn name_list(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [a] => a.clone(),
        [rest @ .., last] if names.len() <= 3 => format!("{} and {last}", rest.join(", ")),
        _ => format!("{} and {} more", names[..3].join(", "), names.len() - 3),
    }
}

/// Exposed ports that are not marked expected, one per key, by port.
pub fn unexpected_ports<'a>(
    net: &'a Snapshot,
    expected: &BTreeSet<String>,
) -> Vec<&'a crate::net::Socket> {
    let mut seen = BTreeSet::new();
    let mut v: Vec<_> = net
        .exposed()
        .filter(|s| {
            let k = crate::expected::key(s);
            !expected.contains(&k) && seen.insert(k)
        })
        .collect();
    v.sort_by_key(|s| s.local_port);
    v
}

/// "postgres on port 5432", or "port 5353" for a service Foil cannot see.
fn port_name(s: &crate::net::Socket) -> String {
    match &s.process {
        Some(p) => format!("{p} on port {}", s.local_port),
        None => format!("Port {}", s.local_port),
    }
}

fn short_name(s: &crate::net::Socket) -> String {
    s.process
        .clone()
        .unwrap_or_else(|| format!("port {}", s.local_port))
}

pub fn evaluate_with(
    engine: Option<Engine>,
    signature_age: Option<Duration>,
    scan: Option<&ScanReport>,
    net: &Snapshot,
    firewall: Firewall,
    now: u64,
    expected: &BTreeSet<String>,
) -> Verdict {
    let mut checks = Vec::new();

    checks.push(match engine {
        None => Check {
            level: Level::Bad,
            text: "ClamAV is not installed".into(),
        },
        Some(Engine::Daemon) => Check {
            level: Level::Ok,
            text: "ClamAV daemon running".into(),
        },
        Some(Engine::Standalone) => Check {
            level: Level::Ok,
            text: "ClamAV ready".into(),
        },
    });

    if engine.is_some() {
        checks.push(match signature_age {
            None => Check {
                level: Level::Bad,
                text: "No virus signatures (run freshclam)".into(),
            },
            Some(a) if a > STALE_SIGNATURES => Check {
                level: Level::Warn,
                text: format!("Signatures updated {}", human_age(a)),
            },
            Some(a) => Check {
                level: Level::Ok,
                text: format!("Signatures {}", human_age(a)),
            },
        });
    }

    checks.push(match scan {
        None => Check {
            level: Level::Warn,
            text: "No scan yet".into(),
        },
        Some(r) => {
            let open = r.findings.iter().filter(|f| !f.quarantined).count();
            let age = Duration::from_secs(now.saturating_sub(r.time));
            match r.outcome {
                Outcome::Infected if open > 0 => {
                    let names: Vec<String> = r
                        .findings
                        .iter()
                        .filter(|f| !f.quarantined)
                        .map(|f| {
                            Path::new(&f.path)
                                .file_name()
                                .map_or(f.path.clone(), |n| n.to_string_lossy().into_owned())
                        })
                        .collect();
                    Check {
                        level: Level::Bad,
                        text: if open == 1 {
                            format!("{} was flagged as a threat", names[0])
                        } else {
                            format!("{open} threats found: {}", name_list(&names))
                        },
                    }
                }
                Outcome::Failed => Check {
                    level: Level::Warn,
                    text: "Last scan failed".into(),
                },
                _ if age.as_secs() > STALE_SCAN_SECS => Check {
                    level: Level::Warn,
                    text: format!("Last scan {}", human_age(age)),
                },
                Outcome::Infected => Check {
                    level: Level::Ok,
                    text: "Threats quarantined".into(),
                },
                Outcome::Clean => Check {
                    level: Level::Ok,
                    text: format!("Scan clean, {}", human_age(age)),
                },
            }
        }
    });

    let open = unexpected_ports(net, expected);
    checks.push(match open.as_slice() {
        [] => Check {
            level: Level::Ok,
            text: "No unexpected ports open to the network".into(),
        },
        [s] => Check {
            level: Level::Warn,
            text: format!("{} is open to your network", port_name(s)),
        },
        many => {
            let mut names: Vec<String> = Vec::new();
            for name in many.iter().map(|s| short_name(s)) {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            Check {
                level: Level::Warn,
                text: format!(
                    "{} ports are open to your network: {}",
                    many.len(),
                    name_list(&names)
                ),
            }
        }
    });

    checks.push(firewall_check(firewall));

    let level = checks.iter().map(|c| c.level).max().unwrap_or(Level::Ok);
    let headline = match level {
        Level::Ok => "Protected",
        Level::Warn => "Worth a look",
        Level::Bad => "Action needed",
    };
    Verdict {
        level,
        headline,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Finding;

    fn scan(outcome: Outcome, findings: Vec<Finding>, time: u64) -> ScanReport {
        ScanReport {
            time,
            paths: vec![],
            engine: "clamd".into(),
            outcome,
            findings,
            errors: vec![],
            duration_ms: 1,
            folders: vec![],
            warnings: Default::default(),
        }
    }

    fn eicar(quarantined: bool) -> Finding {
        Finding {
            path: "/x/eicar".into(),
            signature: "Eicar".into(),
            sha256: None,
            size: None,
            quarantined,
            raw_path: None,
        }
    }

    const NOW: u64 = 1_800_000_000;
    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn all_good_is_protected() {
        let r = scan(Outcome::Clean, vec![], NOW - 600);
        let v = evaluate(
            Some(Engine::Daemon),
            Some(HOUR),
            Some(&r),
            &Snapshot::default(),
            Firewall::On,
            NOW,
        );
        assert_eq!(v.level, Level::Ok);
        assert_eq!(v.headline, "Protected");
        assert!(v.subline().contains("Scan clean, 10 min ago"));
    }

    #[test]
    fn open_threat_is_action_needed() {
        let r = scan(Outcome::Infected, vec![eicar(false)], NOW);
        let v = evaluate(
            Some(Engine::Daemon),
            Some(HOUR),
            Some(&r),
            &Snapshot::default(),
            Firewall::On,
            NOW,
        );
        assert_eq!(v.level, Level::Bad);
        assert_eq!(v.subline(), "eicar was flagged as a threat");
        assert_eq!(v.sentence(), "Action needed: eicar was flagged as a threat");
    }

    #[test]
    fn quarantined_threat_is_fine() {
        let r = scan(Outcome::Infected, vec![eicar(true)], NOW);
        let v = evaluate(
            Some(Engine::Daemon),
            Some(HOUR),
            Some(&r),
            &Snapshot::default(),
            Firewall::On,
            NOW,
        );
        assert_eq!(v.level, Level::Ok);
    }

    #[test]
    fn missing_clamav_and_stale_things() {
        let v = evaluate(None, None, None, &Snapshot::default(), Firewall::On, NOW);
        assert_eq!(v.level, Level::Bad);
        let old = scan(Outcome::Clean, vec![], NOW - 10 * 86_400);
        let v = evaluate(
            Some(Engine::Standalone),
            Some(HOUR * 100),
            Some(&old),
            &Snapshot::default(),
            Firewall::On,
            NOW,
        );
        assert_eq!(v.level, Level::Warn);
        assert!(v.subline().contains("Signatures updated 4 days ago"));
        assert!(v.subline().contains("Last scan 10 days ago"));
    }

    fn listener(port: u16, process: &str) -> crate::net::Socket {
        crate::net::Socket {
            proto: crate::net::Proto::Tcp,
            local: "0.0.0.0".parse().unwrap(),
            local_port: port,
            remote: "0.0.0.0".parse().unwrap(),
            remote_port: 0,
            state: 0x0A,
            uid: 1000,
            inode: port as u64,
            process: Some(process.into()),
            pid: Some(1),
            shielded: false,
            server: false,
        }
    }

    #[test]
    fn expected_ports_are_ignored_and_others_named() {
        let r = scan(Outcome::Clean, vec![], NOW - 600);
        let net = Snapshot {
            sockets: vec![
                listener(22, "sshd"),
                listener(5432, "postgres"),
                listener(3000, "node"),
            ],
        };
        let eval = |exp: &[&str]| {
            let exp = exp.iter().map(|s| s.to_string()).collect();
            evaluate_with(
                Some(Engine::Daemon),
                Some(HOUR),
                Some(&r),
                &net,
                Firewall::On,
                NOW,
                &exp,
            )
        };
        let v = eval(&[]);
        assert_eq!(v.level, Level::Warn);
        assert_eq!(
            v.sentence(),
            "Worth a look: 3 ports are open to your network: sshd, node and postgres"
        );
        let v = eval(&["tcp/22/sshd", "tcp/3000/node"]);
        assert_eq!(
            v.sentence(),
            "Worth a look: postgres on port 5432 is open to your network"
        );
        let v = eval(&["tcp/22/sshd", "tcp/3000/node", "tcp/5432/postgres"]);
        assert_eq!(v.level, Level::Ok);
        assert_eq!(v.sentence(), "Protected: nothing needs your attention");
    }

    #[test]
    fn without_a_working_firewall_the_computer_is_never_called_protected() {
        let r = scan(Outcome::Clean, vec![], NOW - 600);
        let eval = |fw| {
            evaluate_with(
                Some(Engine::Daemon),
                Some(HOUR),
                Some(&r),
                &Snapshot::default(),
                fw,
                NOW,
                &BTreeSet::new(),
            )
        };
        assert_eq!(eval(Firewall::On).headline, "Protected");
        for (fw, says) in [
            (Firewall::Off, "Worth a look: The firewall is off"),
            (
                Firewall::Missing,
                "Worth a look: No firewall is installed, so nothing keeps other computers out",
            ),
            (
                Firewall::Unreadable,
                "Worth a look: Foil cannot read the firewall's settings, so it cannot tell what gets in",
            ),
        ] {
            let v = eval(fw);
            assert_eq!(v.level, Level::Warn, "{fw:?}");
            assert_eq!(v.sentence(), says);
        }
        // A threat still outranks the firewall, and both are named.
        let bad = scan(Outcome::Infected, vec![eicar(false)], NOW);
        let v = evaluate_with(
            Some(Engine::Daemon),
            Some(HOUR),
            Some(&bad),
            &Snapshot::default(),
            Firewall::Off,
            NOW,
            &BTreeSet::new(),
        );
        assert_eq!(v.level, Level::Bad);
        assert!(v.checks.iter().any(|c| c.text == "The firewall is off"));
    }

    #[test]
    fn one_program_on_several_ports_is_named_once() {
        let r = scan(Outcome::Clean, vec![], NOW - 600);
        let net = Snapshot {
            sockets: vec![
                listener(3000, "node"),
                listener(4000, "python3"),
                listener(5000, "node"),
            ],
        };
        let v = evaluate_with(
            Some(Engine::Daemon),
            Some(HOUR),
            Some(&r),
            &net,
            Firewall::On,
            NOW,
            &BTreeSet::new(),
        );
        assert_eq!(
            v.sentence(),
            "Worth a look: 3 ports are open to your network: node and python3"
        );
    }

    #[test]
    fn names_join_naturally() {
        let n = |v: &[&str]| name_list(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(n(&["a"]), "a");
        assert_eq!(n(&["a", "b"]), "a and b");
        assert_eq!(n(&["a", "b", "c"]), "a, b and c");
        assert_eq!(n(&["a", "b", "c", "d", "e"]), "a, b, c and 2 more");
    }

    #[test]
    fn ages_read_naturally() {
        assert_eq!(human_age(Duration::from_secs(5)), "just now");
        assert_eq!(human_age(Duration::from_secs(600)), "10 min ago");
        assert_eq!(human_age(Duration::from_secs(3 * 3600)), "3 h ago");
        assert_eq!(human_age(Duration::from_secs(2 * 86_400)), "2 days ago");
    }
}
