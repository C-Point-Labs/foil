//! The one-glance verdict shown at the top of the window.

use crate::net::Snapshot;
use crate::scan::{Engine, Outcome, ScanReport};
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

pub fn evaluate(
    engine: Option<Engine>,
    signature_age: Option<Duration>,
    scan: Option<&ScanReport>,
    net: &Snapshot,
    now: u64,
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
                Outcome::Infected if open > 0 => Check {
                    level: Level::Bad,
                    text: format!("{open} threat{} found", if open == 1 { "" } else { "s" }),
                },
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

    let exposed = net.exposed().count();
    checks.push(if exposed == 0 {
        Check {
            level: Level::Ok,
            text: "No ports open to the network".into(),
        }
    } else {
        Check {
            level: Level::Warn,
            text: format!(
                "{exposed} port{} open to the network",
                if exposed == 1 { "" } else { "s" }
            ),
        }
    });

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
        }
    }

    fn eicar(quarantined: bool) -> Finding {
        Finding {
            path: "/x/eicar".into(),
            signature: "Eicar".into(),
            sha256: None,
            size: None,
            quarantined,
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
            NOW,
        );
        assert_eq!(v.level, Level::Bad);
        assert_eq!(v.subline(), "1 threat found");
    }

    #[test]
    fn quarantined_threat_is_fine() {
        let r = scan(Outcome::Infected, vec![eicar(true)], NOW);
        let v = evaluate(
            Some(Engine::Daemon),
            Some(HOUR),
            Some(&r),
            &Snapshot::default(),
            NOW,
        );
        assert_eq!(v.level, Level::Ok);
    }

    #[test]
    fn missing_clamav_and_stale_things() {
        let v = evaluate(None, None, None, &Snapshot::default(), NOW);
        assert_eq!(v.level, Level::Bad);
        let old = scan(Outcome::Clean, vec![], NOW - 10 * 86_400);
        let v = evaluate(
            Some(Engine::Standalone),
            Some(HOUR * 100),
            Some(&old),
            &Snapshot::default(),
            NOW,
        );
        assert_eq!(v.level, Level::Warn);
        assert!(v.subline().contains("Signatures updated 4 days ago"));
        assert!(v.subline().contains("Last scan 10 days ago"));
    }

    #[test]
    fn ages_read_naturally() {
        assert_eq!(human_age(Duration::from_secs(5)), "just now");
        assert_eq!(human_age(Duration::from_secs(600)), "10 min ago");
        assert_eq!(human_age(Duration::from_secs(3 * 3600)), "3 h ago");
        assert_eq!(human_age(Duration::from_secs(2 * 86_400)), "2 days ago");
    }
}
