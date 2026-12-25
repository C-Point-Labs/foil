//! How ClamAV stands on this computer, for the settings: which scanner
//! Foil uses, how fresh its signatures are, whether they update by
//! themselves, and how many files have met the signatures of now.

use crate::scan::Engine;
use crate::scan_cache::SPREAD_DAYS;
use std::time::Duration;

const UPDATER: &str = "clamav-freshclam.service";

/// Whether ClamAV fetches new signatures by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Updates {
    On,
    Off,
    /// This computer has no systemd to ask.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub engine: Option<Engine>,
    /// "1.5.5": ClamAV itself.
    pub version: Option<String>,
    /// "28221": the signatures the scanner works with now.
    pub signatures: Option<String>,
    pub age: Option<Duration>,
    pub updates: Updates,
    pub record: crate::scan_cache::Standing,
}

/// Read it from the machine. Starts two small programs and reads the
/// record of scanned files: not for the main thread.
pub fn read() -> Standing {
    let engine = crate::scan::detect_engine();
    let both = engine.and_then(crate::scan_cache::signature_version);
    let (version, signatures) = match both.as_deref().and_then(|b| b.split_once('/')) {
        Some((v, s)) => (Some(v.to_string()), Some(s.to_string())),
        None => (None, None),
    };
    let updates = std::process::Command::new("/usr/bin/systemctl")
        .args(["is-active", UPDATER])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map_or(Updates::Unknown, |out| {
            match String::from_utf8_lossy(&out.stdout).trim() {
                "active" | "reloading" | "activating" => Updates::On,
                _ => Updates::Off,
            }
        });
    Standing {
        engine,
        version,
        signatures,
        age: crate::scan::signature_age(),
        updates,
        record: crate::scan_cache::standing(&crate::scan_cache::path(), both.as_deref()),
    }
}

/// What the demo shows.
pub fn demo() -> Standing {
    Standing {
        engine: Some(Engine::Daemon),
        version: Some("1.5.5".into()),
        signatures: Some("28221".into()),
        age: Some(Duration::from_secs(77 * 60)),
        updates: Updates::On,
        record: crate::scan_cache::Standing {
            files: 18_356,
            current: 12_904,
        },
    }
}

/// What there is to put right from the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// Install ClamAV, or whatever of it is missing.
    SetUp,
    /// Start the service that fetches signatures.
    TurnUpdatesOn,
}

impl Offer {
    pub fn label(self) -> &'static str {
        match self {
            Offer::SetUp => "Set up the virus scanner…",
            Offer::TurnUpdatesOn => "Turn automatic updates on…",
        }
    }
}

/// One line of the section: a name, what stands beside it, the sentence
/// that explains it, and whether it needs attention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub name: &'static str,
    pub value: String,
    pub hint: String,
    pub warn: bool,
}

impl Standing {
    pub fn offer(&self) -> Option<Offer> {
        match (self.engine, self.age, self.updates) {
            (None, ..) | (_, None, _) => Some(Offer::SetUp),
            (.., Updates::Off) => Some(Offer::TurnUpdatesOn),
            _ => None,
        }
    }

    /// There are signatures, and a scanner that uses them: newer ones can
    /// be fetched.
    pub fn can_update(&self) -> bool {
        self.engine.is_some() && self.age.is_some()
    }

    /// The four lines, always in this order. `ago` writes an age in
    /// seconds as "5 h ago".
    pub fn lines(&self, ago: &dyn Fn(u64) -> String) -> [Line; 4] {
        let n = |n: usize| crate::scan::thousands(n as u64);
        let scanner = match (self.engine, &self.version) {
            (None, _) => Line {
                name: "Scanner",
                value: "Not installed".into(),
                hint: "Without ClamAV Foil cannot scan files.".into(),
                warn: true,
            },
            (Some(e), v) => Line {
                name: "Scanner",
                value: match (v, e) {
                    (Some(v), Engine::Daemon) => format!("ClamAV {v} · fast"),
                    (Some(v), Engine::Standalone) => format!("ClamAV {v} · slow"),
                    (None, Engine::Daemon) => "ClamAV · fast".into(),
                    (None, Engine::Standalone) => "ClamAV · slow".into(),
                },
                hint: match e {
                    Engine::Daemon => {
                        "ClamAV runs in the background and keeps its signatures loaded.".into()
                    }
                    Engine::Standalone => {
                        "ClamAV's background service is not running, so every scan loads the signatures first.".into()
                    }
                },
                warn: e == Engine::Standalone,
            },
        };
        let signatures = Line {
            name: "Signatures",
            value: match (&self.signatures, self.age) {
                (Some(s), Some(a)) => format!("{s} · {}", ago(a.as_secs())),
                (None, Some(a)) => ago(a.as_secs()),
                (_, None) => "None".into(),
            },
            hint: "The list of known malware ClamAV checks files against, and when it was last updated.".into(),
            warn: self
                .age
                .is_none_or(|a| a > crate::status::STALE_SIGNATURES),
        };
        let updates = Line {
            name: "Automatic updates",
            value: match self.updates {
                Updates::On => "On",
                Updates::Off => "Off",
                Updates::Unknown => "Not known",
            }
            .into(),
            hint: match self.updates {
                Updates::Off => {
                    "ClamAV is not fetching new signatures, so new malware goes unseen.".into()
                }
                _ => "ClamAV fetches new signatures by itself, several times a day.".into(),
            },
            warn: self.updates == Updates::Off,
        };
        let r = self.record;
        let files = Line {
            name: "Files found clean",
            value: match (r.files, r.files - r.current.min(r.files)) {
                (0, _) => "None yet".into(),
                (all, 0) => format!("{} · all up to date", n(all)),
                (all, behind) => format!("{} · {} to check again", n(all), n(behind)),
            },
            hint: format!(
                "Foil skips a file it found clean until the file changes. After new signatures it scans programs, archives, documents and recent files again at once, and the others within {SPREAD_DAYS} days."
            ),
            warn: false,
        };
        [scanner, signatures, updates, files]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ago(secs: u64) -> String {
        format!("{} h ago", secs / 3600)
    }

    #[test]
    fn a_scanner_in_order_says_so_and_offers_an_update() {
        let s = demo();
        let [scanner, signatures, updates, files] = s.lines(&ago);
        assert_eq!(scanner.value, "ClamAV 1.5.5 · fast");
        assert_eq!(signatures.value, "28221 · 1 h ago");
        assert_eq!(updates.value, "On");
        assert_eq!(files.value, "18,356 · 5,452 to check again");
        assert!(![scanner, signatures, updates, files].iter().any(|l| l.warn));
        assert!(s.offer().is_none() && s.can_update());
        let all = Standing {
            record: crate::scan_cache::Standing {
                files: 7,
                current: 7,
            },
            ..demo()
        };
        assert_eq!(all.lines(&ago)[3].value, "7 · all up to date");
    }

    #[test]
    fn what_is_wrong_is_marked_and_the_button_fixes_it() {
        let none = Standing {
            engine: None,
            version: None,
            signatures: None,
            age: None,
            updates: Updates::Off,
            record: Default::default(),
        };
        let lines = none.lines(&ago);
        assert_eq!(lines[0].value, "Not installed");
        assert_eq!(lines[1].value, "None");
        assert_eq!(lines[3].value, "None yet");
        assert!(lines[..3].iter().all(|l| l.warn));
        assert_eq!(none.offer(), Some(Offer::SetUp));
        assert!(!none.can_update());

        let stale = Standing {
            engine: Some(Engine::Standalone),
            age: Some(Duration::from_secs(9 * 86_400)),
            updates: Updates::Off,
            ..demo()
        };
        let lines = stale.lines(&ago);
        assert_eq!(lines[0].value, "ClamAV 1.5.5 · slow");
        assert!(lines[0].warn && lines[1].warn && lines[2].warn);
        assert_eq!(stale.offer(), Some(Offer::TurnUpdatesOn));
        let unknown = Standing {
            updates: Updates::Unknown,
            ..demo()
        };
        assert!(!unknown.lines(&ago)[2].warn);
        assert_eq!(unknown.offer(), None);
    }
}
