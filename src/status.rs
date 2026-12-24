//! The one-glance verdict shown at the top of the window, as a list of
//! structured checks. The verdict sentence, its links, the attention count,
//! the review and the inspector's rows are all built from this one list.

use crate::firewall::Status as Firewall;
use crate::firewall::software::Job;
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

/// What one check is about, and in which state. Stable across refreshes,
/// so the window can select a check and keep it selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The fast scanner (the ClamAV daemon) is ready.
    Scanner,
    ScannerMissing,
    /// ClamAV works, but scans use the slow scanner: its daemon is not
    /// running.
    SlowScanner,
    Signatures,
    NoSignatures,
    OldSignatures,
    /// The last scan was clean (or its threats are in quarantine).
    Scan,
    NoScan,
    ScanFailed,
    OldScan,
    Threats,
    /// No unexpected port is open to the network.
    Ports,
    OpenPorts,
    Firewall,
    FirewallOff,
    FirewallMissing,
    FirewallUnreadable,
    /// Another firewall than ufw runs: Foil can neither read nor change it.
    FirewallOther,
    /// The city database for the map is not there.
    MapMissing,
    MapUnreadable,
    MapOld,
    /// The background watch runs: new files, games and the network are
    /// looked at while the window is closed.
    Watch,
    /// It is switched on but not running.
    WatchStopped,
    /// It runs, and the user paused its checks.
    WatchPaused,
    /// It is switched off: a choice, offered quietly.
    WatchOff,
    /// A running program looked suspicious when the user last had Foil
    /// look at them (`procs`).
    SuspiciousPrograms,
}

/// One of the window's three sheets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sheet {
    Network,
    Programs,
    Files,
}

impl Kind {
    /// The sheet a check is about; none for what is about Foil itself
    /// (the map's database, the background watch).
    pub fn sheet(self) -> Option<Sheet> {
        match self {
            Kind::Scanner
            | Kind::ScannerMissing
            | Kind::SlowScanner
            | Kind::Signatures
            | Kind::NoSignatures
            | Kind::OldSignatures
            | Kind::Scan
            | Kind::NoScan
            | Kind::ScanFailed
            | Kind::OldScan
            | Kind::Threats => Some(Sheet::Files),
            Kind::Ports
            | Kind::OpenPorts
            | Kind::Firewall
            | Kind::FirewallOff
            | Kind::FirewallMissing
            | Kind::FirewallUnreadable
            | Kind::FirewallOther => Some(Sheet::Network),
            Kind::SuspiciousPrograms => Some(Sheet::Programs),
            Kind::MapMissing
            | Kind::MapUnreadable
            | Kind::MapOld
            | Kind::Watch
            | Kind::WatchStopped
            | Kind::WatchPaused
            | Kind::WatchOff => None,
        }
    }

    pub const ALL: [Kind; 26] = [
        Kind::Scanner,
        Kind::ScannerMissing,
        Kind::SlowScanner,
        Kind::Signatures,
        Kind::NoSignatures,
        Kind::OldSignatures,
        Kind::Scan,
        Kind::NoScan,
        Kind::ScanFailed,
        Kind::OldScan,
        Kind::Threats,
        Kind::Ports,
        Kind::OpenPorts,
        Kind::Firewall,
        Kind::FirewallOff,
        Kind::FirewallMissing,
        Kind::FirewallUnreadable,
        Kind::FirewallOther,
        Kind::MapMissing,
        Kind::MapUnreadable,
        Kind::MapOld,
        Kind::Watch,
        Kind::WatchStopped,
        Kind::WatchPaused,
        Kind::WatchOff,
        Kind::SuspiciousPrograms,
    ];

    /// Its name in a link: "FirewallOff".
    pub fn name(self) -> String {
        format!("{self:?}")
    }

    pub fn from_name(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == s)
    }

    /// Optional: offered quietly under "Set up", never part of the verdict.
    pub fn setup(self) -> bool {
        matches!(
            self,
            Kind::SlowScanner
                | Kind::MapMissing
                | Kind::MapUnreadable
                | Kind::MapOld
                | Kind::WatchPaused
                | Kind::WatchOff
        )
    }

    /// What Foil offers to do about it; `None` when all is well.
    pub fn fix(self) -> Option<Fix> {
        Some(match self {
            Kind::ScannerMissing | Kind::NoSignatures | Kind::SlowScanner => {
                Fix::Helper(Job::SetUpScanner)
            }
            Kind::OldSignatures => Fix::Helper(Job::UpdateSignatures),
            Kind::NoScan | Kind::ScanFailed | Kind::OldScan => Fix::Scan,
            Kind::Threats | Kind::OpenPorts | Kind::SuspiciousPrograms => Fix::Review,
            Kind::FirewallOff => Fix::FirewallOn,
            Kind::FirewallMissing => Fix::Helper(Job::InstallFirewall),
            Kind::FirewallUnreadable | Kind::FirewallOther => Fix::LookAgain,
            Kind::MapMissing | Kind::MapUnreadable | Kind::MapOld => Fix::Map,
            Kind::WatchStopped | Kind::WatchPaused | Kind::WatchOff => Fix::Watch,
            Kind::Scanner
            | Kind::Signatures
            | Kind::Scan
            | Kind::Ports
            | Kind::Firewall
            | Kind::Watch => {
                return None;
            }
        })
    }
}

/// What Foil does about a check, from its window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fix {
    /// One of the helper's software requests (asks for the password).
    Helper(Job),
    FirewallOn,
    Scan,
    /// Download the city database (no password).
    Map,
    /// Threats and open ports: one by one, each with its own choices.
    Review,
    /// Nothing Foil may change: it reads again.
    LookAgain,
    /// Start the background watch (no password).
    Watch,
}

impl Fix {
    /// What `foil --self-check` says Foil offers, instead of a command.
    pub fn offer(self) -> &'static str {
        match self {
            Fix::Helper(Job::UpdateSignatures) => "Foil can update them: open Foil",
            Fix::Helper(_) => "Foil can set this up: open Foil",
            Fix::FirewallOn => "Foil can turn it on: open Foil",
            Fix::Scan => "Foil can scan now: open Foil",
            Fix::Map => "Foil can download it: open Foil",
            Fix::Review => "Foil shows what to do about each: open Foil",
            Fix::LookAgain => "Foil looks again by itself; there is nothing to set up",
            Fix::Watch => "Foil can start it: open Foil",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    pub kind: Kind,
    pub level: Level,
    /// The verdict's words for it: "postgres on port 5432 is open to your
    /// network".
    pub text: String,
    /// What it concerns: the paths of open threats, the keys of open
    /// ports, or why the last scan failed.
    pub about: Vec<String>,
}

impl Check {
    fn new(kind: Kind, level: Level, text: impl Into<String>) -> Check {
        Check {
            kind,
            level,
            text: text.into(),
            about: Vec::new(),
        }
    }

    fn about(mut self, about: Vec<String>) -> Check {
        self.about = about;
        self
    }

    /// It counts against the verdict.
    pub fn needs_attention(&self) -> bool {
        self.level != Level::Ok
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub level: Level,
    pub headline: &'static str,
    pub checks: Vec<Check>,
}

impl Verdict {
    /// The verdict over `checks`: the worst level among them.
    pub fn of(checks: Vec<Check>) -> Verdict {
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

    /// The checks the sentence names: those at the verdict's level.
    pub fn named(&self) -> impl Iterator<Item = &Check> {
        self.checks
            .iter()
            .filter(move |c| c.level == self.level && self.level != Level::Ok)
    }

    /// One sentence naming what needs attention: "Worth a look: postgres on
    /// port 5432 is open to your network".
    pub fn sentence(&self) -> String {
        match self.level {
            Level::Ok => format!("{}: nothing needs your attention", self.headline),
            _ => format!(
                "{}: {}",
                self.headline,
                self.named()
                    .map(|c| in_sentence(&c.text))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        }
    }
}

/// A check's words inside the verdict sentence, after "Worth a look: " or
/// "; ": "No scan yet" as "no scan yet". Names keep their capitals
/// ("ClamAV …", "Foil …").
pub fn in_sentence(text: &str) -> String {
    let first = text.split(' ').next().unwrap_or("");
    let mut c = first.chars();
    let plain_word = c.next().is_some_and(|f| f.is_uppercase())
        && c.all(|x| x.is_lowercase())
        && first != "Foil";
    if !plain_word {
        return text.to_string();
    }
    let mut c = text.chars();
    c.next()
        .map(|f| f.to_lowercase().chain(c).collect())
        .unwrap_or_default()
}

pub const STALE_SIGNATURES: Duration = Duration::from_secs(3 * 24 * 3600);
pub const STALE_SCAN_SECS: u64 = 7 * 24 * 3600;
/// DB-IP publishes a new city database every month.
pub const MAP_OLD_DAYS: u64 = 45;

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
        Firewall::On => Check::new(Kind::Firewall, Level::Ok, "Firewall on"),
        Firewall::Off => Check::new(Kind::FirewallOff, Level::Warn, "The firewall is off"),
        Firewall::Missing => Check::new(
            Kind::FirewallMissing,
            Level::Warn,
            "No firewall is installed, so nothing keeps other computers out",
        ),
        Firewall::Unreadable => Check::new(
            Kind::FirewallUnreadable,
            Level::Warn,
            "Foil cannot read the firewall's settings, so it cannot tell what gets in",
        ),
        // Not called fine: Foil cannot see what it lets in.
        Firewall::Other(other) => Check::new(
            Kind::FirewallOther,
            Level::Warn,
            format!(
                "Another firewall is in use ({}), and Foil cannot read or change it",
                other.name()
            ),
        ),
    }
}

/// The virus scanner: missing, the slow one, or the fast one.
pub fn scanner_check(engine: Option<Engine>) -> Check {
    match engine {
        None => Check::new(
            Kind::ScannerMissing,
            Level::Bad,
            "No virus scanner is installed",
        ),
        Some(Engine::Daemon) => Check::new(
            Kind::Scanner,
            Level::Ok,
            "ClamAV ready, with its fast scanner",
        ),
        Some(Engine::Standalone) => Check::new(
            Kind::SlowScanner,
            Level::Ok,
            "ClamAV ready, without its fast scanner",
        ),
    }
}

/// The virus signatures, when there is a scanner to use them.
pub fn signatures_check(age: Option<Duration>) -> Check {
    match age {
        None => Check::new(Kind::NoSignatures, Level::Bad, "No virus signatures"),
        Some(a) if a > STALE_SIGNATURES => Check::new(
            Kind::OldSignatures,
            Level::Warn,
            format!("Signatures updated {}", human_age(a)),
        ),
        Some(a) => Check::new(
            Kind::Signatures,
            Level::Ok,
            format!("Signatures {}", human_age(a)),
        ),
    }
}

/// Open threats, named by file: "eicar was flagged as a threat".
pub fn threats_check(paths: Vec<String>) -> Check {
    let names: Vec<String> = paths
        .iter()
        .map(|p| {
            Path::new(p)
                .file_name()
                .map_or(p.clone(), |n| n.to_string_lossy().into_owned())
        })
        .collect();
    let text = match names.as_slice() {
        [one] => format!("{one} was flagged as a threat"),
        many => format!("{} threats found: {}", many.len(), name_list(many)),
    };
    Check::new(Kind::Threats, Level::Bad, text).about(paths)
}

/// The city database the map needs. Optional, so never part of the
/// verdict: `None` when it is there and recent.
pub fn map_check(state: &crate::geo::DbState) -> Option<Check> {
    use crate::geo::DbState;
    Some(match state {
        DbState::Missing => Check::new(
            Kind::MapMissing,
            Level::Ok,
            "Places are not on the map: the free city database is not installed",
        ),
        DbState::Unreadable => Check::new(
            Kind::MapUnreadable,
            Level::Ok,
            "Places are not on the map: the city database cannot be read",
        ),
        DbState::Installed { age_days } if *age_days > MAP_OLD_DAYS => Check::new(
            Kind::MapOld,
            Level::Ok,
            format!("The city database is {age_days} days old"),
        ),
        DbState::Installed { .. } => return None,
    })
}

/// The background watch, as one check. Running: fine. Wanted but not
/// running: worth a look, since new files then go unchecked until the
/// window is opened. Paused or
/// switched off: the user's choice, offered quietly.
pub fn watch_check(state: crate::watch::State) -> Check {
    use crate::watch::State;
    match state {
        State::Running => Check::new(
            Kind::Watch,
            Level::Ok,
            "Foil keeps watch while its window is closed",
        ),
        State::Paused(since) => Check::new(
            Kind::WatchPaused,
            Level::Ok,
            format!(
                "Foil's background watch is paused since {}",
                crate::activity::when(since, crate::scan::now())
            ),
        ),
        State::Stopped => Check::new(
            Kind::WatchStopped,
            Level::Warn,
            "Foil's background watch is not running",
        ),
        State::Off => Check::new(
            Kind::WatchOff,
            Level::Ok,
            "Foil only checks while its window is open: its background watch is off",
        ),
    }
}

/// What the last look at the running programs found, as a check: worth a
/// look (two notable signs) or action needed (a strong sign, or a library
/// forced into every program); `None` when nothing counts, or Foil was not
/// asked to look. Foil claims nothing about programs it did not read, so it never claims all is
/// well. `about` holds the keys of the programs it counts.
pub fn programs_check(r: &crate::procs::Report) -> Option<Check> {
    use crate::procs::Standing;
    let counted: Vec<&crate::procs::Program> = r.counted().collect();
    if counted.is_empty() && r.preload_all.is_empty() {
        return None;
    }
    let level = if !r.preload_all.is_empty()
        || counted
            .iter()
            .any(|s| s.standing == Some(Standing::Suspicious))
    {
        Level::Bad
    } else {
        Level::Warn
    };
    let names: Vec<String> = counted.iter().map(|s| s.name.clone()).collect();
    let text = match names.as_slice() {
        [] => "A library is forced into every program on this computer".to_string(),
        [one] => format!("{one} looks suspicious"),
        many => format!(
            "{} programs look suspicious: {}",
            many.len(),
            name_list(many)
        ),
    };
    Some(
        Check::new(Kind::SuspiciousPrograms, level, text)
            .about(counted.iter().map(|s| s.key.clone()).collect()),
    )
}

/// Why a scan failed, in plain words, from what the scan report says.
pub fn scan_failure(errors: &[String]) -> String {
    const PLAIN: &str = "The scanner stopped with an error.";
    let Some(first) = errors.first() else {
        return PLAIN.into();
    };
    let lower = first.to_ascii_lowercase();
    let has = |w: &[&str]| w.iter().any(|w| lower.contains(w));
    if has(&["no supported database", "database initiali", "cl_load"]) {
        return "The scanner has no virus signatures to check against.".into();
    }
    if has(&["clamd", "connect", "socket"]) {
        return "The fast scanner could not be reached.".into();
    }
    if has(&[
        "exited with",
        "stopped unexpectedly",
        "could not read which file",
    ]) {
        return PLAIN.into();
    }
    let clean: String = first
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    // A sentence Foil wrote ("There are no folders to scan: …"); anything
    // else is the scanner's own output, which is not shown as it is.
    if clean.starts_with(|c: char| c.is_uppercase())
        && clean.ends_with('.')
        && !clean.starts_with("ERROR")
        && !clean.starts_with("WARNING")
        && !clean.starts_with("LibClamAV")
    {
        clean
    } else {
        PLAIN.into()
    }
}

/// The last scan: none, failed, threats, too long ago, or fine. A threat
/// that is still open is named whatever else is true: also when the last
/// scan of the folder list failed, and when the list was never scanned and
/// the threat comes from a scan of chosen files.
pub fn scan_check(scan: Option<&ScanReport>, now: u64) -> Check {
    let none = || Check::new(Kind::NoScan, Level::Warn, "No scan yet");
    let Some(r) = scan else {
        return none();
    };
    let open: Vec<String> = r
        .findings
        .iter()
        .filter(|f| !f.quarantined)
        .map(|f| f.path.clone())
        .collect();
    if !open.is_empty() {
        return threats_check(open);
    }
    if !r.of_the_list() {
        return none();
    }
    let age = Duration::from_secs(now.saturating_sub(r.time));
    match r.outcome {
        Outcome::Failed => Check::new(Kind::ScanFailed, Level::Warn, "Last scan failed")
            .about(vec![scan_failure(&r.errors)]),
        _ if age.as_secs() > STALE_SCAN_SECS => Check::new(
            Kind::OldScan,
            Level::Warn,
            format!("Last scan {}", human_age(age)),
        ),
        _ if !r.findings.is_empty() => Check::new(Kind::Scan, Level::Ok, "Threats quarantined"),
        // Nothing was found, but not every file was looked at: that is said,
        // and never called clean.
        _ if r.warnings.left_out() > 0 => Check::new(
            Kind::Scan,
            Level::Ok,
            format!(
                "No threats found, {} not scanned, {}",
                crate::scan::files(r.warnings.left_out()),
                human_age(age)
            ),
        ),
        _ => Check::new(
            Kind::Scan,
            Level::Ok,
            format!("Scan clean, {}", human_age(age)),
        ),
    }
}

/// One port open to the network, as the verdict names it.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenPort {
    pub key: String,
    pub port: u16,
    /// `None` when Foil cannot see the program (another user's).
    pub program: Option<String>,
}

/// Ports open to the network that are not marked expected, in port order.
pub fn ports_check(open: &[OpenPort]) -> Check {
    let keys = open.iter().map(|p| p.key.clone()).collect();
    match open {
        [] => Check::new(
            Kind::Ports,
            Level::Ok,
            "No unexpected ports open to the network",
        ),
        [p] => Check::new(
            Kind::OpenPorts,
            Level::Warn,
            format!(
                "{} is open to your network",
                match &p.program {
                    Some(name) => format!("{name} on port {}", p.port),
                    None => format!("Port {}", p.port),
                }
            ),
        )
        .about(keys),
        many => {
            let mut names: Vec<String> = Vec::new();
            for p in many {
                let name = p
                    .program
                    .clone()
                    .unwrap_or_else(|| format!("port {}", p.port));
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            Check::new(
                Kind::OpenPorts,
                Level::Warn,
                format!(
                    "{} ports are open to your network: {}",
                    many.len(),
                    name_list(&names)
                ),
            )
            .about(keys)
        }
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

pub fn evaluate_with(
    engine: Option<Engine>,
    signature_age: Option<Duration>,
    scan: Option<&ScanReport>,
    net: &Snapshot,
    firewall: Firewall,
    now: u64,
    expected: &BTreeSet<String>,
) -> Verdict {
    let mut checks = vec![scanner_check(engine)];
    if engine.is_some() {
        checks.push(signatures_check(signature_age));
    }
    checks.push(scan_check(scan, now));
    let open: Vec<OpenPort> = unexpected_ports(net, expected)
        .into_iter()
        .map(|s| OpenPort {
            key: crate::expected::key(s),
            port: s.local_port,
            program: s.process.clone(),
        })
        .collect();
    checks.push(ports_check(&open));
    checks.push(firewall_check(firewall));
    Verdict::of(checks)
}

/// The checks as lines for `foil --self-check`: each with what Foil offers
/// to do about it in its window, never a command to type.
pub fn report(v: &Verdict) -> Vec<String> {
    let mut out = Vec::new();
    for c in &v.checks {
        let tag = if c.kind.setup() {
            "set up"
        } else {
            c.level.css()
        };
        out.push(format!("  [{tag:<6}] {}", c.text));
        if c.kind == Kind::ScanFailed
            && let Some(why) = c.about.first()
        {
            out.push(format!("           {why}"));
        }
        if let Some(fix) = c.kind.fix()
            && (c.needs_attention() || c.kind.setup())
        {
            out.push(format!("           {}", fix.offer()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Finding;

    #[test]
    fn running_programs_count_by_their_signs() {
        use crate::procs::{Program, Report, Sign, Standing};
        let program = |name: &str, standing, expected| Program {
            key: format!("{name}@1"),
            pid: 1,
            start_ticks: 1,
            name: name.into(),
            exe: None,
            args: vec![],
            uid: 1000,
            user: "me".into(),
            started: 0,
            parents: vec![],
            remotes: vec![],
            memory_kb: 0,
            cpu: 0.0,
            signs: vec![Sign::Traced { by: "x".into() }],
            expected,
            standing: Some(standing),
            paused: false,
            ..Default::default()
        };
        let mut r = Report::default();
        assert!(programs_check(&r).is_none(), "never looked: no claim");
        r.programs = vec![
            program("tool", Standing::Unusual, false),
            program("mine", Standing::Suspicious, true),
        ];
        assert!(programs_check(&r).is_none(), "unusual or expected");
        r.programs.push(program("odd", Standing::Doubtful, false));
        let c = programs_check(&r).unwrap();
        assert_eq!(
            (c.level, c.text.as_str()),
            (Level::Warn, "odd looks suspicious")
        );
        assert_eq!(c.about, ["odd@1"]);
        r.programs
            .push(program("xmrig", Standing::Suspicious, false));
        let c = programs_check(&r).unwrap();
        assert_eq!(c.level, Level::Bad);
        assert_eq!(c.text, "2 programs look suspicious: odd and xmrig");
        assert_eq!(c.kind.fix(), Some(Fix::Review));
        let r = Report {
            preload_all: vec!["/lib/x.so".into()],
            ..Report::default()
        };
        assert_eq!(programs_check(&r).unwrap().level, Level::Bad);
    }

    /// The words of the checks the verdict names; every check's when all
    /// is well.
    fn named_words(v: &Verdict) -> String {
        let all = v.level == Level::Ok;
        v.checks
            .iter()
            .filter(|c| all || c.level == v.level)
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join("  ·  ")
    }

    #[test]
    fn checks_read_as_part_of_one_sentence_and_names_keep_their_capitals() {
        assert_eq!(in_sentence("No scan yet"), "no scan yet");
        assert_eq!(in_sentence("The firewall is off"), "the firewall is off");
        assert_eq!(in_sentence("ClamAV ready"), "ClamAV ready");
        assert_eq!(
            in_sentence("Foil cannot read the firewall's settings"),
            "Foil cannot read the firewall's settings"
        );
        assert_eq!(
            in_sentence("postgres on port 5432"),
            "postgres on port 5432"
        );
        let v = Verdict::of(vec![scan_check(None, 0), firewall_check(Firewall::Off)]);
        assert_eq!(
            v.sentence(),
            "Worth a look: no scan yet; the firewall is off"
        );
    }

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
            extra: vec![],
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
        assert!(named_words(&v).contains("Scan clean, 10 min ago"));
        assert!(v.checks.iter().all(|c| c.kind.fix().is_none()));
    }

    #[test]
    fn a_scan_that_left_files_out_is_not_called_clean() {
        let mut r = scan(Outcome::Incomplete, vec![], NOW - 600);
        r.warnings.unreadable_count = 2;
        let c = scan_check(Some(&r), NOW);
        assert_eq!(c.text, "No threats found, 2 files not scanned, 10 min ago");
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
        assert_eq!(named_words(&v), "eicar was flagged as a threat");
        assert_eq!(v.sentence(), "Action needed: eicar was flagged as a threat");
        let threats = v.named().next().unwrap();
        assert_eq!(threats.kind, Kind::Threats);
        assert_eq!(threats.about, ["/x/eicar"]);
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
    fn an_open_threat_is_named_whatever_else_the_last_scan_says() {
        // The last scan of the list failed, but a threat from before stands.
        let failed = scan(Outcome::Failed, vec![eicar(false)], NOW);
        assert_eq!(scan_check(Some(&failed), NOW).kind, Kind::Threats);
        let failed = scan(Outcome::Failed, vec![eicar(true)], NOW);
        assert_eq!(scan_check(Some(&failed), NOW).kind, Kind::ScanFailed);
        // Found by a scan of one file, before the list was ever scanned.
        let chosen = scan(Outcome::Infected, vec![eicar(false)], 0);
        assert_eq!(scan_check(Some(&chosen), NOW).kind, Kind::Threats);
        // Once it is in quarantine there is still no scan of the list.
        let chosen = scan(Outcome::Infected, vec![eicar(true)], 0);
        let c = scan_check(Some(&chosen), NOW);
        assert_eq!((c.kind, c.text.as_str()), (Kind::NoScan, "No scan yet"));
        // An old scan with an open threat: the threat comes first.
        let old = scan(Outcome::Infected, vec![eicar(false)], NOW - 30 * 86_400);
        assert_eq!(scan_check(Some(&old), NOW).kind, Kind::Threats);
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
        assert!(named_words(&v).contains("Signatures updated 4 days ago"));
        assert!(named_words(&v).contains("Last scan 10 days ago"));
    }

    fn kinds(v: &Verdict) -> Vec<Kind> {
        v.checks.iter().map(|c| c.kind).collect()
    }

    #[test]
    fn every_failing_check_has_a_kind_a_level_and_a_fix_and_no_command() {
        let failed = ScanReport {
            errors: vec!["clamdscan exited with code 2".into()],
            ..scan(Outcome::Failed, vec![], NOW)
        };
        let v = evaluate_with(
            Some(Engine::Standalone),
            None,
            Some(&failed),
            &Snapshot::default(),
            Firewall::Missing,
            NOW,
            &BTreeSet::new(),
        );
        assert_eq!(
            kinds(&v),
            [
                Kind::SlowScanner,
                Kind::NoSignatures,
                Kind::ScanFailed,
                Kind::Ports,
                Kind::FirewallMissing
            ]
        );
        assert_eq!(v.level, Level::Bad);
        assert_eq!(v.sentence(), "Action needed: no virus signatures");
        for c in &v.checks {
            assert!(
                !c.text.contains("run ") && !c.text.contains("freshclam"),
                "{c:?}"
            );
            if c.needs_attention() || c.kind.setup() {
                assert!(c.kind.fix().is_some(), "{c:?}");
            }
        }
        assert_eq!(
            v.checks[2].about,
            ["The fast scanner could not be reached."],
            "the reason, in plain words"
        );
        // The slow scanner is offered, never counted.
        assert_eq!(v.checks[0].level, Level::Ok);
        assert!(v.checks[0].kind.setup());
    }

    #[test]
    fn the_scanner_the_signatures_and_the_scan_each_say_what_is_wrong() {
        assert_eq!(scanner_check(None).kind, Kind::ScannerMissing);
        assert_eq!(scanner_check(Some(Engine::Daemon)).kind, Kind::Scanner);
        assert_eq!(signatures_check(None).level, Level::Bad);
        assert_eq!(signatures_check(Some(HOUR * 100)).kind, Kind::OldSignatures);
        assert_eq!(signatures_check(Some(HOUR)).kind, Kind::Signatures);
        assert_eq!(scan_check(None, NOW).kind, Kind::NoScan);
        assert_eq!(
            Kind::OldSignatures.fix(),
            Some(Fix::Helper(Job::UpdateSignatures))
        );
        for k in [Kind::ScannerMissing, Kind::NoSignatures, Kind::SlowScanner] {
            assert_eq!(k.fix(), Some(Fix::Helper(Job::SetUpScanner)), "{k:?}");
        }
        assert_eq!(
            Kind::FirewallMissing.fix(),
            Some(Fix::Helper(Job::InstallFirewall))
        );
        assert_eq!(Kind::ScanFailed.fix(), Some(Fix::Scan));
    }

    #[test]
    fn the_map_is_offered_quietly_and_never_turns_the_verdict() {
        use crate::geo::DbState;
        for (state, kind) in [
            (DbState::Missing, Some(Kind::MapMissing)),
            (DbState::Unreadable, Some(Kind::MapUnreadable)),
            (DbState::Installed { age_days: 60 }, Some(Kind::MapOld)),
            (DbState::Installed { age_days: 20 }, None),
        ] {
            let c = map_check(&state);
            assert_eq!(c.as_ref().map(|c| c.kind), kind, "{state:?}");
            if let Some(c) = c {
                assert_eq!(c.level, Level::Ok);
                assert!(c.kind.setup());
                assert_eq!(c.kind.fix(), Some(Fix::Map));
                let r = scan(Outcome::Clean, vec![], NOW - 600);
                let mut checks = evaluate_with(
                    Some(Engine::Daemon),
                    Some(HOUR),
                    Some(&r),
                    &Snapshot::default(),
                    Firewall::On,
                    NOW,
                    &BTreeSet::new(),
                )
                .checks;
                checks.push(c);
                let v = Verdict::of(checks);
                assert_eq!(v.sentence(), "Protected: nothing needs your attention");
            }
        }
    }

    #[test]
    fn why_a_scan_failed_is_said_in_plain_words() {
        let s = |e: &str| scan_failure(&[e.to_string()]);
        assert_eq!(
            s("There are no folders to scan: ~/Music no longer exists."),
            "There are no folders to scan: ~/Music no longer exists."
        );
        assert_eq!(
            s("ERROR: Could not connect to clamd on LocalSocket /run/clamav/clamd.ctl"),
            "The fast scanner could not be reached."
        );
        assert_eq!(
            s("LibClamAV Error: cli_loaddbdir(): No supported database files found"),
            "The scanner has no virus signatures to check against."
        );
        assert_eq!(
            s("clamscan stopped unexpectedly"),
            "The scanner stopped with an error."
        );
        assert_eq!(
            s("lstat() failed: weird"),
            "The scanner stopped with an error."
        );
        assert_eq!(scan_failure(&[]), "The scanner stopped with an error.");
    }

    #[test]
    fn the_self_check_offers_what_the_window_does_never_a_command() {
        let v = evaluate_with(
            None,
            None,
            None,
            &Snapshot::default(),
            Firewall::Off,
            NOW,
            &BTreeSet::new(),
        );
        let lines = report(&v).join("\n");
        assert!(
            lines.contains("[bad   ] No virus scanner is installed"),
            "{lines}"
        );
        assert!(lines.contains("Foil can set this up: open Foil"), "{lines}");
        assert!(lines.contains("Foil can scan now: open Foil"), "{lines}");
        assert!(lines.contains("Foil can turn it on: open Foil"), "{lines}");
        for word in ["sudo", "systemctl", "freshclam", "pacman", "run "] {
            assert!(!lines.contains(word), "{word} in {lines}");
        }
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
        assert_eq!(
            v.named().next().unwrap().about,
            ["tcp/22/sshd", "tcp/3000/node", "tcp/5432/postgres"]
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
            (Firewall::Off, "Worth a look: the firewall is off"),
            (
                Firewall::Missing,
                "Worth a look: no firewall is installed, so nothing keeps other computers out",
            ),
            (
                Firewall::Unreadable,
                "Worth a look: Foil cannot read the firewall's settings, so it cannot tell what gets in",
            ),
            (
                Firewall::Other(crate::firewall::Other::Firewalld),
                "Worth a look: another firewall is in use (firewalld), and Foil cannot read or change it",
            ),
        ] {
            let v = eval(fw);
            assert_eq!(v.level, Level::Warn, "{fw:?}");
            assert_eq!(v.sentence(), says);
        }
        // `--self-check` says the same and offers no second firewall.
        let other = eval(Firewall::Other(crate::firewall::Other::Nftables));
        assert!(!other.checks.iter().any(|c| matches!(
            c.kind.fix(),
            Some(Fix::Helper(Job::InstallFirewall) | Fix::FirewallOn)
        )));
        let lines = report(&other).join("\n");
        assert!(
            lines.contains("[warn  ] Another firewall is in use (nftables)"),
            "{lines}"
        );
        assert!(lines.contains(Fix::LookAgain.offer()), "{lines}");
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
