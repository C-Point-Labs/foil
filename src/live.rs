//! The live machine behind `model::live()`, and the worker that carries out
//! `model::Action`s.
//!
//! One process-wide `Live` keeps what must outlive a refresh: the GeoIP
//! reader, the history, the expected ports and a running scan. `perform`
//! blocks (the interface calls it from a worker thread); whenever the model
//! changes, `revision()` goes up.

use crate::folders::{FolderCount, LOOSE};
use crate::geo::{self, GeoDb, Locate};
use crate::history::History;
use crate::model::{
    Action, Folder, GeoPoint, Model, OpenPort, Place, ScanState, Subject, Threat, Timeline, Verdict,
};
use crate::net::Snapshot;
use crate::scan::{self, Engine, Finding, Progress, ScanReport};
use crate::{ai, expected, status};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Shared {
    scan: Option<Progress>,
    stop: Arc<AtomicBool>,
    /// Report time whose missing folder counts are being taken in the background.
    counting: Option<u64>,
    /// Counts taken for a report saved without them: (report time, counts).
    counts: Option<(u64, Vec<FolderCount>)>,
}

pub struct Live {
    shared: Mutex<Shared>,
    history: Mutex<History>,
    expected: Mutex<BTreeSet<String>>,
    geo: Option<GeoDb>,
    home: Option<GeoPoint>,
    revision: AtomicU64,
}

pub fn get() -> &'static Live {
    static LIVE: OnceLock<Live> = OnceLock::new();
    LIVE.get_or_init(|| Live {
        shared: Mutex::default(),
        history: Mutex::new(History::open_default()),
        expected: Mutex::new(expected::load()),
        geo: GeoDb::open(&geo::db_path()),
        home: geo::home(),
        revision: AtomicU64::new(0),
    })
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
}

impl Live {
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    fn changed(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
    }

    pub fn geo_db(&self) -> Option<&GeoDb> {
        self.geo.as_ref()
    }

    /// Read the machine and build the model. Records the connection count,
    /// open ports and signature updates in the history as it goes.
    pub fn model(&self) -> Model {
        let now = scan::now();
        let snap = crate::net::snapshot();
        let report = scan::load_report();
        let engine = scan::detect_engine();
        let sig_age = scan::signature_age();
        let places = geo::places(&snap, self.geo.as_ref().map(|g| g as &dyn Locate));
        let connections: usize = places.iter().map(|p| p.connections).sum();
        let port_keys: Vec<String> = unique_exposed(&snap).iter().map(expected::key).collect();
        let (timeline, open_for) = {
            let mut h = lock(&self.history);
            let _ = h.record_connections(now, connections);
            let _ = h.record_ports(now, &port_keys);
            if let Some(age) = sig_age {
                let _ = h.record_signatures(now, now.saturating_sub(age.as_secs()));
            }
            let open_for: Vec<u64> = port_keys.iter().map(|k| h.open_for(k, now)).collect();
            (h.timeline(now), open_for)
        };
        let mut shared = lock(&self.shared);
        let backfilled = match &report {
            Some(r) if r.folders.is_empty() && shared.scan.is_none() => match &shared.counts {
                Some((t, c)) if *t == r.time => Some(c.clone()),
                _ => {
                    if shared.counting != Some(r.time) {
                        shared.counting = Some(r.time);
                        let time = r.time;
                        std::thread::spawn(move || get().backfill(time));
                    }
                    None
                }
            },
            _ => None,
        };
        let report = report.map(|mut r| {
            if let Some(c) = backfilled {
                r.folders = c;
            }
            r
        });
        assemble(Inputs {
            now,
            snap: &snap,
            report: report.as_ref(),
            engine,
            sig_age,
            expected: &lock(&self.expected),
            places,
            home: self.home,
            open_for: &open_for,
            timeline,
            running: shared.scan.clone(),
            claude_inline: matches!(ai::backend(), Ok(ai::Backend::Api(_))),
            home_dir: &home_dir(),
        })
    }

    /// Count the folders of a report saved without counts, then tell the
    /// interface. Runs once per report.
    fn backfill(&self, time: u64) {
        let counts = scan::backfill_folders(&scan::report_path(), time);
        {
            let mut s = lock(&self.shared);
            s.counting = None;
            if let Some(c) = counts {
                s.counts = Some((time, c));
            }
        }
        self.changed();
    }

    /// Carry out an action, blocking. See `model::perform`.
    pub fn perform(&self, action: Action) -> Result<Option<String>, String> {
        let result = match action {
            Action::Scan(paths) => self.scan(paths).map(|()| None),
            Action::StopScan => {
                lock(&self.shared).stop.store(true, Ordering::Relaxed);
                Ok(None)
            }
            Action::SetExpected { key, expected } => {
                expected::set(&expected::path(), &key, expected)
                    .map(|set| {
                        *lock(&self.expected) = set;
                        None
                    })
                    .map_err(|e| format!("Could not save your choice: {e}"))
            }
            Action::Quarantine { path } => scan::quarantine_finding(&path)
                .map(|_| None)
                .map_err(|e| format!("Could not quarantine {path}: {e}")),
            Action::Explain(subject) => {
                let inline = matches!(ai::backend(), Ok(ai::Backend::Api(_)));
                self.ask(&subject).map(|a| inline.then_some(a))
            }
        };
        self.changed();
        result
    }

    fn scan(&self, paths: Vec<String>) -> Result<(), String> {
        let stop = {
            let mut s = lock(&self.shared);
            if s.scan.is_some() {
                return Err("A scan is already running.".into());
            }
            s.scan = Some(Progress {
                fraction: None,
                current: "Starting".into(),
            });
            s.stop = Arc::new(AtomicBool::new(false));
            s.stop.clone()
        };
        self.changed();
        let targets: Vec<PathBuf> = if paths.is_empty() {
            scan::default_targets(&home_dir())
        } else {
            paths.into_iter().map(PathBuf::from).collect()
        };
        let last = Mutex::new(Instant::now() - Duration::from_secs(1));
        let report = scan::run_with(
            &targets,
            &|p| {
                lock(&self.shared).scan = Some(p);
                let mut l = lock(&last);
                if l.elapsed() >= Duration::from_millis(150) {
                    *l = Instant::now();
                    drop(l);
                    self.changed();
                }
            },
            &stop,
        );
        lock(&self.shared).scan = None;
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        scan::save_report(&report).map_err(|e| format!("Could not save the scan result: {e}"))?;
        match report.outcome {
            scan::Outcome::Failed => Err(report
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "The scan failed.".into())),
            _ => Ok(()),
        }
    }

    /// Ask Claude about `subject`, sending only metadata (see `ai::context`).
    fn ask(&self, subject: &Subject) -> Result<String, String> {
        let snap = crate::net::snapshot();
        let report = scan::load_report();
        match subject {
            Subject::Overview => ai::ask(&ai::Topic::Overview {
                scan: report.as_ref(),
                net: &snap,
                signature_age_hours: scan::signature_age().map(|a| a.as_secs() / 3600),
            }),
            Subject::Port { key } => {
                let s = unique_exposed(&snap)
                    .into_iter()
                    .find(|s| expected::key(s) == *key)
                    .ok_or("That port is no longer open.")?;
                ai::ask(&ai::Topic::Socket { socket: &s })
            }
            Subject::Place { label } => {
                let places = geo::places(&snap, self.geo.as_ref().map(|g| g as &dyn Locate));
                let place = places
                    .iter()
                    .find(|p| p.label == *label)
                    .ok_or("There are no connections to that place anymore.")?;
                ai::ask(&ai::Topic::Place { place })
            }
            Subject::Threat { path } => {
                let r = report.ok_or("There is no scan result.")?;
                let finding = r
                    .findings
                    .iter()
                    .find(|f| f.path == *path)
                    .ok_or("That file is not in the last scan result.")?;
                ai::ask(&ai::Topic::Finding { finding })
            }
        }
    }
}

/// Exposed listeners, one per key (IPv4 and IPv6 binds of one port are one).
fn unique_exposed(snap: &Snapshot) -> Vec<crate::net::Socket> {
    let mut seen = BTreeSet::new();
    snap.exposed()
        .filter(|s| seen.insert(expected::key(s)))
        .cloned()
        .collect()
}

pub struct Inputs<'a> {
    pub now: u64,
    pub snap: &'a Snapshot,
    pub report: Option<&'a ScanReport>,
    pub engine: Option<Engine>,
    pub sig_age: Option<Duration>,
    pub expected: &'a BTreeSet<String>,
    pub places: Vec<Place>,
    pub home: Option<GeoPoint>,
    /// Per `unique_exposed` socket, seconds open.
    pub open_for: &'a [u64],
    pub timeline: Timeline,
    pub running: Option<Progress>,
    pub claude_inline: bool,
    pub home_dir: &'a Path,
}

/// Build the model from what was read. Pure, for tests.
pub fn assemble(i: Inputs) -> Model {
    let v = status::evaluate_with(i.engine, i.sig_age, i.report, i.snap, i.now, i.expected);
    let mut open_ports: Vec<OpenPort> = unique_exposed(i.snap)
        .iter()
        .zip(i.open_for.iter().copied().chain(std::iter::repeat(0)))
        .map(|(s, open_for_secs)| {
            let key = expected::key(s);
            let program = expected::program(s);
            OpenPort {
                expected: i.expected.contains(&key),
                hint: expected::hint(&program, s.local_port),
                key,
                port: s.local_port,
                proto: match s.proto {
                    crate::net::Proto::Tcp => "tcp",
                    crate::net::Proto::Udp => "udp",
                },
                program,
                open_for_secs,
            }
        })
        .collect();
    open_ports.sort_by_key(|p| (p.expected, p.port));
    let uncounted = |p: &Path| Folder {
        label: tilde(p, i.home_dir),
        path: p.display().to_string(),
        files: 0,
        counted: false,
        threats: Vec::new(),
        children: Vec::new(),
    };
    let folders = match i.report {
        Some(r) if !r.folders.is_empty() => r
            .folders
            .iter()
            .map(|f| folder(f, &r.findings, i.home_dir))
            .collect(),
        // Counts are being taken in the background; threats still show.
        Some(r) => r
            .paths
            .iter()
            .map(|p| Folder {
                threats: threats_in(&r.findings, Path::new(p), false),
                ..uncounted(Path::new(p))
            })
            .collect(),
        None => scan::default_targets(i.home_dir)
            .iter()
            .map(|p| uncounted(p))
            .collect(),
    };
    let scan = match (&i.running, i.report) {
        (Some(p), _) => ScanState::Running {
            fraction: p.fraction,
            current: p.current.clone(),
        },
        (None, Some(r)) => ScanState::Done {
            age_secs: i.now.saturating_sub(r.time),
            took_ms: r.duration_ms,
        },
        (None, None) => ScanState::Never,
    };
    Model {
        verdict: Verdict {
            level: v.level,
            text: v.sentence(),
        },
        home: i.home,
        connections: i.places.iter().map(|p| p.connections).sum(),
        places: i.places,
        open_ports,
        local_listeners: i.snap.listening().filter(|s| !s.is_exposed()).count(),
        folders,
        scan,
        scanner: i.engine.map(|e| e.label().to_string()),
        signature_age_secs: i.sig_age.map(|d| d.as_secs()),
        timeline: i.timeline,
        claude_inline: i.claude_inline,
    }
}

fn tilde(p: &Path, home: &Path) -> String {
    match p.strip_prefix(home) {
        Ok(rest) if !home.as_os_str().is_empty() => format!("~/{}", rest.display()),
        _ => p.display().to_string(),
    }
}

fn threats_in(findings: &[Finding], dir: &Path, direct_only: bool) -> Vec<Threat> {
    findings
        .iter()
        .filter(|f| {
            let p = Path::new(&f.path);
            if direct_only {
                p.parent() == Some(dir)
            } else {
                p.starts_with(dir)
            }
        })
        .map(|f| Threat {
            path: f.path.clone(),
            signature: f.signature.clone(),
            quarantined: f.quarantined,
        })
        .collect()
}

fn folder(f: &FolderCount, findings: &[Finding], home: &Path) -> Folder {
    let root = Path::new(&f.path);
    Folder {
        label: tilde(root, home),
        path: f.path.clone(),
        files: f.files,
        counted: true,
        threats: threats_in(findings, root, false),
        children: f
            .children
            .iter()
            .map(|(name, files)| {
                let loose = name == LOOSE && !root.join(name).is_dir();
                let path = if loose {
                    root.to_path_buf()
                } else {
                    root.join(name)
                };
                Folder {
                    label: name.clone(),
                    path: path.display().to_string(),
                    files: *files,
                    counted: true,
                    threats: threats_in(findings, &path, loose),
                    children: Vec::new(),
                }
            })
            .collect(),
    }
}

/// Lines for `foil --self-check`: what the live model sees.
pub fn facts() -> Vec<String> {
    let live = get();
    // A one-shot run cannot wait for the background count: count now.
    if let Some(r) = scan::load_report().filter(|r| r.folders.is_empty()) {
        scan::backfill_folders(&scan::report_path(), r.time);
    }
    let m = live.model();
    let mut out = vec![format!("verdict:  {}", m.verdict.text)];
    out.push(match live.geo_db() {
        Some(db) => format!(
            "geoip:    {} at {}",
            db.describe(),
            geo::db_path().display()
        ),
        None => format!(
            "geoip:    not installed ({}; run bin/install --geoip)",
            geo::db_path().display()
        ),
    });
    out.push(match m.home {
        Some(h) => format!("home:     {:.1}, {:.1} (from the time zone)", h.lat, h.lon),
        None => "home:     unknown".into(),
    });
    let placed = m.places.iter().filter(|p| p.at.is_some()).count();
    out.push(format!(
        "places:   {} ({} on the map), {} connections to the internet",
        m.places.len(),
        placed,
        m.connections
    ));
    for p in m.places.iter().take(5) {
        out.push(format!(
            "  {:>3}  {}  ({})",
            p.connections,
            p.label,
            p.programs.join(", ")
        ));
    }
    out.push(format!(
        "ports:    {} open to the network, {} local only",
        m.open_ports.len(),
        m.local_listeners
    ));
    for p in &m.open_ports {
        out.push(format!(
            "  {}{}  open {}{}",
            p.key,
            if p.expected { " (expected)" } else { "" },
            status::human_age(Duration::from_secs(p.open_for_secs)).replace(" ago", ""),
            p.hint
                .as_ref()
                .map(|h| format!("  {h}"))
                .unwrap_or_default()
        ));
    }
    for f in &m.folders {
        out.push(format!(
            "folder:   {}  {} files, {} subfolders, {} threats",
            f.label,
            if f.counted {
                f.files.to_string()
            } else {
                "(not counted yet)".into()
            },
            f.children.len(),
            f.threats.len()
        ));
    }
    let samples = m.timeline.connections.iter().flatten().count();
    out.push(format!(
        "history:  {samples}/{} samples, {} scans, {} signature updates in 24 h",
        m.timeline.connections.len(),
        m.timeline.scans.len(),
        m.timeline.signature_updates.len()
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folders::FolderCount;
    use crate::net::{Proto, Socket};
    use crate::scan::Outcome;

    fn listener(port: u16, process: &str, v6: bool) -> Socket {
        let any = if v6 { "::" } else { "0.0.0.0" };
        Socket {
            proto: Proto::Tcp,
            local: any.parse().unwrap(),
            local_port: port,
            remote: any.parse().unwrap(),
            remote_port: 0,
            state: 0x0A,
            uid: 1000,
            inode: port as u64 + v6 as u64,
            process: Some(process.into()),
            pid: Some(1),
        }
    }

    #[test]
    fn assembles_ports_folders_and_verdict() {
        let home = Path::new("/home/me");
        let snap = Snapshot {
            sockets: vec![
                listener(22, "sshd", false),
                listener(22, "sshd", true),
                listener(5432, "postgres", false),
            ],
        };
        let report = ScanReport {
            time: 1000,
            paths: vec!["/home/me/Downloads".into()],
            engine: "clamd".into(),
            outcome: Outcome::Infected,
            findings: vec![
                Finding {
                    path: "/home/me/Downloads/pdf/bad.pdf".into(),
                    signature: "Pdf.Bad".into(),
                    sha256: None,
                    size: None,
                    quarantined: false,
                },
                Finding {
                    path: "/home/me/Downloads/eicar.com".into(),
                    signature: "Eicar".into(),
                    sha256: None,
                    size: None,
                    quarantined: true,
                },
            ],
            errors: vec![],
            duration_ms: 900,
            folders: vec![FolderCount {
                path: "/home/me/Downloads".into(),
                files: 10,
                children: vec![("pdf".into(), 6), (LOOSE.into(), 4)],
                capped: false,
            }],
        };
        let expected: BTreeSet<String> = ["tcp/22/sshd".to_string()].into();
        let m = assemble(Inputs {
            now: 1600,
            snap: &snap,
            report: Some(&report),
            engine: Some(Engine::Daemon),
            sig_age: Some(Duration::from_secs(3600)),
            expected: &expected,
            places: vec![],
            home: None,
            open_for: &[7200, 60],
            timeline: History::open(PathBuf::from("/nonexistent/h")).timeline(1600),
            running: None,
            claude_inline: false,
            home_dir: home,
        });
        assert_eq!(m.open_ports.len(), 2, "v4 and v6 binds of one port are one");
        assert_eq!(m.open_ports[0].key, "tcp/5432/postgres", "unexpected first");
        assert_eq!(m.open_ports[0].open_for_secs, 60);
        assert!(m.open_ports[1].expected && m.open_ports[1].hint.is_some());
        assert_eq!(m.verdict.level, crate::status::Level::Bad);
        assert!(m.verdict.text.contains("bad.pdf"), "{}", m.verdict.text);
        assert!(!m.verdict.text.contains("sshd"), "{}", m.verdict.text);
        let f = &m.folders[0];
        assert_eq!(f.label, "~/Downloads");
        assert_eq!(f.threats.len(), 2);
        assert_eq!(f.children[0].path, "/home/me/Downloads/pdf");
        assert_eq!(f.children[0].threats[0].signature, "Pdf.Bad");
        assert_eq!(f.children[1].label, LOOSE);
        assert_eq!(f.children[1].threats[0].signature, "Eicar");
        assert_eq!(
            m.scan,
            ScanState::Done {
                age_secs: 600,
                took_ms: 900
            }
        );
    }
}
