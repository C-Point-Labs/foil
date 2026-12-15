//! The live machine behind `model::live()`, and the worker that carries out
//! `model::Action`s.
//!
//! One process-wide `Live` keeps what must outlive a refresh: the GeoIP
//! reader, the history, the expected ports and a running scan. `perform`
//! blocks (the interface calls it from a worker thread); whenever the model
//! changes, `revision()` goes up.

use crate::folders::{FolderCount, LOOSE, Saved, Target};
use crate::geo::{self, GeoDb, Locate};
use crate::history::History;
use crate::model::{
    Action, ClaudeState, Folder, GeoPoint, Model, OpenPort, Place, ScanState, Subject, Threat,
    Timeline, Verdict,
};
use crate::net::Snapshot;
use crate::scan::{self, Engine, Finding, Progress, ScanReport};
use crate::{ai, expected, status};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Shared {
    scan: Option<Progress>,
    stop: Arc<AtomicBool>,
    claude: ClaudeState,
    answers: Vec<(Subject, String)>,
    /// Cancels the question being answered; replaced for every question.
    asking: Arc<AtomicBool>,
    /// Folders whose counts are being taken in the background.
    counting: HashSet<String>,
    /// Counts taken outside a scan (new folders, old reports), by path.
    counts: HashMap<String, FolderCount>,
}

pub struct Live {
    shared: Mutex<Shared>,
    history: Mutex<History>,
    expected: Mutex<BTreeSet<String>>,
    folders: Mutex<Option<(Saved, Option<String>)>>,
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
        folders: Mutex::default(),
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
        let home = home_dir();
        let targets = self.targets(&home);
        let mut shared = lock(&self.shared);
        let mut counts = shared.counts.clone();
        if let Some(r) = &report {
            for f in &r.folders {
                counts.insert(f.path.clone(), f.clone());
            }
        }
        let missing: Vec<String> = targets
            .iter()
            .map(|t| t.path.display().to_string())
            .filter(|p| !counts.contains_key(p) && !shared.counting.contains(p))
            .collect();
        if !missing.is_empty() && shared.scan.is_none() {
            shared.counting.extend(missing.iter().cloned());
            std::thread::spawn(move || get().count(missing));
        }
        let customised = self.with_saved(|s| s.0.is_customised());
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
            claude_inline: matches!(
                ai::backend(),
                Ok(ai::Backend::Api(_) | ai::Backend::ClaudeCode(_))
            ),
            claude: shared.claude.clone(),
            answers: shared.answers.clone(),
            targets: &targets,
            counts: &counts,
            folders_customised: customised,
            home_dir: &home,
        })
    }

    /// The saved folder list (loaded on first use) and, when its file was
    /// unreadable, why.
    fn with_saved<R>(&self, f: impl FnOnce(&mut (Saved, Option<String>)) -> R) -> R {
        let mut g = lock(&self.folders);
        f(g.get_or_insert_with(|| Saved::load(&crate::folders::list_path())))
    }

    fn targets(&self, home: &Path) -> Vec<Target> {
        self.with_saved(|s| s.0.targets(home))
    }

    /// Count folders outside a scan (newly added, or a report without
    /// counts), then tell the interface.
    fn count(&self, paths: Vec<String>) {
        let mut budget = crate::folders::MAX_FILES;
        for p in paths {
            let c = crate::folders::count(Path::new(&p), &mut budget, None);
            let mut s = lock(&self.shared);
            s.counting.remove(&p);
            s.counts.insert(p, c);
        }
        self.changed();
    }

    /// Change the folder list and save it.
    fn edit_folders(
        &self,
        f: impl FnOnce(&mut Saved, &Path) -> Result<Option<String>, String>,
    ) -> Result<Option<String>, String> {
        let home = home_dir();
        self.with_saved(|saved| {
            let mut next = saved.0.clone();
            let note = f(&mut next, &home)?;
            next.save(&crate::folders::list_path())
                .map_err(|e| format!("Could not save the folder list: {e}"))?;
            *saved = (next, None);
            Ok(note)
        })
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
            Action::Explain(subject) => self.explain(subject),
            Action::AddFolder { path } => self.edit_folders(|s, home| s.add(home, &path)),
            Action::RemoveFolder { path } => {
                self.edit_folders(|s, home| s.remove(home, &path).map(|()| None))
            }
            Action::ResetFolders => self.edit_folders(|s, _| {
                *s = Saved::default();
                Ok(None)
            }),
            Action::CancelExplain => {
                let mut s = lock(&self.shared);
                s.asking.store(true, Ordering::Relaxed);
                s.claude = ClaudeState::Idle;
                Ok(None)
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
            self.targets(&home_dir())
                .into_iter()
                .map(|t| t.path)
                .collect()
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

    /// Ask Claude about `subject` and stream the answer into the model.
    fn explain(&self, subject: Subject) -> Result<Option<String>, String> {
        let cancel = {
            let mut s = lock(&self.shared);
            s.asking.store(true, Ordering::Relaxed); // a newer question wins
            s.asking = Arc::new(AtomicBool::new(false));
            s.claude = ClaudeState::Asking {
                subject: subject.clone(),
                text: String::new(),
            };
            s.asking.clone()
        };
        self.changed();
        let mine = |s: &Shared| Arc::ptr_eq(&s.asking, &cancel);
        let mut last = Instant::now() - Duration::from_secs(1);
        let mut on_text = |text: &str| {
            {
                let mut s = lock(&self.shared);
                if !mine(&s) {
                    return;
                }
                s.claude = ClaudeState::Asking {
                    subject: subject.clone(),
                    text: text.to_string(),
                };
            }
            if last.elapsed() >= Duration::from_millis(100) {
                last = Instant::now();
                self.changed();
            }
        };
        let result = self
            .with_topic(&subject, |t| ai::ask_stream(t, &mut on_text, &cancel))
            .unwrap_or_else(|e| Err(ai::Failure::plain(e)));
        let mut s = lock(&self.shared);
        if !mine(&s) || cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        match result {
            Ok(Some(text)) => {
                s.answers.retain(|(subj, _)| *subj != subject);
                s.answers.push((subject.clone(), text.clone()));
                s.claude = ClaudeState::Answered {
                    subject,
                    text: text.clone(),
                };
                Ok(Some(text))
            }
            Ok(None) => {
                s.claude = ClaudeState::Idle;
                Ok(None)
            }
            Err(f) => {
                let sentence = match &f.fix {
                    Some(fix) => format!("{} {fix}", f.message),
                    None => f.message.clone(),
                };
                s.claude = ClaudeState::Failed {
                    subject,
                    message: f.message,
                    fix: f.fix,
                };
                Err(sentence)
            }
        }
    }

    /// Build the question's topic from fresh data, metadata only (see
    /// `ai::context`), and hand it to `f`.
    fn with_topic<R>(
        &self,
        subject: &Subject,
        f: impl FnOnce(&ai::Topic) -> R,
    ) -> Result<R, String> {
        let snap = crate::net::snapshot();
        let report = scan::load_report();
        Ok(match subject {
            Subject::Overview => f(&ai::Topic::Overview {
                scan: report.as_ref(),
                net: &snap,
                signature_age_hours: scan::signature_age().map(|a| a.as_secs() / 3600),
            }),
            Subject::Port { key } => {
                let s = unique_exposed(&snap)
                    .into_iter()
                    .find(|s| expected::key(s) == *key)
                    .ok_or("That port is no longer open.")?;
                f(&ai::Topic::Socket { socket: &s })
            }
            Subject::Place { label } => {
                let places = geo::places(&snap, self.geo.as_ref().map(|g| g as &dyn Locate));
                let place = places
                    .iter()
                    .find(|p| p.label == *label)
                    .ok_or("There are no connections to that place anymore.")?;
                f(&ai::Topic::Place { place })
            }
            Subject::Threat { path } => {
                let r = report.ok_or("There is no scan result.")?;
                let finding = r
                    .findings
                    .iter()
                    .find(|x| x.path == *path)
                    .ok_or("That file is not in the last scan result.")?;
                f(&ai::Topic::Finding { finding })
            }
        })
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
    pub claude: ClaudeState,
    pub answers: Vec<(Subject, String)>,
    /// The folder list.
    pub targets: &'a [Target],
    /// Known counts by path: the last scan's and those taken since.
    pub counts: &'a HashMap<String, FolderCount>,
    pub folders_customised: bool,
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
    let findings: &[Finding] = i.report.map_or(&[], |r| &r.findings);
    let entry = |path: &Path, default: bool, removed: bool| {
        let key = path.display().to_string();
        let mut f = match i.counts.get(&key) {
            Some(c) => folder(c, findings, i.home_dir),
            None => Folder {
                label: tilde(path, i.home_dir),
                path: key,
                files: 0,
                counted: false,
                default: false,
                removed: false,
                threats: threats_in(findings, path, false),
                children: Vec::new(),
            },
        };
        f.default = default;
        f.removed = removed;
        f
    };
    let mut folders: Vec<Folder> = i
        .targets
        .iter()
        .map(|t| entry(&t.path, t.default, false))
        .collect();
    // Folders taken out of the list keep their threats on show until the
    // next scan replaces the report.
    if let Some(r) = i.report {
        for p in &r.paths {
            let path = Path::new(p);
            if !i.targets.iter().any(|t| t.path == path)
                && findings
                    .iter()
                    .any(|f| Path::new(&f.path).starts_with(path))
            {
                folders.push(entry(path, false, true));
            }
        }
    }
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
        claude: i.claude,
        answers: i.answers,
        folders_customised: i.folders_customised,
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
        default: false,
        removed: false,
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
                    default: false,
                    removed: false,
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
    let known: Vec<String> = scan::load_report()
        .map(|r| r.folders.into_iter().map(|f| f.path).collect())
        .unwrap_or_default();
    let missing: Vec<String> = live
        .targets(&home_dir())
        .into_iter()
        .map(|t| t.path.display().to_string())
        .filter(|p| !known.contains(p))
        .collect();
    lock(&live.shared).counting.extend(missing.iter().cloned());
    live.count(missing);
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
    if let Some(problem) = live.with_saved(|s| s.1.clone()) {
        out.push(format!("folders:  {problem}"));
    }
    out.push(format!(
        "folders:  {} ({})",
        crate::folders::list_path().display(),
        if m.folders_customised {
            "changed by you"
        } else {
            "Foil's defaults"
        }
    ));
    for f in &m.folders {
        out.push(format!(
            "folder:   {}{}  {} files, {} subfolders, {} threats",
            f.label,
            if f.removed {
                " (removed, kept for its threats)"
            } else if f.default {
                ""
            } else {
                " (added)"
            },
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
        let target = |p: &str, default| Target {
            path: PathBuf::from(p),
            default,
        };
        let from_report: HashMap<String, FolderCount> = report
            .folders
            .iter()
            .map(|f| (f.path.clone(), f.clone()))
            .collect();
        let build = |targets: &[Target], counts: &HashMap<String, FolderCount>| {
            assemble(Inputs {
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
                claude: ClaudeState::Idle,
                answers: vec![],
                targets,
                counts,
                folders_customised: targets.iter().any(|t| !t.default),
                home_dir: home,
            })
        };

        // A folder just added is listed at once, not counted yet.
        let added = [
            target("/home/me/Downloads", true),
            target("/home/me/Code", false),
        ];
        let m = build(&added, &from_report);
        assert!(m.folders_customised);
        assert_eq!(m.folders.len(), 2);
        assert!(m.folders[0].counted && m.folders[0].default);
        let code = &m.folders[1];
        assert_eq!(code.label, "~/Code");
        assert!(!code.counted && !code.default && !code.removed && code.files == 0);

        // A removed folder keeps its threats on show until the next scan.
        let m = build(&[target("/home/me/Code", false)], &from_report);
        assert_eq!(m.folders.len(), 2);
        assert!(m.folders[1].removed && m.folders[1].counted);
        assert_eq!(m.folders[1].threats.len(), 2);

        let m = build(&[target("/home/me/Downloads", true)], &from_report);
        assert!(!m.folders_customised);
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
