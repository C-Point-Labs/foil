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
    Action, AgentState, Folder, GeoPoint, Model, OpenPort, Place, ScanState, Subject, Threat,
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
    agent: AgentState,
    answers: Vec<(Subject, String)>,
    /// Cancels the question being answered; replaced for every question.
    asking: Arc<AtomicBool>,
    /// Folders whose counts are being taken in the background.
    counting: HashSet<String>,
    /// Counts taken outside a scan (new folders, old reports), by path.
    counts: HashMap<String, FolderCount>,
    /// How the last scan of chosen folders went; none after a scan of the
    /// list.
    said: Option<crate::model::ChosenScan>,
}

pub struct Live {
    shared: Mutex<Shared>,
    history: Mutex<History>,
    expected: Mutex<BTreeSet<String>>,
    folders: Mutex<Option<(Saved, Option<String>)>>,
    /// Follows the database file, so a download shows without a restart.
    geo: GeoDb,
    home: Option<GeoPoint>,
    revision: AtomicU64,
    /// The last network reading and when it was taken; reused until it is
    /// older than the refresh interval in Settings.
    net: Mutex<Option<(Instant, Snapshot, Vec<Place>)>>,
    slots: Mutex<Slots>,
    /// When Foil, in this run, first saw a connection to each address that
    /// is still connected (seconds since 1970).
    seen: Mutex<HashMap<String, u64>>,
}

/// Colour slots per program, for the life of the process; nothing saved.
#[derive(Default)]
pub struct Slots(HashMap<String, u8>);

impl Slots {
    /// Keep each program's slot; give new ones the lowest free slot in
    /// list order. A slot is freed only when its program is in neither the
    /// live list nor the timeline, i.e. absent from `programs`.
    pub fn assign(&mut self, programs: &mut [crate::model::ProgramTotal]) {
        self.0
            .retain(|name, _| programs.iter().any(|p| p.name == *name));
        for p in programs.iter_mut() {
            p.slot = match self.0.get(&p.name) {
                Some(s) => Some(*s),
                None => {
                    let free =
                        (0..crate::model::PROGRAM_SLOTS).find(|s| !self.0.values().any(|v| v == s));
                    if let Some(s) = free {
                        self.0.insert(p.name.clone(), s);
                    }
                    free
                }
            };
        }
    }
}

pub fn get() -> &'static Live {
    static LIVE: OnceLock<Live> = OnceLock::new();
    LIVE.get_or_init(|| Live {
        shared: Mutex::default(),
        history: Mutex::new(History::open_default()),
        expected: Mutex::new(expected::load()),
        folders: Mutex::default(),
        geo: GeoDb::at(geo::db_path()),
        home: geo::home(),
        revision: AtomicU64::new(0),
        net: Mutex::default(),
        slots: Mutex::default(),
        seen: Mutex::default(),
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
        self.geo.is_loaded().then_some(&self.geo)
    }

    /// Read the machine and build the model. Records the connection count,
    /// open ports and signature updates in the history as it goes.
    pub fn model(&self) -> Model {
        let settings = crate::settings::current();
        let now = scan::now();
        let (snap, places, fresh) = self.reading(settings.refresh_secs);
        let report = scan::load_report();
        let engine = scan::detect_engine();
        let sig_age = scan::signature_age();
        let connections: usize = places.iter().map(|p| p.connections).sum();
        let port_keys: Vec<String> = unique_exposed(&snap).iter().map(expected::key).collect();
        let by_program: Vec<(String, u32)> = crate::model::program_totals(&places, &[])
            .into_iter()
            .map(|p| (p.name, p.connections.min(u32::MAX as usize) as u32))
            .collect();
        let (timeline, open_for) = observe(
            &mut lock(&self.history),
            now,
            fresh && settings.keep_history,
            connections,
            &by_program,
            &port_keys,
            sig_age,
        );
        let mut timeline = timeline;
        timeline.recording = settings.keep_history;
        let home = home_dir();
        let targets = self.targets(&home);
        let agents = ai::current_agents().0;
        let mut shared = lock(&self.shared);
        let mut counts = shared.counts.clone();
        if let Some(r) = &report {
            for f in r.folders.iter().chain(&r.extra) {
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
        let running = shared.scan.clone();
        let fw = crate::firewall::read();
        let mut m = assemble(Inputs {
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
            running: running.clone(),
            agent: shared.agent.clone(),
            agents,
            answers: shared.answers.clone(),
            targets: &targets,
            counts: &counts,
            folders_customised: customised,
            home_dir: &home,
            settings,
            firewall: fw.status,
        });
        drop(shared);
        m.protection = crate::protect::protection(&fw);
        m.quarantine = quarantined(&crate::quarantine::Quarantine::default());
        m.no_threat = crate::no_threat::load()
            .into_iter()
            .map(|x| crate::model::NoThreat {
                path: x.finding.path,
                signature: x.finding.signature,
                since: x.since,
            })
            .collect();
        lock(&self.slots).assign(&mut m.programs);
        m.geo_db = self.geo.is_loaded();
        m.watch = crate::watch::info();
        m.activity = did(&home);
        m.menus = crate::integrate::menus()
            .into_iter()
            .map(String::from)
            .collect();
        m.updater = crate::setup::can_update_system();
        m.chosen_scan = lock(&self.shared).said.clone();
        // The background watch counts: wanted but not running is worth a
        // look. The map is optional: offered quietly, never in the verdict.
        let mut checks = std::mem::take(&mut m.verdict.checks);
        checks.push(status::watch_check(m.watch_state()));
        m.processes = crate::procs::shown();
        checks.extend(status::programs_check(&m.processes));
        m.verdict = crate::model::Verdict::of(checks);
        m.verdict
            .checks
            .extend(status::map_check(&self.geo.state()));
        m.setup = crate::setup::current();
        enrich(&mut m, now, &mut lock(&self.seen));
        m
    }

    /// The network as last read, read again when older than `refresh_secs`.
    /// The bool says whether this is a new reading.
    fn reading(&self, refresh_secs: u64) -> (Snapshot, Vec<Place>, bool) {
        let mut g = lock(&self.net);
        if let Some((at, snap, places)) = g.as_ref()
            && !stale(at.elapsed(), refresh_secs)
        {
            return (snap.clone(), places.clone(), false);
        }
        let snap = crate::net::snapshot();
        let places = geo::places(&snap, Some(&self.geo as &dyn Locate));
        *g = Some((Instant::now(), snap.clone(), places.clone()));
        (snap, places, true)
    }

    fn settings(
        &self,
        f: impl FnOnce(&mut crate::settings::Settings) -> Result<(), String>,
    ) -> Result<Option<String>, String> {
        crate::settings::update(f)?;
        // A new interval or the local count shows at once.
        *lock(&self.net) = None;
        Ok(None)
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
            Action::Scan(_) | Action::ScanEverything(_) => {
                let (paths, full) = action.scan_request().expect("a scan");
                self.scan(paths.to_vec(), full).map(|()| None)
            }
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
            Action::ExpectProgram { identity, expected } => {
                crate::procs::set_expected(&identity, expected).map(|()| None)
            }
            // Its id, so the window can offer to put it back.
            Action::Uninstall { package } => crate::uninstall::open(&package).map(|()| None),
            // A finding of the last scan, or (from a running program's page)
            // a program file of the user's own.
            Action::Quarantine { path } => scan::quarantine_finding(&path)
                .or_else(|e| {
                    scan::quarantine_own(&path).map_err(|own| {
                        if e.to_string().contains("not a finding")
                            || e.to_string().contains("no scan result")
                        {
                            own
                        } else {
                            e
                        }
                    })
                })
                .map(|e| {
                    crate::activity::record(crate::activity::What::Quarantined {
                        path: path.clone(),
                        signature: e.signature.clone(),
                        by_watch: false,
                    });
                    crate::beacon::refresh();
                    Some(e.id)
                })
                .map_err(|e| format!("Could not quarantine {path}: {e}")),
            Action::SetNoThreat { path, on } => {
                let done = if on {
                    crate::no_threat::mark(&path).map(|signature| crate::activity::What::NoThreat {
                        path: path.clone(),
                        signature,
                    })
                } else {
                    crate::no_threat::unmark(&path)
                        .map(|()| crate::activity::What::FlaggedAgain { path: path.clone() })
                };
                done.map(|what| {
                    crate::activity::record(what);
                    crate::beacon::refresh();
                    None
                })
                .map_err(|e| {
                    let name = path.rsplit('/').next().unwrap_or(&path);
                    match on {
                        true => format!("Could not mark {name} as no threat: {e}."),
                        false => format!("Could not flag {name} again: {e}."),
                    }
                })
            }
            Action::StopHeld { id } => {
                let done =
                    crate::protect::stop_held(&crate::quarantine::Quarantine::default(), &id);
                *lock(&self.net) = None;
                crate::beacon::refresh();
                done
            }
            Action::Restore { id } => scan::restore_quarantined(&id)
                .map(|p| {
                    let path = p.display().to_string();
                    crate::activity::record(crate::activity::What::Restored { path: path.clone() });
                    crate::beacon::refresh();
                    Some(path)
                })
                .map_err(|e| e.to_string()),
            Action::DeleteQuarantined { id } => {
                let q = crate::quarantine::Quarantine::default();
                let name = q.list().into_iter().find(|e| e.id == id).map(|e| {
                    Path::new(&e.original)
                        .file_name()
                        .map_or(e.original.clone(), |n| n.to_string_lossy().into_owned())
                });
                q.delete(&id)
                    .map(|()| {
                        crate::activity::record(crate::activity::What::Deleted {
                            name: name.unwrap_or_else(|| "a file".into()),
                        });
                        None
                    })
                    .map_err(|e| format!("Could not delete it: {e}"))
            }
            Action::DeleteAllQuarantined => crate::quarantine::Quarantine::default()
                .delete_all()
                .map(|_| None)
                .map_err(|e| format!("Could not empty the quarantine: {e}")),
            Action::Explain(subject) => self.explain(subject),
            Action::AddFolder { path } => self.edit_folders(|s, home| s.add(home, &path)),
            Action::RemoveFolder { path } => {
                self.edit_folders(|s, home| s.remove(home, &path).map(|()| None))
            }
            Action::ResetFolders => self.edit_folders(|s, _| {
                *s = Saved::default();
                Ok(None)
            }),
            // The switch for the background watch also starts or stops it.
            Action::SetSetting(crate::settings::Setting::Watch(on)) => {
                // Switched on or off, it is no longer paused.
                crate::pause::end()?;
                self.settings(|s| s.set(crate::settings::Setting::Watch(on)))?;
                let done = if on {
                    crate::watch::enable()
                } else {
                    crate::watch::disable()
                };
                crate::beacon::refresh();
                done.map(|()| None)
            }
            Action::ResumeWatch => crate::watch::resume().map(|_| None),
            Action::SetSetting(setting) => self.settings(|s| s.set(setting)),
            Action::ResetSettings => {
                let was_on = crate::settings::current().watch;
                self.settings(|s| {
                    s.reset();
                    Ok(())
                })?;
                // Foil starts with the background watch on: a reset that
                // switches it back on starts it too.
                if !was_on && crate::settings::current().watch {
                    let started = crate::watch::enable();
                    crate::beacon::refresh();
                    started?;
                }
                Ok(None)
            }
            // The timeline, the record of what Foil did, and which programs
            // it has seen connect.
            Action::ClearHistory => lock(&self.history)
                .clear()
                .and_then(|()| crate::activity::clear(&crate::activity::path()))
                .and_then(|()| crate::outbound::clear(&crate::outbound::path()))
                .map(|()| None)
                .map_err(|e| format!("Could not clear the history: {e}")),
            Action::ResetExpected => expected::clear(&expected::path())
                .map(|()| {
                    lock(&self.expected).clear();
                    None
                })
                .map_err(|e| format!("Could not forget the expected ports: {e}")),
            Action::ForgetScanned => crate::scan_cache::clear(&crate::scan_cache::path())
                .map(|()| None)
                .map_err(|e| format!("Could not forget the files found clean: {e}")),
            Action::Refresh => {
                *lock(&self.net) = None;
                Ok(None)
            }
            Action::Protect(act) => {
                let done = crate::protect::perform(&act);
                // Read the network and the firewall again at once.
                *lock(&self.net) = None;
                done
            }
            Action::CancelExplain => {
                let mut s = lock(&self.shared);
                s.asking.store(true, Ordering::Relaxed);
                s.agent = AgentState::Idle;
                Ok(None)
            }
            Action::SetUp(job) => {
                let done = crate::setup::run(job);
                if job == crate::setup::Job::Map {
                    // Places go on the map at once, not at the next look.
                    self.geo.reload();
                }
                *lock(&self.net) = None;
                done
            }
            Action::StopSetUp(job) => crate::setup::stop(job),
            Action::UpdateSystem(job) => crate::setup::update_system(job),
        };
        self.changed();
        result
    }

    fn scan(&self, paths: Vec<String>, full: bool) -> Result<(), String> {
        let scope = scan::Scope::of(&paths);
        // One scan of the folder list at a time, the background watch's
        // daily one included.
        let _list = match scope {
            scan::Scope::List => Some(crate::headless::list_lock().ok_or(
                "Foil is already scanning your folders in the background. The result shows here when it is done.",
            )?),
            scan::Scope::Chosen => None,
        };
        let stop = {
            let mut s = lock(&self.shared);
            if s.scan.is_some() {
                return Err("A scan is already running.".into());
            }
            s.scan = Some(Progress::starting());
            s.said = None;
            s.stop = Arc::new(AtomicBool::new(false));
            s.stop.clone()
        };
        // Whatever happens below, even a panic, the scan is over after it.
        struct Running<'a>(&'a Live);
        impl Drop for Running<'_> {
            fn drop(&mut self) {
                lock(&self.0.shared).scan = None;
                self.0.changed();
            }
        }
        let running = Running(self);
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
            scan::Reach {
                full,
                largest: crate::settings::current().largest_bytes(),
            },
            &|p| {
                lock(&self.shared).scan = Some(p);
                let mut l = lock(&last);
                if l.elapsed() >= Duration::from_millis(100) {
                    *l = Instant::now();
                    drop(l);
                    self.changed();
                }
            },
            &stop,
        );
        let stopped = stop.load(Ordering::Relaxed);
        let entry = crate::activity::Scan::of(&report, crate::activity::Why::Asked, scope, stopped);
        // Before the scan is over for the window: what it says then.
        if scope == scan::Scope::Chosen && !stopped {
            // What it left out, and why it was quick, stands beside it.
            lock(&self.shared).said = Some(crate::model::ChosenScan {
                text: entry.sentence(&home_dir()),
                found: entry.threat_count,
                whole: report.warnings.left_out() == 0,
                beside: report.warnings.short(),
            });
        }
        drop(running);
        crate::activity::record(crate::activity::What::Scan(entry));
        let save = |stopped| {
            let saved = scan::save_report(&report, scope, stopped)
                .map_err(|e| format!("Could not save the scan result: {e}"));
            crate::beacon::refresh();
            crate::memory::give_back();
            saved
        };
        if stopped {
            // A stopped scan is never the last scan; what it found is kept.
            return save(true);
        }
        // On the timeline: scans of the folder list, and any scan that
        // found something. Through the window's own history, so it shows now.
        if crate::settings::current().keep_history
            && (scope == scan::Scope::List || !report.findings.is_empty())
        {
            let _ = lock(&self.history).record_report(&report);
        }
        save(false)?;
        match report.outcome {
            scan::Outcome::Failed => Err(report
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "The scan failed.".into())),
            _ => Ok(()),
        }
    }

    /// Ask the agent about `subject` and stream the answer into the model.
    fn explain(&self, subject: Subject) -> Result<Option<String>, String> {
        let cancel = {
            let mut s = lock(&self.shared);
            s.asking.store(true, Ordering::Relaxed); // a newer question wins
            s.asking = Arc::new(AtomicBool::new(false));
            s.agent = AgentState::Asking {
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
                s.agent = AgentState::Asking {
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
                s.agent = AgentState::Answered {
                    subject,
                    text: text.clone(),
                };
                Ok(Some(text))
            }
            Ok(None) => {
                s.agent = AgentState::Idle;
                Ok(None)
            }
            Err(f) => {
                let sentence = match &f.fix {
                    Some(fix) => format!("{} {fix}", f.message),
                    None => f.message.clone(),
                };
                s.agent = AgentState::Failed {
                    subject,
                    message: f.message,
                    fix: f.fix,
                    sign_in: f.sign_in,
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
                let places = geo::places(&snap, Some(&self.geo as &dyn Locate));
                let place = places
                    .iter()
                    .find(|p| p.label == *label)
                    .ok_or("There are no connections to that place anymore.")?;
                f(&ai::Topic::Place { place })
            }
            Subject::Address { address } => {
                let places = geo::places(&snap, Some(&self.geo as &dyn Locate));
                let place = places
                    .iter()
                    .find_map(|p| only_address(p, address))
                    .ok_or("There are no connections to that address anymore.")?;
                f(&ai::Topic::Place { place: &place })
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
            Subject::Quarantined { id } => {
                let entry = crate::quarantine::Quarantine::default()
                    .list()
                    .into_iter()
                    .find(|e| e.id == *id)
                    .ok_or("That file is no longer in the quarantine.")?;
                f(&ai::Topic::Finding {
                    finding: &quarantined_finding(&entry),
                })
            }
            Subject::Process { key } => {
                let report = crate::procs::latest();
                let suspect = report
                    .find(key)
                    .ok_or("That program is no longer running.")?;
                f(&ai::Topic::Process { suspect })
            }
            Subject::Programs { keys } => {
                let report = crate::procs::latest();
                let programs: Vec<&crate::procs::Program> = if keys.is_empty() {
                    report.programs.iter().collect()
                } else {
                    keys.iter().filter_map(|k| report.find(k)).collect()
                };
                if programs.is_empty() {
                    return Err("Those programs are no longer running.".into());
                }
                f(&ai::Topic::Programs {
                    programs,
                    all: keys.is_empty(),
                })
            }
            Subject::LeftOut { scan } => {
                let r = report
                    .filter(|r| r.time == *scan)
                    .ok_or("There is a newer scan. Open its page to ask about that one.")?;
                if r.warnings.left_out() == 0 {
                    return Err("That scan left no files out.".into());
                }
                f(&ai::Topic::LeftOut {
                    skipped: &crate::skipped::look(&r.warnings),
                })
            }
        })
    }
}

/// A place narrowed to one of its addresses: what a question about that
/// address sends. `None` when the place has no connection to it.
pub fn only_address(p: &Place, address: &str) -> Option<Place> {
    let peers: Vec<_> = p
        .peers
        .iter()
        .filter(|x| x.address == address)
        .cloned()
        .collect();
    (!peers.is_empty()).then(|| crate::model::place_of(&p.label, p.at, peers))
}

/// What the window shows beyond the reading itself, which needs /proc and
/// the clock: each program's executable, and how long Foil has seen each
/// address (`seen` keeps first sightings; addresses that went are forgotten).
fn enrich(m: &mut Model, now: u64, seen: &mut HashMap<String, u64>) {
    let mut exes: HashMap<u32, Option<String>> = HashMap::new();
    let mut exe = |pid: Option<u32>| {
        pid.and_then(|p| {
            exes.entry(p)
                .or_insert_with(|| crate::net::exe_of(p))
                .clone()
        })
    };
    let live: HashSet<&str> = m
        .places
        .iter()
        .flat_map(|p| p.peers.iter().map(|x| x.address.as_str()))
        .collect();
    seen.retain(|a, _| live.contains(a.as_str()));
    for place in &mut m.places {
        for peer in &mut place.peers {
            let first = *seen.entry(peer.address.clone()).or_insert(now);
            peer.seen_secs = now.saturating_sub(first);
            if peer.exe.is_none() {
                peer.exe = exe(peer.pid);
            }
        }
    }
    for port in &mut m.open_ports {
        if port.exe.is_none() {
            port.exe = exe(port.pid);
        }
    }
}

/// Exposed listeners, one per key (IPv4 and IPv6 binds of one port are one).
pub(crate) fn unique_exposed(snap: &Snapshot) -> Vec<crate::net::Socket> {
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
    pub agent: AgentState,
    /// Every agent, the one in use marked.
    pub agents: Vec<crate::model::AgentInfo>,
    pub answers: Vec<(Subject, String)>,
    /// The folder list.
    pub targets: &'a [Target],
    /// Known counts by path: the last scan's and those taken since.
    pub counts: &'a HashMap<String, FolderCount>,
    pub folders_customised: bool,
    pub home_dir: &'a Path,
    pub settings: crate::settings::Settings,
    /// The firewall's state: part of the verdict.
    pub firewall: crate::firewall::Status,
}

/// The scan as the window shows it (`ScanProgress`), field by field from
/// what the scanner reports (`scan::Progress`). Without a running scan: the
/// folder totals and the last report's counts. What the scanner cannot
/// tell stays unknown: files done (and so the time left) while it walks
/// the folders itself, the folder of each file while counting.
pub fn scan_progress(
    running: Option<&Progress>,
    folders: &[crate::model::Folder],
    engine: Option<Engine>,
    last: Option<&ScanReport>,
) -> crate::model::ScanProgress {
    use crate::model::{FolderProgress, ScanPhase, ScanProgress, ScannerKind};
    let kind = |e: Engine| match e {
        Engine::Daemon => ScannerKind::Daemon,
        Engine::Standalone => ScannerKind::Fallback,
    };
    let folders: Vec<&crate::model::Folder> = folders.iter().filter(|f| !f.outside).collect();
    let Some(p) = running else {
        let w = last.map(|r| &r.warnings);
        return ScanProgress {
            files_total: folders.iter().map(|f| f.counted.then_some(f.files)).sum(),
            threats_found: last.map(|r| r.findings.len()),
            unchanged_skipped: w.map(|w| w.unchanged),
            unreadable: w.map(|w| w.unreadable_count),
            skipped: w.map(|w| w.too_large + w.special),
            scanner: engine.map_or(ScannerKind::Unknown, kind),
            ..Default::default()
        };
    };
    // The engine in use (it may have fallen back), else the one detected.
    let scanner = match (p.engine, p.slow_scanner) {
        (_, true) => ScannerKind::Fallback,
        (Some(e), false) if e == Engine::Daemon.label() => ScannerKind::Daemon,
        (Some(_), false) => ScannerKind::Fallback,
        (None, false) => engine.map_or(ScannerKind::Unknown, kind),
    };
    let phase = match p.phase {
        scan::Phase::Counting => ScanPhase::Counting,
        scan::Phase::Scanning => ScanPhase::Scanning,
        scan::Phase::Finishing => ScanPhase::Finishing,
    };
    // Per file only when the scanner reports per file.
    let per_file = p.fraction.is_some();
    let per: Vec<FolderProgress> = if p.folders.is_empty() {
        // Still counting: every folder in the list, nothing known yet.
        folders
            .iter()
            .map(|f| FolderProgress {
                path: f.path.clone(),
                files_done: 0,
                files_total: None,
            })
            .collect()
    } else {
        p.folders
            .iter()
            .map(|f| FolderProgress {
                path: f.path.clone(),
                files_done: if per_file { f.done } else { 0 },
                files_total: per_file.then_some(f.total),
            })
            .collect()
    };
    let scanning = phase != ScanPhase::Counting;
    ScanProgress {
        phase,
        files_done: per_file.then_some(p.files_done),
        files_total: p.files_total,
        bytes_done: (scanning && p.bytes_total.is_some()).then_some(p.bytes_done),
        bytes_total: p.bytes_total,
        folder: p.root.clone(),
        file: p.file.clone(),
        files_per_sec: p.files_per_sec.map(f64::from),
        secs_left: p.eta_secs,
        threats_found: Some(p.threats as usize),
        unchanged_skipped: scanning.then_some(p.unchanged),
        unreadable: scanning.then_some(p.unreadable),
        skipped: scanning.then_some(p.skipped),
        folders: per,
        scanner,
    }
}

/// Record a new reading in the history when `record`, then read back the
/// timeline and how long each port has been open.
fn observe(
    h: &mut History,
    now: u64,
    record: bool,
    connections: usize,
    by_program: &[(String, u32)],
    port_keys: &[String],
    sig_age: Option<Duration>,
) -> (Timeline, Vec<u64>) {
    // Take in what another Foil (`foil --scan`) recorded meanwhile.
    h.refresh();
    if record {
        let _ = h.record_connections(now, connections, by_program);
        let _ = h.record_ports(now, port_keys);
        if let Some(age) = sig_age {
            let _ = h.record_signatures(now, now.saturating_sub(age.as_secs()));
        }
    }
    let open_for = port_keys.iter().map(|k| h.open_for(k, now)).collect();
    (h.timeline(now), open_for)
}

/// What Foil did, for the window: read again only when the record changed.
fn did(home: &Path) -> Vec<crate::model::Did> {
    type Stamp = Option<(u64, Option<std::time::SystemTime>)>;
    static CACHE: Mutex<Option<(Stamp, Vec<crate::model::Did>)>> = Mutex::new(None);
    let path = crate::activity::path();
    let stamp: Stamp = std::fs::metadata(&path)
        .ok()
        .map(|m| (m.len(), m.modified().ok()));
    let mut cache = lock(&CACHE);
    if let Some((at, list)) = cache.as_ref()
        && *at == stamp
    {
        return list.clone();
    }
    let list: Vec<crate::model::Did> = crate::activity::recent(&path, SHOWN_ACTIVITY)
        .iter()
        .map(|e| crate::model::Did {
            time: e.t,
            text: e.sentence(home),
            details: match &e.what {
                crate::activity::What::Scan(s) => s.details(),
                _ => Vec::new(),
            },
            level: e.level(),
        })
        .collect();
    *cache = Some((stamp, list.clone()));
    list
}

/// How much of the record of what Foil did the window shows.
const SHOWN_ACTIVITY: usize = 60;

/// Whether a network reading of this age must be taken again.
pub fn stale(age: Duration, refresh_secs: u64) -> bool {
    // A little slack so a 2-second poll does not just miss a 2-second interval.
    age + Duration::from_millis(250) >= Duration::from_secs(refresh_secs)
}

/// Build the model from what was read. Pure, for tests.
pub fn assemble(i: Inputs) -> Model {
    let v = status::evaluate_with(
        i.engine, i.sig_age, i.report, i.snap, i.firewall, i.now, i.expected,
    );
    let mut open_ports: Vec<OpenPort> = unique_exposed(i.snap)
        .iter()
        .zip(i.open_for.iter().copied().chain(std::iter::repeat(0)))
        .map(|(s, open_for_secs)| {
            let key = expected::key(s);
            let program = expected::program(s);
            OpenPort {
                expected: i.expected.contains(&key),
                hint: expected::hint(&program, s.local_port),
                pid: s.pid,
                // `enrich` reads it from /proc.
                exe: None,
                bound: crate::geo::fmt_ip(s.local),
                user: crate::net::user_name(s.uid),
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
    let listed = |p: &Path| i.targets.iter().any(|t| p.starts_with(&t.path));
    // What a folder outside the list holds: never what a listed folder
    // inside it already shows.
    let elsewhere: Vec<Finding> = findings
        .iter()
        .filter(|f| !listed(Path::new(&f.path)))
        .cloned()
        .collect();
    let entry = |path: &Path, default: bool, outside: bool| {
        let key = path.display().to_string();
        let findings = if outside { &elsewhere[..] } else { findings };
        let mut f = match i.counts.get(&key) {
            Some(c) => folder(c, findings, i.home_dir),
            None => Folder {
                label: tilde(path, i.home_dir),
                path: key,
                files: 0,
                counted: false,
                default: false,
                outside: false,
                threats: threats_in(findings, path, false),
                children: Vec::new(),
            },
        };
        f.default = default;
        f.outside = outside;
        f
    };
    let mut folders: Vec<Folder> = i
        .targets
        .iter()
        .map(|t| entry(&t.path, t.default, false))
        .collect();
    // A threat outside the folder list stays on show until it is dealt
    // with: in the folder that was scanned (one taken out of the list
    // since, or one scanned on its own), else in the folder the file is in.
    if let Some(r) = i.report {
        let mut outside: Vec<PathBuf> = r
            .paths
            .iter()
            .chain(r.extra.iter().map(|e| &e.path))
            .map(PathBuf::from)
            .filter(|p| !listed(p))
            .collect();
        for f in &elsewhere {
            let p = Path::new(&f.path);
            if !outside.iter().any(|o| p.starts_with(o))
                && let Some(dir) = p.parent()
            {
                outside.push(dir.to_path_buf());
            }
        }
        // One inside another is part of it.
        let all = outside.clone();
        outside.retain(|o| !all.iter().any(|a| a != o && o.starts_with(a)));
        outside.dedup();
        for o in &outside {
            if elsewhere.iter().any(|f| Path::new(&f.path).starts_with(o)) {
                folders.push(entry(o, false, true));
            }
        }
    }
    let scan = match (&i.running, i.report) {
        (Some(p), _) => ScanState::Running {
            fraction: p.fraction,
            current: p.current.clone(),
        },
        (None, Some(r)) if r.of_the_list() => ScanState::Done {
            age_secs: i.now.saturating_sub(r.time),
            took_ms: r.duration_ms,
        },
        // Never, or only chosen files so far.
        (None, _) => ScanState::Never,
    };
    let progress = scan_progress(i.running.as_ref(), &folders, i.engine, i.report);
    Model {
        now: i.now,
        // `Live::model` says whether the city database is there, whether
        // the background watch runs, and what Foil did.
        geo_db: true,
        watch: None,
        activity: Vec::new(),
        menus: Vec::new(),
        updater: false,
        chosen_scan: None,
        processes: Default::default(),
        verdict: Verdict {
            level: v.level,
            text: v.sentence(),
            checks: v.checks,
        },
        home: i.home,
        programs: crate::model::program_totals(&i.places, &i.timeline.programs),
        connections: i.places.iter().map(|p| p.connections).sum(),
        local_connections: i.settings.show_local.then(|| {
            i.snap
                .established()
                .filter(|s| !geo::is_public(s.remote) && !s.remote.is_unspecified())
                .count()
        }),
        places: i.places,
        open_ports,
        local_listeners: i.snap.listening().filter(|s| !s.is_exposed()).count(),
        folders,
        scan,
        scan_progress: progress,
        scan_warnings: i.report.map(|r| r.warnings.clone()).unwrap_or_default(),
        scanner: i.engine.map(|e| e.label().to_string()),
        signature_age_secs: i.sig_age.map(|d| d.as_secs()),
        timeline: i.timeline,
        agent_inline: i.agents.iter().any(|a| a.in_use && a.inline),
        agent: i.agent,
        agents: i.agents,
        answers: i.answers,
        folders_customised: i.folders_customised,
        settings: i.settings,
        // `Live::model` fills this in from the firewall.
        protection: crate::model::Protection::sample(),
        // And this from the quarantine folder.
        quarantine: Vec::new(),
        no_threat: Vec::new(),
        // `Live::model` fills this in from the background jobs.
        setup: Default::default(),
    }
}

/// The quarantine as the window shows it: each file, and why it cannot be
/// put back now when it cannot.
pub fn quarantined(q: &crate::quarantine::Quarantine) -> Vec<crate::model::Quarantined> {
    q.list()
        .into_iter()
        .map(|e| crate::model::Quarantined {
            blocked: q.restore_blocker(&e),
            id: e.id,
            original: e.original,
            signature: e.signature,
            sha256: e.sha256,
            size: e.size,
            time: e.time,
        })
        .collect()
}

/// A quarantined file as a finding, for a question about it: what the
/// scanner said, where it was, and that it is in the quarantine now.
pub fn quarantined_finding(e: &crate::quarantine::Entry) -> Finding {
    Finding {
        path: if e.original.is_empty() {
            e.id.clone()
        } else {
            e.original.clone()
        },
        signature: e.signature.clone(),
        sha256: e.sha256.clone(),
        size: Some(e.size),
        quarantined: true,
        raw_path: None,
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
            size: f.size,
            sha256: f.sha256.clone(),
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
        outside: false,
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
                    outside: false,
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
    // The verdict is printed above, check by check.
    let mut out = vec![match live.geo_db() {
        Some(db) => format!(
            "geoip:    {} at {}",
            db.describe(),
            geo::db_path().display()
        ),
        None => format!(
            "geoip:    {} ({}; Foil can download it: open Foil)",
            match geo::db_state() {
                geo::DbState::Unreadable => "cannot be read",
                _ => "not installed",
            },
            geo::db_path().display()
        ),
    }];
    let held = crate::quarantine::Quarantine::default();
    out.push(format!(
        "quarantine: {} file(s) in {}",
        held.list().len(),
        held.dir().display()
    ));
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
        "programs: {}",
        m.programs
            .iter()
            .take(8)
            .map(|p| match p.slot {
                Some(s) => format!("{} {} (colour {s})", p.name, p.connections),
                None => format!("{} {}", p.name, p.connections),
            })
            .collect::<Vec<_>>()
            .join(", ")
    ));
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
    if let Some(problem) = crate::settings::problem() {
        out.push(format!("settings: {problem}"));
    }
    let changed = m.settings.changed();
    out.push(format!(
        "settings: {} ({})",
        crate::settings::path().display(),
        if changed.is_empty() {
            "Foil's defaults".to_string()
        } else {
            changed.join(", ")
        }
    ));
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
            "folder:   {}{}  {}, {} subfolders, {} threats",
            f.label,
            if f.outside {
                " (outside the list, shown for its threats)"
            } else if f.default {
                ""
            } else {
                " (added)"
            },
            if f.counted {
                f.files.to_string()
            } else if f.outside {
                // Only files in it were scanned: nobody counts the folder.
                "(not counted)".into()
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
    #[test]
    fn the_scanners_progress_reaches_the_window_field_by_field() {
        use crate::model::{ScanPhase, ScannerKind};
        let m = crate::model::demo();
        let docs = "/home/demo/Documents".to_string();
        let p = Progress {
            phase: scan::Phase::Scanning,
            fraction: Some(0.34),
            current: "a.md".into(),
            file: Some(format!("{docs}/notes/a.md")),
            root: Some(docs.clone()),
            engine: Some("clamscan"),
            slow_scanner: true,
            files_done: 3_958,
            files_total: Some(11_641),
            bytes_done: 40_000,
            bytes_total: Some(120_000),
            files_per_sec: Some(33.0),
            eta_secs: Some(116),
            threats: 1,
            unchanged: 2_000,
            unreadable: 3,
            folders: vec![scan::FolderProgress {
                path: docs.clone(),
                done: 3_958,
                total: 9_880,
            }],
            ..Progress::starting()
        };
        let s = scan_progress(Some(&p), &m.folders, Some(Engine::Daemon), None);
        assert_eq!(s.phase, ScanPhase::Scanning);
        assert_eq!((s.files_done, s.files_total), (Some(3_958), Some(11_641)));
        assert_eq!((s.bytes_done, s.bytes_total), (Some(40_000), Some(120_000)));
        assert_eq!(s.folder.as_deref(), Some(docs.as_str()));
        assert_eq!(s.file.as_deref(), Some("/home/demo/Documents/notes/a.md"));
        // The engine in use wins over the one detected: it fell back.
        assert_eq!(s.scanner, ScannerKind::Fallback);
        assert_eq!((s.files_per_sec, s.secs_left), (Some(33.0), Some(116)));
        assert_eq!(s.threats_found, Some(1));
        assert_eq!((s.unchanged_skipped, s.unreadable), (Some(2_000), Some(3)));
        assert_eq!(s.folders.len(), 1);
        assert_eq!(s.folder_fraction(&docs), Some(3_958.0 / 9_880.0));
        // The scanner walks the folders itself: no per-file counts claimed.
        let walking = Progress {
            fraction: None,
            eta_secs: None,
            ..p.clone()
        };
        let s = scan_progress(Some(&walking), &m.folders, None, None);
        assert_eq!(
            (s.files_done, s.fraction(), s.folder_fraction(&docs)),
            (None, None, None)
        );
        // Counting first: every folder listed, nothing known yet.
        let s = scan_progress(Some(&Progress::starting()), &m.folders, None, None);
        assert_eq!(s.phase, ScanPhase::Counting);
        assert_eq!(
            (s.files_done, s.secs_left, s.unchanged_skipped),
            (None, None, None)
        );
        assert_eq!(
            s.folders.len(),
            m.folders.iter().filter(|f| !f.outside).count()
        );
        assert!(s.folders.iter().all(|f| f.files_total.is_none()));
        // No scan: the folder totals and the last report's counts.
        let s = scan_progress(None, &m.folders, Some(Engine::Daemon), None);
        assert_eq!(s.files_total, Some(11_641));
        assert_eq!(
            (s.phase, s.scanner),
            (ScanPhase::Unknown, ScannerKind::Daemon)
        );
    }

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
            shielded: false,
            server: false,
        }
    }

    fn peer(remote: &str, port: u16) -> Socket {
        Socket {
            proto: Proto::Tcp,
            local: "10.0.0.2".parse().unwrap(),
            local_port: 50000 + port,
            remote: remote.parse().unwrap(),
            remote_port: port,
            state: 0x01,
            uid: 1000,
            inode: 9000 + port as u64,
            process: Some("firefox".into()),
            pid: Some(2),
            shielded: false,
            server: false,
        }
    }

    #[test]
    fn colour_slots_stay_with_their_program() {
        use crate::model::ProgramTotal;
        let list = |names: &[(&str, usize)]| -> Vec<ProgramTotal> {
            names
                .iter()
                .map(|(n, c)| ProgramTotal {
                    name: n.to_string(),
                    connections: *c,
                    slot: None,
                })
                .collect()
        };
        let slot_of = |v: &[ProgramTotal], n: &str| v.iter().find(|p| p.name == n).unwrap().slot;
        let mut slots = Slots::default();
        let mut a = list(&[("firefox", 9), ("node", 4), ("ssh", 1)]);
        slots.assign(&mut a);
        assert_eq!(
            a.iter().map(|p| p.slot).collect::<Vec<_>>(),
            [Some(0), Some(1), Some(2)]
        );

        // Ranks swap: slots stay.
        let mut b = list(&[("ssh", 20), ("firefox", 9), ("node", 4)]);
        slots.assign(&mut b);
        assert_eq!(slot_of(&b, "ssh"), Some(2));
        assert_eq!(slot_of(&b, "firefox"), Some(0));

        // node gone from both lists frees its slot for the next newcomer;
        // ssh still on the timeline (connections 0) keeps its own.
        let mut c = list(&[("firefox", 9), ("curl", 2), ("ssh", 0)]);
        slots.assign(&mut c);
        assert_eq!(slot_of(&c, "curl"), Some(1));
        assert_eq!(slot_of(&c, "ssh"), Some(2));

        // More programs than slots: the rest get none, and keep none.
        let names: Vec<String> = (0..9).map(|i| format!("p{i}")).collect();
        let mut d: Vec<ProgramTotal> = list(&[("firefox", 9), ("curl", 2), ("ssh", 0)]);
        d.extend(names.iter().map(|n| ProgramTotal {
            name: n.clone(),
            connections: 1,
            slot: None,
        }));
        slots.assign(&mut d);
        let given: Vec<u8> = d.iter().filter_map(|p| p.slot).collect();
        assert_eq!(given.len(), crate::model::PROGRAM_SLOTS as usize);
        assert_eq!(slot_of(&d, "p8"), None);
        let mut unique = given.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), given.len());
    }

    #[test]
    fn refresh_interval_decides_when_the_network_is_read_again() {
        assert!(!stale(Duration::from_millis(500), 2));
        assert!(stale(Duration::from_millis(1800), 2), "a 2 s poll keeps up");
        assert!(!stale(Duration::from_secs(4), 5));
        assert!(!stale(Duration::from_secs(20), 30));
        assert!(stale(Duration::from_secs(30), 30));
    }

    #[test]
    fn history_off_records_nothing_and_clear_forgets() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("h.jsonl");
        let mut h = History::open(p.clone());
        let keys = vec!["tcp/22/sshd".to_string()];
        let (tl, open) = observe(&mut h, 10_000, false, 5, &[], &keys, None);
        assert!(tl.connections.iter().all(Option::is_none) && open == vec![0]);
        assert!(!p.exists(), "nothing written while history is off");
        let (tl, _) = observe(&mut h, 10_000, true, 5, &[], &keys, None);
        assert!(tl.connections.contains(&Some(5)));
        h.clear().unwrap();
        assert!(!p.exists());
        assert!(
            History::open(p)
                .timeline(10_000)
                .connections
                .iter()
                .all(Option::is_none)
        );
    }

    #[test]
    fn assembles_ports_folders_and_verdict() {
        let home = Path::new("/home/me");
        let snap = Snapshot {
            sockets: vec![
                listener(22, "sshd", false),
                listener(22, "sshd", true),
                listener(5432, "postgres", false),
                peer("127.0.0.1", 8080),
                peer("192.168.1.10", 443),
                peer("5.5.5.5", 443),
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
                    raw_path: None,
                },
                Finding {
                    path: "/home/me/Downloads/eicar.com".into(),
                    signature: "Eicar".into(),
                    sha256: None,
                    size: None,
                    quarantined: true,
                    raw_path: None,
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
            warnings: Default::default(),
            extra: vec![],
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
        let build_with = |targets: &[Target],
                          counts: &HashMap<String, FolderCount>,
                          settings: crate::settings::Settings| {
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
                agent: AgentState::Idle,
                agents: vec![],
                answers: vec![],
                targets,
                counts,
                folders_customised: targets.iter().any(|t| !t.default),
                home_dir: home,
                settings,
                firewall: crate::firewall::Status::On,
            })
        };
        let build = |targets: &[Target], counts: &HashMap<String, FolderCount>| {
            build_with(targets, counts, Default::default())
        };

        // Local connections are counted only when asked, and never placed.
        let at = [target("/home/me/Downloads", true)];
        assert_eq!(build(&at, &from_report).local_connections, None);
        let show = crate::settings::Settings {
            show_local: true,
            ..Default::default()
        };
        let m = build_with(&at, &from_report, show.clone());
        assert_eq!(m.local_connections, Some(2));
        assert_eq!(m.settings, show);
        assert!(m.places.is_empty());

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
        assert!(!code.counted && !code.default && !code.outside && code.files == 0);

        // A folder taken out of the list keeps its threats on show.
        let m = build(&[target("/home/me/Code", false)], &from_report);
        assert_eq!(m.folders.len(), 2);
        assert!(m.folders[1].outside && m.folders[1].counted);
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
