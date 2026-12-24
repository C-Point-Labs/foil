//! Setting up what Foil stands on, from its window and in the background:
//! the city database for the map (downloaded as the user, no password), and
//! the helper's software requests (the virus scanner, its signatures, the
//! firewall; one password). While one runs, the row that offered it says
//! what is happening; the window stays usable, and the verdict follows by
//! itself when it is done.
//!
//! `Task` is the state machine the window draws (pure, tested); `run` drives
//! it for the live machine and bumps `revision` whenever it moves.

use crate::firewall::software::{Job as HelperJob, Step};
use crate::geo::DownloadProgress;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Something Foil can set up from its window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Job {
    /// Download the city database, so places go on the map.
    Map,
    /// One of the helper's software requests.
    Helper(HelperJob),
}

impl Job {
    /// One line for after it went well.
    pub fn done(self) -> &'static str {
        match self {
            Job::Map => "The city database is in place: places show on the map.",
            Job::Helper(HelperJob::SetUpScanner) => "The virus scanner is set up.",
            Job::Helper(HelperJob::UpdateSignatures) => "The virus signatures are up to date.",
            Job::Helper(HelperJob::InstallFirewall) => "The firewall is installed and on.",
        }
    }
}

/// The city database is about this big to download (DB-IP City Lite); it is
/// about 125 MB once unpacked.
pub const MAP_MB: u64 = 60;

/// How far one job is, as the window shows it.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Task {
    /// Not started, finished, cancelled or stopped: the row offers it.
    #[default]
    Idle,
    /// Under way: what it is doing now, and how far when that is known.
    Running {
        doing: String,
        fraction: Option<f32>,
    },
    /// It did not work: why, in plain words. The row offers it again.
    Failed(String),
}

/// What `geo::download` says when it was stopped on purpose.
const STOPPED: &str = "Stopped";

impl Task {
    pub fn running(&self) -> bool {
        matches!(self, Task::Running { .. })
    }

    /// A map download starts: the download page is read first.
    pub fn map_started() -> Task {
        Task::Running {
            doing: "Finding the newest one…".into(),
            fraction: None,
        }
    }

    /// The download moved on: "Downloading… 34 of 125 MB".
    pub fn map_progress(p: DownloadProgress) -> Task {
        let mb = |b: u64| (b + 500_000) / 1_000_000;
        Task::Running {
            doing: match p.total {
                Some(t) if t > 0 => {
                    format!("Downloading… {} of {} MB", mb(p.received).min(mb(t)), mb(t))
                }
                _ => format!("Downloading… {} MB", mb(p.received)),
            },
            fraction: p.fraction(),
        }
    }

    /// A helper request starts: the password prompt comes first.
    pub fn helper_started() -> Task {
        Task::Running {
            doing: "Waiting for your password…".into(),
            fraction: None,
        }
    }

    /// The helper started a step.
    pub fn helper_step(step: Step) -> Task {
        Task::Running {
            doing: step.doing().into(),
            fraction: None,
        }
    }

    /// The end: back to idle when it worked, was cancelled at the password
    /// prompt or stopped on purpose; else the reason.
    pub fn finished<T>(result: &Result<T, String>) -> Task {
        match result {
            Ok(_) => Task::Idle,
            Err(e) if e == STOPPED || e == crate::firewall::CANCELLED => Task::Idle,
            Err(e) => Task::Failed(e.clone()),
        }
    }
}

/// Every job that is not idle.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Setup {
    tasks: Vec<(Job, Task)>,
}

impl Setup {
    pub fn task(&self, job: Job) -> Task {
        self.tasks
            .iter()
            .find(|(j, _)| *j == job)
            .map(|(_, t)| t.clone())
            .unwrap_or_default()
    }

    pub fn set(&mut self, job: Job, task: Task) {
        self.tasks.retain(|(j, _)| *j != job);
        if task != Task::Idle {
            self.tasks.push((job, task));
        }
    }

    /// A helper request runs: only one at a time.
    pub fn helper_running(&self) -> bool {
        self.tasks
            .iter()
            .any(|(j, t)| matches!(j, Job::Helper(_)) && t.running())
    }
}

struct State {
    setup: Setup,
    /// Stops the map download.
    stop_map: Arc<AtomicBool>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| {
    Mutex::new(State {
        setup: Setup::default(),
        stop_map: Arc::new(AtomicBool::new(false)),
    })
});
static REVISION: AtomicU64 = AtomicU64::new(0);

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn set(job: Job, task: Task) {
    state().setup.set(job, task);
    REVISION.fetch_add(1, Ordering::Relaxed);
}

/// What is under way now, for the model.
pub fn current() -> Setup {
    state().setup.clone()
}

/// Goes up whenever a job moved on.
pub fn revision() -> u64 {
    REVISION.load(Ordering::Relaxed)
}

/// Carry out `job`, blocking (call it off the main thread), with its state
/// in `current()` as it goes. `Ok` holds the line to show after it.
pub fn run(job: Job) -> Result<Option<String>, String> {
    let result = match job {
        Job::Map => map(),
        Job::Helper(h) => helper(h),
    };
    set(job, Task::finished(&result));
    result
}

/// Omarchy's own system update, as its bar and menu start it: the program
/// that opens Omarchy's terminal window, and the update it runs there.
const UPDATE_WINDOW: &str = "omarchy-launch-floating-terminal-with-presentation";
const UPDATE: &str = "omarchy-update";

/// What the window says once the update is open.
pub const UPDATE_OPENED: &str =
    "Omarchy's update is open in its own window. When it is done, come back and install again.";

/// Whether Omarchy's system update can be started from here.
pub fn can_update_system() -> bool {
    crate::scan::which(UPDATE_WINDOW).is_some() && crate::scan::which(UPDATE).is_some()
}

/// Open Omarchy's system update in its own window. `job` failed because
/// the system is behind: its row offers it again from now on.
pub fn update_system(job: Job) -> Result<Option<String>, String> {
    use std::os::unix::process::CommandExt;
    let window = crate::scan::which(UPDATE_WINDOW)
        .ok_or("Omarchy's update is not on this computer. Update the system your own way, then install again.")?;
    std::process::Command::new(window)
        .arg(UPDATE)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        // Its own group: the update goes on when Foil is closed.
        .process_group(0)
        .spawn()
        .map_err(|e| format!("Could not open Omarchy's update: {e}."))?;
    if matches!(state().setup.task(job), Task::Failed(_)) {
        set(job, Task::Idle);
    }
    Ok(Some(UPDATE_OPENED.into()))
}

/// Stop the map download (the helper's steps cannot be stopped halfway).
pub fn stop(job: Job) -> Result<Option<String>, String> {
    if job == Job::Map {
        state().stop_map.store(true, Ordering::Relaxed);
    }
    Ok(None)
}

fn map() -> Result<Option<String>, String> {
    let stop = {
        let mut s = state();
        if s.setup.task(Job::Map).running() {
            return Err("The city database is already being downloaded.".into());
        }
        s.setup.set(Job::Map, Task::map_started());
        s.stop_map = Arc::new(AtomicBool::new(false));
        s.stop_map.clone()
    };
    REVISION.fetch_add(1, Ordering::Relaxed);
    let began = Instant::now();
    let last = Mutex::new(Instant::now() - Duration::from_secs(1));
    let result = crate::geo::download(
        &|p| {
            let mut l = last.lock().unwrap_or_else(|e| e.into_inner());
            if l.elapsed() >= Duration::from_millis(250) {
                *l = Instant::now();
                set(Job::Map, Task::map_progress(p));
            }
        },
        &stop,
    );
    // A try that fails at once would put the same words back before the
    // eye saw anything happen: "Finding the newest one…" stays a moment,
    // so every click visibly did something.
    if result.is_err() && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(900).saturating_sub(began.elapsed()));
    }
    result?;
    Ok(Some(Job::Map.done().into()))
}

fn helper(job: HelperJob) -> Result<Option<String>, String> {
    {
        let mut s = state();
        if s.setup.helper_running() {
            return Err("Foil is already setting something up. One thing at a time.".into());
        }
        s.setup.set(Job::Helper(job), Task::helper_started());
    }
    REVISION.fetch_add(1, Ordering::Relaxed);
    let notes = crate::firewall::apply_steps(&crate::firewall::Request::Software(job), &|step| {
        set(Job::Helper(job), Task::helper_step(step))
    })?;
    Ok(Some(if notes.is_empty() {
        Job::Helper(job).done().to_string()
    } else {
        notes.join(" ")
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn progress(received: u64, total: Option<u64>) -> Task {
        Task::map_progress(DownloadProgress { received, total })
    }

    #[test]
    fn a_map_download_goes_from_start_through_progress_to_done() {
        let mut s = Setup::default();
        assert_eq!(s.task(Job::Map), Task::Idle);
        s.set(Job::Map, Task::map_started());
        assert!(s.task(Job::Map).running());
        s.set(Job::Map, progress(42_500_000, Some(125_000_000)));
        assert_eq!(
            s.task(Job::Map),
            Task::Running {
                doing: "Downloading… 43 of 125 MB".into(),
                fraction: Some(0.34),
            }
        );
        assert_eq!(
            progress(3_000_000, None),
            Task::Running {
                doing: "Downloading… 3 MB".into(),
                fraction: None,
            }
        );
        s.set(Job::Map, Task::finished(&Ok::<_, String>(())));
        assert_eq!(s.task(Job::Map), Task::Idle);
        assert_eq!(s, Setup::default(), "nothing is left behind");
    }

    #[test]
    fn a_stopped_or_cancelled_job_is_simply_offered_again_and_a_failure_says_why() {
        assert_eq!(Task::finished::<()>(&Err("Stopped".into())), Task::Idle);
        assert_eq!(
            Task::finished::<()>(&Err(crate::firewall::CANCELLED.into())),
            Task::Idle
        );
        let why = "Could not download the map database from db-ip.com: timed out";
        assert_eq!(
            Task::finished::<()>(&Err(why.into())),
            Task::Failed(why.into())
        );
        let mut s = Setup::default();
        s.set(Job::Map, Task::Failed(why.into()));
        // Trying again starts over.
        s.set(Job::Map, Task::map_started());
        assert!(s.task(Job::Map).running());
    }

    #[test]
    fn helper_steps_say_what_happens_and_one_runs_at_a_time() {
        let mut s = Setup::default();
        let scanner = Job::Helper(HelperJob::SetUpScanner);
        s.set(scanner, Task::helper_started());
        assert_eq!(
            s.task(scanner),
            Task::Running {
                doing: "Waiting for your password…".into(),
                fraction: None
            }
        );
        assert!(s.helper_running());
        for (step, says) in [
            (Step::InstallClamav, "Installing the virus scanner…"),
            (Step::Signatures, "Downloading virus signatures…"),
            (Step::Services, "Starting the scanner…"),
        ] {
            s.set(scanner, Task::helper_step(step));
            assert_eq!(
                s.task(scanner),
                Task::Running {
                    doing: says.into(),
                    fraction: None
                }
            );
        }
        // A map download is not a helper request.
        s.set(scanner, Task::Idle);
        s.set(Job::Map, Task::map_started());
        assert!(!s.helper_running());
    }
}
