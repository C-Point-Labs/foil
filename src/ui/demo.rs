//! `FOIL_DEMO`: the mock-up's fixed model, and actions played out on it so
//! every interaction can be tried without touching the machine.
//!
//! `FOIL_DEMO=1` is the mock-up; `threat` adds a threat in
//! ~/Downloads/installers; `scan` shows a scan at 34 %; `gaps` has hours
//! when Foil was not running. What Foil sets up from its window:
//! `scanner-missing`, `signatures-old`, `firewall-off`, `firewall-missing`,
//! `no-map` (no city database), `map` (its download a third through) and
//! `helper-step` (the scanner being set up). `FOIL_DEMO_AGENT=fail` makes
//! the agent's answer fail (not signed in) instead of streaming a canned
//! answer.

use super::App;
use crate::firewall::software::Job::SetUpScanner;
use crate::model::{
    self, Action, AgentState, Folder, Model, ScanEvent, ScanState, Subject, Threat, Timeline,
    Verdict,
};
use crate::setup::{Job, Task};
use crate::status::Level;
use gtk::glib;
use std::rc::Weak;
use std::time::Duration;

pub fn model(variant: &str) -> Model {
    let mut m = model::demo();
    match variant {
        "threat" => {
            let installers = m
                .folders
                .iter_mut()
                .find(|f| f.label == "~/Downloads")
                .and_then(|f| f.children.iter_mut().find(|c| c.label == "installers"));
            if let Some(f) = installers {
                f.threats.push(Threat {
                    path: format!("{}/invoice.pdf.exe", f.path),
                    signature: "Eicar-Test".into(),
                    quarantined: false,
                    size: Some(68),
                    sha256: Some(
                        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
                    ),
                });
            }
            if let Some(last) = m.timeline.scans.last_mut() {
                last.threats = 1;
            }
        }
        "threats" => {
            // Two threats in one folder and one elsewhere.
            let mut put = |folder: &str, child: &str, name: &str, sig: &str, size: Option<u64>| {
                if let Some(f) = m
                    .folders
                    .iter_mut()
                    .find(|f| f.label == folder)
                    .and_then(|f| f.children.iter_mut().find(|c| c.label == child))
                {
                    f.threats.push(Threat {
                        path: format!("{}/{name}", f.path),
                        signature: sig.into(),
                        quarantined: false,
                        size,
                        sha256: None,
                    });
                }
            };
            put(
                "~/Downloads",
                "installers",
                "invoice.pdf.exe",
                "Eicar-Test",
                Some(68),
            );
            put(
                "~/Downloads",
                "installers",
                "setup-crack.exe",
                "Win.Trojan.Agent-1234",
                Some(482_304),
            );
            put(
                "~/Documents",
                "work",
                "macro.docm",
                "Doc.Downloader.Generic",
                None,
            );
        }
        "uncounted" => {
            // Right after start, before the background count is in.
            for f in &mut m.folders {
                f.files = 0;
                f.counted = false;
                f.children.clear();
            }
        }
        "gaps" => {
            for (i, c) in m.timeline.connections.iter_mut().enumerate() {
                if (40..75).contains(&i) || (150..160).contains(&i) {
                    *c = None;
                }
            }
        }
        // A third through, in the biggest folder, with a time estimate and
        // a threat found on the way.
        "scan" => {
            scan_at(&mut m, 0.34, Some(DEMO_FILES[0]));
            m.scan_progress.threats_found = Some(1);
        }
        // What Foil sets up from its window.
        "scanner-missing" => {
            m.scanner = None;
            m.signature_age_secs = None;
        }
        "signatures-old" => m.signature_age_secs = Some(9 * 86_400),
        "firewall-off" => m.protection.firewall = crate::firewall::Status::Off,
        "firewall-missing" => m.protection.firewall = crate::firewall::Status::Missing,
        "no-map" | "map" => {
            m.geo_db = false;
            for p in &mut m.places {
                p.at = None;
            }
            if variant == "map" {
                m.setup.set(
                    Job::Map,
                    Task::map_progress(crate::geo::DownloadProgress {
                        received: 42_500_000,
                        total: Some(125_000_000),
                    }),
                );
            }
        }
        "helper-step" => {
            m.scanner = None;
            m.signature_age_secs = None;
            m.setup.set(
                Job::Helper(SetUpScanner),
                Task::helper_step(crate::firewall::software::Step::Signatures),
            );
        }
        _ => {}
    }
    agents(&mut m);
    m.verdict = verdict(&m);
    m
}

/// After a question: when the agent in use answers in a terminal, the
/// question went there and nothing streams in here.
pub fn handed(m: &mut Model) -> bool {
    let terminal = m.agents.iter().any(|a| a.in_use && !a.inline);
    if terminal && matches!(m.agent, AgentState::Asking { .. }) {
        m.agent = AgentState::Idle;
    }
    terminal
}

/// The demo's agents: neutral names, so the window shows how a second
/// opinion works without naming a real one. One answers in the window, one
/// in a terminal, one is not set up.
fn agents(m: &mut Model) {
    use crate::model::{AgentChoice, AgentInfo};
    let chosen = match m.settings.agent {
        AgentChoice::Off => None,
        AgentChoice::Auto => Some("endpoint"),
        AgentChoice::Use(id) => Some(id),
    };
    let one = |id: &'static str, name: &str, available: bool, inline: bool, why: Option<&str>| {
        AgentInfo {
            id,
            name: name.into(),
            available,
            inline,
            unavailable_reason: why.map(Into::into),
            in_use: available && chosen == Some(id),
        }
    };
    m.agents = vec![
        one("endpoint", "Demo Agent", true, true, None),
        one(
            "omarchy",
            "Demo Agent in a terminal",
            true,
            false,
            Some("Its answer stays there."),
        ),
        one("codex", "Other Agent", false, false, Some("Not installed.")),
    ];
    m.agent_inline = m.agents.iter().any(|a| a.in_use && a.inline);
}

/// Files the demo scan passes, under whichever folder it is in.
const DEMO_FILES: &[&str] = &[
    "projects/atlas/reports/2024-q3-final-draft (copy).pdf",
    "photos/2023/IMG_4471.jpg",
    "taxes/2025/receipts.zip",
    "notes/meeting-notes.md",
    "projects/atlas/src/main.rs",
];

/// The demo scan `f` of the way through, on `file` within the folder that
/// far along, as the scanner would report it (about three minutes for the
/// whole scan, folders in list order) and mapped the way the live window
/// does it.
fn scan_at(m: &mut Model, f: f32, file: Option<&str>) {
    use crate::scan::{FolderProgress, Phase, Progress};
    let total = super::text::total_files(m);
    let done = (f as f64 * total as f64).round() as u64;
    let mut left = done;
    let mut root = None;
    let folders: Vec<FolderProgress> = m
        .folders
        .iter()
        .filter(|x| !x.removed)
        .map(|x| {
            let d = left.min(x.files);
            left -= d;
            if root.is_none() && (d < x.files || left == 0) {
                root = Some(x.path.clone());
            }
            FolderProgress {
                path: x.path.clone(),
                done: d,
                total: x.files,
            }
        })
        .collect();
    let path = root.as_ref().zip(file).map(|(r, f)| format!("{r}/{f}"));
    let rate = total as f32 / 180.0;
    let p = Progress {
        phase: Phase::Scanning,
        fraction: Some(f),
        current: file.map_or("Starting the scanner".into(), |f| {
            f.rsplit('/').next().unwrap_or(f).to_string()
        }),
        file: path,
        root,
        engine: Some(crate::scan::Engine::Daemon.label()),
        files_done: done,
        files_total: Some(total),
        bytes_done: done * 420_000,
        bytes_total: Some(total * 420_000),
        files_per_sec: (f > 0.0).then_some(rate),
        eta_secs: (f > 0.02).then(|| (total.saturating_sub(done) as f32 / rate) as u64),
        // Most files are unchanged since the last scan.
        unchanged: done * 7 / 10,
        folders,
        ..Progress::starting()
    };
    m.scan = ScanState::Running {
        fraction: p.fraction,
        current: p.current.clone(),
    };
    m.scan_progress = crate::live::scan_progress(
        Some(&p),
        &m.folders,
        Some(crate::scan::Engine::Daemon),
        None,
    );
}

/// The demo scan has ended: the totals, and what it left out.
fn scan_done(m: &mut Model) {
    m.scan_progress =
        crate::live::scan_progress(None, &m.folders, Some(crate::scan::Engine::Daemon), None);
    m.scan_warnings = crate::scan::Warnings {
        unchanged: super::text::total_files(m) * 7 / 10,
        ..Default::default()
    };
}

/// What the live window shows before the first model arrives.
pub fn empty() -> Model {
    Model {
        now: 0,
        geo_db: true,
        verdict: Verdict {
            level: Level::Ok,
            text: "Looking at this computer…".into(),
            checks: Vec::new(),
        },
        home: None,
        places: Vec::new(),
        connections: 0,
        open_ports: Vec::new(),
        local_listeners: 0,
        folders: Vec::new(),
        scan: ScanState::Never,
        scan_progress: Default::default(),
        scan_warnings: Default::default(),
        scanner: None,
        signature_age_secs: None,
        timeline: Timeline {
            bucket_secs: 360,
            connections: vec![None; 240],
            scans: Vec::new(),
            signature_updates: Vec::new(),
            recording: true,
            programs: Vec::new(),
            by_program: Vec::new(),
        },
        local_connections: None,
        programs: Default::default(),
        settings: Default::default(),
        protection: model::Protection::sample(),
        agent_inline: false,
        agent: Default::default(),
        agents: Vec::new(),
        folders_customised: false,
        answers: Vec::new(),
        setup: Default::default(),
    }
}

/// The verdict from what the demo shows, with the live checks and words.
fn verdict(m: &Model) -> Verdict {
    model::verdict_of(m)
}

/// Play an action out on the demo model. Returns the agent's (pretend) answer.
pub fn apply(m: &mut Model, action: &Action) -> Result<Option<String>, String> {
    let mut answer = Ok(None);
    match action {
        Action::Scan(_) | Action::ScanEverything(_) => scan_at(m, 0.0, None),
        Action::StopScan => {
            m.scan = ScanState::Done {
                age_secs: 0,
                took_ms: 0,
            };
            m.scan_progress = crate::live::scan_progress(
                None,
                &m.folders,
                Some(crate::scan::Engine::Daemon),
                None,
            );
        }
        Action::SetExpected { key, expected } => {
            if let Some(p) = m.open_ports.iter_mut().find(|p| p.key == *key) {
                p.expected = *expected;
            }
        }
        Action::Quarantine { path } => {
            for f in m.folders.iter_mut() {
                for t in f
                    .threats
                    .iter_mut()
                    .chain(f.children.iter_mut().flat_map(|c| c.threats.iter_mut()))
                {
                    if t.path == *path {
                        t.quarantined = true;
                    }
                }
            }
        }
        Action::CancelExplain => m.agent = AgentState::Idle,
        Action::Refresh => {}
        Action::Explain(subject) if m.settings.agent == crate::model::AgentChoice::Off => {
            m.agent = AgentState::Failed {
                subject: subject.clone(),
                message: "The second opinion is switched off in Settings.".into(),
                fix: Some("Choose an agent under Settings.".into()),
                sign_in: None,
            };
        }
        Action::Explain(subject) => {
            m.agent = AgentState::Asking {
                subject: subject.clone(),
                text: String::new(),
            };
        }
        Action::AddFolder { path } => answer = add_folder(m, path),
        Action::RemoveFolder { path } => {
            let Some(i) = m.folders.iter().position(|f| f.path == *path && !f.removed) else {
                return Err(format!("{path} is not in the list."));
            };
            m.folders.remove(i);
            m.folders_customised = true;
        }
        // Preferences apply to the window at once, but nothing is saved.
        Action::SetSetting(set) => {
            m.settings.set(set.clone())?;
            m.timeline.recording = m.settings.keep_history;
            m.local_connections = m.settings.show_local.then_some(4);
            agents(m);
        }
        Action::ResetSettings => {
            m.settings.reset();
            m.timeline.recording = true;
            m.local_connections = None;
            agents(m);
        }
        Action::ClearHistory => {
            let n = m.timeline.connections.len();
            m.timeline.connections = vec![None; n];
            m.timeline.by_program = vec![Vec::new(); n];
            m.timeline.scans.clear();
            m.timeline.signature_updates.clear();
        }
        Action::ResetExpected => {
            for p in &mut m.open_ports {
                p.expected = false;
            }
        }
        Action::ResetFolders => {
            m.folders = model::demo().folders;
            m.folders_customised = false;
        }
        // The demo changes no firewall; it only keeps the list.
        Action::Protect(act) => {
            use crate::protect::Act;
            let changes = &mut m.protection.changes;
            match act {
                Act::Block { targets, keep } => {
                    changes.retain(|c| !targets.contains(&c.target));
                    changes.extend(targets.iter().map(|t| crate::protect::changed(*t, *keep)));
                    // A closed port is no longer open to the network.
                    for t in targets {
                        if let crate::firewall::Target::Port(n, p) = t {
                            m.open_ports
                                .retain(|o| !(o.port == *n && o.proto == p.name()));
                        }
                    }
                }
                Act::Unblock(targets) => changes.retain(|c| !targets.contains(&c.target)),
                Act::UnblockAll => changes.clear(),
                Act::FirewallOn => m.protection.firewall = crate::firewall::Status::On,
                // Played out step by step instead (`Action::SetUp`).
                Act::Software(_) => {}
                Act::StopProgram { name } | Act::Stop { name, .. } => {
                    m.open_ports.retain(|o| o.program != *name)
                }
            }
        }
        // Started here, moved along by `run_setup`.
        Action::SetUp(job) => m.setup.set(
            *job,
            match job {
                Job::Map => Task::map_started(),
                Job::Helper(_) => Task::helper_started(),
            },
        ),
        Action::StopSetUp(job) => m.setup.set(*job, Task::Idle),
    }
    m.verdict = verdict(m);
    answer
}

/// The demo's setup has finished: what it set up is there.
fn set_up(m: &mut Model, job: Job) {
    use crate::firewall::software::Job as H;
    match job {
        Job::Map => {
            m.geo_db = true;
            let placed = model::demo().places;
            for p in &mut m.places {
                if let Some(q) = placed.iter().find(|q| q.label == p.label) {
                    p.at = q.at;
                }
            }
        }
        Job::Helper(H::SetUpScanner) => {
            m.scanner = Some("clamd".into());
            m.signature_age_secs = Some(60);
        }
        Job::Helper(H::UpdateSignatures) => m.signature_age_secs = Some(0),
        Job::Helper(H::InstallFirewall) => m.protection.firewall = crate::firewall::Status::On,
    }
    m.setup.set(job, Task::Idle);
    m.verdict = verdict(m);
}

/// Move a demo setup along, as the live one would report it: a download
/// in megabytes, or the helper's steps one after another (about eight
/// seconds in all).
pub fn run_setup(weak: Weak<App>, job: Job) {
    use crate::firewall::software::{Job as H, Step};
    let steps: &[Step] = match job {
        Job::Map => &[],
        Job::Helper(H::SetUpScanner) => &[
            Step::InstallClamav,
            Step::Signatures,
            Step::Services,
            Step::WaitScanner,
        ],
        Job::Helper(H::UpdateSignatures) => &[Step::Signatures],
        Job::Helper(H::InstallFirewall) => {
            &[Step::InstallUfw, Step::FirewallOn, Step::FirewallService]
        }
    };
    let mut tick = 0u32;
    glib::timeout_add_local(Duration::from_millis(100), move || {
        let Some(app) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        let mut m = app.model.borrow_mut();
        // Stopped.
        if !m.setup.task(job).running() {
            return glib::ControlFlow::Break;
        }
        tick += 1;
        let total = 125_000_000u64;
        let done = match job {
            Job::Map if tick > 8 => {
                let received = (tick as u64 - 8) * 2_000_000;
                if received >= total {
                    true
                } else {
                    m.setup.set(
                        job,
                        Task::map_progress(crate::geo::DownloadProgress {
                            received,
                            total: Some(total),
                        }),
                    );
                    false
                }
            }
            Job::Map => false,
            // The password first, then each step for two seconds.
            Job::Helper(_) if tick < 10 => false,
            Job::Helper(_) => match steps.get(((tick - 10) / 20) as usize) {
                Some(s) => {
                    m.setup.set(job, Task::helper_step(*s));
                    false
                }
                None => true,
            },
        };
        if done {
            set_up(&mut m, job);
        }
        drop(m);
        app.render();
        if done {
            app.tell(job.done(), super::Tone::Plain, None);
            glib::ControlFlow::Break
        } else {
            glib::ControlFlow::Continue
        }
    });
}

/// The demo's checks for an added folder, worded like the data layer's.
fn add_folder(m: &mut Model, path: &str) -> Result<Option<String>, String> {
    let path = path.trim_end_matches('/');
    if ["/", "/proc", "/sys", "/dev", "/run"].contains(&path) || path.is_empty() {
        return Err(format!("{path} is not a folder Foil can scan."));
    }
    let home = "/home/demo";
    let label = match path.strip_prefix(home) {
        Some(rest) => format!("~{rest}"),
        None => path.to_string(),
    };
    for f in m.folders.iter().filter(|f| !f.removed) {
        if f.path == path {
            return Err(format!("{label} is already in the list."));
        }
        if path.starts_with(&format!("{}/", f.path)) {
            return Err(format!(
                "{label} is inside {}, which is already scanned.",
                f.label
            ));
        }
    }
    m.folders.push(Folder {
        label,
        path: path.to_string(),
        files: 0,
        counted: false,
        default: false,
        removed: false,
        threats: Vec::new(),
        children: Vec::new(),
    });
    m.folders_customised = true;
    Ok(None)
}

/// A canned answer, worded like an agent's, per kind of question.
fn canned(m: &Model, subject: &Subject) -> String {
    match subject {
        Subject::Threat { path } => format!(
            "Act now. **{}** looks like a PDF but is a Windows program.\n\
             - Do not open it. On this machine it cannot run by itself, but it can if opened with Wine.\n\
             - Move it to quarantine. Nothing is deleted; you can restore it later.\n\
             - If you expected an invoice, ask the sender another way than email.\n\
             - Check where else it went: `find ~ -name '*.pdf.exe'`",
            path.rsplit('/').next().unwrap_or(path)
        ),
        Subject::Port { key } => {
            let p = m.open_ports.iter().find(|p| p.key == *key);
            let prog = p.map_or("This program", |p| p.program.as_str());
            let port = p.map_or(0, |p| p.port);
            format!(
                "Worth a look. {prog} accepts connections on port {port} from other devices on your network.\n\
                 - If you use it from another computer, this is expected: mark it so.\n\
                 - If you don't, stop it from listening:\n\
                 ```\nsudo systemctl disable --now {prog}\n```\n\
                 - On a home network the risk is small; on café Wi-Fi it is larger."
            )
        }
        _ => "Safe. Nothing here needs you right now.\n\
              - Your files were scanned recently and nothing was found.\n\
              - The open ports are programs you run; review them one by one with `r`."
            .into(),
    }
}

/// Play the agent's answer in, a few words at a time, like the real stream.
pub fn stream_answer(weak: Weak<App>, subject: Subject) {
    let fail = std::env::var("FOIL_DEMO_AGENT").is_ok_and(|v| v == "fail");
    let full = weak
        .upgrade()
        .map(|a| canned(&a.model.borrow(), &subject))
        .unwrap_or_default();
    let words: Vec<String> = full.split_inclusive(' ').map(String::from).collect();
    let mut at = 0usize;
    let mut tick = 0u32;
    glib::timeout_add_local(Duration::from_millis(70), move || {
        let Some(app) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        tick += 1;
        let mut m = app.model.borrow_mut();
        // Stopped, or another question took over.
        let AgentState::Asking { subject: s, text } = &mut m.agent else {
            return glib::ControlFlow::Break;
        };
        if *s != subject {
            return glib::ControlFlow::Break;
        }
        // The agent thinks for a moment before the first words.
        if tick < 12 {
            return glib::ControlFlow::Continue;
        }
        if fail {
            m.agent = AgentState::Failed {
                subject: subject.clone(),
                message: "Demo Agent is not signed in.".into(),
                fix: Some("Sign in to Demo Agent; Foil asks again when you come back.".into()),
                sign_in: Some(crate::ai::SignIn::Claude),
            };
        } else if at < words.len() {
            let n = 3.min(words.len() - at);
            text.push_str(&words[at..at + n].concat());
            at += n;
        } else {
            let text = text.clone();
            m.answers.retain(|(s, _)| *s != subject);
            m.answers.push((subject.clone(), text.clone()));
            m.agent = AgentState::Answered {
                subject: subject.clone(),
                text,
            };
        }
        let done = !matches!(m.agent, AgentState::Asking { .. });
        drop(m);
        app.render();
        if done {
            glib::ControlFlow::Break
        } else {
            glib::ControlFlow::Continue
        }
    });
}

/// Move a demo scan along until it finishes (about ten seconds).
pub fn run_scan(weak: Weak<App>) {
    glib::timeout_add_local(Duration::from_millis(120), move || {
        let Some(app) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        let mut m = app.model.borrow_mut();
        let ScanState::Running {
            fraction: Some(f), ..
        } = m.scan
        else {
            return glib::ControlFlow::Break;
        };
        let f = (f + 0.012).min(1.0);
        if f >= 1.0 {
            let files = super::text::total_files(&m);
            let threats = super::disc::open_threats(&m).len();
            m.scan = ScanState::Done {
                age_secs: 0,
                took_ms: 10_000,
            };
            m.timeline.scans.push(ScanEvent {
                ago_secs: 0,
                files,
                took_ms: 10_000,
                threats,
            });
            scan_done(&mut m);
        } else {
            let i = (f * 100.0) as usize % DEMO_FILES.len();
            scan_at(&mut m, f, Some(DEMO_FILES[i]));
        }
        drop(m);
        app.after_change();
        if f >= 1.0 {
            glib::ControlFlow::Break
        } else {
            glib::ControlFlow::Continue
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_verdicts_follow_the_mockup() {
        // Worded by the live checks (`status`): the sentence names what is
        // at the verdict's level.
        assert_eq!(
            model("1").verdict.text,
            "Worth a look: 5 ports are open to your network: sshd, node, postgres and 2 more"
        );
        let mut t = model("threat");
        assert_eq!(t.verdict.level, Level::Bad);
        assert_eq!(
            t.verdict.text,
            "Action needed: invoice.pdf.exe was flagged as a threat"
        );
        let path = super::super::disc::open_threats(&t)[0].path.clone();
        apply(&mut t, &Action::Quarantine { path }).unwrap();
        assert_eq!(t.verdict.level, Level::Warn);
        for p in t.open_ports.clone() {
            let _ = apply(
                &mut t,
                &Action::SetExpected {
                    key: p.key,
                    expected: true,
                },
            );
        }
        assert_eq!(t.verdict.level, Level::Ok);
    }

    #[test]
    fn the_setup_variants_show_what_foil_sets_up() {
        use crate::status::Kind;
        let kinds = |m: &Model| -> Vec<Kind> {
            m.verdict
                .checks
                .iter()
                .filter(|c| c.needs_attention() || c.kind.setup())
                .map(|c| c.kind)
                .collect()
        };
        let m = model("scanner-missing");
        assert_eq!(m.verdict.level, Level::Bad);
        assert_eq!(
            m.verdict.text,
            "Action needed: No virus scanner is installed"
        );
        assert!(kinds(&m).contains(&Kind::ScannerMissing));
        assert!(kinds(&model("signatures-old")).contains(&Kind::OldSignatures));
        assert!(kinds(&model("firewall-off")).contains(&Kind::FirewallOff));
        assert!(kinds(&model("firewall-missing")).contains(&Kind::FirewallMissing));
        // The map is offered, never counted.
        let map = model("no-map");
        assert!(kinds(&map).contains(&Kind::MapMissing));
        assert_eq!(map.verdict.level, model("1").verdict.level);
        assert!(map.places.iter().all(|p| p.at.is_none()));
        assert!(model("map").setup.task(Job::Map).running());
        assert_eq!(
            model("helper-step").setup.task(Job::Helper(SetUpScanner)),
            Task::Running {
                doing: "Downloading virus signatures…".into(),
                fraction: None
            }
        );
    }

    #[test]
    fn a_finished_setup_is_there_and_the_verdict_follows() {
        let mut m = model("scanner-missing");
        apply(&mut m, &Action::SetUp(Job::Helper(SetUpScanner))).unwrap();
        assert!(m.setup.task(Job::Helper(SetUpScanner)).running());
        set_up(&mut m, Job::Helper(SetUpScanner));
        assert_eq!(m.setup, Default::default());
        assert_eq!(m.verdict.text, model("1").verdict.text);
        let mut m = model("no-map");
        apply(&mut m, &Action::SetUp(Job::Map)).unwrap();
        apply(&mut m, &Action::StopSetUp(Job::Map)).unwrap();
        assert!(!m.setup.task(Job::Map).running(), "stopped");
        set_up(&mut m, Job::Map);
        assert!(m.geo_db && m.places.iter().any(|p| p.at.is_some()));
        assert!(
            !m.verdict
                .checks
                .iter()
                .any(|c| c.kind == crate::status::Kind::MapMissing)
        );
    }
}
