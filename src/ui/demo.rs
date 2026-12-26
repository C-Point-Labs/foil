//! `FOIL_DEMO`: the mock-up's fixed model, and actions played out on it so
//! every interaction can be tried without touching the machine.
//!
//! `FOIL_DEMO=1` is the mock-up; `threat` adds a threat in
//! ~/Downloads/installers, `threats` three; `scan` shows a scan at 34 %;
//! `gaps` has hours when Foil was not running; `uncounted` is right after
//! start, before the folders are counted; `warnings` has a last scan that
//! skipped and could not read files; `first` is the very first window: no
//! scan, no history, no city database, nothing in quarantine. Every other
//! variant has two files in quarantine, one of which cannot go back.
//! What Foil sets up from its window: `scanner-missing`, `signatures-old`,
//! `firewall-off`, `firewall-missing`, `no-map` (no city database), `map`
//! (its download a third through), `helper-step` (the scanner being set
//! up) and `system-behind` (the scanner cannot be installed until the
//! system is updated). The background watch: `watch-stopped` (switched on, not running)
//! and `watch-off`. `FOIL_DEMO_AGENT=fail` makes the agent's answer fail
//! (not signed in) instead of streaming a canned answer.

use super::App;
use crate::firewall::software::Job::SetUpScanner;
use crate::model::{
    self, Action, AgentState, Folder, Model, Quarantined, ScanEvent, ScanState, Subject, Threat,
    Timeline, Verdict,
};
use crate::setup::{Job, Task};
use crate::status::Level;
use gtk::glib;
use std::rc::Weak;
use std::time::Duration;

pub fn model(variant: &str) -> Model {
    let mut m = model::demo();
    quarantine(&mut m);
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
        "warnings" => {
            // The last scan left files out and could not read two.
            m.scan_warnings = crate::scan::Warnings {
                unchanged: 8_210,
                too_large: 2,
                oversized: vec![
                    "/home/demo/Downloads/holiday-2025.tar.gz".into(),
                    "/home/demo/Documents/archive/old-laptop.img".into(),
                ],
                special: 3,
                unreadable: vec![
                    "/home/demo/Downloads/ubuntu-26.04-desktop-amd64.iso.part".into(),
                    "/home/demo/Downloads/installers/driver-backup.bin".into(),
                ],
                unreadable_count: 2,
                ..Default::default()
            };
        }
        "first" => first_run(&mut m),
        // A third through, in the biggest folder, with a threat found on the
        // way. No time estimate: that line runs into the files sheet, and
        // this is the scan the README shows.
        "scan" => {
            scan_at(&mut m, 0.34, Some(DEMO_FILES[0]));
            m.scan_progress.secs_left = None;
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
        "firewall-other" => {
            use crate::firewall::{Other, Status};
            m.protection.firewall = Status::Other(Other::Firewalld);
        }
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
        // A program dropped in a hidden temporary folder, deleted once it
        // started, mining and talking to a pool; and one only unusual.
        "process" => suspicious_programs(&mut m),
        "watch-stopped" => m.watch = None,
        "watch-off" => {
            m.watch = None;
            m.settings.watch = false;
        }
        "system-behind" => {
            // Fresh from the installer: today's ClamAV does not fit beside
            // what is installed, and Omarchy's update is one click away.
            m.scanner = None;
            m.signature_age_secs = None;
            m.updater = true;
            m.setup.set(
                Job::Helper(SetUpScanner),
                Task::Failed(crate::firewall::software::BEHIND.into()),
            );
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

fn suspicious_programs(m: &mut Model) {
    use crate::procs::{Program, Sign, Standing};
    let started = m.now - 47 * 60;
    let mut flagged = vec![
        Program {
            key: "48211@9912345".into(),
            pid: 48211,
            start_ticks: 9_912_345,
            name: "kdevtmpfsi".into(),
            exe: Some("/tmp/.ICE-unix/kdevtmpfsi (deleted)".into()),
            args: vec!["[kworker/2:1]".into()],
            uid: 1000,
            user: "demo".into(),
            started,
            parents: vec!["sh (48190)".into(), "node (40211)".into()],
            remotes: vec!["198.51.100.23:3333".into()],
            signs: vec![
                Sign::KernelName {
                    shown: "[kworker/2:1]".into(),
                },
                Sign::Miner {
                    what: "the name kdevtmpfsi".into(),
                },
                Sign::Deleted {
                    path: "/tmp/.ICE-unix/kdevtmpfsi".into(),
                    strong: true,
                },
                Sign::Temporary {
                    path: "/tmp/.ICE-unix/kdevtmpfsi".into(),
                    strong: true,
                },
                Sign::Busy {
                    percent: 96,
                    minutes: 47,
                },
            ],
            memory_kb: 2_400_000,
            cpu: 96.0,
            expected: false,
            standing: Some(Standing::Suspicious),
            paused: false,
            ..Default::default()
        },
        Program {
            key: "3120@120044".into(),
            pid: 3120,
            start_ticks: 120_044,
            name: "kubectl".into(),
            exe: Some("/usr/bin/kubectl".into()),
            args: vec!["kubectl".into(), "proxy".into()],
            uid: 1000,
            user: "demo".into(),
            started: m.now - 5 * 3600,
            parents: vec!["zsh (3001)".into()],
            remotes: Vec::new(),
            signs: vec![Sign::Unpackaged {
                path: "/usr/bin/kubectl".into(),
            }],
            memory_kb: 61_000,
            cpu: 0.2,
            expected: false,
            standing: Some(Standing::Unusual),
            paused: false,
            ..Default::default()
        },
    ];
    // A program that runs as a service and started a helper: stopping it
    // takes both.
    if let Some(p) = m.processes.programs.iter_mut().find(|p| p.name == "deno") {
        p.service = Some(crate::unit::Service {
            name: "deno-notes.service".into(),
            user: true,
        });
        p.ports = vec!["tcp 127.0.0.1:8000".into()];
        p.children = vec![crate::procs::Child {
            name: "cloudflared".into(),
            pid: 7844,
            udp: 4,
            ..Default::default()
        }];
    }
    flagged.append(&mut m.processes.programs);
    m.processes.programs = flagged;
}

/// The very first window: Foil was just installed. No scan yet, no history
/// but the last minutes, no city database (every connection is in one
/// "Unknown location"), nothing in quarantine.
fn first_run(m: &mut Model) {
    m.scan = ScanState::Never;
    m.scan_progress = Default::default();
    m.scan_warnings = Default::default();
    m.quarantine.clear();
    let tl = &mut m.timeline;
    tl.scans.clear();
    tl.signature_updates.clear();
    let n = tl.connections.len();
    for i in 0..n.saturating_sub(1) {
        tl.connections[i] = None;
        tl.by_program[i] = Vec::new();
    }
    m.geo_db = false;
    let peers: Vec<model::Peer> = m.places.drain(..).flat_map(|p| p.peers).collect();
    m.places = vec![model::place_of("Unknown location", None, peers)];
    // Foil saw every port open for the first time a minute ago.
    for p in &mut m.open_ports {
        p.open_for_secs = 60;
    }
}

/// Two files Foil moved to quarantine before: one can go back, one cannot
/// (a new file has its name).
fn quarantine(m: &mut Model) {
    let day = 24 * 3600;
    m.quarantine = vec![
        Quarantined {
            id: format!("{}-old-invoice.pdf.exe", m.now - 3 * day),
            original: "/home/demo/Downloads/old-invoice.pdf.exe".into(),
            signature: "Eicar-Test".into(),
            sha256: Some(
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
            ),
            size: 68,
            time: m.now - 3 * day,
            blocked: None,
        },
        Quarantined {
            id: format!("{}-keygen.exe", m.now - 9 * day),
            original: "/home/demo/Downloads/installers/keygen.exe".into(),
            signature: "Win.Trojan.Agent-1234".into(),
            sha256: Some(
                "8d3f6a0c1e5b7d9f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f".into(),
            ),
            size: 482_304,
            time: m.now - 9 * day,
            blocked: Some(
                "There is already a file at /home/demo/Downloads/installers/keygen.exe; Foil does not overwrite it."
                    .into(),
            ),
        },
    ];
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
        AgentChoice::Auto => Some("claude"),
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
        one("claude", "Claude Code", true, true, None),
        one(
            "omarchy",
            "Claude Code in a terminal",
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
        .filter(|x| !x.outside)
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
        // Most files are unchanged since the last scan; a few hold nothing
        // to scan.
        unchanged: done * 7 / 10,
        skipped: done / 2500,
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
        quarantine: Vec::new(),
        no_threat: Vec::new(),
        setup: Default::default(),
        watch: None,
        activity: Vec::new(),
        menus: Vec::new(),
        updater: false,
        chosen_scan: None,
        processes: Default::default(),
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
        Action::ExpectProgram { identity, expected } => {
            for s in &mut m.processes.programs {
                if s.identity() == *identity {
                    s.expected = *expected;
                }
            }
        }
        // The terminal would open; the demo opens nothing.
        Action::Uninstall { .. } => {}
        Action::Quarantine { path } => {
            // A finding, or the program file of a running program.
            let own = m
                .processes
                .programs
                .iter()
                .any(|p| p.path() == Some(path.as_str()));
            let Some(t) = set_quarantined(m, path, true).or(own.then(|| Threat {
                path: path.clone(),
                signature: crate::quarantine::BY_HAND.into(),
                quarantined: true,
                size: Some(4_200_000),
                sha256: None,
            })) else {
                return Err(format!(
                    "Could not quarantine {path}: not a finding of the last scan"
                ));
            };
            let id = format!("{}-{}", m.now, super::attention::file_name(path));
            let now = m.now;
            for p in &mut m.processes.programs {
                if p.path() == Some(path.as_str()) {
                    let by_hand = t.signature == crate::quarantine::BY_HAND;
                    let held = crate::quarantine::Held {
                        id: id.clone(),
                        original: Some(path.clone()),
                        flagged: (!by_hand).then(|| t.signature.clone()),
                        by_hand,
                        moved: now,
                        deleted: false,
                        deleted_at: None,
                    };
                    p.signs = vec![crate::procs::Sign::Quarantined { held: held.clone() }];
                    p.standing = crate::procs::standing(&p.signs);
                    p.held = Some(held);
                }
            }
            m.quarantine.insert(
                0,
                Quarantined {
                    id: id.clone(),
                    original: path.clone(),
                    signature: t.signature,
                    sha256: t.sha256,
                    size: t.size.unwrap_or(0),
                    time: m.now,
                    blocked: None,
                },
            );
            answer = Ok(Some(id));
        }
        Action::SetNoThreat { path, on: true } => {
            let Some(t) = take_threat(m, path) else {
                return Err(format!(
                    "Could not mark {path} as no threat: it is not a finding of the last scan."
                ));
            };
            m.no_threat.insert(
                0,
                model::NoThreat {
                    path: path.clone(),
                    signature: t.signature,
                    since: m.now,
                },
            );
        }
        Action::SetNoThreat { path, on: false } => {
            if let Some(i) = m.no_threat.iter().position(|n| n.path == *path) {
                let n = m.no_threat.remove(i);
                put_threat(m, n.path, n.signature);
            }
        }
        Action::StopHeld { id } => {
            let before = m.processes.programs.len();
            m.processes
                .programs
                .retain(|p| p.held.as_ref().is_none_or(|h| h.id != *id));
            let name = crate::quarantine::name_in(id);
            answer = Ok((m.processes.programs.len() < before).then(|| format!("Stopped {name}.")));
        }
        Action::Restore { id } => {
            let Some(i) = m.quarantine.iter().position(|q| q.id == *id) else {
                return Err("That file is not in the quarantine.".into());
            };
            if let Some(why) = &m.quarantine[i].blocked {
                return Err(why.clone());
            }
            let q = m.quarantine.remove(i);
            set_quarantined(m, &q.original, false);
            answer = Ok(Some(q.original));
        }
        Action::DeleteQuarantined { id } => {
            let before = m.quarantine.len();
            m.quarantine.retain(|q| q.id != *id);
            if m.quarantine.len() == before {
                return Err("That file is not in the quarantine.".into());
            }
        }
        Action::DeleteAllQuarantined => m.quarantine.clear(),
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
            let Some(i) = m.folders.iter().position(|f| f.path == *path && !f.outside) else {
                return Err(format!("{path} is not in the list."));
            };
            m.folders.remove(i);
            m.folders_customised = true;
        }
        Action::ResumeWatch => {
            if let Some(w) = &mut m.watch {
                w.paused = None;
            }
        }
        // Preferences apply to the window at once, but nothing is saved.
        Action::SetSetting(set) => {
            m.settings.set(set.clone())?;
            // The switch starts and stops the (pretend) background watch.
            if let crate::settings::Setting::Watch(on) = set {
                m.watch = on.then(|| model::demo().watch).flatten();
            }
            m.timeline.recording = m.settings.keep_history;
            m.local_connections = m.settings.show_local.then_some(4);
            agents(m);
        }
        Action::ResetSettings => {
            m.settings.reset();
            m.watch = model::demo().watch;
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
            m.activity.clear();
        }
        Action::ForgetScanned => {}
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
                Act::StopProcess { pid, start, .. } => m
                    .processes
                    .programs
                    .retain(|s| !(s.pid == *pid && s.start_ticks == *start)),
                Act::PauseProcess { pid, start, .. } | Act::ResumeProcess { pid, start, .. } => {
                    let pause = matches!(act, Act::PauseProcess { .. });
                    for s in &mut m.processes.programs {
                        if s.pid == *pid && s.start_ticks == *start {
                            s.paused = pause;
                        }
                    }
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
        Action::UpdateSystem(job) => {
            m.setup.set(*job, Task::Idle);
            answer = Ok(Some(crate::setup::UPDATE_OPENED.to_string()));
        }
    }
    m.verdict = verdict(m);
    answer
}

/// Mark a threat of the last scan as quarantined, or as back; the threat
/// as it was, when there is one at `path`.
fn set_quarantined(m: &mut Model, path: &str, on: bool) -> Option<Threat> {
    let mut found = None;
    for f in m.folders.iter_mut() {
        for t in f
            .threats
            .iter_mut()
            .chain(f.children.iter_mut().flat_map(|c| c.threats.iter_mut()))
        {
            if t.path == path && t.quarantined != on {
                found = Some(t.clone());
                t.quarantined = on;
            }
        }
    }
    found
}

/// Take a threat out of the folders that show it.
fn take_threat(m: &mut Model, path: &str) -> Option<Threat> {
    let mut found = None;
    for f in &mut m.folders {
        for v in
            std::iter::once(&mut f.threats).chain(f.children.iter_mut().map(|c| &mut c.threats))
        {
            if let Some(i) = v.iter().position(|t| t.path == path && !t.quarantined) {
                found = Some(v.remove(i));
            }
        }
    }
    found
}

/// Show a threat in the folder it lies in, and in the subfolder.
fn put_threat(m: &mut Model, path: String, signature: String) {
    let t = Threat {
        path,
        signature,
        quarantined: false,
        size: None,
        sha256: None,
    };
    let holds = |dir: &str| t.path.starts_with(&format!("{dir}/"));
    if let Some(f) = m.folders.iter_mut().find(|f| holds(&f.path)) {
        if let Some(c) = f.children.iter_mut().find(|c| holds(&c.path)) {
            c.threats.push(t.clone());
        }
        f.threats.push(t);
    }
}

/// The demo's setup has finished: what it set up is there.
fn set_up(m: &mut Model, job: Job) {
    use crate::firewall::software::Job as H;
    match job {
        // Every place found again, also after the first window put them
        // all under "Unknown location".
        Job::Map => {
            m.geo_db = true;
            m.places = model::demo().places;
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
            if job == Job::Helper(H::UpdateSignatures) {
                app.signatures_updated(Ok(Some(job.done().into())));
            } else {
                app.tell(job.done(), super::Tone::Plain, None);
            }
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
    for f in m.folders.iter().filter(|f| !f.outside) {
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
        outside: false,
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
             - Check where else it went: `find ~ -name '*.pdf.exe'`\n\
             - Look at what it is before you decide. A file that calls itself a document and starts with **MZ** is a program for Windows, whatever its name says:\n\
             ```\nfile ~/Downloads/*.exe\nsha256sum ~/Downloads/*.exe\n```\n\
             - When to worry: if you opened it with Wine already, change the passwords you typed since then from another computer, and look at what runs now on the page of the programs.\n\
             - If you know this file and trust where it came from, mark it as no threat. Foil flags it again as soon as it changes.",
            path.rsplit('/').next().unwrap_or(path)
        ),
        Subject::Quarantined { id } => format!(
            "Keep it where it is. **{}** is in quarantine, where it cannot run.\n\
             - Put it back only if you are sure the scanner is wrong about it.\n\
             - If you do not need it, delete it for good.",
            m.quarantine
                .iter()
                .find(|q| q.id == *id)
                .map_or("This file", |q| q.name())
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
        Subject::Process { key } => {
            let name = m
                .processes
                .find(key)
                .map_or("This program", |s| s.name.as_str());
            format!(
                "Act now. **{name}** is a known crypto miner that hides as a kernel thread.\n\
                 - Stop it, then look for how it got in: it was started by `node`, so check that project's dependencies.\n\
                 - Look for what starts it again: `systemctl --user list-units --type=service` and `crontab -l`.\n\
                 - Change passwords that were typed on this computer while it ran.\n\
                 - If it comes back after a restart, reinstalling is the safe way out."
            )
        }
        Subject::LeftOut { .. } => "Two of these are ordinary large or unfinished files; no scanner has looked at any of them.\n\
             - **ubuntu-26.04-desktop-amd64.iso.part** is a download that has not finished. The next scan checks it once it has.\n\
             - **driver-backup.bin** stands out: it is in your Downloads and you cannot read it yourself. See whose it is:\n\
             ```\nls -l ~/Downloads/installers/driver-backup.bin\n```\n\
             - **holiday-2025.tar.gz** and **old-laptop.img** look like your own archive and disk image. Unpacked, the files in them are scanned as usual."
            .into(),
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
                message: "Claude Code is not signed in.".into(),
                fix: Some("Sign in to Claude Code; Foil asks again when you come back.".into()),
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
            let threats = super::strata::open_threats(&m).len();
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

/// What runs from a file in the demo (`protect::from_file`).
pub fn from_file(m: &Model, path: &str) -> Option<crate::protect::FromFile> {
    let found: Vec<_> = m
        .processes
        .programs
        .iter()
        .filter(|p| p.held.is_none() && p.path() == Some(path))
        .collect();
    let mut services: Vec<String> = found
        .iter()
        .filter_map(|p| Some(p.service.as_ref()?.name.clone()))
        .collect();
    services.dedup();
    (!found.is_empty()).then(|| crate::protect::FromFile {
        copies: found.len(),
        services,
        others: found
            .iter()
            .flat_map(|p| p.children.iter().map(|c| c.name.clone()))
            .collect(),
        desktop: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_demo_program_goes_with_its_file_when_asked() {
        let mut m = model("");
        m.processes.programs[0].exe = Some("/home/demo/bin/tool".into());
        let path = "/home/demo/bin/tool".to_string();
        assert_eq!(from_file(&m, &path).unwrap().copies, 1);
        let id = apply(&mut m, &Action::Quarantine { path: path.clone() })
            .unwrap()
            .unwrap();
        assert!(from_file(&m, &path).is_none());
        assert!(m.processes.programs.iter().any(|p| p.held.is_some()));
        let said = apply(&mut m, &Action::StopHeld { id: id.clone() }).unwrap();
        assert_eq!(said.as_deref(), Some("Stopped tool."));
        assert!(m.processes.programs.iter().all(|p| p.held.is_none()));
        assert_eq!(apply(&mut m, &Action::StopHeld { id }), Ok(None));
    }

    #[test]
    fn a_quarantined_demo_file_can_be_put_back_and_one_that_is_in_the_way_cannot() {
        let mut t = model("threat");
        let path = super::super::strata::open_threats(&t)[0].path.clone();
        let id = apply(&mut t, &Action::Quarantine { path: path.clone() })
            .unwrap()
            .unwrap();
        assert_eq!(t.quarantine[0].id, id);
        assert_eq!(t.quarantine[0].name(), "invoice.pdf.exe");
        assert!(super::super::strata::open_threats(&t).is_empty());
        assert_eq!(
            apply(&mut t, &Action::Restore { id: id.clone() }),
            Ok(Some(path))
        );
        assert_eq!(super::super::strata::open_threats(&t).len(), 1);
        let blocked = t.quarantine.iter().find(|q| q.blocked.is_some()).unwrap();
        let err = apply(
            &mut t.clone(),
            &Action::Restore {
                id: blocked.id.clone(),
            },
        )
        .unwrap_err();
        assert!(err.starts_with("There is already a file"), "{err}");
        apply(&mut t, &Action::DeleteAllQuarantined).unwrap();
        assert!(t.quarantine.is_empty());
        assert!(model("first").quarantine.is_empty());
    }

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
        let path = super::super::strata::open_threats(&t)[0].path.clone();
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
            "Action needed: no virus scanner is installed"
        );
        assert!(kinds(&m).contains(&Kind::ScannerMissing));
        assert!(kinds(&model("signatures-old")).contains(&Kind::OldSignatures));
        assert!(kinds(&model("firewall-off")).contains(&Kind::FirewallOff));
        assert!(kinds(&model("firewall-missing")).contains(&Kind::FirewallMissing));
        assert!(kinds(&model("firewall-other")).contains(&Kind::FirewallOther));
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
