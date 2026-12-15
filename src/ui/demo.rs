//! `FOIL_DEMO`: the mock-up's fixed model, and actions played out on it so
//! every interaction can be tried without touching the machine.
//!
//! `FOIL_DEMO=1` is the mock-up; `threat` adds a threat in
//! ~/Downloads/installers; `scan` shows a scan at 34 %; `gaps` has hours
//! when Foil was not running. `FOIL_DEMO_CLAUDE=fail` makes Claude's
//! answer fail (not signed in) instead of streaming a canned answer.

use super::App;
use crate::model::{
    self, Action, ClaudeState, Folder, Model, ScanEvent, ScanState, Subject, Threat, Timeline,
    Verdict,
};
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
                });
            }
            if let Some(last) = m.timeline.scans.last_mut() {
                last.threats = 1;
            }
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
        "scan" => {
            m.scan = ScanState::Running {
                fraction: Some(0.34),
                current: "~/Documents".into(),
            };
        }
        _ => {}
    }
    m.verdict = verdict(&m);
    m
}

/// What the live window shows before the first model arrives.
pub fn empty() -> Model {
    Model {
        verdict: Verdict {
            level: Level::Ok,
            text: "Looking at this computer…".into(),
        },
        home: None,
        places: Vec::new(),
        connections: 0,
        open_ports: Vec::new(),
        local_listeners: 0,
        folders: Vec::new(),
        scan: ScanState::Never,
        scanner: None,
        signature_age_secs: None,
        timeline: Timeline {
            bucket_secs: 360,
            connections: vec![None; 240],
            scans: Vec::new(),
            signature_updates: Vec::new(),
        },
        claude_inline: false,
        folders_customised: false,
        claude: Default::default(),
        answers: Vec::new(),
    }
}

/// The mock-up's verdict rules.
fn verdict(m: &Model) -> Verdict {
    // Worded like the live verdict (`status::evaluate_with`).
    let threats = super::disc::open_threats(m);
    let ports: Vec<_> = m.open_ports.iter().filter(|p| !p.expected).collect();
    let mut parts = Vec::new();
    match threats.as_slice() {
        [] => {}
        [t] => parts.push(format!(
            "{} was flagged as a threat",
            super::attention::file_name(&t.path)
        )),
        many => parts.push(format!("{} threats found", many.len())),
    }
    match ports.as_slice() {
        [] => {}
        [p] => parts.push(format!(
            "{} on port {} is open to your network",
            p.program, p.port
        )),
        many => parts.push(format!("{} ports are open to your network", many.len())),
    }
    let level = if !threats.is_empty() {
        Level::Bad
    } else if !ports.is_empty() {
        Level::Warn
    } else {
        Level::Ok
    };
    Verdict {
        level,
        text: match level {
            Level::Ok => "Protected: nothing needs your attention".into(),
            Level::Warn => format!("Worth a look: {}", parts.join("; ")),
            Level::Bad => format!("Action needed: {}", parts.join("; ")),
        },
    }
}

/// Play an action out on the demo model. Returns Claude's (pretend) answer.
pub fn apply(m: &mut Model, action: &Action) -> Result<Option<String>, String> {
    let mut answer = Ok(None);
    match action {
        Action::Scan(_) => {
            m.scan = ScanState::Running {
                fraction: Some(0.0),
                current: m
                    .folders
                    .first()
                    .map(|f| f.label.clone())
                    .unwrap_or_default(),
            };
        }
        Action::StopScan => {
            m.scan = ScanState::Done {
                age_secs: 0,
                took_ms: 0,
            };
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
        Action::CancelExplain => m.claude = ClaudeState::Idle,
        Action::Explain(subject) => {
            m.claude = ClaudeState::Asking {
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
        Action::ResetFolders => {
            m.folders = model::demo().folders;
            m.folders_customised = false;
        }
    }
    m.verdict = verdict(m);
    answer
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

/// A canned answer, worded like Claude's, per kind of question.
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

/// Play Claude's answer in, a few words at a time, like the real stream.
pub fn stream_answer(weak: Weak<App>, subject: Subject) {
    let fail = std::env::var("FOIL_DEMO_CLAUDE").is_ok_and(|v| v == "fail");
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
        let ClaudeState::Asking { subject: s, text } = &mut m.claude else {
            return glib::ControlFlow::Break;
        };
        if *s != subject {
            return glib::ControlFlow::Break;
        }
        // Claude thinks for a moment before the first words.
        if tick < 12 {
            return glib::ControlFlow::Continue;
        }
        if fail {
            m.claude = ClaudeState::Failed {
                subject: subject.clone(),
                message: "Claude is not signed in.".into(),
                fix: Some("Run `claude` in a terminal and sign in, then try again.".into()),
            };
        } else if at < words.len() {
            let n = 3.min(words.len() - at);
            text.push_str(&words[at..at + n].concat());
            at += n;
        } else {
            let text = text.clone();
            m.answers.retain(|(s, _)| *s != subject);
            m.answers.push((subject.clone(), text.clone()));
            m.claude = ClaudeState::Answered {
                subject: subject.clone(),
                text,
            };
        }
        let done = !matches!(m.claude, ClaudeState::Asking { .. });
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
        let total: u64 = m
            .folders
            .iter()
            .map(|f| (f.files as f64).sqrt() as u64)
            .sum();
        let mut at = 0u64;
        let mut current = String::new();
        for folder in &m.folders {
            at += (folder.files as f64).sqrt() as u64;
            current = folder.label.clone();
            if at as f32 / total.max(1) as f32 >= f {
                break;
            }
        }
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
        } else {
            m.scan = ScanState::Running {
                fraction: Some(f),
                current,
            };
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
        assert_eq!(
            model("1").verdict.text,
            "Worth a look: 5 ports are open to your network"
        );
        let mut t = model("threat");
        assert_eq!(t.verdict.level, Level::Bad);
        assert_eq!(
            t.verdict.text,
            "Action needed: invoice.pdf.exe was flagged as a threat; 5 ports are open to your network"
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
}
