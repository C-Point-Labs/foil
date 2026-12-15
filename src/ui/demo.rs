//! `FOIL_DEMO`: the mock-up's fixed model, and actions played out on it so
//! every interaction can be tried without touching the machine.
//!
//! `FOIL_DEMO=1` is the mock-up; `threat` adds a threat in
//! ~/Downloads/installers; `scan` shows a scan at 34 %; `gaps` has hours
//! when Foil was not running.

use super::App;
use crate::model::{self, Action, Model, ScanEvent, ScanState, Threat, Timeline, Verdict};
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
    }
}

/// The mock-up's verdict rules.
fn verdict(m: &Model) -> Verdict {
    let threats = super::disc::open_threats(m);
    let ports = m.open_ports.iter().filter(|p| !p.expected).count();
    if let Some(t) = threats.first() {
        let folder = m
            .folders
            .iter()
            .find(|f| t.path.starts_with(&f.path))
            .map(|f| f.label.clone())
            .unwrap_or_else(|| t.path.clone());
        Verdict {
            level: Level::Bad,
            text: format!("Action needed: a threat was found in {folder}"),
        }
    } else if ports > 0 {
        Verdict {
            level: Level::Warn,
            text: format!(
                "Worth a look: {ports} {} open to your own network",
                if ports == 1 { "port is" } else { "ports are" }
            ),
        }
    } else {
        Verdict {
            level: Level::Ok,
            text: "Protected: nothing is open that you did not approve, and your files are clean"
                .into(),
        }
    }
}

/// Play an action out on the demo model. Returns Claude's (pretend) answer.
pub fn apply(m: &mut Model, action: &Action) -> Option<String> {
    let mut answer = None;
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
        Action::Explain(_) => {
            answer = Some(
                "This is the demo. With a Claude API key set, the answer appears here; \
                 otherwise the question opens in omarchy agent. Only names and numbers \
                 leave the machine."
                    .into(),
            );
        }
    }
    m.verdict = verdict(m);
    answer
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
            "Worth a look: 5 ports are open to your own network"
        );
        let mut t = model("threat");
        assert_eq!(t.verdict.level, Level::Bad);
        assert_eq!(
            t.verdict.text,
            "Action needed: a threat was found in ~/Downloads"
        );
        let path = super::super::disc::open_threats(&t)[0].path.clone();
        apply(&mut t, &Action::Quarantine { path });
        assert_eq!(t.verdict.level, Level::Warn);
        for p in t.open_ports.clone() {
            apply(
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
