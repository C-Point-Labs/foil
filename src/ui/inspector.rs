//! The inspector column: an overview of what needs attention, or, with
//! something selected, what it is, one sentence, facts and actions.

use super::answer;
use super::attention::{self, Item, PORT_CHOICES, Triage};
use super::disc::has_threat;
use super::text::{ago, clock, long, plural, short, thousands, took, total_files};
use super::{App, Target};
use crate::model::{Action, Folder, Model, ScanState, Subject};
use gtk::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Muted,
    Warn,
    Bad,
}

impl Tone {
    fn class(self) -> &'static str {
        match self {
            Tone::Plain => "foil-strong",
            Tone::Muted => "foil-muted",
            Tone::Warn => "warn",
            Tone::Bad => "bad",
        }
    }
}

/// What an action row does.
#[derive(Debug, Clone, PartialEq)]
pub enum Cmd {
    /// Hand an action to the data layer.
    Do(Action),
    /// Mark every key of one program as expected, or flag them again.
    Expect(Vec<String>, bool),
    /// In a review: leave this one and go to the next.
    Skip,
    /// In a review: take the last decision back.
    Undo,
    /// Leave the review, back to the overview.
    Back,
    /// Start a review of everything that needs attention.
    Review,
    /// Open or close the overview's "Expected (n)" list.
    ToggleExpected,
    /// Choose a folder to add, with the desktop's folder chooser.
    PickFolder,
    /// Add this folder to the scan list (also: undo a removal).
    AddFolder(String),
    /// Take this folder out of the scan list, with an Undo.
    RemoveFolder(String),
    /// Show the folder in the file manager.
    Open(String),
    /// Open or close the overview's "Folders (n)" list.
    ToggleFolders,
}

/// Claude's answer about what the page shows.
#[derive(Debug, Clone, PartialEq)]
pub enum Claude {
    /// Still writing; empty before the first words.
    Writing(String),
    Answered(String),
    Failed {
        message: String,
        fix: Option<String>,
    },
    /// No Claude in Foil: the question went to a terminal.
    Handed,
}

/// One line about what just happened ("Stopped scanning ~/Music"), with
/// an Undo when it can be taken back.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub text: String,
    pub tone: Tone,
    pub undo: Option<Cmd>,
}

/// What the page shows besides its own content.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Extra {
    pub claude: Option<Claude>,
    pub notice: Option<Notice>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Act {
    pub label: String,
    pub key: &'static str,
    pub tone: Tone,
    pub cmd: Cmd,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Detail {
    /// In a review: "1 of 4".
    pub step: Option<String>,
    pub kind: String,
    pub tone: Tone,
    pub title: String,
    pub text: String,
    /// What the choices do, in one line.
    pub note: Option<String>,
    pub facts: Vec<(String, String)>,
    pub actions: Vec<Act>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub glyph: &'static str,
    pub tone: Tone,
    pub label: String,
    pub sub: String,
    pub target: Target,
    /// A button on the row itself ("Flag again").
    pub button: Option<(String, Cmd)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Overview {
    pub title: String,
    pub text: String,
    pub rows: Vec<Row>,
    /// Ports marked as expected, under a collapsed "Expected (n)".
    pub expected: Vec<Row>,
    pub expanded: bool,
    /// The scanned folders, under a collapsed "Folders (n)".
    pub folders: Vec<Row>,
    pub folders_open: bool,
    /// The folder list differs from Foil's defaults.
    pub customised: bool,
}

/// The question to Claude a page offers, if any.
pub fn subject_of(d: &Detail) -> Option<Subject> {
    d.actions.iter().find_map(|a| match &a.cmd {
        Cmd::Do(Action::Explain(s)) => Some(s.clone()),
        _ => None,
    })
}

/// A folder or subfolder by path, with the top-level folder it belongs to.
pub fn find_folder<'a>(m: &'a Model, path: &str) -> Option<(&'a Folder, Option<&'a Folder>)> {
    for f in &m.folders {
        if f.path == path {
            return Some((f, None));
        }
        if let Some(c) = f.children.iter().find(|c| c.path == path) {
            return Some((c, Some(f)));
        }
    }
    None
}

fn folder_title(f: &Folder, parent: Option<&Folder>) -> String {
    match parent {
        Some(p) => format!("{}/{}", p.label, f.label),
        None => f.label.clone(),
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn explain(subject: Subject) -> Act {
    Act {
        label: "Explain with Claude".into(),
        key: "a",
        tone: Tone::Plain,
        cmd: Cmd::Do(Action::Explain(subject)),
    }
}

fn skip() -> Act {
    Act {
        label: "Skip".into(),
        key: "→",
        tone: Tone::Plain,
        cmd: Cmd::Skip,
    }
}

pub fn overview(m: &Model, expanded: bool, folders_open: bool) -> Overview {
    let rows: Vec<Row> = attention::items(m)
        .into_iter()
        .map(|i| match &i {
            Item::Threat { top, .. } => Row {
                glyph: "■",
                tone: Tone::Bad,
                label: i.name(),
                sub: format!("threat in {top}"),
                target: i.target(),
                button: None,
            },
            Item::Port(g) => Row {
                glyph: "▲",
                tone: Tone::Warn,
                label: g.label(),
                sub: if g.unknown() {
                    "open to your network · program not visible".into()
                } else {
                    "open to your network".into()
                },
                target: g.target(),
                button: None,
            },
        })
        .collect();
    let expected = attention::port_groups(m)
        .into_iter()
        .filter(|g| g.expected)
        .map(|g| Row {
            glyph: "·",
            tone: Tone::Muted,
            label: g.label(),
            sub: "marked as expected".into(),
            target: g.target(),
            button: Some(("Flag again".into(), Cmd::Expect(g.keys.clone(), false))),
        })
        .collect();
    let scanner = match (&m.scanner, m.signature_age_secs) {
        (Some(_), Some(age)) => format!(
            "The scanner is running and its signatures are {} old.",
            long(age)
        ),
        (Some(_), None) => "The scanner is running.".into(),
        (None, _) => "No virus scanner is installed.".into(),
    };
    let (title, text) = if rows.is_empty() {
        (
            "Nothing needs you".to_string(),
            if super::text::counting(m) {
                "Nothing is open that you did not approve. Files are still being counted.".into()
            } else if matches!(m.scan, ScanState::Never) {
                "Nothing is open that you did not approve. Scan now (Space) to check your files."
                    .into()
            } else {
                format!(
                    "Nothing is open that you did not approve and no threats in {} files. Scan now (Space) to check your files again.",
                    thousands(total_files(m))
                )
            },
        )
    } else {
        (
            "Needs your attention".to_string(),
            format!("Everything else checks out. {scanner}"),
        )
    };
    let folders = m
        .folders
        .iter()
        .filter(|f| !f.removed)
        .map(|f| Row {
            glyph: if has_threat(f) { "■" } else { "·" },
            tone: if has_threat(f) {
                Tone::Bad
            } else {
                Tone::Muted
            },
            label: f.label.clone(),
            sub: {
                let n = if f.counted {
                    format!("{} files", thousands(f.files))
                } else {
                    "counting…".into()
                };
                if f.default {
                    n
                } else {
                    format!("added by you · {n}")
                }
            },
            target: Target::Folder(f.path.clone()),
            button: None,
        })
        .collect();
    Overview {
        title,
        text,
        rows,
        expected,
        expanded,
        folders,
        folders_open,
        customised: m.folders_customised,
    }
}

/// The review page: the current item, or what was done at the end.
pub fn triage(m: &Model, t: &Triage) -> Detail {
    let n = t.items.len();
    let step = Some(format!("{} of {n}", t.at + 1));
    match t.current() {
        Some(
            i @ Item::Threat {
                path,
                signature,
                top,
                ..
            },
        ) => Detail {
            step,
            kind: "Threat found".into(),
            tone: Tone::Bad,
            title: i.name(),
            text: format!(
                "This file in {top} matches a known virus signature ({signature}). Opening it could harm this machine."
            ),
            note: Some("Quarantine moves it where it cannot run. Nothing is deleted.".into()),
            facts: vec![("Where".into(), path.clone())],
            actions: vec![
                Act {
                    label: "Move to quarantine".into(),
                    key: "Enter",
                    tone: Tone::Bad,
                    cmd: Cmd::Do(Action::Quarantine { path: path.clone() }),
                },
                explain(Subject::Threat { path: path.clone() }),
                skip(),
            ],
        },
        Some(Item::Port(g)) => Detail {
            step,
            kind: "Open to your network".into(),
            tone: Tone::Warn,
            title: g.label(),
            text: g.meaning(),
            note: Some(PORT_CHOICES.into()),
            facts: vec![("Open for".into(), short(g.open_for_secs))],
            actions: vec![
                Act {
                    label: "This is expected".into(),
                    key: "e",
                    tone: Tone::Plain,
                    cmd: Cmd::Expect(g.keys.clone(), true),
                },
                explain(Subject::Port {
                    key: g.keys[0].clone(),
                }),
                skip(),
            ],
        },
        None => {
            let left = attention::items(m).len();
            let mut actions = Vec::new();
            if t.can_undo() {
                actions.push(Act {
                    label: "Undo the last one".into(),
                    key: "u",
                    tone: Tone::Plain,
                    cmd: Cmd::Undo,
                });
            }
            actions.push(Act {
                label: "Back to the overview".into(),
                key: "Esc",
                tone: Tone::Plain,
                cmd: Cmd::Back,
            });
            Detail {
                step: None,
                kind: "Review".into(),
                tone: Tone::Muted,
                title: "Done".into(),
                text: format!("{}.", t.summary()),
                note: Some(match left {
                    0 => "Nothing needs you now.".into(),
                    n => format!(
                        "{} still {} your attention.",
                        plural(n, "thing", "things"),
                        if n == 1 { "needs" } else { "need" }
                    ),
                }),
                facts: Vec::new(),
                actions,
            }
        }
    }
}

/// One line for a tooltip.
pub fn describe(m: &Model, t: &Target) -> String {
    match detail(m, t) {
        Some(d) => format!("{}: {}. Click to see it.", d.kind, d.title),
        None => String::new(),
    }
}

pub fn detail(m: &Model, t: &Target) -> Option<Detail> {
    let last_scan = match &m.scan {
        ScanState::Done { age_secs, .. } => ago(*age_secs),
        ScanState::Running { .. } => "running now".into(),
        ScanState::Never => "never".into(),
    };
    Some(match t {
        Target::Place(label) => {
            let p = m.places.iter().find(|p| p.label == *label)?;
            let who = if p.programs.is_empty() {
                "A program".to_string()
            } else {
                p.programs.join(", ")
            };
            let verb = if p.programs.len() > 1 { "are" } else { "is" };
            let mut facts = Vec::new();
            if let Some((first, rest)) = p.addresses.split_first() {
                let more = if rest.is_empty() {
                    String::new()
                } else {
                    format!(" +{}", rest.len())
                };
                facts.push(("Address".into(), format!("{first}{more}")));
            }
            facts.push(("Connections".into(), p.connections.to_string()));
            if p.at.is_none() {
                facts.push(("On the map".into(), "unknown location".into()));
            }
            Detail {
                step: None,
                note: None,
                kind: "Remote address".into(),
                tone: Tone::Muted,
                title: p.label.clone(),
                text: format!("{who} on this machine {verb} talking to a server here."),
                facts,
                actions: vec![explain(Subject::Place {
                    label: p.label.clone(),
                })],
            }
        }
        Target::Port(key) => {
            let g = attention::group_of(m, key)?;
            let flag = !g.expected;
            let protos = g.protos.join(" + ");
            Detail {
                step: None,
                kind: if flag {
                    "Open to your network".into()
                } else {
                    "Open · marked as expected".into()
                },
                tone: if flag { Tone::Warn } else { Tone::Muted },
                title: g.label(),
                text: g.meaning(),
                note: Some(if flag {
                    PORT_CHOICES.into()
                } else {
                    "Flag again: Foil counts it in the verdict again.".into()
                }),
                facts: vec![
                    ("Port".into(), format!("{} · {protos}", g.port)),
                    ("Reachable from".into(), "your network".into()),
                    ("Open for".into(), short(g.open_for_secs)),
                ],
                actions: vec![
                    Act {
                        label: if flag {
                            "This is expected".into()
                        } else {
                            "Flag again".into()
                        },
                        key: "e",
                        tone: Tone::Plain,
                        cmd: Cmd::Expect(g.keys.clone(), flag),
                    },
                    explain(Subject::Port {
                        key: g.keys[0].clone(),
                    }),
                ],
            }
        }
        Target::Folder(path) => {
            let (f, parent) = find_folder(m, path)?;
            let threats: Vec<_> = f
                .threats
                .iter()
                .chain(f.children.iter().flat_map(|c| c.threats.iter()))
                .filter(|t| !t.quarantined)
                .collect();
            let bad = has_threat(f);
            let mut facts = vec![
                ("Files".into(), thousands(f.files)),
                ("Last scan".into(), last_scan),
            ];
            let (text, actions) = match threats.first() {
                Some(t) => {
                    facts.push(("Signature".into(), t.signature.clone()));
                    if threats.len() > 1 {
                        facts.push(("Threats".into(), threats.len().to_string()));
                    }
                    (
                        format!("{} matches a known virus signature.", file_name(&t.path)),
                        vec![
                            Act {
                                label: "Move to quarantine".into(),
                                key: "Enter",
                                tone: Tone::Bad,
                                cmd: Cmd::Do(Action::Quarantine {
                                    path: t.path.clone(),
                                }),
                            },
                            explain(Subject::Threat {
                                path: t.path.clone(),
                            }),
                        ],
                    )
                }
                None if !f.counted => (
                    "Foil has not looked in here yet. Scan it to count and check its files.".into(),
                    Vec::new(),
                ),
                None => ("Nothing found here in the last scan.".into(), Vec::new()),
            };
            let mut actions = actions;
            let mut note = None;
            if f.removed {
                note = Some("Foil no longer scans this folder. It stays here until the next scan because of what the last one found.".into());
                actions.push(Act {
                    label: "Scan this folder again".into(),
                    key: "",
                    tone: Tone::Plain,
                    cmd: Cmd::AddFolder(f.path.clone()),
                });
            } else {
                actions.push(Act {
                    label: "Scan only this folder".into(),
                    key: if threats.is_empty() { "Enter" } else { "" },
                    tone: Tone::Plain,
                    cmd: Cmd::Do(Action::Scan(vec![f.path.clone()])),
                });
            }
            if f.label != "other" {
                actions.push(Act {
                    label: "Open in file manager".into(),
                    key: "o",
                    tone: Tone::Plain,
                    cmd: Cmd::Open(f.path.clone()),
                });
            }
            if parent.is_none() && !f.removed {
                note = Some("Stop scanning: Foil will no longer check it.".into());
                actions.push(Act {
                    label: "Stop scanning this folder".into(),
                    key: "",
                    tone: Tone::Plain,
                    cmd: Cmd::RemoveFolder(f.path.clone()),
                });
            }
            if parent.is_none() {
                facts.insert(0, ("Path".into(), f.path.clone()));
                facts.push((
                    "In the list".into(),
                    if f.removed {
                        "removed".into()
                    } else if f.default {
                        "came with Foil".into()
                    } else {
                        "added by you".into()
                    },
                ));
            }
            if !f.counted {
                facts.retain(|(k, _)| k != "Files" && k != "Last scan");
                facts.push(("Files".into(), "counting…".into()));
                facts.push(("Last scan".into(), "not yet".into()));
            }
            Detail {
                step: None,
                note,
                kind: if bad {
                    "Threat found".into()
                } else if f.removed {
                    "Not scanned any more".into()
                } else {
                    "Scanned folder".into()
                },
                tone: if bad { Tone::Bad } else { Tone::Muted },
                title: folder_title(f, parent),
                text,
                facts,
                actions,
            }
        }
        Target::Scan(i) => {
            let s = m.timeline.scans.get(*i)?;
            let bad = s.threats > 0;
            let mut facts = vec![
                ("Files".into(), thousands(s.files)),
                ("Took".into(), took(s.took_ms)),
            ];
            if bad {
                facts.push(("Threats".into(), s.threats.to_string()));
            }
            Detail {
                step: None,
                note: None,
                kind: if bad {
                    "Scan · threat found".into()
                } else {
                    "Scan".into()
                },
                tone: if bad { Tone::Bad } else { Tone::Muted },
                title: clock(s.ago_secs),
                text: if bad {
                    format!(
                        "This scan found {} in {} files.",
                        plural(s.threats, "threat", "threats"),
                        thousands(s.files)
                    )
                } else {
                    format!(
                        "Checked {} files in {}. Nothing found.",
                        thousands(s.files),
                        took(s.took_ms)
                    )
                },
                facts,
                actions: vec![Act {
                    label: "Scan again now".into(),
                    key: "Space",
                    tone: Tone::Plain,
                    cmd: Cmd::Do(Action::Scan(Vec::new())),
                }],
            }
        }
        Target::Bucket(i) => {
            let tl = &m.timeline;
            let v = (*tl.connections.get(*i)?)?;
            let ago_secs = (tl.connections.len() - 1 - i) as u64 * tl.bucket_secs;
            let busiest = super::timeline::peak(&tl.connections) == Some(*i);
            Detail {
                step: None,
                note: None,
                kind: if busiest {
                    "Busiest moment".into()
                } else {
                    "Connections".into()
                },
                tone: Tone::Muted,
                title: clock(ago_secs),
                text: if busiest {
                    format!(
                        "{} at once, the most in the last 24 hours.",
                        plural(v as usize, "connection", "connections")
                    )
                } else {
                    format!(
                        "{} open around this time.",
                        plural(v as usize, "connection", "connections")
                    )
                },
                facts: vec![
                    ("Connections".into(), v.to_string()),
                    (
                        "Between".into(),
                        format!("{}–{}", clock(ago_secs + tl.bucket_secs), clock(ago_secs)),
                    ),
                ],
                actions: vec![explain(Subject::Overview)],
            }
        }
        Target::Signatures => {
            let n = m.timeline.signature_updates.len();
            Detail {
                step: None,
                note: None,
                kind: "Virus signatures".into(),
                tone: Tone::Muted,
                title: match m.signature_age_secs {
                    Some(a) => format!("Updated {}", ago(a)),
                    None => "Not updated".into(),
                },
                text: match &m.scanner {
                    Some(s) => format!(
                        "{s} checks files against these signatures. Foil saw {} in the last 24 hours.",
                        plural(n, "update", "updates")
                    ),
                    None => "No virus scanner is installed, so nothing uses them.".into(),
                },
                facts: vec![
                    (
                        "Scanner".into(),
                        m.scanner.clone().unwrap_or_else(|| "none".into()),
                    ),
                    ("Updates today".into(), n.to_string()),
                ],
                actions: vec![explain(Subject::Overview)],
            }
        }
    })
}

// ---------------------------------------------------------------- widgets

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    for c in classes {
        l.add_css_class(c);
    }
    l
}

fn para(text: &str, classes: &[&str]) -> gtk::Label {
    let l = label(text, classes);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_max_width_chars(1);
    l.set_hexpand(true);
    l
}

/// A key, drawn as a key: a small hairline box, apart from the words.
pub fn keycap(key: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(key));
    l.add_css_class("foil-key");
    l.set_valign(gtk::Align::Center);
    l.update_property(&[gtk::accessible::Property::Label(&format!("key {key}"))]);
    l
}

/// A small quiet button: label, and its key on the right.
pub fn button(text: &str, key: Option<&str>) -> gtk::Button {
    let b = gtk::Button::new();
    b.add_css_class("foil-b");
    b.set_focus_on_click(false);
    b.set_can_focus(false);
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let l = label(text, &[]);
    l.set_ellipsize(gtk::pango::EllipsizeMode::End);
    inner.append(&l);
    if let Some(k) = key {
        inner.append(&keycap(k));
    }
    b.set_child(Some(&inner));
    b.set_tooltip_text(Some(text));
    b
}

/// What the inspector shows.
#[derive(Debug, Clone, PartialEq)]
pub enum Page {
    Overview(Overview),
    Detail(Detail),
}

/// What the inspector last drew: page, answer and notice, and focus.
type Shown = (Page, Extra, Option<Target>);

pub struct Inspector {
    pub root: gtk::Box,
    stack: gtk::Stack,
    page: Cell<u32>,
    shown: RefCell<Option<Shown>>,
}

/// A row button: a label that fills, and something quiet on the right.
fn row_button(tall: bool) -> gtk::Button {
    let b = gtk::Button::new();
    b.add_css_class("foil-row");
    if tall {
        b.add_css_class("tall");
    }
    b.set_focus_on_click(false);
    b.set_can_focus(false);
    b.set_cursor_from_name(Some("pointer"));
    b
}

impl Inspector {
    pub fn new(_app: &Rc<App>) -> Inspector {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 16);
        root.add_css_class("foil-inspector");
        let stack = gtk::Stack::new();
        stack.set_transition_type(if super::animations() {
            gtk::StackTransitionType::Crossfade
        } else {
            gtk::StackTransitionType::None
        });
        stack.set_transition_duration(150);
        stack.set_vhomogeneous(false);
        stack.set_interpolate_size(false);
        root.append(&stack);
        Inspector {
            root,
            stack,
            page: Cell::new(0),
            shown: RefCell::new(None),
        }
    }

    pub fn show(&self, app: &App, page: Page, focus: Option<&Target>, extra: Extra) {
        let key = (page.clone(), extra.clone(), focus.cloned());
        if self.shown.borrow().as_ref() == Some(&key) {
            return;
        }
        // Focus moves and answers update in place; content changes crossfade.
        let same_content = self.shown.borrow().as_ref().is_some_and(|s| s.0 == page);
        self.shown.replace(Some(key));
        let widget = match &page {
            Page::Detail(d) => self.detail_page(app, d, &extra),
            Page::Overview(o) => self.overview_page(app, o, focus, &extra),
        };
        if let Some(n) = &extra.notice {
            widget.prepend(&self.notice(app, n));
        }
        let n = if same_content {
            self.page.get()
        } else {
            self.page.get() + 1
        };
        self.page.set(n);
        let name = format!("p{}", n % 2);
        if let Some(old) = self.stack.child_by_name(&name) {
            if same_content {
                self.stack.remove(&old);
                self.stack.add_named(&widget, Some(&name));
                self.stack
                    .set_visible_child_full(&name, gtk::StackTransitionType::None);
                return;
            }
            self.stack.remove(&old);
        }
        self.stack.add_named(&widget, Some(&name));
        self.stack.set_visible_child_name(&name);
    }

    /// "Stopped scanning ~/Music · Undo": what just happened, where the
    /// eye is.
    fn notice(&self, app: &App, n: &Notice) -> gtk::Box {
        let b = gtk::Box::new(gtk::Orientation::Vertical, 0);
        b.add_css_class("foil-rows");
        let t = para(&n.text, &["foil-notice", n.tone.class()]);
        t.set_margin_bottom(6);
        b.append(&t);
        if let Some(cmd) = &n.undo {
            b.append(&self.act_row(
                app,
                &Act {
                    label: "Undo".into(),
                    key: "u",
                    tone: Tone::Plain,
                    cmd: cmd.clone(),
                },
            ));
        }
        b
    }

    /// Claude's answer, readable: verdict with the app's marker, bullets
    /// with a hanging indent, commands in a box with Copy.
    fn answer_view(&self, text: &str) -> gtk::Box {
        let b = gtk::Box::new(gtk::Orientation::Vertical, 8);
        for block in answer::parse(text) {
            match block {
                answer::Block::Verdict(level, rest) => {
                    let (glyph, class) = level.glyph();
                    let h = gtk::Box::new(gtk::Orientation::Horizontal, 10);
                    let g = label(glyph, &["foil-mark", class]);
                    g.set_valign(gtk::Align::Start);
                    h.append(&g);
                    let l = para("", &[]);
                    let rest = if rest.is_empty() {
                        String::new()
                    } else {
                        format!(" {rest}")
                    };
                    l.set_markup(&format!("<b>{}.</b>{rest}", level.label()));
                    l.set_selectable(true);
                    l.set_can_focus(false);
                    h.append(&l);
                    b.append(&h);
                }
                answer::Block::Text(m) => {
                    let l = para("", &[]);
                    l.set_markup(&m);
                    l.set_selectable(true);
                    l.set_can_focus(false);
                    b.append(&l);
                }
                answer::Block::Bullet(m) => {
                    let h = gtk::Box::new(gtk::Orientation::Horizontal, 10);
                    let dot = label("•", &["foil-muted"]);
                    dot.set_valign(gtk::Align::Start);
                    h.append(&dot);
                    let l = para("", &[]);
                    l.set_markup(&m);
                    l.set_selectable(true);
                    l.set_can_focus(false);
                    h.append(&l);
                    b.append(&h);
                }
                answer::Block::Code(code) => {
                    let boxed = gtk::Box::new(gtk::Orientation::Vertical, 0);
                    boxed.add_css_class("foil-code");
                    let l = para(&code, &["foil-small"]);
                    l.set_selectable(true);
                    l.set_can_focus(false);
                    l.set_margin_top(6);
                    l.set_margin_bottom(6);
                    l.set_margin_start(8);
                    l.set_margin_end(8);
                    boxed.append(&l);
                    // Copy, and say so right where the click was.
                    let copy = row_button(false);
                    let cl = label("Copy", &["foil-muted"]);
                    copy.set_child(Some(&cl));
                    copy.set_tooltip_text(Some("Copy this command"));
                    copy.connect_clicked(move |b| {
                        b.clipboard().set_text(&code);
                        cl.set_label("Copied");
                    });
                    boxed.append(&copy);
                    b.append(&boxed);
                }
            }
        }
        b
    }

    /// The answer section: Claude's words (or that it is thinking, or why
    /// it could not answer), then what to do next.
    fn claude_section(&self, app: &App, c: &Claude, subject: &Subject, next: &[Act]) -> gtk::Box {
        let b = gtk::Box::new(gtk::Orientation::Vertical, 10);
        b.add_css_class("foil-answer");
        b.append(&label("Claude", &["foil-muted", "foil-small"]));
        let ask = |label: &str| Act {
            label: label.into(),
            key: "a",
            tone: Tone::Plain,
            cmd: Cmd::Do(Action::Explain(subject.clone())),
        };
        let mut rows: Vec<Act> = Vec::new();
        match c {
            Claude::Writing(t) if t.trim().is_empty() => {
                b.append(&para("Claude is thinking…", &["foil-muted"]));
            }
            Claude::Writing(t) | Claude::Answered(t) => b.append(&self.answer_view(t)),
            Claude::Failed { message, fix } => {
                b.append(&para(message, &["foil-strong"]));
                if let Some(fix) = fix {
                    let f = self.answer_view(fix);
                    f.add_css_class("foil-muted");
                    b.append(&f);
                }
            }
            Claude::Handed => {
                b.append(&para(
                    "Handed to Claude in a terminal: Foil has no Claude of its own on this machine.",
                    &["foil-muted"],
                ));
            }
        }
        match c {
            Claude::Writing(_) => rows.push(Act {
                label: "Stop".into(),
                key: "Esc",
                tone: Tone::Plain,
                cmd: Cmd::Do(Action::CancelExplain),
            }),
            Claude::Failed { .. } => rows.push(ask("Try again")),
            _ => {}
        }
        if !matches!(c, Claude::Writing(_)) {
            rows.extend(next.iter().cloned());
            if !matches!(c, Claude::Failed { .. }) {
                rows.push(ask("Ask again"));
            }
        }
        let list = gtk::Box::new(gtk::Orientation::Vertical, 0);
        list.add_css_class("foil-rows");
        for a in &rows {
            list.append(&self.act_row(app, a));
        }
        b.append(&list);
        if !matches!(c, Claude::Failed { .. } | Claude::Handed) {
            b.append(&para(
                "Only the facts above were sent, never file contents.",
                &["foil-muted", "foil-small"],
            ));
        }
        b
    }

    /// A collapsed list in the overview: "Expected (3)", "Folders (6)".
    fn fold(&self, app: &App, title: &str, open: bool, tip: &str, toggle: Cmd) -> gtk::Button {
        let head = row_button(false);
        let h = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let l = label(title, &["foil-muted"]);
        l.set_hexpand(true);
        h.append(&l);
        h.append(&label(
            if open { "hide" } else { "show" },
            &["foil-muted", "foil-small"],
        ));
        head.set_child(Some(&h));
        head.set_tooltip_text(Some(tip));
        let weak = app.self_weak();
        head.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(toggle.clone());
            }
        });
        head
    }

    /// One thing in a list: opens it on click. A row with its own button
    /// ("Flag again") keeps that button beside the row, not inside it, so
    /// each click does one thing.
    fn item_row(&self, app: &App, r: &Row, focus: Option<&Target>) -> gtk::Widget {
        let b = row_button(true);
        b.set_hexpand(true);
        if focus == Some(&r.target) {
            b.add_css_class("focused");
        }
        let h = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        let g = label(r.glyph, &["foil-mark", r.tone.class()]);
        g.set_valign(gtk::Align::Start);
        h.append(&g);
        let v = gtk::Box::new(gtk::Orientation::Vertical, 0);
        v.set_hexpand(true);
        let l1 = label(&r.label, &["foil-strong"]);
        l1.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        let l2 = label(&r.sub, &["foil-muted", "foil-small"]);
        l2.set_ellipsize(gtk::pango::EllipsizeMode::End);
        v.append(&l1);
        v.append(&l2);
        h.append(&v);
        if r.button.is_none() {
            h.append(&label("→", &["foil-muted"]));
        }
        b.set_child(Some(&h));
        b.set_tooltip_text(Some(&format!("{}: click to see it", r.label)));
        let weak = app.self_weak();
        let t = r.target.clone();
        b.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.pick(t.clone());
            }
        });
        let Some((text, cmd)) = &r.button else {
            return b.upcast();
        };
        let pair = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        pair.add_css_class("foil-pair");
        pair.append(&b);
        let fb = button(text, None);
        fb.add_css_class("quiet");
        fb.set_valign(gtk::Align::Center);
        fb.set_cursor_from_name(Some("pointer"));
        fb.set_tooltip_text(Some("Foil counts it in the verdict again"));
        let weak = app.self_weak();
        let cmd = cmd.clone();
        fb.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(cmd.clone());
            }
        });
        pair.append(&fb);
        pair.upcast()
    }

    fn overview_page(
        &self,
        app: &App,
        o: &Overview,
        focus: Option<&Target>,
        extra: &Extra,
    ) -> gtk::Box {
        let page = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let title = para(&o.title, &["foil-h2"]);
        title.set_accessible_role(gtk::AccessibleRole::Heading);
        page.append(&title);
        page.append(&para(&o.text, &["foil-muted"]));
        // Asked about everything: the answer right under the summary.
        if let Some(c) = &extra.claude {
            page.append(&self.claude_section(app, c, &Subject::Overview, &[]));
        }
        if !o.rows.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            if o.rows.len() > 1 {
                rows.append(&self.act_row(
                    app,
                    &Act {
                        label: format!("Review them one by one ({})", o.rows.len()),
                        key: "r",
                        tone: Tone::Plain,
                        cmd: Cmd::Review,
                    },
                ));
            }
            for r in &o.rows {
                rows.append(&self.item_row(app, r, focus));
            }
            page.append(&rows);
        }
        if !o.expected.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            rows.append(&self.fold(
                app,
                &format!("Expected ({})", o.expected.len()),
                o.expanded,
                "Ports you marked as expected. Foil does not count them in the verdict.",
                Cmd::ToggleExpected,
            ));
            if o.expanded {
                for r in &o.expected {
                    rows.append(&self.item_row(app, r, focus));
                }
            }
            page.append(&rows);
        }
        let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
        rows.add_css_class("foil-rows");
        rows.append(&self.fold(
            app,
            &format!("Folders ({})", o.folders.len()),
            o.folders_open,
            "The folders Scan now checks.",
            Cmd::ToggleFolders,
        ));
        if o.folders_open {
            for r in &o.folders {
                rows.append(&self.item_row(app, r, focus));
            }
            rows.append(&self.act_row(
                app,
                &Act {
                    label: "Add a folder…".into(),
                    key: "f",
                    tone: Tone::Plain,
                    cmd: Cmd::PickFolder,
                },
            ));
            if o.customised {
                rows.append(&self.act_row(
                    app,
                    &Act {
                        label: "Reset to Foil's defaults".into(),
                        key: "",
                        tone: Tone::Plain,
                        cmd: Cmd::Do(Action::ResetFolders),
                    },
                ));
            }
        }
        page.append(&rows);
        page.append(&para(
            "Click a place on the globe, a slice of the disc or a moment on the timeline. Press ? for keys.",
            &["foil-muted", "foil-small"],
        ));
        page
    }

    fn act_row(&self, app: &App, a: &Act) -> gtk::Button {
        let b = row_button(false);
        let h = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let l = label(&a.label, &[a.tone.class()]);
        if matches!(a.tone, Tone::Bad | Tone::Warn) {
            l.add_css_class("foil-mark");
        }
        l.set_hexpand(true);
        l.set_ellipsize(gtk::pango::EllipsizeMode::End);
        h.append(&l);
        if !a.key.is_empty() {
            h.append(&keycap(a.key));
        }
        b.set_child(Some(&h));
        b.set_tooltip_text(Some(&if a.key.is_empty() {
            a.label.clone()
        } else {
            format!("{} (key {})", a.label, a.key)
        }));
        let weak = app.self_weak();
        let cmd = a.cmd.clone();
        b.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(cmd.clone());
            }
        });
        b
    }

    fn detail_page(&self, app: &App, d: &Detail, extra: &Extra) -> gtk::Box {
        let page = gtk::Box::new(gtk::Orientation::Vertical, 14);
        let top = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let back = button(
            if d.step.is_some() {
                "← stop review"
            } else {
                "← overview"
            },
            Some("Esc"),
        );
        back.add_css_class("quiet");
        back.set_halign(gtk::Align::Start);
        back.set_cursor_from_name(Some("pointer"));
        let weak = app.self_weak();
        back.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(Cmd::Back);
            }
        });
        top.append(&back);
        if let Some(step) = &d.step {
            let l = label(step, &["foil-muted", "foil-tnum"]);
            l.set_hexpand(true);
            l.set_xalign(1.0);
            top.append(&l);
        }
        page.append(&top);

        let head = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let kind = label(&d.kind, &["foil-small"]);
        kind.add_css_class(match d.tone {
            Tone::Warn | Tone::Bad => "foil-mark",
            _ => "foil-muted",
        });
        kind.add_css_class(d.tone.class());
        head.append(&kind);
        let title = para(&d.title, &["foil-title"]);
        title.set_accessible_role(gtk::AccessibleRole::Heading);
        head.append(&title);
        page.append(&head);
        page.append(&para(&d.text, &["foil-strong"]));
        if let Some(n) = &d.note {
            page.append(&para(n, &["foil-muted"]));
        }

        if !d.facts.is_empty() {
            let facts = gtk::Box::new(gtk::Orientation::Vertical, 4);
            for (k, v) in &d.facts {
                let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
                row.set_homogeneous(true);
                row.append(&para(k, &["foil-muted", "foil-small"]));
                let v = para(v, &["foil-small", "foil-tnum"]);
                v.set_xalign(1.0);
                v.set_justify(gtk::Justification::Right);
                row.append(&v);
                facts.append(&row);
            }
            page.append(&facts);
        }

        // With an answer, the answer comes first and the choices follow it.
        let subject = subject_of(d);
        if let (Some(c), Some(subject)) = (&extra.claude, &subject) {
            let next: Vec<Act> = d
                .actions
                .iter()
                .filter(|a| !matches!(a.cmd, Cmd::Do(Action::Explain(_))))
                .cloned()
                .collect();
            page.append(&self.claude_section(app, c, subject, &next));
            return page;
        }
        let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
        rows.add_css_class("foil-rows");
        for a in &d.actions {
            rows.append(&self.act_row(app, a));
        }
        page.append(&rows);
        page
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo;

    #[test]
    fn overview_lists_the_five_ports() {
        let o = overview(&demo(), false, false);
        assert_eq!(o.title, "Needs your attention");
        assert_eq!(o.rows.len(), 5);
        assert_eq!(o.rows[0].label, "22 · sshd");
        assert_eq!(
            o.text,
            "Everything else checks out. The scanner is running and its signatures are 77 minutes old."
        );
    }

    #[test]
    fn every_target_has_a_detail() {
        let m = super::super::demo::model("threat");
        let app_targets = {
            let mut v: Vec<Target> = m
                .places
                .iter()
                .map(|p| Target::Place(p.label.clone()))
                .collect();
            for f in &m.folders {
                v.push(Target::Folder(f.path.clone()));
                v.extend(f.children.iter().map(|c| Target::Folder(c.path.clone())));
            }
            v.extend(m.open_ports.iter().map(|p| Target::Port(p.key.clone())));
            v.extend((0..m.timeline.scans.len()).map(Target::Scan));
            v.push(Target::Bucket(212));
            v.push(Target::Signatures);
            v
        };
        for t in app_targets {
            assert!(detail(&m, &t).is_some(), "{t:?}");
        }
        let o = overview(&m, false, false);
        assert_eq!(o.rows[0].label, "invoice.pdf.exe");
        assert_eq!(o.rows[0].sub, "threat in ~/Downloads");
        let d = detail(&m, &o.rows[0].target).unwrap();
        assert_eq!(d.kind, "Threat found");
        assert_eq!(d.title, "~/Downloads/installers");
        assert_eq!(d.actions[0].key, "Enter");
    }

    #[test]
    fn port_detail_toggles_expected() {
        let m = demo();
        let d = detail(&m, &Target::Port("tcp/22/sshd".into())).unwrap();
        assert_eq!(d.title, "22 · sshd");
        assert_eq!(
            d.actions[0].cmd,
            Cmd::Expect(vec!["tcp/22/sshd".into()], true)
        );
        assert_eq!(d.note.as_deref(), Some(PORT_CHOICES));
    }
}
