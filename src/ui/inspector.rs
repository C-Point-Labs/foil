//! The inspector column: an overview of what needs attention, or, with
//! something selected, what it is, one sentence, facts and actions.

use super::disc::{has_threat, open_threats};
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

#[derive(Debug, Clone, PartialEq)]
pub struct Act {
    pub label: String,
    pub key: &'static str,
    pub tone: Tone,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Detail {
    pub kind: String,
    pub tone: Tone,
    pub title: String,
    pub text: String,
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
}

#[derive(Debug, Clone, PartialEq)]
pub struct Overview {
    pub title: String,
    pub text: String,
    pub rows: Vec<Row>,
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

/// The deepest folder holding `path`.
fn folder_of(m: &Model, path: &str) -> Option<String> {
    let mut best: Option<&Folder> = None;
    for f in m
        .folders
        .iter()
        .flat_map(|f| std::iter::once(f).chain(f.children.iter()))
    {
        if path.starts_with(&format!("{}/", f.path))
            && best.is_none_or(|b| f.path.len() > b.path.len())
        {
            best = Some(f);
        }
    }
    best.map(|f| f.path.clone())
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn explain(subject: Subject) -> Act {
    Act {
        label: "Explain with Claude".into(),
        key: "a",
        tone: Tone::Plain,
        action: Action::Explain(subject),
    }
}

pub fn overview(m: &Model) -> Overview {
    let mut rows: Vec<Row> = open_threats(m)
        .into_iter()
        .map(|t| {
            let folder = folder_of(m, &t.path);
            let top = m
                .folders
                .iter()
                .find(|f| t.path.starts_with(&format!("{}/", f.path)))
                .map(|f| f.label.clone())
                .unwrap_or_default();
            Row {
                glyph: "■",
                tone: Tone::Bad,
                label: file_name(&t.path).to_string(),
                sub: format!("threat in {top}"),
                target: Target::Folder(folder.unwrap_or_default()),
            }
        })
        .collect();
    rows.extend(m.open_ports.iter().filter(|p| !p.expected).map(|p| Row {
        glyph: "▲",
        tone: Tone::Warn,
        label: format!("{} · {}", super::text::port_name(m, p), p.program),
        sub: "open to your own network".into(),
        target: Target::Port(p.key.clone()),
    }));
    let scanner = match (&m.scanner, m.signature_age_secs) {
        (Some(_), Some(age)) => format!(
            "The scanner is running and its signatures are {} old.",
            long(age)
        ),
        (Some(_), None) => "The scanner is running.".into(),
        (None, _) => "No virus scanner is installed.".into(),
    };
    if rows.is_empty() {
        Overview {
            title: "Nothing needs you".into(),
            text: if super::text::counting(m) {
                "Nothing open that you did not approve. Files are still being counted.".into()
            } else {
                format!(
                    "Nothing open that you did not approve, no threats in {} files.",
                    thousands(total_files(m))
                )
            },
            rows,
        }
    } else {
        Overview {
            title: "Needs your attention".into(),
            text: format!("Everything else checks out. {scanner}"),
            rows,
        }
    }
}

pub fn subject(m: &Model, t: &Target) -> Subject {
    match t {
        Target::Place(l) => Subject::Place { label: l.clone() },
        Target::Port(k) => Subject::Port { key: k.clone() },
        Target::Folder(p) => find_folder(m, p)
            .and_then(|(f, _)| {
                f.threats
                    .iter()
                    .chain(f.children.iter().flat_map(|c| c.threats.iter()))
                    .find(|t| !t.quarantined)
            })
            .map_or(Subject::Overview, |t| Subject::Threat {
                path: t.path.clone(),
            }),
        _ => Subject::Overview,
    }
}

/// One line for a tooltip.
pub fn describe(m: &Model, t: &Target) -> String {
    match detail(m, t) {
        Some(d) => format!("{}: {}", d.kind, d.title),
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
            let p = m.open_ports.iter().find(|p| p.key == *key)?;
            let flag = !p.expected;
            Detail {
                kind: if flag {
                    "Open to your own network".into()
                } else {
                    "Open · marked as expected".into()
                },
                tone: if flag { Tone::Warn } else { Tone::Muted },
                title: p.program.clone(),
                text: p
                    .hint
                    .clone()
                    .unwrap_or_else(|| format!("{} is listening on port {}.", p.program, p.port)),
                facts: vec![
                    ("Port".into(), format!("{} · {}", p.port, p.proto)),
                    ("Reachable from".into(), "your network".into()),
                    ("Open for".into(), short(p.open_for_secs)),
                ],
                actions: vec![
                    explain(Subject::Port { key: p.key.clone() }),
                    Act {
                        label: if flag {
                            "This is expected".into()
                        } else {
                            "Flag it again".into()
                        },
                        key: "e",
                        tone: Tone::Plain,
                        action: Action::SetExpected {
                            key: p.key.clone(),
                            expected: flag,
                        },
                    },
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
                                action: Action::Quarantine {
                                    path: t.path.clone(),
                                },
                            },
                            explain(Subject::Threat {
                                path: t.path.clone(),
                            }),
                        ],
                    )
                }
                None => (
                    "Nothing found here in the last scan.".into(),
                    vec![Act {
                        label: "Scan this folder".into(),
                        key: "Enter",
                        tone: Tone::Plain,
                        action: Action::Scan(vec![f.path.clone()]),
                    }],
                ),
            };
            Detail {
                kind: if bad {
                    "Threat found".into()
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
                    action: Action::Scan(Vec::new()),
                }],
            }
        }
        Target::Bucket(i) => {
            let tl = &m.timeline;
            let v = (*tl.connections.get(*i)?)?;
            let ago_secs = (tl.connections.len() - 1 - i) as u64 * tl.bucket_secs;
            let busiest = super::timeline::peak(&tl.connections) == Some(*i);
            Detail {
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
        inner.append(&label(k, &["foil-key"]));
    }
    b.set_child(Some(&inner));
    b.set_tooltip_text(Some(text));
    b
}

/// What the inspector last drew: detail, overview, answer and focus.
type Shown = (
    Option<Detail>,
    Option<Overview>,
    Option<String>,
    Option<Target>,
);

pub struct Inspector {
    pub root: gtk::Box,
    stack: gtk::Stack,
    page: Cell<u32>,
    shown: RefCell<Option<Shown>>,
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

    pub fn show(
        &self,
        app: &App,
        m: &Model,
        sel: Option<&Target>,
        focus: Option<&Target>,
        answer: Option<String>,
    ) {
        let d = sel.and_then(|t| detail(m, t));
        let o = if d.is_none() { Some(overview(m)) } else { None };
        let key = (d.clone(), o.clone(), answer.clone(), focus.cloned());
        if self.shown.borrow().as_ref() == Some(&key) {
            return;
        }
        // Focus moves and answers update in place; content changes crossfade.
        let same_content = self
            .shown
            .borrow()
            .as_ref()
            .is_some_and(|s| s.0 == d && s.1 == o);
        self.shown.replace(Some(key));
        let page = match (&d, &o) {
            (Some(d), _) => self.detail_page(app, d, answer),
            (None, Some(o)) => self.overview_page(app, o, focus, answer),
            _ => return,
        };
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
                self.stack.add_named(&page, Some(&name));
                self.stack
                    .set_visible_child_full(&name, gtk::StackTransitionType::None);
                return;
            }
            self.stack.remove(&old);
        }
        self.stack.add_named(&page, Some(&name));
        self.stack.set_visible_child_name(&name);
    }

    fn answer_box(&self, answer: Option<String>) -> Option<gtk::Box> {
        let text = answer?;
        let b = gtk::Box::new(gtk::Orientation::Vertical, 4);
        b.append(&label("Claude", &["foil-muted", "foil-small"]));
        let t = para(&text, &[]);
        t.set_selectable(true);
        t.set_can_focus(false);
        b.append(&t);
        Some(b)
    }

    fn overview_page(
        &self,
        app: &App,
        o: &Overview,
        focus: Option<&Target>,
        answer: Option<String>,
    ) -> gtk::Box {
        let page = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let title = para(&o.title, &["foil-h2"]);
        title.set_accessible_role(gtk::AccessibleRole::Heading);
        page.append(&title);
        page.append(&para(&o.text, &["foil-muted"]));
        if !o.rows.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            for r in &o.rows {
                let b = gtk::Button::new();
                b.add_css_class("foil-row");
                b.add_css_class("tall");
                b.set_focus_on_click(false);
                b.set_can_focus(false);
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
                h.append(&label("→", &["foil-muted"]));
                b.set_child(Some(&h));
                b.set_tooltip_text(Some(&r.label));
                let weak = app.self_weak();
                let t = r.target.clone();
                b.connect_clicked(move |_| {
                    if let Some(app) = weak.upgrade() {
                        app.pick(t.clone());
                    }
                });
                rows.append(&b);
            }
            page.append(&rows);
        }
        if let Some(a) = self.answer_box(answer) {
            page.append(&a);
        }
        page.append(&para(
            "Click a place on the globe, a slice of the disc or a moment on the timeline.",
            &["foil-muted", "foil-small"],
        ));
        page
    }

    fn detail_page(&self, app: &App, d: &Detail, answer: Option<String>) -> gtk::Box {
        let page = gtk::Box::new(gtk::Orientation::Vertical, 14);
        let back = button("← overview", Some("Esc"));
        back.add_css_class("quiet");
        back.set_halign(gtk::Align::Start);
        let weak = app.self_weak();
        back.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.select(None);
            }
        });
        page.append(&back);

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

        let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
        rows.add_css_class("foil-rows");
        for a in &d.actions {
            let b = gtk::Button::new();
            b.add_css_class("foil-row");
            b.set_focus_on_click(false);
            b.set_can_focus(false);
            let h = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            let l = label(&a.label, &[a.tone.class()]);
            if matches!(a.tone, Tone::Bad | Tone::Warn) {
                l.add_css_class("foil-mark");
            }
            l.set_hexpand(true);
            l.set_ellipsize(gtk::pango::EllipsizeMode::End);
            h.append(&l);
            h.append(&label(a.key, &["foil-muted", "foil-small"]));
            b.set_child(Some(&h));
            let weak = app.self_weak();
            let action = a.action.clone();
            b.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.act(action.clone());
                }
            });
            rows.append(&b);
        }
        page.append(&rows);
        if let Some(a) = self.answer_box(answer) {
            page.append(&a);
        }
        page
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo;

    #[test]
    fn overview_lists_the_five_ports() {
        let o = overview(&demo());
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
        let o = overview(&m);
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
        assert_eq!(d.title, "sshd");
        assert_eq!(
            d.actions[1].action,
            Action::SetExpected {
                key: "tcp/22/sshd".into(),
                expected: true
            }
        );
    }
}
