//! The window: "Atlas". A globe of where this machine talks to, a disc of
//! the scanned folders, the last 24 hours, and an inspector on the right.
//!
//! The interface only reads a `model::Model` and sends `model::Action`s.
//! `FOIL_DEMO=1` (or `threat`, `scan`, `gaps`, `uncounted`) shows the fixed mock-up model.

mod answer;
mod attention;
mod canvas;
mod demo;
mod disc;
mod fit;
mod globe;
mod glyph;
mod inspector;
mod labels;
mod prefs;
use glyph::Glyph;
mod text;
mod timeline;

use crate::model::{self, Action, AgentState, Model, Motion, ScanState, Subject};
use crate::status::Level;
use crate::theme::{self, Rgb, Tones};
use adw::prelude::*;
use attention::{Decision, Triage};
use canvas::Canvas;
use gtk::{gio, glib};
use inspector::{Asker, Cmd, Extra, Notice, Opinion, Page, Tone};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

const APP_ID: &str = "com.cpointlabs.Foil";
/// Selection crossfade, and how long a new arc takes to draw in.
const FADE_US: i64 = MOTION_MS as i64 * 1000;
/// The one duration every transition in the window uses.
pub const MOTION_MS: u32 = 120;
const ARC_US: i64 = 700_000;

/// Something drawn that can be selected. Keys are stable across refreshes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    /// A place, by label.
    Place(String),
    /// A folder or subfolder, by path.
    Folder(String),
    /// A timeline bucket, by index.
    Bucket(usize),
    /// An open port, by key.
    Port(String),
    /// A finished scan, by index in the timeline.
    Scan(usize),
    Signatures,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The inspector is a wider column on the right.
    Huge,
    /// The inspector is a column on the right.
    Wide,
    /// The inspector is a narrower column (380 px).
    Mid,
    /// The narrowest column (340 px); the drawings' labels may go under them.
    Snug,
    /// Everything stacked; the inspector slides in over the right side.
    Narrow,
    /// So narrow that the sliding inspector takes the full width.
    Tiny,
}

impl Mode {
    /// Everything in one column, the attention list part of the page.
    fn stacked(self) -> bool {
        matches!(self, Mode::Narrow | Mode::Tiny)
    }
}

/// What to do with the data layer's answer to a queued action.
type Done = Box<dyn FnOnce(&App, Result<Option<String>, String>)>;

pub struct App {
    pub model: RefCell<Model>,
    pub demo: bool,
    pub sel: RefCell<Option<Target>>,
    prev_sel: RefCell<Option<Target>>,
    fade_start: Cell<i64>,
    pub focus: RefCell<Option<Target>>,
    /// The focus ring shows after keyboard use, not after a click.
    focus_visible: Cell<bool>,
    pub hover: RefCell<Option<Target>>,
    pub tones: Cell<Tones>,
    /// Colours for programs and folders, from the theme.
    pub cats: RefCell<theme::Categories>,
    /// The program picked in the legend: its arcs and its part of the
    /// timeline stay, the rest dims.
    pub hl: RefCell<Option<String>>,
    /// When each place's arc started drawing in.
    arcs: RefCell<HashMap<String, i64>>,
    /// The scan sweep as drawn, easing towards the model's fraction.
    pub sweep: Cell<f64>,
    /// A question that went to an agent in a terminal (none answers in Foil).
    handed: RefCell<Option<Subject>>,
    /// A protective action waiting for the user's yes.
    asked: RefCell<Option<inspector::Asked>>,
    /// What just happened, with an Undo when it can be taken back.
    notice: RefCell<Option<Notice>>,
    /// The overview's "Folders (n)" list is open.
    folders_open: Cell<bool>,
    /// Folders added in this run that no scan has looked at yet.
    unscanned: RefCell<std::collections::HashSet<String>>,
    ticking: Cell<bool>,
    /// A painter's own animation (the globe turning) runs until then.
    anim_until: Cell<i64>,
    /// The globe should turn to face this place.
    pub face: RefCell<Option<String>>,
    /// The globe should turn back to its home view.
    pub globe_home: Cell<bool>,
    /// A review of what needs attention, one item at a time.
    triage: RefCell<Option<Triage>>,
    /// Actions waiting to be carried out, one at a time.
    queue: RefCell<std::collections::VecDeque<(Action, Option<Done>)>>,
    busy: Cell<bool>,
    /// The sliding inspector is open (when it is not a column).
    drawer: Cell<bool>,
    /// The overview's "Expected (n)" list is open.
    expected_open: Cell<bool>,
    /// When something was last picked, so the click that picked it does not
    /// also close the sliding inspector.
    picked_at: Cell<i64>,
    /// The last key pressed moves keyboard focus (Tab, an arrow): only then
    /// may a focus ring show. Alt alone must not bring one up.
    nav_key: Cell<bool>,
    w: RefCell<Option<Widgets>>,
    monitors: RefCell<Vec<gio::FileMonitor>>,
}

struct Widgets {
    window: adw::ApplicationWindow,
    scroll: gtk::ScrolledWindow,
    css: gtk::CssProvider,
    mark: gtk::Label,
    verdict: gtk::Label,
    review: gtk::Button,
    review_label: gtk::Label,
    scan_label: gtk::Label,
    scan_btn: gtk::Button,
    drawer: gtk::Revealer,
    drawer_box: gtk::Box,
    /// The attention list as part of the page, when everything is stacked.
    list: inspector::Inspector,
    net_summary: fit::Facts,
    legend: gtk::FlowBox,
    /// What `legend` shows now, so it is rebuilt only when that changes.
    legend_key: RefCell<String>,
    files_summary: fit::Facts,
    time_summary: fit::Facts,
    unplaced: gtk::FlowBox,
    canvases: Vec<Canvas>,
    inspector: inspector::Inspector,
    keys: gtk::Box,
    prefs: prefs::Prefs,
    /// The window's background, alone: its opacity is a setting.
    bg_css: gtk::CssProvider,
    /// The opacity `bg_css` holds now.
    opacity: Cell<u8>,
    /// Everything under the settings sheet.
    page: gtk::Box,
    gear: gtk::Button,
    main: gtk::Box,
    row: gtk::Box,
    files_panel: gtk::Box,
    time_panel: gtk::Box,
    mode: Cell<Option<Mode>>,
    top_bar: gtk::Box,
    top: gtk::Box,
    tools: gtk::Box,
}

pub fn run() -> glib::ExitCode {
    // A test window (offscreen, or the smoke run) must not hand itself to a
    // Foil the owner has open.
    let standalone = std::env::var_os("FOIL_SMOKE_MS").is_some()
        || std::env::var_os("FOIL_STANDALONE").is_some();
    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(if standalone {
            gio::ApplicationFlags::NON_UNIQUE
        } else {
            gio::ApplicationFlags::empty()
        })
        .build();
    app.connect_activate(|gapp| {
        if let Some(w) = gapp.active_window() {
            w.present();
            return;
        }
        let app = build(gapp);
        let w = app.w.borrow().as_ref().map(|w| w.window.clone());
        if let Some(window) = w {
            let keep = RefCell::new(Some(app.clone()));
            window.connect_destroy(move |_| drop(keep.take()));
            window.present();
        }
        if let Ok(ms) = std::env::var("FOIL_SMOKE_MS").map(|v| v.parse::<u64>().unwrap_or(1500)) {
            let gapp = gapp.clone();
            glib::timeout_add_local_once(Duration::from_millis(ms), move || gapp.quit());
        }
    });
    app.run_with_args::<&str>(&[])
}

/// Motion follows `gtk-enable-animations`; `FOIL_STILL=1` turns it off too
/// (for screenshots of a window on a hidden workspace, which gets no frames).
/// Slide the drawer in or out. A closed drawer must not take the pointer:
/// at the smallest size it spans the whole window, over the drawings.
fn show_drawer(d: &gtk::Revealer, open: bool) {
    d.set_reveal_child(open);
    d.set_can_target(open);
}

thread_local! {
    /// The Motion setting in force: transitions and the turning globe.
    static MOTION: Cell<Motion> = const { Cell::new(Motion::System) };
}

fn animations() -> bool {
    std::env::var_os("FOIL_STILL").is_none()
        && match MOTION.with(Cell::get) {
            Motion::On => true,
            Motion::Off => false,
            Motion::System => gtk::Settings::default().is_none_or(|s| s.is_gtk_enable_animations()),
        }
}

fn now_us() -> i64 {
    glib::monotonic_time()
}

impl App {
    /// Click or Enter on a thing: select it, or deselect it when selected.
    pub fn pick(&self, t: Target) {
        let t = attention::canonical(&self.model.borrow(), t);
        let same = self.sel.borrow().as_ref() == Some(&t);
        self.picked_at.set(now_us());
        self.focus.replace(Some(t.clone()));
        self.focus_visible.set(false);
        // Picking something else leaves a review.
        if !same && self.reviewing_other(&t) {
            self.triage.replace(None);
        }
        self.select(if same { None } else { Some(t) });
    }

    /// A review is on and `t` is not the item it shows.
    fn reviewing_other(&self, t: &Target) -> bool {
        self.triage
            .borrow()
            .as_ref()
            .is_some_and(|tr| tr.current().map(|i| i.target()).as_ref() != Some(t))
    }

    pub fn select(&self, t: Option<Target>) {
        // Looking at something else leaves a question that was not answered.
        if self.asked.borrow().as_ref().is_some_and(|p| !p.busy) {
            self.asked.replace(None);
        }
        let t = t.map(|t| attention::canonical(&self.model.borrow(), t));
        if t.is_some() {
            self.drawer.set(true);
        }
        if *self.sel.borrow() == t {
            self.render();
            return;
        }
        self.notice.replace(None);
        let old = self.sel.replace(t.clone());
        self.prev_sel.replace(old);
        self.fade_start.set(now_us());
        self.render();
        // Stacked, the sliding inspector covers part of the page: bring
        // what it is about into view, once the page has its new layout.
        if let Some(t) = t.clone()
            && self.sliding()
        {
            let weak = self.self_weak();
            glib::idle_add_local_once(move || {
                if let Some(app) = weak.upgrade() {
                    app.reveal(&t);
                }
            });
        }
        self.kick();
        if let Some(t) = t {
            if let Target::Place(l) = &t {
                self.face.replace(Some(l.clone()));
            }
            self.reveal(&t);
        }
    }

    /// Scroll the page so the drawing of `t` (a port's lane, the disc, the
    /// globe) is in view.
    fn reveal(&self, t: &Target) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        let (canvas, span) = match t {
            Target::Place(_) => (&w.canvases[0], None),
            Target::Folder(_) => (&w.canvases[1], None),
            Target::Port(_) => (&w.canvases[2], timeline::lane_span(self, t)),
            _ => (&w.canvases[2], None),
        };
        let (a, b) = span.unwrap_or((0.0, canvas.height() as f64));
        // In the scrolled content's own coordinates, like the adjustment.
        let Some(area) = w.scroll.child().and_then(|v| v.first_child()) else {
            return;
        };
        let to = |y: f64| {
            canvas
                .compute_point(&area, &gtk::graphene::Point::new(0.0, y as f32))
                .map(|p| p.y() as f64)
        };
        let (Some(a), Some(b)) = (to(a), to(b)) else {
            return;
        };
        let adj = w.scroll.vadjustment();
        let (v, page) = (adj.value(), adj.page_size());
        if a - 24.0 < v || b + 24.0 > v + page {
            // Out of view: bring it to the middle (its top, if it is taller).
            let to = if b - a > page - 48.0 {
                a - 24.0
            } else {
                (a + b) / 2.0 - page / 2.0
            };
            adj.set_value(to.clamp(0.0, (adj.upper() - page).max(0.0)));
        }
    }

    /// Selection crossfade progress, 0..1.
    pub fn fade(&self) -> f64 {
        if !animations() {
            return 1.0;
        }
        ((now_us() - self.fade_start.get()) as f64 / FADE_US as f64).clamp(0.0, 1.0)
    }

    /// A colour that depends on the selection, crossfaded on change.
    pub fn blend(&self, f: impl Fn(Option<&Target>) -> Rgb) -> Rgb {
        let t = self.fade();
        let now = f(self.sel.borrow().as_ref());
        if t >= 1.0 {
            return now;
        }
        f(self.prev_sel.borrow().as_ref()).mix(now, t)
    }

    pub fn is_sel(&self, t: &Target) -> bool {
        self.sel.borrow().as_ref() == Some(t)
    }
    pub fn is_hover(&self, t: &Target) -> bool {
        self.hover.borrow().as_ref() == Some(t)
    }
    pub fn is_focus(&self, t: &Target) -> bool {
        self.focus_visible.get() && self.focus.borrow().as_ref() == Some(t)
    }

    /// How far a place's arc has drawn in, 0..1.
    pub fn arc_progress(&self, label: &str) -> f64 {
        if !animations() {
            return 1.0;
        }
        let start = *self
            .arcs
            .borrow_mut()
            .entry(label.to_string())
            .or_insert_with(now_us);
        let t = ((now_us() - start) as f64 / ARC_US as f64).clamp(0.0, 1.0);
        1.0 - (1.0 - t).powi(3)
    }

    /// The scan fraction the disc shows now (eased while scanning).
    pub fn scan_fraction(&self) -> f64 {
        match &self.model.borrow().scan {
            ScanState::Running { fraction, .. } => {
                let goal = fraction.unwrap_or(0.0) as f64;
                let cur = self.sweep.get();
                let next = if animations() && goal >= cur {
                    cur + (goal - cur) * 0.2
                } else {
                    goal
                };
                self.sweep.set(next);
                next
            }
            ScanState::Done { .. } => {
                self.sweep.set(0.0);
                1.0
            }
            ScanState::Never => 0.0,
        }
    }

    /// Keep redrawing while something moves; stop as soon as nothing does.
    fn kick(&self) {
        if self.ticking.get() || !animations() {
            self.queue_draw();
            return;
        }
        let Some(window) = self.w.borrow().as_ref().map(|w| w.window.clone()) else {
            return;
        };
        self.ticking.set(true);
        let weak = self.self_weak();
        window.add_tick_callback(move |_, _| {
            let Some(app) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            app.queue_draw();
            if app.moving() {
                glib::ControlFlow::Continue
            } else {
                app.ticking.set(false);
                glib::ControlFlow::Break
            }
        });
    }

    /// Keep drawing frames for `us` more microseconds.
    pub fn animate_for(&self, us: i64) {
        let until = now_us() + us;
        if until > self.anim_until.get() {
            self.anim_until.set(until);
        }
        self.kick();
    }

    fn moving(&self) -> bool {
        let now = now_us();
        now < self.anim_until.get()
            || now - self.fade_start.get() < FADE_US + 16_000
            || self
                .arcs
                .borrow()
                .values()
                .any(|s| now - s < ARC_US + 16_000)
            || matches!(&self.model.borrow().scan, ScanState::Running { fraction, .. }
                if (fraction.unwrap_or(0.0) as f64 - self.sweep.get()).abs() > 0.001)
    }

    fn self_weak(&self) -> std::rc::Weak<App> {
        SELF.with(|s| s.borrow().clone())
    }

    fn queue_draw(&self) {
        if let Some(w) = self.w.borrow().as_ref() {
            for c in &w.canvases {
                c.queue_draw();
            }
        }
    }

    /// Everything Tab cycles through, in reading order.
    pub fn targets(&self) -> Vec<Target> {
        let m = self.model.borrow();
        let mut v: Vec<Target> = m
            .places
            .iter()
            .map(|p| Target::Place(p.label.clone()))
            .collect();
        for f in &m.folders {
            v.push(Target::Folder(f.path.clone()));
            v.extend(f.children.iter().map(|c| Target::Folder(c.path.clone())));
        }
        if let Some(i) = timeline::peak(&m.timeline.connections) {
            v.push(Target::Bucket(i));
        }
        v.extend(attention::port_groups(&m).iter().map(|g| g.target()));
        v.extend((0..m.timeline.scans.len()).map(Target::Scan));
        if !m.timeline.signature_updates.is_empty() {
            v.push(Target::Signatures);
        }
        v
    }

    /// One line about a thing, for tooltips.
    pub fn describe(&self, t: &Target) -> String {
        let m = self.model.borrow();
        let mut d = inspector::describe(&m, t);
        // A bar names its programs.
        if let Target::Bucket(i) = t {
            for (p, n) in timeline::split(&m.timeline, *i) {
                d.push_str(&format!("\n{p}  {n}"));
            }
        }
        d
    }

    // ------------------------------------------------------------ actions

    /// Carry out queued actions one after another, then show the result.
    fn drain(&self) {
        if self.busy.replace(true) {
            return;
        }
        let weak = self.self_weak();
        glib::spawn_future_local(async move {
            loop {
                let Some(app) = weak.upgrade() else { return };
                let Some((action, done)) = app.queue.borrow_mut().pop_front() else {
                    app.busy.set(false);
                    app.reload();
                    return;
                };
                drop(app);
                let result = gio::spawn_blocking(move || perform(action))
                    .await
                    .unwrap_or_else(|_| Err("Foil could not do that.".into()));
                if let (Some(done), Some(app)) = (done, weak.upgrade()) {
                    done(&app, result);
                }
            }
        });
    }

    pub fn act(&self, action: Action) {
        self.act_then(action, None);
    }

    /// Carry out an action; `done` gets the data layer's answer.
    fn act_then(&self, action: Action, done: Option<Done>) {
        // The answer appears in the inspector: make sure it is in view.
        if matches!(action, Action::Explain(_)) {
            self.drawer.set(true);
        }
        if self.demo {
            let subject = match &action {
                Action::Explain(s) => Some(s.clone()),
                _ => None,
            };
            let result = demo::apply(&mut self.model.borrow_mut(), &action);
            // The demo's terminal agent: the question goes "to a terminal".
            let subject = match subject {
                Some(s) if demo::handed(&mut self.model.borrow_mut()) => {
                    self.handed.replace(Some(s));
                    None
                }
                s => {
                    self.handed.replace(None);
                    s
                }
            };
            if matches!(action, Action::Scan(_)) {
                self.sweep.set(0.0);
                demo::run_scan(self.self_weak());
            }
            if let Some(s) = subject {
                demo::stream_answer(self.self_weak(), s);
            }
            self.after_change();
            if let Some(done) = done {
                done(self, result);
            }
            return;
        }
        match action {
            Action::Explain(subject) => {
                // Show "thinking" at once; the data layer streams the rest.
                self.handed.replace(None);
                self.model.borrow_mut().agent = AgentState::Asking {
                    subject: subject.clone(),
                    text: String::new(),
                };
                self.render();
                let weak = self.self_weak();
                glib::spawn_future_local(async move {
                    let s = subject.clone();
                    let result = gio::spawn_blocking(move || perform(Action::Explain(s))).await;
                    let Some(app) = weak.upgrade() else { return };
                    // Ok(None) without an agent that answers in Foil: it went to a terminal.
                    if matches!(result, Ok(Ok(None))) && !app.model.borrow().agent_inline {
                        app.handed.replace(Some(subject));
                    }
                    app.reload();
                });
            }
            // These must not wait behind anything: a scan runs for minutes.
            Action::Scan(_) | Action::StopScan | Action::CancelExplain => {
                if matches!(action, Action::CancelExplain) {
                    self.model.borrow_mut().agent = AgentState::Idle;
                    self.render();
                }
                let weak = self.self_weak();
                glib::spawn_future_local(async move {
                    let _ = gio::spawn_blocking(move || perform(action)).await;
                    if let Some(app) = weak.upgrade() {
                        app.reload();
                    }
                });
            }
            // One at a time, in order: two choices made in quick succession
            // (tcp and udp of one program) must not race on the same file.
            action => {
                self.queue.borrow_mut().push_back((action, done));
                self.drain();
            }
        }
    }

    /// The second opinion about `subject`, as far as there is one.
    fn opinion_for(&self, m: &Model, subject: &Subject) -> Option<Opinion> {
        match &m.agent {
            AgentState::Asking { subject: s, text } if s == subject => {
                return Some(Opinion::Writing(text.clone()));
            }
            AgentState::Answered { subject: s, text } if s == subject => {
                return Some(Opinion::Answered(text.clone()));
            }
            AgentState::Failed {
                subject: s,
                message,
                fix,
            } if s == subject => {
                return Some(Opinion::Failed {
                    message: message.clone(),
                    fix: fix.clone(),
                });
            }
            _ => {}
        }
        if let Some((_, t)) = m.answers.iter().rev().find(|(s, _)| s == subject) {
            return Some(Opinion::Answered(t.clone()));
        }
        (self.handed.borrow().as_ref() == Some(subject)).then_some(Opinion::Handed)
    }

    fn asking(&self) -> bool {
        matches!(self.model.borrow().agent, AgentState::Asking { .. })
    }

    /// A program's colour: its slot's, or "other".
    pub fn program_colour(&self, m: &Model, name: &str) -> Rgb {
        let slot = m
            .programs
            .iter()
            .find(|p| p.name == name)
            .and_then(|p| p.slot)
            .map(usize::from);
        self.cats.borrow().mark(slot)
    }

    /// A top folder's colour, by its place on the disc: step 0 its slice,
    /// 1 its subfolders' (a step calmer), 2 the full colour for marks.
    pub fn folder_colour(&self, index: usize, step: u8) -> Rgb {
        let c = self.cats.borrow();
        let i = Some(index % c.marks.len().max(1));
        if step >= 2 {
            c.mark(i)
        } else {
            c.tint(i, step)
        }
    }

    /// Dimmed because another program is picked in the legend.
    pub fn dimmed(&self, programs: &[String]) -> bool {
        self.hl
            .borrow()
            .as_ref()
            .is_some_and(|h| !programs.iter().any(|p| p == h))
    }

    /// Pick a program in the legend, or let it go.
    pub fn toggle_hl(&self, name: &str) {
        let now = self.hl.borrow().clone();
        self.hl
            .replace((now.as_deref() != Some(name)).then(|| name.to_string()));
        self.render();
        self.queue_draw();
    }

    fn prefs_open(&self) -> bool {
        self.w.borrow().as_ref().is_some_and(|w| w.prefs.is_open())
    }

    /// The settings sheet, over the dimmed window. Nothing under it takes
    /// focus while it is open.
    fn open_prefs(&self) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        w.keys.set_visible(false);
        w.prefs.sync(&self.model.borrow());
        w.prefs.fit(w.window.height());
        w.page.set_can_focus(false);
        w.prefs.open();
    }

    fn close_prefs(&self) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        if !w.prefs.is_open() {
            return;
        }
        w.prefs.close();
        w.page.set_can_focus(true);
        w.gear.grab_focus();
    }

    /// The ports marked as expected now, to give them back after "Forget".
    fn expected_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self
            .model
            .borrow()
            .open_ports
            .iter()
            .filter(|p| p.expected)
            .map(|p| p.key.clone())
            .collect();
        if !self.demo {
            keys.extend(crate::expected::load());
        }
        keys.sort();
        keys.dedup();
        keys
    }

    /// The program legend: a square and a name per program with a colour.
    fn legend(&self, w: &Widgets, m: &Model) {
        let items: Vec<(String, Rgb)> = m
            .programs
            .iter()
            .filter(|p| p.connections > 0 && p.slot.is_some())
            .take(theme::CAT_SLOTS)
            .map(|p| (p.name.clone(), self.program_colour(m, &p.name)))
            .collect();
        let hl = self.hl.borrow().clone();
        let key = format!(
            "{:?}|{:?}",
            items.iter().map(|(n, c)| (n, c.hex())).collect::<Vec<_>>(),
            hl
        );
        if *w.legend_key.borrow() == key {
            return;
        }
        w.legend_key.replace(key);
        while let Some(c) = w.legend.first_child() {
            w.legend.remove(&c);
        }
        for (name, c) in items {
            let b = gtk::Button::new();
            b.add_css_class("foil-b");
            b.add_css_class("quiet");
            b.add_css_class("foil-pick");
            b.set_focus_on_click(false);
            b.set_cursor_from_name(Some("pointer"));
            let on = hl.as_deref() == Some(name.as_str());
            if on {
                b.add_css_class("on");
            } else if hl.is_some() {
                b.add_css_class("off");
            }
            let l = gtk::Label::new(None);
            l.set_markup(&format!(
                "<span foreground=\"{}\">■</span> {}",
                c.hex(),
                glib::markup_escape_text(&name)
            ));
            b.set_child(Some(&l));
            b.set_tooltip_text(Some(&if on {
                "Show every program again".to_string()
            } else {
                format!("Show only {name} on the globe and the timeline")
            }));
            let weak = self.self_weak();
            b.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.toggle_hl(&name);
                }
            });
            // Flush left in its (equal) column, so the squares line up.
            b.set_halign(gtk::Align::Start);
            w.legend.append(&b);
        }
        if let Some(b) = w.legend.parent() {
            b.set_visible(w.legend.first_child().is_some());
        }
    }

    /// The settings that change how the window itself looks and moves.
    fn apply_settings(&self, w: &Widgets, m: &Model) {
        MOTION.with(|c| c.set(m.settings.motion));
        let op = m.settings.background_opacity;
        canvas::pen::set_area_alpha(op as f64 / 100.0);
        if w.opacity.get() != op {
            w.opacity.set(op);
            let a = op as f64 / 100.0;
            w.bg_css.load_from_string(&format!(
                "window.foil-window {{ background-color: alpha(@window_bg_color, {a:.2}); }}\n"
            ));
            for c in &w.canvases {
                c.queue_draw();
            }
        }
        if w.prefs.is_open() {
            w.prefs.sync(m);
        }
    }

    /// Show one line about what just happened.
    fn tell(&self, text: impl Into<String>, tone: Tone, undo: Option<Cmd>) {
        self.notice.replace(Some(Notice {
            text: text.into(),
            tone,
            undo,
        }));
        self.drawer.set(true);
        self.render();
    }

    /// Add a folder to the scan list; a refusal is shown where the eye is.
    fn add_folder(&self, path: String) {
        let shown = text::home_short(&path);
        self.act_then(
            Action::AddFolder { path: path.clone() },
            Some(Box::new(move |app: &App, r| match r {
                Ok(warning) => {
                    app.unscanned.borrow_mut().insert(path.clone());
                    let done = format!(
                        "Added {shown}. Foil counts its files now and checks it on the next scan."
                    );
                    app.reload();
                    app.tell(
                        warning.unwrap_or(done),
                        Tone::Plain,
                        Some(Cmd::RemoveFolder(path.clone())),
                    );
                }
                Err(e) => app.tell(e, Tone::Warn, None),
            })),
        );
    }

    fn remove_folder(&self, path: String) {
        let shown = text::home_short(&path);
        if self.sel.borrow().as_ref() == Some(&Target::Folder(path.clone())) {
            self.select(None);
        }
        self.act_then(
            Action::RemoveFolder { path: path.clone() },
            Some(Box::new(move |app: &App, r| match r {
                Ok(_) => app.tell(
                    format!("Stopped scanning {shown}. Foil will no longer check it."),
                    Tone::Plain,
                    Some(Cmd::AddFolder(path.clone())),
                ),
                Err(e) => app.tell(e, Tone::Warn, None),
            })),
        );
    }

    /// The desktop's own folder chooser (through the portal).
    fn pick_folder(&self) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        let dialog = gtk::FileDialog::builder()
            .title("Add a folder to scan")
            .accept_label("Add")
            .modal(true)
            .build();
        let weak = self.self_weak();
        dialog.select_folder(Some(&w.window), gio::Cancellable::NONE, move |r| {
            if let (Ok(f), Some(app)) = (r, weak.upgrade())
                && let Some(p) = f.path()
            {
                app.add_folder(p.to_string_lossy().into_owned());
            }
        });
    }

    fn open_folder(&self, path: &str) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        let file = gio::File::for_path(path);
        gtk::FileLauncher::new(Some(&file)).launch(Some(&w.window), gio::Cancellable::NONE, |_| {});
    }

    /// The model changed: keep the selection if its thing still exists.
    fn after_change(&self) {
        let targets = self.targets();
        let gone = |t: &Option<Target>| t.as_ref().is_some_and(|t| !targets.contains(t));
        if gone(&self.sel.borrow()) {
            self.sel.replace(None);
        }
        if gone(&self.focus.borrow()) {
            self.focus.replace(None);
        }
        // How many labels there are decides how tall the drawings are.
        if let Some(w) = self.w.borrow().as_ref() {
            for c in &w.canvases {
                c.queue_resize();
            }
        }
        self.render();
        self.kick();
    }

    /// Re-read the live model off the main thread.
    fn reload(&self) {
        if self.demo {
            return;
        }
        let weak = self.self_weak();
        glib::spawn_future_local(async move {
            let Ok(m) = gio::spawn_blocking(model::live).await else {
                return;
            };
            let Some(app) = weak.upgrade() else { return };
            if *app.model.borrow() != m {
                // A scan finished: added folders have now been looked at.
                let was = matches!(app.model.borrow().scan, ScanState::Running { .. });
                if was && matches!(m.scan, ScanState::Done { .. }) {
                    app.unscanned.borrow_mut().clear();
                }
                app.model.replace(m);
                app.after_change();
            }
        });
    }

    fn scan_toggle(&self) {
        let running = matches!(self.model.borrow().scan, ScanState::Running { .. });
        self.act(if running {
            Action::StopScan
        } else {
            Action::Scan(Vec::new())
        });
    }

    /// Enter: open the focused thing, or run the shown Enter action.
    fn enter(&self) {
        let focus = self.focus.borrow().clone();
        if focus.is_some() && focus != *self.sel.borrow() {
            self.select(focus);
            return;
        }
        self.key_action("Enter");
    }

    /// a: ask for a second opinion on what is shown, or about everything.
    fn explain(&self) {
        if !self.key_action("a") {
            self.act(Action::Explain(Subject::Overview));
        }
    }

    /// `u` during a review: take back the last decision, as `?` promises,
    /// not only once the review has ended.
    fn undo_review(&self) {
        let can = self.triage.borrow().as_ref().is_some_and(|t| t.can_undo());
        if can {
            self.run(Cmd::Undo);
        }
    }

    /// Mark every key of one program as expected, or flag it again.
    fn set_expected(&self, keys: &[String], on: bool) {
        for k in keys {
            self.act(Action::SetExpected {
                key: k.clone(),
                expected: on,
            });
        }
    }

    /// What the inspector shows now.
    fn page(&self) -> Page {
        let m = self.model.borrow();
        if let Some(p) = self.asked.borrow().as_ref() {
            return Page::Detail(inspector::confirmation(p));
        }
        if let Some(t) = self.triage.borrow().as_ref() {
            return Page::Detail(inspector::triage(&m, t));
        }
        match self
            .sel
            .borrow()
            .as_ref()
            .and_then(|t| inspector::detail(&m, t))
        {
            Some(mut d) => {
                // Added since the last scan: nothing was looked at yet.
                if let Some(Target::Folder(p)) = self.sel.borrow().as_ref()
                    && self.unscanned.borrow().contains(p)
                    && d.text.starts_with("Nothing found")
                {
                    d.text = "Added after the last scan. Foil checks it on the next scan.".into();
                    for (k, v) in d.facts.iter_mut() {
                        if k == "Last scan" {
                            *v = "not yet".into();
                        }
                    }
                }
                Page::Detail(d)
            }
            None => Page::Overview(inspector::overview(
                &m,
                self.expected_open.get(),
                self.folders_open.get(),
            )),
        }
    }

    /// A key pressed: run the shown action bound to it, if there is one.
    fn key_action(&self, key: &str) -> bool {
        let Page::Detail(d) = self.page() else {
            return false;
        };
        match d.actions.into_iter().find(|a| a.key == key) {
            Some(a) => {
                self.run(a.cmd);
                true
            }
            None => false,
        }
    }

    /// Carry out an action row.
    pub fn run(&self, cmd: Cmd) {
        let reviewing = self
            .triage
            .borrow()
            .as_ref()
            .is_some_and(|t| t.current().is_some());
        match cmd {
            Cmd::Do(Action::Quarantine { path }) if reviewing => {
                self.act(Action::Quarantine { path: path.clone() });
                self.decide(Decision::Quarantined(path));
            }
            Cmd::Do(Action::ResetFolders) => {
                self.act_then(
                    Action::ResetFolders,
                    Some(Box::new(|app: &App, r| match r {
                        Ok(_) => app.tell("Back to Foil's default folders.", Tone::Plain, None),
                        Err(e) => app.tell(e, Tone::Warn, None),
                    })),
                );
            }
            Cmd::Do(a) => self.act(a),
            Cmd::Expect(keys, on) => {
                self.set_expected(&keys, on);
                if reviewing && on {
                    self.decide(Decision::Expected(keys));
                }
            }
            Cmd::Skip => {
                if reviewing {
                    self.decide(Decision::Skipped);
                }
            }
            Cmd::Undo => self.undo(),
            Cmd::Back => self.back(),
            Cmd::Review => self.start_review(),
            Cmd::ToggleExpected => self.toggle_expected_list(),
            Cmd::ToggleFolders => {
                self.folders_open.set(!self.folders_open.get());
                self.render();
            }
            Cmd::PickFolder => self.pick_folder(),
            Cmd::AddFolder(p) => self.add_folder(p),
            Cmd::RemoveFolder(p) => self.remove_folder(p),
            Cmd::Open(p) => self.open_folder(&p),
            Cmd::Ask(act) => self.ask(act),
            Cmd::Confirm => self.confirm(),
            Cmd::Cancel => {
                if self.asked.borrow().as_ref().is_some_and(|p| !p.busy) {
                    self.asked.replace(None);
                    self.render();
                }
            }
            Cmd::Keep(keep) => {
                let act = match self.asked.borrow().as_ref() {
                    Some(inspector::Asked {
                        act: crate::protect::Act::Block { targets, .. },
                        busy: false,
                        ..
                    }) => crate::protect::Act::Block {
                        targets: targets.clone(),
                        keep,
                    },
                    _ => return,
                };
                self.ask(act);
            }
        }
    }

    /// Show what `act` would do and ask; nothing changes until the user
    /// confirms on that page.
    fn ask(&self, act: crate::protect::Act) {
        if self.asked.borrow().as_ref().is_some_and(|p| p.busy) {
            return;
        }
        let weak = self.self_weak();
        glib::spawn_future_local(async move {
            let asked = act.clone();
            let confirm = gio::spawn_blocking(move || crate::model::confirm(&asked))
                .await
                .unwrap_or_else(|_| Err("Foil could not check that.".into()));
            let Some(app) = weak.upgrade() else { return };
            app.notice.replace(None);
            app.asked.replace(Some(inspector::Asked {
                act,
                confirm,
                busy: false,
            }));
            app.drawer.set(true);
            app.render();
        });
    }

    /// The user said yes on the confirmation page.
    fn confirm(&self) {
        let act = {
            let mut asked = self.asked.borrow_mut();
            match asked.as_mut() {
                Some(p) if !p.busy && p.confirm.is_ok() => {
                    p.busy = true;
                    p.act.clone()
                }
                _ => return,
            }
        };
        self.render();
        let done = crate::protect::done(&act);
        let undo = crate::protect::undo(&act).map(Cmd::Ask);
        self.act_then(
            Action::Protect(act),
            Some(Box::new(move |app: &App, r| {
                app.asked.replace(None);
                match r {
                    Ok(None) => app.tell(done, Tone::Plain, undo),
                    Ok(Some(note)) => app.tell(note, Tone::Plain, None),
                    Err(e) => app.tell(e, Tone::Warn, None),
                }
            })),
        );
    }

    /// Start walking through everything that needs attention.
    fn start_review(&self) {
        let items = attention::items(&self.model.borrow());
        let Some(first) = items.first().map(|i| i.target()) else {
            self.open_overview();
            return;
        };
        self.triage.replace(Some(Triage::new(items)));
        self.drawer.set(true);
        self.select(Some(first));
        self.render();
    }

    fn decide(&self, d: Decision) {
        let next = {
            let mut tr = self.triage.borrow_mut();
            let Some(t) = tr.as_mut() else { return };
            t.log.push((t.at, d));
            t.at += 1;
            t.current().map(|i| i.target())
        };
        self.select(next);
        self.render();
    }

    /// Take the last decision of the review back, and show that item again.
    fn undo(&self) {
        let undone = {
            let mut tr = self.triage.borrow_mut();
            let Some(t) = tr.as_mut() else { return };
            if !t.can_undo() {
                return;
            }
            let Some((i, d)) = t.log.pop() else { return };
            t.at = i;
            (d, t.items[i].target())
        };
        if let Decision::Expected(keys) = &undone.0 {
            self.set_expected(keys, false);
        }
        self.select(Some(undone.1));
        self.render();
    }

    /// Esc, "← overview": leave the review, or the selection.
    fn back(&self) {
        if let Some(p) = self.asked.borrow().as_ref()
            && p.busy
        {
            return;
        }
        if self.asked.replace(None).is_some() {
            self.render();
            return;
        }
        if self.triage.replace(None).is_none() {
            self.select(None);
        } else {
            self.select(None);
            self.render();
        }
    }

    /// The verdict was clicked: the list of what needs attention, in view.
    fn open_overview(&self) {
        self.triage.replace(None);
        self.drawer.set(true);
        self.picked_at.set(now_us());
        self.select(None);
        self.render();
        // Stacked, the list is at the top of the page.
        if let Some(w) = self.w.borrow().as_ref()
            && w.mode.get().is_some_and(|m| m.stacked())
        {
            w.scroll.vadjustment().set_value(0.0);
        }
    }

    /// Close the sliding inspector (no effect when it is a column).
    fn close_drawer(&self) {
        self.drawer.set(false);
        self.triage.replace(None);
        self.select(None);
        self.render();
    }

    fn sliding(&self) -> bool {
        self.w
            .borrow()
            .as_ref()
            .is_some_and(|w| w.mode.get().is_some_and(|m| m.stacked()))
    }

    fn toggle_expected_list(&self) {
        self.expected_open.set(!self.expected_open.get());
        self.render();
    }

    fn cycle(&self, back: bool) {
        let all = self.targets();
        if all.is_empty() {
            return;
        }
        let cur = self.focus.borrow().clone();
        let i = cur.and_then(|c| all.iter().position(|t| *t == c));
        let n = all.len();
        let next = match (i, back) {
            (None, false) => 0,
            (None, true) => n - 1,
            (Some(i), false) => (i + 1) % n,
            (Some(i), true) => (i + n - 1) % n,
        };
        self.focus.replace(Some(all[next].clone()));
        self.focus_visible.set(true);
        self.render();
    }

    // ------------------------------------------------------------ rendering

    /// Bring every widget in line with the model and selection.
    fn render(&self) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        let m = self.model.borrow();
        self.apply_settings(w, &m);
        self.legend(w, &m);
        let (glyph, class) = match m.verdict.level {
            Level::Ok => ("●", "ok"),
            Level::Warn => ("▲", "warn"),
            Level::Bad => ("■", "bad"),
        };
        w.mark.set_label(glyph);
        w.mark.set_css_classes(&["foil-mark", class]);
        let pieces = attention::verdict(&m);
        let markup = verdict_markup(&pieces);
        if w.verdict.label() != markup {
            w.verdict.set_markup(&markup);
            inspector::fade_in(&w.verdict);
        }
        w.verdict.set_tooltip_text(Some(&format!(
            "{}. Click to see what needs attention; click a name to see that one.",
            attention::plain(&pieces)
        )));
        let n = attention::items(&m).len();
        w.review.set_visible(n > 0);
        w.review_label.set_label(&format!("Review {n} ›"));
        let running = matches!(m.scan, ScanState::Running { .. });
        w.scan_label
            .set_label(if running { "Stop" } else { "Scan now" });
        w.scan_btn.set_tooltip_text(Some(&text::scan_tip(&m)));

        w.net_summary.set_label(&text::net_summary(&m));
        w.files_summary.set_label(&text::files_summary(&m));
        w.time_summary.set_label(&text::time_summary(&m));
        for l in [&w.net_summary, &w.files_summary, &w.time_summary] {
            l.set_tooltip_text(Some(&l.label()));
        }

        // Places that cannot be put on the map are listed under the globe.
        while let Some(c) = w.unplaced.first_child() {
            w.unplaced.remove(&c);
        }
        let unplaced: Vec<_> = m.places.iter().filter(|p| p.at.is_none()).collect();
        w.unplaced.set_visible(!unplaced.is_empty());
        if !unplaced.is_empty() {
            let note = gtk::Label::new(Some("Not on the map"));
            note.add_css_class("foil-muted");
            w.unplaced.append(&note);
            for p in unplaced {
                let t = Target::Place(p.label.clone());
                let b = inspector::button(&format!("{} · {}", p.label, p.connections), None);
                if self.is_sel(&t) || self.is_focus(&t) {
                    b.add_css_class("focused");
                }
                let weak = self.self_weak();
                b.connect_clicked(move |_| {
                    if let Some(app) = weak.upgrade() {
                        app.pick(t.clone());
                    }
                });
                w.unplaced.append(&b);
            }
        }
        drop(m);
        let page = self.page();
        let page_now = page.clone();
        let subject = match &page {
            Page::Detail(d) => inspector::subject_of(d),
            Page::Overview(_) => Some(Subject::Overview),
        };
        let extra = Extra {
            opinion: subject.and_then(|s| self.opinion_for(&self.model.borrow(), &s)),
            asker: Asker::of(&self.model.borrow()),
            notice: self.notice.borrow().clone(),
        };
        w.inspector.show(
            self,
            page,
            self.focus
                .borrow()
                .as_ref()
                .filter(|_| self.focus_visible.get()),
            extra,
        );
        // Stacked, the attention list is part of the page; the sliding
        // inspector is only for something picked on purpose.
        let stacked = w.mode.get().is_some_and(|m| m.stacked());
        if stacked {
            let m = self.model.borrow();
            let ov = Page::Overview(inspector::overview(
                &m,
                self.expected_open.get(),
                self.folders_open.get(),
            ));
            let on_overview = matches!(page_now, Page::Overview(_));
            let extra = Extra {
                opinion: self.opinion_for(&m, &Subject::Overview),
                asker: Asker::of(&m),
                notice: if on_overview {
                    self.notice.borrow().clone()
                } else {
                    None
                },
            };
            drop(m);
            w.list.show(
                self,
                ov,
                self.focus
                    .borrow()
                    .as_ref()
                    .filter(|_| self.focus_visible.get() && on_overview),
                extra,
            );
        }
        // The program legend follows the overview that is in view.
        if stacked {
            w.list.take_legend();
        } else {
            w.inspector.take_legend();
        }
        show_drawer(
            &w.drawer,
            stacked && self.drawer.get() && !matches!(page_now, Page::Overview(_)),
        );
        for c in &w.canvases {
            c.queue_resize();
            c.queue_draw();
        }
    }

    fn apply_theme(&self) {
        let (palette, _) = theme::load_active();
        self.tones.set(Tones::from_palette(&palette));
        self.cats
            .replace(theme::Categories::new(&palette, &self.tones.get()));
        if let Some(w) = self.w.borrow().as_ref() {
            let mut css =
                palette.to_css(theme::omarchy_font().as_deref(), gtk::minor_version() >= 16);
            if let Some(r) = hypr_rounding() {
                css.push_str(&format!("window.foil-window {{ border-radius: {r}px; }}\n"));
            }
            w.css.load_from_string(&css);
        }
        adw::StyleManager::default().set_color_scheme(if palette.dark {
            adw::ColorScheme::ForceDark
        } else {
            adw::ColorScheme::ForceLight
        });
        self.queue_draw();
    }

    /// Lay out again everything a size class change touches.
    fn requeue(&self) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        let widgets: [&gtk::Widget; 9] = [
            w.top_bar.upcast_ref(),
            w.top.upcast_ref(),
            w.tools.upcast_ref(),
            w.row.upcast_ref(),
            w.scroll.upcast_ref(),
            w.main.upcast_ref(),
            w.time_panel.upcast_ref(),
            w.drawer.upcast_ref(),
            w.inspector.root.upcast_ref(),
        ];
        for x in widgets
            .into_iter()
            .chain(w.canvases.iter().map(|c| c.upcast_ref()))
        {
            x.queue_resize();
        }
    }

    fn relayout(&self, mode: Mode) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        if w.mode.get() == Some(mode) {
            return;
        }
        w.mode.set(Some(mode));
        // Narrow: the verdict gets the whole width, its buttons go below it.
        let narrow = matches!(mode, Mode::Narrow | Mode::Tiny);
        if let Some(parent) = w.tools.parent().and_downcast::<gtk::Box>() {
            parent.remove(&w.tools);
        }
        if narrow {
            w.top_bar.append(&w.tools);
            // Under the verdict's words; at the smallest size from the edge,
            // so the row never needs more than the window has.
            w.tools
                .set_margin_start(if mode == Mode::Tiny { 0 } else { 61 });
        } else {
            w.top.append(&w.tools);
            w.tools.set_margin_start(0);
        }
        // At the smallest size the top bar's key hints give way (? lists them).
        for b in [
            w.review.upcast_ref::<gtk::Widget>(),
            w.scan_btn.upcast_ref(),
        ] {
            let mut c = b.first_child().and_then(|inner| inner.first_child());
            while let Some(x) = c {
                if x.has_css_class("foil-key") {
                    x.set_visible(mode != Mode::Tiny);
                }
                c = x.next_sibling();
            }
        }
        let insp = w.inspector.root.clone();
        if let Some(parent) = insp.parent().and_downcast::<gtk::Box>() {
            parent.remove(&insp);
        }
        insp.remove_css_class("rule-left");
        insp.remove_css_class("rule-top");
        // One width per size class; the content never changes it.
        let stacked = mode.stacked();
        if !stacked {
            w.main.append(&insp);
            insp.add_css_class("rule-left");
            w.inspector.set_width(match mode {
                Mode::Huge => 440,
                Mode::Wide => 400,
                Mode::Mid => 380,
                _ => 340,
            });
            insp.set_hexpand(false);
            show_drawer(&w.drawer, false);
        } else {
            // Over the page, on the right, only for something picked.
            w.drawer_box.append(&insp);
            let tiny = mode == Mode::Tiny;
            w.inspector.set_width(if tiny { -1 } else { 380 });
            insp.set_hexpand(tiny);
            w.drawer.set_halign(if tiny {
                gtk::Align::Fill
            } else {
                gtk::Align::End
            });
        }
        w.list.root.set_visible(stacked);
        // Side by side, the drawings fill the window and do not scroll;
        // stacked, they keep their size and the area scrolls.
        w.scroll.set_vscrollbar_policy(if stacked {
            gtk::PolicyType::Automatic
        } else {
            gtk::PolicyType::Never
        });
        for c in &w.canvases {
            c.set_fit(!stacked);
        }
        w.row.set_vexpand(!stacked);
        w.time_panel.set_vexpand(stacked);
        let narrow = matches!(mode, Mode::Narrow | Mode::Tiny);
        w.row.set_orientation(if narrow {
            gtk::Orientation::Vertical
        } else {
            gtk::Orientation::Horizontal
        });
        w.row.set_homogeneous(!narrow);
        w.files_panel
            .remove_css_class(if narrow { "rule-left" } else { "rule-top" });
        w.files_panel
            .add_css_class(if narrow { "rule-top" } else { "rule-left" });
        let _ = &w.time_panel;
    }
}

thread_local! {
    static SELF: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

/// Carry out an action in the live data layer. Returns the agent's answer for
/// `Explain` when it answers inline. Blocking: called off the main thread.
fn perform(action: Action) -> Result<Option<String>, String> {
    model::perform(action)
}

/// Hyprland's window rounding, so Foil's corners match it.
fn hypr_rounding() -> Option<u32> {
    let out = std::process::Command::new("hyprctl")
        .args(["getoption", "decoration:rounding", "-j"])
        .output()
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    v.get("int")?.as_u64().map(|r| r.min(24) as u32)
}

// ---------------------------------------------------------------- building

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    for c in classes {
        l.add_css_class(c);
    }
    l
}

fn panel_header(title: &str) -> (gtk::Box, fit::Facts) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    row.append(&label(title, &["foil-strong", "foil-bold"]));
    // Facts give way whole, last first, when the panel is narrow.
    let summary = fit::Facts::new(&["foil-muted", "foil-tnum"]);
    row.append(&summary);
    (row, summary)
}

fn panel(classes: &[&str]) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 8);
    b.add_css_class("foil-panel");
    for c in classes {
        b.add_css_class(c);
    }
    b
}

fn build(gapp: &adw::Application) -> Rc<App> {
    let variant = std::env::var("FOIL_DEMO")
        .ok()
        .filter(|v| !v.is_empty() && v != "0");
    build_with(gapp, variant)
}

fn build_with(gapp: &adw::Application, variant: Option<String>) -> Rc<App> {
    let demo = variant.is_some();
    let model = match &variant {
        Some(v) => demo::model(v),
        None => demo::empty(),
    };
    let (palette, _) = theme::load_active();
    let app = Rc::new(App {
        model: RefCell::new(model),
        demo,
        sel: RefCell::new(None),
        prev_sel: RefCell::new(None),
        fade_start: Cell::new(0),
        focus: RefCell::new(None),
        focus_visible: Cell::new(false),
        hover: RefCell::new(None),
        tones: Cell::new(Tones::from_palette(&palette)),
        cats: RefCell::new(theme::Categories::new(
            &palette,
            &Tones::from_palette(&palette),
        )),
        hl: RefCell::new(None),
        arcs: RefCell::new(HashMap::new()),
        sweep: Cell::new(0.0),
        handed: RefCell::new(None),
        asked: RefCell::new(None),
        notice: RefCell::new(None),
        folders_open: Cell::new(false),
        unscanned: RefCell::new(Default::default()),
        ticking: Cell::new(false),
        anim_until: Cell::new(0),
        face: RefCell::new(None),
        globe_home: Cell::new(false),
        triage: RefCell::new(None),
        queue: RefCell::new(Default::default()),
        busy: Cell::new(false),
        drawer: Cell::new(false),
        expected_open: Cell::new(false),
        picked_at: Cell::new(0),
        nav_key: Cell::new(false),
        w: RefCell::new(None),
        monitors: RefCell::new(Vec::new()),
    });
    SELF.with(|s| s.replace(Rc::downgrade(&app)));

    let display = gtk::gdk::Display::default().expect("a display");
    let css = gtk::CssProvider::new();
    css.connect_parsing_error(|_, section, error| {
        eprintln!("css {}: {error}", section.to_str());
    });
    #[allow(deprecated)]
    gtk::style_context_add_provider_for_display(&display, &css, gtk::STYLE_PROVIDER_PRIORITY_USER);
    gtk::Window::set_default_icon_name(APP_ID);

    let window = adw::ApplicationWindow::builder()
        .application(gapp)
        .title("Foil")
        .default_width(1440)
        .default_height(900)
        .width_request(320)
        .height_request(240)
        .build();
    window.add_css_class("foil-window");
    // For checking layouts offscreen: FOIL_WINDOW_SIZE=790x970.
    if let Some((w, h)) = std::env::var("FOIL_WINDOW_SIZE")
        .ok()
        .and_then(|v| {
            v.split_once('x')
                .map(|(a, b)| (a.parse().ok(), b.parse().ok()))
        })
        .and_then(|(a, b)| a.zip(b))
    {
        window.set_default_size(w, h);
        // Offscreen displays may start smaller than asked: ask again once
        // the display knows its size.
        let win = window.clone();
        glib::timeout_add_local_once(Duration::from_millis(800), move || {
            win.set_default_size(w, h);
            win.queue_resize();
        });
    }

    // Top bar: icon, verdict, scan.
    // The verdict line; its buttons drop below it when the window is narrow.
    let top_bar = gtk::Box::new(gtk::Orientation::Vertical, 8);
    top_bar.add_css_class("foil-top");
    let top = gtk::Box::new(gtk::Orientation::Horizontal, 16);
    top_bar.append(&top);
    let tools = gtk::Box::new(gtk::Orientation::Horizontal, 16);
    tools.set_valign(gtk::Align::Center);
    top.append(&crate::icons::app_icon(20));
    let mark = label("●", &["foil-mark", "ok"]);
    mark.update_property(&[gtk::accessible::Property::Label("Verdict")]);
    top.append(&mark);
    // The verdict is the way in: the sentence opens the list of what needs
    // attention, each name in it opens that thing.
    let verdict = label("", &["foil-strong", "foil-verdict"]);
    verdict.set_hexpand(true);
    verdict.set_wrap(true);
    verdict.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    verdict.set_max_width_chars(1);
    verdict.set_cursor_from_name(Some("pointer"));
    let weak = Rc::downgrade(&app);
    verdict.connect_activate_link(move |_, uri| {
        if let Some(app) = weak.upgrade() {
            match parse_target(uri) {
                Some(t) => {
                    app.triage.replace(None);
                    app.picked_at.set(now_us());
                    app.focus.replace(Some(t.clone()));
                    app.select(Some(t));
                }
                None => app.open_overview(),
            }
        }
        glib::Propagation::Stop
    });
    let click = gtk::GestureClick::new();
    let weak = Rc::downgrade(&app);
    let vl = verdict.clone();
    click.connect_released(move |_, _, _, _| {
        if vl.current_uri().is_none()
            && let Some(app) = weak.upgrade()
        {
            app.open_overview();
        }
    });
    verdict.add_controller(click);
    top.append(&verdict);
    let review = gtk::Button::new();
    review.add_css_class("foil-b");
    review.add_css_class("quiet");
    review.set_focus_on_click(false);
    review.set_valign(gtk::Align::Center);
    review.set_cursor_from_name(Some("pointer"));
    review.set_tooltip_text(Some("Go through what needs attention, one at a time (r)"));
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let review_label = gtk::Label::new(Some("Review"));
    inner.append(&review_label);
    inner.append(&inspector::keycap("r"));
    review.set_child(Some(&inner));
    tools.append(&review);
    let scan_btn = gtk::Button::new();
    scan_btn.add_css_class("foil-b");
    scan_btn.add_css_class("pri");
    scan_btn.set_focus_on_click(false);
    scan_btn.set_valign(gtk::Align::Center);
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let scan_label = gtk::Label::new(Some("Scan now"));
    inner.append(&scan_label);
    inner.append(&inspector::keycap("Space"));
    scan_btn.set_child(Some(&inner));
    scan_btn.set_cursor_from_name(Some("pointer"));
    tools.append(&scan_btn);
    let help = glyph::button(Glyph::Help, "Keys and help", Some("?"));
    help.set_focus_on_click(false);
    help.set_valign(gtk::Align::Center);
    help.set_cursor_from_name(Some("pointer"));
    tools.append(&help);
    let gear = glyph::button(Glyph::Settings, "Settings", Some(","));
    gear.set_focus_on_click(false);
    gear.set_valign(gtk::Align::Center);
    gear.set_cursor_from_name(Some("pointer"));
    tools.append(&gear);
    top.append(&tools);

    // The three drawings.
    let globe = Canvas::new(
        &app,
        Rc::new(globe::Globe::default()),
        "A globe showing where this machine's connections go",
    );
    let disc = Canvas::new(
        &app,
        Rc::new(disc::Disc::default()),
        "A disc of the scanned folders: each slice is a folder, sized by how many files it holds",
    );
    let tl = Canvas::new(
        &app,
        Rc::new(timeline::Timeline),
        "A timeline of the last 24 hours: connections, open ports, scans and signature updates",
    );

    let net_panel = panel(&[]);
    net_panel.set_hexpand(true);
    let (h, net_summary) = panel_header("Network");
    net_panel.append(&h);
    net_panel.append(&globe);
    let unplaced = gtk::FlowBox::new();
    unplaced.set_selection_mode(gtk::SelectionMode::None);
    unplaced.set_column_spacing(8);
    unplaced.set_row_spacing(8);
    unplaced.set_max_children_per_line(12);
    unplaced.set_homogeneous(false);
    net_panel.append(&unplaced);
    // DB-IP's CC BY 4.0 licence asks for this credit wherever places are shown.
    let credit = label("Locations: DB-IP.com", &["foil-muted", "foil-small"]);
    credit.set_xalign(1.0);
    credit.set_margin_top(6);
    net_panel.append(&credit);

    let files_panel = panel(&["rule-left"]);
    files_panel.set_hexpand(true);
    let (h, files_summary) = panel_header("Files");
    let add = inspector::button("+ Add folder", Some("f"));
    add.add_css_class("quiet");
    add.set_cursor_from_name(Some("pointer"));
    add.set_tooltip_text(Some(
        "Choose another folder for Foil to scan (f). You can also drop a folder on the disc.",
    ));
    let weak = Rc::downgrade(&app);
    add.connect_clicked(move |_| {
        if let Some(app) = weak.upgrade() {
            app.pick_folder();
        }
    });
    h.insert_child_after(&add, h.first_child().as_ref());
    files_panel.append(&h);
    // A folder dropped from a file manager is added to the scan list.
    let drop = gtk::DropTarget::new(
        gtk::gdk::FileList::static_type(),
        gtk::gdk::DragAction::COPY,
    );
    let weak = Rc::downgrade(&app);
    drop.connect_drop(move |_, value, _, _| {
        let (Some(app), Ok(list)) = (weak.upgrade(), value.get::<gtk::gdk::FileList>()) else {
            return false;
        };
        let mut any = false;
        for f in list.files() {
            if let Some(p) = f.path().filter(|p| p.is_dir()) {
                app.add_folder(p.to_string_lossy().into_owned());
                any = true;
            }
        }
        any
    });
    disc.add_controller(drop);
    files_panel.append(&disc);

    let row = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    row.set_homogeneous(true);
    row.append(&net_panel);
    row.append(&files_panel);

    let time_panel = panel(&["rule-top"]);
    time_panel.set_vexpand(true);
    let (h, time_summary) = panel_header("Last 24 hours");
    time_panel.append(&h);
    time_panel.append(&tl);

    let left = gtk::Box::new(gtk::Orientation::Vertical, 0);
    left.set_hexpand(true);
    left.append(&row);
    left.append(&time_panel);

    let inspector = inspector::Inspector::new(&app);
    let list = inspector::Inspector::new(&app);
    list.set_flow();
    // The programs' colours, once, at the end of the overview: click one to
    // follow it on the globe and the timeline.
    let legend = gtk::FlowBox::new();
    legend.set_selection_mode(gtk::SelectionMode::None);
    legend.set_column_spacing(4);
    legend.set_row_spacing(2);
    // Equal columns, so the squares line up from row to row.
    legend.set_homogeneous(true);
    legend.set_halign(gtk::Align::Fill);
    legend.set_min_children_per_line(2);
    legend.set_max_children_per_line(3);
    let legend_box = gtk::Box::new(gtk::Orientation::Vertical, 6);
    legend_box.add_css_class("foil-legend");
    // Short, and free to wrap: this line must never set the column's width.
    let legend_title = label("Programs", &["foil-muted", "foil-small"]);
    legend_title.set_wrap(true);
    legend_title.set_tooltip_text(Some(
        "Each program's colour on the globe and the timeline. Click one to follow it.",
    ));
    legend_box.append(&legend_title);
    legend_box.append(&legend);
    inspector.set_legend(&legend_box);
    list.set_legend(&legend_box);
    list.root.set_visible(false);
    left.prepend(&list.root);
    // The window's tracks: drawings (scrolling only when stacked), and the
    // inspector column beside them in the wide layouts.
    let scroll = gtk::ScrolledWindow::new();
    scroll.add_css_class("foil-page");
    scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
    scroll.set_vexpand(true);
    scroll.set_hexpand(true);
    scroll.set_child(Some(&left));
    let main = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    main.append(&scroll);

    // The inspector slides in over the content when it is not a column.
    let drawer_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
    drawer_box.add_css_class("foil-drawer");
    let drawer = gtk::Revealer::new();
    drawer.set_transition_type(gtk::RevealerTransitionType::SlideLeft);
    drawer.set_transition_duration(if animations() { MOTION_MS } else { 0 });
    drawer.set_halign(gtk::Align::End);
    drawer.set_valign(gtk::Align::Fill);
    drawer.set_child(Some(&drawer_box));
    drawer.set_can_target(false);
    let content = gtk::Overlay::new();
    content.set_child(Some(&main));
    content.add_overlay(&drawer);
    content.set_vexpand(true);
    // A click outside the sliding inspector closes it.
    let outside = gtk::GestureClick::new();
    let weak = Rc::downgrade(&app);
    outside.connect_released(move |_, _, _, _| {
        if let Some(app) = weak.upgrade()
            && app.sliding()
            && app.drawer.get()
            && now_us() - app.picked_at.get() > 200_000
        {
            app.close_drawer();
        }
    });
    scroll.add_controller(outside);

    let page = gtk::Box::new(gtk::Orientation::Vertical, 0);
    page.append(&top_bar);
    page.append(&content);

    let keys = keys_panel();
    let prefs = prefs::Prefs::new(&app);
    let overlay = gtk::Overlay::new();
    overlay.set_child(Some(&page));
    overlay.add_overlay(&keys);
    overlay.add_overlay(&prefs.root);
    window.set_content(Some(&overlay));
    let bg_css = gtk::CssProvider::new();
    #[allow(deprecated)]
    gtk::style_context_add_provider_for_display(
        &display,
        &bg_css,
        gtk::STYLE_PROVIDER_PRIORITY_USER + 1,
    );
    let weak = Rc::downgrade(&app);
    gear.connect_clicked(move |_| {
        if let Some(app) = weak.upgrade() {
            app.open_prefs();
        }
    });

    app.w.replace(Some(Widgets {
        window: window.clone(),
        css,
        mark,
        verdict,
        review: review.clone(),
        review_label,
        scan_label,
        scan_btn: scan_btn.clone(),
        drawer,
        drawer_box,
        list,
        net_summary,
        legend,
        legend_key: RefCell::new(String::new()),
        files_summary,
        time_summary,
        unplaced,
        canvases: vec![globe, disc, tl],
        inspector,
        scroll: scroll.clone(),
        keys,
        prefs,
        bg_css,
        opacity: Cell::new(0),
        page: page.clone(),
        gear: gear.clone(),
        main,
        row,
        files_panel,
        time_panel,
        mode: Cell::new(None),
        top_bar,
        top,
        tools,
    }));

    let weak = Rc::downgrade(&app);
    scan_btn.connect_clicked(move |_| {
        if let Some(app) = weak.upgrade() {
            app.scan_toggle();
        }
    });
    let weak = Rc::downgrade(&app);
    review.connect_clicked(move |_| {
        if let Some(app) = weak.upgrade() {
            app.start_review();
        }
    });
    let weak = Rc::downgrade(&app);
    help.connect_clicked(move |_| {
        if let Some(app) = weak.upgrade()
            && let Some(w) = app.w.borrow().as_ref()
        {
            w.keys.set_visible(!w.keys.is_visible());
        }
    });

    // Size classes. The inspector is a column (400 px, 440 from 2000) only
    // when each drawing beside it still gets about 680 px: its minimum
    // diameter with label columns wide enough for a place name. Below
    // 1760 it slides over the drawings; below 1200 the globe and the disc
    // stack, rather than squeeze; at 520 and below it takes the full width.
    let bp = |cond: &str| {
        let b = adw::Breakpoint::new(adw::BreakpointCondition::parse(cond).expect("condition"));
        window.add_breakpoint(b.clone());
        b
    };
    let huge = bp("min-width: 2000px");
    let mid = bp("max-width: 1759px and min-width: 1440px");
    let snug = bp("max-width: 1439px and min-width: 1100px");
    let narrow = bp("max-width: 1099px and min-width: 521px");
    let tiny = bp("max-width: 520px");
    let weak = Rc::downgrade(&app);
    window.connect_current_breakpoint_notify(move |w| {
        let Some(app) = weak.upgrade() else { return };
        let mode = match w.current_breakpoint() {
            Some(b) if b == tiny => Mode::Tiny,
            Some(b) if b == narrow => Mode::Narrow,
            Some(b) if b == mid => Mode::Mid,
            Some(b) if b == snug => Mode::Snug,
            Some(b) if b == huge => Mode::Huge,
            _ => Mode::Wide,
        };
        app.relayout(mode);
        // Breakpoints switch during allocation, where the changed widgets'
        // resize requests are dropped: ask again right after, from each of
        // them, so no frame keeps the old layout at the new size.
        let weak = Rc::downgrade(&app);
        glib::idle_add_local_once(move || {
            if let Some(app) = weak.upgrade() {
                // The page's attention list appears or goes with the size class.
                app.render();
                app.requeue();
            }
        });
    });
    app.relayout(Mode::Wide);
    keyboard(&app, &window);
    app.apply_theme();
    watch_theme(&app);
    app.render();
    app.kick();
    poll(&app);
    demo_steps(&app);
    app
}

/// `FOIL_DEMO_PICK`: steps to play on start (for checks and screenshots), separated by `;`:
/// `place:<label>`, `port:<key>`, `folder:<path>`, `scan:<n>`, `bucket:<n>`,
/// `sig`, `focus:<same forms>`, `shot:<png path>` (the whole page),
/// `window:<png path>` (the window as shown, overlays included), `quit`,
/// `verdict` (a click on the verdict), or a key: `a`, `e`, `r`, `u`,
/// `right`, `esc`, `?`, `tab`, `enter`.
fn demo_steps(app: &Rc<App>) {
    let Ok(steps) = std::env::var("FOIL_DEMO_PICK") else {
        return;
    };
    let weak = Rc::downgrade(app);
    glib::spawn_future_local(async move {
        // Live: wait for the first model of this machine.
        for _ in 0..80 {
            match weak.upgrade() {
                Some(a)
                    if a.demo || a.model.borrow().verdict.text != demo::empty().verdict.text =>
                {
                    break;
                }
                None => return,
                _ => {}
            }
            glib::timeout_future(Duration::from_millis(100)).await;
        }
        for step in steps.split(';').map(str::trim) {
            if let Some(ms) = step.strip_prefix("wait:") {
                let ms = ms.parse().unwrap_or(500);
                glib::timeout_future(Duration::from_millis(ms)).await;
                continue;
            }
            let Some(app) = weak.upgrade() else { return };
            demo_step(&app, step);
        }
    });
}

/// The whole page, past the fold, rendered to a PNG.
fn page_shot(app: &App, path: &str) {
    let w = app.w.borrow();
    let Some(page) = w.as_ref().and_then(|w| w.scroll.child()).and_then(|c| {
        if c.is::<gtk::Viewport>() {
            c.first_child()
        } else {
            Some(c)
        }
    }) else {
        return;
    };
    // Lay the page out at the window's width now: a hidden window gets no
    // frames to do it.
    let width = w.as_ref().map_or(page.width(), |w| w.window.width());
    let (_, nat, _, _) = page.measure(gtk::Orientation::Vertical, width);
    page.allocate(width, nat, -1, None);
    let (pw, ph) = (width as f64, nat as f64);
    let paint = gtk::WidgetPaintable::new(Some(&page));
    let snap = gtk::Snapshot::new();
    // The page has no background of its own.
    let bg = app.tones.get().bg;
    snap.append_color(
        &gtk::gdk::RGBA::new(bg.0 as f32, bg.1 as f32, bg.2 as f32, 1.0),
        &gtk::graphene::Rect::new(0.0, 0.0, pw as f32, ph as f32),
    );
    paint.snapshot(&snap, pw, ph);
    let Some(node) = snap.to_node() else { return };
    let r = gtk::gsk::CairoRenderer::new();
    if r.realize_for_display(&gtk::prelude::WidgetExt::display(&page))
        .is_ok()
    {
        let tex = r.render_texture(&node, None);
        let _ = tex.save_to_png(path);
        r.unrealize();
    }
}

/// The window as it is on screen, overlays included, at its own size.
fn window_shot(app: &App, path: &str) {
    let w = app.w.borrow();
    let Some(w) = w.as_ref() else { return };
    let Some(content) = w.window.content() else {
        return;
    };
    let (pw, ph) = (content.width() as f32, content.height() as f32);
    let paint = gtk::WidgetPaintable::new(Some(&content));
    let snap = gtk::Snapshot::new();
    // FOIL_SHOT_BACKDROP: a busy desktop behind the window, to judge a
    // translucent background (without the compositor's blur).
    if std::env::var_os("FOIL_SHOT_BACKDROP").is_some() {
        let colours = [
            (0.85, 0.30, 0.25),
            (0.95, 0.80, 0.20),
            (0.25, 0.65, 0.35),
            (0.20, 0.45, 0.90),
            (0.90, 0.90, 0.90),
            (0.55, 0.25, 0.75),
        ];
        snap.push_clip(&gtk::graphene::Rect::new(0.0, 0.0, pw, ph));
        let band = 46.0f32;
        let mut i = 0usize;
        let mut x = -ph;
        while x < pw {
            let (r, g, b) = colours[i % colours.len()];
            snap.save();
            snap.translate(&gtk::graphene::Point::new(x, 0.0));
            snap.rotate(-30.0);
            snap.append_color(
                &gtk::gdk::RGBA::new(r, g, b, 1.0),
                &gtk::graphene::Rect::new(0.0, -ph, band, 3.0 * ph),
            );
            snap.restore();
            x += band;
            i += 1;
        }
        snap.pop();
    }
    let bg = app.tones.get().bg;
    let alpha = if std::env::var_os("FOIL_SHOT_BACKDROP").is_some() {
        w.opacity.get().clamp(1, 100) as f32 / 100.0
    } else {
        1.0
    };
    snap.append_color(
        &gtk::gdk::RGBA::new(bg.0 as f32, bg.1 as f32, bg.2 as f32, alpha),
        &gtk::graphene::Rect::new(0.0, 0.0, pw, ph),
    );
    paint.snapshot(&snap, pw as f64, ph as f64);
    let Some(node) = snap.to_node() else { return };
    let r = gtk::gsk::CairoRenderer::new();
    if r.realize_for_display(&gtk::prelude::WidgetExt::display(&content))
        .is_ok()
    {
        let tex = r.render_texture(&node, None);
        let _ = tex.save_to_png(path);
        r.unrealize();
    }
    eprintln!("window shot {path}: {}x{}", pw, ph);
}

fn demo_step(app: &Rc<App>, step: &str) {
    let parse = parse_target;
    {
        match step {
            "a" => app.explain(),
            "e" => {
                app.key_action("e");
            }
            "right" => {
                app.key_action("→");
            }
            "u" => {
                if !app.key_action("u") {
                    app.undo_review();
                }
            }
            "r" => app.start_review(),
            "b" | "c" | "s" | "k" | "y" | "n" => {
                app.key_action(step);
            }
            "esc" => escape(app),
            "verdict" => app.open_overview(),
            "tab" => app.cycle(false),
            "enter" => app.enter(),
            "space" => app.scan_toggle(),
            "?" => {
                if let Some(w) = app.w.borrow().as_ref() {
                    w.keys.set_visible(true);
                }
            }
            s if s.starts_with("focus:") => {
                app.focus.replace(parse(&s[6..]));
                app.focus_visible.set(true);
                app.render();
            }
            s if s.starts_with("shot:") => page_shot(app, &s[5..]),
            s if s.starts_with("window:") => window_shot(app, &s[7..]),
            "prefs" => app.open_prefs(),
            "prefs-agents" => {
                if let Some(w) = app.w.borrow().as_ref() {
                    w.prefs.show_agents();
                }
            }
            s if s.starts_with("agent:") => {
                let choice = match &s[6..] {
                    "off" => Some(model::AgentChoice::Off),
                    "auto" => Some(model::AgentChoice::Auto),
                    id => crate::settings::AGENT_IDS
                        .iter()
                        .find(|a| **a == id)
                        .map(|a| model::AgentChoice::Use(a)),
                };
                if let Some(c) = choice {
                    app.act(Action::SetSetting(model::Setting::Agent(c)));
                }
            }
            s if s.starts_with("hl:") => app.toggle_hl(&s[3..]),
            s if s.starts_with("opacity:") => {
                if let Ok(p) = s[8..].parse() {
                    app.act(Action::SetSetting(model::Setting::BackgroundOpacity(p)));
                }
            }
            // As GTK does for Tab: focus moves on, and rings may show.
            "gtab" => {
                if let Some(w) = app.w.borrow().as_ref() {
                    app.nav_key.set(true);
                    w.window.child_focus(gtk::DirectionType::TabForward);
                    w.window.set_focus_visible(true);
                }
            }
            // As GTK does while Alt is held: on the "?" button that has
            // focus, without the keyboard having moved it there.
            "alt" => {
                if let Some(w) = app.w.borrow().as_ref() {
                    app.nav_key.set(false);
                    if let Some(help) = w.gear.prev_sibling() {
                        help.grab_focus();
                    }
                    w.window.set_mnemonics_visible(true);
                    w.window.set_focus_visible(true);
                }
            }
            "quit" => {
                if let Some(w) = app.w.borrow().as_ref() {
                    w.window.close();
                }
            }
            s if s.starts_with("hover:") => {
                app.hover.replace(parse(&s[6..]));
                app.queue_draw();
            }
            s => {
                if let Some(t) = parse(s) {
                    app.pick(t);
                }
            }
        }
    }
}

fn keys_panel() -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
    b.add_css_class("foil-keys");
    b.set_halign(gtk::Align::Center);
    b.set_valign(gtk::Align::Center);
    b.set_visible(false);
    b.append(&label("Keys", &["foil-h2"]));
    let grid = gtk::Grid::new();
    grid.set_column_spacing(24);
    grid.set_row_spacing(4);
    let keys = [
        ("Tab  Shift+Tab", "move between things"),
        ("Enter", "open, or do the first action"),
        ("Esc", "back, or close the side panel"),
        ("Space", "scan now, or stop the scan"),
        ("r", "review what needs attention, one by one"),
        ("e", "mark a port as expected, or flag it again"),
        ("→", "skip, during a review"),
        ("u", "undo the last decision of a review"),
        ("a", "ask for a second opinion on the selection"),
        ("0", "globe back to its home view"),
        ("f", "add a folder to scan"),
        (",", "settings"),
        ("?", "show or hide these keys"),
        ("q", "quit"),
    ];
    for (i, (k, what)) in keys.iter().enumerate() {
        grid.attach(&label(k, &["foil-strong"]), 0, i as i32, 1, 1);
        grid.attach(&label(what, &["foil-muted"]), 1, i as i32, 1, 1);
    }
    b.append(&grid);
    let hint = label(
        "Click a place on the globe, a slice of the disc or a moment on the timeline to see it in the side panel.",
        &["foil-muted", "foil-small"],
    );
    hint.set_wrap(true);
    hint.set_max_width_chars(52);
    hint.set_margin_top(8);
    b.append(&hint);
    b
}

fn keyboard(app: &Rc<App>, window: &adw::ApplicationWindow) {
    use gtk::gdk::Key;
    let keys = gtk::EventControllerKey::new();
    keys.set_propagation_phase(gtk::PropagationPhase::Capture);
    let weak = Rc::downgrade(app);
    let win = window.clone();
    keys.connect_key_pressed(move |_, key, _, state| {
        let Some(app) = weak.upgrade() else {
            return glib::Propagation::Proceed;
        };
        app.nav_key.set(matches!(
            key,
            Key::Tab
                | Key::KP_Tab
                | Key::ISO_Left_Tab
                | Key::Left
                | Key::Right
                | Key::Up
                | Key::Down
                | Key::KP_Left
                | Key::KP_Right
                | Key::KP_Up
                | Key::KP_Down
        ));
        if state.intersects(gtk::gdk::ModifierType::ALT_MASK | gtk::gdk::ModifierType::SUPER_MASK) {
            return glib::Propagation::Proceed;
        }
        // The settings sheet has the keys while it is open: Tab, the arrows
        // and Space work its controls.
        if app.prefs_open() {
            return match key {
                Key::Escape | Key::comma => {
                    app.close_prefs();
                    glib::Propagation::Stop
                }
                _ => glib::Propagation::Proceed,
            };
        }
        let ctrl = state.contains(gtk::gdk::ModifierType::CONTROL_MASK);
        let keys_open = app.w.borrow().as_ref().is_some_and(|w| w.keys.is_visible());
        let set_keys = |on: bool| {
            if let Some(w) = app.w.borrow().as_ref() {
                w.keys.set_visible(on);
            }
        };
        match key {
            Key::q | Key::Q => win.close(),
            Key::question => set_keys(!keys_open),
            Key::comma => {
                set_keys(false);
                app.open_prefs();
            }
            Key::Escape if keys_open => set_keys(false),
            _ if ctrl => return glib::Propagation::Proceed,
            Key::Tab | Key::KP_Tab => app.cycle(state.contains(gtk::gdk::ModifierType::SHIFT_MASK)),
            Key::ISO_Left_Tab => app.cycle(true),
            Key::Return | Key::KP_Enter | Key::ISO_Enter => app.enter(),
            Key::Escape => escape(&app),
            Key::space => app.scan_toggle(),
            Key::a | Key::A => app.explain(),
            Key::e | Key::E => {
                app.key_action("e");
            }
            Key::r | Key::R => app.start_review(),
            Key::Right | Key::KP_Right => {
                app.key_action("→");
            }
            Key::u | Key::U => {
                let undo = app.notice.borrow().as_ref().and_then(|n| n.undo.clone());
                match undo {
                    Some(cmd) => {
                        app.notice.replace(None);
                        app.run(cmd);
                    }
                    None => {
                        if !app.key_action("u") {
                            app.undo_review();
                        }
                    }
                }
            }
            Key::f | Key::F => app.pick_folder(),
            Key::_0 | Key::KP_0 => {
                app.globe_home.set(true);
                app.kick();
            }
            Key::o | Key::O => {
                app.key_action("o");
            }
            // Protective actions and their confirmation page.
            Key::b | Key::B => {
                app.key_action("b");
            }
            Key::c | Key::C => {
                app.key_action("c");
            }
            Key::s | Key::S => {
                app.key_action("s");
            }
            Key::k | Key::K => {
                app.key_action("k");
            }
            Key::y | Key::Y => {
                app.key_action("y");
            }
            Key::n | Key::N => {
                app.key_action("n");
            }
            _ => return glib::Propagation::Proceed,
        }
        glib::Propagation::Stop
    });
    window.add_controller(keys);
    // Holding Alt makes GTK show focus rings and mnemonic underlines. Foil
    // has no mnemonics, and a ring belongs to keyboard navigation only.
    window.connect_mnemonics_visible_notify(|w| {
        if w.is_mnemonics_visible() {
            w.set_mnemonics_visible(false);
        }
    });
    let weak = Rc::downgrade(app);
    window.connect_focus_visible_notify(move |w| {
        if !w.gets_focus_visible() {
            return;
        }
        let (weak, w) = (weak.clone(), w.clone());
        // After every key handler has seen the key.
        glib::idle_add_local_once(move || {
            if let Some(app) = weak.upgrade()
                && !app.nav_key.get()
            {
                w.set_focus_visible(false);
            }
        });
    });
}

/// Esc: out of a review, then the selection, then the sliding inspector.
fn escape(app: &App) {
    // While the agent writes, Esc stops the question, not the selection.
    if app.asking() {
        app.act(Action::CancelExplain);
    } else if app.notice.borrow().is_some() {
        app.notice.replace(None);
        app.render();
    } else if app.triage.borrow().is_some() {
        app.back();
    } else if app.sel.borrow().is_some() {
        if app.sliding() {
            app.close_drawer();
        } else {
            app.select(None);
        }
    } else if app.sliding() && app.drawer.get() {
        app.close_drawer();
    } else {
        app.focus.replace(None);
        app.render();
    }
}

/// A target from a link or a check step: `port:<key>`, `folder:<path>`, …
fn parse_target(s: &str) -> Option<Target> {
    let (kind, rest) = s.split_once(':').unwrap_or((s, ""));
    Some(match kind {
        "place" => Target::Place(rest.into()),
        "port" => Target::Port(rest.into()),
        "folder" => Target::Folder(rest.into()),
        "scan" => Target::Scan(rest.parse().ok()?),
        "bucket" => Target::Bucket(rest.parse().ok()?),
        "sig" => Target::Signatures,
        _ => return None,
    })
}

fn target_uri(t: &Target) -> String {
    match t {
        Target::Place(l) => format!("place:{l}"),
        Target::Port(k) => format!("port:{k}"),
        Target::Folder(p) => format!("folder:{p}"),
        Target::Scan(i) => format!("scan:{i}"),
        Target::Bucket(i) => format!("bucket:{i}"),
        Target::Signatures => "sig".into(),
    }
}

/// The verdict with each named thing as a link.
fn verdict_markup(pieces: &[attention::Piece]) -> String {
    use attention::Piece;
    let esc = |s: &str| glib::markup_escape_text(s).to_string();
    pieces
        .iter()
        .map(|p| match p {
            Piece::Text(t) => esc(t),
            Piece::Link(t, target) => {
                format!("<a href=\"{}\">{}</a>", esc(&target_uri(target)), esc(t))
            }
            Piece::More(t) => format!("<a href=\"overview\">{}</a>", esc(t)),
        })
        .collect()
}

fn watch_theme(app: &Rc<App>) {
    let pending = Rc::new(Cell::new(false));
    for dir in theme::watch_dirs() {
        let Ok(monitor) = gio::File::for_path(&dir)
            .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        else {
            continue;
        };
        let weak = Rc::downgrade(app);
        let pending = pending.clone();
        monitor.connect_changed(move |_, _, _, _| {
            if pending.replace(true) {
                return;
            }
            let weak = weak.clone();
            let pending = pending.clone();
            // Omarchy swaps the whole theme directory; wait for it to settle.
            glib::timeout_add_local_once(Duration::from_millis(300), move || {
                pending.set(false);
                if let Some(app) = weak.upgrade() {
                    app.apply_theme();
                    app.render();
                }
            });
        });
        app.monitors.borrow_mut().push(monitor);
    }
}

/// Re-read the live model while the window is shown: every 2 s, or twice a
/// second while a scan runs. Nothing happens while the window is hidden.
fn poll(app: &Rc<App>) {
    if app.demo {
        return;
    }
    app.reload();
    let weak = Rc::downgrade(app);
    let tick = Rc::new(Cell::new(0u32));
    let seen = Rc::new(Cell::new(model::revision()));
    glib::timeout_add_local(Duration::from_millis(150), move || {
        let Some(app) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        let shown = app
            .w
            .borrow()
            .as_ref()
            .is_some_and(|w| w.window.is_visible() && !w.window.is_suspended());
        let running = matches!(app.model.borrow().scan, ScanState::Running { .. });
        let n = tick.get().wrapping_add(1);
        tick.set(n);
        let rev = model::revision();
        let changed = rev != seen.get();
        seen.set(rev);
        // The agent's answer streams in: follow it closely. Otherwise a few
        // times a second is plenty.
        let asking = app.asking();
        if shown && (changed || (running || asking) && n.is_multiple_of(2) || n.is_multiple_of(13))
        {
            app.reload();
        }
        glib::ControlFlow::Continue
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the drawings' area sits in the window, and each drawing within
    /// it (scrolling it, when stacked, is not moving it), in whole pixels.
    fn geometry(app: &App) -> Vec<(i32, i32, i32, i32)> {
        let w = app.w.borrow();
        let Some(w) = w.as_ref() else { return vec![] };
        // The content inside the scrolling viewport, not the viewport.
        let Some(area) = w
            .scroll
            .child()
            .and_then(|v| v.downcast::<gtk::Viewport>().ok())
            .and_then(|v| v.child())
        else {
            return vec![];
        };
        std::iter::once(w.scroll.compute_bounds(&w.window))
            .chain(w.canvases.iter().map(|c| c.compute_bounds(&area)))
            .flatten()
            .map(|b| {
                (
                    b.x().round() as i32,
                    b.y().round() as i32,
                    b.width().round() as i32,
                    b.height().round() as i32,
                )
            })
            .collect()
    }

    fn pump(ms: u64) {
        let ctx = glib::MainContext::default();
        let end = std::time::Instant::now() + Duration::from_millis(ms);
        while std::time::Instant::now() < end {
            while ctx.iteration(false) {}
            std::thread::sleep(Duration::from_millis(4));
        }
    }

    /// The drawings never move or change size because of what the inspector
    /// shows: not while an answer streams, not when the selection
    /// changes. Needs a display; skipped without one.
    #[test]
    fn drawings_hold_still_while_an_agent_answers_and_selection_changes() {
        // It opens a real window for half a minute: only on an offscreen or
        // virtual display, never on someone's desktop by surprise.
        let offscreen = matches!(
            std::env::var("GDK_BACKEND").as_deref(),
            Ok("broadway") | Ok("x11")
        );
        if !offscreen && std::env::var_os("FOIL_GEOMETRY_TEST").is_none() {
            eprintln!("geometry check skipped: set GDK_BACKEND=broadway (or x11 under Xvfb)");
            return;
        }
        if gtk::init().is_err() {
            eprintln!("no display: geometry check skipped");
            return;
        }
        let gapp = adw::Application::builder()
            .application_id("com.cpointlabs.Foil.GeometryTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        let failures = Rc::new(RefCell::new(Vec::<String>::new()));
        let checked = Rc::new(Cell::new(0));
        let (f, n) = (failures.clone(), checked.clone());
        gapp.connect_activate(move |gapp| {
            let app = build_with(gapp, Some("1".into()));
            let window = app.w.borrow().as_ref().map(|w| w.window.clone());
            let Some(window) = window else { return };
            window.present();
            pump(800);
            for (ww, hh) in [(1800, 950), (1250, 800), (800, 900)] {
                // A minimum size, so a small offscreen display cannot clamp it.
                window.set_size_request(ww, hh);
                window.set_default_size(ww, hh);
                // Let the resize land and the layout settle.
                let mut base = geometry(&app);
                for _ in 0..40 {
                    pump(250);
                    let g = geometry(&app);
                    if g == base && window.width() == ww {
                        break;
                    }
                    base = g;
                }
                let got = window.width();
                if got != ww {
                    f.borrow_mut()
                        .push(format!("asked for {ww} wide, got {got}"));
                }
                let check = |when: &str| {
                    let g = geometry(&app);
                    n.set(n.get() + 1);
                    if g != base {
                        f.borrow_mut()
                            .push(format!("{ww}x{hh} {when}: {base:?} -> {g:?}"));
                    }
                };
                app.start_review();
                pump(300);
                check("review");
                app.explain();
                pump(300);
                check("asking");
                pump(1500);
                check("streaming");
                pump(5000);
                check("answered");
                let place = app.model.borrow().places.first().map(|p| p.label.clone());
                if let Some(p) = place {
                    app.select(Some(Target::Place(p)));
                    pump(300);
                    check("place selected");
                }
                let folder = app.model.borrow().folders.first().map(|f| f.path.clone());
                if let Some(p) = folder {
                    app.select(Some(Target::Folder(p)));
                    pump(300);
                    check("folder selected");
                }
                app.triage.replace(None);
                app.select(None);
                pump(300);
                check("nothing selected");
            }
            window.close();
            gapp.quit();
        });
        gapp.run_with_args::<&str>(&[]);
        assert!(failures.borrow().is_empty(), "{:#?}", failures.borrow());
        assert!(checked.get() >= 21, "only {} checks ran", checked.get());
    }
}
