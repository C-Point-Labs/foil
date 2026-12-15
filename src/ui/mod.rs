//! The window: "Atlas". A globe of where this machine talks to, a disc of
//! the scanned folders, the last 24 hours, and an inspector on the right.
//!
//! The interface only reads a `model::Model` and sends `model::Action`s.
//! `FOIL_DEMO=1` (or `threat`, `scan`, `gaps`, `uncounted`) shows the fixed mock-up model.

mod canvas;
mod demo;
mod disc;
mod globe;
mod inspector;
mod labels;
mod text;
mod timeline;

use crate::model::{self, Action, Model, ScanState, Subject};
use crate::status::Level;
use crate::theme::{self, Rgb, Tones};
use adw::prelude::*;
use canvas::Canvas;
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

const APP_ID: &str = "com.cpointlabs.Foil";
/// Selection crossfade, and how long a new arc takes to draw in.
const FADE_US: i64 = 150_000;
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
    Wide,
    Mid,
    Narrow,
}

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
    /// When each place's arc started drawing in.
    arcs: RefCell<HashMap<String, i64>>,
    /// The scan sweep as drawn, easing towards the model's fraction.
    pub sweep: Cell<f64>,
    /// Claude's latest answer, and what it was about.
    answer: RefCell<Option<(Option<Target>, String)>>,
    asking: Cell<u32>,
    ticking: Cell<bool>,
    w: RefCell<Option<Widgets>>,
    monitors: RefCell<Vec<gio::FileMonitor>>,
}

struct Widgets {
    window: adw::ApplicationWindow,
    scroll: gtk::ScrolledWindow,
    css: gtk::CssProvider,
    mark: gtk::Label,
    verdict: gtk::Label,
    scan_label: gtk::Label,
    net_summary: gtk::Label,
    files_summary: gtk::Label,
    time_summary: gtk::Label,
    unplaced: gtk::FlowBox,
    canvases: Vec<Canvas>,
    inspector: inspector::Inspector,
    keys: gtk::Box,
    main: gtk::Box,
    left: gtk::Box,
    row: gtk::Box,
    files_panel: gtk::Box,
    time_panel: gtk::Box,
    mode: Cell<Option<Mode>>,
}

pub fn run() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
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
fn animations() -> bool {
    std::env::var_os("FOIL_STILL").is_none()
        && gtk::Settings::default().is_none_or(|s| s.is_gtk_enable_animations())
}

fn now_us() -> i64 {
    glib::monotonic_time()
}

impl App {
    /// Click or Enter on a thing: select it, or deselect it when selected.
    pub fn pick(&self, t: Target) {
        let same = self.sel.borrow().as_ref() == Some(&t);
        self.focus.replace(Some(t.clone()));
        self.focus_visible.set(false);
        self.select(if same { None } else { Some(t) });
    }

    pub fn select(&self, t: Option<Target>) {
        if *self.sel.borrow() == t {
            return;
        }
        let old = self.sel.replace(t);
        self.prev_sel.replace(old);
        self.fade_start.set(now_us());
        self.render();
        self.kick();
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

    fn moving(&self) -> bool {
        let now = now_us();
        now - self.fade_start.get() < FADE_US + 16_000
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
        v.extend(m.open_ports.iter().map(|p| Target::Port(p.key.clone())));
        v.extend((0..m.timeline.scans.len()).map(Target::Scan));
        if !m.timeline.signature_updates.is_empty() {
            v.push(Target::Signatures);
        }
        v
    }

    /// One line about a thing, for tooltips.
    pub fn describe(&self, t: &Target) -> String {
        inspector::describe(&self.model.borrow(), t)
    }

    // ------------------------------------------------------------ actions

    pub fn act(&self, action: Action) {
        let about = self.sel.borrow().clone();
        if let Action::Explain(_) = action {
            let ticket = self.asking.get() + 1;
            self.asking.set(ticket);
            self.answer
                .replace(Some((about.clone(), "Asking Claude…".into())));
            self.render();
        }
        if self.demo {
            let answer = demo::apply(&mut self.model.borrow_mut(), &action);
            if let Some(text) = answer {
                self.answer.replace(Some((about, text)));
            }
            if matches!(action, Action::Scan(_)) {
                self.sweep.set(0.0);
                demo::run_scan(self.self_weak());
            }
            self.after_change();
            return;
        }
        let weak = self.self_weak();
        let ticket = self.asking.get();
        glib::spawn_future_local(async move {
            let explain = matches!(action, Action::Explain(_));
            let result = gio::spawn_blocking(move || perform(action))
                .await
                .unwrap_or_else(|_| Err("Foil could not do that.".into()));
            let Some(app) = weak.upgrade() else { return };
            if explain && app.asking.get() == ticket {
                let text = match result {
                    Ok(Some(t)) => t,
                    Ok(None) => "Handed to Claude in a terminal.".into(),
                    Err(e) => e,
                };
                app.answer.replace(Some((about, text)));
            }
            app.reload();
        });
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

    /// Enter: open the focused thing, or run the selection's Enter action.
    fn enter(&self) {
        let focus = self.focus.borrow().clone();
        if focus.is_some() && focus != *self.sel.borrow() {
            self.select(focus);
            return;
        }
        let sel = self.sel.borrow().clone();
        if let Some(t) = sel {
            let d = inspector::detail(&self.model.borrow(), &t);
            if let Some(a) = d.and_then(|d| d.actions.into_iter().find(|a| a.key == "Enter")) {
                self.act(a.action);
            }
        }
    }

    fn explain(&self) {
        let subject = match self.sel.borrow().clone() {
            Some(t) => inspector::subject(&self.model.borrow(), &t),
            None => Subject::Overview,
        };
        self.act(Action::Explain(subject));
    }

    fn toggle_expected(&self) {
        let Some(Target::Port(key)) = self.sel.borrow().clone() else {
            return;
        };
        let expected = self
            .model
            .borrow()
            .open_ports
            .iter()
            .find(|p| p.key == key)
            .is_some_and(|p| p.expected);
        self.act(Action::SetExpected {
            key,
            expected: !expected,
        });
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
        let (glyph, class) = match m.verdict.level {
            Level::Ok => ("●", "ok"),
            Level::Warn => ("▲", "warn"),
            Level::Bad => ("■", "bad"),
        };
        w.mark.set_label(glyph);
        w.mark.set_css_classes(&["foil-mark", class]);
        w.verdict.set_label(&m.verdict.text);
        w.verdict.set_tooltip_text(Some(&m.verdict.text));
        let running = matches!(m.scan, ScanState::Running { .. });
        w.scan_label
            .set_label(if running { "Stop scan" } else { "Scan now" });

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
        let answer = self.answer.borrow().clone().filter(|(about, _)| {
            about.is_none() && self.sel.borrow().is_none() || *about == *self.sel.borrow()
        });
        w.inspector.show(
            self,
            &m,
            self.sel.borrow().as_ref(),
            self.focus
                .borrow()
                .as_ref()
                .filter(|_| self.focus_visible.get()),
            answer.map(|a| a.1),
        );
        drop(m);
        for c in &w.canvases {
            c.queue_resize();
            c.queue_draw();
        }
    }

    fn apply_theme(&self) {
        let (palette, _) = theme::load_active();
        self.tones.set(Tones::from_palette(&palette));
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

    fn relayout(&self, mode: Mode) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        if w.mode.get() == Some(mode) {
            return;
        }
        w.mode.set(Some(mode));
        let insp = w.inspector.root.clone();
        if let Some(parent) = insp.parent().and_downcast::<gtk::Box>() {
            parent.remove(&insp);
        }
        insp.remove_css_class("rule-left");
        insp.remove_css_class("rule-top");
        if mode == Mode::Wide {
            w.main.append(&insp);
            insp.add_css_class("rule-left");
            insp.set_size_request(336, -1);
            insp.set_hexpand(false);
        } else {
            w.left.insert_child_after(&insp, Some(&w.row));
            insp.add_css_class("rule-top");
            insp.set_size_request(-1, -1);
            insp.set_hexpand(true);
        }
        let narrow = mode == Mode::Narrow;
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

/// Carry out an action in the live data layer. Returns Claude's answer for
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

fn panel_header(title: &str) -> (gtk::Box, gtk::Label) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    row.append(&label(title, &["foil-strong", "foil-bold"]));
    let summary = label("", &["foil-muted", "foil-tnum"]);
    summary.set_hexpand(true);
    summary.set_xalign(1.0);
    summary.set_ellipsize(gtk::pango::EllipsizeMode::End);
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
        arcs: RefCell::new(HashMap::new()),
        sweep: Cell::new(0.0),
        answer: RefCell::new(None),
        asking: Cell::new(0),
        ticking: Cell::new(false),
        w: RefCell::new(None),
        monitors: RefCell::new(Vec::new()),
    });
    SELF.with(|s| s.replace(Rc::downgrade(&app)));

    let display = gtk::gdk::Display::default().expect("a display");
    let css = gtk::CssProvider::new();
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
    }

    // Top bar: icon, verdict, scan.
    let top = gtk::Box::new(gtk::Orientation::Horizontal, 16);
    top.add_css_class("foil-top");
    top.append(&crate::icons::app_icon(20));
    let mark = label("●", &["foil-mark", "ok"]);
    mark.update_property(&[gtk::accessible::Property::Label("Verdict")]);
    top.append(&mark);
    let verdict = label("", &["foil-strong"]);
    verdict.set_hexpand(true);
    verdict.set_wrap(true);
    verdict.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    verdict.set_max_width_chars(1);
    top.append(&verdict);
    let scan_btn = gtk::Button::new();
    scan_btn.add_css_class("foil-b");
    scan_btn.add_css_class("pri");
    scan_btn.set_focus_on_click(false);
    scan_btn.set_valign(gtk::Align::Center);
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let scan_label = gtk::Label::new(Some("Scan now"));
    inner.append(&scan_label);
    inner.append(&label("Space", &["foil-key"]));
    scan_btn.set_child(Some(&inner));
    top.append(&scan_btn);

    // The three drawings.
    let globe = Canvas::new(
        &app,
        Rc::new(globe::Globe::default()),
        "A globe showing where this machine's connections go",
    );
    let disc = Canvas::new(
        &app,
        Rc::new(disc::Disc),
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
    files_panel.append(&h);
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
    let main = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    main.append(&left);

    let scroll = gtk::ScrolledWindow::new();
    scroll.add_css_class("foil-page");
    scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
    scroll.set_vexpand(true);
    scroll.set_child(Some(&main));

    let page = gtk::Box::new(gtk::Orientation::Vertical, 0);
    page.append(&top);
    page.append(&scroll);

    let keys = keys_panel();
    let overlay = gtk::Overlay::new();
    overlay.set_child(Some(&page));
    overlay.add_overlay(&keys);
    window.set_content(Some(&overlay));

    app.w.replace(Some(Widgets {
        window: window.clone(),
        css,
        mark,
        verdict,

        scan_label,
        net_summary,
        files_summary,
        time_summary,
        unplaced,
        canvases: vec![globe, disc, tl],
        inspector,
        scroll: scroll.clone(),
        keys,
        main,
        left,
        row,
        files_panel,
        time_panel,
        mode: Cell::new(None),
    }));

    let weak = Rc::downgrade(&app);
    scan_btn.connect_clicked(move |_| {
        if let Some(app) = weak.upgrade() {
            app.scan_toggle();
        }
    });

    // Each drawing needs about 550 px of panel to keep its minimum size
    // with a label column on each side (see `labels`). Below 1560 px the
    // inspector goes under the drawings; below 1100 the globe and the disc
    // stack, rather than squeeze.
    let bp = |cond: &str| {
        let b = adw::Breakpoint::new(adw::BreakpointCondition::parse(cond).expect("condition"));
        window.add_breakpoint(b.clone());
        b
    };
    let mid = bp("max-width: 1559px and min-width: 1100px");
    let narrow = bp("max-width: 1099px");
    let weak = Rc::downgrade(&app);
    window.connect_current_breakpoint_notify(move |w| {
        let Some(app) = weak.upgrade() else { return };
        let mode = match w.current_breakpoint() {
            Some(b) if b == narrow => Mode::Narrow,
            Some(b) if b == mid => Mode::Mid,
            _ => Mode::Wide,
        };
        app.relayout(mode);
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
/// `sig`, `focus:<same forms>`, `shot:<png path>` (the whole page), or a
/// key: `a`, `e`, `?`, `tab`, `enter`.
fn demo_steps(app: &Rc<App>) {
    let Ok(steps) = std::env::var("FOIL_DEMO_PICK") else {
        return;
    };
    let parse = |s: &str| -> Option<Target> {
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
    };
    for step in steps.split(';').map(str::trim) {
        match step {
            "a" => app.explain(),
            "e" => app.toggle_expected(),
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
            s if s.starts_with("shot:") => {
                // The whole page, past the fold, rendered to a PNG.
                let path = s[5..].to_string();
                let weak = Rc::downgrade(app);
                glib::timeout_add_local_once(Duration::from_millis(1500), move || {
                    let Some(app) = weak.upgrade() else { return };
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
                    // Lay the page out at the window's width now: a hidden
                    // window gets no frames to do it.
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
                        let _ = tex.save_to_png(&path);
                        r.unrealize();
                    }
                });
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
        ("Esc", "back to the overview"),
        ("Space", "scan now, or stop the scan"),
        ("a", "ask Claude about the selection"),
        ("e", "mark a port as expected"),
        ("?", "show or hide these keys"),
        ("q", "quit"),
    ];
    for (i, (k, what)) in keys.iter().enumerate() {
        grid.attach(&label(k, &["foil-strong"]), 0, i as i32, 1, 1);
        grid.attach(&label(what, &["foil-muted"]), 1, i as i32, 1, 1);
    }
    b.append(&grid);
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
        if state.intersects(gtk::gdk::ModifierType::ALT_MASK | gtk::gdk::ModifierType::SUPER_MASK) {
            return glib::Propagation::Proceed;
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
            Key::Escape if keys_open => set_keys(false),
            _ if ctrl => return glib::Propagation::Proceed,
            Key::Tab | Key::KP_Tab => app.cycle(state.contains(gtk::gdk::ModifierType::SHIFT_MASK)),
            Key::ISO_Left_Tab => app.cycle(true),
            Key::Return | Key::KP_Enter | Key::ISO_Enter => app.enter(),
            Key::Escape => {
                if app.sel.borrow().is_some() {
                    app.select(None);
                } else {
                    app.focus.replace(None);
                    app.render();
                }
            }
            Key::space => app.scan_toggle(),
            Key::a | Key::A => app.explain(),
            Key::e | Key::E => app.toggle_expected(),
            _ => return glib::Propagation::Proceed,
        }
        glib::Propagation::Stop
    });
    window.add_controller(keys);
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
    glib::timeout_add_local(Duration::from_millis(500), move || {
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
        if shown && (running || changed || n.is_multiple_of(4)) {
            app.reload();
        }
        glib::ControlFlow::Continue
    });
}
