//! The window: "Strata". The scanned folders, the running programs and the
//! places this machine talks to as three sheets, one above the other; the
//! last 24 hours under them, and an inspector on the right.
//!
//! The interface only reads a `model::Model` and sends `model::Action`s.
//! `FOIL_DEMO=1` (or a variant: `src/ui/demo.rs`) shows the fixed mock-up model.

mod answer;
mod attention;
mod canvas;
mod card;
mod demo;
mod fit;
mod foot;
mod glyph;
mod inspector;
mod notify;
mod prefs;
mod record;
mod remove;
mod search;
mod signatures;
mod steps;
mod strata;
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
use inspector::{Asker, Cmd, More, Notice, Opinion, Page, Tone};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// How long a scan shows as running at the least (`App::hold_scan`).
const SCAN_SHOWN: Duration = Duration::from_millis(900);

/// Whether the window goes on showing a scan that this machine no longer
/// reports: one asked for here that has not come back (`asked`) or whose
/// end has not been read yet (`unread`), and any scan that has shown for
/// less than `SCAN_SHOWN`.
fn still_scanning(shown_for: Duration, asked: bool, unread: bool) -> bool {
    asked || unread || shown_for < SCAN_SHOWN
}

#[cfg(test)]
mod scan_shown_tests {
    use super::*;

    #[test]
    fn a_scan_over_in_a_moment_still_shows_for_a_while() {
        let ms = Duration::from_millis;
        // Over at once: it shows on, then gives way to how it went.
        assert!(still_scanning(ms(40), false, false));
        assert!(still_scanning(ms(899), false, false));
        assert!(!still_scanning(ms(900), false, false));
        // Not back yet, or its end not read yet: however long it shows.
        assert!(still_scanning(ms(60_000), true, false));
        assert!(still_scanning(ms(60_000), false, true));
    }
}

const APP_ID: &str = "com.cpointlabs.Foil";
/// Selection crossfade, and how long a new arc takes to draw in.
const FADE_US: i64 = MOTION_MS as i64 * 1000;
/// The one duration every transition in the window uses.
pub const MOTION_MS: u32 = 120;
const ARC_US: i64 = 700_000;
/// The least time between two drawings of the whole stage while it changes.
const REDRAW_US: i64 = 22_000;

/// Something drawn that can be selected. Keys are stable across refreshes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    /// A place, by label.
    Place(String),
    /// A folder or subfolder, by path.
    Folder(String),
    /// A moment on the timeline, by its time (seconds since 1970): the
    /// bucket that holds it, so a selection keeps its meaning while the
    /// timeline slides on.
    Bucket(u64),
    /// An open port, by key.
    Port(String),
    /// A finished scan, by when it ran (seconds since 1970).
    Scan(u64),
    Signatures,
    /// One remote address of a place, by address.
    Address(String),
    /// A file in quarantine, by its id.
    Quarantined(String),
    /// One check behind the verdict (no scanner, the firewall off, the city
    /// database missing): its page says what is wrong and offers the fix.
    Check(crate::status::Kind),
    /// What Foil did: every scan with what set it off, newest first.
    Activity,
    /// One thing Foil did, by when (seconds since 1970): a mark on the
    /// timeline's own lane.
    Did(u64),
    /// What Foil checks and how, and what it does not.
    Coverage,
    /// A running program, by `procs::Program::key`.
    Process(String),
    /// Every running program, those with a sign first.
    Programs,
    /// The network sheet as a list: every place, the open ports, what
    /// Foil blocked.
    Network,
    /// The files sheet as a list: the scanned folders, the last scan, the
    /// quarantine.
    Files,
    /// Foil itself: which one this is, what it did and checks, updating
    /// and removing it.
    Foil,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The drawings fill the window; what is picked gets a card at the
    /// thing itself.
    Wide,
    /// No room beside a thing: the drawings keep their size, the page
    /// scrolls, and the card is a band between the stage and the timeline.
    Narrow,
    /// So narrow that the top bar's key hints give way too.
    Tiny,
}

impl Mode {
    /// The page scrolls and the card is a band.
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
    /// The pages passed on the way to this one, by rows in the side panel:
    /// where Esc goes back to, the last first.
    trail: RefCell<Vec<Target>>,
    fade_start: Cell<i64>,
    pub focus: RefCell<Option<Target>>,
    /// The focus ring shows after keyboard use, not after a click.
    focus_visible: Cell<bool>,
    pub hover: RefCell<Option<Target>>,
    pub tones: Cell<Tones>,
    /// Colours for programs and folders, from the theme.
    pub cats: RefCell<theme::Categories>,
    /// The program whose page is open, as Foil last saw it running: its
    /// page stays when it stops.
    last_seen: RefCell<Option<crate::procs::Program>>,
    /// The colours are the strong ones (a setting), not the theme's.
    vivid: Cell<bool>,
    /// The program picked in the legend: its arcs and its part of the
    /// timeline stay, the rest dims. Let go when the program leaves the
    /// legend, and on Esc.
    pub hl: RefCell<Option<String>>,
    /// When each place's arc started drawing in.
    arcs: RefCell<HashMap<String, i64>>,
    /// The scan sweep as drawn, easing towards the model's fraction.
    pub sweep: Cell<f64>,
    /// A question that went to an agent in a terminal (none answers in Foil).
    handed: RefCell<Option<Subject>>,
    /// The agent's sign-in is open in a terminal: this question is asked
    /// again when the window is active again.
    signing_in: RefCell<Option<Subject>>,
    /// A protective action waiting for the user's yes.
    asked: RefCell<Option<inspector::Asked>>,
    /// What just happened, with an Undo when it can be taken back.
    notice: RefCell<Option<Notice>>,
    /// How many notices were told: the same words said again are news.
    told: Cell<u32>,
    /// The second opinion about everything shows under the stage: asked
    /// for, and not yet put away with Esc.
    overall: Cell<bool>,
    /// What the card is about now: the thing picked, or the one a review
    /// stands at.
    anchor: RefCell<Option<Target>>,
    /// What is typed in the search field under the stage, while it is open.
    search: RefCell<Option<String>>,
    /// A model is being read off the main thread; another is wanted after it.
    reloading: Cell<bool>,
    reload_again: Cell<bool>,
    /// Each read of the model is numbered; an older one never replaces a newer.
    reload_seq: Cell<u64>,
    applied_seq: Cell<u64>,
    /// The minute (since 1970) the window was last brought up to date in.
    shown_minute: Cell<u64>,
    /// The page the window was started on (`foil --show PAGE`), until the
    /// first model is read: only then is there something to show on it.
    start_page: RefCell<Option<String>>,
    /// What the drawings' labels were last sized for (see `after_change`).
    layout_key: RefCell<String>,
    /// A scan was running at the last model: its end gets a notice.
    scan_was_running: Cell<bool>,
    /// The open threats last seen, to tell a new one (`notify::new_threats`);
    /// `None` until the first model is in.
    known_threats: RefCell<Option<Vec<String>>>,
    /// The user stopped the scan (its end says so, not "finished").
    scan_stopped: Cell<bool>,
    /// The scan action failed with this sentence.
    scan_error: RefCell<Option<String>>,
    /// Since when the window shows a scan as running (`hold_scan`).
    scan_shown: Cell<Option<Instant>>,
    /// A scan asked for here has not come back yet.
    scan_asked: Cell<bool>,
    /// A scan asked for here has ended: the reading of this machine with
    /// this number, or a later one, shows how it went.
    scan_due: Cell<Option<u64>>,
    /// This machine itself said a scan runs, since the last one was asked
    /// for here: not only the window, which shows it from the click on.
    scan_real: Cell<bool>,
    /// The scan ended by itself: a Stop pressed after that stopped nothing.
    scan_over: Cell<bool>,
    /// The scan was refused and said why: its end has nothing to add.
    scan_quiet: Cell<bool>,
    /// The Omarchy font and Hyprland's rounding, read off the main thread.
    look: RefCell<(Option<String>, Option<u32>)>,
    /// Keyboard focus is on a control of the card, the band or the line
    /// (Tab got there): Enter and Space then press that control.
    in_panel: Cell<bool>,
    /// Folders added in this run that no scan has looked at yet.
    unscanned: RefCell<std::collections::HashSet<String>>,
    ticking: Cell<bool>,
    /// A painter's own animation (the sheets sliding apart) runs until then.
    anim_until: Cell<i64>,
    /// A review of what needs attention, one item at a time.
    triage: RefCell<Option<Triage>>,
    /// Actions waiting to be carried out, one at a time.
    queue: RefCell<std::collections::VecDeque<(Action, Option<Done>)>>,
    busy: Cell<bool>,
    /// When something was last picked.
    picked_at: Cell<i64>,
    /// The last key pressed moves keyboard focus (Tab, an arrow): only then
    /// may a focus ring show. Alt alone must not bring one up.
    nav_key: Cell<bool>,
    /// The dialog that removes Foil, while it is open.
    removing: RefCell<Option<Rc<remove::Remove>>>,
    /// Foil is being removed: the machine is not read any more, so the
    /// window does not report on a Foil that is half gone.
    leaving: Cell<bool>,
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
    /// The scope drawn in the scan button.
    scan_scope: gtk::DrawingArea,
    /// A thin bar along the Scan button's foot while a scan runs.
    scan_bar: gtk::ProgressBar,
    /// Under the stage: the folder and file being scanned, one line.
    scan_where: gtk::Label,
    /// Beside it, while the slow scanner does the work.
    scan_slow: gtk::Label,
    /// Beside it, while files are left out ("3 skipped").
    scan_skipped: gtk::Label,
    /// The card at what is picked, the line under the stage and the band
    /// over it.
    deck: card::Deck,
    /// Over the drawings: where the card and the marks stand.
    over: gtk::Overlay,
    /// The stage and the timeline, one above the other.
    left: gtk::Box,
    legend: gtk::Box,
    /// What `legend` shows now, so it is rebuilt only when that changes.
    legend_key: RefCell<String>,
    time_summary: fit::Facts,
    unplaced: gtk::FlowBox,
    /// What `unplaced` shows now.
    unplaced_key: RefCell<String>,
    /// DB-IP's credit, shown while located places are.
    credit: gtk::Label,
    canvases: Vec<Canvas>,
    keys: gtk::Box,
    prefs: prefs::Prefs,
    /// The window's background, alone: its opacity is a setting.
    bg_css: gtk::CssProvider,
    /// The opacity `bg_css` holds now.
    opacity: Cell<u8>,
    gear: gtk::Button,
    row: gtk::Box,
    time_panel: gtk::Box,
    mode: Cell<Option<Mode>>,
    top_bar: gtk::Box,
    top: gtk::Box,
    tools: gtk::Box,
}

/// A test window (offscreen, or the smoke run): it must not hand itself to
/// a Foil the owner has open, nor notify on their desktop.
fn standalone() -> bool {
    std::env::var_os("FOIL_SMOKE_MS").is_some() || std::env::var_os("FOIL_STANDALONE").is_some()
}

/// Open the window, on `page` when one is given (the same names a click on
/// a notification carries). With a Foil window open already, that one
/// comes forward on the page and this returns.
pub fn run(page: Option<String>) -> glib::ExitCode {
    let page = page.filter(|p| !p.is_empty());
    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(if standalone() {
            gio::ApplicationFlags::NON_UNIQUE
        } else {
            gio::ApplicationFlags::empty()
        })
        .build();
    // A window opened by another Foil since this one was asked for: the
    // page goes there, as a click on a notification would send it.
    if let Some(page) = &page
        && app.register(gio::Cancellable::NONE).is_ok()
        && app.is_remote()
    {
        app.activate_action("show", Some(&page.to_variant()));
        return glib::ExitCode::SUCCESS;
    }
    app.connect_activate(move |gapp| {
        if let Some(w) = gapp.active_window() {
            w.present();
            return;
        }
        let app = build(gapp);
        notifications(gapp, &app);
        if let Some(page) = &page {
            app.start_on(page.clone());
        }
        // A file manager that came after Foil was installed gets its entry
        // (the background watch does the same at login, when it runs).
        if !standalone() && std::env::var_os("FOIL_DEMO").is_none() {
            std::thread::spawn(|| {
                crate::integrate::keep_up();
            });
        }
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

/// What Foil is, in one line, for the About dialog.
const ABOUT: &str = "Security at a glance: a virus scan of your folders, who your computer talks to, and what is open to the network.";

/// The data and programs Foil builds on, with their terms, for the About
/// dialog. DB-IP's licence requires the attribution.
const ABOUT_CREDITS: [(&str, &str); 3] = [
    (
        "Locations: DB-IP",
        "Places on the map come from DB-IP's “IP to City Lite” database, licensed under <a href=\"https://creativecommons.org/licenses/by/4.0/\">Creative Commons Attribution 4.0</a>, which requires naming DB-IP. It is downloaded when Foil is installed or updated without one, unless you left it out, and when you ask. <a href=\"https://db-ip.com\">db-ip.com</a>",
    ),
    (
        "Coastlines: Natural Earth",
        "The map's land comes from Natural Earth's 1:110m land, in the public domain. <a href=\"https://www.naturalearthdata.com\">naturalearthdata.com</a>",
    ),
    (
        "Virus scanner: ClamAV",
        "Foil scans with ClamAV, an open source scanner installed on its own, under the GNU General Public License, version 2. <a href=\"https://www.clamav.net\">clamav.net</a>",
    ),
];

/// What a notification does when clicked (`app.show`, with the page as a
/// target string), and its withdrawal once the window is in front again.
fn notifications(gapp: &adw::Application, app: &Rc<App>) {
    glib::set_application_name("Foil");
    let show = gio::SimpleAction::new("show", Some(glib::VariantTy::STRING));
    let weak = Rc::downgrade(app);
    show.connect_activate(move |_, v| {
        if let Some(app) = weak.upgrade() {
            let uri = v.and_then(|v| v.get::<String>()).unwrap_or_default();
            app.show_from_notification(&uri);
        }
    });
    gapp.add_action(&show);
    let Some(window) = app.w.borrow().as_ref().map(|w| w.window.clone()) else {
        return;
    };
    let g = gapp.clone();
    window.connect_is_active_notify(move |w| {
        if w.is_active() {
            g.withdraw_notification(notify::ID);
            g.withdraw_notification(notify::SETUP_ID);
        }
    });
}

/// Motion follows `gtk-enable-animations`; `FOIL_STILL=1` turns it off too
/// (for screenshots of a window on a hidden workspace, which gets no frames).
/// Slide the drawer in or out. A closed drawer must not take the pointer:
/// at the smallest size it spans the whole window, over the drawings.
/// At rest, where the scan's path stands while one runs: what the window
/// answers to.
const HINT: &str =
    "Click anything for its card. Drag the sheets to turn them, scroll to zoom. Press ? for keys.";
/// The same where a scroll moves the page.
const HINT_STACKED: &str = "Click anything for its card. Drag the sheets to turn them, Ctrl and scroll to zoom. Press ? for keys.";

thread_local! {
    /// The Motion setting in force: transitions and the sheets sliding apart.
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

/// What needs no question of Foil's own.
const UPDATE_SIGNATURES: crate::protect::Act =
    crate::protect::Act::Software(crate::firewall::software::Job::UpdateSignatures);

impl App {
    /// Click or Enter on a thing: select it, or deselect it when selected.
    pub fn pick(&self, t: Target) {
        let t = attention::canonical(&self.model.borrow(), t);
        let same = self.sel.borrow().as_ref() == Some(&t);
        self.picked_at.set(now_us());
        self.in_panel.set(false);
        self.focus.replace(Some(t.clone()));
        self.focus_visible.set(false);
        // Picking something else leaves a review.
        if !same && self.reviewing_other(&t) {
            self.triage.replace(None);
        }
        // A thing on the sheet that lies flat: the sheet stays as it is,
        // and Esc goes back to it.
        if !same
            && let Some(sheet) = self.flat()
            && t != sheet
            && sheet_of(&t) == Some(sheet.clone())
        {
            self.select_from(Some(t), vec![sheet]);
            return;
        }
        self.select(if same { None } else { Some(t) });
    }

    /// A row in the side panel was clicked: open its page, and remember this
    /// one to go back to.
    pub fn follow(&self, t: Target) {
        let t = attention::canonical(&self.model.borrow(), t);
        let from = self.sel.borrow().clone();
        if from.as_ref() == Some(&t) {
            return;
        }
        let mut trail = self.trail.borrow().clone();
        trail.extend(from);
        // Round in a circle (a folder, its program, that folder): back to
        // where it was, not ever deeper.
        if let Some(i) = trail.iter().position(|x| *x == t) {
            trail.truncate(i);
        }
        self.picked_at.set(now_us());
        self.in_panel.set(false);
        self.focus.replace(Some(t.clone()));
        self.focus_visible.set(false);
        if self.reviewing_other(&t) {
            self.triage.replace(None);
        }
        self.select_from(Some(t), trail);
    }

    /// Whether the card about `t` hangs from Foil's icon: Foil's own pages.
    fn hung(&self, t: &Target) -> bool {
        match t {
            Target::Foil | Target::Coverage | Target::Check(_) => true,
            // It has a row on the timeline too, and opens there from there.
            Target::Activity => self.trail.borrow().contains(&Target::Foil),
            _ => false,
        }
    }

    /// The page to go back to, with its name for the back button: the last
    /// on the trail that is still there.
    fn came_from(&self, m: &Model) -> Option<(String, Target)> {
        self.trail.borrow().iter().rev().find_map(|t| {
            let d = inspector::detail(m, t)?;
            let name = match t {
                Target::Programs => "programs".into(),
                Target::Network => "network".into(),
                Target::Files => "files".into(),
                Target::Foil => "Foil".into(),
                _ => d.title,
            };
            Some((name, t.clone()))
        })
    }

    /// A review is on and `t` is not the item it shows.
    fn reviewing_other(&self, t: &Target) -> bool {
        self.triage
            .borrow()
            .as_ref()
            .is_some_and(|tr| tr.current().map(|i| i.target()).as_ref() != Some(t))
    }

    /// A click on bare ground, beside the card: what stood over the
    /// drawings goes away, the settings first. A sheet that lies flat stays
    /// flat. An agent that is writing is left to write.
    pub fn click_away(&self) {
        if self.prefs_open() {
            self.close_prefs();
            return;
        }
        if self.asking() || self.asked.borrow().as_ref().is_some_and(|p| p.busy) {
            return;
        }
        let sheet = self.flat();
        let sel = self.sel.borrow().clone();
        if self.triage.replace(None).is_some() {
            self.select(None);
            self.render();
            return;
        }
        let noticed = self.notice.replace(None).is_some();
        if noticed && sel.is_none() {
            self.render();
        } else if sel.is_some() && sel == sheet {
            // Nothing stands over a plan but the plan itself.
            if self.asked.replace(None).is_some() || noticed {
                self.render();
            }
        } else if sel.is_some() {
            match sheet {
                Some(sheet) => self.select_from(Some(sheet), Vec::new()),
                None => self.select(None),
            }
        } else if self.overall.replace(false) {
            self.render();
        }
    }

    pub fn select(&self, t: Option<Target>) {
        // The same thing again keeps its way back.
        let trail = if *self.sel.borrow() == t {
            self.trail.borrow().clone()
        } else {
            Vec::new()
        };
        self.select_from(t, trail);
    }

    fn select_from(&self, t: Option<Target>, trail: Vec<Target>) {
        self.trail.replace(trail);
        // Looking at something else leaves a question that was not answered.
        if self.asked.borrow().as_ref().is_some_and(|p| !p.busy) {
            self.asked.replace(None);
        }
        let t = t.map(|t| attention::canonical(&self.model.borrow(), t));
        if t.is_some() {
            // A thing was asked for: the settings make way for it.
            self.close_prefs();
        }
        if *self.sel.borrow() == t {
            self.render();
            return;
        }
        self.notice.replace(None);
        // Another thing: its card starts folded.
        if let Some(w) = self.w.borrow().as_ref() {
            w.deck.reset();
        }
        self.last_seen.replace(match &t {
            Some(Target::Process(key)) => self.model.borrow().processes.find(key).cloned(),
            _ => None,
        });
        let old = self.sel.replace(t.clone());
        if self.showing_programs() {
            self.reload();
        }
        self.prev_sel.replace(old);
        self.fade_start.set(now_us());
        self.render();
        // Stacked, the page scrolls: bring what was picked into view, once
        // the page has its new layout.
        if let Some(t) = t.clone()
            && self.stacked()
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
            self.reveal(&t);
        }
    }

    /// Scroll the page so the drawing of `t` (a port's lane, the stage) is
    /// in view.
    fn reveal(&self, t: &Target) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        let (canvas, span) = match t {
            Target::Place(_)
            | Target::Folder(_)
            | Target::Process(_)
            | Target::Programs
            | Target::Network
            | Target::Files => (&w.canvases[0], None),
            // Not something drawn.
            Target::Foil | Target::Activity | Target::Coverage | Target::Check(_) => return,
            Target::Port(_) => (&w.canvases[1], timeline::lane_span(self, t)),
            _ => (&w.canvases[1], None),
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

    /// The scan fraction the files sheet shows now (`ease_scan`).
    pub fn scan_fraction(&self) -> f64 {
        match &self.model.borrow().scan {
            ScanState::Running { fraction, .. } => {
                let goal = fraction.unwrap_or(0.0) as f64;
                if !animations() || goal < self.sweep.get() {
                    self.sweep.set(goal);
                }
                self.sweep.get()
            }
            ScanState::Done { .. } => {
                self.sweep.set(0.0);
                1.0
            }
            ScanState::Never => 0.0,
        }
    }

    /// Bring the scan's line `secs` closer to where the scan is. Returns
    /// whether it got far enough to show: a tile or so.
    fn ease_scan(&self, secs: f64) -> bool {
        let ScanState::Running { fraction, .. } = &self.model.borrow().scan else {
            return false;
        };
        let (goal, cur) = (fraction.unwrap_or(0.0) as f64, self.sweep.get());
        if goal <= cur {
            return false;
        }
        let next = cur + (goal - cur) * (1.0 - (-12.0 * secs).exp());
        self.sweep.set(next);
        let tile = |x: f64| (x * 150.0) as u32;
        tile(next) != tile(cur)
    }

    /// Draw again, and go on while something moves; stop as soon as nothing
    /// does. A drawing takes a good part of a 180 Hz frame's time several
    /// times over, so it is drawn at most once per `REDRAW_US`.
    fn kick(&self) {
        self.queue_draw();
        if self.ticking.get() || !animations() {
            return;
        }
        let Some(window) = self.w.borrow().as_ref().map(|w| w.window.clone()) else {
            return;
        };
        self.ticking.set(true);
        let weak = self.self_weak();
        // Not before the first drawing is there: only that knows of new arcs.
        let last = Cell::new(now_us());
        window.add_tick_callback(move |_, _| {
            let Some(app) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let gone = now_us() - last.get();
            if gone < REDRAW_US {
                return glib::ControlFlow::Continue;
            }
            last.set(now_us());
            let (moving, scan) = (app.moving(), app.ease_scan(gone as f64 / 1e6));
            if moving || scan {
                app.queue_draw();
            }
            if moving || app.scan_behind() {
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

    /// The whole drawing is changing: the sheets slide, a selection fades
    /// in, an arc grows. A little longer than that takes, so the last
    /// drawing shows it finished.
    fn moving(&self) -> bool {
        let now = now_us();
        now < self.anim_until.get() + 2 * REDRAW_US
            || now - self.fade_start.get() < FADE_US + 2 * REDRAW_US
            || self
                .arcs
                .borrow()
                .values()
                .any(|s| now - s < ARC_US + 2 * REDRAW_US)
    }

    /// The scan's line is still on its way to where the scan is.
    fn scan_behind(&self) -> bool {
        matches!(&self.model.borrow().scan, ScanState::Running { fraction, .. }
            if fraction.unwrap_or(0.0) as f64 - self.sweep.get() > 0.001)
    }

    fn self_weak(&self) -> std::rc::Weak<App> {
        SELF.with(|s| s.borrow().clone())
    }

    fn queue_draw(&self) {
        if let Some(w) = self.w.borrow().as_ref() {
            for c in &w.canvases {
                c.redraw();
            }
        }
    }

    /// Have the stage do something.
    fn on_stage(&self, f: impl Fn(&Canvas) -> bool) -> bool {
        (self.w.borrow().as_ref()).is_some_and(|w| f(&w.canvases[0]))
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
            v.push(Target::Bucket(timeline::bucket_time(&m.timeline, m.now, i)));
        }
        v.extend(attention::port_groups(&m).iter().map(|g| g.target()));
        v.extend(
            m.timeline
                .scans
                .iter()
                .map(|s| Target::Scan(timeline::scan_time(m.now, s))),
        );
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
        if let Target::Bucket(at) = t
            && let Some(i) = timeline::bucket_at(&m.timeline, m.now, *at)
        {
            for (p, n) in timeline::split(&m.timeline, i) {
                d.push_str(&format!("\n{p}  {n}"));
            }
        }
        d
    }

    /// The target for timeline bucket `i`: the selected, focused or hovered
    /// moment when it falls in that bucket (it keeps its own time while the
    /// buckets slide), else the bucket's middle.
    pub fn bucket_target(&self, i: usize) -> Target {
        let m = self.model.borrow();
        for t in [&self.sel, &self.focus, &self.hover] {
            if let Some(Target::Bucket(at)) = t.borrow().as_ref()
                && timeline::bucket_at(&m.timeline, m.now, *at) == Some(i)
            {
                return Target::Bucket(*at);
            }
        }
        Target::Bucket(timeline::bucket_time(&m.timeline, m.now, i))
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
                if let Some(app) = weak.upgrade() {
                    match done {
                        Some(done) => done(&app, result),
                        None => app.failed(result),
                    }
                }
            }
        });
    }

    pub fn act(&self, action: Action) {
        // Nothing can be scanned without a scanner: offer to set it up, in
        // place of a scan that only fails.
        if matches!(action, Action::Scan(_) | Action::ScanEverything(_)) {
            let (missing, busy) = {
                let m = self.model.borrow();
                (m.scanner.is_none(), m.setup.helper_running())
            };
            if missing && busy {
                self.tell(
                    "Foil is still setting something up. Scan when it is done.",
                    Tone::Plain,
                    None,
                );
                return;
            }
            if missing {
                self.ask(crate::protect::Act::Software(
                    crate::firewall::software::Job::SetUpScanner,
                ));
                return;
            }
        }
        self.act_then(action, None);
    }

    /// What every action without its own handler does with its answer: a
    /// refusal or failure is shown, in the warning tone.
    fn failed(&self, r: Result<Option<String>, String>) {
        if let Err(e) = r {
            self.fail(e);
        }
    }

    /// Say what went wrong where the eye is: on the settings sheet when it
    /// is open, else in the inspector.
    fn fail(&self, e: String) {
        if self.prefs_open() {
            if let Some(w) = self.w.borrow().as_ref() {
                w.prefs.say(&e);
            }
            return;
        }
        self.tell(e, Tone::Warn, None);
    }

    /// Put `text` on the clipboard and say so.
    pub fn copy(&self, text: &str) {
        let Some(window) = self.w.borrow().as_ref().map(|w| w.window.clone()) else {
            return;
        };
        window.clipboard().set_text(text);
        self.tell(format!("Copied {}", text::quote(text)), Tone::Plain, None);
    }

    /// Carry out an action; `done` gets the data layer's answer.
    fn act_then(&self, action: Action, done: Option<Done>) {
        if matches!(action, Action::Explain(Subject::Overview)) {
            self.overall.set(true);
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
            if matches!(action, Action::Scan(_) | Action::ScanEverything(_)) {
                self.sweep.set(0.0);
                demo::run_scan(self.self_weak());
            }
            if let Action::SetUp(job) = action {
                demo::run_setup(self.self_weak(), job);
            }
            if let Some(s) = subject {
                demo::stream_answer(self.self_weak(), s);
            }
            self.after_change();
            match done {
                Some(done) => done(self, result),
                None => self.failed(result),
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
            Action::Scan(_)
            | Action::ScanEverything(_)
            | Action::StopScan
            | Action::CancelExplain => {
                if matches!(action, Action::CancelExplain) {
                    self.model.borrow_mut().agent = AgentState::Idle;
                    self.render();
                }
                let scan = matches!(action, Action::Scan(_) | Action::ScanEverything(_));
                if scan {
                    // It shows at once, not when this machine is next read:
                    // by then a small scan is over (`hold_scan`).
                    self.scan_error.replace(None);
                    self.scan_over.set(false);
                    self.scan_quiet.set(false);
                    self.scan_due.set(None);
                    self.scan_asked.set(true);
                    let shows = matches!(self.model.borrow().scan, ScanState::Running { .. });
                    if !shows {
                        self.scan_real.set(false);
                        self.scan_shown.set(Some(Instant::now()));
                        self.model.borrow_mut().scan = ScanState::Running {
                            fraction: None,
                            current: String::new(),
                        };
                        self.after_change();
                    }
                    // A folder scanned on its own says so where it was asked.
                    if let Some(text) = text::scanning(&action) {
                        self.tell(text, Tone::Plain, None);
                    }
                }
                let weak = self.self_weak();
                glib::spawn_future_local(async move {
                    let result = gio::spawn_blocking(move || perform(action))
                        .await
                        .unwrap_or_else(|_| Err("Foil could not do that.".into()));
                    let Some(app) = weak.upgrade() else { return };
                    if scan {
                        app.scan_asked.set(false);
                        if result.is_ok() {
                            // How it went is in the next reading of this
                            // machine (`scan_ended`), not in one from before.
                            app.scan_due.set(Some(app.reload_seq.get() + 1));
                            app.scan_over.set(!app.scan_stopped.get());
                        } else if !app.scan_real.get() {
                            // Refused: it never ran, and says why below.
                            app.scan_shown.set(None);
                            app.scan_quiet.set(true);
                        }
                    }
                    match (done, result) {
                        (Some(done), r) => done(&app, r),
                        // A scan that failed says why at its end (`after_change`
                        // may already have said it finished: this replaces it).
                        (None, Err(e)) if scan => {
                            app.scan_error.replace(Some(e.clone()));
                            app.tell(format!("The scan did not finish: {e}"), Tone::Warn, None);
                        }
                        (None, r) => app.failed(r),
                    }
                    app.reload();
                });
            }
            // Setting up runs for minutes in the background; its row shows
            // how far it got (`Model::setup`), and the end says how it went.
            Action::SetUp(_) | Action::StopSetUp(_) => {
                let weak = self.self_weak();
                let action_was = action.clone();
                glib::spawn_future_local(async move {
                    let result = gio::spawn_blocking(move || perform(action))
                        .await
                        .unwrap_or_else(|_| Err("Foil could not do that.".into()));
                    let Some(app) = weak.upgrade() else { return };
                    app.reload();
                    // While the window is not in front, on the desktop too.
                    if let Action::SetUp(job) = action_was
                        && let Some(note) = notify::setup_ended(job, &result, &app.model.borrow())
                    {
                        app.notify(note);
                    }
                    let failed = matches!(
                        crate::setup::Task::finished(&result),
                        crate::setup::Task::Failed(_)
                    );
                    match (done, result) {
                        (Some(done), r) => done(&app, r),
                        (None, Ok(Some(line))) => app.tell(line, Tone::Plain, None),
                        // A failure stays on its row; said here too, because
                        // that row may be scrolled out of view.
                        // Cancelled or stopped on purpose needs no words.
                        (None, Err(e)) if failed => app.tell(e, Tone::Warn, None),
                        (None, _) => {}
                    }
                });
                // Each step it takes moves `model::revision`, which `poll`
                // follows: the row shows it without waiting for the end.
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
                sign_in,
            } if s == subject => {
                return Some(Opinion::Failed {
                    message: message.clone(),
                    fix: fix.clone(),
                    sign_in: *sign_in,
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

    /// What a row of a list shows before its words: a folder and a place in
    /// the colour they have on the stage, a running program as its app.
    pub fn art(&self, r: &inspector::Row) -> inspector::Art {
        use inspector::Art;
        let Ok(m) = self.model.try_borrow() else {
            return Art::Plain;
        };
        match &r.target {
            Target::Folder(path) if r.icon == Some(glyph::Glyph::Folder) => m
                .folders
                .iter()
                .position(|f| f.path == *path)
                .map_or(Art::Plain, |i| Art::Colour(self.folder_colour(i, 2))),
            Target::Place(label) if r.icon == Some(glyph::Glyph::Place) => m
                .places
                .iter()
                .find(|p| p.label == *label)
                .and_then(|p| p.programs.first())
                .map_or(Art::Plain, |name| {
                    Art::Colour(self.program_colour(&m, name))
                }),
            Target::Process(key) if r.tone == Tone::Muted => m
                .processes
                .find(key)
                .and_then(|s| crate::icons::of_program(&s.name, s.exe.as_deref()))
                .map_or(Art::Program, Art::App),
            _ => Art::Plain,
        }
    }

    /// A top folder's colour, by its place among the folders: step 0 its own,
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

    /// The settings of one part of the window, in a panel under the gear:
    /// the stage stays in view and in use beside them.
    fn open_prefs(&self, part: prefs::Part) {
        {
            let w = self.w.borrow();
            let Some(w) = w.as_ref() else { return };
            w.keys.set_visible(false);
            w.prefs.sync(&self.model.borrow());
            if part == prefs::Part::Foil {
                w.prefs.foot.look_again();
            }
            w.prefs.open(part);
            self.place_prefs(w);
        }
        self.render();
    }

    /// Whose settings `,` opens: those of the sheet in view or of what is
    /// picked on it, Foil's own otherwise.
    fn prefs_here(&self) -> prefs::Part {
        match self.sel.borrow().as_ref() {
            Some(Target::Network | Target::Place(_) | Target::Address(_) | Target::Port(_)) => {
                prefs::Part::Network
            }
            Some(Target::Files | Target::Folder(_) | Target::Quarantined(_)) => prefs::Part::Files,
            Some(Target::Bucket(_) | Target::Scan(_) | Target::Signatures) => prefs::Part::History,
            _ => prefs::Part::Foil,
        }
    }

    /// The settings stand under the gear, whichever part is shown: the
    /// tabs change what is in the panel, never where it is.
    fn place_prefs(&self, w: &Widgets) {
        let root = &w.prefs.root;
        root.set_halign(if w.mode.get() == Some(Mode::Tiny) {
            gtk::Align::Fill
        } else {
            gtk::Align::End
        });
        root.set_valign(gtk::Align::Start);
        root.set_margin_top(w.top_bar.height() + 8);
        root.set_margin_end(12);
    }

    /// End this Foil so the new one can open in its place: a scan in
    /// progress is stopped, then the application quits.
    fn end_for_restart(&self) {
        self.scan_stopped.set(true);
        self.act(Action::StopScan);
        self.end();
    }

    /// Ask whether to remove Foil, in a dialog that then does it.
    fn remove_foil(&self) {
        let Some(window) = self.w.borrow().as_ref().map(|w| w.window.clone()) else {
            return;
        };
        if self.removing.borrow().is_some() {
            return;
        }
        let there = {
            let m = self.model.borrow();
            if m.setup.helper_running() {
                drop(m);
                self.tell(
                    "Foil is still setting something up. Remove it when that is done.",
                    Tone::Plain,
                    None,
                );
                return;
            }
            if self.demo {
                remove::demo_there()
            } else {
                remove::There {
                    helper: crate::uninstall::asks_password(),
                    blocks: m.protection.changes.len(),
                    kept: crate::uninstall::kept(),
                    held: m.quarantine.len(),
                }
            }
        };
        let dialog = remove::Remove::open(self, &window, there);
        self.removing.replace(Some(dialog));
    }

    /// Foil is being removed (true): what still runs is stopped, and this
    /// machine is not read again. Or it stays after all (false).
    fn leave(&self, on: bool) {
        self.leaving.set(on);
        if on {
            // Only a scan that runs is stopped: said without one, the next
            // scan would end as stopped.
            if matches!(self.model.borrow().scan, ScanState::Running { .. }) {
                self.scan_stopped.set(true);
                self.act(Action::StopScan);
            }
            self.act(Action::StopSetUp(crate::setup::Job::Map));
        } else {
            self.reload();
        }
    }

    /// End this Foil.
    fn end(&self) {
        if let Some(app) = gtk::gio::Application::default() {
            app.quit();
        }
    }

    fn close_prefs(&self) {
        if let Some(w) = self.w.borrow().as_ref() {
            w.prefs.close();
        }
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
        let items: Vec<(String, Rgb)> = legend_names(m)
            .into_iter()
            .map(|name| {
                let c = self.program_colour(m, &name);
                (name, c)
            })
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
            b.update_property(&[gtk::accessible::Property::Label(&if on {
                format!("{name}, shown alone; show every program again")
            } else {
                format!("Show only {name}")
            })]);
            b.set_tooltip_text(Some(&if on {
                "Show every program again".to_string()
            } else {
                format!("Show only {name} on the stage and the timeline")
            }));
            let weak = self.self_weak();
            b.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.toggle_hl(&name);
                }
            });
            w.legend.append(&b);
        }
        w.legend.set_visible(w.legend.first_child().is_some());
    }

    /// The settings that change how the window itself looks and moves.
    fn apply_settings(&self, w: &Widgets, m: &Model) {
        MOTION.with(|c| c.set(m.settings.motion));
        let op = m.settings.background_opacity;
        if w.opacity.get() != op {
            w.opacity.set(op);
            // A light theme lets less through for the same setting, and
            // frosts the stage as well.
            let light = !self.tones.get().dark;
            let a = window_alpha(op, light);
            canvas::pen::set_area_alpha(a);
            // The stage is clear glass; where there is text to read (the
            // verdict, the 24 hours) the glass is frosted, so it stays
            // readable over whatever is behind.
            let frost = match (op < 100, light) {
                (false, _) => "",
                (true, false) => {
                    "window.foil-window .foil-frost { background-color: alpha(@window_bg_color, 0.55); }\n"
                }
                (true, true) => {
                    "window.foil-window .foil-frost, window.foil-window .foil-stage { background-color: alpha(@window_bg_color, 0.55); }\n"
                }
            };
            w.bg_css.load_from_string(&format!(
                "window.foil-window {{ background-color: alpha(@window_bg_color, {a:.2}); }}\n{frost}"
            ));
            for c in &w.canvases {
                c.redraw();
            }
        }
        if self.vivid.get() != m.settings.vivid {
            self.vivid.set(m.settings.vivid);
            let (palette, _) = theme::load_active();
            self.cats.replace(theme::Categories::new(
                &palette,
                &self.tones.get(),
                m.settings.vivid,
            ));
            for c in &w.canvases {
                c.redraw();
            }
            w.deck.redraw();
        }
        if w.prefs.is_open() {
            w.prefs.sync(m);
        }
    }

    /// Show one line about what just happened.
    fn tell(&self, text: impl Into<String>, tone: Tone, undo: Option<Cmd>) {
        self.tell_more(text.into(), tone, undo, More::default());
    }

    /// The same, with what stands beside it.
    fn tell_more(&self, text: String, tone: Tone, undo: Option<Cmd>, more: More) {
        let nth = self.told.get().wrapping_add(1);
        self.told.set(nth);
        self.notice.replace(Some(Notice {
            text,
            tone,
            undo,
            nth,
            more,
        }));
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

    /// The model changed: keep the selection if its thing still exists,
    /// let go of a picked program that left the legend, drop review items
    /// that went, and say when a scan ended.
    fn after_change(&self) {
        let exists = |t: &Option<Target>| {
            t.as_ref()
                .is_none_or(|t| inspector::detail(&self.model.borrow(), t).is_some())
        };
        // A program that is being read stays to read when it stops: its
        // page keeps what Foil last saw of it, until the user leaves it.
        let open = match self.sel.borrow().as_ref() {
            Some(Target::Process(key)) => Some(key.clone()),
            _ => None,
        };
        match open {
            Some(key) => {
                if let Some(s) = self.model.borrow().processes.find(&key) {
                    self.last_seen.replace(Some(s.clone()));
                } else if self
                    .last_seen
                    .borrow()
                    .as_ref()
                    .is_none_or(|s| s.key != key)
                {
                    self.sel.replace(None);
                }
            }
            None => {
                self.last_seen.replace(None);
                if !exists(&self.sel.borrow()) {
                    // What was picked on a sheet lying flat is gone (a
                    // connection closed): the sheet stays as it lies.
                    let sheet = self.flat();
                    self.trail.borrow_mut().clear();
                    self.sel.replace(sheet);
                }
            }
        }
        if !exists(&self.focus.borrow()) {
            self.focus.replace(None);
        }
        {
            let m = self.model.borrow();
            let hl = self.hl.borrow().clone();
            if hl.is_some_and(|h| !legend_names(&m).contains(&h)) {
                self.hl.replace(None);
            }
        }
        // A review goes on with what is still there.
        let next = {
            let now = attention::items(&self.model.borrow());
            let mut tr = self.triage.borrow_mut();
            match tr.as_mut() {
                Some(t) => t.prune(&now).then(|| t.current().map(|i| i.target())),
                None => None,
            }
        };
        if let Some(next) = next {
            self.sel.replace(next);
        }
        self.new_threats();
        self.scan_ended();
        // How many labels there are decides how tall the drawings are:
        // measure again only when that changed.
        let key = layout_key(&self.model.borrow());
        if *self.layout_key.borrow() != key {
            self.layout_key.replace(key);
            if let Some(w) = self.w.borrow().as_ref() {
                for c in &w.canvases {
                    c.queue_resize();
                }
            }
        }
        self.render();
        self.kick();
    }

    /// A scan that was running has ended: say how it went, once.
    fn scan_ended(&self) {
        let running = matches!(self.model.borrow().scan, ScanState::Running { .. });
        let was = self.scan_was_running.replace(running);
        if running && !was {
            self.scan_error.replace(None);
        }
        if !was || running {
            return;
        }
        let over = self.scan_over.replace(false);
        if self.scan_quiet.replace(false) {
            self.scan_stopped.set(false);
            return;
        }
        // Added folders have now been looked at.
        self.unscanned.borrow_mut().clear();
        let stopped = self.scan_stopped.replace(false) && !over;
        // A scan of one folder says what it scanned, not what the list holds.
        let chosen = self.model.borrow().chosen_scan.clone();
        let mut more = More::default();
        let text = if stopped {
            "Scan stopped. What was checked so far stays checked.".to_string()
        } else if let Some(e) = self.scan_error.borrow().clone() {
            format!("The scan did not finish: {e}")
        } else if let Some(c) = &chosen {
            more.good = c.found == 0 && c.whole;
            more.beside = c.beside.clone();
            c.text.clone()
        } else {
            let m = self.model.borrow();
            more = text::scan_more(&m);
            text::scan_summary(&m)
        };
        let bad = self.scan_error.borrow().is_some()
            || match &chosen {
                Some(c) => c.found > 0,
                None => !strata::open_threats(&self.model.borrow()).is_empty(),
            };
        let tone = if bad { Tone::Warn } else { Tone::Plain };
        self.tell_more(text, tone, None, more);
        // A scan stopped on purpose needs no word on the desktop.
        if !stopped {
            let note = match (self.scan_error.borrow().clone(), &chosen) {
                (Some(e), _) => notify::scan_failed(&e),
                (None, Some(c)) if c.found == 0 => notify::chosen_scan_clean(&c.text),
                (None, _) => notify::scan_finished(&self.model.borrow()),
            };
            self.notify(note);
        }
    }

    /// A threat found during a scan, while the window is not in front: say
    /// so on the desktop at once rather than when the scan ends.
    fn new_threats(&self) {
        let m = self.model.borrow();
        let now = notify::threat_paths(&m);
        let before = self.known_threats.replace(Some(now));
        let running = matches!(m.scan, ScanState::Running { .. });
        if let Some(before) = before
            && running
            && let Some(note) = notify::new_threats(&before, &m)
        {
            drop(m);
            self.notify(note);
        }
    }

    /// The person is looking at Foil: its window is in front and drawn.
    fn looking(&self) -> bool {
        self.w.borrow().as_ref().is_some_and(|w| {
            w.window.is_active() && w.window.is_visible() && !w.window.is_suspended()
        })
    }

    /// Tell the desktop, when the settings allow it and the person is not
    /// looking at the window already. Never from the demo or a test window:
    /// those must not reach the desktop of the person running them.
    fn notify(&self, note: notify::Note) {
        let enabled = self.model.borrow().settings.notifications;
        if self.demo || standalone() || !notify::should_notify(enabled, self.looking()) {
            return;
        }
        let Some(gapp) = self
            .w
            .borrow()
            .as_ref()
            .and_then(|w| w.window.application())
        else {
            return;
        };
        let n = gio::Notification::new(&note.title);
        n.set_body(Some(&note.body));
        n.set_icon(&gio::ThemedIcon::new(APP_ID));
        n.set_priority(if note.urgent {
            gio::NotificationPriority::High
        } else {
            gio::NotificationPriority::Normal
        });
        let uri = note.target.as_ref().map(target_uri).unwrap_or_default();
        n.set_default_action_and_target_value("app.show", Some(&uri.to_variant()));
        gapp.send_notification(Some(note.id), &n);
    }

    /// The About dialog: name, version, what Foil is, its licence and where
    /// it lives, and the data and programs it builds on, with their terms.
    pub fn about(&self) {
        let Some(window) = self.w.borrow().as_ref().map(|w| w.window.clone()) else {
            return;
        };
        let d = adw::AboutDialog::new();
        d.set_application_name("Foil");
        d.set_application_icon(APP_ID);
        d.set_version(&crate::update::version());
        d.set_developer_name("C-Point Labs");
        d.set_license_type(gtk::License::MitX11);
        d.set_website("https://github.com/C-Point-Labs/foil");
        d.set_issue_url("https://github.com/C-Point-Labs/foil/issues");
        d.set_comments(ABOUT);
        for (title, text) in ABOUT_CREDITS {
            d.add_legal_section(title, None, gtk::License::Custom, Some(text));
        }
        d.add_link("DB-IP", "https://db-ip.com");
        d.add_link("Natural Earth", "https://www.naturalearthdata.com");
        d.add_link("ClamAV", "https://www.clamav.net");
        d.present(Some(&window));
    }

    /// Start on `page`: once the first model is read, or at once on the
    /// sample data, which is all there from the start.
    fn start_on(&self, page: String) {
        if self.demo {
            self.show_from_notification(&page);
        } else {
            self.start_page.replace(Some(page));
        }
    }

    /// A notification was clicked, or a page was asked for from outside
    /// (the bar, the file manager): the window in front, on its page.
    fn show_from_notification(&self, uri: &str) {
        let target = (!uri.is_empty())
            .then(|| parse_target(uri, &self.model.borrow()))
            .flatten();
        if let Some(w) = self.w.borrow().as_ref() {
            w.window.present();
        }
        self.asked.replace(None);
        self.triage.replace(None);
        match target {
            Some(t) => {
                self.picked_at.set(now_us());
                self.select(Some(t));
            }
            None => self.start_review(),
        }
    }

    /// The window shows running programs whenever it is on screen: they are
    /// the middle sheet of the stage. Hidden or suspended, nothing reads them.
    fn showing_programs(&self) -> bool {
        self.w
            .borrow()
            .as_ref()
            .is_some_and(|w| w.window.is_visible() && !w.window.is_suspended())
    }

    /// Re-read the live model off the main thread. One read at a time; a
    /// request during one is done right after it, and a result older than
    /// the one shown is dropped.
    fn reload(&self) {
        if self.demo || self.leaving.get() {
            return;
        }
        crate::procs::set_looking(self.showing_programs());
        if self.reloading.replace(true) {
            self.reload_again.set(true);
            return;
        }
        let seq = self.reload_seq.get() + 1;
        self.reload_seq.set(seq);
        let weak = self.self_weak();
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(model::live).await;
            let Some(app) = weak.upgrade() else { return };
            app.reloading.set(false);
            if let Ok(mut m) = read
                && seq > app.applied_seq.get()
            {
                app.applied_seq.set(seq);
                app.hold_scan(&mut m);
                // What is picked shows its own numbers, to the second.
                let minute = m.now / 60;
                let same = app.sel.borrow().is_none()
                    && app.shown_minute.get() == minute
                    && app.model.borrow().looks_like(&m);
                if same {
                    app.model.replace(m);
                } else if *app.model.borrow() != m {
                    app.shown_minute.set(minute);
                    app.model.replace(m);
                    app.after_change();
                }
                // The page the window was started on, now that it is read.
                let page = app.start_page.take();
                if let Some(page) = page {
                    app.show_from_notification(&page);
                }
            }
            if app.reload_again.replace(false) {
                app.reload();
            }
        });
    }

    /// A scan shows from the click that asks for it, and for at least
    /// `SCAN_SHOWN`: a folder of a few files, or one whose files are all
    /// unchanged since they were found clean, is scanned within a moment,
    /// and a window that flickers, or does not move at all, tells nothing.
    /// So `m`, as just read, keeps the scan the window shows until that
    /// time has passed and the scan's end has been read.
    fn hold_scan(&self, m: &mut Model) {
        let running = matches!(m.scan, ScanState::Running { .. });
        if running {
            self.scan_real.set(true);
        }
        let Some(since) = self.scan_shown.get() else {
            if running {
                self.scan_shown.set(Some(Instant::now()));
            }
            return;
        };
        if running {
            return;
        }
        let wait = SCAN_SHOWN.saturating_sub(since.elapsed());
        let unread = (self.scan_due.get()).is_some_and(|seq| self.applied_seq.get() < seq);
        if !still_scanning(since.elapsed(), self.scan_asked.get(), unread) {
            self.scan_shown.set(None);
            self.scan_due.set(None);
            return;
        }
        m.scan = match &self.model.borrow().scan {
            shown @ ScanState::Running { .. } => shown.clone(),
            _ => ScanState::Running {
                fraction: None,
                current: String::new(),
            },
        };
        // Nothing else may change before the time is up: look again then.
        if !self.scan_asked.get() && !unread {
            let weak = self.self_weak();
            glib::timeout_add_local_once(wait + Duration::from_millis(20), move || {
                if let Some(app) = weak.upgrade() {
                    app.reload();
                }
            });
        }
    }

    fn scan_toggle(&self) {
        let running = matches!(self.model.borrow().scan, ScanState::Running { .. });
        if running {
            self.scan_stopped.set(true);
            self.act(Action::StopScan);
        } else {
            self.act(Action::Scan(Vec::new()));
        }
    }

    /// Open one list of the overview and fold the others, so the one asked
    /// for (by a key, or a click on its sheet) is in view and not below them.
    /// q: quit, but ask first while a scan runs.
    fn quit(&self) {
        let running = matches!(self.model.borrow().scan, ScanState::Running { .. });
        if running && self.asked.borrow().is_none() {
            self.ask_own(inspector::Ask::Quit);
            return;
        }
        if let Some(w) = self.w.borrow().as_ref() {
            w.window.close();
        }
    }

    /// Ctrl+C: the main value of what is shown (an address, a path, a
    /// port), or the verdict on the overview. Nothing when text is selected:
    /// then the selection is copied as usual.
    fn copy_main(&self) {
        let value = match self.page() {
            Page::Detail(d) => d.main_copy(),
            Page::Overview(_) => Some(self.model.borrow().verdict.text.clone()),
        };
        if let Some(v) = value {
            self.copy(&v);
        }
    }

    /// Enter: open the focused thing, run the shown Enter action, or go
    /// into what is picked: its card unfolds what is inside.
    fn enter(&self) {
        let focus = self.focus.borrow().clone();
        if focus.is_some() && focus != *self.sel.borrow() {
            self.select(focus);
            return;
        }
        if self.key_action("Enter") || self.asked.borrow().is_some() {
            return;
        }
        let unfolded = (self.w.borrow().as_ref()).is_some_and(|w| w.deck.toggle_first());
        if unfolded {
            self.render();
        }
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

    /// Mark as expected or flag again outside a review, and say so with an
    /// Undo.
    fn expect_with_undo(&self, keys: Vec<String>, on: bool) {
        let name = attention::group_of(&self.model.borrow(), &keys[0])
            .map_or_else(|| "this port".to_string(), |g| g.label());
        self.set_expected(&keys, on);
        self.tell(
            if on {
                format!("Marked {name} as expected. Foil no longer counts it.")
            } else {
                format!("Flagged {name} again. Foil counts it in the verdict.")
            },
            Tone::Plain,
            Some(Cmd::Expect(keys, !on)),
        );
    }

    /// Mark a flagged file as no threat, or flag it again, and say so with
    /// an Undo; in a review it is the decision about that file.
    fn no_threat(&self, path: String, on: bool, reviewing: bool) {
        let name = text::quote(path.rsplit('/').next().unwrap_or(&path));
        self.act_then(
            Action::SetNoThreat {
                path: path.clone(),
                on,
            },
            Some(Box::new(move |app: &App, r| match r {
                Ok(_) if on && reviewing => app.decide(Decision::NoThreat(path)),
                Ok(_) => app.tell(
                    if on {
                        format!(
                            "Marked {name} as no threat. Foil flags it again when the file changes."
                        )
                    } else {
                        format!("Flagged {name} again. Foil shows it as a threat.")
                    },
                    Tone::Plain,
                    Some(Cmd::NoThreat(path, !on)),
                ),
                Err(e) => app.tell(e, Tone::Warn, None),
            })),
        );
    }

    /// What the window answers to now: a question waiting for a yes, or
    /// the page of what is picked.
    fn page(&self) -> Page {
        if let Some(p) = self.asked.borrow().as_ref() {
            return Page::Detail(inspector::confirmation(p));
        }
        self.base_page()
    }

    /// The page of what is picked or reviewed, whatever is asked about it.
    fn base_page(&self) -> Page {
        let m = self.model.borrow();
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
                    for f in d.facts.iter_mut() {
                        if f.key == "Last scan" {
                            f.value = "not yet".into();
                        }
                    }
                }
                if let Some(from) = self.came_from(&m) {
                    d.parent = Some(from);
                }
                Page::Detail(d)
            }
            None => match (
                self.sel.borrow().as_ref(),
                self.last_seen.borrow().as_ref(),
                self.search.borrow().as_deref(),
            ) {
                (Some(Target::Process(key)), Some(s), _) if s.key == *key => {
                    let mut d = inspector::stopped_page(&m, s);
                    if let Some(from) = self.came_from(&m) {
                        d.parent = Some(from);
                    }
                    Page::Detail(d)
                }
                (_, _, Some(q)) => Page::Detail(inspector::search_page(&m, q)),
                _ => Page::Overview(inspector::overview(&m)),
            },
        }
    }

    /// The search field is open.
    pub fn searching(&self) -> bool {
        self.search.borrow().is_some()
    }

    /// `/` or Ctrl+F: the search field on the line under the stage, or back
    /// to it from a thing opened from it.
    fn open_search(&self) {
        if self.asked.borrow().as_ref().is_some_and(|p| p.busy) {
            return;
        }
        self.asked.replace(None);
        self.triage.replace(None);
        if self.search.borrow().is_none() {
            self.search.replace(Some(String::new()));
        }
        self.focus.replace(None);
        self.in_panel.set(false);
        self.select(None);
        self.render();
        if let Some(w) = self.w.borrow().as_ref() {
            w.deck.search.grab_focus();
        }
    }

    /// Close the search: the field empties and the line is the line again.
    fn close_search(&self) {
        self.search.replace(None);
        let window = self.w.borrow().as_ref().map(|w| w.window.clone());
        if let Some(win) = window {
            gtk::prelude::GtkWindowExt::set_focus(&win, None::<&gtk::Widget>);
        }
        if let Some(w) = self.w.borrow().as_ref() {
            w.deck.search.set_text("");
        }
        self.select(None);
        self.render();
    }

    /// What was typed changed: filter again.
    fn search_changed(&self, text: String) {
        if self.search.borrow().is_none() {
            return;
        }
        self.search.replace(Some(text));
        self.focus.replace(None);
        if self.sel.borrow().is_some() {
            self.select(None);
        } else {
            self.render();
        }
    }

    /// Enter in the field: open the first thing found.
    fn search_open_first(&self) {
        let first = {
            let q = self.search.borrow();
            let Some(q) = q.as_deref() else { return };
            search::find(&self.model.borrow(), q)
                .into_iter()
                .next()
                .map(|r| r.target)
        };
        if let Some(t) = first {
            self.picked_at.set(now_us());
            self.select(Some(t));
        }
    }

    /// Down from the field: into what was found, as Tab would.
    fn search_into_rows(&self) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        if w.deck.line.child_focus(gtk::DirectionType::TabForward) {
            w.window.set_focus_visible(true);
            self.in_panel.set(true);
        }
    }

    /// A key pressed: run the shown action bound to it, if there is one.
    fn key_action(&self, key: &str) -> bool {
        let cmd = if self.asked.borrow().is_some() {
            match self.page() {
                Page::Detail(d) => d.actions.into_iter().find(|a| a.key == key).map(|a| a.cmd),
                Page::Overview(_) => None,
            }
        } else {
            self.w.borrow().as_ref().and_then(|w| {
                let scene = w.deck.scene();
                scene
                    .acts
                    .iter()
                    .find(|a| a.key == key)
                    .map(|a| a.cmd.clone())
            })
        };
        match cmd {
            Some(cmd) => {
                self.run(cmd);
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
            Cmd::Do(Action::Quarantine { path }) | Cmd::Quarantine(path) => {
                self.ask_quarantine(path, true);
            }
            Cmd::RemoveFoil => self.remove_foil(),
            Cmd::Uninstall(path) => {
                // The demo has no package database to ask.
                let package = if self.demo {
                    Ok(path.rsplit('/').next().unwrap_or("package").to_string())
                } else {
                    crate::uninstall::owner(&path)
                };
                match package {
                    Ok(package) => self.ask_own(inspector::Ask::Uninstall { package }),
                    Err(why) => self.tell(why, Tone::Plain, None),
                }
            }
            Cmd::Copy(text) => self.copy(&text),
            Cmd::Show(t) => {
                self.picked_at.set(now_us());
                self.select(Some(t));
            }
            Cmd::Reveal(p) => self.reveal_file(&p),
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
                if reviewing && on {
                    self.set_expected(&keys, on);
                    self.decide(Decision::Expected(keys));
                } else {
                    self.expect_with_undo(keys, on);
                }
            }
            Cmd::NoThreat(path, on) => self.no_threat(path, on, reviewing),
            Cmd::Skip => {
                if reviewing {
                    self.decide(Decision::Skipped);
                }
            }
            Cmd::Undo => self.undo(),
            Cmd::Back => self.back(),
            Cmd::Sheets => {
                // An agent that is still answering is not cut off by it.
                let busy = self.asking() || self.asked.borrow().as_ref().is_some_and(|p| p.busy);
                if !busy && self.flat().is_some() {
                    self.asked.replace(None);
                    self.select(None);
                }
            }
            Cmd::Level => {
                self.on_stage(Canvas::level);
            }
            Cmd::Attention | Cmd::Review => self.start_review(),
            Cmd::ToggleLinked(head) => {
                if let Some(w) = self.w.borrow().as_ref() {
                    w.deck.toggle_group(&head);
                }
                self.render();
            }
            Cmd::Details => {
                if let Some(w) = self.w.borrow().as_ref() {
                    w.deck.toggle_details();
                }
                self.render();
            }
            Cmd::Settings(part) => self.open_prefs(part),
            Cmd::PutBack(id) => self.ask_own(inspector::Ask::Restore { id }),
            Cmd::Restore(id) => self.restore(id),
            Cmd::DeleteForGood(id) => self.ask_own(inspector::Ask::Delete { id }),
            Cmd::DeleteAllQuarantined => self.ask_own(inspector::Ask::DeleteAll),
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
                // On a file for quarantine: let the program run on, or not.
                let path = match self.asked.borrow().as_ref() {
                    Some(inspector::Asked {
                        act: inspector::Ask::Quarantine { path, .. },
                        busy: false,
                        ..
                    }) => Some(path.clone()),
                    _ => None,
                };
                if let Some(path) = path {
                    self.ask_quarantine(path, !keep);
                    return;
                }
                let act = match self.asked.borrow().as_ref() {
                    Some(inspector::Asked {
                        act: inspector::Ask::Protect(crate::protect::Act::Block { targets, .. }),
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
            Cmd::SignIn(s, subject) => self.sign_in(s, subject),
        }
    }

    /// Open the agent's sign-in in a terminal; the question is asked again
    /// when the person comes back to this window (`signed_in`).
    fn sign_in(&self, s: crate::ai::SignIn, subject: Subject) {
        let back = "Sign in in the terminal that opened; Foil asks again when you come back to this window.";
        if self.demo {
            // The demo opens nothing.
            self.signing_in.replace(Some(subject));
            self.tell(back, Tone::Plain, None);
            return;
        }
        let weak = self.self_weak();
        glib::spawn_future_local(async move {
            let opened = gio::spawn_blocking(move || crate::ai::open_sign_in(s))
                .await
                .unwrap_or_else(|_| Err("Foil could not open a terminal to sign in.".into()));
            let Some(app) = weak.upgrade() else { return };
            match opened {
                Ok(()) => {
                    app.signing_in.replace(Some(subject));
                    app.tell(back, Tone::Plain, None);
                }
                Err(e) => app.tell(e, Tone::Warn, None),
            }
        });
    }

    /// The window is active again: after a sign-in, ask once more.
    fn signed_in(&self) {
        let Some(subject) = self.signing_in.take() else {
            return;
        };
        self.notice.replace(None);
        self.act(Action::Explain(subject));
    }

    /// Show what `act` would do and ask; nothing changes until the user
    /// confirms on that page.
    fn ask(&self, act: crate::protect::Act) {
        if self.asked.borrow().as_ref().is_some_and(|p| p.busy) {
            return;
        }
        // It takes nothing away and changes no setting, and the password
        // prompt says what it is for: a question before that adds nothing.
        if act == UPDATE_SIGNATURES {
            self.update_signatures();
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
                act: inspector::Ask::Protect(act),
                confirm,
                busy: false,
            }));
            app.render();
        });
    }

    /// Ask before a file goes to quarantine. What runs from it is looked up
    /// first: moving the file alone does not stop that.
    fn ask_quarantine(&self, path: String, stop: bool) {
        if self.asked.borrow().as_ref().is_some_and(|p| p.busy) {
            return;
        }
        let known = self
            .demo
            .then(|| demo::from_file(&self.model.borrow(), &path));
        let weak = self.self_weak();
        glib::spawn_future_local(async move {
            let running = match known {
                Some(r) => r,
                None => {
                    let path = path.clone();
                    gio::spawn_blocking(move || crate::protect::from_file(&path))
                        .await
                        .unwrap_or_default()
                }
            };
            let Some(app) = weak.upgrade() else { return };
            // Answered or asked something else meanwhile.
            if app.asked.borrow().as_ref().is_some_and(|p| p.busy) {
                return;
            }
            let confirm = Ok(inspector::quarantine_confirm(&path, running.as_ref(), stop));
            let stop = running.filter(|r| !r.desktop).map(|_| stop);
            app.notice.replace(None);
            app.asked.replace(Some(inspector::Asked {
                act: inspector::Ask::Quarantine { path, stop },
                confirm,
                busy: false,
            }));
            app.render();
        });
    }

    /// Ask before one of the window's own actions (quit, putting back): the
    /// same page as a firewall change, worded by the window itself.
    fn ask_own(&self, act: inspector::Ask) {
        if self.asked.borrow().as_ref().is_some_and(|p| p.busy) {
            return;
        }
        let confirm = {
            let m = self.model.borrow();
            let held = |id: &str| m.quarantine.iter().find(|q| q.id == id).cloned();
            let gone = || "That file is no longer in the quarantine.".to_string();
            match &act {
                inspector::Ask::Quit => Ok(inspector::quit_confirm()),
                inspector::Ask::Uninstall { package } => Ok(inspector::uninstall_confirm(package)),
                inspector::Ask::Restore { id } => {
                    held(id).map_or_else(|| Err(gone()), |q| inspector::restore_confirm(&q))
                }
                inspector::Ask::Delete { id } => held(id).map_or_else(
                    || Err(gone()),
                    |q| {
                        let running = m
                            .processes
                            .programs
                            .iter()
                            .any(|p| p.held.as_ref().is_some_and(|h| h.id == q.id));
                        Ok(inspector::delete_confirm(&q, running))
                    },
                ),
                inspector::Ask::DeleteAll => Ok(inspector::delete_all_confirm(m.quarantine.len())),
                // These look at the machine first: `ask`, `ask_quarantine`.
                inspector::Ask::Protect(_) | inspector::Ask::Quarantine { .. } => return,
            }
        };
        self.notice.replace(None);
        self.asked.replace(Some(inspector::Asked {
            act,
            confirm,
            busy: false,
        }));
        self.render();
    }

    /// Show a file selected in its folder, in the file manager.
    fn reveal_file(&self, path: &str) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        let file = gio::File::for_path(path);
        gtk::FileLauncher::new(Some(&file)).open_containing_folder(
            Some(&w.window),
            gio::Cancellable::NONE,
            |_| {},
        );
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
        let act = match act {
            inspector::Ask::Protect(act) => act,
            inspector::Ask::Quit => {
                self.asked.replace(None);
                self.scan_stopped.set(true);
                self.act(Action::StopScan);
                if let Some(w) = self.w.borrow().as_ref() {
                    w.window.close();
                }
                return;
            }
            inspector::Ask::Restore { id } => {
                self.restore(id);
                return;
            }
            inspector::Ask::Uninstall { package } => {
                let name = package.clone();
                self.act_then(
                    Action::Uninstall { package },
                    Some(Box::new(move |app: &App, r| {
                        app.asked.replace(None);
                        match r {
                            Ok(_) => app.tell(
                                format!(
                                    "A terminal is open with the command that removes {name}. It shows what goes and asks before it does."
                                ),
                                Tone::Plain,
                                None,
                            ),
                            Err(e) => app.tell(e, Tone::Warn, None),
                        }
                    })),
                );
                return;
            }
            inspector::Ask::Delete { id } => {
                self.delete_quarantined(Some(id));
                return;
            }
            inspector::Ask::DeleteAll => {
                self.delete_quarantined(None);
                return;
            }
            inspector::Ask::Quarantine { path, stop } => {
                let reviewing = self
                    .triage
                    .borrow()
                    .as_ref()
                    .and_then(|t| t.current())
                    .is_some_and(
                        |i| matches!(i, attention::Item::Threat { path: p, .. } if *p == path),
                    );
                let name = text::quote(path.rsplit('/').next().unwrap_or(&path));
                self.act_then(
                    Action::Quarantine { path: path.clone() },
                    Some(Box::new(move |app: &App, r| {
                        match r {
                            Ok(id) => {
                                let id = id.unwrap_or_default();
                                // Undo puts it back at once.
                                let undo = Some(Cmd::Restore(id.clone()));
                                let end = move |app: &App, text: String, tone| {
                                    app.asked.replace(None);
                                    if reviewing {
                                        app.decide(Decision::Quarantined(path.clone()));
                                    }
                                    app.tell(text, tone, undo);
                                };
                                match stop {
                                    None => end(
                                        app,
                                        format!(
                                            "Moved {name} to quarantine, where it cannot be started. It is listed in the quarantine, beside the files."
                                        ),
                                        Tone::Plain,
                                    ),
                                    Some(false) => end(
                                        app,
                                        format!(
                                            "Moved {name} to quarantine. The program still runs, until you stop it."
                                        ),
                                        Tone::Warn,
                                    ),
                                    Some(true) => app.act_then(
                                        Action::StopHeld { id },
                                        Some(Box::new(move |app: &App, r| match r {
                                            Ok(said) => end(
                                                app,
                                                format!(
                                                    "Moved {name} to quarantine. {}",
                                                    said.unwrap_or_else(
                                                        || "Nothing runs from it any more.".into()
                                                    )
                                                ),
                                                Tone::Plain,
                                            ),
                                            Err(e) => end(
                                                app,
                                                format!("Moved {name} to quarantine, but {e}"),
                                                Tone::Warn,
                                            ),
                                        })),
                                    ),
                                }
                            }
                            Err(e) => {
                                app.asked.replace(None);
                                app.tell(e, Tone::Warn, None);
                            }
                        }
                    })),
                );
                return;
            }
        };
        // Setting up software takes minutes: its row shows each step, and
        // the window stays free meanwhile.
        if let crate::protect::Act::Software(job) = act {
            self.asked.replace(None);
            self.act(Action::SetUp(crate::setup::Job::Helper(job)));
            self.render();
            return;
        }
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

    /// Get the newest virus signatures. The settings, when they are open,
    /// show how far it is and how it went; else the line under the stage.
    fn update_signatures(&self) {
        if self.model.borrow().setup.helper_running() {
            self.tell(
                "Foil is still setting something up. Update when it is done.",
                Tone::Plain,
                None,
            );
            return;
        }
        let action = Action::SetUp(crate::setup::Job::Helper(
            crate::firewall::software::Job::UpdateSignatures,
        ));
        if self.demo {
            // Played out by `demo::run_setup`, which tells the end.
            self.act(action);
        } else {
            self.act_then(action, Some(Box::new(|app, r| app.signatures_updated(r))));
        }
        self.render();
    }

    fn signatures_updated(&self, r: Result<Option<String>, String>) {
        let ended = signatures::Stage::ended(&r);
        let shown = {
            let w = self.w.borrow();
            let Some(w) = w.as_ref() else { return };
            w.prefs.signatures.set(ended.clone());
            w.prefs.read_scanner();
            w.prefs.shows(prefs::Part::Files)
        };
        if shown {
            return;
        }
        match (ended, r) {
            (signatures::Stage::Failed(why), _) => self.tell(why, Tone::Warn, None),
            (_, Ok(Some(line))) => self.tell(line, Tone::Plain, None),
            _ => {}
        }
    }

    /// Put a quarantined file back where it was, and say so; a refusal is
    /// shown in the warning tone.
    fn restore(&self, id: String) {
        let (name, by_hand) = (self.model.borrow().quarantine.iter())
            .find(|q| q.id == id)
            .map_or(("the file".to_string(), false), |q| {
                (
                    text::quote(q.name()),
                    q.signature == crate::quarantine::BY_HAND,
                )
            });
        self.act_then(
            Action::Restore { id },
            Some(Box::new(move |app: &App, r| {
                app.asked.replace(None);
                match r {
                    Ok(back) => {
                        let place = back
                            .as_deref()
                            .and_then(|p| p.rsplit_once('/'))
                            .map_or(String::new(), |(d, _)| {
                                format!(" in {}", text::home_short(d))
                            });
                        app.leave_quarantined();
                        // No scan flagged what its owner moved there.
                        let (after, tone) = match by_hand {
                            true => ("", Tone::Plain),
                            false => (" Foil shows it as a threat again.", Tone::Warn),
                        };
                        app.tell(format!("Put {name} back{place}.{after}"), tone, None);
                    }
                    Err(e) => app.tell(e, Tone::Warn, None),
                }
            })),
        );
    }

    /// Delete one quarantined file for good, or every one (`None`).
    fn delete_quarantined(&self, id: Option<String>) {
        let (action, done) = {
            let m = self.model.borrow();
            match id {
                Some(id) => {
                    let name = m
                        .quarantine
                        .iter()
                        .find(|q| q.id == id)
                        .map_or("the file".to_string(), |q| text::quote(q.name()));
                    (
                        Action::DeleteQuarantined { id },
                        format!("Deleted {name} for good."),
                    )
                }
                None => (
                    Action::DeleteAllQuarantined,
                    format!(
                        "Deleted {} in quarantine for good.",
                        match m.quarantine.len() {
                            1 => "the file".to_string(),
                            n => format!("all {n} files"),
                        }
                    ),
                ),
            }
        };
        self.act_then(
            action,
            Some(Box::new(move |app: &App, r| {
                app.asked.replace(None);
                match r {
                    Ok(_) => {
                        app.leave_quarantined();
                        app.tell(done, Tone::Plain, None);
                    }
                    Err(e) => app.tell(e, Tone::Warn, None),
                }
            })),
        );
    }

    /// The page of a file that left the quarantine goes with it.
    fn leave_quarantined(&self) {
        if matches!(self.sel.borrow().as_ref(), Some(Target::Quarantined(_))) {
            self.sel.replace(None);
        }
    }

    /// Start walking through everything that needs attention.
    fn start_review(&self) {
        let items = attention::items(&self.model.borrow());
        let Some(first) = items.first().map(|i| i.target()) else {
            self.tell("Nothing needs your attention.", Tone::Plain, None);
            return;
        };
        self.triage.replace(Some(Triage::new(items)));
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
        match &undone.0 {
            Decision::Expected(keys) => self.set_expected(keys, false),
            Decision::NoThreat(path) => self.act(Action::SetNoThreat {
                path: path.clone(),
                on: false,
            }),
            Decision::Skipped | Decision::Quarantined(_) => {}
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
        // Every fact was in view: away with them first.
        let details = (self.w.borrow().as_ref()).is_some_and(|w| w.deck.details_open());
        if details {
            self.run(Cmd::Details);
            return;
        }
        // From what was found back to rest.
        if self.sel.borrow().is_none() && self.triage.borrow().is_none() && self.searching() {
            self.close_search();
            return;
        }
        // Back to the page this one was opened from; an address otherwise
        // to its place.
        let parent = match self.page() {
            Page::Detail(d) if self.triage.borrow().is_none() => d.parent.map(|p| p.1),
            _ => None,
        };
        if let Some(p) = parent {
            let mut trail = self.trail.borrow().clone();
            let at = trail.iter().rposition(|t| *t == p).unwrap_or(0);
            trail.truncate(at);
            self.select_from(Some(p), trail);
            return;
        }
        if self.triage.replace(None).is_none() {
            self.select(None);
        } else {
            self.select(None);
            self.render();
        }
    }

    /// The page scrolls and the card is a band.
    fn stacked(&self) -> bool {
        self.w
            .borrow()
            .as_ref()
            .is_some_and(|w| w.mode.get().is_some_and(|m| m.stacked()))
    }

    /// Tab: through the drawn things (places, folders, moments), then
    /// through the buttons of the card and the line, then round again.
    fn tab(&self, back: bool) {
        let Some(panel) = self.panel_root() else {
            self.cycle(back);
            return;
        };
        let window = self.w.borrow().as_ref().map(|w| w.window.clone());
        let dir = if back {
            gtk::DirectionType::TabBackward
        } else {
            gtk::DirectionType::TabForward
        };
        let enter = |from_start: bool| {
            if let Some(win) = &window {
                if from_start {
                    gtk::prelude::GtkWindowExt::set_focus(win, None::<&gtk::Widget>);
                }
                if panel.child_focus(dir) {
                    win.set_focus_visible(true);
                    self.in_panel.set(true);
                    self.focus.replace(None);
                    self.render();
                    return true;
                }
            }
            false
        };
        if self.in_panel.get() {
            // On through the panel; past its last button, back to the drawings.
            let inside = window
                .as_ref()
                .and_then(gtk::prelude::GtkWindowExt::focus)
                .is_some_and(|f| f.is_ancestor(&panel));
            if inside && enter(false) {
                return;
            }
            self.in_panel.set(false);
            if let Some(win) = &window {
                gtk::prelude::GtkWindowExt::set_focus(win, None::<&gtk::Widget>);
            }
            self.focus.replace(None);
            self.cycle(back);
            return;
        }
        let all = self.targets();
        let cur = self.focus.borrow().clone();
        let i = cur.and_then(|c| all.iter().position(|t| *t == c));
        let past_end = match (i, back) {
            (Some(i), false) => i + 1 == all.len(),
            (Some(0), true) => true,
            (None, _) => all.is_empty(),
            _ => false,
        };
        if past_end && enter(true) {
            return;
        }
        self.cycle(back);
    }

    /// Where Tab goes after the drawn things: the card, the band or the
    /// line under the stage.
    fn panel_root(&self) -> Option<gtk::Widget> {
        self.w.borrow().as_ref().map(|w| w.deck.focus_root())
    }

    fn cycle(&self, back: bool) {
        let all = self.targets();
        if all.is_empty() {
            return;
        }
        self.in_panel.set(false);
        let cur = self.focus.borrow().clone();
        let i = cur.and_then(|c| all.iter().position(|t| *t == c));
        let n = all.len();
        let next = match (i, back) {
            (None, false) => 0,
            (None, true) => n - 1,
            (Some(i), false) => (i + 1) % n,
            (Some(i), true) => (i + n - 1) % n,
        };
        let t = all[next].clone();
        self.focus.replace(Some(t.clone()));
        self.focus_visible.set(true);
        self.render();
        // The drawings have no widgets per thing: their focused thing is
        // named on the drawing and said aloud.
        if let Some(c) = self.canvas_of(&t) {
            let what = self.describe(&t);
            let what = what.lines().next().unwrap_or_default().to_string();
            c.update_property(&[gtk::accessible::Property::Description(&what)]);
            c.announce(&what, gtk::AccessibleAnnouncementPriority::Medium);
        }
    }

    /// The drawing a thing is on.
    fn canvas_of(&self, t: &Target) -> Option<Canvas> {
        let w = self.w.borrow();
        let w = w.as_ref()?;
        Some(match t {
            Target::Place(_)
            | Target::Address(_)
            | Target::Folder(_)
            | Target::Process(_)
            | Target::Programs => w.canvases[0].clone(),
            _ => w.canvases[1].clone(),
        })
    }

    /// The secondary-click menu for `t`, at (x, y) of `w`.
    pub fn menu_at(&self, w: &gtk::Widget, x: f64, y: f64, t: &Target) {
        let entries = inspector::menu(&self.model.borrow(), t);
        self.popup(w, x, y, entries);
    }

    /// Menu key: the menu of the thing with the focus ring, on its drawing.
    fn menu_for_focus(&self) {
        let Some(t) = self
            .focus
            .borrow()
            .clone()
            .or_else(|| self.sel.borrow().clone())
        else {
            return;
        };
        let Some(c) = self.canvas_of(&t) else { return };
        let (x, y) = c
            .spot_of(&t)
            .unwrap_or((c.width() as f64 / 2.0, c.height() as f64 / 2.0));
        self.menu_at(c.upcast_ref(), x, y, &t);
    }

    /// A small menu of rows at (x, y) of `w`.
    fn popup(&self, w: &gtk::Widget, x: f64, y: f64, entries: Vec<(String, Cmd)>) {
        if entries.is_empty() {
            return;
        }
        // What stands in the card, the band and the line is built again
        // whenever its numbers change, and a menu that hung on a button
        // there went with the button, in the middle of choosing. Such a
        // menu hangs on the stage, which stays, at the same place.
        let held = self.w.borrow().as_ref().and_then(|ws| {
            let part = [&ws.deck.card, &ws.deck.band, &ws.deck.line]
                .into_iter()
                .any(|part| w.is_ancestor(part));
            let stage = ws.canvases.first().filter(|_| part)?;
            let p = w.compute_point(stage, &gtk::graphene::Point::new(x as f32, y as f32))?;
            Some((
                stage.clone().upcast::<gtk::Widget>(),
                f64::from(p.x()),
                f64::from(p.y()),
            ))
        });
        let (w, x, y) = match &held {
            Some((stage, x, y)) => (stage, *x, *y),
            None => (w, x, y),
        };
        let pop = gtk::Popover::new();
        pop.add_css_class("foil-menu");
        pop.set_has_arrow(false);
        pop.set_position(gtk::PositionType::Bottom);
        pop.set_halign(gtk::Align::Start);
        let list = gtk::Box::new(gtk::Orientation::Vertical, 0);
        for (text, cmd) in entries {
            let b = gtk::Button::new();
            b.add_css_class("foil-row");
            let l = label(&text, &[]);
            l.set_ellipsize(gtk::pango::EllipsizeMode::End);
            l.set_max_width_chars(40);
            b.set_child(Some(&l));
            let weak = self.self_weak();
            let p = pop.clone();
            b.connect_clicked(move |_| {
                p.popdown();
                let (weak, cmd) = (weak.clone(), cmd.clone());
                glib::idle_add_local_once(move || {
                    if let Some(app) = weak.upgrade() {
                        app.run(cmd);
                    }
                });
            });
            list.append(&b);
        }
        pop.set_child(Some(&list));
        pop.set_parent(w);
        pop.set_pointing_to(Some(&gtk::gdk::Rectangle::new(x as i32, y as i32, 1, 1)));
        pop.connect_closed(|p| {
            let p = p.clone();
            glib::idle_add_local_once(move || p.unparent());
        });
        pop.popup();
    }

    /// Ctrl+R, F5: read the network and the firewall again now.
    fn refresh(&self) {
        self.act_then(
            Action::Refresh,
            Some(Box::new(|app: &App, r| {
                if let Err(e) = r {
                    app.fail(e);
                }
                app.reload();
            })),
        );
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
        w.mark
            .update_property(&[gtk::accessible::Property::Label(&format!(
                "Verdict, {}: {}",
                match m.verdict.level {
                    Level::Ok => "protected",
                    Level::Warn => "worth a look",
                    Level::Bad => "action needed",
                },
                m.verdict.text
            ))]);
        // The credit is shown where located places are, and only then.
        w.credit
            .set_visible(m.geo_db && m.places.iter().any(|p| p.at.is_some()));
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
        w.scan_label.set_label(&text::scan_button(&m));
        // The scope's beam turns while a scan runs (it stands still when
        // motion is off), and stops by itself when the scan does.
        if running != w.scan_btn.has_css_class("scanning") {
            if running {
                w.scan_btn.add_css_class("scanning");
                if animations() {
                    let (btn, scope) = (w.scan_btn.downgrade(), w.scan_scope.clone());
                    glib::timeout_add_local(std::time::Duration::from_millis(40), move || {
                        scope.queue_draw();
                        match btn.upgrade() {
                            Some(b) if b.has_css_class("scanning") && b.is_mapped() => {
                                glib::ControlFlow::Continue
                            }
                            _ => glib::ControlFlow::Break,
                        }
                    });
                }
            } else {
                w.scan_btn.remove_css_class("scanning");
            }
            w.scan_scope.queue_draw();
        }
        w.scan_btn.set_tooltip_text(Some(&text::scan_tip(&m)));
        let fraction = m.scan_progress.fraction().or(match &m.scan {
            ScanState::Running { fraction, .. } => fraction.map(f64::from),
            _ => None,
        });
        w.scan_bar.set_visible(running && fraction.is_some());
        w.scan_bar.set_fraction(fraction.unwrap_or(0.0));
        // Where the scan is; at rest, in the same place, what the window
        // answers to.
        let here = match text::scan_where(&m) {
            h if h.is_empty() && !running => {
                let stacked = w.mode.get().is_some_and(Mode::stacked);
                (if stacked { HINT_STACKED } else { HINT }).to_string()
            }
            h => h,
        };
        // A path loses its middle, the hint its end.
        let cut = if running {
            gtk::pango::EllipsizeMode::Middle
        } else {
            gtk::pango::EllipsizeMode::End
        };
        if w.scan_where.ellipsize() != cut {
            w.scan_where.set_ellipsize(cut);
        }
        if w.scan_where.label() != here {
            w.scan_where.set_label(&here);
            w.scan_where
                .set_tooltip_text((running && !here.is_empty()).then_some(here.as_str()));
        }
        w.scan_slow
            .set_visible(running && m.scan_progress.scanner == crate::model::ScannerKind::Fallback);
        let skipped = text::scan_skipped(&m);
        w.scan_skipped.set_visible(!skipped.is_empty());
        if w.scan_skipped.label() != skipped {
            w.scan_skipped.set_label(&skipped);
        }

        w.time_summary.set_label(&text::time_summary(&m));
        w.time_summary
            .set_tooltip_text(Some(&w.time_summary.label()));

        // Places that cannot be put on the map are listed under the stage;
        // rebuilt only when they or the selection changed.
        let unplaced: Vec<_> = m.places.iter().filter(|p| p.at.is_none()).collect();
        let map_offer = inspector::map_offer(&m);
        let map_task = m.setup.task(crate::setup::Job::Map);
        let key = format!(
            "{:?}|{:?}|{:?}|{}",
            map_offer.is_some(),
            map_task,
            unplaced
                .iter()
                .map(|p| (&p.label, p.connections))
                .collect::<Vec<_>>(),
            unplaced
                .iter()
                .map(|p| {
                    let t = Target::Place(p.label.clone());
                    if self.is_sel(&t) || self.is_focus(&t) {
                        '1'
                    } else {
                        '0'
                    }
                })
                .collect::<String>()
        );
        if *w.unplaced_key.borrow() != key {
            w.unplaced_key.replace(key);
            while let Some(c) = w.unplaced.first_child() {
                w.unplaced.remove(&c);
            }
            w.unplaced.set_visible(!unplaced.is_empty());
            if !unplaced.is_empty() {
                // Only which places, each a click away. Getting the city
                // database is offered once, on Foil's page, not here as well.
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
                    let tt = t.clone();
                    b.connect_clicked(move |_| {
                        if let Some(app) = weak.upgrade() {
                            app.pick(tt.clone());
                        }
                    });
                    on_menu(&b, t);
                    w.unplaced.append(&b);
                }
            }
        }
        drop(m);
        let scene = self.scene(w);
        w.deck.show(self, scene);
        self.place_in(w);
        // Redraw only; a drawing measures itself again when its labels
        // need another height (`Canvas::snapshot`, `after_change`).
        for c in &w.canvases {
            c.redraw();
        }
    }

    /// What the card, the line and the band show now.
    fn scene(&self, w: &Widgets) -> card::Scene {
        let base = self.base_page();
        let m = self.model.borrow();
        let asker = Asker::of(&m);
        let mut s = card::Scene {
            stacked: w.mode.get().is_some_and(|m| m.stacked()),
            tiny: w.mode.get() == Some(Mode::Tiny),
            asked: self.asked.borrow().as_ref().map(inspector::confirmation),
            asker: asker.clone(),
            notice: self.notice.borrow().clone(),
            undo: self.triage.borrow().as_ref().and_then(|t| {
                let (i, d) = t.log.last().filter(|_| t.can_undo())?;
                let name = t.items.get(*i)?.name();
                Some(match d {
                    attention::Decision::Skipped => format!("{name} skipped"),
                    attention::Decision::NoThreat(_) => format!("{name} marked as no threat"),
                    _ => format!("{name} marked as expected"),
                })
            }),
            ..Default::default()
        };
        let mut anchor = None;
        match base {
            Page::Detail(d) if d.kind == inspector::SEARCH_KIND => {}
            Page::Detail(d) => {
                let reviewing = self.triage.borrow().is_some();
                anchor = (self.triage.borrow().as_ref())
                    .and_then(|t| t.current().map(|i| i.target()))
                    .or_else(|| self.sel.borrow().clone());
                s.opinion = inspector::subject_of(&d).and_then(|x| self.opinion_for(&m, &x));
                s.acts = inspector::offered(&d, s.opinion.as_ref(), &asker);
                s.art = card::art_of(self, &m, anchor.as_ref(), &d);
                s.on_stage = !reviewing && self.flat().is_some() && anchor == self.flat();
                s.page = Some(d);
            }
            Page::Overview(_) => {
                let live = matches!(
                    &m.agent,
                    AgentState::Asking {
                        subject: Subject::Overview,
                        ..
                    } | AgentState::Failed {
                        subject: Subject::Overview,
                        ..
                    }
                );
                if self.overall.get() || live {
                    s.opinion = self.opinion_for(&m, &Subject::Overview);
                }
                if s.opinion.is_some() {
                    let ask = inspector::Detail {
                        actions: vec![inspector::Act {
                            label: inspector::ASK.into(),
                            key: "a",
                            tone: Tone::Plain,
                            cmd: Cmd::Do(Action::Explain(Subject::Overview)),
                        }],
                        ..Default::default()
                    };
                    s.acts = inspector::offered(&ask, s.opinion.as_ref(), &asker)
                        .into_iter()
                        .filter(card::about_answer)
                        .collect();
                }
            }
        }
        if let Some(q) = self.search.borrow().as_ref() {
            s.search = Some((q.clone(), inspector::search_page(&m, q).rows));
        }
        s.hung = anchor.as_ref().is_some_and(|t| self.hung(t));
        self.anchor.replace(anchor);
        s
    }

    /// The sheet that lies flat now, if one does: the one picked by its
    /// name or its key, and still that one while a thing on it is picked.
    pub fn flat(&self) -> Option<Target> {
        if self.triage.borrow().is_some() {
            return None;
        }
        let sel = self.sel.borrow();
        let t = sel.as_ref()?;
        if sheet_of(t).as_ref() == Some(t) {
            return Some(t.clone());
        }
        let trail = self.trail.borrow();
        let first = trail.first()?;
        (sheet_of(first).as_ref() == Some(first) && sheet_of(t).as_ref() == Some(first))
            .then(|| first.clone())
    }

    /// The names an answer may call the drawn things by, the longest first.
    fn stage_names(&self, w: &Widgets, m: &Model) -> Vec<(String, Target)> {
        let mut names: Vec<(String, Target)> = Vec::new();
        for t in w.canvases[0].things() {
            match &t {
                Target::Place(label) => {
                    names.push((label.to_lowercase(), t.clone()));
                    if let Some((city, _)) = label.split_once(" (") {
                        names.push((city.to_lowercase(), t.clone()));
                    }
                }
                Target::Folder(path) => {
                    if let Some((f, _)) = inspector::find_folder(m, path) {
                        names.push((f.label.to_lowercase(), t.clone()));
                    }
                    if let Some(last) = path.rsplit('/').next().filter(|l| l.len() > 2) {
                        names.push((last.to_lowercase(), t.clone()));
                    }
                }
                // A program by the name over it, once.
                Target::Process(key) => {
                    if let Some(p) = m.processes.find(key) {
                        let name = p.name.to_lowercase();
                        if !names.iter().any(|(n, _)| *n == name) {
                            names.push((name, t.clone()));
                        }
                    }
                }
                Target::Port(key) => {
                    if let Some(g) = attention::group_of(m, key) {
                        names.push((format!("port {}", g.port), t.clone()));
                        names.push((g.port.to_string(), t.clone()));
                    }
                }
                _ => {}
            }
        }
        names.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        names
    }

    /// Put the card beside what it is about, and the numbers of an answer
    /// at the things its points name.
    fn place_in(&self, w: &Widgets) {
        let over = &w.over;
        let to_over = |c: &Canvas, x: f64, y: f64| {
            c.compute_point(over, &gtk::graphene::Point::new(x as f32, y as f32))
                .map(|p| (f64::from(p.x()), f64::from(p.y())))
        };
        // On the stage when it stands there (an open port at its program),
        // else on the timeline.
        let spot_of = |t: &Target| {
            w.canvases.iter().find_map(|c| {
                let (x, y) = c.spot_of(t)?;
                to_over(c, x, y)
            })
        };
        let anchor = self.anchor.borrow().clone();
        let stacked = w.mode.get().is_some_and(|m| m.stacked());
        let thing = anchor.as_ref().and_then(|t| {
            w.canvases.iter().find_map(|c| {
                let b = c.box_of(t)?;
                let (x, y) = to_over(c, b.0, b.1)?;
                Some((x, y, b.2, b.3))
            })
        });
        let mut avoid = Vec::new();
        for c in &w.canvases {
            for (x, y, bw, bh) in c.boxes() {
                if let Some((ox, oy)) = to_over(c, x, y) {
                    avoid.push((ox, oy, bw, bh));
                }
            }
        }
        let on_over = |v: Vec<(f64, f64, f64, f64)>| -> Vec<_> {
            v.into_iter()
                .filter_map(|(x, y, bw, bh)| {
                    to_over(&w.canvases[0], x, y).map(|(ox, oy)| (ox, oy, bw, bh))
                })
                .collect()
        };
        let (ow, oh) = (f64::from(over.width()), f64::from(over.height()));
        // The card's room: the drawings, less what the band stands over.
        let mut room = (0.0, 0.0, ow, oh);
        if !stacked {
            // The band stands on the timeline's upper edge, over the line.
            let foot = (w.time_panel.compute_bounds(over))
                .map_or(0, |b| (oh - f64::from(b.y())).round() as i32);
            if w.deck.band.margin_bottom() != foot {
                w.deck.band.set_margin_bottom(foot);
            }
            w.deck.fit_band(Some(oh as i32 - foot));
            if w.deck.band.get_visible() {
                let bh = w
                    .deck
                    .band
                    .measure(gtk::Orientation::Vertical, over.width())
                    .1
                    - foot;
                room.3 = oh - f64::from(foot) - f64::from(bh.max(0));
            }
        } else {
            w.deck.fit_band(None);
        }
        // A thing on the stage keeps its card on the stage, and so does a
        // card about nothing drawn (Foil itself): the line under it stays
        // readable.
        let on_stage = anchor
            .as_ref()
            .is_some_and(|t| w.canvases[0].box_of(t).is_some());
        if (on_stage || thing.is_none())
            && let Some(b) = w.deck.line.compute_bounds(over)
            && f64::from(b.y()) > 260.0
        {
            room.3 = room.3.min(f64::from(b.y()));
        }
        // The stage with its sheets' names, where it stands with bare
        // ground beside it.
        let stage = w.canvases[0].body().and_then(|b| {
            let c = &w.canvases[0];
            let mut b = (b.0, b.1, b.0 + b.2, b.1 + b.3);
            for n in c.boxes() {
                b = (
                    b.0.min(n.0),
                    b.1.min(n.1),
                    b.2.max(n.0 + n.2),
                    b.3.max(n.1 + n.3),
                );
            }
            let (x, y) = to_over(c, b.0, b.1)?;
            Some((x, y, b.2 - b.0, b.3 - b.1))
        });
        // Foil's own pages hang from its icon.
        let under = (anchor.as_ref().is_some_and(|t| self.hung(t)))
            .then(|| w.top.first_child()?.compute_bounds(over))
            .flatten()
            .map(|b| f64::from(b.x()));
        let thing = thing.filter(|_| under.is_none());
        w.deck.place(
            anchor.as_ref(),
            &card::Ground {
                thing,
                boxes: avoid,
                names: on_over(w.canvases[0].labels()),
                captions: on_over(w.canvases[0].captions()),
                room,
                stage,
                under,
            },
        );
        let numbers = {
            let scene = w.deck.scene();
            let mut out = Vec::new();
            if let Some(o) = &scene.opinion {
                let m = self.model.borrow();
                let names = self.stage_names(w, &m);
                for (i, p) in card::points(o).iter().enumerate() {
                    let p = p.to_lowercase();
                    let named = names.iter().find(|(n, _)| text::has_word(&p, n));
                    if let Some((_, t)) = named
                        && let Some((x, y)) = spot_of(t)
                    {
                        // Beside the thing, and beside an earlier number there.
                        let taken = out.iter().filter(|(_, tx, _)| *tx == x - 16.0).count();
                        out.push((i + 1, x - 16.0, y - 16.0 - 22.0 * taken as f64));
                    }
                }
            }
            out
        };
        if *w.deck.state.numbers.borrow() != numbers {
            w.deck.state.numbers.replace(numbers);
            w.deck.marks.queue_draw();
        }
    }

    /// The drawings were drawn anew: things may stand elsewhere.
    fn place(&self) {
        if let Some(w) = self.w.borrow().as_ref() {
            self.place_in(w);
        }
    }

    /// The theme's colours at once; the Omarchy font and Hyprland's
    /// rounding come from programs, so they are read off the main thread
    /// (each with a time limit) and applied when they are in.
    fn apply_theme(&self) {
        self.style();
        let weak = self.self_weak();
        glib::spawn_future_local(async move {
            let Ok(look) = gio::spawn_blocking(|| (omarchy_font(), hypr_rounding())).await else {
                return;
            };
            let Some(app) = weak.upgrade() else { return };
            if *app.look.borrow() != look {
                app.look.replace(look);
                app.style();
            }
        });
    }

    /// Restyle from the active theme and the font and rounding last read.
    fn style(&self) {
        let (palette, _) = theme::load_active();
        self.tones.set(Tones::from_palette(&palette));
        self.cats.replace(theme::Categories::new(
            &palette,
            &self.tones.get(),
            self.vivid.get(),
        ));
        let (font, rounding) = self.look.borrow().clone();
        if let Some(w) = self.w.borrow().as_ref() {
            let mut css = palette.to_css(font.as_deref(), gtk::minor_version() >= 16);
            if let Some(r) = rounding {
                css.push_str(&format!("window.foil-window {{ border-radius: {r}px; }}\n"));
            }
            css.push_str(EXTRA_CSS);
            w.css.load_from_string(&css);
        }
        adw::StyleManager::default().set_color_scheme(if palette.dark {
            adw::ColorScheme::ForceDark
        } else {
            adw::ColorScheme::ForceLight
        });
        self.queue_draw();
        // The card's drawings carry the theme's colours too; and how much a
        // window lets through depends on whether the theme is light.
        if let Some(w) = self.w.borrow().as_ref() {
            w.deck.redraw();
            w.opacity.set(0);
        }
        self.render();
    }

    /// Lay out again everything a size class change touches.
    fn requeue(&self) {
        let w = self.w.borrow();
        let Some(w) = w.as_ref() else { return };
        let widgets: [&gtk::Widget; 8] = [
            w.top_bar.upcast_ref(),
            w.top.upcast_ref(),
            w.tools.upcast_ref(),
            w.row.upcast_ref(),
            w.scroll.upcast_ref(),
            w.over.upcast_ref(),
            w.left.upcast_ref(),
            w.time_panel.upcast_ref(),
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
            // Under the verdict's words (past the icon and the mark, as wide
            // as their font makes them); at the smallest size from the edge,
            // so the row never needs more than the window has.
            let indent = {
                let icon = w.top.first_child();
                let width = |x: Option<gtk::Widget>| {
                    x.map_or(0, |x| x.measure(gtk::Orientation::Horizontal, -1).1)
                };
                width(icon) + width(Some(w.mark.clone().upcast())) + 2 * w.top.spacing()
            };
            w.tools
                .set_margin_start(if mode == Mode::Tiny { 0 } else { indent });
        } else {
            w.top.append(&w.tools);
            w.tools.set_margin_start(0);
        }
        // At the smallest size the top bar's key hints give way (? lists them).
        for b in [
            w.review.upcast_ref::<gtk::Widget>(),
            w.scan_btn.upcast_ref(),
        ] {
            // Wherever in the button they stand: the scan button is two
            // buttons in one, with its hint a level deeper.
            let mut todo = vec![b.clone()];
            while let Some(x) = todo.pop() {
                if x.has_css_class("foil-key") {
                    x.set_visible(mode != Mode::Tiny);
                }
                let mut c = x.first_child();
                while let Some(k) = c {
                    c = k.next_sibling();
                    todo.push(k);
                }
            }
        }
        // Side by side, the band stands over the line under the stage and
        // pushes nothing; stacked, it is part of the page, between the
        // stage and the timeline.
        let stacked = mode.stacked();
        let band = w.deck.band.clone();
        match band.parent() {
            Some(p) if p.is::<gtk::Overlay>() => w.over.remove_overlay(&band),
            Some(p) => {
                if let Some(b) = p.downcast_ref::<gtk::Box>() {
                    b.remove(&band);
                }
            }
            None => {}
        }
        if stacked {
            band.set_valign(gtk::Align::Fill);
            band.set_margin_bottom(0);
            w.left.insert_child_after(&band, Some(&w.row));
        } else {
            band.set_valign(gtk::Align::End);
            w.over.add_overlay(&band);
        }
        if w.prefs.is_open() {
            w.prefs.close();
        }
        // The programs' colours beside the timeline's name, or under it
        // where there is no room beside.
        if let Some(room) = w.legend.parent().and_then(|v| v.parent())
            && let Some(head) = room.parent().and_downcast::<gtk::Box>()
        {
            head.set_orientation(if stacked {
                gtk::Orientation::Vertical
            } else {
                gtk::Orientation::Horizontal
            });
            head.set_spacing(if stacked { 6 } else { 12 });
            room.set_halign(if stacked {
                gtk::Align::Start
            } else {
                gtk::Align::End
            });
        }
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
    }
}

/// How solid the window's own ground is at an opacity setting (percent).
/// A light window over a dark desktop turns to mud long before a dark one
/// over a light desktop does, so a light theme lets less through.
fn window_alpha(op: u8, light: bool) -> f64 {
    let a = f64::from(op) / 100.0;
    if light { 1.0 - (1.0 - a) * 0.4 } else { a }
}

/// The sheet of the stage a thing is on; a sheet is on itself.
fn sheet_of(t: &Target) -> Option<Target> {
    match t {
        Target::Network | Target::Place(_) | Target::Address(_) | Target::Port(_) => {
            Some(Target::Network)
        }
        Target::Programs | Target::Process(_) => Some(Target::Programs),
        Target::Files | Target::Folder(_) | Target::Quarantined(_) => Some(Target::Files),
        _ => None,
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

/// A program's output, if it finishes within `limit`; it is killed if not.
/// Blocking: call it off the main thread.
fn output_within(program: &str, args: &[&str], limit: Duration) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let end = std::time::Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = Vec::new();
                child.stdout.take()?.read_to_end(&mut out).ok()?;
                return status.success().then_some(out);
            }
            Ok(None) if std::time::Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// How long a helper program (hyprctl, omarchy-font-current) may take.
const HELPER_LIMIT: Duration = Duration::from_millis(1500);

/// Hyprland's window rounding, so Foil's corners match it. Blocking.
fn hypr_rounding() -> Option<u32> {
    let out = output_within(
        "hyprctl",
        &["getoption", "decoration:rounding", "-j"],
        HELPER_LIMIT,
    )?;
    let v: serde_json::Value = serde_json::from_slice(&out).ok()?;
    v.get("int")?.as_u64().map(|r| r.min(24) as u32)
}

/// The Omarchy font in use, when it is a name Foil may put in its style.
/// Blocking.
fn omarchy_font() -> Option<String> {
    let out = output_within("omarchy-font-current", &[], HELPER_LIMIT)?;
    let name = String::from_utf8_lossy(&out).trim().to_string();
    theme::is_safe_font_name(&name).then_some(name)
}

/// Put `text` on the clipboard and say so (for widgets without the app).
pub fn copy(text: &str) {
    if let Some(app) = SELF.with(|s| s.borrow().upgrade()) {
        app.copy(text);
    }
}

/// A secondary click (or a long press) on `w` opens the menu for `t`.
pub fn on_menu(w: &impl IsA<gtk::Widget>, t: Target) {
    let click = gtk::GestureClick::new();
    click.set_button(gtk::gdk::BUTTON_SECONDARY);
    let weak = w.as_ref().downgrade();
    click.connect_pressed(move |g, _, x, y| {
        g.set_state(gtk::EventSequenceState::Claimed);
        if let (Some(w), Some(app)) = (weak.upgrade(), SELF.with(|s| s.borrow().upgrade())) {
            app.menu_at(&w, x, y, &t);
        }
    });
    w.as_ref().add_controller(click);
}

/// The programs the legend shows: connected now, with a colour of their own.
fn legend_names(m: &Model) -> Vec<String> {
    m.programs
        .iter()
        .filter(|p| p.connections > 0 && p.slot.is_some())
        .take(theme::CAT_SLOTS)
        .map(|p| p.name.clone())
        .collect()
}

/// What decides the drawings' heights: how many labels each has.
fn layout_key(m: &Model) -> String {
    format!(
        "{}/{}/{}/{}/{}",
        m.places.len(),
        m.places.iter().filter(|p| p.at.is_none()).count(),
        m.folders
            .iter()
            .map(|f| 1 + f.children.len())
            .sum::<usize>(),
        attention::port_groups(m).len(),
        m.timeline.programs.len(),
    )
}

/// Rules for what this module adds to the window: Copy glyphs beside facts.
const EXTRA_CSS: &str = "
button.foil-b.pri progressbar.foil-scan-bar { margin: 0 -10px -5px -10px; }
progressbar.foil-scan-bar > trough { min-height: 2px; background: transparent; border: none; }
progressbar.foil-scan-bar > trough > progress { min-height: 2px; border-radius: 0; }
button.foil-b.foil-square.foil-copy { min-width: 22px; min-height: 22px; }
.foil-copy-gap { min-width: 22px; }
.foil-fact { min-height: 22px; }
.foil-sheet-said { padding: 8px 24px 0 24px; }
popover.foil-menu > contents { padding: 4px 0; min-width: 200px; }
popover.foil-menu button.foil-row { min-height: 30px; border-bottom: none; padding: 0 12px; }
.foil-empty { margin-top: 4px; }
";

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

/// The state behind a window, before there is one: enough to draw with.
fn app_with(variant: Option<String>) -> Rc<App> {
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
        last_seen: RefCell::new(None),
        prev_sel: RefCell::new(None),
        trail: RefCell::default(),
        fade_start: Cell::new(0),
        focus: RefCell::new(None),
        focus_visible: Cell::new(false),
        hover: RefCell::new(None),
        tones: Cell::new(Tones::from_palette(&palette)),
        cats: RefCell::new(theme::Categories::new(
            &palette,
            &Tones::from_palette(&palette),
            false,
        )),
        vivid: Cell::new(false),
        hl: RefCell::new(None),
        arcs: RefCell::new(HashMap::new()),
        sweep: Cell::new(0.0),
        handed: RefCell::new(None),
        signing_in: RefCell::new(None),
        asked: RefCell::new(None),
        notice: RefCell::new(None),
        told: Cell::new(0),
        overall: Cell::new(false),
        anchor: RefCell::new(None),
        search: RefCell::new(None),
        reloading: Cell::new(false),
        reload_again: Cell::new(false),
        reload_seq: Cell::new(0),
        applied_seq: Cell::new(0),
        shown_minute: Cell::new(0),
        start_page: RefCell::new(None),
        layout_key: RefCell::new(String::new()),
        scan_was_running: Cell::new(false),
        known_threats: RefCell::new(None),
        scan_stopped: Cell::new(false),
        scan_error: RefCell::new(None),
        scan_shown: Cell::new(None),
        scan_asked: Cell::new(false),
        scan_due: Cell::new(None),
        scan_real: Cell::new(false),
        scan_over: Cell::new(false),
        scan_quiet: Cell::new(false),
        look: RefCell::new((None, None)),
        in_panel: Cell::new(false),
        unscanned: RefCell::new(Default::default()),
        ticking: Cell::new(false),
        anim_until: Cell::new(0),
        triage: RefCell::new(None),
        queue: RefCell::new(Default::default()),
        busy: Cell::new(false),
        picked_at: Cell::new(0),
        nav_key: Cell::new(false),
        removing: RefCell::new(None),
        leaving: Cell::new(false),
        w: RefCell::new(None),
        monitors: RefCell::new(Vec::new()),
    });
    SELF.with(|s| s.replace(Rc::downgrade(&app)));
    app
}

fn build_with(gapp: &adw::Application, variant: Option<String>) -> Rc<App> {
    let app = app_with(variant);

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
    top_bar.add_css_class("foil-frost");
    let top = gtk::Box::new(gtk::Orientation::Horizontal, 16);
    top_bar.append(&top);
    let tools = gtk::Box::new(gtk::Orientation::Horizontal, 16);
    tools.set_valign(gtk::Align::Center);
    let foil_btn = gtk::Button::new();
    foil_btn.add_css_class("foil-b");
    foil_btn.add_css_class("quiet");
    foil_btn.add_css_class("foil-logo");
    foil_btn.set_focus_on_click(false);
    foil_btn.set_valign(gtk::Align::Center);
    foil_btn.set_cursor_from_name(Some("pointer"));
    foil_btn.set_child(Some(&crate::icons::app_icon(20)));
    foil_btn.set_tooltip_text(Some(
        "Foil: which one this is, what it did and what it checks",
    ));
    foil_btn.update_property(&[gtk::accessible::Property::Label("About this Foil")]);
    let weak = Rc::downgrade(&app);
    foil_btn.connect_clicked(move |_| {
        if let Some(app) = weak.upgrade() {
            app.pick(Target::Foil);
        }
    });
    top.append(&foil_btn);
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
            let t = parse_target(uri, &app.model.borrow());
            match t {
                Some(t) => {
                    app.triage.replace(None);
                    app.picked_at.set(now_us());
                    app.focus.replace(Some(t.clone()));
                    app.select(Some(t));
                }
                None => app.start_review(),
            }
        }
        glib::Propagation::Stop
    });
    let click = gtk::GestureClick::new();
    let weak = Rc::downgrade(&app);
    let vl = verdict.clone();
    click.connect_released(move |g, _, _, _| {
        if vl.current_uri().is_none()
            && let Some(app) = weak.upgrade()
        {
            // Its own click: the window does not also take it for one on
            // bare ground, which would end the review it starts.
            g.set_state(gtk::EventSequenceState::Claimed);
            app.start_review();
        }
    });
    verdict.add_controller(click);
    let menu = gtk::GestureClick::new();
    menu.set_button(gtk::gdk::BUTTON_SECONDARY);
    let weak = Rc::downgrade(&app);
    let vl = verdict.clone();
    menu.connect_pressed(move |g, _, x, y| {
        g.set_state(gtk::EventSequenceState::Claimed);
        if let Some(app) = weak.upgrade() {
            let text = app.model.borrow().verdict.text.clone();
            app.popup(
                vl.upcast_ref(),
                x,
                y,
                vec![
                    ("Copy verdict".into(), Cmd::Copy(text)),
                    ("Go through what needs attention".into(), Cmd::Review),
                ],
            );
        }
    });
    verdict.add_controller(menu);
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
    scan_btn.add_css_class("foil-scan");
    scan_btn.set_focus_on_click(false);
    scan_btn.set_valign(gtk::Align::Center);
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    // A small scope before the words: at rest a ring with its marks, and
    // while a scan runs a beam that goes round, so the button itself shows
    // the scan is alive.
    let scope = gtk::DrawingArea::new();
    scope.set_content_width(16);
    scope.set_content_height(16);
    scope.set_valign(gtk::Align::Center);
    scope.set_can_target(false);
    {
        let btn = scan_btn.downgrade();
        scope.set_draw_func(move |a, cr, w, h| {
            let c = a.color();
            let (r, g, b, al) = (
                c.red() as f64,
                c.green() as f64,
                c.blue() as f64,
                c.alpha() as f64,
            );
            let (cx, cy) = (w as f64 / 2.0, h as f64 / 2.0);
            let rad = cx.min(cy) - 1.0;
            let tau = std::f64::consts::TAU;
            cr.set_line_width(1.2);
            cr.set_source_rgba(r, g, b, al);
            cr.arc(cx, cy, rad, 0.0, tau);
            let _ = cr.stroke();
            let scanning = btn.upgrade().is_some_and(|b| b.has_css_class("scanning"));
            if scanning {
                // Once round in 1.6 s, with a fading trail behind the beam.
                let t = (glib::monotonic_time() % 1_600_000) as f64 / 1_600_000.0;
                let at = t * tau;
                for i in 0..10 {
                    let back = i as f64 * 0.11;
                    cr.set_source_rgba(r, g, b, al * 0.5 * (1.0 - i as f64 / 10.0));
                    cr.move_to(cx, cy);
                    cr.arc(cx, cy, rad - 0.6, at - back - 0.12, at - back);
                    cr.close_path();
                    let _ = cr.fill();
                }
                cr.set_source_rgba(r, g, b, al);
                cr.move_to(cx, cy);
                cr.line_to(cx + (rad - 0.6) * at.cos(), cy + (rad - 0.6) * at.sin());
                let _ = cr.stroke();
            } else {
                // Four marks and a centre: a scope at rest.
                for k in 0..4 {
                    let a = k as f64 * tau / 4.0;
                    cr.move_to(cx + (rad - 3.0) * a.cos(), cy + (rad - 3.0) * a.sin());
                    cr.line_to(cx + (rad + 1.0) * a.cos(), cy + (rad + 1.0) * a.sin());
                }
                let _ = cr.stroke();
                cr.arc(cx, cy, 1.4, 0.0, tau);
                let _ = cr.fill();
            }
        });
    }
    inner.append(&scope);
    let scan_label = gtk::Label::new(Some("Scan now"));
    // As wide as "Stop · 99%" always, so the top bar never shifts.
    scan_label.set_width_chars(10);
    scan_label.set_xalign(0.0);
    inner.append(&scan_label);
    inner.append(&inspector::keycap("Space"));
    let scan_over = gtk::Overlay::new();
    scan_over.set_child(Some(&inner));
    let scan_bar = gtk::ProgressBar::new();
    scan_bar.add_css_class("foil-scan-bar");
    scan_bar.set_valign(gtk::Align::End);
    scan_bar.set_visible(false);
    scan_bar.set_can_target(false);
    scan_over.add_overlay(&scan_bar);
    scan_btn.set_child(Some(&scan_over));
    scan_btn.set_cursor_from_name(Some("pointer"));
    // The scan and, behind a small arrow against it, its rarer sibling.
    let scan_pair = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    scan_pair.add_css_class("foil-scan-pair");
    scan_pair.set_valign(gtk::Align::Center);
    scan_pair.append(&scan_btn);
    let scan_more = gtk::Button::with_label("▾");
    scan_more.add_css_class("foil-b");
    scan_more.add_css_class("foil-scan-more");
    scan_more.set_focus_on_click(false);
    scan_more.set_cursor_from_name(Some("pointer"));
    scan_more.set_tooltip_text(Some("More ways to scan"));
    scan_more.update_property(&[gtk::accessible::Property::Label("More ways to scan")]);
    {
        let weak = Rc::downgrade(&app);
        scan_more.connect_clicked(move |b| {
            if let Some(app) = weak.upgrade() {
                let entries = inspector::scan_menu(&app.model.borrow());
                app.popup(b.upcast_ref(), 0.0, f64::from(b.height()), entries);
            }
        });
    }
    scan_pair.append(&scan_more);
    tools.append(&scan_pair);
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

    // The two drawings: the stage and the timeline under it.
    let stage = Canvas::new(
        &app,
        Rc::new(strata::Strata::default()),
        "Three sheets, one above the other: the scanned folders, the running programs and a map of where this computer's connections go, with a thread from each program file to its program and on to the places it talks to",
    );
    let tl = Canvas::new(
        &app,
        Rc::new(timeline::Timeline),
        "A timeline of the last 24 hours: connections, open ports, scans and signature updates",
    );

    let row = panel(&["foil-stage"]);
    row.set_hexpand(true);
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
    stage.add_controller(drop);
    row.append(&stage);
    // Places that cannot be put on the map, under the stage.
    let unplaced = gtk::FlowBox::new();
    unplaced.set_selection_mode(gtk::SelectionMode::None);
    unplaced.set_column_spacing(8);
    unplaced.set_row_spacing(8);
    unplaced.set_max_children_per_line(12);
    unplaced.set_homogeneous(false);
    row.append(&unplaced);
    // One line under the stage, never higher: where the scan is, what the
    // window answers to, and what is picked in a few facts. Long paths
    // lose their middle.
    let deck = card::Deck::new(&app);
    search_field(&app, &deck.search);
    let scan_where = label("", &["foil-muted", "foil-small"]);
    scan_where.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
    scan_where.set_width_chars(1);
    scan_where.set_hexpand(true);
    scan_where.set_xalign(0.0);
    scan_where.set_single_line_mode(true);
    let scan_slow = label("slower scanner", &["foil-muted", "foil-small"]);
    scan_slow.set_tooltip_text(Some(
        "The fast scanner is not running, so Foil uses the slower one, which loads every virus signature first and checks files more slowly.",
    ));
    scan_slow.set_visible(false);
    deck.rest.append(&scan_where);
    let scan_skipped = label("", &["foil-muted", "foil-small", "foil-tnum"]);
    scan_skipped.set_tooltip_text(Some(
        "Files left out of this scan: sockets, pipes and device files, which hold nothing to scan, and files over the scanner's size limit.",
    ));
    scan_skipped.set_visible(false);
    deck.rest.append(&scan_skipped);
    deck.rest.append(&scan_slow);
    // DB-IP's CC BY 4.0 licence asks for this credit wherever places are
    // shown; a click opens their site in the browser.
    let credit = label("", &["foil-muted", "foil-small"]);
    credit.set_markup("Locations: <a href=\"https://db-ip.com\">DB-IP.com</a>");
    credit.set_tooltip_text(Some("Opens db-ip.com in your browser"));
    credit.set_visible(false);
    credit.set_halign(gtk::Align::Start);
    deck.foot.append(&credit);
    row.append(&deck.line);

    let time_panel = panel(&["rule-top", "foil-frost"]);
    time_panel.set_vexpand(true);
    let (h, time_summary) = panel_header("Last 24 hours");
    // The programs' colours, once, over the timeline they colour: click
    // one to follow it on the stage and the timeline.
    let legend = gtk::Box::new(gtk::Orientation::Horizontal, 4);
    legend.add_css_class("foil-legend");
    legend.set_tooltip_text(Some(
        "Each program's colour on the stage and the timeline. Click one to follow it.",
    ));
    // Never the reason the window cannot be narrower: what does not fit
    // is cut off, not asked room for.
    let legend_room = gtk::ScrolledWindow::new();
    legend_room.set_policy(gtk::PolicyType::External, gtk::PolicyType::Never);
    legend_room.set_propagate_natural_width(true);
    legend_room.set_halign(gtk::Align::End);
    legend_room.set_valign(gtk::Align::Center);
    legend_room.set_child(Some(&legend));
    h.set_hexpand(true);
    let head = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    head.append(&h);
    head.append(&legend_room);
    time_panel.append(&head);
    time_panel.append(&tl);

    let left = gtk::Box::new(gtk::Orientation::Vertical, 0);
    left.set_hexpand(true);
    left.append(&row);
    left.append(&time_panel);

    // The drawings, with the card and the marks over them. They scroll
    // only when stacked.
    let over = gtk::Overlay::new();
    over.set_child(Some(&left));
    over.add_overlay(&deck.marks);
    over.add_overlay(&deck.card);
    let scroll = gtk::ScrolledWindow::new();
    scroll.add_css_class("foil-page");
    scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
    scroll.set_vexpand(true);
    scroll.set_hexpand(true);
    scroll.set_child(Some(&over));
    // The card follows the thing it is about, wherever that is drawn now.
    for c in [&stage, &tl] {
        let weak = Rc::downgrade(&app);
        c.on_drawn(move || {
            if let Some(app) = weak.upgrade() {
                app.place();
            }
        });
    }

    let page = gtk::Box::new(gtk::Orientation::Vertical, 0);
    page.append(&top_bar);
    page.append(&scroll);

    let keys = keys_panel();
    let prefs = prefs::Prefs::new(&app);
    let overlay = gtk::Overlay::new();
    overlay.set_child(Some(&page));
    overlay.add_overlay(&prefs.root);
    overlay.add_overlay(&keys);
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
            if app.prefs_open() {
                app.close_prefs();
            } else {
                app.open_prefs(prefs::Part::Foil);
            }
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
        scan_scope: scope.clone(),
        scan_bar,
        scan_where,
        scan_slow,
        scan_skipped,
        deck,
        over,
        left,
        legend,
        legend_key: RefCell::new(String::new()),
        time_summary,
        unplaced,
        unplaced_key: RefCell::new(String::new()),
        credit,
        canvases: vec![stage, tl],
        scroll: scroll.clone(),
        keys,
        prefs,
        bg_css,
        opacity: Cell::new(0),
        gear: gear.clone(),
        row,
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

    // Size classes. From 900 wide and 680 high the drawings fill the window
    // and what is picked gets a card at the thing itself; below either the
    // page scrolls and the card is a band between the stage and the
    // timeline. A low window has no height for both drawings at once.
    let bp = |cond: &str| {
        let b = adw::Breakpoint::new(adw::BreakpointCondition::parse(cond).expect("condition"));
        window.add_breakpoint(b.clone());
        b
    };
    let narrow =
        bp("max-width: 899px and min-width: 521px or max-height: 839px and min-width: 521px");
    let tiny = bp("max-width: 520px");
    let weak = Rc::downgrade(&app);
    window.connect_current_breakpoint_notify(move |w| {
        let Some(app) = weak.upgrade() else { return };
        let mode = match w.current_breakpoint() {
            Some(b) if b == tiny => Mode::Tiny,
            Some(b) if b == narrow => Mode::Narrow,
            _ => Mode::Wide,
        };
        app.relayout(mode);
        // Breakpoints switch during allocation, where the changed widgets'
        // resize requests are dropped: ask again right after, from each of
        // them, so no frame keeps the old layout at the new size.
        let weak = Rc::downgrade(&app);
        glib::idle_add_local_once(move || {
            if let Some(app) = weak.upgrade() {
                // The card becomes a band, or the band a card.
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
/// `sig`, `quarantine:<n>`, `network`, `files`, `foil`, `last-scan`, `calm` (every port
/// expected, the side panel away), `scan-menu`, `quarantine-file:<path>`, `focus:<same forms>`,
/// `row:<n>` (a click on the side panel's row n), `linked:<heading>` (its "Show all"), `shot:<png path>` (the whole page),
/// `window:<png path>` (the window as shown, overlays included), `quit`,
/// `turn:<dx>,<dy>` and `zoom:<times>` (the stage), `level` (it back),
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
    let Some(mut content) = w.window.content() else {
        return;
    };
    // A dialog over the window (About) is drawn beside the content, not in
    // it: take what holds both.
    if let Some(d) = w.window.visible_dialog() {
        let mut up = d.parent();
        while let Some(p) = up {
            if content.is_ancestor(&p) {
                content = p;
                break;
            }
            up = p.parent();
        }
    }
    let (pw, ph) = (content.width() as f32, content.height() as f32);
    let paint = gtk::WidgetPaintable::new(Some(&content));
    let snap = gtk::Snapshot::new();
    // FOIL_SHOT_BACKDROP: a busy desktop behind the window, to judge a
    // translucent background (without the compositor's blur); a colour
    // ("#14161c") for a desktop of that one colour.
    let flat = std::env::var("FOIL_SHOT_BACKDROP")
        .ok()
        .filter(|c| c.starts_with('#'))
        .map(|c| Rgb::parse(&c));
    if let Some(c) = flat {
        snap.append_color(
            &gtk::gdk::RGBA::new(c.0 as f32, c.1 as f32, c.2 as f32, 1.0),
            &gtk::graphene::Rect::new(0.0, 0.0, pw, ph),
        );
    } else if std::env::var_os("FOIL_SHOT_BACKDROP").is_some() {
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
        window_alpha(w.opacity.get().clamp(1, 100), !app.tones.get().dark) as f32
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
    let parse = |s: &str| parse_target(s, &app.model.borrow());
    {
        match step {
            "a" => app.explain(),
            "A" => app.act(Action::Explain(Subject::Overview)),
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
            "b" | "c" | "s" | "k" | "y" | "n" | "z" => {
                app.key_action(step);
            }
            "esc" => escape(app),
            // A click on bare ground, as a drawing passes it on.
            "away" => app.click_away(),
            // The way back on a sheet lying flat.
            "sheets" => app.run(Cmd::Sheets),
            "level" => app.run(Cmd::Level),
            // A drag over the stage by this many pixels: `turn:200,-40`.
            s if s.starts_with("turn:") => {
                if let Some((dx, dy)) = s[5..].split_once(',')
                    && let (Ok(dx), Ok(dy)) = (dx.parse(), dy.parse())
                {
                    app.on_stage(|c| c.turn(dx, dy));
                }
            }
            // The stage this many times as large: `zoom:1.6`.
            s if s.starts_with("zoom:") => {
                if let Ok(by) = s[5..].parse() {
                    app.on_stage(|c| c.zoom_by(by, None));
                }
            }
            "verdict" => app.start_review(),
            "tab" => app.tab(false),
            "copy" => app.copy_main(),
            "places" | "network" => app.select(Some(Target::Network)),
            "programs" => app.select(Some(Target::Programs)),
            // A click on a drawn thing, as the stage passes it on.
            s if s.starts_with("pick:") => {
                if let Some(t) = parse(&s[5..]) {
                    app.pick(t);
                }
            }
            "quarantine-fold" | "folders-fold" | "files" => app.select(Some(Target::Files)),
            "foil" => app.select(Some(Target::Foil)),
            // What the window says the moment a scan is over.
            "scanned" => {
                app.scan_was_running.set(true);
                app.scan_ended();
                app.render();
            }
            // The last scan's page.
            "last-scan" => {
                let t = {
                    let m = app.model.borrow();
                    m.timeline
                        .scans
                        .last()
                        .map(|s| Target::Scan(timeline::scan_time(m.now, s)))
                };
                app.select(t);
            }
            // Every open port marked as expected and the side panel put
            // away: the window at rest.
            "calm" => {
                let keys: Vec<String> = app
                    .model
                    .borrow()
                    .open_ports
                    .iter()
                    .map(|p| p.key.clone())
                    .collect();
                app.set_expected(&keys, true);
                app.triage.replace(None);
                app.select(None);
            }
            "scan-menu" => {
                if let Some(w) = app.w.borrow().as_ref()
                    && let Some(more) = w.scan_btn.next_sibling().and_downcast::<gtk::Button>()
                {
                    more.emit_clicked();
                }
            }
            "search" => app.open_search(),
            "about" => app.about(),
            "p" | "Delete" => {
                app.key_action(step);
            }
            "quit-ask" => app.quit(),
            s if s.starts_with("menu:") => {
                if let Some(t) = parse(&s[5..])
                    && let Some(c) = app.canvas_of(&t)
                {
                    let (x, y) = c.spot_of(&t).unwrap_or((40.0, 40.0));
                    app.menu_at(c.upcast_ref(), x, y, &t);
                }
            }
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
            "prefs" => app.open_prefs(prefs::Part::Foil),
            "prefs:network" => app.open_prefs(prefs::Part::Network),
            "prefs:files" => app.open_prefs(prefs::Part::Files),
            "prefs:history" => app.open_prefs(prefs::Part::History),
            "prefs-agents" => {
                app.open_prefs(prefs::Part::Foil);
                if let Some(w) = app.w.borrow().as_ref() {
                    w.prefs.show_agents();
                }
            }
            "prefs-scanner" => {
                app.open_prefs(prefs::Part::Files);
                if let Some(w) = app.w.borrow().as_ref() {
                    w.prefs.show_scanner();
                }
            }
            // Get the newest signatures; and how it looks when that fails.
            "update-signatures" => app.update_signatures(),
            "signatures-failed" => app.signatures_updated(Err(crate::firewall::software::failure(
                crate::firewall::software::Step::Signatures,
                "could not resolve host",
                false,
            ))),
            "prefs-background" => {
                app.open_prefs(prefs::Part::Files);
                if let Some(w) = app.w.borrow().as_ref() {
                    w.prefs.show_background();
                }
            }
            "i" => app.run(Cmd::Details),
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
            // The action row of the page shown whose label starts so.
            s if s.starts_with("act:") => {
                if let Page::Detail(d) = app.page()
                    && let Some(a) = d.actions.into_iter().find(|a| a.label.starts_with(&s[4..]))
                {
                    app.run(a.cmd);
                }
            }
            // Ask to move this file to quarantine: the demo's program files
            // are not on disk, so their page has no row for it.
            s if s.starts_with("quarantine-file:") => {
                app.run(Cmd::Quarantine(s["quarantine-file:".len()..].to_string()));
            }
            // Search with these words typed.
            s if s.starts_with("search:") => {
                app.open_search();
                if let Some(w) = app.w.borrow().as_ref() {
                    w.deck.search.set_text(&s[7..]);
                }
            }
            "vivid" => app.act(Action::SetSetting(model::Setting::Vivid(true))),
            s if s.starts_with("row:") => {
                let t =
                    (app.w.borrow().as_ref()).and_then(|w| w.deck.row_target(s[4..].parse().ok()?));
                if let Some(t) = t {
                    app.follow(t);
                }
            }
            s if s.starts_with("linked:") => app.run(Cmd::ToggleLinked(s[7..].into())),
            // The foot of the settings at a stage of an update.
            s if s.starts_with("update:") => {
                if let Some(w) = app.w.borrow().as_ref() {
                    w.prefs.foot.show_still(&s[7..]);
                }
            }
            // Removing Foil, at a stage of it.
            s if s.starts_with("remove:") => {
                if app.removing.borrow().is_none() {
                    app.remove_foil();
                }
                if let Some(r) = app.removing.borrow().as_ref() {
                    r.show_still(&s[7..]);
                }
            }
            // The program with this key stops, as far as Foil can tell.
            s if s.starts_with("gone:") => {
                let key = &s[5..];
                {
                    let mut m = app.model.borrow_mut();
                    m.processes.programs.retain(|p| p.key != key);
                    m.processes.running = m.processes.running.saturating_sub(1);
                }
                app.after_change();
                app.render();
            }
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
            // An open dialog would take the window's close for its own.
            "quit" if app.removing.borrow().is_some() => app.end(),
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

/// What a key does. One table (`KEYS`) binds keys to these, and both the
/// key handler and the `?` overlay read it, so the overlay is complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyCmd {
    Move,
    Enter,
    Escape,
    Scan,
    Review,
    Expected,
    Skip,
    Undo,
    Ask,
    AskAll,
    Open,
    Block,
    Close,
    Stop,
    Keep,
    Yes,
    No,
    Copy,
    Menu,
    Pause,
    Network,
    Programs,
    Files,
    Turn,
    Zoom,
    Level,
    AddFolder,
    PutBack,
    Delete,
    Search,
    Refresh,
    Facts,
    Settings,
    Help,
    Quit,
}

/// One line of the key table: the keys (with Ctrl or not), how the
/// overlay and the README write them, and what they do.
struct Binding {
    cmd: KeyCmd,
    keys: &'static [(gtk::gdk::Key, bool)],
    shown: &'static str,
    what: &'static str,
}

const KEYS: &[Binding] = {
    use gtk::gdk::Key as K;
    &[
        Binding {
            cmd: KeyCmd::Move,
            keys: &[
                (K::Tab, false),
                (K::KP_Tab, false),
                (K::ISO_Left_Tab, false),
            ],
            shown: "Tab  Shift+Tab",
            what: "move between things, then through the buttons of the card and the line",
        },
        Binding {
            cmd: KeyCmd::Enter,
            keys: &[
                (K::Return, false),
                (K::KP_Enter, false),
                (K::ISO_Enter, false),
            ],
            shown: "Enter",
            what: "open, or do the first action",
        },
        Binding {
            cmd: KeyCmd::Escape,
            keys: &[(K::Escape, false)],
            shown: "Esc",
            what: "back, or put the card away; also shows every program again",
        },
        Binding {
            cmd: KeyCmd::Scan,
            keys: &[(K::space, false), (K::s, true), (K::S, true)],
            shown: "Space  Ctrl+S",
            what: "scan now, or stop the scan",
        },
        Binding {
            cmd: KeyCmd::Review,
            keys: &[(K::r, false), (K::R, false)],
            shown: "r",
            what: "review what needs attention, one by one",
        },
        Binding {
            cmd: KeyCmd::Expected,
            keys: &[(K::e, false), (K::E, false)],
            shown: "e",
            what: "mark a port as expected or a flagged file as no threat, or flag it again",
        },
        Binding {
            cmd: KeyCmd::Skip,
            keys: &[(K::Right, false), (K::KP_Right, false)],
            shown: "→",
            what: "skip, during a review",
        },
        Binding {
            cmd: KeyCmd::Undo,
            keys: &[(K::u, false), (K::U, false)],
            shown: "u",
            what: "undo the last change, or the last decision of a review",
        },
        Binding {
            cmd: KeyCmd::Ask,
            keys: &[(K::a, false), (K::A, false)],
            shown: "a",
            what: "ask for a second opinion on what is shown",
        },
        Binding {
            cmd: KeyCmd::AskAll,
            keys: &[(K::e, true), (K::E, true)],
            shown: "Ctrl+E",
            what: "ask for a second opinion on everything",
        },
        Binding {
            cmd: KeyCmd::Open,
            keys: &[(K::o, false), (K::O, false)],
            shown: "o",
            what: "show the folder or program in the file manager",
        },
        Binding {
            cmd: KeyCmd::Block,
            keys: &[(K::b, false), (K::B, false)],
            shown: "b",
            what: "block an address or a place, or remove Foil's block",
        },
        Binding {
            cmd: KeyCmd::Close,
            keys: &[(K::c, false), (K::C, false)],
            shown: "c",
            what: "close a port to other computers",
        },
        Binding {
            cmd: KeyCmd::Stop,
            keys: &[(K::s, false), (K::S, false)],
            shown: "s",
            what: "stop the program shown",
        },
        Binding {
            cmd: KeyCmd::Keep,
            keys: &[(K::k, false), (K::K, false)],
            shown: "k",
            what: "keep a block until you remove it, or let a program run on",
        },
        Binding {
            cmd: KeyCmd::Yes,
            keys: &[(K::y, false), (K::Y, false)],
            shown: "y",
            what: "yes, go ahead (when Foil asks first)",
        },
        Binding {
            cmd: KeyCmd::No,
            keys: &[(K::n, false), (K::N, false)],
            shown: "n",
            what: "no, leave everything as it is",
        },
        Binding {
            cmd: KeyCmd::Copy,
            keys: &[(K::c, true), (K::C, true)],
            shown: "Ctrl+C",
            what: "copy the address, path or port shown (the verdict when nothing is picked)",
        },
        Binding {
            cmd: KeyCmd::Menu,
            keys: &[(K::Menu, false), (K::F10, false)],
            shown: "Menu  Shift+F10",
            what: "more for the thing with the focus ring: copy, block, stop…",
        },
        Binding {
            cmd: KeyCmd::Pause,
            keys: &[(K::z, false), (K::Z, false)],
            shown: "z",
            what: "pause the program shown, or let it run again",
        },
        Binding {
            cmd: KeyCmd::Network,
            keys: &[(K::_1, false), (K::KP_1, false)],
            shown: "1",
            what: "lay the network sheet flat: every place and what is open to your network; again stands it up",
        },
        Binding {
            cmd: KeyCmd::Programs,
            keys: &[(K::_2, false), (K::KP_2, false)],
            shown: "2",
            what: "lay the programs sheet flat: every program that does something, by name",
        },
        Binding {
            cmd: KeyCmd::Files,
            keys: &[(K::_3, false), (K::KP_3, false)],
            shown: "3",
            what: "lay the files sheet flat: every folder with its subfolders, the last scan, the quarantine",
        },
        Binding {
            cmd: KeyCmd::Turn,
            keys: &[
                (K::Left, true),
                (K::Right, true),
                (K::Up, true),
                (K::Down, true),
                (K::KP_Left, true),
                (K::KP_Right, true),
                (K::KP_Up, true),
                (K::KP_Down, true),
            ],
            shown: "Ctrl+arrows",
            what: "turn and tilt the three sheets, as a drag does",
        },
        Binding {
            cmd: KeyCmd::Zoom,
            keys: &[
                (K::plus, false),
                (K::equal, false),
                (K::KP_Add, false),
                (K::minus, false),
                (K::KP_Subtract, false),
                (K::plus, true),
                (K::equal, true),
                (K::KP_Add, true),
                (K::minus, true),
                (K::KP_Subtract, true),
            ],
            shown: "+  -",
            what: "bring the three sheets nearer or further away, as a scroll does",
        },
        Binding {
            cmd: KeyCmd::Level,
            keys: &[
                (K::_0, false),
                (K::KP_0, false),
                (K::_0, true),
                (K::KP_0, true),
            ],
            shown: "0",
            what: "turn the three sheets back to how they stand by themselves",
        },
        Binding {
            cmd: KeyCmd::AddFolder,
            keys: &[(K::f, false), (K::F, false)],
            shown: "f",
            what: "add a folder to scan",
        },
        Binding {
            cmd: KeyCmd::Search,
            keys: &[
                (K::slash, false),
                (K::KP_Divide, false),
                (K::f, true),
                (K::F, true),
            ],
            shown: "/  Ctrl+F",
            what: "search places, addresses, ports, folders and files; Esc closes it",
        },
        Binding {
            cmd: KeyCmd::PutBack,
            keys: &[(K::p, false), (K::P, false)],
            shown: "p",
            what: "put a file in quarantine back where it was",
        },
        Binding {
            cmd: KeyCmd::Delete,
            keys: &[(K::Delete, false), (K::KP_Delete, false)],
            shown: "Delete",
            what: "delete a file in quarantine for good (asks first)",
        },
        Binding {
            cmd: KeyCmd::Refresh,
            keys: &[(K::r, true), (K::R, true), (K::F5, false)],
            shown: "Ctrl+R  F5",
            what: "look at the network and the firewall again now",
        },
        Binding {
            cmd: KeyCmd::Facts,
            keys: &[(K::i, false), (K::I, false)],
            shown: "i",
            what: "every fact about what is picked, under the stage; again puts them away",
        },
        Binding {
            cmd: KeyCmd::Settings,
            keys: &[(K::comma, false)],
            shown: ",",
            what: "settings: of the sheet in view or of what is picked on it, else Foil's own",
        },
        Binding {
            cmd: KeyCmd::Help,
            keys: &[(K::question, false)],
            shown: "?",
            what: "show or hide these keys",
        },
        Binding {
            cmd: KeyCmd::Quit,
            keys: &[(K::q, false), (K::Q, false), (K::q, true), (K::Q, true)],
            shown: "q  Ctrl+Q",
            what: "quit (asks first while a scan runs)",
        },
    ]
};

/// The command a key stands for, with or without Ctrl. Shift+F10 is the
/// menu key; F10 alone is not bound.
fn key_cmd(key: gtk::gdk::Key, ctrl: bool, shift: bool) -> Option<KeyCmd> {
    if key == gtk::gdk::Key::F10 && !shift {
        return None;
    }
    KEYS.iter()
        .find(|b| b.keys.iter().any(|(k, c)| *k == key && *c == ctrl))
        .map(|b| b.cmd)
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
    for (i, k) in KEYS.iter().enumerate() {
        grid.attach(&label(k.shown, &["foil-strong"]), 0, i as i32, 1, 1);
        let what = label(k.what, &["foil-muted"]);
        what.set_wrap(true);
        what.set_max_width_chars(48);
        grid.attach(&what, 1, i as i32, 1, 1);
    }
    let scroll = gtk::ScrolledWindow::new();
    scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
    scroll.set_propagate_natural_height(true);
    scroll.set_propagate_natural_width(true);
    scroll.set_max_content_height(640);
    scroll.add_css_class("foil-page");
    scroll.set_child(Some(&grid));
    b.append(&scroll);
    let hint = label(
        "Click a place, a program, a folder or a moment on the timeline for its card. Right-click one for more. Drag the three sheets to turn them; scroll (with Ctrl in a narrow window) or pinch to zoom; double-click beside them to turn them back.",
        &["foil-muted", "foil-small"],
    );
    hint.set_wrap(true);
    hint.set_max_width_chars(52);
    hint.set_margin_top(8);
    b.append(&hint);
    b
}

/// Keys go to a text field that has the focus, not to Foil's shortcuts.
fn typing(window: &adw::ApplicationWindow) -> bool {
    gtk::prelude::GtkWindowExt::focus(window).is_some_and(|f| f.is::<gtk::Editable>())
}

/// A label with selected text has the focus: Ctrl+C copies that.
fn selecting(window: &adw::ApplicationWindow) -> bool {
    gtk::prelude::GtkWindowExt::focus(window)
        .and_then(|f| f.downcast::<gtk::Label>().ok())
        .is_some_and(|l| l.selection_bounds().is_some())
}

/// The side panel's search field: every change filters again, Enter
/// opens the first thing found, Down moves into what was found. Esc goes
/// to the window (`keyboard`), which closes the search.
fn search_field(app: &Rc<App>, entry: &gtk::SearchEntry) {
    // Filter as soon as a key is typed: the list is short and local.
    entry.set_search_delay(0);
    let weak = Rc::downgrade(app);
    entry.connect_search_changed(move |e| {
        if let Some(app) = weak.upgrade() {
            app.search_changed(e.text().to_string());
        }
    });
    let weak = Rc::downgrade(app);
    entry.connect_activate(move |_| {
        if let Some(app) = weak.upgrade() {
            app.search_open_first();
        }
    });
    let keys = gtk::EventControllerKey::new();
    let weak = Rc::downgrade(app);
    keys.connect_key_pressed(move |_, key, _, _| {
        use gtk::gdk::Key;
        if !matches!(key, Key::Down | Key::KP_Down) {
            return glib::Propagation::Proceed;
        }
        if let Some(app) = weak.upgrade() {
            app.search_into_rows();
        }
        glib::Propagation::Stop
    });
    entry.add_controller(keys);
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
        // A dialog over the window (About) has every key, Esc included.
        if win.visible_dialog().is_some() {
            return glib::Propagation::Proceed;
        }
        let ctrl = state.contains(gtk::gdk::ModifierType::CONTROL_MASK);
        let shift = state.contains(gtk::gdk::ModifierType::SHIFT_MASK);
        let cmd = key_cmd(key, ctrl, shift);
        // Typing in a field: every key is the field's, Esc aside.
        if typing(&win) && cmd != Some(KeyCmd::Escape) {
            return glib::Propagation::Proceed;
        }
        // The settings sheet has the keys while it is open: Tab, the arrows
        // and Space work its controls.
        if app.prefs_open() {
            return match cmd {
                Some(KeyCmd::Escape | KeyCmd::Settings) => {
                    app.close_prefs();
                    glib::Propagation::Stop
                }
                _ => glib::Propagation::Proceed,
            };
        }
        let keys_open = app.w.borrow().as_ref().is_some_and(|w| w.keys.is_visible());
        let set_keys = |on: bool| {
            if let Some(w) = app.w.borrow().as_ref() {
                w.keys.set_visible(on);
            }
        };
        // On a button of the card or the line that Tab reached, Enter and
        // Space press that button.
        if app.in_panel.get()
            && (matches!(cmd, Some(KeyCmd::Enter)) || key == Key::space)
            && gtk::prelude::GtkWindowExt::focus(&win).is_some_and(|f| f.is::<gtk::Button>())
        {
            return glib::Propagation::Proceed;
        }
        let Some(cmd) = cmd else {
            return glib::Propagation::Proceed;
        };
        match cmd {
            KeyCmd::Quit => app.quit(),
            KeyCmd::Help => set_keys(!keys_open),
            KeyCmd::Settings => {
                set_keys(false);
                app.open_prefs(app.prefs_here());
            }
            KeyCmd::Facts => app.run(Cmd::Details),
            KeyCmd::Escape if keys_open => set_keys(false),
            KeyCmd::Move => {
                let back = shift || key == Key::ISO_Left_Tab;
                app.tab(back);
            }
            KeyCmd::Enter => app.enter(),
            KeyCmd::Escape => {
                app.in_panel.set(false);
                escape(&app);
            }
            KeyCmd::Scan => app.scan_toggle(),
            KeyCmd::Ask => app.explain(),
            KeyCmd::AskAll => app.act(Action::Explain(Subject::Overview)),
            KeyCmd::Expected => {
                app.key_action("e");
            }
            KeyCmd::Review => app.start_review(),
            KeyCmd::Skip => {
                app.key_action("→");
            }
            KeyCmd::Undo => {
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
            KeyCmd::AddFolder => app.pick_folder(),
            KeyCmd::Pause => {
                app.key_action("z");
            }
            KeyCmd::Network => app.pick(Target::Network),
            KeyCmd::Programs => app.pick(Target::Programs),
            KeyCmd::Files => app.pick(Target::Files),
            KeyCmd::Turn => {
                let (dx, dy) = match key {
                    Key::Left | Key::KP_Left => (-30.0, 0.0),
                    Key::Right | Key::KP_Right => (30.0, 0.0),
                    Key::Up | Key::KP_Up => (0.0, -20.0),
                    _ => (0.0, 20.0),
                };
                app.on_stage(|c| c.turn(dx, dy));
            }
            KeyCmd::Zoom => {
                let out = matches!(key, Key::minus | Key::KP_Subtract);
                app.on_stage(|c| c.zoom_by(if out { 1.0 / 1.15 } else { 1.15 }, None));
            }
            KeyCmd::Level => app.run(Cmd::Level),
            KeyCmd::Copy => {
                if selecting(&win) {
                    return glib::Propagation::Proceed;
                }
                app.copy_main();
            }
            KeyCmd::Menu => app.menu_for_focus(),
            KeyCmd::Refresh => app.refresh(),
            // Actions of the page shown, and its confirmation.
            KeyCmd::Open => {
                app.key_action("o");
            }
            KeyCmd::Block => {
                app.key_action("b");
            }
            KeyCmd::Close => {
                app.key_action("c");
            }
            KeyCmd::Stop => {
                app.key_action("s");
            }
            KeyCmd::Keep => {
                app.key_action("k");
            }
            KeyCmd::Yes => {
                app.key_action("y");
            }
            KeyCmd::PutBack => {
                app.key_action("p");
            }
            KeyCmd::Search => app.open_search(),
            KeyCmd::Delete => {
                app.key_action("Delete");
            }
            KeyCmd::No => {
                app.key_action("n");
            }
        }
        glib::Propagation::Stop
    });
    window.add_controller(keys);
    // A click anywhere else on bare ground (the bar, the line, beside the
    // timeline's name) puts the card away too. Buttons and fields claim
    // their own clicks, so those never arrive here; the drawings and what
    // stands over them deal with theirs.
    let away = gtk::GestureClick::new();
    away.set_button(gtk::gdk::BUTTON_PRIMARY);
    let weak = Rc::downgrade(app);
    away.connect_released(move |g, n, x, y| {
        let Some(app) = weak.upgrade() else { return };
        if n != 1 {
            return;
        }
        let Some(win) = g.widget() else { return };
        let Some(hit) = win.pick(x, y, gtk::PickFlags::DEFAULT) else {
            return;
        };
        let own = {
            let w = app.w.borrow();
            let Some(w) = w.as_ref() else { return };
            // The verdict starts a review with its click, and the list
            // of keys is read, not worked in: neither is bare ground.
            let over: [&gtk::Widget; 5] = [
                w.deck.card.upcast_ref(),
                w.deck.band.upcast_ref(),
                w.prefs.root.upcast_ref(),
                w.verdict.upcast_ref(),
                w.keys.upcast_ref(),
            ];
            let mut at = Some(hit);
            let mut own = false;
            while let Some(a) = at {
                if a.is::<Canvas>() || a.is::<gtk::Popover>() || over.contains(&&a) {
                    own = true;
                    break;
                }
                at = a.parent();
            }
            own
        };
        if !own {
            app.click_away();
        }
    });
    window.add_controller(away);
    // Holding Alt makes GTK show focus rings and mnemonic underlines. Foil
    // has no mnemonics, and a ring belongs to keyboard navigation only.
    window.connect_mnemonics_visible_notify(|w| {
        if w.is_mnemonics_visible() {
            w.set_mnemonics_visible(false);
        }
    });
    // Back from signing in, in the terminal Foil opened: ask again.
    let weak = Rc::downgrade(app);
    window.connect_is_active_notify(move |w| {
        if let Some(app) = weak.upgrade()
            && w.is_active()
        {
            app.signed_in();
            // What moves held still while another window was in front.
            app.on_stage(|c| {
                gtk::prelude::WidgetExt::queue_draw(c);
                true
            });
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

/// Esc: out of what is on top, one step at a time: the settings, a
/// question to an agent, what was just said, a question or a review, the
/// facts in the band, and then what is picked.
fn escape(app: &App) {
    if app.prefs_open() {
        app.close_prefs();
    } else if app.asking() {
        // While the agent writes, Esc stops the question, not the selection.
        app.act(Action::CancelExplain);
    } else if app.notice.borrow().is_some() {
        app.notice.replace(None);
        app.render();
    } else if app.asked.borrow().is_some() || app.triage.borrow().is_some() {
        app.back();
    } else if app.sel.borrow().is_some() {
        let details = (app.w.borrow().as_ref()).is_some_and(|w| w.deck.details_open());
        let parent = matches!(app.page(), Page::Detail(d) if d.parent.is_some());
        if details || parent {
            app.back();
        } else if app.searching() {
            // Back to what was found, the field ready for more typing.
            app.open_search();
        } else {
            app.select(None);
        }
    } else if app.searching() {
        app.close_search();
    } else if app.overall.get() {
        // The answer about everything goes away; asking again brings it back.
        app.overall.set(false);
        app.render();
    } else if app.hl.borrow().is_some() {
        // Every program shows again.
        app.hl.replace(None);
        app.render();
        app.queue_draw();
    } else {
        app.focus.replace(None);
        app.render();
    }
}

/// A target from a link or a check step: `port:<key>`, `folder:<path>`,
/// `address:<ip>`, `scan:<n>` / `bucket:<n>` (by index, for check steps),
/// `scan-at:<time>` / `moment:<time>` (by time, as links write them).
fn parse_target(s: &str, m: &Model) -> Option<Target> {
    let (kind, rest) = s.split_once(':').unwrap_or((s, ""));
    Some(match kind {
        "place" => Target::Place(rest.into()),
        "address" => Target::Address(rest.into()),
        "port" => Target::Port(rest.into()),
        "folder" => Target::Folder(rest.into()),
        "scan" => Target::Scan(timeline::scan_time(
            m.now,
            m.timeline.scans.get(rest.parse::<usize>().ok()?)?,
        )),
        "bucket" => Target::Bucket(timeline::bucket_time(
            &m.timeline,
            m.now,
            rest.parse().ok()?,
        )),
        "scan-at" => Target::Scan(rest.parse().ok()?),
        "moment" => Target::Bucket(rest.parse().ok()?),
        "sig" => Target::Signatures,
        "quarantined" => Target::Quarantined(rest.into()),
        // By place in the list, for check steps.
        "quarantine" => {
            Target::Quarantined(m.quarantine.get(rest.parse::<usize>().ok()?)?.id.clone())
        }
        "check" => Target::Check(crate::status::Kind::from_name(rest)?),
        "activity" => Target::Activity,
        "did-at" => Target::Did(rest.parse().ok()?),
        // By place in the record, newest first, for check steps.
        "did" => Target::Did(m.activity.get(rest.parse::<usize>().ok()?)?.time),
        "coverage" => Target::Coverage,
        "process" => Target::Process(rest.into()),
        "programs" => Target::Programs,
        "network" => Target::Network,
        "files" => Target::Files,
        "foil" => Target::Foil,
        _ => return None,
    })
}

fn target_uri(t: &Target) -> String {
    match t {
        Target::Place(l) => format!("place:{l}"),
        Target::Address(a) => format!("address:{a}"),
        Target::Port(k) => format!("port:{k}"),
        Target::Folder(p) => format!("folder:{p}"),
        Target::Scan(at) => format!("scan-at:{at}"),
        Target::Bucket(at) => format!("moment:{at}"),
        Target::Signatures => "sig".into(),
        Target::Quarantined(id) => format!("quarantined:{id}"),
        Target::Check(k) => format!("check:{}", k.name()),
        Target::Activity => "activity".into(),
        Target::Did(at) => format!("did-at:{at}"),
        Target::Coverage => "coverage".into(),
        Target::Process(k) => format!("process:{k}"),
        Target::Programs => "programs".into(),
        Target::Network => "network".into(),
        Target::Files => "files".into(),
        Target::Foil => "foil".into(),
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
                    crate::icons::refresh();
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
    let state = Rc::new(Poll {
        read: Cell::new(Instant::now()),
        seen: Cell::new(model::revision()),
        pending: Cell::new(false),
    });
    glib::timeout_add_local_once(POLL_SHOWN, move || poll_again(weak, state));
}

/// How often the window looks whether there is something to read: often
/// enough on screen that nothing seems late, and seldom while nobody sees it.
const POLL_SHOWN: Duration = Duration::from_millis(150);
const POLL_HIDDEN: Duration = Duration::from_secs(1);

struct Poll {
    /// When the model was last read again.
    read: Cell<Instant>,
    /// The data layer's revision at the last look.
    seen: Cell<u64>,
    /// Something changed that a hidden window has not read yet.
    pending: Cell<bool>,
}

fn poll_again(weak: std::rc::Weak<App>, state: Rc<Poll>) {
    let next = {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let shown = app
            .w
            .borrow()
            .as_ref()
            .is_some_and(|w| w.window.is_visible() && !w.window.is_suspended());
        let running = matches!(app.model.borrow().scan, ScanState::Running { .. });
        let rev = model::revision();
        let changed = state.seen.replace(rev) != rev;
        let since = state.read.get().elapsed();
        // The agent's answer streams in: follow it closely. Otherwise a few
        // times a second is plenty.
        let asking = app.asking();
        state.pending.set(state.pending.get() || changed);
        let due = if shown {
            state.pending.get()
                || (running || asking) && since >= 2 * POLL_SHOWN
                || since >= 13 * POLL_SHOWN
        } else {
            // Hidden: still follow the data layer, so a scan that ends or
            // finds something can be told on the desktop; within a second
            // after a change, else every half minute.
            state.pending.get() || since >= Duration::from_secs(30)
        };
        if due {
            app.reload();
            state.pending.set(false);
            state.read.set(Instant::now());
        }
        if shown { POLL_SHOWN } else { POLL_HIDDEN }
    };
    glib::timeout_add_local_once(next, move || poll_again(weak, state));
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

    /// The button somewhere under `root` with this tooltip.
    fn button_with_tip(root: &gtk::Widget, tip: &str) -> Option<gtk::Button> {
        if let Some(b) = root.downcast_ref::<gtk::Button>()
            && b.tooltip_text().as_deref() == Some(tip)
        {
            return Some(b.clone());
        }
        let mut c = root.first_child();
        while let Some(x) = c {
            if let Some(b) = button_with_tip(&x, tip) {
                return Some(b);
            }
            c = x.next_sibling();
        }
        None
    }

    /// The drawings never move or change size because of what is picked or
    /// said: not while an answer streams, not when the selection changes,
    /// not when a sheet is laid flat. There is no panel beside them to make
    /// room for. Needs a display; skipped without one.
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
            for (ww, hh) in [(1800, 950), (1250, 800), (880, 900), (800, 900)] {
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
                // In a narrow window the card and the answer stand in the
                // page, between the stage and the timeline: there the stage
                // holds still and the timeline makes room.
                let stacked = app.stacked();
                let held = move |g: Vec<(i32, i32, i32, i32)>| {
                    if stacked {
                        g.into_iter().take(2).collect()
                    } else {
                        g
                    }
                };
                let base = held(base);
                let check = |when: &str| {
                    let g = held(geometry(&app));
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
                // A click on bare ground puts the card away, and moves
                // nothing either.
                let place = app.model.borrow().places.first().map(|p| p.label.clone());
                if let Some(p) = place {
                    app.select(Some(Target::Place(p)));
                    pump(300);
                    app.click_away();
                    pump(300);
                    check("clicked away");
                    if app.sel.borrow().is_some() {
                        f.borrow_mut()
                            .push(format!("{ww}x{hh}: a click beside the card left it up"));
                    }
                }
                // The menu behind "more" stays up while the card is built
                // again under it, as it is whenever its numbers change.
                let place = app.model.borrow().places.first().map(|p| p.label.clone());
                if let Some(p) = place {
                    app.select(Some(Target::Place(p)));
                    pump(300);
                    let (more, stage) = {
                        let w = app.w.borrow();
                        let w = w.as_ref().expect("widgets");
                        let more = [&w.deck.card, &w.deck.band].into_iter().find_map(|part| {
                            button_with_tip(part.upcast_ref(), "More to do with this")
                        });
                        (more, w.canvases[0].clone())
                    };
                    let menu_up = || {
                        let mut c = stage.first_child();
                        while let Some(x) = c {
                            if x.is::<gtk::Popover>() && x.is_visible() {
                                return Some(x);
                            }
                            c = x.next_sibling();
                        }
                        None
                    };
                    match more {
                        None => f
                            .borrow_mut()
                            .push(format!("{ww}x{hh}: a place's card has no \"more\"")),
                        Some(more) => {
                            more.emit_clicked();
                            pump(300);
                            if menu_up().is_none() {
                                f.borrow_mut()
                                    .push(format!("{ww}x{hh}: \"more\" opened no menu"));
                            }
                            for _ in 0..3 {
                                if let Some(w) = app.w.borrow().as_ref() {
                                    w.deck.redraw();
                                }
                                app.render();
                                pump(250);
                            }
                            n.set(n.get() + 1);
                            match menu_up() {
                                Some(menu) => {
                                    if let Some(p) = menu.downcast_ref::<gtk::Popover>() {
                                        p.popdown();
                                    }
                                }
                                None => f.borrow_mut().push(format!(
                                    "{ww}x{hh}: the menu went away when the card was built again"
                                )),
                            }
                            pump(200);
                        }
                    }
                    app.select(None);
                    pump(300);
                    check("menu closed");
                }
                // A sheet laid flat is drawn where the stage was; the
                // settings and every fact stand over the drawings, not
                // beside them.
                // On every sheet laid flat the way back stands where a
                // click reaches it, and takes one click from anything
                // picked there. Every place is picked once: a dot whose box
                // was worked out a hair wrong closed the window.
                let places: Vec<String> =
                    (app.model.borrow().places.iter().map(|p| p.label.clone())).collect();
                for sheet in [Target::Network, Target::Programs, Target::Files] {
                    app.select(Some(sheet.clone()));
                    pump(300);
                    if sheet == Target::Network {
                        for p in &places {
                            app.pick(Target::Place(p.clone()));
                            pump(120);
                        }
                    }
                    let stage = app.w.borrow().as_ref().map(|w| w.canvases[0].clone());
                    let spot = stage
                        .as_ref()
                        .and_then(|c| c.link_spot(|c| matches!(c, Cmd::Sheets)));
                    match (stage, spot) {
                        (Some(c), Some((x, y))) => {
                            if let Some(t) = c.target_at(x, y) {
                                f.borrow_mut().push(format!(
                                    "{ww}x{hh}: on {sheet:?} the way back lies under {t:?}"
                                ));
                            }
                            if x < 0.0 || x > f64::from(c.width()) {
                                f.borrow_mut().push(format!(
                                    "{ww}x{hh}: on {sheet:?} the way back is out of view"
                                ));
                            }
                            app.run(Cmd::Sheets);
                            pump(300);
                            if app.sel.borrow().is_some() {
                                f.borrow_mut().push(format!(
                                    "{ww}x{hh}: the way back left {sheet:?} lying flat"
                                ));
                            }
                        }
                        _ => f
                            .borrow_mut()
                            .push(format!("{ww}x{hh}: {sheet:?} laid flat has no way back")),
                    }
                    app.select(None);
                    pump(200);
                }
                check("back from every plan");
                // What is picked on a plan can go while it is read (a
                // connection closes): the plan stays a plan.
                if let Some(p) = places.first() {
                    app.select(Some(Target::Network));
                    pump(200);
                    app.pick(Target::Place(p.clone()));
                    pump(200);
                    if app.flat() == Some(Target::Network) {
                        app.sel.replace(Some(Target::Place("Nowhere, ZZ".into())));
                        app.after_change();
                        app.render();
                        pump(200);
                        if *app.sel.borrow() != Some(Target::Network) {
                            f.borrow_mut().push(format!(
                                "{ww}x{hh}: the plan stood up when its place went: {:?}",
                                app.sel.borrow()
                            ));
                        }
                    } else {
                        f.borrow_mut()
                            .push(format!("{ww}x{hh}: a place picked on the plan left it"));
                    }
                    app.select(None);
                    pump(200);
                }
                app.select(Some(Target::Files));
                pump(300);
                check("files laid flat");
                app.open_prefs(prefs::Part::Files);
                pump(300);
                check("settings open");
                app.close_prefs();
                app.select(None);
                pump(300);
                check("at rest again");
            }
            // However long an answer is, the card with what can be done about
            // a threat stands whole above it: in a large window and in the
            // smallest that has a card.
            app.model.replace(demo::model("threat"));
            for (ww, hh) in [(1800, 950), (1000, 850)] {
                window.set_size_request(ww, hh);
                window.set_default_size(ww, hh);
                for _ in 0..40 {
                    pump(250);
                    if window.width() == ww && window.height() == hh {
                        break;
                    }
                }
                app.model.borrow_mut().answers.clear();
                app.model.borrow_mut().agent = AgentState::Idle;
                app.select(None);
                let t = (attention::items(&app.model.borrow()).iter())
                    .find(|i| matches!(i, attention::Item::Threat { .. }))
                    .map(|i| i.target());
                app.select(t);
                pump(300);
                app.explain();
                for _ in 0..80 {
                    pump(250);
                    if matches!(app.model.borrow().agent, AgentState::Answered { .. }) {
                        break;
                    }
                }
                pump(400);
                let w = app.w.borrow();
                let Some(w) = w.as_ref() else { return };
                let card = w.deck.card.compute_bounds(&w.over);
                let band = w.deck.band.compute_bounds(&w.over);
                n.set(n.get() + 1);
                let whole = w.deck.card.is_visible()
                    && w.deck.band.is_visible()
                    && (card.as_ref().zip(band.as_ref())).is_some_and(|(c, b)| {
                        c.y() >= 0.0 && c.y() + c.height() <= b.y() && b.height() >= 100.0
                    });
                if app.stacked() || !whole {
                    f.borrow_mut().push(format!(
                        "{ww}x{hh}: the answer covers the card: {card:?} {band:?}"
                    ));
                }
            }
            window.close();
            gapp.quit();
        });
        gapp.run_with_args::<&str>(&[]);
        assert!(failures.borrow().is_empty(), "{:#?}", failures.borrow());
        assert!(checked.get() >= 25, "only {} checks ran", checked.get());
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;
    use gtk::gdk::Key;

    #[test]
    fn each_key_does_one_thing_and_ctrl_makes_a_different_key() {
        assert_eq!(key_cmd(Key::c, false, false), Some(KeyCmd::Close));
        assert_eq!(key_cmd(Key::c, true, false), Some(KeyCmd::Copy));
        assert_eq!(key_cmd(Key::s, false, false), Some(KeyCmd::Stop));
        assert_eq!(key_cmd(Key::s, true, false), Some(KeyCmd::Scan));
        assert_eq!(key_cmd(Key::r, true, false), Some(KeyCmd::Refresh));
        assert_eq!(key_cmd(Key::F5, false, false), Some(KeyCmd::Refresh));
        assert_eq!(key_cmd(Key::e, true, false), Some(KeyCmd::AskAll));
        assert_eq!(key_cmd(Key::q, true, false), Some(KeyCmd::Quit));
        assert_eq!(key_cmd(Key::F10, true, true), None);
        assert_eq!(key_cmd(Key::F10, false, true), Some(KeyCmd::Menu));
        assert_eq!(key_cmd(Key::F10, false, false), None);
        assert_eq!(key_cmd(Key::x, false, false), None);
        let mut seen = std::collections::HashSet::new();
        for b in KEYS {
            for k in b.keys {
                assert!(seen.insert(*k), "{:?} is bound twice", k);
            }
        }
    }

    #[test]
    fn the_docs_list_every_key_as_the_window_does() {
        let row = |b: &Binding| {
            let mut what = b.what.chars();
            let first = what.next().map(|c| c.to_uppercase().to_string());
            format!(
                "| {} | {}{} |",
                b.shown.replace("  ", ", "),
                first.unwrap_or_default(),
                what.as_str()
            )
        };
        // The table's rows, below its head: the same keys, in the same
        // order, each with the same words.
        let docs: Vec<&str> = include_str!("../../docs/keys.md")
            .lines()
            .filter(|l| l.starts_with("| "))
            .skip(1)
            .collect();
        let window: Vec<String> = KEYS.iter().map(row).collect();
        assert_eq!(docs, window, "docs/keys.md and KEYS differ");
    }

    #[test]
    fn a_helper_program_that_hangs_is_stopped_at_the_limit() {
        let t = std::time::Instant::now();
        assert_eq!(
            output_within("sleep", &["5"], Duration::from_millis(200)),
            None
        );
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(
            output_within("echo", &["hi"], Duration::from_secs(2)).as_deref(),
            Some(&b"hi\n"[..])
        );
        assert_eq!(output_within("false", &[], Duration::from_secs(2)), None);
        assert_eq!(
            output_within("no-such-program-foil", &[], HELPER_LIMIT),
            None
        );
    }

    #[test]
    fn the_legend_names_only_connected_programs_with_a_colour() {
        let mut m = demo::model("");
        let names = legend_names(&m);
        assert!(!names.is_empty());
        assert!(names.len() <= theme::CAT_SLOTS);
        let first = names[0].clone();
        for p in &mut m.programs {
            if p.name == first {
                p.connections = 0;
            }
        }
        // A highlighted program that left the legend is no longer kept.
        assert!(!legend_names(&m).contains(&first));
    }

    #[test]
    fn the_layout_is_measured_again_only_when_label_counts_change() {
        let m = demo::model("");
        let mut n = m.clone();
        n.places[0].connections += 5;
        n.verdict.text = "Something else".into();
        assert_eq!(layout_key(&m), layout_key(&n));
        n.places.pop();
        assert_ne!(layout_key(&m), layout_key(&n));
    }

    #[test]
    fn links_and_check_steps_name_moments_by_time_or_by_index() {
        let m = demo::model("");
        let at = timeline::bucket_time(&m.timeline, m.now, 212);
        assert_eq!(parse_target("bucket:212", &m), Some(Target::Bucket(at)));
        let t = Target::Bucket(at);
        assert_eq!(parse_target(&target_uri(&t), &m), Some(t));
        let t = Target::Address("2001:db8:4::1a".into());
        assert_eq!(parse_target(&target_uri(&t), &m), Some(t));
        let first = timeline::scan_time(m.now, &m.timeline.scans[0]);
        assert_eq!(parse_target("scan:0", &m), Some(Target::Scan(first)));
        assert_eq!(parse_target("scan:99", &m), None);
    }

    #[test]
    fn a_notification_opens_the_page_it_names() {
        let m = demo::model("threat");
        let id = m.quarantine[0].id.clone();
        for t in [
            Target::Folder("/home/demo/Downloads/installers".into()),
            Target::Quarantined(id),
            Target::Port("tcp/5432/postgres".into()),
        ] {
            assert_eq!(parse_target(&target_uri(&t), &m), Some(t));
        }
        let note = notify::scan_finished(&m);
        let uri = target_uri(note.target.as_ref().unwrap());
        assert_eq!(parse_target(&uri, &m), note.target);
    }

    #[test]
    fn the_about_dialog_credits_what_foil_uses_and_names_db_ip() {
        let titles: Vec<&str> = ABOUT_CREDITS.iter().map(|(t, _)| *t).collect();
        assert_eq!(
            titles,
            [
                "Locations: DB-IP",
                "Coastlines: Natural Earth",
                "Virus scanner: ClamAV"
            ]
        );
        assert!(
            ABOUT_CREDITS[0]
                .1
                .contains("Creative Commons Attribution 4.0")
        );
        assert!(ABOUT_CREDITS[1].1.contains("public domain"));
        // Valid markup: the dialog shows it as such (links are a label's
        // own addition to Pango's markup).
        for (_, text) in ABOUT_CREDITS {
            let mut plain = text.replace("</a>", "");
            while let Some(i) = plain.find("<a ") {
                let end = i + plain[i..].find('>').unwrap();
                plain.replace_range(i..=end, "");
            }
            assert!(gtk::pango::parse_markup(&plain, '\0').is_ok(), "{text}");
        }
        assert!(!ABOUT.contains("daemon") && ABOUT.len() < 140);
    }
}
