//! Taking Foil off this computer, in one small dialog: what goes, as icons
//! on a line; what Foil kept, each with a switch to keep it; and one
//! button. The same icons then show how far it is, and the dialog ends by
//! saying that Foil is gone. No terminal: the password is asked in the
//! desktop's own prompt.

use super::foot::icon_button;
use super::glyph::{self, Glyph};
use super::inspector::{clear, copy_button, keycap, selectable};
use super::steps::{Part, Steps};
use super::{App, text};
use crate::uninstall::{Data, Gone, Own, Step, Stopped};
use adw::prelude::*;
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How wide the dialog is, where the window has it.
const WIDTH: i32 = 420;

/// What there is to remove, read once when the dialog opens.
#[derive(Debug, Clone)]
pub struct There {
    /// The firewall helper is there: the password is asked.
    pub helper: bool,
    /// Blocks Foil has in the firewall now.
    pub blocks: usize,
    pub kept: Vec<(Data, u64)>,
    /// Files in the quarantine.
    pub held: usize,
}

/// Where the removal stands.
#[derive(Debug, Clone, PartialEq)]
enum Stage {
    /// Asking; with a line about the last try, if there was one.
    Asking(Option<String>),
    Going(Step),
    Gone(Gone),
    /// The desktop could not ask for the password: a terminal can.
    NoPassword(String),
    Failed(String),
}

/// One thing Foil kept: its row, and whether it stays.
struct Kept {
    what: Data,
    name: &'static str,
    fate: gtk::Label,
    /// What the line says while it stays.
    detail: String,
    keep: gtk::Switch,
}

pub struct Remove {
    dialog: adw::Dialog,
    app: Weak<App>,
    /// Which parts the icons stand for, in order.
    parts: Vec<Step>,
    steps: Steps,
    title: gtk::Label,
    said: gtk::Label,
    keep: gtk::Box,
    kept: Vec<Kept>,
    /// What stays behind when Foil is gone.
    left: gtk::Box,
    buttons: gtk::Box,
    /// All of it, to measure how high the dialog has to be.
    root: gtk::Box,
    password: bool,
    stage: RefCell<Stage>,
    /// The application stays while the removal runs, also when its window
    /// is closed: half a removal is worse than none.
    hold: RefCell<Option<gio::ApplicationHoldGuard>>,
    /// Foil is gone: closing the dialog ends the program.
    over: Cell<bool>,
}

/// The icon and name of something Foil kept.
fn face(what: Data) -> (Glyph, &'static str) {
    match what {
        Data::Settings => (Glyph::Settings, "Settings"),
        Data::History => (Glyph::History, "History"),
        Data::Quarantine => (Glyph::Quarantine, "Quarantine"),
        Data::Map => (Glyph::Place, "City map"),
    }
}

fn label(s: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::new(Some(s));
    l.set_xalign(0.0);
    for c in classes {
        l.add_css_class(c);
    }
    l
}

impl Remove {
    pub fn open(app: &App, window: &impl IsA<gtk::Widget>, there: There) -> Rc<Remove> {
        let dialog = adw::Dialog::new();
        dialog.set_title("Remove Foil");
        dialog.add_css_class("foil-dialog");
        dialog.set_content_width(WIDTH);
        let root = gtk::Box::new(gtk::Orientation::Vertical, 18);
        root.add_css_class("foil-remove");

        let title = label("", &["foil-title"]);
        title.set_halign(gtk::Align::Center);
        title.set_accessible_role(gtk::AccessibleRole::Heading);
        root.append(&title);

        // What goes, in the order it goes.
        let blocks = match there.blocks {
            0 => "Foil's firewall helper".to_string(),
            n => format!(
                "Foil's firewall helper, with the {} Foil added",
                text::plural(n, "block", "blocks")
            ),
        };
        let mut parts = Vec::new();
        let mut faces = Vec::new();
        if there.helper {
            parts.push(Step::Firewall);
            faces.push(Part(Glyph::Shield, "Firewall", &blocks));
        }
        parts.push(Step::Desktop);
        faces.push(Part(
            Glyph::Watch,
            "Watch, bar, menu",
            "The background watch, Foil's mark in the bar, and Scan With Foil in the file manager",
        ));
        parts.push(Step::Foil);
        faces.push(Part(
            Glyph::Sheets,
            "Foil",
            "The program, its launcher entry and its icon",
        ));
        let steps = Steps::new(&faces);
        root.append(&steps.root);

        let said = label("", &["foil-notice"]);
        said.set_wrap(true);
        said.set_wrap_mode(gtk::pango::WrapMode::WordChar);
        said.set_justify(gtk::Justification::Center);
        said.set_xalign(0.5);
        selectable(&said);
        root.append(&said);

        // What Foil kept: it stays, unless its switch is turned off.
        let keep = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let mut kept = Vec::new();
        if !there.kept.is_empty() {
            let cap = label("Keep", &["foil-sec-cap", "foil-keep-cap"]);
            cap.set_accessible_role(gtk::AccessibleRole::Heading);
            keep.append(&cap);
        }
        for (what, size) in &there.kept {
            let (g, name) = face(*what);
            let detail = match what {
                Data::Quarantine if there.held > 0 => text::plural(there.held, "file", "files"),
                _ => text::bytes(*size),
            };
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            row.add_css_class("foil-set");
            let icon = glyph::image(g);
            icon.set_accessible_role(gtk::AccessibleRole::Presentation);
            row.append(&icon);
            row.append(&label(name, &[]));
            let fate = label(&detail, &["foil-muted", "foil-small", "foil-tnum"]);
            fate.set_hexpand(true);
            fate.set_xalign(1.0);
            row.append(&fate);
            let switch = gtk::Switch::new();
            switch.set_active(true);
            switch.set_valign(gtk::Align::Center);
            switch.update_property(&[gtk::accessible::Property::Label(&format!("Keep {name}"))]);
            row.append(&switch);
            keep.append(&row);
            kept.push(Kept {
                what: *what,
                name,
                fate,
                detail,
                keep: switch,
            });
        }
        root.append(&keep);

        let left = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.append(&left);
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        buttons.set_homogeneous(true);
        root.append(&buttons);

        // On a low window the dialog scrolls instead of being cut off.
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_propagate_natural_height(true);
        scroll.set_child(Some(&root));
        dialog.set_child(Some(&scroll));

        let r = Rc::new(Remove {
            dialog,
            app: app.self_weak(),
            parts,
            steps,
            title,
            said,
            keep,
            kept,
            left,
            buttons,
            root,
            password: there.helper,
            stage: RefCell::new(Stage::Asking(None)),
            hold: RefCell::new(None),
            over: Cell::new(false),
        });
        for k in &r.kept {
            let weak = Rc::downgrade(&r);
            k.keep.connect_active_notify(move |_| {
                if let Some(r) = weak.upgrade() {
                    r.say_fates();
                }
            });
        }
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = Rc::downgrade(&r);
        keys.connect_key_pressed(move |_, key, _, state| {
            let plain = !state.intersects(
                gtk::gdk::ModifierType::CONTROL_MASK
                    | gtk::gdk::ModifierType::ALT_MASK
                    | gtk::gdk::ModifierType::SUPER_MASK,
            );
            match weak.upgrade() {
                Some(r) if plain && r.key(key) => glib::Propagation::Stop,
                _ => glib::Propagation::Proceed,
            }
        });
        r.dialog.add_controller(keys);
        // The dialog holds itself: it goes when it is closed.
        let me = RefCell::new(Some(r.clone()));
        r.dialog.connect_closed(move |_| {
            if let Some(r) = me.take()
                && let Some(app) = r.app.upgrade()
            {
                app.removing.replace(None);
                if r.over.get() {
                    app.end();
                }
            }
        });
        r.set(Stage::Asking(None));
        r.dialog.present(Some(window));
        r
    }

    /// Beside each thing: how much it is, or that it goes for good.
    fn say_fates(&self) {
        for k in &self.kept {
            let stays = k.keep.is_active();
            k.fate
                .set_label(if stays { &k.detail } else { "deleted for good" });
            for (class, on) in [("foil-muted", stays), ("foil-goes", !stays)] {
                if on {
                    k.fate.add_css_class(class);
                } else {
                    k.fate.remove_css_class(class);
                }
            }
        }
    }

    fn key(self: &Rc<Self>, key: gtk::gdk::Key) -> bool {
        use gtk::gdk::Key;
        let stage = self.stage.borrow().clone();
        match (stage, key) {
            (Stage::Asking(_) | Stage::Failed(_), Key::y | Key::Y) => self.go(),
            (Stage::NoPassword(_), Key::y | Key::Y) => self.terminal(),
            (Stage::Going(_), _) => return false,
            (_, Key::n | Key::N) => {
                self.dialog.close();
            }
            _ => return false,
        }
        true
    }

    fn set(self: &Rc<Self>, stage: Stage) {
        self.stage.replace(stage.clone());
        let going = matches!(stage, Stage::Going(_));
        self.dialog.set_can_close(!going);
        self.title.set_label(match &stage {
            Stage::Asking(_) => "Remove Foil?",
            Stage::Going(_) => "Removing Foil…",
            Stage::Gone(_) => "Foil is gone",
            Stage::NoPassword(_) => "Foil is not removed",
            Stage::Failed(_) => "Removal not finished",
        });
        let said = match &stage {
            Stage::Asking(last) => last.clone(),
            // Said where the buttons were, so nothing moves.
            Stage::Going(_) => None,
            Stage::Gone(_) => self.stays(),
            Stage::NoPassword(why) | Stage::Failed(why) => Some(why.clone()),
        };
        self.said.set_visible(said.is_some());
        self.said.set_label(said.as_deref().unwrap_or_default());
        let wrong = matches!(stage, Stage::NoPassword(_) | Stage::Failed(_));
        if wrong {
            self.said.add_css_class("warn");
        } else {
            self.said.remove_css_class("warn");
        }
        match &stage {
            Stage::Going(step) => {
                let i = self.parts.iter().position(|p| p == step).unwrap_or(0);
                self.steps.at(Some(i), 0.0);
            }
            Stage::Gone(_) => self.steps.at(Some(self.parts.len()), 0.0),
            // How far a failed one got is what its icons go on showing.
            Stage::Failed(_) => {}
            _ => self.steps.at(None, 0.0),
        }
        self.keep
            .set_visible(!self.kept.is_empty() && !matches!(stage, Stage::Gone(_)));
        self.keep.set_sensitive(!going);
        self.say_left(match &stage {
            Stage::Gone(g) => Some(g),
            _ => None,
        });
        self.say_buttons(&stage);
        // As high as what it says now, and no higher.
        // The dialog's border takes a pixel on every side.
        let least = self.root.measure(gtk::Orientation::Horizontal, -1).0;
        let wide = least.max(WIDTH - 2);
        let high = self.root.measure(gtk::Orientation::Vertical, wide).1;
        self.dialog.set_content_height(high + 2);
    }

    /// Once Foil is gone: what of it was kept, in one line.
    fn stays(&self) -> Option<String> {
        let names: Vec<&str> = self
            .kept
            .iter()
            .filter(|k| k.keep.is_active())
            .map(|k| k.name)
            .collect();
        (!names.is_empty()).then(|| format!("Kept: {}", names.join(", ").to_lowercase()))
    }

    /// What Foil set up beside itself and leaves alone, each with the
    /// command that removes it.
    fn say_left(&self, gone: Option<&Gone>) {
        clear(&self.left);
        self.left
            .set_visible(gone.is_some_and(|g| *g != Gone::default()));
        let Some(g) = gone else { return };
        if !g.left.is_empty() {
            self.left.append(&label(
                "Still installed",
                &["foil-sec-cap", "foil-keep-cap"],
            ));
        }
        for (name, command) in &g.left {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            row.add_css_class("foil-set");
            row.set_tooltip_text(Some(command));
            let icon = glyph::image(Glyph::Program);
            icon.set_accessible_role(gtk::AccessibleRole::Presentation);
            row.append(&icon);
            let n = label(name, &[]);
            n.set_hexpand(true);
            row.append(&n);
            row.append(&label("copy command", &["foil-muted", "foil-small"]));
            let command = command.clone();
            row.append(&copy_button(
                &format!("the command that removes {name}"),
                move || command.clone(),
            ));
            self.left.append(&row);
        }
        for why in &g.stayed {
            let l = label(why, &["foil-muted", "foil-small", "foil-promise"]);
            l.set_wrap(true);
            l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            selectable(&l);
            self.left.append(&l);
        }
    }

    fn say_buttons(self: &Rc<Self>, stage: &Stage) {
        clear(&self.buttons);
        let add = |g: Option<Glyph>, word: &str, key: &str, class: Option<&str>| {
            let (b, icon, _) = icon_button(g.unwrap_or(Glyph::Remove), word);
            icon.set_visible(g.is_some());
            b.add_css_class("foil-big");
            if let Some(c) = class {
                b.add_css_class(c);
            }
            if let Some(inner) = b.child().and_downcast::<gtk::Box>() {
                inner.append(&keycap(key));
            }
            self.buttons.append(&b);
            b
        };
        let close = |b: &gtk::Button| {
            let weak = Rc::downgrade(self);
            b.connect_clicked(move |_| {
                if let Some(r) = weak.upgrade() {
                    r.dialog.close();
                }
            });
            // Enter is the safe one.
            self.dialog.set_focus(Some(b));
        };
        let on = |b: &gtk::Button, f: fn(&Rc<Remove>)| {
            let weak = Rc::downgrade(self);
            b.connect_clicked(move |_| {
                if let Some(r) = weak.upgrade() {
                    f(&r);
                }
            });
        };
        match stage {
            Stage::Going(step) => {
                let now = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                now.add_css_class("foil-big");
                now.add_css_class("foil-muted");
                now.set_halign(gtk::Align::Center);
                let (g, word) = match step {
                    Step::Firewall => (Glyph::Lock, "Waiting for your password…"),
                    Step::Desktop => (Glyph::Watch, "Stopping the watch…"),
                    Step::Foil => (Glyph::Trash, "Deleting…"),
                };
                let icon = glyph::image(g);
                icon.set_accessible_role(gtk::AccessibleRole::Presentation);
                now.append(&icon);
                now.append(&label(word, &[]));
                self.buttons.append(&now);
            }
            Stage::Gone(_) => close(&add(None, "Close", "n", None)),
            Stage::Asking(_) => {
                close(&add(None, "Cancel", "n", None));
                let b = add(Some(Glyph::Trash), "Remove", "y", Some("bad"));
                if self.password {
                    b.set_tooltip_text(Some("Asks for your password"));
                }
                on(&b, Remove::go);
            }
            Stage::NoPassword(_) => {
                close(&add(None, "Close", "n", None));
                let b = add(Some(Glyph::Reveal), "Use a terminal", "y", None);
                b.set_tooltip_text(Some("The same there: foil --uninstall"));
                on(&b, Remove::terminal);
            }
            Stage::Failed(_) => {
                close(&add(None, "Close", "n", None));
                // Without its program there is nothing left to try with.
                if self.app.upgrade().is_some_and(|a| a.demo)
                    || crate::desk::own_program().is_some()
                {
                    on(
                        &add(Some(Glyph::Update), "Try again", "y", None),
                        Remove::go,
                    );
                }
            }
        }
    }

    /// Yes: take it away.
    fn go(self: &Rc<Self>) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        self.set(Stage::Going(self.parts[0]));
        if app.demo {
            self.pretend();
            return;
        }
        self.hold
            .replace(gio::Application::default().map(|a| a.hold()));
        app.leave(true);
        let delete: Vec<Data> = self
            .kept
            .iter()
            .filter(|k| !k.keep.is_active())
            .map(|k| k.what)
            .collect();
        type Shared = Arc<Mutex<(Option<Step>, Option<Result<Gone, Stopped>>)>>;
        let shared: Shared = Arc::default();
        {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let told = shared.clone();
                let r = crate::uninstall::remove(&delete, &move |step| {
                    told.lock().unwrap_or_else(|e| e.into_inner()).0 = Some(step);
                });
                shared.lock().unwrap_or_else(|e| e.into_inner()).1 = Some(r);
            });
        }
        // Held by the timer, not weakly: the window may be closed before
        // it is over, and the end still has to be seen.
        let me = self.clone();
        glib::timeout_add_local(Duration::from_millis(80), move || {
            let (step, done) = {
                let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
                (s.0, s.1.take())
            };
            let Some(done) = done else {
                if let Some(step) = step
                    && *me.stage.borrow() != Stage::Going(step)
                {
                    me.set(Stage::Going(step));
                }
                return glib::ControlFlow::Continue;
            };
            me.ended(done);
            glib::ControlFlow::Break
        });
    }

    fn ended(self: &Rc<Self>, r: Result<Gone, Stopped>) {
        // Something of Foil went, also when the rest did not: there is no
        // Foil to go back to once its program is gone.
        let here = crate::desk::own_program().is_some();
        self.over.set(r.is_ok() || !here);
        if r.is_err()
            && here
            && let Some(app) = self.app.upgrade()
        {
            app.leave(false);
        }
        self.set(match r {
            Ok(g) => Stage::Gone(g),
            Err(Stopped::Cancelled) => {
                Stage::Asking(Some("Cancelled. Nothing was removed.".into()))
            }
            Err(Stopped::NoPassword(why)) => Stage::NoPassword(why),
            Err(Stopped::Failed(why)) => Stage::Failed(why),
        });
        self.hold.replace(None);
    }

    /// The desktop cannot ask for the password: a terminal can.
    fn terminal(self: &Rc<Self>) {
        if self.app.upgrade().is_some_and(|a| a.demo) {
            self.dialog.close();
            return;
        }
        match Own::Remove.open() {
            // The terminal has it from here: this window would only be a
            // Foil that is being removed.
            Ok(()) => {
                self.over.set(true);
                self.dialog.close();
            }
            Err(e) => self.set(Stage::Failed(e)),
        }
    }

    /// The demo's removal: nothing goes, every step passes.
    fn pretend(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            for i in 0.. {
                {
                    let Some(r) = weak.upgrade() else { return };
                    let Some(step) = r.parts.get(i).copied() else {
                        r.set(Stage::Gone(demo_gone()));
                        return;
                    };
                    r.set(Stage::Going(step));
                }
                glib::timeout_future(Duration::from_millis(1100)).await;
            }
        });
    }

    /// The dialog at a stage by name, for a still.
    pub fn show_still(self: &Rc<Self>, stage: &str) {
        if stage != "asking"
            && let Some(k) = self.kept.last()
        {
            k.keep.set_active(false);
        }
        match stage {
            "delete" => {}
            // As the button does it: outside the demo this is for real.
            "yes" => self.go(),
            "going" => self.set(Stage::Going(Step::Desktop)),
            "gone" => self.set(Stage::Gone(demo_gone())),
            "no-password" => self.set(Stage::NoPassword(
                crate::firewall::refused(b"No authentication agent found.").into(),
            )),
            "failed" => self.set(Stage::Failed(
                "Foil is not fully removed. Still there: the firewall helper.".into(),
            )),
            _ => self.set(Stage::Asking(None)),
        }
    }
}

fn demo_gone() -> Gone {
    Gone {
        left: vec![
            ("ClamAV".into(), "sudo pacman -Rns clamav".into()),
            ("Rust".into(), "sudo pacman -Rns rust".into()),
        ],
        stayed: Vec::new(),
    }
}

/// What the demo has to remove.
pub fn demo_there() -> There {
    There {
        helper: true,
        blocks: 3,
        kept: vec![
            (Data::Settings, 4_200),
            (Data::History, 318_000),
            (Data::Quarantine, 88_000),
            (Data::Map, 124_600_000),
        ],
        held: 2,
    }
}
