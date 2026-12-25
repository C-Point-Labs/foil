//! The foot of Foil's own settings: which Foil this is, whether there is a
//! newer one, and the way to About and to removing it.
//!
//! Updating is one button that says the one thing there is to do now: look
//! for a newer Foil, get it, open it. While it is being made, the button
//! gives way to its parts as icons on a line.

use super::glyph::{self, Glyph};
use super::steps::{Part, Steps};
use super::{App, Tone, inspector};
use crate::update::{self, Offer, Outcome};
use gtk::glib;
use gtk::prelude::*;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::{Rc, Weak};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Where the update stands.
#[derive(Debug, Clone, PartialEq)]
pub enum Stage {
    /// Nobody asked yet whether there is a newer Foil.
    Unknown,
    Checking,
    /// GitHub could not be asked, and why.
    Unasked(String),
    /// This Foil is the newest: there is nothing to do.
    Newest,
    /// A newer Foil is out.
    Out(Offer),
    /// It is being made: which step, for how many seconds, and how many
    /// seconds in all.
    Making(&'static str, f64, u64),
    /// It was not made, and why. The Foil that runs is untouched.
    Unmade(Offer, String),
    /// It is in place, at this path: only the restart is left.
    Ready(String, PathBuf),
}

/// What the foot shows for a stage.
#[derive(Debug, PartialEq)]
struct Shown {
    name: String,
    status: String,
    /// The button's icon and word, and whether it stands out.
    button: Option<(Glyph, &'static str, bool)>,
    /// What went wrong.
    wrong: Option<String>,
}

fn shown(stage: &Stage) -> Shown {
    let s = |name: String, status: String, button| Shown {
        name,
        status,
        button,
        wrong: None,
    };
    let mine = update::name_line;
    let have = || format!("you have {}", update::NUMBER);
    match stage {
        Stage::Unknown => s(
            mine(),
            update::build_line(),
            Some((Glyph::Update, "Check for updates", false)),
        ),
        Stage::Checking => s(mine(), "Checking…".into(), None),
        Stage::Newest => s(mine(), update::build_line(), None),
        Stage::Out(new) => s(new.line(), have(), Some((Glyph::Download, "Update", true))),
        Stage::Making(step, _, all) => s(
            "Updating Foil".into(),
            format!("{step} · {}:{:02}", all / 60, all % 60),
            None,
        ),
        Stage::Ready(version, _) => s(
            format!("Foil {version} is ready"),
            have(),
            Some((Glyph::Update, "Restart", true)),
        ),
        Stage::Unasked(why) => Shown {
            wrong: Some(why.clone()),
            ..s(
                mine(),
                update::build_line(),
                Some((Glyph::Update, "Try again", false)),
            )
        },
        Stage::Unmade(new, why) => Shown {
            wrong: Some(format!("The update did not work. {why}")),
            ..s(
                new.line(),
                have(),
                Some((Glyph::Update, "Try again", false)),
            )
        },
    }
}

/// A button with an icon before its word.
pub fn icon_button(g: Glyph, word: &str) -> (gtk::Button, gtk::DrawingArea, gtk::Label) {
    let b = gtk::Button::new();
    b.add_css_class("foil-b");
    b.set_focus_on_click(false);
    b.set_cursor_from_name(Some("pointer"));
    b.set_valign(gtk::Align::Center);
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 7);
    inner.set_halign(gtk::Align::Center);
    let icon = glyph::image(g);
    // The word beside it says it already.
    icon.set_accessible_role(gtk::AccessibleRole::Presentation);
    let label = gtk::Label::new(Some(word));
    inner.append(&icon);
    inner.append(&label);
    b.set_child(Some(&inner));
    b.update_property(&[gtk::accessible::Property::Label(word)]);
    (b, icon, label)
}

pub struct Foot {
    pub root: gtk::Box,
    app: Weak<App>,
    stage: RefCell<Stage>,
    name: gtk::Label,
    status: gtk::Label,
    button: gtk::Button,
    icon: gtk::DrawingArea,
    word: gtk::Label,
    /// In the button's place when this Foil is the newest.
    newest: gtk::Box,
    steps: Steps,
    wrong: gtk::Label,
    remove: gtk::Button,
}

fn line(classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::new(None);
    l.set_xalign(0.0);
    for c in classes {
        l.add_css_class(c);
    }
    l
}

impl Foot {
    pub fn new(app: &Rc<App>) -> Rc<Foot> {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 10);
        root.add_css_class("foil-sheet-foot");

        // This Foil, and the one thing to do about it.
        let first = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        let words = gtk::Box::new(gtk::Orientation::Vertical, 1);
        words.set_hexpand(true);
        words.set_valign(gtk::Align::Center);
        let name = line(&["foil-strong", "foil-bold", "foil-tnum"]);
        name.set_ellipsize(gtk::pango::EllipsizeMode::End);
        name.set_tooltip_text(Some(&crate::version()));
        let status = line(&["foil-muted", "foil-small", "foil-tnum"]);
        status.set_ellipsize(gtk::pango::EllipsizeMode::End);
        words.append(&name);
        words.append(&status);
        first.append(&words);
        let (button, icon, word) = icon_button(Glyph::Update, "");
        first.append(&button);
        let newest = gtk::Box::new(gtk::Orientation::Horizontal, 7);
        newest.add_css_class("foil-newest");
        newest.set_valign(gtk::Align::Center);
        let check = glyph::image(Glyph::Expected);
        check.set_accessible_role(gtk::AccessibleRole::Presentation);
        newest.append(&check);
        newest.append(&gtk::Label::new(Some("Up to date")));
        first.append(&newest);
        root.append(&first);

        let steps = Steps::new(&[
            Part(Glyph::Download, "Get", "Fetch the newest Foil from GitHub"),
            Part(Glyph::Build, "Build", "Build it here, on this computer"),
            Part(Glyph::Install, "Install", "Put it in this one's place"),
            Part(Glyph::Update, "Restart", "Open the new Foil: your click"),
        ]);
        root.append(&steps.root);

        let wrong = line(&["foil-notice", "warn", "foil-small"]);
        wrong.set_wrap(true);
        wrong.set_wrap_mode(gtk::pango::WrapMode::WordChar);
        inspector::selectable(&wrong);
        root.append(&wrong);

        let second = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        second.add_css_class("foil-foot-links");
        let (about, ..) = icon_button(Glyph::Info, "About");
        let (remove, ..) = icon_button(Glyph::Trash, "Remove…");
        remove.set_hexpand(true);
        remove.set_halign(gtk::Align::End);
        remove.set_tooltip_text(Some("Take Foil off this computer; asks first"));
        for (b, about_it) in [(&about, true), (&remove, false)] {
            b.add_css_class("quiet");
            let weak = Rc::downgrade(app);
            b.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.close_prefs();
                    if about_it {
                        app.about();
                    } else {
                        app.run(inspector::Cmd::RemoveFoil);
                    }
                }
            });
            second.append(b);
        }
        root.append(&second);

        let foot = Rc::new(Foot {
            root,
            app: Rc::downgrade(app),
            stage: RefCell::new(Stage::Unknown),
            name,
            status,
            button,
            icon,
            word,
            newest,
            steps,
            wrong,
            remove,
        });
        foot.set(Stage::Unknown);
        let weak = Rc::downgrade(&foot);
        foot.button.connect_clicked(move |_| {
            if let Some(foot) = weak.upgrade() {
                foot.pressed();
            }
        });
        foot
    }

    /// Show the foot at `stage`.
    pub fn set(&self, stage: Stage) {
        let s = shown(&stage);
        self.name.set_label(&s.name);
        self.status.set_label(&s.status);
        self.button.set_visible(s.button.is_some());
        if let Some((g, word, stands_out)) = s.button {
            glyph::set(&self.icon, g);
            self.word.set_label(word);
            self.button
                .update_property(&[gtk::accessible::Property::Label(word)]);
            if stands_out {
                self.button.add_css_class("pri");
            } else {
                self.button.remove_css_class("pri");
            }
            self.button.set_tooltip_text(Some(match &stage {
                Stage::Out(_) | Stage::Unmade(..) => {
                    "Get and build it here, in the background; Foil stays in use"
                }
                Stage::Ready(..) => "Open the new Foil in place of this one",
                _ => "Ask GitHub whether there is a newer Foil",
            }));
        }
        self.newest.set_visible(stage == Stage::Newest);
        let steps = match &stage {
            Stage::Making(step, secs, _) => {
                let (part, far) = update::progress(step, *secs);
                Some((part, far))
            }
            Stage::Ready(..) => Some((3, 0.0)),
            _ => None,
        };
        self.steps.root.set_visible(steps.is_some());
        if let Some((part, far)) = steps {
            self.steps.at(Some(part), far);
        }
        self.wrong.set_visible(s.wrong.is_some());
        self.wrong.set_label(s.wrong.as_deref().unwrap_or_default());
        // A Foil that is being replaced is not removed meanwhile.
        self.remove
            .set_sensitive(!matches!(stage, Stage::Making(..)));
        self.stage.replace(stage);
    }

    /// What was asked earlier may have changed: a later look at Foil's
    /// settings may ask again.
    pub fn look_again(&self) {
        let old = matches!(*self.stage.borrow(), Stage::Newest | Stage::Unasked(_));
        if old {
            self.set(Stage::Unknown);
        }
    }

    fn pressed(self: &Rc<Self>) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        let stage = self.stage.borrow().clone();
        match stage {
            Stage::Checking | Stage::Newest | Stage::Making(..) => {}
            Stage::Unknown | Stage::Unasked(_) => self.check(app.demo),
            Stage::Out(new) | Stage::Unmade(new, _) => {
                if app.demo {
                    self.pretend(new);
                } else {
                    self.make(new);
                }
            }
            Stage::Ready(..) if app.demo => self.set(Stage::Unknown),
            Stage::Ready(_, exe) => match update::open_after_this_one(&exe) {
                Ok(()) => app.end_for_restart(),
                Err(e) => {
                    self.wrong.set_label(&e);
                    self.wrong.set_visible(true);
                }
            },
        }
    }

    /// Ask GitHub, off the main thread.
    fn check(self: &Rc<Self>, demo: bool) {
        self.set(Stage::Checking);
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let r = if demo {
                glib::timeout_future(Duration::from_millis(700)).await;
                Ok(Some(demo_offer()))
            } else {
                gtk::gio::spawn_blocking(update::check)
                    .await
                    .unwrap_or_else(|_| Err("Foil could not ask GitHub.".into()))
            };
            let Some(foot) = weak.upgrade() else { return };
            foot.set(match r {
                Ok(None) => Stage::Newest,
                Ok(Some(new)) => Stage::Out(new),
                Err(e) => Stage::Unasked(e),
            });
        });
    }

    /// Get, build and install it, off the main thread, each step shown.
    fn make(self: &Rc<Self>, new: Offer) {
        type Shared = Arc<Mutex<(&'static str, Option<Result<Outcome, String>>)>>;
        let shared: Shared = Arc::new(Mutex::new(("", None)));
        {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let told = shared.clone();
                let r = update::run(&move |step| {
                    told.lock().unwrap_or_else(|e| e.into_inner()).0 = step;
                });
                shared.lock().unwrap_or_else(|e| e.into_inner()).1 = Some(r);
            });
        }
        let began = Instant::now();
        // The step now, and when it began.
        let mut at = ("", began);
        self.set(Stage::Making("Looking for a newer Foil", 0.0, 0));
        let weak = Rc::downgrade(self);
        glib::timeout_add_local(Duration::from_millis(100), move || {
            let Some(foot) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let (step, done) = {
                let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
                (s.0, s.1.take())
            };
            let Some(done) = done else {
                if at.0 != step {
                    at = (step, Instant::now());
                }
                foot.set(Stage::Making(
                    if step.is_empty() {
                        "Looking for a newer Foil"
                    } else {
                        step
                    },
                    at.1.elapsed().as_secs_f64(),
                    began.elapsed().as_secs(),
                ));
                return glib::ControlFlow::Continue;
            };
            let away = foot.app.upgrade().filter(|a| !a.prefs_open());
            match done {
                Ok(Outcome::Newest) => foot.set(Stage::Newest),
                Ok(Outcome::Installed { version, exe }) => {
                    // "0.5.0 (2b7f918e7252)": the number is what is read.
                    let number = version.split(' ').next().unwrap_or_default().to_string();
                    // The settings may be closed by now.
                    if let Some(app) = away {
                        app.tell(
                            format!("Foil {number} is ready. Restart it at the gear."),
                            Tone::Plain,
                            None,
                        );
                    }
                    foot.set(Stage::Ready(number, exe));
                }
                Err(e) => {
                    if let Some(app) = away {
                        app.tell(
                            format!("The update did not work; the Foil you have is untouched. {e}"),
                            Tone::Warn,
                            None,
                        );
                    }
                    foot.set(Stage::Unmade(new.clone(), e));
                }
            }
            glib::ControlFlow::Break
        });
    }

    /// The demo's update: nothing is fetched, every step passes.
    fn pretend(self: &Rc<Self>, new: Offer) {
        let steps = [
            ("Getting the newest", 1.2),
            ("Building the helper", 0.8),
            ("Building Foil", 3.0),
            ("Installing", 1.0),
        ];
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let began = Instant::now();
            for (step, secs) in steps {
                let at = Instant::now();
                while at.elapsed().as_secs_f64() < secs {
                    let Some(foot) = weak.upgrade() else { return };
                    // Quicker than a real one, so the line goes as far.
                    let far = at.elapsed().as_secs_f64() * 30.0;
                    foot.set(Stage::Making(step, far, began.elapsed().as_secs()));
                    drop(foot);
                    glib::timeout_future(Duration::from_millis(100)).await;
                }
            }
            if let Some(foot) = weak.upgrade() {
                foot.set(Stage::Ready(new.number.unwrap_or_default(), PathBuf::new()));
            }
        });
    }

    /// The foot at a stage by name, for a still.
    pub fn show_still(&self, stage: &str) {
        let new = demo_offer();
        self.set(match stage {
            "newest" => Stage::Newest,
            "out" => Stage::Out(new),
            "ready" => Stage::Ready("9.0.0".into(), PathBuf::new()),
            "failed" => Stage::Unmade(new, "error: could not compile `gtk4`.".into()),
            _ => Stage::Making("Building Foil", 21.0, 33),
        });
    }
}

fn demo_offer() -> Offer {
    Offer {
        number: Some("9.0.0".into()),
        commit: "0123456789ab".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_button_says_the_one_thing_to_do_now() {
        let word = |s: Stage| shown(&s).button.map(|(_, w, _)| w);
        assert_eq!(word(Stage::Unknown), Some("Check for updates"));
        assert_eq!(word(Stage::Checking), None);
        assert_eq!(word(Stage::Newest), None);
        assert_eq!(word(Stage::Out(demo_offer())), Some("Update"));
        assert_eq!(word(Stage::Making("Building Foil", 1.0, 1)), None);
        assert_eq!(
            word(Stage::Ready("9.0.0".into(), "/x".into())),
            Some("Restart")
        );
        let failed = shown(&Stage::Unmade(demo_offer(), "No room.".into()));
        assert_eq!(failed.button.map(|(_, w, _)| w), Some("Try again"));
        assert!(failed.wrong.is_some_and(|w| w.ends_with("No room.")));
    }

    #[test]
    fn a_running_update_says_what_it_does_and_for_how_long() {
        assert_eq!(
            shown(&Stage::Making("Building Foil", 3.0, 81)).status,
            "Building Foil · 1:21"
        );
        assert_eq!(shown(&Stage::Out(demo_offer())).name, "Foil 9.0.0 is out");
    }
}
