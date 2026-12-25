//! The virus signatures in the settings: which ones the scanner has, and
//! one button that gets the newest. The password prompt that follows says
//! what it is for, so Foil asks nothing before it. How far it is, and how
//! it went, stands in the same place.

use super::foot::icon_button;
use super::glyph::{self, Glyph};
use crate::setup::Task;
use gtk::prelude::*;
use std::cell::RefCell;

/// Where getting the newest signatures stands.
#[derive(Debug, Clone, PartialEq)]
pub enum Stage {
    /// Nobody asked for it.
    Idle,
    /// Under way, and what it does now.
    Busy(String),
    /// These are the newest there are.
    Newest,
    /// It did not work, and why.
    Failed(String),
}

impl Stage {
    /// After an update came to its end; one cancelled at the password
    /// prompt is simply offered again.
    pub fn ended<T>(result: &Result<T, String>) -> Stage {
        match (Task::finished(result), result) {
            (Task::Failed(why), _) => Stage::Failed(why),
            (_, Ok(_)) => Stage::Newest,
            _ => Stage::Idle,
        }
    }

    /// What follows from the job as the model has it: it moves this stage
    /// only while the job runs.
    fn with(&self, task: &Task) -> Option<Stage> {
        match task {
            Task::Running { doing, .. } => Some(Stage::Busy(doing.clone())),
            _ => None,
        }
    }

    /// The button's word, when there is something to press.
    fn button(&self) -> Option<&'static str> {
        match self {
            Stage::Idle => Some("Update"),
            Stage::Failed(_) => Some("Try again"),
            Stage::Busy(_) | Stage::Newest => None,
        }
    }
}

pub struct Signatures {
    pub root: gtk::Box,
    pub button: gtk::Button,
    word: gtk::Label,
    /// Which signatures there are and how old, or what is being done.
    value: gtk::Label,
    /// In the button's place when these are the newest.
    newest: gtk::Box,
    wrong: gtk::Label,
    stage: RefCell<Stage>,
    /// What `value` says while nothing runs, and whether that is a worry.
    standing: RefCell<(String, bool)>,
    /// There is a scanner that uses them: without one there is nothing to
    /// update.
    used: std::cell::Cell<bool>,
}

fn label(classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::new(None);
    l.set_xalign(0.0);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    for c in classes {
        l.add_css_class(c);
    }
    l
}

impl Signatures {
    pub fn new() -> Signatures {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 6);
        root.add_css_class("foil-set");
        let head = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let words = gtk::Box::new(gtk::Orientation::Vertical, 1);
        words.set_hexpand(true);
        words.set_valign(gtk::Align::Center);
        let name = label(&[]);
        name.set_label("Signatures");
        let value = label(&["foil-muted", "foil-small", "foil-tnum"]);
        value.set_label("…");
        words.append(&name);
        words.append(&value);
        head.append(&words);
        let (button, _, word) = icon_button(Glyph::Update, "Update");
        button.set_tooltip_text(Some(
            "Get the newest signatures from ClamAV now. Asks for your password.",
        ));
        head.append(&button);
        let newest = gtk::Box::new(gtk::Orientation::Horizontal, 7);
        newest.add_css_class("foil-newest");
        newest.set_valign(gtk::Align::Center);
        let check = glyph::image(Glyph::Expected);
        check.set_accessible_role(gtk::AccessibleRole::Presentation);
        newest.append(&check);
        newest.append(&gtk::Label::new(Some("Up to date")));
        head.append(&newest);
        root.append(&head);
        let wrong = label(&["foil-notice", "warn", "foil-small"]);
        super::inspector::selectable(&wrong);
        root.append(&wrong);
        let s = Signatures {
            root,
            button,
            word,
            value,
            newest,
            wrong,
            stage: RefCell::new(Stage::Idle),
            standing: RefCell::new(("…".into(), false)),
            used: std::cell::Cell::new(true),
        };
        s.set(Stage::Idle);
        s
    }

    pub fn set(&self, stage: Stage) {
        self.stage.replace(stage);
        self.show();
    }

    /// The signatures there are now.
    pub fn stand(&self, line: &crate::clam::Line, used: bool) {
        self.standing.replace((line.value.clone(), line.warn));
        self.used.set(used);
        self.root.set_tooltip_text(Some(&line.hint));
        self.root
            .update_property(&[gtk::accessible::Property::Description(&line.hint)]);
        self.show();
    }

    /// Follow the job, wherever in the window it was started.
    pub fn sync(&self, task: &Task) {
        let next = self.stage.borrow().with(task);
        if let Some(next) = next.filter(|n| *n != *self.stage.borrow()) {
            self.set(next);
        }
    }

    /// The settings open anew: how the last time went is old news.
    pub fn look_again(&self) {
        if matches!(*self.stage.borrow(), Stage::Newest | Stage::Failed(_)) {
            self.set(Stage::Idle);
        }
    }

    fn show(&self) {
        let stage = self.stage.borrow();
        let (standing, worry) = self.standing.borrow().clone();
        let worry = match &*stage {
            Stage::Busy(doing) => {
                self.value.set_label(doing);
                false
            }
            _ => {
                self.value.set_label(&standing);
                worry && *stage != Stage::Newest
            }
        };
        if worry {
            self.value.add_css_class("warn");
        } else {
            self.value.remove_css_class("warn");
        }
        let word = stage.button().filter(|_| self.used.get());
        self.button.set_visible(word.is_some());
        if let Some(word) = word {
            self.word.set_label(word);
            self.button
                .update_property(&[gtk::accessible::Property::Label(word)]);
        }
        self.newest.set_visible(*stage == Stage::Newest);
        let why = match &*stage {
            Stage::Failed(why) => why.as_str(),
            _ => "",
        };
        self.wrong.set_label(why);
        self.wrong.set_visible(!why.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_update_ends_as_newest_as_a_reason_or_as_if_nobody_asked() {
        assert_eq!(Stage::ended(&Ok(())), Stage::Newest);
        let cancelled: Result<(), _> = Err(crate::firewall::CANCELLED.to_string());
        assert_eq!(Stage::ended(&cancelled), Stage::Idle);
        let failed: Result<(), _> = Err("No connection.".to_string());
        assert_eq!(
            Stage::ended(&failed),
            Stage::Failed("No connection.".into())
        );
    }

    #[test]
    fn there_is_a_button_only_when_there_is_something_to_press() {
        assert_eq!(Stage::Idle.button(), Some("Update"));
        assert_eq!(Stage::Busy("…".into()).button(), None);
        assert_eq!(Stage::Newest.button(), None);
        assert_eq!(Stage::Failed("…".into()).button(), Some("Try again"));
    }

    #[test]
    fn a_running_job_is_followed_and_its_end_is_told_apart() {
        let busy = Stage::Newest.with(&Task::helper_started());
        assert_eq!(busy, Some(Stage::Busy("Waiting for your password…".into())));
        // Idle again says not whether it worked or was cancelled.
        assert_eq!(busy.unwrap().with(&Task::Idle), None);
    }
}
