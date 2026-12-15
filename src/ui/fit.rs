//! A line of facts that gives way whole: "41 connections · 12 places"
//! becomes "41 connections" when there is no room, never "41 connections · 1…".

use gtk::glib;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use std::cell::RefCell;

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct Facts {
        /// The full line first, then shorter ones; one label each.
        pub labels: RefCell<Vec<gtk::Label>>,
        pub classes: RefCell<Vec<String>>,
        pub text: RefCell<String>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Facts {
        const NAME: &'static str = "FoilFacts";
        type Type = super::Facts;
        type ParentType = gtk::Widget;
    }

    impl ObjectImpl for Facts {
        fn dispose(&self) {
            for l in self.labels.borrow_mut().drain(..) {
                l.unparent();
            }
        }
    }

    impl WidgetImpl for Facts {
        fn measure(&self, o: gtk::Orientation, _for: i32) -> (i32, i32, i32, i32) {
            let labels = self.labels.borrow();
            if o == gtk::Orientation::Horizontal {
                let nat = labels.first().map_or(0, |l| l.measure(o, -1).1);
                return (0, nat, -1, -1);
            }
            let h = labels.iter().map(|l| l.measure(o, -1).1).max().unwrap_or(0);
            let base = labels.first().map_or(-1, |l| l.measure(o, -1).2);
            (h, h, base, base)
        }

        fn size_allocate(&self, w: i32, h: i32, baseline: i32) {
            let labels = self.labels.borrow();
            let pick = labels
                .iter()
                .position(|l| l.measure(gtk::Orientation::Horizontal, -1).1 <= w);
            for (i, l) in labels.iter().enumerate() {
                let on = Some(i) == pick;
                l.set_child_visible(on);
                if on {
                    let nat = l.measure(gtk::Orientation::Horizontal, -1).1;
                    // Right-aligned, like the facts it replaces.
                    let alloc = gtk::Allocation::new(w - nat, 0, nat, h);
                    l.size_allocate(&alloc, baseline);
                }
            }
        }

        fn snapshot(&self, s: &gtk::Snapshot) {
            let obj = self.obj();
            for l in self.labels.borrow().iter() {
                if l.is_child_visible() {
                    obj.snapshot_child(l, s);
                }
            }
        }
    }
}

glib::wrapper! {
    pub struct Facts(ObjectSubclass<imp::Facts>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// The line, then the line with its last fact dropped, and so on.
pub fn variants(text: &str) -> Vec<String> {
    let parts: Vec<&str> = text.split(" · ").collect();
    (1..=parts.len())
        .rev()
        .map(|n| parts[..n].join(" · "))
        .collect()
}

impl Facts {
    pub fn new(classes: &[&str]) -> Facts {
        let f: Facts = glib::Object::new();
        f.imp()
            .classes
            .replace(classes.iter().map(|c| c.to_string()).collect());
        f.set_hexpand(true);
        f
    }

    pub fn label(&self) -> String {
        self.imp().text.borrow().clone()
    }

    pub fn set_label(&self, text: &str) {
        let imp = self.imp();
        if *imp.text.borrow() == text {
            return;
        }
        imp.text.replace(text.to_string());
        let want = variants(text);
        let mut labels = imp.labels.borrow_mut();
        while labels.len() > want.len() {
            if let Some(l) = labels.pop() {
                l.unparent();
            }
        }
        while labels.len() < want.len() {
            let l = gtk::Label::new(None);
            for c in imp.classes.borrow().iter() {
                l.add_css_class(c);
            }
            l.set_parent(self);
            labels.push(l);
        }
        for (l, t) in labels.iter().zip(&want) {
            l.set_label(t);
        }
        drop(labels);
        self.set_tooltip_text(Some(text));
        self.queue_resize();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn facts_drop_whole_from_the_end() {
        assert_eq!(
            super::variants("22,067 files · clean · 1 tick ≈ 50 files"),
            [
                "22,067 files · clean · 1 tick ≈ 50 files",
                "22,067 files · clean",
                "22,067 files"
            ]
        );
    }
}
