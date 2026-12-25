//! Something that goes in parts, as a row of icons on a line: updating
//! Foil, and removing it. The line fills up to the part it is in, and an
//! icon that is done becomes a check.

use super::glyph::{self, Glyph};
use gtk::prelude::*;

struct Node {
    glyph: Glyph,
    dot: gtk::Box,
    icon: gtk::DrawingArea,
    name: gtk::Label,
    /// The line on either side of the icon: half of the way to the next.
    before: gtk::ProgressBar,
    after: gtk::ProgressBar,
}

pub struct Steps {
    pub root: gtk::Box,
    nodes: Vec<Node>,
}

/// One part: its icon, its name, and what it is in full (its tooltip).
pub struct Part<'a>(pub Glyph, pub &'a str, pub &'a str);

impl Steps {
    pub fn new(parts: &[Part]) -> Steps {
        let root = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        root.add_css_class("foil-steps");
        root.set_homogeneous(true);
        let last = parts.len().saturating_sub(1);
        let line = |shown: bool| {
            let l = gtk::ProgressBar::new();
            l.add_css_class("foil-step-line");
            l.set_hexpand(true);
            l.set_valign(gtk::Align::Center);
            l.set_accessible_role(gtk::AccessibleRole::Presentation);
            if !shown {
                l.set_opacity(0.0);
            }
            l
        };
        let nodes: Vec<Node> = parts
            .iter()
            .enumerate()
            .map(|(i, Part(glyph, name, what))| {
                let column = gtk::Box::new(gtk::Orientation::Vertical, 4);
                let top = gtk::Box::new(gtk::Orientation::Horizontal, 0);
                let (before, after) = (line(i > 0), line(i < last));
                let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
                dot.add_css_class("foil-step-dot");
                let icon = glyph::image(*glyph);
                icon.set_hexpand(true);
                dot.append(&icon);
                // Round: the lines beside it take the width, it does not.
                dot.set_hexpand(false);
                top.append(&before);
                top.append(&dot);
                top.append(&after);
                column.append(&top);
                let label = gtk::Label::new(Some(name));
                label.add_css_class("foil-step-name");
                label.set_wrap(true);
                label.set_justify(gtk::Justification::Center);
                label.set_valign(gtk::Align::Start);
                column.append(&label);
                column.set_tooltip_text(Some(what));
                root.append(&column);
                Node {
                    glyph: *glyph,
                    dot,
                    icon,
                    name: label,
                    before,
                    after,
                }
            })
            .collect();
        Steps { root, nodes }
    }

    /// Part `now` is under way, `far` (0 to 1) of the way to the next one.
    /// `None`: nothing started. Past the last part: all of it is done.
    pub fn at(&self, now: Option<usize>, far: f64) {
        for (i, n) in self.nodes.iter().enumerate() {
            let done = now.is_some_and(|now| i < now);
            let current = now == Some(i);
            for (class, on) in [("done", done), ("now", current)] {
                for w in [
                    n.dot.upcast_ref::<gtk::Widget>(),
                    n.name.upcast_ref::<gtk::Widget>(),
                ] {
                    if on {
                        w.add_css_class(class);
                    } else {
                        w.remove_css_class(class);
                    }
                }
            }
            glyph::set(&n.icon, if done { Glyph::Copied } else { n.glyph });
            // The way from icon to icon is two half lines.
            let way = |from: usize| match now {
                Some(now) if from < now => 1.0,
                Some(now) if from == now => far.clamp(0.0, 1.0),
                _ => 0.0,
            };
            n.after.set_fraction((way(i) * 2.0).min(1.0));
            let into = i.checked_sub(1).map_or(0.0, way);
            n.before.set_fraction((into * 2.0 - 1.0).max(0.0));
        }
    }
}
