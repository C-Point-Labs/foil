//! Foil's own icons, drawn in the window's line style: one stroke weight
//! that matches the hairlines, on a 16-unit grid, snapped to device pixels
//! so they stay crisp at 1x and at fractional scales. They take the colour
//! of the widget they sit in, so they follow the theme. No stock icons, no
//! emoji, no font glyphs.

use gtk::cairo;
use gtk::prelude::*;
use std::f64::consts::PI;

/// The whole set is drawn and shown in the `icons` sheet; some icons wait
/// for the controls that will use them (kinds beside names, undo, reveal).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    // Kinds.
    Port,
    Place,
    Folder,
    Threat,
    Program,
    // Row actions.
    Flag,
    Remove,
    Copy,
    Copied,
    Reveal,
    Expand,
    Collapse,
    Undo,
    Settings,
    Help,
    Recentre,
    Next,
    // States.
    Expected,
    Removed,
    NotCounted,
    /// What an agent wrote, apart from what Foil itself says.
    Spark,
    // Updating and removing Foil.
    Info,
    Update,
    Download,
    Build,
    Install,
    Trash,
    Shield,
    Watch,
    /// Foil itself: its three sheets.
    Sheets,
    History,
    Quarantine,
    Lock,
}

#[cfg_attr(not(test), allow(dead_code))]
pub const ALL: [Glyph; 33] = [
    Glyph::Port,
    Glyph::Place,
    Glyph::Folder,
    Glyph::Threat,
    Glyph::Program,
    Glyph::Flag,
    Glyph::Remove,
    Glyph::Copy,
    Glyph::Copied,
    Glyph::Reveal,
    Glyph::Expand,
    Glyph::Collapse,
    Glyph::Undo,
    Glyph::Settings,
    Glyph::Help,
    Glyph::Recentre,
    Glyph::Next,
    Glyph::Expected,
    Glyph::Removed,
    Glyph::NotCounted,
    Glyph::Spark,
    Glyph::Info,
    Glyph::Update,
    Glyph::Download,
    Glyph::Build,
    Glyph::Install,
    Glyph::Trash,
    Glyph::Shield,
    Glyph::Watch,
    Glyph::Sheets,
    Glyph::History,
    Glyph::Quarantine,
    Glyph::Lock,
];

impl Glyph {
    /// What it stands for, as a tooltip or accessible name would say it.
    pub fn name(self) -> &'static str {
        match self {
            Glyph::Port => "Port",
            Glyph::Place => "Place",
            Glyph::Folder => "Folder",
            Glyph::Threat => "Threat",
            Glyph::Program => "Program",
            Glyph::Flag => "Flag again",
            Glyph::Remove => "Remove",
            Glyph::Copy => "Copy",
            Glyph::Copied => "Copied",
            Glyph::Reveal => "Show in Files",
            Glyph::Expand => "Show",
            Glyph::Collapse => "Hide",
            Glyph::Undo => "Undo",
            Glyph::Settings => "Settings",
            Glyph::Help => "Keys and help",
            Glyph::Recentre => "Home view",
            Glyph::Next => "Open",
            Glyph::Expected => "Expected",
            Glyph::Removed => "Removed",
            Glyph::NotCounted => "Not counted",
            Glyph::Spark => "From an agent",
            Glyph::Info => "About",
            Glyph::Update => "Update",
            Glyph::Download => "Download",
            Glyph::Build => "Build",
            Glyph::Install => "Install",
            Glyph::Trash => "Delete",
            Glyph::Shield => "Firewall",
            Glyph::Watch => "Background watch",
            Glyph::Sheets => "Foil",
            Glyph::History => "History",
            Glyph::Quarantine => "Quarantine",
            Glyph::Lock => "Password",
        }
    }
}

/// The logical size icons are designed and shown at.
pub const SIZE: f64 = 16.0;

/// Draws on a device-pixel grid: coordinates are in design units (0..16),
/// strokes land on pixel centres for an odd width and on edges for an even
/// one.
struct Pen<'a> {
    cr: &'a cairo::Context,
    /// Device pixels per design unit.
    u: f64,
    ox: f64,
    oy: f64,
    /// Stroke width in device pixels.
    lw: f64,
}

impl Pen<'_> {
    fn snap(&self, v: f64) -> f64 {
        if self.lw as i64 % 2 == 1 {
            v.floor() + 0.5
        } else {
            v.round()
        }
    }
    fn x(&self, x: f64) -> f64 {
        self.snap(self.ox + x * self.u)
    }
    fn y(&self, y: f64) -> f64 {
        self.snap(self.oy + y * self.u)
    }
    /// A free point (for diagonals and curves): not snapped.
    fn fx(&self, x: f64) -> f64 {
        self.ox + x * self.u
    }
    fn fy(&self, y: f64) -> f64 {
        self.oy + y * self.u
    }
    fn stroke(&self) {
        self.cr.set_line_width(self.lw);
        let _ = self.cr.stroke();
    }
    /// A polyline; straight horizontal and vertical runs stay on the grid.
    fn poly(&self, pts: &[(f64, f64)], close: bool) {
        let snap_all = pts.windows(2).all(|w| w[0].0 == w[1].0 || w[0].1 == w[1].1);
        for (i, &(x, y)) in pts.iter().enumerate() {
            let (px, py) = if snap_all {
                (self.x(x), self.y(y))
            } else {
                (self.fx(x), self.fy(y))
            };
            if i == 0 {
                self.cr.move_to(px, py);
            } else {
                self.cr.line_to(px, py);
            }
        }
        if close {
            self.cr.close_path();
        }
        self.stroke();
    }
    fn line(&self, a: (f64, f64), b: (f64, f64)) {
        self.poly(&[a, b], false);
    }
    fn rect(&self, x0: f64, y0: f64, x1: f64, y1: f64) {
        self.poly(&[(x0, y0), (x1, y0), (x1, y1), (x0, y1)], true);
    }
    fn circle(&self, cx: f64, cy: f64, r: f64) {
        self.cr.new_sub_path();
        self.cr
            .arc(self.x(cx), self.y(cy), r * self.u, 0.0, 2.0 * PI);
        self.stroke();
    }
    fn dot(&self, cx: f64, cy: f64) {
        let r = (self.lw * 0.75).max(self.u * 0.7);
        self.cr.new_sub_path();
        self.cr.arc(self.x(cx), self.y(cy), r, 0.0, 2.0 * PI);
        let _ = self.cr.fill();
    }
}

/// The stroke width in device pixels for a scale: the hairline's, one
/// device pixel per logical pixel, rounded so it never blurs.
pub fn stroke_px(scale: f64) -> f64 {
    scale.round().max(1.0)
}

/// Draw `g` with its top-left at device pixel (`x`, `y`), `SIZE` logical
/// pixels square at `scale` device pixels per logical pixel. The context is
/// in device pixels; the colour is the current source.
pub fn draw_device(cr: &cairo::Context, g: Glyph, x: f64, y: f64, scale: f64) {
    let p = Pen {
        cr,
        u: scale,
        ox: x.round(),
        oy: y.round(),
        lw: stroke_px(scale),
    };
    cr.set_line_cap(cairo::LineCap::Round);
    cr.set_line_join(cairo::LineJoin::Round);
    match g {
        Glyph::Port => {
            // A socket: the plug's outline with its two pins.
            p.rect(2.0, 4.0, 14.0, 12.0);
            p.line((6.0, 7.0), (6.0, 9.0));
            p.line((10.0, 7.0), (10.0, 9.0));
        }
        Glyph::Place => {
            // A map pin.
            cr.new_sub_path();
            cr.arc(
                p.fx(8.0),
                p.fy(6.5),
                4.5 * p.u,
                PI * (1.0 - 0.18),
                PI * (2.0 + 0.18),
            );
            cr.line_to(p.fx(8.0), p.fy(14.5));
            cr.close_path();
            p.stroke();
            p.dot(8.0, 6.5);
        }
        Glyph::Folder => {
            p.poly(
                &[
                    (2.0, 3.0),
                    (6.0, 3.0),
                    (8.0, 5.0),
                    (14.0, 5.0),
                    (14.0, 13.0),
                    (2.0, 13.0),
                ],
                true,
            );
        }
        Glyph::Threat => {
            p.poly(&[(8.0, 2.0), (14.5, 13.5), (1.5, 13.5)], true);
            p.line((8.0, 6.5), (8.0, 9.5));
            p.dot(8.0, 11.5);
        }
        Glyph::Program => {
            p.rect(2.0, 3.0, 14.0, 13.0);
            p.line((2.0, 6.0), (14.0, 6.0));
        }
        Glyph::Flag => {
            p.line((4.0, 2.0), (4.0, 14.0));
            p.poly(
                &[
                    (4.0, 3.0),
                    (13.0, 3.0),
                    (10.5, 6.0),
                    (13.0, 9.0),
                    (4.0, 9.0),
                ],
                false,
            );
        }
        Glyph::Remove => {
            p.line((4.0, 4.0), (12.0, 12.0));
            p.line((12.0, 4.0), (4.0, 12.0));
        }
        Glyph::Copy => {
            p.rect(5.0, 5.0, 14.0, 14.0);
            p.poly(
                &[
                    (11.0, 5.0),
                    (11.0, 2.0),
                    (2.0, 2.0),
                    (2.0, 11.0),
                    (5.0, 11.0),
                ],
                false,
            );
        }
        Glyph::Copied | Glyph::Expected => {
            if g == Glyph::Expected {
                p.circle(8.0, 8.0, 6.5);
                p.poly(&[(5.0, 8.3), (7.2, 10.5), (11.0, 6.0)], false);
            } else {
                p.poly(&[(3.0, 8.5), (6.5, 12.0), (13.0, 4.5)], false);
            }
        }
        Glyph::Reveal => {
            // A box with an arrow leaving it: open elsewhere.
            p.poly(
                &[
                    (7.0, 3.0),
                    (3.0, 3.0),
                    (3.0, 13.0),
                    (13.0, 13.0),
                    (13.0, 9.0),
                ],
                false,
            );
            p.line((8.0, 8.0), (14.0, 2.0));
            p.poly(&[(10.0, 2.0), (14.0, 2.0), (14.0, 6.0)], false);
        }
        Glyph::Expand => p.poly(&[(4.0, 6.0), (8.0, 10.0), (12.0, 6.0)], false),
        Glyph::Collapse => p.poly(&[(4.0, 10.0), (8.0, 6.0), (12.0, 10.0)], false),
        Glyph::Undo => {
            p.poly(&[(6.0, 3.0), (3.0, 6.0), (6.0, 9.0)], false);
            cr.move_to(p.fx(3.0), p.fy(6.0));
            cr.line_to(p.fx(10.0), p.fy(6.0));
            cr.arc(p.fx(10.0), p.fy(9.5), 3.5 * p.u, -PI / 2.0, PI / 2.0);
            cr.line_to(p.fx(6.0), p.fy(13.0));
            p.stroke();
        }
        Glyph::Settings => {
            // A gear: a toothed outline round a hub.
            let teeth = 8;
            let step = 2.0 * PI / teeth as f64;
            for k in 0..teeth {
                let a = k as f64 * step;
                for (r, da) in [(5.0, -0.5), (7.0, -0.28), (7.0, 0.28), (5.0, 0.5)] {
                    let (sn, cs) = (a + da * step).sin_cos();
                    let (x, y) = (p.fx(8.0 + r * cs), p.fy(8.0 + r * sn));
                    if k == 0 && da < -0.4 {
                        cr.move_to(x, y);
                    } else {
                        cr.line_to(x, y);
                    }
                }
            }
            cr.close_path();
            p.stroke();
            p.circle(8.0, 8.0, 2.0);
        }
        Glyph::Help => {
            p.circle(8.0, 8.0, 6.5);
            cr.new_sub_path();
            cr.arc(p.fx(8.0), p.fy(6.5), 2.0 * p.u, PI, 2.0 * PI + 0.6);
            cr.line_to(p.fx(8.0), p.fy(9.2));
            p.stroke();
            p.dot(8.0, 11.3);
        }
        Glyph::Recentre => {
            p.circle(8.0, 8.0, 4.5);
            p.line((8.0, 1.5), (8.0, 4.0));
            p.line((8.0, 12.0), (8.0, 14.5));
            p.line((1.5, 8.0), (4.0, 8.0));
            p.line((12.0, 8.0), (14.5, 8.0));
            p.dot(8.0, 8.0);
        }
        Glyph::Next => {
            p.line((3.0, 8.0), (13.0, 8.0));
            p.poly(&[(9.0, 4.0), (13.0, 8.0), (9.0, 12.0)], false);
        }
        Glyph::Removed => {
            p.circle(8.0, 8.0, 6.5);
            p.line((3.5, 12.5), (12.5, 3.5));
        }
        Glyph::NotCounted => {
            p.circle(8.0, 8.0, 6.5);
            p.line((5.0, 8.0), (11.0, 8.0));
        }
        // A four-pointed star, and a small one beside it.
        Glyph::Spark => {
            p.poly(
                &[
                    (7.0, 2.0),
                    (8.5, 6.5),
                    (13.0, 8.0),
                    (8.5, 9.5),
                    (7.0, 14.0),
                    (5.5, 9.5),
                    (1.0, 8.0),
                    (5.5, 6.5),
                ],
                true,
            );
            p.line((13.0, 1.5), (13.0, 4.5));
            p.line((11.5, 3.0), (14.5, 3.0));
        }
        Glyph::Info => {
            p.circle(8.0, 8.0, 6.5);
            p.line((8.0, 7.5), (8.0, 11.5));
            p.dot(8.0, 4.8);
        }
        Glyph::Update => {
            // Round again: most of a circle, with an arrow at its end.
            cr.new_sub_path();
            cr.arc(p.fx(8.0), p.fy(8.0), 5.5 * p.u, -0.15 * PI, 1.55 * PI);
            p.stroke();
            p.poly(&[(13.5, 1.8), (13.2, 5.5), (9.6, 5.2)], false);
        }
        Glyph::Download => {
            p.line((8.0, 2.0), (8.0, 10.0));
            p.poly(&[(4.5, 6.8), (8.0, 10.3), (11.5, 6.8)], false);
            p.line((3.0, 14.0), (13.0, 14.0));
        }
        Glyph::Build => {
            // A hammer: its head, and the handle under it.
            p.poly(
                &[
                    (3.0, 5.6),
                    (7.6, 1.6),
                    (11.6, 5.4),
                    (9.6, 7.4),
                    (7.2, 5.6),
                    (5.0, 7.6),
                ],
                true,
            );
            p.line((8.6, 6.8), (14.0, 13.6));
        }
        Glyph::Install => {
            // Into its box.
            p.line((8.0, 1.5), (8.0, 9.0));
            p.poly(&[(5.0, 6.2), (8.0, 9.2), (11.0, 6.2)], false);
            p.poly(
                &[
                    (5.0, 4.0),
                    (2.0, 4.0),
                    (2.0, 14.0),
                    (14.0, 14.0),
                    (14.0, 4.0),
                    (11.0, 4.0),
                ],
                false,
            );
        }
        Glyph::Trash => {
            p.line((2.0, 4.0), (14.0, 4.0));
            p.poly(&[(6.0, 4.0), (6.0, 2.0), (10.0, 2.0), (10.0, 4.0)], false);
            p.poly(&[(3.6, 4.0), (4.4, 14.0), (11.6, 14.0), (12.4, 4.0)], false);
            p.line((8.0, 7.0), (8.0, 11.0));
        }
        Glyph::Shield => {
            cr.move_to(p.fx(8.0), p.fy(1.5));
            cr.line_to(p.fx(13.5), p.fy(3.6));
            cr.line_to(p.fx(13.5), p.fy(7.5));
            cr.curve_to(
                p.fx(13.5),
                p.fy(11.0),
                p.fx(11.0),
                p.fy(13.4),
                p.fx(8.0),
                p.fy(14.5),
            );
            cr.curve_to(
                p.fx(5.0),
                p.fy(13.4),
                p.fx(2.5),
                p.fy(11.0),
                p.fx(2.5),
                p.fy(7.5),
            );
            cr.line_to(p.fx(2.5), p.fy(3.6));
            cr.close_path();
            p.stroke();
        }
        Glyph::Watch => {
            // An eye.
            cr.move_to(p.fx(1.2), p.fy(8.0));
            cr.curve_to(
                p.fx(4.5),
                p.fy(2.6),
                p.fx(11.5),
                p.fy(2.6),
                p.fx(14.8),
                p.fy(8.0),
            );
            cr.curve_to(
                p.fx(11.5),
                p.fy(13.4),
                p.fx(4.5),
                p.fy(13.4),
                p.fx(1.2),
                p.fy(8.0),
            );
            cr.close_path();
            p.stroke();
            p.circle(8.0, 8.0, 2.0);
        }
        Glyph::Sheets => {
            p.poly(&[(8.0, 1.6), (14.5, 5.0), (8.0, 8.4), (1.5, 5.0)], true);
            p.poly(&[(1.5, 8.2), (8.0, 11.6), (14.5, 8.2)], false);
            p.poly(&[(1.5, 11.2), (8.0, 14.6), (14.5, 11.2)], false);
        }
        Glyph::History => {
            p.circle(8.0, 8.0, 6.5);
            p.poly(&[(8.0, 4.0), (8.0, 8.0), (11.0, 8.0)], false);
        }
        Glyph::Quarantine => {
            // A box with its lid on.
            p.rect(1.0, 3.0, 15.0, 6.0);
            p.poly(&[(2.0, 6.0), (2.0, 14.0), (14.0, 14.0), (14.0, 6.0)], false);
            p.line((6.0, 9.0), (10.0, 9.0));
        }
        Glyph::Lock => {
            p.rect(3.0, 7.0, 13.0, 14.0);
            cr.new_sub_path();
            cr.arc(p.fx(8.0), p.fy(5.0), 3.0 * p.u, PI, 2.0 * PI);
            cr.line_to(p.fx(11.0), p.fy(7.0));
            cr.move_to(p.fx(5.0), p.fy(5.0));
            cr.line_to(p.fx(5.0), p.fy(7.0));
            p.stroke();
        }
    }
}

/// The device scale a widget is drawn at, fractional scales included.
fn scale_of(w: &impl IsA<gtk::Widget>) -> f64 {
    w.native()
        .and_then(|n| n.surface())
        .map(|s| s.scale())
        .unwrap_or_else(|| w.scale_factor() as f64)
}

/// An icon as a widget, `SIZE` logical pixels square, in the colour of its
/// place (CSS `color`).
pub fn image(g: Glyph) -> gtk::DrawingArea {
    let a = gtk::DrawingArea::new();
    a.set_content_width(SIZE as i32);
    a.set_content_height(SIZE as i32);
    a.set_halign(gtk::Align::Center);
    a.set_valign(gtk::Align::Center);
    a.add_css_class("foil-glyph");
    a.set_accessible_role(gtk::AccessibleRole::Img);
    a.update_property(&[gtk::accessible::Property::Label(g.name())]);
    set(&a, g);
    a
}

/// The colour `tint` gave this widget, if any.
fn tint_of(a: &gtk::DrawingArea) -> Option<(f64, f64, f64)> {
    let name = a.widget_name();
    let mut it = name
        .strip_prefix("tint:")?
        .split(':')
        .map(str::parse::<f64>);
    Some((it.next()?.ok()?, it.next()?.ok()?, it.next()?.ok()?))
}

/// Change which icon an `image` shows.
pub fn set(a: &gtk::DrawingArea, g: Glyph) {
    a.set_draw_func(move |a, cr, w, h| {
        let s = scale_of(a);
        let c = a.color();
        match tint_of(a) {
            Some((r, g, b)) => cr.set_source_rgba(r, g, b, c.alpha() as f64),
            None => cr.set_source_rgba(
                c.red() as f64,
                c.green() as f64,
                c.blue() as f64,
                c.alpha() as f64,
            ),
        }
        // Work in device pixels, from the widget's own origin.
        let _ = cr.save();
        cr.scale(1.0 / s, 1.0 / s);
        let x = ((w as f64 - SIZE) / 2.0 * s).round();
        let y = ((h as f64 - SIZE) / 2.0 * s).round();
        draw_device(cr, g, x, y, s);
        let _ = cr.restore();
    });
    a.update_property(&[gtk::accessible::Property::Label(g.name())]);
    a.queue_draw();
}

/// An icon-only button: at least 28 px square, its name and key as the
/// tooltip, and its name for assistive technology.
pub fn button(g: Glyph, name: &str, key: Option<&str>) -> gtk::Button {
    let b = gtk::Button::new();
    b.set_child(Some(&image(g)));
    b.add_css_class("foil-b");
    b.add_css_class("quiet");
    b.add_css_class("foil-square");
    b.set_tooltip_text(Some(&match key {
        Some(k) => format!("{name} ({k})"),
        None => name.to_string(),
    }));
    b.update_property(&[gtk::accessible::Property::Label(name)]);
    b
}

/// Point a button made by `button` at another icon and name.
pub fn retarget(b: &gtk::Button, g: Glyph, name: &str, key: Option<&str>) {
    if let Some(a) = b.child().and_downcast::<gtk::DrawingArea>() {
        set(&a, g);
    }
    b.set_tooltip_text(Some(&match key {
        Some(k) => format!("{name} ({k})"),
        None => name.to_string(),
    }));
    b.update_property(&[gtk::accessible::Property::Label(name)]);
}

/// Every icon at 1x and 1.6x, on dark and on light, with its name: the
/// `icons` sheet of `bin/shots`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn sheet(path: &str, dark: (f64, f64, f64), light: (f64, f64, f64)) -> Result<(), String> {
    let cols: [(f64, bool); 4] = [(1.0, true), (1.6, true), (1.0, false), (1.6, false)];
    let (row_h, name_w, col_w) = (32.0, 110.0, 44.0);
    let w = (name_w + col_w * 4.0) as i32;
    let h = (row_h * (ALL.len() as f64 + 1.0)) as i32;
    let surf =
        cairo::ImageSurface::create(cairo::Format::ARgb32, w, h).map_err(|e| e.to_string())?;
    let cr = cairo::Context::new(&surf).map_err(|e| e.to_string())?;
    for (i, &(_, is_dark)) in cols.iter().enumerate() {
        let (r, g, b) = if is_dark {
            (0.06, 0.06, 0.06)
        } else {
            (0.96, 0.96, 0.95)
        };
        cr.set_source_rgb(r, g, b);
        cr.rectangle(name_w + col_w * i as f64, 0.0, col_w, h as f64);
        let _ = cr.fill();
    }
    cr.set_source_rgb(1.0, 1.0, 1.0);
    cr.rectangle(0.0, 0.0, name_w, h as f64);
    let _ = cr.fill();
    cr.select_font_face("sans", cairo::FontSlant::Normal, cairo::FontWeight::Normal);
    cr.set_font_size(11.0);
    for (i, (s, d)) in cols.iter().enumerate() {
        cr.set_source_rgb(0.5, 0.5, 0.5);
        cr.move_to(name_w + col_w * i as f64 + 6.0, 20.0);
        let _ = cr.show_text(&format!("{s}x {}", if *d { "dk" } else { "lt" }));
    }
    for (r, g) in ALL.iter().enumerate() {
        let y = row_h * (r as f64 + 1.0);
        cr.set_source_rgb(0.15, 0.15, 0.15);
        cr.move_to(6.0, y + 20.0);
        let _ = cr.show_text(g.name());
        for (i, &(s, is_dark)) in cols.iter().enumerate() {
            let (r, gg, b) = if is_dark { dark } else { light };
            cr.set_source_rgb(r, gg, b);
            let x = name_w + col_w * i as f64 + (col_w - SIZE * s) / 2.0;
            draw_device(&cr, *g, x, y + (row_h - SIZE * s) / 2.0, s);
        }
    }
    drop(cr);
    surf.flush();
    let stride = surf.stride() as usize;
    let data = surf.take_data().map_err(|e| e.to_string())?.to_vec();
    let tex = gtk::gdk::MemoryTexture::new(
        w,
        h,
        gtk::gdk::MemoryFormat::B8g8r8a8Premultiplied,
        &gtk::glib::Bytes::from_owned(data),
        stride,
    );
    tex.save_to_png(path).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_draws_inside_its_box_at_both_scales() {
        for s in [1.0, 1.6, 2.0] {
            let n = (SIZE * s).ceil() as i32 + 4;
            for g in ALL {
                let surf = cairo::ImageSurface::create(cairo::Format::ARgb32, n, n).unwrap();
                {
                    let cr = cairo::Context::new(&surf).unwrap();
                    cr.set_source_rgb(1.0, 1.0, 1.0);
                    draw_device(&cr, g, 2.0, 2.0, s);
                }
                surf.flush();
                let stride = surf.stride() as usize;
                let data = surf.take_data().unwrap();
                let mut inked = 0;
                for y in 0..n as usize {
                    for x in 0..n as usize {
                        let a = data[y * stride + x * 4 + 3];
                        if a > 0 {
                            inked += 1;
                            // Nothing more than a stroke's width outside the box.
                            let lo = 2.0 - stroke_px(s);
                            let hi = 2.0 + SIZE * s + stroke_px(s);
                            assert!(
                                (x as f64) >= lo
                                    && (x as f64) < hi
                                    && (y as f64) >= lo
                                    && (y as f64) < hi,
                                "{g:?} at {s}x inks ({x},{y}) outside its box"
                            );
                        }
                    }
                }
                assert!(inked > 10, "{g:?} at {s}x draws almost nothing");
            }
        }
    }

    #[test]
    fn names_are_distinct() {
        let mut names: Vec<_> = ALL.iter().map(|g| g.name()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), ALL.len());
    }

    /// `FOIL_ICON_SHEET=path cargo test icon_sheet -- --ignored` writes the
    /// sheet `bin/shots --icons` shows.
    #[test]
    #[ignore]
    fn icon_sheet() {
        let path = std::env::var("FOIL_ICON_SHEET").unwrap_or("icons.png".into());
        sheet(&path, (0.86, 0.86, 0.84), (0.14, 0.14, 0.14)).unwrap();
    }
}
