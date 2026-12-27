//! The stage: files, programs and network as three sheets, one above the
//! other.
//!
//! A thread runs from a program file on the lowest sheet up to the program
//! it runs as, and from there an arc goes up to each place on the map it
//! talks to. So one look follows a file to the far end of its connections,
//! and back.
//!
//! The sheets are seen from a little to the left and above, as on Foil's
//! page on the web. A drag turns them and a scroll brings them nearer
//! (`View`); by itself the camera stands still: everything here is something
//! to point at. What moves is light: along the threads and arcs that are
//! in use, and around the places at their end (`Moving`).

use super::canvas::{Out, Painter, Shape, pen, within};
use super::inspector::Cmd;
use super::{App, Target};
use crate::land;
use crate::model::{Folder, GeoPoint, Model, Place, ScanState, Threat};
use crate::procs::Program;
use crate::theme::{Rgb, Tones};
use gtk::prelude::*;
use gtk::{cairo, gdk, graphene};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::OnceLock;

mod flat;

/// A sheet's depth, in the drawing's own units (about a pixel at 900 px),
/// and how far one sheet stands above the next: as far as the height
/// allows, between these two.
const D: f64 = 340.0;
const GAP_MIN: f64 = 175.0;
const GAP_MAX: f64 = 270.0;
/// Where the sheets are seen from: turned this far to the left and looking
/// down this far (radians), and this many sheet widths away.
const YAW: f64 = -0.25;
const PITCH: f64 = 0.50;
const AWAY: f64 = 2.3;
/// How far down the sheets can be looked at: never so level that they are
/// lines, nor so steep that the upper one hides the others.
const PITCHES: (f64, f64) = (0.16, 1.3);
/// How far out and in the drawing can be brought.
const ZOOMS: (f64, f64) = (0.6, 2.5);
/// How far a drag turns the sheets: radians a pixel.
const TURN: f64 = 0.006;
/// How long the sheets take to turn back, in microseconds.
const BACK_US: f64 = 350_000.0;
/// The narrowest and widest a sheet is drawn.
const SHEET_MIN: f64 = 520.0;
const SHEET_MAX: f64 = 800.0;
/// Where the room is low and wide the sheets may lie wider and closer
/// together than that, to stay large enough to read: this wide and this
/// close at most, fully so once the stage as it likes to stand would be
/// drawn at `CRAMPED` pixels a unit, and not at all from `ROOMY` up.
const SHEET_WIDE: f64 = 980.0;
const GAP_LOW: f64 = 140.0;
const ROOMY: f64 = 0.85;
const CRAMPED: f64 = 0.6;
/// How thick a sheet is.
const THICK: f64 = 6.0;
/// The quarantine's tray beside the files: from where, to where, how deep.
const TRAY: (f64, f64, f64) = (24.0, 72.0, 60.0);
/// How far the arcs rise over the network, against the gap between sheets.
const OVER: f64 = 0.42;
/// Text sizes against the window's own: a sheet's name, and everything else.
const NAME: f64 = 0.76;
const NOTE: f64 = 0.66;
/// Rows of program cells, in shelves of three: a program's processes
/// stand together as a block on one shelf. And how wide a cell is.
const ROWS: usize = 9;
const SHELF: usize = 3;
const CELL: f64 = 16.0;
/// How far one row of cells stands behind the next.
const SHELF_ROW: f64 = D / ROWS as f64;
/// How high a program stands that does nothing right now.
const NUB: f64 = 4.0;
/// Rows of file cells on the files sheet, and of dots on the land.
const FILE_ROWS: usize = 32;
const LAND_ROWS: usize = 28;
/// The most threads and arcs that carry a moving light at once.
const LIGHTS: usize = 40;

/// The threats that are still where they were found.
pub fn open_threats(m: &Model) -> Vec<&Threat> {
    let mut v: Vec<&Threat> = Vec::new();
    for f in &m.folders {
        for t in f
            .threats
            .iter()
            .chain(f.children.iter().flat_map(|c| c.threats.iter()))
        {
            if !t.quarantined && !v.iter().any(|x| x.path == t.path) {
                v.push(t);
            }
        }
    }
    v
}

pub fn has_threat(f: &Folder) -> bool {
    f.threats.iter().any(|t| !t.quarantined) || f.children.iter().any(has_threat)
}

/// How the sheets are looked at: turned and tilted this far (radians), this
/// much larger than they fit, and moved this many pixels.
#[derive(Clone, Copy, PartialEq, Debug)]
struct View {
    yaw: f64,
    pitch: f64,
    zoom: f64,
    pan: (f64, f64),
}

/// The view Foil opens with.
const HOME: View = View {
    yaw: YAW,
    pitch: PITCH,
    zoom: 1.0,
    pan: (0.0, 0.0),
};

impl View {
    /// After a drag of this many pixels: the near side of the sheets goes
    /// along with the pointer.
    fn turned(self, dx: f64, dy: f64) -> View {
        use std::f64::consts::{PI, TAU};
        View {
            // Half a turn either way at most, so the way back is the short one.
            yaw: (self.yaw - dx * TURN - YAW + PI).rem_euclid(TAU) - PI + YAW,
            pitch: (self.pitch + dy * TURN).clamp(PITCHES.0, PITCHES.1),
            ..self
        }
    }

    /// `by` times as large, with what is at `at` (from the middle of the
    /// room) staying there. Half of the room stays filled.
    fn zoomed(self, by: f64, at: (f64, f64), room: &Room) -> View {
        let mut zoom = (self.zoom * by).clamp(ZOOMS.0, ZOOMS.1);
        // Easy to find again by hand: the size that fits.
        if (zoom - 1.0).abs() < 0.02 {
            zoom = 1.0;
        }
        let k = zoom / self.zoom;
        let (rw, rh) = room.size();
        let most = (zoom - 1.0).max(0.0) / 2.0;
        let pan = |at: f64, pan: f64, most: f64| within(at - (at - pan) * k, -most, most);
        View {
            zoom,
            pan: (
                pan(at.0, self.pan.0, rw * most),
                pan(at.1, self.pan.1, rh * most),
            ),
            ..self
        }
    }

    /// On the way from here back home, `u` from 0 to 1.
    fn homeward(self, u: f64) -> View {
        let mix = |a: f64, b: f64| a + (b - a) * u;
        View {
            yaw: mix(self.yaw, HOME.yaw),
            pitch: mix(self.pitch, HOME.pitch),
            zoom: mix(self.zoom, HOME.zoom),
            pan: (mix(self.pan.0, 0.0), mix(self.pan.1, 0.0)),
        }
    }
}

/// The room the stage stands in: the widget, with `left` pixels kept free
/// for the sheets' names and `under` below for the folders'.
#[derive(Clone, Copy)]
struct Room {
    w: f64,
    h: f64,
    left: f64,
    under: f64,
}

impl Room {
    fn size(&self) -> (f64, f64) {
        (
            (self.w - self.left - 10.0).max(80.0),
            (self.h - self.under - 8.0).max(60.0),
        )
    }

    fn middle(&self) -> (f64, f64) {
        let (rw, rh) = self.size();
        (self.left + rw / 2.0, 8.0 + rh / 2.0)
    }
}

/// Where the drawing's units land in the widget: a camera that looks at the
/// middle of the middle sheet.
#[derive(Clone, Copy)]
struct Geo {
    /// Pixels per unit at the middle of the drawing.
    s: f64,
    ox: f64,
    oy: f64,
    /// A sheet's width: the room the window gives beyond the narrowest.
    w: f64,
    /// How far one sheet stands above the next.
    gap: f64,
    /// The sine and cosine of how far it is turned and tilted.
    yaw: (f64, f64),
    pitch: (f64, f64),
}

impl Geo {
    /// The stage in this room, seen from home. The sheets' width and the gap
    /// between them are the ones that fill the room best.
    fn fit(room: &Room) -> Geo {
        let (rw, rh) = room.size();
        // The stage stands compact, as a stack rather than a strip, where
        // the room lets it; a low room flattens it by degrees.
        let b = Geo::unit(SHEET_MAX, GAP_MIN).bounds();
        let liked = (rw / (b[2] - b[0])).min(rh / (b[3] - b[1]));
        let flat = ((ROOMY - liked) / (ROOMY - CRAMPED)).clamp(0.0, 1.0);
        let widest = SHEET_MAX + (SHEET_WIDE - SHEET_MAX) * flat;
        let closest = GAP_MIN - (GAP_MIN - GAP_LOW) * flat;
        let mut best = (0.0, Geo::unit(SHEET_MIN, closest));
        for i in 0..=23 {
            for j in 0..=11 {
                let mut g = Geo::unit(
                    SHEET_MIN + (widest - SHEET_MIN) * i as f64 / 23.0,
                    closest + (GAP_MAX - closest) * j as f64 / 11.0,
                );
                let b = g.bounds();
                let (bw, bh) = (b[2] - b[0], b[3] - b[1]);
                // What fits; never so small that nothing can be told apart,
                // but a shape that does not fit gains nothing by that.
                let s = (rw / bw).min(rh / bh);
                g.s = s.max(0.3);
                // The most room taken, and of two alike the larger drawing.
                let score = bw * bh * s.powf(2.4);
                if score > best.0 {
                    best = (score, g);
                }
            }
        }
        best.1.placed(room)
    }

    /// In the middle of this room, at the size it has.
    fn placed(mut self, room: &Room) -> Geo {
        let (rw, rh) = room.size();
        (self.ox, self.oy) = (0.0, 0.0);
        let b = self.bounds();
        self.ox = room.left - b[0] + ((rw - (b[2] - b[0])) / 2.0).max(0.0);
        self.oy = 8.0 - b[1] + ((rh - (b[3] - b[1])) / 2.0).max(0.0);
        self
    }

    /// These sheets as `v` looks at them. Turned they are no larger than at
    /// home, and smaller where they would not fit the room.
    fn seen(self, v: &View, room: &Room) -> Geo {
        if *v == HOME {
            return self;
        }
        let mut g = Geo {
            s: 1.0,
            ox: 0.0,
            oy: 0.0,
            yaw: v.yaw.sin_cos(),
            pitch: v.pitch.sin_cos(),
            ..self
        };
        let (b, (rw, rh)) = (g.bounds(), room.size());
        let fits = (rw / (b[2] - b[0])).min(rh / (b[3] - b[1]));
        g.s = self.s.min(fits.max(0.3));
        g = g.placed(room);
        let mid = room.middle();
        g.s *= v.zoom;
        g.ox = mid.0 + (g.ox - mid.0) * v.zoom + v.pan.0;
        g.oy = mid.1 + (g.oy - mid.1) * v.zoom + v.pan.1;
        g
    }

    fn unit(w: f64, gap: f64) -> Geo {
        Geo {
            s: 1.0,
            ox: 0.0,
            oy: 0.0,
            w,
            gap,
            yaw: YAW.sin_cos(),
            pitch: PITCH.sin_cos(),
        }
    }

    /// The box everything drawn stays in: left, top, right, bottom.
    fn bounds(&self) -> [f64; 4] {
        let mut b = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
        let mut add = |(x, y): (f64, f64)| {
            b = [b[0].min(x), b[1].min(y), b[2].max(x), b[3].max(y)];
        };
        for z in [-THICK, 2.0 * self.gap] {
            for (x, y) in [(0.0, 0.0), (self.w, 0.0), (0.0, D), (self.w, D)] {
                add(self.p(x, y, z));
            }
        }
        for y in [0.0, TRAY.2] {
            add(self.p(self.w + TRAY.1, y, 0.0));
        }
        // Where the arcs are highest, on whichever side is far away.
        for x in [0.2, 0.8] {
            for y in [0.1, 0.9] {
                add(self.p(self.w * x, D * y, (2.0 + OVER) * self.gap));
            }
        }
        b
    }

    /// A point `x` along a sheet, `y` back on it, `z` above the files.
    fn p(&self, x: f64, y: f64, z: f64) -> (f64, f64) {
        let ((sy, cy), (sp, cp)) = (self.yaw, self.pitch);
        let (x, y, z) = (x - self.w / 2.0, y - D / 2.0, z - self.gap);
        let (across, back) = (x * cy + y * sy, y * cy - x * sy);
        let away = self.w * AWAY;
        let k = self.s * away / (away + back * cp - z * sp);
        (self.ox + across * k, self.oy - (z * cp + back * sp) * k)
    }

    /// What the sheets are looked at from: along them and back on them.
    fn eye(&self) -> (f64, f64) {
        let away = self.w * AWAY * self.pitch.1;
        (
            self.w / 2.0 + away * self.yaw.0,
            D / 2.0 - away * self.yaw.1,
        )
    }

    /// Which sides of a block on a sheet are in view: two at most, each as
    /// the two corners (of `corners`) it stands between.
    fn facing(&self, [x0, y0, x1, y1]: [f64; 4]) -> [Option<(usize, usize)>; 2] {
        let (ex, ey) = self.eye();
        [
            if ex < x0 {
                Some((3, 0))
            } else if ex > x1 {
                Some((1, 2))
            } else {
                None
            },
            if ey < y0 {
                Some((0, 1))
            } else if ey > y1 {
                Some((2, 3))
            } else {
                None
            },
        ]
    }

    /// How flat a circle lying on a sheet is seen.
    fn flat(&self) -> f64 {
        FLAT * self.pitch.0 / PITCH.sin()
    }

    fn corners(&self, x0: f64, y0: f64, x1: f64, y1: f64, z: f64) -> Quad {
        [
            self.p(x0, y0, z),
            self.p(x1, y0, z),
            self.p(x1, y1, z),
            self.p(x0, y1, z),
        ]
    }

    /// A whole sheet at this height.
    fn sheet(&self, z: f64) -> Quad {
        self.corners(0.0, 0.0, self.w, D, z)
    }

    /// The curve between two points of the drawing with these two in
    /// between to bend it, as points in the widget.
    fn curve(&self, c: [(f64, f64, f64); 4]) -> Curve {
        (0..=BENDS)
            .map(|i| {
                let t = i as f64 / BENDS as f64;
                let m = 1.0 - t;
                let k = [m * m * m, 3.0 * m * m * t, 3.0 * m * t * t, t * t * t];
                let sum = |f: fn(&(f64, f64, f64)) -> f64| -> f64 {
                    c.iter().zip(k).map(|(p, k)| f(p) * k).sum()
                };
                self.p(sum(|p| p.0), sum(|p| p.1), sum(|p| p.2))
            })
            .collect()
    }
}

/// Four corners in the widget, around something flat.
type Quad = [(f64, f64); 4];

/// The points where the outline of `q` crosses the line at `v`, upright or
/// (`level`) level.
fn crossings(q: &Quad, v: f64, level: bool) -> impl Iterator<Item = (f64, f64)> + '_ {
    (0..4).filter_map(move |i| {
        let (a, b) = (q[i], q[(i + 1) % 4]);
        let (from, to) = if level { (a.1, b.1) } else { (a.0, b.0) };
        if (from < v) == (to < v) {
            return None;
        }
        let k = (v - from) / (to - from);
        Some((a.0 + (b.0 - a.0) * k, a.1 + (b.1 - a.1) * k))
    })
}

/// How low a sheet comes at its left side, where its name stands: its lowest
/// point in the first `wide` pixels.
fn foot(q: &Quad, wide: f64) -> f64 {
    let upto = q.iter().fold(f64::MAX, |a, p| a.min(p.0)) + wide;
    (q.iter().copied().filter(|p| p.0 <= upto))
        .chain(crossings(q, upto, false))
        .fold(f64::MIN, |a, p| a.max(p.1))
}

/// How far to the left `q` reaches between these two heights, if it is there.
fn left_edge(q: &Quad, from: f64, to: f64) -> Option<f64> {
    (q.iter().copied().filter(|p| p.1 >= from && p.1 <= to))
        .chain(crossings(q, from, true))
        .chain(crossings(q, to, true))
        .map(|p| p.0)
        .reduce(f64::min)
}

/// Whether a box and a flat thing touch: no line keeps them apart.
fn meets(q: &Quad, b: Label) -> bool {
    let r = [
        (b.0, b.1),
        (b.0 + b.2, b.1),
        (b.0 + b.2, b.1 + b.3),
        (b.0, b.1 + b.3),
    ];
    let mut across = vec![(1.0, 0.0), (0.0, 1.0)];
    across.extend((0..4).map(|i| {
        let (a, b) = (q[i], q[(i + 1) % 4]);
        (b.1 - a.1, a.0 - b.0)
    }));
    across.into_iter().all(|n: (f64, f64)| {
        let span = |of: &Quad| {
            of.iter().fold((f64::MAX, f64::MIN), |a, p| {
                let at = p.0 * n.0 + p.1 * n.1;
                (a.0.min(at), a.1.max(at))
            })
        };
        let (a, b) = (span(q), span(&r));
        a.0 < b.1 && b.0 < a.1
    })
}

/// A thread or an arc: points in the widget, evenly along the curve.
type Curve = Vec<(f64, f64)>;
/// How many pieces a curve is drawn in.
const BENDS: usize = 36;

/// Where a curve is at `u`, 0 to 1.
fn along(c: &[(f64, f64)], u: f64) -> (f64, f64) {
    let f = u.clamp(0.0, 1.0) * (c.len() - 1) as f64;
    let i = (f as usize).min(c.len() - 2);
    let (a, b, t) = (c[i], c[i + 1], f - i as f64);
    (a.0 + (b.0 - a.0) * t, a.1 + (b.1 - a.1) * t)
}

/// A thread from beside a sheet's name: out to the right of it, clear of the
/// words above, then straight up into `b`.
fn rise(a: (f64, f64), b: (f64, f64)) -> Curve {
    let c = [a, (a.0 + 64.0, a.1), (b.0, b.1 + (a.1 - b.1) * 0.55), b];
    (0..=BENDS)
        .map(|i| {
            let t = i as f64 / BENDS as f64;
            let m = 1.0 - t;
            let k = [m * m * m, 3.0 * m * m * t, 3.0 * m * t * t, t * t * t];
            c.iter()
                .zip(k)
                .fold((0.0, 0.0), |s, (p, k)| (s.0 + p.0 * k, s.1 + p.1 * k))
        })
        .collect()
}

/// A thread or arc drawn up to `upto` (0 to 1): a thin line in its glow.
fn strand(
    cr: &cairo::Context,
    c: &[(f64, f64)],
    upto: f64,
    ink: Rgb,
    a: f64,
    wide: f64,
    t: &Tones,
) {
    if upto <= 0.01 || a <= 0.01 {
        return;
    }
    let last = upto.min(1.0) * (c.len() - 1) as f64;
    cr.move_to(c[0].0, c[0].1);
    for p in &c[1..=last as usize] {
        cr.line_to(p.0, p.1);
    }
    let end = along(c, upto);
    cr.line_to(end.0, end.1);
    // On a dark ground light adds up where threads cross; on a light one it
    // would only wash them out.
    if t.dark {
        cr.set_operator(cairo::Operator::Add);
    }
    cr.set_line_join(cairo::LineJoin::Round);
    pen::set_a(cr, ink, 0.13 * a);
    cr.set_line_width(5.6 * wide);
    let _ = cr.stroke_preserve();
    pen::set_a(cr, ink, 0.88 * a);
    cr.set_line_width(1.3 * wide);
    let _ = cr.stroke();
    cr.set_operator(cairo::Operator::Over);
}

/// A pool of light lying on a sheet around `at`.
fn pool(cr: &cairo::Context, g: &Geo, at: (f64, f64), r: f64, ink: Rgb, a: f64, t: &Tones) {
    let light = cairo::RadialGradient::new(0.0, 0.0, 0.0, 0.0, 0.0, r);
    light.add_color_stop_rgba(0.0, ink.0, ink.1, ink.2, a);
    light.add_color_stop_rgba(0.5, ink.0, ink.1, ink.2, a * 0.36);
    light.add_color_stop_rgba(1.0, ink.0, ink.1, ink.2, 0.0);
    cr.save().ok();
    cr.translate(at.0, at.1);
    cr.scale(1.0, g.flat());
    if t.dark {
        cr.set_operator(cairo::Operator::Add);
    }
    let _ = cr.set_source(&light);
    cr.rectangle(-r, -r, 2.0 * r, 2.0 * r);
    let _ = cr.fill();
    cr.restore().ok();
}

/// How flat a circle lying on a sheet is seen from home.
const FLAT: f64 = 0.45;

/// A ring lying on a sheet, as a path.
fn ring(cr: &cairo::Context, g: &Geo, at: (f64, f64), r: f64) {
    cr.save().ok();
    cr.translate(at.0, at.1);
    cr.scale(1.0, g.flat());
    cr.new_sub_path();
    cr.arc(0.0, 0.0, r, 0.0, std::f64::consts::TAU);
    cr.restore().ok();
}

/// What moves over the drawing by itself, found while it was drawn.
enum Moving {
    /// A light that runs along a thread or an arc.
    Light {
        path: Curve,
        /// How long the curve is, in pixels.
        long: f64,
        ink: Rgb,
        a: f64,
        size: f64,
        /// How many times it goes along in a second, and where it is at 0.
        speed: f64,
        phase: f64,
    },
    /// A ring that widens on a sheet and fades.
    Beat {
        at: (f64, f64),
        r: f64,
        /// How flat it is seen.
        flat: f64,
        ink: Rgb,
        a: f64,
        speed: f64,
        phase: f64,
    },
}

/// A part of a second that stays the same for a name, so lights do not
/// start together.
fn phase(name: &str) -> f64 {
    (spot(name) % 1000) as f64 / 1000.0
}

fn light(path: &Curve, ink: Rgb, a: f64, wide: f64, speed: f64, phase: f64) -> Moving {
    Moving::Light {
        long: path
            .windows(2)
            .map(|p| (p[1].0 - p[0].0).hypot(p[1].1 - p[0].1))
            .sum(),
        path: path.clone(),
        ink,
        a,
        size: 4.2 + 1.6 * wide,
        speed,
        phase,
    }
}

fn poly(cr: &cairo::Context, pts: &[(f64, f64)]) {
    if let Some((first, rest)) = pts.split_first() {
        cr.move_to(first.0, first.1);
        for p in rest {
            cr.line_to(p.0, p.1);
        }
        cr.close_path();
    }
}

/// A sheet: its face, and the thickness of its near sides.
fn plate(cr: &cairo::Context, g: &Geo, z: f64, t: &Tones) {
    let (c, under) = (g.sheet(z), g.sheet(z - THICK));
    // A pane of the same glass as the window: as the window lets more of
    // the desktop through, so does the sheet. Denser at its near edge,
    // clearer and lighter toward the far one, as glass seen at an angle.
    let aa = pen::area_alpha();
    let sides = g.facing([0.0, 0.0, g.w, D]).into_iter().zip([0.12, 0.2]);
    for (side, lift) in sides {
        let Some((a, b)) = side else { continue };
        poly(cr, &[c[a], c[b], under[b], under[a]]);
        pen::set_a(cr, t.bg.mix(t.fg, lift), aa);
        let _ = cr.fill();
    }
    poly(cr, &c);
    let (near, back) = (t.bg.mix(t.fg, 0.035), t.bg.mix(t.fg, 0.085));
    let fill = cairo::LinearGradient::new(c[0].0, c[0].1, c[2].0, c[2].1);
    fill.add_color_stop_rgba(0.0, near.0, near.1, near.2, 0.88 * aa);
    fill.add_color_stop_rgba(1.0, back.0, back.1, back.2, 0.76 * aa);
    let _ = cr.set_source(&fill);
    let _ = cr.fill_preserve();
    pen::set_a(cr, t.fg, 0.32);
    cr.set_line_width(1.0);
    cr.set_line_join(cairo::LineJoin::Round);
    let _ = cr.stroke();
}

/// Land or sea at a point of the world.
fn land_at(lon: f64, lat: f64) -> bool {
    static BOXES: OnceLock<Vec<(f32, f32, f32, f32)>> = OnceLock::new();
    let boxes = BOXES.get_or_init(|| {
        land::RINGS
            .iter()
            .map(|r| {
                let mut b = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
                for &(x, y) in r.iter() {
                    b = (b.0.min(x), b.1.min(y), b.2.max(x), b.3.max(y));
                }
                b
            })
            .collect()
    });
    let lon = ((lon + 180.0).rem_euclid(360.0) - 180.0) as f32;
    let lat = lat as f32;
    let mut hits = 0;
    for (ring, b) in land::RINGS.iter().zip(boxes) {
        if lon < b.0 || lon > b.2 || lat < b.1 || lat > b.3 {
            continue;
        }
        let mut inside = false;
        let n = ring.len();
        for i in 0..n {
            let (x1, y1) = ring[i];
            let (x2, y2) = ring[(i + 1) % n];
            if (y1 > lat) != (y2 > lat) && lon < (x2 - x1) * (lat - y1) / (y2 - y1) + x1 {
                inside = !inside;
            }
        }
        if inside {
            hits += 1;
        }
    }
    hits % 2 == 1
}

/// The part of the world the map shows (west, south, east, north): this
/// computer and every place it talks to, with room around them, on round
/// numbers so the map holds still while places come and go. `ratio` is how
/// many degrees of longitude the sheet shows for each degree of latitude.
fn frame(home: Option<GeoPoint>, places: &[Place], ratio: f64) -> [f64; 4] {
    let pts: Vec<(f64, f64)> = home
        .iter()
        .chain(places.iter().filter_map(|p| p.at.as_ref()))
        .map(|g| (g.lon as f64, g.lat as f64))
        .collect();
    if pts.is_empty() {
        let lat = 360.0 / ratio;
        return [-180.0, 84.0 - lat, 180.0, 84.0];
    }
    let (mut w, mut s, mut e, mut n) = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    for &(lon, lat) in &pts {
        w = w.min(lon);
        e = e.max(lon);
        s = s.min(lat);
        n = n.max(lat);
    }
    w = ((w - 8.0) / 10.0).floor() * 10.0;
    e = ((e + 8.0) / 10.0).ceil() * 10.0;
    s = ((s - 6.0) / 10.0).floor() * 10.0;
    n = ((n + 6.0) / 10.0).ceil() * 10.0;
    if e - w < 60.0 {
        let c = (e + w) / 2.0;
        (w, e) = (c - 30.0, c + 30.0);
    }
    if n - s < 30.0 {
        let c = (n + s) / 2.0;
        (s, n) = (c - 15.0, c + 15.0);
    }
    let (lon, lat) = (e - w, n - s);
    if lon / lat < ratio {
        let add = (lat * ratio - lon) / 2.0;
        (w, e) = (w - add, e + add);
    } else {
        let add = (lon / ratio - lat) / 2.0;
        (s, n) = (s - add, n + add);
    }
    if e - w > 360.0 {
        let c = (n + s) / 2.0;
        (w, e) = (-180.0, 180.0);
        (s, n) = (c - 180.0 / ratio, c + 180.0 / ratio);
    }
    // Keep it on the map: nothing is past the poles.
    if n > 84.0 {
        (s, n) = (s - (n - 84.0), 84.0);
    }
    if s < -62.0 {
        (s, n) = (-62.0, (n + (-62.0 - s)).min(84.0));
    }
    [w, s, e, n]
}

/// How wide a folder's strip is against the others: by its files, the big
/// ones held back so a small folder keeps a strip of its own.
fn weight(f: &Folder) -> f64 {
    (f.files.max(1) as f64).sqrt()
}

/// How many columns of file cells each folder gets: at least one each, all
/// `cols` between them.
fn strips(folders: &[Folder], cols: usize) -> Vec<usize> {
    if folders.is_empty() {
        return Vec::new();
    }
    let total: f64 = folders.iter().map(weight).sum();
    let mut v: Vec<usize> = folders
        .iter()
        .map(|f| ((weight(f) / total * cols as f64).round() as usize).max(1))
        .collect();
    // Rounding gave or took a few: the widest strip settles it.
    loop {
        let sum: usize = v.iter().sum();
        if sum == cols {
            break;
        }
        let Some(i) = (0..v.len()).max_by_key(|&i| v[i]) else {
            break;
        };
        if sum < cols {
            v[i] += cols - sum;
        } else if v[i] > 1 {
            v[i] -= (sum - cols).min(v[i] - 1);
        } else {
            break;
        }
    }
    v
}

/// After the folders' names: the way to add one.
const ADD_FOLDER: &str = "+ add a folder";

/// The most lines the folders' names take under the files.
const LEGEND_ROWS: usize = 2;
/// The room the names get at least, where the window has it.
const LEGEND_ROOM: f64 = 600.0;

/// Where things this wide stand, one after the other and on to the next
/// line when `room` is up: the line and how far along it.
fn flow(wide: &[f64], room: f64, gap: f64) -> Vec<(usize, f64)> {
    let (mut row, mut x) = (0, 0.0);
    wide.iter()
        .map(|w| {
            if x > 0.0 && x + w > room {
                (row, x) = (row + 1, 0.0);
            }
            let at = (row, x);
            x += w + gap;
            at
        })
        .collect()
}

/// The folders whose names fit under the files, in the order of their
/// strips, and where each stands. When some are left out, one more place at
/// the end, `more` wide, says how many; when none are, that place is `add`
/// wide, for the way to add a folder (none when `add` is 0). The smallest
/// go first, one with a threat last: `keep` has whether there is one, and
/// the number of files.
fn legend(
    wide: &[f64],
    keep: &[(bool, u64)],
    (more, add): (f64, f64),
    room: f64,
    gap: f64,
) -> (Vec<usize>, Vec<(usize, f64)>) {
    let mut shown: Vec<usize> = (0..wide.len()).collect();
    loop {
        let mut w: Vec<f64> = shown.iter().map(|&i| wide[i]).collect();
        let tail = if shown.len() < wide.len() { more } else { add };
        if tail > 0.0 {
            w.push(tail);
        }
        let at = flow(&w, room, gap);
        if shown.len() <= 1 || at.last().is_none_or(|p| p.0 < LEGEND_ROWS) {
            return (shown, at);
        }
        if let Some(k) = (0..shown.len()).min_by_key(|&k| keep[shown[k]]) {
            shown.remove(k);
        }
    }
}

/// The top folder a file is in.
fn folder_of(path: &str, folders: &[Folder]) -> Option<usize> {
    folders.iter().position(|f| {
        path.strip_prefix(f.path.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// A number that stays the same for a name, to give its file a cell.
fn spot(name: &str) -> u32 {
    name.bytes()
        .fold(2166136261u32, |h, b| (h ^ b as u32).wrapping_mul(16777619))
}

/// A number that stays the same for a tile of the files sheet.
fn grain(c: usize, r: usize) -> u32 {
    let k = (c as u32).wrapping_mul(73_856_093) ^ (r as u32).wrapping_mul(19_349_663);
    (k ^ (k >> 13)).wrapping_mul(1_274_126_177) >> 8
}

/// The processes of one program, side by side on the programs sheet.
struct Group<'a> {
    name: &'a str,
    /// It counts against the verdict.
    bad: bool,
    /// Connections it has to places.
    conns: u32,
    cpu: f32,
    /// Its processes: the one a click on its name opens first.
    members: Vec<&'a Program>,
    /// Where each of them stands: column and row (see `arrange`).
    cells: Vec<(usize, usize)>,
}

/// Every running program as groups, in the order they stand on the sheet:
/// what counts against the verdict in front, then the programs that talk,
/// then the rest by name. The order does not follow how busy a program is,
/// so nothing changes place between two looks.
fn groups(m: &Model) -> Vec<Group<'_>> {
    let mut conns: HashMap<&str, u32> = HashMap::new();
    for p in &m.places {
        for (name, n) in p.programs.iter().zip(&p.program_connections) {
            *conns.entry(name.as_str()).or_default() += *n;
        }
    }
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    let mut v: Vec<Group> = Vec::new();
    for p in &m.processes.programs {
        let i = *by_name.entry(p.name.as_str()).or_insert_with(|| {
            v.push(Group {
                name: &p.name,
                bad: false,
                conns: conns.get(p.name.as_str()).copied().unwrap_or(0),
                cpu: 0.0,
                members: Vec::new(),
                cells: Vec::new(),
            });
            v.len() - 1
        });
        v[i].bad |= p.counts();
        v[i].cpu += p.cpu;
        v[i].members.push(p);
    }
    v.sort_by(|a, b| {
        b.bad
            .cmp(&a.bad)
            .then((b.conns > 0).cmp(&(a.conns > 0)))
            .then(b.conns.cmp(&a.conns))
            .then(a.name.cmp(b.name))
    });
    for g in &mut v {
        // The one that counts, then the busiest, leads its group.
        g.members.sort_by(|a, b| {
            b.counts()
                .cmp(&a.counts())
                .then(b.cpu.total_cmp(&a.cpu))
                .then(a.pid.cmp(&b.pid))
        });
    }
    v
}

/// Give every process its cell, and return how many columns that takes (at
/// least `min_cols`). A program that counts, talks or has three processes
/// or more is a block of its own on one of the three shelves, spread over
/// the sheet's width; the quiet rest fills the far end of each shelf.
fn arrange(groups: &mut [Group], min_cols: usize) -> usize {
    let shelves = ROWS / SHELF;
    let mut blocks: Vec<Vec<(usize, usize)>> = vec![Vec::new(); shelves];
    let mut used = vec![0usize; shelves];
    let mut rest: Vec<usize> = Vec::new();
    for (i, g) in groups.iter().enumerate() {
        let n = g.members.len();
        if g.bad || g.conns > 0 || n >= SHELF {
            let wide = n.div_ceil(SHELF);
            // What counts stands in front; the others where there is room.
            let k = if g.bad {
                0
            } else {
                (0..shelves).min_by_key(|&k| used[k]).unwrap_or(0)
            };
            used[k] += wide + 1;
            blocks[k].push((i, wide));
        } else {
            rest.push(i);
        }
    }
    let quiet: usize = rest.iter().map(|&i| groups[i].members.len()).sum();
    let per = quiet.div_ceil(shelves).max(1);
    let tail = if quiet == 0 { 0 } else { per.div_ceil(SHELF) };
    let cols = min_cols.max(used.iter().map(|u| u + tail).max().unwrap_or(0));
    for (k, shelf) in blocks.iter().enumerate() {
        let spare = cols - (used[k] + tail);
        let extra = (spare / shelf.len().max(1)).min(9);
        // Each shelf starts a little further along, so the blocks do not
        // line up behind one another.
        let mut c = (k * (extra / 3 + 2)).min(spare);
        for &(i, wide) in shelf {
            let n = groups[i].members.len();
            groups[i].cells = (0..n)
                .map(|m| (c + m / SHELF, k * SHELF + m % SHELF))
                .collect();
            c += wide + 1 + extra;
        }
    }
    let mut slot = 0;
    for &i in &rest {
        let n = groups[i].members.len();
        groups[i].cells = (0..n)
            .map(|m| {
                let (k, j) = ((slot + m) / per, (slot + m) % per);
                (cols - tail + j / SHELF, k * SHELF + j % SHELF)
            })
            .collect();
        slot += n;
    }
    cols
}

/// How tall a program stands for its processor use, in units: all of one
/// processor core and more reaches `tallest`.
fn tall(cpu: f32, tallest: f64) -> f64 {
    if cpu < 0.5 {
        0.0
    } else {
        ((cpu as f64).sqrt() / 10.0).min(1.0) * tallest
    }
}

/// A place's name on the map: the city, without the country.
fn city(label: &str) -> &str {
    label.split(',').next().unwrap_or(label).trim()
}

/// A label's box with the room its plate takes.
fn plated(b: (f64, f64, f64, f64)) -> (f64, f64, f64, f64) {
    let (px, py) = super::canvas::PLATE;
    (
        b.0 - px - 1.0,
        b.1 - py - 1.0,
        b.2 + 2.0 * px + 2.0,
        b.3 + 2.0 * py + 2.0,
    )
}

fn overlaps(a: (f64, f64, f64, f64), b: (f64, f64, f64, f64)) -> bool {
    a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3
}

/// A label's box: left, top, width, height.
type Label = (f64, f64, f64, f64);

/// Whether a label stands whole inside a drawing of this size, its plate
/// included, and clear of everything in `taken`. Every label is asked this
/// before it is drawn, whatever it says: a label on top of another is two
/// that cannot be read.
fn clear(b: Label, taken: &[Label], (w, h): (f64, f64)) -> bool {
    let p = plated(b);
    p.0 >= 0.0
        && p.1 >= 0.0
        && p.0 + p.2 <= w
        && p.1 + p.3 <= h
        && !taken.iter().any(|r| overlaps(*r, p))
}

/// The point of a box nearest to `at`, and how far away it is.
fn nearest(at: (f64, f64), b: Label) -> ((f64, f64), f64) {
    let to = (within(at.0, b.0, b.0 + b.2), within(at.1, b.1, b.1 + b.3));
    (to, (to.0 - at.0).hypot(to.1 - at.1))
}

/// How wide the parts of a program's label are, those it has: its name, how
/// busy it is, and what it has open to the network.
#[derive(Clone, Copy)]
struct Parts {
    name: Option<f64>,
    busy: Option<f64>,
    tag: Option<f64>,
}

impl Parts {
    fn wide(&self) -> f64 {
        let words = match (self.name, self.busy) {
            (Some(n), Some(b)) => Some(n + 6.0 + b),
            (n, b) => n.or(b),
        };
        match (words, self.tag) {
            (Some(w), Some(t)) => w + 8.0 + t,
            (w, t) => w.or(t).unwrap_or(0.0),
        }
    }
}

/// A label that had to go further from its thing is tied to it: from where,
/// to where, and the colour of the line.
type Tie = ((f64, f64), (f64, f64), Rgb);

/// The clear spot nearest to `at` in the whole drawing, for a label that
/// has to be there and found no room beside its thing.
fn anywhere(at: (f64, f64), size: (f64, f64), taken: &[Label], room: (f64, f64)) -> Option<Label> {
    let steps = |from: f64, to: f64, by: f64| {
        let n = ((to - from) / by).floor().max(-1.0) as i64;
        (0..=n).map(move |i| from + i as f64 * by)
    };
    let (left, top) = (super::canvas::PLATE.0 + 1.0, super::canvas::PLATE.1 + 1.0);
    steps(top, room.1 - size.1 - top, 5.0)
        .flat_map(|y| steps(left, room.0 - size.0 - left, 8.0).map(move |x| (x, y)))
        .map(|(x, y)| (x, y, size.0, size.1))
        .filter(|b| clear(*b, taken, room))
        .min_by(|a, b| nearest(at, *a).1.total_cmp(&nearest(at, *b).1))
}

/// The land's dots for one frame of the map, with what they were made for.
type Land = ([i32; 5], Vec<(f32, f32)>);

pub struct Strata {
    /// When the stage was first drawn: the sheets slide apart from there.
    born: Cell<i64>,
    /// The land's dots for the map's frame and columns they were made for,
    /// each as a fraction of the sheet.
    land: RefCell<Option<Land>>,
    /// What moves over the drawing as it was last drawn.
    moving: RefCell<Vec<Moving>>,
    /// The small pictures the moving things are made of, by colour.
    lights: RefCell<HashMap<(u32, bool), gdk::Texture>>,
    /// How the sheets are looked at now.
    view: Cell<View>,
    /// They are on their way back home: since when, and from where.
    back: Cell<Option<(i64, View)>>,
    /// The room they were last drawn in, while they stand.
    room: Cell<Option<Room>>,
}

impl Default for Strata {
    fn default() -> Self {
        Strata {
            born: Cell::new(0),
            land: RefCell::new(None),
            moving: RefCell::default(),
            lights: RefCell::default(),
            view: Cell::new(HOME),
            back: Cell::new(None),
            room: Cell::new(None),
        }
    }
}

impl Strata {
    /// How the sheets are looked at at `now`: as they were left, or a step
    /// further on the way back.
    fn look(&self, app: &App, now: i64) -> View {
        if let Some((since, from)) = self.back.get() {
            let u = (now - since) as f64 / BACK_US;
            if u >= 1.0 || !super::animations() {
                self.back.set(None);
                self.view.set(HOME);
            } else {
                let ease = 1.0 - (1.0 - u.max(0.0)).powi(3);
                self.view.set(from.homeward(ease));
                app.animate_for(BACK_US as i64 - (now - since));
            }
        }
        self.view.get()
    }

    /// The dots of land inside `frame`, `cols` across.
    fn land(&self, frame: [f64; 4], cols: usize) -> Vec<(f32, f32)> {
        let key = [
            frame[0].round() as i32,
            frame[1].round() as i32,
            frame[2].round() as i32,
            frame[3].round() as i32,
            cols as i32,
        ];
        if let Some((k, v)) = self.land.borrow().as_ref()
            && *k == key
        {
            return v.clone();
        }
        let rows = LAND_ROWS;
        let mut v = Vec::new();
        for r in 0..rows {
            let fy = (r as f64 + 0.5) / rows as f64;
            let lat = frame[1] + fy * (frame[3] - frame[1]);
            for c in 0..cols {
                let fx = (c as f64 + 0.25 + 0.5 * (r % 2) as f64) / cols as f64;
                let lon = frame[0] + fx * (frame[2] - frame[0]);
                if (-84.0..=84.0).contains(&lat) && land_at(lon, lat) {
                    v.push((fx as f32, fy as f32));
                }
            }
        }
        self.land.replace(Some((key, v.clone())));
        v
    }

    /// The picture of a light in this colour: a soft dot, or a ring.
    fn sprite(&self, ink: Rgb, round: bool) -> Option<gdk::Texture> {
        let c = |v: f64| (v.clamp(0.0, 1.0) * 255.0) as u32;
        let key = (c(ink.0) << 16 | c(ink.1) << 8 | c(ink.2), round);
        if let Some(t) = self.lights.borrow().get(&key) {
            return Some(t.clone());
        }
        let px = if round { 128 } else { 32 };
        let half = px as f64 / 2.0;
        let mut img = cairo::ImageSurface::create(cairo::Format::ARgb32, px, px).ok()?;
        {
            let cr = cairo::Context::new(&img).ok()?;
            if round {
                cr.arc(half, half, half - 3.0, 0.0, std::f64::consts::TAU);
                pen::set(&cr, ink);
                cr.set_line_width(4.0);
                let _ = cr.stroke();
            } else {
                let glow = cairo::RadialGradient::new(half, half, 0.0, half, half, half);
                glow.add_color_stop_rgba(0.0, ink.0, ink.1, ink.2, 1.0);
                glow.add_color_stop_rgba(0.35, ink.0, ink.1, ink.2, 0.75);
                glow.add_color_stop_rgba(1.0, ink.0, ink.1, ink.2, 0.0);
                let _ = cr.set_source(&glow);
                let _ = cr.paint();
            }
        }
        let t = super::canvas::texture(&mut img)?;
        let mut kept = self.lights.borrow_mut();
        // A few colours per theme; themes change while the window is open.
        if kept.len() > 64 {
            kept.clear();
        }
        kept.insert(key, t.clone());
        Some(t)
    }
}

/// A caption beside a sheet: its name with the key that opens it as a
/// list, and what there is on it.
struct Caption {
    name: gtk::pango::Layout,
    key: gtk::pango::Layout,
    lines: Vec<(gtk::pango::Layout, Rgb)>,
    /// A running scan's bar, under the name: a part to a folder.
    bar: Vec<(Rgb, f64, f64)>,
    wide: f64,
    tall: f64,
}

impl Caption {
    /// With `hold` it is that wide whatever its lines say, and a longer line
    /// is cut short: for lines that change all the time, which would move
    /// the caption with them.
    fn new(
        pc: &gtk::pango::Context,
        (title, key): (&str, &str),
        notes: &[(String, Rgb)],
        hold: Option<f64>,
        bar: Vec<(Rgb, f64, f64)>,
    ) -> Caption {
        let mut c = Caption {
            name: pen::text(pc, title, NAME, true),
            key: pen::text(pc, key, 0.72, false),
            lines: Vec::new(),
            bar,
            wide: hold.unwrap_or(0.0),
            tall: 0.0,
        };
        c.wide = c.wide.max(c.head());
        c.tall = pen::size(&c.name).1 + 2.0 + c.bar_room();
        for (text, ink) in notes {
            let l = pen::text(pc, text, NOTE, false);
            if let Some(room) = hold {
                pen::cap(&l, room);
            }
            let (lw, lh) = pen::size(&l);
            c.tall += lh + 1.0;
            c.wide = c.wide.max(lw);
            c.lines.push((l, *ink));
        }
        c
    }

    /// Take its last line off. Returns whether it had one.
    fn shorten(&mut self) -> bool {
        let Some((l, _)) = self.lines.pop() else {
            return false;
        };
        self.tall -= pen::size(&l).1 + 1.0;
        true
    }

    /// How wide its first line is: the name and the key.
    fn head(&self) -> f64 {
        pen::size(&self.name).0 + 17.0 + pen::size(&self.key).0
    }

    fn bar_room(&self) -> f64 {
        if self.bar.is_empty() { 0.0 } else { 11.0 }
    }

    /// Draw it from `x` and `top`, on lines no longer than `room`. On a
    /// `panel` where the sheets go on behind it. Returns the box it takes.
    #[allow(clippy::too_many_arguments)]
    fn draw(
        &self,
        cr: &cairo::Context,
        out: &mut Out,
        (x, top): (f64, f64),
        room: f64,
        panel: bool,
        t: &Tones,
        lit: bool,
    ) -> Label {
        // Beside the sheet, on the window's own ground.
        out.bare = true;
        let (nw, nh) = pen::size(&self.name);
        let (kw, kh) = pen::size(&self.key);
        // A line too long for its room even from the window's edge (the
        // folder being scanned can have any name) is cut short, never drawn
        // over the sheet.
        for (l, _) in &self.lines {
            pen::cap(l, room);
        }
        let wide = self.wide.min(room).max(self.head());
        if panel {
            ground(cr, (x - 6.0, top - 5.0, wide + 12.0, self.tall + 9.0), t);
        }
        if !self.bar.is_empty() {
            // The caption is the scan's card while it runs.
            let f = (x - 9.0, top - 8.0, wide + 18.0, self.tall + 14.0);
            cr.rectangle(
                f.0.round() + 0.5,
                f.1.round() + 0.5,
                f.2.round(),
                f.3.round(),
            );
            pen::set_a(cr, t.bg, 0.86);
            let _ = cr.fill_preserve();
            pen::set(cr, t.accent);
            cr.set_line_width(1.0);
            let _ = cr.stroke();
            let total: f64 = self.bar.iter().map(|b| b.1).sum::<f64>().max(1e-9);
            let gaps = 2.0 * (self.bar.len() - 1) as f64;
            let mut bx = x;
            for (ink, share, done) in &self.bar {
                let bw = (wide - gaps) * share / total;
                cr.rectangle(bx, top + nh + 3.0, bw, 5.0);
                pen::set_a(cr, *ink, 0.3);
                let _ = cr.fill();
                cr.rectangle(bx, top + nh + 3.0, bw * done.clamp(0.0, 1.0), 5.0);
                pen::set(cr, *ink);
                let _ = cr.fill();
                bx += bw + 2.0;
            }
        }
        out.text(&self.name, x, top, t.strong);
        let (bx, by, bw, bh) = (
            x + nw + 8.0,
            top + (nh - kh) / 2.0 - 1.0,
            kw + 9.0,
            kh + 2.0,
        );
        cr.rectangle(bx.round() + 0.5, by.round() + 0.5, bw.round(), bh.round());
        pen::set_a(cr, t.muted, 0.6);
        cr.set_line_width(1.0);
        let _ = cr.stroke();
        out.text(&self.key, bx + 5.0, by + 1.0, t.muted);
        let mut y = top + nh + 2.0 + self.bar_room();
        for (l, ink) in &self.lines {
            let (_, lh) = pen::size(l);
            out.text(l, x, y, *ink);
            y += lh + 1.0;
        }
        let b = (x - 6.0, top - 5.0, wide + 12.0, y - top + 9.0);
        if lit {
            pen::focus_rect(cr, b.0, b.1, b.2, b.3, t.accent);
        }
        out.bare = false;
        b
    }
}

/// Ground of its own for words that the sheets go on behind, as a label's
/// plate.
fn ground(cr: &cairo::Context, b: Label, t: &Tones) {
    cr.rectangle(
        b.0.round() + 0.5,
        b.1.round() + 0.5,
        b.2.round(),
        b.3.round(),
    );
    pen::set_a(cr, t.bg, 0.92);
    let _ = cr.fill_preserve();
    pen::set_a(cr, t.fg, 0.16);
    cr.set_line_width(1.0);
    let _ = cr.stroke();
}

/// The room kept beside the files for what a running scan says there: its
/// step with how far it is, the folder it is in, the time left. Kept at all
/// times, so a scan that starts or ends moves nothing either.
const SCAN_ROOM: &str = "about 00 min left";

/// The lines beside the files that may decide where the sheets start: those
/// that stand still. What a running scan says changes all the time (folders
/// are scanned by turns, and their names are as long as they like), so
/// during one only the room kept for it counts.
fn steady_lines(file_lines: &[String], scanning: bool) -> Vec<&str> {
    let still = file_lines.iter().filter(|_| !scanning);
    std::iter::once(SCAN_ROOM)
        .chain(still.map(String::as_str))
        .collect()
}

/// Leave out the words that would run out of the drawing at the bottom. The
/// canvas moves such words up to stay in view, which in a very low drawing
/// puts them all on the last line, on top of each other.
fn leave_out_below(out: &mut Out, h: f64) {
    out.texts
        .retain(|(l, _, y, ..)| y + pen::size(l).1 <= h + 0.5);
}

impl Painter for Strata {
    fn height_for(&self, width: i32) -> i32 {
        (width as f64 * 0.74).clamp(300.0, 640.0) as i32
    }

    fn draw(&self, app: &App, cr: &cairo::Context, w: f64, h: f64, out: &mut Out) {
        // A sheet laid flat is a plan of its own; nothing moves over it.
        if let Some(sheet) = app.flat() {
            self.moving.replace(Vec::new());
            self.room.set(None);
            // A plan has its names on plain tiles and on the window's ground.
            out.bare = true;
            flat::draw(self, app, cr, w, h, out, &sheet);
            out.bare = false;
            leave_out_below(out, h);
            return;
        }
        let m = app.model.borrow();
        let t = app.tones.get();
        let pc = out.pc.clone();
        // What the sheets' names say beside them, a fact to a line: how wide
        // that is decides where the sheets can start.
        let mut groups = groups(&m);
        let running: usize = groups.iter().map(|x| x.members.len()).sum();
        let scanning = matches!(m.scan, ScanState::Running { .. });
        let never = matches!(m.scan, ScanState::Never);
        let threats = open_threats(&m);
        let net_notes: Vec<(String, Rgb)> = crate::ui::text::net_summary(&m)
            .split(" · ")
            .map(|x| (x.to_string(), t.muted))
            .collect();
        let counted = m.processes.counted().count();
        let program_notes = [if counted > 0 {
            (format!("{counted} suspicious"), t.bad_text)
        } else {
            (
                format!("{} running", m.processes.running.max(running)),
                t.muted,
            )
        }];
        let ink = if scanning {
            t.accent
        } else if threats.is_empty() {
            t.muted
        } else {
            t.bad_text
        };
        let file_lines = crate::ui::text::files_lines(&m);
        let mut file_notes: Vec<(String, Rgb)> = file_lines
            .iter()
            .enumerate()
            .map(|(i, x)| (x.clone(), if i == 0 { ink } else { t.muted }))
            .collect();
        if scanning
            && let (Some(done), Some(total)) =
                (m.scan_progress.files_done, m.scan_progress.files_total)
        {
            use crate::ui::text::thousands;
            file_notes.push((
                format!("{} of {}", thousands(done), thousands(total)),
                t.muted,
            ));
        }
        if let Some(left) = m.scan_progress.secs_left.filter(|_| scanning) {
            file_notes.push((crate::ui::text::time_left(left), t.muted));
        }
        // A scan's bar in the folders' colours, each part as full as its
        // folder is done.
        let scan_bar: Vec<(Rgb, f64, f64)> = if scanning {
            (m.folders.iter().enumerate())
                .map(|(i, f)| {
                    (
                        app.folder_colour(i, 2),
                        weight(f),
                        m.scan_progress.folder_fraction(&f.path).unwrap_or(0.0),
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        // The programs whose file is in none of these folders (`/usr`,
        // `/opt`): a line of their own under the files, where their threads
        // start, and a click away from the list of them.
        let elsewhere = groups
            .iter()
            .filter(|x| {
                x.members
                    .first()
                    .and_then(|p| p.path())
                    .and_then(|p| folder_of(p, &m.folders))
                    .is_none()
            })
            .count();
        let system_line = format!("{elsewhere} system");
        let system_note = (elsewhere > 0).then(|| format!("{system_line}   "));
        if let Some(note) = &system_note {
            file_notes.push((note.clone(), t.muted));
        }
        let line = pen::size(&pen::text(&pc, "0", NOTE, false)).1;
        // How much room the sheets' names get, which decides where the
        // sheets start: from the lines that stand still only. A scan's own
        // lines get the room kept for them and are cut short beyond it.
        let widest = net_notes
            .iter()
            .chain(&program_notes)
            .map(|(x, _)| x.as_str())
            .chain(steady_lines(&file_lines, scanning))
            .chain(system_note.as_deref())
            .map(|x| pen::size(&pen::text(&pc, x, NOTE, false)).0)
            .fold(line * 6.5, f64::max);
        // The folders' names under the files: a key to the colours of the
        // sheet's front edge, on lines of their own. How many lines that
        // takes is known before the sheets are placed, so nothing else can
        // stand there however many folders there are.
        let names: Vec<_> = m
            .folders
            .iter()
            .map(|f| {
                let count = crate::ui::text::thousands(f.files);
                (
                    pen::text(&pc, &f.label, NOTE, false),
                    pen::text(&pc, &count, NOTE, false),
                )
            })
            .collect();
        let (mark, name_gap, step) = ((line * 0.5).round(), line * 1.3, line * 1.25);
        let (base, room, (named, places)) = {
            // In steps, so a count that gains a digit does not move the
            // sheets; and never more than a quarter of the drawing.
            let left = ((widest + 10.0) / 24.0).ceil() * 24.0;
            let fit = |rows: usize| {
                let room = Room {
                    w,
                    h,
                    left: left.min(w * 0.24),
                    under: rows as f64 * step + 0.6 * line,
                };
                (Geo::fit(&room), room)
            };
            // How many lines to keep free is settled with room for counts of
            // six digits, so that counting does not move the sheets.
            let count_room = pen::size(&pen::text(&pc, "000,000", NOTE, false)).0;
            let more = pen::size(&pen::text(&pc, "+00 more", NOTE, false)).0;
            let add = pen::size(&pen::text(&pc, ADD_FOLDER, NOTE, false)).0;
            let keep: Vec<_> = m.folders.iter().map(|f| (has_threat(f), f.files)).collect();
            let lay = |g: &Geo, count_room: f64| {
                // Under the sheets, about as wide as they stand: the names
                // go on to a next line rather than far out past the drawing.
                let x0 = g.p(0.0, 0.0, 0.0).0;
                let room = (g.bounds()[2] + 24.0).max(x0 + LEGEND_ROOM).min(w - 10.0) - x0;
                let wide: Vec<f64> = names
                    .iter()
                    .map(|(name, count)| {
                        let kw = pen::size(count).0.max(count_room);
                        pen::cap(name, room - mark - 13.0 - kw);
                        mark + 13.0 + pen::size(name).0 + kw
                    })
                    .collect();
                legend(&wide, &keep, (more, add), room, name_gap)
            };
            // As few lines kept free as the names need.
            let (mut g, mut room) = fit(1);
            for rows in 1..=LEGEND_ROWS {
                (g, room) = fit(rows);
                if lay(&g, count_room).1.last().is_none_or(|p| p.0 < rows) {
                    break;
                }
            }
            (g, room, lay(&g, 0.0))
        };
        // The same sheets, turned and brought nearer as they were left.
        let now = super::now_us();
        self.room.set(Some(room));
        let view = self.look(app, now);
        let moved = view != HOME;
        let g = base.seen(&view, &room);
        let b = g.bounds();
        // Near by they go on past the drawing's own edges.
        let (l, r) = (b[0].clamp(0.0, w), b[2].clamp(0.0, w));
        let (o, u) = (b[1].clamp(0.0, h), b[3].clamp(0.0, h));
        out.body = Some(if view.zoom > 1.0 {
            (l, o, r - l, u - o)
        } else {
            (b[0], b[1], b[2] - b[0], b[3] - b[1])
        });

        // Thousands of small tiles: the quick way to smooth an edge takes half
        // the time and looks the same at this size.
        cr.set_antialias(cairo::Antialias::Fast);

        // The opening: the sheets slide apart, then the threads come in.
        if self.born.get() == 0 {
            self.born.set(now);
            if super::animations() {
                app.animate_for(1_100_000);
            }
        }
        let age = if super::animations() {
            (now - self.born.get()) as f64 / 1e6
        } else {
            9.0
        };
        let ease = |x: f64| 1.0 - (1.0 - x.clamp(0.0, 1.0)).powi(3);
        let apart = (1.0 - ease(age / 0.7)) * 150.0;
        let threads = ease((age - 0.55) / 0.4);
        let (z0, z1, z2) = (-apart, g.gap, 2.0 * g.gap + apart);

        // What everything else steps back for.
        let sel = app.sel.borrow().clone();
        let sel_proc = match &sel {
            Some(Target::Process(k)) => m.processes.find(k),
            _ => None,
        };
        let sel_place = match &sel {
            Some(Target::Place(l)) => m.places.iter().find(|p| p.label == *l),
            _ => None,
        };
        let sel_folder = match &sel {
            Some(Target::Folder(p)) => folder_of(&format!("{p}/"), &m.folders)
                .or_else(|| m.folders.iter().position(|f| f.path == *p)),
            _ => None,
        };
        let hl = app.hl.borrow().clone();
        let stands_out = |name: &str| -> bool {
            if let Some(p) = sel_proc {
                return p.name == name;
            }
            if let Some(pl) = sel_place {
                return pl.programs.iter().any(|x| x == name);
            }
            hl.as_deref().is_none_or(|x| x == name)
        };
        let focused = sel_proc.is_some() || sel_place.is_some() || hl.is_some();

        let cols = arrange(&mut groups, (g.w / CELL).round() as usize);
        let cw = g.w / cols as f64;
        // A program's cell, by its column and its row.
        let cell = |at: (usize, usize)| -> (f64, f64, f64, f64) {
            let (c, r) = (at.0 as f64, at.1 as f64);
            (
                c * cw + cw * 0.5 - 5.4,
                r * SHELF_ROW + 9.0,
                c * cw + cw * 0.5 + 5.4,
                r * SHELF_ROW + 22.0,
            )
        };
        let colour = |x: &Group| -> Rgb {
            if x.bad {
                t.bad
            } else if x.conns > 0 {
                app.program_colour(&m, x.name)
            } else {
                t.muted
            }
        };

        let mut moving: Vec<Moving> = Vec::new();

        // ------------------------------------------------------------ files
        plate(cr, &g, z0, &t);
        let frac = if scanning { app.scan_fraction() } else { 0.0 };
        let fcols = ((82.0 * g.w / SHEET_MIN).round() as usize).max(20);
        let fw = g.w / fcols as f64;
        let widths = strips(&m.folders, fcols);
        let done = (frac * fcols as f64).round() as usize;
        let row = D / FILE_ROWS as f64;
        let file_cell = |c: usize, r: usize| -> (f64, f64, f64, f64) {
            (
                (c as f64 + 0.15) * fw,
                (r as f64 + 0.15) * row,
                (c as f64 + 0.85) * fw,
                (r as f64 + 0.85) * row,
            )
        };
        let (tx0, tx1, td) = (g.w + TRAY.0, g.w + TRAY.1, TRAY.2);
        let tray = g.corners(tx0, 0.0, tx1, td, z0);
        // Everything the words around the sheets keep clear of.
        let flats = [g.sheet(z2), g.sheet(z1), g.sheet(z0), tray];
        let on_flats = |b: Label| moved && flats.iter().any(|q| meets(q, b));
        // Where the folders' names start: under the sheets, and always as far
        // along as they do from home, so a drag does not move them about.
        let corner = if moved {
            let low = (flats[2].iter().chain(&tray)).fold(f64::MIN, |a, p| a.max(p.1));
            (
                base.p(0.0, 0.0, 0.0).0,
                low.min(h - room.under - THICK * g.s),
            )
        } else {
            g.p(0.0, 0.0, z0)
        };
        let legend_top = corner.1 + THICK * g.s + 0.5 * line;
        // The words around the sheets have marks and frames of their own;
        // those go over everything else.
        let around = cairo::RecordingSurface::create(cairo::Content::ColorAlpha, None).ok();
        let over = around.as_ref().and_then(|s| cairo::Context::new(s).ok());
        let over = over.as_ref().unwrap_or(cr);
        // The sheets' names, first: every other name keeps clear of them.
        let mut taken: Vec<(f64, f64, f64, f64)> = Vec::new();
        let mut captions = [
            Caption::new(&pc, ("Network", "1"), &net_notes, None, Vec::new()),
            Caption::new(&pc, ("Programs", "2"), &program_notes, None, Vec::new()),
            Caption::new(
                &pc,
                ("Files", "3"),
                &file_notes,
                scanning.then_some(widest),
                scan_bar,
            ),
        ];
        // Turned, a sheet is not always as far under the one above it as its
        // words are high. Where the drawing is too low for all of them the
        // names stay, and lines go from the longest.
        let lines = captions[2].lines.len();
        let high = |c: &[Caption; 3]| c.iter().map(|c| c.tall + c.bar_room() + 4.0).sum::<f64>();
        while moved && high(&captions) + 5.0 > legend_top {
            let most = captions.iter_mut().max_by_key(|c| c.lines.len());
            if !most.is_some_and(Caption::shorten) {
                break;
            }
        }
        let elsewhere = if captions[2].lines.len() == lines {
            elsewhere
        } else {
            0
        };
        // Each with its foot at the foot of its sheet, and under the one
        // before it.
        let mut tops = [0.0; 3];
        let mut after: f64 = 0.0;
        for (i, c) in captions.iter().enumerate() {
            tops[i] = (foot(&flats[i], 90.0 * g.s) - c.tall + 8.0).max(after + c.bar_room());
            after = tops[i] + c.tall + 4.0;
        }
        if moved {
            // Turned, the sheets may leave no room for that lower down: then
            // the names go up as far as it takes.
            let mut until = legend_top;
            for (i, c) in captions.iter().enumerate().rev() {
                tops[i] = tops[i].min(until - c.tall - 4.0).max(5.0);
                until = tops[i] - c.bar_room();
            }
        }
        let mut boxes = [(0.0, 0.0, 0.0, 0.0); 3];
        for (i, c) in captions.iter().enumerate() {
            let sheet = [Target::Network, Target::Programs, Target::Files][i].clone();
            // Left of the sheet, whose edge leans away; turned, left of
            // whatever there is at that height.
            let beside = if moved { &flats[..] } else { &flats[i..=i] };
            let edge = (beside.iter())
                .filter_map(|q| left_edge(q, tops[i], tops[i] + c.tall))
                .reduce(f64::min)
                .unwrap_or_else(|| flats[i].iter().fold(f64::MAX, |a, p| a.min(p.0)));
            let mut right = edge.min(w) - 14.0;
            let x = (right - c.wide).max(4.0);
            if view.zoom > 1.0 {
                // The sheets came nearer than the names can step back: these
                // stay whole, over them.
                right = right.max(x + c.wide);
            }
            let panel = on_flats((x - 6.0, tops[i] - 5.0, c.wide + 12.0, c.tall + 9.0));
            let lit = sel.as_ref() == Some(&sheet);
            let b = c.draw(over, out, (x, tops[i]), right - x, panel, &t, lit);
            boxes[i] = b;
            taken.push(b);
            if i < 2 {
                out.hit(sheet, Shape::Rect(b.0, b.1, b.2, b.3));
            }
        }
        // Turned or near by, the way back stands in the corner.
        if moved {
            let way = flat::Way::new(&pc, "reset view", Some("0"), Cmd::Level);
            let (bw, bh) = way.size();
            let b = (w - 14.0 - bw, 12.0, bw, bh);
            if clear(b, &taken, (w, h)) {
                ground(over, b, &t);
                way.draw(over, out, &t, (b.0, b.1));
                taken.push(plated(b));
            }
        }
        // Where the threads of the programs from elsewhere start: a mark
        // after the line that counts them.
        let b = boxes[2];
        let mut system_at = None;
        if elsewhere > 0 {
            let (lw, lh) = pen::size(&pen::text(&pc, &system_line, NOTE, false));
            let ly = b.1 + b.3 - 4.0 - lh - 1.0;
            let at = (b.0 + 6.0 + lw + 9.0, ly + lh / 2.0);
            over.rectangle(at.0 - 3.0, at.1 - 3.0, 6.0, 6.0);
            pen::set(over, t.muted);
            let _ = over.fill();
            system_at = Some(at);
            out.hit(Target::Files, Shape::Rect(b.0, b.1, b.2, ly - b.1));
            out.hit(Target::Programs, Shape::Rect(b.0, ly, b.2, lh + 5.0));
        } else {
            out.hit(Target::Files, Shape::Rect(b.0, b.1, b.2, b.3));
        }

        let mut folder_hits: Vec<(Target, Shape)> = Vec::new();
        // A threat's name stands by its cell: what waits is named where it is.
        let mut threat_hits: Vec<(Target, Shape)> = Vec::new();
        let mut threat_names: Vec<((f64, f64), gtk::pango::Layout, Target)> = Vec::new();
        let mut ties: Vec<Tie> = Vec::new();
        let waiting = super::attention::items(&m);
        let mut starts: Vec<usize> = Vec::new();
        // Where names stand under the sheet's front.
        let mut rows: Vec<(f64, f64, f64, f64)> = Vec::new();
        // How strong a folder's colour is, on the sheet's edge and by its name.
        let lip = |i: usize, ft: &Target| -> f64 {
            if sel_folder == Some(i) || app.is_hover(ft) {
                0.92
            } else if sel_folder.is_some() {
                0.5
            } else {
                0.66
            }
        };
        let mut c0 = 0;
        for (i, f) in m.folders.iter().enumerate() {
            let c1 = c0 + widths[i];
            starts.push(c0);
            let ft = Target::Folder(f.path.clone());
            let mine = sel_folder == Some(i);
            let mut a = if never || !f.counted { 0.15 } else { 0.27 };
            if mine || app.is_hover(&ft) {
                a += 0.2;
            } else if sel_folder.is_some() {
                a *= 0.6;
            }
            // Tiles in three greys and here and there a gap: files, not a
            // grid. Always the same ones, so nothing flickers.
            for shade in 0..3u32 {
                for c in done.min(c1).max(c0)..c1 {
                    for r in 0..FILE_ROWS {
                        let k = grain(c, r);
                        if k % 3 == shade && !k.is_multiple_of(19) {
                            let (x0, y0, x1, y1) = file_cell(c, r);
                            poly(cr, &g.corners(x0, y0, x1, y1, z0));
                        }
                    }
                }
                pen::set_a(cr, t.fg, a * (0.74 + 0.28 * shade as f64));
                let _ = cr.fill();
            }
            // What the scan has been over, brightest right behind it.
            for c in c0..done.min(c1).max(c0) {
                for r in (0..FILE_ROWS).filter(|&r| !grain(c, r).is_multiple_of(19)) {
                    let (x0, y0, x1, y1) = file_cell(c, r);
                    poly(cr, &g.corners(x0, y0, x1, y1, z0));
                }
                let near = 1.0 - ((done - c) as f64 / (fcols as f64 * 0.2)).min(1.0);
                pen::set_a(cr, t.accent, 0.36 + 0.6 * near * near);
                let _ = cr.fill();
            }
            let (x0, x1) = (c0 as f64 * fw, c1 as f64 * fw);
            let q = g.corners(x0, 0.0, x1, D, z0);
            // Where one folder ends and the next begins: a clear channel
            // across the sheet, and each folder its own length of the
            // sheet's front edge, so they are told apart without pointing at
            // them.
            if i > 0 {
                let (a, b) = (g.p(x0, 0.0, z0), g.p(x0, D, z0));
                cr.move_to(a.0, a.1);
                cr.line_to(b.0, b.1);
                pen::set_a(cr, t.bg.mix(t.fg, 0.07), pen::area_alpha());
                cr.set_line_width(4.6 * g.s);
                let _ = cr.stroke();
            }
            let (first, last) = (i == 0, i + 1 == m.folders.len());
            let inset = |edge: bool| if edge { 0.0 } else { 2.2 };
            let lips = g.corners(x0 + inset(first), 0.0, x1 - inset(last), D, z0);
            let low = z0 - THICK;
            let under = g.corners(x0 + inset(first), 0.0, x1 - inset(last), D, low);
            for (a, b) in g.facing([0.0, 0.0, g.w, D]).into_iter().flatten() {
                // The sheet's ends are the first folder's and the last one's.
                if ((a, b) == (3, 0) && !first) || ((a, b) == (1, 2) && !last) {
                    continue;
                }
                poly(cr, &[lips[a], lips[b], under[b], under[a]]);
            }
            // In the folder's own colour, as its row in the list has it.
            pen::set_a(cr, app.folder_colour(i, 2), lip(i, &ft));
            let _ = cr.fill();
            if mine || app.is_focus(&ft) {
                poly(cr, &q);
                pen::set(cr, t.accent);
                cr.set_line_width(1.2);
                let _ = cr.stroke();
            }
            folder_hits.push((ft.clone(), Shape::Quad(q)));
            // Its threats: one cell each, where the eye finds them.
            let own = threats
                .iter()
                .filter(|x| folder_of(&x.path, &m.folders) == Some(i))
                .count();
            for k in 0..own.min(6) {
                let c = c0 + (widths[i] * 9 / 20 + k).min(widths[i] - 1);
                let (ax, ay, bx, by) = file_cell(c, 8);
                let at = g.p((ax + bx) / 2.0, (ay + by) / 2.0, z0);
                if k == 0 {
                    pool(cr, &g, at, 46.0 * g.s, t.bad, 0.5, &t);
                    moving.push(Moving::Beat {
                        at,
                        r: 34.0 * g.s,
                        flat: g.flat(),
                        ink: t.bad,
                        a: 0.9,
                        speed: 0.6,
                        phase: phase(&f.path),
                    });
                }
                poly(cr, &g.corners(ax - 0.6, ay - 0.8, bx + 0.6, by + 0.8, z0));
                pen::set(cr, t.bad);
                let _ = cr.fill();
                if k == 0 {
                    let mine: Vec<_> = (waiting.iter())
                        .filter(|w| {
                            matches!(w, super::attention::Item::Threat { path, .. }
                                if folder_of(path, &m.folders) == Some(i))
                        })
                        .collect();
                    if let Some(first) = mine.first() {
                        let words = match mine.len() {
                            1 => format!("■ {}", first.name()),
                            n => format!("■ {} +{}", first.name(), n - 1),
                        };
                        let l = pen::text(&pc, &words, NOTE, true);
                        pen::cap(&l, 230.0_f64.min(w - 14.0));
                        threat_names.push((at, l, first.target()));
                    }
                }
            }
            c0 = c1;
        }
        if m.folders.is_empty() {
            let l = pen::text(&pc, "No folders to scan yet", NOTE, false);
            let (lw, lh) = pen::size(&l);
            let mid = g.p(g.w / 2.0, D / 2.0, z0);
            let b = (mid.0 - lw / 2.0, mid.1 - lh / 2.0, lw, lh);
            if !moved || clear(b, &taken, (w, h)) {
                out.text(&l, b.0, b.1, t.muted);
                taken.push(b);
            }
        }
        // Their names, in the order of the strips, each behind a mark in the
        // strip's colour. Under the sheet, on the window's own ground.
        out.bare = true;
        let place =
            |(row, x): (usize, f64)| (corner.0 + x, (legend_top + row as f64 * step).round());
        if let Some(last) = places.last() {
            // As wide as its longest line.
            let wide = (places.iter().enumerate())
                .map(|(k, at)| {
                    at.1 + match named.get(k).map(|&i| &names[i]) {
                        Some((n, c)) => mark + 13.0 + pen::size(n).0 + pen::size(c).0,
                        None => pen::size(&pen::text(&pc, ADD_FOLDER, NOTE, false)).0,
                    }
                })
                .fold(0.0, f64::max);
            let tall = (last.0 + 1) as f64 * step;
            let b = (corner.0 - 8.0, legend_top - 3.0, wide + 16.0, tall + 3.0);
            if on_flats(b) {
                ground(over, b, &t);
            }
        }
        for (&i, &at) in named.iter().zip(&places) {
            let f = &m.folders[i];
            let ft = Target::Folder(f.path.clone());
            let (name, count) = &names[i];
            let ((nw, nh), (kw, _)) = (pen::size(name), pen::size(count));
            let (x, y) = place(at);
            over.rectangle(x.round(), (y + (nh - mark) / 2.0).round(), mark, mark);
            pen::set_a(over, app.folder_colour(i, 2), lip(i, &ft));
            let _ = over.fill();
            let nx = x + mark + 6.0;
            let ink = if has_threat(f) { t.bad_text } else { t.strong };
            out.text(name, nx, y, ink);
            out.text(count, nx + nw + 7.0, y, t.muted);
            let b = (x, y, mark + 13.0 + nw + kw, nh);
            folder_hits.push((ft, Shape::Rect(b.0 - 4.0, b.1, b.2 + 8.0, b.3)));
            rows.push(b);
        }
        // The ones left out: how many, and a click away from the list.
        // With every folder named, the way to add one stands there.
        if let Some(&at) = places.get(named.len()) {
            let left_out = m.folders.len() - named.len();
            let (l, cmd) = if left_out > 0 {
                (format!("+{left_out} more"), Cmd::Show(Target::Files))
            } else {
                (ADD_FOLDER.to_string(), Cmd::PickFolder)
            };
            let l = pen::text(&pc, &l, NOTE, false);
            let ((lw, lh), (x, y)) = (pen::size(&l), place(at));
            out.text(&l, x, y, t.muted);
            out.link(Shape::Rect(x - 4.0, y, lw + 8.0, lh), cmd);
            rows.push((x, y, lw, lh));
        }
        // The scan: a line across the sheet where it is, and its light.
        if scanning {
            let x = done as f64 * fw;
            let (a, b) = (g.p(x, 0.0, z0), g.p(x, D, z0));
            let up = 80.0 * g.s * g.pitch.1 / PITCH.cos();
            let glow = cairo::LinearGradient::new(0.0, a.1.max(b.1), 0.0, a.1.min(b.1) - up);
            glow.add_color_stop_rgba(0.0, t.accent.0, t.accent.1, t.accent.2, 0.3);
            glow.add_color_stop_rgba(1.0, t.accent.0, t.accent.1, t.accent.2, 0.0);
            poly(cr, &[a, b, (b.0, b.1 - up), (a.0, a.1 - up)]);
            let _ = cr.set_source(&glow);
            let _ = cr.fill();
            for (wide, ink, a_) in [
                (8.0, t.accent, 0.28),
                (1.6, t.accent.mix(t.strong, 0.6), 1.0),
            ] {
                cr.move_to(a.0, a.1);
                cr.line_to(b.0, b.1);
                pen::set_a(cr, ink, a_);
                cr.set_line_width(wide);
                let _ = cr.stroke();
            }
        }
        // The quarantine: a tray beside the sheet, a cell for each file held.
        cr.save().ok();
        cr.set_dash(&[3.0, 3.0], 0.0);
        poly(cr, &tray);
        pen::set_a(cr, t.muted, 0.8);
        cr.set_line_width(1.0);
        let _ = cr.stroke();
        cr.restore().ok();
        for k in 0..m.quarantine.len().min(9) {
            let (cx, cy) = ((k % 3) as f64, (k / 3) as f64);
            poly(
                cr,
                &g.corners(
                    tx0 + 6.0 + cx * 11.0,
                    8.0 + cy * 16.0,
                    tx0 + 14.0 + cx * 11.0,
                    20.0 + cy * 16.0,
                    z0,
                ),
            );
            pen::set(cr, t.bad);
            let _ = cr.fill();
        }
        let held = pen::text(&pc, "quarantine", NOTE, false);
        let n = pen::text(&pc, &m.quarantine.len().to_string(), NOTE, false);
        let (hw, hh) = pen::size(&held);
        let (cw, _) = pen::size(&n);
        let at = g.p(tx1, 0.0, z0);
        taken.extend(rows.iter().copied());
        let full = hw + 7.0 + cw;
        // Under the tray, clear of the last folders' names; over it when
        // they leave no room there.
        let beside = || {
            let lx = g.p(tx0, 0.0, z0).0.min(w - hw - cw - 13.0).max(4.0);
            // And of the sheet's own corner.
            let corner = g.p(g.w, 0.0, z0);
            let mut rows = rows.clone();
            rows.push((corner.0 - 40.0, corner.1 - 20.0, 40.0, 26.0 + THICK * g.s));
            let ly = (0..30)
                .map(|k| at.1 + 6.0 + k as f64 * 4.0)
                .take_while(|y| y + hh <= h)
                .find(|y| {
                    !rows
                        .iter()
                        .any(|r| overlaps(*r, (lx - 6.0, *y, hw + cw + 18.0, hh)))
                })
                .unwrap_or(g.p(tx1, td, z0).1 - hh - 4.0);
            let b = (lx, ly, full, hh);
            (ly + hh <= h && !taken.iter().any(|r| overlaps(*r, b))).then_some(b)
        };
        // Turned, on whichever side of the tray there is room, best off the
        // sheets.
        let around_it = || {
            let b = tray
                .iter()
                .fold([f64::MAX, f64::MAX, f64::MIN, f64::MIN], |b, p| {
                    [b[0].min(p.0), b[1].min(p.1), b[2].max(p.0), b[3].max(p.1)]
                });
            let (mx, my) = ((b[0] + b[2]) / 2.0, (b[1] + b[3]) / 2.0);
            // Behind another sheet it is out of sight, and so is its name.
            if (flats[..2].iter()).any(|q| Shape::Quad(*q).contains(mx, my)) {
                return None;
            }
            let free: Vec<Label> = [
                (mx - full / 2.0, b[3] + 6.0),
                (b[2] + 9.0, my - hh / 2.0),
                (b[0] - 9.0 - full, my - hh / 2.0),
                (mx - full / 2.0, b[1] - hh - 6.0),
            ]
            .into_iter()
            .map(|(x, y)| (x, y, full, hh))
            .filter(|b| clear(*b, &taken, (w, h)))
            .collect();
            let off = free.iter().find(|b| !on_flats(plated(**b)));
            off.or(free.first()).copied()
        };
        let named_at = if moved { around_it() } else { beside() };
        let some = !m.quarantine.is_empty();
        if some {
            out.link(Shape::Quad(tray), Cmd::Show(Target::Files));
        }
        // No room on either side: the tray stands without its name.
        if let Some(b) = named_at {
            let (lx, ly) = (b.0, b.1);
            if on_flats(plated(b)) {
                out.plate(b);
                taken.push(plated(b));
            } else {
                taken.push(b);
            }
            out.text(&held, lx, ly, if some { t.strong } else { t.muted });
            out.text(&n, lx + hw + 7.0, ly, t.muted);
            if some {
                out.link(Shape::Rect(lx, ly, hw + 20.0, hh), Cmd::Show(Target::Files));
            }
        }
        out.bare = false;
        out.captions = taken.clone();
        // The threats' names, clear of all the words around the files.
        for (at, l, target) in threat_names {
            let (lw, lh) = pen::size(&l);
            let x = |x: f64| within(x, 7.0, w - lw - 7.0);
            let spots = [
                (x(at.0 + 12.0), at.1 - lh - 12.0),
                (x(at.0 - lw - 12.0), at.1 - lh - 12.0),
                (x(at.0 + 12.0), at.1 + 12.0),
                (x(at.0 - lw - 12.0), at.1 + 12.0),
            ];
            let free = spots
                .iter()
                .map(|s| (s.0, s.1, lw, lh))
                .find(|b| clear(*b, &taken, (w, h)))
                .or_else(|| anywhere(at, (lw, lh), &taken, (w, h)));
            let Some(b) = free else { continue };
            let (to, far) = nearest(at, b);
            if far > 24.0 {
                ties.push((at, to, t.bad));
            }
            taken.push(plated(b));
            out.plate(b);
            out.text(&l, b.0, b.1, t.bad_text);
            threat_hits.push((
                target,
                Shape::Rect(b.0 - 4.0, b.1 - 2.0, b.2 + 8.0, b.3 + 4.0),
            ));
        }
        // Without a map its sheet says so: that has its place before the
        // programs' names get theirs.
        let placed = m.places.iter().any(|p| p.at.is_some()) || m.home.is_some();
        if !placed {
            let l = pen::text(&pc, "Where these places are is not known yet", NOTE, false);
            pen::cap(&l, w - 14.0);
            let (lw, lh) = pen::size(&l);
            let mid = g.p(g.w / 2.0, D * 0.25, z2);
            let b = (
                within(mid.0 - lw / 2.0, 7.0, w - lw - 7.0),
                mid.1 - lh / 2.0,
                lw,
                lh,
            );
            if clear(b, &taken, (w, h)) {
                taken.push(plated(b));
                out.text(&l, b.0, b.1, t.muted);
            }
        }

        // ------------------------------------------------- files to programs
        // The file a program runs from, when it is in a scanned folder.
        let seed_of = |x: &Group| -> Option<(usize, usize, usize)> {
            let path = x.members.first()?.path()?;
            let i = folder_of(path, &m.folders)?;
            let k = spot(x.name);
            let c = starts[i] + (k as usize % widths[i].max(1));
            Some((i, c, 3 + (k as usize / 7) % (FILE_ROWS - 6)))
        };
        let pillar_foot = |x: &Group| -> (f64, f64) {
            let (x0, y0, x1, y1) = cell(x.cells[0]);
            g.p((x0 + x1) / 2.0, (y0 + y1) / 2.0, z1)
        };
        for x in &groups {
            // A thread for what talks, works or counts, and for what is
            // pointed at or picked (the program, or the folder its file is
            // in). Every other program keeps its mark on the files and no
            // thread: hundreds of them say nothing.
            let pointed = x
                .members
                .iter()
                .any(|p| app.is_hover(&Target::Process(p.key.clone())))
                || sel_proc.is_some_and(|s| s.name == x.name)
                || seed_of(x).is_some_and(|(i, _, _)| {
                    sel_folder == Some(i)
                        || app.is_hover(&Target::Folder(m.folders[i].path.clone()))
                });
            let threaded = x.bad || x.conns > 0 || x.cpu >= 10.0 || pointed;
            // A program from elsewhere has its thread from the line that
            // counts them, quieter: it passes the captions.
            let (tile, from, quiet) = match (seed_of(x), system_at) {
                (Some((_, c, r)), _) => {
                    let (x0, y0, x1, y1) = file_cell(c, r);
                    let from = g.p((x0 + x1) / 2.0, (y0 + y1) / 2.0, z0);
                    (Some((x0, y0, x1, y1)), from, 1.0)
                }
                (None, Some(at)) if x.bad => (None, at, 1.0),
                (None, Some(at)) if x.conns > 0 || x.cpu >= 1.0 => (None, at, 0.4),
                _ => continue,
            };
            let col = colour(x);
            let fade = if focused && !stands_out(x.name) {
                0.2
            } else {
                1.0
            };
            if let Some((x0, y0, x1, y1)) = tile {
                if threaded {
                    let ink = if x.conns > 0 || x.bad { col } else { t.strong };
                    let r = if x.bad { 44.0 } else { 26.0 };
                    pool(cr, &g, from, r * g.s, ink, 0.4 * fade, &t);
                }
                poly(cr, &g.corners(x0 - 0.6, y0 - 0.8, x1 + 0.6, y1 + 0.8, z0));
                if x.conns > 0 || x.bad {
                    pen::set_a(cr, col, fade);
                } else {
                    pen::set_a(cr, t.strong, if threaded { fade } else { 0.5 * fade });
                }
                let _ = cr.fill();
            }
            if !threaded {
                continue;
            }
            let path = match tile {
                Some((x0, y0, x1, y1)) => {
                    let (fx, fy) = ((x0 + x1) / 2.0, (y0 + y1) / 2.0);
                    let (px0, py0, px1, py1) = cell(x.cells[0]);
                    let (px, py) = ((px0 + px1) / 2.0, (py0 + py1) / 2.0);
                    let bend = (z1 - z0) * 0.62;
                    g.curve([
                        (fx, fy, z0),
                        (fx, fy, z0 + bend),
                        (px, py, z1 - bend),
                        (px, py, z1),
                    ])
                }
                None => rise(from, pillar_foot(x)),
            };
            // In the program's own colour when it talks, in plain light when
            // it only works.
            let ink = if x.conns > 0 || x.bad { col } else { t.muted };
            let wide = if x.bad { 1.6 } else { 0.9 };
            strand(cr, &path, threads, ink, 0.85 * fade * quiet, wide, &t);
            if fade == 1.0 {
                let a = 0.95 * quiet.max(0.55);
                moving.push(light(
                    &path,
                    ink.mix(t.strong, 0.6),
                    a,
                    wide,
                    0.3,
                    phase(x.name),
                ));
            }
        }

        // --------------------------------------------------------- programs
        plate(cr, &g, z1, &t);
        // The cells nothing stands in, as one quiet floor.
        let mut stands = vec![false; cols * ROWS];
        for at in groups.iter().flat_map(|x| &x.cells) {
            stands[at.0 * ROWS + at.1] = true;
        }
        for (i, _) in stands.iter().enumerate().filter(|(_, s)| !**s) {
            let (x0, y0, x1, y1) = cell((i / ROWS, i % ROWS));
            let (x, y) = ((x0 + x1) / 2.0, (y0 + y1) / 2.0);
            poly(cr, &g.corners(x - 1.4, y - 1.4, x + 1.4, y + 1.4, z1));
        }
        pen::set_a(cr, t.fg, if focused { 0.12 } else { 0.2 });
        let _ = cr.fill();
        // The light a program that talks throws on the floor around it.
        for x in groups.iter().filter(|x| x.bad || x.conns > 0) {
            let fade = if !focused || stands_out(x.name) {
                1.0
            } else {
                0.15
            };
            let n = x.cells.len() as f64;
            let mid = x.cells.iter().fold((0.0, 0.0), |a, at| {
                let (x0, y0, x1, y1) = cell(*at);
                (a.0 + (x0 + x1) / 2.0 / n, a.1 + (y0 + y1) / 2.0 / n)
            });
            let r = 46.0 + 9.0 * n.sqrt() + if x.bad { 40.0 } else { 0.0 };
            let a = if x.bad { 0.5 } else { 0.3 };
            pool(
                cr,
                &g,
                g.p(mid.0, mid.1, z1),
                r * g.s,
                colour(x),
                a * fade,
                &t,
            );
            if x.bad && fade == 1.0 {
                moving.push(Moving::Beat {
                    at: pillar_foot(x),
                    r: 40.0 * g.s,
                    flat: g.flat(),
                    ink: t.bad,
                    a: 0.9,
                    speed: 0.6,
                    phase: phase(x.name),
                });
            }
        }
        // Every process: a block as tall as it is busy. The ones that do
        // nothing are all alike and hide nothing, so they are drawn together,
        // a colour at a time. The others from the back row to the front, so
        // the near ones stand before.
        let mut standing: Vec<((usize, usize), usize, usize)> = Vec::new();
        for (gi, x) in groups.iter().enumerate() {
            for (mi, at) in x.cells.iter().enumerate() {
                standing.push((*at, gi, mi));
            }
        }
        // The furthest row first, and in it the furthest block, from wherever
        // the sheet is looked at.
        let eye = g.eye();
        let far = |at: (usize, usize)| {
            let (x0, y0, x1, y1) = cell(at);
            let (x, y) = ((x0 + x1) / 2.0 - eye.0, (y0 + y1) / 2.0 - eye.1);
            (y.abs(), x.abs())
        };
        standing.sort_by(|a, b| {
            let (a, b) = (far(a.0), far(b.0));
            b.0.total_cmp(&a.0).then(b.1.total_cmp(&a.1))
        });
        let mut heads: Vec<Option<(f64, f64, f64)>> = vec![None; groups.len()];
        let mut idle: Vec<(Rgb, Vec<[f64; 4]>)> = Vec::new();
        // A block's sides in view, then its top.
        let sides = |c: [f64; 4], hz: f64| -> [Option<Quad>; 3] {
            let [x0, y0, x1, y1] = c;
            let foot = g.corners(x0, y0, x1, y1, z1);
            let top = g.corners(x0, y0, x1, y1, z1 + hz);
            let [side, front] =
                (g.facing(c)).map(|s| s.map(|(a, b)| [foot[a], foot[b], top[b], top[a]]));
            [side, front, Some(top)]
        };
        let block = |ink: Rgb, of: &[[Option<Quad>; 3]]| {
            let faces = [
                ink.mix(t.bg, 0.6),
                ink.mix(t.bg, 0.3),
                ink.mix(t.strong, 0.22),
            ];
            for (i, face) in faces.into_iter().enumerate() {
                for q in of.iter().filter_map(|b| b[i].as_ref()) {
                    poly(cr, q);
                }
                pen::set(cr, face);
                let _ = cr.fill();
            }
        };
        let mut busy: Vec<([f64; 4], f64, Rgb)> = Vec::new();
        // Drawn over the blocks: what is held still, picked or in focus.
        let mut frozen: Vec<[(f64, f64); 4]> = Vec::new();
        let mut marked: Vec<[(f64, f64); 4]> = Vec::new();
        let mut prog_hits: Vec<(Target, Shape)> = Vec::new();
        for &(at, gi, mi) in &standing {
            let x = &groups[gi];
            let p = x.members[mi];
            let pt = Target::Process(p.key.clone());
            let col = colour(x);
            let mine = sel_proc.is_some_and(|s| s.key == p.key);
            let lit = !focused || stands_out(x.name);
            let hover = app.is_hover(&pt);
            let (x0, y0, x1, y1) = cell(at);
            let mut hz = tall(p.cpu, g.gap * 0.5);
            if hz == 0.0 && (p.counts() || mine) {
                hz = 5.0;
            }
            let quiet = x.conns == 0 && !x.bad;
            let base = if quiet { t.fg } else { col };
            let foot = g.corners(x0, y0, x1, y1, z1);
            // The quiet ones step back: solid, but nearer the ground's colour.
            let face = if quiet {
                t.bg.mix(t.fg, if hz == 0.0 { 0.3 } else { 0.5 })
            } else if hz == 0.0 {
                base.mix(t.bg, 0.3)
            } else {
                base
            };
            let face = if hover {
                face.mix(t.strong, 0.35)
            } else if lit {
                face
            } else {
                face.mix(t.bg, 0.7)
            };
            let c = [x0, y0, x1, y1];
            if hz == 0.0 {
                hz = NUB;
                match idle.iter_mut().find(|i| i.0 == face) {
                    Some(i) => i.1.push(c),
                    None => idle.push((face, vec![c])),
                }
            } else {
                busy.push((c, hz, face));
                let [side, front, _] = sides(c, hz);
                for q in [side, front].into_iter().flatten() {
                    prog_hits.push((pt.clone(), Shape::Quad(q)));
                }
            }
            let top = g.corners(x0, y0, x1, y1, z1 + hz);
            prog_hits.push((pt.clone(), Shape::Quad(top)));
            if p.paused {
                // Held still: its outline, like ice around it.
                frozen.extend(sides(c, hz).into_iter().flatten());
            }
            if mine || app.is_focus(&pt) {
                marked.push(g.corners(x0 - 2.5, y0 - 3.0, x1 + 2.5, y1 + 3.0, z1));
            }
            prog_hits.push((pt, Shape::Quad(foot)));
            // The group's name goes over its leader.
            if mi == 0 {
                heads[gi] = Some(((x0 + x1) / 2.0, (y0 + y1) / 2.0, z1 + hz));
            }
        }
        for q in &marked {
            poly(cr, q);
        }
        pen::set(cr, t.accent);
        cr.set_line_width(1.4);
        let _ = cr.stroke();
        for (ink, of) in &idle {
            let of: Vec<_> = of.iter().map(|c| sides(*c, NUB)).collect();
            block(*ink, &of);
        }
        for (c, hz, ink) in &busy {
            block(*ink, &[sides(*c, *hz)]);
        }
        for q in &frozen {
            poly(cr, q);
        }
        pen::set_a(cr, t.strong, 0.8);
        cr.set_line_width(1.0);
        let _ = cr.stroke();
        // The near pillars are in the way of the far ones: they answer first.
        prog_hits.reverse();

        // Names over the programs worth one: what counts, what is picked,
        // what talks, what is busy. A name that would cover another is left,
        // unless it has to be there: that one is shortened, then moved.
        // What is open to the network stands at the program that opened it:
        // attention is on the stage, where the thing is.
        let open_of = |name: &str| {
            let name = name.to_string();
            (m.open_ports.iter()).filter(move |p| !p.expected && p.program == name)
        };
        let mut tag_hits: Vec<(Target, Shape)> = Vec::new();
        let mut order: Vec<usize> = (0..groups.len())
            .filter(|&i| {
                let x = &groups[i];
                x.bad
                    || x.conns > 0
                    || x.cpu >= 10.0
                    || sel_proc.is_some_and(|s| s.name == x.name)
                    || open_of(x.name).next().is_some()
            })
            .collect();
        order.sort_by_key(|&i| {
            let x = &groups[i];
            (
                !sel_proc.is_some_and(|s| s.name == x.name),
                !x.bad,
                open_of(x.name).next().is_none(),
                std::cmp::Reverse(x.conns),
            )
        });
        for i in order {
            let x = &groups[i];
            let Some(head) = heads[i].map(|at| g.p(at.0, at.1, at.2)) else {
                continue;
            };
            let open: Vec<_> = open_of(x.name).collect();
            let forced = x.bad || !open.is_empty() || sel_proc.is_some_and(|s| s.name == x.name);
            // Near by, a program can be out of view: only what has to be
            // there is named then.
            let seen = Shape::Rect(0.0, 0.0, w, h).contains(head.0, head.1);
            if !seen && !forced {
                continue;
            }
            let name = pen::text(&pc, x.name, NOTE, true);
            let use_ = pen::text(&pc, &format!("{}%", x.cpu.round() as u32), NOTE, false);
            let (nw, nh) = pen::size(&name);
            let (uw, _) = pen::size(&use_);
            let tag = open.first().map(|p| {
                let words = match open.len() {
                    1 => format!("▲ {}", p.port),
                    n => format!("▲ {} +{}", p.port, n - 1),
                };
                pen::text(&pc, &words, NOTE, true)
            });
            let tw = tag.as_ref().map_or(0.0, |l| pen::size(l).0);
            // Over its leader, or a little to either side when that is taken.
            let beside = |full: f64| {
                let y = head.1 - nh - 5.0;
                let spots = [
                    (head.0 - full / 2.0, y),
                    (head.0 - 4.0, y),
                    (head.0 - full + 4.0, y),
                    (head.0 - full / 2.0, y - nh - 1.0),
                    (head.0 + 12.0, head.1 + 2.0),
                    (head.0 + 12.0, head.1 + nh + 4.0),
                    (head.0 - full - 12.0, head.1 + 2.0),
                ];
                spots
                    .iter()
                    .map(|at| (within(at.0, 7.0, w - full - 7.0), at.1, full, nh))
                    .find(|b| clear(*b, &taken, (w, h)))
            };
            // What the label says: its name and how busy it is, and what it
            // has open. Where that finds no room, how busy goes first, then
            // the name; what needs attention stays.
            let parts = |name: bool, busy: bool| Parts {
                name: name.then_some(nw),
                busy: busy.then_some(uw),
                tag: tag.is_some().then_some(tw),
            };
            let (full, short) = (parts(true, true), parts(true, false));
            let least = parts(tag.is_none(), false);
            let mut found = beside(full.wide()).map(|b| (b, full));
            if forced {
                let far = |p: Parts| anywhere(head, (p.wide(), nh), &taken, (w, h));
                found = found
                    .or_else(|| beside(short.wide()).map(|b| (b, short)))
                    .or_else(|| far(short).map(|b| (b, short)))
                    .or_else(|| far(least).map(|b| (b, least)));
            }
            let Some((b, says)) = found else {
                continue;
            };
            let (to, away) = nearest(head, b);
            if away > 24.0 {
                let ink = if x.bad { t.bad } else { colour(x) };
                ties.push((head, to, ink));
            }
            taken.push(plated(b));
            // A name stands on a plate of its own: blocks, threads and other
            // names behind it never run through the letters.
            out.plate(b);
            let fade = if !focused || stands_out(x.name) {
                1.0
            } else {
                0.5
            };
            if says.name.is_some() {
                let ink = if x.bad { t.bad_text } else { t.strong };
                out.text_a(&name, b.0, b.1, ink, fade);
            }
            if says.busy.is_some() {
                out.text_a(&use_, b.0 + nw + 6.0, b.1, t.muted, fade);
            }
            if let (Some(tag), Some(p)) = (&tag, open.first()) {
                let tx = b.0 + b.2 - tw;
                out.text_a(tag, tx, b.1, t.warn, 1.0);
                let port = super::attention::canonical(&m, Target::Port(p.key.clone()));
                tag_hits.push((port, Shape::Rect(tx - 4.0, b.1, tw + 8.0, b.3)));
            }
            prog_hits.insert(
                0,
                (
                    Target::Process(x.members[0].key.clone()),
                    Shape::Rect(b.0, b.1, b.2, b.3),
                ),
            );
        }

        // ---------------------------------------------------------- network
        plate(cr, &g, z2, &t);
        let ratio = g.w / D * 1.6;
        let fr = frame(m.home, &m.places, ratio);
        let map = |at: GeoPoint| -> (f64, f64) {
            (
                (at.lon as f64 - fr[0]) / (fr[2] - fr[0]) * g.w,
                (at.lat as f64 - fr[1]) / (fr[3] - fr[1]) * D,
            )
        };
        if placed {
            // The lines of the world, then its land.
            pen::set_a(cr, t.muted, 0.1);
            cr.set_line_width(1.0);
            let step = if fr[2] - fr[0] > 200.0 { 30.0 } else { 20.0 };
            let mut lon = (fr[0] / step).ceil() * step;
            while lon < fr[2] {
                let x = (lon - fr[0]) / (fr[2] - fr[0]) * g.w;
                let (a, b) = (g.p(x, 0.0, z2), g.p(x, D, z2));
                cr.move_to(a.0, a.1);
                cr.line_to(b.0, b.1);
                lon += step;
            }
            let step = if fr[3] - fr[1] > 70.0 { 20.0 } else { 15.0 };
            let mut lat = (fr[1] / step).ceil() * step;
            while lat < fr[3] {
                let y = (lat - fr[1]) / (fr[3] - fr[1]) * D;
                let (a, b) = (g.p(0.0, y, z2), g.p(g.w, y, z2));
                cr.move_to(a.0, a.1);
                cr.line_to(b.0, b.1);
                lat += step;
            }
            let _ = cr.stroke();
            let dots = self.land(fr, (g.w / 7.6).round() as usize);
            let r = 1.45;
            for (fx, fy) in dots {
                let (x, y) = (fx as f64 * g.w, fy as f64 * D);
                poly(cr, &g.corners(x - r, y - r * 1.5, x + r, y + r * 1.5, z2));
            }
            pen::set_a(cr, t.fg, 0.46);
            let _ = cr.fill();
        }
        // This computer's own place.
        let home_at = m.home.map(map).unwrap_or((g.w / 2.0, D / 2.0));
        let home = g.p(home_at.0, home_at.1, z2);

        // ---------------------------------------------- programs to network
        let named: HashMap<&str, usize> = groups
            .iter()
            .enumerate()
            .map(|(i, x)| (x.name, i))
            .collect();
        // An arc from every program to each place it talks to, the busiest
        // place drawn last.
        let mut place_hits: Vec<(Target, Shape)> = Vec::new();
        let mut order: Vec<&Place> = m.places.iter().filter(|p| p.at.is_some()).collect();
        order.sort_by_key(|p| p.connections);
        let mut dots: Vec<(&Place, (f64, f64), Rgb, bool)> = Vec::new();
        for p in order {
            let Some(at) = p.at else { continue };
            let pt = Target::Place(p.label.clone());
            let q = map(at);
            let main = app.program_colour(&m, p.programs.first().map_or("", String::as_str));
            let away =
                app.dimmed(&p.programs) || sel_proc.is_some_and(|s| !p.programs.contains(&s.name));
            let main = if away { main.mix(t.bg, 0.75) } else { main };
            let mut col = app.blend(|sel| match sel {
                Some(Target::Place(l)) if *l == p.label => main.mix(t.strong, 0.35),
                Some(Target::Place(_)) => main.mix(t.bg, 0.6),
                _ => main,
            });
            let hover = app.is_hover(&pt);
            if hover && !app.is_sel(&pt) {
                col = col.mix(t.strong, 0.3);
            }
            let grow = app.arc_progress(&p.label) * threads;
            let faint = sel_place.is_some_and(|x| x.label != p.label);
            for (name, n) in p.programs.iter().zip(&p.program_connections) {
                // From the top of the program's block; from this computer
                // itself when the program is not (or no longer) on the sheet.
                let from = named
                    .get(name.as_str())
                    .and_then(|&i| heads[i])
                    .unwrap_or((home_at.0, home_at.1, z2));
                let lit = !faint
                    && sel_proc.is_none_or(|s| s.name == *name)
                    && hl.as_deref().is_none_or(|x| x == name);
                let ink = app.program_colour(&m, name);
                let (up, over) = (z2 + g.gap * 0.62, z2 + g.gap * 0.68);
                let toward = |a: f64, b: f64, k: f64| a + (b - a) * k;
                let path = g.curve([
                    from,
                    (toward(from.0, q.0, 0.08), toward(from.1, q.1, 0.08), up),
                    (toward(q.0, from.0, 0.14), toward(q.1, from.1, 0.14), over),
                    (q.0, q.1, z2),
                ]);
                let wide = 0.85 + (*n as f64).sqrt() * 0.14;
                let a = if lit { 0.95 } else { 0.13 };
                strand(cr, &path, grow, ink, a, wide, &t);
                if lit && grow >= 1.0 {
                    let start = phase(name) + phase(&p.label);
                    moving.push(light(&path, ink.mix(t.strong, 0.6), 1.0, wide, 0.26, start));
                }
            }
            dots.push((p, g.p(q.0, q.1, z2), col, grow >= 1.0));
        }
        for (from, to, ink) in ties {
            cr.move_to(from.0, from.1);
            cr.line_to(to.0, to.1);
            pen::set_a(cr, ink.mix(t.strong, 0.3), 0.9);
            cr.set_line_width(1.0);
            let _ = cr.stroke();
        }
        // Their points and names over all the arcs.
        let mut named = taken;
        named.extend(
            dots.iter()
                .map(|(_, at, _, _)| (at.0 - 8.0, at.1 - 5.0, 16.0, 10.0)),
        );
        named.push((
            home.0 - 24.0 * g.s,
            home.1 - 10.0 * g.s,
            48.0 * g.s,
            20.0 * g.s,
        ));
        for (p, at, col, arrived) in dots.iter().rev() {
            let pt = Target::Place(p.label.clone());
            let on = app.is_sel(&pt);
            if *arrived {
                ring(cr, &g, *at, if on { 10.0 } else { 7.5 });
                pen::set_a(cr, t.bg, 0.8);
                let _ = cr.fill_preserve();
                pen::set(cr, col.mix(t.strong, 0.35));
                cr.set_line_width(if on { 2.0 } else { 1.3 });
                let _ = cr.stroke();
                cr.arc(at.0, at.1, 2.2, 0.0, std::f64::consts::TAU);
                pen::set(cr, col.mix(t.strong, 0.55));
                let _ = cr.fill();
                if !app.dimmed(&p.programs) && (sel_place.is_none() || on) {
                    moving.push(Moving::Beat {
                        at: *at,
                        r: 24.0,
                        flat: g.flat(),
                        ink: col.mix(t.strong, 0.35),
                        a: 0.6,
                        speed: 0.45,
                        phase: phase(&p.label),
                    });
                }
            }
            if app.is_focus(&pt) {
                cr.arc(at.0, at.1, 8.0, 0.0, std::f64::consts::TAU);
                pen::set(cr, t.accent);
                cr.set_line_width(1.0);
                let _ = cr.stroke();
            }
            place_hits.push((pt.clone(), Shape::Circle(at.0, at.1, 9.0)));
            let name = pen::text(&pc, city(&p.label), NOTE, on);
            let count = pen::text(&pc, &p.connections.to_string(), NOTE, false);
            let (nw, nh) = pen::size(&name);
            let (kw, _) = pen::size(&count);
            let full = nw + 6.0 + kw;
            // Beside its point, on the side with room.
            let spots = [
                (9.0, -nh / 2.0),
                (-9.0 - full, -nh / 2.0),
                (8.0, -nh - 2.0),
                (8.0, 3.0),
                (-8.0 - full, -nh - 2.0),
                (-8.0 - full, 3.0),
                (-full / 2.0, -nh - 8.0),
                (-full / 2.0, 9.0),
                // Where points crowd, a step further out, on a leader.
                (14.0, -nh - 16.0),
                (-14.0 - full, -nh - 16.0),
                (14.0, 16.0),
                (-14.0 - full, 16.0),
                (-full / 2.0, -nh - 28.0),
                (-full / 2.0, 28.0),
                (26.0, -nh - 32.0),
                (-26.0 - full, -nh - 32.0),
                (26.0, 32.0),
                (-26.0 - full, 32.0),
            ];
            let free = spots
                .iter()
                .map(|d| (at.0 + d.0, at.1 + d.1, full, nh))
                .find(|b| clear(*b, &named, (w, h)));
            let Some(b) = free else { continue };
            named.push(plated(b));
            // A name that had to step away from its point is tied to it.
            let (near, far) = nearest(*at, b);
            if far > 12.0 {
                cr.move_to(at.0, at.1);
                cr.line_to(near.0, near.1);
                pen::set_a(cr, *col, 0.7);
                cr.set_line_width(1.0);
                let _ = cr.stroke();
            }
            // On a plate, clear of the dotted land and the arcs.
            out.plate(b);
            let a = if sel_place.is_some() && !on {
                0.55
            } else {
                1.0
            };
            out.text_a(&name, b.0, b.1, t.strong, a);
            out.text_a(&count, b.0 + nw + 6.0, b.1, t.muted, a);
            place_hits.push((pt, Shape::Rect(b.0, b.1, b.2, b.3)));
        }
        // This computer's own mark.
        for (r, a) in [(26.0, 0.35), (16.0, 0.8)] {
            ring(cr, &g, home, r * g.s);
            pen::set_a(cr, t.accent, a);
            cr.set_line_width(1.3);
            let _ = cr.stroke();
        }
        cr.arc(home.0, home.1, 2.6, 0.0, std::f64::consts::TAU);
        pen::set(cr, t.strong);
        let _ = cr.fill();

        if let Some(around) = &around {
            let _ = cr.set_source_surface(around, 0.0, 0.0);
            let _ = cr.paint();
        }

        // The busiest carry a light when there are very many: what was drawn
        // last is what matters most.
        let mut lights = moving
            .iter()
            .filter(|x| matches!(x, Moving::Light { .. }))
            .count();
        moving.retain(|x| {
            let over = matches!(x, Moving::Light { .. }) && lights > LIGHTS;
            lights -= over as usize;
            !over
        });
        self.moving.replace(moving);
        leave_out_below(out, h);

        // What a click lands on, the nearest sheet first.
        // A tag answers before the name it stands beside.
        for (target, shape) in tag_hits
            .into_iter()
            .chain(threat_hits)
            .chain(place_hits)
            .chain(prog_hits)
            .chain(folder_hits)
        {
            out.hit(target, shape);
        }
    }

    fn drag(&self, dx: f64, dy: f64) -> bool {
        if self.room.get().is_none() {
            return false;
        }
        self.back.set(None);
        self.view.set(self.view.get().turned(dx, dy));
        true
    }

    fn zoom(&self, by: f64, at: Option<(f64, f64)>) -> bool {
        let Some(room) = self.room.get() else {
            return false;
        };
        let mid = room.middle();
        let at = at.map_or((0.0, 0.0), |p| (p.0 - mid.0, p.1 - mid.1));
        self.back.set(None);
        self.view.set(self.view.get().zoomed(by, at, &room));
        true
    }

    fn level(&self) -> bool {
        let from = self.view.get();
        if self.room.get().is_none() || from == HOME || self.back.get().is_some() {
            return false;
        }
        self.back.set(Some((super::now_us(), from)));
        true
    }

    fn motion(&self, snapshot: &gtk::Snapshot, now: i64) -> bool {
        let now = now as f64 / 1e6;
        let put = |ink: Rgb, round: bool, at: (f64, f64), w: f64, h: f64, a: f64| {
            let Some(picture) = self.sprite(ink, round) else {
                return;
            };
            snapshot.push_opacity(a);
            snapshot.append_texture(
                &picture,
                &graphene::Rect::new(
                    (at.0 - w / 2.0) as f32,
                    (at.1 - h / 2.0) as f32,
                    w as f32,
                    h as f32,
                ),
            );
            snapshot.pop();
        };
        let moving = self.moving.borrow();
        for x in moving.iter() {
            match x {
                Moving::Light {
                    path,
                    long,
                    ink,
                    a,
                    size,
                    speed,
                    phase,
                } => {
                    // Along the curve, and a short pause before the next.
                    let head = (now * speed + phase).rem_euclid(1.35);
                    let tail = (long * 0.12).clamp(18.0, 52.0);
                    let step = size * 0.9;
                    let n = (tail / step).ceil();
                    for i in 0..n as usize {
                        let u = head - i as f64 * step / long.max(1.0);
                        if !(0.0..=1.0).contains(&u) {
                            continue;
                        }
                        let left = 1.0 - i as f64 / n;
                        let d = size * (0.5 + 0.5 * left);
                        // Stretched along the curve, so they run together.
                        let (p, q) = (along(path, u - 0.01), along(path, u + 0.01));
                        let turn = (q.1 - p.1).atan2(q.0 - p.0).to_degrees();
                        let at = along(path, u);
                        snapshot.save();
                        snapshot.translate(&graphene::Point::new(at.0 as f32, at.1 as f32));
                        snapshot.rotate(turn as f32);
                        let long = if i == 0 { d } else { size * 2.6 };
                        put(*ink, false, (0.0, 0.0), long, d, a * left * left);
                        snapshot.restore();
                    }
                }
                Moving::Beat {
                    at,
                    r,
                    flat,
                    ink,
                    a,
                    speed,
                    phase,
                } => {
                    let beat = (now * speed + phase).rem_euclid(1.0);
                    let d = 2.0 * r * (0.3 + 0.7 * beat);
                    put(*ink, true, *at, d, d * flat, a * (1.0 - beat));
                }
            }
        }
        !moving.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(path: &str) -> Folder {
        Folder {
            label: path.into(),
            path: path.into(),
            files: 1,
            counted: true,
            default: false,
            outside: false,
            threats: Vec::new(),
            children: Vec::new(),
        }
    }

    #[test]
    fn the_map_frames_the_places_in_use() {
        let at = |lat: f32, lon: f32| Some(GeoPoint { lat, lon });
        let place = |lat: f32, lon: f32| Place {
            label: String::new(),
            at: at(lat, lon),
            addresses: Vec::new(),
            programs: Vec::new(),
            program_connections: Vec::new(),
            connections: 1,
            peers: Vec::new(),
        };
        // Europe and North America: the Atlantic, not the whole world.
        let west = frame(
            at(52.4, 4.9),
            &[place(37.8, -122.4), place(51.5, -0.1)],
            3.2,
        );
        assert!(west[0] <= -122.4 && west[2] >= 4.9 && west[2] - west[0] < 200.0);
        assert!(((west[2] - west[0]) / (west[3] - west[1]) - 3.2).abs() < 0.01);
        // A place in China widens it to hold both.
        let wide = frame(
            at(52.4, 4.9),
            &[place(37.8, -122.4), place(31.2, 121.5)],
            3.2,
        );
        assert!(wide[0] <= -122.4 && wide[2] >= 121.5);
        assert!(wide[1] >= -62.0 && wide[3] <= 84.0);
        // Nothing located: the world.
        let none = frame(None, &[], 3.2);
        assert_eq!((none[0], none[2]), (-180.0, 180.0));
    }

    #[test]
    fn a_scan_does_not_move_the_sheets() {
        let lines = |folder: &str| vec!["scanning · 87%".to_string(), folder.to_string()];
        // Whatever folder the scan is in, the same lines decide the room.
        assert_eq!(
            steady_lines(&lines("~/Downloads"), true),
            steady_lines(&lines("~/.local/share/applications"), true),
        );
        assert_eq!(steady_lines(&lines("~/Downloads"), true), [SCAN_ROOM]);
        // Without a scan the lines stand still, and count; the scan's room
        // is kept, so starting one moves nothing.
        let still = vec!["11,641 files".to_string(), "clean".to_string()];
        assert_eq!(
            steady_lines(&still, false),
            [SCAN_ROOM, "11,641 files", "clean"]
        );
    }

    #[test]
    fn the_stage_stays_in_its_room() {
        for (w, h) in [
            (1309.0, 564.0),
            (709.0, 364.0),
            (1509.0, 664.0),
            (560.0, 420.0),
        ] {
            let (left, under) = (140.0, 40.0);
            let room = Room { w, h, left, under };
            let g = Geo::fit(&room);
            for z in [-THICK, 0.0, g.gap, 2.0 * g.gap] {
                for (x, y) in [(0.0, 0.0), (g.w, 0.0), (0.0, D), (g.w, D)] {
                    let p = g.p(x, y, z);
                    assert!(p.0 >= left - 0.5 && p.0 <= w, "{w}x{h}: {p:?}");
                    assert!(p.1 >= 0.0 && p.1 <= h - under + 0.5, "{w}x{h}: {p:?}");
                }
            }
            // Higher is higher, and further back is higher too.
            assert!(g.p(0.0, 0.0, g.gap).1 < g.p(0.0, 0.0, 0.0).1);
            assert!(g.p(0.0, D, 0.0).1 < g.p(0.0, 0.0, 0.0).1);
        }
    }

    /// Every way the sheets can be turned, in steps.
    fn turned() -> Vec<View> {
        let mut v = Vec::new();
        for i in 0..24 {
            for pitch in [PITCHES.0, 0.5, 0.9, PITCHES.1] {
                v.push(View {
                    yaw: YAW + f64::from(i) * std::f64::consts::TAU / 24.0,
                    pitch,
                    ..HOME
                });
            }
        }
        v
    }

    #[test]
    fn turned_sheets_stay_in_their_room() {
        for (w, h) in [(1309.0, 564.0), (709.0, 364.0), (1509.0, 664.0)] {
            let (left, under) = (140.0, 40.0);
            let room = Room { w, h, left, under };
            let base = Geo::fit(&room);
            for v in turned() {
                let g = base.seen(&v, &room);
                assert!(g.s <= base.s + 1e-9);
                for z in [-THICK, g.gap, 2.0 * g.gap] {
                    for p in g.sheet(z) {
                        assert!(p.0 >= left - 0.5 && p.0 <= w, "{v:?} {w}x{h}: {p:?}");
                        assert!(p.1 >= 0.0 && p.1 <= h - under + 0.5, "{v:?} {w}x{h}: {p:?}");
                    }
                }
                // From above, always: higher is higher.
                assert!(g.p(0.0, 0.0, g.gap).1 < g.p(0.0, 0.0, 0.0).1);
            }
        }
    }

    #[test]
    fn a_small_drag_is_a_small_turn() {
        // Nothing jumps between home and the first step away from it.
        let room = Room {
            w: 1309.0,
            h: 564.0,
            left: 140.0,
            under: 40.0,
        };
        let base = Geo::fit(&room);
        let mut before = base;
        let mut v = HOME;
        for _ in 0..4400 {
            v = v.turned(0.25, 0.0);
            let g = base.seen(&v, &room);
            for z in [0.0, g.gap, 2.0 * g.gap] {
                for (a, b) in before.sheet(z).iter().zip(g.sheet(z)) {
                    assert!((a.0 - b.0).hypot(a.1 - b.1) < 3.0, "{v:?}: {a:?} {b:?}");
                }
                let (a, b) = (
                    foot(&before.sheet(z), 90.0 * before.s),
                    foot(&g.sheet(z), 90.0 * g.s),
                );
                assert!((a - b).abs() < 5.0, "{v:?}: a name jumps from {a} to {b}");
            }
            before = g;
        }
        // All the way round is the same view again.
        let round = HOME.turned(std::f64::consts::TAU / TURN, 0.0);
        assert!((round.yaw - YAW).abs() < 1e-9 && round.pitch == PITCH);
        // It never goes under the sheets or flat over them.
        assert_eq!(HOME.turned(0.0, 9e3).pitch, PITCHES.1);
        assert_eq!(HOME.turned(0.0, -9e3).pitch, PITCHES.0);
    }

    #[test]
    fn zooming_keeps_what_is_under_the_pointer() {
        let room = Room {
            w: 1309.0,
            h: 564.0,
            left: 140.0,
            under: 40.0,
        };
        let base = Geo::fit(&room);
        let mid = room.middle();
        let at = base.p(base.w * 0.7, D * 0.4, base.gap);
        let v = HOME.zoomed(1.8, (at.0 - mid.0, at.1 - mid.1), &room);
        let g = base.seen(&v, &room);
        let now = g.p(g.w * 0.7, D * 0.4, g.gap);
        assert!((now.0 - at.0).hypot(now.1 - at.1) < 1e-6, "{at:?} {now:?}");
        // Out again, wherever the pointer is: back in the middle.
        let out = v.zoomed(1.0 / 1.8, (300.0, -90.0), &room);
        assert_eq!(out, HOME);
        assert_eq!(HOME.zoomed(99.0, (0.0, 0.0), &room).zoom, ZOOMS.1);
        assert_eq!(HOME.zoomed(0.01, (0.0, 0.0), &room).zoom, ZOOMS.0);
        assert_eq!(v.homeward(1.0), HOME);
    }

    #[test]
    fn a_block_shows_the_sides_that_face_the_eye() {
        let room = Room {
            w: 1309.0,
            h: 564.0,
            left: 140.0,
            under: 40.0,
        };
        let base = Geo::fit(&room);
        for v in turned() {
            let g = base.seen(&v, &room);
            let c = [100.0, 40.0, 140.0, 80.0];
            let (low, high) = (
                g.corners(c[0], c[1], c[2], c[3], 0.0),
                g.corners(c[0], c[1], c[2], c[3], 30.0),
            );
            let shown: Vec<_> = g.facing(c).into_iter().flatten().collect();
            for (a, b) in [(0, 1), (1, 2), (2, 3), (3, 0)] {
                // Seen from outside its corners go round the one way.
                let q = [low[a], low[b], high[b], high[a]];
                let turn: f64 = (0..4)
                    .map(|i| q[i].0 * q[(i + 1) % 4].1 - q[(i + 1) % 4].0 * q[i].1)
                    .sum();
                assert_eq!(shown.contains(&(a, b)), turn < 0.0, "{v:?} side {a}{b}");
            }
        }
    }

    #[test]
    fn a_box_meets_what_it_touches() {
        let q = [(0.0, 10.0), (10.0, 0.0), (20.0, 10.0), (10.0, 20.0)];
        assert!(meets(&q, (8.0, 8.0, 4.0, 4.0)));
        assert!(meets(&q, (-5.0, 9.0, 8.0, 2.0)));
        // In the corner of the box around it, but beside the thing itself.
        assert!(!meets(&q, (0.0, 0.0, 4.0, 4.0)));
        assert!(!meets(&q, (30.0, 0.0, 4.0, 4.0)));
        assert_eq!(left_edge(&q, 0.0, 5.0), Some(5.0));
        assert_eq!(left_edge(&q, 0.0, 20.0), Some(0.0));
        assert_eq!(left_edge(&q, 30.0, 40.0), None);
        assert_eq!(foot(&q, 5.0), 15.0);
        assert_eq!(foot(&q, 90.0), 20.0);
    }

    #[test]
    fn a_light_stays_on_its_thread() {
        let c = rise((10.0, 200.0), (90.0, 20.0));
        assert_eq!(along(&c, 0.0), (10.0, 200.0));
        let end = along(&c, 1.0);
        assert!((end.0 - 90.0).abs() < 1e-6 && (end.1 - 20.0).abs() < 1e-6);
        // Past either end it waits there.
        assert_eq!(along(&c, 1.4), end);
        assert_eq!(along(&c, -0.2), (10.0, 200.0));
    }

    #[test]
    fn land_and_sea() {
        assert!(land_at(4.9, 52.4)); // the Netherlands
        assert!(land_at(-100.0, 40.0)); // Kansas
        assert!(!land_at(-40.0, 40.0)); // the Atlantic
        assert!(land_at(116.0, 40.0)); // Beijing
    }

    #[test]
    fn every_folder_keeps_a_strip() {
        let f = |files: u64| Folder {
            files,
            ..folder("")
        };
        let w = strips(&[f(20_568), f(1_425), f(61), f(27), f(4)], 82);
        assert_eq!(w.iter().sum::<usize>(), 82);
        assert!(w.iter().all(|&n| n >= 1));
        assert!(w[0] > w[1] && w[1] > w[2]);
        assert!(strips(&[], 82).is_empty());
    }

    #[test]
    fn folder_names_never_stand_on_each_other() {
        let wide = [150.0, 170.0, 160.0, 90.0, 290.0, 140.0, 210.0];
        let keep = [
            (false, 1_425),
            (false, 20_568),
            (true, 4),
            (false, 27),
            (false, 61),
            (false, 106_755),
            (false, 9),
        ];
        for room in [120.0, 300.0, 480.0, 700.0, 1100.0, 2000.0] {
            let (shown, at) = legend(&wide, &keep, (70.0, 0.0), room, 20.0);
            assert!(shown.is_sorted());
            let left_out = shown.len() < wide.len();
            assert_eq!(at.len(), shown.len() + usize::from(left_out));
            // The one with a threat is always named.
            assert!(shown.contains(&2), "{room}: {shown:?}");
            assert!(at.iter().all(|p| p.0 < LEGEND_ROWS), "{room}: {at:?}");
            for k in 1..at.len() {
                let (a, b) = (at[k - 1], at[k]);
                assert!(b.0 > a.0 || b.1 >= a.1 + wide[shown[k - 1]] + 20.0);
            }
        }
        // All of them on one line when there is room, the smallest left out
        // first when there is not.
        assert_eq!(legend(&wide, &keep, (70.0, 0.0), 2000.0, 20.0).0.len(), 7);
        let (shown, _) = legend(&wide, &keep, (70.0, 0.0), 640.0, 20.0);
        assert!(!shown.contains(&6) && shown.contains(&5));
        assert!(legend(&[], &[], (70.0, 0.0), 500.0, 20.0).1.is_empty());
    }

    #[test]
    fn programs_stand_still_between_looks() {
        let mut m = crate::model::demo();
        let stand = |m: &Model| -> Vec<(String, Vec<(usize, usize)>)> {
            let mut v = groups(m);
            let cols = arrange(&mut v, 35);
            assert!(
                v.iter()
                    .flat_map(|g| &g.cells)
                    .all(|at| at.0 < cols && at.1 < ROWS)
            );
            // Nobody shares a cell.
            let mut all: Vec<_> = v.iter().flat_map(|g| g.cells.clone()).collect();
            let n = all.len();
            all.sort();
            all.dedup();
            assert_eq!(all.len(), n);
            v.iter()
                .map(|g| (g.name.to_string(), g.cells.clone()))
                .collect()
        };
        let before = stand(&m);
        // Busier or calmer: nobody changes place.
        for p in &mut m.processes.programs {
            p.cpu = 100.0 - p.cpu;
        }
        let after = stand(&m);
        assert_eq!(before, after);
    }

    #[test]
    fn a_file_is_in_its_top_folder() {
        let f = folder;
        let folders = [f("/home/x/Downloads"), f("/home/x/.local/bin")];
        assert_eq!(folder_of("/home/x/.local/bin/claude", &folders), Some(1));
        assert_eq!(folder_of("/home/x/Downloads2/a", &folders), None);
        assert_eq!(folder_of("/usr/bin/ls", &folders), None);
    }

    /// Nothing drawn yet.
    fn out(pc: &gtk::pango::Context) -> Out {
        Out {
            pc: pc.clone(),
            hits: Vec::new(),
            texts: Vec::new(),
            bare: false,
            plates: Vec::new(),
            links: Vec::new(),
            body: None,
            captions: Vec::new(),
        }
    }

    /// The stage as it is drawn for `app` in this room.
    fn drawn(app: &App, pc: &gtk::pango::Context, w: f64, h: f64) -> Out {
        drawn_from(app, pc, HOME, w, h)
    }

    /// The same, looked at like this.
    fn drawn_from(app: &App, pc: &gtk::pango::Context, v: View, w: f64, h: f64) -> Out {
        let mut out = out(pc);
        // What is drawn does not matter here, only where the words go.
        let img = cairo::ImageSurface::create(cairo::Format::A8, 1, 1).unwrap();
        let cr = cairo::Context::new(&img).unwrap();
        let stage = Strata::default();
        stage.view.set(v);
        stage.draw(app, &cr, w, h, &mut out);
        out
    }

    /// The box of every text on it, where the canvas puts it, and the
    /// plates under them.
    fn labels(
        app: &App,
        pc: &gtk::pango::Context,
        v: View,
        (w, h): (f64, f64),
    ) -> (Vec<Said>, Vec<Label>) {
        let out = drawn_from(app, pc, v, w, h);
        let texts = (out.texts.iter())
            .map(|(l, x, y, ..)| {
                let (tw, th) = pen::size(l);
                let at = (
                    x.min(w - tw).max(0.0).round(),
                    y.min(h - th).max(0.0).round(),
                );
                (l.text().to_string(), (at.0, at.1, tw, th))
            })
            .collect();
        (texts, out.plates.iter().map(|b| plated(*b)).collect())
    }

    /// What of these labels stands on another one.
    fn collisions((texts, plates): &(Vec<Said>, Vec<Label>)) -> Vec<String> {
        // Whole pixels: a box may end where the next one starts.
        let less = |b: Label| (b.0 + 0.5, b.1 + 0.5, b.2 - 1.0, b.3 - 1.0);
        let mut bad = Vec::new();
        for (i, (a, ab)) in texts.iter().enumerate() {
            for (b, bb) in &texts[i + 1..] {
                if overlaps(less(*ab), less(*bb)) {
                    bad.push(format!("{a:?} {ab:?} on {b:?} {bb:?}"));
                }
            }
            // On its own plate, or on none.
            let mid = (ab.0 + ab.2 / 2.0, ab.1 + ab.3 / 2.0);
            for p in plates {
                let own = Shape::Rect(p.0, p.1, p.2, p.3).contains(mid.0, mid.1);
                if !own && overlaps(less(*ab), less(*p)) {
                    bad.push(format!("{a:?} {ab:?} under a plate {p:?}"));
                }
            }
        }
        for (i, a) in plates.iter().enumerate() {
            for b in &plates[i + 1..] {
                if overlaps(less(*a), less(*b)) {
                    bad.push(format!("plate {a:?} on plate {b:?}"));
                }
            }
        }
        bad
    }

    /// What the stage was asked to show when a label was wrong.
    #[derive(Debug, Clone)]
    enum Shown {
        Standing(Option<Target>),
        /// Turned or near by, with nothing picked.
        Turned(View),
        Flat(Target),
        /// A thing picked on a sheet that lies flat.
        On(Target, Target),
    }

    /// Every way to look at `app` in every room, and what is wrong with it:
    /// as the sheets stand by themselves, or in `turns`.
    fn check(
        app: &App,
        pc: &gtk::pango::Context,
        rooms: &[(f64, f64)],
        turns: &[View],
    ) -> Vec<String> {
        let (views, must) = {
            let m = app.model.borrow();
            let places = || m.places.iter().map(|p| Target::Place(p.label.clone()));
            let program = |x: &Group| Target::Process(x.members[0].key.clone());
            let all = groups(&m);
            let mut v = vec![Shown::Standing(None)];
            v.extend(places().map(|p| Shown::Standing(Some(p))));
            v.extend((all.iter().take(6).map(program)).map(|p| Shown::Standing(Some(p))));
            v.extend([Target::Network, Target::Programs, Target::Files].map(Shown::Flat));
            v.extend(places().map(|p| Shown::On(Target::Network, p)));
            if !turns.is_empty() {
                v = turns.iter().map(|t| Shown::Turned(*t)).collect();
            }
            // What needs attention, in the words it has on the stage.
            let mut must: Vec<String> = (m.open_ports.iter())
                .filter(|p| !p.expected && all.iter().any(|x| x.name == p.program))
                .map(|p| format!("▲ {}", p.port))
                .collect();
            must.extend(all.iter().filter(|x| x.bad).map(|x| x.name.to_string()));
            if !open_threats(&m).is_empty() {
                must.push("■ ".into());
            }
            (v, must)
        };
        let mut wrong = Vec::new();
        for shown in views {
            let (sel, trail) = match shown.clone() {
                Shown::Standing(t) => (t, vec![]),
                Shown::Turned(_) => (None, vec![]),
                Shown::Flat(sheet) => (Some(sheet), vec![]),
                Shown::On(sheet, t) => (Some(t), vec![sheet]),
            };
            app.sel.replace(sel);
            app.trail.replace(trail);
            for &(w, h) in rooms {
                let view = match shown {
                    Shown::Turned(v) => v,
                    _ => HOME,
                };
                let got = labels(app, pc, view, (w, h));
                let mut say = |what: String| wrong.push(format!("{shown:?} {w}x{h}: {what}"));
                collisions(&got).into_iter().for_each(&mut say);
                // In every room a window gives the stage, what needs
                // attention is named.
                if matches!(shown, Shown::Standing(_) | Shown::Turned(_))
                    && w >= 280.0
                    && h >= 300.0
                {
                    for x in &must {
                        if !got.0.iter().any(|(text, _)| text.starts_with(x.as_str())) {
                            say(format!("{x:?} is not there"));
                        }
                    }
                }
            }
        }
        wrong
    }

    /// No name on the flat map covers a point: its own, another place's, or
    /// that of this computer beside them.
    #[test]
    fn no_name_covers_a_point_on_the_map() {
        crate::ui::MOTION.with(|m| m.set(crate::model::Motion::Off));
        let app = crate::ui::app_with(Some("1".into()));
        {
            // One place in this computer's own city, by the edge of the
            // map, and one behind the name of a busy one.
            let mut m = app.model.borrow_mut();
            m.home = Some(GeoPoint {
                lat: 52.4,
                lon: 4.9,
            });
            let peer = m.places[0].peers[0].clone();
            let place = |label: &str, lat: f32, lon: f32, n: usize| {
                crate::model::place_of(label, Some(GeoPoint { lat, lon }), vec![peer.clone(); n])
            };
            m.places = vec![
                place("San Francisco, US", 37.8, -122.4, 19),
                place("Amsterdam, NL", 52.4, 4.9, 5),
                place("London, GB", 51.5, -0.1, 2),
                place("Kansas City, US", 39.1, -94.6, 1),
                place("Toronto, CA", 43.7, -79.4, 2),
            ];
        }
        app.sel.replace(Some(Target::Network));
        let pc = words(11);
        for (w, h) in [
            (900.0, 500.0),
            (1240.0, 560.0),
            (1712.0, 620.0),
            (2000.0, 770.0),
        ] {
            let out = drawn(&app, &pc, w, h);
            let points: Vec<_> = (out.hits.iter())
                .filter_map(|(t, s)| match (t, s) {
                    // What a click lands on is 4 wider than the point.
                    (Target::Place(l), Shape::Circle(x, y, r)) => {
                        let r = r - 4.0;
                        Some((l.clone(), (x - r, y - r, 2.0 * r, 2.0 * r)))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(points.len(), 5, "{w}x{h}");
            assert_eq!(out.plates.len(), 5, "every place is named in {w}x{h}");
            for b in &out.plates {
                for (l, p) in &points {
                    assert!(!overlaps(plated(*b), *p), "{b:?} covers {l} in {w}x{h}");
                }
            }
        }
    }

    /// No name covers another, in any room, and what needs attention is
    /// named in every one a window gives. The words are measured, not
    /// drawn, so this needs no display.
    #[test]
    fn no_label_stands_on_another() {
        // One after the other this takes a while: a thread to each model.
        std::thread::scope(|s| {
            for (variant, points) in [
                ("1", 11),
                ("1", 14),
                ("threats", 11),
                ("process", 11),
                ("scan", 11),
                ("no-map", 11),
            ] {
                s.spawn(move || {
                    crate::ui::MOTION.with(|m| m.set(crate::model::Motion::Off));
                    let app = crate::ui::app_with(Some(variant.into()));
                    let wrong = check(&app, &words(points), &rooms(), &[]);
                    assert!(
                        wrong.is_empty(),
                        "{variant} at {points} points, {} wrong, such as:\n{}",
                        wrong.len(),
                        wrong[..wrong.len().min(8)].join("\n")
                    );
                });
            }
        });
    }

    /// How long one drawing takes, from home and turned: a drag draws the
    /// stage anew for every frame. `cargo test --release -- --ignored
    /// --nocapture how_long`.
    #[test]
    #[ignore = "a measurement"]
    fn how_long_a_drawing_takes() {
        crate::ui::MOTION.with(|m| m.set(crate::model::Motion::Off));
        let app = crate::ui::app_with(Some("1".into()));
        let pc = words(11);
        let (w, h) = (1952.0, 840.0);
        for v in [HOME, HOME.turned(-300.0, 60.0), View { zoom: 2.0, ..HOME }] {
            let stage = Strata::default();
            stage.view.set(v);
            let img = cairo::ImageSurface::create(cairo::Format::ARgb32, 1952, 840).unwrap();
            let cr = cairo::Context::new(&img).unwrap();
            let mut took: Vec<_> = (0..40)
                .map(|_| {
                    let mut out = out(&pc);
                    let since = std::time::Instant::now();
                    stage.draw(&app, &cr, w, h, &mut out);
                    since.elapsed()
                })
                .collect();
            took.sort();
            println!("{v:?}: {:?}, at worst {:?}", took[20], took[39]);
        }
    }

    /// Nor does one from any other side, near by or further away.
    #[test]
    fn no_label_stands_on_another_when_turned() {
        let mut views = Vec::new();
        for (i, yaw) in [0.3, 0.9, 1.6, 2.4, 3.1, -2.2, -1.5, -0.8]
            .into_iter()
            .enumerate()
        {
            for (k, zoom) in [1.0, 2.2, 0.6].into_iter().enumerate() {
                views.push(View {
                    yaw,
                    pitch: [PITCHES.0, 0.5, 1.0, PITCHES.1][(i + k) % 4],
                    zoom,
                    pan: (0.0, 0.0),
                });
            }
        }
        std::thread::scope(|s| {
            for variant in ["1", "threats", "process", "scan", "no-map"] {
                for views in views.chunks(8) {
                    s.spawn(move || {
                        crate::ui::MOTION.with(|m| m.set(crate::model::Motion::Off));
                        let app = crate::ui::app_with(Some(variant.into()));
                        let wrong = check(&app, &words(11), &rooms(), views);
                        assert!(
                            wrong.is_empty(),
                            "{variant}, {} wrong, such as:\n{}",
                            wrong.len(),
                            wrong[..wrong.len().min(8)].join("\n")
                        );
                    });
                }
            }
        });
    }

    /// A card leaves every caption around the sheets whole, or covers all
    /// of it, whatever it is about and however large it is; and it never
    /// stands on its own thing.
    #[test]
    fn a_card_cuts_through_no_caption() {
        use crate::ui::card;
        crate::ui::MOTION.with(|m| m.set(crate::model::Motion::Off));
        let app = crate::ui::app_with(Some("1".into()));
        let pc = words(11);
        let mut wrong = Vec::new();
        for (w, h) in [
            (1392.0, 470.0),
            (1500.0, 560.0),
            (1712.0, 620.0),
            (1912.0, 700.0),
        ] {
            let out = drawn(&app, &pc, w, h);
            assert!(out.captions.len() >= 4, "{:?}", out.captions);
            let rect = |s: &Shape| match *s {
                Shape::Rect(x, y, w, h) => Some((x, y, w, h)),
                Shape::Circle(x, y, r) => Some((x - r, y - r, 2.0 * r, 2.0 * r)),
                _ => None,
            };
            let names: Vec<_> = out.plates.iter().map(|b| plated(*b)).collect();
            let mut boxes = names.clone();
            boxes.extend(out.hits.iter().filter_map(|(_, s)| match s {
                Shape::Rect(..) => rect(s),
                _ => None,
            }));
            let things = (out.hits.iter()).filter_map(|(t, s)| Some((t, rect(s)?)));
            for (t, b) in things {
                for size in [(336.0, 190.0), (336.0, 260.0), (378.0, 215.0)] {
                    let ground = card::Ground {
                        thing: Some(b),
                        boxes: boxes.clone(),
                        names: names.clone(),
                        captions: out.captions.clone(),
                        room: (0.0, 0.0, w, h),
                        stage: out.body,
                        under: None,
                    };
                    let at = ground.spot(size);
                    if !ground.leaves_whole(size, at) {
                        wrong.push(format!("{t:?} {size:?} at {at:?} in {w}x{h}"));
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{} wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    type Said = (String, Label);

    /// Text as the window writes it, `points` large, without a display.
    fn words(points: i32) -> gtk::pango::Context {
        use gtk::glib::translate::from_glib_full;
        use gtk::pango;
        unsafe extern "C" {
            fn pango_cairo_font_map_new() -> *mut pango::ffi::PangoFontMap;
        }
        // SAFETY: GTK links the library this is in; it returns a font map
        // that is the caller's own.
        let fonts: pango::FontMap = unsafe { from_glib_full(pango_cairo_font_map_new()) };
        let pc = fonts.create_context();
        let font = format!("monospace {points}");
        pc.set_font_description(Some(&pango::FontDescription::from_string(&font)));
        pc
    }

    /// The rooms the stage is drawn in: as high as it asks for in a window
    /// that scrolls, and any height in one that does not.
    fn rooms() -> Vec<(f64, f64)> {
        let mut v = Vec::new();
        for (i, w) in [
            272, 330, 432, 552, 660, 752, 900, 1052, 1240, 1392, 1712, 1952,
        ]
        .into_iter()
        .enumerate()
        {
            let own = Strata::default().height_for(w);
            let low = [160, 300, 420][i % 3];
            let high = [520, 700, 1000][i % 3];
            v.extend([own, low, high].map(|h| (f64::from(w), f64::from(h))));
        }
        v
    }
}
