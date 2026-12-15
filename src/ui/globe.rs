//! The Network globe: an orthographic globe with land as a dot grid, a ring
//! at home, one lifted great-circle arc per place, and labels in two
//! collision-free columns beside it. Drag rotates, scroll zooms.

use super::canvas::{Out, Painter, Shape, pen};
use super::labels::{self, Below, Cut, GAP, Grow, LINES, PAD, Sides, stack, steady};
use super::{App, Target};
use crate::land;
use crate::model::{GeoPoint, Model};
use gtk::cairo;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::f64::consts::PI;
use std::sync::OnceLock;

/// How long the globe takes to turn to a place or back home, and how long
/// leaders and dimming take to follow a place over the horizon.
const TURN_US: i64 = 450_000;
const FADE_US: f64 = 120_000.0;

/// A turn of the globe in progress: from, to (lat, lon), when it started,
/// and whether it ends at the home view.
type Turn = ((f64, f64), (f64, f64), i64, bool);

#[derive(Default)]
pub struct Globe {
    /// The view centre after the user dragged, (lat, lon) in radians.
    view: Cell<Option<(f64, f64)>>,
    zoom: Cell<f64>,
    radius: Cell<f64>,
    /// The home view: centred on home and the places together.
    auto: Cell<(f64, f64)>,
    /// Which side each place's label is on, decided once from the home
    /// view, so labels never jump while the globe turns.
    sides: RefCell<HashMap<String, bool>>,
    /// How far each place is on the near side, eased (0 far, 1 near).
    near: RefCell<HashMap<String, f64>>,
    last_frame: Cell<i64>,
    /// A turn in progress: from, to (lat, lon), start time, and whether it
    /// ends at home.
    turn: Cell<Option<Turn>>,
    /// Where the "home view" affordance is, while it shows.
    home_btn: Cell<Option<(f64, f64, f64, f64)>>,
    /// A turn was asked for that the next frame should start.
    want_home: Cell<bool>,
    /// Where each label sits (its centre y), kept while the places come and
    /// go, so a new place fits in without moving the others. Cleared when
    /// the pane changes size.
    slot_y: RefCell<HashMap<String, f64>>,
    slot_for: Cell<(f64, f64, f64)>,
    /// The order of the labels listed under the drawing.
    below_order: RefCell<Vec<String>>,
    /// Label column widths, grown with the set of places.
    cols: Grow,
    /// What the label columns needed at the last draw, for `height_for`.
    need: Cell<[f64; 2]>,
}

impl Globe {
    fn current(&self) -> (f64, f64) {
        self.view.get().unwrap_or(self.auto.get())
    }

    fn start_turn(&self, to: (f64, f64), home: bool) {
        let from = self.current();
        self.turn.set(Some((from, to, super::now_us(), home)));
    }

    /// The view while a turn is in progress, and whether it is still going.
    fn turning(&self) -> bool {
        let Some((from, to, t0, home)) = self.turn.get() else {
            return false;
        };
        let t = if super::animations() {
            ((super::now_us() - t0) as f64 / TURN_US as f64).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let e = 1.0 - (1.0 - t).powi(3);
        let mut dl = to.1 - from.1;
        while dl > PI {
            dl -= 2.0 * PI;
        }
        while dl < -PI {
            dl += 2.0 * PI;
        }
        if t >= 1.0 {
            self.turn.set(None);
            self.view.set(if home { None } else { Some(to) });
            return false;
        }
        self.view
            .set(Some((from.0 + (to.0 - from.0) * e, from.1 + dl * e)));
        true
    }

    fn away_from_home(&self) -> bool {
        match self.view.get() {
            None => false,
            Some(v) => {
                let h = self.auto.get();
                let d = |a: (f64, f64)| [a.0.cos() * a.1.sin(), a.0.sin(), a.0.cos() * a.1.cos()];
                let (x, y) = (d(v), d(h));
                x[0] * y[0] + x[1] * y[1] + x[2] * y[2] < 0.9995
            }
        }
    }
}

/// Land as points on a grid of about 1.9°, [sin lat, cos lat, sin lon, cos lon].
fn land_dots() -> &'static [[f32; 4]] {
    static DOTS: OnceLock<Vec<[f32; 4]>> = OnceLock::new();
    DOTS.get_or_init(|| {
        let boxes: Vec<_> = land::RINGS
            .iter()
            .map(|r| {
                let mut b = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
                for &(x, y) in r.iter() {
                    b = (b.0.min(x), b.1.min(y), b.2.max(x), b.3.max(y));
                }
                b
            })
            .collect();
        let inside = |lon: f32, lat: f32| {
            let mut hits = 0;
            for (ring, b) in land::RINGS.iter().zip(&boxes) {
                if lon < b.0 || lon > b.2 || lat < b.1 || lat > b.3 {
                    continue;
                }
                let mut c = false;
                let n = ring.len();
                for i in 0..n {
                    let (x1, y1) = ring[i];
                    let (x2, y2) = ring[(i + 1) % n];
                    if (y1 > lat) != (y2 > lat) && lon < (x2 - x1) * (lat - y1) / (y2 - y1) + x1 {
                        c = !c;
                    }
                }
                if c {
                    hits += 1;
                }
            }
            hits % 2 == 1
        };
        let mut v = Vec::new();
        let mut lat = -58.0f32;
        while lat <= 82.0 {
            let step = 1.9 / lat.to_radians().cos().max(0.2);
            let mut lon = -180.0f32;
            while lon < 180.0 {
                if inside(lon, lat) {
                    let (p, l) = (lat.to_radians(), lon.to_radians());
                    v.push([p.sin(), p.cos(), l.sin(), l.cos()]);
                }
                lon += step;
            }
            lat += 1.9;
        }
        v
    })
}

/// Orthographic projection centred on (lat0, lon0).
#[derive(Clone, Copy)]
struct Proj {
    s0: f64,
    c0: f64,
    sl0: f64,
    cl0: f64,
    cx: f64,
    cy: f64,
    r: f64,
}

impl Proj {
    fn new(lat0: f64, lon0: f64, cx: f64, cy: f64, r: f64) -> Proj {
        Proj {
            s0: lat0.sin(),
            c0: lat0.cos(),
            sl0: lon0.sin(),
            cl0: lon0.cos(),
            cx,
            cy,
            r,
        }
    }
    /// From sines and cosines of latitude and longitude.
    fn vec_sc(&self, sp: f64, cp: f64, sl: f64, cl: f64) -> [f64; 3] {
        let sd = sl * self.cl0 - cl * self.sl0; // sin(lon - lon0)
        let cd = cl * self.cl0 + sl * self.sl0;
        [
            cp * sd,
            self.c0 * sp - self.s0 * cp * cd,
            self.s0 * sp + self.c0 * cp * cd,
        ]
    }
    fn vec(&self, g: GeoPoint) -> [f64; 3] {
        let (p, l) = ((g.lat as f64).to_radians(), (g.lon as f64).to_radians());
        self.vec_sc(p.sin(), p.cos(), l.sin(), l.cos())
    }
    fn scr(&self, v: [f64; 3], k: f64) -> (f64, f64) {
        (self.cx + self.r * v[0] * k, self.cy - self.r * v[1] * k)
    }
}

fn world(g: GeoPoint) -> [f64; 3] {
    let (p, l) = ((g.lat as f64).to_radians(), (g.lon as f64).to_radians());
    [p.cos() * l.sin(), p.sin(), p.cos() * l.cos()]
}

/// Centre the view on home and the places together.
fn auto_centre(m: &Model) -> (f64, f64) {
    let mut s = [0.0; 3];
    let pts = m
        .home
        .iter()
        .copied()
        .chain(m.places.iter().filter_map(|p| p.at));
    let mut n = 0;
    for g in pts {
        let v = world(g);
        for i in 0..3 {
            s[i] += v[i];
        }
        n += 1;
    }
    let len = (s[0] * s[0] + s[1] * s[1] + s[2] * s[2]).sqrt();
    if n == 0 || len < 1e-6 {
        return (30f64.to_radians(), 0.0);
    }
    // Lean a little north: most traffic and land is there, as in the mock-up.
    ((s[1] / len).asin().clamp(-1.2, 1.2), s[0].atan2(s[2]))
}

/// The great circle from `a` to `b` (in view space, z towards the viewer),
/// lifted off the surface towards its middle. Near the horizon it lies flat,
/// so an arc never rises over the edge of the globe.
fn arc_points(a: [f64; 3], b: [f64; 3]) -> Vec<([f64; 3], f64)> {
    let dot = (a[0] * b[0] + a[1] * b[1] + a[2] * b[2]).clamp(-1.0, 1.0);
    let ang = dot.acos();
    let steps = 32;
    (0..=steps)
        .map(|i| {
            let t = i as f64 / steps as f64;
            let (ka, kb) = if ang < 1e-6 {
                (1.0 - t, t)
            } else {
                (
                    ((1.0 - t) * ang).sin() / ang.sin(),
                    (t * ang).sin() / ang.sin(),
                )
            };
            let v = [
                ka * a[0] + kb * b[0],
                ka * a[1] + kb * b[1],
                ka * a[2] + kb * b[2],
            ];
            let up = (v[2] / 0.35).clamp(0.0, 1.0);
            let up = up * up * (3.0 - 2.0 * up);
            let k = 1.0 + up * (0.05 + 0.3 * ang / PI) * (PI * t).sin();
            // Never past the globe's outline on screen.
            let edge = (1.0 - v[2] * v[2]).max(1e-6).sqrt();
            let k = k.min((0.985 / edge).max(1.0));
            (v, k)
        })
        .collect()
}

/// The colour of a place's main program; dimmed when another program is
/// picked in the legend.
fn main_colour(
    app: &App,
    m: &crate::model::Model,
    p: &crate::model::Place,
    t: &crate::theme::Tones,
) -> crate::theme::Rgb {
    let c = app.program_colour(m, p.programs.first().map_or("", String::as_str));
    if app.dimmed(&p.programs) {
        c.mix(t.bg, 0.75)
    } else {
        c
    }
}

/// An arc's and its dot's colour: the main program's, brighter when the
/// place is selected or hovered, faded when another place is selected.
fn place_colour(
    app: &App,
    m: &crate::model::Model,
    p: &crate::model::Place,
    target: &Target,
    t: &crate::theme::Tones,
) -> crate::theme::Rgb {
    let main = main_colour(app, m, p, t);
    let mut c = app.blend(|sel| match sel {
        Some(Target::Place(l)) if *l == p.label => main.mix(t.strong, 0.35),
        Some(Target::Place(_)) => main.mix(t.bg, 0.6),
        _ => main,
    });
    if app.is_hover(target) && !app.is_sel(target) {
        c = c.mix(t.strong, 0.3);
    }
    c
}

fn sub_line(p: &crate::model::Place) -> String {
    let who = match p.programs.split_first() {
        Some((first, rest)) if !rest.is_empty() => format!("{first} +{}", rest.len()),
        Some((first, _)) => first.clone(),
        None => "unknown program".into(),
    };
    format!("{who} · {}", p.connections)
}

impl Painter for Globe {
    fn height_for(&self, width: i32) -> i32 {
        let n = super::SELF.with(|s| s.borrow().upgrade()).map_or(0, |a| {
            a.model
                .borrow()
                .places
                .iter()
                .filter(|p| p.at.is_some())
                .count()
        });
        let (bh, lh) = LINES.with(|l| l.get());
        labels::height(width as f64, n, bh, lh, self.need.get())
    }

    fn drag(&self, dx: f64, dy: f64) -> bool {
        // The user's hand wins over any turn in progress.
        self.turn.set(None);
        let r = self.radius.get().max(40.0);
        let (lat, lon) = self.current();
        let lat = (lat + dy / r).clamp(-1.4, 1.4);
        self.view.set(Some((lat, lon - dx / r)));
        true
    }

    fn scroll(&self, dy: f64) -> bool {
        let z = if self.zoom.get() == 0.0 {
            1.0
        } else {
            self.zoom.get()
        };
        self.zoom.set((z * 1.12f64.powf(-dy)).clamp(1.0, 4.0));
        true
    }

    fn double_click(&self) -> bool {
        self.want_home.set(true);
        true
    }

    fn press(&self, x: f64, y: f64) -> bool {
        if self.hot(x, y) {
            self.want_home.set(true);
            return true;
        }
        false
    }

    fn hot(&self, x: f64, y: f64) -> bool {
        self.home_btn
            .get()
            .is_some_and(|(bx, by, bw, bh)| x >= bx && x <= bx + bw && y >= by && y <= by + bh)
    }

    fn draw(&self, app: &App, cr: &cairo::Context, w: f64, h: f64, out: &mut Out) {
        let m = app.model.borrow();
        let t = app.tones.get();
        let pad = 6.0;
        let now = super::now_us();
        let dt = if self.last_frame.get() == 0 {
            1e9
        } else {
            (now - self.last_frame.get()) as f64
        };
        self.last_frame.set(now);
        let home_view = auto_centre(&m);
        self.auto.set(home_view);

        // Turns asked for from outside: home (0, double click, the button),
        // or to face a selected place.
        let home_asked = self.want_home.replace(false) | app.globe_home.replace(false);
        if home_asked && self.view.get().is_some() {
            self.start_turn(home_view, true);
        }
        if let Some(label) = app.face.borrow_mut().take()
            && let Some(g) = m
                .places
                .iter()
                .find(|p| p.label == label)
                .and_then(|p| p.at)
        {
            let to = (
                (g.lat as f64).to_radians().clamp(-1.2, 1.2),
                (g.lon as f64).to_radians(),
            );
            self.start_turn(to, false);
        }
        let mut busy = self.turning();
        let (lat0, lon0) = self.current();
        let zoom = if self.zoom.get() == 0.0 {
            1.0
        } else {
            self.zoom.get()
        };

        let placed: Vec<_> = m.places.iter().filter(|p| p.at.is_some()).collect();
        let at = |p: &crate::model::Place| p.at.unwrap_or(GeoPoint { lat: 0.0, lon: 0.0 });
        let labels: Vec<_> = placed
            .iter()
            .map(|p| {
                let a = pen::text(&out.pc, &p.label, 0.68, true);
                let b = pen::text(&out.pc, &sub_line(p), 0.6, false);
                (a, b)
            })
            .collect();
        let more_l = pen::text(&out.pc, "+0 more", 0.6, false);
        let bh = labels
            .iter()
            .map(|(a, b)| pen::size(a).1 + pen::size(b).1)
            .fold(0.0, f64::max)
            .max(20.0);
        let lh = pen::size(&more_l).1;
        LINES.with(|l| l.set((bh, lh)));

        // Each place's side, from the home view, kept while it stays.
        {
            let side_pr = Proj::new(home_view.0, home_view.1, 0.0, 0.0, 1.0);
            let mut sides = self.sides.borrow_mut();
            sides.retain(|l, _| placed.iter().any(|p| p.label == *l));
            for p in &placed {
                sides
                    .entry(p.label.clone())
                    .or_insert_with(|| side_pr.vec(at(p))[0] > 0.0);
            }
        }
        let sides = self.sides.borrow();
        let on_right: Vec<bool> = placed.iter().map(|p| sides[&p.label]).collect();

        // Geometry from the pane and the set of places, never from the
        // rotation: each column is as wide as its longest label needs (it
        // only grows while the pane keeps its size), the globe gets the rest.
        let mut need = [0.0f64; 2];
        for ((a, b), right) in labels.iter().zip(&on_right) {
            let k = usize::from(*right);
            // The program line carries its colour square too.
            let sub = pen::size(b).0 + pen::SWATCH + 4.0;
            need[k] = need[k].max(pen::size(a).0.max(sub).ceil());
        }
        let need = self.cols.get(w, need);
        self.need.set(need);
        // Columns that do not fit beside the globe become a legend under it.
        let under = labels::under(w, need);
        let row = labels::legend_row(bh, lh);
        let (base_r, cx, cy, col) = if under {
            let b = Below::new(w, h, placed.len(), row);
            (b.r, b.cx, b.cy, [0.0, 0.0])
        } else {
            let sd = Sides::new(w, ((h - 2.0 * pad) / 2.0).max(30.0), need);
            (sd.r, sd.cx, h / 2.0, sd.col)
        };
        let r = base_r * zoom;
        self.radius.set(r);
        let pr = Proj::new(lat0, lon0, cx, cy, r);
        let s = (base_r / 230.0).max(0.45);

        let home_pr = Proj::new(home_view.0, home_view.1, cx, cy, base_r);

        // How near each place is, eased over about 120 ms.
        let vecs: Vec<[f64; 3]> = placed.iter().map(|p| pr.vec(at(p))).collect();
        let nears: Vec<f64> = {
            let mut near = self.near.borrow_mut();
            near.retain(|l, _| placed.iter().any(|p| p.label == *l));
            placed
                .iter()
                .zip(&vecs)
                .map(|(p, v)| {
                    let goal = if v[2] >= 0.0 { 1.0 } else { 0.0 };
                    let cur = near.entry(p.label.clone()).or_insert(goal);
                    let step = if super::animations() {
                        dt / FADE_US
                    } else {
                        1.0
                    };
                    if (*cur - goal).abs() <= step {
                        *cur = goal;
                    } else {
                        *cur += step * (goal - *cur).signum();
                        busy = true;
                    }
                    *cur * *cur * (3.0 - 2.0 * *cur)
                })
                .collect()
        };
        if busy {
            app.animate_for(40_000);
        }

        cr.save().ok();
        cr.rectangle(0.0, 0.0, w, h);
        cr.clip();

        // Sphere, graticule, land.
        cr.arc(cx, cy, r, 0.0, 2.0 * PI);
        pen::area(cr, t.sphere);
        let _ = cr.fill_preserve();
        pen::set(cr, t.mid);
        cr.set_line_width(1.0);
        let _ = cr.stroke();

        pen::set(cr, t.grat);
        cr.set_line_width(1.0);
        let line = |pts: &mut dyn Iterator<Item = (f64, f64)>| {
            let mut pen_down = false;
            for (la, lo) in pts {
                let v = pr.vec(GeoPoint {
                    lat: la as f32,
                    lon: lo as f32,
                });
                let (x, y) = pr.scr(v, 1.0);
                if v[2] > 0.0 {
                    if pen_down {
                        cr.line_to(x, y);
                    } else {
                        cr.move_to(x, y);
                    }
                    pen_down = true;
                } else {
                    pen_down = false;
                }
            }
        };
        for lo in (-180..180).step_by(30) {
            line(&mut (-90..=90).step_by(5).map(|la| (la as f64, lo as f64)));
        }
        for la in (-60..90).step_by(30) {
            line(&mut (-180..=180).step_by(5).map(|lo| (la as f64, lo as f64)));
        }
        let _ = cr.stroke();

        pen::set(cr, t.land);
        cr.set_line_width((2.2 * s).max(1.3));
        cr.set_line_cap(cairo::LineCap::Round);
        for d in land_dots() {
            let v = pr.vec_sc(d[0] as f64, d[1] as f64, d[2] as f64, d[3] as f64);
            if v[2] > 0.04 {
                let (x, y) = pr.scr(v, 1.0);
                cr.move_to(x, y);
                cr.line_to(x + 0.01, y);
            }
        }
        let _ = cr.stroke();

        // Where each place is on screen (only meaningful on the near side),
        // and how much of its leader and dot to show: eased in time, and
        // fading as the place nears the horizon, so they never point at a
        // place that has gone round the back.
        let spots: Vec<(f64, f64)> = vecs.iter().map(|v| pr.scr(*v, 1.0)).collect();
        let shown: Vec<f64> = vecs
            .iter()
            .zip(&nears)
            .map(|(v, n)| {
                let z = (v[2] / 0.08).clamp(0.0, 1.0);
                n.min(z * z * (3.0 - 2.0 * z))
            })
            .collect();

        // Arcs: drawn up to the horizon, fading out as they reach it.
        let home = m.home.map(|g| pr.vec(g));
        if let Some(hv) = home {
            let fade = |z: f64| (z / 0.15).clamp(0.0, 1.0);
            for (i, p) in placed.iter().enumerate() {
                let target = Target::Place(p.label.clone());
                let colour = place_colour(app, &m, p, &target, &t);
                cr.set_line_width((1.0 + (p.connections as f64 / 9.0).min(2.0)) * s.max(0.75));
                let pts = arc_points(hv, vecs[i]);
                let grow = app.arc_progress(&p.label);
                let last = ((pts.len() - 1) as f64 * grow).ceil() as usize;
                let xy: Vec<(f64, f64)> = pts.iter().map(|(v, k)| pr.scr(*v, *k)).collect();
                let alpha: Vec<f64> = pts.iter().map(|(v, _)| fade(v[2])).collect();
                // Fully visible runs as one path (clean joins); the fading
                // ends segment by segment.
                cr.set_line_cap(cairo::LineCap::Round);
                pen::set(cr, colour);
                let mut down = false;
                for j in 0..last.min(pts.len() - 1) {
                    if alpha[j] >= 1.0 && alpha[j + 1] >= 1.0 {
                        if !down {
                            cr.move_to(xy[j].0, xy[j].1);
                            down = true;
                        }
                        cr.line_to(xy[j + 1].0, xy[j + 1].1);
                    } else if down {
                        let _ = cr.stroke();
                        down = false;
                    }
                }
                if down {
                    let _ = cr.stroke();
                }
                cr.set_line_cap(cairo::LineCap::Butt);
                for j in 0..last.min(pts.len() - 1) {
                    let a = (alpha[j] + alpha[j + 1]) / 2.0;
                    if a >= 1.0 || a <= 0.01 {
                        continue;
                    }
                    pen::set_a(cr, colour, a);
                    cr.move_to(xy[j].0, xy[j].1);
                    cr.line_to(xy[j + 1].0, xy[j + 1].1);
                    let _ = cr.stroke();
                }
            }
        }

        // Label slots: fixed by the home view, so the text never moves or
        // changes while the globe turns. (index, x, y, right-aligned?, width)
        let mut spots_l: Vec<(usize, f64, f64, bool, f64)> = Vec::new();
        let mut mores: Vec<(usize, f64, f64, bool)> = Vec::new();
        let mut nums: Vec<Option<usize>> = vec![None; placed.len()];
        if under {
            let b = Below::new(w, h, placed.len(), row);
            let now: Vec<(&str, u64)> = placed
                .iter()
                .map(|p| (p.label.as_str(), p.connections as u64))
                .collect();
            let (order, hidden, remember) = steady(&self.below_order.borrow(), &now);
            self.below_order.replace(remember);
            for (k, &i) in order.iter().enumerate() {
                let (x, y) = b.cell(k, row);
                spots_l.push((i, x, y, false, b.col_w));
                nums[i] = Some(k + 1);
            }
            if hidden > 0 {
                let rows = order.len().div_ceil(b.cols) as f64;
                mores.push((hidden, PAD, b.top + rows * row, false));
            }
        } else {
            if self.slot_for.replace((w, h, bh)) != (w, h, bh) {
                self.slot_y.borrow_mut().clear();
            }
            let mut slot_y = self.slot_y.borrow_mut();
            slot_y.retain(|l, _| placed.iter().any(|p| p.label == *l));
            for right in [false, true] {
                let items: Vec<(usize, f64, u64)> = (0..placed.len())
                    .filter(|i| on_right[*i] == right)
                    .map(|i| {
                        let hy = slot_y
                            .get(&placed[i].label)
                            .copied()
                            .unwrap_or_else(|| home_pr.scr(home_pr.vec(at(placed[i])), 1.0).1);
                        (i, hy, placed[i].connections as u64)
                    })
                    .collect();
                if items.is_empty() {
                    continue;
                }
                // Room is kept at the bottom for the home-view button.
                let (pos, hidden) = stack(&items, bh, lh, pad, h - pad - lh - 4.0);
                let lx = if right {
                    cx + base_r + GAP
                } else {
                    cx - base_r - GAP
                };
                for (i, y) in &pos {
                    spots_l.push((*i, lx, *y, !right, col[usize::from(right)]));
                    slot_y.insert(placed[*i].label.clone(), y + bh / 2.0);
                }
                if hidden > 0 {
                    let y = pos.last().map_or(pad, |p| p.1 + bh + 2.0);
                    mores.push((hidden, lx, y, !right));
                }
            }
        }
        for &(i, lx, y, flush_right, lw) in &spots_l {
            let p = placed[i];
            let target = Target::Place(p.label.clone());
            let (a, b) = &labels[i];
            if under {
                // One legend line: number, name, connections.
                let lit = app.is_sel(&target) || app.is_hover(&target);
                let used = labels::legend_line(
                    out,
                    lx,
                    y,
                    lw,
                    nums[i].unwrap_or(0),
                    a,
                    &p.connections.to_string(),
                    Cut::Place,
                    if lit { t.strong } else { t.fg },
                    t.muted,
                );
                let (sx, sy) = labels::legend_swatch(out, lx, y, a);
                pen::swatch(cr, sx, sy, main_colour(app, &m, p, &t));
                let rect = (lx - 4.0, y - 2.0, used + 8.0, row);
                out.hit(target.clone(), Shape::Rect(rect.0, rect.1, rect.2, rect.3));
                if app.is_focus(&target) {
                    pen::focus_rect(cr, rect.0, rect.1, rect.2, rect.3, t.accent);
                }
                continue;
            }
            pen::fit(a, lw, Cut::Place);
            pen::fit(b, lw - pen::SWATCH - 4.0, Cut::Count);
            let (aw, ah) = pen::size(a);
            let (bw, _) = pen::size(b);
            let x_of = |tw: f64| if flush_right { lx - tw } else { lx };
            let lit = app.is_sel(&target) || app.is_hover(&target);
            let ink = app.blend(|sel| match sel {
                Some(Target::Place(l)) if *l == p.label => t.strong,
                _ => t.fg,
            });
            // On the far side the label stays, dimmed.
            let near = nears[i];
            let dim = |c: crate::theme::Rgb| c.mix(t.border, 0.55 * (1.0 - near));
            out.text(a, x_of(aw), y, dim(if lit { t.strong } else { ink }));
            out.text(b, x_of(bw), y + ah, dim(t.muted));
            // The program line's colour, on the label's outer side.
            let (_, bh2) = pen::size(b);
            let sy = y + ah + bh2 / 2.0 - pen::SWATCH / 2.0;
            let sx = if flush_right {
                x_of(bw) - pen::SWATCH - 4.0
            } else {
                lx + bw + 4.0
            };
            pen::swatch(cr, sx, sy, dim(main_colour(app, &m, p, &t)));

            // Dashed leader from the place to its label, only while the
            // place faces us (not when the labels are listed below).
            let (sx, sy) = spots[i];
            if !under && shown[i] > 0.01 {
                let ex = if flush_right { lx + 8.0 } else { lx - 8.0 };
                pen::set_a(cr, if lit { t.mid } else { t.border }, shown[i]);
                cr.set_line_width(1.0);
                cr.set_dash(&[2.0, 3.0], 0.0);
                cr.move_to(sx, sy);
                cr.line_to(ex, y + ah * 0.55);
                let _ = cr.stroke();
                cr.set_dash(&[], 0.0);
            }

            let bw_max = aw.max(bw);
            let rect = (x_of(bw_max) - 4.0, y - 2.0, bw_max + 8.0, bh + 4.0);
            out.hit(target.clone(), Shape::Rect(rect.0, rect.1, rect.2, rect.3));
            if app.is_focus(&target) {
                pen::focus_rect(
                    cr,
                    rect.0 - 2.0,
                    rect.1 - 2.0,
                    rect.2 + 4.0,
                    rect.3 + 4.0,
                    t.accent,
                );
            }
        }
        // "+N more" opens the list of every place.
        for (n, x, y, flush_right) in mores {
            let l = pen::text(&out.pc, &format!("+{n} more"), 0.6, false);
            let (tw, th) = pen::size(&l);
            let lx = if flush_right { x - tw } else { x };
            out.text(&l, lx, y, t.muted);
            out.link(
                Shape::Rect(lx - 4.0, y - 2.0, tw + 8.0, th + 4.0),
                super::inspector::Cmd::OpenPlaces,
            );
        }
        // Where each number goes: up and to the right of its dot, unless
        // places crowd; then away from its neighbours (and from home), and
        // pushed clear of the other numbers.
        let mut marks: Vec<Option<(f64, f64)>> = vec![None; placed.len()];
        {
            const REACH: f64 = 30.0;
            const OUT: f64 = 13.0;
            const CLEAR: f64 = 13.0;
            let mut pts: Vec<(f64, f64)> = (0..placed.len())
                .filter(|i| shown[*i] > 0.5)
                .map(|i| spots[i])
                .collect();
            if let Some(hv) = home
                && hv[2] > 0.0
            {
                pts.push(pr.scr(hv, 1.0));
            }
            for i in 0..placed.len() {
                if nums[i].is_none() || shown[i] <= 0.5 {
                    continue;
                }
                let (x, y) = spots[i];
                let (mut ax, mut ay) = (0.0, 0.0);
                for &(qx, qy) in &pts {
                    let (dx, dy) = (x - qx, y - qy);
                    let d = dx.hypot(dy);
                    if d > 0.5 && d < REACH {
                        let k = (1.0 - d / REACH) / d;
                        ax += dx * k;
                        ay += dy * k;
                    }
                }
                let a = ax.hypot(ay);
                let (ux, uy) = if a > 0.05 {
                    (ax / a, ay / a)
                } else {
                    (0.74, -0.67)
                };
                marks[i] = Some((x + ux * OUT, y + uy * OUT));
            }
            for _ in 0..6 {
                for i in 0..marks.len() {
                    for j in (i + 1)..marks.len() {
                        let (Some(a), Some(b)) = (marks[i], marks[j]) else {
                            continue;
                        };
                        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
                        let d = dx.hypot(dy);
                        if d >= CLEAR {
                            continue;
                        }
                        // Stacked exactly: part them along a fixed line.
                        let (ux, uy) = if d > 0.01 {
                            (dx / d, dy / d)
                        } else {
                            (1.0, 0.0)
                        };
                        let push = (CLEAR - d) / 2.0;
                        marks[i] = Some((a.0 - ux * push, a.1 - uy * push));
                        marks[j] = Some((b.0 + ux * push, b.1 + uy * push));
                    }
                }
            }
        }
        // A dot for each place on the near side; nothing on the rim.
        for (i, p) in placed.iter().enumerate() {
            let near = shown[i];
            if near <= 0.01 {
                continue;
            }
            let target = Target::Place(p.label.clone());
            let (x, y) = spots[i];
            let lit = app.is_sel(&target) || app.is_hover(&target);
            if let (Some(n), Some((mx, my))) = (nums[i], marks[i]) {
                labels::legend_mark(out, mx, my, n, if lit { t.strong } else { t.muted });
            }
            let _ = lit;
            pen::set_a(cr, place_colour(app, &m, p, &target, &t), near);
            cr.arc(x, y, 3.5, 0.0, 2.0 * PI);
            let _ = cr.fill();
            if near > 0.5 {
                out.hit(target, Shape::Circle(x, y, 11.0));
            }
        }

        if let Some(hv) = home
            && hv[2] > 0.0
        {
            let (x, y) = pr.scr(hv, 1.0);
            pen::set(cr, t.strong);
            cr.set_line_width(1.0);
            cr.arc(x, y, 9.0, 0.0, 2.0 * PI);
            let _ = cr.stroke();
            cr.arc(x, y, 3.5, 0.0, 2.0 * PI);
            let _ = cr.fill();
        }

        // Only when the view is not the home view: a quiet way back.
        self.home_btn.set(None);
        if self.away_from_home() && self.turn.get().is_none_or(|t| !t.3) {
            // In a corner, never over the globe: the longest wording whose
            // box stays clear of the disc of the globe.
            let clear = |bx: f64, by: f64, tw: f64, th: f64| {
                let nx = cx.clamp(bx, bx + tw);
                let ny = cy.clamp(by, by + th);
                (nx - cx).hypot(ny - cy) > base_r + 4.0
            };
            // The recentre icon, then the longest wording that fits.
            let gs = 12.0;
            for words in ["home view · 0", "home · 0", "0"] {
                let l = pen::text(&out.pc, words, 0.6, false);
                let (lw, th) = pen::size(&l);
                let tw = gs + 4.0 + lw;
                let (bx, by) = if under {
                    (w - PAD - tw, PAD)
                } else {
                    (w - PAD - tw, h - PAD - th)
                };
                if !clear(bx, by, tw, th) {
                    continue;
                }
                pen::set(cr, t.muted);
                super::glyph::draw_logical(
                    cr,
                    super::glyph::Glyph::Recentre,
                    bx,
                    by + (th - gs) / 2.0,
                    gs,
                );
                out.text(&l, bx + gs + 4.0, by, t.muted);
                self.home_btn
                    .set(Some((bx - 4.0, by - 2.0, tw + 8.0, th + 4.0)));
                break;
            }
        }
        cr.restore().ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn land_grid_has_continents() {
        let n = land_dots().len();
        assert!(n > 1000, "only {n} land dots");
    }

    #[test]
    fn demo_view_matches_the_mockup_roughly() {
        let (lat, lon) = auto_centre(&crate::model::demo());
        assert!(
            (lat.to_degrees() - 42.0).abs() < 15.0,
            "lat {}",
            lat.to_degrees()
        );
        assert!(
            (lon.to_degrees() + 20.0).abs() < 25.0,
            "lon {}",
            lon.to_degrees()
        );
    }
}
