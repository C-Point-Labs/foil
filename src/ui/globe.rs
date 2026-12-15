//! The Network globe: an orthographic globe with land as a dot grid, a ring
//! at home, one lifted great-circle arc per place, and labels in two
//! collision-free columns beside it. Drag rotates, scroll zooms.

use super::canvas::{Out, Painter, Shape, pen};
use super::labels::{self, Below, GAP, LINES, PAD, STEP, Sides, below, busiest, stack};
use super::{App, Target};
use crate::land;
use crate::model::{GeoPoint, Model};
use gtk::cairo;
use std::cell::Cell;
use std::f64::consts::PI;
use std::sync::OnceLock;

#[derive(Default)]
pub struct Globe {
    /// The view centre after the user dragged, (lat, lon) in radians.
    view: Cell<Option<(f64, f64)>>,
    zoom: Cell<f64>,
    radius: Cell<f64>,
    auto: Cell<(f64, f64)>,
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

/// The great circle from `a` to `b`, lifted off the surface towards its middle.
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
            let lift = 1.0 + (0.05 + 0.3 * ang / PI) * (PI * t).sin();
            (v, lift)
        })
        .collect()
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
        labels::height(width as f64, n, bh, lh)
    }

    fn drag(&self, dx: f64, dy: f64) -> bool {
        let r = self.radius.get().max(40.0);
        let (lat, lon) = self.view.get().unwrap_or(self.auto.get());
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

    fn draw(&self, app: &App, cr: &cairo::Context, w: f64, h: f64, out: &mut Out) {
        let m = app.model.borrow();
        let t = app.tones.get();
        let pad = 6.0;
        self.auto.set(auto_centre(&m));
        let (lat0, lon0) = self.view.get().unwrap_or(self.auto.get());
        let zoom = if self.zoom.get() == 0.0 {
            1.0
        } else {
            self.zoom.get()
        };

        // Labels first: their width decides how the globe and columns share
        // the width (see `labels`).
        let placed: Vec<_> = m.places.iter().filter(|p| p.at.is_some()).collect();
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
        // Which column each label goes in: the side of the globe it is on.
        let unit = Proj::new(lat0, lon0, 0.0, 0.0, 1.0);
        let on_right: Vec<bool> = placed
            .iter()
            .map(|p| unit.vec(p.at.unwrap_or(GeoPoint { lat: 0.0, lon: 0.0 }))[0] > 0.0)
            .collect();
        let widest = |right: bool| {
            labels
                .iter()
                .zip(&on_right)
                .filter(|(_, r)| **r == right)
                .map(|((a, b), _)| pen::size(a).0.max(pen::size(b).0))
                .fold(0.0f64, f64::max)
        };
        let under = below(w);
        let (base_r, cx, cy, cols) = if under {
            let b = Below::new(w);
            (b.r, b.cx, b.cy, [0.0, 0.0])
        } else {
            let sd = Sides::new(
                w,
                ((h - 2.0 * pad) / 2.0).max(30.0),
                [widest(false), widest(true)],
            );
            (sd.r, sd.cx, h / 2.0, sd.col)
        };
        let r = base_r * zoom;
        self.radius.set(r);
        let pr = Proj::new(lat0, lon0, cx, cy, r);
        let s = (base_r / 230.0).max(0.45);

        cr.save().ok();
        cr.rectangle(0.0, 0.0, w, h);
        cr.clip();

        // Sphere, graticule, land.
        cr.arc(cx, cy, r, 0.0, 2.0 * PI);
        pen::set(cr, t.sphere);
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

        // Where each place lands on screen; far-side places sit on the rim.
        let spots: Vec<(f64, f64, bool)> = placed
            .iter()
            .map(|p| {
                let v = pr.vec(p.at.unwrap_or(GeoPoint { lat: 0.0, lon: 0.0 }));
                if v[2] >= 0.0 {
                    let (x, y) = pr.scr(v, 1.0);
                    (x, y, true)
                } else {
                    let l = v[0].hypot(v[1]).max(1e-6);
                    let (x, y) = pr.scr([v[0] / l, v[1] / l, 0.0], 1.0);
                    (x, y, false)
                }
            })
            .collect();

        // Arcs.
        let home = m.home.map(|g| (pr.vec(g), g));
        if let Some((hv, _)) = home {
            for (i, p) in placed.iter().enumerate() {
                let target = Target::Place(p.label.clone());
                let mut colour = app.blend(|sel| match sel {
                    Some(Target::Place(l)) if *l == p.label => t.strong,
                    Some(Target::Place(_)) => t.border,
                    _ => t.muted,
                });
                if app.is_hover(&target) && !app.is_sel(&target) {
                    colour = colour.mix(t.strong, 0.6);
                }
                pen::set(cr, colour);
                cr.set_line_width((1.0 + (p.connections as f64 / 9.0).min(2.0)) * s.max(0.75));
                cr.set_line_cap(cairo::LineCap::Round);
                let pts = arc_points(hv, pr.vec(p.at.unwrap_or(GeoPoint { lat: 0.0, lon: 0.0 })));
                let grow = app.arc_progress(&p.label);
                let last = ((pts.len() - 1) as f64 * grow).ceil() as usize;
                let mut down = false;
                for (j, (v, k)) in pts.iter().enumerate().take(last + 1) {
                    let visible = v[2] > 0.0 || k * v[0].hypot(v[1]) > 1.0;
                    let (x, y) = pr.scr(*v, *k);
                    if visible && down {
                        cr.line_to(x, y);
                    } else if visible {
                        cr.move_to(x, y);
                    }
                    down = visible;
                    let _ = j;
                }
                let _ = cr.stroke();
                let _ = i;
            }
        }

        // Where each shown label goes: (index, x, y, right-aligned?, width).
        let mut spots_l: Vec<(usize, f64, f64, bool, f64)> = Vec::new();
        let mut mores: Vec<(usize, f64, f64, bool)> = Vec::new();
        if under {
            let b = Below::new(w);
            let weights: Vec<u64> = placed.iter().map(|p| p.connections as u64).collect();
            let (order, hidden) = busiest(&weights);
            for (k, &i) in order.iter().enumerate() {
                let (x, y) = b.cell(k, bh);
                spots_l.push((i, x, y, false, b.col_w));
            }
            if hidden > 0 {
                let rows = order.len().div_ceil(b.cols) as f64;
                mores.push((hidden, PAD, b.top + rows * (bh + STEP), false));
            }
        } else {
            for right in [false, true] {
                let items: Vec<(usize, f64, u64)> = (0..placed.len())
                    .filter(|i| on_right[*i] == right)
                    .map(|i| (i, spots[i].1, placed[i].connections as u64))
                    .collect();
                if items.is_empty() {
                    continue;
                }
                let (pos, hidden) = stack(&items, bh, lh, pad, h - pad);
                let lw = cols[usize::from(right)];
                let lx = if right {
                    cx + base_r + GAP
                } else {
                    cx - base_r - GAP
                };
                for (i, y) in &pos {
                    spots_l.push((*i, lx, *y, !right, lw));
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
            pen::cap(a, lw);
            pen::cap(b, lw);
            let (aw, ah) = pen::size(a);
            let (bw, _) = pen::size(b);
            let x_of = |tw: f64| if flush_right { lx - tw } else { lx };
            let lit = app.is_sel(&target) || app.is_hover(&target);
            let ink = app.blend(|sel| match sel {
                Some(Target::Place(l)) if *l == p.label => t.strong,
                _ => t.fg,
            });
            out.text(a, x_of(aw), y, if lit { t.strong } else { ink });
            out.text(b, x_of(bw), y + ah, t.muted);

            // Dashed leader from the dot to the label (not when listed below).
            let (sx, sy, _) = spots[i];
            if !under {
                let ex = if flush_right { lx + 8.0 } else { lx - 8.0 };
                pen::set(cr, if lit { t.mid } else { t.border });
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
            out.hit(target.clone(), Shape::Circle(sx, sy, 11.0));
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
        for (n, x, y, flush_right) in mores {
            let l = pen::text(&out.pc, &format!("+{n} more"), 0.6, false);
            let tw = pen::size(&l).0;
            out.text(&l, if flush_right { x - tw } else { x }, y, t.muted);
        }
        // Places hidden from a full column still get a dot and a hit area.
        for (i, p) in placed.iter().enumerate() {
            let target = Target::Place(p.label.clone());
            let (x, y, front) = spots[i];
            let lit = app.is_sel(&target) || app.is_hover(&target);
            pen::set(cr, if lit { t.strong } else { t.fg });
            cr.arc(x, y, 3.5, 0.0, 2.0 * PI);
            if front {
                let _ = cr.fill();
            } else {
                cr.set_line_width(1.0);
                let _ = cr.stroke();
            }
            if !out.hits.iter().any(|(h, _)| *h == target) {
                out.hit(target, Shape::Circle(x, y, 11.0));
            }
        }

        if let Some((hv, _)) = home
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
