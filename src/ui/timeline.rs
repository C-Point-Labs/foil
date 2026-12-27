//! The last 24 hours: connection bars per bucket (gaps where Foil was not
//! running), one lane per open port, scans, signature updates and "now".

use super::attention::port_groups;
use super::canvas::{Out, Painter, Shape, pen, within};
use super::text::clock;
use super::{App, Target};
use gtk::cairo;
use std::cell::Cell;
use std::f64::consts::TAU;

const DAY: f64 = 24.0 * 3600.0;
const BARS: f64 = 60.0;

/// The time bucket `i` stands for: its middle, in seconds since 1970.
pub fn bucket_time(tl: &crate::model::Timeline, now: u64, i: usize) -> u64 {
    let ago = (tl.connections.len().saturating_sub(1 + i)) as u64 * tl.bucket_secs;
    now.saturating_sub(ago + tl.bucket_secs / 2)
}

/// The bucket that holds time `t`, while it is within the timeline.
pub fn bucket_at(tl: &crate::model::Timeline, now: u64, t: u64) -> Option<usize> {
    if t > now || tl.bucket_secs == 0 {
        return None;
    }
    let back = ((now - t) / tl.bucket_secs) as usize;
    tl.connections.len().checked_sub(1 + back)
}

/// When a scan ran, in seconds since 1970: its key on the timeline.
pub fn scan_time(now: u64, s: &crate::model::ScanEvent) -> u64 {
    now.saturating_sub(s.ago_secs)
}

/// The scan that ran at `t`.
pub fn scan_at(m: &crate::model::Model, t: u64) -> Option<usize> {
    m.timeline
        .scans
        .iter()
        .position(|s| scan_time(m.now, s) == t)
}

/// The busiest bucket (first of the busiest run).
pub fn peak(c: &[Option<u32>]) -> Option<usize> {
    let max = c.iter().flatten().max()?;
    if *max == 0 {
        return None;
    }
    c.iter().position(|v| *v == Some(*max))
}

/// The run of buckets equal to the peak, as an inclusive range.
fn peak_run(c: &[Option<u32>]) -> Option<(usize, usize)> {
    let p = peak(c)?;
    let max = c[p];
    let mut e = p;
    while e + 1 < c.len() && c[e + 1] == max {
        e += 1;
    }
    Some((p, e))
}

pub struct Timeline;

thread_local! {
    static LINE: Cell<f64> = const { Cell::new(15.0) };
}

/// How far the lane of what Foil did stands above the scans.
const FOIL: f64 = 18.0;

/// The most lanes the fixed timeline track gives full spacing: more than
/// these squeeze into the same room. Fewer take only their own, and the
/// stage above gets the rest.
const FIT_LANES: usize = 5;

thread_local! {
    /// The height the timeline was last drawn at (rows squeeze to fit it).
    static DRAWN_H: std::cell::Cell<f64> = const { std::cell::Cell::new(f64::INFINITY) };
}

/// How many ports have a lane now. Asked while the window is measured,
/// which is never the moment to insist on numbers that are being written:
/// then it is as many as a window that fits shows at most.
fn lanes_now() -> usize {
    super::SELF
        .with(|s| s.borrow().upgrade())
        .and_then(|a| a.model.try_borrow().ok().map(|m| port_groups(&m).len()))
        .unwrap_or(FIT_LANES)
}

fn rows(n_lanes: usize) -> (f64, f64, f64, f64, f64) {
    rows_in(n_lanes, DRAWN_H.with(|h| h.get()))
}

/// Where everything goes for `n_lanes` port lanes, squeezing the lanes
/// when the track is not tall enough (it has a fixed height when the
/// drawings fill the window).
fn rows_in(n_lanes: usize, h: f64) -> (f64, f64, f64, f64, f64) {
    let lh = LINE.with(|l| l.get());
    let full = lh.max(15.0);
    // base + 22 + (n-1)*row + 20 + 20 + 18 + lh + 4 <= h
    let fixed = lh + 4.0 + BARS + 22.0 + 40.0 + FOIL + 18.0 + lh + 4.0;
    let row = if n_lanes > 1 {
        within((h - fixed) / (n_lanes - 1) as f64, 8.0, full)
    } else {
        full
    };
    let base = lh + 4.0 + BARS;
    let lanes = base + 22.0;
    // Foil's own lane stands over the scans', `FOIL` above it.
    let scans = FOIL
        + if n_lanes == 0 {
            base + 22.0
        } else {
            lanes + (n_lanes - 1) as f64 * row + 20.0
        };
    let sigs = scans + 20.0;
    (base, lanes, scans, sigs, row)
}

/// Where a port's lane is, top and bottom, in the timeline's own pixels.
pub fn lane_span(app: &App, t: &Target) -> Option<(f64, f64)> {
    let m = app.model.borrow();
    let groups = port_groups(&m);
    let k = groups.iter().position(|g| g.target() == *t)?;
    let (_, lanes_y, _, _, row) = rows(groups.len());
    let y = lanes_y + k as f64 * row;
    Some((y - row, y + row))
}

impl Painter for Timeline {
    fn height_for(&self, _width: i32) -> i32 {
        let n = lanes_now();
        let (_, _, _, sigs, _) = rows_in(n, f64::INFINITY);
        let lh = LINE.with(|l| l.get());
        (sigs + 18.0 + lh + 4.0).ceil() as i32
    }

    fn fit_height(&self) -> Option<i32> {
        let n = lanes_now();
        let (_, _, _, sigs, _) = rows_in(n.min(FIT_LANES), f64::INFINITY);
        let lh = LINE.with(|l| l.get());
        Some((sigs + 18.0 + lh + 4.0).ceil() as i32)
    }

    fn draw(&self, app: &App, cr: &cairo::Context, w: f64, h: f64, out: &mut Out) {
        DRAWN_H.with(|d| d.set(h));
        // The timeline's words stand on its own ground, beside its marks.
        out.bare = true;
        let m = app.model.borrow();
        let t = app.tones.get();
        let tl = &m.timeline;
        let pc = out.pc.clone();
        let small = |s: &str| pen::text(&pc, s, 0.68, false);
        let lh = pen::size(&small("0")).1;
        LINE.with(|l| l.set(lh));
        let groups = port_groups(&m);
        let (base, lanes_y, scans_y, sigs_y, row) = rows(groups.len());

        let lane_labels: Vec<_> = groups
            .iter()
            .map(|g| small(&format!("{} {}", g.port, g.program)))
            .collect();
        let fixed = [small("connections"), small("scans"), small("signatures")];
        let foil_label = small("foil");
        let widest = lane_labels
            .iter()
            .chain(fixed.iter())
            .map(|l| pen::size(l).0)
            .fold(0.0, f64::max);
        let lc = within(widest, 60.0, w * 0.35);
        let x0 = lc + 12.0;
        let x1 = w - 20.0;
        let pw = (x1 - x0).max(10.0);
        let at = |ago: f64| x0 + (1.0 - (ago / DAY).clamp(0.0, 1.0)) * pw;
        let right_at = |l: &gtk::pango::Layout, y: f64, out: &mut Out, c| {
            pen::cap(l, lc);
            out.text(l, lc - pen::size(l).0, y - lh / 2.0, c);
        };
        right_at(&fixed[0], base - BARS / 2.0 - 8.0, out, t.muted);

        // Connection bars, grouped so a bar is never thinner than ~1 px.
        let n = tl.connections.len().max(1);
        let span = (n as f64 * tl.bucket_secs as f64).min(DAY);
        let step = pw * span / DAY / n as f64;
        let group = (2.5 / step).ceil().max(1.0) as usize;
        let max = tl
            .connections
            .iter()
            .flatten()
            .max()
            .copied()
            .unwrap_or(0)
            .max(1) as f64;
        let run = peak_run(&tl.connections);
        let bar_w = (step * group as f64 * 0.5).max(1.0);
        let x_of = |i: usize| {
            let ago = (n - 1 - i) as f64 * tl.bucket_secs as f64;
            at(ago) - step / 2.0
        };
        let peak_t = run.map(|(p, _)| app.bucket_target(p));
        let mut present_runs: Vec<(f64, f64, bool)> = Vec::new();
        let mut i = 0;
        while i < n {
            let end = (i + group).min(n);
            let slice = &tl.connections[i..end];
            let v = slice.iter().flatten().max().copied();
            let xa = x_of(i) - step / 2.0;
            let xb = x_of(end - 1) + step / 2.0;
            let present = v.is_some();
            match present_runs.last_mut() {
                Some(r) if r.2 == present => r.1 = xb,
                _ => present_runs.push((xa, xb, present)),
            }
            if let Some(v) = v {
                let in_peak = run.is_some_and(|(a, b)| i <= b && end > a);
                let idx = i + slice.iter().position(|x| *x == Some(v)).unwrap_or(0);
                let tg = if in_peak {
                    peak_t.clone().unwrap_or_else(|| app.bucket_target(idx))
                } else {
                    app.bucket_target(idx)
                };
                let sel = app.is_sel(&tg);
                // Brighter when selected or hovered; the colours stay.
                let lift = if sel {
                    0.45
                } else if app.is_hover(&tg) {
                    0.25
                } else {
                    0.0
                };
                let x = (xa + xb) / 2.0;
                let bh = (v as f64 / max * BARS).max(if v > 0 { 1.0 } else { 0.0 });
                if bh > 0.0 {
                    // Stacked by program, the largest at the bottom.
                    let mut parts: Vec<(crate::theme::Rgb, u32, bool)> = split(tl, idx)
                        .into_iter()
                        .map(|(p, n)| {
                            let c = if p == "other" {
                                app.cats.borrow().other
                            } else {
                                app.program_colour(&m, &p)
                            };
                            let dim = app.dimmed(std::slice::from_ref(&p));
                            (c, n, dim)
                        })
                        .collect();
                    if parts.is_empty() {
                        parts.push((t.bars, v, app.hl.borrow().is_some()));
                    }
                    let total: u32 = parts.iter().map(|p| p.1).sum::<u32>().max(1);
                    cr.set_line_width(bar_w);
                    let mut y0 = base;
                    for (c, n, dim) in parts {
                        let seg = bh * n as f64 / total as f64;
                        let mut c = c.mix(t.strong, lift);
                        if dim {
                            c = c.mix(t.bg, 0.75);
                        }
                        pen::set(cr, c);
                        cr.move_to(x, y0);
                        cr.line_to(x, y0 - seg);
                        let _ = cr.stroke();
                        y0 -= seg;
                    }
                }
                let _ = in_peak;
                out.hit(tg, Shape::Rect(xa, base - BARS - 4.0, xb - xa, BARS + 6.0));
            }
            i = end;
        }
        // The baseline: solid where Foil was running, dotted where it was not.
        cr.set_line_width(1.0);
        for (a, b, present) in &present_runs {
            if *present {
                pen::set(cr, t.hair);
                cr.set_dash(&[], 0.0);
            } else {
                pen::set(cr, t.mid);
                cr.set_dash(&[1.0, 3.0], 0.0);
            }
            cr.move_to(*a, base + 0.5);
            cr.line_to(*b, base + 0.5);
            let _ = cr.stroke();
        }
        cr.set_dash(&[], 0.0);
        if let (Some((a, b)), Some(tg)) = (run, peak_t.clone()) {
            let v = tl.connections[a].unwrap_or(0);
            let l = small(&v.to_string());
            let x = (x_of(a) + x_of(b)) / 2.0;
            let (lw, _) = pen::size(&l);
            let ink = if app.is_sel(&tg) { t.strong } else { t.fg };
            out.text(
                &l,
                within(x - lw / 2.0, 0.0, w - lw),
                base - BARS - lh - 2.0,
                ink,
            );
            if app.is_focus(&tg) {
                let xa = x_of(a) - step;
                let xb = x_of(b) + step;
                pen::focus_rect(
                    cr,
                    xa - 3.0,
                    base - BARS - lh - 4.0,
                    xb - xa + 6.0,
                    BARS + lh + 8.0,
                    t.accent,
                );
            }
            // The run is one target; put its hit first so it wins.
            out.hits.insert(
                0,
                (
                    tg,
                    Shape::Rect(
                        x_of(a) - step,
                        base - BARS - lh - 4.0,
                        x_of(b) - x_of(a) + 2.0 * step,
                        BARS + lh + 8.0,
                    ),
                ),
            );
        }

        // One lane per program open to the network (tcp and udp together),
        // from when it opened.
        for (k, (p, l)) in groups.iter().zip(&lane_labels).enumerate() {
            let y = lanes_y + k as f64 * row;
            let tg = p.target();
            let sel = app.is_sel(&tg);
            let bg = app.blend(|s| if s == Some(&tg) { t.sub } else { t.bg });
            let bg = if app.is_hover(&tg) && !sel {
                t.hover
            } else {
                bg
            };
            if bg != t.bg {
                pen::area(cr, bg);
                cr.rectangle(0.0, y - row / 2.0, w, row);
                let _ = cr.fill();
            }
            let tone = if p.expected { t.mid } else { t.warn };
            let ink = if sel {
                t.strong
            } else if p.expected {
                t.muted
            } else {
                t.warn
            };
            // Squeezed lanes keep their line; their names would overlap,
            // so they show only on hover (the tooltip names the lane).
            if row >= lh - 1.0 || sel || app.is_hover(&tg) {
                right_at(l, y, out, ink);
            }
            let xs = at(p.open_for_secs as f64);
            pen::set(cr, tone);
            cr.set_line_width(3.0);
            cr.move_to(xs, y);
            cr.line_to(x1, y);
            let _ = cr.stroke();
            cr.arc(xs, y, 3.5, 0.0, TAU);
            let _ = cr.fill();
            out.hit(tg.clone(), Shape::Rect(0.0, y - row / 2.0, w, row));
            if app.is_focus(&tg) {
                pen::focus_rect(cr, 1.0, y - row / 2.0, w - 3.0, row - 1.0, t.accent);
            }
        }

        // Scans.
        right_at(&fixed[1], scans_y, out, t.muted);
        pen::set(cr, t.hair);
        cr.set_line_width(1.0);
        cr.move_to(x0, scans_y + 0.5);
        cr.line_to(x1, scans_y + 0.5);
        let _ = cr.stroke();
        // Scans close together are one marker with a count, never a smear.
        let mut order: Vec<usize> = (0..tl.scans.len()).collect();
        order.sort_by(|a, b| tl.scans[*b].ago_secs.cmp(&tl.scans[*a].ago_secs));
        let mut groups: Vec<(f64, Vec<usize>)> = Vec::new();
        for k in order {
            let x = at(tl.scans[k].ago_secs as f64);
            match groups.last_mut() {
                Some((gx, members)) if (x - *gx).abs() < 14.0 => members.push(k),
                _ => groups.push((x, vec![k])),
            }
        }
        for (x, members) in &groups {
            let x = *x;
            // The newest scan in the group stands for it, unless another
            // member is the one selected.
            let k = members
                .iter()
                .copied()
                .find(|k| app.is_sel(&Target::Scan(scan_time(m.now, &tl.scans[*k]))))
                .unwrap_or(*members.last().unwrap_or(&0));
            let tg = Target::Scan(scan_time(m.now, &tl.scans[k]));
            let bad = members.iter().any(|k| tl.scans[*k].threats > 0);
            let fill = if bad {
                t.bad
            } else if app.is_sel(&tg) {
                t.strong
            } else {
                t.bg
            };
            cr.arc(x, scans_y, 5.0, 0.0, TAU);
            if fill == t.bg {
                pen::area(cr, fill);
            } else {
                pen::set(cr, fill);
            }
            let _ = cr.fill_preserve();
            pen::set(
                cr,
                if bad {
                    t.bad
                } else if app.is_hover(&tg) {
                    t.strong
                } else {
                    t.fg
                },
            );
            cr.set_line_width(1.5);
            let _ = cr.stroke();
            if members.len() > 1 {
                let n = small(&format!("{}", members.len()));
                out.text(&n, x + 8.0, scans_y - pen::size(&n).1 - 1.0, t.muted);
            }
            out.hit(
                tg.clone(),
                Shape::Rect(x - 12.0, scans_y - 10.0, 24.0, 20.0),
            );
            if app.is_focus(&tg) {
                pen::focus_rect(cr, x - 9.0, scans_y - 9.0, 18.0, 18.0, t.accent);
            }
        }

        // What Foil did: a mark each, the record read along the day. Marks
        // that would touch are one, the gravest of them in front.
        let foil_y = scans_y - FOIL;
        let all = Target::Activity;
        right_at(
            &foil_label,
            foil_y,
            out,
            if app.is_hover(&all) || app.is_sel(&all) {
                t.strong
            } else {
                t.muted
            },
        );
        out.hit(all, Shape::Rect(0.0, foil_y - 8.0, lc + 4.0, 16.0));
        pen::set(cr, t.hair);
        cr.set_line_width(1.0);
        cr.move_to(x0, foil_y.round() + 0.5);
        cr.line_to(x1, foil_y.round() + 0.5);
        let _ = cr.stroke();
        let grave = |l: crate::status::Level| match l {
            crate::status::Level::Bad => 2,
            crate::status::Level::Warn => 1,
            crate::status::Level::Ok => 0,
        };
        let mut marks: Vec<(f64, Vec<&crate::model::Did>)> = Vec::new();
        let mut did: Vec<_> = (m.activity.iter())
            .filter(|d| d.time <= m.now && (m.now - d.time) as f64 <= DAY)
            .collect();
        did.sort_by_key(|d| d.time);
        for d in did {
            let x = at((m.now - d.time) as f64);
            match marks.last_mut() {
                Some((gx, members)) if (x - *gx).abs() < 9.0 => members.push(d),
                _ => marks.push((x, vec![d])),
            }
        }
        for (x, members) in &marks {
            let picked = members
                .iter()
                .find(|d| app.is_sel(&Target::Did(d.time)))
                .or_else(|| members.iter().max_by_key(|d| (grave(d.level), d.time)));
            let Some(d) = picked else { continue };
            let tg = Target::Did(d.time);
            let lit = app.is_sel(&tg) || app.is_hover(&tg);
            let ink = match d.level {
                crate::status::Level::Bad => t.bad,
                crate::status::Level::Warn => t.warn,
                crate::status::Level::Ok if lit => t.strong,
                crate::status::Level::Ok => t.fg,
            };
            let r = if lit { 3.5 } else { 2.5 };
            cr.rectangle(x - r, foil_y - r, 2.0 * r, 2.0 * r);
            pen::set(cr, ink);
            let _ = cr.fill();
            if members.len() > 1 {
                let n = small(&format!("{}", members.len()));
                out.text(&n, x + 6.0, foil_y - pen::size(&n).1 - 1.0, t.muted);
            }
            out.hit(tg.clone(), Shape::Rect(x - 8.0, foil_y - 8.0, 16.0, 16.0));
            if app.is_focus(&tg) || app.is_sel(&tg) {
                pen::focus_rect(cr, x - 7.0, foil_y - 7.0, 14.0, 14.0, t.accent);
            }
        }

        // Signature updates.
        right_at(&fixed[2], sigs_y, out, t.muted);
        let st = Target::Signatures;
        let lit = app.is_sel(&st) || app.is_hover(&st);
        pen::set(cr, if lit { t.strong } else { t.muted });
        cr.set_line_width(1.0);
        for ago in &tl.signature_updates {
            let x = at(*ago as f64).round() + 0.5;
            cr.move_to(x, sigs_y - 3.5);
            cr.line_to(x, sigs_y + 3.5);
        }
        let _ = cr.stroke();
        if !tl.signature_updates.is_empty() {
            out.hit(st.clone(), Shape::Rect(0.0, sigs_y - 7.0, w, 14.0));
            if app.is_focus(&st) {
                pen::focus_rect(cr, 1.0, sigs_y - 7.0, w - 3.0, 14.0, t.accent);
            }
        }

        // Now, and the hours.
        pen::set(cr, t.mid);
        cr.set_line_width(1.0);
        cr.move_to(x1.round() + 0.5, base - BARS - 2.0);
        cr.line_to(x1.round() + 0.5, sigs_y + 8.0);
        let _ = cr.stroke();
        let ly = sigs_y + 16.0;
        let now = small("now");
        let (nw, _) = pen::size(&now);
        out.text(&now, x1 - nw, ly, t.strong);
        let sample = pen::size(&small("00:00")).0;
        let every = if pw / 4.0 > sample * 1.8 { 1 } else { 2 };
        for k in (0..4).step_by(every) {
            let ago = DAY - k as f64 * DAY / 4.0;
            let l = small(&clock(ago as u64));
            let (lw, _) = pen::size(&l);
            let x = at(ago) - lw / 2.0;
            if x + lw < x1 - nw - 8.0 {
                out.text(&l, x.max(0.0), ly, t.muted);
            }
        }
    }
}

/// Bucket `i`'s connections by program, busiest first; "other" last.
pub fn split(tl: &crate::model::Timeline, i: usize) -> Vec<(String, u32)> {
    let Some(row) = tl.by_program.get(i) else {
        return Vec::new();
    };
    let mut named: Vec<(String, u32)> = tl
        .programs
        .iter()
        .zip(row)
        .filter(|(_, n)| **n > 0)
        .map(|(p, n)| (p.clone(), *n))
        .collect();
    named.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if let Some(o) = row.get(tl.programs.len()).filter(|n| **n > 0) {
        named.push(("other".into(), *o));
    }
    named
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peak_ignores_gaps_and_finds_the_run() {
        let c = vec![None, Some(3), Some(9), Some(9), None, Some(2)];
        assert_eq!(peak(&c), Some(2));
        assert_eq!(peak_run(&c), Some((2, 3)));
        assert_eq!(peak(&[None, None]), None);
        assert_eq!(peak(&[Some(0)]), None);
    }

    #[test]
    fn the_height_asked_for_has_room_for_every_name() {
        for lh in [11.0, 13.0, 15.0, 17.0, 20.0, 26.0, 34.0] {
            LINE.with(|l| l.set(lh));
            let h = Timeline.fit_height().unwrap_or(0) as f64;
            for n in 1..=FIT_LANES {
                let row = rows_in(n, h).4;
                assert!(row >= lh - 1.0, "{n} lanes, letters {lh} high: {row}");
            }
        }
    }
}
