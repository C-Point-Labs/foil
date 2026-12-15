//! The Files disc: folders on the inner ring sized by the square root of
//! their file count, their subfolders on the outer ring, and a tick ring of
//! about one tick per 20 files, bright where the last scan checked.

use super::canvas::{Out, Painter, Shape, pen};
use super::labels::{self, Below, GAP, LINES, PAD, STEP, Sides, below, busiest, stack};
use super::text::{files_per_tick, thousands, total_files};
use super::{App, Target};
use crate::model::{Folder, Model, ScanState, Threat};
use gtk::cairo;
use std::f64::consts::{PI, TAU};

/// Threats not yet quarantined, in folders and their subfolders.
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

pub struct Disc;

/// An annular sector; angles clockwise from twelve o'clock, in radians.
fn sector(cr: &cairo::Context, cx: f64, cy: f64, r0: f64, r1: f64, a0: f64, a1: f64) {
    cr.new_path();
    cr.arc(cx, cy, r1, a0 - PI / 2.0, a1 - PI / 2.0);
    cr.arc_negative(cx, cy, r0, a1 - PI / 2.0, a0 - PI / 2.0);
    cr.close_path();
}

fn polar(cx: f64, cy: f64, r: f64, a: f64) -> (f64, f64) {
    (cx + r * a.sin(), cy - r * a.cos())
}

struct Seg<'a> {
    folder: &'a Folder,
    a0: f64,
    a1: f64,
}

/// Inner-ring spans, sqrt-sized, with a small gap between folders.
fn spans(folders: &[Folder]) -> Vec<Seg<'_>> {
    let weight = |f: &Folder| (f.files as f64).sqrt().max(0.5);
    let total: f64 = folders.iter().map(weight).sum();
    let gap = 0.6f64.to_radians();
    let mut a = 0.0;
    folders
        .iter()
        .map(|f| {
            let span = TAU * weight(f) / total.max(1e-9);
            let s = Seg {
                folder: f,
                a0: a + gap.min(span / 4.0),
                a1: a + span - gap.min(span / 4.0),
            };
            a += span;
            s
        })
        .collect()
}

impl Painter for Disc {
    fn height_for(&self, width: i32) -> i32 {
        let n = super::SELF
            .with(|s| s.borrow().upgrade())
            .map_or(0, |a| a.model.borrow().folders.len());
        let (bh, lh) = LINES.with(|l| l.get());
        labels::height(width as f64, n, bh, lh)
    }

    fn draw(&self, app: &App, cr: &cairo::Context, w: f64, h: f64, out: &mut Out) {
        let m = app.model.borrow();
        let t = app.tones.get();
        let pad = 6.0;
        let segs = spans(&m.folders);
        let running = matches!(m.scan, ScanState::Running { .. });
        // No folder has a count yet: unknown, not zero. Shown as a quiet,
        // empty ring instead of equal slices that claim to mean something.
        let uncounted = !running && !m.folders.is_empty() && m.folders.iter().all(|f| !f.counted);

        let labels: Vec<_> = segs
            .iter()
            .map(|s| {
                (
                    pen::text(&out.pc, &s.folder.label, 0.68, true),
                    pen::text(
                        &out.pc,
                        &if !s.folder.counted {
                            "counting…".to_string()
                        } else {
                            format!("{} files", thousands(s.folder.files))
                        },
                        0.6,
                        false,
                    ),
                )
            })
            .collect();
        let more_l = pen::text(&out.pc, "+0 more", 0.6, false);
        let lh = pen::size(&more_l).1;
        let bh = labels
            .iter()
            .map(|(a, b)| pen::size(a).1 + pen::size(b).1)
            .fold(0.0, f64::max)
            .max(lh);
        LINES.with(|l| l.set((bh, lh)));
        let segs_mid: Vec<f64> = segs.iter().map(|sg| (sg.a0 + sg.a1) / 2.0).collect();
        // Right column for slices right of the vertical axis.
        let on_right: Vec<bool> = segs_mid.iter().map(|a| a.sin() >= 0.0).collect();
        let widest = |right: bool| {
            labels
                .iter()
                .zip(&on_right)
                .filter(|(_, r)| **r == right)
                .map(|((a, b), _)| pen::size(a).0.max(pen::size(b).0))
                .fold(0.0f64, f64::max)
        };
        let under = below(w);
        let (outer, cx, cy, cols) = if under {
            let b = Below::new(w);
            (b.r, b.cx, b.cy, [0.0, 0.0])
        } else {
            let sd = Sides::new(w, (h / 2.0 - pad).max(30.0), [widest(false), widest(true)]);
            (sd.r, sd.cx, h / 2.0, sd.col)
        };
        // Geometry is in units of the mock-up, where the tick ring ends at 241.
        let s = outer / 246.0;
        let r = |u: f64| u * s;

        // Tick ring: bright where checked.
        let total = total_files(&m);
        let per = files_per_tick(total);
        let n = ((total as f64 / per as f64).round() as usize).clamp(24, 720);
        let frac = app.scan_fraction();
        cr.set_line_width(s.clamp(0.8, 1.2));
        if uncounted {
            pen::set(cr, t.hair);
            cr.arc(cx, cy, r(228.0), 0.0, TAU);
            let _ = cr.stroke();
        }
        for lit in [false, true] {
            if uncounted {
                break;
            }
            pen::set(cr, if lit { t.muted } else { t.border });
            for i in 0..n {
                let a = (i as f64 + 0.5) / n as f64;
                if (a <= frac) != lit {
                    continue;
                }
                let (x0, y0) = polar(cx, cy, r(215.0), a * TAU);
                let (x1, y1) = polar(cx, cy, r(241.0), a * TAU);
                cr.move_to(x0, y0);
                cr.line_to(x1, y1);
            }
            let _ = cr.stroke();
        }

        // Folders and subfolders.
        let hit_sector = |out: &mut Out, tg: Target, r0: f64, r1: f64, a0: f64, a1: f64| {
            out.hit(tg, Shape::Sector(cx, cy, r(r0), r(r1), a0, a1));
        };
        for seg in &segs {
            let f = seg.folder;
            let ft = Target::Folder(f.path.clone());
            let bad = has_threat(f);
            let mut fill = app.blend(|sel| match sel {
                Some(Target::Folder(p)) if *p == f.path => t.fg,
                _ if bad => t.bad_dim,
                _ if uncounted => t.sub,
                _ => t.seg,
            });
            if app.is_hover(&ft) && !app.is_sel(&ft) {
                fill = fill.mix(t.fg, 0.18);
            }
            sector(cr, cx, cy, r(98.0), r(150.0), seg.a0, seg.a1);
            pen::set(cr, fill);
            let _ = cr.fill();

            let kids: Vec<(&Folder, f64, f64)> = if uncounted {
                Vec::new()
            } else if f.children.is_empty() {
                vec![(f, seg.a0, seg.a1)]
            } else {
                let sum: u64 = f.children.iter().map(|c| c.files).sum::<u64>().max(1);
                let mut b = seg.a0;
                f.children
                    .iter()
                    .map(|c| {
                        let e = b + (seg.a1 - seg.a0) * c.files as f64 / sum as f64;
                        let inset = 0.4f64.to_radians().min((e - b) / 4.0);
                        let k = (c, b + inset, e - inset);
                        b = e;
                        k
                    })
                    .collect()
            };
            for (c, a0, a1) in &kids {
                let ct = Target::Folder(c.path.clone());
                let own = !std::ptr::eq(*c, f);
                let cbad = has_threat(c);
                let mut fill = app.blend(|sel| match sel {
                    _ if cbad => t.bad,
                    Some(Target::Folder(p)) if own && *p == c.path => t.fg,
                    Some(Target::Folder(p)) if *p == f.path => t.seg_hi,
                    _ => t.sub,
                });
                if app.is_hover(&ct) && !app.is_sel(&ct) {
                    fill = fill.mix(t.fg, 0.18);
                }
                sector(cr, cx, cy, r(155.0), r(206.0), *a0, *a1);
                pen::set(cr, fill);
                let _ = cr.fill();
                // Selected: an outline too, so even a red slice shows it.
                if own && app.is_sel(&ct) {
                    sector(cr, cx, cy, r(155.0) - 1.5, r(206.0) + 1.5, *a0, *a1);
                    pen::set(cr, t.strong);
                    cr.set_line_width(1.5);
                    let _ = cr.stroke();
                }
                hit_sector(out, ct.clone(), 153.0, 208.0, *a0, *a1);
                if own && app.is_focus(&ct) {
                    sector(cr, cx, cy, r(155.0) - 2.0, r(206.0) + 2.0, *a0, *a1);
                    pen::set(cr, t.accent);
                    cr.set_line_width(1.0);
                    let _ = cr.stroke();
                }
            }
            hit_sector(out, ft.clone(), 96.0, 152.0, seg.a0, seg.a1);
            if app.is_focus(&ft) {
                sector(cr, cx, cy, r(98.0) - 2.0, r(150.0) + 2.0, seg.a0, seg.a1);
                pen::set(cr, t.accent);
                cr.set_line_width(1.0);
                let _ = cr.stroke();
            }
        }

        // Labels: a column each side, stacked near their slice's height and
        // never touching; or listed under the disc when it is narrow.
        let mut shown: Vec<(usize, f64, f64, bool, f64)> = Vec::new();
        let mut mores: Vec<(usize, f64, f64, bool)> = Vec::new();
        if under {
            let b = Below::new(w);
            let weights: Vec<u64> = segs.iter().map(|sg| sg.folder.files).collect();
            let (order, hidden) = busiest(&weights);
            for (k, &i) in order.iter().enumerate() {
                let (x, y) = b.cell(k, bh);
                shown.push((i, x, y, false, b.col_w));
            }
            if hidden > 0 {
                let rows = order.len().div_ceil(b.cols) as f64;
                mores.push((hidden, PAD, b.top + rows * (bh + STEP), false));
            }
        } else {
            for right in [false, true] {
                let items: Vec<(usize, f64, u64)> = (0..segs.len())
                    .filter(|i| on_right[*i] == right)
                    .map(|i| {
                        (
                            i,
                            polar(cx, cy, r(248.0), segs_mid[i]).1,
                            segs[i].folder.files,
                        )
                    })
                    .collect();
                if items.is_empty() {
                    continue;
                }
                let (pos, hidden) = stack(&items, bh, lh, pad, h - pad);
                let lx = if right {
                    cx + outer + GAP
                } else {
                    cx - outer - GAP
                };
                for (i, y) in &pos {
                    shown.push((*i, lx, *y, !right, cols[usize::from(right)]));
                }
                if hidden > 0 {
                    let y = pos.last().map_or(pad, |p| p.1 + bh + 2.0);
                    mores.push((hidden, lx, y, !right));
                }
            }
        }
        for &(i, x, top, flush_right, lw) in &shown {
            let sg = &segs[i];
            let f = sg.folder;
            let ft = Target::Folder(f.path.clone());
            let (a, b) = &labels[i];
            pen::cap(a, lw);
            pen::cap(b, lw);
            let (aw, ah) = pen::size(a);
            let (bw, _) = pen::size(b);
            let x_of = |tw: f64| if flush_right { x - tw } else { x };
            let lit = app.is_sel(&ft) || app.is_hover(&ft);
            out.text(a, x_of(aw), top, if lit { t.strong } else { t.fg });
            out.text(b, x_of(bw), top + ah, t.muted);
            if !under {
                let (lx0, ly0) = polar(cx, cy, r(246.0), segs_mid[i]);
                pen::set(cr, if lit { t.fg } else { t.mid });
                cr.set_line_width(1.0);
                cr.move_to(lx0, ly0);
                cr.line_to(if flush_right { x + 6.0 } else { x - 6.0 }, top + ah * 0.55);
                let _ = cr.stroke();
            }
            let bwm = aw.max(bw);
            let rect = (x_of(bwm) - 4.0, top - 2.0, bwm + 8.0, bh + 4.0);
            out.hit(ft.clone(), Shape::Rect(rect.0, rect.1, rect.2, rect.3));
            if app.is_focus(&ft) {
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

        // Sweep line while scanning.
        if running {
            let (x0, y0) = polar(cx, cy, r(92.0), frac * TAU);
            let (x1, y1) = polar(cx, cy, r(246.0), frac * TAU);
            pen::set(cr, t.accent);
            cr.set_line_width(2.0);
            cr.move_to(x0, y0);
            cr.line_to(x1, y1);
            let _ = cr.stroke();
        }

        // The centre: a number, then the longest wording that fits whole.
        let threats = open_threats(&m).len();
        let word = if threats == 1 { "threat" } else { "threats" };
        let (big, options): (String, Vec<(String, String)>) = match &m.scan {
            ScanState::Running { fraction, current } => {
                let done = fraction.map(|f| thousands((f as f64 * total as f64) as u64));
                let mut o = Vec::new();
                if let Some(d) = &done {
                    o.push((format!("{d} of {}", thousands(total)), current.clone()));
                    o.push((format!("{d} of {}", thousands(total)), String::new()));
                    o.push((format!("{d} files"), String::new()));
                }
                o.push(("scanning".into(), String::new()));
                (
                    fraction.map_or("…".into(), |f| format!("{}%", (f * 100.0).round())),
                    o,
                )
            }
            ScanState::Never => (
                "–".into(),
                vec![
                    ("not scanned".into(), "press Space".into()),
                    ("not scanned".into(), String::new()),
                ],
            ),
            _ if uncounted && threats == 0 => (
                String::new(),
                vec![
                    ("counting files…".into(), String::new()),
                    ("counting…".into(), String::new()),
                ],
            ),
            ScanState::Done { age_secs, .. } => {
                let age = super::text::ago(*age_secs);
                (
                    threats.to_string(),
                    vec![
                        (word.into(), format!("scanned {age}")),
                        (word.into(), age),
                        (word.into(), String::new()),
                    ],
                )
            }
        };
        let hole = r(98.0) * 2.0 * 0.86;
        let mut fitted = None;
        'fit: for (a, b) in &options {
            for scale in [0.6, 0.54, 0.5] {
                let la = pen::text(&out.pc, a, scale, false);
                let lb2 = pen::text(&out.pc, b, scale, false);
                if pen::size(&la).0 <= hole && pen::size(&lb2).0 <= hole {
                    fitted = Some((la, lb2));
                    break 'fit;
                }
            }
        }
        let (l1, l2) = fitted.unwrap_or_else(|| {
            (
                pen::text(&out.pc, "", 0.5, false),
                pen::text(&out.pc, "", 0.5, false),
            )
        });
        let lb = pen::text(&out.pc, &big, (1.9 * s / 0.75).clamp(1.2, 1.9), true);
        let (bw, bhh) = if big.is_empty() {
            (0.0, 0.0)
        } else {
            pen::size(&lb)
        };
        let (w1, h1) = pen::size(&l1);
        let (w2, h2) = pen::size(&l2);
        let top = cy - (bhh + h1 + h2) / 2.0;
        let big_ink = if threats > 0 && !running {
            t.bad_text
        } else {
            t.strong
        };
        out.text(&lb, cx - bw / 2.0, top, big_ink);
        out.text(&l1, cx - w1 / 2.0, top + bhh, t.muted);
        out.text(&l2, cx - w2 / 2.0, top + bhh + h1, t.muted);
        if let Some(last) = m.timeline.scans.len().checked_sub(1) {
            let st = Target::Scan(last);
            out.hit(st.clone(), Shape::Circle(cx, cy, r(92.0)));
            if app.is_hover(&st) {
                pen::set_a(cr, t.fg, 0.05);
                cr.arc(cx, cy, r(92.0), 0.0, TAU);
                let _ = cr.fill();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_fill_the_circle_in_order() {
        let m = crate::model::demo();
        let s = spans(&m.folders);
        assert_eq!(s.len(), 5);
        assert!(s.windows(2).all(|w| w[0].a1 < w[1].a0));
        assert!(s.last().unwrap().a1 < TAU);
        // Documents takes the most, sized by sqrt like the mock-up (~209°).
        let docs = (s[0].a1 - s[0].a0).to_degrees();
        assert!((docs - 208.0).abs() < 3.0, "{docs}");
    }

    #[test]
    fn sector_hits_follow_angles() {
        let s = Shape::Sector(0.0, 0.0, 10.0, 20.0, 0.0, PI / 2.0);
        assert!(s.contains(10.0, -10.0)); // up and right: inside
        assert!(!s.contains(-10.0, -10.0)); // up and left: outside
        assert!(!s.contains(1.0, -1.0)); // too close to the centre
    }
}
