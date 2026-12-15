//! Where a round drawing (the globe, the disc) and its labels go. The drawing
//! stays the hero: it keeps at least `MIN_D` across. Labels sit in a column on
//! each side and give way first: they ellipsize, then the busiest few stay and
//! a quiet "+N more" stands for the rest. When even narrow columns do not fit
//! beside the drawing, the labels go underneath it.

use std::cmp::Reverse;

/// The smallest diameter a drawing is shown at, in pixels.
pub const MIN_D: f64 = 250.0;
/// The narrowest label column worth showing beside a drawing.
pub const MIN_COL: f64 = 80.0;
/// The widest a label column may be, as a share of the pane.
pub const MAX_COL: f64 = 0.38;
/// Between the drawing's edge and a label column.
pub const GAP: f64 = 24.0;
pub const PAD: f64 = 6.0;
/// At most this many labels under a drawing.
pub const MAX_BELOW: usize = 8;
/// Between label blocks in a column.
pub const STEP: f64 = 6.0;

thread_local! {
    /// (label block, small line) heights from the last draw, for `height`.
    pub static LINES: std::cell::Cell<(f64, f64)> = const { std::cell::Cell::new((34.0, 15.0)) };
}

/// The narrowest pane that holds the drawing at its minimum with label
/// columns as wide as `need` (each capped at `MAX_COL` of the pane).
pub fn beside_from(need: [f64; 2]) -> f64 {
    let sides = need.iter().filter(|c| **c > 0.0).count() as f64;
    let total = need[0].max(MIN_COL) + need[1].max(MIN_COL);
    // Solve w = MIN_D + 2 PAD + gaps + min(total, 2 MAX_COL w) for w.
    let fixed = MIN_D + 2.0 * PAD + sides.max(1.0) * GAP;
    let at_cap = fixed / (1.0 - 2.0 * MAX_COL);
    (fixed + total)
        .min(at_cap)
        .max(MIN_D + 2.0 * (MIN_COL + GAP + PAD))
}

/// Labels go in a legend under the drawing: the columns they need do not
/// fit beside it.
pub fn under(w: f64, need: [f64; 2]) -> bool {
    w < beside_from(need)
}

/// One legend row: a name line and a little air.
pub fn legend_row(bh: f64, lh: f64) -> f64 {
    (bh - lh).max(lh) + 2.0
}

/// One legend line under a drawing: its number, the name (cut to fit) and
/// the count, in a column `w` wide. Returns the width it took.
#[allow(clippy::too_many_arguments)]
pub fn legend_line(
    out: &mut super::canvas::Out,
    x: f64,
    y: f64,
    w: f64,
    n: usize,
    name: &gtk::pango::Layout,
    count: &str,
    cut: Cut,
    ink: crate::theme::Rgb,
    muted: crate::theme::Rgb,
) -> f64 {
    use super::canvas::pen;
    let num = pen::text(&out.pc, &n.to_string(), 0.6, false);
    let numw = pen::size(&pen::text(&out.pc, "00", 0.6, false)).0 + 6.0;
    let c = pen::text(&out.pc, count, 0.6, false);
    let cw = pen::size(&c).0;
    let (_, nh) = pen::size(name);
    let (_, ch) = pen::size(&c);
    pen::fit(name, (w - numw - cw - 8.0).max(24.0), cut);
    let aw = pen::size(name).0;
    let base = y + nh - ch;
    out.text(&num, x, base, muted);
    out.text(name, x + numw, y, ink);
    out.text(&c, x + numw + aw + 8.0, base, muted);
    numw + aw + 8.0 + cw
}

/// Where a legend line's colour square goes: between number and name
/// (legend numbers have one digit, so the second digit's room is free).
pub fn legend_swatch(
    out: &super::canvas::Out,
    x: f64,
    y: f64,
    name: &gtk::pango::Layout,
) -> (f64, f64) {
    use super::canvas::pen;
    let numw = pen::size(&pen::text(&out.pc, "00", 0.6, false)).0 + 6.0;
    let (_, nh) = pen::size(name);
    (
        x + numw - pen::SWATCH - 3.0,
        y + nh / 2.0 - pen::SWATCH / 2.0,
    )
}

/// A drawing's mark for legend entry `n`, beside its point.
pub fn legend_mark(out: &mut super::canvas::Out, x: f64, y: f64, n: usize, ink: crate::theme::Rgb) {
    use super::canvas::pen;
    let l = pen::text(&out.pc, &n.to_string(), 0.58, true);
    let (w, h) = pen::size(&l);
    out.text(&l, x - w / 2.0, y - h / 2.0, ink);
}

/// Panel height for a drawing `w` wide with `n` labels of `bh` (two lines)
/// and a small line of `lh`.
pub fn height(w: f64, n: usize, bh: f64, lh: f64, need: [f64; 2]) -> i32 {
    let row = legend_row(bh, lh);
    let under_h = |w: f64| {
        let b = Below::new(w, f64::INFINITY, n, row);
        b.top + b.rows as f64 * row + PAD
    };
    let edge = beside_from(need);
    if w < edge {
        return under_h(w).ceil() as i32;
    }
    // As tall as the drawing the columns leave room for, so there is no
    // empty band above and below it. Never shorter than just below the
    // switch: GTK needs the height to grow (or stay) as the width grows.
    let cap = w * MAX_COL;
    let sides = need.iter().filter(|c| **c > 0.0).count() as f64;
    let room = w - 2.0 * PAD - sides * GAP - need[0].min(cap) - need[1].min(cap);
    let r = (room / 2.0).clamp(MIN_D / 2.0, MAX_R);
    let beside = 2.0 * r + 2.0 * PAD + 24.0;
    beside.max(under_h(edge - 1.0)).ceil() as i32
}

/// Labels beside the drawing: its radius and centre, and each column's width
/// (left, right; 0 where a side has no labels).
pub struct Sides {
    pub r: f64,
    pub cx: f64,
    pub col: [f64; 2],
}

impl Sides {
    /// `r_fit` is the largest radius the height allows; `natural` the widest
    /// label on each side.
    pub fn new(w: f64, r_fit: f64, natural: [f64; 2]) -> Sides {
        let cap = w * MAX_COL;
        let natural = natural.map(|c| c.min(cap));
        let gaps = natural.iter().filter(|c| **c > 0.0).count() as f64 * GAP;
        let min_r = (MIN_D / 2.0).min(r_fit);
        let r = r_fit
            .min((w - 2.0 * PAD - gaps - natural[0] - natural[1]) / 2.0)
            .max(min_r);
        let room = (w - 2.0 * PAD - gaps - 2.0 * r).max(0.0);
        let col = if natural[0] + natural[1] <= room {
            natural
        } else if natural[0] == 0.0 || natural[1] == 0.0 {
            [natural[0].min(room), natural[1].min(room)]
        } else {
            // Share the room; a side never gets more than it needs.
            let half = room / 2.0;
            if natural[0] <= half {
                [natural[0], room - natural[0]]
            } else if natural[1] <= half {
                [room - natural[1], natural[1]]
            } else {
                [half, half]
            }
        };
        let gl = if col[0] > 0.0 { GAP } else { 0.0 };
        let gr = if col[1] > 0.0 { GAP } else { 0.0 };
        let used = col[0] + gl + 2.0 * r + gr + col[1];
        let cx = PAD + ((w - 2.0 * PAD - used) / 2.0).max(0.0) + col[0] + gl + r;
        Sides { r, cx, col }
    }
}

/// Label column widths that only grow while the pane keeps its width, so a
/// label coming and going (or a count changing) never moves the drawing.
/// A new pane width starts over from what the labels need now.
#[derive(Default)]
pub struct Grow {
    at: std::cell::Cell<f64>,
    need: std::cell::Cell<[f64; 2]>,
}

impl Grow {
    pub fn get(&self, w: f64, need: [f64; 2]) -> [f64; 2] {
        let had = self.need.get();
        let now = if self.at.replace(w) == w {
            [had[0].max(need[0]), had[1].max(need[1])]
        } else {
            need
        };
        self.need.set(now);
        now
    }
}

/// How a label too long for its column is cut.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Cut {
    /// From the end: "counting…".
    End,
    /// The name's long middle, keeping the country: "San Franc…, US".
    Place,
    /// The words, keeping the count: "transmissi… · 16".
    Count,
    /// A path: its last folder first ("…/applications"), then its end.
    Path,
}

/// The longest form of `s`, cut as `how` says, for which `fits` holds; the
/// shortest form when none does.
pub fn shorten(s: &str, how: Cut, fits: &dyn Fn(&str) -> bool) -> String {
    if fits(s) {
        return s.to_string();
    }
    let split = |sep: &str| s.rfind(sep).map(|i| (&s[..i], &s[i..]));
    let (prefix, head, tail): (&str, &str, &str) = match how {
        Cut::End => ("", s, ""),
        Cut::Place => split(", ").map_or(("", s, ""), |(h, t)| ("", h, t)),
        Cut::Count => split(" · ").map_or(("", s, ""), |(h, t)| ("", h, t)),
        Cut::Path => {
            let body = s.trim_end_matches('/');
            match body.rfind('/') {
                // More than "~/name": try "…/last" whole first.
                Some(i) if body[..i].contains('/') => {
                    let last = &body[i + 1..];
                    let whole = format!("…/{last}");
                    if fits(&whole) {
                        return whole;
                    }
                    ("…/", last, "")
                }
                _ => ("", body, ""),
            }
        }
    };
    let chars: Vec<char> = head.chars().collect();
    let make = |k: usize| {
        let mut out = String::from(prefix);
        let kept: String = chars[..k].iter().collect();
        out.push_str(kept.trim_end());
        out.push('…');
        out.push_str(tail);
        out
    };
    // The longest cut that fits; at least one letter of the name.
    let (mut lo, mut hi) = (1usize, chars.len().saturating_sub(1).max(1));
    if !fits(&make(lo)) {
        return make(lo);
    }
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if fits(&make(mid)) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    make(lo)
}

/// Labels under the drawing: a numbered legend, one line each, in one or
/// two columns. The drawing keeps its minimum unless the height cannot
/// hold it and the legend; then it gives way rather than be cut.
pub struct Below {
    pub r: f64,
    pub cx: f64,
    pub cy: f64,
    pub cols: usize,
    pub col_w: f64,
    /// Where the first row of the legend starts.
    pub top: f64,
    /// Legend rows, a "+N more" line included.
    pub rows: usize,
}

/// The largest radius a drawing is shown at.
pub const MAX_R: f64 = 230.0;
/// Between the drawing and its legend.
pub const LEGEND_GAP: f64 = 10.0;

impl Below {
    /// `n` labels in rows `row` high, in a pane `w` by `h`.
    pub fn new(w: f64, h: f64, n: usize, row: f64) -> Below {
        let cols = if w >= 2.0 * MIN_COL + 2.0 * PAD + 16.0 {
            2
        } else {
            1
        };
        let shown = n.min(MAX_BELOW);
        let rows = shown.div_ceil(cols) + usize::from(n > shown);
        let legend = rows as f64 * row;
        // As large as the pane allows (as beside: up to 230), the
        // minimum where the width holds it.
        // Its height free (stacked, measuring): the minimum, so the page
        // never grows as the window narrows. Given a height: as large as
        // the pane allows.
        let largest = if h.is_finite() { MAX_R } else { MIN_D / 2.0 };
        let r = largest
            .min((w - 2.0 * PAD) / 2.0)
            .min((h - 2.0 * PAD - LEGEND_GAP - legend) / 2.0)
            .max(40.0);
        let col_w = (w - 2.0 * PAD - 16.0 * (cols - 1) as f64) / cols as f64;
        // The drawing and its legend as one block, centred in the height.
        let block = 2.0 * r + LEGEND_GAP + legend;
        let y0 = if h.is_finite() {
            ((h - block) / 2.0).max(PAD)
        } else {
            PAD
        };
        Below {
            r,
            cx: w / 2.0,
            cy: y0 + r,
            cols,
            col_w,
            top: y0 + 2.0 * r + LEGEND_GAP,
            rows,
        }
    }

    /// Where legend entry `k` goes: its top-left corner.
    pub fn cell(&self, k: usize, row: f64) -> (f64, f64) {
        let (r, c) = (k / self.cols, k % self.cols);
        (
            PAD + c as f64 * (self.col_w + 16.0),
            self.top + r as f64 * row,
        )
    }
}

/// The `MAX_BELOW` busiest of `weights`, busiest first, and how many are left out.
pub fn busiest(weights: &[u64]) -> (Vec<usize>, usize) {
    let mut order: Vec<usize> = (0..weights.len()).collect();
    order.sort_by_key(|i| Reverse(weights[*i]));
    let hidden = order.len().saturating_sub(MAX_BELOW);
    order.truncate(MAX_BELOW);
    (order, hidden)
}

/// Labels under the drawing in a steady order. Places already in `prev`
/// keep their order; new ones follow, busiest first. When there are more than
/// `MAX_BELOW`, the lightest are left out (the order is kept). Returns
/// indices into `now` in screen order, how many are left out, and the full
/// order to remember for next time.
pub fn steady(prev: &[String], now: &[(&str, u64)]) -> (Vec<usize>, usize, Vec<String>) {
    let at = |l: &str| now.iter().position(|n| n.0 == l);
    let mut order: Vec<usize> = prev.iter().filter_map(|l| at(l)).collect();
    let mut fresh: Vec<usize> = (0..now.len()).filter(|i| !order.contains(i)).collect();
    fresh.sort_by_key(|i| Reverse(now[*i].1));
    order.extend(fresh);
    let remember = order.iter().map(|i| now[*i].0.to_string()).collect();
    let hidden = order.len().saturating_sub(MAX_BELOW);
    if hidden > 0 {
        let mut by_weight: Vec<(usize, usize)> = order.iter().copied().enumerate().collect();
        by_weight.sort_by_key(|(k, i)| (Reverse(now[*i].1), *k));
        let keep: Vec<usize> = by_weight[..MAX_BELOW].iter().map(|p| p.1).collect();
        order.retain(|i| keep.contains(i));
    }
    (order, hidden, remember)
}

/// Stack label blocks `bh` high between `top` and `bottom`, each as near its
/// anchor (a centre y) as the others allow. `items` are (index, anchor,
/// weight). When they cannot all fit, the heaviest stay and room is left at
/// the bottom for a "+N more" line `more_h` high. Returns (index, top y) in
/// screen order and how many were left out.
pub fn stack(
    items: &[(usize, f64, u64)],
    bh: f64,
    more_h: f64,
    top: f64,
    bottom: f64,
) -> (Vec<(usize, f64)>, usize) {
    let step = bh + STEP;
    let fits = |n: usize, extra: f64| n == 0 || (n - 1) as f64 * step + bh + extra <= bottom - top;
    let mut keep: Vec<(usize, f64, u64)> = items.to_vec();
    let mut bottom = bottom;
    if !fits(keep.len(), 0.0) {
        keep.sort_by_key(|i| Reverse(i.2));
        while !keep.is_empty() && !fits(keep.len(), more_h + 2.0) {
            keep.pop();
        }
        bottom -= more_h + 2.0;
    }
    let hidden = items.len() - keep.len();
    keep.sort_by(|a, b| a.1.total_cmp(&b.1));
    let mut ys: Vec<f64> = keep.iter().map(|i| (i.1 - bh / 2.0).max(top)).collect();
    for k in 1..ys.len() {
        ys[k] = ys[k].max(ys[k - 1] + step);
    }
    let mut limit = bottom - bh;
    for y in ys.iter_mut().rev() {
        *y = y.min(limit).max(top);
        limit = *y - step;
    }
    (keep.iter().map(|i| i.0).zip(ys).collect(), hidden)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drawing_keeps_its_minimum_and_labels_give_way() {
        // A half-screen tile: plenty of height, long names on both sides.
        let s = Sides::new(600.0, 200.0, [260.0, 300.0]);
        assert!(s.r >= MIN_D / 2.0);
        let used = s.col[0] + s.col[1] + 2.0 * GAP + 2.0 * s.r + 2.0 * PAD;
        assert!(used <= 600.5, "{used}");
        assert!(s.col[0] >= MIN_COL && s.col[1] >= MIN_COL);
        // Roomy: everything at natural width, drawing as big as the height allows.
        let s = Sides::new(1400.0, 200.0, [150.0, 150.0]);
        assert_eq!((s.r, s.col), (200.0, [150.0, 150.0]));
        // Measured columns decide: short names fit beside, long ones go under.
        assert!(!under(560.0, [120.0, 100.0]));
        assert!(under(400.0, [120.0, 100.0]));
        assert!(under(560.0, [220.0, 200.0]));
    }

    #[test]
    fn steady_order_survives_changes() {
        let (o, h, mem) = steady(&[], &[("a", 1), ("b", 9), ("c", 5)]);
        assert_eq!((o, h), (vec![1, 2, 0], 0));
        // b goes away, d arrives busier than anyone: a and c keep their order.
        let (o, _, mem) = steady(&mem, &[("a", 7), ("c", 5), ("d", 50)]);
        assert_eq!(o, vec![1, 0, 2]);
        assert_eq!(mem, ["c", "a", "d"]);
        // Too many: the lightest go, the rest keep their places.
        let mut many: Vec<(&str, u64)> = vec![("c", 5), ("a", 7), ("d", 50)];
        let names = ["e", "f", "g", "h", "i", "j", "k"];
        many.extend(names.iter().map(|n| (*n, 3)));
        many.push(("z", 1));
        let (o, h, _) = steady(&mem, &many);
        assert_eq!(h, MAX_BELOW.min(many.len()).abs_diff(many.len()));
        assert_eq!(&o[..3], &[0, 1, 2]);
        assert!(!o.contains(&(many.len() - 1)));
    }

    #[test]
    fn columns_only_grow_until_the_pane_changes() {
        let g = Grow::default();
        assert_eq!(g.get(500.0, [100.0, 80.0]), [100.0, 80.0]);
        assert_eq!(g.get(500.0, [60.0, 120.0]), [100.0, 120.0]);
        assert_eq!(g.get(640.0, [60.0, 70.0]), [60.0, 70.0]);
    }

    #[test]
    fn long_labels_lose_their_middle_not_their_facts() {
        let fits = |n: usize| move |t: &str| t.chars().count() <= n;
        assert_eq!(
            shorten("Helsinki, FI", Cut::Place, &fits(20)),
            "Helsinki, FI"
        );
        assert_eq!(
            shorten("San Francisco, US", Cut::Place, &fits(14)),
            "San Franc…, US"
        );
        assert_eq!(
            shorten("transmission +1 · 16", Cut::Count, &fits(15)),
            "transmiss… · 16"
        );
        assert_eq!(
            shorten("~/.local/share/applications", Cut::Path, &fits(15)),
            "…/applications"
        );
        assert_eq!(
            shorten("~/.local/share/applications", Cut::Path, &fits(9)),
            "…/applic…"
        );
        assert_eq!(shorten("~/Documents", Cut::Path, &fits(8)), "~/Docum…");
        assert_eq!(shorten("counting…", Cut::End, &fits(5)), "coun…");
        // Never a space before the cut.
        assert_eq!(
            shorten("transmission +1 · 16", Cut::Count, &fits(19)),
            "transmission… · 16"
        );
    }

    #[test]
    fn height_never_drops_as_width_grows() {
        for n in [0, 3, 7, 12] {
            let mut last = 0;
            for w in (200..1600).step_by(7) {
                let h = height(w as f64, n, 34.0, 15.0, [120.0, 100.0]);
                assert!(h >= last, "n {n} w {w}: {h} < {last}");
                last = h;
            }
        }
    }

    #[test]
    fn stacks_never_overlap_and_keep_the_busiest() {
        let items: Vec<_> = (0..7).map(|i| (i, 100.0, i as u64)).collect();
        let (pos, hidden) = stack(&items, 30.0, 14.0, 0.0, 160.0);
        assert_eq!(pos.len() + hidden, 7);
        assert!(hidden > 0);
        assert!(pos.iter().all(|(i, _)| *i >= hidden), "kept the busiest");
        for w in pos.windows(2) {
            assert!(w[1].1 - w[0].1 >= 30.0 + STEP - 0.01);
        }
        let last = pos.last().unwrap().1;
        assert!(last + 30.0 + 14.0 + 2.0 <= 160.01, "room for +N more");
    }
}
