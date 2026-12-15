//! Where a round drawing (the globe, the disc) and its labels go. The drawing
//! stays the hero: it keeps at least `MIN_D` across. Labels sit in a column on
//! each side and give way first: they ellipsize, then the busiest few stay and
//! a quiet "+N more" stands for the rest. When even narrow columns do not fit
//! beside the drawing, the labels go underneath it.

use std::cmp::Reverse;

/// The smallest diameter a drawing is shown at, in pixels.
pub const MIN_D: f64 = 280.0;
/// The narrowest label column worth showing beside a drawing.
pub const MIN_COL: f64 = 80.0;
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

/// Too narrow for columns beside the drawing: labels go underneath.
pub fn below(w: f64) -> bool {
    w < MIN_D + 2.0 * (MIN_COL + GAP + PAD)
}

/// Panel height for a drawing `w` wide with `n` labels of `bh` (two lines)
/// and a small line of `lh`.
pub fn height(w: f64, n: usize, bh: f64, lh: f64) -> i32 {
    let under = |w: f64| {
        let b = Below::new(w);
        let shown = n.min(MAX_BELOW);
        let rows = shown.div_ceil(b.cols) as f64;
        let more = if n > shown { lh + 4.0 } else { 0.0 };
        b.top + rows * (bh + STEP) + more + PAD
    };
    if below(w) {
        return under(w).ceil() as i32;
    }
    // Never shorter than just below the switch: GTK needs the height to grow
    // (or stay) as the width grows.
    let beside = (w * 0.6).clamp(MIN_D + 2.0 * PAD + 24.0, 480.0);
    let edge = MIN_D + 2.0 * (MIN_COL + GAP + PAD) - 1.0;
    beside.max(under(edge)).ceil() as i32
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

/// A drawing whose labels must not move it (the globe turns under them):
/// radius, centre x and the width of each label column depend only on the
/// pane, never on the labels.
pub struct Fixed {
    pub r: f64,
    pub cx: f64,
    pub col: f64,
}

impl Fixed {
    pub fn new(w: f64, r_fit: f64) -> Fixed {
        let col = (w * 0.2).clamp(MIN_COL, 220.0);
        let r = r_fit
            .min((w - 2.0 * PAD - 2.0 * GAP - 2.0 * col) / 2.0)
            .max((MIN_D / 2.0).min(r_fit));
        let col = ((w - 2.0 * PAD - 2.0 * GAP - 2.0 * r) / 2.0).clamp(0.0, 260.0);
        Fixed {
            r,
            cx: w / 2.0,
            col,
        }
    }
}

/// Labels under the drawing, in a grid of one or two columns.
pub struct Below {
    pub r: f64,
    pub cx: f64,
    pub cy: f64,
    pub cols: usize,
    pub col_w: f64,
    /// Where the first row of labels starts.
    pub top: f64,
}

impl Below {
    pub fn new(w: f64) -> Below {
        let r = (MIN_D / 2.0).min((w - 2.0 * PAD) / 2.0).max(20.0);
        let cols = if w >= 2.0 * MIN_COL + 2.0 * PAD + 16.0 {
            2
        } else {
            1
        };
        let col_w = (w - 2.0 * PAD - 16.0 * (cols - 1) as f64) / cols as f64;
        Below {
            r,
            cx: w / 2.0,
            cy: PAD + r,
            cols,
            col_w,
            top: 2.0 * r + PAD + 16.0,
        }
    }

    /// Where label `k` (busiest first) goes: its top-left corner.
    pub fn cell(&self, k: usize, bh: f64) -> (f64, f64) {
        let (row, col) = (k / self.cols, k % self.cols);
        (
            PAD + col as f64 * (self.col_w + 16.0),
            self.top + row as f64 * (bh + STEP),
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
        assert!(below(400.0) && !below(640.0));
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
    fn fixed_layout_is_centred_and_fits() {
        for w in [500.0, 640.0, 900.0, 1400.0] {
            let f = Fixed::new(w, 200.0);
            assert_eq!(f.cx, w / 2.0);
            assert!(f.r >= MIN_D / 2.0);
            assert!(2.0 * (f.r + GAP + f.col) + 2.0 * PAD <= w + 0.5, "w {w}");
        }
    }

    #[test]
    fn height_never_drops_as_width_grows() {
        for n in [0, 3, 7, 12] {
            let mut last = 0;
            for w in (200..1600).step_by(7) {
                let h = height(w as f64, n, 34.0, 15.0);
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
