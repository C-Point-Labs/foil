//! The stage: files, programs and network as three sheets, one above the
//! other.
//!
//! A thread runs from a program file on the lowest sheet up to the program
//! it runs as, and from there up to this computer's place on the map, where
//! the arcs to the places it talks to start. So one look follows a file to
//! the far end of its connections, and back.

use super::canvas::{Out, Painter, Shape, pen};
use super::inspector::Cmd;
use super::{App, Target};
use crate::land;
use crate::model::{Folder, GeoPoint, Model, Place, ScanState, Threat};
use crate::procs::Program;
use crate::theme::{Rgb, Tones};
use gtk::cairo;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::OnceLock;

/// A sheet's depth, in the drawing's own units (about a pixel at 900 px),
/// and how far one sheet stands above the next: as far as the height
/// allows, between these two.
const D: f64 = 280.0;
const GAP_MIN: f64 = 150.0;
const GAP_MAX: f64 = 196.0;
/// How depth is drawn: each unit back is this far right and up.
const KX: f64 = 0.5;
const KY: f64 = 0.44;
/// The narrowest and widest a sheet is drawn, and what is beside it: the
/// captions on the left, the slant and the labels on the right.
const SHEET_MIN: f64 = 560.0;
const SHEET_MAX: f64 = 980.0;
const SIDE: f64 = 242.0;
/// The room over the network sheet for the arcs, and the sheet width the
/// stage aims for before it squeezes the sheets together.
const OVER: f64 = 56.0;
const SHEET_AIM: f64 = 720.0;
/// Text sizes against the window's own: a sheet's name, and everything else.
const NAME: f64 = 0.76;
const NOTE: f64 = 0.66;
/// Rows of program cells, in shelves of three: a program's processes
/// stand together as a block on one shelf. And how wide a cell is.
const ROWS: usize = 9;
const SHELF: usize = 3;
const CELL: f64 = 16.0;
/// Rows of file cells on the files sheet.
const FILE_ROWS: usize = 20;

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

/// Where the drawing's units land in the widget.
#[derive(Clone, Copy)]
struct Geo {
    s: f64,
    ox: f64,
    oy: f64,
    /// A sheet's width: the room the window gives beyond the narrowest.
    w: f64,
    /// How far one sheet stands above the next.
    gap: f64,
}

impl Geo {
    /// The stage in a widget of `w` by `h`, with `under` pixels kept free
    /// below the files for the folders' names. A low window brings the
    /// sheets closer together before it makes them smaller.
    fn fit(w: f64, h: f64, under: f64) -> Geo {
        let room = (h - under - 6.0).max(60.0);
        let aim = w / (SHEET_AIM + SIDE);
        let gap = ((room / aim - D * KY - OVER) / 2.0).clamp(GAP_MIN, GAP_MAX);
        let stack = 2.0 * gap + D * KY + OVER;
        let s = (room / stack).min(w / (SHEET_MIN + SIDE)).max(0.3);
        let sheet = (w / s - SIDE).clamp(SHEET_MIN, SHEET_MAX);
        let spare = (room - stack * s).max(0.0);
        // Left of the sheets stand their names, which do not shrink with the
        // drawing: a small drawing moves over to leave them their room.
        let centred = (w - (sheet + SIDE) * s) / 2.0 + 40.0 * s;
        let named = 132.0 - (D * KY * s - 60.0) * KX / KY;
        let most = w - (sheet + D * KX) * s - 4.0;
        Geo {
            s,
            ox: centred.max(named.min(most)),
            oy: spare / 2.0 + 6.0 + stack * s,
            w: sheet,
            gap,
        }
    }

    /// A point `x` along a sheet, `y` back on it, `z` above the files.
    fn p(&self, x: f64, y: f64, z: f64) -> (f64, f64) {
        (
            self.ox + (x + y * KX) * self.s,
            self.oy - (y * KY + z) * self.s,
        )
    }

    fn corners(&self, x0: f64, y0: f64, x1: f64, y1: f64, z: f64) -> [(f64, f64); 4] {
        [
            self.p(x0, y0, z),
            self.p(x1, y0, z),
            self.p(x1, y1, z),
            self.p(x0, y1, z),
        ]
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

/// A thread between two sheets: straight up out of `a`, straight up into `b`.
fn rise(cr: &cairo::Context, a: (f64, f64), b: (f64, f64)) {
    let mid = (a.1 + b.1) / 2.0;
    cr.move_to(a.0, a.1);
    cr.curve_to(a.0, mid, b.0, mid, b.0, b.1);
}

/// A sheet: its face, its edge and the thickness of its front.
fn plate(cr: &cairo::Context, g: &Geo, z: f64, t: &Tones) {
    let c = g.corners(0.0, 0.0, g.w, D, z);
    poly(cr, &c);
    // A pane of the same glass as the window: as the window lets more of
    // the desktop through, so does the sheet. Denser at its near edge,
    // clearer and lighter toward the far one, as glass seen at an angle.
    let aa = pen::area_alpha();
    let (near, back) = (t.bg.mix(t.fg, 0.05), t.bg.mix(t.fg, 0.13));
    let fill = cairo::LinearGradient::new(c[0].0, c[0].1, c[3].0, c[3].1);
    fill.add_color_stop_rgba(0.0, near.0, near.1, near.2, 0.86 * aa);
    fill.add_color_stop_rgba(1.0, back.0, back.1, back.2, 0.6 * aa);
    let _ = cr.set_source(&fill);
    let _ = cr.fill_preserve();
    pen::set_a(cr, t.border, 0.9);
    cr.set_line_width(1.0);
    let _ = cr.stroke();
    // A band of light across it, and light caught on its far and left
    // edges.
    cr.save().ok();
    poly(cr, &c);
    cr.clip();
    let band = |x0: f64, x1: f64| {
        [
            g.p(g.w * x0, 0.0, z),
            g.p(g.w * x1, 0.0, z),
            g.p(g.w * (x1 - 0.22), D, z),
            g.p(g.w * (x0 - 0.22), D, z),
        ]
    };
    poly(cr, &band(0.34, 0.47));
    pen::set_a(cr, t.fg, 0.035);
    let _ = cr.fill();
    poly(cr, &band(0.5, 0.53));
    pen::set_a(cr, t.fg, 0.045);
    let _ = cr.fill();
    cr.restore().ok();
    cr.move_to(c[0].0, c[0].1);
    cr.line_to(c[3].0, c[3].1);
    cr.line_to(c[2].0, c[2].1);
    pen::set_a(cr, t.fg, 0.3);
    cr.set_line_width(1.0);
    let _ = cr.stroke();
    let (a, b, e) = (g.p(0.0, 0.0, z), g.p(g.w, 0.0, z), g.p(g.w, D, z));
    let drop = 5.0 * g.s;
    poly(
        cr,
        &[
            a,
            b,
            e,
            (e.0, e.1 + drop),
            (b.0, b.1 + drop),
            (a.0, a.1 + drop),
        ],
    );
    pen::set_a(cr, t.border, 0.9);
    let _ = cr.fill();
}

/// The dotted posts that hold the sheets apart, at these corners.
fn posts(cr: &cairo::Context, g: &Geo, at: &[(f64, f64)], z0: f64, z2: f64, t: &Tones) {
    cr.save().ok();
    cr.set_dash(&[1.0, 4.0], 0.0);
    cr.set_line_width(1.0);
    pen::set_a(cr, t.muted, 0.45);
    for &(x, y) in at {
        let (a, b) = (g.p(x, y, z0), g.p(x, y, z2));
        cr.move_to(a.0.round() + 0.5, a.1);
        cr.line_to(b.0.round() + 0.5, b.1);
    }
    let _ = cr.stroke();
    cr.restore().ok();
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

/// The land's dots for one frame of the map, with what they were made for.
type Land = ([i32; 5], Vec<(f32, f32)>);

pub struct Strata {
    /// When the stage was first drawn: the sheets slide apart from there.
    born: Cell<i64>,
    /// The land's dots for the map's frame and columns they were made for,
    /// each as a fraction of the sheet.
    land: RefCell<Option<Land>>,
}

impl Default for Strata {
    fn default() -> Self {
        Strata {
            born: Cell::new(0),
            land: RefCell::new(None),
        }
    }
}

impl Strata {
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
        let rows = FILE_ROWS;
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
}

/// A caption beside a sheet: its name with the key that opens it as a
/// list, and what there is on it. Returns the box it takes.
#[allow(clippy::too_many_arguments)]
fn caption(
    cr: &cairo::Context,
    out: &mut Out,
    g: &Geo,
    z: f64,
    title: &str,
    key: &str,
    notes: &[(String, Rgb)],
    t: &Tones,
    lit: bool,
) -> (f64, f64, f64, f64) {
    let pc = out.pc.clone();
    let name = pen::text(&pc, title, NAME, true);
    let (nw, nh) = pen::size(&name);
    let hint = pen::text(&pc, key, 0.72, false);
    let (kw, kh) = pen::size(&hint);
    let lines: Vec<_> = notes
        .iter()
        .map(|(text, ink)| (pen::text(&pc, text, NOTE, false), *ink))
        .collect();
    // Left of the sheet's slanting edge. The edge leans away to the right
    // going up, so each line has its own room: the name at the top the
    // most, the last line the least.
    let top = g.p(0.0, D, z).1 + 2.0;
    let edge = |below: f64| g.ox + (D * KY * g.s - 2.0 - below) * KX / KY;
    let mut wide = nw + 17.0 + kw;
    let mut tall = nh + 2.0;
    let mut x = (g.ox - 32.0 * g.s).min(edge(tall) - wide - 10.0);
    for (l, _) in &lines {
        let (lw, lh) = pen::size(l);
        tall += lh + 1.0;
        x = x.min(edge(tall) - lw - 10.0);
        wide = wide.max(lw);
    }
    let x = x.max(4.0);
    // A line too long for its room even from the window's edge (the folder
    // being scanned can have any name) is cut short, never drawn over the
    // sheet.
    if x <= 4.0 {
        let mut below = nh + 2.0;
        wide = nw + 17.0 + kw;
        for (l, _) in &lines {
            below += pen::size(l).1 + 1.0;
            // Closer to the edge than a line with room keeps: 3 px, not 10.
            pen::cap(l, edge(below) - 3.0 - x);
            wide = wide.max(pen::size(l).0);
        }
    }
    let mut y = top;
    out.text(&name, x, y, t.strong);
    let (bx, by, bw, bh) = (x + nw + 8.0, y + (nh - kh) / 2.0 - 1.0, kw + 9.0, kh + 2.0);
    cr.rectangle(bx.round() + 0.5, by.round() + 0.5, bw.round(), bh.round());
    pen::set_a(cr, t.muted, 0.6);
    cr.set_line_width(1.0);
    let _ = cr.stroke();
    out.text(&hint, bx + 5.0, by + 1.0, t.muted);
    y += nh + 2.0;
    for (l, ink) in &lines {
        let (_, lh) = pen::size(l);
        out.text(l, x, y, *ink);
        y += lh + 1.0;
    }
    let b = (x - 6.0, top - 5.0, wide + 12.0, y - top + 9.0);
    if lit {
        pen::focus_rect(cr, b.0, b.1, b.2, b.3, t.accent);
    }
    b
}

impl Painter for Strata {
    fn height_for(&self, width: i32) -> i32 {
        (width as f64 * 0.74).clamp(300.0, 640.0) as i32
    }

    fn draw(&self, app: &App, cr: &cairo::Context, w: f64, h: f64, out: &mut Out) {
        let m = app.model.borrow();
        let t = app.tones.get();
        let pc = out.pc.clone();
        // Room under the files: a line for the folders' names, and one more
        // for each folder too narrow to carry its own.
        let line = pen::size(&pen::text(&pc, "0", NOTE, false)).1;
        let g = {
            let rough = Geo::fit(w, h, line * 2.0 + 10.0);
            let cols = ((82.0 * rough.w / SHEET_MIN).round() as usize).max(20);
            let narrow = strips(&m.folders, cols)
                .iter()
                .zip(&m.folders)
                .filter(|(n, f)| {
                    let name = format!("{} {}", f.label, crate::ui::text::thousands(f.files));
                    (**n as f64) * rough.w / cols as f64 * rough.s
                        < pen::size(&pen::text(&pc, &name, NOTE, false)).0 + 16.0
                })
                .count();
            Geo::fit(w, h, (narrow.max(1) as f64 + 1.0) * (line + 1.0) + 10.0)
        };

        // The opening: the sheets slide apart, then the threads come in.
        let now = super::now_us();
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

        let mut groups = groups(&m);
        let running: usize = groups.iter().map(|x| x.members.len()).sum();
        let cols = arrange(&mut groups, (g.w / CELL).round() as usize);
        let cw = g.w / cols as f64;
        // A program's cell, by its column and its row.
        let cell = |at: (usize, usize)| -> (f64, f64, f64, f64) {
            let (c, r) = (at.0 as f64, at.1 as f64);
            (
                c * cw + cw * 0.19,
                r * 31.1 + 7.0,
                c * cw + cw * 0.81,
                r * 31.1 + 25.0,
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

        posts(cr, &g, &[(0.0, D), (g.w, D)], z0, z2, &t);

        // ------------------------------------------------------------ files
        plate(cr, &g, z0, &t);
        let scanning = matches!(m.scan, ScanState::Running { .. });
        let never = matches!(m.scan, ScanState::Never);
        let frac = if scanning { app.scan_fraction() } else { 0.0 };
        let fcols = ((82.0 * g.w / SHEET_MIN).round() as usize).max(20);
        let fw = g.w / fcols as f64;
        let widths = strips(&m.folders, fcols);
        let done = (frac * fcols as f64).round() as usize;
        let row = D / FILE_ROWS as f64;
        let file_cell = |c: usize, r: usize| -> (f64, f64, f64, f64) {
            (
                c as f64 * fw + 0.9,
                r as f64 * row + 2.5,
                (c + 1) as f64 * fw - 0.9,
                (r + 1) as f64 * row - 2.5,
            )
        };
        let threats = open_threats(&m);
        // The sheets' names, first: every other name keeps clear of them.
        let mut taken: Vec<(f64, f64, f64, f64)> = Vec::new();
        // What the window's summaries say, a fact to a line.
        let net: Vec<(String, Rgb)> = crate::ui::text::net_summary(&m)
            .split(" · ")
            .map(|x| (x.to_string(), t.muted))
            .collect();
        let b = caption(cr, out, &g, z2, "Network", "1", &net, &t, false);
        out.link(Shape::Rect(b.0, b.1, b.2, b.3), Cmd::OpenPlaces);
        taken.push(b);
        let counted = m.processes.counted().count();
        let note = if counted > 0 {
            (format!("{counted} suspicious"), t.bad_text)
        } else {
            (
                format!("{} running", m.processes.running.max(running)),
                t.muted,
            )
        };
        let b = caption(
            cr,
            out,
            &g,
            z1,
            "Programs",
            "2",
            &[note],
            &t,
            matches!(sel, Some(Target::Programs)),
        );
        out.hit(Target::Programs, Shape::Rect(b.0, b.1, b.2, b.3));
        taken.push(b);
        let ink = if scanning {
            t.accent
        } else if threats.is_empty() {
            t.muted
        } else {
            t.bad_text
        };
        let mut note: Vec<(String, Rgb)> = crate::ui::text::files_lines(&m)
            .into_iter()
            .enumerate()
            .map(|(i, x)| (x, if i == 0 { ink } else { t.muted }))
            .collect();
        if let Some(left) = m.scan_progress.secs_left.filter(|_| scanning) {
            note.push((crate::ui::text::time_left(left), t.muted));
        }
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
        if elsewhere > 0 {
            note.push((system_line.clone(), t.muted));
        }
        let b = caption(cr, out, &g, z0, "Files", "3", &note, &t, false);
        // Where the threads of those programs start: a mark after the line.
        let mut system_at = None;
        if elsewhere > 0 {
            let (lw, lh) = pen::size(&pen::text(&out.pc.clone(), &system_line, NOTE, false));
            let ly = b.1 + b.3 - 4.0 - lh - 1.0;
            let at = (b.0 + 6.0 + lw + 9.0, ly + lh / 2.0);
            cr.rectangle(at.0 - 3.0, at.1 - 3.0, 6.0, 6.0);
            pen::set(cr, t.muted);
            let _ = cr.fill();
            system_at = Some(at);
            out.link(Shape::Rect(b.0, b.1, b.2, ly - b.1), Cmd::OpenFolders);
            out.hit(Target::Programs, Shape::Rect(b.0, ly, b.2, lh + 5.0));
        } else {
            out.link(Shape::Rect(b.0, b.1, b.2, b.3), Cmd::OpenFolders);
        }
        taken.push(b);

        let mut folder_hits: Vec<(Target, Shape)> = Vec::new();
        let mut starts: Vec<usize> = Vec::new();
        let mut small: Vec<(usize, f64)> = Vec::new();
        // Where names stand under the sheet's front, a row at a time.
        let mut rows: Vec<Vec<(f64, f64)>> = vec![Vec::new()];
        let mut c0 = 0;
        for (i, f) in m.folders.iter().enumerate() {
            let c1 = c0 + widths[i];
            starts.push(c0);
            let ft = Target::Folder(f.path.clone());
            let mine = sel_folder == Some(i);
            let mut a = if never || !f.counted { 0.14 } else { 0.3 };
            if mine || app.is_hover(&ft) {
                a += 0.2;
            } else if sel_folder.is_some() {
                a *= 0.6;
            }
            for (from, to, lit) in [
                (c0, done.clamp(c0, c1), true),
                (done.clamp(c0, c1), c1, false),
            ] {
                for c in from..to {
                    for r in 0..FILE_ROWS {
                        let (x0, y0, x1, y1) = file_cell(c, r);
                        poly(cr, &g.corners(x0, y0, x1, y1, z0));
                    }
                }
                if lit {
                    pen::set_a(cr, t.accent, 0.62);
                } else {
                    pen::set_a(cr, t.fg, a);
                }
                let _ = cr.fill();
            }
            let (x0, x1) = (c0 as f64 * fw, c1 as f64 * fw);
            let q = g.corners(x0, 0.0, x1, D, z0);
            // Where one folder ends and the next begins: a clear channel
            // across the sheet with a line down it, and each folder its own
            // length of the sheet's front edge, so they are told apart
            // without pointing at them.
            if i > 0 {
                let (a, b) = (g.p(x0, 0.0, z0), g.p(x0, D, z0));
                cr.move_to(a.0, a.1);
                cr.line_to(b.0, b.1);
                pen::set_a(cr, t.bg.mix(t.fg, 0.07), pen::area_alpha());
                cr.set_line_width(4.6);
                let _ = cr.stroke_preserve();
                pen::set_a(cr, t.fg, 0.6);
                cr.set_line_width(1.0);
                let _ = cr.stroke();
            }
            let inset = |edge: bool| if edge { 0.0 } else { 2.2 };
            let (la, lb) = (
                g.p(x0 + inset(i == 0), 0.0, z0),
                g.p(x1 - inset(i + 1 == m.folders.len()), 0.0, z0),
            );
            let drop = 5.0 * g.s;
            poly(cr, &[la, lb, (lb.0, lb.1 + drop), (la.0, la.1 + drop)]);
            let lip = if mine || app.is_hover(&ft) {
                0.62
            } else if sel_folder.is_some() {
                0.2
            } else {
                0.36
            };
            // In the folder's own colour, as its row in the list has it.
            pen::set_a(cr, app.folder_colour(i, 2), f64::min(lip + 0.3, 1.0));
            let _ = cr.fill();
            if mine || app.is_focus(&ft) {
                poly(cr, &q);
                pen::set(cr, t.accent);
                cr.set_line_width(1.2);
                let _ = cr.stroke();
            }
            folder_hits.push((ft.clone(), Shape::Quad(q)));
            // Its threats: one cell each, where the eye finds them.
            let bad = has_threat(f);
            let own = threats
                .iter()
                .filter(|x| folder_of(&x.path, &m.folders) == Some(i))
                .count();
            for k in 0..own.min(6) {
                let c = c0 + (widths[i] * 9 / 20 + k).min(widths[i] - 1);
                let (ax, ay, bx, by) = file_cell(c, 8);
                poly(cr, &g.corners(ax - 0.6, ay - 0.8, bx + 0.6, by + 0.8, z0));
                pen::set(cr, t.bad);
                let _ = cr.fill();
            }
            // Its name under its strip, or beside the sheet when the strip
            // is narrower than the name.
            let name = pen::text(&pc, &f.label, NOTE, false);
            let count = pen::text(&pc, &crate::ui::text::thousands(f.files), NOTE, false);
            let (nw, _) = pen::size(&name);
            let (kw, _) = pen::size(&count);
            let front = g.p(x0, 0.0, z0);
            if (x1 - x0) * g.s >= nw + kw + 16.0 {
                let y = front.1 + 9.0 * g.s + 2.0;
                out.text(&name, front.0, y, if bad { t.bad_text } else { t.strong });
                out.text(&count, front.0 + nw + 7.0, y, t.muted);
                folder_hits.push((ft, Shape::Rect(front.0, y, nw + kw + 7.0, 16.0)));
                rows[0].push((front.0, front.0 + nw + kw + 7.0));
            } else {
                small.push((i, (x0 + x1) / 2.0));
            }
            c0 = c1;
        }
        if m.folders.is_empty() {
            let l = pen::text(&pc, "No folders to scan yet", NOTE, false);
            let (lw, lh) = pen::size(&l);
            let mid = g.p(g.w / 2.0, D / 2.0, z0);
            out.text(&l, mid.0 - lw / 2.0, mid.1 - lh / 2.0, t.muted);
        }
        // The narrow strips' names: each under its own strip, on the first
        // row where it has room, on a short leader. Never across the sheet.
        let mut far = 0.0f64;
        for &(i, mid) in &small {
            let f = &m.folders[i];
            let ft = Target::Folder(f.path.clone());
            let name = pen::text(&pc, &f.label, NOTE, false);
            let count = pen::text(&pc, &crate::ui::text::thousands(f.files), NOTE, false);
            let (nw, nh) = pen::size(&name);
            let (kw, _) = pen::size(&count);
            let full = nw + kw + 7.0;
            let from = g.p(mid, 0.0, z0);
            let x = from.0.round() + 0.5;
            // To the right of its leader, or to the left where the drawing
            // ends.
            let right = x + 6.0 + full <= w - 8.0;
            let lx = if right { x + 6.0 } else { x - 6.0 - full };
            let free = |row: &Vec<(f64, f64)>| {
                row.iter()
                    .all(|&(a, b)| lx + full + 10.0 < a || b + 10.0 < lx)
            };
            let r = (0..rows.len())
                .find(|&r| free(&rows[r]))
                .unwrap_or_else(|| {
                    rows.push(Vec::new());
                    rows.len() - 1
                });
            rows[r].push((lx.min(x), (lx + full).max(x)));
            // The leader passes the rows above it: they keep clear of it.
            for row in rows.iter_mut().take(r) {
                row.push((x - 2.0, x + 2.0));
            }
            let ly = from.1 + 9.0 * g.s + 2.0 + r as f64 * (nh + 3.0);
            let level = (ly + nh / 2.0).round() + 0.5;
            cr.move_to(x, from.1 + 6.0 * g.s);
            cr.line_to(x, level);
            cr.line_to(if right { lx - 2.0 } else { lx + full + 2.0 }, level);
            pen::set_a(cr, t.muted, 0.7);
            cr.set_line_width(1.0);
            let _ = cr.stroke();
            let bad = has_threat(f);
            out.text(&name, lx, ly, if bad { t.bad_text } else { t.strong });
            out.text(&count, lx + nw + 7.0, ly, t.muted);
            folder_hits.push((ft, Shape::Rect(lx, ly, full, nh)));
            far = far.max(ly + nh);
        }
        // The scan: a line across the sheet where it is, and its light.
        if scanning {
            let x = done as f64 * fw;
            let (a, b) = (g.p(x, 0.0, z0), g.p(x, D, z0));
            let up = 80.0 * g.s;
            let glow = cairo::LinearGradient::new(0.0, a.1, 0.0, b.1 - up);
            glow.add_color_stop_rgba(0.0, t.accent.0, t.accent.1, t.accent.2, 0.3);
            glow.add_color_stop_rgba(1.0, t.accent.0, t.accent.1, t.accent.2, 0.0);
            poly(cr, &[a, b, (b.0, b.1 - up), (a.0, a.1 - up)]);
            let _ = cr.set_source(&glow);
            let _ = cr.fill();
            cr.move_to(a.0, a.1);
            cr.line_to(b.0, b.1);
            pen::set(cr, t.accent);
            cr.set_line_width(1.6);
            let _ = cr.stroke();
        }
        // The quarantine: a tray beside the sheet, a cell for each file held.
        let (tx0, tx1, td) = (g.w + 30.0, g.w + 70.0, 60.0);
        let tray = g.corners(tx0, 0.0, tx1, td, z0);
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
        let at = g.p(tx0, td, z0);
        // Inside the drawing, also where the tray reaches its edge.
        let (lx, ly) = (
            (at.0 + 4.0).min(w - hw - cw - 13.0).max(4.0),
            at.1 - hh - 4.0,
        );
        let some = !m.quarantine.is_empty();
        out.text(&held, lx, ly, if some { t.strong } else { t.muted });
        out.text(&n, lx + hw + 7.0, ly, t.muted);
        if some {
            out.link(Shape::Quad(tray), Cmd::OpenQuarantine);
            out.link(Shape::Rect(lx, ly, hw + 20.0, hh), Cmd::OpenQuarantine);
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
            let (x0, y0, x1, _) = cell(x.cells[0]);
            g.p((x0 + x1) / 2.0, y0, z1)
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
            let (cell, from, quiet) = match (seed_of(x), system_at) {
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
            if let Some((x0, y0, x1, y1)) = cell {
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
            let to = pillar_foot(x);
            if x.bad {
                rise(cr, from, to);
                pen::set_a(cr, col, 0.2 * fade * threads);
                cr.set_line_width(6.0);
                let _ = cr.stroke();
            }
            rise(cr, from, to);
            pen::set_a(
                cr,
                col,
                if x.bad { 1.0 } else { 0.75 } * fade * threads * quiet,
            );
            cr.set_line_width(if x.bad { 2.0 } else { 1.1 });
            let _ = cr.stroke();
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
            poly(cr, &g.corners(x0, y0, x1, y1, z1));
        }
        pen::set_a(cr, t.fg, if focused { 0.05 } else { 0.08 });
        let _ = cr.fill();
        // Every process: a cell, and a pillar as tall as it is busy. Drawn
        // from the back row to the front, so the near ones stand before.
        let mut standing: Vec<((usize, usize), usize, usize)> = Vec::new();
        for (gi, x) in groups.iter().enumerate() {
            for (mi, at) in x.cells.iter().enumerate() {
                standing.push((*at, gi, mi));
            }
        }
        standing.sort_by_key(|&(at, _, _)| (std::cmp::Reverse(at.1), at.0));
        let mut heads: Vec<Option<(f64, f64)>> = vec![None; groups.len()];
        let mut prog_hits: Vec<(Target, Shape)> = Vec::new();
        for &(at, gi, mi) in &standing {
            let x = &groups[gi];
            let p = x.members[mi];
            let pt = Target::Process(p.key.clone());
            let col = colour(x);
            let mine = sel_proc.is_some_and(|s| s.key == p.key);
            let lit = !focused || stands_out(x.name);
            let fade = if lit { 1.0 } else { 0.2 };
            let hover = app.is_hover(&pt);
            let (x0, y0, x1, y1) = cell(at);
            let mut hz = tall(p.cpu, g.gap * 0.5);
            if hz == 0.0 && (p.counts() || mine) {
                hz = 5.0;
            }
            let quiet = x.conns == 0 && !x.bad;
            let base = if quiet { t.fg } else { col };
            let foot = g.corners(x0, y0, x1, y1, z1);
            if hz == 0.0 {
                poly(cr, &foot);
                let a = if quiet { 0.2 } else { 0.6 } + if hover { 0.25 } else { 0.0 };
                pen::set_a(cr, base, a * fade);
                let _ = cr.fill();
            } else {
                let top = g.corners(x0, y0, x1, y1, z1 + hz);
                let a = (if quiet { 0.55 } else { 1.0 }) * fade;
                let face = if hover { base.mix(t.strong, 0.3) } else { base };
                // The side, the front, the top.
                poly(cr, &[foot[1], foot[2], top[2], top[1]]);
                pen::set_a(cr, face.mix(t.bg, 0.55), a);
                let _ = cr.fill();
                poly(cr, &[foot[0], foot[1], top[1], top[0]]);
                pen::set_a(cr, face.mix(t.bg, 0.28), a);
                let _ = cr.fill();
                poly(cr, &top);
                pen::set_a(cr, face.mix(t.strong, 0.12), a);
                let _ = cr.fill();
                prog_hits.push((
                    pt.clone(),
                    Shape::Rect(
                        top[0].0,
                        top[0].1,
                        top[1].0 - top[0].0,
                        foot[0].1 - top[0].1,
                    ),
                ));
                prog_hits.push((pt.clone(), Shape::Quad(top)));
            }
            if p.paused {
                // Held still: its outline only, like ice around it.
                let top = g.corners(x0, y0, x1, y1, z1 + hz);
                poly(cr, &[foot[0], foot[1], top[1], top[0]]);
                poly(cr, &top);
                pen::set_a(cr, t.strong, 0.8 * fade);
                cr.set_line_width(1.0);
                let _ = cr.stroke();
            }
            if mine || app.is_focus(&pt) {
                poly(cr, &g.corners(x0 - 1.5, y0 - 2.0, x1 + 1.5, y1 + 2.0, z1));
                pen::set(cr, t.accent);
                cr.set_line_width(1.2);
                let _ = cr.stroke();
            }
            prog_hits.push((pt, Shape::Quad(foot)));
            // The group's name goes over its leader.
            if mi == 0 {
                heads[gi] = Some(g.p((x0 + x1) / 2.0, (y0 + y1) / 2.0, z1 + hz));
            }
        }
        // The near pillars are in the way of the far ones: they answer first.
        prog_hits.reverse();

        // Names over the programs worth one: what counts, what is picked,
        // what talks, what is busy. A name that would cover another is left.
        let mut order: Vec<usize> = (0..groups.len())
            .filter(|&i| {
                let x = &groups[i];
                x.bad || x.conns > 0 || x.cpu >= 10.0 || sel_proc.is_some_and(|s| s.name == x.name)
            })
            .collect();
        order.sort_by_key(|&i| {
            let x = &groups[i];
            (
                !sel_proc.is_some_and(|s| s.name == x.name),
                !x.bad,
                std::cmp::Reverse(x.conns),
            )
        });
        let mut tips: Vec<Option<(f64, f64)>> = vec![None; groups.len()];
        for i in order {
            let x = &groups[i];
            let Some(head) = heads[i] else { continue };
            let name = pen::text(&pc, x.name, NOTE, true);
            let use_ = pen::text(&pc, &format!("{}%", x.cpu.round() as u32), NOTE, false);
            let (nw, nh) = pen::size(&name);
            let (uw, _) = pen::size(&use_);
            let full = nw + 6.0 + uw;
            // Over its leader, or a little to either side when that is taken.
            let forced = x.bad || sel_proc.is_some_and(|s| s.name == x.name);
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
            let free = spots
                .iter()
                .map(|at| (at.0.clamp(4.0, (w - full - 4.0).max(4.0)), at.1, full, nh))
                .find(|b| !taken.iter().any(|r| overlaps(*r, plated(*b))));
            let Some(b) = free.or(forced.then_some((head.0 + 12.0, head.1 + 2.0, full, nh))) else {
                continue;
            };
            taken.push(plated(b));
            // A name stands on a plate of its own: blocks, threads and other
            // names behind it never run through the letters.
            out.plate(b);
            let fade = if !focused || stands_out(x.name) {
                1.0
            } else {
                0.5
            };
            out.text_a(
                &name,
                b.0,
                b.1,
                if x.bad { t.bad_text } else { t.strong },
                fade,
            );
            out.text_a(&use_, b.0 + nw + 6.0, b.1, t.muted, fade);
            prog_hits.insert(
                0,
                (
                    Target::Process(x.members[0].key.clone()),
                    Shape::Rect(b.0, b.1, b.2, b.3),
                ),
            );
            tips[i] = Some((head.0, b.1 - 2.0));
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
        let placed = m.places.iter().any(|p| p.at.is_some()) || m.home.is_some();
        if placed {
            // The lines of the world, then its land.
            pen::set_a(cr, t.muted, 0.16);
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
            let dots = self.land(fr, (114.0 * g.w / SHEET_MIN).round() as usize);
            let r = (0.95 * g.s).max(0.7);
            for (fx, fy) in dots {
                let (x, y) = g.p(fx as f64 * g.w, fy as f64 * D, z2);
                cr.rectangle(x - r, y - r, r * 2.0, r * 2.0);
            }
            pen::set_a(cr, t.fg, 0.5);
            let _ = cr.fill();
        } else {
            let l = pen::text(&pc, "Where these places are is not known yet", NOTE, false);
            let (lw, lh) = pen::size(&l);
            let mid = g.p(g.w / 2.0, D * 0.25, z2);
            out.text(&l, mid.0 - lw / 2.0, mid.1 - lh / 2.0, t.muted);
        }
        // This computer: where every thread from below arrives.
        let home_at = m.home.map(map).unwrap_or((g.w / 2.0, D / 2.0));
        let home = g.p(home_at.0, home_at.1, z2);

        // ---------------------------------------------- programs to network
        for (i, x) in groups.iter().enumerate() {
            if x.conns == 0 {
                continue;
            }
            let Some(from) = tips[i].or(heads[i]) else {
                continue;
            };
            let fade = if !focused || stands_out(x.name) {
                1.0
            } else {
                0.15
            };
            let col = colour(x);
            let wide = 0.9 + (x.conns as f64).sqrt() * 0.3;
            rise(cr, from, home);
            pen::set_a(cr, col, 0.18 * fade * threads);
            cr.set_line_width(wide + 4.0);
            let _ = cr.stroke();
            rise(cr, from, home);
            pen::set_a(cr, col, fade * threads);
            cr.set_line_width(wide);
            let _ = cr.stroke();
        }

        // Arcs from this computer to every place, the busiest drawn last.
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
            let dist = (q.0 - home_at.0).hypot(q.1 - home_at.1);
            // As high as the distance asks, and never out of the drawing.
            let mid = g.p((q.0 + home_at.0) / 2.0, (q.1 + home_at.1) / 2.0, z2);
            let lift = (26.0 + dist * 0.34)
                .min(150.0)
                .min((mid.1 - 8.0) / g.s)
                .max(8.0);
            let grow = app.arc_progress(&p.label) * threads;
            let steps = 28;
            let upto = (grow * steps as f64).round() as usize;
            let wide = 1.0 + (p.connections as f64).sqrt() * 0.42;
            for (extra, a) in [(5.0, 0.16), (0.0, 1.0)] {
                for k in 0..=upto {
                    let u = k as f64 / steps as f64;
                    let (x, y) = g.p(
                        home_at.0 + (q.0 - home_at.0) * u,
                        home_at.1 + (q.1 - home_at.1) * u,
                        z2 + lift * 4.0 * u * (1.0 - u),
                    );
                    if k == 0 {
                        cr.move_to(x, y);
                    } else {
                        cr.line_to(x, y);
                    }
                }
                pen::set_a(cr, col, a);
                cr.set_line_width(wide + extra);
                cr.set_line_cap(cairo::LineCap::Round);
                let _ = cr.stroke();
            }
            dots.push((p, g.p(q.0, q.1, z2), col, upto == steps));
        }
        // Their points and names over all the arcs.
        let mut named = taken;
        named.extend(
            dots.iter()
                .map(|(_, at, _, _)| (at.0 - 5.0, at.1 - 5.0, 10.0, 10.0)),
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
                cr.arc(
                    at.0,
                    at.1,
                    if on { 5.0 } else { 3.4 },
                    0.0,
                    std::f64::consts::TAU,
                );
                pen::set(cr, *col);
                let _ = cr.fill_preserve();
                pen::set(cr, t.bg);
                cr.set_line_width(1.5);
                let _ = cr.stroke();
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
                .find(|b| {
                    b.0 >= 7.0
                        && b.0 + b.2 <= w - 7.0
                        && !named.iter().any(|r| overlaps(*r, plated(*b)))
                });
            let Some(b) = free else { continue };
            named.push(plated(b));
            // A name that had to step away from its point is tied to it.
            let near = (at.0.clamp(b.0, b.0 + b.2), at.1.clamp(b.1, b.1 + b.3));
            if (near.0 - at.0).hypot(near.1 - at.1) > 12.0 {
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
        for (rx, a) in [(30.0, 0.35), (19.0, 0.8)] {
            cr.save().ok();
            cr.translate(home.0, home.1);
            cr.scale(1.0, 0.42);
            cr.arc(0.0, 0.0, rx * g.s, 0.0, std::f64::consts::TAU);
            cr.restore().ok();
            pen::set_a(cr, t.accent, a);
            cr.set_line_width(1.3);
            let _ = cr.stroke();
        }
        cr.arc(home.0, home.1, 2.6, 0.0, std::f64::consts::TAU);
        pen::set(cr, t.strong);
        let _ = cr.fill();

        posts(cr, &g, &[(0.0, 0.0), (g.w, 0.0)], z0, z2, &t);

        // What a click lands on, the nearest sheet first.
        for (target, shape) in place_hits.into_iter().chain(prog_hits).chain(folder_hits) {
            out.hit(target, shape);
        }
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
}
