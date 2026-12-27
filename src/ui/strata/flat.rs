//! One sheet of the stage laid flat: a plan on which everything has a name.
//! It takes the place of a list: the folders with their subfolders and the
//! quarantine, the map with every place and what is open to the network,
//! or the programs that do something, each where a click finds it. The
//! other two sheets wait as edges above it.

use super::{
    Group, Strata, city, frame, groups, open_threats, weight, {App, Cmd, Out, Shape, Target, pen},
};
use crate::firewall::Status as Firewall;
use crate::model::{Model, ScanState};
use crate::theme::{Rgb, Tones};
use crate::ui::attention;
use crate::ui::canvas::within;
use crate::ui::prefs::Part;
use crate::ui::text;
use gtk::cairo;

/// A name and what it says, on two lines: the sheets' captions.
const NAME: f64 = 0.94;
const NOTE: f64 = 0.78;
const SMALL: f64 = 0.7;

type Rect = (f64, f64, f64, f64);

fn rect(cr: &cairo::Context, r: Rect) {
    cr.rectangle(
        r.0.round() + 0.5,
        r.1.round() + 0.5,
        r.2.round(),
        r.3.round(),
    );
}

/// Split `r` among `items` (index, weight) by their weights: the heavier
/// half on one side, the rest on the other, along the longer side each
/// time. `items` heaviest first.
fn treemap(items: &[(usize, f64)], r: Rect, out: &mut Vec<(usize, Rect)>) {
    match items {
        [] => {}
        [one] => out.push((one.0, r)),
        _ => {
            let total: f64 = items.iter().map(|i| i.1).sum();
            let (mut acc, mut k) = (0.0, 0);
            while k < items.len() - 1 && acc < total / 2.0 {
                acc += items[k].1;
                k += 1;
            }
            let share = if total > 0.0 { acc / total } else { 0.5 };
            let (a, b) = if r.2 >= r.3 {
                (
                    (r.0, r.1, r.2 * share, r.3),
                    (r.0 + r.2 * share, r.1, r.2 * (1.0 - share), r.3),
                )
            } else {
                (
                    (r.0, r.1, r.2, r.3 * share),
                    (r.0, r.1 + r.3 * share, r.2, r.3 * (1.0 - share)),
                )
            };
            treemap(&items[..k], a, out);
            treemap(&items[k..], b, out);
        }
    }
}

/// A folder's column narrower than this has no room for a name that says
/// which folder it is.
const NAMED_FROM: f64 = 46.0;
/// How high the line is that the way back has to itself in a wide window.
const BACK_ROW: f64 = 30.0;
/// From this width on a window that is not wide shows the key with the way
/// back; under it the sheet's own line has no room for it.
const BACK_KEY_FROM: f64 = 640.0;

/// A way back to the three sheets as they stand by themselves: a small stack
/// of sheets, a few words and, where there is room, the key that does the
/// same.
pub(super) struct Way {
    words: gtk::pango::Layout,
    key: Option<gtk::pango::Layout>,
    cmd: Cmd,
}

impl Way {
    const ICON: f64 = 15.0;
    const GAP: f64 = 7.0;
    const INNER: f64 = 8.0;

    pub(super) fn new(pc: &gtk::pango::Context, words: &str, key: Option<&str>, cmd: Cmd) -> Way {
        Way {
            words: pen::text(pc, words, SMALL, false),
            key: key.map(|k| pen::text(pc, k, 0.62, false)),
            cmd,
        }
    }

    pub(super) fn size(&self) -> (f64, f64) {
        let (ww, wh) = pen::size(&self.words);
        let key = (self.key.as_ref()).map_or(0.0, |k| Self::GAP + pen::size(k).0 + 8.0);
        (
            Self::INNER + Self::ICON + Self::GAP + ww + key + Self::INNER,
            wh + 8.0,
        )
    }

    /// Draw it with its left top at `at`.
    pub(super) fn draw(self, cr: &cairo::Context, out: &mut Out, t: &Tones, at: (f64, f64)) {
        let (wide, tall) = self.size();
        let b = (at.0, at.1, wide, tall);
        rect(cr, b);
        pen::set_a(cr, t.fg, 0.07);
        let _ = cr.fill_preserve();
        pen::set_a(cr, t.fg, 0.7);
        cr.set_line_width(1.0);
        let _ = cr.stroke();
        let mut x = b.0 + Self::INNER;
        let mid = b.1 + b.3 / 2.0;
        // Three sheets, one above the other.
        for i in 0..3 {
            let y = (mid - 6.5 + f64::from(i) * 4.5).round();
            cr.move_to(x + 3.0, y);
            cr.line_to(x + Self::ICON, y);
            cr.line_to(x + Self::ICON - 3.0, y + 3.0);
            cr.line_to(x, y + 3.0);
            cr.close_path();
        }
        pen::set_a(cr, t.fg, 0.85);
        let _ = cr.fill();
        x += Self::ICON + Self::GAP;
        out.text(&self.words, x, b.1 + 4.0, t.strong);
        x += pen::size(&self.words).0 + Self::GAP;
        if let Some(key) = &self.key {
            let (kw, kh) = pen::size(key);
            let kb = (x, mid - kh / 2.0 - 1.0, kw + 8.0, kh + 2.0);
            rect(cr, kb);
            pen::set_a(cr, t.muted, 0.6);
            let _ = cr.stroke();
            out.text(key, kb.0 + 4.0, kb.1 + 1.0, t.muted);
        }
        out.link(
            Shape::Rect(b.0 - 2.0, b.1 - 2.0, b.2 + 4.0, b.3 + 4.0),
            self.cmd,
        );
    }
}

/// What the plan needs to know about where it is drawn.
struct Room {
    /// The plan itself.
    plan: Rect,
    /// Beside it on the right: what is set apart (the quarantine, what is
    /// open to the network).
    side: Rect,
    /// Where the captions end, on the left of the plan.
    cap: f64,
    w: f64,
}

/// A small bordered word that opens the settings it states.
fn chip(
    cr: &cairo::Context,
    out: &mut Out,
    right: f64,
    y: f64,
    words: &str,
    part: Part,
    t: &Tones,
) -> f64 {
    let l = pen::text(&out.pc.clone(), words, SMALL, false);
    // Never out past the window's edge on the left.
    pen::cap(&l, (right - 14.0 - 12.0).max(20.0));
    let (lw, lh) = pen::size(&l);
    let b = (right - lw - 12.0, y, lw + 12.0, lh + 4.0);
    rect(cr, b);
    pen::set_a(cr, t.muted, 0.55);
    cr.set_line_width(1.0);
    let _ = cr.stroke();
    out.text(&l, b.0 + 6.0, y + 2.0, t.fg);
    out.link(Shape::Rect(b.0, b.1, b.2, b.3), Cmd::Settings(part));
    lh + 9.0
}

pub(super) fn draw(
    st: &Strata,
    app: &App,
    cr: &cairo::Context,
    w: f64,
    h: f64,
    out: &mut Out,
    sheet: &Target,
) {
    let m = app.model.borrow();
    let t = app.tones.get();
    let pc = out.pc.clone();
    let pad = 24.0;
    // A window that is not wide has no room beside the plan: the names
    // stand over it. A column of names and settings on the left would
    // leave the plan a strip, and its own words cut short.
    let tiny = w < 1180.0;
    let pad = if tiny { 14.0 } else { pad };
    // The column on the left holds what is set whole: "local connections
    // left out" is not cut short for a window that has the room.
    let chips = chips_of(&m, sheet);
    let chip_w = (chips.iter())
        .map(|c| pen::size(&pen::text(&pc, &c.0, SMALL, false)).0 + 14.0)
        .fold(0.0, f64::max);
    let cap_w = if tiny {
        80.0
    } else {
        (w * 0.17).clamp(176.0, 230.0).max(chip_w.min(w * 0.24))
    };
    // The box beside the plan is at least as wide as its own title, where
    // the window has that; in a very small window the title takes two lines.
    let title_w = pen::size(&pen::text(&pc, side_title(sheet), NOTE, true)).0 + 22.0;
    let side_w = if tiny {
        (w * 0.3).clamp(110.0, 230.0).max(title_w.min(w * 0.4))
    } else {
        (w * 0.15).clamp(150.0, 210.0).max(title_w.min(w * 0.25))
    };
    let x0 = if tiny { pad } else { pad + cap_w + 22.0 };
    let x1 = (w - pad - side_w - 18.0).max(x0 + 120.0);
    // In a wide window the way back has the first line of the corner to
    // itself; the other two sheets start under it.
    let lift = if tiny { 0.0 } else { BACK_ROW };
    // The plan starts under the two other sheets, however low the window.
    let edge_row = pen::size(&pen::text(&pc, "Files", NOTE, true)).1 + 12.0;
    let (y0, y1) = (
        if tiny {
            124.0
        } else {
            16.0 + lift + 2.0 * edge_row + 2.0
        },
        h - 40.0,
    );
    let room = Room {
        plan: (x0, y0, x1 - x0, (y1 - y0).max(60.0)),
        side: (
            x1 + 18.0,
            y0,
            (w - pad - x1 - 18.0).max(60.0),
            (y1 - y0).max(60.0),
        ),
        cap: if tiny { pad + cap_w } else { x0 - 22.0 },
        w,
    };

    // The other two sheets: an edge each, a click away.
    let groups_all = groups(&m);
    let running: usize = groups_all.iter().map(|x| x.members.len()).sum();
    let all = [
        (Target::Network, "Network", "1", text::net_summary(&m)),
        (
            Target::Programs,
            "Programs",
            "2",
            format!("{} running", m.processes.running.max(running)),
        ),
        (Target::Files, "Files", "3", text::files_summary(&m)),
    ];
    let mut y = 16.0 + lift;
    for (target, name, _, says) in all.iter().filter(|a| a.0 != *sheet) {
        let l = pen::text(&pc, name, NOTE, true);
        let (lw, lh) = pen::size(&l);
        let lit = app.is_hover(target) || app.is_focus(target);
        out.text(&l, room.cap - lw, y, if lit { t.strong } else { t.muted });
        let (ex0, ex1) = (
            if tiny { room.cap + 14.0 } else { room.plan.0 },
            room.plan.0 + room.plan.2,
        );
        cr.move_to(ex0 + 16.0, y + 3.0);
        cr.line_to(ex1 - 16.0, y + 3.0);
        cr.line_to(ex1, y + lh - 3.0);
        cr.line_to(ex0, y + lh - 3.0);
        cr.close_path();
        pen::set_a(cr, t.muted, if lit { 0.3 } else { 0.14 });
        let _ = cr.fill_preserve();
        pen::set_a(cr, t.muted, 0.35);
        cr.set_line_width(1.0);
        let _ = cr.stroke();
        // As much of what it says as fits, whole parts only: "63
        // connections" before "63 connections · 7 pl…".
        // To the window's edge: the box under it is not what holds it.
        let most = w - pad - room.side.0;
        let s = whole_parts(&pc, says, SMALL, most);
        pen::cap(&s, most);
        out.text(&s, room.side.0, y + 1.0, t.muted);
        out.hit(
            target.clone(),
            Shape::Rect(pad, y - 4.0, w - 2.0 * pad, lh + 8.0),
        );
        y += lh + 12.0;
    }

    // The way back to the three sheets standing, where a way back is
    // looked for: the top left corner. Where the names stand over the plan
    // it is at the right of this sheet's own line, over the side box.
    let key = (!tiny || w >= BACK_KEY_FROM).then_some("Esc");
    let way = Way::new(&pc, "all sheets", key, Cmd::Sheets);
    let back_w = way.size().0;
    let at = if tiny {
        (w - pad - back_w, y0 - 30.0)
    } else {
        (pad, 12.0)
    };
    way.draw(cr, out, &t, at);

    // This sheet's name, what it says, and what is set for it.
    let (_, name, key, _) = all.iter().find(|a| a.0 == *sheet).expect("a sheet");
    let title = pen::text(&pc, name, NAME, true);
    let (tw, th) = pen::size(&title);
    let hint = pen::text(&pc, key, 0.72, false);
    let (kw, kh) = pen::size(&hint);
    // In a small window: one line over the plan, the name then what it says.
    let mut cy = if tiny { y0 - th - 12.0 } else { y0 };
    let title_x = if tiny { pad } else { room.cap - kw - 17.0 - tw };
    out.text(&title, title_x, cy, t.strong);
    let kb = (
        title_x + tw + 8.0,
        cy + (th - kh) / 2.0 - 1.0,
        kw + 9.0,
        kh + 2.0,
    );
    rect(cr, kb);
    pen::set_a(cr, t.muted, 0.6);
    cr.set_line_width(1.0);
    let _ = cr.stroke();
    out.text(&hint, kb.0 + 5.0, kb.1 + 1.0, t.muted);
    out.hit(
        sheet.clone(),
        Shape::Rect(title_x - 4.0, cy - 3.0, tw + kw + 25.0, th + 6.0),
    );
    if !tiny {
        cy += th + 4.0;
    }
    let scanning = matches!(m.scan, ScanState::Running { .. });
    let threats = open_threats(&m);
    let lines: Vec<(String, Rgb)> = match sheet {
        Target::Network => text::net_summary(&m)
            .split(" · ")
            .map(|x| (x.to_string(), t.muted))
            .collect(),
        Target::Programs => {
            let counted = m.processes.counted().count();
            vec![if counted > 0 {
                (format!("{counted} suspicious"), t.bad_text)
            } else {
                (
                    format!("{} running", m.processes.running.max(running)),
                    t.muted,
                )
            }]
        }
        _ => {
            let ink = if scanning {
                t.accent
            } else if threats.is_empty() {
                t.muted
            } else {
                t.bad_text
            };
            let mut v: Vec<(String, Rgb)> = text::files_lines(&m)
                .into_iter()
                .enumerate()
                .map(|(i, x)| (x, if i == 0 { ink } else { t.muted }))
                .collect();
            if let Some(left) = m.scan_progress.secs_left.filter(|_| scanning) {
                v.push((text::time_left(left), t.muted));
            }
            v
        }
    };
    if tiny {
        let words: Vec<&str> = lines.iter().map(|l| l.0.as_str()).collect();
        let from = title_x + tw + kw + 30.0;
        let most = w - pad - back_w - 12.0 - from;
        let l = whole_parts(&pc, &words.join(" · "), NOTE, most);
        let (lw, lh) = pen::size(&l);
        // Not even its first part whole: the plan under it says it.
        if lw <= most {
            let ink = lines.first().map_or(t.muted, |l| l.1);
            out.text(&l, from, cy + (th - lh) / 2.0, ink);
        }
    } else {
        for (words, ink) in &lines {
            let l = pen::text(&pc, words, NOTE, false);
            pen::cap(&l, cap_w);
            let (lw, lh) = pen::size(&l);
            out.text(&l, room.cap - lw, cy, *ink);
            cy += lh + 1.0;
        }
    }
    cy += 8.0;
    // What is set stands beside the plan; a small window has `,` for it.
    for (words, part) in chips.iter().filter(|_| !tiny) {
        cy += chip(cr, out, room.cap, cy, words, *part, &t);
    }

    match sheet {
        Target::Network => network(st, app, cr, out, &m, &t, &room),
        Target::Programs => programs(app, cr, out, &m, &t, &room, &groups_all),
        _ => files(app, cr, out, &m, &t, &room),
    }
}

/// A title over a box set apart on the right, dashed in `ink`.
/// `words` are parts joined by " · ": as many of them, from the first, as
/// `max` holds whole. "63 connections" says more than "63 connections · 7 pl…".
/// Only a first part too long by itself is cut short.
fn whole_parts(pc: &gtk::pango::Context, words: &str, scale: f64, max: f64) -> gtk::pango::Layout {
    let mut parts: Vec<&str> = words.split(" · ").collect();
    loop {
        let l = pen::text(pc, &parts.join(" · "), scale, false);
        if pen::size(&l).0 <= max || parts.len() == 1 {
            return l;
        }
        parts.pop();
    }
}

/// What is set for a sheet, in a few words each, with the settings they
/// open.
fn chips_of(m: &Model, sheet: &Target) -> Vec<(String, Part)> {
    let on = |b: bool| if b { "on" } else { "off" };
    match sheet {
        Target::Network => vec![
            (
                format!("looks every {} s", m.settings.refresh_secs),
                Part::Network,
            ),
            (
                format!(
                    "local connections {}",
                    if m.settings.show_local {
                        "counted"
                    } else {
                        "left out"
                    }
                ),
                Part::Network,
            ),
            (
                match m.protection.firewall {
                    Firewall::On => "firewall on".to_string(),
                    Firewall::Off => "firewall off".to_string(),
                    _ => "firewall unknown".to_string(),
                },
                Part::Network,
            ),
            (
                format!("record {}", on(m.settings.keep_history)),
                Part::History,
            ),
        ],
        Target::Files => vec![
            (format!("watch {}", on(m.settings.watch)), Part::Files),
            (
                format!("quarantine on arrival {}", on(m.settings.quarantine_new)),
                Part::Files,
            ),
            ("virus scanner".to_string(), Part::Files),
        ],
        _ => Vec::new(),
    }
}

/// What the box beside a sheet's plan is called.
fn side_title(sheet: &Target) -> &'static str {
    match sheet {
        Target::Network => "open to your network",
        Target::Programs => "suspicious",
        _ => "quarantine",
    }
}

fn side_box(cr: &cairo::Context, out: &mut Out, r: Rect, title: &str, ink: Rgb, t: &Tones) -> f64 {
    rect(cr, r);
    pen::set_a(cr, ink, 0.7);
    cr.set_line_width(1.0);
    cr.set_dash(&[3.0, 3.0], 0.0);
    let _ = cr.stroke();
    cr.set_dash(&[], 0.0);
    let l = pen::text(&out.pc.clone(), title, NOTE, true);
    pen::wrap(&l, (r.2 - 18.0).max(20.0));
    let (_, lh) = pen::size(&l);
    out.text(&l, r.0 + 10.0, r.1 + 8.0, t.strong);
    r.1 + 8.0 + lh + 8.0
}

/// One thing in a side box: a mark, its name, and a quieter line under it.
/// Returns how high it is; nothing is drawn where it would not fit.
#[allow(clippy::too_many_arguments)]
fn side_row(
    app: &App,
    cr: &cairo::Context,
    out: &mut Out,
    r: Rect,
    y: f64,
    mark: (&str, Rgb),
    name: &str,
    sub: &str,
    target: Target,
    t: &Tones,
) -> f64 {
    let pc = out.pc.clone();
    let n = pen::text(&pc, name, NOTE, false);
    let s = pen::text(&pc, sub, SMALL, false);
    let g = pen::text(&pc, mark.0, NOTE, false);
    let (gw, nh) = pen::size(&g);
    let (_, sh) = pen::size(&s);
    let tall = nh + sh + 9.0;
    if y + tall > r.1 + r.3 - 4.0 {
        return 0.0;
    }
    pen::cap(&n, r.2 - gw - 26.0);
    pen::cap(&s, r.2 - gw - 26.0);
    let b = (r.0 + 5.0, y - 2.0, r.2 - 10.0, tall - 3.0);
    if app.is_sel(&target) || app.is_focus(&target) {
        pen::focus_rect(cr, b.0, b.1, b.2, b.3, t.accent);
    } else if app.is_hover(&target) {
        rect(cr, b);
        pen::set_a(cr, t.muted, 0.12);
        let _ = cr.fill();
    }
    out.text(&g, r.0 + 10.0, y, mark.1);
    out.text(&n, r.0 + 16.0 + gw, y, t.strong);
    out.text(&s, r.0 + 16.0 + gw, y + nh + 1.0, t.muted);
    out.hit(target, Shape::Rect(b.0, b.1, b.2, b.3));
    tall
}

fn files(app: &App, cr: &cairo::Context, out: &mut Out, m: &Model, t: &Tones, room: &Room) {
    let pc = out.pc.clone();
    let (px, py, pw, ph) = room.plan;
    let scanning = matches!(m.scan, ScanState::Running { .. });
    let threats = open_threats(m);
    // A column to a folder, as wide as it weighs, none too narrow to name.
    let n = m.folders.len();
    let gap = 4.0;
    let least = 58.0_f64.min((pw - gap * n.saturating_sub(1) as f64) / n.max(1) as f64);
    let spare = (pw - gap * n.saturating_sub(1) as f64 - least * n as f64).max(0.0);
    let total: f64 = m.folders.iter().map(weight).sum::<f64>().max(1.0);
    let mut x = px;
    let mut column_hits = Vec::new();
    for (i, f) in m.folders.iter().enumerate() {
        let cw = least + spare * weight(f) / total;
        let ink = app.folder_colour(i, 2);
        let col = (x, py, cw, ph);
        let target = Target::Folder(f.path.clone());
        // Its ground: a grain of small cells, as the sheet has.
        rect(cr, col);
        pen::set_a(cr, ink, 0.09);
        let _ = cr.fill();
        let step = 8.0;
        let mut gy = py + 4.0;
        while gy < py + ph - 8.0 {
            let mut gx = x + 4.0;
            while gx < x + cw - 4.0 {
                cr.rectangle(gx, gy, 4.0, 4.0);
                gx += step;
            }
            gy += step;
        }
        pen::set_a(cr, ink, 0.2);
        let _ = cr.fill();
        // Its foot in its colour; a scan fills it as it goes.
        cr.rectangle(x, py + ph - 4.0, cw, 4.0);
        pen::set_a(cr, ink, if scanning { 0.4 } else { 1.0 });
        let _ = cr.fill();
        if scanning && let Some(done) = m.scan_progress.folder_fraction(&f.path) {
            cr.rectangle(x, py + ph - 4.0, cw * done, 4.0);
            pen::set(cr, t.accent);
            let _ = cr.fill();
        }
        // Its name and how much is in it.
        // A column too narrow for "~/Documents" says "Documents": cut to
        // "~/D…" it could be Downloads or Desktop as well.
        let mut name = pen::text(&pc, &f.label, NOTE, true);
        if pen::size(&name).0 > cw - 14.0
            && let Some(last) = f.label.trim_end_matches('/').rsplit('/').next()
            && !last.is_empty()
        {
            name = pen::text(&pc, last, NOTE, true);
        }
        pen::cap(&name, cw - 14.0);
        let (nw, nh) = pen::size(&name);
        // A column with room for a letter or two stands without a name: a
        // click on it says which folder it is.
        if cw >= NAMED_FROM {
            out.plate((x + 7.0, py + 7.0, nw, nh));
            out.text(&name, x + 7.0, py + 7.0, t.strong);
        }
        let count = pen::text(
            &pc,
            &if cw > 96.0 {
                format!("{} files", text::thousands(f.files))
            } else {
                text::thousands(f.files)
            },
            SMALL,
            false,
        );
        // A number cut short ("9,…") says nothing: whole, or not at all.
        let (count_w, ch) = pen::size(&count);
        if count_w <= cw - 10.0 {
            out.text(
                &count,
                x + 7.0_f64.min((cw - count_w) / 2.0),
                py + nh + 13.0,
                t.muted,
            );
        }
        let mut top = py + nh + ch + 20.0;
        // What has a story stands as a tile of its own: a threat, files
        // the scan could not read.
        let mine: Vec<_> = threats
            .iter()
            .filter(|th| th.path.starts_with(&format!("{}/", f.path)))
            .collect();
        for th in &mine {
            let l = pen::text(
                &pc,
                &format!("■ {}", attention::file_name(&th.path)),
                NOTE,
                true,
            );
            pen::cap(&l, cw - 22.0);
            let (lw, lh) = pen::size(&l);
            let b = (x + 6.0, top, (lw + 12.0).min(cw - 12.0), lh + 6.0);
            rect(cr, b);
            pen::set_a(cr, t.bg, 0.9);
            let _ = cr.fill_preserve();
            pen::set(cr, t.bad);
            cr.set_line_width(1.0);
            let _ = cr.stroke();
            out.text(&l, b.0 + 6.0, top + 3.0, t.bad_text);
            top += lh + 11.0;
        }
        let unread = (m.scan_warnings.unreadable.iter())
            .filter(|p| p.starts_with(&format!("{}/", f.path)))
            .count();
        if unread > 0 {
            let l = pen::text(&pc, &format!("▲ {unread} not read"), NOTE, false);
            pen::cap(&l, cw - 14.0);
            let (_, lh) = pen::size(&l);
            out.text(&l, x + 8.0, top, t.warn);
            top += lh + 6.0;
        }
        // Its subfolders, each as large as it is; the files loose in the
        // folder itself keep the rest of the ground.
        let body = (x + 6.0, top, cw - 12.0, py + ph - 12.0 - top);
        if body.2 > 30.0 && body.3 > 22.0 && !f.children.is_empty() {
            let inner: u64 = f.children.iter().map(|c| c.files).sum();
            let mut items: Vec<(usize, f64)> = (f.children.iter().enumerate())
                .map(|(k, c)| (k, (c.files.max(1) as f64).sqrt()))
                .collect();
            let loose = f.files.saturating_sub(inner);
            if loose > 0 {
                items.push((usize::MAX, (loose as f64).sqrt()));
            }
            items.sort_by(|a, b| b.1.total_cmp(&a.1));
            let mut placed = Vec::new();
            treemap(&items, body, &mut placed);
            for (k, r) in placed {
                let Some(c) = f.children.get(k) else { continue };
                let r = (r.0 + 2.0, r.1 + 2.0, r.2 - 4.0, r.3 - 4.0);
                if r.2 < 10.0 || r.3 < 10.0 {
                    continue;
                }
                let ct = Target::Folder(c.path.clone());
                let lit = app.is_sel(&ct) || app.is_focus(&ct);
                rect(cr, r);
                pen::set_a(cr, ink, if app.is_hover(&ct) || lit { 0.36 } else { 0.2 });
                let _ = cr.fill_preserve();
                pen::set_a(cr, ink, 0.75);
                cr.set_line_width(1.0);
                let _ = cr.stroke();
                if lit {
                    pen::focus_rect(cr, r.0, r.1, r.2, r.3, t.accent);
                }
                if r.2 > 44.0 && r.3 > 20.0 {
                    let l = pen::text(
                        &pc,
                        &format!("{} {}", c.label, text::thousands(c.files)),
                        SMALL,
                        false,
                    );
                    pen::cap(&l, r.2 - 12.0);
                    out.text(&l, r.0 + 6.0, r.1 + 5.0, t.strong);
                }
                out.hit(ct, Shape::Rect(r.0, r.1, r.2, r.3));
            }
        }
        if app.is_sel(&target) || app.is_focus(&target) {
            pen::focus_rect(cr, col.0, col.1, col.2, col.3, t.accent);
        }
        column_hits.push((target, Shape::Rect(col.0, col.1, col.2, col.3)));
        x += cw + gap;
    }
    for (target, shape) in column_hits {
        out.hit(target, shape);
    }

    // Under the plan: one more folder, and how the last scan went.
    let add = pen::text(&pc, "+ add a folder", NOTE, false);
    let (aw, ah) = pen::size(&add);
    let b = (px, py + ph + 9.0, aw + 20.0, ah + 8.0);
    rect(cr, b);
    pen::set_a(cr, t.muted, 0.6);
    cr.set_line_width(1.0);
    cr.set_dash(&[3.0, 3.0], 0.0);
    let _ = cr.stroke();
    cr.set_dash(&[], 0.0);
    out.text(&add, b.0 + 10.0, b.1 + 4.0, t.muted);
    out.link(Shape::Rect(b.0, b.1, b.2, b.3), Cmd::PickFolder);
    if let Some(s) = m.timeline.scans.iter().min_by_key(|s| s.ago_secs) {
        let words = format!(
            "last scan {} · {} files · {}",
            text::clock(s.ago_secs),
            text::thousands(s.files),
            match s.threats {
                0 => "nothing found".to_string(),
                n => text::plural(n, "threat", "threats"),
            }
        );
        let l = whole_parts(&pc, &words, NOTE, pw - aw - 60.0);
        let (lw, lh) = pen::size(&l);
        // No room for "last scan 15:19" whole: the timeline has it.
        if lw <= pw - aw - 60.0 {
            let at = (px + pw - lw - 18.0, py + ph + 13.0);
            let target = Target::Scan(crate::ui::timeline::scan_time(m.now, s));
            let lit = app.is_hover(&target) || app.is_sel(&target);
            out.text(&l, at.0, at.1, if lit { t.strong } else { t.muted });
            cr.arc(
                px + pw - 6.0,
                at.1 + lh / 2.0,
                4.5,
                0.0,
                std::f64::consts::TAU,
            );
            pen::set(cr, if s.threats > 0 { t.bad } else { t.strong });
            cr.set_line_width(1.4);
            let _ = cr.stroke();
            out.hit(
                target,
                Shape::Rect(at.0 - 4.0, at.1 - 3.0, lw + 26.0, lh + 6.0),
            );
        }
    }

    // Set apart: what is in quarantine, each file by its name.
    let ink = if m.quarantine.is_empty() {
        t.muted
    } else {
        t.bad
    };
    let mut y = side_box(cr, out, room.side, side_title(&Target::Files), ink, t);
    if m.quarantine.is_empty() {
        let l = pen::text(&pc, "nothing in it", SMALL, false);
        out.text(&l, room.side.0 + 10.0, y, t.muted);
    }
    let mut left = m.quarantine.len();
    for q in &m.quarantine {
        let name = attention::file_name(&q.original);
        let name = if name.is_empty() { q.id.as_str() } else { name };
        let sub = match q.signature.as_str() {
            "" => text::ago(m.now.saturating_sub(q.time)),
            s => format!("{s} · {}", text::ago(m.now.saturating_sub(q.time))),
        };
        let tall = side_row(
            app,
            cr,
            out,
            room.side,
            y,
            ("■", t.bad),
            name,
            &sub,
            Target::Quarantined(q.id.clone()),
            t,
        );
        if tall == 0.0 {
            break;
        }
        y += tall;
        left -= 1;
    }
    if left > 0 && !m.quarantine.is_empty() {
        let l = pen::text(&pc, &format!("+ {left} more"), SMALL, false);
        out.text(
            &l,
            room.side.0 + 10.0,
            room.side.1 + room.side.3 + 4.0,
            t.muted,
        );
    }
    let _ = room.w;
}

fn network(
    st: &Strata,
    app: &App,
    cr: &cairo::Context,
    out: &mut Out,
    m: &Model,
    t: &Tones,
    room: &Room,
) {
    let pc = out.pc.clone();
    let (px, py, pw, ph) = room.plan;
    rect(cr, room.plan);
    pen::set_a(cr, t.muted, 0.05);
    let _ = cr.fill_preserve();
    pen::set_a(cr, t.muted, 0.3);
    cr.set_line_width(1.0);
    let _ = cr.stroke();
    // The world from above, north up: its lines, then its land.
    let fr = frame(m.home, &m.places, pw / ph);
    let at = |lon: f64, lat: f64| {
        (
            px + (lon - fr[0]) / (fr[2] - fr[0]) * pw,
            py + ph - (lat - fr[1]) / (fr[3] - fr[1]) * ph,
        )
    };
    pen::set_a(cr, t.muted, 0.1);
    let step = if fr[2] - fr[0] > 200.0 { 30.0 } else { 20.0 };
    let mut lon = (fr[0] / step).ceil() * step;
    while lon < fr[2] {
        let x = at(lon, 0.0).0;
        cr.move_to(x, py);
        cr.line_to(x, py + ph);
        lon += step;
    }
    let step = if fr[3] - fr[1] > 70.0 { 20.0 } else { 15.0 };
    let mut lat = (fr[1] / step).ceil() * step;
    while lat < fr[3] {
        let y = at(0.0, lat).1;
        cr.move_to(px, y);
        cr.line_to(px + pw, y);
        lat += step;
    }
    let _ = cr.stroke();
    let cols = (pw / (ph / super::LAND_ROWS as f64)).round().max(8.0) as usize;
    for (fx, fy) in st.land(fr, cols) {
        let (x, y) = (px + f64::from(fx) * pw, py + ph - f64::from(fy) * ph);
        cr.rectangle(x - 1.6, y - 1.6, 3.2, 3.2);
    }
    pen::set_a(cr, t.muted, 0.42);
    let _ = cr.fill();

    // This computer, and a line to every place it talks to.
    let home = m.home.map(|g| at(f64::from(g.lon), f64::from(g.lat)));
    let mut placed: Vec<(&crate::model::Place, (f64, f64), f64, Rgb)> = Vec::new();
    for p in &m.places {
        let Some(g) = p.at else { continue };
        let c = at(f64::from(g.lon), f64::from(g.lat));
        let r = 4.0 + (p.connections as f64).sqrt() * 1.5;
        let ink = (p.programs.first()).map_or(t.muted, |n| app.program_colour(m, n));
        placed.push((p, c, r, ink));
    }
    let picked = |p: &crate::model::Place| {
        let target = Target::Place(p.label.clone());
        app.is_sel(&target) || app.is_focus(&target) || app.is_hover(&target)
    };
    let any_picked = placed.iter().any(|x| picked(x.0));
    if let Some(h) = home {
        for (p, c, _, ink) in &placed {
            let lit = picked(p);
            let dim = app.dimmed(&p.programs) || (any_picked && !lit);
            // A shallow bow, so lines to places in one direction part.
            let mid = (
                (h.0 + c.0) / 2.0,
                (h.1 + c.1) / 2.0 - (c.0 - h.0).abs() * 0.12,
            );
            cr.move_to(h.0, h.1);
            cr.curve_to(mid.0, mid.1, mid.0, mid.1, c.0, c.1);
            pen::set_a(
                cr,
                *ink,
                if dim {
                    0.15
                } else if lit {
                    0.95
                } else {
                    0.5
                },
            );
            cr.set_line_width(if lit { 1.8 } else { 1.1 });
            let _ = cr.stroke();
        }
    }
    let mut label_hits = Vec::new();
    // The busiest first: its name gets its place before the others'.
    placed.sort_by_key(|x| std::cmp::Reverse(x.0.connections));
    let label = |p: &crate::model::Place| {
        let name = pen::text(&pc, city(&p.label), NOTE, picked(p));
        let count = pen::text(&pc, &p.connections.to_string(), NOTE, false);
        let cw = pen::size(&count).0;
        // A long name ("San Francisco (Financial District)") stays on the
        // plan: cut short before it stands over what is beside it.
        pen::cap(&name, (pw - 14.0 - cw).max(40.0));
        (name, count)
    };
    // The points themselves, this computer's too: no name covers one.
    let points: Vec<Rect> = (placed.iter().map(|(_, c, r, _)| (*c, *r)))
        .chain(home.map(|h| (h, 5.0)))
        .map(|(c, r)| (c.0 - r, c.1 - r, 2.0 * r, 2.0 * r))
        .collect();
    // Where each name stands, given its place in this order; none for one
    // that would cover another, or a point. With `must`, the one picked is
    // named even where every spot has a point.
    let stand = |order: &[usize], must: bool| {
        let mut taken: Vec<Rect> = Vec::new();
        let mut at: Vec<Option<Rect>> = vec![None; placed.len()];
        for &i in order {
            let (p, c, r, _) = &placed[i];
            let (name, count) = label(p);
            let (nw, nh) = pen::size(&name);
            let full = nw + 6.0 + pen::size(&count).0;
            let spots = [
                (c.0 + r + 7.0, c.1 - nh / 2.0),
                (c.0 - r - 7.0 - full, c.1 - nh / 2.0),
                (c.0 - full / 2.0, c.1 - r - nh - 6.0),
                (c.0 - full / 2.0, c.1 + r + 6.0),
                (c.0 + r + 7.0, c.1 - nh - 4.0),
                (c.0 + r + 7.0, c.1 + 4.0),
                (c.0 - r - 7.0 - full, c.1 - nh - 4.0),
                (c.0 - r - 7.0 - full, c.1 + 4.0),
                // Where points crowd, a step further out, on a leader.
                (c.0 + r + 12.0, c.1 - r - nh - 18.0),
                (c.0 - r - 12.0 - full, c.1 - r - nh - 18.0),
                (c.0 + r + 12.0, c.1 + r + 18.0),
                (c.0 - r - 12.0 - full, c.1 + r + 18.0),
                (c.0 - full / 2.0, c.1 - r - nh - 32.0),
                (c.0 - full / 2.0, c.1 + r + 32.0),
            ];
            let free: Vec<Rect> = spots
                .iter()
                .map(|s| {
                    (
                        within(s.0, px + 4.0, px + pw - full - 4.0),
                        within(s.1, py + 4.0, py + ph - nh - 4.0),
                        full,
                        nh,
                    )
                })
                .filter(|b| !taken.iter().any(|x| super::overlaps(*x, super::plated(*b))))
                .collect();
            at[i] = (free.iter())
                .find(|b| !(points.iter()).any(|x| super::overlaps(*x, super::plated(**b))))
                .or(free.first().filter(|_| must && picked(p)))
                .copied();
            taken.extend(at[i].map(super::plated));
        }
        at
    };
    let mut order: Vec<usize> = (0..placed.len()).collect();
    let mut names = stand(&order, false);
    // The one picked is always named: where it found no room it goes first,
    // and the others stand around it.
    if (0..placed.len()).any(|i| names[i].is_none() && picked(placed[i].0)) {
        order.sort_by_key(|&i| !picked(placed[i].0));
        names = stand(&order, true);
    }
    for ((p, c, r, ink), at) in placed.iter().zip(names) {
        let target = Target::Place(p.label.clone());
        let lit = picked(p);
        let dim = app.dimmed(&p.programs) || (any_picked && !lit);
        cr.arc(c.0, c.1, *r, 0.0, std::f64::consts::TAU);
        pen::set_a(cr, *ink, if dim { 0.3 } else { 0.9 });
        let _ = cr.fill();
        if lit {
            cr.arc(c.0, c.1, r + 3.5, 0.0, std::f64::consts::TAU);
            pen::set(cr, t.accent);
            cr.set_line_width(1.4);
            let _ = cr.stroke();
        }
        out.hit(target.clone(), Shape::Circle(c.0, c.1, r + 4.0));
        let Some(b) = at else { continue };
        let (name, count) = label(p);
        let nw = pen::size(&name).0;
        // A name that had to step away from its point is tied to it.
        let (near, far) = super::nearest(*c, b);
        if far > r + 12.0 {
            cr.move_to(c.0, c.1);
            cr.line_to(near.0, near.1);
            pen::set_a(cr, *ink, if dim { 0.3 } else { 0.7 });
            cr.set_line_width(1.0);
            let _ = cr.stroke();
        }
        out.plate(b);
        let a = if dim { 0.5 } else { 1.0 };
        out.text_a(&name, b.0, b.1, t.strong, a);
        out.text_a(&count, b.0 + nw + 6.0, b.1, t.muted, a);
        label_hits.push((target, Shape::Rect(b.0, b.1, b.2, b.3)));
    }
    for (target, shape) in label_hits {
        out.hit(target, shape);
    }
    // This computer's own mark, over the point of a place in the same city.
    if let Some(h) = home {
        cr.arc(h.0, h.1, 4.0, 0.0, std::f64::consts::TAU);
        pen::set(cr, t.bg);
        let _ = cr.fill_preserve();
        pen::set(cr, t.strong);
        cr.set_line_width(1.5);
        let _ = cr.stroke();
    }

    // Under the plan: the places Foil cannot put on it.
    let mut x = px;
    let y = py + ph + 12.0;
    let lost: Vec<_> = m.places.iter().filter(|p| p.at.is_none()).collect();
    if !lost.is_empty() {
        let l = pen::text(&pc, "not on the map", NOTE, false);
        let (lw, _) = pen::size(&l);
        out.text(&l, x, y, t.muted);
        x += lw + 14.0;
    }
    for p in lost {
        let target = Target::Place(p.label.clone());
        let l = pen::text(
            &pc,
            &format!("{} · {}", p.label, p.connections),
            NOTE,
            false,
        );
        let (lw, lh) = pen::size(&l);
        if x + lw > px + pw {
            break;
        }
        let lit = app.is_sel(&target) || app.is_hover(&target) || app.is_focus(&target);
        out.text(&l, x, y, if lit { t.strong } else { t.fg });
        out.hit(target, Shape::Rect(x - 4.0, y - 3.0, lw + 8.0, lh + 6.0));
        x += lw + 16.0;
    }

    // Set apart: what on this computer other computers can reach.
    let ports = attention::port_groups(m);
    let open = ports.iter().filter(|g| !g.expected).count();
    let ink = if open > 0 { t.warn } else { t.muted };
    let mut y = side_box(cr, out, room.side, side_title(&Target::Network), ink, t);
    if ports.is_empty() {
        let l = pen::text(&pc, "nothing is", SMALL, false);
        pen::wrap(&l, room.side.2 - 18.0);
        out.text(&l, room.side.0 + 10.0, y, t.muted);
    }
    for g in ports
        .iter()
        .filter(|g| !g.expected)
        .chain(ports.iter().filter(|g| g.expected))
    {
        let sub = if g.expected {
            "expected".to_string()
        } else {
            format!("open {}", text::short(g.open_for_secs))
        };
        let tall = side_row(
            app,
            cr,
            out,
            room.side,
            y,
            if g.expected {
                ("●", t.muted)
            } else {
                ("▲", t.warn)
            },
            &format!("{} {}", g.port, g.program),
            &sub,
            g.target(),
            t,
        );
        if tall == 0.0 {
            break;
        }
        y += tall;
    }
}

fn programs(
    app: &App,
    cr: &cairo::Context,
    out: &mut Out,
    m: &Model,
    t: &Tones,
    room: &Room,
    groups: &[Group],
) {
    let pc = out.pc.clone();
    let (px, py, pw, ph) = room.plan;
    let open = |name: &str| {
        let name = name.to_string();
        (m.open_ports.iter()).filter(move |p| !p.expected && p.program == name)
    };
    // The programs that do something get a tile with their name; the
    // quiet ones stand under them as small squares.
    let (loud, quiet): (Vec<&Group>, Vec<&Group>) = groups
        .iter()
        .partition(|x| x.bad || x.conns > 0 || x.cpu >= 1.0 || open(x.name).next().is_some());
    let (tw, th, gap) = (200.0_f64.min(pw), 50.0, 8.0);
    let per = ((pw + gap) / (tw + gap)).floor().max(1.0) as usize;
    let tw = (pw + gap) / per as f64 - gap;
    let rows = (((ph - 46.0) + gap) / (th + gap)).floor().max(1.0) as usize;
    let shown = loud.len().min(per * rows);
    for (i, x) in loud.iter().take(shown).enumerate() {
        let b = (
            px + (i % per) as f64 * (tw + gap),
            py + (i / per) as f64 * (th + gap),
            tw,
            th,
        );
        let target = Target::Process(x.members[0].key.clone());
        let mine = x.members.iter().any(|p| {
            let pt = Target::Process(p.key.clone());
            app.is_sel(&pt) || app.is_focus(&pt)
        });
        let ink = if x.bad {
            t.bad
        } else {
            app.program_colour(m, x.name)
        };
        let dim = app.dimmed(&[x.name.to_string()]);
        rect(cr, b);
        pen::set_a(
            cr,
            ink,
            if app.is_hover(&target) || mine {
                0.26
            } else {
                0.11
            },
        );
        let _ = cr.fill_preserve();
        pen::set_a(
            cr,
            if x.bad { t.bad } else { t.muted },
            if x.bad { 0.9 } else { 0.3 },
        );
        cr.set_line_width(1.0);
        let _ = cr.stroke();
        cr.rectangle(b.0, b.1, 4.0, b.3);
        pen::set_a(cr, ink, if dim { 0.4 } else { 1.0 });
        let _ = cr.fill();
        if mine {
            pen::focus_rect(cr, b.0, b.1, b.2, b.3, t.accent);
        }
        let name = pen::text(&pc, x.name, NOTE, true);
        pen::cap(&name, tw - 22.0);
        let (_, nh) = pen::size(&name);
        let a = if dim { 0.5 } else { 1.0 };
        out.text_a(
            &name,
            b.0 + 12.0,
            b.1 + 7.0,
            if x.bad { t.bad_text } else { t.strong },
            a,
        );
        let mut says = vec![format!("{}%", x.cpu.round() as u32)];
        if x.conns > 0 {
            says.push(format!("{} conn.", x.conns));
        }
        if x.members.len() > 1 {
            says.push(format!("×{}", x.members.len()));
        }
        let l = pen::text(&pc, &says.join(" · "), SMALL, false);
        let ports: Vec<_> = open(x.name).collect();
        let tag = (ports.first()).map(|p| pen::text(&pc, &format!("▲ {}", p.port), SMALL, true));
        let gw = tag.as_ref().map_or(0.0, |g| pen::size(g).0 + 12.0);
        pen::cap(&l, tw - 22.0 - gw);
        let (lw, _) = pen::size(&l);
        out.text_a(&l, b.0 + 12.0, b.1 + nh + 11.0, t.muted, a);
        if let (Some(p), Some(tag)) = (ports.first(), tag) {
            let (gw, gh) = pen::size(&tag);
            let tx = (b.0 + 12.0 + lw + 10.0).min(b.0 + tw - gw - 6.0);
            out.text(&tag, tx, b.1 + nh + 11.0, t.warn);
            out.hit(
                attention::canonical(m, Target::Port(p.key.clone())),
                Shape::Rect(tx - 3.0, b.1 + nh + 9.0, gw + 6.0, gh + 4.0),
            );
        }
        out.hit(target, Shape::Rect(b.0, b.1, b.2, b.3));
    }
    let rest = quiet.len() + loud.len() - shown;
    let used = shown.div_ceil(per) as f64 * (th + gap);
    let y = py + used + 6.0;
    let l = pen::text(
        &pc,
        &format!(
            "{} quiet: no connection, nothing open, next to no work",
            text::plural(rest, "program", "programs")
        ),
        SMALL,
        false,
    );
    pen::cap(&l, pw);
    let (_, lh) = pen::size(&l);
    out.text(&l, px, y, t.muted);
    let (mut gx, mut gy) = (px, y + lh + 6.0);
    for x in loud.iter().skip(shown).chain(quiet.iter()) {
        if gy + 7.0 > py + ph {
            break;
        }
        let target = Target::Process(x.members[0].key.clone());
        let lit = app.is_sel(&target) || app.is_hover(&target) || app.is_focus(&target);
        cr.rectangle(gx, gy, 7.0, 7.0);
        pen::set_a(
            cr,
            if lit { t.accent } else { t.muted },
            if lit { 1.0 } else { 0.38 },
        );
        let _ = cr.fill();
        out.hit(target, Shape::Rect(gx - 1.0, gy - 1.0, 10.0, 10.0));
        gx += 10.0;
        if gx + 7.0 > px + pw {
            gx = px;
            gy += 10.0;
        }
    }

    // Set apart: what counts against the verdict.
    let counted: Vec<_> = m.processes.counted().collect();
    let ink = if counted.is_empty() { t.muted } else { t.bad };
    let mut y = side_box(cr, out, room.side, side_title(&Target::Programs), ink, t);
    if counted.is_empty() {
        let l = pen::text(&pc, "none Foil can see", SMALL, false);
        pen::wrap(&l, room.side.2 - 18.0);
        out.text(&l, room.side.0 + 10.0, y, t.muted);
    }
    for p in counted {
        let tall = side_row(
            app,
            cr,
            out,
            room.side,
            y,
            ("■", t.bad),
            &p.name,
            &format!("pid {}", p.pid),
            Target::Process(p.key.clone()),
            t,
        );
        if tall == 0.0 {
            break;
        }
        y += tall;
    }
}
