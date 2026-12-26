//! In place of a side panel. A thing that is picked gets a card where it is
//! drawn: its name, one small drawing of what the stage cannot show, and at
//! most three things to do. Under the stage stands one line: the facts of
//! what is picked, what just happened, or what the window answers to. When
//! there is more to say (a question before a change, an agent's answer,
//! every fact of a thing) a band opens over that line, in columns. Where
//! the window has no room beside a thing, the card is that band.

use super::answer;
use super::canvas::within;
use super::inspector::{
    self, Act, Asker, Cmd, Detail, Notice, Opinion, Row, Tone, block_widget, clear, code_head,
    code_row, copy_button, fact_list, fade_in, keycap, label, para, same_kind, selectable,
    set_block, told_group,
};
use super::text::{clock, short, thousands};
use super::{App, Target, timeline};
use crate::model::{Action, Model, ScanState};
use crate::theme::Rgb;
use gtk::glib;
use gtk::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// A card's width: three short verbs with their keys in one row.
pub const CARD_W: i32 = 336;
/// The widest the card's words make it: a long name is cut short in the
/// middle and a long row at its end, the card stays a card.
const CARD_MAX: i32 = 348;
/// The words of a card that hangs under Foil's icon, which is `CARD_W` wide
/// whatever it says: its edge and padding take the rest.
const HUNG_MAX: i32 = CARD_W - 30;
/// How many things to do a card shows; the rest is behind "more".
const VERBS: usize = 3;
/// How many rows of an unfolded group show before "show all".
const GROUP_ROWS: usize = 6;
/// How many characters of a row's name a card has room for at its own
/// width: unfolding a group does not make it wider.
const ROW_CHARS: i32 = 28;
/// How far a card moves aside, in pixels, before it may as well look for a
/// new place.
const FAR: f64 = 200.0;
/// A column of facts in the band.
const COLUMN_W: i32 = 320;
/// What stays free above and under a card between the top and the band.
const CARD_AIR: i32 = 8;
/// The least of a band that is shown, however tall the card is: its first
/// lines and what can be done with it.
const BAND_LEAST: i32 = 132;
/// How many characters wide a column of sentences in the band is.
const COLUMN_CHARS: i32 = 36;

/// Words in a column of the band: as wide as the column whatever they say,
/// so the band's height never depends on how they would wrap elsewhere.
fn column_words(l: &gtk::Label) {
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_width_chars(COLUMN_CHARS);
    l.set_max_width_chars(COLUMN_CHARS);
    l.set_xalign(0.0);
    l.set_valign(gtk::Align::Start);
}

/// The columns of a band part: side by side for as far as the window is
/// wide, and on a next row from there. Never out past the window's edge,
/// where the last one used to be cut through its words.
fn columns(gap: u32, stacked: bool) -> gtk::FlowBox {
    let cols = gtk::FlowBox::new();
    cols.set_selection_mode(gtk::SelectionMode::None);
    cols.set_activate_on_single_click(false);
    cols.set_homogeneous(false);
    cols.set_column_spacing(gap);
    cols.set_row_spacing(14);
    cols.set_min_children_per_line(1);
    // Where the page scrolls they stand under each other.
    cols.set_max_children_per_line(if stacked { 1 } else { 12 });
    if stacked {
        cols.set_row_spacing(12);
    }
    cols.set_halign(gtk::Align::Start);
    cols.set_valign(gtk::Align::Start);
    cols.set_focusable(false);
    cols.add_css_class("foil-cols");
    cols
}

/// One more column. The cell the columns keep it in is no stop for the
/// keyboard: what is in it is.
fn add_column(cols: &gtk::FlowBox, w: &impl IsA<gtk::Widget>) {
    // Under each other a column is as wide as the window lets it be, not
    // the width it has beside the others: that would not fit a small one.
    if cols.max_children_per_line() == 1 {
        w.set_size_request(-1, -1);
    }
    cols.append(w);
    if let Some(cell) = w.parent() {
        cell.set_focusable(false);
        cell.set_valign(gtk::Align::Start);
    }
}

/// Put a band part's columns in it: beside what stands first in a wide
/// window; under it and under each other in a narrow one, where the page
/// scrolls.
fn lay(root: &gtk::Box, cols: &gtk::FlowBox, stacked: bool) {
    if stacked {
        root.set_orientation(gtk::Orientation::Vertical);
        root.set_spacing(12);
    }
    root.append(cols);
}

/// One named bar of a card's drawing.
#[derive(Debug, Clone, PartialEq)]
pub struct Bar {
    pub name: String,
    /// Of the longest bar, 0..1.
    pub share: f64,
    pub colour: Rgb,
    pub value: String,
}

/// A card's small drawing: what the stage cannot show about the thing.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Art {
    /// Beside the title: "18 connections".
    pub count: String,
    /// Who talks to a place, what a moment was made of.
    pub bars: Vec<Bar>,
    /// A day in small columns (a program's connections), each 0..1.
    pub day: Option<(Vec<f64>, Rgb)>,
    /// A span on a day's track: since when a port is open (from, to in 0..1).
    pub span: Option<(f64, f64, Tone)>,
    /// Parts of a whole in their colours, each with how far a scan got in
    /// it: a folder's subfolders, the folders of a scan (share, colour, done).
    pub parts: Vec<(f64, Rgb, f64)>,
    /// Short states: "port 3000 open", "never opened".
    pub chips: Vec<(String, Tone)>,
}

/// Everything the card, the line and the band show, made anew on each
/// refresh and compared with what stands.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Scene {
    /// The page of what is picked or reviewed; none at rest.
    pub page: Option<Detail>,
    /// What can be done with it now, the second opinion's state included.
    pub acts: Vec<Act>,
    pub art: Art,
    /// A question waiting for a yes.
    pub asked: Option<Detail>,
    pub opinion: Option<Opinion>,
    pub asker: Asker,
    pub notice: Option<Notice>,
    /// What is typed in the search field, and what it found.
    pub search: Option<(String, Vec<Row>)>,
    /// No room beside the thing: its card is a band under the stage.
    pub stacked: bool,
    /// The window is too small for verbs side by side.
    pub tiny: bool,
    /// The last decision of a review that can be taken back, in words:
    /// "22 · sshd marked as expected".
    pub undo: Option<String>,
    /// The page is drawn on the stage itself (a sheet laid flat): it needs
    /// no card, only its verbs on the line.
    pub on_stage: bool,
    /// One of Foil's own pages: its card hangs under Foil's icon.
    pub hung: bool,
}

impl Scene {
    /// What just happened, when the card says it: there is a card, standing
    /// at the thing itself. Without one, and in a narrow window, where the
    /// card lies under the line, the line says it.
    pub fn said_in_card(&self) -> Option<&Notice> {
        (self.notice.as_ref()).filter(|_| self.page.is_some() && !self.on_stage && !self.stacked)
    }
}

/// What the drawing over the page shows: the line from a thing to its
/// card, and the numbers of an answer's points at the things they name.
pub struct Marks {
    /// The card, in the overlay's pixels.
    pub card: Cell<Option<(f64, f64, f64, f64)>>,
    /// The box the thing is drawn in.
    pub thing: Cell<Option<(f64, f64, f64, f64)>>,
    pub tone: Cell<Tone>,
    pub numbers: RefCell<Vec<(usize, f64, f64)>>,
    /// Accent, warning, threat and background, from the theme.
    pub ink: Cell<(Rgb, Rgb, Rgb, Rgb)>,
}

/// The agent's answer in the band: its verdict on the left, each of its
/// paragraphs a column, the first three numbered.
struct Answer {
    root: gtk::Box,
    verdict: gtk::Box,
    cols: gtk::FlowBox,
    items: RefCell<Vec<(answer::Block, gtk::Widget, gtk::Label)>>,
    waiting: RefCell<Option<gtk::Widget>>,
}

pub struct Deck {
    /// The card at the thing picked: a child of the page's overlay.
    pub card: gtk::Box,
    /// Lines and numbers over the page.
    pub marks: gtk::DrawingArea,
    /// Over the line, when there is more to say.
    pub band: gtk::Box,
    /// What the band holds. It scrolls when that is more than fits under
    /// the card (`fit_band`): the card has what can be done.
    band_room: gtk::ScrolledWindow,
    /// Under the stage: one line high in a wide window. Where the page
    /// scrolls, what it says and what there is to do each get a line of
    /// their own, so neither is cut short for the other.
    pub line: gtk::Box,
    /// The end of the line: what there is to do, and what the window adds.
    pub foot: gtk::Box,
    /// How wide the line was when the card was last laid out.
    seen_wide: Cell<i32>,
    /// The notice the card showed last (`Notice::nth`).
    said_nth: Cell<u32>,
    /// What the line shows at rest; the window fills it.
    pub rest: gtk::Box,
    pub search: gtk::SearchEntry,
    said: gtk::Box,
    said_room: gtk::ScrolledWindow,
    /// What just happened, whole, in a narrow window: on as many lines as
    /// it takes, where `said` keeps to one.
    told: gtk::Box,
    tail: gtk::Box,
    band_card: gtk::Box,
    band_ask: gtk::Box,
    band_answer: gtk::Box,
    band_more: gtk::Box,
    scene: RefCell<Scene>,
    /// The groups of the card that are unfolded, by heading.
    open: RefCell<Vec<String>>,
    /// Every fact of the thing is shown in the band.
    details: Cell<bool>,
    /// Something of the deck's own changed: build again whatever the scene.
    dirty: Cell<bool>,
    answer: RefCell<Option<Answer>>,
    pub state: Rc<Marks>,
    /// What the card was last placed for, and how wide the room was then:
    /// it stays where it is while that holds.
    placed: RefCell<Option<(Target, f64)>>,
}

fn chip(text: &str, tone: Tone) -> gtk::Label {
    let l = label(text, &["foil-chip"]);
    match tone {
        Tone::Warn => l.add_css_class("warn"),
        Tone::Bad => l.add_css_class("bad"),
        Tone::Muted => l.add_css_class("foil-muted"),
        Tone::Plain => {}
    }
    l.set_ellipsize(gtk::pango::EllipsizeMode::End);
    l.set_tooltip_text(Some(text));
    l
}

/// A thing to do, as the card names it: its key, then the word.
fn verb(app: &App, a: &Act, first: bool) -> gtk::Button {
    let b = gtk::Button::new();
    b.add_css_class("foil-b");
    b.add_css_class("foil-verb");
    if first || matches!(a.tone, Tone::Warn | Tone::Bad) {
        b.add_css_class("lead");
    }
    b.set_focus_on_click(false);
    b.set_cursor_from_name(Some("pointer"));
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    if !a.key.is_empty() {
        inner.append(&keycap(a.key));
    }
    let l = label(&a.label, &[]);
    l.set_ellipsize(gtk::pango::EllipsizeMode::End);
    inner.append(&l);
    b.set_child(Some(&inner));
    b.set_tooltip_text(Some(&if a.key.is_empty() {
        a.label.clone()
    } else {
        format!("{} (key {})", a.label, a.key)
    }));
    let weak = app.self_weak();
    let cmd = a.cmd.clone();
    b.connect_clicked(move |_| {
        if let Some(app) = weak.upgrade() {
            app.run(cmd.clone());
        }
    });
    b
}

/// The check in front of good news.
fn check() -> gtk::DrawingArea {
    let i = super::glyph::image(super::Glyph::Expected);
    i.add_css_class("foil-mark");
    i.add_css_class("ok");
    i
}

/// A quiet button of the deck's own (unfold, more, back).
fn quiet(text: &str, key: Option<&str>, tip: &str) -> gtk::Button {
    let b = gtk::Button::new();
    b.add_css_class("foil-b");
    b.add_css_class("foil-verb");
    b.add_css_class("quiet");
    b.set_focus_on_click(false);
    b.set_cursor_from_name(Some("pointer"));
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    if let Some(k) = key {
        inner.append(&keycap(k));
    }
    if !text.is_empty() {
        inner.append(&label(text, &[]));
    }
    b.set_child(Some(&inner));
    b.set_tooltip_text(Some(tip));
    b.update_property(&[gtk::accessible::Property::Label(tip)]);
    b
}

fn rgba(cr: &gtk::cairo::Context, c: Rgb, a: f64) {
    cr.set_source_rgba(c.0, c.1, c.2, a);
}

/// A drawing as wide as its room and `h` high.
fn drawing(
    h: i32,
    f: impl Fn(&gtk::DrawingArea, &gtk::cairo::Context, f64, f64) + 'static,
) -> gtk::DrawingArea {
    let a = gtk::DrawingArea::new();
    a.set_content_height(h);
    a.set_hexpand(true);
    a.set_can_target(false);
    a.set_draw_func(move |a, cr, w, h| f(a, cr, f64::from(w), f64::from(h)));
    a
}

/// The words a group of rows goes by, from what its rows are.
fn group_name(rows: &[Row]) -> &'static str {
    match rows.first().map(|r| &r.target) {
        Some(Target::Address(_)) => "Servers",
        Some(Target::Folder(_)) => "Folders",
        Some(Target::Process(_)) => "Programs",
        Some(Target::Place(_)) => "Places",
        Some(Target::Quarantined(_)) => "Files",
        Some(Target::Port(_)) => "Ports",
        Some(Target::Check(_)) => "Checks",
        _ => "Inside",
    }
}

/// The groups of a page a card can unfold: its own rows, then what it has
/// to do with.
pub fn groups(d: &Detail) -> Vec<(String, &[Row], &str)> {
    let mut all = Vec::new();
    if !d.rows.is_empty() {
        all.push((group_name(&d.rows).to_string(), d.rows.as_slice(), ""));
    }
    for l in &d.linked {
        all.push((l.head.clone(), l.rows.as_slice(), l.none.as_str()));
    }
    all
}

/// The page has more than the card and the line hold.
pub fn has_details(d: &Detail) -> bool {
    d.facts.len() > 2
        || !d.sections.is_empty()
        || !d.told.is_empty()
        || !d.code.is_empty()
        || !d.fixed.is_empty()
        || d.note.is_some()
}

/// The plain words of a block of an answer.
fn plain(b: &answer::Block) -> String {
    match b {
        answer::Block::Verdict(_, t) | answer::Block::Text(t) | answer::Block::Bullet(t) => {
            gtk::pango::parse_markup(t, '\0').map_or_else(|_| t.clone(), |(_, s, _)| s.to_string())
        }
        answer::Block::Code(c) => c.clone(),
    }
}

/// The first three things an answer says after its verdict: the points
/// that get a number, on the band and at the thing each names.
pub fn points(o: &Opinion) -> Vec<String> {
    let (text, done) = match o {
        Opinion::Writing(t) => (t.as_str(), false),
        Opinion::Answered(t) => (t.as_str(), true),
        _ => return Vec::new(),
    };
    answer::parse(answer::settled(text, done))
        .iter()
        .filter(|b| matches!(b, answer::Block::Text(_) | answer::Block::Bullet(_)))
        .take(3)
        .map(plain)
        .collect()
}

impl Answer {
    fn new(asker: &Asker, stacked: bool) -> Answer {
        let root = gtk::Box::new(gtk::Orientation::Horizontal, 24);
        root.add_css_class("foil-band-part");
        let left = gtk::Box::new(gtk::Orientation::Vertical, 4);
        left.set_valign(gtk::Align::Start);
        let who = label(
            &match &asker.name {
                Some(n) => format!("{n} · second opinion"),
                None => "Second opinion".into(),
            },
            &["foil-kind", "foil-muted"],
        );
        who.set_ellipsize(gtk::pango::EllipsizeMode::End);
        who.set_tooltip_text(Some(
            "Only the facts Foil shows about this were sent, never file contents.",
        ));
        left.append(&who);
        let verdict = gtk::Box::new(gtk::Orientation::Vertical, 2);
        left.append(&verdict);
        root.append(&left);
        let cols = columns(24, stacked);
        lay(&root, &cols, stacked);
        let waiting = label("Thinking…", &["foil-muted"]);
        add_column(&cols, &waiting);
        Answer {
            root,
            verdict,
            cols,
            items: RefCell::new(Vec::new()),
            waiting: RefCell::new(Some(waiting.upcast())),
        }
    }

    /// One block as a column: numbered when it is one of the first three
    /// things said.
    fn column(b: &answer::Block, n: Option<usize>) -> (gtk::Widget, gtk::Label) {
        let (w, l) = block_widget(b);
        if !matches!(b, answer::Block::Code(_)) {
            column_words(&l);
        }
        let col = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        col.set_valign(gtk::Align::Start);
        if let Some(n) = n {
            let badge = label(&n.to_string(), &["foil-num"]);
            badge.set_xalign(0.5);
            badge.set_valign(gtk::Align::Start);
            col.append(&badge);
        }
        if matches!(b, answer::Block::Code(_)) {
            w.set_size_request(COLUMN_W, -1);
        }
        w.set_valign(gtk::Align::Start);
        col.append(&w);
        (col.upcast(), l)
    }

    fn set(&self, blocks: Vec<answer::Block>) {
        if !blocks.is_empty()
            && let Some(t) = self.waiting.take()
        {
            self.cols.remove(&t);
        }
        // The verdict stands on the left, in its colour.
        let (verdict, rest): (Vec<_>, Vec<_>) = blocks
            .into_iter()
            .partition(|b| matches!(b, answer::Block::Verdict(..)));
        clear(&self.verdict);
        if let Some(answer::Block::Verdict(level, text)) = verdict.first() {
            let (glyph, class) = level.glyph();
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            row.append(&label(glyph, &["foil-mark", class]));
            row.append(&label(level.label(), &["foil-card-title"]));
            self.verdict.append(&row);
            if !text.is_empty() {
                let t = label("", &[]);
                t.set_markup(text);
                column_words(&t);
                selectable(&t);
                self.verdict.append(&t);
            }
        }
        let mut items = self.items.borrow_mut();
        let mut i = 0;
        while i < items.len() && i < rest.len() && items[i].0 == rest[i] {
            i += 1;
        }
        if i + 1 == items.len() && i < rest.len() && same_kind(&items[i].0, &rest[i]) {
            set_block(&items[i].2, &rest[i]);
            items[i].0 = rest[i].clone();
            i += 1;
        }
        let cut = i.min(items.len());
        for (_, w, _) in items.drain(cut..) {
            self.cols.remove(&w);
        }
        for b in &rest[i.min(rest.len())..] {
            let said = items
                .iter()
                .filter(|(b, _, _)| matches!(b, answer::Block::Text(_) | answer::Block::Bullet(_)))
                .count();
            let n = (matches!(b, answer::Block::Text(_) | answer::Block::Bullet(_)) && said < 3)
                .then_some(said + 1);
            let (w, l) = Answer::column(b, n);
            fade_in(&w);
            add_column(&self.cols, &w);
            items.push((b.clone(), w, l));
        }
    }
}

impl Deck {
    pub fn new(app: &Rc<App>) -> Deck {
        let card = gtk::Box::new(gtk::Orientation::Vertical, 0);
        card.add_css_class("foil-card");
        card.set_halign(gtk::Align::Start);
        card.set_valign(gtk::Align::Start);
        card.set_size_request(CARD_W, -1);
        card.set_visible(false);

        let band = gtk::Box::new(gtk::Orientation::Vertical, 0);
        band.add_css_class("foil-band");
        band.set_valign(gtk::Align::Start);
        band.set_visible(false);
        let parts = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let band_room = gtk::ScrolledWindow::new();
        band_room.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Never);
        band_room.set_propagate_natural_height(true);
        // A bar that stays in view: that there is more must be seen.
        band_room.set_overlay_scrolling(false);
        band_room.set_child(Some(&parts));
        band.append(&band_room);
        let part = || {
            let b = gtk::Box::new(gtk::Orientation::Vertical, 0);
            b.set_visible(false);
            parts.append(&b);
            b
        };
        let (band_card, band_ask, band_answer, band_more) = (part(), part(), part(), part());

        let line = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        line.add_css_class("foil-line");
        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some("Find a place, program, folder, port or file"));
        search.add_css_class("foil-field");
        search.set_width_chars(34);
        search.set_search_delay(120);
        search.set_visible(false);
        search.update_property(&[gtk::accessible::Property::Label("Search")]);
        line.append(&search);
        let said = gtk::Box::new(gtk::Orientation::Horizontal, 14);
        let said_room = gtk::ScrolledWindow::new();
        // Never the reason the window cannot be narrower: what does not
        // fit is cut off.
        said_room.set_policy(gtk::PolicyType::External, gtk::PolicyType::Never);
        said_room.set_hexpand(true);
        said_room.set_child(Some(&said));
        said_room.set_visible(false);
        line.append(&said_room);
        let told = gtk::Box::new(gtk::Orientation::Vertical, 0);
        told.set_visible(false);
        line.append(&told);
        let rest = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        rest.set_hexpand(true);
        line.append(&rest);
        let foot = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let tail = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        tail.set_visible(false);
        foot.append(&tail);
        line.append(&foot);

        let t = app.tones.get();
        let state = Rc::new(Marks {
            card: Cell::new(None),
            thing: Cell::new(None),
            tone: Cell::new(Tone::Plain),
            numbers: RefCell::new(Vec::new()),
            ink: Cell::new((t.accent, t.warn, t.bad, t.bg)),
        });
        let marks = gtk::DrawingArea::new();
        marks.set_can_target(false);
        let st = state.clone();
        marks.set_draw_func(move |_, cr, _, _| {
            let (accent, warn, bad, bg) = st.ink.get();
            let ink = match st.tone.get() {
                Tone::Warn => warn,
                Tone::Bad => bad,
                _ => accent,
            };
            if let (Some((cx, cy, cw, ch)), Some((tx, ty, tw, th))) =
                (st.card.get(), st.thing.get())
            {
                let ((sx, sy), (ex, ey)) = leash((cx, cy, cw, ch), (tx, ty, tw, th));
                if (ex - sx).hypot(ey - sy) > 3.0 {
                    rgba(cr, ink, 0.9);
                    cr.set_line_width(1.0);
                    cr.move_to(sx, sy);
                    cr.line_to(ex, ey);
                    let _ = cr.stroke();
                    cr.arc(sx, sy, 2.5, 0.0, std::f64::consts::TAU);
                    let _ = cr.fill();
                }
            }
            for (n, x, y) in st.numbers.borrow().iter() {
                rgba(cr, bg, 1.0);
                cr.arc(*x, *y, 11.5, 0.0, std::f64::consts::TAU);
                let _ = cr.fill();
                rgba(cr, accent, 1.0);
                cr.arc(*x, *y, 9.0, 0.0, std::f64::consts::TAU);
                let _ = cr.fill();
                rgba(cr, bg, 1.0);
                cr.select_font_face(
                    "monospace",
                    gtk::cairo::FontSlant::Normal,
                    gtk::cairo::FontWeight::Bold,
                );
                cr.set_font_size(12.0);
                let s = n.to_string();
                if let Ok(e) = cr.text_extents(&s) {
                    cr.move_to(
                        x - e.width() / 2.0 - e.x_bearing(),
                        y - e.height() / 2.0 - e.y_bearing(),
                    );
                    let _ = cr.show_text(&s);
                }
            }
        });
        Deck {
            card,
            marks,
            band,
            band_room,
            line,
            foot,
            seen_wide: Cell::new(0),
            said_nth: Cell::new(0),
            rest,
            search,
            said,
            said_room,
            told,
            tail,
            band_card,
            band_ask,
            band_answer,
            band_more,
            scene: RefCell::new(Scene::default()),
            open: RefCell::new(Vec::new()),
            details: Cell::new(false),
            dirty: Cell::new(false),
            answer: RefCell::new(None),
            state,
            placed: RefCell::new(None),
        }
    }

    /// The scene as last shown.
    pub fn scene(&self) -> std::cell::Ref<'_, Scene> {
        self.scene.borrow()
    }

    /// Unfold a group of the card, or fold it again.
    pub fn toggle_group(&self, head: &str) {
        let mut open = self.open.borrow_mut();
        match open.iter().position(|h| h == head) {
            Some(i) => {
                open.remove(i);
            }
            None => open.push(head.to_string()),
        }
        self.dirty.set(true);
    }

    /// Enter on a card: its first group, unfolded or folded again. False
    /// when it has none.
    pub fn toggle_first(&self) -> bool {
        let head = {
            let s = self.scene.borrow();
            s.page
                .as_ref()
                .filter(|d| d.kind != inspector::FOIL_KIND)
                .and_then(|d| groups(d).first().map(|g| g.0.clone()))
        };
        match head {
            Some(h) => {
                self.toggle_group(&h);
                true
            }
            None => false,
        }
    }

    /// Every fact of the thing, in the band; or away again.
    pub fn toggle_details(&self) {
        self.details.set(!self.details.get());
        self.dirty.set(true);
    }

    pub fn details_open(&self) -> bool {
        self.details.get()
    }

    /// The colours changed: build again what is shown.
    pub fn redraw(&self) {
        self.dirty.set(true);
    }

    /// Fold everything of the deck's own: another thing is picked.
    pub fn reset(&self) {
        self.open.borrow_mut().clear();
        self.details.set(false);
        self.dirty.set(true);
    }

    /// Where Tab goes after the drawn things: the card, the band or the line.
    pub fn focus_root(&self) -> gtk::Widget {
        if self.card.get_visible() {
            self.card.clone().upcast()
        } else if self.band.get_visible() {
            self.band.clone().upcast()
        } else {
            self.line.clone().upcast()
        }
    }

    /// The row `n` of what the card or the search shows, for check steps.
    pub fn row_target(&self, n: usize) -> Option<Target> {
        let s = self.scene.borrow();
        if let Some((_, rows)) = &s.search {
            return rows.get(n).map(|r| r.target.clone());
        }
        let d = s.page.as_ref()?;
        groups(d)
            .iter()
            .flat_map(|g| g.1.iter())
            .nth(n)
            .map(|r| r.target.clone())
    }

    pub fn show(&self, app: &App, s: Scene) {
        let old = self.scene.replace(s.clone());
        // A window that turned narrow or wide lays everything out anew.
        // So does one that changed its width while stacked: what stands
        // side by side there depends on how wide it is.
        let wide = self.line.width();
        let resized = s.stacked && (wide - self.seen_wide.replace(wide)).abs() > 16;
        // Another thing or another question reads from its top.
        let about = |s: &Scene| {
            (
                s.page.as_ref().map(|d| (d.kind.clone(), d.title.clone())),
                s.asked.as_ref().map(|d| d.title.clone()),
                s.opinion.is_some(),
            )
        };
        if about(&old) != about(&s) {
            self.band_room.vadjustment().set_value(0.0);
        }
        let dirty =
            self.dirty.replace(false) || old.stacked != s.stacked || old.tiny != s.tiny || resized;
        let across = |on: bool| match on {
            true => gtk::Orientation::Horizontal,
            false => gtk::Orientation::Vertical,
        };
        self.line.set_orientation(across(!s.stacked));
        self.line.set_spacing(if s.stacked { 4 } else { 12 });
        self.foot.set_orientation(across(!s.tiny));
        self.foot.set_spacing(if s.tiny { 4 } else { 12 });
        let t = app.tones.get();
        self.state.ink.set((t.accent, t.warn, t.bad, t.bg));
        self.state
            .tone
            .set(s.page.as_ref().map_or(Tone::Plain, |d| d.tone));
        if s.page.as_ref().map(|d| (&d.kind, &d.title))
            != old.page.as_ref().map(|d| (&d.kind, &d.title))
            && self.details.get()
            && !s.page.as_ref().is_some_and(has_details)
        {
            self.details.set(false);
        }
        // What just happened stands in the card when there is one: at the
        // thing it was done to, where the eye is, and not on the line the
        // card may stand over.
        let card_same = !dirty
            && old.said_in_card() == s.said_in_card()
            && old.page == s.page
            && old.acts == s.acts
            && old.art == s.art
            && old.stacked == s.stacked
            && old.on_stage == s.on_stage
            && old.hung == s.hung
            && old.asked.is_some() == s.asked.is_some();
        if !card_same {
            clear(&self.card);
            clear(&self.band_card);
            match &s.page {
                Some(d) if !s.on_stage => {
                    let content = self.content(app, &s, d);
                    if s.stacked {
                        content.add_css_class("foil-band-part");
                        self.band_card.append(&content);
                    } else {
                        let hold = adw::Clamp::new();
                        let most = match s.hung {
                            true => HUNG_MAX,
                            false => CARD_MAX,
                        };
                        hold.set_maximum_size(most);
                        hold.set_tightening_threshold(most);
                        hold.set_child(Some(&content));
                        self.card.append(&hold);
                        for (c, on) in
                            [("warn", d.tone == Tone::Warn), ("bad", d.tone == Tone::Bad)]
                        {
                            if on {
                                self.card.add_css_class(c);
                            } else {
                                self.card.remove_css_class(c);
                            }
                        }
                        // Another thing: the card comes up, it does not jump.
                        if old.page.as_ref().map(|d| &d.title) != Some(&d.title) {
                            fade_in(&self.card);
                        }
                    }
                }
                _ => {}
            }
            self.card.set_visible(self.card.first_child().is_some());
            self.band_card
                .set_visible(self.band_card.first_child().is_some());
        }
        if dirty || old.asked != s.asked {
            clear(&self.band_ask);
            if let Some(q) = &s.asked {
                self.band_ask.append(&self.question(app, q));
            }
            self.band_ask.set_visible(s.asked.is_some());
        }
        self.opinion(app, &old, &s);
        let more = self.details.get() && s.page.is_some();
        if dirty || old.page != s.page || more != self.band_more.get_visible() {
            clear(&self.band_more);
            if more && let Some(d) = &s.page {
                self.band_more.append(&self.every_fact(app, d));
            }
            self.band_more.set_visible(more);
        }
        self.band.set_visible(
            self.band_card.get_visible()
                || self.band_ask.get_visible()
                || self.band_answer.get_visible()
                || self.band_more.get_visible(),
        );
        if dirty
            || old.page != s.page
            || old.notice != s.notice
            || old.search != s.search
            || old.acts != s.acts
            || old.on_stage != s.on_stage
            || old.stacked != s.stacked
            || old.undo != s.undo
        {
            self.say(app, &s);
        }
        self.marks.queue_draw();
    }

    /// The card's content: kind, title, drawing, what is inside, verbs.
    /// Stacked, the same in a band's shape: name left, drawing beside it.
    fn content(&self, app: &App, s: &Scene, d: &Detail) -> gtk::Box {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let head = gtk::Box::new(gtk::Orientation::Vertical, 1);
        let kind_text = match &d.step {
            Some(step) => format!("{step} · {}", d.kind),
            None => d.kind.clone(),
        };
        let kind_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let kind = label(
            &match d.tone {
                Tone::Warn => format!("▲ {kind_text}"),
                Tone::Bad => format!("■ {kind_text}"),
                _ => kind_text,
            },
            &["foil-kind"],
        );
        kind.add_css_class(match d.tone {
            Tone::Warn => "warn",
            Tone::Bad => "bad",
            _ => "foil-muted",
        });
        kind.set_ellipsize(gtk::pango::EllipsizeMode::End);
        kind.set_hexpand(true);
        kind_row.append(&kind);
        // Where Esc goes, when that is another thing.
        if let Some((name, _)) = &d.parent
            && d.step.is_none()
        {
            let back = quiet(&format!("← {name}"), None, &format!("Back to {name} (Esc)"));
            back.add_css_class("foil-back");
            let weak = app.self_weak();
            back.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.run(Cmd::Back);
                }
            });
            kind_row.append(&back);
        }
        head.append(&kind_row);
        let title_row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        let title = label(&d.title, &["foil-card-title"]);
        // A long name takes a second line before it is cut short.
        title.set_wrap(true);
        title.set_wrap_mode(gtk::pango::WrapMode::WordChar);
        title.set_lines(2);
        title.set_ellipsize(gtk::pango::EllipsizeMode::End);
        title.set_hexpand(true);
        title.set_tooltip_text(Some(&d.title));
        title.set_accessible_role(gtk::AccessibleRole::Heading);
        selectable(&title);
        title_row.append(&title);
        if !s.art.count.is_empty() {
            let c = label(&s.art.count, &["foil-muted", "foil-tnum"]);
            c.set_valign(gtk::Align::Baseline);
            title_row.append(&c);
        }
        head.append(&title_row);

        let body = gtk::Box::new(gtk::Orientation::Vertical, 7);
        body.set_margin_top(7);
        let drawn = self.art(&s.art);
        match drawn {
            Some(a) => body.append(&a),
            // Nothing to draw: the one sentence about it.
            None if !d.text.is_empty() => {
                // One sentence, on as many lines as it takes.
                let t = para(&d.text, &["foil-card-text"]);
                body.append(&t);
            }
            None => {}
        }
        if !s.art.chips.is_empty() {
            let chips = gtk::Box::new(gtk::Orientation::Horizontal, 5);
            for (text, tone) in &s.art.chips {
                chips.append(&chip(text, *tone));
            }
            let room = gtk::ScrolledWindow::new();
            room.set_policy(gtk::PolicyType::External, gtk::PolicyType::Never);
            room.set_child(Some(&chips));
            body.append(&room);
        }
        let inside = self.inside(app, d, !s.acts.iter().any(|a| a.key == "Enter"));
        if let Some(i) = inside {
            body.append(&i);
        }

        if let Some(n) = s.said_in_card() {
            body.append(&self.said_here(app, n));
        }

        let verbs = self.verbs(app, s, d);
        if s.stacked {
            // Name on the left, the drawing beside it, the verbs under both.
            let top = gtk::Box::new(gtk::Orientation::Horizontal, 22);
            head.set_size_request(210, -1);
            head.set_valign(gtk::Align::Start);
            top.append(&head);
            body.set_margin_top(2);
            body.set_hexpand(true);
            top.append(&body);
            root.append(&top);
        } else {
            root.append(&head);
            root.append(&body);
        }
        root.append(&verbs);
        root
    }

    /// What just happened, in the card: the sentence whole, on as many
    /// lines as it takes, with its Undo. Said again, it comes up again.
    fn said_here(&self, app: &App, n: &Notice) -> gtk::Box {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        row.add_css_class("foil-card-said");
        row.add_css_class(n.tone.class());
        let t = para(&n.text, &["foil-notice", n.tone.class()]);
        selectable(&t);
        if n.more.good {
            let ok = check();
            ok.set_valign(gtk::Align::Start);
            row.append(&ok);
        }
        let words = gtk::Box::new(gtk::Orientation::Vertical, 2);
        words.set_hexpand(true);
        words.append(&t);
        if let Some(line) = n.more.line() {
            words.append(&para(&line, &["foil-muted", "foil-small"]));
        }
        row.append(&words);
        if let Some(t) = &n.more.page {
            let d = quiet("Details", None, "All about this scan");
            d.set_valign(gtk::Align::Start);
            let weak = app.self_weak();
            let t = t.clone();
            d.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.run(Cmd::Show(t.clone()));
                }
            });
            row.append(&d);
        }
        if let Some(cmd) = &n.undo {
            let u = quiet("Undo", Some("u"), "Take it back (u)");
            u.set_valign(gtk::Align::Start);
            let weak = app.self_weak();
            let cmd = cmd.clone();
            u.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.run(cmd.clone());
                }
            });
            row.append(&u);
        }
        if matches!(n.tone, Tone::Warn | Tone::Bad) {
            let text = n.text.clone();
            let c = copy_button("message", move || text.clone());
            c.set_valign(gtk::Align::Start);
            row.append(&c);
        }
        if self.said_nth.replace(n.nth) != n.nth {
            fade_in(&row);
        }
        row
    }

    /// The small drawing of a card, from its data.
    fn art(&self, art: &Art) -> Option<gtk::Widget> {
        let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
        if !art.bars.is_empty() {
            let grid = gtk::Grid::new();
            grid.set_column_spacing(10);
            grid.set_row_spacing(4);
            for (i, bar) in art.bars.iter().enumerate() {
                let name = label(&bar.name, &[]);
                name.set_ellipsize(gtk::pango::EllipsizeMode::End);
                name.set_max_width_chars(14);
                name.set_tooltip_text(Some(&bar.name));
                grid.attach(&name, 0, i as i32, 1, 1);
                let (share, colour) = (bar.share, bar.colour);
                let d = drawing(8, move |_, cr, w, h| {
                    rgba(cr, colour, 1.0);
                    cr.rectangle(0.0, 0.0, (w * share).max(2.0), h);
                    let _ = cr.fill();
                });
                d.set_valign(gtk::Align::Center);
                grid.attach(&d, 1, i as i32, 1, 1);
                let v = label(&bar.value, &["foil-muted", "foil-tnum"]);
                v.set_xalign(1.0);
                grid.attach(&v, 2, i as i32, 1, 1);
            }
            b.append(&grid);
        }
        if let Some((day, colour)) = art.day.clone() {
            b.append(&drawing(26, move |a, cr, w, h| {
                let n = day.len().max(1) as f64;
                let step = w / n;
                let ink = a.color();
                for (i, v) in day.iter().enumerate() {
                    let x = i as f64 * step;
                    if *v <= 0.0 {
                        cr.set_source_rgba(
                            f64::from(ink.red()),
                            f64::from(ink.green()),
                            f64::from(ink.blue()),
                            0.18,
                        );
                        cr.rectangle(x, h - 1.0, (step - 1.0).max(1.0), 1.0);
                    } else {
                        rgba(cr, colour, 1.0);
                        let bh = (v * h).max(2.0);
                        cr.rectangle(x, h - bh, (step - 1.0).max(1.0), bh);
                    }
                    let _ = cr.fill();
                }
            }));
        }
        if let Some((from, to, tone)) = art.span {
            let st = self.state.clone();
            b.append(&drawing(8, move |a, cr, w, h| {
                let ink = a.color();
                cr.set_source_rgba(
                    f64::from(ink.red()),
                    f64::from(ink.green()),
                    f64::from(ink.blue()),
                    0.2,
                );
                cr.rectangle(0.0, h / 2.0 - 1.0, w, 2.0);
                let _ = cr.fill();
                let (accent, warn, bad, _) = st.ink.get();
                let c = match tone {
                    Tone::Warn => warn,
                    Tone::Bad => bad,
                    _ => accent,
                };
                match tone {
                    Tone::Muted => cr.set_source_rgba(
                        f64::from(ink.red()),
                        f64::from(ink.green()),
                        f64::from(ink.blue()),
                        0.7,
                    ),
                    _ => rgba(cr, c, 1.0),
                }
                let (x0, x1) = (w * from, w * to);
                cr.rectangle(x0.min(w - 3.0), h / 2.0 - 2.0, (x1 - x0).max(3.0), 4.0);
                let _ = cr.fill();
            }));
        }
        if !art.parts.is_empty() {
            let parts = art.parts.clone();
            let st = self.state.clone();
            b.append(&drawing(12, move |_, cr, w, h| {
                let gap = 2.0;
                let room = w - gap * (parts.len().saturating_sub(1)) as f64;
                let total: f64 = parts
                    .iter()
                    .map(|p| p.0)
                    .sum::<f64>()
                    .max(f64::MIN_POSITIVE);
                let mut x = 0.0;
                for (share, colour, done) in &parts {
                    let pw = (room * share / total).max(2.0);
                    rgba(cr, *colour, 0.5);
                    cr.rectangle(x, 0.0, pw, h);
                    let _ = cr.fill();
                    if *done > 0.0 {
                        rgba(cr, st.ink.get().0, 1.0);
                        cr.rectangle(x, 0.0, pw * done.min(1.0), h);
                        let _ = cr.fill();
                    }
                    x += pw + gap;
                }
            }));
        }
        b.first_child().is_some().then(|| b.upcast())
    }

    /// What is inside the thing and what it has to do with: each a line
    /// that unfolds into its rows.
    fn inside(&self, app: &App, d: &Detail, enter: bool) -> Option<gtk::Widget> {
        let all = groups(d);
        if all.is_empty() {
            return None;
        }
        let open = self.open.borrow();
        let list = gtk::Box::new(gtk::Orientation::Vertical, 0);
        list.add_css_class("foil-inside");
        for (i, (head, rows, none)) in all.iter().enumerate() {
            // Foil's own card is about nothing but these: always in view.
            let always = i == 0 && d.kind == inspector::FOIL_KIND;
            let unfolded = always || open.contains(head);
            let all_rows = open.contains(&format!("{head}\u{1}all"));
            let words = match rows.len() {
                0 if !none.is_empty() => (*none).to_string(),
                0 => format!("{head}: none"),
                n => format!("{head} · {n}"),
            };
            if rows.is_empty() {
                let l = label(&words, &["foil-muted", "foil-small", "foil-none"]);
                l.set_ellipsize(gtk::pango::EllipsizeMode::End);
                l.set_tooltip_text(Some(&words));
                list.append(&l);
                continue;
            }
            if always {
                for r in *rows {
                    list.append(&self.row(app, r));
                }
                continue;
            }
            let b = gtk::Button::new();
            b.add_css_class("foil-row");
            b.add_css_class("foil-fold");
            b.set_focus_on_click(false);
            let h = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let l = label(&words, &["foil-muted"]);
            l.set_hexpand(true);
            l.set_ellipsize(gtk::pango::EllipsizeMode::End);
            h.append(&l);
            if i == 0 && enter {
                h.append(&keycap("Enter"));
            }
            h.append(&label(if unfolded { "▾" } else { "▸" }, &["foil-muted"]));
            b.set_cursor_from_name(Some("pointer"));
            {
                let weak = app.self_weak();
                let head = head.clone();
                b.connect_clicked(move |_| {
                    if let Some(app) = weak.upgrade() {
                        app.run(Cmd::ToggleLinked(head.clone()));
                    }
                });
            }
            b.set_child(Some(&h));
            list.append(&b);
            if !unfolded {
                continue;
            }
            let shown = if all_rows { rows.len() } else { GROUP_ROWS };
            for r in rows.iter().take(shown) {
                list.append(&self.row(app, r));
            }
            if rows.len() > shown {
                let more = quiet(
                    &format!("+ {} more", rows.len() - shown),
                    None,
                    "Show all of them",
                );
                let weak = app.self_weak();
                let key = format!("{head}\u{1}all");
                more.connect_clicked(move |_| {
                    if let Some(app) = weak.upgrade() {
                        app.run(Cmd::ToggleLinked(key.clone()));
                    }
                });
                list.append(&more);
            }
        }
        // A long unfolded list scrolls in the card; the card stays a card.
        let lines = {
            let mut n = 0;
            let mut c = list.first_child();
            while let Some(x) = c {
                n += 1;
                c = x.next_sibling();
            }
            n
        };
        if lines <= 9 {
            return Some(list.upcast());
        }
        let room = gtk::ScrolledWindow::new();
        room.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
        room.set_min_content_height(236);
        room.set_max_content_height(236);
        room.set_child(Some(&list));
        Some(room.upcast())
    }

    /// One thing of a group: a click goes to it, and remembers the way back.
    fn row(&self, app: &App, r: &Row) -> gtk::Widget {
        let line = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        let b = gtk::Button::new();
        b.add_css_class("foil-row");
        b.add_css_class("foil-inner");
        b.set_focus_on_click(false);
        b.set_cursor_from_name(Some("pointer"));
        b.set_hexpand(true);
        let h = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        match app.art(r) {
            inspector::Art::Colour(c) => {
                let dot = drawing(9, move |_, cr, _, h| {
                    rgba(cr, c, 1.0);
                    cr.rectangle(0.0, 0.0, 9.0, h);
                    let _ = cr.fill();
                });
                dot.set_hexpand(false);
                dot.set_content_width(9);
                dot.set_valign(gtk::Align::Center);
                h.append(&dot);
            }
            _ if !r.glyph.is_empty() => {
                let g = label(r.glyph, &[r.tone.class()]);
                h.append(&g);
            }
            _ => {}
        }
        let name = label(&r.label, &[r.tone.class()]);
        name.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        name.set_max_width_chars(ROW_CHARS);
        h.append(&name);
        let sub = label(&r.sub, &["foil-muted", "foil-small"]);
        sub.set_ellipsize(gtk::pango::EllipsizeMode::End);
        // It takes what the name leaves: a row never makes the card wider.
        sub.set_max_width_chars(1);
        sub.set_hexpand(true);
        sub.set_xalign(1.0);
        h.append(&sub);
        b.set_child(Some(&h));
        b.set_tooltip_text(Some(&if r.sub.is_empty() {
            r.label.clone()
        } else {
            format!("{}\n{}", r.label, r.sub)
        }));
        let weak = app.self_weak();
        let t = r.target.clone();
        b.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.follow(t.clone());
            }
        });
        super::on_menu(&b, r.target.clone());
        line.append(&b);
        if let Some((text, cmd)) = &r.button {
            let x = quiet(text, None, &format!("{text}: {}", r.label));
            let weak = app.self_weak();
            let cmd = cmd.clone();
            x.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.run(cmd.clone());
                }
            });
            line.append(&x);
        }
        line.upcast()
    }

    /// At most three things to do, the rest behind "more", and the way out.
    fn verbs(&self, app: &App, s: &Scene, d: &Detail) -> gtk::Box {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        row.add_css_class("foil-verbs");
        // While a question waits, its own choices are the only ones.
        // What is done with an answer stands with the answer.
        let acts: Vec<Act> = if s.asked.is_some() {
            Vec::new()
        } else {
            (s.acts.iter())
                .filter(|a| s.opinion.is_none() || !about_answer(a))
                .cloned()
                .collect()
        };
        // The question to an agent is always among the three in view.
        let ask = acts
            .iter()
            .position(|a| matches!(a.cmd, Cmd::Do(Action::Explain(_))));
        let (acts, rest): (Vec<Act>, Vec<Act>) = match ask {
            // In a review the decisions come first: expected, close, skip.
            Some(i) if d.step.is_some() && acts.len() > VERBS => {
                let mut first = acts.clone();
                let asking = first.remove(i);
                let rest = first.split_off(VERBS.min(first.len()));
                (first, std::iter::once(asking).chain(rest).collect())
            }
            Some(i) if i >= VERBS => {
                let mut first: Vec<Act> = acts[..VERBS - 1].to_vec();
                first.push(acts[i].clone());
                let rest = (acts.iter().enumerate())
                    .filter(|(n, _)| *n >= VERBS - 1 && *n != i)
                    .map(|(_, a)| a.clone())
                    .collect();
                (first, rest)
            }
            _ => {
                let rest = acts.iter().skip(VERBS).cloned().collect();
                (acts.into_iter().take(VERBS).collect(), rest)
            }
        };
        let long: usize = acts.iter().map(|a| a.label.chars().count() + 4).sum();
        // In a band as wide as the window they stand side by side while
        // every one of them is whole; a verb cut short is one too many.
        let stack = if s.stacked {
            let room = f64::from(self.line.width()) - 170.0;
            s.tiny || long as f64 * 8.8 + 14.0 * acts.len() as f64 > room
        } else {
            long > 34
        };
        let list = gtk::Box::new(
            if stack {
                gtk::Orientation::Vertical
            } else {
                gtk::Orientation::Horizontal
            },
            if stack { 2 } else { 14 },
        );
        list.set_hexpand(true);
        for (i, a) in acts.iter().enumerate() {
            let b = verb(app, a, i == 0 && d.tone != Tone::Plain);
            if stack {
                b.set_halign(gtk::Align::Start);
            }
            list.append(&b);
        }
        row.append(&list);
        let end = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        end.set_valign(gtk::Align::End);
        if !rest.is_empty() {
            let more = quiet("more", None, "More to do with this");
            let weak = app.self_weak();
            let rest: Vec<(String, Cmd)> = rest
                .iter()
                .map(|a| {
                    (
                        if a.key.is_empty() {
                            a.label.clone()
                        } else {
                            format!("{}   {}", a.label, a.key)
                        },
                        a.cmd.clone(),
                    )
                })
                .collect();
            more.connect_clicked(move |b| {
                if let Some(app) = weak.upgrade() {
                    app.popup(b.upcast_ref(), 0.0, f64::from(b.height()), rest.clone());
                }
            });
            end.append(&more);
        }
        let out = quiet(
            "",
            Some("Esc"),
            &match (&d.step, &d.parent) {
                (Some(_), _) => "Stop the review (Esc)".to_string(),
                (None, Some((name, _))) => format!("Back to {name} (Esc)"),
                _ => "Close (Esc)".to_string(),
            },
        );
        let weak = app.self_weak();
        out.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(Cmd::Back);
            }
        });
        end.append(&out);
        row.append(&end);
        row
    }

    /// A question before a change: what is asked and the choices on the
    /// left, then what it does, what to know and the exact commands, each
    /// a column.
    fn question(&self, app: &App, q: &Detail) -> gtk::Box {
        let root = gtk::Box::new(gtk::Orientation::Horizontal, 24);
        root.add_css_class("foil-band-part");
        root.add_css_class("foil-ask");
        let left = gtk::Box::new(gtk::Orientation::Vertical, 8);
        left.set_valign(gtk::Align::Start);
        let title = label(&q.title, &["foil-card-title", "foil-accent"]);
        column_words(&title);
        title.set_accessible_role(gtk::AccessibleRole::Heading);
        left.append(&title);
        let verbs = gtk::Box::new(gtk::Orientation::Vertical, 2);
        for (i, a) in q.actions.iter().enumerate() {
            let b = verb(app, a, i == 0);
            b.set_halign(gtk::Align::Start);
            verbs.append(&b);
        }
        left.append(&verbs);
        root.append(&left);
        let cols = columns(24, self.scene.borrow().stacked);
        // What it does, one thing to a column; then what to know, quieter.
        for (text, class) in (q.text.split("\n\n").filter(|p| !p.trim().is_empty()))
            .map(|p| (p, "foil-strong"))
            .chain(q.note.as_deref().map(|n| (n, "foil-muted")))
        {
            let t = label(text, &[class]);
            column_words(&t);
            selectable(&t);
            add_column(&cols, &t);
        }
        if !q.code.is_empty() {
            let c = gtk::Box::new(gtk::Orientation::Vertical, 4);
            c.set_size_request(COLUMN_W, -1);
            c.set_valign(gtk::Align::Start);
            c.append(&label(code_head(&q.code), &["foil-muted", "foil-small"]));
            c.append(&code_row(&q.code.join("\n")).0);
            add_column(&cols, &c);
        }
        if !q.facts.is_empty() {
            let f = fact_list(&q.facts);
            f.set_size_request(COLUMN_W, -1);
            f.set_valign(gtk::Align::Start);
            add_column(&cols, &f);
        }
        lay(&root, &cols, self.scene.borrow().stacked);
        root
    }

    /// The second opinion's part of the band: made when the question is
    /// asked, filled in place as the answer grows.
    fn opinion(&self, app: &App, old: &Scene, s: &Scene) {
        fn kind(c: &Option<Opinion>) -> u8 {
            match c {
                None => 0,
                Some(Opinion::Writing(_)) | Some(Opinion::Answered(_)) => 1,
                Some(Opinion::Failed { .. }) => 2,
                Some(Opinion::Handed) => 3,
            }
        }
        let relaid = old.stacked != s.stacked;
        if old.opinion == s.opinion && old.acts == s.acts && old.asker == s.asker && !relaid {
            return;
        }
        let (ko, kn) = (kind(&old.opinion), kind(&s.opinion));
        if ko != kn || kn != 1 || relaid || old.asker != s.asker || self.answer.borrow().is_none() {
            clear(&self.band_answer);
            self.answer.replace(None);
            self.band_answer.set_visible(s.opinion.is_some());
            let Some(c) = &s.opinion else { return };
            let a = Answer::new(&s.asker, s.stacked);
            match c {
                Opinion::Failed { message, fix, .. } => {
                    if let Some(t) = a.waiting.take() {
                        a.cols.remove(&t);
                    }
                    let col = gtk::Box::new(gtk::Orientation::Vertical, 6);
                    col.set_size_request(COLUMN_W + 80, -1);
                    let line = gtk::Box::new(gtk::Orientation::Horizontal, 4);
                    let m = para(message, &["foil-strong"]);
                    selectable(&m);
                    line.append(&m);
                    let text = match fix {
                        Some(f) => format!("{message} {f}"),
                        None => message.clone(),
                    };
                    let copy = copy_button("message", move || text.clone());
                    copy.set_valign(gtk::Align::Start);
                    line.append(&copy);
                    col.append(&line);
                    add_column(&a.cols, &col);
                    if let Some(fix) = fix {
                        for b in answer::parse(fix) {
                            let (w, _) = Answer::column(&b, None);
                            w.add_css_class("foil-muted");
                            add_column(&a.cols, &w);
                        }
                    }
                }
                Opinion::Handed => {
                    if let Some(t) = a.waiting.take() {
                        a.cols.remove(&t);
                    }
                    add_column(
                        &a.cols,
                        &para(
                            "Asked in a terminal: the answer is there, not in this window.",
                            &["foil-muted"],
                        ),
                    );
                }
                _ => {}
            }
            self.band_answer.append(&a.root);
            fade_in(&self.band_answer);
            self.answer.replace(Some(a));
        }
        let answer = self.answer.borrow();
        let Some(a) = answer.as_ref() else { return };
        // What can be done with the answer, at its right end.
        if let Some(last) = a
            .root
            .last_child()
            .filter(|w| w.has_css_class("foil-answer-verbs"))
        {
            a.root.remove(&last);
        }
        let verbs = gtk::Box::new(
            if s.stacked {
                gtk::Orientation::Horizontal
            } else {
                gtk::Orientation::Vertical
            },
            2,
        );
        verbs.add_css_class("foil-answer-verbs");
        verbs.set_valign(gtk::Align::Start);
        for act in s.acts.iter().filter(|a| about_answer(a)) {
            let b = verb(app, act, false);
            b.set_halign(gtk::Align::Start);
            verbs.append(&b);
        }
        a.root.append(&verbs);
        let (text, done) = match &s.opinion {
            Some(Opinion::Writing(t)) => (t.as_str(), false),
            Some(Opinion::Answered(t)) => (t.as_str(), true),
            _ => return,
        };
        let shown = answer::settled(text, done);
        if shown.trim().is_empty() && !done {
            return;
        }
        a.set(answer::parse(shown));
    }

    /// Every fact of the thing, in columns: its sentence, its facts, each
    /// group of facts, what Foil did, the commands.
    fn every_fact(&self, app: &App, d: &Detail) -> gtk::Box {
        let root = gtk::Box::new(gtk::Orientation::Horizontal, 24);
        root.add_css_class("foil-band-part");
        let cols = columns(28, self.scene.borrow().stacked);
        let column = |w: &gtk::Widget, wide: i32| {
            let c = gtk::Box::new(gtk::Orientation::Vertical, 6);
            c.set_size_request(wide, -1);
            c.set_valign(gtk::Align::Start);
            c.append(w);
            add_column(&cols, &c);
        };
        if !d.text.is_empty() || d.note.is_some() {
            let c = gtk::Box::new(gtk::Orientation::Vertical, 6);
            if !d.text.is_empty() {
                let t = label(&d.text, &["foil-strong"]);
                column_words(&t);
                selectable(&t);
                c.append(&t);
            }
            if let Some(n) = &d.note {
                let t = label(n, &["foil-muted"]);
                column_words(&t);
                c.append(&t);
            }
            column(c.upcast_ref(), -1);
        }
        if !d.facts.is_empty() {
            column(fact_list(&d.facts).upcast_ref(), COLUMN_W + 40);
        }
        for sec in &d.sections {
            let b = gtk::Box::new(gtk::Orientation::Vertical, 2);
            let head = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let h = label(&sec.head, &["foil-strong", "foil-small"]);
            h.set_hexpand(true);
            h.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
            h.set_tooltip_text(Some(&sec.head));
            head.append(&h);
            if let Some((text, cmd)) = &sec.button {
                let fb = quiet(text, None, &format!("{text} {}", sec.head));
                let weak = app.self_weak();
                let cmd = cmd.clone();
                fb.connect_clicked(move |_| {
                    if let Some(app) = weak.upgrade() {
                        app.run(cmd.clone());
                    }
                });
                head.append(&fb);
            }
            b.append(&head);
            b.append(&fact_list(&sec.facts));
            column(b.upcast_ref(), COLUMN_W + 40);
        }
        if !d.code.is_empty() {
            let c = gtk::Box::new(gtk::Orientation::Vertical, 4);
            c.append(&para(code_head(&d.code), &["foil-muted", "foil-small"]));
            c.append(&code_row(&d.code.join("\n")).0);
            column(c.upcast_ref(), COLUMN_W + 40);
        }
        for f in &d.fixed {
            let b = gtk::Box::new(gtk::Orientation::Vertical, 2);
            let l = label(&f.label, &[f.tone.class()]);
            l.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
            l.set_tooltip_text(Some(&f.tip));
            b.append(&l);
            b.append(&para(&f.sub, &["foil-muted", "foil-small"]));
            let x = quiet(&f.button.0, None, &format!("{}: {}", f.button.0, f.label));
            x.set_halign(gtk::Align::Start);
            let weak = app.self_weak();
            let cmd = f.button.1.clone();
            x.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.run(cmd.clone());
                }
            });
            b.append(&x);
            column(b.upcast_ref(), COLUMN_W - 80);
        }
        for group in &d.told {
            column(told_group(group).upcast_ref(), COLUMN_W + 60);
        }
        lay(&root, &cols, self.scene.borrow().stacked);
        let close = quiet("", Some("i"), "Put the facts away (i)");
        close.set_valign(gtk::Align::Start);
        let weak = app.self_weak();
        close.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(Cmd::Details);
            }
        });
        root.append(&close);
        root
    }

    /// The line under the stage: what was found, what just happened, or
    /// the thing picked in a few facts; at rest, what the window fills in.
    fn say(&self, app: &App, s: &Scene) {
        clear(&self.said);
        clear(&self.told);
        clear(&self.tail);
        self.search.set_visible(s.search.is_some());
        let run = |b: &gtk::Button, cmd: Cmd| {
            let weak = app.self_weak();
            b.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.run(cmd.clone());
                }
            });
        };
        if let (Some((query, rows)), None) = (&s.search, &s.page) {
            if !query.trim().is_empty() {
                self.said.append(&label(
                    &super::search::summary(query, rows.len()),
                    &["foil-muted", "foil-small"],
                ));
            }
            // As many as the line has room for are whole; the rest is one
            // letter on in the search field.
            for r in rows.iter().take(14) {
                let b = quiet(&r.label, None, &format!("{}\n{}", r.label, r.sub));
                b.add_css_class("foil-found");
                let weak = app.self_weak();
                let t = r.target.clone();
                b.connect_clicked(move |_| {
                    if let Some(app) = weak.upgrade() {
                        app.follow(t.clone());
                    }
                });
                self.said.append(&b);
            }
        } else if let Some(n) = s.notice.as_ref().filter(|_| s.said_in_card().is_none()) {
            // Whole: on one line where it has the width, on as many as it
            // takes in a narrow window, where the line stands on its own.
            let t = if s.stacked {
                para(&n.text, &["foil-notice", n.tone.class()])
            } else {
                let t = label(&n.text, &["foil-notice", n.tone.class()]);
                t.set_ellipsize(gtk::pango::EllipsizeMode::End);
                t.set_tooltip_text(Some(&n.text));
                t
            };
            let said = if s.stacked { &self.told } else { &self.said };
            selectable(&t);
            match (s.stacked, n.more.good) {
                (true, true) => {
                    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                    row.append(&check());
                    t.set_hexpand(true);
                    row.append(&t);
                    said.append(&row);
                }
                (_, good) => {
                    if good {
                        said.append(&check());
                    }
                    said.append(&t);
                }
            }
            // In a word or two each; on a narrow line as one that wraps.
            if s.stacked {
                if let Some(line) = n.more.line() {
                    said.append(&para(&line, &["foil-muted", "foil-small"]));
                }
            } else {
                for (words, whole) in &n.more.beside {
                    let b = label(words, &["foil-chip", "foil-muted", "foil-tnum"]);
                    b.set_valign(gtk::Align::Center);
                    b.set_tooltip_text(Some(whole));
                    b.update_property(&[gtk::accessible::Property::Description(whole)]);
                    said.append(&b);
                }
            }
            if let Some(t) = &n.more.page {
                let d = quiet("Details", None, "All about this scan");
                run(&d, Cmd::Show(t.clone()));
                self.tail.append(&d);
            }
            if let Some(cmd) = &n.undo {
                let u = quiet("Undo", Some("u"), "Take it back (u)");
                run(&u, cmd.clone());
                self.tail.append(&u);
            }
            // What went wrong can be copied, to search for it or pass it on.
            if matches!(n.tone, Tone::Warn | Tone::Bad) {
                let text = n.text.clone();
                self.tail
                    .append(&copy_button("message", move || text.clone()));
            }
        } else if let Some(d) = &s.page {
            // The card names it; without one, the line does.
            // The sentence gives way to what stands beside it, and ends
            // in "…": not cut through a letter.
            if s.on_stage || s.stacked {
                self.said
                    .append(&label(&d.title, &["foil-strong", "foil-small"]));
            }
            if !d.text.is_empty() {
                let first = d.text.lines().next().unwrap_or_default();
                let t = label(first, &["foil-small"]);
                t.set_ellipsize(gtk::pango::EllipsizeMode::End);
                // Beside facts it keeps enough to be read.
                t.set_width_chars(first.chars().count().min(18) as i32);
                t.set_hexpand(s.stacked);
                t.set_xalign(0.0);
                t.set_tooltip_text(Some(&d.text));
                self.said.append(&t);
            }
            let home = crate::headless::home();
            let home = home.to_string_lossy().into_owned();
            // Where the page scrolls the band under this line has every
            // fact; here they would only push each other off the line.
            let facts = if s.stacked { 0 } else { 4 };
            for f in d.facts.iter().take(facts) {
                let shown = if home.len() > 1 {
                    f.value.replace(&format!("{home}/"), "~/")
                } else {
                    f.value.clone()
                };
                let shown = shown.lines().next().unwrap_or_default().to_string();
                let words = format!(
                    "<span alpha=\"62%\">{}</span> {}",
                    glib::markup_escape_text(&f.key),
                    glib::markup_escape_text(&shown)
                );
                let l = gtk::Label::new(None);
                l.set_markup(&words);
                l.add_css_class("foil-small");
                match &f.copy {
                    Some(raw) => {
                        let b = gtk::Button::new();
                        b.add_css_class("foil-b");
                        b.add_css_class("foil-verb");
                        b.add_css_class("quiet");
                        b.add_css_class("foil-fact");
                        b.set_focus_on_click(false);
                        b.set_cursor_from_name(Some("pointer"));
                        b.set_child(Some(&l));
                        b.set_tooltip_text(Some(&format!("{}: {}\nClick to copy", f.key, f.value)));
                        run(&b, Cmd::Copy(raw.clone()));
                        self.said.append(&b);
                    }
                    None => {
                        l.set_tooltip_text(Some(&format!("{}: {}", f.key, f.value)));
                        self.said.append(&l);
                    }
                }
            }
            // What was just decided in a review, and the way back.
            if let Some(done) = &s.undo {
                let l = label(done, &["foil-muted", "foil-small"]);
                l.set_ellipsize(gtk::pango::EllipsizeMode::End);
                self.tail.append(&l);
                let u = quiet("Undo", Some("u"), &format!("Take it back: {done} (u)"));
                run(&u, Cmd::Undo);
                self.tail.append(&u);
            }
            // A page on the stage has no card: its verbs stand here.
            if s.on_stage && s.asked.is_none() {
                // A very small window has room for the first; the others
                // are behind "more", whole.
                let shown = if s.tiny { 1 } else { VERBS };
                for a in s.acts.iter().take(shown) {
                    self.tail.append(&verb(app, a, false));
                }
                if s.acts.len() > shown {
                    let more = quiet("more", None, "More to do here");
                    let weak = app.self_weak();
                    let rest: Vec<(String, Cmd)> = s.acts[shown..]
                        .iter()
                        .map(|a| (a.label.clone(), a.cmd.clone()))
                        .collect();
                    more.connect_clicked(move |b| {
                        if let Some(app) = weak.upgrade() {
                            app.popup(b.upcast_ref(), 0.0, f64::from(b.height()), rest.clone());
                        }
                    });
                    self.tail.append(&more);
                }
            }
            if has_details(d) {
                let all = quiet(
                    if self.details.get() {
                        "Less"
                    } else {
                        "All facts"
                    },
                    Some("i"),
                    "Everything Foil knows about this, in columns (i)",
                );
                run(&all, Cmd::Details);
                self.tail.append(&all);
            }
            if d.main_copy().is_some() {
                let c = quiet("Copy", Some("Ctrl+C"), "Copy what stands first (Ctrl+C)");
                let weak = app.self_weak();
                c.connect_clicked(move |_| {
                    if let Some(app) = weak.upgrade() {
                        app.copy_main();
                    }
                });
                self.tail.append(&c);
            }
        }
        let said = self.said.first_child().is_some();
        let told = self.told.first_child().is_some();
        self.said_room.set_visible(said);
        self.told.set_visible(told);
        self.rest.set_visible(!said && !told && s.search.is_none());
        self.tail.set_visible(self.tail.first_child().is_some());
    }

    /// The card's own size, wherever it stands: a widget's measure counts
    /// its margins, and those are its place.
    fn card_size(&self) -> (i32, i32) {
        let (mx, my) = (self.card.margin_start(), self.card.margin_top());
        let w = (self.card.measure(gtk::Orientation::Horizontal, -1).1 - mx).max(CARD_W);
        let h = self.card.measure(gtk::Orientation::Vertical, w + mx).1 - my;
        (w, h)
    }

    /// Keep the band low enough that the card stands whole above it, in
    /// `ground` pixels of height for the two. A long answer scrolls; it
    /// never covers what can be done with the thing. `None`: the band is
    /// part of the page, which scrolls itself.
    pub fn fit_band(&self, ground: Option<i32>) {
        let (policy, most) = match ground {
            None => (gtk::PolicyType::Never, -1),
            Some(h) => {
                let card = if self.card.get_visible() {
                    self.card_size().1 + 2 * CARD_AIR
                } else {
                    0
                };
                (gtk::PolicyType::Automatic, (h - card).max(BAND_LEAST))
            }
        };
        if self.band_room.vscrollbar_policy() != policy {
            self.band_room.set_policy(gtk::PolicyType::Never, policy);
        }
        if self.band_room.max_content_height() != most {
            self.band_room.set_max_content_height(most);
        }
    }

    /// Put the card where it reads best: beside the thing it is about, on
    /// the side where it covers the fewest names, inside `room`. From then
    /// on it stays there, also when it unfolds or something is said in it,
    /// and only gives way as far as it has to. All in the overlay's pixels.
    pub fn place(&self, anchor: Option<&Target>, ground: &Ground) {
        if !self.card.get_visible() {
            self.state.card.set(None);
            self.state.thing.set(None);
            self.placed.replace(None);
            self.marks.queue_draw();
            return;
        }
        let (mx, my) = (self.card.margin_start(), self.card.margin_top());
        let (w, h) = self.card_size();
        let (wf, hf) = (f64::from(w), f64::from(h));
        let now = (f64::from(mx), f64::from(my));
        let key = anchor.map(|t| (t.clone(), ground.room.2));
        let same = key.is_some() && *self.placed.borrow() == key;
        let at = if let Some(x) = ground.under {
            ground.hang((wf, hf), x)
        } else if same {
            ground.keep((wf, hf), now)
        } else {
            ground.spot((wf, hf))
        };
        self.card.set_margin_start(at.0 as i32);
        self.card.set_margin_top(at.1 as i32);
        self.placed.replace(key);
        self.state.card.set(Some((at.0, at.1, wf, hf)));
        self.state.thing.set(ground.thing);
        self.marks.queue_draw();
    }
}

type Rect = (f64, f64, f64, f64);

/// How much of `b` a box covers.
fn over(a: Rect, b: &Rect) -> f64 {
    let x = (a.0 + a.2).min(b.0 + b.2) - a.0.max(b.0);
    let y = (a.1 + a.3).min(b.1 + b.3) - a.1.max(b.1);
    if x > 0.0 && y > 0.0 { x * y } else { 0.0 }
}

/// Whether a box covers `b` in part: words cut through.
fn cuts(a: Rect, b: &Rect) -> bool {
    let o = over(a, b);
    o > 0.0 && o < b.2 * b.3 - 0.5
}

/// The line from a thing to its card: from the edge of the thing to the
/// nearest point of the card's edge.
fn leash(card: Rect, b: Rect) -> ((f64, f64), (f64, f64)) {
    let (mx, my) = (b.0 + b.2 / 2.0, b.1 + b.3 / 2.0);
    let end = (
        within(mx, card.0, card.0 + card.2),
        within(my, card.1, card.1 + card.3),
    );
    let start = (within(end.0, b.0, b.0 + b.2), within(end.1, b.1, b.1 + b.3));
    (start, end)
}

/// Whether that line runs through the words in `b`, more than along their
/// edge.
fn strikes((s, e): ((f64, f64), (f64, f64)), b: &Rect) -> bool {
    let (mut from, mut to) = (0.0_f64, 1.0_f64);
    for (p, d, lo, hi) in [
        (s.0, e.0 - s.0, b.0 + 2.0, b.0 + b.2 - 2.0),
        (s.1, e.1 - s.1, b.1 + 2.0, b.1 + b.3 - 2.0),
    ] {
        if d.abs() < 1e-9 {
            if p < lo || p > hi {
                return false;
            }
            continue;
        }
        let (t0, t1) = ((lo - p) / d, (hi - p) / d);
        from = from.max(t0.min(t1));
        to = to.min(t0.max(t1));
    }
    from < to
}

/// What a card has to find its place on, in the overlay's pixels.
pub struct Ground {
    /// What the card is about, where it is drawn.
    pub thing: Option<Rect>,
    /// Everything with words in the drawings, hundreds of small bars of
    /// the timeline included.
    pub boxes: Vec<Rect>,
    /// The labels on the stage.
    pub names: Vec<Rect>,
    /// The words around the stage (`Out::captions`).
    pub captions: Vec<Rect>,
    /// Where the card may stand.
    pub room: Rect,
    /// The stage with its names, when it leaves bare ground beside it.
    pub stage: Option<Rect>,
    /// The left edge of the button in the top bar that opened the card: it
    /// hangs from that one, like a menu.
    pub under: Option<f64>,
}

impl Ground {
    /// The place nearest to `at` that is inside the room.
    fn fit(&self, (w, h): (f64, f64), at: (f64, f64)) -> (f64, f64) {
        let (rx, ry, rw, rh) = self.room;
        (
            within(at.0, rx + 8.0, rx + rw - w - 8.0).round(),
            within(at.1, ry + 6.0, ry + rh - h - 6.0).round(),
        )
    }

    /// Whether a card there leaves its thing in view and cuts through no
    /// caption.
    pub fn leaves_whole(&self, (w, h): (f64, f64), at: (f64, f64)) -> bool {
        let card = (at.0, at.1, w, h);
        self.thing.is_none_or(|b| over(card, &b) == 0.0)
            && !self.captions.iter().any(|c| cuts(card, c))
    }

    /// Right under the button at `x` in the bar above, like a menu: always
    /// the same place, whatever the card says and however tall it is.
    fn hang(&self, size: (f64, f64), x: f64) -> (f64, f64) {
        self.fit(size, (x - 16.0, self.room.1 + 6.0))
    }

    /// Where a card that stands at `now` goes when it became this size, or
    /// its room or its thing changed: nowhere when it still reads there,
    /// else the shortest way to where it does. When even that is far, it is
    /// a move anyway, and it looks for its place afresh.
    pub fn keep(&self, size: (f64, f64), now: (f64, f64)) -> (f64, f64) {
        let (w, h) = size;
        let at = self.fit(size, now);
        if self.leaves_whole(size, at) {
            return at;
        }
        let (mut xs, mut ys) = (vec![at.0], vec![at.1]);
        for (b, gap) in (self.thing.iter().map(|b| (b, 26.0)))
            .chain(self.captions.iter().flat_map(|c| [(c, 10.0), (c, -6.0)]))
        {
            xs.extend([b.0 - gap - w, b.0 + b.2 + gap]);
            ys.extend([b.1 - gap - h, b.1 + b.3 + gap]);
            if gap < 0.0 {
                // Over the whole of it, from its other side.
                xs.extend([b.0 + gap, b.0 + b.2 - gap - w]);
                ys.extend([b.1 + gap, b.1 + b.3 - gap - h]);
            }
        }
        let mut best = (f64::MAX, at);
        for x in &xs {
            for y in &ys {
                let to = self.fit(size, (*x, *y));
                let card = (to.0, to.1, w, h);
                let mut cost = (to.0 - at.0).hypot(to.1 - at.1);
                if self.thing.is_some_and(|b| over(card, &b) > 0.0) {
                    cost += 1.0e7;
                }
                cost += self.captions.iter().filter(|c| cuts(card, c)).count() as f64 * 1.0e4;
                if cost < best.0 {
                    best = (cost, to);
                }
            }
        }
        // Far away in any case: then to where it reads best.
        let to = best.1;
        if (to.0 - at.0).hypot(to.1 - at.1) > FAR {
            return self.spot(size);
        }
        to
    }

    /// Where a card of this size reads best.
    pub fn spot(&self, size: (f64, f64)) -> (f64, f64) {
        let (w, h) = size;
        let (rx, ry, rw, _) = self.room;
        let corner = (rx + 16.0, ry + 10.0);
        // The middle of the thing; without one the room's corner, where
        // the card then stands.
        let (sx, sy) = self
            .thing
            .map_or(corner, |b| (b.0 + b.2 / 2.0, b.1 + b.3 / 2.0));
        let mut tries = Vec::new();
        if let Some(b) = self.thing {
            let gap = 26.0;
            let (left, right) = (b.0 - gap - w, b.0 + b.2 + gap);
            let (above, below) = (b.1 - gap - h, b.1 + b.3 + gap);
            tries.extend([
                (right, sy - h * 0.35),
                (left, sy - h * 0.35),
                (sx - w * 0.5, above),
                (sx - w * 0.5, below),
                (right, sy - h + 12.0),
                (left, sy - h + 12.0),
                (right, sy - 12.0),
                (left, sy - 12.0),
                (sx - w * 0.2, above),
                (sx - w * 0.8, above),
                (sx - w * 0.2, below),
                (sx - w * 0.8, below),
            ]);
        }
        tries.extend([corner, (rx + rw - w - 16.0, ry + 10.0)]);
        // The bare ground beside the drawing, level with the thing: there
        // the card covers nothing.
        if let Some(s) = self.stage.filter(|_| self.thing.is_some()) {
            let y = sy - h * 0.35;
            tries.extend([(s.0 + s.2 + 12.0, y), (s.0 - 12.0 - w, y)]);
        }
        let first = tries.len();
        // Where one of those would cut through words: the same, moved until
        // its edge is clear of them, or past the end of them.
        let (mut xs, mut ys): (Vec<f64>, Vec<f64>) = tries.iter().copied().unzip();
        // Every edge counts in two directions, so only those that are in the
        // way, and a few of them: this runs while the window draws.
        let cut = (self.names.iter()).filter(|n| {
            let mut at = tries.iter().map(|t| self.fit(size, *t));
            at.any(|(x, y)| cuts((x, y, w, h), n))
        });
        for c in self.captions.iter().chain(cut.take(12)) {
            let (gap, lap) = (10.0, 6.0);
            xs.extend([c.0 - gap - w, c.0 + c.2 + gap]);
            xs.extend([c.0 - lap, c.0 + c.2 + lap - w]);
            ys.extend([c.1 - gap - h, c.1 + c.3 + gap]);
            ys.extend([c.1 - lap, c.1 + c.3 + lap - h]);
        }
        let moved = xs.iter().flat_map(|x| ys.iter().map(|y| (*x, *y)));
        let mut best = (f64::MAX, corner);
        for (i, at) in tries.iter().copied().chain(moved).enumerate() {
            let (x, y) = self.fit(size, at);
            let cost = i.min(first) as f64 * 5.0 + self.cost((x, y, w, h), (sx, sy), best.0);
            if cost < best.0 {
                best = (cost, (x, y));
            }
        }
        best.1
    }

    /// What it costs to have the card there: what it hides, and how far it
    /// is from its thing at `s`. Not worked out further than `most`.
    fn cost(&self, card: Rect, s: (f64, f64), most: f64) -> f64 {
        let (x, y, w, h) = card;
        // A long way from the thing costs most.
        let near = match self.thing {
            Some(_) => (within(s.0, x, x + w), within(s.1, y, y + h)),
            None => (x, y),
        };
        let mut cost = (near.0 - s.0).hypot(near.1 - s.1) * 2.0;
        // The drawing under the card is what it hides.
        if let Some(stage) = &self.stage {
            cost += over(card, stage) / 45.0;
        }
        if self.thing.is_some_and(|b| over(card, &b) > 0.0) {
            cost += 1.0e7;
        }
        if cost >= most {
            return cost;
        }
        // Half a caption reads as a mistake, a whole one gone does not:
        // the card is where the eye is, and Esc gives it back.
        for c in &self.captions {
            if cuts(card, c) {
                cost += 1.0e4;
            } else if over(card, c) > 0.0 {
                cost += 120.0;
            }
        }
        // The names in the drawing, the same but less so: there are many,
        // and the card has to stand somewhere.
        cost += self.names.iter().filter(|n| cuts(card, n)).count() as f64 * 300.0;
        cost += self.boxes.iter().map(|b| over(card, b)).sum::<f64>() / 120.0;
        // Nor does the line to the thing run through words, which reads as
        // struck out.
        if let Some(b) = self.thing {
            let line = leash(card, b);
            let struck = |v: &[Rect]| v.iter().filter(|n| strikes(line, n)).count() as f64;
            cost += struck(&self.captions) * 200.0 + struck(&self.names) * 100.0;
        }
        cost
    }
}

/// An action about the second opinion itself: asking, stopping, copying
/// the answer, signing in.
pub fn about_answer(a: &Act) -> bool {
    matches!(
        a.cmd,
        Cmd::Do(Action::Explain(_)) | Cmd::Do(Action::CancelExplain) | Cmd::SignIn(..)
    ) || a.label == "Copy answer"
}

/// A share of the longest of `counts`.
fn shares(counts: &[f64]) -> Vec<f64> {
    let top = counts.iter().cloned().fold(0.0, f64::max).max(1.0);
    counts.iter().map(|c| c / top).collect()
}

/// The small drawing of what is picked, from the model.
pub fn art_of(app: &App, m: &Model, t: Option<&Target>, d: &Detail) -> Art {
    let mut art = Art::default();
    let Some(t) = t else { return art };
    match t {
        Target::Place(label) => {
            let Some(p) = m.places.iter().find(|p| p.label == *label) else {
                return art;
            };
            art.count = super::text::plural(p.connections, "connection", "connections");
            let counts: Vec<f64> = p
                .program_connections
                .iter()
                .map(|c| f64::from(*c))
                .collect();
            for ((name, n), share) in p
                .programs
                .iter()
                .zip(&p.program_connections)
                .zip(shares(&counts))
                .take(4)
            {
                art.bars.push(Bar {
                    name: name.clone(),
                    share,
                    colour: app.program_colour(m, name),
                    value: n.to_string(),
                });
            }
            if p.programs.len() > 4 {
                art.chips.push((
                    format!("+ {} more programs", p.programs.len() - 4),
                    Tone::Muted,
                ));
            }
        }
        Target::Address(address) => {
            let Some(p) = inspector::place_of_address(m, address) else {
                return art;
            };
            let mut by: Vec<(String, f64)> = Vec::new();
            for peer in p.peers.iter().filter(|x| x.address == *address) {
                match by.iter_mut().find(|(n, _)| *n == peer.program) {
                    Some(x) => x.1 += 1.0,
                    None => by.push((peer.program.clone(), 1.0)),
                }
            }
            let counts: Vec<f64> = by.iter().map(|b| b.1).collect();
            for ((name, n), share) in by.iter().zip(shares(&counts)).take(4) {
                art.bars.push(Bar {
                    name: name.clone(),
                    share,
                    colour: app.program_colour(m, name),
                    value: (*n as u64).to_string(),
                });
            }
            art.chips.push((p.label.clone(), Tone::Muted));
        }
        Target::Process(key) => {
            let Some(s) = m.processes.find(key) else {
                return art;
            };
            art.count = format!("{:.0}%", s.cpu);
            if let Some(i) = m.timeline.programs.iter().position(|n| *n == s.name) {
                let day: Vec<f64> = m
                    .timeline
                    .by_program
                    .iter()
                    .map(|row| f64::from(row.get(i).copied().unwrap_or(0)))
                    .collect();
                if day.iter().any(|v| *v > 0.0) {
                    art.day = Some((shares(&day), app.program_colour(m, &s.name)));
                }
            }
            for p in m.open_ports.iter().filter(|p| p.pid == Some(s.pid)) {
                art.chips.push((
                    format!("▲ port {} · {}", p.port, short(p.open_for_secs)),
                    if p.expected { Tone::Muted } else { Tone::Warn },
                ));
            }
            for sign in d.kind.split(" · ").skip(1).take(1) {
                art.chips.push((sign.to_string(), Tone::Muted));
            }
        }
        Target::Port(key) => {
            let ports: Vec<_> = m
                .open_ports
                .iter()
                .filter(|p| {
                    p.key == *key
                        || super::attention::group_of(m, key)
                            .is_some_and(|g| g.keys.contains(&p.key))
                })
                .collect();
            if let Some(p) = ports.first() {
                let day = 86_400.0;
                let from = 1.0 - (p.open_for_secs as f64 / day).min(1.0);
                art.span = Some((from, 1.0, if p.expected { Tone::Muted } else { Tone::Warn }));
                art.count = format!("open {}", short(p.open_for_secs));
                art.chips.push((p.bound.clone(), Tone::Muted));
            }
        }
        Target::Folder(path) => {
            let Some((f, _)) = inspector::find_folder(m, path) else {
                return art;
            };
            art.count = format!("{} files", thousands(f.files));
            let index = m
                .folders
                .iter()
                .position(|top| path == &top.path || path.starts_with(&format!("{}/", top.path)))
                .unwrap_or(0);
            let scanning = matches!(m.scan, ScanState::Running { .. });
            if f.children.is_empty() {
                let done = if scanning {
                    m.scan_progress.folder_fraction(&f.path).unwrap_or(0.0)
                } else {
                    0.0
                };
                art.parts.push((1.0, app.folder_colour(index, 2), done));
            } else {
                let inner: u64 = f.children.iter().map(|c| c.files).sum();
                for c in &f.children {
                    art.parts
                        .push(((c.files.max(1)) as f64, app.folder_colour(index, 2), 0.0));
                }
                if f.files > inner {
                    art.parts
                        .push(((f.files - inner) as f64, app.folder_colour(index, 2), 0.0));
                }
            }
            match f.threats.iter().filter(|t| !t.quarantined).count() {
                0 => {}
                n => art.chips.push((
                    format!("■ {}", super::text::plural(n, "threat", "threats")),
                    Tone::Bad,
                )),
            }
            let unread = m
                .scan_warnings
                .unreadable
                .iter()
                .filter(|p| p.starts_with(&format!("{}/", f.path)))
                .count();
            if unread > 0 {
                art.chips.push((format!("▲ {unread} not read"), Tone::Warn));
            }
        }
        Target::Bucket(time) => {
            if let Some(i) = timeline::bucket_at(&m.timeline, m.now, *time) {
                let split = timeline::split(&m.timeline, i);
                let counts: Vec<f64> = split.iter().map(|s| f64::from(s.1)).collect();
                for ((name, n), share) in split.iter().zip(shares(&counts)).take(5) {
                    art.bars.push(Bar {
                        name: name.clone(),
                        share,
                        colour: app.program_colour(m, name),
                        value: n.to_string(),
                    });
                }
            }
        }
        Target::Scan(time) => {
            if let Some(e) = timeline::scan_at(m, *time).and_then(|i| m.timeline.scans.get(i)) {
                art.count = clock(e.ago_secs);
                art.chips
                    .push((format!("{} files", thousands(e.files)), Tone::Muted));
                art.chips.push(match e.threats {
                    0 => ("nothing found".into(), Tone::Muted),
                    n => (
                        format!("■ {}", super::text::plural(n, "threat", "threats")),
                        Tone::Bad,
                    ),
                });
            }
        }
        Target::Quarantined(id) => {
            if let Some(q) = m.quarantine.iter().find(|q| q.id == *id) {
                art.count = super::text::bytes(q.size);
                art.chips.push((format!("■ {}", q.signature), Tone::Bad));
            }
        }
        _ => {}
    }
    art
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_just_happened_stands_in_the_card_when_there_is_one() {
        let notice = Notice {
            text: "Scanned ~/Downloads: 2 files, no threats.".into(),
            tone: Tone::Plain,
            undo: None,
            nth: 1,
            more: Default::default(),
        };
        let mut s = Scene {
            notice: Some(notice.clone()),
            ..Scene::default()
        };
        // Nothing picked: the line under the stage says it.
        assert_eq!(s.said_in_card(), None);
        s.page = Some(Detail::default());
        assert_eq!(s.said_in_card(), Some(&notice));
        // A narrow window: the card lies under the line, which says it.
        s.stacked = true;
        assert_eq!(s.said_in_card(), None);
        // Drawn on the stage itself: no card to say it in.
        s.stacked = false;
        s.on_stage = true;
        assert_eq!(s.said_in_card(), None);
    }

    /// The timeline has a box for every bar. Finding the place is part of
    /// drawing a frame, so it stays quick however many there are.
    #[test]
    fn a_card_over_a_full_timeline_is_placed_at_once() {
        let bar = |i: usize| (100.0 + 4.0 * i as f64, 640.0, 3.0, 60.0);
        let ground = Ground {
            thing: Some(bar(60)),
            boxes: (0..400).map(bar).collect(),
            names: (0..60)
                .map(|i| (200.0 + 15.0 * i as f64, 100.0 + 8.0 * i as f64, 90.0, 18.0))
                .collect(),
            captions: (0..5)
                .map(|i| (120.0, 150.0 + 70.0 * i as f64, 110.0, 50.0))
                .collect(),
            room: (0.0, 0.0, 1900.0, 1000.0),
            stage: Some((230.0, 40.0, 900.0, 500.0)),
            under: None,
        };
        let began = std::time::Instant::now();
        let at = ground.spot((336.0, 200.0));
        let took = began.elapsed();
        assert!(ground.leaves_whole((336.0, 200.0), at), "{at:?}");
        // It takes a few milliseconds; the room is for a busy machine.
        assert!(took.as_millis() < 500, "{took:?}");
        eprintln!("placed in {took:?}");
    }

    #[test]
    fn a_card_that_grows_stays_where_it_is() {
        let mut ground = Ground {
            thing: None,
            boxes: Vec::new(),
            names: Vec::new(),
            captions: vec![(359.0, 175.0, 121.0, 69.0), (386.0, 313.0, 110.0, 50.0)],
            room: (0.0, 0.0, 1596.0, 535.0),
            stage: None,
            under: None,
        };
        let at = ground.spot((336.0, 230.0));
        assert_eq!(at, (16.0, 10.0));
        // Unfolded and folded again: not a pixel.
        assert_eq!(ground.keep((336.0, 420.0), at), at);
        assert_eq!(ground.keep((336.0, 230.0), at), at);
        // Out of the room at the bottom: up, and no other way.
        assert_eq!(ground.keep((336.0, 300.0), (16.0, 300.0)), (16.0, 229.0));
        // Grown over its thing or through words: clear of them, close by.
        ground.thing = Some((100.0, 400.0, 20.0, 20.0));
        let to = ground.keep((336.0, 300.0), (16.0, 140.0));
        assert!(ground.leaves_whole((336.0, 300.0), to), "{to:?}");
        assert_eq!(to.0, 16.0);
        let to = ground.keep((378.0, 230.0), (16.0, 10.0));
        assert!(ground.leaves_whole((378.0, 230.0), to), "{to:?}");
        assert!((to.0 - 16.0).hypot(to.1 - 10.0) < 100.0, "{to:?}");
    }

    #[test]
    fn a_card_hangs_from_the_button_that_opened_it() {
        let mut ground = Ground {
            thing: None,
            boxes: Vec::new(),
            names: Vec::new(),
            captions: vec![(150.0, 226.0, 110.0, 50.0)],
            room: (0.0, 0.0, 1596.0, 535.0),
            stage: Some((359.0, 40.0, 900.0, 480.0)),
            under: Some(24.0),
        };
        // One place for every page of it, in every window.
        for (w, h) in [(900.0, 391.0), (1596.0, 535.0), (2560.0, 961.0)] {
            ground.room = (0.0, 0.0, w, h);
            for tall in [153.0, 197.0, 256.0] {
                assert_eq!(ground.hang((336.0, tall), 24.0), (8.0, 6.0));
            }
        }
    }

    #[test]
    fn a_line_strikes_the_words_it_runs_through_only() {
        let words = (10.0, 10.0, 60.0, 16.0);
        assert!(strikes(((0.0, 18.0), (100.0, 18.0)), &words));
        assert!(strikes(((40.0, 0.0), (45.0, 90.0)), &words));
        // Over them, up to them, and away from them.
        assert!(!strikes(((0.0, 5.0), (100.0, 5.0)), &words));
        assert!(!strikes(((0.0, 18.0), (10.0, 18.0)), &words));
        assert!(!strikes(((70.0, 18.0), (100.0, 18.0)), &words));
    }
}
