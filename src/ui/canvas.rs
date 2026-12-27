//! A drawn view (the stage, the timeline) as a GTK widget.
//!
//! The widget asks its painter for a height for every width, draws it with
//! cairo, and turns pointer motion and clicks into `Target`s using the hit
//! regions the painter recorded while drawing.
//!
//! Drawing a whole view takes the processor 5 to 20 ms, far too long for
//! every frame of a moving picture. So the view is drawn once, kept as a
//! texture, and drawn again only when what it shows has changed
//! (`Canvas::redraw`). What moves all the time (`Painter::motion`) is a
//! handful of small textures the graphics card puts between the drawing and
//! its labels.

use super::inspector::Cmd;
use super::{App, Target};
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{cairo, glib, graphene, pango};
use std::cell::{Cell, RefCell};
use std::f64::consts::TAU;
use std::rc::{Rc, Weak};

/// A clickable region, in widget pixels.
#[derive(Debug, Clone, Copy)]
pub enum Shape {
    Rect(f64, f64, f64, f64),
    Circle(f64, f64, f64),
    /// Centre, inner and outer radius, start and end angle in radians,
    /// clockwise from twelve o'clock.
    Sector(f64, f64, f64, f64, f64, f64),
    /// Four corners in order, around a convex shape (a cell on a slanted
    /// sheet).
    Quad([(f64, f64); 4]),
}

impl Shape {
    pub fn contains(&self, x: f64, y: f64) -> bool {
        match *self {
            Shape::Rect(rx, ry, w, h) => x >= rx && x <= rx + w && y >= ry && y <= ry + h,
            Shape::Circle(cx, cy, r) => (x - cx).powi(2) + (y - cy).powi(2) <= r * r,
            Shape::Sector(cx, cy, r0, r1, a0, a1) => {
                let d = ((x - cx).powi(2) + (y - cy).powi(2)).sqrt();
                let a = (x - cx).atan2(-(y - cy)).rem_euclid(TAU);
                d >= r0 && d <= r1 && a >= a0 && a <= a1
            }
            Shape::Quad(q) => {
                // Inside when the point is on the same side of every edge.
                let side = |i: usize| {
                    let (a, b) = (q[i], q[(i + 1) % 4]);
                    (b.0 - a.0) * (y - a.1) - (b.1 - a.1) * (x - a.0)
                };
                let s: Vec<f64> = (0..4).map(side).collect();
                s.iter().all(|v| *v >= 0.0) || s.iter().all(|v| *v <= 0.0)
            }
        }
    }
}

/// What a painter produces besides its cairo drawing: hit regions in
/// priority order, and text, which GTK renders on top with proper hinting.
pub struct Out {
    pub pc: pango::Context,
    pub hits: Vec<(Target, Shape)>,
    /// Each with whether it gets a halo (see `bare`).
    pub texts: Vec<(pango::Layout, f64, f64, crate::theme::Rgb, f64, bool)>,
    /// Text added while this is set stands on bare ground, with nothing
    /// drawn under it: it gets no halo, which would show as a smear of its
    /// own where the window lets the desktop through.
    pub bare: bool,
    /// Plates under labels (x, y, width, height of the words): drawn over
    /// the drawing and under the text, so a label reads whatever it is on.
    pub plates: Vec<(f64, f64, f64, f64)>,
    /// Clickable words that are not things ("+3 more"), and what they do.
    pub links: Vec<(Shape, Cmd)>,
    /// The box the drawing itself stands in, when it leaves bare ground
    /// around it: a card stands on that ground rather than on the drawing.
    pub body: Option<(f64, f64, f64, f64)>,
    /// The words on bare ground around the drawing, each caption with its
    /// lines as one box: a card leaves these whole, or covers all of one.
    pub captions: Vec<(f64, f64, f64, f64)>,
}

impl Out {
    pub fn hit(&mut self, t: Target, s: Shape) {
        self.hits.push((t, s));
    }
    /// Clickable words at `s` that run `cmd`.
    pub fn link(&mut self, s: Shape, cmd: Cmd) {
        self.links.push((s, cmd));
    }
    /// A plate under the words that take this box.
    pub fn plate(&mut self, b: (f64, f64, f64, f64)) {
        self.plates.push(b);
    }
    /// Text with its top-left at (x, y).
    pub fn text(&mut self, l: &pango::Layout, x: f64, y: f64, c: crate::theme::Rgb) {
        self.texts.push((l.clone(), x, y, c, 1.0, !self.bare));
    }
    pub fn text_a(&mut self, l: &pango::Layout, x: f64, y: f64, c: crate::theme::Rgb, a: f64) {
        self.texts.push((l.clone(), x, y, c, a, !self.bare));
    }
}

/// What a drawn view must provide.
pub trait Painter {
    fn height_for(&self, width: i32) -> i32;
    /// When the drawings fill the window: a fixed height for this view, or
    /// None to take whatever room there is.
    fn fit_height(&self) -> Option<i32> {
        None
    }
    /// Draw, and return the hit regions in priority order.
    fn draw(&self, app: &App, cr: &cairo::Context, w: f64, h: f64, out: &mut Out);
    /// What moves over the drawing by itself, between it and its labels, at
    /// time `now` (microseconds). Called for every frame, so it only places
    /// small textures. Returns whether anything moves: while it does, the
    /// next frame follows (`MOTION_FRAME`).
    fn motion(&self, _snapshot: &gtk::Snapshot, _now: i64) -> bool {
        false
    }
    /// A drag by this much, for a drawing that can be turned. Returns true
    /// when handled.
    fn drag(&self, _dx: f64, _dy: f64) -> bool {
        false
    }
    /// Make the drawing `by` times as large, with what is at `at` staying
    /// there. Returns true when handled.
    fn zoom(&self, _by: f64, _at: Option<(f64, f64)>) -> bool {
        false
    }
    /// Turn the drawing back to how it stands by itself. Returns true when
    /// there was something to turn back.
    fn level(&self) -> bool {
        false
    }
    /// A click on empty space at (x, y) the painter handles itself.
    fn press(&self, _x: f64, _y: f64) -> bool {
        false
    }
    /// Something of the painter's own is clickable at (x, y).
    fn hot(&self, _x: f64, _y: f64) -> bool {
        false
    }
}

mod imp {
    use super::*;

    /// A view as it was last drawn, and what it was drawn for.
    pub struct Kept {
        /// Width, height, pixels per unit, and the state of the fonts.
        pub key: (i32, i32, f64, u32),
        pub drawing: gtk::gdk::Texture,
        pub labels: Option<gtk::gsk::RenderNode>,
    }

    #[derive(Default)]
    pub struct Canvas {
        pub painter: RefCell<Option<Rc<dyn Painter>>>,
        pub app: RefCell<Weak<App>>,
        pub hits: RefCell<Vec<(Target, Shape)>>,
        pub links: RefCell<Vec<(Shape, Cmd)>>,
        /// The boxes of the labels last drawn: what a card should not cover.
        pub plates: RefCell<Vec<(f64, f64, f64, f64)>>,
        /// The box the drawing stands in, with bare ground around it.
        pub body: Cell<Option<(f64, f64, f64, f64)>>,
        pub captions: RefCell<Vec<(f64, f64, f64, f64)>>,
        /// Called after each drawing: the things have their places again.
        pub drawn: RefCell<Option<Rc<dyn Fn()>>>,
        /// The height last asked for, to notice when the content needs another.
        pub asked: std::cell::Cell<(i32, i32)>,
        /// Fill the room the window gives, instead of asking for a height
        /// from the content (so content never moves the layout).
        pub fit: std::cell::Cell<bool>,
        /// The view as last drawn; none when it has to be drawn again.
        pub kept: RefCell<Option<Kept>>,
        /// Where the pointer is, while it is over the drawing.
        pub pointer: Cell<Option<(f64, f64)>>,
        /// A drag is turning the drawing: what passes under the pointer
        /// meanwhile is not pointed at.
        pub turning: Cell<bool>,
        /// When what moves was last drawn (microseconds), and the time it was
        /// drawn at (`moment`).
        pub clock: Cell<(i64, i64)>,
        /// How many frames of what moves were drawn, up to `A_SECOND`.
        pub frames: Cell<u32>,
        /// The processor does the drawing (`drawn_by_processor`).
        pub heavy: Cell<bool>,
        /// The next frame of what moves is on its way.
        pub next: std::cell::Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Canvas {
        const NAME: &'static str = "FoilCanvas";
        type Type = super::Canvas;
        type ParentType = gtk::Widget;
    }

    impl ObjectImpl for Canvas {}

    impl WidgetImpl for Canvas {
        fn request_mode(&self) -> gtk::SizeRequestMode {
            gtk::SizeRequestMode::HeightForWidth
        }

        fn measure(&self, orientation: gtk::Orientation, for_size: i32) -> (i32, i32, i32, i32) {
            if orientation == gtk::Orientation::Horizontal {
                return (200, 200, -1, -1);
            }
            let painter = self.painter.borrow();
            let Some(p) = painter.as_ref() else {
                return (200, 200, -1, -1);
            };
            if self.fit.get() {
                let h = p.fit_height().unwrap_or(FIT_MIN);
                self.asked.set((for_size, h));
                return (h, h, -1, -1);
            }
            if for_size < 0 {
                // Without a width the minimum is the height at the minimum
                // width, so it never exceeds any height-for-width answer.
                let (a, b) = (p.height_for(200), p.height_for(440));
                (a.min(b), a.max(b), -1, -1)
            } else {
                let h = p.height_for(for_size);
                self.asked.set((for_size, h));
                (h, h, -1, -1)
            }
        }

        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            let obj = self.obj();
            let (w, h) = (obj.width() as f64, obj.height() as f64);
            let (Some(painter), Some(app)) =
                (self.painter.borrow().clone(), self.app.borrow().upgrade())
            else {
                return;
            };
            if w < 1.0 || h < 1.0 {
                return;
            }
            let scale = obj
                .native()
                .and_then(|n| n.surface())
                .map_or(obj.scale_factor() as f64, |s| s.scale());
            let key = (
                obj.width(),
                obj.height(),
                scale,
                obj.pango_context().serial(),
            );
            if self.kept.borrow().as_ref().is_none_or(|k| k.key != key) {
                let kept = self.paint(&painter, &app, key);
                self.kept.replace(kept);
            }
            let kept = self.kept.borrow();
            let Some(kept) = kept.as_ref() else { return };
            // Whole pixels, so the drawing is not resampled.
            snapshot.append_texture(
                &kept.drawing,
                &graphene::Rect::new(
                    0.0,
                    0.0,
                    (kept.drawing.width() as f64 / scale) as f32,
                    (kept.drawing.height() as f64 / scale) as f32,
                ),
            );
            // A window nobody sees gets no frames, so this stops by itself
            // there and goes on when it is seen again.
            // While the person works in another window it holds still as it
            // is: a picture that moves for nobody costs power all the same.
            // It goes on from there when Foil is in front again. Without a
            // graphics card it holds still after a second.
            let front = in_front(&obj) && !self.heavy.get();
            if super::super::animations()
                && !saving_power()
                && painter.motion(snapshot, self.moment(super::super::now_us(), front))
                && front
                && !self.next.replace(true)
            {
                if self.frames.get() < A_SECOND {
                    self.frames.set(self.frames.get() + 1);
                    if self.frames.get() == A_SECOND {
                        self.heavy.set(drawn_by_processor(&obj));
                    }
                }
                let weak = obj.downgrade();
                glib::timeout_add_local_once(MOTION_FRAME, move || {
                    if let Some(c) = weak.upgrade() {
                        c.imp().next.set(false);
                        c.queue_draw();
                    }
                });
            }
            if let Some(labels) = &kept.labels {
                snapshot.append_node(labels);
            }
        }
    }

    impl Canvas {
        fn moment(&self, now: i64, moving: bool) -> i64 {
            self.clock.set(passed(self.clock.get(), now, moving));
            self.clock.get().1
        }

        /// Draw the view: its picture as a texture, its labels as a node,
        /// and where a click lands.
        fn paint(
            &self,
            painter: &Rc<dyn Painter>,
            app: &Rc<App>,
            key: (i32, i32, f64, u32),
        ) -> Option<Kept> {
            let obj = self.obj();
            let (w, h, scale) = (key.0 as f64, key.1 as f64, key.2);
            let mut out = Out {
                pc: obj.pango_context(),
                hits: Vec::new(),
                texts: Vec::new(),
                bare: false,
                plates: Vec::new(),
                links: Vec::new(),
                body: None,
                captions: Vec::new(),
            };
            let (pw, ph) = ((w * scale).ceil() as i32, (h * scale).ceil() as i32);
            let mut img = cairo::ImageSurface::create(cairo::Format::ARgb32, pw, ph).ok()?;
            img.set_device_scale(scale, scale);
            {
                let cr = cairo::Context::new(&img).ok()?;
                painter.draw(app, &cr, w, h, &mut out);
            }
            let drawing = texture(&mut img)?;
            let snapshot = gtk::Snapshot::new();
            // Text stays inside the drawing's own box: a number beside a
            // point near the edge is moved in rather than painted over the
            // panel's header or the list above.
            snapshot.push_clip(&graphene::Rect::new(0.0, 0.0, w as f32, h as f32));
            let tones = app.tones.get();
            let bg = tones.bg;
            let halo = gtk::gdk::RGBA::new(bg.0 as f32, bg.1 as f32, bg.2 as f32, 0.85);
            // A label's plate: the window's colour, nearly solid, with a
            // hairline, a little wider than its words.
            let plate = gtk::gdk::RGBA::new(bg.0 as f32, bg.1 as f32, bg.2 as f32, 0.92);
            let line = gtk::gdk::RGBA::new(
                tones.fg.0 as f32,
                tones.fg.1 as f32,
                tones.fg.2 as f32,
                0.16,
            );
            for (x, y, pw, ph) in &out.plates {
                let x = x.min(w - pw).max(0.0);
                let r = graphene::Rect::new(
                    (x - PLATE.0).round() as f32,
                    (y - PLATE.1).round() as f32,
                    (pw + 2.0 * PLATE.0).round() as f32,
                    (ph + 2.0 * PLATE.1).round() as f32,
                );
                let rr = gtk::gsk::RoundedRect::from_rect(r, 3.0);
                snapshot.push_rounded_clip(&rr);
                snapshot.append_color(&plate, &r);
                snapshot.pop();
                snapshot.append_border(&rr, &[1.0; 4], &[line; 4]);
            }
            for (layout, x, y, c, a, haloed) in &out.texts {
                let (tw, th) = layout.pixel_size();
                let x = x.min(w - tw as f64).max(0.0);
                let y = y.min(h - th as f64).max(0.0);
                // A halo in the window's own colour under every word, as on a
                // printed map: a name over the dotted land, a thread or a
                // block stays readable, whatever is drawn beneath it.
                for (dx, dy) in HALO.iter().filter(|_| *haloed) {
                    snapshot.save();
                    snapshot.translate(&graphene::Point::new(
                        x.round() as f32 + dx,
                        y.round() as f32 + dy,
                    ));
                    snapshot.append_layout(layout, &halo);
                    snapshot.restore();
                }
                snapshot.save();
                snapshot.translate(&graphene::Point::new(x.round() as f32, y.round() as f32));
                let rgba = gtk::gdk::RGBA::new(c.0 as f32, c.1 as f32, c.2 as f32, *a as f32);
                snapshot.append_layout(layout, &rgba);
                snapshot.restore();
            }
            snapshot.pop();
            *self.plates.borrow_mut() = out.plates.clone();
            self.body.set(out.body);
            self.captions.replace(out.captions);
            *self.hits.borrow_mut() = out.hits;
            *self.links.borrow_mut() = out.links;
            if let Some(f) = self.drawn.borrow().clone() {
                glib::idle_add_local_once(move || f());
            }
            // Label sizes or counts changed what this view needs: measure again.
            if outgrown(painter.as_ref(), self.fit.get(), self.asked.get()) {
                obj.queue_resize();
            }
            Some(Kept {
                key,
                drawing,
                labels: snapshot.to_node(),
            })
        }
    }
}

/// Whether a view needs another height than it asked for, now that it is
/// drawn. `asked` is the width it was asked at, and the height it gave. The
/// first drawing is what tells how tall the letters are, so the height asked
/// before it can be wrong, also for a view that fills the window (`fit`).
fn outgrown(p: &dyn Painter, fit: bool, (width, height): (i32, i32)) -> bool {
    if fit {
        p.fit_height().is_some_and(|h| h != height)
    } else {
        width > 0 && p.height_for(width) != height
    }
}

/// How long one frame of what moves by itself stays: about 30 a second,
/// whatever the screen could do. The light along a thread covers three
/// pixels in that time.
const MOTION_FRAME: std::time::Duration = std::time::Duration::from_millis(33);
/// A longer time than this between two frames was a pause.
const LONGEST_FRAME_US: i64 = 100_000;

/// The clock what moves is drawn by, from (when it was last read, what it
/// said) to the same for `now`. It runs only while the picture moves, so
/// after a pause everything goes on from where it was.
fn passed((last, at): (i64, i64), now: i64, moving: bool) -> (i64, i64) {
    let gone = (now - last).clamp(0, LONGEST_FRAME_US);
    (now, if moving { at + gone } else { at })
}

/// The window this is in is the one the person works in.
fn in_front(c: &Canvas) -> bool {
    c.root()
        .and_downcast::<gtk::Window>()
        .is_some_and(|w| w.is_active())
}

/// So many frames of what moves are about a second.
const A_SECOND: u32 = 30;

/// Whether the processor draws the window, for want of a graphics card (as in
/// a virtual machine) or of a driver for it. What moves would then keep half
/// a core busy. Known only once something was drawn.
fn drawn_by_processor(c: &Canvas) -> bool {
    let cairo = c
        .native()
        .and_then(|n| n.renderer())
        .is_some_and(|r| r.type_().name() == "GskCairoRenderer");
    cairo || software_threads(std::path::Path::new("/proc/self/task"))
}

/// Mesa draws without a graphics card in threads of this name. They can be
/// there unused beside a card, so they must have done something.
fn software_threads(tasks: &std::path::Path) -> bool {
    let spent = |task: std::path::PathBuf| -> Option<u64> {
        let name = std::fs::read_to_string(task.join("comm")).ok()?;
        if !name.starts_with("llvmpipe") {
            return None;
        }
        let time = std::fs::read_to_string(task.join("schedstat")).ok()?;
        time.split(' ').next()?.parse().ok()
    };
    let all: u64 = std::fs::read_dir(tasks)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|t| spent(t.path()))
        .sum();
    all > SPENT_DRAWING_NS
}

const SPENT_DRAWING_NS: u64 = 50_000_000;

/// The computer is saving power: then nothing moves by itself.
fn saving_power() -> bool {
    use gtk::gio;
    use gtk::gio::prelude::*;
    thread_local! {
        static POWER: gio::PowerProfileMonitor = gio::PowerProfileMonitor::get_default();
    }
    POWER.with(|p| p.is_power_saver_enabled())
}

/// A cairo picture as a texture. Its context must be gone.
pub fn texture(img: &mut cairo::ImageSurface) -> Option<gtk::gdk::Texture> {
    let (w, h, stride) = (img.width(), img.height(), img.stride() as usize);
    img.flush();
    let bytes = glib::Bytes::from_owned(img.data().ok()?.to_vec());
    // cairo's own order: a native-endian word per pixel, alpha on top.
    let format = if cfg!(target_endian = "little") {
        gtk::gdk::MemoryFormat::B8g8r8a8Premultiplied
    } else {
        gtk::gdk::MemoryFormat::A8r8g8b8Premultiplied
    };
    Some(gtk::gdk::MemoryTexture::new(w, h, format, &bytes, stride).upcast())
}

/// How far a label's plate reaches past its words, across and down.
pub const PLATE: (f64, f64) = (5.0, 2.0);

/// Where the halo under a word is drawn: a ring two pixels out.
const HALO: [(f32, f32); 8] = [
    (-2.0, 0.0),
    (2.0, 0.0),
    (0.0, -2.0),
    (0.0, 2.0),
    (-1.5, -1.5),
    (1.5, -1.5),
    (-1.5, 1.5),
    (1.5, 1.5),
];

glib::wrapper! {
    pub struct Canvas(ObjectSubclass<imp::Canvas>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// The least a drawing that fills the window gets.
const FIT_MIN: i32 = 160;

impl Canvas {
    /// Draw the view again: what it shows has changed.
    pub fn redraw(&self) {
        self.imp().kept.replace(None);
        self.queue_draw();
    }

    /// Fill the window's room (side by side) or keep the content's height
    /// (stacked, in a scrolling area).
    pub fn set_fit(&self, fit: bool) {
        let fixed = self
            .imp()
            .painter
            .borrow()
            .as_ref()
            .and_then(|p| p.fit_height())
            .is_some();
        self.imp().fit.set(fit);
        self.set_vexpand(fit && !fixed);
        self.queue_resize();
    }

    pub fn new(app: &Rc<App>, painter: Rc<dyn Painter>, label: &str) -> Canvas {
        let c: Canvas = glib::Object::new();
        c.imp().painter.replace(Some(painter.clone()));
        c.imp().app.replace(Rc::downgrade(app));
        c.set_hexpand(true);
        c.set_has_tooltip(true);
        // Near by, what moves over a drawing can be past its edges.
        c.set_overflow(gtk::Overflow::Hidden);
        c.update_property(&[gtk::accessible::Property::Label(label)]);

        let motion = gtk::EventControllerMotion::new();
        let weak = c.downgrade();
        motion.connect_motion(move |_, x, y| {
            if let Some(c) = weak.upgrade() {
                c.imp().pointer.set(Some((x, y)));
                c.hover_at(Some((x, y)));
            }
        });
        let weak = c.downgrade();
        motion.connect_leave(move |_| {
            if let Some(c) = weak.upgrade() {
                c.imp().pointer.set(None);
                c.hover_at(None);
            }
        });
        c.add_controller(motion);

        // One drag gesture does both: a short press is a click, a longer
        // drag, wherever it starts, is handed to the painter.
        let drag = gtk::GestureDrag::new();
        let last = Rc::new(std::cell::Cell::new((0.0, 0.0, false)));
        let l = last.clone();
        drag.connect_drag_begin(move |_, _, _| l.set((0.0, 0.0, false)));
        let (weak, l, p) = (c.downgrade(), last.clone(), painter.clone());
        drag.connect_drag_update(move |_, dx, dy| {
            let (px, py, moving) = l.get();
            if !moving && dx.hypot(dy) < 4.0 {
                return;
            }
            if p.drag(dx - px, dy - py)
                && let Some(c) = weak.upgrade()
            {
                if !c.imp().turning.replace(true) {
                    c.hover_at(None);
                    c.set_cursor_from_name(Some("grabbing"));
                }
                c.redraw();
            }
            l.set((dx, dy, true));
        });
        let weak = c.downgrade();
        drag.connect_drag_end(move |g, dx, dy| {
            let Some(c) = weak.upgrade() else { return };
            if c.imp().turning.replace(false) {
                c.set_cursor_from_name(Some("default"));
            }
            if last.get().2 || dx.hypot(dy) >= 4.0 {
                return;
            }
            let (x, y) = g.start_point().unwrap_or((0.0, 0.0));
            if let (Some(t), Some(app)) = (c.target_at(x, y), c.imp().app.borrow().upgrade()) {
                app.pick(t);
            } else if let (Some(cmd), Some(app)) = (c.link_at(x, y), c.imp().app.borrow().upgrade())
            {
                app.run(cmd);
            } else if c
                .imp()
                .painter
                .borrow()
                .as_ref()
                .is_some_and(|p| p.press(x, y))
            {
                c.redraw();
            } else if let Some(app) = c.imp().app.borrow().upgrade() {
                // Bare ground: the card that stood over it goes away.
                app.click_away();
            }
        });
        c.add_controller(drag);

        let double = gtk::GestureClick::new();
        let weak = c.downgrade();
        double.connect_pressed(move |_, n, x, y| {
            let Some(c) = weak.upgrade() else { return };
            if n == 2
                && c.target_at(x, y).is_none()
                && let Some(p) = c.imp().painter.borrow().as_ref()
                && p.level()
            {
                c.redraw();
            }
        });
        c.add_controller(double);

        let scroll = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::VERTICAL);
        let weak = c.downgrade();
        scroll.connect_scroll(move |s, _, dy| {
            let Some(c) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            // Where the window itself scrolls, that is what a scroll does;
            // with Ctrl it is for the drawing there too.
            let ctrl = (s.current_event_state()).contains(gtk::gdk::ModifierType::CONTROL_MASK);
            if !c.imp().fit.get() && !ctrl {
                return glib::Propagation::Proceed;
            }
            // A wheel's notch, or a touchpad's pixels.
            let step = match s.unit() {
                gtk::gdk::ScrollUnit::Surface => 0.005,
                _ => 0.12,
            };
            if c.zoom_by((-dy * step).exp(), c.imp().pointer.get()) {
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        c.add_controller(scroll);

        // Two fingers on a touchpad: apart is nearer.
        let pinch = gtk::GestureZoom::new();
        let so_far = Rc::new(Cell::new(1.0));
        let s = so_far.clone();
        pinch.connect_begin(move |_, _| s.set(1.0));
        let weak = c.downgrade();
        pinch.connect_scale_changed(move |g, scale| {
            if let Some(c) = weak.upgrade()
                && scale > 0.0
            {
                c.zoom_by(scale / so_far.replace(scale), g.bounding_box_center());
            }
        });
        c.add_controller(pinch);

        // A secondary click on a thing: its menu (copy, block, stop…).
        let menu = gtk::GestureClick::new();
        menu.set_button(gtk::gdk::BUTTON_SECONDARY);
        let weak = c.downgrade();
        menu.connect_pressed(move |g, _, x, y| {
            let Some(c) = weak.upgrade() else { return };
            if let (Some(t), Some(app)) = (c.target_at(x, y), c.imp().app.borrow().upgrade()) {
                g.set_state(gtk::EventSequenceState::Claimed);
                app.menu_at(c.upcast_ref(), x, y, &t);
            }
        });
        c.add_controller(menu);

        c.connect_query_tooltip(|c, x, y, _, tip| {
            let app = (c.imp().app.borrow().upgrade()).filter(|_| !c.imp().turning.get());
            match (c.target_at(x as f64, y as f64), app) {
                (Some(t), Some(app)) => {
                    tip.set_text(Some(&app.describe(&t)));
                    true
                }
                _ => false,
            }
        });
        c
    }

    /// Turn the drawing as a drag of this many pixels does, if it turns.
    pub fn turn(&self, dx: f64, dy: f64) -> bool {
        self.tell(|p| p.drag(dx, dy))
    }

    /// Bring the drawing nearer or further away, if it does that.
    pub fn zoom_by(&self, by: f64, at: Option<(f64, f64)>) -> bool {
        self.tell(|p| p.zoom(by, at))
    }

    /// Turn the drawing back to how it stands by itself.
    pub fn level(&self) -> bool {
        self.tell(|p| p.level())
    }

    /// Ask the painter for something, and draw again when it did it.
    fn tell(&self, ask: impl Fn(&dyn Painter) -> bool) -> bool {
        let painter = self.imp().painter.borrow().clone();
        let did = painter.is_some_and(|p| ask(p.as_ref()));
        if did {
            self.redraw();
        }
        did
    }

    pub fn target_at(&self, x: f64, y: f64) -> Option<Target> {
        self.imp()
            .hits
            .borrow()
            .iter()
            .find(|(_, s)| s.contains(x, y))
            .map(|(t, _)| t.clone())
    }

    /// Call `f` after each drawing (not during it): the things are where
    /// they are now.
    pub fn on_drawn(&self, f: impl Fn() + 'static) {
        self.imp().drawn.replace(Some(Rc::new(f)));
    }

    /// The box the drawing stands in, when there is bare ground around it.
    pub fn body(&self) -> Option<(f64, f64, f64, f64)> {
        self.imp().body.get()
    }

    /// The words around the drawing, as last drawn (`Out::captions`).
    pub fn captions(&self) -> Vec<(f64, f64, f64, f64)> {
        self.imp().captions.borrow().clone()
    }

    /// The labels on the drawing, each with its plate, as last drawn.
    pub fn labels(&self) -> Vec<(f64, f64, f64, f64)> {
        (self.imp().plates.borrow().iter())
            .map(|b| {
                let (px, py) = PLATE;
                (b.0 - px, b.1 - py, b.2 + 2.0 * px, b.3 + 2.0 * py)
            })
            .collect()
    }

    /// The boxes of the labels and the things with words, as last drawn.
    pub fn boxes(&self) -> Vec<(f64, f64, f64, f64)> {
        let mut all = self.imp().plates.borrow().clone();
        all.extend(
            self.imp()
                .hits
                .borrow()
                .iter()
                .filter_map(|(_, s)| match *s {
                    Shape::Rect(x, y, w, h) => Some((x, y, w, h)),
                    _ => None,
                }),
        );
        all
    }

    /// What clickable words at (x, y) do.
    /// The middle of the first link drawn that `is` holds for.
    #[cfg(test)]
    pub fn link_spot(&self, is: impl Fn(&Cmd) -> bool) -> Option<(f64, f64)> {
        (self.imp().links.borrow().iter()).find_map(|(s, c)| match *s {
            Shape::Rect(x, y, w, h) if is(c) => Some((x + w / 2.0, y + h / 2.0)),
            _ => None,
        })
    }

    pub fn link_at(&self, x: f64, y: f64) -> Option<Cmd> {
        self.imp()
            .links
            .borrow()
            .iter()
            .find(|(s, _)| s.contains(x, y))
            .map(|(_, c)| c.clone())
    }

    /// Everything drawn that answers to a click, in the order it answers.
    pub fn things(&self) -> Vec<Target> {
        let mut all: Vec<Target> = Vec::new();
        for (t, _) in self.imp().hits.borrow().iter() {
            if !all.contains(t) {
                all.push(t.clone());
            }
        }
        all
    }

    /// The box a thing is drawn in: around its hit region, and for a large
    /// one (a folder's whole strip) around its middle.
    pub fn box_of(&self, t: &Target) -> Option<(f64, f64, f64, f64)> {
        let (cx, cy) = self.spot_of(t)?;
        let hits = self.imp().hits.borrow();
        let (_, s) = hits.iter().find(|(x, _)| x == t)?;
        let (x, y, w, h) = match *s {
            Shape::Rect(x, y, w, h) => (x, y, w, h),
            Shape::Circle(x, y, r) => (x - r, y - r, 2.0 * r, 2.0 * r),
            Shape::Sector(..) => (cx - 6.0, cy - 6.0, 12.0, 12.0),
            Shape::Quad(q) => {
                let (x0, x1) = q
                    .iter()
                    .fold((f64::MAX, f64::MIN), |a, p| (a.0.min(p.0), a.1.max(p.0)));
                let (y0, y1) = q
                    .iter()
                    .fold((f64::MAX, f64::MIN), |a, p| (a.0.min(p.1), a.1.max(p.1)));
                (x0, y0, x1 - x0, y1 - y0)
            }
        };
        // Near by, a thing can be out of view in part or whole.
        let b = head_box((x, y, w, h), (cx, cy), matches!(*s, Shape::Rect(..)));
        in_view(b, (f64::from(self.width()), f64::from(self.height())))
    }

    /// Where a thing is drawn: the middle of its hit region.
    pub fn spot_of(&self, t: &Target) -> Option<(f64, f64)> {
        self.imp()
            .hits
            .borrow()
            .iter()
            .find(|(x, _)| x == t)
            .map(|(_, s)| match *s {
                Shape::Rect(x, y, w, h) => (x + w / 2.0, y + h / 2.0),
                Shape::Circle(x, y, _) => (x, y),
                Shape::Sector(cx, cy, r0, r1, a0, a1) => {
                    let (r, a) = ((r0 + r1) / 2.0, (a0 + a1) / 2.0);
                    (cx + r * a.sin(), cy - r * a.cos())
                }
                Shape::Quad(q) => (
                    q.iter().map(|p| p.0).sum::<f64>() / 4.0,
                    q.iter().map(|p| p.1).sum::<f64>() / 4.0,
                ),
            })
    }

    fn hover_at(&self, at: Option<(f64, f64)>) {
        if self.imp().turning.get() && at.is_some() {
            return;
        }
        let t = at.and_then(|(x, y)| self.target_at(x, y));
        let own = at.is_some_and(|(x, y)| {
            self.link_at(x, y).is_some()
                || self
                    .imp()
                    .painter
                    .borrow()
                    .as_ref()
                    .is_some_and(|p| p.hot(x, y))
        });
        self.set_cursor_from_name(Some(if t.is_some() || own {
            "pointer"
        } else {
            "default"
        }));
        if let Some(app) = self.imp().app.borrow().upgrade()
            && *app.hover.borrow() != t
        {
            app.hover.replace(t);
            self.redraw();
        }
    }
}

/// Small drawing helpers shared by the painters.
/// `v` kept between `lo` and `hi`, and at `lo` when they cross. `f64::clamp`
/// panics when they cross, and two bounds worked out from the same box can
/// cross by a rounding hair: a panic while drawing closes the window.
pub fn within(v: f64, lo: f64, hi: f64) -> f64 {
    v.min(hi).max(lo)
}

/// The box a card hangs on, for a thing drawn in `b` (x, y, width, height)
/// with its middle at `mid`. A large flat box is known by its head, where
/// its name stands; a large sheet seen at an angle by its middle.
fn head_box(b: (f64, f64, f64, f64), mid: (f64, f64), flat: bool) -> (f64, f64, f64, f64) {
    let (x, y, w, h) = b;
    let (w2, h2) = (w.min(140.0), h.min(60.0));
    if flat {
        return (x, y, w2, h2);
    }
    (
        within(mid.0, x + w2 / 2.0, x + w - w2 / 2.0) - w2 / 2.0,
        within(mid.1, y + h2 / 2.0, y + h - h2 / 2.0) - h2 / 2.0,
        w2,
        h2,
    )
}

/// The part of `b` inside a drawing of this size, if any.
fn in_view(b: (f64, f64, f64, f64), (w, h): (f64, f64)) -> Option<(f64, f64, f64, f64)> {
    let (l, r) = (b.0.max(0.0), (b.0 + b.2).min(w));
    let (o, u) = (b.1.max(0.0), (b.1 + b.3).min(h));
    (l < r && o < u).then_some((l, o, r - l, u - o))
}

#[cfg(test)]
mod box_tests {
    use super::*;

    #[test]
    fn bounds_that_cross_by_a_hair_do_not_stop_the_window() {
        // A dot smaller than a card's head: both bounds are its middle,
        // worked out two ways, and they differ in the last digit for some
        // places on the map. This one closed the window.
        assert_eq!(
            within(5.0, 546.8788888854285, 546.8788888854284),
            546.8788888854285
        );
        assert_eq!(within(0.0, 1.0, 3.0), 1.0);
        assert_eq!(within(2.0, 1.0, 3.0), 2.0);
        assert_eq!(within(9.0, 1.0, 3.0), 3.0);
        for i in 0..20_000 {
            let (x, y) = (
                f64::from(i) * 0.137_913 + 0.31,
                f64::from(i) * 0.071_3 + 11.7,
            );
            let r = 3.0 + f64::from(i % 97) * 0.173;
            let b = head_box((x - r, y - r, 2.0 * r, 2.0 * r), (x, y), false);
            assert!(
                (b.0 - (x - r)).abs() < 1e-6 && (b.1 - (y - r)).abs() < 1e-6,
                "{i}: {b:?}"
            );
        }
        // A wide sheet seen at an angle: the head stays inside it.
        let b = head_box((100.0, 50.0, 900.0, 300.0), (120.0, 60.0), false);
        assert_eq!(b, (100.0, 50.0, 140.0, 60.0));
    }
}

pub mod pen {
    use crate::theme::Rgb;
    use gtk::{cairo, pango};

    pub fn set(cr: &cairo::Context, c: Rgb) {
        cr.set_source_rgb(c.0, c.1, c.2);
    }

    thread_local! {
        static AREA_ALPHA: std::cell::Cell<f64> = const { std::cell::Cell::new(1.0) };
    }

    /// How opaque the window's background is: filled areas of a drawing
    /// take the same, so a translucent window has no solid patches.
    pub fn set_area_alpha(a: f64) {
        AREA_ALPHA.with(|c| c.set(a.clamp(0.0, 1.0)));
    }

    /// How opaque the window's background is, 0 to 1.
    pub fn area_alpha() -> f64 {
        AREA_ALPHA.with(|a| a.get())
    }

    /// A filled area: as opaque as the window's background.
    pub fn area(cr: &cairo::Context, c: Rgb) {
        cr.set_source_rgba(c.0, c.1, c.2, AREA_ALPHA.with(|a| a.get()));
    }

    pub fn set_a(cr: &cairo::Context, c: Rgb, a: f64) {
        cr.set_source_rgba(c.0, c.1, c.2, a);
    }

    /// A text layout in the widget's font, `scale` times its size.
    pub fn text(pc: &pango::Context, s: &str, scale: f64, bold: bool) -> pango::Layout {
        let layout = pango::Layout::new(pc);
        let mut font = pc.font_description().unwrap_or_default();
        let size = if font.size() > 0 {
            font.size()
        } else {
            11 * pango::SCALE
        };
        font.set_size((size as f64 * scale) as i32);
        font.set_weight(if bold {
            pango::Weight::Bold
        } else {
            pango::Weight::Normal
        });
        layout.set_font_description(Some(&font));
        layout.set_text(s);
        layout
    }

    /// Logical size in pixels.
    pub fn size(l: &pango::Layout) -> (f64, f64) {
        let (w, h) = l.pixel_size();
        (w as f64, h as f64)
    }

    /// Cap a layout's width, ellipsizing in the middle (keeps "…, US").
    pub fn cap(l: &pango::Layout, max: f64) {
        if size(l).0 > max {
            l.set_width((max.max(8.0) * pango::SCALE as f64) as i32);
            l.set_ellipsize(pango::EllipsizeMode::End);
        }
    }

    /// Keep a layout within `max` by going on on the next line, for words
    /// that say what something is and cannot be cut short.
    pub fn wrap(l: &pango::Layout, max: f64) {
        if size(l).0 > max {
            l.set_width((max.max(8.0) * pango::SCALE as f64) as i32);
            l.set_wrap(pango::WrapMode::WordChar);
        }
    }

    /// A 1 px accent outline, for keyboard focus.
    pub fn focus_rect(cr: &cairo::Context, x: f64, y: f64, w: f64, h: f64, accent: Rgb) {
        set(cr, accent);
        cr.set_line_width(1.0);
        cr.rectangle(x.round() + 0.5, y.round() + 0.5, w.round(), h.round());
        let _ = cr.stroke();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A view that fills the window at a height of its own, which its first
    /// drawing can change.
    struct Growing(Cell<i32>);

    impl Painter for Growing {
        fn height_for(&self, _width: i32) -> i32 {
            self.0.get()
        }
        fn fit_height(&self) -> Option<i32> {
            Some(self.0.get())
        }
        fn draw(&self, _: &App, _: &cairo::Context, _: f64, _: f64, _: &mut Out) {}
    }

    /// A view that takes whatever room there is.
    struct Filling;

    impl Painter for Filling {
        fn height_for(&self, width: i32) -> i32 {
            width
        }
        fn draw(&self, _: &App, _: &cairo::Context, _: f64, _: f64, _: &mut Out) {}
    }

    #[test]
    fn what_moves_goes_on_from_where_it_was_after_a_pause() {
        let start = passed((0, 0), 50_000_000, true);
        let next = passed(start, 50_033_000, true);
        assert_eq!(next.1 - start.1, 33_000);
        // In another window for a minute, with a drawing now and then.
        let away = passed(next, 80_000_000, false);
        let away = passed(away, 110_000_000, false);
        assert_eq!(away.1, next.1);
        assert_eq!(passed(away, 110_033_000, true).1 - next.1, 33_000);
        // Hidden meanwhile, so it was not drawn at all: no leap either.
        let back = passed(next, 900_000_000, true);
        assert_eq!(back.1 - next.1, LONGEST_FRAME_US);
    }

    #[test]
    fn a_window_drawn_by_the_processor_is_known_by_its_threads() {
        let dir = tempfile::tempdir().unwrap();
        let thread = |id: &str, name: &str, ms: u64| {
            let t = dir.path().join(id);
            std::fs::create_dir_all(&t).unwrap();
            std::fs::write(t.join("comm"), format!("{name}\n")).unwrap();
            std::fs::write(t.join("schedstat"), format!("{} 12 3\n", ms * 1_000_000)).unwrap();
        };
        assert!(!software_threads(dir.path()));
        // Foil's own work, and a software renderer that is there unused.
        thread("1", "foil", 9000);
        thread("2", "llvmpipe-0", 0);
        thread("3", "llvmpipe-1", 2);
        assert!(!software_threads(dir.path()));
        thread("2", "llvmpipe-0", 40);
        thread("3", "llvmpipe-1", 40);
        assert!(software_threads(dir.path()));
        assert!(!software_threads(&dir.path().join("none")));
    }

    #[test]
    fn a_view_that_grew_is_measured_again() {
        let p = Growing(Cell::new(200));
        for fit in [true, false] {
            p.0.set(200);
            assert!(!outgrown(&p, fit, (900, 200)), "fit {fit}: nothing changed");
            p.0.set(212);
            assert!(outgrown(&p, fit, (900, 200)), "fit {fit}: it needs more");
            assert!(!outgrown(&p, fit, (900, 212)), "fit {fit}: asked again");
        }
        // Filling the window, a view can be asked without a width.
        assert!(outgrown(&p, true, (-1, 200)));
        assert!(!outgrown(&p, false, (0, 0)), "never asked");
        assert!(!outgrown(&Filling, true, (900, FIT_MIN)));
    }
}
