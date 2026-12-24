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
use std::cell::RefCell;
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
    pub texts: Vec<(pango::Layout, f64, f64, crate::theme::Rgb, f64)>,
    /// Plates under labels (x, y, width, height of the words): drawn over
    /// the drawing and under the text, so a label reads whatever it is on.
    pub plates: Vec<(f64, f64, f64, f64)>,
    /// Clickable words that are not things ("+3 more"), and what they do.
    pub links: Vec<(Shape, Cmd)>,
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
        self.texts.push((l.clone(), x, y, c, 1.0));
    }
    pub fn text_a(&mut self, l: &pango::Layout, x: f64, y: f64, c: crate::theme::Rgb, a: f64) {
        self.texts.push((l.clone(), x, y, c, a));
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
    /// Drag on empty space, for a drawing that can be turned or moved.
    /// Returns true when handled.
    fn drag(&self, _dx: f64, _dy: f64) -> bool {
        false
    }
    fn scroll(&self, _dy: f64) -> bool {
        false
    }
    /// A click on empty space at (x, y) the painter handles itself.
    fn press(&self, _x: f64, _y: f64) -> bool {
        false
    }
    /// A double click on empty space.
    fn double_click(&self) -> bool {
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
        /// The height last asked for, to notice when the content needs another.
        pub asked: std::cell::Cell<(i32, i32)>,
        /// Fill the room the window gives, instead of asking for a height
        /// from the content (so content never moves the layout).
        pub fit: std::cell::Cell<bool>,
        /// The view as last drawn; none when it has to be drawn again.
        pub kept: RefCell<Option<Kept>>,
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
            if super::super::animations()
                && !saving_power()
                && painter.motion(snapshot, super::super::now_us())
                && !self.next.replace(true)
            {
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
                plates: Vec::new(),
                links: Vec::new(),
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
            for (layout, x, y, c, a) in &out.texts {
                let (tw, th) = layout.pixel_size();
                let x = x.min(w - tw as f64).max(0.0);
                let y = y.min(h - th as f64).max(0.0);
                // A halo in the window's own colour under every word, as on a
                // printed map: a name over the dotted land, a thread or a
                // block stays readable, whatever is drawn beneath it.
                for (dx, dy) in HALO {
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
            *self.hits.borrow_mut() = out.hits;
            *self.links.borrow_mut() = out.links;
            // Label sizes or counts changed what this view needs: measure again.
            let (fw, fh) = self.asked.get();
            if !self.fit.get() && fw > 0 && painter.height_for(fw) != fh {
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

/// How long one frame of what moves by itself stays: about 30 a second,
/// whatever the screen could do. The light along a thread covers three
/// pixels in that time.
const MOTION_FRAME: std::time::Duration = std::time::Duration::from_millis(33);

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
        c.update_property(&[gtk::accessible::Property::Label(label)]);

        let motion = gtk::EventControllerMotion::new();
        let weak = c.downgrade();
        motion.connect_motion(move |_, x, y| {
            if let Some(c) = weak.upgrade() {
                c.hover_at(Some((x, y)));
            }
        });
        let weak = c.downgrade();
        motion.connect_leave(move |_| {
            if let Some(c) = weak.upgrade() {
                c.hover_at(None);
            }
        });
        c.add_controller(motion);

        // One drag gesture does both: a short press is a click, a longer
        // drag on empty space is handed to the painter.
        let drag = gtk::GestureDrag::new();
        let last = Rc::new(std::cell::Cell::new((0.0, 0.0, false)));
        let l = last.clone();
        drag.connect_drag_begin(move |_, _, _| l.set((0.0, 0.0, false)));
        let (weak, l, p) = (c.downgrade(), last.clone(), painter.clone());
        drag.connect_drag_update(move |g, dx, dy| {
            let (px, py, moving) = l.get();
            if !moving && dx.hypot(dy) < 4.0 {
                return;
            }
            let start = g.start_point().unwrap_or((0.0, 0.0));
            if !moving
                && weak
                    .upgrade()
                    .is_some_and(|c| c.target_at(start.0, start.1).is_some())
            {
                return; // A drag that starts on a thing does not rotate.
            }
            if p.drag(dx - px, dy - py)
                && let Some(c) = weak.upgrade()
            {
                c.redraw();
            }
            l.set((dx, dy, true));
        });
        let weak = c.downgrade();
        drag.connect_drag_end(move |g, dx, dy| {
            let Some(c) = weak.upgrade() else { return };
            if last.get().2 || dx.hypot(dy) >= 4.0 {
                return;
            }
            let (x, y) = g.start_point().unwrap_or((0.0, 0.0));
            if let (Some(t), Some(app)) = (c.target_at(x, y), c.imp().app.borrow().upgrade()) {
                app.pick(t);
            } else if let (Some(cmd), Some(app)) = (c.link_at(x, y), c.imp().app.borrow().upgrade())
            {
                app.run(cmd);
            } else if let Some(p) = c.imp().painter.borrow().as_ref()
                && p.press(x, y)
            {
                c.redraw();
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
                && p.double_click()
            {
                c.redraw();
            }
        });
        c.add_controller(double);

        let scroll = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::VERTICAL);
        let weak = c.downgrade();
        scroll.connect_scroll(move |_, _, dy| {
            let Some(c) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            if painter.scroll(dy) {
                c.redraw();
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        c.add_controller(scroll);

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
            let app = c.imp().app.borrow().upgrade();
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

    pub fn target_at(&self, x: f64, y: f64) -> Option<Target> {
        self.imp()
            .hits
            .borrow()
            .iter()
            .find(|(_, s)| s.contains(x, y))
            .map(|(t, _)| t.clone())
    }

    /// What clickable words at (x, y) do.
    pub fn link_at(&self, x: f64, y: f64) -> Option<Cmd> {
        self.imp()
            .links
            .borrow()
            .iter()
            .find(|(s, _)| s.contains(x, y))
            .map(|(_, c)| c.clone())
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

    /// A 1 px accent outline, for keyboard focus.
    pub fn focus_rect(cr: &cairo::Context, x: f64, y: f64, w: f64, h: f64, accent: Rgb) {
        set(cr, accent);
        cr.set_line_width(1.0);
        cr.rectangle(x.round() + 0.5, y.round() + 0.5, w.round(), h.round());
        let _ = cr.stroke();
    }
}
