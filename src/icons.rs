//! Foil's app icon, drawn crisp at any size for the top bar. It follows
//! the installed icon: Omarchy draws that one again in each theme's colors,
//! and an update of Foil may bring a new one, so the icon in an open window
//! changes with it.

use gtk::prelude::*;
use gtk::{gdk, gio, glib};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::time::Duration;

const SVG: &[u8] = include_bytes!("../data/com.cpointlabs.Foil.svg");

/// The icon the launcher shows: the installed one, which on Omarchy is drawn
/// in the theme's colors. `None` when Foil isn't installed.
fn installed_svg() -> Option<Vec<u8>> {
    std::fs::read(installed_path())
        .ok()
        .filter(|b| !b.is_empty())
}

fn installed_path() -> PathBuf {
    glib::user_data_dir().join("icons/hicolor/scalable/apps/com.cpointlabs.Foil.svg")
}

thread_local! {
    /// The icons on screen, each with its size.
    static SHOWN: RefCell<Vec<(glib::WeakRef<gtk::Image>, i32)>> = const { RefCell::new(Vec::new()) };
    /// What tells that the installed icon changed.
    static MONITORS: RefCell<Vec<gio::FileMonitor>> = const { RefCell::new(Vec::new()) };
    static PENDING: Cell<bool> = const { Cell::new(false) };
}

/// Draw every icon on screen again from the installed one, and follow the
/// place it is in now. Also called when the theme changes.
pub fn refresh() {
    let shown: Vec<(gtk::Image, i32)> = SHOWN.with(|s| {
        let mut s = s.borrow_mut();
        s.retain(|(w, _)| w.upgrade().is_some());
        s.iter()
            .filter_map(|(w, px)| Some((w.upgrade()?, *px)))
            .collect()
    });
    for (image, px) in shown {
        if let Some(t) = app_texture(px * 4) {
            image.set_paintable(Some(&t));
        }
    }
    follow();
}

/// Watch the folder the installed icon is in, and the one it points into
/// (on Omarchy it is a link to the icon drawn for the current theme).
fn follow() {
    let path = installed_path();
    let mut dirs: Vec<PathBuf> = path.parent().map(PathBuf::from).into_iter().collect();
    if let Some(dir) = std::fs::canonicalize(&path)
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        && !dirs.contains(&dir)
    {
        dirs.push(dir);
    }
    let monitors = dirs
        .iter()
        .filter_map(|dir| {
            let m = gio::File::for_path(dir)
                .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
                .ok()?;
            m.connect_changed(|_, _, _, _| {
                if PENDING.replace(true) {
                    return;
                }
                // A theme draws every icon again; wait for it to settle.
                glib::timeout_add_local_once(Duration::from_millis(500), || {
                    PENDING.set(false);
                    refresh();
                });
            });
            Some(m)
        })
        .collect();
    MONITORS.with(|m| m.replace(monitors));
}

/// The launcher icon as a texture, rendered at `px` device pixels.
pub fn app_texture(px: i32) -> Option<gdk::Texture> {
    let bytes = match installed_svg() {
        Some(b) => glib::Bytes::from_owned(b),
        None => glib::Bytes::from_static(SVG),
    };
    let stream = gio::MemoryInputStream::from_bytes(&bytes);
    let pixbuf = gtk::gdk_pixbuf::Pixbuf::from_stream_at_scale(
        &stream,
        px,
        px,
        true,
        gio::Cancellable::NONE,
    )
    .ok()?;
    #[allow(deprecated)]
    Some(gdk::Texture::for_pixbuf(&pixbuf))
}

/// The app icon as a widget `px` logical pixels square.
pub fn app_icon(px: i32) -> gtk::Image {
    // Rendered at 4x so it stays sharp on scaled displays.
    let image = match app_texture(px * 4) {
        Some(t) => gtk::Image::from_paintable(Some(&t)),
        None => gtk::Image::from_icon_name("com.cpointlabs.Foil"),
    };
    image.set_pixel_size(px);
    image.set_valign(gtk::Align::Center);
    SHOWN.with(|s| s.borrow_mut().push((image.downgrade(), px)));
    follow();
    image
}

#[cfg(test)]
mod tests {
    #[test]
    fn icon_svg_is_present() {
        let text = std::str::from_utf8(super::SVG).unwrap();
        assert!(text.contains("<svg"));
    }
}
