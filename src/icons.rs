//! Foil's app icon, drawn crisp at any size for the top bar.

use gtk::prelude::*;
use gtk::{gdk, gio, glib};

const SVG: &[u8] = include_bytes!("../data/com.cpointlabs.Foil.svg");

/// The icon the launcher shows: the installed one, which on Omarchy is drawn
/// in the theme's colors. `None` when Foil isn't installed.
fn installed_svg() -> Option<Vec<u8>> {
    let path = glib::user_data_dir().join("icons/hicolor/scalable/apps/com.cpointlabs.Foil.svg");
    std::fs::read(path).ok().filter(|b| !b.is_empty())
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
