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

thread_local! {
    /// The icon of each installed app, by the names its program may run
    /// under: read once, from the desktop entries on this computer.
    static APPS: RefCell<Option<std::collections::HashMap<String, gio::Icon>>> =
        const { RefCell::new(None) };
}

/// The names a desktop entry's program may show up under among the
/// running programs: its program file, its window class, its own name.
fn names_of(app: &gio::AppInfo) -> Vec<String> {
    let mut names = Vec::new();
    let mut add = |s: &str| {
        let s = s.rsplit('/').next().unwrap_or(s).trim().to_lowercase();
        if !s.is_empty() && !names.contains(&s) {
            names.push(s);
        }
    };
    // The first word of its command line that is not a setting (`env A=b`
    // before the program). Not `executable()`: an entry without one makes
    // that call fail.
    if let Some(line) = app.commandline() {
        let line = line.to_string_lossy().into_owned();
        if let Some(program) = line
            .split_whitespace()
            .find(|w| *w != "env" && !w.contains('=') && !w.starts_with('-'))
        {
            add(program);
        }
    }
    if let Some(d) = app.downcast_ref::<gio::DesktopAppInfo>() {
        if let Some(c) = d.startup_wm_class() {
            add(&c);
        }
        if let Some(id) = d.id() {
            let id = id.trim_end_matches(".desktop");
            add(id);
            add(id.rsplit('.').next().unwrap_or(id));
        }
    }
    names
}

/// The icon of the app a running program belongs to, when this computer
/// has one for it: by its program file's name, then by the name it runs
/// under. Nothing is fetched; the icons are the ones the launcher shows.
pub fn of_program(name: &str, exe: Option<&str>) -> Option<gio::Icon> {
    // Wrappers and interpreters are not the app: their icon would say
    // nothing about what runs in them.
    const NOT_APPS: [&str; 9] = [
        "sh", "bash", "zsh", "env", "python", "python3", "node", "electron", "java",
    ];
    let mut tries: Vec<String> = Vec::new();
    for s in [exe.and_then(|e| e.rsplit('/').next()), Some(name)]
        .into_iter()
        .flatten()
    {
        let s = s.trim_end_matches(" (deleted)").to_lowercase();
        for t in [
            s.clone(),
            s.trim_end_matches("-bin").to_string(),
            s.trim_end_matches("-stable").to_string(),
        ] {
            if !t.is_empty() && !tries.contains(&t) {
                tries.push(t);
            }
        }
    }
    tries.retain(|t| !NOT_APPS.contains(&t.as_str()));
    APPS.with_borrow_mut(|apps| {
        let apps = apps.get_or_insert_with(|| {
            let mut map = std::collections::HashMap::new();
            for app in gio::AppInfo::all() {
                let Some(icon) = app.icon() else { continue };
                for n in names_of(&app) {
                    map.entry(n).or_insert_with(|| icon.clone());
                }
            }
            map
        });
        tries.iter().find_map(|t| apps.get(t).cloned())
    })
}
