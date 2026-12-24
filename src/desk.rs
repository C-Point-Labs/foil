//! Foil towards the desktop when it has no window: the background watch,
//! the file manager's menu entry, the bar's mark.
//!
//! Notifications go to the desktop's notification service over the session
//! bus (`org.freedesktop.Notifications`). A click on one comes back as an
//! action: `default` for the notification itself, or one of its buttons.
//! The window sends its own through GTK (`ui::notify`); this is for the
//! processes that have none.
//!
//! `open_window` brings Foil's window up on a page: the one that is open
//! already, or a new one started as a program of the session.

use gtk::gio;
use gtk::glib;
use gtk::glib::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

const NAME: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const APP_ID: &str = "com.cpointlabs.Foil";
/// Where Foil's window answers on the session bus while it is open.
const APP_PATH: &str = "/com/cpointlabs/Foil";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    /// Good news nobody waits for: shown briefly.
    Low,
    Normal,
    /// Stays until the person has seen it.
    Critical,
}

/// One notification: what it says, and what a click on it or on one of
/// its buttons means (`A`, handed back by `Desk::connect`'s callback).
#[derive(Debug, Clone, PartialEq)]
pub struct Note<A> {
    pub title: String,
    pub body: String,
    pub urgency: Urgency,
    /// A click on the notification itself.
    pub open: A,
    /// Buttons: label and meaning. Most desktops show two or three.
    pub buttons: Vec<(String, A)>,
}

/// Text as the body of a notification on a service that reads markup:
/// the characters it would take for markup, spelled out.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// What goes to the service for `note`: the action list (`default` first,
/// then one id per button) and what each id means.
pub fn actions<A: Clone>(note: &Note<A>) -> (Vec<String>, Vec<(String, A)>) {
    let mut wire = vec!["default".to_string(), "Open Foil".to_string()];
    let mut meaning = vec![("default".to_string(), note.open.clone())];
    for (i, (label, a)) in note.buttons.iter().enumerate() {
        let id = format!("b{i}");
        wire.push(id.clone());
        wire.push(label.clone());
        meaning.push((id, a.clone()));
    }
    (wire, meaning)
}

type Pending<A> = Rc<RefCell<HashMap<u32, Vec<(String, A)>>>>;

/// The connection to the desktop's notification service.
pub struct Desk<A: 'static> {
    bus: gio::DBusConnection,
    /// Whether the service reads markup in a body, once it has said.
    markup: Cell<Option<bool>>,
    /// What the actions of each notification still shown mean.
    pending: Pending<A>,
    _signals: Vec<gio::SignalSubscription>,
}

impl<A: Clone + 'static> Desk<A> {
    /// `None` without a session bus (a console login). `acted` runs on the
    /// main loop when a notification or one of its buttons is clicked.
    pub fn connect(acted: impl Fn(A) + 'static) -> Option<Desk<A>> {
        let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok()?;
        let pending: Pending<A> = Rc::new(RefCell::new(HashMap::new()));
        let p = pending.clone();
        let invoked = bus.subscribe_to_signal(
            Some(NAME),
            Some(NAME),
            Some("ActionInvoked"),
            Some(PATH),
            None,
            gio::DBusSignalFlags::NONE,
            move |s| {
                let Some((id, key)) = s.parameters.get::<(u32, String)>() else {
                    return;
                };
                let meant = p
                    .borrow()
                    .get(&id)
                    .and_then(|m| m.iter().find(|(k, _)| *k == key).map(|(_, a)| a.clone()));
                if let Some(a) = meant {
                    acted(a);
                }
            },
        );
        let p = pending.clone();
        let closed = bus.subscribe_to_signal(
            Some(NAME),
            Some(NAME),
            Some("NotificationClosed"),
            Some(PATH),
            None,
            gio::DBusSignalFlags::NONE,
            move |s| {
                if let Some((id, _reason)) = s.parameters.get::<(u32, u32)>() {
                    p.borrow_mut().remove(&id);
                }
            },
        );
        Some(Desk {
            bus,
            markup: Cell::new(None),
            pending,
            _signals: vec![invoked, closed],
        })
    }

    /// Whether a body is read as markup. Asked until the service answers:
    /// the watch may start before the desktop's notification service does.
    fn markup(&self) -> bool {
        if let Some(known) = self.markup.get() {
            return known;
        }
        let said = reads_markup(&self.bus);
        self.markup.set(said);
        // Not known yet: spelled out is right for a service that reads
        // markup and still readable for one that does not.
        said.unwrap_or(true)
    }

    /// Show `note`. Without a notification service nothing happens: the
    /// window and the bar still say it.
    pub fn send(&self, note: &Note<A>) {
        let (wire, meaning) = actions(note);
        let sent = notify(
            &self.bus,
            0,
            &note.title,
            &note.body,
            note.urgency,
            wire,
            self.markup(),
        );
        if let Some(id) = sent {
            let mut p = self.pending.borrow_mut();
            // Notifications nobody closed for a long time: forget the oldest.
            if p.len() > 200 {
                let oldest = p.keys().copied().min();
                if let Some(k) = oldest {
                    p.remove(&k);
                }
            }
            p.insert(id, meaning);
        }
    }
}

/// Whether the service reads a body as markup; `None` when it did not say.
fn reads_markup(bus: &gio::DBusConnection) -> Option<bool> {
    bus.call_sync(
        Some(NAME),
        PATH,
        NAME,
        "GetCapabilities",
        None,
        Some(glib::VariantTy::new("(as)").expect("a type")),
        gio::DBusCallFlags::NONE,
        2000,
        gio::Cancellable::NONE,
    )
    .ok()
    .and_then(|v| v.get::<(Vec<String>,)>())
    .map(|(caps,)| caps.iter().any(|c| c == "body-markup"))
}

/// One notification to the service; its id when the service took it.
/// `replaces` is the id of an earlier one to put this in the place of (0:
/// none). `wire` is the action list, empty for one that only tells.
fn notify(
    bus: &gio::DBusConnection,
    replaces: u32,
    title: &str,
    body: &str,
    urgency: Urgency,
    wire: Vec<String>,
    markup: bool,
) -> Option<u32> {
    let mut hints: HashMap<&str, glib::Variant> = HashMap::new();
    let level: u8 = match urgency {
        Urgency::Low => 0,
        Urgency::Normal => 1,
        Urgency::Critical => 2,
    };
    hints.insert("urgency", level.to_variant());
    hints.insert("desktop-entry", APP_ID.to_variant());
    let body = if markup {
        escape(body)
    } else {
        body.to_string()
    };
    let params = (
        "Foil",
        replaces,
        APP_ID,
        title,
        body.as_str(),
        wire,
        hints,
        -1i32,
    )
        .to_variant();
    bus.call_sync(
        Some(NAME),
        PATH,
        NAME,
        "Notify",
        Some(&params),
        Some(glib::VariantTy::new("(u)").expect("a type")),
        gio::DBusCallFlags::NONE,
        3000,
        gio::Cancellable::NONE,
    )
    .ok()
    .and_then(|v| v.get::<(u32,)>())
    .map(|(id,)| id)
}

/// A notification that only tells, from a Foil that ends right after (a
/// scan asked for in the file manager): nothing to click, since nobody
/// would be there to hear the click. `replaces` puts it in the place of an
/// earlier one. `None` without a session bus or a notification service.
pub fn tell(replaces: Option<u32>, title: &str, body: &str, urgency: Urgency) -> Option<u32> {
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok()?;
    // Not known: spelled out is right for a service that reads markup and
    // still readable for one that does not.
    let markup = reads_markup(&bus).unwrap_or(true);
    notify(
        &bus,
        replaces.unwrap_or(0),
        title,
        body,
        urgency,
        Vec::new(),
        markup,
    )
}

// ----------------------------------------------------------------- window

/// What starts Foil's window on `page` in this process: `foil --show PAGE
/// --here`. Without `--here`, `--show` hands the page to `open_window`.
pub fn show_args(page: &str) -> Vec<String> {
    let mut args = vec!["--show".to_string()];
    if !page.is_empty() {
        args.push(page.to_string());
    }
    args.push("--here".to_string());
    args
}

/// Hand `page` to a Foil window that is open already: it comes forward
/// and shows the page. False when no window is open.
fn show_in_open_window(page: &str) -> bool {
    let Ok(bus) = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) else {
        return false;
    };
    let open = bus
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameHasOwner",
            Some(&(APP_ID,).to_variant()),
            Some(glib::VariantTy::new("(b)").expect("a type")),
            gio::DBusCallFlags::NONE,
            2000,
            gio::Cancellable::NONE,
        )
        .ok()
        .and_then(|v| v.get::<(bool,)>())
        .is_some_and(|(owned,)| owned);
    if !open {
        return false;
    }
    // The window's own "show" action, as a click on one of its
    // notifications activates it.
    let params = (
        "show",
        vec![page.to_variant()],
        HashMap::<String, glib::Variant>::new(),
    )
        .to_variant();
    bus.call_sync(
        Some(APP_ID),
        APP_PATH,
        "org.freedesktop.Application",
        "ActivateAction",
        Some(&params),
        None,
        gio::DBusCallFlags::NONE,
        5000,
        gio::Cancellable::NONE,
    )
    .is_ok()
}

/// Open Foil's window on `page` (empty: as it is). A window that is open
/// already comes forward and shows the page. Otherwise Foil is started as
/// a program of the session: with the session's display, and not as a
/// child of whoever asked (the background watch, the file manager, the
/// bar), which may end, or be ended, long before the window is closed.
pub fn open_window(page: &str) -> bool {
    if show_in_open_window(page) {
        return true;
    }
    start_apart(&show_args(page))
}

/// Foil's own program file. An install or an update puts a new file in its
/// place while this Foil runs, and the system then names the running one
/// "…/foil (deleted)": the new file at that path is the Foil to start, to
/// update and to point the desktop at.
pub fn own_program() -> Option<std::path::PathBuf> {
    program_at(std::env::current_exe().ok()?)
}

fn program_at(exe: std::path::PathBuf) -> Option<std::path::PathBuf> {
    if exe.is_file() {
        return Some(exe);
    }
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let name = exe.as_os_str().as_bytes().strip_suffix(b" (deleted)")?;
    let now = std::path::PathBuf::from(std::ffi::OsString::from_vec(name.to_vec()));
    now.is_file().then_some(now)
}

/// Start this Foil with `args` as a program of the session of its own, and
/// return at once.
pub fn start_apart(args: &[String]) -> bool {
    use std::process::{Command, Stdio};
    let Some(exe) = own_program() else {
        return false;
    };
    let quiet = |c: &mut Command| {
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    };
    let mut by_session = Command::new("systemd-run");
    by_session
        .args(["--user", "--quiet", "--collect", "--no-block", "--"])
        .arg(&exe)
        .args(args);
    quiet(&mut by_session);
    if by_session.status().is_ok_and(|s| s.success()) {
        return true;
    }
    // No systemd to ask: start it here, in a process group of its own so
    // that ending the caller's group leaves the window alone.
    use std::os::unix::process::CommandExt;
    let mut direct = Command::new(&exe);
    direct.args(args).process_group(0);
    quiet(&mut direct);
    direct.spawn().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_is_spelled_out_for_a_service_that_reads_markup() {
        assert_eq!(
            escape("<img src=x> a&b.exe in ~/Downloads"),
            "&lt;img src=x&gt; a&amp;b.exe in ~/Downloads"
        );
    }

    #[test]
    fn a_click_opens_foil_and_each_button_keeps_its_own_meaning() {
        let note = Note {
            title: "Threat found".into(),
            body: "eicar.com".into(),
            urgency: Urgency::Critical,
            open: 1,
            buttons: vec![("Move to quarantine".into(), 2)],
        };
        let (wire, meaning) = actions(&note);
        assert_eq!(
            wire,
            ["default", "Open Foil", "b0", "Move to quarantine"].map(String::from)
        );
        assert_eq!(meaning, vec![("default".into(), 1), ("b0".into(), 2)]);
    }

    #[test]
    fn the_window_is_started_on_the_page_that_was_asked_for() {
        assert_eq!(show_args(""), ["--show", "--here"]);
        assert_eq!(show_args("activity"), ["--show", "activity", "--here"]);
        assert_eq!(
            show_args("folder:/home/u/My Games"),
            ["--show", "folder:/home/u/My Games", "--here"]
        );
    }

    #[test]
    fn the_program_is_found_again_after_a_new_one_took_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let foil = dir.path().join("foil");
        std::fs::write(&foil, "new").unwrap();
        // Running from the file itself.
        assert_eq!(program_at(foil.clone()), Some(foil.clone()));
        // Replaced while running: the system adds " (deleted)" to the name.
        let gone = dir.path().join("foil (deleted)");
        assert_eq!(program_at(gone), Some(foil.clone()));
        // Really gone: nothing to start.
        std::fs::remove_file(&foil).unwrap();
        assert_eq!(program_at(dir.path().join("foil (deleted)")), None);
        assert_eq!(program_at(foil), None);
    }
}
