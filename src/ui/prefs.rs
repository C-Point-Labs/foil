//! Settings: a panel in the place of the side panel, in Foil's own hairline
//! style, with the stage in view beside it. Every change is in force at
//! once; there is no Save button.

use super::{App, Tone, inspector};
use crate::model::{Action, AgentChoice, AgentInfo, Language, Model, Motion, Setting, Settings};
use crate::settings::{OPACITY_MAX, OPACITY_MIN, REFRESH_CHOICES};
use gtk::glib;
use gtk::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::time::Duration;

/// A row of choices, one of them on. Left and Right move the choice.
#[derive(Clone)]
struct Seg {
    root: gtk::Box,
    buttons: Vec<gtk::ToggleButton>,
}

impl Seg {
    fn new(name: &str, choices: &[&str], on_pick: impl Fn(usize) + 'static) -> Seg {
        Seg::rows(name, choices, choices.len(), on_pick)
    }

    /// The same, at most `per_row` choices to a line: for more choices than
    /// the panel is wide.
    fn rows(
        name: &str,
        choices: &[&str],
        per_row: usize,
        on_pick: impl Fn(usize) + 'static,
    ) -> Seg {
        let one = per_row >= choices.len();
        let root = gtk::Box::new(
            if one {
                gtk::Orientation::Horizontal
            } else {
                gtk::Orientation::Vertical
            },
            if one { 0 } else { 4 },
        );
        if one {
            root.add_css_class("foil-seg");
        }
        root.set_halign(gtk::Align::Start);
        let mut line = root.clone();
        root.update_property(&[gtk::accessible::Property::Label(name)]);
        let on_pick = Rc::new(on_pick);
        let mut buttons: Vec<gtk::ToggleButton> = Vec::new();
        for (i, c) in choices.iter().enumerate() {
            let b = gtk::ToggleButton::with_label(c);
            b.set_focus_on_click(false);
            b.set_cursor_from_name(Some("pointer"));
            if let Some(first) = buttons.first() {
                b.set_group(Some(first));
            }
            let pick = on_pick.clone();
            // One Tab stop per row: only the choice that is on takes focus;
            // the arrows move between choices.
            b.set_focusable(false);
            b.connect_toggled(move |b| {
                b.set_focusable(b.is_active());
                if b.is_active() {
                    pick(i);
                }
            });
            if !one && i % per_row == 0 {
                line = gtk::Box::new(gtk::Orientation::Horizontal, 0);
                line.add_css_class("foil-seg");
                root.append(&line);
            }
            line.append(&b);
            buttons.push(b);
        }
        let seg = Seg { root, buttons };
        let keys = gtk::EventControllerKey::new();
        let s = seg.clone();
        keys.connect_key_pressed(move |_, key, _, _| {
            use gtk::gdk::Key;
            let step: i32 = match key {
                Key::Left | Key::KP_Left | Key::Up | Key::KP_Up => -1,
                Key::Right | Key::KP_Right | Key::Down | Key::KP_Down => 1,
                _ => return glib::Propagation::Proceed,
            };
            let now = s.buttons.iter().position(|b| b.is_active()).unwrap_or(0) as i32;
            let next = (now + step).clamp(0, s.buttons.len() as i32 - 1) as usize;
            s.buttons[next].set_active(true);
            s.buttons[next].grab_focus();
            glib::Propagation::Stop
        });
        seg.root.add_controller(keys);
        seg
    }

    fn show(&self, i: usize) {
        if let Some(b) = self.buttons.get(i)
            && !b.is_active()
        {
            b.set_active(true);
        }
    }
}

/// Whose settings: each sheet of the stage has its own, the timeline has
/// its own, and Foil itself has the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Network,
    Files,
    History,
    Foil,
}

impl Part {
    fn title(self) -> &'static str {
        match self {
            Part::Network => "Network",
            Part::Files => "Files",
            Part::History => "Last 24 hours",
            Part::Foil => "Foil",
        }
    }
}

pub struct Prefs {
    /// What the card of settings holds: it hangs on what it is about.
    pub root: gtk::ScrolledWindow,
    /// This Foil and what to do about it (update, About, Remove): under
    /// Foil's own settings.
    pub foot: gtk::Box,
    title: gtk::Label,
    /// The way to the other parts' settings, under the title.
    tabs: Vec<(gtk::ToggleButton, Part)>,
    /// Each group of settings, and whose it is.
    sections: Vec<(gtk::Box, Part)>,
    /// Why a change was refused, under the sheet's title.
    said: gtk::Label,
    scroll: gtk::ScrolledWindow,
    /// The update button, its line, and where the update stands.
    update: gtk::Button,
    update_status: gtk::Label,
    update_bar: gtk::ProgressBar,
    update_state: Rc<RefCell<Stage>>,
    opacity: gtk::Scale,
    opacity_value: gtk::Label,
    motion: Seg,
    colours: Seg,
    refresh: Seg,
    show_local: gtk::Switch,
    keep_history: gtk::Switch,
    notifications: gtk::Switch,
    watch: gtk::Switch,
    quarantine_new: gtk::Switch,
    first_connections: gtk::Switch,
    agents: gtk::ListBox,
    /// The one row that names the agent in force and opens the list.
    agent_now: gtk::Label,
    agent_fold: gtk::Button,
    /// The choice each row of `agents` stands for, in order.
    agent_rows: RefCell<Vec<AgentChoice>>,
    /// What the list was last built from, to rebuild only on change.
    agents_shown: RefCell<Vec<AgentInfo>>,
    endpoint_url: gtk::Entry,
    endpoint_model: gtk::Entry,
    language: Seg,
    /// The virus scanner: the value beside each of its four lines, the
    /// lines themselves (for their tooltips), and the button under them.
    clam_values: [gtk::Label; 4],
    clam_rows: [gtk::Box; 4],
    clam_offer: gtk::Button,
    /// What the button does when pressed.
    clam_job: Rc<Cell<crate::clam::Offer>>,
    demo: bool,
    /// Set while the widgets are being brought in line with the model, so
    /// that does not send the same values back.
    syncing: Rc<Cell<bool>>,
}

const MOTIONS: [Motion; 3] = [Motion::System, Motion::On, Motion::Off];

/// Where the endpoint's key is read from, said once; the key itself is never
/// shown or typed here.
const KEY_LINE: &str = "Its key, if it needs one, is read from ~/.config/foil/endpoint-key (readable only by you) or FOIL_ENDPOINT_KEY. Foil never shows it.";

/// What the update button says before anything is known.
const CHECK: &str = "Check for updates";

/// Where the update stands.
#[derive(Debug, Clone, PartialEq)]
enum Stage {
    /// Nobody asked yet whether there is a newer Foil.
    Unknown,
    /// Asking, or building: the button waits.
    Busy,
    /// This Foil is the newest: there is nothing to do.
    Newest,
    /// A newer Foil is out.
    Available,
    /// It is in place, at this path: only the restart is left.
    Ready(std::path::PathBuf),
}

/// A text field that applies on Enter and when focus leaves it, so a
/// half-typed address is never sent.
fn field(placeholder: &str, send: impl Fn(String) + 'static) -> gtk::Entry {
    let e = gtk::Entry::new();
    e.set_placeholder_text(Some(placeholder));
    e.add_css_class("foil-field");
    e.set_hexpand(true);
    let send = Rc::new(send);
    let last = Rc::new(RefCell::new(None::<String>));
    let apply = {
        let send = send.clone();
        let last = last.clone();
        move |e: &gtk::Entry| {
            let t = e.text().trim().to_string();
            if last.borrow().as_deref() != Some(&t) {
                last.replace(Some(t.clone()));
                send(t);
            }
        }
    };
    {
        let apply = apply.clone();
        e.connect_activate(move |e| apply(e));
    }
    let focus = gtk::EventControllerFocus::new();
    {
        let e = e.clone();
        focus.connect_leave(move |_| apply(&e));
    }
    e.add_controller(focus);
    e
}

/// One row of the agent list: the name, how it answers, and why it cannot
/// when it cannot.
fn agent_row(name: &str, line: &str, in_use: bool, available: bool) -> gtk::ListBoxRow {
    let row = gtk::ListBoxRow::new();
    row.add_css_class("foil-agent");
    let b = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let mark = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    mark.add_css_class("foil-radio");
    mark.set_valign(gtk::Align::Center);
    b.append(&mark);
    let t = gtk::Box::new(gtk::Orientation::Vertical, 2);
    t.set_hexpand(true);
    let head = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let n = text(name, &[]);
    head.append(&n);
    if in_use {
        head.append(&text("in use", &["foil-tag"]));
    }
    t.append(&head);
    b.append(&t);
    row.set_child(Some(&b));
    if !available {
        row.add_css_class("unavailable");
    }
    // How it answers, or why it cannot, is a hover away.
    row.set_tooltip_text(Some(line));
    row.update_property(&[gtk::accessible::Property::Description(line)]);
    row
}

fn text(s: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::new(Some(s));
    l.set_xalign(0.0);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    for c in classes {
        l.add_css_class(c);
    }
    l
}

/// One setting: its name with the control beside it (or under it, for a
/// wide control). What it does in a sentence is its tooltip, so the panel
/// reads as a list of names and switches.
fn setting(title: &str, line: &str, control: &impl IsA<gtk::Widget>, beside: bool) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
    b.add_css_class("foil-set");
    let head = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let name = text(title, &[]);
    name.set_hexpand(true);
    head.append(&name);
    if beside {
        control.set_valign(gtk::Align::Center);
        head.append(control);
    }
    b.append(&head);
    if !beside {
        b.append(control);
    }
    if !line.is_empty() {
        b.set_tooltip_text(Some(line));
        b.update_property(&[gtk::accessible::Property::Description(line)]);
    }
    b
}

fn section(title: &str) -> gtk::Label {
    // A quiet caption, so the settings under it are what stands out.
    let l = text(title, &["foil-sec-cap"]);
    l.set_accessible_role(gtk::AccessibleRole::Heading);
    l
}

/// What a confirmed action did, and how to take it back, if it can be.
type Undo = Option<Box<dyn Fn(&App)>>;

/// An action row that asks once, inline, before it acts, then says how it
/// went: "Done." only once the data layer said so, else what went wrong.
/// `act` says what to do, and how to take it back.
fn action_row(
    app: Weak<App>,
    title: &str,
    line: &str,
    ask: &str,
    yes: &str,
    act: impl Fn(&App) -> (Action, Undo) + 'static,
) -> gtk::Stack {
    let stack = gtk::Stack::new();
    stack.set_vhomogeneous(false);
    stack.set_hhomogeneous(true);
    stack.set_transition_type(gtk::StackTransitionType::None);
    stack.add_css_class("foil-set");

    let row = gtk::Button::new();
    row.add_css_class("foil-row");
    row.add_css_class("foil-act");
    row.set_focus_on_click(false);
    row.set_cursor_from_name(Some("pointer"));
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let name = text(title, &[]);
    name.set_hexpand(true);
    inner.append(&name);
    let arrow = gtk::Label::new(Some("→"));
    arrow.add_css_class("foil-muted");
    inner.append(&arrow);
    row.set_child(Some(&inner));
    row.set_tooltip_text(Some(line));
    row.update_property(&[gtk::accessible::Property::Description(line)]);
    stack.add_named(&row, Some("ask"));

    let confirm = gtk::Box::new(gtk::Orientation::Vertical, 8);
    confirm.append(&text(ask, &["foil-strong"]));
    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let go = inspector::button(yes, None);
    go.add_css_class("pri");
    let cancel = inspector::button("Cancel", None);
    buttons.append(&go);
    buttons.append(&cancel);
    confirm.append(&buttons);
    stack.add_named(&confirm, Some("confirm"));

    let done = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let said = text("Done.", &["foil-muted"]);
    said.set_hexpand(true);
    let undo_b = inspector::button("Undo", None);
    done.append(&said);
    done.append(&undo_b);
    stack.add_named(&done, Some("done"));

    let s = stack.clone();
    let g = go.clone();
    row.connect_clicked(move |_| {
        s.set_visible_child_name("confirm");
        g.grab_focus();
    });
    let s = stack.clone();
    let r = row.clone();
    cancel.connect_clicked(move |_| {
        s.set_visible_child_name("ask");
        r.grab_focus();
    });
    let undo: Rc<RefCell<Undo>> = Rc::new(RefCell::new(None));
    let s = stack.clone();
    let u = undo.clone();
    let (ub, sd, r) = (undo_b.clone(), said.clone(), row.clone());
    let a = app.clone();
    go.connect_clicked(move |_| {
        let Some(app) = a.upgrade() else { return };
        let (action, back) = act(&app);
        sd.set_label("Working…");
        sd.remove_css_class("warn");
        ub.set_visible(false);
        s.set_visible_child_name("done");
        r.grab_focus();
        let (s, u, ub, sd, r) = (s.clone(), u.clone(), ub.clone(), sd.clone(), r.clone());
        app.act_then(
            action,
            Some(Box::new(move |_app: &App, result| {
                match result {
                    Ok(_) => {
                        sd.set_label(if back.is_some() {
                            "Done."
                        } else {
                            "Done. This cannot be undone."
                        });
                        ub.set_visible(back.is_some());
                        u.replace(back);
                    }
                    Err(e) => {
                        sd.set_label(&e);
                        sd.add_css_class("warn");
                        ub.set_visible(false);
                        u.replace(None);
                    }
                }
                if ub.is_visible() {
                    ub.grab_focus();
                } else {
                    r.grab_focus();
                }
                // The row comes back after a while; the undo goes with it.
                let (s, u) = (s.clone(), u.clone());
                glib::timeout_add_local_once(Duration::from_secs(10), move || {
                    if s.visible_child_name().as_deref() == Some("done") {
                        s.set_visible_child_name("ask");
                    }
                    u.replace(None);
                });
            })),
        );
    });
    let s = stack.clone();
    undo_b.connect_clicked(move |_| {
        if let Some(app) = app.upgrade()
            && let Some(back) = undo.take()
        {
            back(&app);
        }
        s.set_visible_child_name("ask");
        row.grab_focus();
    });
    stack
}

impl Prefs {
    pub fn new(app: &Rc<App>) -> Prefs {
        let syncing = Rc::new(Cell::new(false));
        // Every control sends its value at once, unless it is only being
        // brought in line with the model.
        let send = {
            let weak = Rc::downgrade(app);
            let syncing = syncing.clone();
            move |s: Setting| {
                if syncing.get() {
                    return;
                }
                if let Some(app) = weak.upgrade() {
                    app.act(Action::SetSetting(s));
                }
            }
        };
        let send = Rc::new(send);

        // One width whatever it holds: the content never sets it.
        let root = gtk::ScrolledWindow::new();
        root.add_css_class("foil-prefs");
        root.set_policy(gtk::PolicyType::External, gtk::PolicyType::Never);
        root.set_propagate_natural_width(false);
        root.set_propagate_natural_height(true);
        root.set_size_request(372, -1);
        root.set_visible(false);

        let sheet = gtk::Box::new(gtk::Orientation::Vertical, 0);
        // A panel down the window's right side, not a dialog over its
        // middle: the stage stays in view, so opacity and motion show what
        // they do as they change.
        sheet.add_css_class("foil-sheet");
        sheet.set_halign(gtk::Align::Fill);
        sheet.set_valign(gtk::Align::Fill);
        sheet.set_hexpand(true);
        sheet.set_accessible_role(gtk::AccessibleRole::Dialog);
        sheet.update_property(&[gtk::accessible::Property::Label("Settings")]);

        let head = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        head.add_css_class("foil-sheet-head");
        let title = text("Settings", &["foil-title"]);
        title.set_hexpand(true);
        head.append(&title);
        let close = inspector::button("Close", Some("Esc"));
        close.add_css_class("quiet");
        close.set_valign(gtk::Align::Center);
        head.append(&close);
        sheet.append(&head);
        // Every part's settings are one press away from any other's.
        let tab_row = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        tab_row.add_css_class("foil-seg");
        tab_row.add_css_class("small");
        tab_row.add_css_class("foil-prefs-tabs");
        let mut tabs = Vec::new();
        for (part, name) in [
            (Part::Foil, "Foil"),
            (Part::Network, "Network"),
            (Part::Files, "Files"),
            (Part::History, "Timeline"),
        ] {
            let b = gtk::ToggleButton::with_label(name);
            b.set_hexpand(true);
            let weak = Rc::downgrade(app);
            let syncing = syncing.clone();
            b.connect_toggled(move |b| {
                if syncing.get() || !b.is_active() {
                    return;
                }
                if let Some(app) = weak.upgrade() {
                    app.open_prefs(part);
                }
            });
            tab_row.append(&b);
            tabs.push((b, part));
        }
        for (b, _) in tabs.iter().skip(1) {
            b.set_group(Some(&tabs[0].0));
        }
        sheet.append(&tab_row);
        // A refused setting says why here, where the eye is.
        let said = text("", &["foil-notice", "warn", "foil-sheet-said"]);
        said.set_visible(false);
        said.set_selectable(true);
        said.set_can_focus(false);
        sheet.append(&said);

        let all = gtk::Box::new(gtk::Orientation::Vertical, 0);
        all.add_css_class("foil-sheet-body");

        // Appearance.
        let sec_appearance = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let body = &sec_appearance;
        body.append(&section("Appearance"));
        let opacity = gtk::Scale::with_range(
            gtk::Orientation::Horizontal,
            OPACITY_MIN as f64,
            OPACITY_MAX as f64,
            5.0,
        );
        opacity.set_round_digits(0);
        opacity.set_draw_value(false);
        opacity.set_hexpand(true);
        opacity.set_increments(5.0, 5.0);
        for v in (OPACITY_MIN..=OPACITY_MAX).step_by(10) {
            opacity.add_mark(v as f64, gtk::PositionType::Bottom, None);
        }
        opacity.update_property(&[gtk::accessible::Property::Label("Background opacity")]);
        let opacity_value = text("100%", &["foil-strong", "foil-tnum"]);
        opacity_value.set_width_chars(5);
        opacity_value.set_xalign(1.0);
        let slider = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        slider.append(&opacity);
        slider.append(&opacity_value);
        {
            let send = send.clone();
            let v = opacity_value.clone();
            opacity.connect_value_changed(move |s| {
                // Stepped: always a multiple of five.
                let p = ((s.value() / 5.0).round() * 5.0) as u8;
                if (s.value() - p as f64).abs() > 0.01 {
                    s.set_value(p as f64);
                    return;
                }
                v.set_label(&format!("{p}%"));
                send(Setting::BackgroundOpacity(p));
            });
        }
        slider.set_size_request(200, -1);
        body.append(&setting(
            "Opacity",
            "How much of the desktop shows through the window: at 100% nothing, lower and the window turns to glass over it, with your desktop's blur.",
            &slider,
            true,
        ));
        let motion = {
            let send = send.clone();
            Seg::new("Motion", &["System", "On", "Off"], move |i| {
                send(Setting::Motion(MOTIONS[i]))
            })
        };
        body.append(&setting(
            "Motion",
            "The light along the threads, and how pages change. System follows your desktop.",
            &motion.root,
            true,
        ));

        let colours = {
            let send = send.clone();
            Seg::new("Colours", &["Theme", "Vivid"], move |i| {
                send(Setting::Vivid(i == 1))
            })
        };
        body.append(&setting(
            "Colours",
            "Theme draws programs and folders in your theme's own colours. Vivid gives each a strong colour of its own, whatever the theme has.",
            &colours.root,
            true,
        ));

        // Network.
        let sec_network = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let body = &sec_network;
        body.append(&section("Network"));
        let refresh = {
            let send = send.clone();
            let names: Vec<String> = REFRESH_CHOICES.iter().map(|s| format!("{s} s")).collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            Seg::new("Refresh", &names, move |i| {
                send(Setting::RefreshSecs(REFRESH_CHOICES[i]))
            })
        };
        body.append(&setting(
            "Refresh",
            "How often Foil reads this computer's connections.",
            &refresh.root,
            true,
        ));
        let show_local = gtk::Switch::new();
        show_local.update_property(&[gtk::accessible::Property::Label("Count local connections")]);
        {
            let send = send.clone();
            show_local.connect_active_notify(move |s| send(Setting::ShowLocal(s.is_active())));
        }
        body.append(&setting(
            "Count local connections",
            "Inside this machine and your home network.",
            &show_local,
            true,
        ));

        // History.
        let sec_history = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let body = &sec_history;
        body.append(&section("History"));
        let keep_history = gtk::Switch::new();
        keep_history.update_property(&[gtk::accessible::Property::Label("Keep history")]);
        {
            let send = send.clone();
            keep_history.connect_active_notify(move |s| send(Setting::KeepHistory(s.is_active())));
        }
        body.append(&setting(
            "Keep history",
            "The last 24 hours and what Foil did, kept on this machine.",
            &keep_history,
            true,
        ));
        body.append(&action_row(
            Rc::downgrade(app),
            "Clear history",
            "The timeline and the record of what Foil did.",
            "Clear the 24-hour history and the record of what Foil did? They cannot be brought back.",
            "Clear history",
            |_| (Action::ClearHistory, None),
        ));

        // Second opinion.
        let sec_opinion = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let body = &sec_opinion;
        body.append(&section("Second opinion"));
        let promise = text(
            "Foil only sends the facts you see, never file contents.",
            &["foil-strong", "foil-promise"],
        );
        body.append(&promise);
        // The agents the data layer knows, with Auto first and Off last;
        // the arrows move the choice, which applies at once.
        let agents = gtk::ListBox::new();
        agents.set_selection_mode(gtk::SelectionMode::Browse);
        agents.add_css_class("foil-agents");
        agents.update_property(&[gtk::accessible::Property::Label("Agent")]);
        let agent_rows: Rc<RefCell<Vec<AgentChoice>>> = Rc::default();
        {
            let send = send.clone();
            let agent_rows = agent_rows.clone();
            agents.connect_row_selected(move |_, row| {
                let Some(row) = row else { return };
                let choice = agent_rows.borrow().get(row.index() as usize).copied();
                if let Some(c) = choice {
                    send(Setting::Agent(c));
                }
            });
        }
        // One row that names the agent in force; the list of all of them
        // opens under it.
        agents.set_visible(false);
        let agent_now = text("Auto", &["foil-muted"]);
        agent_now.set_wrap(false);
        agent_now.set_ellipsize(gtk::pango::EllipsizeMode::End);
        agent_now.set_xalign(1.0);
        let agent_fold = gtk::Button::new();
        agent_fold.add_css_class("foil-row");
        agent_fold.add_css_class("foil-act");
        agent_fold.set_focus_on_click(false);
        agent_fold.set_cursor_from_name(Some("pointer"));
        agent_fold.set_tooltip_text(Some("Who gives the second opinion. Click to choose."));
        agent_fold.update_property(&[gtk::accessible::Property::Label("Agent")]);
        {
            let inner = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            let name = text("Agent", &[]);
            name.set_hexpand(true);
            inner.append(&name);
            inner.append(&agent_now);
            let chevron = gtk::Label::new(Some("▾"));
            chevron.add_css_class("foil-muted");
            inner.append(&chevron);
            agent_fold.set_child(Some(&inner));
            let list = agents.clone();
            agent_fold.connect_clicked(move |_| {
                let open = !list.is_visible();
                list.set_visible(open);
                chevron.set_label(if open { "▴" } else { "▾" });
                if open && let Some(r) = list.selected_row() {
                    r.grab_focus();
                }
            });
        }
        let agent_box = gtk::Box::new(gtk::Orientation::Vertical, 6);
        agent_box.add_css_class("foil-set");
        agent_box.append(&agent_fold);
        agent_box.append(&agents);
        body.append(&agent_box);
        let endpoint_url = {
            let send = send.clone();
            field("http://localhost:11434/v1", move |t| {
                send(Setting::EndpointUrl(t))
            })
        };
        let endpoint_model = {
            let send = send.clone();
            field("model name", move |t| send(Setting::EndpointModel(t)))
        };
        let endpoint = gtk::Box::new(gtk::Orientation::Vertical, 6);
        let url_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let url_name = text("Base URL", &["foil-muted", "foil-small", "foil-field-name"]);
        url_row.append(&url_name);
        url_row.append(&endpoint_url);
        let model_row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let model_name = text("Model", &["foil-muted", "foil-small", "foil-field-name"]);
        model_row.append(&model_name);
        model_row.append(&endpoint_model);
        endpoint.append(&url_row);
        endpoint.append(&model_row);
        body.append(&setting(
            "Your own endpoint",
            &format!("Any OpenAI-compatible server, a local model included. {KEY_LINE}"),
            &endpoint,
            false,
        ));
        let language = {
            let send = send.clone();
            let names: Vec<&str> = Language::ALL
                .iter()
                .map(|l| l.name().unwrap_or("Auto"))
                .collect();
            Seg::rows("Answer language", &names, 3, move |i| {
                send(Setting::AnswerLanguage(Language::ALL[i]))
            })
        };
        body.append(&setting(
            "Answer language",
            "Auto follows the system language.",
            &language.root,
            false,
        ));

        // What Foil does and says by itself.
        let sec_watching = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let body = &sec_watching;
        body.append(&section("Watch and alerts"));
        let notifications = gtk::Switch::new();
        notifications.update_property(&[gtk::accessible::Property::Label("Notifications")]);
        {
            let send = send.clone();
            notifications
                .connect_active_notify(move |s| send(Setting::Notifications(s.is_active())));
        }
        body.append(&setting(
            "Desktop notifications",
            "When a scan ends or finds a threat while Foil is not in front.",
            &notifications,
            true,
        ));

        let watch = gtk::Switch::new();
        watch.update_property(&[gtk::accessible::Property::Label(
            "Keep watch in the background",
        )]);
        {
            let send = send.clone();
            watch.connect_active_notify(move |s| send(Setting::Watch(s.is_active())));
        }
        body.append(&setting(
            "Background watch",
            "Checks new files, opened ports and your folders once a day, also while this window is closed.",
            &watch,
            true,
        ));
        let quarantine_new = gtk::Switch::new();
        quarantine_new.update_property(&[gtk::accessible::Property::Label(
            "Quarantine threats on arrival",
        )]);
        {
            let send = send.clone();
            quarantine_new
                .connect_active_notify(move |s| send(Setting::QuarantineNew(s.is_active())));
        }
        body.append(&setting(
            "Quarantine threats on arrival",
            "Move a flagged file to quarantine at once. Off: Foil asks first.",
            &quarantine_new,
            true,
        ));
        let first_connections = gtk::Switch::new();
        first_connections.update_property(&[gtk::accessible::Property::Label(
            "Tell me about first connections",
        )]);
        {
            let send = send.clone();
            first_connections
                .connect_active_notify(move |s| send(Setting::FirstConnections(s.is_active())));
        }
        body.append(&setting(
            "First-connection alerts",
            "A desktop note the first time a program goes online.",
            &first_connections,
            true,
        ));

        // The virus scanner. What stands beside each name is read when
        // the sheet opens (`show_scanner`).
        let sec_scanner = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let body = &sec_scanner;
        body.append(&section("Virus scanner"));
        let first = crate::clam::demo().lines(&super::text::ago);
        let clam_values: [gtk::Label; 4] = std::array::from_fn(|_| {
            let l = gtk::Label::new(Some("…"));
            l.add_css_class("foil-muted");
            l.set_xalign(1.0);
            l.set_wrap(true);
            l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            l.set_justify(gtk::Justification::Right);
            l
        });
        let clam_rows: [gtk::Box; 4] =
            std::array::from_fn(|i| setting(first[i].name, &first[i].hint, &clam_values[i], true));
        for row in &clam_rows {
            body.append(row);
        }
        let clam_job = Rc::new(Cell::new(crate::clam::Offer::UpdateNow));
        let clam_offer = inspector::button(clam_job.get().label(), None);
        clam_offer.set_halign(gtk::Align::Start);
        clam_offer.set_tooltip_text(Some("Says what it does, then asks for your password"));
        {
            let weak = Rc::downgrade(app);
            let job = clam_job.clone();
            clam_offer.connect_clicked(move |_| {
                use crate::clam::Offer;
                use crate::firewall::software::Job;
                let Some(app) = weak.upgrade() else { return };
                let job = match job.get() {
                    Offer::UpdateNow => Job::UpdateSignatures,
                    Offer::SetUp | Offer::TurnUpdatesOn => Job::SetUpScanner,
                };
                app.close_prefs();
                app.run(inspector::Cmd::Ask(crate::protect::Act::Software(job)));
            });
        }
        let offer_row = gtk::Box::new(gtk::Orientation::Vertical, 0);
        offer_row.add_css_class("foil-set");
        offer_row.append(&clam_offer);
        body.append(&offer_row);
        body.append(&action_row(
            Rc::downgrade(app),
            "Scan every file again",
            "Foil forgets which files it found clean. The next scan looks at all of them.",
            "Forget which files were found clean? The next scan takes as long as the first one.",
            "Forget them",
            |_| (Action::ForgetScanned, None),
        ));

        // Scan.
        let sec_reset = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let body = &sec_reset;
        body.append(&section("Reset"));
        body.append(&action_row(
            Rc::downgrade(app),
            "Reset folders to Foil's defaults",
            "Instead of the list you made.",
            "Go back to the default folders? Folders you added leave the list.",
            "Reset folders",
            |_| (Action::ResetFolders, None),
        ));
        body.append(&action_row(
            Rc::downgrade(app),
            "Forget all ports marked as expected",
            "Every open port counts again.",
            "Forget every port marked as expected?",
            "Forget them",
            |app| {
                let keys = app.expected_keys();
                let back = (!keys.is_empty()).then(|| {
                    Box::new(move |app: &App| {
                        for key in &keys {
                            app.act(Action::SetExpected {
                                key: key.clone(),
                                expected: true,
                            });
                        }
                    }) as Box<dyn Fn(&App)>
                });
                (Action::ResetExpected, back)
            },
        ));
        body.append(&action_row(
            Rc::downgrade(app),
            "Reset all settings",
            "Everything here, back to how Foil starts.",
            "Put every setting back to its default?",
            "Reset settings",
            |app| {
                let before = app.model.borrow().settings.clone();
                let back: Undo = Some(Box::new(move |app: &App| {
                    for s in every(&before) {
                        app.act(Action::SetSetting(s));
                    }
                }));
                (Action::ResetSettings, back)
            },
        ));

        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_propagate_natural_height(true);
        scroll.set_max_content_height(520);
        // Each group with what it is about: the network's with the network
        // sheet, the scanner's and the watch's with the files, the record's
        // with the timeline, and how the window looks with Foil itself.
        let sections = vec![
            (sec_watching.clone(), Part::Files),
            (sec_scanner.clone(), Part::Files),
            (sec_network.clone(), Part::Network),
            (sec_history.clone(), Part::History),
            (sec_appearance.clone(), Part::Foil),
            (sec_opinion.clone(), Part::Foil),
            (sec_reset.clone(), Part::Foil),
        ];
        for (sec, _) in &sections {
            all.append(sec);
        }
        scroll.set_child(Some(&all));
        scroll.add_css_class("foil-page");
        sheet.append(&scroll);
        // Foil itself, always in view under the settings: which one this
        // is, whether there is a newer one, and taking it off this computer.
        // Two lines: this Foil and the one thing to do about it, then how
        // that stands, with About and Remove. A bar under them while an
        // update runs.
        let foot = gtk::Box::new(gtk::Orientation::Vertical, 6);
        foot.add_css_class("foil-sheet-foot");
        let first = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let second = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        let which = text(&crate::update::name_line(), &["foil-strong", "foil-tnum"]);
        which.set_wrap(false);
        which.set_hexpand(true);
        which.set_valign(gtk::Align::Center);
        which.set_tooltip_text(Some(&crate::version()));
        first.append(&which);
        let status = text(
            &crate::update::build_line(),
            &["foil-muted", "foil-small", "foil-tnum"],
        );
        status.set_wrap(false);
        status.set_ellipsize(gtk::pango::EllipsizeMode::End);
        status.set_hexpand(true);
        status.set_valign(gtk::Align::Center);
        second.append(&status);
        let bar = gtk::ProgressBar::new();
        bar.add_css_class("foil-update-bar");
        bar.set_visible(false);
        let update = gtk::Button::with_label(CHECK);
        update.add_css_class("foil-b");
        update.set_focus_on_click(false);
        update.set_cursor_from_name(Some("pointer"));
        update.set_valign(gtk::Align::Center);
        update.set_tooltip_text(Some("Ask GitHub whether there is a newer Foil"));
        let about = inspector::button("About", None);
        about.add_css_class("quiet");
        let remove = inspector::button("Remove…", None);
        remove.add_css_class("quiet");
        remove.set_tooltip_text(Some("Says what goes, then asks"));
        for (b, about_it) in [(&about, true), (&remove, false)] {
            b.set_valign(gtk::Align::Center);
            let weak = Rc::downgrade(app);
            b.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.close_prefs();
                    if about_it {
                        app.about();
                    } else {
                        app.run(inspector::Cmd::RemoveFoil);
                    }
                }
            });
        }
        // One button, three steps, each only when it has something to do:
        // look for a newer Foil; get it (in the background, each step said
        // beside the button); open it in place of this one. When this Foil
        // is the newest, the button is gone: there is nothing to update.
        let update_state: Rc<RefCell<Stage>> = Rc::new(RefCell::new(Stage::Unknown));
        {
            type Shared<T> = std::sync::Arc<std::sync::Mutex<(&'static str, Option<T>)>>;
            let state = update_state.clone();
            let weak = Rc::downgrade(app);
            let (status, bar) = (status.clone(), bar.clone());
            update.connect_clicked(move |btn| {
                let Some(app) = weak.upgrade() else { return };
                let stage = state.borrow().clone();
                match stage {
                    Stage::Busy | Stage::Newest => {}
                    // A newer Foil is in place: open it and end this one.
                    Stage::Ready(exe) => match crate::update::open_after_this_one(&exe) {
                        Ok(()) => app.end_for_restart(),
                        Err(e) => app.tell(e, Tone::Warn, None),
                    },
                    Stage::Unknown => {
                        if app.demo {
                            status.set_label("a demo: nothing to check");
                            return;
                        }
                        state.replace(Stage::Busy);
                        btn.set_sensitive(false);
                        status.set_label("Checking…");
                        let shared: Shared<Result<Option<crate::update::Offer>, String>> = Default::default();
                        {
                            let shared = shared.clone();
                            std::thread::spawn(move || {
                                let r = crate::update::check();
                                shared.lock().unwrap_or_else(|e| e.into_inner()).1 = Some(r);
                            });
                        }
                        let (btn, status, state, weak) =
                            (btn.clone(), status.clone(), state.clone(), weak.clone());
                        glib::timeout_add_local(Duration::from_millis(150), move || {
                            let done = shared.lock().unwrap_or_else(|e| e.into_inner()).1.take();
                            let Some(done) = done else {
                                return glib::ControlFlow::Continue;
                            };
                            btn.set_sensitive(true);
                            match done {
                                Ok(None) => {
                                    state.replace(Stage::Newest);
                                    status.set_label(&crate::update::newest_line());
                                    btn.set_visible(false);
                                }
                                Ok(Some(new)) => {
                                    state.replace(Stage::Available);
                                    status.set_label(&new.line());
                                    btn.set_label("Update");
                                    btn.add_css_class("pri");
                                    btn.set_tooltip_text(Some(
                                        "Get and build the newer Foil here, in the background",
                                    ));
                                }
                                Err(e) => {
                                    state.replace(Stage::Unknown);
                                    status.set_label("Could not check");
                                    if let Some(app) = weak.upgrade() {
                                        app.tell(e, Tone::Warn, None);
                                    }
                                }
                            }
                            glib::ControlFlow::Break
                        });
                    }
                    Stage::Available => {
                        use crate::update::Outcome;
                        state.replace(Stage::Busy);
                        btn.set_sensitive(false);
                        btn.set_label("Updating…");
                        let shared: Shared<Result<Outcome, String>> = Default::default();
                        {
                            let shared = shared.clone();
                            std::thread::spawn(move || {
                                let s2 = shared.clone();
                                let r = crate::update::run(&move |step| {
                                    s2.lock().unwrap_or_else(|e| e.into_inner()).0 = step;
                                });
                                shared.lock().unwrap_or_else(|e| e.into_inner()).1 = Some(r);
                            });
                        }
                        let began = std::time::Instant::now();
                        let (btn, status, state, weak, bar) = (
                            btn.clone(),
                            status.clone(),
                            state.clone(),
                            weak.clone(),
                            bar.clone(),
                        );
                        bar.set_fraction(0.0);
                        bar.set_visible(true);
                        // The step now, and when it began.
                        let mut at = ("", began);
                        glib::timeout_add_local(Duration::from_millis(100), move || {
                            let (step, done) = {
                                let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
                                (s.0, s.1.take())
                            };
                            let Some(done) = done else {
                                if at.0 != step {
                                    at = (step, std::time::Instant::now());
                                }
                                // Never back: a step may be told late.
                                let p = crate::update::progress(step, at.1.elapsed().as_secs_f64());
                                bar.set_fraction(p.max(bar.fraction()));
                                let t = began.elapsed().as_secs();
                                status.set_label(&format!("{step} · {}:{:02}", t / 60, t % 60));
                                return glib::ControlFlow::Continue;
                            };
                            btn.set_sensitive(true);
                            bar.set_visible(false);
                            match done {
                                Ok(Outcome::Newest) => {
                                    state.replace(Stage::Newest);
                                    status.set_label(&crate::update::newest_line());
                                    btn.set_visible(false);
                                }
                                Ok(Outcome::Installed { exe, .. }) => {
                                    state.replace(Stage::Ready(exe));
                                    status.set_label("The new Foil is ready");
                                    btn.set_label("Restart Foil");
                                    btn.set_tooltip_text(Some(
                                        "Open the new Foil in place of this one",
                                    ));
                                    if let Some(app) = weak.upgrade() {
                                        app.tell(
                                            "A newer Foil is in place. Restart Foil, here, to use it.",
                                            Tone::Plain,
                                            None,
                                        );
                                    }
                                }
                                Err(e) => {
                                    state.replace(Stage::Available);
                                    status.set_label("The update did not work");
                                    btn.set_label("Try again");
                                    if let Some(app) = weak.upgrade() {
                                        app.tell(
                                            format!(
                                                "The update did not work; the Foil you have is untouched. {e}"
                                            ),
                                            Tone::Warn,
                                            None,
                                        );
                                    }
                                }
                            }
                            glib::ControlFlow::Break
                        });
                    }
                }
            });
        }
        first.append(&update);
        second.append(&about);
        second.append(&remove);
        foot.append(&first);
        foot.append(&second);
        foot.append(&bar);
        sheet.append(&foot);
        root.set_child(Some(&sheet));
        let weak = Rc::downgrade(app);
        close.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.close_prefs();
            }
        });

        Prefs {
            root,
            foot,
            title,
            tabs,
            sections,
            said,
            scroll,
            update,
            update_status: status,
            update_bar: bar,
            update_state,
            opacity,
            opacity_value,
            motion,
            colours,
            refresh,
            show_local,
            keep_history,
            notifications,
            watch,
            quarantine_new,
            first_connections,
            agents,
            agent_now,
            agent_fold,
            agent_rows: RefCell::new(Vec::new()),
            agents_shown: RefCell::new(Vec::new()),
            endpoint_url,
            endpoint_model,
            language,
            clam_values,
            clam_rows,
            clam_offer,
            clam_job,
            demo: app.demo,
            syncing,
        }
    }

    pub fn is_open(&self) -> bool {
        self.root.is_visible()
    }

    /// Bring every control in line with the settings in force.
    pub fn sync(&self, m: &Model) {
        let s = &m.settings;
        self.syncing.set(true);
        if (self.opacity.value() - s.background_opacity as f64).abs() > 0.01 {
            self.opacity.set_value(s.background_opacity as f64);
        }
        self.opacity_value
            .set_label(&format!("{}%", s.background_opacity));
        self.motion
            .show(MOTIONS.iter().position(|m| *m == s.motion).unwrap_or(0));
        self.colours.show(usize::from(s.vivid));
        self.refresh.show(
            REFRESH_CHOICES
                .iter()
                .position(|r| *r == s.refresh_secs)
                .unwrap_or(0),
        );
        if self.show_local.is_active() != s.show_local {
            self.show_local.set_active(s.show_local);
        }
        if self.keep_history.is_active() != s.keep_history {
            self.keep_history.set_active(s.keep_history);
        }
        if self.notifications.is_active() != s.notifications {
            self.notifications.set_active(s.notifications);
        }
        if self.watch.is_active() != s.watch {
            self.watch.set_active(s.watch);
        }
        if self.quarantine_new.is_active() != s.quarantine_new {
            self.quarantine_new.set_active(s.quarantine_new);
        }
        // Only the background watch flags a file on arrival.
        self.quarantine_new.set_sensitive(s.watch);
        if self.first_connections.is_active() != s.first_connections {
            self.first_connections.set_active(s.first_connections);
        }
        // Told by the background watch, as a notification.
        self.first_connections
            .set_sensitive(s.watch && s.notifications);
        self.sync_agents(&m.agents, s.agent);
        for (e, v) in [
            (&self.endpoint_url, &s.endpoint_url),
            (&self.endpoint_model, &s.endpoint_model),
        ] {
            if !e.has_focus() && e.text().as_str() != v {
                e.set_text(v);
            }
        }
        self.language.show(
            Language::ALL
                .iter()
                .position(|l| *l == s.answer_language)
                .unwrap_or(0),
        );
        self.syncing.set(false);
    }

    /// Rebuild the agent list when the agents changed, and select the
    /// choice in force.
    fn sync_agents(&self, agents: &[AgentInfo], choice: AgentChoice) {
        if *self.agents_shown.borrow() != agents || self.agents.first_child().is_none() {
            self.agents_shown.replace(agents.to_vec());
            while let Some(c) = self.agents.first_child() {
                self.agents.remove(&c);
            }
            let mut rows = vec![AgentChoice::Auto];
            let auto = agents.iter().find(|a| a.in_use).map(|a| a.name.as_str());
            self.agents.append(&agent_row(
                "Auto",
                &match (choice, auto) {
                    (AgentChoice::Auto, Some(n)) => {
                        format!("Follows the Omarchy default agent; now {n}.")
                    }
                    _ => "Follows the Omarchy default agent.".into(),
                },
                false,
                true,
            ));
            for a in agents {
                let how = if a.inline {
                    "Answers in this window."
                } else {
                    "Opens in a terminal."
                };
                let line = match (&a.unavailable_reason, a.available) {
                    (Some(r), false) => r.clone(),
                    (None, false) => "Not available.".into(),
                    (Some(r), true) if !a.inline => format!("{how} {r}"),
                    _ => how.into(),
                };
                self.agents
                    .append(&agent_row(&a.name, &line, a.in_use, a.available));
                rows.push(AgentChoice::Use(a.id));
            }
            self.agents.append(&agent_row(
                "Off",
                "No second opinion: the Ask rows disappear.",
                false,
                true,
            ));
            rows.push(AgentChoice::Off);
            self.agent_rows.replace(rows);
        }
        let i = self
            .agent_rows
            .borrow()
            .iter()
            .position(|c| *c == choice)
            .unwrap_or(0);
        if let Some(r) = self.agents.row_at_index(i as i32)
            && self.agents.selected_row().as_ref() != Some(&r)
        {
            self.agents.select_row(Some(&r));
        }
        // The closed row names the choice in force.
        let auto = agents.iter().find(|a| a.in_use).map(|a| a.name.as_str());
        let now = match (choice, auto) {
            (AgentChoice::Auto, Some(n)) => format!("Auto · {n}"),
            (AgentChoice::Auto, None) => "Auto".to_string(),
            (AgentChoice::Off, _) => "Off".to_string(),
            (AgentChoice::Use(id), _) => agents
                .iter()
                .find(|a| a.id == id)
                .map_or_else(|| "Auto".to_string(), |a| a.name.clone()),
        };
        if self.agent_now.label() != now {
            self.agent_now.set_label(&now);
        }
    }

    /// The foot as it stands partway through an update, for a still.
    pub fn show_updating(&self) {
        self.update.set_label("Updating…");
        self.update.set_sensitive(false);
        self.update_status.set_label("Building Foil · 0:21");
        self.update_bar
            .set_fraction(crate::update::progress("Building Foil", 21.0));
        self.update_bar.set_visible(true);
    }

    /// "Up to date" was true when it was asked: a later look at Foil's
    /// page may ask again.
    pub fn look_again(&self) {
        if *self.update_state.borrow() == Stage::Newest {
            self.update_state.replace(Stage::Unknown);
            self.update.set_visible(true);
            self.update.set_label(CHECK);
            self.update_status.set_label(&crate::update::build_line());
        }
    }

    /// Show the settings of `part`, and only those.
    pub fn open(&self, part: Part) {
        self.read_scanner();
        self.title.set_label(part.title());
        self.syncing.set(true);
        for (b, whose) in &self.tabs {
            b.set_active(*whose == part);
        }
        self.syncing.set(false);
        for (sec, whose) in &self.sections {
            sec.set_visible(*whose == part);
        }
        self.foot.set_visible(part == Part::Foil);
        self.root.set_visible(true);
        self.scroll.vadjustment().set_value(0.0);
    }

    /// Bring the agent list into view, focused on the choice in force.
    pub fn show_agents(&self) {
        if !self.agents.is_visible() {
            self.agent_fold.emit_clicked();
        }
        if let Some(r) = self.agents.selected_row() {
            r.grab_focus();
        }
        // After the sheet is laid out, so the list has a place to scroll to.
        let (scroll, agents) = (self.scroll.clone(), self.agents.clone());
        gtk::glib::timeout_add_local_once(std::time::Duration::from_millis(150), move || {
            if let Some(child) = scroll.child()
                && let Some(p) = agents.compute_point(&child, &gtk::graphene::Point::new(0.0, 0.0))
            {
                scroll.vadjustment().set_value(p.y() as f64 - 80.0);
            }
        });
    }

    /// Read how the virus scanner stands, off the main thread, and show it.
    fn read_scanner(&self) {
        let (values, rows) = (self.clam_values.clone(), self.clam_rows.clone());
        let (offer, job) = (self.clam_offer.clone(), self.clam_job.clone());
        let show = move |s: crate::clam::Standing| {
            for (i, line) in s.lines(&super::text::ago).into_iter().enumerate() {
                values[i].set_label(&line.value);
                if line.warn {
                    values[i].add_css_class("warn");
                } else {
                    values[i].remove_css_class("warn");
                }
                rows[i].set_tooltip_text(Some(&line.hint));
                rows[i].update_property(&[gtk::accessible::Property::Description(&line.hint)]);
            }
            job.set(s.offer());
            offer.set_label(s.offer().label());
        };
        if self.demo {
            show(crate::clam::demo());
            return;
        }
        glib::spawn_future_local(async move {
            if let Ok(s) = gtk::gio::spawn_blocking(crate::clam::read).await {
                show(s);
            }
        });
    }

    /// Scroll the sheet to the virus scanner (for screenshots).
    pub fn show_scanner(&self) {
        let (scroll, row) = (self.scroll.clone(), self.clam_rows[0].clone());
        gtk::glib::timeout_add_local_once(std::time::Duration::from_millis(150), move || {
            if let Some(child) = scroll.child()
                && let Some(p) = row.compute_point(&child, &gtk::graphene::Point::new(0.0, 0.0))
            {
                scroll.vadjustment().set_value(p.y() as f64 - 60.0);
            }
        });
    }

    /// Scroll the sheet to the switch for the background watch (for
    /// screenshots).
    pub fn show_background(&self) {
        let (scroll, watch) = (self.scroll.clone(), self.watch.clone());
        gtk::glib::timeout_add_local_once(std::time::Duration::from_millis(150), move || {
            if let Some(child) = scroll.child()
                && let Some(p) = watch.compute_point(&child, &gtk::graphene::Point::new(0.0, 0.0))
            {
                scroll.vadjustment().set_value(p.y() as f64 - 120.0);
            }
        });
    }

    pub fn close(&self) {
        self.root.set_visible(false);
        self.said.set_visible(false);
    }

    /// Show why something on the sheet did not work.
    pub fn say(&self, text: &str) {
        self.said.set_label(text);
        self.said.set_visible(true);
    }
}

/// Every known setting of `s`, to put them back one by one.
fn every(s: &Settings) -> Vec<Setting> {
    vec![
        Setting::BackgroundOpacity(s.background_opacity),
        Setting::Motion(s.motion),
        Setting::RefreshSecs(s.refresh_secs),
        Setting::ShowLocal(s.show_local),
        Setting::KeepHistory(s.keep_history),
        Setting::Agent(s.agent),
        Setting::EndpointUrl(s.endpoint_url.clone()),
        Setting::EndpointModel(s.endpoint_model.clone()),
        Setting::AnswerLanguage(s.answer_language),
        Setting::Notifications(s.notifications),
        Setting::Watch(s.watch),
        Setting::QuarantineNew(s.quarantine_new),
        Setting::FirstConnections(s.first_connections),
        Setting::Vivid(s.vivid),
    ]
}
