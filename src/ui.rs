//! The single-window dashboard.

use crate::{ai, net, scan, status, theme};
use adw::prelude::*;
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;

pub const APP_ID: &str = "com.cpointlabs.Foil";

struct Card {
    root: gtk::Box,
    dot: gtk::Box,
    value: gtk::Label,
    detail: gtk::Label,
}

struct Ui {
    window: adw::ApplicationWindow,
    badge: gtk::Box,
    badge_icon: gtk::Image,
    headline: gtk::Label,
    subline: gtk::Label,
    scan_card: Card,
    net_card: Card,
    ai_card: Card,
    scan_button: gtk::Button,
    scan_spinner: gtk::Spinner,
    stack: adw::ViewStack,
    findings: gtk::ListBox,
    ports: gtk::ListBox,
    connections: gtk::ListBox,
    ai_text: gtk::Label,
    ai_spinner: gtk::Spinner,
    ai_note: gtk::Label,
    toasts: adw::ToastOverlay,
    css: gtk::CssProvider,
    // State
    engine: Cell<Option<scan::Engine>>,
    report: RefCell<Option<scan::ScanReport>>,
    net: RefCell<net::Snapshot>,
    net_key: RefCell<String>,
    scanning: Cell<bool>,
    _monitors: RefCell<Vec<gio::FileMonitor>>,
}

pub fn run() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(|app| {
        if let Some(w) = app.active_window() {
            w.present();
            return;
        }
        let ui = build(app);
        ui.window.present();
        if let Ok(ms) = std::env::var("FOIL_SMOKE_MS").map(|v| v.parse::<u64>().unwrap_or(1500)) {
            let app = app.clone();
            glib::timeout_add_local_once(std::time::Duration::from_millis(ms), move || app.quit());
        }
    });
    app.run_with_args::<&str>(&[])
}

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::builder()
        .label(text)
        .xalign(0.0)
        .wrap(true)
        .build();
    for c in classes {
        l.add_css_class(c);
    }
    l
}

fn card(title: &str, icon: &str) -> Card {
    let root = gtk::Box::new(gtk::Orientation::Vertical, 6);
    root.add_css_class("card");
    root.add_css_class("foil-card");
    root.set_hexpand(true);
    let head = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let img = gtk::Image::from_icon_name(icon);
    img.add_css_class("foil-muted");
    head.append(&img);
    let title = label(&title.to_uppercase(), &["foil-card-title"]);
    title.set_wrap(false);
    title.set_hexpand(true);
    head.append(&title);
    let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    dot.add_css_class("foil-dot");
    dot.set_valign(gtk::Align::Center);
    head.append(&dot);
    root.append(&head);
    let value = label("…", &["foil-card-value"]);
    value.set_margin_top(6);
    root.append(&value);
    let detail = label("", &["foil-card-detail"]);
    detail.set_vexpand(true);
    detail.set_valign(gtk::Align::Start);
    root.append(&detail);
    Card {
        root,
        dot,
        value,
        detail,
    }
}

fn set_level(w: &impl IsA<gtk::Widget>, level: status::Level) {
    for c in ["ok", "warn", "bad"] {
        w.remove_css_class(c);
    }
    w.add_css_class(level.css());
}

fn boxed_list() -> gtk::ListBox {
    let l = gtk::ListBox::new();
    l.add_css_class("boxed-list");
    l.set_selection_mode(gtk::SelectionMode::None);
    l.set_valign(gtk::Align::Start);
    l
}

fn clear(list: &gtk::ListBox) {
    while let Some(child) = list.first_child() {
        list.remove(&child);
    }
}

fn placeholder_row(title: &str, subtitle: &str) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(title))
        .subtitle(glib::markup_escape_text(subtitle))
        .build();
    row.add_css_class("foil-muted");
    row
}

fn page(child: &impl IsA<gtk::Widget>) -> gtk::ScrolledWindow {
    gtk::ScrolledWindow::builder()
        .child(child)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .min_content_height(260)
        .vexpand(true)
        .build()
}

fn build(app: &adw::Application) -> Rc<Ui> {
    let display = gtk::gdk::Display::default().expect("a display");
    if let Some(root) = crate::icons::install() {
        gtk::IconTheme::for_display(&display).add_search_path(root);
    }
    let css = gtk::CssProvider::new();
    #[allow(deprecated)]
    gtk::style_context_add_provider_for_display(
        &gtk::gdk::Display::default().expect("a display"),
        &css,
        gtk::STYLE_PROVIDER_PRIORITY_USER,
    );

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("Foil")
        .default_width(1080)
        .default_height(820)
        .build();

    // Header
    let header = adw::HeaderBar::new();
    header.set_title_widget(Some(&adw::WindowTitle::new("Foil", "Security at a glance")));
    let refresh = gtk::Button::from_icon_name("foil-refresh-symbolic");
    refresh.set_tooltip_text(Some("Refresh (Ctrl+R)"));
    header.pack_end(&refresh);

    // Hero
    let hero = gtk::Box::new(gtk::Orientation::Horizontal, 20);
    hero.add_css_class("foil-hero");
    let badge = gtk::Box::new(gtk::Orientation::Vertical, 0);
    badge.add_css_class("foil-badge");
    badge.set_valign(gtk::Align::Center);
    let badge_icon = gtk::Image::from_icon_name("foil-shield-ok-symbolic");
    badge_icon.set_pixel_size(36);
    badge_icon.set_halign(gtk::Align::Center);
    badge_icon.set_valign(gtk::Align::Center);
    badge_icon.set_vexpand(true);
    badge.set_hexpand(false);
    badge.set_halign(gtk::Align::Start);
    badge.append(&badge_icon);
    hero.append(&badge);
    let titles = gtk::Box::new(gtk::Orientation::Vertical, 4);
    titles.set_valign(gtk::Align::Center);
    let headline = label("Checking…", &["foil-headline"]);
    let subline = label("", &["foil-subline"]);
    titles.append(&headline);
    titles.append(&subline);
    hero.append(&titles);

    // Cards
    let cards = gtk::Box::new(gtk::Orientation::Horizontal, 14);
    cards.set_homogeneous(true);
    let scan_card = card("Virus scan", "foil-scan-symbolic");
    let net_card = card("Network", "foil-network-symbolic");
    let ai_card = card("Second opinion", "foil-spark-symbolic");

    let scan_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    scan_actions.set_margin_top(10);
    let scan_button = gtk::Button::with_label("Scan now");
    scan_button.add_css_class("suggested-action");
    scan_button.add_css_class("pill");
    let folder_button = gtk::Button::from_icon_name("foil-folder-symbolic");
    folder_button.set_tooltip_text(Some("Scan a folder…"));
    folder_button.add_css_class("circular");
    let scan_spinner = gtk::Spinner::new();
    scan_actions.append(&scan_button);
    scan_actions.append(&folder_button);
    scan_actions.append(&scan_spinner);
    scan_card.root.append(&scan_actions);

    let net_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    net_actions.set_margin_top(10);
    let ports_button = gtk::Button::with_label("Open ports");
    ports_button.add_css_class("pill");
    net_actions.append(&ports_button);
    net_card.root.append(&net_actions);

    let ai_actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    ai_actions.set_margin_top(10);
    let ai_button = gtk::Button::with_label("Ask Claude");
    ai_button.add_css_class("pill");
    ai_actions.append(&ai_button);
    ai_card.root.append(&ai_actions);

    cards.append(&scan_card.root);
    cards.append(&net_card.root);
    cards.append(&ai_card.root);

    // Detail pages
    let stack = adw::ViewStack::new();
    let findings = boxed_list();
    let ports = boxed_list();
    let connections = boxed_list();
    stack.add_titled_with_icon(
        &page(&findings),
        Some("findings"),
        "Findings",
        "foil-finding-symbolic",
    );
    stack.add_titled_with_icon(
        &page(&ports),
        Some("ports"),
        "Open ports",
        "foil-port-symbolic",
    );
    stack.add_titled_with_icon(
        &page(&connections),
        Some("connections"),
        "Connections",
        "foil-connections-symbolic",
    );

    let ai_box = gtk::Box::new(gtk::Orientation::Vertical, 10);
    ai_box.add_css_class("card");
    ai_box.add_css_class("foil-ai");
    ai_box.set_valign(gtk::Align::Start);
    let ai_spinner = gtk::Spinner::new();
    ai_spinner.set_halign(gtk::Align::Start);
    let ai_text = label(
        "Ask Claude for a second opinion on the whole dashboard, a finding or an open port.",
        &[],
    );
    ai_text.set_selectable(true);
    ai_text.set_use_markup(false);
    let ai_note = label(
        &format!(
            "Only metadata is sent (paths, signature names, hashes, ports, process names), never file contents. Model: {}.",
            ai::MODEL
        ),
        &["foil-card-detail"],
    );
    ai_box.append(&ai_spinner);
    ai_box.append(&ai_text);
    ai_box.append(&ai_note);
    stack.add_titled_with_icon(&page(&ai_box), Some("ai"), "Claude", "foil-spark-symbolic");

    let switcher = adw::ViewSwitcher::builder()
        .stack(&stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();
    switcher.set_halign(gtk::Align::Start);

    let body = gtk::Box::new(gtk::Orientation::Vertical, 18);
    body.set_margin_start(28);
    body.set_margin_end(28);
    body.set_margin_bottom(28);
    body.append(&hero);
    body.append(&cards);
    body.append(&switcher);
    body.append(&stack);

    let clamp = adw::Clamp::builder()
        .maximum_size(1200)
        .child(&body)
        .build();
    let scroller = gtk::ScrolledWindow::builder()
        .child(&clamp)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .build();
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&scroller));
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(&toasts));
    window.set_content(Some(&toolbar));

    let ui = Rc::new(Ui {
        window,
        badge,
        badge_icon,
        headline,
        subline,
        scan_card,
        net_card,
        ai_card,
        scan_button: scan_button.clone(),
        scan_spinner,
        stack,
        findings,
        ports,
        connections,
        ai_text,
        ai_spinner,
        ai_note,
        toasts,
        css,
        engine: Cell::new(None),
        report: RefCell::new(scan::load_report()),
        net: RefCell::new(net::Snapshot::default()),
        net_key: RefCell::new(String::new()),
        scanning: Cell::new(false),
        _monitors: RefCell::new(Vec::new()),
    });

    apply_theme(&ui);
    watch_theme(&ui);

    scan_button.connect_clicked(glib::clone!(
        #[weak]
        ui,
        move |_| start_scan(&ui, None)
    ));
    folder_button.connect_clicked(glib::clone!(
        #[weak]
        ui,
        move |_| pick_folder(&ui)
    ));
    ports_button.connect_clicked(glib::clone!(
        #[weak]
        ui,
        move |_| ui.stack.set_visible_child_name("ports")
    ));
    ai_button.connect_clicked(glib::clone!(
        #[weak]
        ui,
        move |_| ask_overview(&ui)
    ));
    refresh.connect_clicked(glib::clone!(
        #[weak]
        ui,
        move |_| refresh_all(&ui)
    ));

    let shortcuts = gtk::ShortcutController::new();
    shortcuts.set_scope(gtk::ShortcutScope::Global);
    let add = |trigger: &str, f: Box<dyn Fn()>| {
        shortcuts.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string(trigger),
            Some(gtk::CallbackAction::new(move |_, _| {
                f();
                glib::Propagation::Stop
            })),
        ));
    };
    let u = Rc::downgrade(&ui);
    add(
        "<Control>r",
        Box::new(move || {
            if let Some(u) = u.upgrade() {
                refresh_all(&u)
            }
        }),
    );
    let u = Rc::downgrade(&ui);
    add(
        "<Control>s",
        Box::new(move || {
            if let Some(u) = u.upgrade() {
                start_scan(&u, None)
            }
        }),
    );
    let u = Rc::downgrade(&ui);
    add(
        "<Control>e",
        Box::new(move || {
            if let Some(u) = u.upgrade() {
                ask_overview(&u)
            }
        }),
    );
    let u = Rc::downgrade(&ui);
    add(
        "<Control>q",
        Box::new(move || {
            if let Some(u) = u.upgrade() {
                u.window.close()
            }
        }),
    );
    ui.window.add_controller(shortcuts);

    refresh_all(&ui);
    glib::timeout_add_seconds_local(
        3,
        glib::clone!(
            #[weak]
            ui,
            #[upgrade_or]
            glib::ControlFlow::Break,
            move || {
                refresh_network(&ui);
                glib::ControlFlow::Continue
            }
        ),
    );
    ui
}

// ---------------------------------------------------------------- theme

fn apply_theme(ui: &Ui) {
    let (palette, _) = theme::load_active();
    let css_vars = gtk::minor_version() >= 16;
    ui.css
        .load_from_string(&palette.to_css(theme::omarchy_font().as_deref(), css_vars));
    adw::StyleManager::default().set_color_scheme(if palette.dark {
        adw::ColorScheme::ForceDark
    } else {
        adw::ColorScheme::ForceLight
    });
}

fn watch_theme(ui: &Rc<Ui>) {
    let pending = Rc::new(Cell::new(false));
    for dir in theme::watch_dirs() {
        let Ok(monitor) = gio::File::for_path(&dir)
            .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        else {
            continue;
        };
        let weak = Rc::downgrade(ui);
        let pending = pending.clone();
        monitor.connect_changed(move |_, _, _, _| {
            if pending.replace(true) {
                return;
            }
            let weak = weak.clone();
            let pending = pending.clone();
            // Omarchy swaps the whole theme directory; wait for it to settle.
            glib::timeout_add_local_once(std::time::Duration::from_millis(300), move || {
                pending.set(false);
                if let Some(ui) = weak.upgrade() {
                    apply_theme(&ui);
                }
            });
        });
        ui._monitors.borrow_mut().push(monitor);
    }
}

// ---------------------------------------------------------------- refresh

fn refresh_all(ui: &Rc<Ui>) {
    ui.engine.set(scan::detect_engine());
    *ui.net_key.borrow_mut() = String::new();
    refresh_network(ui);
    render_scan(ui);
    render_ai_card(ui);
}

fn render_verdict(ui: &Ui) {
    let report = ui.report.borrow();
    let v = status::evaluate(
        ui.engine.get(),
        scan::signature_age(),
        report.as_ref(),
        &ui.net.borrow(),
        scan::now(),
    );
    ui.headline.set_label(v.headline);
    ui.subline.set_label(&v.subline());
    set_level(&ui.badge, v.level);
    ui.badge_icon.set_icon_name(Some(match v.level {
        status::Level::Ok => "foil-shield-ok-symbolic",
        status::Level::Warn => "foil-shield-warn-symbolic",
        status::Level::Bad => "foil-shield-bad-symbolic",
    }));
}

fn render_scan(ui: &Rc<Ui>) {
    let report = ui.report.borrow().clone();
    let card = &ui.scan_card;
    let sig = scan::signature_age();
    let sig_text = match sig {
        Some(a) => format!("Signatures {}", status::human_age(a)),
        None => "No signatures found".into(),
    };
    let engine = ui
        .engine
        .get()
        .map(|e| e.label())
        .unwrap_or("ClamAV missing");
    if ui.scanning.get() {
        card.value.set_label("Scanning…");
        set_level(&card.dot, status::Level::Warn);
    } else {
        match &report {
            None => {
                card.value.set_label("Not scanned yet");
                set_level(&card.dot, status::Level::Warn);
            }
            Some(r) => {
                let open = r.findings.iter().filter(|f| !f.quarantined).count();
                let (text, level) = match r.outcome {
                    scan::Outcome::Failed => ("Scan failed".to_string(), status::Level::Warn),
                    _ if open > 0 => (
                        format!("{open} threat{}", if open == 1 { "" } else { "s" }),
                        status::Level::Bad,
                    ),
                    scan::Outcome::Infected => ("Threats quarantined".into(), status::Level::Ok),
                    scan::Outcome::Clean => ("Clean".into(), status::Level::Ok),
                };
                card.value.set_label(&text);
                set_level(&card.dot, level);
            }
        }
    }
    let last = report
        .as_ref()
        .map(|r| {
            format!(
                "Last scan {} · {}",
                status::human_age(std::time::Duration::from_secs(
                    scan::now().saturating_sub(r.time)
                )),
                short_paths(&r.paths)
            )
        })
        .unwrap_or_else(|| "Scans Downloads, Documents, Desktop and autostart".into());
    card.detail
        .set_label(&format!("{last}\n{sig_text} · {engine}"));

    clear(&ui.findings);
    match &report {
        None => ui.findings.append(&placeholder_row(
            "No scan yet",
            "Press Scan now (Ctrl+S) to check your files.",
        )),
        Some(r) => {
            if r.findings.is_empty() {
                ui.findings.append(&placeholder_row(
                    "Nothing found",
                    &format!("{} scanned these folders: {}", r.engine, r.paths.join(", ")),
                ));
            }
            for (i, f) in r.findings.iter().enumerate() {
                ui.findings.append(&finding_row(ui, i, f));
            }
            for e in r.errors.iter().take(20) {
                let row = placeholder_row("Could not scan", e);
                ui.findings.append(&row);
            }
        }
    }
    render_verdict(ui);
}

fn short_paths(paths: &[String]) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let short: Vec<String> = paths.iter().map(|p| p.replacen(&home, "~", 1)).collect();
    match short.len() {
        0 => "no folders".into(),
        1..=2 => short.join(", "),
        n => format!("{}, {} +{}", short[0], short[1], n - 2),
    }
}

fn finding_row(ui: &Rc<Ui>, index: usize, f: &scan::Finding) -> adw::ActionRow {
    let name = std::path::Path::new(&f.path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(&name))
        .subtitle(glib::markup_escape_text(&format!(
            "{} · {}",
            f.signature, f.path
        )))
        .build();
    let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    dot.add_css_class("foil-dot");
    dot.set_valign(gtk::Align::Center);
    set_level(
        &dot,
        if f.quarantined {
            status::Level::Ok
        } else {
            status::Level::Bad
        },
    );
    row.add_prefix(&dot);

    let explain = gtk::Button::with_label("Explain");
    explain.set_valign(gtk::Align::Center);
    explain.add_css_class("flat");
    let finding = f.clone();
    explain.connect_clicked(glib::clone!(
        #[weak]
        ui,
        move |_| {
            let f = finding.clone();
            ask(&ui, format!("About {}", f.signature), move || {
                ai::ask(&ai::Topic::Finding { finding: &f })
            });
        }
    ));
    row.add_suffix(&explain);

    if f.quarantined {
        row.add_suffix(&label("Quarantined", &["foil-ok"]));
    } else {
        let q = gtk::Button::with_label("Quarantine");
        q.set_valign(gtk::Align::Center);
        q.add_css_class("destructive-action");
        q.connect_clicked(glib::clone!(
            #[weak]
            ui,
            move |_| confirm_quarantine(&ui, index)
        ));
        row.add_suffix(&q);
    }
    row
}

fn confirm_quarantine(ui: &Rc<Ui>, index: usize) {
    let Some(f) = ui
        .report
        .borrow()
        .as_ref()
        .and_then(|r| r.findings.get(index).cloned())
    else {
        return;
    };
    let dialog = adw::AlertDialog::new(
        Some("Move to quarantine?"),
        Some(&format!(
            "{}\n\nFoil moves this file to ~/.local/share/foil/quarantine and makes it read-only and non-executable.",
            f.path
        )),
    );
    dialog.add_response("cancel", "Cancel");
    dialog.add_response("quarantine", "Quarantine");
    dialog.set_response_appearance("quarantine", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    dialog.connect_response(
        None,
        glib::clone!(
            #[weak]
            ui,
            move |_, response| {
                if response != "quarantine" {
                    return;
                }
                match scan::quarantine(std::path::Path::new(&f.path)) {
                    Ok(dest) => {
                        if let Some(r) = ui.report.borrow_mut().as_mut() {
                            if let Some(item) = r.findings.get_mut(index) {
                                item.quarantined = true;
                            }
                            let _ = scan::save_report(r);
                        }
                        toast(&ui, &format!("Quarantined as {}", dest.display()));
                    }
                    Err(e) => toast(&ui, &format!("Could not quarantine: {e}")),
                }
                render_scan(&ui);
            }
        ),
    );
    dialog.present(Some(&ui.window));
}

fn toast(ui: &Ui, text: &str) {
    ui.toasts
        .add_toast(adw::Toast::new(&glib::markup_escape_text(text)));
}

// ---------------------------------------------------------------- scanning

fn pick_folder(ui: &Rc<Ui>) {
    let dialog = gtk::FileDialog::builder()
        .title("Scan a folder")
        .modal(true)
        .build();
    dialog.select_folder(
        Some(&ui.window),
        gio::Cancellable::NONE,
        glib::clone!(
            #[weak]
            ui,
            move |res| {
                if let Ok(folder) = res
                    && let Some(path) = folder.path()
                {
                    start_scan(&ui, Some(vec![path]));
                }
            }
        ),
    );
}

fn start_scan(ui: &Rc<Ui>, targets: Option<Vec<PathBuf>>) {
    if ui.scanning.replace(true) {
        return;
    }
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let targets = targets.unwrap_or_else(|| scan::default_targets(&home));
    ui.scan_button.set_sensitive(false);
    ui.scan_spinner.start();
    ui.stack.set_visible_child_name("findings");
    render_scan(ui);
    let ui = ui.clone();
    glib::spawn_future_local(async move {
        let report = gio::spawn_blocking(move || scan::run(&targets))
            .await
            .unwrap_or_else(|_| scan::ScanReport {
                time: scan::now(),
                paths: vec![],
                engine: "none".into(),
                outcome: scan::Outcome::Failed,
                findings: vec![],
                errors: vec!["The scanner crashed".into()],
                duration_ms: 0,
            });
        let _ = scan::save_report(&report);
        let msg = match report.outcome {
            scan::Outcome::Clean => {
                format!("Scan clean ({:.1} s)", report.duration_ms as f64 / 1000.0)
            }
            scan::Outcome::Infected => format!("{} threat(s) found", report.findings.len()),
            scan::Outcome::Failed => "Scan failed, see Findings".into(),
        };
        *ui.report.borrow_mut() = Some(report);
        ui.scanning.set(false);
        ui.scan_button.set_sensitive(true);
        ui.scan_spinner.stop();
        render_scan(&ui);
        toast(&ui, &msg);
    });
}

// ---------------------------------------------------------------- network

fn refresh_network(ui: &Rc<Ui>) {
    let snap = net::snapshot();
    let key: String = snap
        .sockets
        .iter()
        .filter(|s| s.is_listening() || s.is_established())
        .map(|s| {
            format!(
                "{}{}{}{}{:?};",
                s.inode, s.local_port, s.remote_port, s.state, s.pid
            )
        })
        .collect();
    let changed = *ui.net_key.borrow() != key;
    *ui.net.borrow_mut() = snap;
    if !changed {
        return;
    }
    *ui.net_key.borrow_mut() = key;
    let snap = ui.net.borrow();

    let listening = snap.listening().count();
    let exposed = snap.exposed().count();
    let established = snap.established().count();
    ui.net_card.value.set_label(&if exposed == 0 {
        "No open ports".to_string()
    } else {
        format!("{exposed} open port{}", if exposed == 1 { "" } else { "s" })
    });
    set_level(
        &ui.net_card.dot,
        if exposed == 0 {
            status::Level::Ok
        } else {
            status::Level::Warn
        },
    );
    let mut procs: Vec<String> = snap
        .established()
        .filter_map(|s| s.process.clone())
        .collect();
    procs.sort();
    procs.dedup();
    let top = procs.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    ui.net_card.detail.set_label(&format!(
        "{listening} listening ({} local only)\n{established} active connection{}{}",
        listening - exposed,
        if established == 1 { "" } else { "s" },
        if top.is_empty() {
            String::new()
        } else {
            format!(" · {top}")
        }
    ));

    clear(&ui.ports);
    let mut any = false;
    for s in snap.listening() {
        any = true;
        ui.ports.append(&socket_row(ui, s, true));
    }
    if !any {
        ui.ports.append(&placeholder_row(
            "Nothing is listening",
            "No program accepts incoming connections.",
        ));
    }
    clear(&ui.connections);
    let mut any = false;
    for s in snap.established() {
        any = true;
        ui.connections.append(&socket_row(ui, s, false));
    }
    if !any {
        ui.connections
            .append(&placeholder_row("No active connections", ""));
    }
    drop(snap);
    render_verdict(ui);
}

fn socket_row(ui: &Rc<Ui>, s: &net::Socket, listening: bool) -> adw::ActionRow {
    let local = net::fmt_addr(&s.local, s.local_port);
    let (title, subtitle) = if listening {
        let reach = if s.is_exposed() {
            "open to the network"
        } else {
            "this computer only"
        };
        (
            s.process_label(),
            format!("{} {local} · {reach}", s.proto.label()),
        )
    } else {
        (
            s.process_label(),
            format!("{local} → {}", net::fmt_addr(&s.remote, s.remote_port)),
        )
    };
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(&title))
        .subtitle(glib::markup_escape_text(&subtitle))
        .build();
    row.add_css_class("foil-mono");
    let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    dot.add_css_class("foil-dot");
    dot.set_valign(gtk::Align::Center);
    set_level(
        &dot,
        if s.is_exposed() {
            status::Level::Warn
        } else {
            status::Level::Ok
        },
    );
    row.add_prefix(&dot);
    let explain = gtk::Button::with_label("Explain");
    explain.set_valign(gtk::Align::Center);
    explain.add_css_class("flat");
    let socket = s.clone();
    explain.connect_clicked(glib::clone!(
        #[weak]
        ui,
        move |_| {
            let s = socket.clone();
            ask(
                &ui,
                format!("About {}", net::fmt_addr(&s.local, s.local_port)),
                move || ai::ask(&ai::Topic::Socket { socket: &s }),
            );
        }
    ));
    row.add_suffix(&explain);
    row
}

// ---------------------------------------------------------------- AI

fn render_ai_card(ui: &Ui) {
    match ai::backend() {
        Ok(ai::Backend::Api(source)) => {
            ui.ai_card.value.set_label("Claude ready");
            ui.ai_card.detail.set_label(&format!(
                "Opus 5.5 explains findings and ports, right here.\nKey from {}",
                source.label()
            ));
            set_level(&ui.ai_card.dot, status::Level::Ok);
        }
        Ok(ai::Backend::OmarchyAgent) => {
            ui.ai_card.value.set_label("Claude via agent");
            ui.ai_card.detail.set_label(
                "Questions open in your Omarchy agent.\nAdd an API key to get answers inside Foil.",
            );
            set_level(&ui.ai_card.dot, status::Level::Ok);
        }
        Err(_) => {
            ui.ai_card.value.set_label("Not connected");
            ui.ai_card
                .detail
                .set_label("Set ANTHROPIC_API_KEY or run `ant auth login`.");
            set_level(&ui.ai_card.dot, status::Level::Warn);
        }
    }
}

fn ask_overview(ui: &Rc<Ui>) {
    let report = ui.report.borrow().clone();
    let net = ui.net.borrow().clone();
    let sig = scan::signature_age().map(|d| d.as_secs() / 3600);
    ask(ui, "Second opinion on this computer".into(), move || {
        ai::ask(&ai::Topic::Overview {
            scan: report.as_ref(),
            net: &net,
            signature_age_hours: sig,
        })
    });
}

fn ask(ui: &Rc<Ui>, title: String, f: impl FnOnce() -> Result<String, String> + Send + 'static) {
    ui.stack.set_visible_child_name("ai");
    ui.ai_spinner.start();
    ui.ai_text.set_label(&format!("{title}…"));
    let ui = ui.clone();
    glib::spawn_future_local(async move {
        let result = gio::spawn_blocking(f)
            .await
            .unwrap_or_else(|_| Err("The request crashed".into()));
        ui.ai_spinner.stop();
        match result {
            Ok(text) => {
                ui.ai_text.set_use_markup(true);
                ui.ai_text.set_markup(&format!(
                    "<b>{}</b>\n\n{}",
                    glib::markup_escape_text(&title),
                    markdown_to_pango(&text)
                ));
            }
            Err(e) => {
                ui.ai_text.set_use_markup(false);
                ui.ai_text.set_label(&e);
            }
        }
        let _ = &ui.ai_note;
    });
}

/// Minimal Markdown → Pango markup: escapes everything, then renders
/// **bold**, `code`, headings and bullets.
pub fn markdown_to_pango(md: &str) -> String {
    let mut out = Vec::new();
    for line in md.lines() {
        let trimmed = line.trim_start();
        let (prefix, rest) = if let Some(r) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            ("  •  ", r)
        } else if let Some(r) = trimmed
            .trim_start_matches('#')
            .strip_prefix(' ')
            .filter(|_| trimmed.starts_with('#'))
        {
            out.push(format!("<b>{}</b>", inline(r)));
            continue;
        } else {
            ("", line)
        };
        out.push(format!("{prefix}{}", inline(rest)));
    }
    out.join("\n")
}

fn inline(s: &str) -> String {
    let escaped = glib::markup_escape_text(s).to_string();
    let mut result = String::new();
    let mut bold = false;
    let mut code = false;
    let mut chars = escaped.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '`' {
            result.push_str(if code { "</tt>" } else { "<tt>" });
            code = !code;
        } else if c == '*' && chars.peek() == Some(&'*') && !code {
            chars.next();
            result.push_str(if bold { "</b>" } else { "<b>" });
            bold = !bold;
        } else {
            result.push(c);
        }
    }
    if code {
        result.push_str("</tt>");
    }
    if bold {
        result.push_str("</b>");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_is_escaped_and_rendered() {
        let out = markdown_to_pango("# Verdict\n- **Act now**: run `rm <x>` & go\nplain");
        assert_eq!(
            out,
            "<b>Verdict</b>\n  •  <b>Act now</b>: run <tt>rm &lt;x&gt;</tt> &amp; go\nplain"
        );
    }

    #[test]
    fn unbalanced_markup_is_closed() {
        assert_eq!(
            markdown_to_pango("**open `code"),
            "<b>open <tt>code</tt></b>"
        );
    }
}
