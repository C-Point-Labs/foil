//! Foil: security at a glance for Omarchy.

mod ai;
mod expected;
mod firewall;
mod folders;
mod geo;
mod history;
mod icons;
mod land;
mod live;
mod model;
mod net;
mod protect;
mod quarantine;
mod scan;
mod scan_cache;
mod settings;
mod setup;
mod status;
mod theme;
mod ui;

const HELP: &str = "Foil: security at a glance for Omarchy

Usage:
  foil                 Open the dashboard
  foil --self-check    Print what Foil sees, without a window (exit 1 if not protected)
  foil --scan [--full] [PATH…]
                       Scan PATHs (default: the folders in Foil's list, as \"Scan now\")
                       and save the result for the dashboard (exit 1 if infected).
                       Files found clean before and unchanged since are skipped;
                       --full scans everything again
  foil --geoip         Download or refresh the DB-IP city database for the map
  foil --firewall      Show what the firewall does and what Foil changed in it
  foil --block [--keep] ADDRESS|PORT/PROTO…
                       Block an address or close a port (until restart, or --keep);
                       shows the rule, then asks for your password
  foil --unblock ADDRESS|PORT/PROTO… | --all
                       Remove blocks Foil added
  foil --version
";

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => {
            let code = ui::run();
            if code == gtk::glib::ExitCode::SUCCESS {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            }
        }
        Some("--self-check") => self_check(),
        Some("--scan") => scan_cli(&args[1..]),
        Some("--geoip") => geoip_cli(),
        Some("--firewall" | "--block" | "--unblock") => firewall::cli(&args),
        Some("--version") => {
            println!("foil {}", env!("CARGO_PKG_VERSION"));
            std::process::ExitCode::SUCCESS
        }
        Some("-h" | "--help") => {
            print!("{HELP}");
            std::process::ExitCode::SUCCESS
        }
        Some(other) => {
            eprint!("foil: unknown option {other}\n\n{HELP}");
            std::process::ExitCode::from(3)
        }
    }
}

/// Headless status report: used by the smoke test and handy in a terminal.
fn self_check() -> std::process::ExitCode {
    let (palette, theme_dir) = theme::load_active();
    let engine = scan::detect_engine();
    let snap = net::snapshot();
    let report = scan::load_report();
    // The same verdict as the window's, the firewall included.
    let mut verdict = status::evaluate(
        engine,
        scan::signature_age(),
        report.as_ref(),
        &snap,
        firewall::read().status,
        scan::now(),
    );
    // The map is optional: offered, never counted.
    verdict.checks.extend(status::map_check(&geo::db_state()));
    println!("verdict:  {} ({:?})", verdict.headline, verdict.level);
    for line in status::report(&verdict) {
        println!("{line}");
    }
    println!(
        "theme:    {} (accent {}, {})",
        theme_dir
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| "built-in default".into()),
        palette.accent,
        if palette.dark { "dark" } else { "light" }
    );
    println!(
        "scanner:  {}",
        match engine {
            Some(scan::Engine::Daemon) => "ClamAV, the fast scanner",
            Some(scan::Engine::Standalone) => "ClamAV, the slower scanner",
            None => "none",
        }
    );
    println!(
        "network:  {} listening, {} open to the network, {} established",
        snap.listening().count(),
        snap.exposed().count(),
        snap.established().count()
    );
    let held: std::collections::BTreeSet<_> = snap
        .exposed()
        .map(|s| (s.local_port, s.process_label()))
        .collect();
    for (port, by) in held {
        println!("  open:   {port} {by}");
    }
    for line in live::facts() {
        println!("{line}");
    }
    for line in firewall::facts(&snap) {
        println!("{line}");
    }
    for line in ai::describe_agents() {
        println!("{line}");
    }
    if verdict.level == status::Level::Ok {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}

/// `foil --geoip`: the same download the window offers.
fn geoip_cli() -> std::process::ExitCode {
    use std::io::Write;
    println!("Downloading the DB-IP city database from db-ip.com");
    let last = std::sync::Mutex::new(u64::MAX);
    let result = geo::download(
        &|p| {
            let mb = p.received / 1_000_000;
            let mut l = last.lock().unwrap_or_else(|e| e.into_inner());
            if *l != mb {
                *l = mb;
                match p.fraction() {
                    Some(f) => print!("\r  {mb} MB ({:.0}%)", f * 100.0),
                    None => print!("\r  {mb} MB"),
                }
                let _ = std::io::stdout().flush();
            }
        },
        &std::sync::atomic::AtomicBool::new(false),
    );
    println!();
    match result {
        Ok(path) => {
            println!("Installed {} (checksum verified).", path.display());
            println!("IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0.");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("foil: {e}");
            std::process::ExitCode::from(2)
        }
    }
}

fn scan_cli(args: &[String]) -> std::process::ExitCode {
    use std::io::{IsTerminal, Write};
    // The same action as the window's "Scan now" / "Scan everything again".
    let action = model::Action::scan_from_args(args);
    let Some((paths, full)) = action.scan_request() else {
        unreachable!("always a scan")
    };
    let home = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let targets: Vec<std::path::PathBuf> = if paths.is_empty() {
        // The same folders as "Scan now" in the window.
        let (saved, problem) = folders::Saved::load(&folders::list_path());
        if let Some(p) = problem {
            eprintln!("foil: {p}");
        }
        saved.targets(&home).into_iter().map(|t| t.path).collect()
    } else {
        paths.iter().map(std::path::PathBuf::from).collect()
    };
    // One line that updates itself, only on a terminal.
    let tty = std::io::stdout().is_terminal();
    let report = scan::run(&targets, full, &|p| {
        if tty {
            print!("\r\x1b[2K{}", p.line());
            let _ = std::io::stdout().flush();
        }
    });
    if tty {
        print!("\r\x1b[2K");
    }
    if let Err(e) = scan::save_report(&report) {
        eprintln!("foil: could not save the result: {e}");
    }
    if settings::current().keep_history {
        // A window that is open picks this up through `History::refresh`.
        let _ = history::History::open_default().record_report(&report);
    }
    for f in &report.findings {
        println!("FOUND  {}  {}", f.signature, f.path);
    }
    for e in &report.errors {
        eprintln!("error  {e}");
    }
    for w in report.warnings.sentences() {
        eprintln!("note   {w}");
    }
    let total: u64 = report.folders.iter().map(|f| f.files).sum();
    println!(
        "{:?} with {} in {:.1} s: {}{}, {} finding(s)",
        report.outcome,
        match report.engine.as_str() {
            "clamd" => "ClamAV's fast scanner",
            "clamscan" => "ClamAV's slower scanner",
            other => other,
        },
        report.duration_ms as f64 / 1000.0,
        scan::files(total),
        match report.warnings.unchanged {
            0 => String::new(),
            n => format!(", {} unchanged since the last scan", scan::thousands(n)),
        },
        report.findings.len()
    );
    match report.outcome {
        scan::Outcome::Clean => std::process::ExitCode::SUCCESS,
        scan::Outcome::Infected => std::process::ExitCode::from(1),
        scan::Outcome::Failed => std::process::ExitCode::from(2),
    }
}
