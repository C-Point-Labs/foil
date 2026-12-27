//! Foil: security at a glance for Omarchy.

// A reader that stops reading (`| head`, `| grep -q`) must not end Foil with
// a panic, and names from outside must not steer the terminal: everything
// printed goes through `headless`.
#![cfg_attr(not(test), deny(clippy::print_stdout))]

mod activity;
mod ai;
mod beacon;
mod clam;
mod desk;
mod expected;
mod files;
mod firewall;
mod folders;
mod geo;
mod headless;
mod history;
mod icons;
mod integrate;
mod land;
mod live;
mod memory;
mod model;
mod net;
mod no_threat;
mod outbound;
mod pause;
mod procs;
mod protect;
mod quarantine;
mod scan;
mod scan_cache;
mod settings;
mod setup;
mod skipped;
mod sockets;
mod status;
mod steam;
mod theme;
mod ui;
mod uninstall;
mod unit;
mod update;
mod watch;

const HELP: &str = "Foil: security at a glance for Omarchy

Usage:
  foil                 Open the dashboard
  foil --show [PAGE]   Open the dashboard, or bring the open one forward, on a page:
                       activity (what Foil did), coverage (what Foil checks and what
                       it does not), folder:PATH, port:KEY or check:NAME
  foil --status [--json]
                       One line on whether this computer is protected (exit 1 if not);
                       --json prints what the mark in the bar reads
  foil --activity [N]  What Foil did, newest first: the last 20 entries, or N
  foil --self-check    Print what Foil sees, without a window (exit 1 if not protected)
  foil --scan [--full] [PATH…]
                       Scan PATHs (default: the folders in Foil's list, as \"Scan now\")
                       and save the result for the dashboard (exit 1 if infected,
                       2 if not every file was scanned). Files found clean
                       before and unchanged since are skipped; --full scans
                       everything again
  foil --scan-list     Scan the folders in Foil's list in the background and tell how it
                       went in a desktop notification
  foil --menu PATH…    Scan PATHs as \"Scan With Foil\" in the file manager does and tell
                       how it went in a desktop notification (exit 1 if infected)
  foil --watch on|off|status
                       The background watch: checks files as they arrive, games Steam
                       installs or updates, and your folders once a day
  foil --watch         Run the background watch here until it is stopped, as its
                       service does
  foil --watch pause|resume
                       Pause those checks (for a game, say) until you resume them; what
                       came in meanwhile is checked then
  foil --integrate [remove] [--no-menu] [--no-bar] [--no-watch]
                       Add \"Scan With Foil\" to the file manager, the mark to Omarchy's
                       bar, and start the background watch (bin/install runs this);
                       remove takes all three away
  foil --geoip         Download or refresh the DB-IP city database for the map
  foil --firewall      Show what the firewall does and what Foil changed in it
  foil --block [--keep] ADDRESS|PORT/PROTO…
                       Block an address or close a port (until restart, or --keep);
                       shows the rule, then asks for your password
  foil --unblock ADDRESS|PORT/PROTO… | --all
                       Remove blocks Foil added
  foil --processes [--all] [--json]
                       The running programs Foil finds suspicious, and why;
                       exit 1 when one is
  foil --update [--force]
                       Get the newest Foil from GitHub, build and install it;
                       nothing is built when this one is the newest
  foil --uninstall [--purge | --keep-data | --delete=WHAT,…]
                       Remove Foil, its place in the desktop and its firewall
                       helper. Asks about your settings, history and quarantine;
                       --purge deletes them, --keep-data keeps them, --delete
                       deletes what it names: settings, history, quarantine, map
  foil --version

Exit codes: 0 for a good answer, 1 for a bad one (as above), 2 when it could not
be done, 3 when a word on the command line is not one Foil knows.
";

/// The exit code for a command line Foil does not understand.
pub const WRONG_USE: u8 = 3;

/// What is wrong with a command line, if anything: a word that would
/// otherwise be passed over in silence, or handed on to a script that takes
/// it for something else. Commands not named here look at their own words.
/// `there` says whether a file is.
fn misuse(args: &[String], there: &dyn Fn(&str) -> bool) -> Option<String> {
    let (verb, rest) = args.split_first()?;
    let takes: &[&str] = match verb.as_str() {
        "--status" => &["--json"],
        "--processes" => &["--all", "--json"],
        "--update" => &["--force"],
        // `--window` is how Foil's window runs it (`uninstall::remove`).
        "--uninstall" => {
            let what: Vec<&String> = rest.iter().filter(|a| *a != "--window").collect();
            let known = |a: &str| {
                matches!(a, "--purge" | "--keep-data")
                    || a.strip_prefix("--delete=")
                        .is_some_and(|names| names.split(',').all(uninstall::known))
            };
            return if let Some(odd) = what.iter().find(|a| !known(a)) {
                Some(format!(
                    "--uninstall takes --purge, --keep-data or --delete=settings,history,quarantine,map, not {odd}"
                ))
            } else if what.len() > 1 {
                Some("--uninstall takes --purge, --keep-data or --delete=…, one of them".into())
            } else {
                None
            };
        }
        "--self-check" | "--geoip" | "--version" | "--update-check" | "--update-steps" | "-h"
        | "--help" => &[],
        "--activity" | "--watch" => {
            let extra = rest.get(1)?;
            return Some(format!("{verb} takes one word, not also {extra}"));
        }
        // Paths, and after "--" nothing else.
        "--scan" | "--menu" => {
            let odd = rest.iter().take_while(|a| *a != "--").find(|a| {
                a.starts_with('-') && !(verb == "--scan" && *a == "--full") && !there(a)
            })?;
            return Some(format!(
                "{verb} does not know {odd} (a file of that name: ./{odd})"
            ));
        }
        "--show" => {
            let odd = rest.iter().find(|a| a.starts_with('-') && *a != "--here")?;
            return Some(format!("--show takes a page, not {odd}"));
        }
        _ => return None,
    };
    let odd = rest.iter().find(|a| !takes.contains(&a.as_str()))?;
    Some(match takes {
        [] => format!("{verb} takes nothing more, not {odd}"),
        _ => format!("{verb} takes {}, not {odd}", takes.join(" or ")),
    })
}

/// The words after `--scan` or `--menu`, without the "--" that ends the
/// options; what comes after it is a file, whatever it is called.
fn path_args(raw: &[std::ffi::OsString]) -> Vec<std::ffi::OsString> {
    let at = raw.iter().position(|a| a == "--").unwrap_or(raw.len());
    let mut out = raw[..at].to_vec();
    for a in raw.iter().skip(at + 1) {
        out.push(if a.as_encoded_bytes().starts_with(b"-") {
            std::path::Path::new(".").join(a).into_os_string()
        } else {
            a.clone()
        });
    }
    out
}

fn main() -> std::process::ExitCode {
    memory::few_pools();
    // A file name need not be valid text: the names go on as they are, and
    // the words Foil itself reads as text.
    let raw: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let args: Vec<String> = raw
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if let Some(wrong) = misuse(&args, &|p| std::fs::symlink_metadata(p).is_ok()) {
        crate::err!("foil: {wrong}");
        return std::process::ExitCode::from(WRONG_USE);
    }
    match args.first().map(String::as_str) {
        None => window(None),
        Some("--show") => show_cli(&args[1..]),
        Some("--status") => beacon::cli(&args[1..]),
        Some("--activity") => activity_cli(&args[1..]),
        Some("--self-check") => self_check(),
        Some("--scan") => scan_cli(&path_args(&raw[1..])),
        Some("--menu") => files::menu_cli(&path_args(&raw[1..])),
        Some("--scan-list") => files::list_cli(&args[1..]),
        // What Folio runs as Foil's plugin; see `files`.
        Some("--folio") => files::folio_cli(&args[1..]),
        // Without a word after it: the watch itself, as its service runs it.
        Some("--watch") => watch::cli(&args[1..]),
        Some("--integrate") => integrate::cli(&args[1..]),
        Some("--geoip") => geoip_cli(),
        Some("--processes") => procs::cli(&args[1..]),
        Some("--firewall" | "--block" | "--unblock") => firewall::cli(&args),
        Some("--version") => {
            crate::out!("{}", version());
            std::process::ExitCode::SUCCESS
        }
        Some("--update") => script(include_str!("../bin/get"), &args[1..]),
        Some("--uninstall") => script(include_str!("../bin/install"), &args),
        // The update as the window runs it, a line per step: for checking
        // that path without a window.
        // The question the window asks GitHub, without a window.
        Some("--update-check") => match update::check() {
            Ok(None) => {
                crate::out!("newest");
                std::process::ExitCode::SUCCESS
            }
            Ok(Some(new)) => {
                match new.number {
                    Some(n) => crate::out!("newer: {n} ({})", new.commit),
                    None => crate::out!("newer: {}", new.commit),
                }
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                crate::err!("{e}");
                std::process::ExitCode::FAILURE
            }
        },
        Some("--update-steps") => match update::run(&|step| crate::out!("step: {step}")) {
            Ok(update::Outcome::Newest) => {
                crate::out!("newest");
                std::process::ExitCode::SUCCESS
            }
            Ok(update::Outcome::Installed { version, exe }) => {
                crate::out!("installed: {version} at {}", exe.display());
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                crate::err!("{e}");
                std::process::ExitCode::FAILURE
            }
        },
        Some("-h" | "--help") => {
            headless::raw(HELP);
            std::process::ExitCode::SUCCESS
        }
        Some(other) => {
            crate::err!("foil: unknown option {other}. foil --help lists what there is.");
            std::process::ExitCode::from(WRONG_USE)
        }
    }
}

/// "foil 0.1.0 (2b7f918e7252)": the version number, and the commit
/// `bin/install` built this Foil from. An update compares the commit in
/// brackets.
pub fn version() -> String {
    format!("foil {}", update::version())
}

/// Run one of the install scripts this Foil carries (`bin/get` to update,
/// `bin/install` to uninstall), so neither needs the source folder to be
/// anywhere. The script goes to a file only this user can read, in a folder
/// of its own, and takes this process's place with the terminal as it is.
fn script(text: &str, args: &[String]) -> std::process::ExitCode {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::process::CommandExt;
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(std::env::temp_dir);
    // bin/install steps to the folder above its own: give it one.
    let dir = base.join(format!("foil-script-{}", std::process::id()));
    let made = std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .and_then(|()| {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir.join("bin"))
        })
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(dir.join("bin/run"))
        })
        .and_then(|mut f| f.write_all(text.as_bytes()));
    if let Err(e) = made {
        crate::err!("foil: could not prepare the script: {e}");
        return std::process::ExitCode::FAILURE;
    }
    // Bash reads the whole of a script this small before it runs it, so
    // the script takes its own folder away first thing.
    let err = std::process::Command::new("/usr/bin/bash")
        .arg("-c")
        .arg(r#"script=$(cat "$1/bin/run") && rm -rf -- "$1" && shift && eval "$script""#)
        .arg("foil")
        .arg(&dir)
        .args(args)
        .exec();
    let _ = std::fs::remove_dir_all(&dir);
    crate::err!("foil: could not run the script: {err}");
    std::process::ExitCode::FAILURE
}

/// The window, in this process, on `page` when one is given.
fn window(page: Option<String>) -> std::process::ExitCode {
    if ui::run(page) == gtk::glib::ExitCode::SUCCESS {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

/// `foil --show [PAGE]`: the window on a page, from anywhere. It returns
/// at once: a window that is open comes forward, and a new one is started
/// as a program of the session, not of whoever asked (the bar, the file
/// manager, a notification). `--here` is how that program is started: the
/// window in this process.
fn show_cli(args: &[String]) -> std::process::ExitCode {
    let here = args.iter().any(|a| a == "--here");
    let mut pages = args.iter().filter(|a| *a != "--here");
    let page = pages.next().cloned().unwrap_or_default();
    if let Some(extra) = pages.next() {
        crate::err!("foil: --show takes one page, not also {extra}");
        return std::process::ExitCode::from(WRONG_USE);
    }
    if here {
        window(Some(page))
    } else if desk::open_window(&page) {
        std::process::ExitCode::SUCCESS
    } else {
        crate::err!("foil: could not open the window");
        std::process::ExitCode::from(2)
    }
}

/// `foil --activity [N]`: what Foil did, newest first, as the window
/// lists it.
fn activity_cli(args: &[String]) -> std::process::ExitCode {
    let n = match args.first().map(|a| a.parse::<usize>()) {
        None => 20,
        Some(Ok(n)) if n > 0 => n,
        Some(_) => {
            crate::err!("foil: --activity takes how many entries to show, 1 or more");
            return std::process::ExitCode::from(WRONG_USE);
        }
    };
    let entries = activity::recent(&activity::path(), n);
    let (home, now) = (headless::home(), scan::now());
    let mut lines = Vec::new();
    if entries.is_empty() {
        lines.push(
            if settings::current().keep_history {
                "Foil has not done anything yet."
            } else {
                "Foil keeps no record: History is off in its settings."
            }
            .to_string(),
        );
    }
    for e in entries {
        lines.push(format!(
            "{:<13} {}",
            activity::when(e.t, now),
            e.sentence(&home)
        ));
        if let activity::What::Scan(s) = &e.what {
            for line in s.details() {
                lines.push(format!("{:<13}   {line}", ""));
            }
        }
    }
    headless::say(&lines);
    std::process::ExitCode::SUCCESS
}

/// Headless status report: used by the smoke test and handy in a terminal.
fn self_check() -> std::process::ExitCode {
    let (palette, theme_dir) = theme::load_active();
    let engine = scan::detect_engine();
    let snap = net::snapshot();
    let report = scan::load_report();
    // The same verdict as the window's and the bar's, the firewall and the
    // background watch included.
    let mut verdict = beacon::verdict(&snap, report.as_ref(), &procs::latest());
    // The map is optional: offered, never counted.
    verdict.checks.extend(status::map_check(&geo::db_state()));
    crate::out!("verdict:  {} ({:?})", verdict.headline, verdict.level);
    for line in status::report(&verdict) {
        crate::out!("{line}");
    }
    crate::out!(
        "theme:    {} (accent {}, {})",
        theme_dir
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| "built-in default".into()),
        palette.accent,
        if palette.dark { "dark" } else { "light" }
    );
    crate::out!(
        "scanner:  {}",
        match engine {
            Some(scan::Engine::Daemon) => "ClamAV, the fast scanner",
            Some(scan::Engine::Standalone) => "ClamAV, the slower scanner",
            None => "none",
        }
    );
    crate::out!(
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
        crate::out!("  open:   {port} {by}");
    }
    for line in live::facts() {
        crate::out!("{line}");
    }
    for line in watch::facts().into_iter().chain(integrate::facts()) {
        crate::out!("{line}");
    }
    for line in firewall::facts(&snap) {
        crate::out!("{line}");
    }
    for line in ai::describe_agents() {
        crate::out!("{line}");
    }
    if verdict.level == status::Level::Ok {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}

/// `foil --geoip`: the same download the window offers.
fn geoip_cli() -> std::process::ExitCode {
    crate::out!("Downloading the DB-IP city database from db-ip.com");
    let last = std::sync::Mutex::new(u64::MAX);
    let result = geo::download(
        &|p| {
            let mb = p.received / 1_000_000;
            let mut l = last.lock().unwrap_or_else(|e| e.into_inner());
            if *l != mb {
                *l = mb;
                match p.fraction() {
                    Some(f) => headless::raw(&format!("\r  {mb} MB ({:.0}%)", f * 100.0)),
                    None => headless::raw(&format!("\r  {mb} MB")),
                }
            }
        },
        &std::sync::atomic::AtomicBool::new(false),
    );
    headless::raw("\n");
    match result {
        Ok(path) => {
            crate::out!("Installed {}.", path.display());
            crate::out!("IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0.");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            crate::err!("foil: {e}");
            std::process::ExitCode::from(2)
        }
    }
}

fn scan_cli(args: &[std::ffi::OsString]) -> std::process::ExitCode {
    use std::io::IsTerminal;
    // The same action as the window's "Scan now" / "Scan everything again".
    let words: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let action = model::Action::scan_from_args(&words);
    let Some((paths, full)) = action.scan_request() else {
        unreachable!("always a scan")
    };
    let scope = scan::Scope::of(paths);
    let targets: Vec<std::path::PathBuf> = if paths.is_empty() {
        // The same folders as "Scan now" in the window.
        let (targets, problem) = headless::listed();
        if let Some(p) = problem {
            crate::err!("foil: {p}");
        }
        targets
    } else {
        args.iter()
            .filter(|a| *a != "--full")
            .map(std::path::PathBuf::from)
            .collect()
    };
    // One line that updates itself, only on a terminal.
    let tty = std::io::stdout().is_terminal();
    let done = headless::scan(
        headless::Request {
            targets,
            full,
            scope,
            why: activity::Why::Asked,
            name: None,
        },
        &|p| {
            if tty {
                headless::raw(&format!("\r\x1b[2K{}", p.line()));
            }
        },
        &std::sync::atomic::AtomicBool::new(false),
    );
    if tty {
        headless::raw("\r\x1b[2K");
    }
    beacon::refresh();
    let report = done.report;
    if let Some(e) = done.save_error {
        crate::err!("foil: could not save the result: {e}");
    }
    for f in &report.findings {
        crate::out!("FOUND  {}  {}", f.signature, f.path);
    }
    // By name, so nobody has to guess what was not looked at.
    let w = &report.warnings;
    for p in w.unreadable.iter().chain(&w.oversized) {
        crate::out!("NOT SCANNED  {p}");
    }
    let unnamed = w.left_out() - (w.unreadable.len() + w.oversized.len()) as u64;
    if unnamed > 0 {
        crate::out!("NOT SCANNED  {} more", scan::files(unnamed));
    }
    for e in &report.errors {
        crate::err!("error  {e}");
    }
    for w in report.warnings.sentences() {
        crate::err!("note   {w}");
    }
    let total: u64 = report.folders.iter().map(|f| f.files).sum();
    headless::say(&[format!(
        "{:?} with {} in {:.1} s: {}{}{}, {} finding(s)",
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
        match w.left_out() {
            0 => String::new(),
            n => format!(", {} not scanned", scan::thousands(n)),
        },
        report.findings.len()
    )]);
    match report.outcome {
        scan::Outcome::Clean => std::process::ExitCode::SUCCESS,
        scan::Outcome::Infected => std::process::ExitCode::from(1),
        scan::Outcome::Incomplete | scan::Outcome::Failed => std::process::ExitCode::from(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrong(line: &str) -> bool {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        misuse(&args, &|p| p == "-there").is_some()
    }

    #[test]
    fn a_word_foil_does_not_know_is_never_passed_over() {
        for line in [
            "--status --bogus",
            "--processes --bogus",
            "--activity 3 extra",
            "--version extra",
            "--help me",
            "--self-check x",
            "--geoip x",
            "--watch status extra",
            "--scan --ful",
            "--scan /d --bogus",
            "--menu --full",
            "--show --bogus",
            "--update --uninstall",
            "--update --geoip",
            "--update --force --purge",
            "--uninstall --bogus",
            "--uninstall --no-build",
            "--uninstall --purge --keep-data",
            "--uninstall --delete=",
            "--uninstall --delete=map,home",
            "--uninstall --delete=map --purge",
        ] {
            assert!(wrong(line), "{line}");
        }
        for line in [
            "",
            "--status --json",
            "--processes --all --json",
            "--activity 3",
            "--watch",
            "--watch status",
            "--scan",
            "--scan --full /d",
            "--scan -there",
            "--scan -- --bogus",
            "--menu /d/a /d/b",
            "--show folder:/d --here",
            "--update --force",
            "--uninstall",
            "--uninstall --purge",
            "--uninstall --keep-data",
            "--uninstall --delete=map",
            "--uninstall --window --delete=settings,history,quarantine,map",
        ] {
            assert!(!wrong(line), "{line}");
        }
    }

    #[test]
    fn after_two_dashes_everything_is_a_file() {
        let os = |words: &[&str]| -> Vec<std::ffi::OsString> {
            words.iter().map(|w| w.into()).collect()
        };
        assert_eq!(
            path_args(&os(&["--full", "a", "--", "--full", "/b", "--"])),
            os(&["--full", "a", "./--full", "/b", "./--"])
        );
    }
}
