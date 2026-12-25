//! Removing the software a program came from, and Foil itself.
//!
//! A program's package Foil does not remove itself, and its helper learns no new trick for it.
//! Foil finds the package a program file belongs to and opens the user's
//! terminal with the package manager's own command: that lists what it
//! would remove and asks before it does, and the password is asked there.
//!
//! Itself Foil removes from its window: `foil --uninstall`, the same as in
//! a terminal, run in the background (`remove`), with each step told as it
//! starts and the password asked in the desktop's own prompt.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PACMAN: &str = "/usr/bin/pacman";
const SUDO: &str = "/usr/bin/sudo";

/// A package name as pacman writes them, and nothing an option parser or a
/// shell could take for anything else.
pub fn valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with(['-', '.'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'+' | b'-'))
}

/// The package that owns `path`, or the sentence why there is none for
/// Foil to offer.
pub fn owner(path: &str) -> Result<String, String> {
    match package_of(path, Instant::now() + Duration::from_millis(1500)) {
        Ok(Some(package)) => Ok(package),
        Ok(None) => Err("This program was not installed as a package, so there is nothing to uninstall. If its program file is your own, move that to quarantine instead.".into()),
        Err(()) => Err("The package manager did not say which package this is.".into()),
    }
}

/// The package that owns `path`; `Ok(None)` when none does, `Err` when the
/// package manager is not there or has not answered by `until`. Asks pacman,
/// which answers from its own database, so the window never waits on it long.
pub fn package_of(path: &str, until: Instant) -> Result<Option<String>, ()> {
    if !path.starts_with('/') {
        return Ok(None);
    }
    if Instant::now() >= until {
        return Err(());
    }
    let mut child = Command::new(PACMAN)
        .args(["-Qqo", "--", path])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ())?;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(());
            }
        }
    }
    let out = child.wait_with_output().map_err(|_| ())?;
    Ok(out
        .status
        .success()
        .then(|| package_from(&String::from_utf8_lossy(&out.stdout)))
        .flatten())
}

/// The package in pacman's answer: one name on a line of its own.
pub fn package_from(out: &str) -> Option<String> {
    let name = out.lines().next()?.trim();
    valid(name).then(|| name.to_string())
}

/// The command that removes `package` with what only it needed, as the
/// confirmation shows it and the terminal runs it.
pub fn command(package: &str) -> Vec<String> {
    [SUDO, PACMAN, "-Rns", "--", package]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Arguments for `xdg-terminal-exec`: a titled window that stays open
/// after pacman ends, so what it did stays readable.
pub fn terminal_args(package: &str) -> Vec<String> {
    let mut a = vec![
        format!("--title=Foil: uninstall {package}"),
        "--hold".to_string(),
        "--".into(),
    ];
    a.extend(command(package));
    a
}

/// Open the user's terminal with the removal of `package`. Returns once
/// the terminal is open; what happens in it is between the user and pacman.
pub fn open(package: &str) -> Result<(), String> {
    if !valid(package) {
        return Err("That is not a package name.".into());
    }
    let terminal = crate::scan::which("xdg-terminal-exec").ok_or(
        "No terminal could be found to uninstall in. Set a default terminal in Omarchy's menu.",
    )?;
    let could_not = || "Foil could not open a terminal to uninstall in.".to_string();
    let mut child = Command::new(terminal)
        .args(terminal_args(package))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| could_not())?;
    // A terminal that fails, fails at once; one that opened is reaped later.
    std::thread::sleep(Duration::from_millis(300));
    match child.try_wait() {
        Ok(Some(status)) if !status.success() => Err(could_not()),
        _ => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            Ok(())
        }
    }
}

/// Something Foil kept on this computer, which can stay for a next time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Data {
    Settings,
    History,
    Quarantine,
    Map,
}

impl Data {
    pub const ALL: [Data; 4] = [Data::Settings, Data::History, Data::Quarantine, Data::Map];

    /// Its name after `--delete=`, in `bin/install`.
    fn word(self) -> &'static str {
        match self {
            Data::Settings => "settings",
            Data::History => "history",
            Data::Quarantine => "quarantine",
            Data::Map => "map",
        }
    }
}

/// Whether `--delete=` may name this.
pub fn known(word: &str) -> bool {
    Data::ALL.iter().any(|d| d.word() == word)
}

/// What Foil kept that is there now, with its size, where `bin/install`
/// looks for it.
pub fn kept() -> Vec<(Data, u64)> {
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    let base = |var: &str, usual: &str| {
        std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map_or_else(|| home.join(usual), PathBuf::from)
    };
    let data = base("XDG_DATA_HOME", ".local/share").join("foil");
    let quarantine = std::env::var_os("FOIL_QUARANTINE_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| home.join(".local/share/foil/quarantine"), PathBuf::from);
    [
        (
            Data::Settings,
            base("XDG_CONFIG_HOME", ".config").join("foil"),
        ),
        (
            Data::History,
            base("XDG_STATE_HOME", ".local/state").join("foil"),
        ),
        (Data::Quarantine, quarantine),
        (Data::Map, data.join("dbip-city-lite.mmdb")),
    ]
    .into_iter()
    .filter(|(_, path)| path.exists())
    .map(|(what, path)| (what, size(&path)))
    .collect()
}

/// How many bytes are in `path`; links are not followed.
fn size(path: &std::path::Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !m.is_dir() {
        return m.len();
    }
    std::fs::read_dir(path)
        .map(|d| d.flatten().map(|e| size(&e.path())).sum())
        .unwrap_or(0)
}

/// Whether the firewall helper is there, or its folder is closed and only
/// root can tell: then removing Foil asks for the password.
pub fn asks_password() -> bool {
    let helper = std::path::Path::new(crate::firewall::HELPER);
    helper.exists()
        || helper
            .parent()
            .is_some_and(|dir| dir.is_dir() && std::fs::read_dir(dir).is_err())
}

/// The parts of removing Foil, in the order they go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd)]
pub enum Step {
    /// The helper, with every block Foil added: the password is asked.
    Firewall,
    /// The background watch, the mark in the bar, the file manager's menu.
    Desktop,
    /// Foil itself, and what was chosen to go with it.
    Foil,
}

/// Which part starts at a line of `bin/install`'s output.
fn step_of(line: &str) -> Option<Step> {
    if line.starts_with("Removing Foil's firewall helper") {
        Some(Step::Firewall)
    } else if line.starts_with("Taking Foil out of the desktop") {
        Some(Step::Desktop)
    } else if line.starts_with("Removing Foil itself") {
        Some(Step::Foil)
    } else {
        None
    }
}

/// How Foil's removal ended well.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gone {
    /// What Foil set up beside itself and leaves alone: its name, and the
    /// command that removes it.
    pub left: Vec<(String, String)>,
    /// What stayed although it was not chosen to, and why.
    pub stayed: Vec<String>,
}

/// Why Foil is still here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stopped {
    /// The password prompt was put away. Nothing was removed.
    Cancelled,
    /// The password could not be asked, or was not accepted. Nothing was
    /// removed; a terminal can still ask for it.
    NoPassword(String),
    /// Something went wrong on the way: what was said last.
    Failed(String),
}

/// What `bin/install --uninstall` said when it ended well.
/// `errors` is what it could not do on the way: a mark left in the bar does
/// not keep Foil here, but it is not to be passed over either.
fn gone(lines: &[String], errors: &str) -> Gone {
    let mut g = Gone::default();
    for l in lines {
        if let Some((about, command)) = l.split_once(": sudo ")
            && let Some((name, _)) = about.split_once(", ")
        {
            g.left.push((name.to_string(), format!("sudo {command}")));
        } else if l.starts_with("Kept ") && l.contains(": ") {
            g.stayed.push(l.clone());
        }
    }
    for l in errors.lines().filter_map(|l| l.strip_prefix("foil: ")) {
        let mut c = l.chars();
        if let Some(first) = c.next() {
            let whole: String = first.to_uppercase().chain(c).collect();
            g.stayed.push(whole);
        }
    }
    g
}

/// What it means that `bin/install --uninstall` ended with `code`.
fn stopped(code: Option<i32>, errors: &str) -> Stopped {
    match code {
        // Said by pkexec, before anything was removed.
        Some(126) => Stopped::Cancelled,
        Some(127) => Stopped::NoPassword(crate::firewall::refused(errors.as_bytes()).to_string()),
        _ => {
            // The script's own last word on a helper that failed comes after
            // the helper's reason: the reason is what is worth reading.
            let mut said = (errors.lines().rev().map(str::trim)).filter(|l| !l.is_empty());
            let last = said.next().map(|l| match said.next() {
                Some(why) if l.starts_with("The firewall helper was not removed") => why,
                _ => l,
            });
            Stopped::Failed(last.unwrap_or("It stopped without saying why.").to_string())
        }
    }
}

/// Remove Foil, and of what it kept only `delete`. Blocks until it is done
/// (call it off the main thread); `on_step` is told each part as it starts.
/// Nothing is written by this process from here on, unless Foil stays.
pub fn remove(delete: &[Data], on_step: &dyn Fn(Step)) -> Result<Gone, Stopped> {
    let foil = crate::desk::own_program()
        .ok_or_else(|| Stopped::Failed("Foil could not find its own program file.".into()))?;
    crate::expected::close(true);
    let r = run(&foil, delete, on_step);
    // Still here: it goes on as before.
    if r.is_err() && foil.is_file() {
        crate::expected::close(false);
    }
    r
}

fn run(foil: &std::path::Path, delete: &[Data], on_step: &dyn Fn(Step)) -> Result<Gone, Stopped> {
    let mut child = Command::new(foil)
        .args(remove_args(delete))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Stopped::Failed(format!("Foil could not start removing itself: {e}.")))?;
    let stderr = child.stderr.take();
    let errors = std::thread::spawn(move || -> Vec<String> {
        stderr
            .map(|e| BufReader::new(e).lines().map_while(Result::ok).collect())
            .unwrap_or_default()
    });
    let mut lines = Vec::new();
    if let Some(out) = child.stdout.take() {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if let Some(s) = step_of(&line) {
                on_step(s);
            }
            lines.push(line);
        }
    }
    let status = child
        .wait()
        .map_err(|e| Stopped::Failed(format!("The removal could not be followed: {e}.")))?;
    let errors = errors.join().unwrap_or_default().join("\n");
    if status.success() {
        Ok(gone(&lines, &errors))
    } else {
        Err(stopped(status.code(), &errors))
    }
}

/// The words after `foil` that remove it from the window.
fn remove_args(delete: &[Data]) -> Vec<String> {
    let what = if delete.is_empty() {
        "--keep-data".to_string()
    } else {
        let names: Vec<&str> = delete.iter().map(|d| d.word()).collect();
        format!("--delete={}", names.join(","))
    };
    vec!["--uninstall".into(), "--window".into(), what]
}

/// Foil removing itself in the user's terminal, for when the desktop
/// cannot ask for a password: there it is asked, and the questions about
/// what to keep are answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    Remove,
}

impl Own {
    /// The command, to run by hand when no terminal opens.
    pub fn command(self) -> String {
        "foil --uninstall".into()
    }

    /// Arguments for `xdg-terminal-exec`: a titled window that stays open
    /// when the command ends, so what it did stays readable.
    pub fn terminal_args(self, foil: &std::path::Path) -> Vec<String> {
        vec![
            "--title=Foil: remove".to_string(),
            "--hold".into(),
            "--".into(),
            foil.display().to_string(),
            "--uninstall".into(),
        ]
    }

    /// Open the user's terminal with this Foil removing itself.
    pub fn open(self) -> Result<(), String> {
        let foil = crate::desk::own_program().ok_or("Foil could not find its own program file.")?;
        let terminal = crate::scan::which("xdg-terminal-exec").ok_or_else(|| {
            format!(
                "No terminal could be found. Run {} in a terminal yourself.",
                self.command()
            )
        })?;
        let could_not = || {
            format!(
                "Foil could not open a terminal. Run {} in one yourself.",
                self.command()
            )
        };
        let mut child = Command::new(terminal)
            .args(self.terminal_args(&foil))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| could_not())?;
        std::thread::sleep(Duration::from_millis(300));
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => Err(could_not()),
            _ => {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_package_name_reaches_the_command() {
        assert_eq!(package_from("brave-bin\n").as_deref(), Some("brave-bin"));
        assert_eq!(
            package_from("lib32-gtk3\nother\n").as_deref(),
            Some("lib32-gtk3")
        );
        for bad in ["", "-Syu", "a b", "a;b", "$(x)", "../x", ".hidden", "a\tb"] {
            assert_eq!(package_from(bad), None, "{bad:?}");
            assert!(open(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            command("brave-bin"),
            [
                "/usr/bin/sudo",
                "/usr/bin/pacman",
                "-Rns",
                "--",
                "brave-bin"
            ]
        );
        let args = terminal_args("brave-bin");
        assert_eq!(args[0], "--title=Foil: uninstall brave-bin");
        assert_eq!(args[2], "--");
    }

    #[test]
    fn a_file_no_package_owns_has_nothing_to_uninstall() {
        let tmp = tempfile::tempdir().unwrap();
        let own = tmp.path().join("tool");
        std::fs::write(&own, b"x").unwrap();
        let e = owner(&own.to_string_lossy()).unwrap_err();
        assert!(
            e.contains("nothing to uninstall") || e.contains("package manager"),
            "{e}"
        );
        assert!(owner("relative/path").is_err());
    }

    #[test]
    fn foil_removes_itself_by_its_own_file() {
        let foil = std::path::Path::new("/home/a/.local/bin/foil");
        assert_eq!(
            Own::Remove.terminal_args(foil),
            [
                "--title=Foil: remove",
                "--hold",
                "--",
                "/home/a/.local/bin/foil",
                "--uninstall"
            ]
        );
        assert_eq!(Own::Remove.command(), "foil --uninstall");
        assert_eq!(remove_args(&[]), ["--uninstall", "--window", "--keep-data"]);
        assert_eq!(
            remove_args(&Data::ALL)[2],
            "--delete=settings,history,quarantine,map"
        );
        assert!(known("map") && !known("") && !known("home"));
    }

    #[test]
    fn the_window_follows_what_the_script_says() {
        let script = include_str!("../bin/install");
        // Every line that starts a part is one the script really says.
        for (line, step) in [
            ("Removing Foil's firewall helper", Step::Firewall),
            ("Taking Foil out of the desktop", Step::Desktop),
            ("Removing Foil itself", Step::Foil),
        ] {
            assert!(script.contains(&format!("echo \"{line}")), "{line}");
            assert_eq!(step_of(line), Some(step));
        }
        assert_eq!(step_of("Removed Foil's helper and every block"), None);
        // What stays behind, from the script's own words.
        let said: Vec<String> = script
            .lines()
            .filter_map(|l| l.trim().strip_prefix("echo \""))
            .filter_map(|l| l.strip_suffix('"'))
            .map(String::from)
            .collect();
        let g = gone(&said, "");
        assert_eq!(g.left[0].0, "ClamAV");
        assert!(g.left[0].1.ends_with("sudo pacman -Rns clamav"));
        assert_eq!(
            g.left[1],
            ("Rust".to_string(), "sudo pacman -Rns rust".to_string())
        );
        assert_eq!(g.left.len(), 2);
        assert!(
            g.stayed
                .iter()
                .any(|l| l.starts_with("Kept the quarantine"))
        );
        assert!(g.stayed.iter().any(|l| l.starts_with("Kept Foil's source")));
        // What was chosen to stay is no news.
        assert_eq!(
            gone(&["Kept your settings in /home/a/.config/foil.".into()], ""),
            Gone::default()
        );
        // Foil is gone, but not all of its place in the desktop.
        assert_eq!(
            gone(
                &[],
                "foil: could not remove /x/bar: denied\nFoil could not take itself out; see above."
            )
            .stayed,
            ["Could not remove /x/bar: denied"]
        );
    }

    #[test]
    fn a_prompt_put_away_is_told_from_one_that_failed() {
        assert_eq!(stopped(Some(126), "x"), Stopped::Cancelled);
        assert!(matches!(
            stopped(Some(127), "Error: No authentication agent found.\nnot removed"),
            Stopped::NoPassword(s) if s.contains("password agent")
        ));
        // Why the helper failed, not only that it did.
        let last = "The firewall helper was not removed, so nothing else was either.";
        assert!(include_str!("../bin/install").contains(last));
        assert_eq!(
            stopped(Some(2), &format!("ufw said no.\n{last} Run it again.")),
            Stopped::Failed("ufw said no.".into())
        );
        assert_eq!(stopped(Some(2), last), Stopped::Failed(last.into()));
        assert_eq!(
            stopped(
                Some(1),
                "one\nFoil is not fully removed. Still there: the firewall helper.\n\n"
            ),
            Stopped::Failed("Foil is not fully removed. Still there: the firewall helper.".into())
        );
    }
}
