//! Removing the software a program came from.
//!
//! Foil removes nothing itself, and its helper learns no new trick for it.
//! Foil finds the package a program file belongs to and opens the user's
//! terminal with the package manager's own command: that lists what it
//! would remove and asks before it does, and the password is asked there.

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
/// Foil to offer. Asks pacman, which answers from its own database; given
/// up on after a moment, so the window never waits on it.
pub fn owner(path: &str) -> Result<String, String> {
    let none = || {
        "This program was not installed as a package, so there is nothing to uninstall. If its program file is your own, move that to quarantine instead.".to_string()
    };
    if !path.starts_with('/') {
        return Err(none());
    }
    let mut child = Command::new(PACMAN)
        .args(["-Qqo", "--", path])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Foil could not ask the package manager which package this is.".to_string())?;
    let until = Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("The package manager did not answer in time.".into());
            }
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|_| "Foil could not read the package manager's answer.".to_string())?;
    if !out.status.success() {
        return Err(none());
    }
    package_from(&String::from_utf8_lossy(&out.stdout)).ok_or_else(none)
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

/// What Foil does to itself from its window, in the user's terminal: there
/// the build shows its progress, the password is asked, and the questions
/// about what to keep are answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    Update,
    Remove,
}

impl Own {
    fn word(self) -> &'static str {
        match self {
            Own::Update => "--update",
            Own::Remove => "--uninstall",
        }
    }

    /// The command as the page that asks shows it.
    pub fn command(self) -> String {
        format!("foil {}", self.word())
    }

    /// Arguments for `xdg-terminal-exec`: a titled window that stays open
    /// when the command ends, so what it did stays readable.
    pub fn terminal_args(self, foil: &std::path::Path) -> Vec<String> {
        vec![
            match self {
                Own::Update => "--title=Foil: update".to_string(),
                Own::Remove => "--title=Foil: remove".to_string(),
            },
            "--hold".into(),
            "--".into(),
            foil.display().to_string(),
            self.word().into(),
        ]
    }

    /// Open the user's terminal with this Foil updating or removing itself.
    pub fn open(self) -> Result<(), String> {
        let foil = std::env::current_exe()
            .ok()
            .filter(|p| p.is_file())
            .ok_or("Foil could not find its own program file.")?;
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
    fn foil_updates_and_removes_itself_by_its_own_file() {
        let foil = std::path::Path::new("/home/a/.local/bin/foil");
        assert_eq!(
            Own::Update.terminal_args(foil),
            [
                "--title=Foil: update",
                "--hold",
                "--",
                "/home/a/.local/bin/foil",
                "--update"
            ]
        );
        assert_eq!(Own::Remove.terminal_args(foil)[4], "--uninstall");
        assert_eq!(Own::Remove.command(), "foil --uninstall");
    }
}
