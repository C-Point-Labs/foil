//! The systemd service a program runs in. Stopping one process of a service
//! that systemd keeps running does nothing for long: systemd starts it
//! again a few seconds later. So Foil has to know the service, and stop
//! that (`protect`).

use serde::Serialize;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// The service a process belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Service {
    /// "syncthing.service".
    pub name: String,
    /// One of the user's own services (`systemctl --user`), not the
    /// system's.
    pub user: bool,
}

/// What systemd says about one of the user's services.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Info {
    /// Its main process; 0 without one.
    pub main: u32,
    /// It starts at login.
    pub enabled: bool,
}

/// The service in a `/proc/<pid>/cgroup`; `None` for a program that is not
/// in one (an app opened from the launcher, a terminal's session).
pub fn parse(cgroup: &str) -> Option<Service> {
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::"))?;
    let parts: Vec<&str> = path.split('/').collect();
    // Below `user@1000.service` are the user's own services.
    let own = parts
        .iter()
        .position(|p| p.starts_with("user@") && p.ends_with(".service"));
    let below = own.map_or(&parts[..], |i| &parts[i + 1..]);
    let name = below.iter().rev().find(|p| p.ends_with(".service"))?;
    Some(Service {
        name: name.to_string(),
        user: own.is_some(),
    })
}

/// The service of a process now.
pub fn of(proc: &Path, pid: u32) -> Option<Service> {
    parse(&std::fs::read_to_string(proc.join(pid.to_string()).join("cgroup")).ok()?)
}

/// Ask systemd about one of the user's services.
pub fn info(name: &str) -> Option<Info> {
    let out = crate::ai::output_within(
        Command::new("systemctl").args([
            "--user",
            "show",
            "-p",
            "MainPID",
            "-p",
            "UnitFileState",
            "--",
            name,
        ]),
        Duration::from_secs(3),
    )?;
    Some(read_info(&String::from_utf8_lossy(&out)))
}

fn read_info(text: &str) -> Info {
    let value = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .unwrap_or_default()
    };
    Info {
        main: value("MainPID").parse().unwrap_or(0),
        enabled: value("UnitFileState").starts_with("enabled"),
    }
}

/// Tell systemd to stop one of the user's services, and not to start it
/// again by itself. Does not wait for it to be gone.
pub fn stop(name: &str) -> bool {
    crate::ai::output_within(
        Command::new("systemctl").args(["--user", "stop", "--no-block", "--", name]),
        Duration::from_secs(5),
    )
    .is_some()
}

/// The command that stops it, as the confirmation shows it.
pub fn stop_command(name: &str) -> String {
    format!("systemctl --user stop {name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_is_read_from_the_control_group() {
        let s = |t: &str| parse(t).map(|s| (s.name, s.user));
        assert_eq!(
            s("0::/user.slice/user-1000.slice/user@1000.service/app.slice/t3code.service\n"),
            Some(("t3code.service".into(), true))
        );
        // A service that keeps control groups of its own below it.
        assert_eq!(
            s("0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service/worker\n"),
            Some(("x.service".into(), true))
        );
        assert_eq!(
            s("0::/system.slice/sshd.service\n"),
            Some(("sshd.service".into(), false))
        );
        // Opened from the launcher, the user's systemd itself, a login.
        for t in [
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-12.scope\n",
            "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n",
            "0::/user.slice/user-1000.slice/session-2.scope\n",
            "",
        ] {
            assert_eq!(s(t), None, "{t}");
        }
    }

    #[test]
    fn what_systemd_says_is_read() {
        assert_eq!(
            read_info("MainPID=505536\nUnitFileState=enabled\n"),
            Info {
                main: 505_536,
                enabled: true
            }
        );
        assert_eq!(
            read_info("UnitFileState=transient\nMainPID=0\n"),
            Info::default()
        );
    }
}
