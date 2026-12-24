//! Carrying out a software plan (`software::plan`) as root, one step after
//! the other. Before each step the helper prints `step <name>` and flushes,
//! so Foil can say what is happening while a long step runs. Each program
//! runs from its absolute path with an empty environment (plus a fixed
//! PATH and `LC_ALL=C`), no input, at most `Step::limit_secs`, and at most
//! the last `KEEP` bytes of what it prints are kept, to say what went wrong.

use crate::rules;
use crate::software::{self, Facts, Step};
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What is kept of a program's output.
const KEEP: usize = 64 * 1024;

/// How long a program that ran out of time gets to end properly.
const GRACE: Duration = Duration::from_secs(60);

/// The facts on this computer.
pub fn facts() -> Facts {
    let mut facts = Facts::read(Path::new("/"), &|unit| {
        systemctl(&["is-enabled", "--quiet", unit]) && systemctl(&["is-active", "--quiet", unit])
    });
    let ufw_on = std::fs::read_to_string("/etc/ufw/ufw.conf").is_ok_and(|c| rules::enabled(&c));
    facts.other_firewall = other_firewall(ufw_on);
    facts
}

/// The other firewall at work on this computer (`rules::other_firewall`),
/// from the services that have loaded their rules.
pub fn other_firewall(ufw_on: bool) -> Option<&'static str> {
    rules::other_firewall(ufw_on, &|unit| systemctl(&["is-active", "--quiet", unit]))
}

fn systemctl(words: &[&str]) -> bool {
    quiet(software::SYSTEMCTL)
        .args(words)
        .status()
        .is_ok_and(|s| s.success())
}

/// A program with nothing inherited: fixed path, empty environment.
fn quiet(program: &str) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env("PATH", "/usr/bin:/usr/sbin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

pub fn run(steps: &[Step]) -> Result<(), String> {
    for step in steps {
        say(&format!("step {}", step.name()));
        match step.command() {
            Some((program, words)) => {
                let (ok, output, late) =
                    bounded(program, words, Duration::from_secs(step.limit_secs()))?;
                if !ok {
                    return Err(software::failure(*step, &output, late));
                }
            }
            None => wait_scanner(Duration::from_secs(step.limit_secs()))?,
        }
    }
    say(&format!("ok {}", steps.len()));
    Ok(())
}

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// Stop `child` and what it started: asked first, the way Ctrl+C does, and
/// ended for good only when it is still there after `grace`. pacman takes
/// its lock away (`db.lck`) and finishes the package it is at only for this
/// signal; at SIGTERM it leaves the lock, and then nothing can be installed
/// until someone deletes it.
fn stop(child: &mut Child, grace: Duration) {
    signal_group(child, SIGINT);
    let until = Instant::now() + grace;
    while Instant::now() < until {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    signal_group(child, SIGKILL);
    let _ = child.wait();
}

const SIGINT: i32 = 2;
const SIGKILL: i32 = 9;

unsafe extern "C" {
    /// kill(2), from the C library Rust's own is linked to.
    safe fn kill(pid: i32, signal: i32) -> i32;
}

/// Send `signal` to the group `child` leads. Only while it was not waited
/// for yet: until then its number cannot be another program's.
fn signal_group(child: &Child, signal: i32) {
    if let Ok(pid) = i32::try_from(child.id())
        && pid > 1
    {
        kill(-pid, signal);
    }
}

/// Run `program`, keep the end of what it prints, stop it at `limit`.
/// (succeeded, output, ran out of time)
fn bounded(program: &str, words: &[&str], limit: Duration) -> Result<(bool, String, bool), String> {
    bounded_with(program, words, limit, GRACE)
}

fn bounded_with(
    program: &str,
    words: &[&str],
    limit: Duration,
    grace: Duration,
) -> Result<(bool, String, bool), String> {
    let mut child = quiet(program)
        .args(words)
        // A group of its own, so what it started is stopped with it.
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not start {program}: {e}."))?;
    let kept = Arc::new(Mutex::new(Vec::<u8>::new()));
    let mut readers = Vec::new();
    let pipes: [Box<dyn Read + Send>; 2] = [
        Box::new(child.stdout.take().expect("piped")),
        Box::new(child.stderr.take().expect("piped")),
    ];
    for mut pipe in pipes {
        let kept = kept.clone();
        readers.push(std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let mut k = kept.lock().unwrap_or_else(|e| e.into_inner());
                k.extend_from_slice(&buf[..n]);
                if k.len() > KEEP {
                    let cut = k.len() - KEEP;
                    k.drain(..cut);
                }
            }
        }));
    }
    let until = Instant::now() + limit;
    let (ok, late) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.success(), false),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(200)),
            Ok(None) => {
                stop(&mut child, grace);
                break (false, true);
            }
            Err(e) => return Err(format!("Lost track of {program}: {e}.")),
        }
    };
    for r in readers {
        let _ = r.join();
    }
    let output =
        String::from_utf8_lossy(&kept.lock().unwrap_or_else(|e| e.into_inner())).into_owned();
    Ok((ok, output, late))
}

/// Wait for the fast scanner's socket. A scanner still loading at the end
/// is not a failure: Foil uses it as soon as it is there.
fn wait_scanner(limit: Duration) -> Result<(), String> {
    let until = Instant::now() + limit;
    loop {
        let socket = facts().socket;
        match &socket {
            Some(s) if s.exists() => return Ok(()),
            None => {
                say(
                    "The fast scanner has no socket in its settings, so Foil keeps using the slower scanner.",
                );
                return Ok(());
            }
            Some(_) => {}
        }
        if systemctl(&["is-failed", "--quiet", "clamav-daemon.service"]) {
            return Err(software::failure(Step::WaitScanner, "", false));
        }
        if Instant::now() >= until {
            say(
                "note The fast scanner is still loading its signatures. Foil uses it as soon as it is ready.",
            );
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_stopped_at_its_limit_and_only_the_end_of_its_output_is_kept() {
        let (ok, _, late) = bounded("/usr/bin/sleep", &["5"], Duration::from_millis(300)).unwrap();
        assert!(!ok && late);
        let (ok, out, late) = bounded(
            "/usr/bin/head",
            &["-c", "200000", "/dev/zero"],
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(ok && !late);
        assert_eq!(out.len(), KEEP);
        let (ok, out, _) = bounded("/usr/bin/env", &[], Duration::from_secs(5)).unwrap();
        assert!(ok);
        // Nothing of the caller's environment goes along.
        let mut vars: Vec<&str> = out.lines().collect();
        vars.sort();
        assert_eq!(vars, ["LC_ALL=C", "PATH=/usr/bin:/usr/sbin"]);
        assert!(bounded("/nonexistent/program", &[], Duration::from_secs(1)).is_err());
    }

    #[test]
    fn a_program_out_of_time_may_clean_up_before_it_is_ended() {
        let sh = |script: &str, grace: u64| {
            let began = Instant::now();
            let (ok, out, late) = bounded_with(
                "/usr/bin/bash",
                &["-c", script],
                Duration::from_millis(500),
                Duration::from_millis(grace),
            )
            .unwrap();
            assert!(!ok && late);
            (out, began.elapsed())
        };
        // As pacman does: at SIGINT it takes its lock away and ends.
        let (out, took) = sh(
            "trap 'echo lock gone; exit 1' INT; echo ready; while :; do sleep 0.1; done",
            20_000,
        );
        assert_eq!(out, "ready\nlock gone\n");
        assert!(took < Duration::from_secs(10), "{took:?}");
        // One that does not listen is ended all the same, with what it
        // started, which would hold the output open.
        let (_, took) = sh("trap '' INT; sleep 30 & while :; do sleep 0.1; done", 500);
        assert!(took < Duration::from_secs(10), "{took:?}");
    }
}
