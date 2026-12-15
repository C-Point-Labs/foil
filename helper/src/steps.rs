//! Carrying out a software plan (`software::plan`) as root, one step after
//! the other. Before each step the helper prints `step <name>` and flushes,
//! so Foil can say what is happening while a long step runs. Each program
//! runs from its absolute path with an empty environment (plus a fixed
//! PATH and `LC_ALL=C`), no input, at most `Step::limit_secs`, and at most
//! the last `KEEP` bytes of what it prints are kept, to say what went wrong.

use crate::software::{self, Facts, Step};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What is kept of a program's output.
const KEEP: usize = 64 * 1024;

/// The facts on this computer.
pub fn facts() -> Facts {
    Facts::read(Path::new("/"), &|unit| {
        systemctl(&["is-enabled", "--quiet", unit]) && systemctl(&["is-active", "--quiet", unit])
    })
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

/// Run `program`, keep the end of what it prints, stop it at `limit`.
/// (succeeded, output, ran out of time)
fn bounded(program: &str, words: &[&str], limit: Duration) -> Result<(bool, String, bool), String> {
    let mut child = quiet(program)
        .args(words)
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
                let _ = child.kill();
                let _ = child.wait();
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
}
