//! foil-helper: the one part of Foil that runs as root.
//!
//! Foil itself runs as the normal user and starts this through `pkexec`,
//! which asks for the password and names the request. The helper does six
//! fixed things to the ufw firewall (see `plan::Op`), three fixed things to
//! set up the software Foil stands on (see `software::Job`: the virus
//! scanner, its signatures, the firewall itself), and nothing else (apart
//! from putting itself in place, `setup`). Each firewall
//! argument is parsed into a typed value, checked against what would cut
//! the user off (`guard`), and turned into a fixed list of words for
//! `/usr/bin/ufw`. No shell, no rule text from outside, and it only ever
//! removes rules that carry Foil's label in ufw's own files. The software
//! requests take no arguments at all: what they run is decided from what
//! the helper reads itself.
//!
//! `foil-helper --dry-run <request>` runs as anyone, changes nothing and
//! prints the exact steps; that is what Foil shows before asking.

mod guard;
mod plan;
mod rules;
mod setup;
mod software;
mod steps;

use plan::{Op, State, Step};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

const UFW: &str = "/usr/bin/ufw";
const SS: &str = "/usr/bin/ss";
/// From conntrack-tools; optional. Without it only TCP connections can be
/// closed at once (`ss -K`), and the dry run says so.
const CONNTRACK: &str = "/usr/sbin/conntrack";
const CONNTRACK_USR: &str = "/usr/bin/conntrack";

/// The conntrack program, when it is installed.
fn conntrack() -> Option<&'static str> {
    [CONNTRACK_USR, CONNTRACK]
        .into_iter()
        .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.uid() == 0))
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let dry = args.first().is_some_and(|a| a == "--dry-run");
    if dry {
        args.remove(0);
    }
    match run(&args, dry) {
        Ok(()) => ExitCode::SUCCESS,
        Err(sentence) => {
            eprintln!("{sentence}");
            ExitCode::from(2)
        }
    }
}

fn root() -> Result<(), String> {
    if fs::metadata("/proc/self").map(|m| m.uid()).ok() == Some(0) {
        Ok(())
    } else {
        Err("This needs the administrator password.".into())
    }
}

fn run(args: &[String], dry: bool) -> Result<(), String> {
    // Putting the helper in place and taking it away are not firewall
    // requests; they take no arguments at all.
    match args {
        [verb] if verb == "install" || verb == "uninstall" => {
            if dry {
                for file in setup::files() {
                    println!("file {file}");
                }
                return Ok(());
            }
            root()?;
            if verb == "install" {
                return setup::install();
            }
            // Leave no block behind that nothing could remove any more.
            for step in left_behind(Path::new("/"))? {
                if let Step::Ufw(a) = step {
                    ufw(&a)?;
                }
            }
            return setup::uninstall();
        }
        _ => {}
    }
    // Setting up software: no arguments, a plan from what is there now.
    if let Some(job) = software::Job::parse(args) {
        let steps = software::plan(job?, &steps::facts())?;
        if dry {
            for step in &steps {
                println!("step {}", step.name());
                if let Some(line) = step.command_line() {
                    println!("run {line}");
                }
            }
            return Ok(());
        }
        root()?;
        return steps::run(&steps);
    }
    let op = Op::parse(args)?;
    let state = state()?;
    let mut facts = guard::Facts::gather(op.targets());
    facts.other_firewall = steps::other_firewall(state.enabled);
    let steps = plan::plan(&op, &state, &facts)?;

    if dry {
        for step in &steps {
            match step {
                Step::Ufw(a) => println!("run ufw {}", a.join(" ")),
                Step::Cut(ip) => {
                    println!("cut {ip}");
                    // Also the traffic that is not TCP (calls, streams).
                    if conntrack().is_some() {
                        println!("cut-flows {ip}");
                    }
                }
                Step::Service => println!("run systemctl enable --now ufw.service"),
                Step::Note(n) => println!("note {n}"),
            }
        }
        return Ok(());
    }
    root()?;
    for step in &steps {
        match step {
            Step::Ufw(a) => ufw(a)?,
            // Best effort: the block already holds for new connections.
            Step::Cut(ip) => {
                let ip = ip.to_string();
                let _ = quiet(SS).args(["-K", "dst", &ip]).status();
                // ss closes TCP sockets only; forgetting the address's flows
                // makes the firewall judge their next packet as new, so the
                // block stops UDP (calls, QUIC) that was already flowing too.
                if let Some(conntrack) = conntrack() {
                    for side in ["--orig-dst", "--orig-src"] {
                        let _ = quiet(conntrack).args(["-D", side, &ip]).status();
                    }
                }
            }
            Step::Service => {
                let ok = quiet("/usr/bin/systemctl")
                    .args(["enable", "--now", "ufw.service"])
                    .status()
                    .is_ok_and(|s| s.success());
                if !ok {
                    return Err(
                        "The firewall is on now, but could not be set to start with the computer."
                            .into(),
                    );
                }
            }
            Step::Note(n) => println!("{n}"),
        }
    }
    verify(&op, &steps)
}

fn state() -> Result<State, String> {
    state_in(Path::new("/"))
}

/// The firewall's state, from the files under `root` ("/" but in tests).
fn state_in(root: &Path) -> Result<State, String> {
    let conf = fs::read_to_string(root.join("etc/ufw/ufw.conf"))
        .map_err(|_| "The ufw firewall is not installed on this computer.".to_string())?;
    let read = |p: &str| match fs::read_to_string(root.join(p)) {
        Ok(text) => Ok(text),
        // ufw with IPV6=no keeps no IPv6 rules file: no rules there.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && p.ends_with("6.rules") => {
            Ok(String::new())
        }
        Err(_) => Err(format!("Cannot read the firewall's rules (/{p}).")),
    };
    let boot = fs::read_to_string(root.join("proc/sys/kernel/random/boot_id"))
        .unwrap_or_default()
        .trim()
        .replace('-', "");
    Ok(State {
        enabled: rules::enabled(&conf),
        files: rules::Files {
            v4: read("etc/ufw/user.rules")?,
            v6: read("etc/ufw/user6.rules")?,
        },
        boot,
    })
}

/// What has to go from the firewall before the helper does. Without ufw, or
/// without rules of it that can be read, there is no block of Foil's to
/// remove, and never a reason to keep the helper on the computer.
fn left_behind(root: &Path) -> Result<Vec<Step>, String> {
    if !root.join(UFW.trim_start_matches('/')).is_file() {
        return Ok(Vec::new());
    }
    match state_in(root) {
        Ok(state) => plan::plan(&Op::RemoveAll, &state, &guard::Facts::default()),
        Err(why) => {
            println!("{why} Foil removed no blocks from it.");
            Ok(Vec::new())
        }
    }
}

/// A command with nothing inherited: fixed path, empty environment.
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

fn ufw(args: &[String]) -> Result<(), String> {
    let out = quiet(UFW)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("Could not start the firewall tool: {e}."))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(if out.stderr.is_empty() {
        &out.stdout
    } else {
        &out.stderr
    });
    let said: String = said
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    Err(format!(
        "The firewall refused \"ufw {}\": {said}",
        args.join(" ")
    ))
}

/// Read the firewall's files again and say plainly when they do not show
/// what was asked.
fn verify(op: &Op, steps: &[Step]) -> Result<(), String> {
    let after = state()?;
    let changes = after.files.changes();
    let there = |t: &rules::Target| changes.iter().any(|c| c.target == *t);
    let ok = match op {
        Op::Block { targets, .. } => targets.iter().all(|t| there(t) || after.files.foreign(*t)),
        Op::Remove(targets) => !targets.iter().any(there),
        Op::RemoveAll => changes.is_empty(),
        Op::FirewallOn => after.enabled,
        Op::Expire => plan::plan(op, &after, &guard::Facts::default()).is_ok_and(|s| s.is_empty()),
    };
    if !ok {
        return Err("The firewall did not take the change. Nothing else was touched.".into());
    }
    let done = steps.iter().filter(|s| matches!(s, Step::Ufw(_))).count();
    println!("ok {done}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(files: &[(&str, &str)]) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "foil-helper-state-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        for (path, text) in files {
            let p = root.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
        root
    }

    #[test]
    fn a_firewall_without_ipv6_rules_has_no_ipv6_rules() {
        let root = machine(&[
            ("etc/ufw/ufw.conf", "ENABLED=\"yes\"\n"),
            (
                "etc/ufw/user.rules",
                "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n",
            ),
        ]);
        let s = state_in(&root).unwrap();
        assert!(s.enabled, "quoted yes is on, as ufw reads it");
        assert_eq!(s.files.v6, "");
        assert!(s.files.v4.contains("allow tcp 22"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_ipv4_rules_or_no_ufw_at_all_is_said() {
        let root = machine(&[("etc/ufw/ufw.conf", "ENABLED=yes\n")]);
        assert!(state_in(&root).unwrap_err().contains("user.rules"));
        fs::remove_dir_all(&root).unwrap();
        assert!(state_in(&root).unwrap_err().contains("not installed"));
    }

    #[test]
    fn a_firewall_that_is_not_there_never_keeps_the_helper_from_going() {
        // "foil:keep" on a block of 203.0.113.7, as ufw writes it.
        let block =
            "### tuple ### deny any any 203.0.113.7 any 0.0.0.0/0 out comment=666f696c3a6b656570\n";
        // No ufw at all, and ufw's files left after ufw itself went.
        let none = machine(&[("etc/hostname", "here\n")]);
        assert_eq!(left_behind(&none), Ok(vec![]));
        let gone = machine(&[
            ("etc/ufw/ufw.conf", "ENABLED=yes\n"),
            ("etc/ufw/user.rules", block),
        ]);
        assert_eq!(left_behind(&gone), Ok(vec![]));
        // ufw is there, but its settings or its rules are not.
        let bare = machine(&[("usr/bin/ufw", "")]);
        assert_eq!(left_behind(&bare), Ok(vec![]));
        let ruleless = machine(&[("usr/bin/ufw", ""), ("etc/ufw/ufw.conf", "ENABLED=yes\n")]);
        assert_eq!(left_behind(&ruleless), Ok(vec![]));
        // With ufw in order, Foil's block still goes first.
        let whole = machine(&[
            ("usr/bin/ufw", ""),
            ("etc/ufw/ufw.conf", "ENABLED=yes\n"),
            ("etc/ufw/user.rules", block),
        ]);
        assert_eq!(left_behind(&whole).unwrap().len(), 1);
        for root in [none, gone, bare, ruleless, whole] {
            fs::remove_dir_all(root).unwrap();
        }
    }
}
