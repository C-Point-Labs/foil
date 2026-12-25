//! Setting up the programs Foil stands on: ClamAV (the virus scanner, its
//! signatures and its two background services) and ufw (the firewall).
//!
//! Three fixed requests, none of which takes an argument. What runs is
//! decided here from facts the helper reads itself (which files are there,
//! which services run), never from anything Foil or the user passes in.
//! Every step is a fixed program at an absolute path with a fixed list of
//! words. Pure, so the dry run Foil shows before asking and the real run
//! are the same plan, and every plan is tested without installing anything.
//!
//! The same file is compiled into Foil (`src/firewall.rs`), which reads the
//! step lines the helper prints with `Step::from_name`.

use std::path::{Path, PathBuf};

pub const PACMAN: &str = "/usr/bin/pacman";
pub const FRESHCLAM: &str = "/usr/bin/freshclam";
/// Where Foil's own freshclam writes its log. ClamAV's updater runs all the
/// time, and so holds the log in freshclam.conf locked all the time: a second
/// freshclam with that log ends at once. With a log of its own it works
/// beside it. Started as root, freshclam becomes the user `clamav` before it
/// opens the log, so this is in that user's own folder: in `/run`, where only
/// root can put files, it ends at once too.
pub const FRESHCLAM_LOG: &str = "--log=/var/log/clamav/foil-freshclam.log";
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
pub const UFW: &str = "/usr/bin/ufw";
/// ClamAV's own programs: all three are there once it is installed.
pub const CLAMAV_PROGRAMS: [&str; 3] = ["/usr/bin/clamscan", "/usr/bin/clamd", FRESHCLAM];
pub const CLAMD_CONF: &str = "/etc/clamav/clamd.conf";
pub const SIGNATURES: &str = "/var/lib/clamav";
/// pacman's list of what Arch's `extra` software server offers, where both
/// ClamAV and ufw are. A computer that was installed and never updated has
/// none, and pacman then finds no package at all. Foil does not fetch the
/// list by itself: a new list beside old software is a half update, which
/// Arch does not support. The whole system is updated first (`BEHIND`).
pub const PACKAGE_LIST: &str = "/var/lib/pacman/sync/extra.db";
/// The two services that keep the signatures fresh and the fast scanner
/// running.
pub const SERVICES: [&str; 2] = ["clamav-freshclam.service", "clamav-daemon.service"];

/// One request about software. Nothing else is asked this way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Job {
    /// Whatever is still missing of: installing ClamAV, its first
    /// signatures, and starting its services. One password for all of it.
    SetUpScanner,
    /// Download the newest virus signatures now.
    UpdateSignatures,
    /// Install ufw and turn it on.
    InstallFirewall,
}

impl Job {
    pub const ALL: [Job; 3] = [
        Job::SetUpScanner,
        Job::UpdateSignatures,
        Job::InstallFirewall,
    ];

    /// The word on the helper's command line (and in the polkit policy).
    pub fn verb(self) -> &'static str {
        match self {
            Job::SetUpScanner => "set-up-scanner",
            Job::UpdateSignatures => "update-signatures",
            Job::InstallFirewall => "install-firewall",
        }
    }

    /// `None` when `args` is not a software request at all; a refusal when
    /// it is one with anything after it.
    pub fn parse(args: &[String]) -> Option<Result<Job, String>> {
        let (verb, rest) = args.split_first()?;
        let job = Job::ALL.into_iter().find(|j| j.verb() == verb)?;
        Some(if rest.is_empty() {
            Ok(job)
        } else {
            Err(format!("\"{verb}\" takes nothing more."))
        })
    }
}

/// One step of a plan, in the order they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    InstallClamav,
    /// freshclam: the signatures, a few hundred MB the first time.
    Signatures,
    /// Enable and start both ClamAV services.
    Services,
    /// Wait for the fast scanner to load its signatures (a minute or so).
    WaitScanner,
    InstallUfw,
    FirewallOn,
    /// Have the firewall load at every start of the computer, and now.
    FirewallService,
}

impl Step {
    const ALL: [Step; 7] = [
        Step::InstallClamav,
        Step::Signatures,
        Step::Services,
        Step::WaitScanner,
        Step::InstallUfw,
        Step::FirewallOn,
        Step::FirewallService,
    ];

    /// The word in a `step …` line.
    pub fn name(self) -> &'static str {
        match self {
            Step::InstallClamav => "install-scanner",
            Step::Signatures => "signatures",
            Step::Services => "start-scanner",
            Step::WaitScanner => "wait-scanner",
            Step::InstallUfw => "install-firewall",
            Step::FirewallOn => "firewall-on",
            Step::FirewallService => "firewall-service",
        }
    }

    #[allow(dead_code)] // Foil's window reads the helper's step lines
    pub fn from_name(name: &str) -> Option<Step> {
        Step::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The program and its exact words; `None` for waiting.
    pub fn command(self) -> Option<(&'static str, &'static [&'static str])> {
        Some(match self {
            Step::InstallClamav => (PACMAN, &["-S", "--needed", "--noconfirm", "clamav"]),
            Step::Signatures => (FRESHCLAM, &[FRESHCLAM_LOG]),
            Step::Services => (
                SYSTEMCTL,
                &[
                    "enable",
                    "--now",
                    "clamav-freshclam.service",
                    "clamav-daemon.service",
                ],
            ),
            Step::WaitScanner => return None,
            Step::InstallUfw => (PACMAN, &["-S", "--needed", "--noconfirm", "ufw"]),
            Step::FirewallOn => (UFW, &["--force", "enable"]),
            Step::FirewallService => (SYSTEMCTL, &["enable", "--now", "ufw.service"]),
        })
    }

    /// The command as one line, for the dry run and the confirmation.
    pub fn command_line(self) -> Option<String> {
        let (program, words) = self.command()?;
        Some(
            std::iter::once(program)
                .chain(words.iter().copied())
                .collect::<Vec<_>>()
                .join(" "),
        )
    }

    /// What the window says while the step runs.
    #[allow(dead_code)] // Foil's window, which compiles this file too
    pub fn doing(self) -> &'static str {
        match self {
            Step::InstallClamav => "Installing the virus scanner…",
            Step::Signatures => "Downloading virus signatures…",
            Step::Services => "Starting the scanner…",
            Step::WaitScanner => "The scanner is loading its signatures…",
            Step::InstallUfw => "Installing the firewall…",
            Step::FirewallOn | Step::FirewallService => "Turning the firewall on…",
        }
    }

    /// The longest a step may take before the helper stops it.
    pub fn limit_secs(self) -> u64 {
        match self {
            Step::InstallClamav | Step::InstallUfw => 20 * 60,
            Step::Signatures => 30 * 60,
            Step::Services | Step::FirewallService => 2 * 60,
            Step::WaitScanner => 4 * 60,
            Step::FirewallOn => 60,
        }
    }
}

/// What the helper reads before it plans; nothing comes from outside.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// clamscan, clamd and freshclam are installed.
    pub clamav: bool,
    /// Both the main and the daily signatures are there.
    pub signatures: bool,
    /// Both ClamAV services are enabled and running.
    pub services: bool,
    /// Where the fast scanner listens (`LocalSocket` in clamd.conf).
    pub socket: Option<PathBuf>,
    /// ufw is installed.
    pub ufw: bool,
    /// pacman has the list of available software to find a package in.
    pub lists: bool,
    /// Another firewall than ufw is at work here, by name; the helper
    /// fills it in (`rules::other_firewall`).
    pub other_firewall: Option<&'static str>,
}

impl Facts {
    /// The files under `root` ("/" but in tests); `running` says whether a
    /// unit is both enabled and active.
    pub fn read(root: &Path, running: &dyn Fn(&str) -> bool) -> Facts {
        let at = |p: &str| root.join(p.trim_start_matches('/'));
        let program = |p: &str| std::fs::metadata(at(p)).is_ok_and(|m| m.is_file());
        let clamav = CLAMAV_PROGRAMS.iter().all(|p| program(p));
        let db = at(SIGNATURES);
        let one_of = |base: &str| {
            ["cvd", "cld"]
                .iter()
                .any(|ext| db.join(format!("{base}.{ext}")).is_file())
        };
        Facts {
            clamav,
            signatures: one_of("main") && one_of("daily"),
            services: clamav && SERVICES.iter().all(|s| running(s)),
            socket: std::fs::read_to_string(at(CLAMD_CONF))
                .ok()
                .and_then(|t| local_socket(&t)),
            ufw: program(UFW),
            lists: at(PACKAGE_LIST).is_file(),
            other_firewall: None,
        }
    }
}

/// The `LocalSocket` path from a clamd.conf, as clamd reads it.
pub fn local_socket(conf: &str) -> Option<PathBuf> {
    conf.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| {
            l.strip_prefix("LocalSocket")
                .filter(|r| r.starts_with(char::is_whitespace))
        })
        .map(|r| PathBuf::from(r.trim()))
        .filter(|p| p.is_absolute())
}

/// What `failure` says when a package cannot be installed because the rest
/// of the system is behind what the software servers offer now, and `plan`
/// when the system was never updated since it was installed. Foil's
/// window knows this sentence and offers the system update beside it.
pub const BEHIND: &str = "This computer has to be updated first: the software servers no longer offer what fits beside the software installed here. Update the system, then try again.";

/// The steps for `job` from where things stand. Empty: nothing to do.
pub fn plan(job: Job, f: &Facts) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    match job {
        Job::SetUpScanner => {
            if !f.clamav {
                if !f.lists {
                    return Err(BEHIND.into());
                }
                steps.push(Step::InstallClamav);
            }
            // The fast scanner does not start without signatures.
            if !f.signatures {
                steps.push(Step::Signatures);
            }
            if !f.services {
                steps.push(Step::Services);
                steps.push(Step::WaitScanner);
            }
        }
        Job::UpdateSignatures => {
            if !f.clamav {
                return Err(
                    "The virus scanner is not installed, so there are no signatures to update. Set up the virus scanner first."
                        .into(),
                );
            }
            steps.push(Step::Signatures);
        }
        Job::InstallFirewall => {
            // A second firewall beside the one in use would get in its way.
            if let Some(name) = f.other_firewall {
                return Err(format!(
                    "This computer already uses {name} as its firewall. Two firewalls get in each other's way, so Foil does not turn on ufw. Nothing was changed."
                ));
            }
            if !f.ufw {
                if !f.lists {
                    return Err(BEHIND.into());
                }
                steps.push(Step::InstallUfw);
            }
            steps.push(Step::FirewallOn);
            steps.push(Step::FirewallService);
        }
    }
    Ok(steps)
}

/// The last thing a program called an error, short enough for one notice:
/// said when Foil has no plainer words for it.
fn last_error(output: &str) -> Option<String> {
    let line = output
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("ERROR:"))?
        .trim();
    let short: String = line.chars().filter(|c| !c.is_control()).take(160).collect();
    (!short.is_empty()).then_some(short)
}

/// What went wrong in a step, in one plain sentence, from what the program
/// printed (in English: the helper runs it with `LC_ALL=C`). `limit`: it
/// ran out of time.
pub fn failure(step: Step, output: &str, limit: bool) -> String {
    let o = output.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| o.contains(w));
    if limit {
        return match step {
            Step::Signatures => "Downloading the virus signatures took too long and was stopped. The connection may be slow; try again later.".into(),
            _ => "This took too long and was stopped. Try again later.".into(),
        };
    }
    let installing = matches!(step, Step::InstallClamav | Step::InstallUfw);
    if installing && has(&["unable to lock database", "db.lck"]) {
        return "Another program is installing or updating software right now. Try again when it is done.".into();
    }
    // The servers answered, but what they offer now does not go with what
    // is installed: the version this computer's list names is gone (404),
    // or the new package needs newer parts of the system than are here.
    // Not a connection problem, and nothing was changed.
    if installing
        && has(&[
            "returned error: 404",
            "breaks dependency",
            "could not satisfy dependencies",
            "unable to satisfy dependency",
            "conflicting dependencies",
            "conflicting files",
            "exists in filesystem",
            "are in conflict",
        ])
    {
        return BEHIND.into();
    }
    if step == Step::Signatures && has(&["cool-down", "cooldown", "error code 429", "rate limit"]) {
        return "The virus signature servers ask this computer to wait before downloading again. Foil tries nothing more now; try again tomorrow.".into();
    }
    if step == Step::Signatures
        && has(&[
            "failed to lock",
            "lock the database",
            "another freshclam",
            "freshclam process",
        ])
    {
        return "The signatures are being updated already. Try again in a minute.".into();
    }
    if has(&[
        "could not resolve host",
        "failed retrieving file",
        "can't connect",
        "cannot connect",
        "could not connect",
        "connection timed out",
        "network is unreachable",
        "temporary failure in name resolution",
        "no servers could be reached",
        "can't download",
    ]) {
        return "This computer could not reach the internet. Check the connection and try again."
            .into();
    }
    if installing && has(&["target not found"]) {
        return "The package could not be found. The list of software may be out of date: update the system, then try again.".into();
    }
    if installing && has(&["not enough free disk space", "no space left"]) {
        return "There is not enough free disk space to install it.".into();
    }
    if step == Step::Signatures && has(&["no space left"]) {
        return "There is not enough free disk space for the virus signatures.".into();
    }
    match step {
        Step::InstallClamav => "Installing the virus scanner did not work.".into(),
        Step::InstallUfw => "Installing the firewall did not work.".into(),
        Step::Signatures => match last_error(output) {
            Some(why) => format!("Downloading the virus signatures did not work: {why}"),
            None => "Downloading the virus signatures did not work.".into(),
        },
        Step::Services => {
            "The virus scanner is installed, but its background services did not start.".into()
        }
        Step::WaitScanner => "The fast scanner did not start.".into(),
        Step::FirewallOn => "The firewall could not be turned on.".into(),
        Step::FirewallService => {
            "The firewall is on now, but could not be set to start with the computer.".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    fn facts(clamav: bool, signatures: bool, services: bool) -> Facts {
        Facts {
            clamav,
            signatures,
            services,
            socket: Some("/run/clamav/clamd.ctl".into()),
            ufw: true,
            lists: true,
            other_firewall: None,
        }
    }

    #[test]
    fn the_three_requests_take_no_argument_at_all() {
        for job in Job::ALL {
            assert_eq!(Job::parse(&args(job.verb())), Some(Ok(job)));
            for extra in ["x", "--dry-run", "clamav", "../../bin/sh", "-y"] {
                let refused = Job::parse(&args(&format!("{} {extra}", job.verb())));
                assert!(matches!(refused, Some(Err(_))), "{job:?} {extra}");
            }
        }
        // Firewall requests and nonsense are not software requests.
        for other in [
            "firewall-on",
            "block-port keep 22/tcp",
            "install",
            "set-up",
            "",
        ] {
            assert_eq!(Job::parse(&args(other)), None, "{other}");
        }
    }

    #[test]
    fn setting_up_the_scanner_does_only_what_is_missing() {
        use Step::*;
        let p = |c, s, r| plan(Job::SetUpScanner, &facts(c, s, r)).unwrap();
        assert_eq!(
            p(false, false, false),
            [InstallClamav, Signatures, Services, WaitScanner]
        );
        assert_eq!(p(true, false, false), [Signatures, Services, WaitScanner]);
        assert_eq!(p(true, true, false), [Services, WaitScanner]);
        assert_eq!(p(true, false, true), [Signatures]);
        assert_eq!(p(true, true, true), []);
    }

    #[test]
    fn updating_signatures_needs_the_scanner_and_is_one_step() {
        assert_eq!(
            plan(Job::UpdateSignatures, &facts(true, true, true)).unwrap(),
            [Step::Signatures]
        );
        assert_eq!(
            plan(Job::UpdateSignatures, &facts(true, false, false)).unwrap(),
            [Step::Signatures]
        );
        assert!(
            plan(Job::UpdateSignatures, &facts(false, false, false))
                .unwrap_err()
                .contains("Set up the virus scanner")
        );
    }

    #[test]
    fn installing_the_firewall_installs_only_when_missing_and_always_turns_it_on() {
        use Step::*;
        let mut f = facts(true, true, true);
        assert_eq!(
            plan(Job::InstallFirewall, &f).unwrap(),
            [FirewallOn, FirewallService]
        );
        f.ufw = false;
        assert_eq!(
            plan(Job::InstallFirewall, &f).unwrap(),
            [InstallUfw, FirewallOn, FirewallService]
        );
    }

    #[test]
    fn every_step_is_a_fixed_program_at_an_absolute_path() {
        for s in Step::ALL {
            assert_eq!(Step::from_name(s.name()), Some(s));
            if let Some((program, words)) = s.command() {
                assert!(program.starts_with("/usr/bin/"), "{s:?}");
                assert!(words.iter().all(|w| !w.contains(' ')), "{s:?}");
            }
        }
        assert_eq!(Step::from_name("rm"), None);
        assert_eq!(
            Step::InstallClamav.command_line().unwrap(),
            "/usr/bin/pacman -S --needed --noconfirm clamav"
        );
        assert_eq!(
            Step::Signatures.command_line().unwrap(),
            "/usr/bin/freshclam --log=/var/log/clamav/foil-freshclam.log"
        );
        assert_eq!(
            Step::Services.command_line().unwrap(),
            "/usr/bin/systemctl enable --now clamav-freshclam.service clamav-daemon.service"
        );
        assert_eq!(Step::WaitScanner.command_line(), None);
        // Never a new list of software without the whole update: that
        // leaves a half-updated system.
        for s in Step::ALL {
            assert!(
                s.command_line()
                    .is_none_or(|c| !c.contains("-Sy") && !c.contains("-Su")),
                "{s:?}"
            );
        }
    }

    #[test]
    fn an_unknown_failure_of_the_signatures_says_what_freshclam_said() {
        let said = failure(
            Step::Signatures,
            "ERROR: Initialization error!\nERROR: Failed to open log file /x.log: Permission denied\n",
            false,
        );
        assert_eq!(
            said,
            "Downloading the virus signatures did not work: Failed to open log file /x.log: Permission denied"
        );
        assert_eq!(
            failure(Step::Signatures, "", false),
            "Downloading the virus signatures did not work."
        );
    }

    /// ClamAV's updater keeps the log of freshclam.conf locked for as long
    /// as it runs, which is always: without a log of its own Foil's
    /// freshclam never gets to the signatures.
    #[test]
    fn the_signatures_are_fetched_beside_the_updater_that_always_runs() {
        let (_, words) = Step::Signatures.command().unwrap();
        assert_eq!(words, [FRESHCLAM_LOG]);
        // Freshclam opens it as the user `clamav`, who may write here and
        // not in /run.
        assert!(FRESHCLAM_LOG.starts_with("--log=/var/log/clamav/"));
        for job in [Job::UpdateSignatures, Job::SetUpScanner] {
            let steps = plan(job, &facts(true, false, true)).unwrap();
            assert_eq!(steps, [Step::Signatures], "{job:?}");
        }
    }

    #[test]
    fn a_computer_that_never_updated_is_updated_first() {
        // Fresh from the installer pacman knows no package. Nothing is
        // installed then; the window offers the system update instead.
        let fresh = Facts {
            lists: false,
            ufw: false,
            ..facts(false, false, false)
        };
        for job in [Job::SetUpScanner, Job::InstallFirewall] {
            assert_eq!(plan(job, &fresh), Err(BEHIND.into()), "{job:?}");
        }
        // Nothing to install: the list is not needed.
        let there = Facts {
            lists: false,
            ..facts(true, false, false)
        };
        for job in Job::ALL {
            assert!(plan(job, &there).is_ok(), "{job:?}");
        }
    }

    #[test]
    fn facts_come_from_the_files_and_the_services() {
        let root = std::env::temp_dir().join(format!("foil-software-{}", std::process::id()));
        let put = |p: &str, text: &str| {
            let p = root.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        let all = |_: &str| true;
        assert_eq!(Facts::read(&root, &all), Facts::default());
        for p in CLAMAV_PROGRAMS {
            put(p.trim_start_matches('/'), "");
        }
        put("var/lib/clamav/main.cvd", "");
        let f = Facts::read(&root, &all);
        assert!(f.clamav && f.services && !f.signatures);
        put("var/lib/clamav/daily.cld", "");
        put(
            "etc/clamav/clamd.conf",
            "#LocalSocket /nope\nLocalSocket /run/clamav/clamd.ctl\n",
        );
        let f = Facts::read(&root, &|unit: &str| unit != "clamav-daemon.service");
        assert!(f.signatures && !f.services && !f.ufw && !f.lists);
        put("var/lib/pacman/sync/offline.db", "");
        assert!(!Facts::read(&root, &all).lists);
        put("var/lib/pacman/sync/extra.db", "");
        assert!(Facts::read(&root, &all).lists);
        assert_eq!(f.socket, Some(PathBuf::from("/run/clamav/clamd.ctl")));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failures_are_said_plainly() {
        let s = |step, out: &str| failure(step, out, false);
        assert!(
            s(
                Step::InstallClamav,
                "error: failed to init transaction (unable to lock database)\nerror: could not lock database: File exists\n  if you're sure a package manager is not already\n  running, you can remove /var/lib/pacman/db.lck"
            )
            .starts_with("Another program is installing")
        );
        assert!(
            s(
                Step::InstallClamav,
                "error: failed retrieving file 'clamav-1.4.1-1-x86_64.pkg.tar.zst' from geo.mirror.pkgbuild.com : Could not resolve host: geo.mirror.pkgbuild.com"
            )
            .contains("could not reach the internet")
        );
        assert!(
            s(
                Step::Signatures,
                "WARNING: FreshClam received error code 429 from the ClamAV Content Delivery Network (CDN).\nYou are on cool-down until after: 2026-12-16 10:00:00"
            )
            .contains("ask this computer to wait")
        );
        assert!(
            s(
                Step::Signatures,
                "ERROR: initialize: libfreshclam init failed.\nERROR: Initialization error!\nERROR: Failed to lock the log file /var/log/clamav/foil-freshclam.log: Resource temporarily unavailable"
            )
            .contains("being updated already")
        );
        assert!(
            s(
                Step::Signatures,
                "ERROR: Can't connect to port 443 of host database.clamav.net"
            )
            .contains("could not reach the internet")
        );
        assert_eq!(
            s(Step::Services, "Job for clamav-daemon.service failed."),
            "The virus scanner is installed, but its background services did not start."
        );
        assert!(
            s(
                Step::InstallClamav,
                "error: failed retrieving file 'clamav-1.4.1-1-x86_64.pkg.tar.zst' from geo.mirror.pkgbuild.com : The requested URL returned error: 404"
            ) == BEHIND
        );
        assert!(
            s(
                Step::InstallClamav,
                "error: failed to prepare transaction (could not satisfy dependencies)\n:: installing libxml2 (2.15.1-1) breaks dependency 'libxml2.so=2-64' required by libxslt"
            ) == BEHIND
        );
        // A fresh Omarchy 4.0.4 asked for today's ClamAV, word for word.
        assert_eq!(
            s(
                Step::InstallClamav,
                "error: failed to commit transaction (conflicting files)\nopenssl-3: /usr/lib/libcrypto.so.3 exists in filesystem (owned by openssl)\nopenssl-3: /usr/lib/libssl.so.3 exists in filesystem (owned by openssl)\nErrors occurred, no packages were upgraded."
            ),
            BEHIND
        );
        // Only installing says so: a signature download that fails does not.
        assert_ne!(s(Step::Signatures, "ERROR: returned error: 404"), BEHIND);
        assert!(failure(Step::Signatures, "", true).contains("took too long"));
        // Nothing the program printed is passed on as it is.
        assert!(!s(Step::InstallUfw, "error: weird \u{1b}[31mthing").contains("weird"));
    }

    #[test]
    fn no_second_firewall_is_installed_beside_another() {
        let mut f = facts(true, true, true);
        f.ufw = false;
        f.other_firewall = Some("firewalld");
        let err = plan(Job::InstallFirewall, &f).unwrap_err();
        assert!(
            err.contains("firewalld") && err.contains("Two firewalls"),
            "{err}"
        );
        // The scanner has nothing to do with it.
        assert!(plan(Job::UpdateSignatures, &f).is_ok());
    }
}
