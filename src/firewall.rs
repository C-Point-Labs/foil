//! The firewall, from the app's side: read what ufw does (no root needed,
//! its files are world-readable) and ask Foil's helper to change it.
//!
//! Foil never changes the firewall itself. Every change goes through
//! `foil-helper`, started with `pkexec`, which asks for the password and
//! accepts only a fixed set of requests (`helper/src/plan.rs`). Before that,
//! `preview` runs the same helper with `--dry-run` as the normal user, so the
//! window can show the exact rule or the reason it is refused.

// One file, two programs: the helper compiles the same source.
#[path = "../helper/src/rules.rs"]
#[allow(dead_code)]
mod rules;

pub use rules::{Change, Life, Proto, Target};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Where `bin/install-helper` puts the helper. The password prompt is tied
/// to this exact path.
pub const HELPER: &str = "/usr/local/lib/foil/foil-helper";
const PKEXEC: &str = "/usr/bin/pkexec";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    On,
    Off,
    /// ufw is not installed.
    Missing,
    /// ufw is there but its rules cannot be read as this user.
    Unreadable,
}

/// Whether other computers can reach a port that is open here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// The firewall keeps other computers out.
    Blocked,
    /// Blocked by a rule Foil added.
    BlockedByFoil(Life),
    /// Only "who is on this network" announcements get in, not connections.
    Discovery,
    /// A firewall rule lets other computers in; `limited`: only some.
    Open { limited: bool },
    /// Foil cannot tell: the firewall is off or unreadable, or the port is
    /// published by a container, which goes around these rules.
    Unknown,
}

/// What ufw is set to do, as read from its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firewall {
    pub status: Status,
    /// Incoming connections are refused unless a rule allows them.
    default_closed: bool,
    files: rules::Files,
    /// `before.rules` and `before6.rules`: what ufw lets in ahead of the
    /// user's rules.
    before: String,
}

/// The firewall of this machine. "On" only when ufw is both set to on and
/// was actually loaded: a firewall that is configured but not running
/// protects nothing, and Foil must not say it does.
pub fn read() -> Firewall {
    let mut fw = read_from(Path::new("/"));
    if fw.status == Status::On && !loaded() {
        fw.status = Status::Off;
    }
    fw
}

/// Did the ufw service load its rules? Asked at most every ten seconds.
fn loaded() -> bool {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, loaded)) = *last
        && at.elapsed() < Duration::from_secs(10)
    {
        return loaded;
    }
    let loaded = Command::new("/usr/bin/systemctl")
        .args(["is-active", "--quiet", "ufw.service"])
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    *last = Some((Instant::now(), loaded));
    loaded
}

static LAST: Mutex<Option<(Instant, bool)>> = Mutex::new(None);

/// Forget what `loaded` remembered: the firewall was just changed.
fn forget_loaded() {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

pub fn read_from(root: &Path) -> Firewall {
    let file = |p: &str| std::fs::read_to_string(root.join(p));
    let mut fw = Firewall {
        status: Status::Missing,
        default_closed: false,
        files: rules::Files::default(),
        before: String::new(),
    };
    let Ok(conf) = file("etc/ufw/ufw.conf") else {
        return fw;
    };
    let (Ok(v4), Ok(v6), Ok(defaults)) = (
        file("etc/ufw/user.rules"),
        file("etc/ufw/user6.rules"),
        file("etc/default/ufw"),
    ) else {
        fw.status = Status::Unreadable;
        return fw;
    };
    let setting = |text: &str, key: &str| {
        text.lines().find_map(|l| {
            let value = l.trim().strip_prefix(key)?.strip_prefix('=')?;
            Some(value.trim().trim_matches('"').to_ascii_lowercase())
        })
    };
    fw.status = match setting(&conf, "ENABLED").as_deref() {
        Some("yes") => Status::On,
        _ => Status::Off,
    };
    fw.default_closed = matches!(
        setting(&defaults, "DEFAULT_INPUT_POLICY").as_deref(),
        Some("drop" | "reject")
    );
    fw.files = rules::Files { v4, v6 };
    fw.before = format!(
        "{}\n{}",
        file("etc/ufw/before.rules").unwrap_or_default(),
        file("etc/ufw/before6.rules").unwrap_or_default()
    );
    fw
}

impl Firewall {
    /// The blocks Foil added, as the firewall itself records them.
    pub fn changes(&self) -> Vec<Change> {
        self.files.changes()
    }

    /// Mark the listeners the firewall keeps other computers out of, so
    /// they stop counting as open to the network.
    pub fn shield(&self, snap: &mut crate::net::Snapshot) {
        if self.status != Status::On {
            return;
        }
        for s in snap.sockets.iter_mut().filter(|s| s.is_bound_to_all()) {
            let proto = match s.proto {
                crate::net::Proto::Tcp => Proto::Tcp,
                crate::net::Proto::Udp => Proto::Udp,
            };
            let program = s.process.as_deref().unwrap_or("system");
            s.shielded = matches!(
                self.reach(s.local_port, proto, program),
                Reach::Blocked | Reach::BlockedByFoil(_) | Reach::Discovery
            );
        }
    }

    /// Whether other computers can reach `port` on this machine.
    pub fn reach(&self, port: u16, proto: Proto, program: &str) -> Reach {
        if self.status != Status::On || program == "docker-proxy" {
            return Reach::Unknown;
        }
        let by_rules = |text: &str| {
            for t in rules::tuples(text) {
                if !t.direction.starts_with("in")
                    || !(t.proto == "any" || t.proto == proto.name())
                    || !covers(&t.dport, port)
                {
                    continue;
                }
                let everyone =
                    rules::anywhere(&t.src) && rules::anywhere(&t.dst) && t.direction == "in";
                match t.action.as_str() {
                    "allow" | "limit" => return Some(Reach::Open { limited: !everyone }),
                    "deny" | "reject" if everyone => {
                        return Some(t.life().map_or(Reach::Blocked, Reach::BlockedByFoil));
                    }
                    _ => {}
                }
            }
            None
        };
        let fallback = if self.default_closed {
            Reach::Blocked
        } else {
            Reach::Open { limited: false }
        };
        let v4 = by_rules(&self.files.v4).unwrap_or(fallback.clone());
        let v6 = by_rules(&self.files.v6).unwrap_or(fallback);
        // The more open of the two families is what counts.
        let openness = |r: &Reach| match r {
            Reach::Open { limited: false } => 3,
            Reach::Open { limited: true } => 2,
            Reach::Blocked => 1,
            _ => 0,
        };
        let reach = if openness(&v6) > openness(&v4) {
            v6
        } else {
            v4
        };
        match (reach, self.let_in_before(port, proto)) {
            (Reach::Blocked, Some(Before::Discovery)) => Reach::Discovery,
            (Reach::Blocked | Reach::BlockedByFoil(_), Some(Before::Accept)) => {
                Reach::Open { limited: true }
            }
            (reach, _) => reach,
        }
    }

    /// What ufw's own preamble lets in for this port, ahead of every rule.
    fn let_in_before(&self, port: u16, proto: Proto) -> Option<Before> {
        let mut found = None;
        for line in self.before.lines() {
            let w: Vec<&str> = line.split_whitespace().collect();
            let after = |flag: &str| w.iter().position(|x| *x == flag).and_then(|i| w.get(i + 1));
            if w.first() != Some(&"-A")
                || !w.get(1).is_some_and(|c| c.ends_with("-before-input"))
                || after("-j") != Some(&"ACCEPT")
                || after("-p") != Some(&proto.name())
                || !after("--dport").is_some_and(|p| covers(p, port))
            {
                continue;
            }
            let multicast = after("-d")
                .and_then(|d| d.split('/').next()?.parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_multicast());
            if !multicast {
                return Some(Before::Accept);
            }
            found = Some(Before::Discovery);
        }
        found
    }
}

enum Before {
    Discovery,
    Accept,
}

/// Does a ufw port field ("any", "80", "80,443", "8000:8100") cover `port`?
fn covers(field: &str, port: u16) -> bool {
    field == "any"
        || field.split(',').any(|part| match part.split_once(':') {
            Some((lo, hi)) => matches!(
                (lo.parse::<u16>(), hi.parse::<u16>()),
                (Ok(lo), Ok(hi)) if (lo..=hi).contains(&port)
            ),
            None => part.parse() == Ok(port),
        })
}

/// A change to the firewall. Each one asks for the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Block addresses (outgoing) or ports (incoming), not both at once;
    /// `keep`: until removed, otherwise until the computer restarts.
    Block {
        keep: bool,
        targets: Vec<Target>,
    },
    Remove(Vec<Target>),
    RemoveAll,
    FirewallOn,
}

impl Request {
    /// The helper's arguments for this request.
    fn words(&self) -> Result<Vec<String>, String> {
        Ok(match self {
            Request::Block { keep, targets } => {
                let ports = targets
                    .iter()
                    .filter(|t| matches!(t, Target::Port(..)))
                    .count();
                let verb = match ports {
                    0 => "block-address",
                    n if n == targets.len() => "block-port",
                    _ => return Err("Block addresses and ports one after the other.".into()),
                };
                let life = if *keep { "keep" } else { "temp" };
                let named = targets.iter().map(|t| {
                    let s = t.to_string();
                    s.split_once(':')
                        .map_or(s.clone(), |(_, rest)| rest.to_string())
                });
                [verb.to_string(), life.to_string()]
                    .into_iter()
                    .chain(named)
                    .collect()
            }
            Request::Remove(targets) => std::iter::once("remove".to_string())
                .chain(targets.iter().map(Target::to_string))
                .collect(),
            Request::RemoveAll => vec!["remove-all".into()],
            Request::FirewallOn => vec!["firewall-on".into()],
        })
    }
}

/// What a request would do, for the confirmation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preview {
    /// The exact firewall commands, in order: "ufw prepend deny out to …".
    pub commands: Vec<String>,
    /// Addresses whose open connections are closed right away.
    pub cut: Vec<String>,
    /// Targets left as they are, and why.
    pub notes: Vec<String>,
    /// The helper is set up first: the password is asked once more.
    pub set_up: bool,
}

/// Whether the firewall changes can go through, and what it takes if not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Helper {
    /// In place, root-owned, and the same program Foil came with.
    Ready,
    /// Not in place (or an older one): Foil sets it up with the copy that
    /// was installed beside it, which asks for the password once more.
    SetUp(PathBuf),
    /// Neither is there: Foil was not installed with `bin/install`.
    Absent,
}

/// The copy of the helper `bin/install` leaves in the user's data folder.
fn staged() -> PathBuf {
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/share")
        });
    data.join("foil/foil-helper")
}

pub fn helper() -> Helper {
    helper_at(Path::new(HELPER), &staged())
}

fn helper_at(installed: &Path, staged: &Path) -> Helper {
    // Root-owned and writable by nobody else.
    let sound = std::fs::metadata(installed)
        .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0);
    let same = |a: &Path, b: &Path| match (std::fs::read(a), std::fs::read(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    match (sound, staged.is_file()) {
        (true, false) => Helper::Ready,
        (true, true) if same(installed, staged) => Helper::Ready,
        (_, true) => Helper::SetUp(staged.to_path_buf()),
        (false, false) => Helper::Absent,
    }
}

const ABSENT: &str =
    "Foil's firewall helper is missing, so Foil is not fully installed. Install Foil again.";

/// What `request` would do, or the sentence why it is refused. Changes
/// nothing and asks for no password. Works before the helper is set up: the
/// copy Foil came with answers the same.
pub fn preview(request: &Request) -> Result<Preview, String> {
    match helper() {
        Helper::Ready => preview_with(Path::new(HELPER), request),
        Helper::SetUp(staged) => {
            let mut p = preview_with(&staged, request)?;
            p.set_up = true;
            Ok(p)
        }
        Helper::Absent => Err(ABSENT.into()),
    }
}

pub fn preview_with(helper: &Path, request: &Request) -> Result<Preview, String> {
    let out = Command::new(helper)
        .arg("--dry-run")
        .args(request.words()?)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Could not start Foil's helper: {e}."))?;
    if !out.status.success() {
        return Err(said(&out.stderr));
    }
    let mut p = Preview::default();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        match line.split_once(' ') {
            Some(("run", command)) => p.commands.push(command.to_string()),
            Some(("cut", ip)) => p.cut.push(ip.to_string()),
            Some(("note", note)) => p.notes.push(note.to_string()),
            _ => {}
        }
    }
    Ok(p)
}

/// Put the helper in place (or replace an older one). Asks for the password.
pub fn set_up() -> Result<(), String> {
    match helper() {
        Helper::Ready => Ok(()),
        Helper::Absent => Err(ABSENT.into()),
        Helper::SetUp(staged) => {
            let out = Command::new(PKEXEC)
                .arg(&staged)
                .arg("install")
                .stdin(Stdio::null())
                .output()
                .map_err(|e| format!("Could not ask for the password: {e}."))?;
            outcome(out.status.code(), &out.stdout, &out.stderr)?;
            match helper() {
                Helper::Ready => Ok(()),
                _ => Err("Setting up Foil's firewall helper did not work.".into()),
            }
        }
    }
}

/// Carry out `request`: the password prompt appears, then the helper changes
/// the firewall. The first time, the helper is set up first (one more
/// prompt). `Ok` holds what was left as it is (usually nothing).
pub fn apply(request: &Request) -> Result<Vec<String>, String> {
    set_up()?;
    let out = Command::new(PKEXEC)
        .arg(HELPER)
        .args(request.words()?)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Could not ask for the password: {e}."))?;
    forget_loaded();
    outcome(out.status.code(), &out.stdout, &out.stderr)
}

/// What a request would look like, without asking the helper: for the demo.
pub fn sample(request: &Request) -> Preview {
    let ufw = |args: Vec<String>| format!("ufw {}", args.join(" "));
    let commands = match request {
        Request::Block { keep, targets } => {
            let life = if *keep {
                Life::Keep
            } else {
                Life::Boot("0123456789abcdef0123456789abcdef".into())
            };
            targets
                .iter()
                .map(|t| ufw(rules::add_args(*t, &life)))
                .collect()
        }
        Request::Remove(targets) => targets
            .iter()
            .map(|t| ufw(rules::delete_args(*t)))
            .collect(),
        Request::RemoveAll => vec!["ufw --force delete …".into()],
        Request::FirewallOn => vec!["ufw --force enable".into()],
    };
    Preview {
        commands,
        ..Preview::default()
    }
}

/// What the helper's exit says, in a sentence.
fn outcome(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> Result<Vec<String>, String> {
    match code {
        Some(0) => Ok(String::from_utf8_lossy(stdout)
            .lines()
            .filter(|l| !l.starts_with("ok "))
            .map(String::from)
            .collect()),
        // pkexec: the prompt was dismissed, or the password was wrong.
        Some(126) => Err("Cancelled. Nothing was changed.".into()),
        Some(127) => Err("The password was not accepted. Nothing was changed.".into()),
        Some(2) => Err(said(stderr)),
        _ => Err("Foil's helper stopped unexpectedly. Check \"Changes Foil made\".".into()),
    }
}

/// The helper's last sentence, safe to show.
fn said(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    let line: String = line.chars().filter(|c| !c.is_control()).take(300).collect();
    if line.is_empty() {
        "Foil's helper refused, without saying why.".into()
    } else {
        line
    }
}

/// Plain words for a block: "203.0.113.7" / "Port 7073 (tcp)".
pub fn describe(target: Target) -> String {
    match target {
        Target::Address(ip) => ip.to_string(),
        Target::Port(n, p) => format!("Port {n} ({})", p.name()),
    }
}

/// `foil --firewall`, `--block` and `--unblock`: the same reading and the
/// same requests as the window, for a terminal.
pub fn cli(args: &[String]) -> std::process::ExitCode {
    use std::process::ExitCode;
    let parse = |words: &[String]| -> Result<Vec<Target>, String> {
        words
            .iter()
            .map(|w| {
                if w.contains('/') {
                    Target::port(w)
                } else {
                    Target::address(w)
                }
            })
            .collect()
    };
    let request = match args.split_first() {
        Some((verb, [])) if verb == "--firewall" => {
            for line in facts(&crate::net::snapshot()) {
                println!("{line}");
            }
            return ExitCode::SUCCESS;
        }
        Some((verb, rest)) if verb == "--block" && !rest.is_empty() => {
            let keep = rest[0] == "--keep";
            parse(&rest[usize::from(keep)..]).map(|targets| Request::Block { keep, targets })
        }
        Some((verb, [all])) if verb == "--unblock" && all == "--all" => Ok(Request::RemoveAll),
        Some((verb, rest)) if verb == "--unblock" && !rest.is_empty() => {
            parse(rest).map(Request::Remove)
        }
        _ => Err("Name what to block or unblock: an address, or a port like 8080/tcp.".into()),
    };
    let done = request.and_then(|r| {
        let p = preview(&r)?;
        for line in p
            .commands
            .iter()
            .map(|c| format!("will run: {c}"))
            .chain(p.notes.clone())
        {
            println!("{line}");
        }
        if p.commands.is_empty() {
            return Ok(vec![]);
        }
        apply(&r)
    });
    match done {
        Ok(notes) => {
            for n in notes {
                println!("{n}");
            }
            println!("Done.");
            ExitCode::SUCCESS
        }
        Err(sentence) => {
            eprintln!("foil: {sentence}");
            ExitCode::from(2)
        }
    }
}

/// What Foil reads from the firewall, as lines for `--firewall` and
/// `--self-check`.
pub fn facts(snap: &crate::net::Snapshot) -> Vec<String> {
    let fw = read();
    let mut out = vec![format!(
        "firewall: {}; helper {}",
        match fw.status {
            Status::On => "on",
            Status::Off => "off",
            Status::Missing => "ufw is not installed",
            Status::Unreadable => "on or off, its rules are not readable",
        },
        match helper() {
            Helper::Ready => "ready",
            Helper::SetUp(_) => "set up on first use",
            Helper::Absent => "missing",
        }
    )];
    let mut seen = std::collections::BTreeSet::new();
    for s in snap.listening().filter(|s| s.is_bound_to_all()) {
        let proto = match s.proto {
            crate::net::Proto::Tcp => Proto::Tcp,
            crate::net::Proto::Udp => Proto::Udp,
        };
        let program = crate::expected::program(s);
        if !seen.insert((s.local_port, proto.name(), program.clone())) {
            continue;
        }
        let reach = match fw.reach(s.local_port, proto, &program) {
            Reach::Blocked => "the firewall keeps other computers out".to_string(),
            Reach::BlockedByFoil(_) => "blocked by Foil".to_string(),
            Reach::Discovery => "only network announcements get in".to_string(),
            Reach::Open { limited: false } => "other computers can connect".to_string(),
            Reach::Open { limited: true } => "some other computers can connect".to_string(),
            Reach::Unknown => "Foil cannot tell whether others can connect".to_string(),
        };
        out.push(format!(
            "  port:   {}/{} {program}: {reach}",
            s.local_port,
            proto.name()
        ));
    }
    for c in fw.changes() {
        out.push(format!(
            "  change: blocked {} {}",
            describe(c.target),
            match c.life {
                Life::Keep => "until you remove it",
                Life::Boot(_) => "until restart",
            }
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const OMARCHY_V4: &str = "\
### tuple ### allow udp 53317 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 53317 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow udp 53 172.17.0.1 any 172.16.0.0/12 in comment=616c6c6f772d646f636b65722d646e73
";
    const OMARCHY_V6: &str = "\
### tuple ### allow udp 53317 ::/0 any ::/0 in
### tuple ### allow tcp 53317 ::/0 any ::/0 in
";
    const BEFORE: &str = "\
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -p udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -p udp -d 224.0.0.251 --dport 5353 -j ACCEPT
-A ufw-before-input -p udp -d 239.255.255.250 --dport 1900 -j ACCEPT
";

    fn machine(enabled: &str, policy: &str, v4: &str, v6: &str) -> (tempfile::TempDir, Firewall) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc/ufw")).unwrap();
        fs::create_dir_all(dir.path().join("etc/default")).unwrap();
        let put = |p: &str, text: &str| fs::write(dir.path().join(p), text).unwrap();
        put(
            "etc/ufw/ufw.conf",
            &format!("# comment\nENABLED={enabled}\nLOGLEVEL=low\n"),
        );
        put(
            "etc/default/ufw",
            &format!("IPV6=yes\nDEFAULT_INPUT_POLICY=\"{policy}\"\n"),
        );
        put("etc/ufw/user.rules", v4);
        put("etc/ufw/user6.rules", v6);
        put("etc/ufw/before.rules", BEFORE);
        let fw = read_from(dir.path());
        (dir, fw)
    }

    fn omarchy() -> Firewall {
        machine("yes", "DROP", OMARCHY_V4, OMARCHY_V6).1
    }

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn omarchys_firewall_keeps_others_out_of_an_ordinary_port() {
        let fw = omarchy();
        assert_eq!(fw.status, Status::On);
        assert_eq!(fw.reach(7073, Proto::Tcp, "lerd"), Reach::Blocked);
        assert_eq!(fw.reach(27036, Proto::Udp, "steam"), Reach::Blocked);
    }

    #[test]
    fn an_allowed_port_is_open() {
        let fw = omarchy();
        assert_eq!(
            fw.reach(53317, Proto::Tcp, "localsend"),
            Reach::Open { limited: false }
        );
        assert_eq!(
            fw.reach(53, Proto::Udp, "dnsmasq"),
            Reach::Open { limited: true }
        );
        assert_eq!(fw.reach(53, Proto::Tcp, "dnsmasq"), Reach::Blocked);
    }

    #[test]
    fn discovery_ports_only_take_announcements() {
        let fw = omarchy();
        assert_eq!(fw.reach(5353, Proto::Udp, "system"), Reach::Discovery);
        assert_eq!(fw.reach(5353, Proto::Tcp, "system"), Reach::Blocked);
        assert_eq!(
            fw.reach(68, Proto::Udp, "system"),
            Reach::Open { limited: true }
        );
    }

    #[test]
    fn port_lists_and_ranges_count() {
        let v4 = "### tuple ### allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 in\n\
                  ### tuple ### allow tcp 8000:8100 0.0.0.0/0 any 0.0.0.0/0 in_eth0\n\
                  ### tuple ### allow any any 0.0.0.0/0 any 10.0.0.5 in\n";
        let fw = machine("yes", "DROP", v4, "").1;
        assert_eq!(
            fw.reach(443, Proto::Tcp, "x"),
            Reach::Open { limited: false }
        );
        assert_eq!(
            fw.reach(8050, Proto::Tcp, "x"),
            Reach::Open { limited: true }
        );
        assert_eq!(
            fw.reach(9000, Proto::Udp, "x"),
            Reach::Open { limited: true }
        );
    }

    #[test]
    fn foils_block_goes_before_an_allow_and_is_named() {
        let block = format!(
            "### tuple ### deny tcp 53317 0.0.0.0/0 any 0.0.0.0/0 in comment={}\n",
            hex("foil:keep")
        );
        let block6 = block.replace("0.0.0.0/0", "::/0");
        let fw = machine(
            "yes",
            "DROP",
            &format!("{block}{OMARCHY_V4}"),
            &format!("{block6}{OMARCHY_V6}"),
        )
        .1;
        assert_eq!(
            fw.reach(53317, Proto::Tcp, "localsend"),
            Reach::BlockedByFoil(Life::Keep)
        );
        assert_eq!(
            fw.reach(53317, Proto::Udp, "localsend"),
            Reach::Open { limited: false }
        );
        assert_eq!(fw.changes().len(), 1);
    }

    #[test]
    fn without_a_working_firewall_foil_does_not_guess() {
        let off = machine("no", "DROP", OMARCHY_V4, OMARCHY_V6).1;
        assert_eq!(off.status, Status::Off);
        assert_eq!(off.reach(7073, Proto::Tcp, "lerd"), Reach::Unknown);
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_from(dir.path()).status, Status::Missing);
        fs::create_dir_all(dir.path().join("etc/ufw")).unwrap();
        fs::write(dir.path().join("etc/ufw/ufw.conf"), "ENABLED=yes\n").unwrap();
        assert_eq!(read_from(dir.path()).status, Status::Unreadable);
    }

    #[test]
    fn an_open_policy_or_a_container_port_is_not_called_blocked() {
        let open = machine("yes", "ACCEPT", "", "").1;
        assert_eq!(
            open.reach(7073, Proto::Tcp, "lerd"),
            Reach::Open { limited: false }
        );
        assert_eq!(
            omarchy().reach(8080, Proto::Tcp, "docker-proxy"),
            Reach::Unknown
        );
    }

    #[test]
    fn shielded_listeners_stop_counting_as_open() {
        use crate::net::{Proto as P, Snapshot, Socket};
        let listener = |port: u16, proto: P, process: &str| Socket {
            proto,
            local: "0.0.0.0".parse().unwrap(),
            local_port: port,
            remote: "0.0.0.0".parse().unwrap(),
            remote_port: 0,
            state: 0x0A,
            uid: 1000,
            inode: port as u64,
            process: Some(process.into()),
            pid: Some(1),
            shielded: false,
        };
        let sockets = vec![
            listener(7073, P::Tcp, "lerd"),
            listener(53317, P::Tcp, "localsend"),
            listener(8080, P::Tcp, "docker-proxy"),
        ];
        let open = |fw: &Firewall| {
            let mut snap = Snapshot {
                sockets: sockets.clone(),
            };
            fw.shield(&mut snap);
            snap.exposed().map(|s| s.local_port).collect::<Vec<_>>()
        };
        // Behind Omarchy's firewall only what a rule lets in is open, and a
        // container's port, which Foil cannot vouch for.
        assert_eq!(open(&omarchy()), [53317, 8080]);
        // With the firewall off, everything counts, as before.
        assert_eq!(
            open(&machine("no", "DROP", OMARCHY_V4, OMARCHY_V6).1),
            [7073, 53317, 8080]
        );
    }

    #[test]
    fn requests_become_the_helpers_fixed_words() {
        let ip = Target::address("203.0.113.7").unwrap();
        let port = Target::Port(7073, Proto::Tcp);
        let words = |r: Request| r.words().map(|w| w.join(" "));
        assert_eq!(
            words(Request::Block {
                keep: false,
                targets: vec![ip]
            })
            .unwrap(),
            "block-address temp 203.0.113.7"
        );
        assert_eq!(
            words(Request::Block {
                keep: true,
                targets: vec![port]
            })
            .unwrap(),
            "block-port keep 7073/tcp"
        );
        assert!(
            words(Request::Block {
                keep: true,
                targets: vec![ip, port]
            })
            .is_err()
        );
        assert_eq!(
            words(Request::Remove(vec![ip, port])).unwrap(),
            "remove addr:203.0.113.7 port:7073/tcp"
        );
        assert_eq!(words(Request::RemoveAll).unwrap(), "remove-all");
        assert_eq!(words(Request::FirewallOn).unwrap(), "firewall-on");
    }

    #[test]
    fn the_helper_is_ready_only_when_root_owns_the_same_program() {
        let dir = tempfile::tempdir().unwrap();
        let (installed, staged) = (dir.path().join("installed"), dir.path().join("staged"));
        assert_eq!(helper_at(&installed, &staged), Helper::Absent);
        fs::write(&staged, "v2").unwrap();
        assert_eq!(
            helper_at(&installed, &staged),
            Helper::SetUp(staged.clone())
        );
        // A helper that is not root's is never trusted (tests do not run as root).
        fs::write(&installed, "v2").unwrap();
        assert_eq!(
            helper_at(&installed, &staged),
            Helper::SetUp(staged.clone())
        );
        // A real root-owned program, with an older copy than Foil came with.
        assert_eq!(
            helper_at(Path::new("/usr/bin/true"), &staged),
            Helper::SetUp(staged.clone())
        );
        fs::copy("/usr/bin/true", &staged).unwrap();
        assert_eq!(
            helper_at(Path::new("/usr/bin/true"), &staged),
            Helper::Ready
        );
        fs::remove_file(&staged).unwrap();
        assert_eq!(
            helper_at(Path::new("/usr/bin/true"), &staged),
            Helper::Ready
        );
    }

    #[test]
    fn the_prompt_being_dismissed_is_said_plainly() {
        assert_eq!(
            outcome(Some(0), b"note kept\nok 1\n", b""),
            Ok(vec!["note kept".to_string()])
        );
        assert!(
            outcome(
                Some(126),
                b"",
                b"Error executing command as another user: Request dismissed\n"
            )
            .unwrap_err()
            .starts_with("Cancelled")
        );
        assert!(
            outcome(Some(127), b"", b"")
                .unwrap_err()
                .contains("password")
        );
        assert_eq!(
            outcome(Some(2), b"", b"\n1.2.3.4 is your router.\n\n").unwrap_err(),
            "1.2.3.4 is your router."
        );
        assert!(outcome(None, b"", b"").is_err());
    }
}
