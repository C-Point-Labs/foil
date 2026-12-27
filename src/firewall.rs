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

// The helper's software requests (set up the virus scanner, update its
// signatures, install the firewall): the same steps and step names.
#[path = "../helper/src/software.rs"]
#[allow(dead_code)]
pub mod software;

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
    /// ufw does nothing here and another firewall runs. Only the
    /// administrator can read its rules, and Foil only changes ufw's.
    Other(Other),
}

/// A firewall other than ufw, known by the service that loads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Other {
    Firewalld,
    Nftables,
    Iptables,
}

impl Other {
    pub fn name(self) -> &'static str {
        match self {
            Other::Firewalld => "firewalld",
            Other::Nftables => "nftables",
            Other::Iptables => "iptables",
        }
    }
}

const UFW_UNIT: &str = "ufw.service";
/// firewalld first: it works through nftables, so it says most.
const OTHER_UNITS: [(&str, Other); 4] = [
    ("firewalld.service", Other::Firewalld),
    ("nftables.service", Other::Nftables),
    ("iptables.service", Other::Iptables),
    ("ip6tables.service", Other::Iptables),
];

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
    /// Foil cannot tell: the firewall is off or unreadable, or the port may
    /// be published by a container, which goes around these rules.
    Unknown,
}

impl Reach {
    /// How open, to compare two readings: the more open one counts.
    fn openness(&self) -> u8 {
        match self {
            Reach::Open { limited: false } => 3,
            Reach::Open { limited: true } => 2,
            Reach::Blocked => 1,
            _ => 0,
        }
    }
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
    /// Docker is set up here. Its published ports are forwarded to
    /// containers past ufw's input rules (Omarchy's ufw-docker rules let
    /// the local network in), and their listener, `docker-proxy`, runs as
    /// root, so Foil cannot name it.
    docker: bool,
    /// The ports Docker publishes through `docker-proxy`, read from its
    /// command line (which every user may read). `None` when Foil cannot see
    /// other users' processes, so cannot tell.
    proxied: Option<Vec<(u16, Proto)>>,
}

/// The firewall of this machine. "On" only when ufw is both set to on and
/// was actually loaded: a firewall that is configured but not running
/// protects nothing, and Foil must not say it does.
///
/// One look at the machine asks this more than once (the network, the
/// verdict, what can be blocked): within `SAME_LOOK` the answer is the same.
pub fn read() -> Firewall {
    let mut last = READ.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, fw)) = last.as_ref()
        && at.elapsed() < SAME_LOOK
    {
        return fw.clone();
    }
    let mut fw = read_from(Path::new("/"));
    fw.status = settle(fw.status, &running());
    *last = Some((Instant::now(), fw.clone()));
    fw
}

const SAME_LOOK: Duration = Duration::from_secs(1);
static READ: Mutex<Option<(Instant, Firewall)>> = Mutex::new(None);

/// What ufw's files say, held against the firewall services that run. When
/// ufw is not the one at work and another firewall is, that one counts: a
/// second firewall beside it would get in its way.
fn settle(status: Status, running: &[&str]) -> Status {
    let ufw = running.contains(&UFW_UNIT);
    if ufw && matches!(status, Status::On | Status::Unreadable) {
        return status;
    }
    match OTHER_UNITS.iter().find(|(unit, _)| running.contains(unit)) {
        Some((_, other)) => Status::Other(*other),
        None if status == Status::On => Status::Off,
        None => status,
    }
}

/// The firewall services that loaded their rules, asked at most every ten
/// seconds. The rules themselves (`nft list ruleset`) are the
/// administrator's to read.
fn running() -> Vec<&'static str> {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, running)) = last.as_ref()
        && at.elapsed() < Duration::from_secs(10)
    {
        return running.clone();
    }
    let units: Vec<&'static str> = std::iter::once(UFW_UNIT)
        .chain(OTHER_UNITS.iter().map(|(unit, _)| *unit))
        .collect();
    let running = Command::new("/usr/bin/systemctl")
        .arg("is-active")
        .args(&units)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|out| active(&units, &String::from_utf8_lossy(&out.stdout)))
        .unwrap_or_default();
    *last = Some((Instant::now(), running.clone()));
    running
}

/// The units `systemctl is-active` calls active: one line for each, in order.
fn active(units: &[&'static str], said: &str) -> Vec<&'static str> {
    units
        .iter()
        .zip(said.lines())
        .filter(|(_, state)| matches!(state.trim(), "active" | "reloading"))
        .map(|(unit, _)| *unit)
        .collect()
}

static LAST: Mutex<Option<(Instant, Vec<&'static str>)>> = Mutex::new(None);

/// Why Foil does not carry out `request` on a computer with this firewall:
/// beside another firewall it neither turns on ufw nor adds rules to it,
/// which would do nothing there. Taking Foil's own blocks out always goes.
fn allowed(request: &Request, status: Status) -> Result<(), String> {
    let Status::Other(other) = status else {
        return Ok(());
    };
    let name = other.name();
    match request {
        Request::Block { .. } => Err(format!(
            "This computer uses {name} as its firewall. Foil can only block with ufw, so nothing was changed."
        )),
        Request::FirewallOn | Request::Software(software::Job::InstallFirewall) => Err(format!(
            "This computer already uses {name} as its firewall. Two firewalls get in each other's way, so Foil does not turn on ufw. Nothing was changed."
        )),
        Request::Remove(_) | Request::RemoveAll | Request::Software(_) => Ok(()),
    }
}

/// Forget what `read` and `running` remembered: the firewall was just changed.
fn forget_loaded() {
    *READ.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

pub fn read_from(root: &Path) -> Firewall {
    let file = |p: &str| std::fs::read_to_string(root.join(p));
    let mut fw = Firewall {
        status: Status::Missing,
        default_closed: false,
        files: rules::Files::default(),
        before: String::new(),
        docker: file("etc/ufw/after.rules").is_ok_and(|t| t.contains("DOCKER-USER"))
            || docker_bridge(&root.join("sys/class/net")),
        proxied: None,
    };
    if fw.docker {
        fw.proxied = proxied(&root.join("proc"));
    }
    let Ok(conf) = file("etc/ufw/ufw.conf") else {
        return fw;
    };
    // ufw with IPV6=no keeps no IPv6 rules file: no rules there.
    let v6 = match file("etc/ufw/user6.rules") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    };
    let (Ok(v4), Ok(v6), Ok(defaults)) = (file("etc/ufw/user.rules"), v6, file("etc/default/ufw"))
    else {
        fw.status = Status::Unreadable;
        return fw;
    };
    fw.status = if rules::enabled(&conf) {
        Status::On
    } else {
        Status::Off
    };
    fw.default_closed = matches!(
        rules::setting(&defaults, "DEFAULT_INPUT_POLICY").as_deref(),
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

/// A network interface Docker made: `docker0`, or `br-` and twelve hex
/// digits for a network of its own.
fn docker_bridge(class_net: &Path) -> bool {
    std::fs::read_dir(class_net)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name == "docker0"
                || name
                    .strip_prefix("br-")
                    .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        })
}

/// The ports `docker-proxy` processes publish: "-proto tcp -host-ip 0.0.0.0
/// -host-port 8080 …". `None` when other users' processes are hidden
/// (`hidepid`): then any of them could be one.
fn proxied(proc: &Path) -> Option<Vec<(u16, Proto)>> {
    // Process 1 is root's: hidden means the others are too.
    if !proc.join("1").exists() {
        return None;
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(proc).ok()?.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if comm.trim_end() != "docker-proxy" {
            continue;
        }
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let words: Vec<String> = cmdline
            .split(|b| *b == 0)
            .map(|w| String::from_utf8_lossy(w).into_owned())
            .collect();
        let after = |flag: &str| {
            words
                .iter()
                .position(|w| w == flag)
                .and_then(|i| words.get(i + 1))
        };
        let proto = match after("-proto").map(String::as_str) {
            Some("udp") => Proto::Udp,
            _ => Proto::Tcp,
        };
        // A docker-proxy Foil cannot read: any port could be its.
        let port = after("-host-port").and_then(|p| p.parse().ok())?;
        out.push((port, proto));
    }
    Some(out)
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
        for s in snap
            .sockets
            .iter_mut()
            .filter(|s| s.listens_to_network() && !s.shielded)
        {
            s.shielded = matches!(
                self.reach_of(s),
                Reach::Blocked | Reach::BlockedByFoil(_) | Reach::Discovery
            );
        }
    }

    /// Whether other computers can reach this listener.
    pub fn reach_of(&self, s: &crate::net::Socket) -> Reach {
        if self.container(s) {
            return Reach::Unknown;
        }
        let program = s.process.as_deref().unwrap_or("system");
        self.reach(s.local_port, proto_of(s), program)
    }

    /// The listener may be a container's published port, which Docker
    /// forwards past the rules Foil reads (and past a port Foil closes):
    /// `docker-proxy` itself, or, where Docker is set up, a root-owned
    /// listener Foil cannot name on a port `docker-proxy` publishes (any
    /// such listener, when Foil cannot see which ports those are).
    pub fn container(&self, s: &crate::net::Socket) -> bool {
        if s.process.as_deref() == Some("docker-proxy") {
            return true;
        }
        self.docker
            && s.process.is_none()
            && s.uid == 0
            && self
                .proxied
                .as_ref()
                .is_none_or(|ports| ports.contains(&(s.local_port, proto_of(s))))
    }

    /// A rule lets others in to exactly this port (not to every port): a
    /// socket there is meant to be a server.
    pub fn names_port(&self, port: u16, proto: Proto) -> bool {
        rules::tuples(&self.files.v4)
            .into_iter()
            .chain(rules::tuples(&self.files.v6))
            .any(|t| {
                t.direction.starts_with("in")
                    && matches!(t.verb(), "allow" | "limit")
                    && (t.proto == "any" || t.proto == proto.name())
                    && t.dport != "any"
                    && covers(&t.dport, port)
            })
    }

    /// Whether other computers can reach `port` on this machine.
    pub fn reach(&self, port: u16, proto: Proto, program: &str) -> Reach {
        if self.status != Status::On || program == "docker-proxy" {
            return Reach::Unknown;
        }
        // ufw takes the first rule that matches a connection, so a rule
        // for everyone that denies ends the reading; before it, the most
        // open allow counts.
        let by_rules = |text: &str| {
            let mut found: Option<Reach> = None;
            for t in rules::tuples(text) {
                if !t.direction.starts_with("in")
                    || !(t.proto == "any" || t.proto == proto.name())
                    || !covers(&t.dport, port)
                {
                    continue;
                }
                let everyone =
                    rules::anywhere(&t.src) && rules::anywhere(&t.dst) && t.direction == "in";
                match t.verb() {
                    "allow" | "limit" => {
                        let open = Reach::Open { limited: !everyone };
                        if found
                            .as_ref()
                            .is_none_or(|f| open.openness() > f.openness())
                        {
                            found = Some(open);
                        }
                    }
                    "deny" | "reject" if everyone => {
                        let foils = t.target().and_then(|_| t.life());
                        return Some(found.unwrap_or_else(|| {
                            foils.map_or(Reach::Blocked, Reach::BlockedByFoil)
                        }));
                    }
                    _ => {}
                }
            }
            found
        };
        let fallback = if self.default_closed {
            Reach::Blocked
        } else {
            Reach::Open { limited: false }
        };
        let v4 = by_rules(&self.files.v4).unwrap_or(fallback.clone());
        let v6 = by_rules(&self.files.v6).unwrap_or(fallback);
        // The more open of the two families is what counts.
        let reach = if v6.openness() > v4.openness() {
            v6
        } else {
            v4
        };
        match (reach, self.let_in_before(port, proto)) {
            (Reach::Blocked, Some(Before::Discovery)) => Reach::Discovery,
            (Reach::Blocked | Reach::BlockedByFoil(_) | Reach::Discovery, Some(Before::Some)) => {
                Reach::Open { limited: true }
            }
            (_, Some(Before::Everyone)) => Reach::Open { limited: false },
            (reach, _) => reach,
        }
    }

    /// What ufw's own preamble (`before.rules`) lets in for this port, ahead
    /// of every rule: the most open of its `ACCEPT` lines that cover it.
    fn let_in_before(&self, port: u16, proto: Proto) -> Option<Before> {
        self.before
            .lines()
            .filter_map(|line| before_line(line, port, proto))
            .max()
    }
}

/// What one `before.rules` line lets in for this port, if anything.
fn before_line(line: &str, port: u16, proto: Proto) -> Option<Before> {
    let w: Vec<&str> = line.split_whitespace().collect();
    let has = |flag: &str| w.contains(&flag);
    let after = |flag: &str| {
        w.iter()
            .position(|x| *x == flag)
            .and_then(|i| w.get(i + 1).copied())
    };
    if w.first() != Some(&"-A")
        || !w.get(1).is_some_and(|c| c.ends_with("-before-input"))
        || after("-j") != Some("ACCEPT")
        // Only replies to connections that were already let in.
        || has("--ctstate")
        || has("--state")
        // Only this computer talking to itself.
        || after("-i").is_some_and(|i| i == "lo" || i == "lo+")
    {
        return None;
    }
    match after("-p") {
        None | Some("all") => {}
        Some(p) if p == proto.name() => {}
        Some(_) => return None,
    }
    // No port named: every port.
    if let Some(ports) = after("--dport").or_else(|| after("--dports"))
        && !covers(ports, port)
    {
        return None;
    }
    let multicast = after("-d")
        .and_then(|d| d.split('/').next()?.parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_multicast());
    if multicast {
        return Some(Before::Discovery);
    }
    // Only from some addresses, one network card, or one source port.
    let limited = [
        "-s",
        "-i",
        "-d",
        "--sport",
        "--sports",
        "--src-range",
        "--mac-source",
        "!",
    ]
    .iter()
    .any(|f| has(f));
    Some(if limited {
        Before::Some
    } else {
        Before::Everyone
    })
}

/// What `before.rules` lets in, from least to most open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Before {
    /// Only "who is on this network" announcements.
    Discovery,
    /// Connections from some computers.
    Some,
    /// Connections from every computer.
    Everyone,
}

fn proto_of(s: &crate::net::Socket) -> Proto {
    match s.proto {
        crate::net::Proto::Tcp => Proto::Tcp,
        crate::net::Proto::Udp => Proto::Udp,
    }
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
    /// Set up software: no arguments, the helper decides the steps.
    Software(software::Job),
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
            Request::Software(job) => vec![job.verb().into()],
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
    /// Of those, the addresses whose other open traffic (calls, streams;
    /// not only TCP) stops too. Needs conntrack.
    pub flows: Vec<String>,
    /// Targets left as they are, and why.
    pub notes: Vec<String>,
    /// The helper is set up first: the password is asked once more.
    pub set_up: bool,
    /// For a software request: the steps it takes, in order.
    pub steps: Vec<software::Step>,
}

/// Whether the firewall changes can go through, and what it takes if not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Helper {
    /// In place and root-owned: the program Foil came with, or an older
    /// one when Foil has no newer copy it can vouch for.
    Ready,
    /// Not in place (or an older one): Foil sets it up with the copy that
    /// was installed beside it, which asks for the password once more.
    /// Only ever a copy whose SHA-256 is the one built into Foil.
    SetUp(PathBuf),
    /// Neither is there: Foil was not installed with `bin/install`.
    Absent,
}

/// The SHA-256 of the helper Foil was built with, set by `bin/install` and
/// `bin/test` (`FOIL_HELPER_SHA256`). A plain `cargo build` has none; such a
/// Foil uses a helper that is in place but never sets one up.
const PIN: Option<&str> = option_env!("FOIL_HELPER_SHA256");

fn pin() -> Option<&'static str> {
    PIN.filter(|p| p.len() == 64 && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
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

/// Where the helper stands. Asked on every refresh, so remembered until
/// either file changes.
pub fn helper() -> Helper {
    let staged = staged();
    let key = (stamp(Path::new(HELPER)), stamp(&staged));
    let mut cache = HELPER_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((k, h)) = cache.as_ref()
        && *k == key
    {
        return h.clone();
    }
    let h = helper_at(Path::new(HELPER), &staged, pin());
    *cache = Some((key, h.clone()));
    h
}

type Stamp = Option<(u64, u64, u64, i64, i64, i64, i64, u32, u32)>;

static HELPER_CACHE: Mutex<Option<((Stamp, Stamp), Helper)>> = Mutex::new(None);

/// What changes when a file changes: which file, its size, times (the
/// change time cannot be set back by its owner), mode and owner.
fn stamp(path: &Path) -> Stamp {
    let m = std::fs::metadata(path).ok()?;
    Some((
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.mode(),
        m.uid(),
    ))
}

fn helper_at(installed: &Path, staged: &Path, pin: Option<&str>) -> Helper {
    // Root-owned and writable by nobody else.
    let sound = std::fs::metadata(installed)
        .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0);
    let pinned = |p: &Path| pin.is_some_and(|pin| sha256::file(p).as_deref() == Some(pin));
    if sound && (pin.is_none() || pinned(installed)) {
        Helper::Ready
    } else if staged.is_file() && pinned(staged) {
        // The copy is user-writable: only the exact program Foil was built
        // with is ever offered for the password.
        Helper::SetUp(staged.to_path_buf())
    } else if sound {
        // Older than this Foil, but root's own: better than none.
        Helper::Ready
    } else {
        Helper::Absent
    }
}

const ABSENT: &str =
    "Foil's firewall helper is missing, so Foil is not fully installed. Install Foil again.";
const CHANGED: &str = "Foil's copy of its firewall helper is not the one Foil was installed with, so Foil will not set it up. Nothing was changed. Install Foil again.";

/// What `request` would do, or the sentence why it is refused. Changes
/// nothing and asks for no password. Works before the helper is set up: the
/// copy Foil came with answers the same.
pub fn preview(request: &Request) -> Result<Preview, String> {
    allowed(request, read().status)?;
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
            Some(("cut-flows", ip)) => p.flows.push(ip.to_string()),
            Some(("note", note)) => p.notes.push(note.to_string()),
            Some(("step", name)) => p.steps.extend(software::Step::from_name(name)),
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
            // The copy may have changed since it was looked at: check it
            // once more, right before asking for the password.
            if pin().is_none_or(|pin| sha256::file(&staged).as_deref() != Some(pin)) {
                return Err(CHANGED.into());
            }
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
    allowed(request, read().status)?;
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

/// One line the helper prints while it sets up software.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// It starts this step now.
    Step(software::Step),
    /// It is done.
    Done,
    /// Something to tell the user, as the helper worded it.
    Note(String),
    Nothing,
}

/// Read one line of the helper's output. Anything but its own words
/// ("step", "note", "ok") is left out: no program's raw output reaches the
/// window this way.
pub fn read_line(line: &str) -> Line {
    let line = line.trim();
    if let Some(name) = line.strip_prefix("step ") {
        return software::Step::from_name(name.trim()).map_or(Line::Nothing, Line::Step);
    }
    if line == "ok" || line.starts_with("ok ") {
        return Line::Done;
    }
    let Some(note) = line.strip_prefix("note ") else {
        return Line::Nothing;
    };
    let clean: String = note.chars().filter(|c| !c.is_control()).take(300).collect();
    if clean.trim().is_empty() {
        Line::Nothing
    } else {
        Line::Note(clean.trim().to_string())
    }
}

/// Follow the helper's output as it comes: each step to `on_step`, its
/// notes (at most 20) returned at the end. Reads at most 1 MiB.
pub fn follow(out: impl std::io::Read, on_step: &dyn Fn(software::Step)) -> Vec<String> {
    use std::io::{BufRead, BufReader};
    let mut notes = Vec::new();
    for line in BufReader::new(out.take(1024 * 1024)).lines() {
        let Ok(line) = line else { break };
        match read_line(&line) {
            Line::Step(s) => on_step(s),
            Line::Note(n) if notes.len() < 20 => notes.push(n),
            _ => {}
        }
    }
    notes
}

/// Carry out a software request like `apply`, telling `on_step` about each
/// step as the helper starts it, so the window can say what is happening
/// during a long install or download. `Ok` holds the helper's notes.
pub fn apply_steps(
    request: &Request,
    on_step: &dyn Fn(software::Step),
) -> Result<Vec<String>, String> {
    use std::io::Read;
    allowed(request, read().status)?;
    set_up()?;
    let mut child = Command::new(PKEXEC)
        .arg(HELPER)
        .args(request.words()?)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not ask for the password: {e}."))?;
    let mut err = child.stderr.take().expect("piped");
    let stderr = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = (&mut err).take(64 * 1024).read_to_end(&mut s);
        let _ = std::io::copy(&mut err, &mut std::io::sink());
        s
    });
    let mut out = child.stdout.take().expect("piped");
    let notes = follow(&mut out, on_step);
    // Past the limit: let it finish without blocking on a full pipe.
    let _ = std::io::copy(&mut out, &mut std::io::sink());
    let status = child
        .wait()
        .map_err(|e| format!("Lost track of Foil's helper: {e}."))?;
    let stderr = stderr.join().unwrap_or_default();
    forget_loaded();
    outcome(status.code(), b"", &stderr)?;
    Ok(notes)
}

/// Facts for the demo's software requests, by demo variant.
fn demo_facts() -> software::Facts {
    let variant = std::env::var("FOIL_DEMO").unwrap_or_default();
    let scanner = !["scanner-missing", "helper-step"].contains(&variant.as_str());
    software::Facts {
        clamav: scanner,
        signatures: scanner,
        services: false,
        socket: None,
        ufw: variant != "firewall-missing",
        lists: true,
        other_firewall: None,
    }
}

/// What a request would look like, without asking the helper: for the demo.
pub fn sample(request: &Request) -> Preview {
    if let Request::Software(job) = request {
        let steps = software::plan(*job, &demo_facts()).unwrap_or_default();
        return Preview {
            commands: steps.iter().filter_map(|s| s.command_line()).collect(),
            steps,
            ..Preview::default()
        };
    }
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
            .map(|t| ufw(rules::delete_args(*t, rules::Form::Twice)))
            .collect(),
        Request::RemoveAll => vec!["ufw --force delete …".into()],
        Request::FirewallOn => vec!["ufw --force enable".into()],
        Request::Software(_) => Vec::new(),
    };
    let cut: Vec<String> = match request {
        Request::Block { targets, .. } => targets
            .iter()
            .filter_map(|t| match t {
                Target::Address(ip) => Some(ip.to_string()),
                Target::Port(..) => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    Preview {
        commands,
        flows: cut.clone(),
        cut,
        ..Preview::default()
    }
}

/// The password prompt was dismissed.
pub const CANCELLED: &str = "Cancelled. Nothing was changed.";

/// What the helper's exit says, in a sentence.
fn outcome(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> Result<Vec<String>, String> {
    match code {
        Some(0) => Ok(String::from_utf8_lossy(stdout)
            .lines()
            .filter(|l| !l.starts_with("ok "))
            .map(String::from)
            .collect()),
        // pkexec: the prompt was dismissed.
        Some(126) => Err(CANCELLED.into()),
        // pkexec could not or would not run the helper; it says why.
        Some(127) => Err(refused(stderr).into()),
        Some(2) => Err(said(stderr)),
        _ => Err("Foil's helper stopped unexpectedly. Check \"Changes Foil made\".".into()),
    }
}

/// Why pkexec did not run the helper, from what it printed.
pub fn refused(stderr: &[u8]) -> &'static str {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if text.contains("no authentication agent") {
        "No password prompt could be shown: the desktop's password agent is not running. Nothing was changed. Logging out and in again starts it."
    } else if text.contains("cannot run program") || text.contains("no such file") {
        "Foil's firewall helper could not be started. Nothing was changed."
    } else if text.contains("not authorized") {
        "The password was not accepted, or this account may not make this change. Nothing was changed."
    } else {
        "The password prompt did not work. Nothing was changed."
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
                crate::out!("{line}");
            }
            return ExitCode::SUCCESS;
        }
        Some((verb, _)) if verb == "--firewall" => Err("--firewall takes nothing more.".into()),
        Some((verb, rest)) if verb == "--block" && !rest.is_empty() && rest != ["--keep"] => {
            let keep = rest[0] == "--keep";
            parse(&rest[usize::from(keep)..]).map(|targets| Request::Block { keep, targets })
        }
        Some((verb, [all])) if verb == "--unblock" && all == "--all" => Ok(Request::RemoveAll),
        Some((verb, rest)) if verb == "--unblock" && !rest.is_empty() => {
            parse(rest).map(Request::Remove)
        }
        _ => Err("Name what to block or unblock: an address, or a port like 8080/tcp.".into()),
    };
    let r = match request {
        Ok(r) => r,
        Err(wrong) => {
            crate::err!("foil: {wrong}");
            return ExitCode::from(crate::WRONG_USE);
        }
    };
    let run = || {
        let p = preview(&r)?;
        for line in p
            .commands
            .iter()
            .map(|c| format!("will run: {c}"))
            .chain(p.notes.clone())
        {
            crate::out!("{line}");
        }
        if p.commands.is_empty() {
            return Ok(vec![]);
        }
        if p.set_up {
            crate::out!(
                "First use: Foil sets up its firewall helper first, so your password is asked twice."
            );
        }
        apply(&r)
    };
    match run() {
        Ok(notes) => {
            for n in notes {
                crate::out!("{n}");
            }
            crate::out!("Done.");
            ExitCode::SUCCESS
        }
        Err(sentence) => {
            crate::err!("foil: {sentence}");
            ExitCode::from(2)
        }
    }
}

fn in_words(status: Status) -> String {
    match status {
        Status::On => "on".into(),
        Status::Off => "off".into(),
        Status::Missing => "not installed".into(),
        Status::Unreadable => "on or off, its rules are not readable".into(),
        Status::Other(o) => format!(
            "another one is in use ({}), which Foil cannot read or change",
            o.name()
        ),
    }
}

/// What Foil reads from the firewall, as lines for `--firewall` and
/// `--self-check`.
pub fn facts(snap: &crate::net::Snapshot) -> Vec<String> {
    let fw = read();
    let mut out = vec![format!(
        "firewall: {}; helper {}",
        in_words(fw.status),
        match helper() {
            Helper::Ready => "ready",
            Helper::SetUp(_) => "set up on first use",
            Helper::Absent => "missing",
        }
    )];
    let mut seen = std::collections::BTreeSet::new();
    for s in snap.listening().filter(|s| s.listens_to_network()) {
        let proto = proto_of(s);
        let program = crate::expected::program(s);
        if !seen.insert((s.local_port, proto.name(), program.clone())) {
            continue;
        }
        let reach = fw.reach_of(s);
        let shielded = matches!(
            reach,
            Reach::Blocked | Reach::BlockedByFoil(_) | Reach::Discovery
        );
        let reach = match reach {
            // Not the firewall's doing: it listens on an address only this
            // computer and its containers can reach (`net` sets this).
            _ if s.shielded && !shielded => {
                "listens where only this computer and its containers can reach it".to_string()
            }
            Reach::Unknown if fw.status == Status::On => {
                "may be a container's port, which Docker lets other computers reach past the firewall"
                    .to_string()
            }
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

/// SHA-256, to know the helper copy is the one Foil was built with.
/// Standard library only, like everything the helper touches.
mod sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    /// The digest of `data`, as 64 lower-case hex digits.
    pub fn hex(data: &[u8]) -> String {
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
        for start in (0..msg.len()).step_by(64) {
            let block = &msg[start..start + 64];
            let mut w = [0u32; 64];
            for (i, word) in w.iter_mut().take(16).enumerate() {
                let b = &block[i * 4..i * 4 + 4];
                *word = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *x = x.wrapping_add(y);
            }
        }
        h.iter().map(|x| format!("{x:08x}")).collect()
    }

    /// The digest of a file, read whole; `None` when it cannot be read.
    pub fn file(path: &std::path::Path) -> Option<String> {
        std::fs::read(path).ok().map(|b| hex(&b))
    }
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
        machine_with(enabled, policy, v4, v6, &[])
    }

    fn machine_with(
        enabled: &str,
        policy: &str,
        v4: &str,
        v6: &str,
        extra: &[(&str, &str)],
    ) -> (tempfile::TempDir, Firewall) {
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
        for (p, text) in extra {
            fs::create_dir_all(dir.path().join(p).parent().unwrap()).unwrap();
            put(p, text);
        }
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
    fn another_firewall_that_runs_is_named_and_left_alone() {
        let nothing = tempfile::tempdir().unwrap();
        let missing = read_from(nothing.path()).status;
        let off = machine("no", "DROP", "", "").1.status;
        let on = omarchy().status;
        assert_eq!(
            (missing, off, on),
            (Status::Missing, Status::Off, Status::On)
        );
        for (unit, other) in OTHER_UNITS {
            for ufw in [missing, off, on, Status::Unreadable] {
                assert_eq!(settle(ufw, &[unit]), Status::Other(other), "{unit}");
            }
            // ufw is the one at work: Foil can read and change that.
            assert_eq!(settle(on, &[UFW_UNIT, unit]), Status::On);
            assert_eq!(
                settle(Status::Unreadable, &[UFW_UNIT, unit]),
                Status::Unreadable
            );
        }
        // firewalld is named, whatever it works through.
        assert_eq!(
            settle(missing, &["nftables.service", "firewalld.service"]),
            Status::Other(Other::Firewalld)
        );
        // Nothing runs: as the files say, but "on" is not on.
        assert_eq!(settle(missing, &[]), Status::Missing);
        assert_eq!(settle(on, &[]), Status::Off);
        assert_eq!(settle(on, &[UFW_UNIT]), Status::On);

        let units = ["ufw.service", "firewalld.service", "nftables.service"];
        assert_eq!(
            active(&units, "inactive\nactive\nfailed\n"),
            ["firewalld.service"]
        );
        assert!(active(&units, "").is_empty());
    }

    #[test]
    fn beside_another_firewall_foil_blocks_nothing_and_installs_none() {
        let block = Request::Block {
            keep: false,
            targets: vec![Target::port("8080/tcp").unwrap()],
        };
        let install = Request::Software(software::Job::InstallFirewall);
        let other = Status::Other(Other::Firewalld);
        for r in [&block, &install, &Request::FirewallOn] {
            let why = allowed(r, other).unwrap_err();
            assert!(why.contains("firewalld"), "{why}");
            for s in [Status::On, Status::Off, Status::Missing] {
                assert_eq!(allowed(r, s), Ok(()));
            }
        }
        // Foil's own blocks can always go, and the scanner is no firewall.
        for r in [
            Request::RemoveAll,
            Request::Software(software::Job::SetUpScanner),
        ] {
            assert_eq!(allowed(&r, other), Ok(()));
        }
        assert_eq!(
            in_words(other),
            "another one is in use (firewalld), which Foil cannot read or change"
        );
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

    fn listener(port: u16, local: &str, process: Option<&str>, uid: u32) -> crate::net::Socket {
        crate::net::Socket {
            proto: crate::net::Proto::Tcp,
            local: local.parse().unwrap(),
            local_port: port,
            remote: "0.0.0.0".parse().unwrap(),
            remote_port: 0,
            state: 0x0A,
            uid,
            inode: port as u64,
            process: process.map(String::from),
            pid: process.map(|_| 1),
            shielded: false,
            server: false,
        }
    }

    fn open(fw: &Firewall, sockets: &[crate::net::Socket]) -> Vec<u16> {
        let mut snap = crate::net::Snapshot {
            sockets: sockets.to_vec(),
        };
        fw.shield(&mut snap);
        snap.exposed().map(|s| s.local_port).collect()
    }

    /// Omarchy with ufw-docker: its after.rules let the local network in to
    /// published container ports.
    const AFTER_DOCKER: &str =
        "*filter\n:DOCKER-USER - [0:0]\n-A DOCKER-USER -j ufw-user-forward\nCOMMIT\n";

    #[test]
    fn shielded_listeners_stop_counting_as_open() {
        let sockets = [
            listener(7073, "0.0.0.0", Some("lerd"), 1000),
            listener(53317, "0.0.0.0", Some("localsend"), 1000),
            // cupsd and the like: root, so Foil cannot name it.
            listener(631, "0.0.0.0", None, 0),
        ];
        // Behind Omarchy's firewall only what a rule lets in is open.
        assert_eq!(open(&omarchy(), &sockets), [53317]);
        // With the firewall off, everything counts, as before.
        assert_eq!(
            open(&machine("no", "DROP", OMARCHY_V4, OMARCHY_V6).1, &sockets),
            [7073, 53317, 631]
        );
    }

    #[test]
    fn a_root_listener_foil_cannot_name_is_never_shielded_where_docker_runs() {
        // docker-proxy runs as root, so it shows as an unnamed system
        // listener; Docker forwards its port past ufw's input rules.
        let proxy = listener(8080, "0.0.0.0", None, 0);
        let mine = listener(7073, "0.0.0.0", Some("lerd"), 1000);
        let other_user = listener(5432, "0.0.0.0", None, 971);
        // tailscaled, cupsd: root as well, but not on a port Docker publishes.
        let root_service = listener(631, "0.0.0.0", None, 0);
        let sockets = [
            proxy.clone(),
            mine.clone(),
            other_user.clone(),
            root_service.clone(),
        ];
        let cmdline = [
            "/usr/bin/docker-proxy",
            "-proto",
            "tcp",
            "-host-ip",
            "0.0.0.0",
            "-host-port",
            "8080",
            "-container-ip",
            "172.17.0.2",
            "-container-port",
            "80",
        ]
        .join("\u{0}");
        let docker_proxy = ("proc/2345/cmdline", cmdline.as_str());
        let comm = ("proc/2345/comm", "docker-proxy\n");
        let init = ("proc/1/comm", "systemd\n");
        for docker in [
            ("etc/ufw/after.rules", AFTER_DOCKER),
            ("sys/class/net/docker0/address", "02:42:ac:11:00:01\n"),
            ("sys/class/net/br-0123456789ab/address", "x\n"),
        ] {
            let fw = machine_with(
                "yes",
                "DROP",
                OMARCHY_V4,
                OMARCHY_V6,
                &[docker, docker_proxy, comm, init],
            )
            .1;
            assert!(fw.container(&proxy) && !fw.container(&mine) && !fw.container(&other_user));
            assert!(!fw.container(&root_service));
            assert_eq!(fw.reach_of(&proxy), Reach::Unknown);
            assert_eq!(fw.reach_of(&mine), Reach::Blocked);
            assert_eq!(open(&fw, &sockets), [8080], "{docker:?}");
            // When other users' processes are hidden, any root listener
            // Foil cannot name could be docker-proxy.
            let hidden = machine_with("yes", "DROP", OMARCHY_V4, OMARCHY_V6, &[docker]).1;
            assert_eq!(open(&hidden, &sockets), [8080, 631], "{docker:?}");
        }
        // Without Docker a root listener is judged by the rules like any.
        let plain = machine_with(
            "yes",
            "DROP",
            OMARCHY_V4,
            OMARCHY_V6,
            &[("sys/class/net/br-lan/address", "x\n")],
        )
        .1;
        assert_eq!(plain.reach_of(&proxy), Reach::Blocked);
        assert_eq!(open(&plain, &sockets), [] as [u16; 0]);
        // A docker-proxy Foil can name (rootless Docker) is never vouched for.
        assert_eq!(
            omarchy().reach_of(&listener(8080, "0.0.0.0", Some("docker-proxy"), 1000)),
            Reach::Unknown
        );
    }

    #[test]
    fn a_listener_on_one_lan_or_global_address_is_judged_like_the_others() {
        let sockets = [
            listener(7073, "192.168.178.15", Some("lerd"), 1000),
            listener(53317, "2001:db8::15", Some("localsend"), 1000),
            listener(8000, "127.0.0.1", Some("python3"), 1000),
            listener(8001, "fe80::1", Some("python3"), 1000),
        ];
        assert_eq!(open(&omarchy(), &sockets), [53317]);
        assert_eq!(
            open(&machine("no", "DROP", "", "").1, &sockets),
            [7073, 53317]
        );
    }

    #[test]
    fn a_logged_rule_lets_in_or_keeps_out_like_any_other() {
        let v4 = "### tuple ### allow_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n\
                  ### tuple ### limit_log tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in\n\
                  ### tuple ### allow_log-all udp 51820 0.0.0.0/0 any 0.0.0.0/0 in\n\
                  ### tuple ### deny_log tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\n\
                  ### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\n";
        let fw = machine("yes", "DROP", v4, "").1;
        let open = Reach::Open { limited: false };
        assert_eq!(fw.reach(22, Proto::Tcp, "sshd"), open);
        assert_eq!(fw.reach(2222, Proto::Tcp, "sshd"), open);
        assert_eq!(fw.reach(51820, Proto::Udp, "system"), open);
        assert_eq!(fw.reach(80, Proto::Tcp, "nginx"), Reach::Blocked);
        // An open policy with a logged deny still keeps others out.
        let deny = machine("yes", "ACCEPT", v4, &v4.replace("0.0.0.0/0", "::/0")).1;
        assert_eq!(deny.reach(80, Proto::Tcp, "nginx"), Reach::Blocked);
    }

    #[test]
    fn the_most_open_allow_counts_until_a_deny_for_everyone() {
        let narrow_then_broad = "### tuple ### allow tcp 8080 0.0.0.0/0 any 10.0.0.0/8 in\n\
                                 ### tuple ### allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in\n";
        assert_eq!(
            machine("yes", "DROP", narrow_then_broad, "")
                .1
                .reach(8080, Proto::Tcp, "x"),
            Reach::Open { limited: false }
        );
        let narrow_then_deny = "### tuple ### allow tcp 8080 0.0.0.0/0 any 10.0.0.0/8 in\n\
                                ### tuple ### deny tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in\n\
                                ### tuple ### allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in\n";
        assert_eq!(
            machine("yes", "DROP", narrow_then_deny, "")
                .1
                .reach(8080, Proto::Tcp, "x"),
            Reach::Open { limited: true }
        );
    }

    #[test]
    fn a_broad_accept_in_before_rules_opens_the_ports_it_covers() {
        let before = "\
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT
-A ufw-before-input -p tcp -m multiport --dports 8000,9000:9100 -j ACCEPT
-A ufw-before-input -s 192.168.178.0/24 -j ACCEPT
-A ufw-before-input -i tailscale0 -p udp -j ACCEPT
";
        let fw = machine_with("yes", "DROP", "", "", &[("etc/ufw/before6.rules", before)]).1;
        let everyone = Reach::Open { limited: false };
        let some = Reach::Open { limited: true };
        assert_eq!(fw.reach(8000, Proto::Tcp, "x"), everyone);
        assert_eq!(fw.reach(9050, Proto::Tcp, "x"), everyone);
        // Everything from the local network, or over one network card.
        assert_eq!(fw.reach(7073, Proto::Tcp, "x"), some);
        assert_eq!(fw.reach(41641, Proto::Udp, "x"), some);
        // The plain preamble Omarchy ships opens nothing.
        assert_eq!(omarchy().reach(7073, Proto::Tcp, "x"), Reach::Blocked);
    }

    #[test]
    fn ufw_conf_variants_read_as_ufw_reads_them() {
        for (conf, on) in [
            ("yes", true),
            ("\"yes\"", true),
            ("'yes'", true),
            ("YES", true),
            ("no", false),
            ("\"no\"", false),
            ("", false),
        ] {
            let fw = machine(conf, "DROP", "", "").1;
            assert_eq!(fw.status == Status::On, on, "ENABLED={conf}");
        }
    }

    #[test]
    fn without_ipv6_rules_the_firewall_still_reads() {
        let dir = tempfile::tempdir().unwrap();
        let put = |p: &str, text: &str| {
            fs::create_dir_all(dir.path().join(p).parent().unwrap()).unwrap();
            fs::write(dir.path().join(p), text).unwrap();
        };
        put("etc/ufw/ufw.conf", "ENABLED=yes\n");
        put(
            "etc/default/ufw",
            "IPV6=no\nDEFAULT_INPUT_POLICY=\"DROP\"\n",
        );
        put("etc/ufw/user.rules", OMARCHY_V4);
        let fw = read_from(dir.path());
        assert_eq!(fw.status, Status::On);
        assert_eq!(fw.reach(7073, Proto::Tcp, "lerd"), Reach::Blocked);
    }

    #[test]
    fn a_rule_naming_a_port_marks_it_as_a_servers() {
        let fw = omarchy();
        assert!(fw.names_port(53317, Proto::Udp));
        assert!(!fw.names_port(51413, Proto::Udp));
        // "allow from 10.0.0.5" names no port, so it names no server.
        let any = machine(
            "yes",
            "DROP",
            "### tuple ### allow any any 0.0.0.0/0 any 10.0.0.5 in\n",
            "",
        )
        .1;
        assert!(!any.names_port(51413, Proto::Udp));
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
    fn sha256_is_sha256() {
        assert_eq!(
            sha256::hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256::hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256::hex(&[b'a'; 1_000]),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn only_the_exact_helper_foil_was_built_with_is_ever_set_up() {
        let dir = tempfile::tempdir().unwrap();
        let (installed, staged) = (dir.path().join("installed"), dir.path().join("staged"));
        let v2 = sha256::hex(b"v2");
        let pin = Some(v2.as_str());
        assert_eq!(helper_at(&installed, &staged, pin), Helper::Absent);
        fs::write(&staged, "v2").unwrap();
        assert_eq!(
            helper_at(&installed, &staged, pin),
            Helper::SetUp(staged.clone())
        );
        // A copy someone changed is never offered for the password.
        fs::write(&staged, "v2, changed").unwrap();
        assert_eq!(helper_at(&installed, &staged, pin), Helper::Absent);
        // Nor anything at all by a Foil that knows no helper (cargo build).
        fs::write(&staged, "v2").unwrap();
        assert_eq!(helper_at(&installed, &staged, None), Helper::Absent);
        // A helper that is not root's is never trusted (tests do not run as root).
        fs::write(&installed, "v2").unwrap();
        assert_eq!(
            helper_at(&installed, &staged, pin),
            Helper::SetUp(staged.clone())
        );
    }

    #[test]
    fn a_root_owned_helper_is_replaced_only_by_the_pinned_one() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        let root = Path::new("/usr/bin/true");
        let current = sha256::file(root).unwrap();
        let newer = sha256::hex(b"v2");
        // The one Foil was built with: ready, whatever the copy holds.
        fs::write(&staged, "something else").unwrap();
        assert_eq!(helper_at(root, &staged, Some(&current)), Helper::Ready);
        // An older one, and a copy that is not the newer one: a mere
        // difference is no reason to ask for the password.
        assert_eq!(helper_at(root, &staged, Some(&newer)), Helper::Ready);
        // An older one, and the newer one beside it: set that up.
        fs::write(&staged, "v2").unwrap();
        assert_eq!(
            helper_at(root, &staged, Some(&newer)),
            Helper::SetUp(staged.clone())
        );
        // Without a pin, the helper in place is used as it is.
        assert_eq!(helper_at(root, &staged, None), Helper::Ready);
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
        let no = |stderr: &[u8]| outcome(Some(127), b"", stderr).unwrap_err();
        assert!(no(b"Error executing command as another user: Not authorized\n\nThis incident has been reported.\n").contains("password was not accepted"));
        assert!(
            no(b"Error executing command as another user: No authentication agent found.\n")
                .contains("password agent is not running")
        );
        assert!(
            no(b"Cannot run program /usr/local/lib/foil/foil-helper: No such file or directory\n")
                .contains("could not be started")
        );
        assert!(no(b"").contains("prompt did not work"));
        for sentence in [
            no(b"Not authorized"),
            no(b"No authentication agent"),
            no(b""),
        ] {
            assert!(
                sentence.ends_with("Nothing was changed.")
                    || sentence.contains("Nothing was changed.")
            );
        }
        assert_eq!(
            outcome(Some(2), b"", b"\n1.2.3.4 is your router.\n\n").unwrap_err(),
            "1.2.3.4 is your router."
        );
        assert!(outcome(None, b"", b"").is_err());
    }

    #[test]
    fn the_helpers_step_lines_are_read_as_they_come_and_nothing_else_is() {
        use software::Step;
        assert_eq!(
            read_line("step install-scanner"),
            Line::Step(Step::InstallClamav)
        );
        assert_eq!(read_line("step signatures\n"), Line::Step(Step::Signatures));
        assert_eq!(read_line("step rm-rf"), Line::Nothing, "no such step");
        assert_eq!(read_line("ok 3"), Line::Done);
        assert_eq!(
            read_line("note The fast scanner is still loading its signatures."),
            Line::Note("The fast scanner is still loading its signatures.".into())
        );
        // A program's own output never reaches the window this way.
        assert_eq!(
            read_line("error: failed to synchronize all databases"),
            Line::Nothing
        );
        assert_eq!(read_line("note \u{1b}[31m"), Line::Note("[31m".into()));
        assert_eq!(read_line("note    "), Line::Nothing);
        let seen = std::cell::RefCell::new(Vec::new());
        let out = "step install-scanner\nstep signatures\nstep start-scanner\nstep wait-scanner\nnote Still loading.\nok 4\n";
        let notes = follow(out.as_bytes(), &|s| seen.borrow_mut().push(s));
        assert_eq!(
            *seen.borrow(),
            [
                Step::InstallClamav,
                Step::Signatures,
                Step::Services,
                Step::WaitScanner
            ]
        );
        assert_eq!(notes, ["Still loading."]);
        // At most 20 notes, and no more than 1 MiB is read.
        let many = "note x\n".repeat(50);
        assert_eq!(follow(many.as_bytes(), &|_| {}).len(), 20);
        let huge = "z".repeat(3 * 1024 * 1024) + "\nstep signatures\n";
        let seen = std::cell::Cell::new(false);
        follow(huge.as_bytes(), &|_| seen.set(true));
        assert!(!seen.get(), "past the limit nothing more is read");
    }

    #[test]
    fn a_software_request_is_one_fixed_word() {
        for job in software::Job::ALL {
            assert_eq!(
                Request::Software(job).words().unwrap(),
                [job.verb().to_string()]
            );
        }
    }
}
