//! What needs the person's attention, as they would count it: an open
//! threat, a program open to the network, or any other check that counts
//! against the verdict (no scanner, old signatures, the firewall off). The
//! same program on the same port over tcp and udp is one thing to a person,
//! so it is one item, and one decision applies to every key in it.

use super::Target;
use super::strata::open_threats;
use crate::model::Model;
use crate::status::{Check, Kind, Level, in_sentence};

/// One program on one port, over one or more protocols.
#[derive(Debug, Clone, PartialEq)]
pub struct PortGroup {
    /// Keys for `Action::SetExpected`, one per protocol.
    pub keys: Vec<String>,
    pub port: u16,
    pub program: String,
    pub protos: Vec<&'static str>,
    /// Every key in the group is marked expected.
    pub expected: bool,
    pub open_for_secs: u64,
    pub hint: Option<String>,
}

impl PortGroup {
    pub fn target(&self) -> Target {
        Target::Port(self.keys[0].clone())
    }

    /// Foil cannot see the program (another user's socket, usually root).
    pub fn unknown(&self) -> bool {
        self.program == "system"
    }

    /// "27036 · steam · tcp + udp", or "22 · sshd".
    pub fn label(&self) -> String {
        let mut s = format!("{} · {}", self.port, self.program);
        if self.protos.len() > 1 {
            s.push_str(&format!(" · {}", self.protos.join(" + ")));
        }
        s
    }

    /// How the verdict names it: the program, or "port 5353".
    pub fn name(&self) -> String {
        if self.unknown() {
            format!("port {}", self.port)
        } else {
            self.program.clone()
        }
    }

    /// One plain sentence on what being open means here.
    pub fn meaning(&self) -> String {
        if let Some(h) = &self.hint {
            return h.clone();
        }
        if self.unknown() {
            return format!(
                "Something on this machine listens on port {}. Foil cannot see which program without root.",
                self.port
            );
        }
        format!(
            "Other devices on your network can connect to {} on port {}.",
            self.program, self.port
        )
    }
}

/// The two choices for an open port, in one line.
pub const PORT_CHOICES: &str =
    "“This is expected” only stops Foil flagging it: the port stays open.";

/// Open ports grouped by program and port number, in port order.
pub fn port_groups(m: &Model) -> Vec<PortGroup> {
    let mut out: Vec<PortGroup> = Vec::new();
    for p in &m.open_ports {
        match out
            .iter_mut()
            .find(|g| g.port == p.port && g.program == p.program)
        {
            Some(g) => {
                g.keys.push(p.key.clone());
                if !g.protos.contains(&p.proto) {
                    g.protos.push(p.proto);
                }
                g.expected &= p.expected;
                g.open_for_secs = g.open_for_secs.max(p.open_for_secs);
                if g.hint.is_none() {
                    g.hint = p.hint.clone();
                }
            }
            None => out.push(PortGroup {
                keys: vec![p.key.clone()],
                port: p.port,
                program: p.program.clone(),
                protos: vec![p.proto],
                expected: p.expected,
                open_for_secs: p.open_for_secs,
                hint: p.hint.clone(),
            }),
        }
    }
    out.sort_by_key(|g| g.port);
    out
}

/// The group a port key belongs to.
pub fn group_of(m: &Model, key: &str) -> Option<PortGroup> {
    port_groups(m)
        .into_iter()
        .find(|g| g.keys.iter().any(|k| k == key))
}

/// A port key as the group's own (first) key, so every protocol of one
/// program selects the same thing.
pub fn canonical(m: &Model, t: Target) -> Target {
    match &t {
        Target::Port(k) => group_of(m, k).map_or(t, |g| g.target()),
        _ => t,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Threat {
        path: String,
        signature: String,
        /// The deepest folder holding it: what the files sheet highlights.
        folder: String,
        /// Its top-level folder's label, "~/Downloads".
        top: String,
    },
    Port(PortGroup),
    /// Anything else that counts against the verdict: no virus scanner,
    /// old signatures, a failed scan, the firewall off.
    Check(Check),
}

impl Item {
    /// The same thing, whatever changed about it since (how long a port
    /// has been open).
    pub fn same(&self, other: &Item) -> bool {
        match (self, other) {
            (Item::Threat { path: a, .. }, Item::Threat { path: b, .. }) => a == b,
            (Item::Port(a), Item::Port(b)) => a.keys[0] == b.keys[0],
            (Item::Check(a), Item::Check(b)) => a.kind == b.kind,
            _ => false,
        }
    }

    pub fn target(&self) -> Target {
        match self {
            Item::Threat { folder, .. } => Target::Folder(folder.clone()),
            Item::Port(g) => g.target(),
            Item::Check(c) => Target::Check(c.kind),
        }
    }

    pub fn name(&self) -> String {
        match self {
            Item::Threat { path, .. } => file_name(path).to_string(),
            Item::Port(g) => g.name(),
            Item::Check(c) => c.text.clone(),
        }
    }
}

pub fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Everything that needs attention: threats first, then open ports.
pub fn items(m: &Model) -> Vec<Item> {
    let mut v: Vec<Item> = open_threats(m)
        .into_iter()
        .map(|t| {
            let mut folder = String::new();
            let mut top = String::new();
            for f in &m.folders {
                if t.path.starts_with(&format!("{}/", f.path)) {
                    top = f.label.clone();
                    folder = f.path.clone();
                    if let Some(c) = f
                        .children
                        .iter()
                        .find(|c| t.path.starts_with(&format!("{}/", c.path)))
                    {
                        folder = c.path.clone();
                    }
                }
            }
            Item::Threat {
                path: t.path.clone(),
                signature: t.signature.clone(),
                folder,
                top,
            }
        })
        .collect();
    let ports: Vec<Item> = port_groups(m)
        .into_iter()
        .filter(|g| !g.expected)
        .map(Item::Port)
        .collect();
    v.extend(check_items(m, !v.is_empty(), !ports.is_empty()));
    v.extend(ports);
    v
}

/// Every other check that counts against the verdict, as an item of its
/// own: the scanner, the signatures, the last scan, the firewall. Threats
/// and open ports are items by themselves, except when the verdict counts
/// them and no item shows them: then the check stands in, so nothing that
/// turns the verdict is ever missing from the list.
fn check_items(m: &Model, threats: bool, ports: bool) -> Vec<Item> {
    m.verdict
        .checks
        .iter()
        .filter(|c| c.needs_attention())
        .filter(|c| match c.kind {
            Kind::Threats => !threats,
            Kind::OpenPorts => !ports,
            _ => true,
        })
        .map(|c| Item::Check(c.clone()))
        .collect()
}

/// The checks Foil offers to set up quietly (the map, the fast scanner),
/// leaving out one whose fix an item already offers.
pub fn setup_checks(m: &Model) -> Vec<Check> {
    let offered: Vec<_> = items(m)
        .iter()
        .filter_map(|i| match i {
            Item::Check(c) => c.kind.fix(),
            _ => None,
        })
        .collect();
    m.verdict
        .checks
        .iter()
        .filter(|c| c.kind.setup() && c.kind.fix().is_none_or(|f| !offered.contains(&f)))
        .cloned()
        .collect()
}

/// One piece of the verdict sentence: plain text, or a link to a thing.
#[derive(Debug, Clone, PartialEq)]
pub enum Piece {
    Text(String),
    Link(String, Target),
    /// "2 more": opens the overview.
    More(String),
}

/// "a", "a and b", "a, b and c", "a, b, c and 2 more", as pieces.
fn name_list(names: Vec<(String, Target)>) -> Vec<Piece> {
    let n = names.len();
    let shown = if n > 3 { 3 } else { n };
    let mut out = Vec::new();
    for (i, (name, t)) in names.into_iter().take(shown).enumerate() {
        if i > 0 {
            let last = i == shown - 1 && n <= 3;
            out.push(Piece::Text(if last { " and " } else { ", " }.into()));
        }
        out.push(Piece::Link(name, t));
    }
    if n > 3 {
        out.push(Piece::Text(" and ".into()));
        out.push(Piece::More(format!("{} more", n - 3)));
    }
    out
}

/// The verdict as pieces, built from its checks: open ports and threats
/// from the items, so each name is a link and tcp + udp of one program
/// count once; every other check a link to its own page.
pub fn verdict(m: &Model) -> Vec<Piece> {
    let text = &m.verdict.text;
    let Some((head, _)) = text.split_once(": ") else {
        return vec![Piece::Text(text.clone())];
    };
    let level = m.verdict.level;
    let named: Vec<&Check> = m
        .verdict
        .checks
        .iter()
        .filter(|c| c.level == level)
        .collect();
    if level == Level::Ok || named.is_empty() {
        return vec![Piece::Text(text.clone())];
    }
    let all = items(m);
    let ports: Vec<&PortGroup> = all
        .iter()
        .filter_map(|i| match i {
            Item::Port(g) => Some(g),
            _ => None,
        })
        .collect();
    let threats: Vec<&Item> = all
        .iter()
        .filter(|i| matches!(i, Item::Threat { .. }))
        .collect();
    let mut out = vec![Piece::Text(format!("{head}: "))];
    for (k, check) in named.into_iter().enumerate() {
        if k > 0 {
            out.push(Piece::Text("; ".into()));
        }
        let part = check.text.as_str();
        if check.kind == Kind::OpenPorts && !ports.is_empty() {
            match ports.as_slice() {
                [g] if g.unknown() => {
                    out.push(Piece::Link(format!("Port {}", g.port), g.target()));
                    out.push(Piece::Text(" is open to your network".into()));
                }
                [g] => {
                    out.push(Piece::Link(g.program.clone(), g.target()));
                    out.push(Piece::Text(format!(
                        " on port {} is open to your network",
                        g.port
                    )));
                }
                many => {
                    out.push(Piece::Text(format!(
                        "{} programs are open to your network: ",
                        many.len()
                    )));
                    out.extend(name_list(
                        many.iter().map(|g| (g.name(), g.target())).collect(),
                    ));
                }
            }
        } else if check.kind == Kind::Threats && !threats.is_empty() {
            match threats.as_slice() {
                [t] => {
                    out.push(Piece::Link(t.name(), t.target()));
                    out.push(Piece::Text(" was flagged as a threat".into()));
                }
                many => {
                    out.push(Piece::Text(format!("{} threats found: ", many.len())));
                    out.extend(name_list(
                        many.iter().map(|t| (t.name(), t.target())).collect(),
                    ));
                }
            }
        } else if check.kind == Kind::SuspiciousPrograms && !check.about.is_empty() {
            // Each program a link to its own page.
            let named: Vec<(String, Target)> = check
                .about
                .iter()
                .filter_map(|k| m.processes.find(k))
                .map(|s| (s.name.clone(), Target::Process(s.key.clone())))
                .collect();
            match named.as_slice() {
                [(name, t)] => {
                    out.push(Piece::Link(name.clone(), t.clone()));
                    out.push(Piece::Text(" looks suspicious".into()));
                }
                [] => out.push(Piece::Link(in_sentence(part), Target::Check(check.kind))),
                _ => {
                    out.push(Piece::Text(format!(
                        "{} programs look suspicious: ",
                        named.len()
                    )));
                    out.extend(name_list(named));
                }
            }
        } else if check.kind.fix().is_some() {
            // Its page says what is wrong and offers the fix.
            out.push(Piece::Link(in_sentence(part), Target::Check(check.kind)));
        } else {
            out.push(Piece::Text(in_sentence(part)));
        }
    }
    out
}

/// The pieces as one plain sentence.
pub fn plain(pieces: &[Piece]) -> String {
    pieces
        .iter()
        .map(|p| match p {
            Piece::Text(s) | Piece::Link(s, _) | Piece::More(s) => s.as_str(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo;

    #[test]
    fn a_suspicious_program_is_named_with_a_link_to_its_page() {
        let m = crate::ui::demo::model("process");
        let v = verdict(&m);
        assert_eq!(plain(&v), "Action needed: kdevtmpfsi looks suspicious");
        assert!(v.contains(&Piece::Link(
            "kdevtmpfsi".into(),
            Target::Process("48211@9912345".into())
        )));
        // The review reaches it through its check.
        assert!(
            items(&m)
                .iter()
                .any(|i| i.target() == Target::Check(Kind::SuspiciousPrograms))
        );
    }

    #[test]
    fn tcp_and_udp_of_one_program_are_one_item() {
        let mut m = demo();
        let mut udp = m.open_ports[0].clone();
        udp.key = udp.key.replace("tcp/", "udp/");
        udp.proto = "udp";
        m.open_ports.push(udp);
        let g = port_groups(&m);
        assert_eq!(g.len(), 5);
        assert_eq!(g[0].label(), "22 · sshd · tcp + udp");
        assert_eq!(g[0].keys.len(), 2);
        assert_eq!(
            canonical(&m, Target::Port("udp/22/sshd".into())),
            Target::Port("tcp/22/sshd".into())
        );
    }

    #[test]
    fn verdict_names_are_links() {
        let m = demo();
        let p = verdict(&m);
        assert_eq!(
            plain(&p),
            "Worth a look: 5 programs are open to your network: sshd, node, postgres and 2 more"
        );
        assert!(p.contains(&Piece::Link(
            "sshd".into(),
            Target::Port("tcp/22/sshd".into())
        )));
        assert!(p.contains(&Piece::More("2 more".into())));
        let t = super::super::demo::model("threat");
        let p = verdict(&t);
        assert!(
            p.contains(&Piece::Link(
                "invoice.pdf.exe".into(),
                Target::Folder(items(&t)[0].target().to_folder())
            )),
            "{p:?}"
        );
    }

    #[test]
    fn every_other_check_in_the_verdict_links_to_its_own_page() {
        use crate::status::Kind;
        let m = super::super::demo::model("scanner-missing");
        let p = verdict(&m);
        assert_eq!(plain(&p), "Action needed: no virus scanner is installed");
        assert!(p.contains(&Piece::Link(
            "no virus scanner is installed".into(),
            Target::Check(Kind::ScannerMissing)
        )));
        // It is an item of its own, first in the review.
        assert_eq!(items(&m)[0].target(), Target::Check(Kind::ScannerMissing));
        // The firewall off and open ports, both at "worth a look".
        let m = super::super::demo::model("firewall-off");
        let p = verdict(&m);
        assert!(p.contains(&Piece::Link(
            "the firewall is off".into(),
            Target::Check(Kind::FirewallOff)
        )));
        assert!(
            p.iter()
                .any(|x| matches!(x, Piece::Link(_, Target::Port(_))))
        );
        // The map is never part of the verdict, nor an item.
        let m = super::super::demo::model("no-map");
        assert!(
            !items(&m)
                .iter()
                .any(|i| i.target() == Target::Check(Kind::MapMissing))
        );
        assert_eq!(setup_checks(&m)[0].kind, Kind::MapMissing);
    }

    #[test]
    fn a_counted_check_without_items_stands_in_for_them() {
        use crate::status::{Check, Kind, Level};
        let mut m = demo();
        for p in &mut m.open_ports {
            p.expected = true;
        }
        // The verdict counts open ports the window does not list (yet).
        m.verdict.level = Level::Warn;
        m.verdict.checks = vec![Check {
            kind: Kind::OpenPorts,
            level: Level::Warn,
            text: "postgres on port 5432 is open to your network".into(),
            about: vec![],
        }];
        let i = items(&m);
        assert_eq!(i.len(), 1);
        assert_eq!(i[0].target(), Target::Check(Kind::OpenPorts));
    }
}

#[cfg(test)]
impl Target {
    fn to_folder(&self) -> String {
        match self {
            Target::Folder(p) => p.clone(),
            _ => String::new(),
        }
    }
}

/// One decision in a review.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Expected(Vec<String>),
    Skipped,
    Quarantined(String),
    /// Its path: marked as no threat.
    NoThreat(String),
}

/// A walk through the attention items, one at a time.
#[derive(Debug, Clone, PartialEq)]
pub struct Triage {
    pub items: Vec<Item>,
    /// The item shown; `items.len()` once every item is decided.
    pub at: usize,
    /// (item index, decision), oldest first.
    pub log: Vec<(usize, Decision)>,
}

impl Triage {
    pub fn new(items: Vec<Item>) -> Triage {
        Triage {
            items,
            at: 0,
            log: Vec::new(),
        }
    }

    pub fn current(&self) -> Option<&Item> {
        self.items.get(self.at)
    }

    /// Drop the items still to come that are no longer there (`now`: what
    /// needs attention now); decided ones stay, so Undo keeps its place.
    /// Returns whether anything went.
    pub fn prune(&mut self, now: &[Item]) -> bool {
        let before = self.items.len();
        let rest: Vec<Item> = self
            .items
            .drain(self.at.min(before)..)
            .filter(|i| now.iter().any(|n| n.same(i)))
            .collect();
        self.items.extend(rest);
        self.items.len() != before
    }

    /// The last decision can be taken back (a quarantine cannot, from here).
    pub fn can_undo(&self) -> bool {
        matches!(
            self.log.last(),
            Some((
                _,
                Decision::Expected(_) | Decision::NoThreat(_) | Decision::Skipped
            ))
        )
    }

    /// "3 marked as expected, 1 skipped".
    pub fn summary(&self) -> String {
        let count = |f: fn(&Decision) -> bool| self.log.iter().filter(|(_, d)| f(d)).count();
        let mut parts = Vec::new();
        let q = count(|d| matches!(d, Decision::Quarantined(_)));
        let e = count(|d| matches!(d, Decision::Expected(_)));
        let n = count(|d| matches!(d, Decision::NoThreat(_)));
        let s = count(|d| matches!(d, Decision::Skipped));
        if q > 0 {
            parts.push(format!("{q} moved to quarantine"));
        }
        if n > 0 {
            parts.push(format!("{n} marked as no threat"));
        }
        if e > 0 {
            parts.push(format!("{e} marked as expected"));
        }
        if s > 0 {
            parts.push(format!("{s} skipped"));
        }
        if parts.is_empty() {
            "Nothing was decided".into()
        } else {
            parts.join(", ")
        }
    }
}

#[cfg(test)]
mod triage_tests {
    use super::*;

    #[test]
    fn summary_counts_decisions() {
        let m = super::super::demo::model("threat");
        let mut t = Triage::new(items(&m));
        assert_eq!(t.items.len(), 6);
        t.log.push((0, Decision::Quarantined("x".into())));
        assert!(!t.can_undo());
        t.log.push((1, Decision::Expected(vec!["k".into()])));
        t.log.push((2, Decision::Expected(vec!["k".into()])));
        t.log.push((3, Decision::Skipped));
        assert!(t.can_undo());
        assert_eq!(
            t.summary(),
            "1 moved to quarantine, 2 marked as expected, 1 skipped"
        );
    }

    #[test]
    fn a_review_drops_items_that_went_but_keeps_what_was_decided() {
        let m = super::super::demo::model("threat");
        let mut t = Triage::new(items(&m));
        t.log.push((0, Decision::Skipped));
        t.at = 1;
        // Port 3000 (item 2) closed; everything else is still there, with
        // its open time grown.
        let mut now = items(&m);
        now.remove(2);
        if let Item::Port(g) = &mut now[1] {
            g.open_for_secs += 600;
        }
        assert!(t.prune(&now));
        assert_eq!(t.items.len(), 5);
        assert!(t.items[0].same(&items(&m)[0]), "the decided one stays");
        assert!(!t.items.iter().any(|i| i.same(&items(&m)[2])));
        assert!(!t.prune(&now), "nothing more to drop");
        // The item shown goes too: the next one takes its place.
        let shown = t.current().cloned().unwrap();
        now.retain(|i| !i.same(&shown));
        assert!(t.prune(&now));
        assert!(!t.current().unwrap().same(&shown));
    }
}
