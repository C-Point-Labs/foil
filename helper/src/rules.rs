//! What Foil may change in the firewall, as data: the targets it can block,
//! the label its rules carry, and how to find those rules in ufw's own files.
//!
//! Shared by the helper (which changes the firewall as root) and the app
//! (which only reads `/etc/ufw/user*.rules`, as the normal user). Standard
//! library only; nothing here touches the system.

use std::fmt;
use std::net::IpAddr;

/// Most targets in one request.
pub const MAX_TARGETS: usize = 64;
/// Most rules Foil keeps in the firewall.
pub const MAX_RULES: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }

    fn parse(s: &str) -> Option<Proto> {
        match s {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            _ => None,
        }
    }
}

/// One thing Foil can block: everything going out to an address, or
/// everything coming in to a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Address(IpAddr),
    Port(u16, Proto),
}

impl Target {
    /// One address, written out in full: no names, no ranges.
    pub fn address(s: &str) -> Result<Target, String> {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| format!("\"{}\" is not an internet address.", shown(s)))?;
        Ok(Target::Address(plain(ip)))
    }

    /// "7073/tcp".
    pub fn port(s: &str) -> Result<Target, String> {
        let bad = || format!("\"{}\" is not a port like 8080/tcp.", shown(s));
        let (n, proto) = s.split_once('/').ok_or_else(bad)?;
        if n.is_empty() || n.len() > 5 || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let n: u16 = n.parse().map_err(|_| bad())?;
        if n == 0 {
            return Err(bad());
        }
        Ok(Target::Port(n, Proto::parse(proto).ok_or_else(bad)?))
    }

    /// "addr:203.0.113.7" or "port:7073/tcp", as `Display` writes them.
    pub fn parse(s: &str) -> Result<Target, String> {
        if let Some(rest) = s.strip_prefix("addr:") {
            Target::address(rest)
        } else if let Some(rest) = s.strip_prefix("port:") {
            Target::port(rest)
        } else {
            Err(format!("\"{}\" is not something Foil can block.", shown(s)))
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Address(ip) => write!(f, "addr:{ip}"),
            Target::Port(n, p) => write!(f, "port:{n}/{}", p.name()),
        }
    }
}

/// An IPv4 address written as IPv6 ("::ffff:1.2.3.4") is that IPv4 address.
pub fn plain(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Untrusted text, safe to put in a message: short, printable ASCII only.
fn shown(s: &str) -> String {
    s.chars()
        .take(48)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// How long a rule stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Life {
    /// Until the user removes it.
    Keep,
    /// Until the computer restarts: the boot it was added in.
    Boot(String),
}

impl Life {
    /// The ufw comment that marks a rule as Foil's.
    pub fn comment(&self) -> String {
        match self {
            Life::Keep => "foil:keep".into(),
            Life::Boot(id) => format!("foil:boot:{id}"),
        }
    }

    pub fn from_comment(comment: &str) -> Option<Life> {
        match comment.strip_prefix("foil:")? {
            "keep" => Some(Life::Keep),
            rest => {
                let id = rest.strip_prefix("boot:")?;
                boot_id(id).then(|| Life::Boot(id.to_string()))
            }
        }
    }
}

/// A boot id with the dashes taken out: 32 hex digits.
pub fn boot_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// One rule as ufw records it: the `### tuple ###` line of a user rules file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tuple {
    pub action: String,
    pub proto: String,
    pub dport: String,
    pub dst: String,
    pub sport: String,
    pub src: String,
    /// "in", "out", or with an interface: "in_eth0".
    pub direction: String,
    /// Rules for an application profile carry two more fields.
    pub app: bool,
    pub comment: Option<String>,
}

/// Every rule in a `user.rules` / `user6.rules` file, in order.
pub fn tuples(text: &str) -> Vec<Tuple> {
    text.lines().filter_map(tuple).collect()
}

fn tuple(line: &str) -> Option<Tuple> {
    let mut f: Vec<&str> = line
        .strip_prefix("### tuple ###")?
        .split_whitespace()
        .collect();
    let comment = match f.last() {
        Some(last) if last.starts_with("comment=") => {
            let hex = f.pop()?.strip_prefix("comment=")?;
            Some(unhex(hex)?)
        }
        _ => None,
    };
    if f.len() != 7 && f.len() != 9 {
        return None;
    }
    let s = |i: usize| f[i].to_string();
    Some(Tuple {
        action: s(0),
        proto: s(1),
        dport: s(2),
        dst: s(3),
        sport: s(4),
        src: s(5),
        direction: s(f.len() - 1),
        app: f.len() == 9,
        comment,
    })
}

fn unhex(hex: &str) -> Option<String> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    String::from_utf8(bytes?).ok()
}

/// "0.0.0.0/0" and "::/0": every address.
pub fn anywhere(net: &str) -> bool {
    net == "0.0.0.0/0" || net == "::/0" || net == "any"
}

impl Tuple {
    /// What the rule does, without ufw's logging mark: a rule added with
    /// "log" or "log-all" is written "allow_log", "deny_log-all", and so on.
    pub fn verb(&self) -> &str {
        self.action.split('_').next().unwrap_or("")
    }

    /// The target this rule blocks, when it has exactly the shape Foil
    /// writes: deny everything out to one address, or deny everything in to
    /// one port. Any other rule is not a block of a target.
    pub fn target(&self) -> Option<Target> {
        if self.action != "deny" {
            return None;
        }
        self.blocks()
    }

    /// The target this rule blocks in Foil's shape, also when it logs what
    /// it blocks ("deny_log"): such a rule is never Foil's own, but it
    /// blocks the target all the same.
    fn blocks(&self) -> Option<Target> {
        if self.verb() != "deny" || self.app || self.sport != "any" || !anywhere(&self.src) {
            return None;
        }
        match self.direction.as_str() {
            "out" if self.proto == "any" && self.dport == "any" => {
                let ip = self
                    .dst
                    .strip_suffix("/32")
                    .or_else(|| self.dst.strip_suffix("/128"))
                    .unwrap_or(&self.dst);
                Some(Target::Address(plain(ip.parse().ok()?)))
            }
            "in" if anywhere(&self.dst) => {
                let proto = Proto::parse(&self.proto)?;
                let port = single(&self.dport)?;
                if !port.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                match port.parse().ok()? {
                    0 => None,
                    n => Some(Target::Port(n, proto)),
                }
            }
            _ => None,
        }
    }

    /// The port is written twice ("53317,53317"), as Foil writes it now.
    pub fn doubled(&self) -> bool {
        self.dport.contains(',') && single(&self.dport).is_some()
    }

    /// Set when the rule carries Foil's label.
    pub fn life(&self) -> Option<Life> {
        Life::from_comment(self.comment.as_deref()?)
    }
}

/// One port, from a rule's port field: "53317", or the same port twice
/// ("53317,53317"), which is how Foil writes it (see `add_args`).
fn single(dport: &str) -> Option<&str> {
    match dport.split_once(',') {
        None => Some(dport),
        Some((a, b)) if a == b => Some(a),
        Some(_) => None,
    }
}

/// A block Foil added, found in the firewall's own files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub target: Target,
    pub life: Life,
    /// A port block from an older Foil has its port written once; it is
    /// removed in the words it was added with.
    pub form: Form,
}

/// How a port block names its port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// "53317": what Foil wrote before.
    Once,
    /// "53317,53317": what Foil writes.
    Twice,
}

/// ufw's rule files, as read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Files {
    /// `/etc/ufw/user.rules`.
    pub v4: String,
    /// `/etc/ufw/user6.rules`.
    pub v6: String,
}

impl Files {
    fn all(&self) -> impl Iterator<Item = Tuple> {
        tuples(&self.v4).into_iter().chain(tuples(&self.v6))
    }

    /// The rules Foil added: labelled as Foil's and of a shape Foil writes.
    /// A port rule sits in both files and is listed once.
    pub fn changes(&self) -> Vec<Change> {
        let mut out: Vec<Change> = Vec::new();
        for t in self.all() {
            if let (Some(target), Some(life)) = (t.target(), t.life())
                && !out.iter().any(|c| c.target == target)
            {
                let form = if t.doubled() { Form::Twice } else { Form::Once };
                out.push(Change { target, life, form });
            }
        }
        out
    }

    /// Someone else's rule already blocks this target in the same way.
    /// Foil leaves such a rule alone: adding its own would relabel it.
    pub fn foreign(&self, target: Target) -> bool {
        self.all()
            .any(|t| t.blocks() == Some(target) && (t.target().is_none() || t.life().is_none()))
    }
}

/// A setting in ufw's `ufw.conf` or `/etc/default/ufw`, as ufw itself reads
/// it: `KEY=value` at the start of a line, quotes taken off, lower case; a
/// later line wins over an earlier one.
pub fn setting(text: &str, key: &str) -> Option<String> {
    text.lines().rev().find_map(|line| {
        let (k, value) = line.split_once('=')?;
        if !k.eq_ignore_ascii_case(key) {
            return None;
        }
        let value = value.trim_end().trim_matches(|c| c == '"' || c == '\'');
        let word = !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
        word.then(|| value.to_ascii_lowercase())
    })
}

/// The service that loads ufw's rules.
pub const UFW_UNIT: &str = "ufw.service";

/// The services of other firewalls, with the name people know them by.
/// firewalld first: it works through nftables, so it says most.
pub const OTHER_FIREWALLS: [(&str, &str); 4] = [
    ("firewalld.service", "firewalld"),
    ("nftables.service", "nftables"),
    ("iptables.service", "iptables"),
    ("ip6tables.service", "iptables"),
];

/// The other firewall at work on this computer, by name: ufw is not the
/// one in use (switched on and its service loaded) and another firewall's
/// service is. `active` says whether a service has loaded its rules.
pub fn other_firewall(ufw_on: bool, active: &dyn Fn(&str) -> bool) -> Option<&'static str> {
    if ufw_on && active(UFW_UNIT) {
        return None;
    }
    OTHER_FIREWALLS
        .iter()
        .find(|(unit, _)| active(unit))
        .map(|(_, name)| *name)
}

/// ufw is set to be on, read from the text of `/etc/ufw/ufw.conf`.
pub fn enabled(conf: &str) -> bool {
    setting(conf, "ENABLED").as_deref() == Some("yes")
}

/// The arguments for `ufw` that add a block. Foil's rules go first so a
/// broader "allow" further down does not win.
///
/// A port is written twice ("53317,53317"). To ufw a rule that differs
/// from an existing one only in allow or deny is the same rule, and it
/// skips adding it: so a plain "deny 53317" is never added on a port that
/// has an "allow 53317", which is the very port one wants to close. Written
/// twice it is a rule of its own, placed above the allow, and removing it
/// leaves the allow as it was.
pub fn add_args(target: Target, life: &Life) -> Vec<String> {
    let mut a = block_args(target, Form::Twice);
    a.extend(["comment".into(), life.comment()]);
    a
}

fn block_args(target: Target, form: Form) -> Vec<String> {
    let mut a: Vec<String> = vec!["prepend".into(), "deny".into()];
    match target {
        Target::Address(ip) => a.extend(["out".into(), "to".into(), ip.to_string()]),
        Target::Port(n, p) => a.extend(
            ["in", "proto", p.name(), "to", "any", "port"]
                .map(String::from)
                .into_iter()
                .chain([match form {
                    Form::Once => n.to_string(),
                    Form::Twice => format!("{n},{n}"),
                }]),
        ),
    }
    a
}

/// The arguments for `ufw` that take a block out again, in the form it
/// was written in.
pub fn delete_args(target: Target, form: Form) -> Vec<String> {
    let mut a = block_args(target, form);
    a[0] = "delete".into();
    a.insert(0, "--force".into());
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn an_address_is_one_literal_address_and_nothing_else() {
        assert!(Target::address("203.0.113.7").is_ok());
        assert!(Target::address("2001:db8::1").is_ok());
        for bad in [
            "",
            "example.com",
            "203.0.113.0/24",
            "203.0.113.7 ",
            "203.0.113.7; reboot",
            "any",
            "-h",
            "--force",
            "203.0.113.7\n",
            "0x7f.1",
            "1.2.3",
            "fe80::1%eth0",
        ] {
            assert!(Target::address(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn a_mapped_address_is_the_ipv4_address() {
        assert_eq!(
            Target::address("::ffff:203.0.113.7"),
            Target::address("203.0.113.7")
        );
    }

    #[test]
    fn a_port_is_a_number_and_a_protocol() {
        assert_eq!(Target::port("7073/tcp"), Ok(Target::Port(7073, Proto::Tcp)));
        assert_eq!(
            Target::port("65535/udp"),
            Ok(Target::Port(65535, Proto::Udp))
        );
        for bad in [
            "0/tcp",
            "65536/tcp",
            "80",
            "80/",
            "80/any",
            "80/TCP",
            "+80/tcp",
            "80:90/tcp",
            "80,81/tcp",
            " 80/tcp",
            "http/tcp",
            "000080/tcp",
        ] {
            assert!(Target::port(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn targets_read_back_as_written() {
        for s in ["addr:203.0.113.7", "addr:2001:db8::1", "port:7073/tcp"] {
            assert_eq!(Target::parse(s).unwrap().to_string(), s);
        }
        assert!(Target::parse("203.0.113.7").is_err());
        assert!(Target::parse("rule:1").is_err());
    }

    #[test]
    fn a_message_never_echoes_control_characters() {
        let err = Target::address("1.2.3.4\u{1b}[2J\n").unwrap_err();
        assert!(err.chars().all(|c| !c.is_control()));
    }

    #[test]
    fn the_label_round_trips_and_nothing_else_is_a_label() {
        let boot = Life::Boot("e3f38a9749e74d9ab6fa48f50100f165".into());
        for life in [Life::Keep, boot] {
            assert_eq!(Life::from_comment(&life.comment()), Some(life));
        }
        for other in [
            "",
            "foil",
            "foil:",
            "foil:boot:",
            "foil:boot:xyz",
            "allow-docker-dns",
            "Foil:keep",
            "foil:keep ",
            "my foil:keep",
        ] {
            assert_eq!(Life::from_comment(other), None, "{other:?}");
        }
    }

    const OMARCHY: &str = "\
### RULES ###

### tuple ### allow udp 53317 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p udp --dport 53317 -j ACCEPT

### tuple ### allow udp 53 172.17.0.1 any 172.16.0.0/12 in comment=616c6c6f772d646f636b65722d646e73
-A ufw-user-input -p udp -d 172.17.0.1 --dport 53 -s 172.16.0.0/12 -j ACCEPT
";

    fn rule(body: &str, comment: Option<&str>) -> String {
        match comment {
            Some(c) => format!("### tuple ### {body} comment={}\n", hex(c)),
            None => format!("### tuple ### {body}\n"),
        }
    }

    #[test]
    fn reads_ufws_own_lines() {
        let t = tuples(OMARCHY);
        assert_eq!(t.len(), 2);
        assert_eq!(
            (
                t[0].action.as_str(),
                t[0].dport.as_str(),
                t[0].direction.as_str()
            ),
            ("allow", "53317", "in")
        );
        assert_eq!(t[1].comment.as_deref(), Some("allow-docker-dns"));
        assert_eq!(t[1].life(), None);
    }

    #[test]
    fn lists_only_rules_with_foils_label() {
        let files = Files {
            v4: format!(
                "{OMARCHY}{}{}{}",
                rule(
                    "deny any any 203.0.113.7 any 0.0.0.0/0 out",
                    Some("foil:keep")
                ),
                rule("deny any any 198.51.100.9 any 0.0.0.0/0 out", None),
                rule(
                    "deny tcp 7073 0.0.0.0/0 any 0.0.0.0/0 in",
                    Some("foil:keep")
                ),
            ),
            v6: rule("deny tcp 7073 ::/0 any ::/0 in", Some("foil:keep")),
        };
        let changes = files.changes();
        assert_eq!(
            changes
                .iter()
                .map(|c| c.target.to_string())
                .collect::<Vec<_>>(),
            ["addr:203.0.113.7", "port:7073/tcp"]
        );
        assert!(files.foreign(Target::address("198.51.100.9").unwrap()));
        assert!(!files.foreign(Target::address("203.0.113.7").unwrap()));
    }

    #[test]
    fn a_label_on_a_rule_foil_would_not_write_is_not_foils() {
        // Someone put Foil's label on rules of another shape: never listed,
        // so never removed.
        let files = Files {
            v4: [
                rule("allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in", Some("foil:keep")),
                rule(
                    "deny any any 203.0.113.0/24 any 0.0.0.0/0 out",
                    Some("foil:keep"),
                ),
                rule(
                    "deny any any 203.0.113.7 any 10.0.0.0/8 out",
                    Some("foil:keep"),
                ),
                rule(
                    "deny tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 in",
                    Some("foil:keep"),
                ),
                rule(
                    "deny tcp 80 0.0.0.0/0 any 0.0.0.0/0 in_eth0",
                    Some("foil:keep"),
                ),
                rule(
                    "deny any any 203.0.113.7 any 0.0.0.0/0 in",
                    Some("foil:keep"),
                ),
                rule(
                    "deny tcp 80 0.0.0.0/0 any 0.0.0.0/0 Web - in",
                    Some("foil:keep"),
                ),
            ]
            .concat(),
            v6: String::new(),
        };
        assert_eq!(files.changes(), []);
    }

    #[test]
    fn a_logged_rule_does_the_same_as_an_unlogged_one() {
        let t = tuples(
            &[
                rule("allow_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 in", None),
                rule("deny_log-all tcp 80 0.0.0.0/0 any 0.0.0.0/0 in", None),
                rule("limit tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in", None),
            ]
            .concat(),
        );
        assert_eq!(
            t.iter().map(Tuple::verb).collect::<Vec<_>>(),
            ["allow", "deny", "limit"]
        );
    }

    #[test]
    fn a_logged_block_is_someone_elses_never_foils() {
        let files = Files {
            v4: [
                rule("deny_log any any 203.0.113.7 any 0.0.0.0/0 out", None),
                rule(
                    "deny_log tcp 7073 0.0.0.0/0 any 0.0.0.0/0 in",
                    Some("foil:keep"),
                ),
            ]
            .concat(),
            v6: String::new(),
        };
        // Foil never writes a logged rule, so never lists or removes one...
        assert_eq!(files.changes(), []);
        // ...but knows it already blocks the target, and leaves it be.
        assert!(files.foreign(Target::address("203.0.113.7").unwrap()));
        assert!(files.foreign(Target::Port(7073, Proto::Tcp)));
        assert!(!files.foreign(Target::Port(7073, Proto::Udp)));
    }

    #[test]
    fn ufw_conf_is_read_the_way_ufw_reads_it() {
        for on in [
            "ENABLED=yes\n",
            "ENABLED=\"yes\"\n",
            "ENABLED='yes'\n",
            "# ENABLED=no\nENABLED=YES\n",
            "ENABLED=no\nENABLED=yes\n",
            "LOGLEVEL=low\nenabled=yes  \n",
        ] {
            assert!(enabled(on), "{on:?}");
        }
        for off in [
            "",
            "ENABLED=no\n",
            "ENABLED=yes\nENABLED=no\n",
            "#ENABLED=yes\n",
            " ENABLED=yes\n",
            "ENABLED = yes\n",
            "ENABLED=\n",
            "NOT_ENABLED=yes\n",
        ] {
            assert!(!enabled(off), "{off:?}");
        }
        assert_eq!(
            setting("DEFAULT_INPUT_POLICY=\"DROP\"\n", "DEFAULT_INPUT_POLICY").as_deref(),
            Some("drop")
        );
    }

    #[test]
    fn a_broken_comment_drops_the_line() {
        assert_eq!(
            tuples("### tuple ### deny any any 1.2.3.4 any 0.0.0.0/0 out comment=zz\n"),
            []
        );
        assert_eq!(tuples("### tuple ### deny any\n"), []);
    }

    #[test]
    fn the_commands_are_fixed_lists_of_words() {
        let ip = Target::address("203.0.113.7").unwrap();
        assert_eq!(
            add_args(ip, &Life::Keep),
            [
                "prepend",
                "deny",
                "out",
                "to",
                "203.0.113.7",
                "comment",
                "foil:keep"
            ]
        );
        assert_eq!(
            delete_args(ip, Form::Twice),
            ["--force", "delete", "deny", "out", "to", "203.0.113.7"]
        );
        let port = Target::Port(7073, Proto::Tcp);
        assert_eq!(
            add_args(port, &Life::Keep),
            [
                "prepend",
                "deny",
                "in",
                "proto",
                "tcp",
                "to",
                "any",
                "port",
                "7073,7073",
                "comment",
                "foil:keep"
            ]
        );
        assert_eq!(
            delete_args(port, Form::Twice),
            [
                "--force",
                "delete",
                "deny",
                "in",
                "proto",
                "tcp",
                "to",
                "any",
                "port",
                "7073,7073"
            ]
        );
    }

    #[test]
    fn a_port_block_is_a_rule_of_its_own_beside_an_allow() {
        // ufw skips "deny 53317" when "allow 53317" is there: to ufw they
        // are one rule. Written twice, the port makes another rule.
        let port = Target::Port(53317, Proto::Tcp);
        let args = add_args(port, &Life::Keep);
        assert_eq!(args[args.len() - 3], "53317,53317");
        let allow = "### tuple ### allow tcp 53317 0.0.0.0/0 any 0.0.0.0/0 in\n";
        let ours = format!(
            "### tuple ### deny tcp 53317,53317 0.0.0.0/0 any 0.0.0.0/0 in comment={}\n",
            hex("foil:keep")
        );
        let files = Files {
            v4: format!("{ours}{allow}"),
            v6: String::new(),
        };
        // Read back as a block of that one port, and removed as written.
        let changes = files.changes();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].target, port);
        assert_eq!(changes[0].form, Form::Twice);
        assert_eq!(
            delete_args(port, changes[0].form)
                .last()
                .map(String::as_str),
            Some("53317,53317")
        );
        // The allow is nobody's block.
        assert!(!files.foreign(port));
    }

    #[test]
    fn a_block_of_an_older_foil_is_removed_as_it_was_written() {
        let port = Target::Port(7073, Proto::Tcp);
        let files = Files {
            v4: format!(
                "### tuple ### deny tcp 7073 0.0.0.0/0 any 0.0.0.0/0 in comment={}\n",
                hex("foil:keep")
            ),
            v6: String::new(),
        };
        let changes = files.changes();
        assert_eq!(changes[0].form, Form::Once);
        assert_eq!(
            delete_args(port, changes[0].form)
                .last()
                .map(String::as_str),
            Some("7073")
        );
        // Two different ports are not one port.
        let two = "### tuple ### deny tcp 7073,7074 0.0.0.0/0 any 0.0.0.0/0 in\n";
        assert_eq!(tuples(two)[0].target(), None);
    }

    #[test]
    fn another_firewall_counts_only_when_ufw_is_not_the_one_at_work() {
        let running = |units: &'static [&'static str]| move |unit: &str| units.contains(&unit);
        // ufw on and loaded: it is the firewall, whatever else is loaded.
        assert_eq!(
            other_firewall(true, &running(&["ufw.service", "nftables.service"])),
            None
        );
        // ufw switched off, or its service not loaded: the other one counts.
        assert_eq!(
            other_firewall(false, &running(&["ufw.service", "firewalld.service"])),
            Some("firewalld")
        );
        assert_eq!(
            other_firewall(true, &running(&["nftables.service", "firewalld.service"])),
            Some("firewalld")
        );
        assert_eq!(
            other_firewall(true, &running(&["ip6tables.service"])),
            Some("iptables")
        );
        assert_eq!(other_firewall(false, &running(&[])), None);
    }
}
