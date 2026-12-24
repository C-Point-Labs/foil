//! From a request to the exact steps: which `ufw` commands run, in order.
//! Pure, so the dry run shown to the user and the real run are the same
//! plan, and every refusal is tested without touching a firewall.

use crate::guard::{self, Facts};
use crate::rules::{self, Change, Files, Life, MAX_RULES, MAX_TARGETS, Target};
use std::net::IpAddr;

/// One request. There is nothing else the helper can be asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Block these targets, until restart or (`keep`) until removed.
    Block { keep: bool, targets: Vec<Target> },
    /// Take out these blocks Foil added.
    Remove(Vec<Target>),
    /// Take out every block Foil added.
    RemoveAll,
    /// Switch the firewall on.
    FirewallOn,
    /// Take out the blocks that were only meant to last until restart.
    Expire,
}

impl Op {
    /// The request from the command line, checked word by word.
    pub fn parse(args: &[String]) -> Result<Op, String> {
        let (verb, rest) = args.split_first().ok_or("Nothing was asked.")?;
        let none = |op: Op| {
            if rest.is_empty() {
                Ok(op)
            } else {
                Err(format!("\"{verb}\" takes nothing more."))
            }
        };
        let some = |words: &[String], read: fn(&str) -> Result<Target, String>| {
            if words.is_empty() {
                return Err("Nothing to block or remove was named.".to_string());
            }
            if words.len() > MAX_TARGETS {
                return Err(format!("That is more than {MAX_TARGETS} at once."));
            }
            let mut targets = Vec::new();
            for w in words {
                let t = read(w)?;
                if !targets.contains(&t) {
                    targets.push(t);
                }
            }
            Ok(targets)
        };
        let block = |read: fn(&str) -> Result<Target, String>| {
            let (life, words) = rest
                .split_first()
                .ok_or("Say \"temp\" or \"keep\" first.")?;
            let keep = match life.as_str() {
                "keep" => true,
                "temp" => false,
                _ => return Err("Say \"temp\" or \"keep\" first.".to_string()),
            };
            Ok(Op::Block {
                keep,
                targets: some(words, read)?,
            })
        };
        match verb.as_str() {
            "block-address" => block(Target::address),
            "block-port" => block(Target::port),
            "remove" => Ok(Op::Remove(some(rest, Target::parse)?)),
            "remove-all" => none(Op::RemoveAll),
            "firewall-on" => none(Op::FirewallOn),
            "expire" => none(Op::Expire),
            _ => Err("That is not something Foil's helper does.".to_string()),
        }
    }

    pub fn targets(&self) -> &[Target] {
        match self {
            Op::Block { targets, .. } | Op::Remove(targets) => targets,
            _ => &[],
        }
    }
}

/// The firewall as it is now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub enabled: bool,
    pub files: Files,
    /// This boot's id, dashes removed.
    pub boot: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Run `ufw` with exactly these arguments.
    Ufw(Vec<String>),
    /// Close the connections to this address that are already open; the
    /// firewall only stops new ones.
    Cut(IpAddr),
    /// Have the firewall load at every start of the computer, and now.
    Service,
    /// Nothing to do for this one, and why.
    Note(String),
}

pub fn plan(op: &Op, state: &State, facts: &Facts) -> Result<Vec<Step>, String> {
    let changes = state.files.changes();
    let remove = |c: &Change| Step::Ufw(rules::delete_args(c.target, c.form));
    // Beside another firewall Foil neither adds rules to ufw nor turns it
    // on: its rules would do nothing there, or get in the other's way. The
    // window says so first; this holds for whoever asks the helper itself.
    // Taking Foil's own blocks out always goes.
    if let Some(name) = facts.other_firewall {
        match op {
            Op::Block { .. } => {
                return Err(format!(
                    "This computer uses {name} as its firewall. Foil can only block with ufw, so nothing was changed."
                ));
            }
            Op::FirewallOn => return Err(two_firewalls(name)),
            Op::Remove(_) | Op::RemoveAll | Op::Expire => {}
        }
    }
    match op {
        Op::Block { keep, targets } => {
            if !state.enabled {
                return Err(
                    "The firewall is off, so a block would do nothing. Turn the firewall on first."
                        .into(),
                );
            }
            if !*keep && !rules::boot_id(&state.boot) {
                return Err("Cannot tell this start of the computer from the next, so a block until restart is not possible.".into());
            }
            let life = if *keep {
                Life::Keep
            } else {
                Life::Boot(state.boot.clone())
            };
            // Every refusal comes before the first step.
            for t in targets {
                guard::check(*t, facts)?;
            }
            let mut steps = Vec::new();
            let mut added = 0;
            for t in targets {
                let shown = display(*t);
                if state.files.foreign(*t) {
                    steps.push(Step::Note(format!(
                        "{shown} is already blocked by a rule that is not Foil's; left as it is."
                    )));
                    continue;
                }
                match changes.iter().find(|c| c.target == *t) {
                    Some(c) if c.life == life => {
                        steps.push(Step::Note(format!("{shown} is already blocked.")));
                        continue;
                    }
                    Some(c) => steps.push(remove(c)),
                    None => added += 1,
                }
                steps.push(Step::Ufw(rules::add_args(*t, &life)));
                if let Target::Address(ip) = t {
                    steps.push(Step::Cut(*ip));
                }
            }
            if changes.len() + added > MAX_RULES {
                return Err(format!(
                    "Foil keeps at most {MAX_RULES} blocks. Remove some first."
                ));
            }
            Ok(steps)
        }
        Op::Remove(targets) => targets
            .iter()
            .map(|t| {
                changes
                    .iter()
                    .find(|c| c.target == *t)
                    .map(remove)
                    .ok_or_else(|| {
                        format!(
                            "{} is not a block Foil added, so Foil leaves it alone.",
                            display(*t)
                        )
                    })
            })
            .collect(),
        Op::RemoveAll => Ok(changes.iter().map(remove).collect()),
        Op::Expire => Ok(changes
            .iter()
            .filter(|c| matches!(&c.life, Life::Boot(id) if *id != state.boot))
            .map(remove)
            .collect()),
        // Also when ufw says it is on: it may be set to on without its
        // rules being loaded, and both steps are harmless to repeat.
        Op::FirewallOn => Ok(vec![
            Step::Ufw(vec!["--force".into(), "enable".into()]),
            Step::Service,
        ]),
    }
}

/// Why ufw is not turned on beside another firewall.
pub fn two_firewalls(name: &str) -> String {
    format!(
        "This computer already uses {name} as its firewall. Two firewalls get in each other's way, so Foil does not turn on ufw. Nothing was changed."
    )
}

fn display(t: Target) -> String {
    match t {
        Target::Address(ip) => ip.to_string(),
        Target::Port(n, p) => format!("Port {n} ({})", p.name()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Proto;

    const BOOT: &str = "e3f38a9749e74d9ab6fa48f50100f165";
    const OLD: &str = "00000000000000000000000000000001";

    fn args(s: &str) -> Vec<String> {
        s.split(' ').map(String::from).collect()
    }

    fn op(s: &str) -> Op {
        Op::parse(&args(s)).unwrap()
    }

    fn tuple(body: &str, comment: Option<&str>) -> String {
        let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
        match comment {
            Some(c) => format!("### tuple ### {body} comment={}\n", hex(c)),
            None => format!("### tuple ### {body}\n"),
        }
    }

    fn state(v4: &[String]) -> State {
        State {
            enabled: true,
            files: Files {
                v4: v4.concat(),
                v6: String::new(),
            },
            boot: BOOT.into(),
        }
    }

    fn out(ip: &str, comment: Option<&str>) -> String {
        tuple(&format!("deny any any {ip} any 0.0.0.0/0 out"), comment)
    }

    fn ufw(steps: &[Step]) -> Vec<String> {
        steps
            .iter()
            .filter_map(|s| match s {
                Step::Ufw(a) => Some(a.join(" ")),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn only_the_six_requests_exist() {
        assert_eq!(
            op("block-address temp 203.0.113.7"),
            Op::Block {
                keep: false,
                targets: vec![Target::address("203.0.113.7").unwrap()]
            }
        );
        assert_eq!(op("block-port keep 7073/tcp 7073/udp").targets().len(), 2);
        assert_eq!(op("remove addr:203.0.113.7 port:22/tcp").targets().len(), 2);
        assert_eq!(op("remove-all"), Op::RemoveAll);
        assert_eq!(op("firewall-on"), Op::FirewallOn);
        assert_eq!(op("expire"), Op::Expire);
        for bad in [
            "",
            "disable",
            "reset",
            "allow 22",
            "block-address 203.0.113.7",
            "block-address forever 203.0.113.7",
            "block-address temp",
            "block-address temp 7073/tcp",
            "block-port temp 203.0.113.7",
            "block-address temp 203.0.113.7 --force",
            "block-address temp 203.0.113.7 comment x",
            "remove",
            "remove 203.0.113.7",
            "remove 1",
            "remove-all now",
            "firewall-on --force",
            "firewall-off",
            "expire all",
            "--dry-run",
        ] {
            assert!(Op::parse(&args(bad)).is_err(), "{bad:?} was accepted");
        }
        assert!(Op::parse(&[]).is_err());
    }

    #[test]
    fn a_request_names_at_most_64_things_and_each_once() {
        let many: Vec<String> = (0..65).map(|i| format!("203.0.113.{i}")).collect();
        assert!(Op::parse(&args(&format!("block-address temp {}", many.join(" ")))).is_err());
        assert_eq!(
            op("block-address temp 203.0.113.7 203.0.113.7 ::ffff:203.0.113.7")
                .targets()
                .len(),
            1
        );
    }

    #[test]
    fn a_block_until_restart_carries_this_boot() {
        let steps = plan(
            &op("block-address temp 203.0.113.7"),
            &state(&[]),
            &Facts::default(),
        )
        .unwrap();
        assert_eq!(
            steps,
            [
                Step::Ufw(args(&format!(
                    "prepend deny out to 203.0.113.7 comment foil:boot:{BOOT}"
                ))),
                Step::Cut("203.0.113.7".parse().unwrap()),
            ]
        );
    }

    #[test]
    fn a_port_block_cuts_nothing() {
        let steps = plan(
            &op("block-port keep 7073/tcp"),
            &state(&[]),
            &Facts::default(),
        )
        .unwrap();
        assert_eq!(
            steps,
            [Step::Ufw(args(
                "prepend deny in proto tcp to any port 7073,7073 comment foil:keep"
            ))]
        );
    }

    #[test]
    fn nothing_is_blocked_while_the_firewall_is_off() {
        let off = State {
            enabled: false,
            ..state(&[])
        };
        assert!(
            plan(
                &op("block-address keep 203.0.113.7"),
                &off,
                &Facts::default()
            )
            .unwrap_err()
            .contains("firewall is off")
        );
    }

    #[test]
    fn one_refusal_stops_the_whole_request() {
        let facts = Facts {
            gateways: vec!["192.168.178.1".parse().unwrap()],
            ..Facts::default()
        };
        let err = plan(
            &op("block-address keep 203.0.113.7 192.168.178.1"),
            &state(&[]),
            &facts,
        )
        .unwrap_err();
        assert!(err.contains("your router"));
    }

    #[test]
    fn someone_elses_rule_is_left_alone() {
        let s = state(&[out("203.0.113.7", None), out("198.51.100.9", Some("mine"))]);
        let steps = plan(
            &op("block-address keep 203.0.113.7 198.51.100.9"),
            &s,
            &Facts::default(),
        )
        .unwrap();
        assert_eq!(ufw(&steps), [] as [&str; 0]);
        assert_eq!(steps.len(), 2);
        for remove in [
            "remove addr:203.0.113.7",
            "remove addr:198.51.100.9",
            "remove port:53317/udp",
        ] {
            let err = plan(&op(remove), &s, &Facts::default()).unwrap_err();
            assert!(err.contains("not a block Foil added"), "{remove}");
        }
        assert_eq!(plan(&Op::RemoveAll, &s, &Facts::default()), Ok(vec![]));
    }

    #[test]
    fn blocking_again_changes_nothing_or_only_how_long() {
        let s = state(&[out("203.0.113.7", Some(&format!("foil:boot:{BOOT}")))]);
        let same = plan(&op("block-address temp 203.0.113.7"), &s, &Facts::default()).unwrap();
        assert_eq!(ufw(&same), [] as [&str; 0]);
        let kept = plan(&op("block-address keep 203.0.113.7"), &s, &Facts::default()).unwrap();
        assert_eq!(
            ufw(&kept),
            [
                "--force delete deny out to 203.0.113.7",
                "prepend deny out to 203.0.113.7 comment foil:keep"
            ]
        );
    }

    #[test]
    fn remove_takes_out_exactly_what_was_named() {
        let s = state(&[
            out("203.0.113.7", Some("foil:keep")),
            out("203.0.113.8", Some("foil:keep")),
            tuple(
                "deny tcp 7073 0.0.0.0/0 any 0.0.0.0/0 in",
                Some("foil:keep"),
            ),
            tuple("allow udp 53317 0.0.0.0/0 any 0.0.0.0/0 in", None),
        ]);
        let one = plan(&op("remove addr:203.0.113.8"), &s, &Facts::default()).unwrap();
        assert_eq!(ufw(&one), ["--force delete deny out to 203.0.113.8"]);
        let all = plan(&Op::RemoveAll, &s, &Facts::default()).unwrap();
        assert_eq!(
            ufw(&all),
            [
                "--force delete deny out to 203.0.113.7",
                "--force delete deny out to 203.0.113.8",
                "--force delete deny in proto tcp to any port 7073",
            ]
        );
    }

    #[test]
    fn removing_is_not_held_back_by_the_guards() {
        // A block that later became the router's address can still go.
        let s = state(&[out("192.168.178.1", Some("foil:keep"))]);
        let facts = Facts {
            gateways: vec!["192.168.178.1".parse().unwrap()],
            ..Facts::default()
        };
        assert_eq!(
            plan(&op("remove addr:192.168.178.1"), &s, &facts)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn expire_takes_out_only_blocks_from_an_earlier_start() {
        let s = state(&[
            out("203.0.113.7", Some(&format!("foil:boot:{OLD}"))),
            out("203.0.113.8", Some(&format!("foil:boot:{BOOT}"))),
            out("203.0.113.9", Some("foil:keep")),
            out("203.0.113.10", None),
        ]);
        let steps = plan(&Op::Expire, &s, &Facts::default()).unwrap();
        assert_eq!(ufw(&steps), ["--force delete deny out to 203.0.113.7"]);
    }

    #[test]
    fn at_most_200_blocks() {
        let full: Vec<String> = (0..200)
            .map(|i| {
                out(
                    &format!("198.51.{}.{}", i / 250, i % 250 + 1),
                    Some("foil:keep"),
                )
            })
            .collect();
        let s = state(&full);
        assert!(
            plan(&op("block-address keep 203.0.113.7"), &s, &Facts::default())
                .unwrap_err()
                .contains("at most 200")
        );
        // One that is already there does not count twice.
        assert!(plan(&op("block-address keep 198.51.0.1"), &s, &Facts::default()).is_ok());
    }

    #[test]
    fn the_firewall_only_ever_goes_on() {
        let off = State {
            enabled: false,
            ..state(&[])
        };
        for s in [off, state(&[])] {
            let steps = plan(&Op::FirewallOn, &s, &Facts::default()).unwrap();
            assert_eq!(ufw(&steps), ["--force enable"]);
            assert_eq!(steps.last(), Some(&Step::Service));
        }
        let _ = Proto::Tcp;
    }

    #[test]
    fn beside_another_firewall_nothing_is_added_and_ufw_stays_off() {
        let facts = Facts {
            other_firewall: Some("firewalld"),
            ..Facts::default()
        };
        for ask in ["block-address keep 203.0.113.7", "block-port keep 7073/tcp"] {
            let err = plan(&op(ask), &state(&[]), &facts).unwrap_err();
            assert!(
                err.contains("firewalld") && err.contains("nothing was changed"),
                "{err}"
            );
        }
        let err = plan(&op("firewall-on"), &state(&[]), &facts).unwrap_err();
        assert!(err.contains("Two firewalls"), "{err}");
        // A block Foil added earlier can always be taken out again.
        let ours = [out("203.0.113.7", Some("foil:keep"))];
        let steps = plan(&op("remove-all"), &state(&ours), &facts).unwrap();
        assert_eq!(
            steps,
            [Step::Ufw(args("--force delete deny out to 203.0.113.7"))]
        );
    }
}
