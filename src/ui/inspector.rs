//! The inspector column: an overview of what needs attention, or, with
//! something selected, what it is, one sentence, facts and actions.

use super::answer;
use super::attention::{self, Item, PORT_CHOICES, Triage};
use super::glyph::{self, Glyph};
use super::strata::has_threat;
use super::text::{ago, clock, long, plural, short, thousands, took, total_files};
use super::{App, Target};
use crate::firewall::software::Job as Software;
use crate::firewall::{Status as Firewall, Target as Block};
use crate::model::{Action, AgentChoice, Confirm, Folder, Model, Quarantined, ScanState, Subject};
use crate::procs::{Program, Standing, Weight};
use crate::protect::Act as Act_;
use crate::setup::{Job as SetupJob, Task};
use crate::status::{Check, Fix, Kind, Level};
use adw::prelude::*;
use gtk::glib;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tone {
    #[default]
    Plain,
    Muted,
    Warn,
    Bad,
}

impl Tone {
    fn class(self) -> &'static str {
        match self {
            Tone::Plain => "foil-strong",
            Tone::Muted => "foil-muted",
            Tone::Warn => "warn",
            Tone::Bad => "bad",
        }
    }
}

/// What an action row does.
#[derive(Debug, Clone, PartialEq)]
pub enum Cmd {
    /// Hand an action to the data layer.
    Do(Action),
    /// Mark every key of one program as expected, or flag them again.
    Expect(Vec<String>, bool),
    /// In a review: leave this one and go to the next.
    Skip,
    /// In a review: take the last decision back.
    Undo,
    /// Leave the review, back to the overview.
    Back,
    /// Start a review of everything that needs attention.
    Review,
    /// Open or close the overview's "Expected (n)" list.
    ToggleExpected,
    /// Show every row of a page's list of linked things, or its first few:
    /// by the list's heading.
    ToggleLinked(String),
    /// Choose a folder to add, with the desktop's folder chooser.
    PickFolder,
    /// Add this folder to the scan list (also: undo a removal).
    AddFolder(String),
    /// Take this folder out of the scan list, with an Undo.
    RemoveFolder(String),
    /// Show the folder in the file manager.
    Open(String),
    /// Open or close the overview's "Folders (n)" list.
    ToggleFolders,
    /// Show what a protective action would do, and ask before doing it.
    Ask(Act_),
    /// On the confirmation: go ahead.
    Confirm,
    /// On the confirmation: leave everything as it is.
    Cancel,
    /// On the confirmation of a block: keep it until removed (true) or
    /// only until the computer restarts.
    Keep(bool),
    /// Put this text on the clipboard and say so.
    Copy(String),
    /// Open this thing in the inspector (an address from its place).
    Show(Target),
    /// Open or close the overview's "Places (n)" list.
    TogglePlaces,
    /// The overview with its "Places (n)" list open: every place, also
    /// those the map has no room to name.
    OpenPlaces,
    /// Show what quarantining this file does, then ask.
    Quarantine(String),
    /// Find the package this program file came from, show what removing
    /// it does, then ask.
    Uninstall(String),
    /// Show what removing Foil does, then ask.
    RemoveFoil,
    /// Show the file in the file manager, selected in its folder.
    Reveal(String),
    /// Open or close the overview's "Quarantine (n)" list.
    ToggleQuarantine,
    /// The overview with its "Quarantine (n)" list open.
    OpenQuarantine,
    /// The overview with its "Folders (n)" list open.
    OpenFolders,
    /// Show what putting this quarantined file back does, then ask.
    PutBack(String),
    /// Put this quarantined file back now (the Undo of quarantining it).
    Restore(String),
    /// Show what deleting this quarantined file does, then ask.
    DeleteForGood(String),
    /// Show what emptying the quarantine does, then ask.
    DeleteAllQuarantined,
    /// Open a terminal with the agent's sign-in; ask about the subject
    /// again when the person comes back to the window.
    SignIn(crate::ai::SignIn, Subject),
}

/// What the confirmation page asks about.
#[derive(Debug, Clone, PartialEq)]
pub enum Ask {
    /// A change to the firewall, or stopping a program.
    Protect(Act_),
    /// Move a file found by the scan into quarantine.
    /// `stop`: whether to stop what runs from it too; `None` when nothing
    /// does, or when Foil may not stop it.
    Quarantine { path: String, stop: Option<bool> },
    /// Quit while a scan runs.
    Quit,
    /// Put a quarantined file back where it was.
    Restore { id: String },
    /// Delete a quarantined file for good.
    Delete { id: String },
    /// Delete every quarantined file for good.
    DeleteAll,
    /// Remove this package, in a terminal, with the package manager.
    Uninstall { package: String },
    /// Remove Foil itself, in a terminal.
    RemoveFoil,
}

/// Where quarantined files go, as the data layer puts them (`scan`).
pub fn quarantine_dir() -> String {
    match std::env::var_os("FOIL_QUARANTINE_DIR") {
        Some(d) => d.to_string_lossy().into_owned(),
        None => "~/.local/share/foil/quarantine".into(),
    }
}

/// What removing Foil does, all of it, before the terminal opens.
pub fn remove_foil_confirm() -> Confirm {
    Confirm {
        question: "Remove Foil from this computer?".into(),
        consequences: vec![
            "Foil opens a terminal that takes away, in this order: its firewall helper with every block Foil added (this asks for your password), the background watch, the mark in the bar, Scan With Foil in the file manager, and Foil itself.".into(),
            "It then asks about each thing Foil kept: your settings, the history, the quarantine and the city database. Each is kept unless you say otherwise.".into(),
            "This window closes. The terminal ends by saying whether Foil is really gone.".into(),
            "Foil cannot undo this; installing it again brings it back, with whatever you kept.".into(),
        ],
        commands: vec![crate::uninstall::Own::Remove.command()],
        confirm: "Open the terminal".into(),
        password: false,
        // Nothing is removed by this yes: the terminal asks again.
        irreversible: false,
    }
}

/// What uninstalling `package` does: Foil only opens the terminal.
pub fn uninstall_confirm(package: &str) -> Confirm {
    Confirm {
        question: format!("Uninstall {package}?"),
        consequences: vec![
            format!("Foil opens a terminal with the package manager's own command to remove {package}, together with what only it needed."),
            "The package manager lists there what it would remove and asks before it does. Your password is asked in that terminal, not by Foil.".into(),
            "Your own files and settings stay. A program running from it keeps running until you stop it or it closes.".into(),
            "Foil cannot undo this; installing the package again brings it back.".into(),
        ],
        commands: vec![crate::uninstall::command(package).join(" ")],
        confirm: "Open the terminal".into(),
        password: false,
        // Nothing is removed by this yes: the package manager asks again.
        irreversible: false,
    }
}

/// What quarantining `path` does, in the confirmation's words.
/// `running`: what runs from it now, and `stop`: whether that is stopped.
pub fn quarantine_confirm(
    path: &str,
    running: Option<&crate::protect::FromFile>,
    stop: bool,
) -> Confirm {
    let name = file_name(path);
    let folder = path
        .rsplit_once('/')
        .map_or("its folder".to_string(), |(d, _)| {
            super::text::home_short(d)
        });
    Confirm {
        question: format!("Move {name} to quarantine?"),
        // What stops comes before what does not change: it has to be read
        // without scrolling.
        consequences: std::iter::once(format!(
            "Foil moves it out of {folder} into its quarantine folder, {}, where it cannot be started.",
            quarantine_dir()
        ))
        .chain(running.map(|r| running_words(r, stop)))
        .chain(std::iter::once(
            if running.is_some_and(|r| !r.desktop) && stop {
                "Nothing is deleted: the file can be put back from that folder. That does not start the program again."
            } else {
                "Nothing is deleted: the file can be put back from that folder."
            }
            .to_string(),
        ))
        .collect(),
        commands: Vec::new(),
        confirm: if running.is_some_and(|r| !r.desktop) && stop {
            "Quarantine and stop it"
        } else {
            "Move to quarantine"
        }
        .into(),
        password: false,
        irreversible: false,
    }
}

/// What becomes of the program that runs from a file on its way to
/// quarantine.
fn running_words(r: &crate::protect::FromFile, stop: bool) -> String {
    if r.desktop {
        return "A program runs from it now that is part of the desktop, or Foil itself. Foil does not stop it: it keeps running, and cannot be started again while its file is in quarantine.".into();
    }
    if !stop {
        return "The program running from it now keeps running until you stop it; it cannot be started again while its file is in quarantine.".into();
    }
    let mut with = Vec::new();
    match r.services.as_slice() {
        [] => {}
        [one] => with.push(format!("its service {one}")),
        many => with.push(format!("its services {}", many.join(" and "))),
    }
    if !r.others.is_empty() {
        let shown: Vec<&str> = r.others.iter().take(6).map(String::as_str).collect();
        let more = r.others.len() - shown.len();
        let more = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        with.push(format!(
            "the programs that belong to it ({}{more})",
            shown.join(", ")
        ));
    }
    let with = if with.is_empty() {
        String::new()
    } else {
        format!(", with {}", with.join(" and "))
    };
    format!(
        "Foil also stops the program that runs from it{with}, by force if needed, and checks that it is gone. Unsaved work in it is lost."
    )
}

/// Programs that still run from a file in quarantine.
fn still_running<'a>(m: &'a Model, id: &str) -> Vec<&'a Program> {
    m.processes
        .programs
        .iter()
        .filter(|p| p.held.as_ref().is_some_and(|h| h.id == id))
        .collect()
}

/// What putting a quarantined file back does, or the sentence why Foil
/// cannot (something else is at its old place now, its folder is gone).
pub fn restore_confirm(q: &Quarantined) -> Result<Confirm, String> {
    if let Some(why) = &q.blocked {
        return Err(format!(
            "{why} Move or rename that file first if you want this one back."
        ));
    }
    let name = q.name();
    let folder = q
        .original
        .rsplit_once('/')
        .map_or("its folder".to_string(), |(d, _)| {
            super::text::home_short(d)
        });
    let flagged = if q.signature.is_empty() {
        "The scanner flagged it before".to_string()
    } else {
        format!("The scanner flagged it as {}", q.signature)
    };
    let after = if q.signature == crate::quarantine::BY_HAND {
        "No scan flagged it: you moved it here yourself. It can run again once it is back."
            .to_string()
    } else {
        format!(
            "{flagged}. Foil shows it as a threat again, and every scan flags it again, until you delete it or put it in quarantine again."
        )
    };
    Ok(Confirm {
        question: format!("Put {name} back?"),
        consequences: vec![
            format!("Foil moves it back to {folder}, with the permissions it had."),
            after,
        ],
        commands: Vec::new(),
        confirm: "Put it back".into(),
        password: false,
        irreversible: false,
    })
}

/// What deleting a quarantined file does: gone for good.
/// `running`: a program still runs from it.
pub fn delete_confirm(q: &Quarantined, running: bool) -> Confirm {
    Confirm {
        question: format!("Delete {} for good?", q.name()),
        consequences: vec![
            "Foil removes it from its quarantine folder. It cannot be brought back, by Foil or otherwise.".to_string(),
        ]
        .into_iter()
        .chain(running.then(|| {
            "A program still runs from it. Deleting the file does not stop that: stop the program first.".to_string()
        }))
        .collect(),
        commands: Vec::new(),
        confirm: "Delete for good".into(),
        password: false,
        irreversible: true,
    }
}

/// What emptying the quarantine does.
pub fn delete_all_confirm(n: usize) -> Confirm {
    Confirm {
        question: match n {
            1 => "Delete the file in quarantine for good?".into(),
            n => format!("Delete all {n} files in quarantine for good?"),
        },
        consequences: vec![
            "Foil removes every file from its quarantine folder. None can be brought back.".into(),
        ],
        commands: Vec::new(),
        confirm: "Delete all for good".into(),
        password: false,
        irreversible: true,
    }
}

/// What quitting during a scan does.
pub fn quit_confirm() -> Confirm {
    Confirm {
        question: "Quit while a scan is running?".into(),
        consequences: vec![
            "The scan stops. Files it has not reached yet are not checked.".into(),
            "The last finished scan stays as it was.".into(),
        ],
        commands: Vec::new(),
        confirm: "Quit".into(),
        password: false,
        irreversible: false,
    }
}

/// A protective action waiting for the user's yes.
#[derive(Debug, Clone, PartialEq)]
pub struct Asked {
    pub act: Ask,
    /// What it would do, or why Foil refuses it.
    pub confirm: Result<Confirm, String>,
    /// Approved; the password prompt is open or the change is under way.
    pub busy: bool,
}

/// A row that only shows a fact and carries one button: a block Foil added.
#[derive(Debug, Clone, PartialEq)]
pub struct Fixed {
    pub glyph: &'static str,
    pub tone: Tone,
    pub label: String,
    pub sub: String,
    pub button: (String, Cmd),
    pub tip: String,
    /// The value a Copy button beside it puts on the clipboard.
    pub copy: Option<String>,
}

/// The second opinion about what the page shows, from whichever agent the
/// owner chose.
#[derive(Debug, Clone, PartialEq)]
pub enum Opinion {
    /// Still writing; empty before the first words.
    Writing(String),
    Answered(String),
    Failed {
        message: String,
        fix: Option<String>,
        /// The fix is a sign-in Foil opens in a terminal ("Sign in…").
        sign_in: Option<crate::ai::SignIn>,
    },
    /// The agent answers in a terminal: the question went there.
    Handed,
}

/// One line about what just happened ("Stopped scanning ~/Music"), with
/// an Undo when it can be taken back.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub text: String,
    pub tone: Tone,
    pub undo: Option<Cmd>,
}

/// What the page shows besides its own content.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Extra {
    pub opinion: Option<Opinion>,
    pub asker: Asker,
    pub notice: Option<Notice>,
    /// What the page is about, when it is the page of something picked: the
    /// same thing is the same page whatever its title says now (a count, a
    /// standing), so it refreshes in place and stays where it was scrolled.
    pub thing: Option<String>,
}

/// Who a second opinion comes from: the agent in use, by its display name.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Asker {
    /// None: no agent is chosen or set up.
    pub name: Option<String>,
    /// Second opinions are switched off: no asking at all.
    pub off: bool,
}

/// The one way the window names asking an agent: the verb is "Ask", the
/// thing is a "second opinion". "Ask Codex", "Ask Codex again", "Second
/// opinion from Codex".
impl Asker {
    pub fn of(m: &Model) -> Self {
        Asker {
            name: m.agents.iter().find(|a| a.in_use).map(|a| a.name.clone()),
            off: m.settings.agent == AgentChoice::Off,
        }
    }

    /// The action's label: "Ask Codex".
    pub fn ask(&self) -> String {
        match &self.name {
            Some(n) => format!("Ask {n}"),
            None => ASK.into(),
        }
    }

    /// The same question once more: "Ask Codex again".
    pub fn again(&self) -> String {
        match &self.name {
            Some(n) => format!("Ask {n} again"),
            None => "Ask again".into(),
        }
    }

    /// What the answer is headed with.
    pub fn head(&self) -> String {
        match &self.name {
            Some(n) => format!("Second opinion from {n}"),
            None => "Second opinion".into(),
        }
    }
}

/// The question's label before it is named after the agent in use.
pub const ASK: &str = "Ask for a second opinion";

#[derive(Debug, Clone, PartialEq)]
pub struct Act {
    pub label: String,
    pub key: &'static str,
    pub tone: Tone,
    pub cmd: Cmd,
}

/// One fact on a page: a name, its value, and what Copy puts on the
/// clipboard when the value is something a person may want elsewhere.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Fact {
    pub key: String,
    pub value: String,
    pub copy: Option<String>,
}

/// A fact to read only.
pub fn fact(key: &str, value: impl Into<String>) -> Fact {
    Fact {
        key: key.into(),
        value: value.into(),
        copy: None,
    }
}

/// A fact with Copy beside it, copying the value as shown.
pub fn copyable(key: &str, value: impl Into<String>) -> Fact {
    let value = value.into();
    Fact {
        key: key.into(),
        copy: Some(value.clone()),
        value,
    }
}

/// A fact with Copy beside it, copying `raw` ("443" for "443 · secure web").
pub fn copyable_as(key: &str, value: impl Into<String>, raw: impl Into<String>) -> Fact {
    Fact {
        key: key.into(),
        value: value.into(),
        copy: Some(raw.into()),
    }
}

/// A group of facts under a heading, with an action of its own: one threat
/// of a folder, one program talking to an address.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Section {
    pub head: String,
    pub facts: Vec<Fact>,
    pub button: Option<(String, Cmd)>,
}

/// One thing said in full on a page that reads from top to bottom (what
/// Foil did, what it checks): a quiet line above it (when it happened,
/// what it is about; may be empty), the sentence, and smaller lines under
/// it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Said {
    pub head: String,
    /// `Warn` and `Bad` mark the line above the sentence.
    pub tone: Tone,
    pub text: String,
    pub sub: Vec<String>,
}

/// Things said under one heading: a day of the record, a part of what
/// Foil does.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Told {
    pub head: String,
    pub items: Vec<Said>,
    /// A day of the record: each item's head is its time.
    pub dated: bool,
}

/// Things this one has to do with, under a heading, each opening its own
/// page: the programs that run from a folder, the servers they talk to.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Linked {
    pub head: String,
    /// What the list covers, on the heading's tooltip.
    pub tip: String,
    /// Said instead of the list when it is empty.
    pub none: String,
    pub rows: Vec<Row>,
    /// Before the page's facts: what a reader comes for.
    pub first: bool,
}

/// How many rows of a list of linked things show before "Show all".
const LINKED_SHOWN: usize = 4;

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Detail {
    /// In a review: "1 of 4".
    pub step: Option<String>,
    pub kind: String,
    pub tone: Tone,
    pub title: String,
    pub text: String,
    /// What the choices do, in one line.
    pub note: Option<String>,
    pub facts: Vec<Fact>,
    /// Groups of facts after `facts`.
    pub sections: Vec<Section>,
    /// Sentences under headings, after the facts: a page to read.
    pub told: Vec<Told>,
    /// Exact commands (the firewall change), shown as code with Copy.
    pub code: Vec<String>,
    /// Things inside this one, each opening its own page (a place's
    /// addresses).
    pub rows: Vec<Row>,
    /// What it has to do with, after everything else.
    pub linked: Vec<Linked>,
    /// Where the back button and Esc go instead of the overview, and what
    /// the button says: the place of an address.
    pub parent: Option<(String, Target)>,
    pub actions: Vec<Act>,
}

/// What stands before a row's words beyond its glyph.
pub enum Art {
    Plain,
    /// The glyph in this colour: a folder's, a place's busiest program's.
    Colour(crate::theme::Rgb),
    App(gtk::gio::Icon),
    /// A running program without an app of its own: the sign for a program,
    /// as wide as an app's icon, so the names stand in one line.
    Program,
}

impl Detail {
    /// The value Ctrl+C copies: the first copyable fact, else the commands.
    pub fn main_copy(&self) -> Option<String> {
        self.facts
            .iter()
            .chain(self.sections.iter().flat_map(|s| s.facts.iter()))
            .find_map(|f| f.copy.clone())
            .or_else(|| (!self.code.is_empty()).then(|| self.code.join("\n")))
            .or_else(|| {
                (!self.rows.is_empty()).then(|| {
                    self.rows
                        .iter()
                        .map(|r| r.label.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
            })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub glyph: &'static str,
    /// Drawn instead of `glyph`: the row's kind or state as an icon.
    pub icon: Option<Glyph>,
    pub tone: Tone,
    pub label: String,
    pub sub: String,
    pub target: Target,
    /// A button on the row itself ("Flag again").
    pub button: Option<(String, Cmd)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Overview {
    pub title: String,
    pub text: String,
    pub rows: Vec<Row>,
    /// Ports marked as expected, under a collapsed "Expected (n)".
    pub expected: Vec<Row>,
    pub expanded: bool,
    /// The scanned folders, under a collapsed "Folders (n)".
    pub folders: Vec<Row>,
    /// What the last scan left out or could not read, under the folders.
    pub scan_notes: Vec<String>,
    pub folders_open: bool,
    /// Every place connected to now, under a collapsed "Places (n)".
    pub places: Vec<Row>,
    pub places_open: bool,
    /// The folder list differs from Foil's defaults.
    pub customised: bool,
    /// A scan runs now (no scan actions are offered then).
    pub scanning: bool,
    /// Every block Foil added to the firewall, each with "Remove".
    pub changes: Vec<Fixed>,
    /// Files in quarantine, under a collapsed "Quarantine (n)".
    pub quarantine: Vec<Row>,
    pub quarantine_open: bool,
    /// What Foil can set up that the verdict does not depend on (the
    /// map's city database, the fast scanner), under a quiet "Set up".
    pub setup: Vec<Row>,
    /// Rows whose fix runs now, with how far it got when that is known.
    pub running: Vec<(Target, Option<f32>)>,
    /// What Foil did and what it checks, each opening its page: the last
    /// rows, under a quiet "Foil".
    pub about: Vec<Row>,
}

/// Check every file again, also those unchanged since they were last found
/// clean: the secondary scan, for when the last result is in doubt. Every
/// folder, or only `folder`.
pub fn scan_everything(folder: Option<&str>) -> Act {
    Act {
        label: match folder {
            None => "Scan everything again",
            Some(_) => "Scan every file here again",
        }
        .into(),
        key: "",
        tone: Tone::Plain,
        cmd: Cmd::Do(Action::ScanEverything(
            folder.map(str::to_string).into_iter().collect(),
        )),
    }
}

/// The question for a second opinion a page offers, if any.
pub fn subject_of(d: &Detail) -> Option<Subject> {
    d.actions.iter().find_map(|a| match &a.cmd {
        Cmd::Do(Action::Explain(s)) => Some(s.clone()),
        _ => None,
    })
}

/// A folder or subfolder by path, with the top-level folder it belongs to.
pub fn find_folder<'a>(m: &'a Model, path: &str) -> Option<(&'a Folder, Option<&'a Folder>)> {
    for f in &m.folders {
        if f.path == path {
            return Some((f, None));
        }
        if let Some(c) = f.children.iter().find(|c| c.path == path) {
            return Some((c, Some(f)));
        }
    }
    None
}

fn folder_title(f: &Folder, parent: Option<&Folder>) -> String {
    match parent {
        Some(p) => format!("{}/{}", p.label, f.label),
        None => f.label.clone(),
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn explain(subject: Subject) -> Act {
    Act {
        // Named after the agent in use when shown (`Inspector::actions`).
        label: ASK.into(),
        key: "a",
        tone: Tone::Plain,
        cmd: Cmd::Do(Action::Explain(subject)),
    }
}

fn skip() -> Act {
    Act {
        label: "Skip".into(),
        key: "→",
        tone: Tone::Plain,
        cmd: Cmd::Skip,
    }
}

/// The folds of the overview that are open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Folds {
    pub expected: bool,
    pub folders: bool,
    pub places: bool,
    pub quarantine: bool,
}

pub fn overview(m: &Model, folds: Folds) -> Overview {
    let rows: Vec<Row> = attention::items(m)
        .into_iter()
        .map(|i| match &i {
            Item::Threat { top, .. } => Row {
                glyph: "■",
                icon: None,
                tone: Tone::Bad,
                label: i.name(),
                sub: format!("threat in {top}"),
                target: i.target(),
                button: None,
            },
            Item::Port(g) => Row {
                glyph: "▲",
                icon: None,
                tone: Tone::Warn,
                label: g.label(),
                // The verdict says they are open to the network; each row
                // says for how long, and what Foil cannot see.
                sub: if g.unknown() {
                    format!("open for {} · program not visible", short(g.open_for_secs))
                } else {
                    format!("open for {}", short(g.open_for_secs))
                },
                target: g.target(),
                button: None,
            },
            Item::Check(c) => check_row(m, c),
        })
        .collect();
    let setup: Vec<Row> = attention::setup_checks(m)
        .iter()
        .map(|c| check_row(m, c))
        .collect();
    let running = rows
        .iter()
        .chain(&setup)
        .filter_map(|r| match &r.target {
            Target::Check(k) => match fix_job(m, *k).map(|j| m.setup.task(j)) {
                Some(crate::setup::Task::Running { fraction, .. }) => {
                    Some((r.target.clone(), fraction))
                }
                _ => None,
            },
            _ => None,
        })
        .collect();
    let expected = attention::port_groups(m)
        .into_iter()
        .filter(|g| g.expected)
        .map(|g| Row {
            glyph: "·",
            icon: Some(Glyph::Expected),
            tone: Tone::Muted,
            label: g.label(),
            // The section says they are expected; the row says for how long.
            sub: format!("open for {}", short(g.open_for_secs)),
            target: g.target(),
            button: Some(("Flag again".into(), Cmd::Expect(g.keys.clone(), false))),
        })
        .collect();
    // Old or missing signatures have a row of their own: not "checks out".
    let signatures_row = m
        .verdict
        .checks
        .iter()
        .any(|c| matches!(c.kind, Kind::OldSignatures | Kind::NoSignatures));
    let scanner = match (&m.scanner, m.signature_age_secs) {
        (Some(_), Some(_)) if signatures_row => "The scanner is running.".into(),
        (Some(_), Some(age)) => format!(
            "The scanner is running and its signatures are {} old.",
            long(age)
        ),
        (Some(_), None) => "The scanner is running.".into(),
        // Its own row says so, with the fix.
        (None, _) => String::new(),
    };
    let changes = m
        .protection
        .changes
        .iter()
        .map(|c| Fixed {
            glyph: "·",
            tone: Tone::Muted,
            label: c.label.clone(),
            sub: c.detail.clone(),
            button: ("Remove…".into(), Cmd::Ask(Act_::Unblock(vec![c.target]))),
            tip: "Shows what removing this block does, then asks".into(),
            copy: Some(block_words(c.target)),
        })
        .collect();
    let (title, text) = if rows.is_empty() {
        (
            "Nothing needs you".to_string(),
            if super::text::counting(m) {
                "No open ports you did not approve. Files are still being counted.".into()
            } else if matches!(m.scan, ScanState::Never) {
                "No open ports you did not approve. No scan yet.".into()
            } else {
                format!(
                    "No open ports you did not approve · no threats in {} files.",
                    thousands(total_files(m))
                )
            },
        )
    } else {
        (
            "Needs your attention".to_string(),
            format!("Everything else checks out. {scanner}")
                .trim_end()
                .to_string(),
        )
    };
    let folders = m
        .folders
        .iter()
        .filter(|f| !f.outside)
        .map(|f| Row {
            glyph: if has_threat(f) { "■" } else { "·" },
            icon: (!has_threat(f)).then_some(Glyph::Folder),
            tone: if has_threat(f) {
                Tone::Bad
            } else {
                Tone::Muted
            },
            label: f.label.clone(),
            sub: {
                let n = if f.counted {
                    crate::scan::files(f.files)
                } else {
                    "counting…".into()
                };
                if f.default {
                    n
                } else {
                    format!("added by you · {n}")
                }
            },
            target: Target::Folder(f.path.clone()),
            button: None,
        })
        .collect();
    let places = m
        .places
        .iter()
        .map(|p| Row {
            glyph: "·",
            icon: Some(Glyph::Place),
            tone: Tone::Muted,
            label: p.label.clone(),
            sub: format!(
                "{} · {}",
                plural(p.connections, "connection", "connections"),
                p.programs.join(", ")
            ),
            target: Target::Place(p.label.clone()),
            button: None,
        })
        .collect();
    Overview {
        title,
        text,
        rows,
        expected,
        expanded: folds.expected,
        folders,
        scan_notes: if matches!(m.scan, ScanState::Running { .. }) {
            Vec::new()
        } else {
            m.scan_warnings.sentences()
        },
        folders_open: folds.folders,
        places,
        places_open: folds.places,
        customised: m.folders_customised,
        scanning: matches!(m.scan, ScanState::Running { .. }),
        changes,
        quarantine: m.quarantine.iter().map(|q| quarantine_item(m, q)).collect(),
        quarantine_open: folds.quarantine,
        setup,
        running,
        about: super::record::rows(m),
    }
}

/// The search page's kind: one page, updated in place while typing.
pub const SEARCH_KIND: &str = "Search";

/// What was found for `query`: rows that open the same pages the window
/// opens, under one line saying how many, or that nothing matches.
pub fn search_page(m: &Model, query: &str) -> Detail {
    let rows = super::search::find(m, query);
    Detail {
        kind: SEARCH_KIND.into(),
        title: "Search".into(),
        text: super::search::summary(query, rows.len()),
        rows,
        ..Default::default()
    }
}

/// A quarantined file as a row: its name, what it was flagged as, when.
fn quarantine_item(m: &Model, q: &Quarantined) -> Row {
    let when = format!("moved {}", ago(m.now.saturating_sub(q.time)));
    Row {
        glyph: "·",
        icon: Some(Glyph::Threat),
        tone: Tone::Muted,
        label: q.name().to_string(),
        sub: if q.signature.is_empty() {
            when
        } else {
            format!("{} · {when}", q.signature)
        },
        target: Target::Quarantined(q.id.clone()),
        button: None,
    }
}

/// A file in quarantine: what it is, where it was, and what can be done
/// with it.
fn quarantine_page(m: &Model, id: &str) -> Option<Detail> {
    let q = m.quarantine.iter().find(|q| q.id == id)?;
    let name = q.name().to_string();
    let age = m.now.saturating_sub(q.time);
    let mut facts = vec![copyable("File name", name.clone())];
    match q.original.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => facts.push(copyable_as(
            "Was in",
            super::text::home_short(dir),
            dir.to_string(),
        )),
        _ => facts.push(fact("Was in", "not known")),
    }
    facts.push(copyable_as(
        "Moved",
        format!("{} · {}", ago(age), date(q.time)),
        date(q.time),
    ));
    if q.signature == crate::quarantine::BY_HAND {
        facts.push(fact("Why", "You moved it here from its program's page"));
    } else if !q.signature.is_empty() {
        facts.push(copyable("Signature", q.signature.clone()));
    }
    facts.push(copyable_as(
        "Size",
        super::text::bytes(q.size),
        q.size.to_string(),
    ));
    if let Some(h) = &q.sha256 {
        facts.push(copyable("SHA-256", h.clone()));
    }
    let mut actions = Vec::new();
    let running = still_running(m, id);
    if let Some(p) = running.first() {
        facts.push(fact(
            "Still running",
            running
                .iter()
                .map(|p| format!("{} ({})", p.name, p.pid))
                .collect::<Vec<_>>()
                .join("\n"),
        ));
        actions.push(Act {
            label: format!("Show {}, which still runs", p.name),
            key: "",
            tone: Tone::Warn,
            cmd: Cmd::Show(Target::Process(p.key.clone())),
        });
    }
    actions.push(Act {
        label: "Put it back…".into(),
        key: "p",
        tone: Tone::Plain,
        cmd: Cmd::PutBack(q.id.clone()),
    });
    actions.push(Act {
        label: "Delete for good…".into(),
        key: "Delete",
        tone: Tone::Plain,
        cmd: Cmd::DeleteForGood(q.id.clone()),
    });
    actions.push(explain(Subject::Quarantined { id: q.id.clone() }));
    Some(Detail {
        kind: "In quarantine".into(),
        tone: if running.is_empty() {
            Tone::Muted
        } else {
            Tone::Warn
        },
        title: name,
        text: {
            let mut text: String = match q.signature.as_str() {
                "" | crate::quarantine::BY_HAND => {
                    "Foil moved this file here, where it cannot be started.".into()
                }
                sig => format!(
                    "Foil moved this file here, where it cannot be started, because the scanner flagged it as {sig}."
                ),
            };
            if !running.is_empty() {
                text.push_str(" A program that started from it before that still runs: it goes on until you stop it.");
            }
            text
        },
        note: q.blocked.clone(),
        facts,
        actions,
        ..Default::default()
    })
}

/// A moment as a local date and time: "12 Dec 2026, 14:05".
fn date(secs: u64) -> String {
    glib::DateTime::from_unix_local(secs as i64)
        .and_then(|t| t.format("%-d %b %Y, %H:%M"))
        .map(|s| s.to_string())
        .unwrap_or_else(|_| "unknown".into())
}

/// The background job that fixes a check, when it is one (`setup`).
fn fix_job(m: &Model, kind: Kind) -> Option<SetupJob> {
    match kind.fix()? {
        Fix::Map => Some(SetupJob::Map),
        Fix::Helper(j) => Some(SetupJob::Helper(j)),
        // No scan without a scanner: setting it up comes first.
        Fix::Scan if m.scanner.is_none() => Some(SetupJob::Helper(Software::SetUpScanner)),
        _ => None,
    }
}

/// A check as a row: one plain sentence, and the one thing Foil can do
/// about it. While that runs, the second line says how far it got.
pub fn check_row(m: &Model, c: &Check) -> Row {
    let (glyph, tone) = match c.level {
        _ if c.kind.setup() => ("·", Tone::Muted),
        Level::Bad => ("■", Tone::Bad),
        Level::Warn => ("▲", Tone::Warn),
        Level::Ok => ("·", Tone::Muted),
    };
    let task = fix_job(m, c.kind).map(|j| m.setup.task(j));
    let (sub, button) = match task {
        Some(Task::Running { doing, .. }) => (
            doing,
            // A download can be stopped; the helper's steps run to the end.
            (fix_job(m, c.kind) == Some(SetupJob::Map))
                .then(|| ("Stop".into(), Cmd::Do(Action::StopSetUp(SetupJob::Map)))),
        ),
        // The row is narrow: the page says in full why the update is
        // needed first.
        Some(Task::Failed(_)) if update_first(m, c.kind).is_some() => {
            ("needs a system update".into(), fix_button(m, c.kind))
        }
        Some(Task::Failed(why)) => (why, fix_button(m, c.kind)),
        _ => (check_why(c), fix_button(m, c.kind)),
    };
    Row {
        glyph,
        icon: None,
        tone,
        label: check_title(c),
        sub,
        target: Target::Check(c.kind),
        button,
    }
}

/// A check's row, in a few words: the column is narrow, and the button
/// beside it takes room. Its page says it in full.
fn check_title(c: &Check) -> String {
    match c.kind {
        Kind::ScannerMissing => "No virus scanner".into(),
        Kind::NoSignatures => "No virus signatures".into(),
        Kind::OldSignatures => "Old virus signatures".into(),
        Kind::SlowScanner => "Fast scanner not running".into(),
        Kind::NoScan => "No scan yet".into(),
        Kind::FirewallOff => "Firewall off".into(),
        Kind::FirewallMissing => "No firewall".into(),
        Kind::FirewallUnreadable => "Firewall unreadable".into(),
        Kind::FirewallOther => "Another firewall".into(),
        Kind::MapMissing => "Places not on the map".into(),
        Kind::MapUnreadable => "City database unreadable".into(),
        Kind::WatchStopped => "Watch not running".into(),
        Kind::WatchPaused => "Watch paused".into(),
        Kind::WatchOff => "Background watch off".into(),
        Kind::SuspiciousPrograms if c.about.len() > 1 => {
            format!("{} suspicious programs", c.about.len())
        }
        // Room is short beside the button: the name, as written; the
        // second line says the rest.
        Kind::SuspiciousPrograms => c
            .text
            .strip_suffix(" looks suspicious")
            .unwrap_or(&c.text)
            .to_string(),
        _ => sentence(&c.text),
    }
}

/// "the firewall is off" as a sentence's start: "The firewall is off".
fn sentence(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// The second line of a check's row: why it matters, or what fixing it
/// takes.
fn check_why(c: &Check) -> String {
    match c.kind {
        Kind::ScannerMissing => "ClamAV, free · about 200 MB".into(),
        Kind::NoSignatures => "about 170 MB from ClamAV".into(),
        Kind::OldSignatures => c
            .text
            .strip_prefix("Signatures ")
            .unwrap_or("new viruses come out every day")
            .into(),
        Kind::SlowScanner => "scans work, but slowly".into(),
        Kind::NoScan => "files not checked yet".into(),
        Kind::ScanFailed => c
            .about
            .first()
            .cloned()
            .unwrap_or_else(|| "the scanner stopped before it was done".into()),
        Kind::OldScan => "scan to check your files again".into(),
        Kind::Threats | Kind::OpenPorts => "go through them one by one".into(),
        Kind::FirewallOff => "your network can reach what is open here".into(),
        Kind::FirewallMissing => "ufw, Omarchy's firewall".into(),
        Kind::FirewallUnreadable => "Foil looks again by itself".into(),
        Kind::FirewallOther => "Foil cannot read or change it".into(),
        Kind::MapMissing | Kind::MapUnreadable => {
            format!("free city database · {} MB", crate::setup::MAP_MB)
        }
        Kind::MapOld => format!("a new one each month: DB-IP · {} MB", crate::setup::MAP_MB),
        Kind::WatchStopped => "new files go unchecked".into(),
        Kind::WatchPaused => match c.text.rsplit_once(" since ") {
            Some((_, since)) => format!("since {since}"),
            None => "new files go unchecked".into(),
        },
        Kind::WatchOff => "checks arriving files".into(),
        Kind::SuspiciousPrograms if c.about.len() == 1 => "looks suspicious".into(),
        Kind::SuspiciousPrograms => "see what Foil found in each".into(),
        Kind::Scanner
        | Kind::Signatures
        | Kind::Scan
        | Kind::Ports
        | Kind::Firewall
        | Kind::Watch => String::new(),
    }
}

/// The job that fixes this check could not be done because the system is
/// behind what the software servers offer, and Omarchy's update can be
/// started from here.
fn update_first(m: &Model, kind: Kind) -> Option<SetupJob> {
    let job = fix_job(m, kind)?;
    (m.updater && m.setup.task(job) == Task::Failed(crate::firewall::software::BEHIND.to_string()))
        .then_some(job)
}

/// The one button on a check's row: what fixes it, or what has to come
/// first.
fn fix_button(m: &Model, kind: Kind) -> Option<(String, Cmd)> {
    match update_first(m, kind) {
        Some(job) => Some(("Update…".into(), Cmd::Do(Action::UpdateSystem(job)))),
        None => fix_offer(m, kind),
    }
}

/// What fixes a check.
fn fix_offer(m: &Model, kind: Kind) -> Option<(String, Cmd)> {
    let ask = |label: &str, job| Some((label.to_string(), Cmd::Ask(Act_::Software(job))));
    match kind.fix()? {
        Fix::Helper(Software::SetUpScanner) => match kind {
            Kind::ScannerMissing => ask("Install…", Software::SetUpScanner),
            Kind::NoSignatures => ask("Download…", Software::SetUpScanner),
            _ => ask("Start…", Software::SetUpScanner),
        },
        Fix::Helper(Software::UpdateSignatures) => ask("Update…", Software::UpdateSignatures),
        Fix::Helper(Software::InstallFirewall) => ask("Install…", Software::InstallFirewall),
        Fix::FirewallOn => Some(("Turn on…".into(), Cmd::Ask(Act_::FirewallOn))),
        Fix::Scan if m.scanner.is_none() => ask("Set up scanner…", Software::SetUpScanner),
        Fix::Scan if matches!(m.scan, ScanState::Running { .. }) => None,
        Fix::Scan if kind == Kind::NoScan => {
            Some(("Scan now".into(), Cmd::Do(Action::Scan(Vec::new()))))
        }
        Fix::Scan => Some(("Scan again".into(), Cmd::Do(Action::Scan(Vec::new())))),
        Fix::Map if kind == Kind::MapOld => {
            Some(("Update".into(), Cmd::Do(Action::SetUp(SetupJob::Map))))
        }
        Fix::Map => Some(("Download".into(), Cmd::Do(Action::SetUp(SetupJob::Map)))),
        Fix::Review => Some(("Review".into(), Cmd::Review)),
        Fix::LookAgain => Some(("Look again".into(), Cmd::Do(Action::Refresh))),
        Fix::Watch if kind == Kind::WatchPaused => {
            Some(("Resume".into(), Cmd::Do(Action::ResumeWatch)))
        }
        Fix::Watch => Some((
            if kind == Kind::WatchOff {
                "Turn on"
            } else {
                "Start"
            }
            .into(),
            Cmd::Do(Action::SetSetting(crate::settings::Setting::Watch(true))),
        )),
    }
}

/// "Show places on the map", when the city database is missing or cannot
/// be read and is not being downloaded.
pub fn map_offer(m: &Model) -> Option<Act> {
    let missing = m
        .verdict
        .checks
        .iter()
        .any(|c| matches!(c.kind, Kind::MapMissing | Kind::MapUnreadable));
    (missing && !m.setup.task(SetupJob::Map).running()).then(|| Act {
        label: format!(
            "Show places on the map ({} MB download)",
            crate::setup::MAP_MB
        ),
        key: "",
        tone: Tone::Plain,
        cmd: Cmd::Do(Action::SetUp(SetupJob::Map)),
    })
}

/// A check's own page: what is wrong, why, and the fix.
fn check_page(m: &Model, kind: Kind) -> Option<Detail> {
    let c = m.verdict.checks.iter().find(|c| c.kind == kind)?;
    let row = check_row(m, c);
    let mut facts = Vec::new();
    let text = match kind {
        Kind::ScannerMissing => {
            "Without a virus scanner Foil cannot check your files. Foil can install ClamAV, the free scanner Arch Linux provides, download its virus signatures and start it. It asks for your password once."
        }
        Kind::NoSignatures => {
            "ClamAV is installed, but has no virus signatures yet: it cannot recognise anything without them. Foil can download them and start the scanner. It asks for your password once."
        }
        Kind::OldSignatures => {
            "The virus signatures have not been updated for a while, so the newest viruses are not recognised. Foil can update them now; it asks for your password."
        }
        Kind::SlowScanner => {
            "ClamAV works, but its fast scanner (the background service that keeps the signatures loaded) is not running, so every scan starts slowly. Foil can start it; it asks for your password."
        }
        Kind::NoScan => {
            "Foil has not checked your files yet. A scan reads every file in the folders on the list; you can keep working meanwhile."
        }
        Kind::ScanFailed => {
            "The last scan stopped before it was done, so your files were not all checked."
        }
        Kind::OldScan => {
            "The last scan was more than a week ago. A new scan only reads files that changed since."
        }
        Kind::Threats | Kind::OpenPorts => "Go through them one by one: each has its own choices.",
        Kind::FirewallOff => {
            "The firewall is installed but off, so other computers on your network can connect to whatever is open here."
        }
        Kind::FirewallMissing => {
            "No firewall is installed, so nothing keeps other computers on your network out. Foil can install ufw, the firewall Omarchy uses, and turn it on. It asks for your password once."
        }
        Kind::FirewallUnreadable => {
            "The firewall's settings can only be read by the administrator, so Foil cannot tell what gets in. It looks again by itself."
        }
        Kind::FirewallOther => {
            "Foil works with ufw, the firewall Omarchy uses. This computer uses another one. Only the administrator can read its rules, so Foil cannot tell what gets in. Foil also cannot block addresses or close ports here: do that in the firewall's own settings. Foil does not install ufw beside it, because two firewalls get in each other's way."
        }
        Kind::MapMissing | Kind::MapUnreadable | Kind::MapOld => {
            "Foil places connections on the map with DB-IP's free city database (IP to City Lite). It is downloaded once a month as you, into Foil's own folder; no password is needed. This is optional: the verdict does not depend on it."
        }
        Kind::Watch => {
            "While this window is closed, Foil keeps watch as you: it checks files a moment after they arrive or change in the folders on your list, checks a game when Steam has installed or updated it, scans the folder list once a day, and keeps the 24-hour record of your connections going. A threat is told on your desktop at once. It never asks for your password, and you switch it off in Settings."
        }
        Kind::WatchStopped => {
            "The background watch is switched on, but it is not running: new files, games and ports go unchecked until you open Foil. Foil can start it now; no password is needed."
        }
        Kind::SuspiciousPrograms => {
            "When you last looked at the running programs, Foil found signs of malware: a program running from a file that was deleted or from memory, from a temporary folder, posing as part of the system, mining crypto currency, or controlled from another computer. Open each to see what Foil saw and what you can do. A program you know can be marked as expected."
        }
        Kind::WatchPaused => {
            "You paused the background watch. Until you resume it Foil checks no files by itself: not those that arrive, not the games Steam installs, and no daily scan. It remembers what came in and checks that then. It still looks at the network and the running programs once a minute, and a scan you start yourself runs as always."
        }
        Kind::WatchOff => {
            "With the background watch off, Foil only looks while this window is open: a file that arrives in between is checked at your next scan. Turned on, Foil checks files as they arrive in the folders on your list, a game when Steam has installed or updated it, and your folders once a day. It runs as you and needs no password. This is your choice: the verdict does not depend on it."
        }
        _ => "Nothing needs to change.",
    };
    if let Some(why) = c.about.first().filter(|_| kind == Kind::ScanFailed) {
        facts.push(fact("Why", why.clone()));
    }
    if kind == Kind::Watch
        && let Some(w) = &m.watch
    {
        if w.since > 0 {
            facts.push(fact(
                "Running since",
                format!("{} · {}", ago(m.now.saturating_sub(w.since)), date(w.since)),
            ));
        }
        facts.push(fact(
            "Folders watched",
            if w.capped {
                format!(
                    "{} (as many as Foil watches at once)",
                    thousands(w.folders as u64)
                )
            } else {
                thousands(w.folders as u64)
            },
        ));
        facts.push(fact(
            "Steam",
            match (w.libraries, w.games) {
                (0, _) => "not installed".to_string(),
                (1, g) => format!("{} in 1 library", plural(g, "game", "games")),
                (l, g) => format!("{} in {l} libraries", plural(g, "game", "games")),
            },
        ));
        facts.push(fact(
            "A threat found",
            if m.settings.quarantine_new {
                "moved to quarantine at once"
            } else {
                "left where it is, for you to decide"
            },
        ));
    }
    if matches!(kind, Kind::MapMissing | Kind::MapUnreadable | Kind::MapOld) {
        facts.push(fact("Size", format!("about {} MB", crate::setup::MAP_MB)));
        facts.push(fact("From", "db-ip.com"));
    }
    let mut told = Vec::new();
    let mut rows = Vec::new();
    if kind == Kind::SuspiciousPrograms {
        let p = &m.processes;
        facts.push(fact("Running", thousands(p.running as u64)));
        if p.partly > 0 {
            facts.push(fact(
                "Seen in part",
                format!(
                    "{} of other users: name and command line only",
                    thousands(p.partly as u64)
                ),
            ));
        }
        if !p.packages {
            facts.push(fact(
                "System folders",
                "not checked: no package list to check against",
            ));
        }
        for lib in &p.preload_all {
            facts.push(copyable("Forced into every program", lib.clone()));
        }
        if !p.preload_all.is_empty() {
            told.push(Told {
                dated: false,
                head: "Forced into every program".into(),
                items: vec![Said {
                    tone: Tone::Bad,
                    text: "/etc/ld.so.preload makes every program on this computer load the libraries above first. Almost nothing does that on purpose; rootkits do it to hide files, programs and connections. Ask someone you trust to look at this computer, or install it afresh.".into(),
                    ..Said::default()
                }],
            });
        }
        rows = p.with_signs().map(process_row).collect();
    }
    // Why the last try did not work: a sentence to read, not a fact.
    if let Some(SetupJob::Helper(_)) | Some(SetupJob::Map) = fix_job(m, kind) {
        match fix_job(m, kind).map(|j| m.setup.task(j)) {
            Some(Task::Running { doing, .. }) => facts.push(fact("Now", doing)),
            Some(Task::Failed(why)) => told.push(Told {
                dated: false,
                head: "The last try did not work".into(),
                items: vec![Said {
                    text: why,
                    ..Said::default()
                }],
            }),
            _ => {}
        }
    }
    let mut actions: Vec<Act> = row
        .button
        .iter()
        .map(|(label, cmd)| Act {
            label: label.clone(),
            key: "Enter",
            tone: Tone::Plain,
            cmd: cmd.clone(),
        })
        .collect();
    // The system update comes first, named in full here; trying again stays
    // possible, for a system that was updated another way meanwhile.
    if update_first(m, kind).is_some() {
        if let Some(first) = actions.first_mut() {
            first.label = "Update system…".into();
        }
        if let Some((label, cmd)) = fix_offer(m, kind) {
            actions.push(Act {
                label: format!("Try again: {}", label.to_lowercase()),
                key: "",
                tone: Tone::Plain,
                cmd,
            });
        }
    }
    Some(Detail {
        kind: if kind.setup() { "Set up" } else { "Check" }.into(),
        tone: row.tone,
        title: if kind == Kind::SuspiciousPrograms && !c.about.is_empty() {
            c.text.clone()
        } else {
            sentence(&c.text)
        },
        text: text.into(),
        facts,
        told,
        rows,
        actions,
        ..Detail::default()
    })
}

/// How a program stands, for its row and page: what it is called and how
/// it is marked.
fn standing_words(s: &Program) -> (&'static str, &'static str, Tone) {
    match (s.expected, s.standing) {
        (true, _) => ("Program · marked as expected", "·", Tone::Muted),
        (_, Some(Standing::Suspicious)) => ("Suspicious program", "■", Tone::Bad),
        (_, Some(Standing::Doubtful)) => ("Doubtful program", "▲", Tone::Warn),
        (_, Some(Standing::Unusual)) => ("Unusual program", "·", Tone::Muted),
        (_, None) => ("Running program", "·", Tone::Muted),
    }
}

/// How much a program uses: "12% CPU · 340 MB".
fn usage(s: &Program) -> String {
    let mb = s.memory_kb / 1024;
    let mem = if mb >= 1024 {
        format!("{:.1} GB", mb as f64 / 1024.0)
    } else {
        format!("{mb} MB")
    };
    format!("{:.0}% CPU · {mem}", s.cpu)
}

/// A running program, as a row that opens its page: what Foil found in
/// it, or else what it uses.
fn process_row(s: &Program) -> Row {
    let (_, glyph, tone) = standing_words(s);
    let mut sub = match s.signs.first() {
        Some(g) => g.title().to_lowercase(),
        None => usage(s),
    };
    if s.signs.len() > 1 {
        sub.push_str(&format!(" · {} more", s.signs.len() - 1));
    }
    if s.expected {
        sub = format!("expected · {sub}");
    }
    Row {
        glyph,
        icon: None,
        tone,
        label: format!("{} · {}", s.name, s.pid),
        sub,
        target: Target::Process(s.key.clone()),
        button: None,
    }
}

/// Whether a program file is somewhere in this folder.
fn runs_from(s: &Program, folder: &str) -> bool {
    s.path()
        .and_then(|p| p.strip_prefix(folder))
        .is_some_and(|rest| rest.starts_with('/'))
}

/// How many connections to other computers a process has now.
fn connections_of(m: &Model, pid: u32) -> usize {
    m.places
        .iter()
        .flat_map(|p| &p.peers)
        .filter(|x| x.pid == Some(pid))
        .count()
}

/// The programs that run from a folder, the processes of one program as one
/// row: what Foil flagged first, then what talks most, then the busiest. A
/// row opens the process that says most: a flagged one, else the one with
/// the most connections, else the one that started first.
fn programs_from(m: &Model, mine: &[&Program]) -> Vec<Row> {
    let mut groups: Vec<(&str, Vec<&Program>)> = Vec::new();
    for s in mine {
        match groups.iter_mut().find(|(n, _)| *n == s.name) {
            Some(g) => g.1.push(s),
            None => groups.push((&s.name, vec![s])),
        }
    }
    let flagged = |s: &Program| (!s.expected).then_some(s.standing).flatten();
    let mut rows: Vec<_> = groups
        .into_iter()
        .filter_map(|(name, all)| {
            let first = *all.iter().max_by_key(|s| {
                (
                    flagged(s),
                    connections_of(m, s.pid),
                    std::cmp::Reverse((s.started, s.pid)),
                )
            })?;
            let talks: usize = all.iter().map(|s| connections_of(m, s.pid)).sum();
            let cpu: f32 = all.iter().map(|s| s.cpu).sum();
            let mut row = process_row(first);
            row.label = match all.len() {
                1 => name.to_string(),
                n => format!("{name} · {n} processes"),
            };
            let mut sub = Vec::new();
            if flagged(first).is_some() {
                sub.push(row.sub.clone());
            }
            if talks > 0 {
                sub.push(plural(talks, "connection", "connections"));
            }
            sub.push(usage(&Program {
                cpu,
                memory_kb: all.iter().map(|s| s.memory_kb).sum(),
                ..Default::default()
            }));
            row.sub = sub.join(" · ");
            Some((flagged(first), talks, cpu, row))
        })
        .collect();
    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.1.cmp(&a.1))
            .then(b.2.total_cmp(&a.2))
            .then_with(|| a.3.label.cmp(&b.3.label))
    });
    rows.into_iter().map(|r| r.3).collect()
}

/// The places these processes are connected to, most connections first.
/// `name` says which of the programs talk to each.
fn places_of(m: &Model, pids: &[u32], name: bool) -> Vec<Row> {
    let mut rows: Vec<(usize, Row)> = m
        .places
        .iter()
        .filter_map(|p| {
            let peers: Vec<_> = p
                .peers
                .iter()
                .filter(|x| x.pid.is_some_and(|pid| pids.contains(&pid)))
                .collect();
            if peers.is_empty() {
                return None;
            }
            let n = plural(peers.len(), "connection", "connections");
            let sub = if name {
                let names: Vec<String> = programs_of(&peers).into_iter().map(|x| x.0).collect();
                format!("{n} · {}", names.join(", "))
            } else {
                let mut to: Vec<&str> = peers.iter().map(|x| x.address.as_str()).collect();
                to.sort_unstable();
                to.dedup();
                match to.as_slice() {
                    [one] => format!("{n} · {one}"),
                    many => format!("{n} · {} servers", many.len()),
                }
            };
            Some((
                peers.len(),
                Row {
                    glyph: "·",
                    icon: Some(Glyph::Place),
                    tone: Tone::Muted,
                    label: p.label.clone(),
                    sub,
                    target: Target::Place(p.label.clone()),
                    button: None,
                },
            ))
        })
        .collect();
    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.label.cmp(&b.1.label)));
    rows.into_iter().map(|r| r.1).collect()
}

/// What runs from a folder, and where that talks to.
fn folder_links(m: &Model, path: &str) -> Vec<Linked> {
    // The programs were not read yet: nothing to say about them.
    if m.processes.time == 0 {
        return Vec::new();
    }
    let mine: Vec<&Program> = m
        .processes
        .programs
        .iter()
        .filter(|s| runs_from(s, path))
        .collect();
    let mut out = vec![Linked {
        head: "Running from here".into(),
        tip: "Programs that run now and whose program file is in this folder. Foil cannot see the program files of other users' programs.".into(),
        none: "No program Foil can see runs from this folder now.".into(),
        rows: programs_from(m, &mine),
        first: false,
    }];
    if !mine.is_empty() {
        let pids: Vec<u32> = mine.iter().map(|s| s.pid).collect();
        out.push(Linked {
            head: "Connected to".into(),
            tip: "Where the servers are that these programs are connected to now.".into(),
            none: "None of them is connected to a server now.".into(),
            rows: places_of(m, &pids, true),
            first: false,
        });
    }
    out
}

/// Where a program talks to, its other processes, and the scanned folder
/// its file is in.
fn program_links(m: &Model, s: &Program) -> Vec<Linked> {
    let mut out = vec![
        Linked {
            head: "Places it talks to".into(),
            tip: "Where the servers are that it is connected to now.".into(),
            rows: places_of(m, &[s.pid], false),
            first: true,
            ..Default::default()
        },
        Linked {
            head: "Its other processes".into(),
            tip: "Running now under the same name, from the same program file.".into(),
            rows: {
                let mut v: Vec<(usize, &Program)> = m
                    .processes
                    .programs
                    .iter()
                    .filter(|x| x.key != s.key && x.name == s.name && x.path() == s.path())
                    .map(|x| (connections_of(m, x.pid), x))
                    .collect();
                v.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
                v.into_iter()
                    .map(|(n, x)| {
                        let mut row = process_row(x);
                        if n > 0 {
                            row.sub =
                                format!("{} · {}", plural(n, "connection", "connections"), row.sub);
                        }
                        row
                    })
                    .collect()
            },
            ..Default::default()
        },
    ];
    if let Some(f) = m.folders.iter().find(|f| runs_from(s, &f.path)) {
        let bad = has_threat(f);
        out.push(Linked {
            head: "Runs from".into(),
            tip: "The scanned folder its program file is in.".into(),
            rows: vec![Row {
                glyph: if bad { "■" } else { "·" },
                icon: (!bad).then_some(Glyph::Folder),
                tone: if bad { Tone::Bad } else { Tone::Muted },
                label: f.label.clone(),
                sub: if bad {
                    "threat found".into()
                } else if f.counted {
                    files_words(f.files)
                } else {
                    String::new()
                },
                target: Target::Folder(f.path.clone()),
                button: None,
            }],
            ..Default::default()
        });
    }
    out.retain(|l| !l.rows.is_empty());
    out
}

fn files_words(n: u64) -> String {
    format!("{} {}", thousands(n), if n == 1 { "file" } else { "files" })
}

/// The order of the list of running programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sort {
    #[default]
    Cpu,
    Memory,
    Name,
    Newest,
}

const SORTS: [(Sort, &str, &str); 4] = [
    (Sort::Cpu, "CPU", "The busiest first"),
    (
        Sort::Memory,
        "Memory",
        "The ones that use the most memory first",
    ),
    (Sort::Name, "Name", "By name, A to Z"),
    (Sort::Newest, "Newest", "The ones started last first"),
];

thread_local! {
    /// What the reader typed over the list of running programs, and the
    /// order they chose.
    static LISTING: RefCell<(String, Sort)> = RefCell::default();
}

pub fn listing() -> (String, Sort) {
    LISTING.with_borrow(|l| l.clone())
}

#[cfg(test)]
mod listing_tests {
    use super::*;

    fn names(filter: &str, sort: Sort) -> Vec<String> {
        LISTING.with_borrow_mut(|l| *l = (filter.into(), sort));
        let d = programs_page(&crate::model::demo());
        LISTING.with_borrow_mut(|l| *l = Default::default());
        d.rows.into_iter().map(|r| r.label).collect()
    }

    #[test]
    fn the_list_of_programs_is_filtered_and_ordered_as_asked() {
        let all = names("", Sort::Cpu);
        assert!(all.len() > 3);
        // By name: A to Z, whatever the case.
        let by_name = names("", Sort::Name);
        let mut sorted = by_name.clone();
        sorted.sort_by_key(|n| n.to_lowercase());
        assert_eq!(by_name, sorted);
        assert_eq!(by_name.len(), all.len());
        // Typing narrows it, in any case; nothing else is listed.
        let fox = names("FireFox", Sort::Cpu);
        assert!(!fox.is_empty() && fox.len() < all.len());
        assert!(fox.iter().any(|n| n.starts_with("firefox")), "{fox:?}");
        // A number finds the program with that id.
        let pid = all[0].rsplit(" · ").next().unwrap().to_string();
        assert_eq!(names(&pid, Sort::Cpu), vec![all[0].clone()]);
        assert!(names("no such program", Sort::Memory).is_empty());
    }
}

/// The kind of the page that lists every running program.
const PROGRAMS_KIND: &str = "Running programs";

/// At most this many programs on the page; the rest are found by search.
pub const PROGRAMS_SHOWN: usize = 150;

/// Every running program: those with a sign first, then the busiest, each
/// opening its page. Foil reads them while its window is on screen.
fn programs_page(m: &Model) -> Detail {
    let p = &m.processes;
    if p.time == 0 {
        return Detail {
            kind: "Running programs".into(),
            title: "Looking…".into(),
            text: "Foil is reading the programs that run on this computer.".into(),
            ..Default::default()
        };
    }
    let counted = p.counted().count();
    // How many run is the page's title.
    let mut facts = Vec::new();
    if p.partly > 0 {
        facts.push(fact(
            "Seen in part",
            format!("{} (other users')", thousands(p.partly as u64)),
        ));
    }
    if !p.packages {
        facts.push(fact(
            "System folders",
            "not checked: no package list to check against",
        ));
    }
    for lib in &p.preload_all {
        facts.push(copyable("Forced into every program", lib.clone()));
    }
    let text = match counted {
        0 => "None looks suspicious.".to_string(),
        1 => "One looks suspicious: it is first.".into(),
        n => format!("{n} look suspicious: they are first."),
    };
    // The list as the reader asked for it: only what matches the filter,
    // in the order chosen. What Foil flagged stays first in every order.
    let (filter, sort) = listing();
    let needle = filter.trim().to_lowercase();
    let mut list: Vec<&Program> = p
        .programs
        .iter()
        .filter(|s| {
            needle.is_empty()
                || s.name.to_lowercase().contains(&needle)
                || s.pid.to_string() == needle
                || s.user.to_lowercase() == needle
                || s.command_line().to_lowercase().contains(&needle)
        })
        .collect();
    let flagged_last = |s: &Program| s.standing.is_none() || s.expected;
    match sort {
        // As Foil read them: the busiest first.
        Sort::Cpu => {}
        Sort::Memory => list.sort_by_key(|s| (flagged_last(s), std::cmp::Reverse(s.memory_kb))),
        Sort::Name => list.sort_by_key(|s| (flagged_last(s), s.name.to_lowercase(), s.pid)),
        Sort::Newest => list.sort_by_key(|s| (flagged_last(s), std::cmp::Reverse(s.started))),
    }
    let found = list.len();
    let rows: Vec<Row> = list
        .into_iter()
        .take(PROGRAMS_SHOWN)
        .map(process_row)
        .collect();
    // Ask about the flagged ones together, or about every program; the one
    // asked last first, so the page shows its answer.
    let flagged: Vec<String> = p
        .with_signs()
        .filter(|s| !s.expected)
        .map(|s| s.key.clone())
        .collect();
    let mut actions = Vec::new();
    if !flagged.is_empty() {
        actions.push(Act {
            label: match flagged.len() {
                1 => "Ask about the flagged one".into(),
                n => format!("Ask about the {n} flagged together"),
            },
            key: "a",
            tone: Tone::Plain,
            cmd: Cmd::Do(Action::Explain(Subject::Programs { keys: flagged })),
        });
    }
    actions.push(Act {
        label: format!("Ask about all {} programs", thousands(p.running as u64)),
        key: "",
        tone: Tone::Plain,
        cmd: Cmd::Do(Action::Explain(Subject::Programs { keys: Vec::new() })),
    });
    let asked = |a: &Act| match &a.cmd {
        Cmd::Do(Action::Explain(s)) => {
            m.agent.subject() == Some(s) || m.answers.iter().any(|(x, _)| x == s)
        }
        _ => false,
    };
    if let Some(i) = actions.iter().rposition(asked) {
        let a = actions.remove(i);
        actions.insert(0, a);
    }
    for (i, a) in actions.iter_mut().enumerate() {
        a.key = if i == 0 { "a" } else { "" };
    }
    Detail {
        kind: "Running programs".into(),
        tone: if counted > 0 { Tone::Bad } else { Tone::Muted },
        title: format!("{} programs", thousands(p.running as u64)),
        text,
        note: match (needle.is_empty(), found) {
            (false, 0) => Some(format!(
                "No program matches \u{201c}{}\u{201d}.",
                filter.trim()
            )),
            (false, n) if n > PROGRAMS_SHOWN => {
                Some(format!("{n} match; the first {PROGRAMS_SHOWN} are listed."))
            }
            (false, 1) => Some("1 matches.".into()),
            (false, n) => Some(format!("{n} match.")),
            (true, n) if n > PROGRAMS_SHOWN => Some(format!(
                "The first {PROGRAMS_SHOWN} are listed; type to find any other."
            )),
            _ => None,
        },
        facts,
        rows,
        actions,
        ..Default::default()
    }
}

/// A running program with signs of malware: what Foil saw, each sign in
/// plain words, and what can be done (stop it, check its file, mark it).
fn process_page(m: &Model, key: &str) -> Option<Detail> {
    m.processes.find(key).map(|s| program_page(m, s))
}

/// The page of a program that stopped while it was open: what Foil last
/// saw of it stays to read, and what can still be done (its program file)
/// stays to do. Nothing that needs the running program is offered.
pub fn stopped_page(m: &Model, s: &Program) -> Detail {
    let mut d = program_page(m, s);
    d.kind = "Stopped program".into();
    d.tone = Tone::Muted;
    // The sign that Foil took its file away says that it still runs.
    let ours = !s.signs.is_empty()
        && s.signs
            .iter()
            .all(|g| matches!(g, crate::procs::Sign::Quarantined { .. }));
    d.text = if ours {
        "It no longer runs, and its program file was moved to quarantine. This is what Foil last saw of it.".into()
    } else {
        format!(
            "It no longer runs. This is what Foil last saw of it. {}",
            d.text
        )
    };
    // About a program that keeps running.
    d.note = None;
    d.linked.clear();
    d.facts
        .retain(|f| !matches!(f.key.as_str(), "Uses" | "Running for" | "State"));
    d.actions.retain(|a| {
        !matches!(
            &a.cmd,
            Cmd::Ask(_) | Cmd::Do(Action::Explain(_)) | Cmd::Do(Action::ExpectProgram { .. })
        )
    });
    d
}

/// What Foil did with a running program's file, and when.
fn held_words(h: &crate::quarantine::Held) -> String {
    let mut v = Vec::new();
    let by = match (&h.flagged, h.by_hand) {
        (Some(sig), _) => format!(", flagged as {sig}"),
        (None, true) => ", by you".into(),
        (None, false) => String::new(),
    };
    v.push(if h.moved > 0 {
        format!("Moved there {}{by}", date(h.moved))
    } else {
        format!("Moved there{by}")
    });
    if h.deleted {
        v.push(match h.deleted_at {
            Some(t) => format!("Deleted there {}", date(t)),
            None => "Deleted there since".into(),
        });
    }
    v.join("\n")
}

fn program_page(m: &Model, s: &Program) -> Detail {
    let (kind, _, tone) = standing_words(s);
    // Its name and number are the page's title: not said twice.
    let mut facts = Vec::new();
    if let Some(exe) = &s.exe {
        facts.push(copyable("Program file", exe.clone()));
    }
    if !s.args.is_empty() {
        facts.push(copyable("Command line", s.command_line()));
    }
    facts.push(fact("Runs as", s.user.clone()));
    if s.started > 0 {
        facts.push(fact("Running for", short(m.now.saturating_sub(s.started))));
    }
    facts.push(fact("Uses", usage(s)));
    if !s.parents.is_empty() {
        facts.push(fact("Started by", s.parents.join(" ← ")));
    }
    if let Some(v) = &s.service {
        facts.push(copyable("Service", v.name.clone()));
    }
    if !s.children.is_empty() {
        let shown: Vec<String> = s
            .children
            .iter()
            .take(5)
            .map(|c| format!("{} ({})", c.name, c.pid))
            .collect();
        let more = s.children.len() - shown.len();
        let mut value = shown.join("\n");
        if more > 0 {
            value.push_str(&format!("\nand {more} more"));
        }
        facts.push(fact("Started", value));
    }
    if let Some(h) = &s.held {
        facts.push(fact("Quarantine", held_words(h)));
    }
    if !s.ports.is_empty() {
        facts.push(copyable("Listens on", s.ports.join("\n")));
    }
    // Every address it talks to in one fact, a line each.
    if !s.remotes.is_empty() {
        let shown: Vec<&str> = s.remotes.iter().take(5).map(String::as_str).collect();
        let more = s.remotes.len() - shown.len();
        let mut value = shown.join("\n");
        if more > 0 {
            value.push_str(&format!("\nand {more} more"));
        }
        facts.push(Fact {
            key: "Connected to".into(),
            value,
            copy: Some(s.remotes.join("\n")),
        });
    }
    let text = match s.signs.as_slice() {
        [] if s.exe.is_some() => "No sign of malware in how it runs.".into(),
        [] => "No sign of malware in how it runs. It runs as another user, so Foil sees only its name and command line.".into(),
        [one] => one.why(),
        many => format!(
            "Foil found {} signs of malware in it, each below. {}",
            many.len(),
            match s.standing {
                Some(Standing::Suspicious) => "One of them is enough by itself.",
                _ => "None is enough by itself, but together they are worth a look.",
            }
        ),
    };
    let told = if s.signs.len() > 1 {
        vec![Told {
            dated: false,
            head: "What Foil found".into(),
            items: s
                .signs
                .iter()
                .map(|g| Said {
                    head: match g.weight() {
                        Weight::Strong => "Strong sign".into(),
                        Weight::Notable => "Notable sign".into(),
                    },
                    tone: match g.weight() {
                        Weight::Strong => Tone::Bad,
                        Weight::Notable => Tone::Warn,
                    },
                    text: g.title(),
                    sub: vec![g.why()],
                })
                .collect(),
        }]
    } else {
        Vec::new()
    };
    let mut actions = Vec::new();
    if s.paused {
        facts.insert(
            0,
            fact("State", "Paused: it stands still until you resume it"),
        );
    }
    // Foil may stop only the user's own programs: those whose program file
    // it may read.
    if s.exe.is_some() {
        // Holding it still is the careful first step: nothing is lost, and
        // it can run on afterwards.
        let (name, pid, start) = (s.name.clone(), s.pid, s.start_ticks);
        actions.push(Act {
            label: if s.paused {
                format!("Resume {}…", s.name)
            } else {
                format!("Pause {}…", s.name)
            },
            key: "z",
            tone: Tone::Plain,
            cmd: Cmd::Ask(if s.paused {
                Act_::ResumeProcess { name, pid, start }
            } else {
                Act_::PauseProcess { name, pid, start }
            }),
        });
        actions.push(Act {
            label: format!("Stop {}…", s.name),
            key: "s",
            tone: Tone::Plain,
            cmd: Cmd::Ask(Act_::StopProcess {
                name: s.name.clone(),
                pid: s.pid,
                start: s.start_ticks,
            }),
        });
    }
    if s.file_present()
        && let Some(path) = s.path()
    {
        actions.push(Act {
            label: "Check its program file".into(),
            key: "",
            tone: Tone::Plain,
            cmd: Cmd::Do(Action::Scan(vec![path.to_string()])),
        });
        actions.push(Act {
            label: "Show program in file manager".into(),
            key: "o",
            tone: Tone::Plain,
            cmd: Cmd::Reveal(path.to_string()),
        });
        // What a package installed is the package manager's to remove. A
        // program file from anywhere else (a home folder, `/tmp`) can go
        // where it cannot be started, when it is the user's own.
        let packaged = ["/usr/", "/opt/", "/bin/", "/sbin/", "/lib/", "/lib64/"]
            .iter()
            .any(|d| path.starts_with(d));
        if !packaged {
            actions.push(Act {
                label: "Quarantine its program file…".into(),
                key: "",
                tone: Tone::Plain,
                cmd: Cmd::Quarantine(path.to_string()),
            });
        } else if m.processes.packages {
            actions.push(Act {
                label: "Uninstall its package…".into(),
                key: "",
                tone: Tone::Plain,
                cmd: Cmd::Uninstall(path.to_string()),
            });
        }
    }
    if let Some(h) = s.held.as_ref().filter(|h| !h.deleted) {
        actions.push(Act {
            label: "Show its file in quarantine".into(),
            key: "",
            tone: Tone::Plain,
            cmd: Cmd::Show(Target::Quarantined(h.id.clone())),
        });
    }
    if s.standing.is_some() || s.expected {
        actions.push(Act {
            label: if s.expected {
                "Flag again".into()
            } else {
                "This is expected".into()
            },
            key: "e",
            tone: Tone::Plain,
            cmd: Cmd::Do(Action::ExpectProgram {
                identity: s.identity(),
                expected: !s.expected,
            }),
        });
    }
    actions.push(explain(Subject::Process { key: s.key.clone() }));
    Detail {
        kind: kind.into(),
        tone,
        title: format!("{} · {}", s.name, s.pid),
        text,
        // What stopping costs is said where it is asked, not on every page.
        note: if s.expected {
            Some("If you flag it again, Foil counts this program in the verdict again.".into())
        } else if s.standing.is_some() {
            Some(
                "“This is expected” only stops Foil flagging this program: it keeps running."
                    .into(),
            )
        } else {
            None
        },
        parent: Some(("programs".into(), Target::Programs)),
        linked: program_links(m, s),
        facts,
        told,
        actions,
        ..Default::default()
    }
}

/// A block as the firewall names it, for the clipboard: "203.0.113.7" or
/// "7073/tcp".
fn block_words(t: Block) -> String {
    match t {
        Block::Address(ip) => ip.to_string(),
        Block::Port(n, p) => format!("{n}/{}", p.name()),
    }
}

/// The addresses Foil can block, and those it already blocks.
fn place_blocks(m: &Model, addresses: &[String]) -> (Vec<Block>, Vec<Block>) {
    let all: Vec<Block> = addresses
        .iter()
        .filter_map(|a| Block::address(a).ok())
        .take(64)
        .collect();
    all.into_iter()
        .partition(|t| !m.protection.changes.iter().any(|c| c.target == *t))
}

/// Why Foil offers no blocking here, when another firewall is in use.
fn other_firewall(m: &Model) -> Option<Fact> {
    match m.protection.firewall {
        Firewall::Other(o) => Some(fact(
            "Firewall",
            format!("{}, in which Foil cannot block", o.name()),
        )),
        _ => None,
    }
}

/// Block these addresses, or take Foil's block out again, on the key `b`;
/// and the "Blocked by Foil" fact when some are.
fn block_rows(m: &Model, addresses: &[String], facts: &mut Vec<Fact>) -> Vec<Act> {
    let mut actions = Vec::new();
    facts.extend(other_firewall(m));
    if m.protection.firewall != Firewall::On || !m.protection.can_change {
        return actions;
    }
    let (open, blocked) = place_blocks(m, addresses);
    if !blocked.is_empty() {
        facts.push(fact(
            "Blocked by Foil",
            if open.is_empty() {
                "yes".into()
            } else {
                format!(
                    "{} of {} addresses",
                    blocked.len(),
                    blocked.len() + open.len()
                )
            },
        ));
    }
    if !open.is_empty() {
        actions.push(Act {
            label: match open.len() {
                1 => "Block this address…".into(),
                n => format!("Block these {n} addresses…"),
            },
            key: "b",
            tone: Tone::Plain,
            cmd: Cmd::Ask(Act_::Block {
                targets: open,
                keep: false,
            }),
        });
    } else if !blocked.is_empty() {
        actions.push(Act {
            label: "Remove the block…".into(),
            key: "b",
            tone: Tone::Plain,
            cmd: Cmd::Ask(Act_::Unblock(blocked)),
        });
    }
    actions
}

/// Rows for stopping the user's own programs, the first on the key `s`.
/// With the processes known (`pids`), exactly those are stopped; otherwise
/// the program's processes that hold a network socket.
fn stop_rows(programs: &[(String, Vec<u32>)]) -> Vec<Act> {
    programs
        .iter()
        .filter(|(p, _)| p.as_str() != "system" && !p.is_empty())
        .take(3)
        .enumerate()
        .map(|(i, (p, pids))| Act {
            label: format!("Stop {p}…"),
            key: if i == 0 { "s" } else { "" },
            tone: Tone::Plain,
            cmd: Cmd::Ask(if pids.is_empty() {
                Act_::StopProgram { name: p.clone() }
            } else {
                Act_::Stop {
                    name: p.clone(),
                    pids: pids.clone(),
                }
            }),
        })
        .collect()
}

/// Each program with its processes among `peers`, in the order of `names`.
fn with_pids<'a>(
    names: impl IntoIterator<Item = &'a String>,
    peers: &[&crate::model::Peer],
) -> Vec<(String, Vec<u32>)> {
    names
        .into_iter()
        .map(|name| {
            let mut pids: Vec<u32> = peers
                .iter()
                .filter(|x| x.program == *name)
                .filter_map(|x| x.pid)
                .collect();
            pids.sort_unstable();
            pids.dedup();
            (name.clone(), pids)
        })
        .collect()
}

/// The page that asks before an action: what happens in plain words, the
/// exact firewall change, and the choice.
pub fn confirmation(p: &Asked) -> Detail {
    let c = match &p.confirm {
        Ok(c) => c,
        // The system has to be updated first: that is one press from here.
        Err(why) if why == crate::firewall::software::BEHIND => {
            let mut actions = vec![Act {
                label: "Back".into(),
                key: "n",
                tone: Tone::Plain,
                cmd: Cmd::Cancel,
            }];
            if let Ask::Protect(Act_::Software(job)) = p.act {
                actions.insert(
                    0,
                    Act {
                        label: "Update system…".into(),
                        key: "y",
                        tone: Tone::Plain,
                        cmd: Cmd::Do(Action::UpdateSystem(SetupJob::Helper(job))),
                    },
                );
            }
            return Detail {
                kind: "Not yet".into(),
                tone: Tone::Muted,
                title: "Update the system first".into(),
                text: why.clone(),
                note: Some("Nothing was changed.".into()),
                actions,
                ..Default::default()
            };
        }
        Err(why) => {
            return Detail {
                kind: "Not possible".into(),
                tone: Tone::Muted,
                title: "Foil will not do this".into(),
                text: why.clone(),
                note: Some("Nothing was changed.".into()),
                actions: vec![Act {
                    label: "Back".into(),
                    key: "n",
                    tone: Tone::Plain,
                    cmd: Cmd::Cancel,
                }],
                ..Default::default()
            };
        }
    };
    let mut note = Vec::new();
    let mut code: Vec<String> = c.commands.iter().take(6).cloned().collect();
    if c.commands.len() > code.len() {
        code.push(format!(
            "# … and {} more like these",
            c.commands.len() - code.len()
        ));
    }
    if c.password {
        note.push("Foil asks for your password before it changes anything.".to_string());
    }
    // Firewall changes go ahead after the password; the window's own
    // actions (quarantine, quit) ask here.
    let own = !matches!(p.act, Ask::Protect(_));
    let mut actions = Vec::new();
    if p.busy {
        note.push(if c.password {
            "Waiting for your password…".into()
        } else {
            "Working…".into()
        });
    } else {
        // A pause needs no password and can be taken back, and still it is
        // a yes of its own.
        let held = matches!(
            p.act,
            Ask::Protect(Act_::PauseProcess { .. } | Act_::ResumeProcess { .. })
        );
        if c.password || c.irreversible || own || held {
            actions.push(Act {
                label: c.confirm.clone(),
                key: "y",
                tone: if c.irreversible || matches!(p.act, Ask::Quarantine { .. }) {
                    Tone::Bad
                } else {
                    Tone::Warn
                },
                cmd: Cmd::Confirm,
            });
        }
        if let Ask::Protect(Act_::Block { keep, .. }) = &p.act
            && c.password
        {
            actions.push(Act {
                label: if *keep {
                    "Only until restart".into()
                } else {
                    "Keep until I remove it".into()
                },
                key: "k",
                tone: Tone::Plain,
                cmd: Cmd::Keep(!keep),
            });
        }
        if let Ask::Quarantine {
            stop: Some(stop), ..
        } = &p.act
        {
            actions.push(Act {
                label: if *stop {
                    "Let it run on".into()
                } else {
                    "Stop it too".into()
                },
                key: "k",
                tone: Tone::Plain,
                cmd: Cmd::Keep(*stop),
            });
        }
        actions.push(Act {
            label: if actions.is_empty() {
                "Back".into()
            } else {
                "Cancel".into()
            },
            key: "n",
            tone: Tone::Plain,
            cmd: Cmd::Cancel,
        });
    }
    Detail {
        kind: match &p.act {
            _ if c.irreversible => "Cannot be undone".into(),
            Ask::Quit => "A scan is running".into(),
            _ => "Before Foil changes anything".into(),
        },
        tone: if c.irreversible {
            Tone::Bad
        } else {
            Tone::Warn
        },
        title: c.question.clone(),
        text: c.consequences.join("\n\n"),
        note: (!note.is_empty()).then(|| note.join("\n\n")),
        code,
        actions,
        ..Default::default()
    }
}

/// A file found by the scan, as facts that can each be copied.
fn threat_facts(t: &crate::model::Threat) -> Vec<Fact> {
    let mut f = vec![
        copyable("Path", t.path.clone()),
        copyable("Signature", t.signature.clone()),
    ];
    if let Some(n) = t.size {
        f.push(copyable_as("Size", super::text::bytes(n), n.to_string()));
    }
    if let Some(h) = &t.sha256 {
        f.push(copyable("SHA-256", h.clone()));
    }
    f
}

/// Move one file to quarantine, asking first.
fn quarantine_row(path: &str, key: &'static str, named: bool) -> Act {
    Act {
        label: if named {
            format!("Move {} to quarantine…", file_name(path))
        } else {
            "Move to quarantine…".into()
        },
        key,
        tone: Tone::Bad,
        cmd: Cmd::Quarantine(path.to_string()),
    }
}

/// The review page: the current item, or what was done at the end.
pub fn triage(m: &Model, t: &Triage) -> Detail {
    let n = t.items.len();
    let step = Some(format!("{} of {n}", t.at + 1));
    match t.current() {
        Some(i @ Item::Threat { path, top, .. }) => {
            let threat = super::strata::open_threats(m)
                .into_iter()
                .find(|x| x.path == *path)
                .cloned();
            let signature = threat
                .as_ref()
                .map_or_else(|| "a known virus".to_string(), |x| x.signature.clone());
            Detail {
                step,
                kind: "Threat found".into(),
                tone: Tone::Bad,
                title: i.name(),
                text: format!(
                    "This file in {top} matches a known virus signature ({signature}). Opening it could harm this machine."
                ),
                note: Some(
                    "Quarantine moves it where it cannot be started. Nothing is deleted.".into(),
                ),
                facts: match &threat {
                    Some(x) => threat_facts(x),
                    None => vec![copyable("Path", path.clone())],
                },
                actions: vec![
                    quarantine_row(path, "Enter", false),
                    explain(Subject::Threat { path: path.clone() }),
                    skip(),
                ],
                ..Default::default()
            }
        }
        Some(Item::Port(g)) => Detail {
            step,
            kind: "Open to your network".into(),
            tone: Tone::Warn,
            title: g.label(),
            text: g.meaning(),
            note: Some(PORT_CHOICES.into()),
            facts: vec![fact("Open for", short(g.open_for_secs))],
            actions: vec![
                Act {
                    label: "This is expected".into(),
                    key: "e",
                    tone: Tone::Plain,
                    cmd: Cmd::Expect(g.keys.clone(), true),
                },
                explain(Subject::Port {
                    key: g.keys[0].clone(),
                }),
                skip(),
            ],
            ..Default::default()
        },
        Some(Item::Check(c)) => {
            let mut d = check_page(m, c.kind).unwrap_or_else(|| Detail {
                kind: "Check".into(),
                title: sentence(&c.text),
                ..Detail::default()
            });
            d.step = step;
            // Its fix (Enter) asks first where it changes the system; Skip
            // goes on.
            d.actions.push(skip());
            d
        }
        None => {
            let left = attention::items(m).len();
            let mut actions = Vec::new();
            if t.can_undo() {
                actions.push(Act {
                    label: "Undo the last one".into(),
                    key: "u",
                    tone: Tone::Plain,
                    cmd: Cmd::Undo,
                });
            }
            actions.push(Act {
                label: "Back to the overview".into(),
                key: "Esc",
                tone: Tone::Plain,
                cmd: Cmd::Back,
            });
            Detail {
                kind: "Review".into(),
                tone: Tone::Muted,
                title: "Done".into(),
                text: format!("{}.", t.summary()),
                note: Some(match left {
                    0 => "Nothing needs you now.".into(),
                    n => format!(
                        "{} still {} your attention.",
                        plural(n, "thing", "things"),
                        if n == 1 { "needs" } else { "need" }
                    ),
                }),
                actions,
                ..Default::default()
            }
        }
    }
}

/// One line for a tooltip.
pub fn describe(m: &Model, t: &Target) -> String {
    match detail(m, t) {
        Some(d) => format!("{}: {}. Click to see it.", d.kind, d.title),
        None => String::new(),
    }
}

/// "firefox", "firefox and node", "firefox, node and ssh".
fn and_list(names: &[String]) -> String {
    match names {
        [] => "A program".into(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// The place an address belongs to.
pub fn place_of_address<'a>(m: &'a Model, address: &str) -> Option<&'a crate::model::Place> {
    m.places
        .iter()
        .find(|p| p.addresses.iter().any(|a| a == address))
}

/// The programs talking to `address` in `peers`, busiest first, each with
/// its connections.
fn programs_of(peers: &[&crate::model::Peer]) -> Vec<(String, usize)> {
    let mut v: Vec<(String, usize)> = Vec::new();
    for p in peers {
        match v.iter_mut().find(|(n, _)| *n == p.program) {
            Some(x) => x.1 += 1,
            None => v.push((p.program.clone(), 1)),
        }
    }
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

fn address_page(m: &Model, address: &str) -> Option<Detail> {
    let p = place_of_address(m, address)?;
    let peers: Vec<&crate::model::Peer> = p.peers.iter().filter(|x| x.address == address).collect();
    let programs = programs_of(&peers);
    let names: Vec<String> = programs.iter().map(|(n, _)| n.clone()).collect();
    let verb = if names.len() > 1 { "are" } else { "is" };
    let mut ports: Vec<u16> = peers.iter().map(|x| x.port).collect();
    ports.sort_unstable();
    ports.dedup();
    let mut facts = vec![copyable("Address", address)];
    facts.push(fact("Place", p.label.clone()));
    facts.push(fact("Connections", peers.len().to_string()));
    if !ports.is_empty() {
        facts.push(copyable_as(
            if ports.len() == 1 {
                "Remote port"
            } else {
                "Remote ports"
            },
            ports
                .iter()
                .map(|n| super::text::port_words(*n))
                .collect::<Vec<_>>()
                .join(", "),
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        ));
        let mut protos: Vec<&str> = peers.iter().map(|x| x.proto).collect();
        protos.dedup();
        facts.push(fact("Protocol", protos.join(" + ").to_uppercase()));
    }
    if let Some(seen) = peers.iter().map(|x| x.seen_secs).max() {
        facts.push(fact("Seen by Foil for", long(seen)));
    }
    let sections = programs
        .iter()
        .take(3)
        .map(|(name, n)| {
            let mine: Vec<&&crate::model::Peer> =
                peers.iter().filter(|x| x.program == *name).collect();
            let mut pids: Vec<u32> = mine.iter().filter_map(|x| x.pid).collect();
            pids.sort_unstable();
            pids.dedup();
            let mut facts = Vec::new();
            if name != "system" {
                facts.push(copyable("Program", name.clone()));
            } else {
                facts.push(fact("Program", "system (another user's)"));
            }
            if !pids.is_empty() {
                let list = pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                facts.push(copyable(if pids.len() == 1 { "PID" } else { "PIDs" }, list));
            }
            if let Some(exe) = mine.iter().find_map(|x| x.exe.clone()) {
                facts.push(copyable("Executable", exe));
            }
            Section {
                head: format!("{name} · {}", plural(*n, "connection", "connections")),
                facts,
                button: None,
            }
        })
        .collect();
    let mut actions = block_rows(m, &[address.to_string()], &mut facts);
    actions.extend(stop_rows(&with_pids(&names, &peers)));
    actions.push(explain(Subject::Address {
        address: address.to_string(),
    }));
    Some(Detail {
        kind: "Address".into(),
        tone: Tone::Muted,
        title: address.to_string(),
        text: if p.at.is_some() {
            format!(
                "{} on this machine {verb} connected to this address in {}.",
                and_list(&names),
                p.label
            )
        } else {
            format!(
                "{} on this machine {verb} connected to this address. Foil does not know where it is.",
                and_list(&names)
            )
        },
        facts,
        sections,
        parent: Some((p.label.clone(), Target::Place(p.label.clone()))),
        actions,
        ..Default::default()
    })
}

fn place_page(m: &Model, label: &str) -> Option<Detail> {
    let p = m.places.iter().find(|p| p.label == label)?;
    let verb = if p.programs.len() > 1 { "are" } else { "is" };
    let servers = match p.addresses.len() {
        1 => "a server".to_string(),
        n => format!("{n} servers"),
    };
    let mut facts = vec![fact("Connections", p.connections.to_string())];
    let map = map_offer(m);
    if p.at.is_none() {
        facts.push(fact(
            "On the map",
            match (&map, m.setup.task(SetupJob::Map)) {
                (_, Task::Running { doing, .. }) => doing,
                (Some(_), _) => "needs the free city database".into(),
                (None, _) => "unknown location".into(),
            },
        ));
    }
    // Every address, each opening its own page.
    let rows = p
        .addresses
        .iter()
        .map(|a| {
            let peers: Vec<&crate::model::Peer> =
                p.peers.iter().filter(|x| x.address == *a).collect();
            let programs = programs_of(&peers);
            let names: Vec<&str> = programs.iter().map(|(n, _)| n.as_str()).collect();
            Row {
                glyph: "·",
                icon: None,
                tone: Tone::Muted,
                label: a.clone(),
                sub: if peers.is_empty() {
                    String::new()
                } else {
                    format!(
                        "{} · {}",
                        names.join(", "),
                        plural(peers.len(), "connection", "connections")
                    )
                },
                target: Target::Address(a.clone()),
                button: None,
            }
        })
        .collect();
    let mut actions = block_rows(m, &p.addresses, &mut facts);
    actions.extend(stop_rows(&with_pids(
        &p.programs,
        &p.peers.iter().collect::<Vec<_>>(),
    )));
    actions.push(explain(Subject::Place {
        label: p.label.clone(),
    }));
    if p.at.is_none()
        && let Some(a) = map
    {
        actions.push(a);
    }
    Some(Detail {
        kind: "Place".into(),
        tone: Tone::Muted,
        title: p.label.clone(),
        text: if p.at.is_some() {
            format!(
                "{} on this machine {verb} talking to {servers} here.",
                and_list(&p.programs)
            )
        } else {
            format!(
                "{} on this machine {verb} talking to {servers} Foil cannot place.",
                and_list(&p.programs)
            )
        },
        facts,
        rows,
        actions,
        ..Default::default()
    })
}

/// "every address (0.0.0.0)" for a listener bound to all of them.
fn bound_words(bound: &str) -> String {
    match bound {
        "0.0.0.0" | "::" | "" => format!(
            "every address ({})",
            if bound.is_empty() { "0.0.0.0" } else { bound }
        ),
        b => b.to_string(),
    }
}

fn port_page(m: &Model, key: &str) -> Option<Detail> {
    let g = attention::group_of(m, key)?;
    let flag = !g.expected;
    let protos = g.protos.join(" + ");
    let mut protect = Vec::new();
    let ports: Vec<Block> = g
        .protos
        .iter()
        .filter_map(|p| Block::port(&format!("{}/{p}", g.port)).ok())
        .collect();
    if m.protection.can_change && !ports.is_empty() {
        match m.protection.firewall {
            Firewall::On => protect.push(Act {
                label: "Close this port…".into(),
                key: "c",
                tone: Tone::Plain,
                cmd: Cmd::Ask(Act_::Block {
                    targets: ports,
                    keep: false,
                }),
            }),
            Firewall::Off => protect.push(Act {
                label: "Turn on the firewall…".into(),
                key: "c",
                tone: Tone::Plain,
                cmd: Cmd::Ask(Act_::FirewallOn),
            }),
            _ => {}
        }
    }
    let listeners: Vec<u32> = m
        .open_ports
        .iter()
        .filter(|p| g.keys.contains(&p.key))
        .filter_map(|p| p.pid)
        .collect();
    protect.extend(stop_rows(&[(g.program.clone(), listeners)]));
    // The listener behind the group: the first of its keys Foil knows.
    let open = m
        .open_ports
        .iter()
        .find(|p| g.keys.contains(&p.key))
        .cloned();
    let mut facts = vec![copyable_as(
        "Port",
        format!("{} · {protos}", g.port),
        format!("{}/{}", g.port, g.protos[0]),
    )];
    if !g.unknown() {
        facts.push(copyable("Program", g.program.clone()));
    }
    facts.extend(other_firewall(m));
    if let Some(o) = &open {
        if let Some(pid) = o.pid {
            facts.push(copyable("PID", pid.to_string()));
        }
        if let Some(exe) = &o.exe {
            facts.push(copyable("Executable", exe.clone()));
        }
        if !o.bound.is_empty() {
            facts.push(copyable_as(
                "Listens on",
                bound_words(&o.bound),
                o.bound.clone(),
            ));
        }
        if !o.user.is_empty() {
            facts.push(copyable("Runs as", o.user.clone()));
        }
    }
    facts.push(fact("Reachable from", "your network"));
    facts.push(fact("Open for", short(g.open_for_secs)));
    let mut actions = vec![Act {
        label: if flag {
            "This is expected".into()
        } else {
            "Flag again".into()
        },
        key: "e",
        tone: Tone::Plain,
        cmd: Cmd::Expect(g.keys.clone(), flag),
    }];
    actions.extend(protect);
    if let Some(exe) = open.as_ref().and_then(|o| o.exe.clone()) {
        actions.push(Act {
            label: "Show program in file manager".into(),
            key: "o",
            tone: Tone::Plain,
            cmd: Cmd::Reveal(exe),
        });
    }
    actions.push(explain(Subject::Port {
        key: g.keys[0].clone(),
    }));
    Some(Detail {
        kind: if flag {
            "Open to your network".into()
        } else {
            "Open · marked as expected".into()
        },
        tone: if flag { Tone::Warn } else { Tone::Muted },
        title: g.label(),
        text: g.meaning(),
        note: Some(if flag {
            PORT_CHOICES.into()
        } else {
            "If you flag it again, Foil counts it in the verdict again.".into()
        }),
        facts,
        actions,
        ..Default::default()
    })
}

fn folder_page(m: &Model, path: &str, last_scan: String) -> Option<Detail> {
    let (f, parent) = find_folder(m, path)?;
    let threats: Vec<_> = f
        .threats
        .iter()
        .chain(f.children.iter().flat_map(|c| c.threats.iter()))
        .filter(|t| !t.quarantined)
        .collect();
    let bad = has_threat(f);
    let mut facts = vec![fact("Files", thousands(f.files))];
    // During a scan: how far this folder got (of a subfolder, its folder).
    let top = parent.unwrap_or(f);
    let progress = matches!(m.scan, ScanState::Running { .. })
        .then(|| m.scan_progress.folders.iter().find(|x| x.path == top.path))
        .flatten();
    match progress {
        Some(p) => facts.push(fact(
            if parent.is_some() {
                "Its folder's scan"
            } else {
                "Scan now"
            },
            match (p.files_total, m.scan_progress.folder_fraction(&top.path)) {
                (Some(t), Some(d)) if d >= 1.0 => format!("done, {} files", thousands(t)),
                (Some(_), Some(_)) if p.files_done == 0 => "waiting its turn".into(),
                (Some(t), Some(d)) => format!(
                    "{} of {} files · {}%",
                    thousands(p.files_done),
                    thousands(t),
                    (d * 100.0).floor()
                ),
                _ => "counting files".into(),
            },
        )),
        None => facts.push(fact("Last scan", last_scan)),
    }
    // What the last scan could not do here.
    let w = &m.scan_warnings;
    if w.missing.contains(&f.path) {
        facts.push(fact("Left out", "the folder did not exist then"));
    }
    let unread: Vec<&String> = w
        .unreadable
        .iter()
        .filter(|p| std::path::Path::new(p).starts_with(&f.path))
        .collect();
    match unread.as_slice() {
        [] => {}
        [one] => facts.push(copyable("Could not be read", one.to_string())),
        // Every path is copied, one per line.
        many => facts.push(copyable_as(
            "Could not be read",
            format!("{} files, e.g. {}", many.len(), file_name(many[0])),
            many.iter()
                .map(|p| p.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        )),
    }
    let mut sections = Vec::new();
    let (text, mut actions) = match threats.as_slice() {
        // Shown for a file in it that is in quarantine now.
        [] if f.outside && !f.counted => (
            "What Foil found here is in quarantine. It has not checked the rest of this folder."
                .into(),
            Vec::new(),
        ),
        [] if !f.counted => (
            "Foil has not looked in here yet. Scan it to count and check its files.".into(),
            Vec::new(),
        ),
        [] if m.scan == ScanState::Never => {
            ("Foil has not checked these files yet.".into(), Vec::new())
        }
        [] => ("Nothing found here in the last scan.".into(), Vec::new()),
        all => {
            let many = all.len() > 1;
            // Every file found, with all Foil knows about it; each can go
            // to quarantine on its own.
            for t in all {
                sections.push(Section {
                    head: file_name(&t.path).to_string(),
                    facts: threat_facts(t),
                    button: many
                        .then(|| ("Quarantine…".to_string(), Cmd::Quarantine(t.path.clone()))),
                });
            }
            facts.push(fact("Threats", all.len().to_string()));
            (
                if many {
                    format!(
                        "{} files here match known virus signatures. Opening them could harm this machine.",
                        all.len()
                    )
                } else {
                    format!(
                        "{} matches a known virus signature. Opening it could harm this machine.",
                        file_name(&all[0].path)
                    )
                },
                vec![
                    quarantine_row(&all[0].path, "Enter", many),
                    explain(Subject::Threat {
                        path: all[0].path.clone(),
                    }),
                ],
            )
        }
    };
    let mut note = None;
    if f.outside {
        // Taken out of the list since it was scanned, or never in it: a
        // file or folder in it was scanned on its own.
        note = Some("This folder is not in Foil's list, so Foil does not scan it by itself. It is shown here because of what was found in it.".into());
        actions.push(Act {
            label: "Scan this folder from now on".into(),
            key: "",
            tone: Tone::Plain,
            cmd: Cmd::AddFolder(f.path.clone()),
        });
    } else if !matches!(m.scan, ScanState::Running { .. }) {
        actions.push(Act {
            label: "Scan only this folder".into(),
            key: if threats.is_empty() { "Enter" } else { "" },
            tone: Tone::Plain,
            cmd: Cmd::Do(Action::Scan(vec![f.path.clone()])),
        });
        actions.push(scan_everything(Some(&f.path)));
    }
    if f.label != "other" {
        actions.push(Act {
            label: "Open in file manager".into(),
            key: "o",
            tone: Tone::Plain,
            cmd: Cmd::Open(f.path.clone()),
        });
    }
    if parent.is_none() && !f.outside {
        note = Some("Stop scanning: Foil will no longer check it.".into());
        actions.push(Act {
            label: "Stop scanning this folder".into(),
            key: "",
            tone: Tone::Plain,
            cmd: Cmd::RemoveFolder(f.path.clone()),
        });
    }
    if parent.is_none() {
        facts.insert(0, copyable("Path", f.path.clone()));
        facts.push(fact(
            "In the list",
            if f.outside {
                "no"
            } else if f.default {
                "came with Foil"
            } else {
                "added by you"
            },
        ));
    } else if f.label != "other" {
        facts.insert(0, copyable("Path", f.path.clone()));
    }
    if !f.counted {
        facts.retain(|x| x.key != "Files" && x.key != "Last scan");
        if f.outside {
            // Nobody counts it: only files in it were scanned.
            facts.push(fact("Other files", "not scanned"));
        } else {
            facts.push(fact("Files", "counting…"));
            facts.push(fact("Last scan", "not yet"));
        }
    }
    Some(Detail {
        note,
        kind: if bad {
            "Threat found".into()
        } else if f.outside {
            "Not in your list".into()
        } else {
            "Scanned folder".into()
        },
        tone: if bad { Tone::Bad } else { Tone::Muted },
        title: folder_title(f, parent),
        text,
        linked: folder_links(m, &f.path),
        facts,
        sections,
        actions,
        ..Default::default()
    })
}

pub fn detail(m: &Model, t: &Target) -> Option<Detail> {
    let last_scan = match &m.scan {
        ScanState::Done { age_secs, .. } => ago(*age_secs),
        ScanState::Running { .. } => "running now".into(),
        ScanState::Never => "never".into(),
    };
    Some(match t {
        Target::Place(label) => place_page(m, label)?,
        Target::Address(a) => address_page(m, a)?,
        Target::Port(key) => port_page(m, key)?,
        Target::Folder(path) => folder_page(m, path, last_scan)?,
        Target::Quarantined(id) => quarantine_page(m, id)?,
        Target::Check(kind) => check_page(m, *kind)?,
        Target::Process(key) => process_page(m, key)?,
        Target::Programs => programs_page(m),
        Target::Activity => super::record::activity_page(m),
        Target::Coverage => super::record::coverage_page(m),
        Target::Scan(at) => {
            let s = &m.timeline.scans[super::timeline::scan_at(m, *at)?];
            let bad = s.threats > 0;
            let mut facts = vec![
                fact("Files", thousands(s.files)),
                fact("Took", took(s.took_ms)),
            ];
            if bad {
                facts.push(fact("Threats", s.threats.to_string()));
            }
            Detail {
                kind: if bad {
                    "Scan · threat found".into()
                } else {
                    "Scan".into()
                },
                tone: if bad { Tone::Bad } else { Tone::Muted },
                title: clock(s.ago_secs),
                text: if bad {
                    format!(
                        "This scan found {} in {} files.",
                        plural(s.threats, "threat", "threats"),
                        thousands(s.files)
                    )
                } else {
                    format!(
                        "Checked {} files in {}. Nothing found.",
                        thousands(s.files),
                        took(s.took_ms)
                    )
                },
                facts,
                actions: vec![Act {
                    label: "Scan again now".into(),
                    key: "Space",
                    tone: Tone::Plain,
                    cmd: Cmd::Do(Action::Scan(Vec::new())),
                }],
                ..Default::default()
            }
        }
        Target::Bucket(at) => {
            let tl = &m.timeline;
            let i = super::timeline::bucket_at(tl, m.now, *at)?;
            let v = (*tl.connections.get(i)?)?;
            let ago_secs = (tl.connections.len() - 1 - i) as u64 * tl.bucket_secs;
            let busiest = super::timeline::peak(&tl.connections) == Some(i);
            Detail {
                kind: if busiest {
                    "Busiest moment".into()
                } else {
                    "Connections".into()
                },
                tone: Tone::Muted,
                title: clock(ago_secs),
                text: if busiest {
                    format!(
                        "{} at once, the most in the last 24 hours.",
                        plural(v as usize, "connection", "connections")
                    )
                } else {
                    format!(
                        "{} open around this time.",
                        plural(v as usize, "connection", "connections")
                    )
                },
                facts: {
                    let mut f = vec![
                        fact("Connections", v.to_string()),
                        fact(
                            "Between",
                            format!("{}–{}", clock(ago_secs + tl.bucket_secs), clock(ago_secs)),
                        ),
                    ];
                    f.extend(
                        super::timeline::split(tl, i)
                            .into_iter()
                            .map(|(p, n)| fact(&p, n.to_string())),
                    );
                    f
                },
                actions: vec![explain(Subject::Overview)],
                ..Default::default()
            }
        }
        Target::Signatures => {
            let n = m.timeline.signature_updates.len();
            Detail {
                kind: "Virus signatures".into(),
                tone: Tone::Muted,
                title: match m.signature_age_secs {
                    Some(a) => format!("Updated {}", ago(a)),
                    None => "Not updated".into(),
                },
                text: match &m.scanner {
                    Some(_) => format!(
                        "The virus scanner checks files against these signatures. Foil saw {} in the last 24 hours.",
                        plural(n, "update", "updates")
                    ),
                    None => "No virus scanner is installed, so nothing uses them.".into(),
                },
                facts: vec![
                    fact(
                        "Scanner",
                        m.scanner
                            .as_deref()
                            .map_or("none", super::text::scanner_name),
                    ),
                    fact("Updates in 24 hours", n.to_string()),
                ],
                actions: {
                    let (label, job) = if m.scanner.is_some() {
                        ("Update signatures now…", Software::UpdateSignatures)
                    } else {
                        ("Install the virus scanner…", Software::SetUpScanner)
                    };
                    let busy = m.setup.task(SetupJob::Helper(job)).running();
                    let mut a = vec![explain(Subject::Overview)];
                    if !busy {
                        a.insert(
                            0,
                            Act {
                                label: label.into(),
                                key: "",
                                tone: Tone::Plain,
                                cmd: Cmd::Ask(Act_::Software(job)),
                            },
                        );
                    }
                    a
                },
                ..Default::default()
            }
        }
    })
}

/// "Copy path", "Copy PID": what a Copy control is called, from the name of
/// the fact it copies. A fact named by what happened ("Could not be read")
/// gets words that read as a thing to copy, and an abbreviation keeps its
/// capitals.
pub fn copy_words(fact: &str) -> String {
    let what = match fact {
        "Could not be read" => "the files that could not be read".to_string(),
        "Forced into every program" => "the forced library".into(),
        "Listens on" => "the address it listens on".into(),
        "Runs as" => "user name".into(),
        // "PID", "SHA-256": written as they are.
        f if f
            .chars()
            .filter(|c| c.is_alphabetic())
            .all(char::is_uppercase) =>
        {
            f.to_string()
        }
        f => f.to_lowercase(),
    };
    format!("Copy {what}")
}

#[cfg(test)]
mod copy_words_tests {
    use super::copy_words;

    #[test]
    fn a_copy_control_reads_as_a_thing_to_copy() {
        assert_eq!(copy_words("Path"), "Copy path");
        assert_eq!(copy_words("Command line"), "Copy command line");
        assert_eq!(copy_words("PID"), "Copy PID");
        assert_eq!(copy_words("SHA-256"), "Copy SHA-256");
        assert_eq!(
            copy_words("Could not be read"),
            "Copy the files that could not be read"
        );
        assert_eq!(copy_words("message"), "Copy message");
    }
}

/// The secondary-click menu for a thing: copy what can be copied, open it,
/// and the actions its page offers.
pub fn menu(m: &Model, t: &Target) -> Vec<(String, Cmd)> {
    let Some(d) = detail(m, t) else {
        return Vec::new();
    };
    let mut out: Vec<(String, Cmd)> = Vec::new();
    if let Target::Place(label) = t
        && let Some(p) = m.places.iter().find(|p| p.label == *label)
    {
        out.push(match p.addresses.as_slice() {
            [one] => ("Copy address".into(), Cmd::Copy(one.clone())),
            many => ("Copy addresses".into(), Cmd::Copy(many.join("\n"))),
        });
    }
    for f in d
        .facts
        .iter()
        .chain(d.sections.iter().flat_map(|s| s.facts.iter()))
        .filter(|f| f.copy.is_some())
        .take(4)
    {
        let label = copy_words(&f.key);
        if !out.iter().any(|(l, _)| *l == label) {
            out.push((label, Cmd::Copy(f.copy.clone().unwrap_or_default())));
        }
    }
    out.push(("Show details".into(), Cmd::Show(t.clone())));
    for a in d.actions {
        if !matches!(a.cmd, Cmd::Skip | Cmd::Back) {
            out.push((a.label, a.cmd));
        }
    }
    out
}

// ---------------------------------------------------------------- widgets

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    for c in classes {
        l.add_css_class(c);
    }
    l
}

fn para(text: &str, classes: &[&str]) -> gtk::Label {
    let l = label(text, classes);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_max_width_chars(1);
    l.set_hexpand(true);
    l
}

/// A key, drawn as a key: a small hairline box, apart from the words.
pub fn keycap(key: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(key));
    l.add_css_class("foil-key");
    l.set_valign(gtk::Align::Center);
    l.update_property(&[gtk::accessible::Property::Label(&format!("key {key}"))]);
    l
}

/// A small quiet button: label, and its key on the right.
pub fn button(text: &str, key: Option<&str>) -> gtk::Button {
    let b = gtk::Button::new();
    b.add_css_class("foil-b");
    // Reachable with Tab; a click does not move the focus.
    b.set_focus_on_click(false);
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let l = label(text, &[]);
    l.set_ellipsize(gtk::pango::EllipsizeMode::End);
    inner.append(&l);
    if let Some(k) = key {
        inner.append(&keycap(k));
    }
    b.set_child(Some(&inner));
    b.set_tooltip_text(Some(text));
    b
}

/// What the inspector shows.
#[derive(Debug, Clone, PartialEq)]
pub enum Page {
    Overview(Overview),
    Detail(Detail),
}

/// What the inspector last drew: page, answer and notice, and focus.
type Shown = (Page, Extra, Option<Target>);

fn row_button(tall: bool) -> gtk::Button {
    let b = gtk::Button::new();
    b.add_css_class("foil-row");
    if tall {
        b.add_css_class("tall");
    }
    b.set_focus_on_click(false);
    b.set_cursor_from_name(Some("pointer"));
    b
}

/// A quiet Copy glyph: puts `text()` on the clipboard, shows "Copied" for
/// a moment and says so in the notice. One for every copyable thing.
pub fn copy_button(what: &str, text: impl Fn() -> String + 'static) -> gtk::Button {
    let name = copy_words(what);
    let copy = glyph::button(Glyph::Copy, &name, None);
    copy.add_css_class("foil-copy");
    copy.set_valign(gtk::Align::Center);
    copy.set_focus_on_click(false);
    copy.set_cursor_from_name(Some("pointer"));
    copy.connect_clicked(move |b| {
        super::copy(&text());
        glyph::retarget(b, Glyph::Copied, "Copied", None);
        let (b, name) = (b.clone(), name.clone());
        glib::timeout_add_local_once(std::time::Duration::from_millis(1200), move || {
            glyph::retarget(&b, Glyph::Copy, &name, None);
        });
    });
    copy
}

/// A label whose text can be selected with the pointer, without taking a
/// Tab stop of its own.
fn selectable(l: &gtk::Label) {
    l.set_selectable(true);
    l.set_can_focus(false);
}

/// Facts as two columns, name and value, the value selectable and, where
/// it is something to use elsewhere, a Copy glyph beside it. Values line up
/// whether or not their row has Copy.
fn fact_list(facts: &[Fact]) -> gtk::Box {
    let list = gtk::Box::new(gtk::Orientation::Vertical, 2);
    let any_copy = facts.iter().any(|f| f.copy.is_some());
    let home = crate::headless::home();
    let home = home.to_string_lossy();
    for f in facts {
        // A path under the home folder reads as people write it; Copy
        // still gives the whole of it.
        let shown = if home.len() > 1 {
            f.value.replace(&format!("{home}/"), "~/")
        } else {
            f.value.clone()
        };
        let copy = f.copy.as_ref().map(|c| {
            let c = c.clone();
            copy_button(&f.key, move || c.clone())
        });
        // A long value (a path, a command line, several addresses) gets
        // the full width under its name, read from the left. Beside the
        // name it would break into a ragged column.
        if long_value(&shown) {
            let row = gtk::Box::new(gtk::Orientation::Vertical, 2);
            row.add_css_class("foil-fact");
            row.add_css_class("foil-fact-long");
            let head = gtk::Box::new(gtk::Orientation::Horizontal, 4);
            head.append(&para(&f.key, &["foil-muted", "foil-small"]));
            if let Some(c) = &copy {
                head.append(c);
            }
            row.append(&head);
            let val = para(&shown, &["foil-small", "foil-tnum"]);
            val.set_xalign(0.0);
            // At most four lines; the rest is a hover or a Copy away.
            val.set_lines(4);
            val.set_ellipsize(gtk::pango::EllipsizeMode::End);
            val.set_tooltip_text(Some(&f.value));
            selectable(&val);
            row.append(&val);
            list.append(&row);
            continue;
        }
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        row.add_css_class("foil-fact");
        let pair = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        pair.set_hexpand(true);
        let key = label(&f.key, &["foil-muted", "foil-small"]);
        key.set_xalign(0.0);
        pair.append(&key);
        let val = para(&shown, &["foil-small", "foil-tnum"]);
        val.set_xalign(1.0);
        val.set_justify(gtk::Justification::Right);
        selectable(&val);
        pair.append(&val);
        row.append(&pair);
        match copy {
            Some(c) => row.append(&c),
            None if any_copy => {
                // The same room as a Copy glyph, so values stay in line.
                let gap = gtk::Box::new(gtk::Orientation::Horizontal, 0);
                gap.add_css_class("foil-copy-gap");
                row.append(&gap);
            }
            None => {}
        }
        list.append(&row);
    }
    list
}

/// Whether a fact's value is too long to sit beside its name.
fn long_value(value: &str) -> bool {
    value.contains('\n') || value.chars().count() > 30
}

/// The bar over the list of running programs: a field to type in, and the
/// order of the list. A new list starts unfiltered; the order is kept.
fn listing_tools(app: &App, scroll: &gtk::ScrolledWindow) -> (gtk::Box, gtk::SearchEntry) {
    LISTING.with_borrow_mut(|l| l.0.clear());
    let bar = gtk::Box::new(gtk::Orientation::Vertical, 8);
    bar.add_css_class("foil-listing");
    let field = gtk::SearchEntry::new();
    field.set_placeholder_text(Some("Filter by name, command or number"));
    field.add_css_class("foil-field");
    field.set_hexpand(true);
    field.set_search_delay(120);
    field.update_property(&[gtk::accessible::Property::Label("Filter programs")]);
    field.set_tooltip_text(Some("Type to narrow the list (/)"));
    let again = {
        let (weak, scroll) = (app.self_weak(), scroll.clone());
        Rc::new(move || {
            if let Some(app) = weak.upgrade() {
                app.render();
            }
            // A new list is read from its top.
            scroll.vadjustment().set_value(0.0);
        })
    };
    {
        let again = again.clone();
        field.connect_search_changed(move |f| {
            let text = f.text().to_string();
            if LISTING.with_borrow(|l| l.0 != text) {
                LISTING.with_borrow_mut(|l| l.0 = text);
                again();
            }
        });
    }
    bar.append(&field);
    let line = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let by = label("Sort", &["foil-muted", "foil-small"]);
    line.append(&by);
    let seg = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    seg.add_css_class("foil-seg");
    seg.add_css_class("small");
    seg.update_property(&[gtk::accessible::Property::Label("Sort by")]);
    let now = listing().1;
    let mut first: Option<gtk::ToggleButton> = None;
    for (sort, name, tip) in SORTS {
        let b = gtk::ToggleButton::with_label(name);
        b.set_focus_on_click(false);
        b.set_cursor_from_name(Some("pointer"));
        b.set_tooltip_text(Some(tip));
        if let Some(f) = &first {
            b.set_group(Some(f));
        } else {
            first = Some(b.clone());
        }
        b.set_active(sort == now);
        let again = again.clone();
        b.connect_toggled(move |b| {
            if b.is_active() && LISTING.with_borrow(|l| l.1 != sort) {
                LISTING.with_borrow_mut(|l| l.1 = sort);
                again();
            }
        });
        seg.append(&b);
    }
    line.append(&seg);
    bar.append(&line);
    (bar, field)
}

thread_local! {
    /// The things said whose details are open, so a page that refreshes
    /// (a "2 min ago" moving on) keeps them open.
    static OPEN: RefCell<std::collections::HashSet<String>> = RefCell::default();
}

/// Things said under one heading, as a list to glance down: a caption, then
/// a line per thing. What a thing leaves for whoever wants it (the small
/// print) stays folded under it until its line is clicked.
fn told_group(group: &Told) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 0);
    b.add_css_class("foil-told");
    // It wraps: a long one on a single line would push the whole column
    // wider than its place, and every row's end out of the window.
    let h = para(&group.head, &["foil-sec-cap"]);
    h.set_accessible_role(gtk::AccessibleRole::Heading);
    b.append(&h);
    let list = gtk::Box::new(gtk::Orientation::Vertical, 0);
    list.add_css_class("foil-rows");
    for s in &group.items {
        // On a dated list the time is the line's first column; elsewhere
        // the thing's name stands over its sentence.
        let words = gtk::Box::new(
            if group.dated {
                gtk::Orientation::Horizontal
            } else {
                gtk::Orientation::Vertical
            },
            if group.dated { 12 } else { 1 },
        );
        words.set_hexpand(true);
        if !s.head.is_empty() {
            let head = label(&s.head, &["foil-tnum"]);
            head.set_valign(gtk::Align::Start);
            if group.dated {
                head.add_css_class("foil-small");
                head.set_margin_top(2);
            }
            match s.tone {
                Tone::Warn | Tone::Bad => {
                    head.add_css_class("foil-mark");
                    head.add_css_class(s.tone.class());
                }
                Tone::Plain | Tone::Muted if group.dated => head.add_css_class("foil-muted"),
                Tone::Plain | Tone::Muted => head.add_css_class("foil-strong"),
            }
            words.append(&head);
        }
        if group.dated {
            let (sign, colour) = super::record::mark_of(&s.text, s.tone);
            let mark = glyph::image(sign);
            mark.add_css_class("foil-rec");
            mark.add_css_class(colour);
            mark.set_valign(gtk::Align::Start);
            mark.set_margin_top(2);
            words.append(&mark);
        }
        let text = para(&s.text, if group.dated { &[] } else { &["foil-said"] });
        words.append(&text);
        if s.sub.is_empty() {
            selectable(&text);
            words.add_css_class("foil-said-row");
            list.append(&words);
            continue;
        }
        let key = format!("{}\u{1}{}\u{1}{}", group.head, s.head, s.text);
        let open = OPEN.with_borrow(|o| o.contains(&key));
        let line = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        line.append(&words);
        let arrow = glyph::image(if open { Glyph::Collapse } else { Glyph::Expand });
        arrow.add_css_class("foil-muted");
        arrow.set_valign(gtk::Align::Start);
        arrow.set_margin_top(3);
        line.append(&arrow);
        let btn = row_button(false);
        btn.add_css_class("foil-said-row");
        btn.set_child(Some(&line));
        btn.set_tooltip_text(Some(if open {
            "Hide the details"
        } else {
            "Show the details"
        }));
        let more = gtk::Box::new(gtk::Orientation::Vertical, 4);
        more.add_css_class("foil-said-more");
        if group.dated {
            more.add_css_class("dated");
        }
        for line in &s.sub {
            let l = para(line, &["foil-muted", "foil-small"]);
            selectable(&l);
            more.append(&l);
        }
        more.set_visible(open);
        {
            let (more, arrow) = (more.clone(), arrow.clone());
            btn.connect_clicked(move |btn| {
                let open = !more.is_visible();
                more.set_visible(open);
                glyph::set(&arrow, if open { Glyph::Collapse } else { Glyph::Expand });
                btn.set_tooltip_text(Some(if open {
                    "Hide the details"
                } else {
                    "Show the details"
                }));
                OPEN.with_borrow_mut(|o| {
                    if open {
                        o.insert(key.clone());
                    } else {
                        o.remove(&key);
                    }
                });
            });
        }
        list.append(&btn);
        list.append(&more);
    }
    b.append(&list);
    b
}

/// The question once more, before it is named after the agent in use.
const AGAIN: &str = "Ask again";

/// Streaming text is laid out at most this often.
const RELAYOUT_US: i64 = 100_000;

/// An answer update waiting for the next relayout slot.
type Pending = Rc<RefCell<Option<(Rc<View>, Opinion)>>>;

/// The inspector: a fixed-width column (or slide-over panel). Its header and
/// its actions are pinned; only the middle scrolls. Content never changes
/// its width, and a growing answer updates in place instead of rebuilding.
pub struct Inspector {
    pub root: gtk::ScrolledWindow,
    stack: gtk::Stack,
    page: Cell<u32>,
    view: RefCell<Option<Rc<View>>>,
    shown: RefCell<Option<Shown>>,
    /// The page in view is to be drawn again whatever it says (`redraw`).
    stale: Cell<bool>,
    /// The answer text waiting for its relayout slot.
    pending: Pending,
    last_text: Rc<Cell<i64>>,
    /// In the page's flow (see `set_flow`).
    flow: Cell<bool>,
    /// Shown at the end of the overview (the program legend).
    legend: RefCell<Option<gtk::Widget>>,
    /// Who answers a question now.
    asker: RefCell<Asker>,
    /// The search field, above the pages; shown while searching.
    pub search: gtk::SearchEntry,
    search_bar: gtk::Box,
}

/// One page as shown: header, scrolling middle (content, then the second opinion), footer.
struct View {
    id: String,
    page: RefCell<Page>,
    root: gtk::Box,
    header: gtk::Box,
    scroll: gtk::ScrolledWindow,
    body: gtk::Box,
    /// The scrolling column: body, the second opinion, and on the overview its actions.
    col: gtk::Box,
    opinion_slot: gtk::Box,
    footer: gtk::Box,
    footer_key: RefCell<Option<(Vec<Act>, Option<Notice>)>>,
    opinion: RefCell<Option<Opinion>>,
    answer: RefCell<Option<AnswerView>>,
    rows: RefCell<Vec<(Target, gtk::Widget)>>,
    /// The field over a list that filters it (the running programs).
    filter: Option<gtk::SearchEntry>,
    /// The lists of linked things that show every row, by their heading.
    unfolded: RefCell<Vec<String>>,
    /// Keep the end of the answer in view while the reader is at the end.
    follow: Rc<Cell<bool>>,
}

/// Identity of a page: the same thing with new numbers updates in place.
fn page_id(p: &Page) -> String {
    match p {
        Page::Overview(_) => "overview".into(),
        // One search page, whatever was typed: it updates in place.
        Page::Detail(d) if d.kind == SEARCH_KIND => SEARCH_KIND.into(),
        Page::Detail(d) => format!("{}\u{1}{}\u{1}{}", d.kind, d.title, d.step.is_some()),
    }
}

/// Fade a new widget in (one shared duration, see theme), unless motion is off.
pub fn fade_in(w: &impl IsA<gtk::Widget>) {
    w.add_css_class("foil-fade");
    if !super::animations() {
        return;
    }
    w.add_css_class("foil-enter");
    let frames = Cell::new(0);
    w.add_tick_callback(move |w, _| {
        frames.set(frames.get() + 1);
        if frames.get() < 2 {
            return glib::ControlFlow::Continue;
        }
        w.remove_css_class("foil-enter");
        glib::ControlFlow::Break
    });
}

fn clear(b: &gtk::Box) {
    while let Some(c) = b.first_child() {
        b.remove(&c);
    }
}

/// The agent's answer as blocks, updated in place as it grows: blocks that did
/// not change stay, the last one grows, new ones fade in.
struct AnswerView {
    root: gtk::Box,
    items: RefCell<Vec<(answer::Block, gtk::Widget, gtk::Label)>>,
    /// "Thinking…", until the first words.
    thinking: RefCell<Option<gtk::Widget>>,
}

fn same_kind(a: &answer::Block, b: &answer::Block) -> bool {
    use answer::Block::*;
    match (a, b) {
        (Verdict(x, _), Verdict(y, _)) => x == y,
        (Text(_), Text(_)) | (Bullet(_), Bullet(_)) | (Code(_), Code(_)) => true,
        _ => false,
    }
}

fn verdict_markup(level: answer::Level, rest: &str) -> String {
    if rest.is_empty() {
        format!("<b>{}.</b>", level.label())
    } else {
        format!("<b>{}.</b> {rest}", level.label())
    }
}

fn set_block(l: &gtk::Label, b: &answer::Block) {
    match b {
        answer::Block::Verdict(level, rest) => l.set_markup(&verdict_markup(*level, rest)),
        answer::Block::Text(m) | answer::Block::Bullet(m) => l.set_markup(m),
        answer::Block::Code(c) => l.set_text(c),
    }
}

/// One command: a hairline row, monospace, wrapping between words, Copy
/// at its end.
fn code_row(code: &str) -> (gtk::Widget, gtk::Label) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    row.add_css_class("foil-code");
    let l = para(code, &["foil-mono", "foil-small"]);
    // A command breaks between its words; only a word longer than the
    // line (a rule's label) breaks inside, so the column never widens.
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_hexpand(true);
    l.set_xalign(0.0);
    selectable(&l);
    l.set_valign(gtk::Align::Center);
    row.append(&l);
    let src = l.clone();
    let copy = copy_button("command", move || src.text().to_string());
    copy.set_valign(gtk::Align::Start);
    row.append(&copy);
    (row.upcast(), l)
}

fn block_widget(b: &answer::Block) -> (gtk::Widget, gtk::Label) {
    match b {
        answer::Block::Verdict(level, _) => {
            let h = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            let (glyph, class) = level.glyph();
            // The answer in a word, on a band of its colour.
            h.add_css_class("foil-ai-verdict");
            h.add_css_class(class);
            let g = label(glyph, &["foil-mark", class]);
            g.set_valign(gtk::Align::Start);
            h.append(&g);
            let l = para("", &[]);
            set_block(&l, b);
            l.set_selectable(true);
            l.set_can_focus(false);
            h.append(&l);
            (h.upcast(), l)
        }
        answer::Block::Text(_) => {
            let l = para("", &[]);
            set_block(&l, b);
            l.set_selectable(true);
            l.set_can_focus(false);
            (l.clone().upcast(), l)
        }
        answer::Block::Bullet(_) => {
            let h = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            let dot = label("•", &["foil-muted"]);
            dot.set_valign(gtk::Align::Start);
            h.append(&dot);
            let l = para("", &[]);
            set_block(&l, b);
            l.set_selectable(true);
            l.set_can_focus(false);
            h.append(&l);
            (h.upcast(), l)
        }
        answer::Block::Code(c) => code_row(c),
    }
}

impl AnswerView {
    fn new() -> AnswerView {
        AnswerView {
            root: gtk::Box::new(gtk::Orientation::Vertical, 8),
            items: RefCell::new(Vec::new()),
            thinking: RefCell::new(None),
        }
    }

    fn set(&self, blocks: Vec<answer::Block>) {
        if !blocks.is_empty()
            && let Some(t) = self.thinking.take()
        {
            self.root.remove(&t);
        }
        let mut items = self.items.borrow_mut();
        let mut i = 0;
        while i < items.len() && i < blocks.len() && items[i].0 == blocks[i] {
            i += 1;
        }
        if i + 1 == items.len() && i < blocks.len() && same_kind(&items[i].0, &blocks[i]) {
            set_block(&items[i].2, &blocks[i]);
            items[i].0 = blocks[i].clone();
            i += 1;
        }
        let cut = i.min(items.len());
        for (_, w, _) in items.drain(cut..) {
            self.root.remove(&w);
        }
        for b in &blocks[i.min(blocks.len())..] {
            let (w, l) = block_widget(b);
            fade_in(&w);
            self.root.append(&w);
            items.push((b.clone(), w, l));
        }
    }
}

impl Inspector {
    pub fn new(_app: &Rc<App>) -> Inspector {
        let stack = gtk::Stack::new();
        stack.set_transition_type(if super::animations() {
            gtk::StackTransitionType::Crossfade
        } else {
            gtk::StackTransitionType::None
        });
        stack.set_transition_duration(super::MOTION_MS);
        stack.set_vexpand(true);
        stack.set_interpolate_size(false);
        // The content never sets the width: a long command wraps, it does
        // not widen the column.
        let root = gtk::ScrolledWindow::new();
        root.add_css_class("foil-inspector");
        root.add_css_class("foil-frost");
        root.set_policy(gtk::PolicyType::External, gtk::PolicyType::Never);
        root.set_propagate_natural_width(false);
        // The search field sits above the pages, so typing never rebuilds
        // it; the pages under it change as it filters.
        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some("Places, addresses, ports, folders, files"));
        search.add_css_class("foil-field");
        search.set_hexpand(true);
        search.update_property(&[gtk::accessible::Property::Label("Search")]);
        let search_bar = gtk::Box::new(gtk::Orientation::Vertical, 0);
        search_bar.add_css_class("foil-insp-search");
        search_bar.append(&search);
        search_bar.set_visible(false);
        let col = gtk::Box::new(gtk::Orientation::Vertical, 0);
        col.append(&search_bar);
        col.append(&stack);
        root.set_child(Some(&col));
        root.set_vexpand(true);
        Inspector {
            root,
            stack,
            page: Cell::new(0),
            view: RefCell::new(None),
            shown: RefCell::new(None),
            stale: Cell::new(false),
            pending: Rc::new(RefCell::new(None)),
            last_text: Rc::new(Cell::new(0)),
            flow: Cell::new(false),
            legend: RefCell::new(None),
            asker: RefCell::new(Asker::default()),
            search,
            search_bar,
        }
    }

    /// Show or hide the search field.
    pub fn set_searching(&self, on: bool) {
        self.search_bar.set_visible(on);
        if !on && !self.search.text().is_empty() {
            self.search.set_text("");
        }
    }

    /// Part of the page rather than a column: as tall as its content, no
    /// scrolling of its own, no pinned rows.
    pub fn set_flow(&self) {
        self.flow.set(true);
        // Measured at the width it gets: wrapped text counts every line.
        self.root
            .set_policy(gtk::PolicyType::Never, gtk::PolicyType::Never);
        self.root.set_propagate_natural_height(true);
        self.root.set_vexpand(false);
        self.stack.set_vexpand(false);
        self.stack.set_vhomogeneous(false);
    }

    /// Type into the field that filters the list in view: for checks.
    pub fn set_filter(&self, text: &str) {
        if let Some(f) = self.view.borrow().as_ref().and_then(|v| v.filter.clone()) {
            f.set_text(text);
        }
    }

    /// Put the cursor in the field that filters the list in view, if it
    /// has one.
    pub fn focus_filter(&self) -> bool {
        match self.view.borrow().as_ref().and_then(|v| v.filter.clone()) {
            Some(f) => f.grab_focus(),
            None => false,
        }
    }

    /// Show every row of the list under `head`, or its first few again.
    pub fn toggle_linked(&self, head: &str) {
        if let Some(v) = self.view.borrow().as_ref() {
            let mut u = v.unfolded.borrow_mut();
            match u.iter().position(|x| x == head) {
                Some(i) => {
                    u.remove(i);
                }
                None => u.push(head.to_string()),
            }
        }
        self.redraw();
    }

    /// What the page's row `n` opens.
    pub fn row_target(&self, n: usize) -> Option<Target> {
        let v = self.view.borrow();
        v.as_ref()?.rows.borrow().get(n).map(|r| r.0.clone())
    }

    /// Draw the page again though nothing it says changed: its colours did.
    pub fn redraw(&self) {
        self.shown.replace(None);
        self.stale.set(true);
    }

    /// Fix the width: the app picks one per size class.
    pub fn set_width(&self, w: i32) {
        self.root.set_size_request(w, -1);
    }

    /// Where the page in view is scrolled to, and scrolling it: for checks.
    pub fn scroll_pos(&self) -> f64 {
        self.view
            .borrow()
            .as_ref()
            .map_or(0.0, |v| v.scroll.vadjustment().value())
    }

    pub fn scroll_to(&self, y: f64) {
        if let Some(v) = self.view.borrow().as_ref() {
            v.scroll.vadjustment().set_value(y);
        }
    }

    pub fn show(&self, app: &App, page: Page, focus: Option<&Target>, extra: Extra) {
        let key = (page.clone(), extra.clone(), focus.cloned());
        if self.shown.borrow().as_ref() == Some(&key) {
            return;
        }
        self.shown.replace(Some(key));
        self.asker.replace(extra.asker.clone());
        let id = extra.thing.clone().unwrap_or_else(|| page_id(&page));
        let current = self.view.borrow().clone().filter(|v| v.id == id);
        let view = match current {
            Some(v) => {
                if *v.page.borrow() != page || self.stale.replace(false) {
                    // The same thing with new facts: refresh in place, keep
                    // where the reader is.
                    let adj = v.scroll.vadjustment();
                    let at = adj.value();
                    v.page.replace(page.clone());
                    self.fill(app, &v, focus);
                    adj.set_value(at);
                }
                v
            }
            None => {
                let v = self.build(app, id, page, focus);
                let n = self.page.get() + 1;
                self.page.set(n);
                let name = format!("p{}", n % 2);
                if let Some(old) = self.stack.child_by_name(&name) {
                    self.stack.remove(&old);
                }
                self.stack.add_named(&v.root, Some(&name));
                self.stack.set_visible_child_name(&name);
                self.view.replace(Some(v.clone()));
                v
            }
        };
        for (t, w) in view.rows.borrow().iter() {
            if focus == Some(t) {
                w.add_css_class("focused");
            } else {
                w.remove_css_class("focused");
            }
        }
        self.opinion(app, &view, extra.opinion.clone());
        self.footer(app, &view, extra.notice.clone());
    }

    /// A widget to show at the end of the overview.
    pub fn set_legend(&self, w: &impl IsA<gtk::Widget>) {
        self.legend.replace(Some(w.clone().upcast()));
    }

    /// Put the legend at the end of the overview when that is showing here
    /// (it can be in one place only; the inspector in use takes it).
    pub fn take_legend(&self) {
        let Some(l) = self.legend.borrow().clone() else {
            return;
        };
        let Some(view) = self.view.borrow().clone() else {
            return;
        };
        if !matches!(&*view.page.borrow(), Page::Overview(_)) {
            return;
        }
        if l.parent().as_ref() == Some(view.col.upcast_ref()) {
            return;
        }
        if let Some(p) = l.parent().and_then(|p| p.downcast::<gtk::Box>().ok()) {
            p.remove(&l);
        }
        view.col.append(&l);
    }

    fn build(&self, app: &App, id: String, page: Page, focus: Option<&Target>) -> Rc<View> {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let header = gtk::Box::new(gtk::Orientation::Vertical, 10);
        header.add_css_class("foil-insp-head");
        let body = gtk::Box::new(gtk::Orientation::Vertical, 14);
        let opinion_slot = gtk::Box::new(gtk::Orientation::Vertical, 10);
        let col = gtk::Box::new(gtk::Orientation::Vertical, 14);
        col.add_css_class("foil-insp-body");
        col.append(&body);
        col.append(&opinion_slot);
        let scroll = gtk::ScrolledWindow::new();
        let flow = self.flow.get();
        if flow {
            scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Never);
            scroll.set_propagate_natural_height(true);
        } else {
            scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
            scroll.set_vexpand(true);
        }
        scroll.set_child(Some(&col));
        let footer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.append(&header);
        // Over the list of running programs: a field that filters it and
        // the orders to choose from. Outside what a refresh draws again,
        // so typing is never interrupted.
        let filter =
            matches!(&page, Page::Detail(d) if d.kind == PROGRAMS_KIND && !d.rows.is_empty()).then(
                || {
                    let (bar, field) = listing_tools(app, &scroll);
                    root.append(&bar);
                    field
                },
            );
        root.append(&scroll);
        // The overview's actions follow its list; an item's stay pinned at
        // the bottom, in reach however long the page.
        if flow || matches!(page, Page::Overview(_)) {
            footer.add_css_class("foil-insp-inline");
            col.append(&footer);
        } else {
            footer.add_css_class("foil-insp-foot");
            root.append(&footer);
        }
        let view = Rc::new(View {
            id,
            page: RefCell::new(page),
            root,
            header,
            scroll,
            body,
            col: col.clone(),
            opinion_slot,
            footer,
            footer_key: RefCell::new(None),
            opinion: RefCell::new(None),
            answer: RefCell::new(None),
            rows: RefCell::new(Vec::new()),
            filter,
            unfolded: RefCell::default(),
            follow: Rc::new(Cell::new(false)),
        });
        // Follow the end only while the reader is at the end; never jump.
        let adj = view.scroll.vadjustment();
        let f = view.follow.clone();
        adj.connect_value_changed(move |a| {
            // Against the current end: a resize can move value and end at once.
            f.set(a.value() + a.page_size() >= a.upper() - 24.0);
        });
        let f = view.follow.clone();
        adj.connect_upper_notify(move |a| {
            if f.get() {
                to_end(a);
            }
        });
        // The footer growing (Stop becomes the next steps) shortens the view.
        let f = view.follow.clone();
        adj.connect_page_size_notify(move |a| {
            if f.get() {
                to_end(a);
            }
        });
        self.fill(app, &view, focus);
        view
    }

    /// Header and the middle's own content, from the page.
    fn fill(&self, app: &App, v: &View, focus: Option<&Target>) {
        clear(&v.header);
        clear(&v.body);
        let before: Vec<Target> = v.rows.borrow_mut().drain(..).map(|r| r.0).collect();
        let page = v.page.borrow().clone();
        match &page {
            Page::Detail(d) => self.detail_page(app, v, d, focus),
            Page::Overview(o) => self.overview_page(app, v, o, focus),
        }
        // Rows that just arrived (a list opened, a folder added back) fade in.
        if !before.is_empty() {
            for (t, w) in v.rows.borrow().iter() {
                if !before.contains(t) {
                    fade_in(w);
                }
            }
        }
    }

    /// The pinned footer: what just happened (with Undo), then the actions.
    fn footer(&self, app: &App, v: &View, notice: Option<Notice>) {
        let acts = self.actions(v);
        let key = (acts, notice);
        if v.footer_key.borrow().as_ref() == Some(&key) {
            return;
        }
        clear(&v.footer);
        let (acts, notice) = &key;
        if let Some(n) = notice {
            let line = gtk::Box::new(gtk::Orientation::Horizontal, 4);
            line.set_margin_bottom(6);
            let t = para(&n.text, &["foil-notice", n.tone.class()]);
            selectable(&t);
            line.append(&t);
            // What went wrong can be copied, to search for it or pass it on.
            if matches!(n.tone, Tone::Warn | Tone::Bad) {
                let text = n.text.clone();
                let c = copy_button("message", move || text.clone());
                c.set_valign(gtk::Align::Start);
                line.append(&c);
            }
            fade_in(&line);
            v.footer.append(&line);
        }
        let list = gtk::Box::new(gtk::Orientation::Vertical, 0);
        list.add_css_class("foil-rows");
        if let Some(Notice {
            undo: Some(cmd), ..
        }) = notice
        {
            list.append(&self.act_row(
                app,
                &Act {
                    label: "Undo".into(),
                    key: "u",
                    tone: Tone::Plain,
                    cmd: cmd.clone(),
                },
            ));
        }
        for a in acts {
            list.append(&self.act_row(app, a));
        }
        v.footer
            .set_visible(list.first_child().is_some() || notice.is_some());
        v.footer.append(&list);
        v.footer_key.replace(Some(key));
    }

    /// The actions the page offers now, the second opinion's state
    /// included. The question is named after the agent in use, and gone
    /// when second opinions are off.
    fn actions(&self, v: &View) -> Vec<Act> {
        let asker = self.asker.borrow().clone();
        let mut acts = self.actions_raw(v);
        acts.retain(|a| !(asker.off && matches!(a.cmd, Cmd::Do(Action::Explain(_)))));
        for a in &mut acts {
            if matches!(a.cmd, Cmd::Do(Action::Explain(_))) {
                if a.label == ASK {
                    a.label = asker.ask();
                } else if a.label == AGAIN {
                    a.label = asker.again();
                }
            }
        }
        acts
    }

    fn actions_raw(&self, v: &View) -> Vec<Act> {
        let page = v.page.borrow();
        let opinion = v.opinion.borrow();
        let (subject, own): (Option<Subject>, Vec<Act>) = match &*page {
            Page::Detail(d) => (subject_of(d), d.actions.clone()),
            Page::Overview(o) => {
                let mut own = Vec::new();
                if o.rows.len() > 1 {
                    own.push(Act {
                        label: format!("Review them one by one ({})", o.rows.len()),
                        key: "r",
                        tone: Tone::Plain,
                        cmd: Cmd::Review,
                    });
                }
                (Some(Subject::Overview), own)
            }
        };
        let (Some(c), Some(subject)) = (opinion.as_ref(), subject) else {
            return own;
        };
        let next: Vec<Act> = own
            .into_iter()
            .filter(|a| !matches!(a.cmd, Cmd::Do(Action::Explain(_))))
            .collect();
        let ask = |label: &str| Act {
            label: label.into(),
            key: "a",
            tone: Tone::Plain,
            cmd: Cmd::Do(Action::Explain(subject.clone())),
        };
        let mut rows = Vec::new();
        match c {
            Opinion::Writing(_) => rows.push(Act {
                label: "Stop".into(),
                key: "Esc",
                tone: Tone::Plain,
                cmd: Cmd::Do(Action::CancelExplain),
            }),
            Opinion::Failed { sign_in, .. } => {
                if let Some(s) = sign_in {
                    rows.push(Act {
                        label: "Sign in…".into(),
                        key: "Enter",
                        tone: Tone::Plain,
                        cmd: Cmd::SignIn(*s, subject.clone()),
                    });
                }
                rows.push(ask("Try again"));
                rows.extend(next);
            }
            Opinion::Answered(text) => {
                rows.extend(next);
                rows.push(Act {
                    label: "Copy answer".into(),
                    key: "",
                    tone: Tone::Plain,
                    cmd: Cmd::Copy(text.clone()),
                });
                rows.push(ask(AGAIN));
            }
            _ => {
                rows.extend(next);
                rows.push(ask(AGAIN));
            }
        }
        rows
    }

    /// The second opinion's part of the middle: reserved as soon as the question is
    /// asked, filled in place as the answer grows.
    fn opinion(&self, _app: &App, v: &Rc<View>, c: Option<Opinion>) {
        fn kind(c: &Option<Opinion>) -> u8 {
            match c {
                None => 0,
                Some(Opinion::Writing(t)) if t.trim().is_empty() => 1,
                Some(Opinion::Writing(_)) | Some(Opinion::Answered(_)) => 2,
                Some(Opinion::Failed { .. }) => 3,
                Some(Opinion::Handed) => 4,
            }
        }
        let old = v.opinion.replace(c.clone());
        if old == c {
            return;
        }
        let (ko, kn) = (kind(&old), kind(&c));
        let asking = matches!(c, Some(Opinion::Writing(_)));
        let was_asking = matches!(old, Some(Opinion::Writing(_)));
        if kn == 2 && ko == 2 || kn == 2 && ko == 1 && v.answer.borrow().is_some() {
            self.answer_text(v, c.unwrap_or(Opinion::Handed));
            return;
        }
        clear(&v.opinion_slot);
        v.opinion_slot.remove_css_class("foil-ai");
        v.answer.replace(None);
        v.opinion_slot.set_size_request(-1, -1);
        let Some(c) = c else { return };
        let asker = self.asker.borrow().clone();
        // Another voice than Foil's, so it stands apart: a card with its
        // own sign, who answers, and what they were told.
        v.opinion_slot.add_css_class("foil-ai");
        let head = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        head.add_css_class("foil-ai-head");
        let spark = glyph::image(Glyph::Spark);
        spark.add_css_class("foil-ai-spark");
        head.append(&spark);
        let who = label(
            asker.name.as_deref().unwrap_or("Second opinion"),
            &["foil-strong"],
        );
        who.set_ellipsize(gtk::pango::EllipsizeMode::End);
        who.set_hexpand(true);
        head.append(&who);
        if asker.name.is_some() {
            head.append(&label("second opinion", &["foil-muted", "foil-small"]));
        }
        head.update_property(&[gtk::accessible::Property::Label(&asker.head())]);
        v.opinion_slot.append(&head);
        if !matches!(c, Opinion::Failed { .. } | Opinion::Handed) {
            v.opinion_slot.append(&para(
                "Only the facts above were sent, never file contents.",
                &["foil-muted", "foil-small"],
            ));
        }
        match &c {
            Opinion::Writing(_) | Opinion::Answered(_) => {
                // Room for the answer from the start, so it fills a space
                // instead of pushing one open.
                v.opinion_slot.set_size_request(-1, 160);
                let a = AnswerView::new();
                let thinking = para("Thinking…", &["foil-muted"]);
                a.root.append(&thinking);
                a.thinking.replace(Some(thinking.upcast()));
                v.opinion_slot.append(&a.root);
                v.answer.replace(Some(a));
                if kn == 2 {
                    self.answer_text(v, c.clone());
                }
            }
            Opinion::Failed { message, fix, .. } => {
                let line = gtk::Box::new(gtk::Orientation::Horizontal, 4);
                let m = para(message, &["foil-strong"]);
                selectable(&m);
                line.append(&m);
                let text = match fix {
                    Some(f) => format!("{message} {f}"),
                    None => message.clone(),
                };
                let c = copy_button("message", move || text.clone());
                c.set_valign(gtk::Align::Start);
                line.append(&c);
                v.opinion_slot.append(&line);
                if let Some(fix) = fix {
                    let a = AnswerView::new();
                    a.root.add_css_class("foil-muted");
                    a.set(answer::parse(fix));
                    v.opinion_slot.append(&a.root);
                }
            }
            Opinion::Handed => {
                v.opinion_slot.append(&para(
                    "Asked in a terminal: the answer is there, not in this window.",
                    &["foil-muted"],
                ));
            }
        }
        fade_in(&v.opinion_slot);
        // A new question: bring its space into view, gently, and keep up.
        if asking && !was_asking {
            v.follow.set(true);
            let adj = v.scroll.vadjustment();
            let scroll = v.scroll.clone();
            glib::idle_add_local_once(move || {
                let to = adj.upper() - adj.page_size();
                if to <= adj.value() {
                    return;
                }
                if super::animations() {
                    let a2 = adj.clone();
                    let target = adw::CallbackAnimationTarget::new(move |x| a2.set_value(x));
                    let anim = adw::TimedAnimation::new(&scroll, adj.value(), to, 250, target);
                    anim.set_easing(adw::Easing::EaseOutCubic);
                    anim.play();
                } else {
                    adj.set_value(to);
                }
            });
        }
    }

    /// New answer text: whole words, at most ten relayouts a second.
    fn answer_text(&self, v: &Rc<View>, c: Opinion) {
        let now = super::now_us();
        let wait = self.last_text.get() + RELAYOUT_US - now;
        let first = self.pending.replace(Some((v.clone(), c))).is_none();
        if wait > 0 && super::animations() {
            if first {
                let (pending, last) = (self.pending.clone(), self.last_text.clone());
                glib::timeout_add_local_once(
                    std::time::Duration::from_micros(wait as u64),
                    move || {
                        if let Some((v, c)) = pending.take() {
                            last.set(super::now_us());
                            apply_answer(&v, &c);
                        }
                    },
                );
            }
            return;
        }
        if let Some((v, c)) = self.pending.take() {
            self.last_text.set(now);
            apply_answer(&v, &c);
        }
    }

    fn fold(&self, app: &App, title: &str, open: bool, tip: &str, toggle: Cmd) -> gtk::Button {
        let head = row_button(false);
        let h = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let l = label(title, &["foil-muted"]);
        l.set_hexpand(true);
        h.append(&l);
        let chevron = glyph::image(if open { Glyph::Collapse } else { Glyph::Expand });
        chevron.add_css_class("foil-muted");
        h.append(&chevron);
        head.set_child(Some(&h));
        head.set_tooltip_text(Some(&format!(
            "{}: {tip}",
            if open { "Hide" } else { "Show" }
        )));
        head.update_property(&[gtk::accessible::Property::Label(title)]);
        let weak = app.self_weak();
        head.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(toggle.clone());
            }
        });
        head
    }

    /// One thing in a list: opens it on click. A row with its own button
    /// ("Flag again") keeps that button beside the row, not inside it, so
    /// each click does one thing.
    fn item_row(&self, app: &App, r: &Row, focus: Option<&Target>) -> gtk::Widget {
        let b = row_button(true);
        b.set_hexpand(true);
        if focus == Some(&r.target) {
            b.add_css_class("focused");
        }
        let h = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        let g: gtk::Widget = match (r.icon, app.art(r)) {
            // A running program with an app behind it: that app's icon.
            (_, Art::App(icon)) => {
                let a = gtk::Image::from_gicon(&icon);
                a.set_pixel_size(18);
                a.upcast()
            }
            (_, Art::Program) => {
                let a = glyph::image(Glyph::Program);
                a.add_css_class("foil-muted");
                a.set_opacity(0.6);
                a.set_size_request(18, 18);
                a.upcast()
            }
            (Some(i), art) => {
                let a = glyph::image(i);
                a.set_margin_top(1);
                match art {
                    // In the colour it has on the stage.
                    Art::Colour(c) => glyph::tint(&a, (c.0, c.1, c.2)),
                    _ => a.add_css_class("foil-muted"),
                }
                a.upcast()
            }
            (None, _) => label(r.glyph, &["foil-mark", r.tone.class()]).upcast(),
        };
        g.set_valign(gtk::Align::Start);
        h.append(&g);
        let v = gtk::Box::new(gtk::Orientation::Vertical, 0);
        v.set_hexpand(true);
        let l1 = label(&r.label, &["foil-strong"]);
        l1.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        let l2 = label(&r.sub, &["foil-muted", "foil-small"]);
        l2.set_ellipsize(gtk::pango::EllipsizeMode::End);
        // A row with something to do says why in full (why a download did
        // not work), on up to three lines, never cut off mid-sentence.
        if r.button.is_some() {
            l2.set_wrap(true);
            l2.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            l2.set_lines(3);
            l2.set_max_width_chars(1);
            l2.set_hexpand(true);
            l2.set_tooltip_text(Some(&r.sub));
        }
        v.append(&l1);
        if !r.sub.is_empty() {
            v.append(&l2);
        }
        h.append(&v);
        if r.button.is_none() {
            let next = glyph::image(Glyph::Next);
            next.add_css_class("foil-muted");
            h.append(&next);
        }
        b.set_child(Some(&h));
        // Both lines in full: either may be cut short in the row.
        b.set_tooltip_text(Some(&if r.sub.is_empty() {
            format!("{}: click to see it", r.label)
        } else {
            format!(
                "{}\n{}\nClick to see it; right-click for more.",
                r.label, r.sub
            )
        }));
        b.update_property(&[gtk::accessible::Property::Label(&if r.sub.is_empty() {
            r.label.clone()
        } else {
            format!("{}, {}", r.label, r.sub)
        })]);
        let weak = app.self_weak();
        let t = r.target.clone();
        b.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.follow(t.clone());
            }
        });
        super::on_menu(&b, r.target.clone());
        let Some((text, cmd)) = &r.button else {
            return b.upcast();
        };
        let pair = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        pair.add_css_class("foil-pair");
        pair.append(&b);
        // "Flag again" repeats on every expected port: an icon, named in
        // its tooltip.
        let fb = if text == "Flag again" {
            glyph::button(
                Glyph::Flag,
                "Flag again: Foil counts it in the verdict again",
                None,
            )
        } else {
            let fb = button(text, None);
            fb.add_css_class("quiet");
            // What the row is there for: its words are never cut short, the
            // line beside it wraps instead.
            if let Some(l) = fb
                .child()
                .and_then(|c| c.first_child())
                .and_downcast::<gtk::Label>()
            {
                l.set_ellipsize(gtk::pango::EllipsizeMode::None);
            }
            fb
        };
        fb.set_valign(gtk::Align::Center);
        fb.set_cursor_from_name(Some("pointer"));
        let weak = app.self_weak();
        let cmd = cmd.clone();
        fb.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(cmd.clone());
            }
        });
        pair.append(&fb);
        pair.upcast()
    }

    /// A fact with one button; the row itself is not a link.
    fn fixed_row(&self, app: &App, f: &Fixed) -> gtk::Widget {
        let h = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        h.add_css_class("foil-row");
        h.add_css_class("tall");
        let g = label(f.glyph, &["foil-mark", f.tone.class()]);
        g.set_valign(gtk::Align::Start);
        h.append(&g);
        let v = gtk::Box::new(gtk::Orientation::Vertical, 0);
        v.set_hexpand(true);
        let l1 = label(&f.label, &["foil-strong"]);
        l1.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
        l1.set_tooltip_text(Some(&f.label));
        let l2 = label(&f.sub, &["foil-muted", "foil-small"]);
        l2.set_ellipsize(gtk::pango::EllipsizeMode::End);
        l2.set_tooltip_text(Some(&f.sub));
        v.append(&l1);
        v.append(&l2);
        h.append(&v);
        if let Some(c) = &f.copy {
            let c = c.clone();
            h.append(&copy_button("rule", move || c.clone()));
        }
        let b = button(&f.button.0, None);
        b.add_css_class("quiet");
        b.set_valign(gtk::Align::Center);
        b.set_cursor_from_name(Some("pointer"));
        b.set_tooltip_text(Some(&f.tip));
        let weak = app.self_weak();
        let cmd = f.button.1.clone();
        b.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(cmd.clone());
            }
        });
        h.append(&b);
        h.upcast()
    }

    fn overview_page(&self, app: &App, v: &View, o: &Overview, focus: Option<&Target>) {
        let title = para(&o.title, &["foil-h2"]);
        title.set_accessible_role(gtk::AccessibleRole::Heading);
        v.header.append(&title);
        let page = &v.body;
        page.append(&para(&o.text, &["foil-muted"]));
        let mut rows_out = Vec::new();
        if !o.rows.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            for r in &o.rows {
                let w = running_row(self.item_row(app, r, focus), o, &r.target);
                rows_out.push((r.target.clone(), w.clone()));
                rows.append(&w);
            }
            page.append(&rows);
        }
        // Optional, so quiet: under its own heading, never "Needs your
        // attention".
        if !o.setup.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            let head = label("Set up", &["foil-muted", "foil-small"]);
            head.set_margin_top(6);
            head.set_margin_bottom(6);
            head.set_margin_start(12);
            head.set_tooltip_text(Some(
                "Optional: Foil works without these. The verdict does not depend on them.",
            ));
            rows.append(&head);
            for r in &o.setup {
                let w = running_row(self.item_row(app, r, focus), o, &r.target);
                rows_out.push((r.target.clone(), w.clone()));
                rows.append(&w);
            }
            page.append(&rows);
        }
        if !o.changes.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            let head = label(
                &format!("Changes Foil made ({})", o.changes.len()),
                &["foil-muted", "foil-small"],
            );
            head.set_margin_top(6);
            head.set_margin_bottom(6);
            head.set_margin_start(12);
            head.set_tooltip_text(Some(
                "Everything Foil changed in the firewall, read from the firewall itself.",
            ));
            rows.append(&head);
            for f in &o.changes {
                rows.append(&self.fixed_row(app, f));
            }
            if o.changes.len() > 1 {
                rows.append(&self.act_row(
                    app,
                    &Act {
                        label: "Remove all of them…".into(),
                        key: "",
                        tone: Tone::Plain,
                        cmd: Cmd::Ask(Act_::UnblockAll),
                    },
                ));
            }
            page.append(&rows);
        }
        if !o.expected.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            rows.append(&self.fold(
                app,
                &format!("Expected ({})", o.expected.len()),
                o.expanded,
                "Ports you marked as expected. Foil does not count them in the verdict.",
                Cmd::ToggleExpected,
            ));
            if o.expanded {
                for r in &o.expected {
                    let w = self.item_row(app, r, focus);
                    rows_out.push((r.target.clone(), w.clone()));
                    rows.append(&w);
                }
            }
            page.append(&rows);
        }
        let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
        rows.add_css_class("foil-rows");
        rows.append(&self.fold(
            app,
            &format!("Folders ({})", o.folders.len()),
            o.folders_open,
            "The folders Scan now checks.",
            Cmd::ToggleFolders,
        ));
        if o.folders_open {
            for r in &o.folders {
                let w = self.item_row(app, r, focus);
                rows_out.push((r.target.clone(), w.clone()));
                rows.append(&w);
            }
            rows.append(&self.act_row(
                app,
                &Act {
                    label: "Add a folder…".into(),
                    key: "f",
                    tone: Tone::Plain,
                    cmd: Cmd::PickFolder,
                },
            ));
            if !o.scan_notes.is_empty() {
                // One line per kind of note, so each reads on its own.
                let notes = gtk::Box::new(gtk::Orientation::Vertical, 4);
                notes.set_margin_start(12);
                notes.set_margin_end(12);
                notes.set_margin_top(6);
                notes.set_margin_bottom(6);
                for n in &o.scan_notes {
                    let l = para(n, &["foil-muted", "foil-small"]);
                    selectable(&l);
                    notes.append(&l);
                }
                rows.append(&notes);
            }
            if !o.scanning {
                rows.append(&self.act_row(app, &scan_everything(None)));
            }
            if o.customised {
                rows.append(&self.act_row(
                    app,
                    &Act {
                        label: "Reset to Foil's defaults".into(),
                        key: "",
                        tone: Tone::Plain,
                        cmd: Cmd::Do(Action::ResetFolders),
                    },
                ));
            }
        }
        page.append(&rows);
        if !o.places.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            rows.append(&self.fold(
                app,
                &format!("Places ({})", o.places.len()),
                o.places_open,
                "Every place this computer is connected to now.",
                Cmd::TogglePlaces,
            ));
            if o.places_open {
                for r in &o.places {
                    let w = self.item_row(app, r, focus);
                    rows_out.push((r.target.clone(), w.clone()));
                    rows.append(&w);
                }
            }
            page.append(&rows);
        }
        if !o.quarantine.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            rows.append(&self.fold(
                app,
                &format!("Quarantine ({})", o.quarantine.len()),
                o.quarantine_open,
                "Files Foil moved where they cannot be started. Each can be put back or deleted.",
                Cmd::ToggleQuarantine,
            ));
            if o.quarantine_open {
                for r in &o.quarantine {
                    let w = self.item_row(app, r, focus);
                    rows_out.push((r.target.clone(), w.clone()));
                    rows.append(&w);
                }
                rows.append(&self.act_row(
                    app,
                    &Act {
                        label: "Delete all…".into(),
                        key: "",
                        tone: Tone::Plain,
                        cmd: Cmd::DeleteAllQuarantined,
                    },
                ));
            }
            page.append(&rows);
        }
        // What Foil did and what it checks: always there, never loud.
        if !o.about.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            let head = label("Foil", &["foil-muted", "foil-small"]);
            head.set_margin_top(6);
            head.set_margin_bottom(6);
            head.set_margin_start(12);
            head.set_tooltip_text(Some(
                "What Foil did while you were not looking, and what it checks and does not check.",
            ));
            rows.append(&head);
            for r in &o.about {
                let w = self.item_row(app, r, focus);
                rows_out.push((r.target.clone(), w.clone()));
                rows.append(&w);
            }
            page.append(&rows);
        }
        // How to begin, only while there is nothing to pick from the list;
        // otherwise it is in the ? overlay.
        if o.rows.is_empty() {
            page.append(&para(
                "Click a place, a program, a folder or a moment on the timeline. Press ? for keys.",
                &["foil-muted", "foil-small"],
            ));
        }
        v.rows.replace(rows_out);
    }

    fn act_row(&self, app: &App, a: &Act) -> gtk::Button {
        let b = row_button(false);
        let h = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let l = label(&a.label, &[a.tone.class()]);
        if matches!(a.tone, Tone::Bad | Tone::Warn) {
            l.add_css_class("foil-mark");
        }
        l.set_hexpand(true);
        l.set_ellipsize(gtk::pango::EllipsizeMode::End);
        h.append(&l);
        if !a.key.is_empty() {
            h.append(&keycap(a.key));
        }
        b.set_child(Some(&h));
        b.set_tooltip_text(Some(&if a.key.is_empty() {
            a.label.clone()
        } else {
            format!("{} (key {})", a.label, a.key)
        }));
        let weak = app.self_weak();
        let cmd = a.cmd.clone();
        b.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(cmd.clone());
            }
        });
        b
    }

    fn detail_page(&self, app: &App, v: &View, d: &Detail, focus: Option<&Target>) {
        // The search page's head is the search field above it.
        let search = d.kind == SEARCH_KIND;
        v.header.set_visible(!search);
        if search {
            v.body.add_css_class("foil-search-results");
        }
        let top = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let back = button(
            &match (&d.step, &d.parent) {
                (Some(_), _) => "← stop review".to_string(),
                (None, Some((name, _))) => format!("← {name}"),
                // Opened from search: back to what was found.
                (None, None) if app.searching() => "← search".to_string(),
                (None, None) => "← overview".to_string(),
            },
            Some("Esc"),
        );
        back.add_css_class("quiet");
        back.set_halign(gtk::Align::Start);
        back.set_cursor_from_name(Some("pointer"));
        let weak = app.self_weak();
        back.connect_clicked(move |_| {
            if let Some(app) = weak.upgrade() {
                app.run(Cmd::Back);
            }
        });
        top.append(&back);
        if let Some(step) = &d.step {
            let l = label(step, &["foil-muted", "foil-tnum"]);
            l.set_hexpand(true);
            l.set_xalign(1.0);
            top.append(&l);
        }
        v.header.append(&top);

        let head = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let kind = label(&d.kind, &["foil-small"]);
        kind.add_css_class(match d.tone {
            Tone::Warn | Tone::Bad => "foil-mark",
            _ => "foil-muted",
        });
        kind.add_css_class(d.tone.class());
        head.append(&kind);
        let title = para(&d.title, &["foil-title"]);
        title.set_accessible_role(gtk::AccessibleRole::Heading);
        selectable(&title);
        head.append(&title);
        v.header.append(&head);

        let page = &v.body;
        let text = para(
            &d.text,
            &[if search { "foil-muted" } else { "foil-strong" }],
        );
        selectable(&text);
        page.append(&text);
        if let Some(n) = &d.note {
            page.append(&para(n, &["foil-muted"]));
        }
        if !d.code.is_empty() {
            let code = gtk::Box::new(gtk::Orientation::Vertical, 4);
            code.append(&para(code_head(&d.code), &["foil-muted", "foil-small"]));
            code.append(&code_row(&d.code.join("\n")).0);
            page.append(&code);
        }
        for l in d.linked.iter().filter(|l| l.first) {
            page.append(&self.linked_list(app, v, l, focus));
        }
        if !d.facts.is_empty() {
            page.append(&fact_list(&d.facts));
        }
        for sec in &d.sections {
            let b = gtk::Box::new(gtk::Orientation::Vertical, 2);
            let head = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let h = label(&sec.head, &["foil-strong", "foil-small"]);
            h.set_hexpand(true);
            h.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
            h.set_tooltip_text(Some(&sec.head));
            head.append(&h);
            if let Some((text, cmd)) = &sec.button {
                let fb = button(text, None);
                fb.add_css_class("quiet");
                fb.set_cursor_from_name(Some("pointer"));
                fb.set_tooltip_text(Some(&format!("{text} {}", sec.head)));
                let weak = app.self_weak();
                let cmd = cmd.clone();
                fb.connect_clicked(move |_| {
                    if let Some(app) = weak.upgrade() {
                        app.run(cmd.clone());
                    }
                });
                head.append(&fb);
            }
            b.append(&head);
            b.append(&fact_list(&sec.facts));
            page.append(&b);
        }
        for group in &d.told {
            page.append(&told_group(group));
        }
        if !d.rows.is_empty() {
            let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
            rows.add_css_class("foil-rows");
            let mut out = Vec::new();
            for r in &d.rows {
                let w = self.item_row(app, r, focus);
                out.push((r.target.clone(), w.clone()));
                rows.append(&w);
            }
            page.append(&rows);
            v.rows.borrow_mut().extend(out);
        }
        for l in d.linked.iter().filter(|l| !l.first) {
            page.append(&self.linked_list(app, v, l, focus));
        }
    }

    /// What a page's thing has to do with: a heading with how many, and a
    /// row for each. A long list shows its first rows and one that shows
    /// the rest.
    fn linked_list(&self, app: &App, v: &View, l: &Linked, focus: Option<&Target>) -> gtk::Box {
        let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
        b.add_css_class("foil-linked");
        let head = label(
            &match l.rows.len() {
                0 | 1 => l.head.clone(),
                n => format!("{} ({n})", l.head),
            },
            &["foil-muted", "foil-small"],
        );
        head.set_accessible_role(gtk::AccessibleRole::Heading);
        head.set_tooltip_text(Some(&l.tip));
        b.append(&head);
        if l.rows.is_empty() {
            b.append(&para(&l.none, &["foil-small"]));
            return b;
        }
        let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
        rows.add_css_class("foil-rows");
        // One row more is shown rather than a row that says so.
        let long = l.rows.len() > LINKED_SHOWN + 1;
        let open = v.unfolded.borrow().contains(&l.head);
        let shown = if long && !open {
            LINKED_SHOWN
        } else {
            l.rows.len()
        };
        for r in &l.rows[..shown] {
            let w = self.item_row(app, r, focus);
            v.rows.borrow_mut().push((r.target.clone(), w.clone()));
            rows.append(&w);
        }
        if long {
            let text = if open {
                "Show fewer".to_string()
            } else {
                format!("Show all {}", l.rows.len())
            };
            let more = row_button(false);
            let h = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            let words = label(&text, &["foil-muted"]);
            words.set_hexpand(true);
            h.append(&words);
            let chevron = glyph::image(if open { Glyph::Collapse } else { Glyph::Expand });
            chevron.add_css_class("foil-muted");
            h.append(&chevron);
            more.set_child(Some(&h));
            more.update_property(&[gtk::accessible::Property::Label(&format!(
                "{text}: {}",
                l.head
            ))]);
            let weak = app.self_weak();
            let cmd = Cmd::ToggleLinked(l.head.clone());
            more.connect_clicked(move |_| {
                if let Some(app) = weak.upgrade() {
                    app.run(cmd.clone());
                }
            });
            rows.append(&more);
        }
        b.append(&rows);
        b
    }
}

/// What a confirmation's exact commands are: the helper's software steps
/// (installing, signatures, services), the command a terminal opens with,
/// or a change to the firewall.
fn code_head(code: &[String]) -> &'static str {
    if code
        .iter()
        .any(|c| c.starts_with("/usr/bin/sudo ") || c.starts_with("foil --"))
    {
        return "The exact command, in your terminal";
    }
    let software = [
        "/usr/bin/pacman ",
        "/usr/bin/freshclam",
        "/usr/bin/systemctl ",
    ];
    if code.iter().any(|c| c.starts_with("systemctl --user ")) {
        return "The exact command, run as you";
    }
    if code
        .iter()
        .any(|c| software.iter().any(|s| c.starts_with(s)))
    {
        "The exact steps, run as administrator"
    } else {
        "The exact change to the firewall"
    }
}

/// A row of the overview whose fix runs now: a thin bar along its bottom
/// shows how far it got (moving to and fro when that is not known). Laid
/// over the row, so starting and finishing never move anything.
fn running_row(row: gtk::Widget, o: &Overview, target: &Target) -> gtk::Widget {
    let Some((_, fraction)) = o.running.iter().find(|(t, _)| t == target) else {
        return row;
    };
    let over = gtk::Overlay::new();
    over.set_child(Some(&row));
    let bar = gtk::ProgressBar::new();
    bar.add_css_class("osd");
    bar.set_valign(gtk::Align::End);
    bar.set_can_target(false);
    match fraction {
        Some(f) => bar.set_fraction(f64::from(*f)),
        None => {
            bar.set_pulse_step(0.08);
            let weak = bar.downgrade();
            glib::timeout_add_local(std::time::Duration::from_millis(120), move || {
                match weak.upgrade() {
                    Some(b) => {
                        b.pulse();
                        glib::ControlFlow::Continue
                    }
                    None => glib::ControlFlow::Break,
                }
            });
        }
    }
    over.add_overlay(&bar);
    over.upcast()
}

/// Scroll to the end, right after the layout pass that moved it (a value
/// set during the viewport's own allocation is not drawn).
fn to_end(a: &gtk::Adjustment) {
    let a = a.clone();
    glib::idle_add_local_once(move || a.set_value(a.upper() - a.page_size()));
}

/// Show the answer as far as it is settled.
fn apply_answer(v: &View, c: &Opinion) {
    let (text, done) = match c {
        Opinion::Writing(t) => (t.as_str(), false),
        Opinion::Answered(t) => (t.as_str(), true),
        _ => return,
    };
    if let Some(a) = v.answer.borrow().as_ref() {
        let shown = answer::settled(text, done);
        if shown.trim().is_empty() && !done {
            return;
        }
        a.set(answer::parse(shown));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo;

    #[test]
    fn overview_lists_the_five_ports() {
        let o = overview(&demo(), Folds::default());
        assert_eq!(o.title, "Needs your attention");
        assert_eq!(o.rows.len(), 5);
        assert_eq!(o.rows[0].label, "22 · sshd");
        assert_eq!(
            o.text,
            "Everything else checks out. The scanner is running and its signatures are 77 minutes old."
        );
    }

    #[test]
    fn every_target_has_a_detail() {
        let m = super::super::demo::model("threat");
        let app_targets = {
            let mut v: Vec<Target> = m
                .places
                .iter()
                .map(|p| Target::Place(p.label.clone()))
                .collect();
            for f in &m.folders {
                v.push(Target::Folder(f.path.clone()));
                v.extend(f.children.iter().map(|c| Target::Folder(c.path.clone())));
            }
            v.extend(m.open_ports.iter().map(|p| Target::Port(p.key.clone())));
            v.extend(
                m.timeline
                    .scans
                    .iter()
                    .map(|s| Target::Scan(super::super::timeline::scan_time(m.now, s))),
            );
            v.push(Target::Bucket(super::super::timeline::bucket_time(
                &m.timeline,
                m.now,
                212,
            )));
            v.extend(
                m.places
                    .iter()
                    .flat_map(|p| p.addresses.iter().map(|a| Target::Address(a.clone()))),
            );
            v.push(Target::Signatures);
            v
        };
        for t in app_targets {
            assert!(detail(&m, &t).is_some(), "{t:?}");
        }
        let o = overview(&m, Folds::default());
        assert_eq!(o.rows[0].label, "invoice.pdf.exe");
        assert_eq!(o.rows[0].sub, "threat in ~/Downloads");
        let d = detail(&m, &o.rows[0].target).unwrap();
        assert_eq!(d.kind, "Threat found");
        assert_eq!(d.title, "~/Downloads/installers");
        assert_eq!(d.actions[0].key, "Enter");
    }

    #[test]
    fn port_detail_toggles_expected() {
        let m = demo();
        let d = detail(&m, &Target::Port("tcp/22/sshd".into())).unwrap();
        assert_eq!(d.title, "22 · sshd");
        assert_eq!(
            d.actions[0].cmd,
            Cmd::Expect(vec!["tcp/22/sshd".into()], true)
        );
        assert_eq!(d.note.as_deref(), Some(PORT_CHOICES));
    }

    fn asks(d: &Detail) -> Vec<(String, Act_)> {
        d.actions
            .iter()
            .filter_map(|a| match &a.cmd {
                Cmd::Ask(act) => Some((a.label.clone(), act.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_port_page_offers_to_close_it_and_to_stop_the_program() {
        let m = crate::model::demo();
        let p = m.open_ports.iter().find(|p| p.program != "system").unwrap();
        let d = detail(&m, &Target::Port(p.key.clone())).unwrap();
        let asks = asks(&d);
        assert!(matches!(&asks[0], (l, Act_::Block { keep: false, targets })
            if l.starts_with("Close this port") && !targets.is_empty()));
        assert!(matches!(
            &asks[1],
            (_, Act_::StopProgram { name } | Act_::Stop { name, .. }) if *name == p.program
        ));
        // Nothing protective runs straight from a row: every one asks first.
        assert!(
            !d.actions
                .iter()
                .any(|a| matches!(a.cmd, Cmd::Do(Action::Protect(_))))
        );
    }

    #[test]
    fn a_place_page_blocks_its_addresses_and_then_offers_to_unblock() {
        let mut m = crate::model::demo();
        let place = m
            .places
            .iter()
            .find(|p| p.addresses.iter().all(|a| Block::address(a).is_ok()))
            .unwrap()
            .clone();
        let d = detail(&m, &Target::Place(place.label.clone())).unwrap();
        let (_, act) = asks(&d)
            .into_iter()
            .find(|(l, _)| l.starts_with("Block"))
            .unwrap();
        let Act_::Block {
            targets,
            keep: false,
        } = act
        else {
            panic!("not a block")
        };
        assert_eq!(targets.len(), place.addresses.len());
        m.protection.changes = targets
            .iter()
            .map(|t| crate::protect::changed(*t, false))
            .collect();
        let d = detail(&m, &Target::Place(place.label.clone())).unwrap();
        assert!(
            asks(&d)
                .iter()
                .any(|(l, a)| l.starts_with("Remove the block") && matches!(a, Act_::Unblock(_)))
        );
        // And the overview lists what Foil changed, each with its own Remove.
        let o = overview(&m, Folds::default());
        assert_eq!(o.changes.len(), targets.len());
        assert!(matches!(&o.changes[0].button.1, Cmd::Ask(Act_::Unblock(t)) if t.len() == 1));
    }

    #[test]
    fn without_a_firewall_foil_offers_to_turn_it_on_and_nothing_else() {
        let mut m = crate::model::demo();
        m.protection.firewall = Firewall::Off;
        m.verdict = crate::model::verdict_of(&m);
        let o = overview(&m, Folds::default());
        let row = o
            .rows
            .iter()
            .find(|r| r.target == Target::Check(Kind::FirewallOff))
            .expect("a row for the firewall");
        assert_eq!(row.label, "Firewall off");
        assert!(matches!(
            row.button,
            Some((ref l, Cmd::Ask(Act_::FirewallOn))) if l == "Turn on…"
        ));
        let p = m.open_ports[0].clone();
        let d = detail(&m, &Target::Port(p.key)).unwrap();
        assert!(asks(&d).iter().any(|(_, a)| *a == Act_::FirewallOn));
        assert!(
            !asks(&d)
                .iter()
                .any(|(_, a)| matches!(a, Act_::Block { .. }))
        );
        // Not installed: Foil offers to install it instead.
        m.protection.firewall = Firewall::Missing;
        m.verdict = crate::model::verdict_of(&m);
        let o = overview(&m, Folds::default());
        assert!(
            o.rows
                .iter()
                .any(|r| r.target == Target::Check(Kind::FirewallMissing)
                    && matches!(
                        r.button,
                        Some((_, Cmd::Ask(Act_::Software(Software::InstallFirewall))))
                    ))
        );
    }

    #[test]
    fn beside_another_firewall_foil_says_so_and_offers_no_second_one() {
        let m = super::super::demo::model("firewall-other");
        let check = Target::Check(Kind::FirewallOther);
        let o = overview(&m, Folds::default());
        let row = o.rows.iter().find(|r| r.target == check).expect("a row");
        assert_eq!(row.label, "Another firewall");
        assert!(matches!(row.button, Some((_, Cmd::Do(Action::Refresh)))));
        let page = detail(&m, &check).unwrap();
        assert!(asks(&page).is_empty());
        for t in [
            Target::Port(m.open_ports[0].key.clone()),
            Target::Place(m.places[0].label.clone()),
        ] {
            let d = detail(&m, &t).unwrap();
            assert!(
                !asks(&d).iter().any(|(_, a)| matches!(
                    a,
                    Act_::Block { .. } | Act_::FirewallOn | Act_::Software(_)
                )),
                "{t:?}"
            );
            assert!(
                d.facts
                    .iter()
                    .any(|f| f.key == "Firewall" && f.value.contains("firewalld")),
                "{t:?}"
            );
        }
    }

    #[test]
    fn the_confirmation_states_the_consequence_the_rule_and_the_choice() {
        let act = Act_::Block {
            targets: vec![Block::address("203.0.113.7").unwrap()],
            keep: false,
        };
        let mut asked = Asked {
            confirm: Ok(crate::protect::sample(&act)),
            act: Ask::Protect(act),
            busy: false,
        };
        let d = confirmation(&asked);
        assert_eq!(d.title, "Block 203.0.113.7?");
        assert!(
            d.text
                .contains("No program on this computer can reach 203.0.113.7")
        );
        // The exact rule is shown as a command, whole, with Copy.
        assert!(
            d.code
                .iter()
                .any(|c| c.contains("ufw prepend deny out to 203.0.113.7")),
            "{:?}",
            d.code
        );
        assert!(!d.note.as_deref().unwrap().contains("ufw"));
        assert!(d.note.as_deref().unwrap().contains("password"));
        assert!(d.main_copy().unwrap().contains("ufw prepend deny out"));
        let cmds: Vec<&Cmd> = d.actions.iter().map(|a| &a.cmd).collect();
        assert_eq!(cmds, [&Cmd::Confirm, &Cmd::Keep(true), &Cmd::Cancel]);
        // Once approved, nothing more can be pressed until it is done.
        asked.busy = true;
        assert!(confirmation(&asked).actions.is_empty());
        // A refusal has only a way back.
        asked.busy = false;
        asked.confirm = Err("192.168.178.1 is your router.".into());
        let d = confirmation(&asked);
        assert_eq!(d.text, "192.168.178.1 is your router.");
        assert_eq!(
            d.actions.iter().map(|a| &a.cmd).collect::<Vec<_>>(),
            [&Cmd::Cancel]
        );
    }

    fn facts(d: &Detail) -> Vec<(&str, &str, Option<&str>)> {
        d.facts
            .iter()
            .chain(d.sections.iter().flat_map(|s| s.facts.iter()))
            .map(|f| (f.key.as_str(), f.value.as_str(), f.copy.as_deref()))
            .collect()
    }

    #[test]
    fn a_place_lists_every_address_and_each_opens_its_own_page() {
        let m = demo();
        let d = detail(&m, &Target::Place("São Paulo, BR".into())).unwrap();
        assert_eq!(d.kind, "Place");
        let rows: Vec<(&str, &str)> = d
            .rows
            .iter()
            .map(|r| (r.label.as_str(), r.sub.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("203.0.113.9", "syncthing, transmission · 12 connections"),
                ("203.0.113.44", "transmission · 4 connections"),
            ]
        );
        assert_eq!(d.rows[0].target, Target::Address("203.0.113.9".into()));
        assert_eq!(d.main_copy().as_deref(), Some("203.0.113.9\n203.0.113.44"));
    }

    #[test]
    fn an_address_page_names_its_programs_ports_and_offers_to_block_exactly_it() {
        let m = demo();
        let d = detail(&m, &Target::Address("203.0.113.9".into())).unwrap();
        assert_eq!(d.title, "203.0.113.9");
        assert_eq!(
            d.parent,
            Some((
                "São Paulo, BR".into(),
                Target::Place("São Paulo, BR".into())
            ))
        );
        let f = facts(&d);
        assert!(f.contains(&("Address", "203.0.113.9", Some("203.0.113.9"))));
        assert!(f.contains(&(
            "Remote ports",
            "22000 · syncthing, 51413 · torrents",
            Some("22000, 51413")
        )));
        assert!(f.contains(&("Program", "transmission", Some("transmission"))));
        assert!(f.contains(&("PID", "3302", Some("3302"))));
        assert!(f.contains(&(
            "Executable",
            "/usr/bin/transmission-gtk",
            Some("/usr/bin/transmission-gtk")
        )));
        assert!(f.contains(&("Seen by Foil for", "2 hours", None)));
        assert_eq!(d.main_copy().as_deref(), Some("203.0.113.9"));
        // Block exactly this address, stop either program, ask about it.
        let (label, act) = &asks(&d)[0];
        assert_eq!(label, "Block this address…");
        assert_eq!(
            *act,
            Act_::Block {
                targets: vec![Block::address("203.0.113.9").unwrap()],
                keep: false
            }
        );
        assert!(asks(&d).iter().any(|(l, _)| l == "Stop transmission…"));
        assert!(asks(&d).iter().any(|(l, _)| l == "Stop syncthing…"));
        assert_eq!(
            subject_of(&d),
            Some(Subject::Address {
                address: "203.0.113.9".into()
            })
        );
        // An address that went has no page.
        assert!(detail(&m, &Target::Address("198.51.100.250".into())).is_none());
    }

    #[test]
    fn the_overview_folds_every_place_and_plus_more_opens_it() {
        let m = demo();
        let o = overview(&m, Folds::default());
        assert_eq!(o.places.len(), m.places.len());
        assert!(!o.places_open);
        assert_eq!(o.places[0].label, "London, GB");
        assert_eq!(o.places[0].sub, "18 connections · firefox, node");
        assert!(
            overview(
                &m,
                Folds {
                    places: true,
                    ..Default::default()
                }
            )
            .places_open
        );
    }

    #[test]
    fn a_port_page_shows_its_process_and_where_it_listens_and_can_show_the_program() {
        let m = demo();
        let d = detail(&m, &Target::Port("tcp/3000/node".into())).unwrap();
        let f = facts(&d);
        assert!(f.contains(&("Port", "3000 · tcp", Some("3000/tcp"))));
        assert!(f.contains(&("PID", "40377", Some("40377"))));
        assert!(f.contains(&("Executable", "/usr/bin/node", Some("/usr/bin/node"))));
        assert!(f.contains(&("Listens on", "every address (0.0.0.0)", Some("0.0.0.0"))));
        assert!(f.contains(&("Runs as", "demo", Some("demo"))));
        assert!(
            d.actions
                .iter()
                .any(|a| a.cmd == Cmd::Reveal("/usr/bin/node".into()) && a.key == "o")
        );
        // Another user's: no process, no file manager, but who it runs as.
        let d = detail(&m, &Target::Port("tcp/5432/postgres".into())).unwrap();
        let f = facts(&d);
        assert!(!f.iter().any(|x| x.0 == "PID" || x.0 == "Executable"));
        assert!(f.contains(&("Runs as", "postgres", Some("postgres"))));
        assert!(!d.actions.iter().any(|a| matches!(a.cmd, Cmd::Reveal(_))));
    }

    #[test]
    fn during_a_scan_a_folder_shows_its_own_progress_and_scan_actions_wait() {
        let m = super::super::demo::model("scan");
        let docs = &m.folders[0];
        let d = detail(&m, &Target::Folder(docs.path.clone())).unwrap();
        assert!(
            d.facts
                .contains(&fact("Scan now", "3,958 of 9,880 files · 40%".to_string())),
            "{:?}",
            d.facts
        );
        assert!(!d.actions.iter().any(|a| a.label.starts_with("Scan")));
        let d = detail(&m, &Target::Folder(m.folders[1].path.clone())).unwrap();
        assert!(
            d.facts
                .contains(&fact("Scan now", "waiting its turn".to_string()))
        );
        let d = detail(&m, &Target::Folder(docs.children[0].path.clone())).unwrap();
        assert!(d.facts.iter().any(|f| f.key == "Its folder's scan"));
        assert!(overview(&m, Folds::default()).scanning);
        // Idle: the last scan, and both ways to scan again.
        let m = demo();
        let d = detail(&m, &Target::Folder(m.folders[0].path.clone())).unwrap();
        assert!(d.facts.iter().any(|f| f.key == "Last scan"));
        // Before the first scan nothing is claimed about its files.
        let mut new = demo();
        new.scan = ScanState::Never;
        let docs = new
            .folders
            .iter()
            .find(|f| !has_threat(f) && f.counted)
            .unwrap();
        let d = detail(&new, &Target::Folder(docs.path.clone())).unwrap();
        assert_eq!(d.text, "Foil has not checked these files yet.");
        let d = detail(&m, &Target::Folder(m.folders[0].path.clone())).unwrap();
        let labels: Vec<&str> = d.actions.iter().map(|a| a.label.as_str()).collect();
        assert!(labels.contains(&"Scan only this folder"));
        assert!(labels.contains(&"Scan every file here again"));
        let here = d
            .actions
            .iter()
            .find(|a| a.label == "Scan every file here again");
        assert_eq!(
            here.unwrap().cmd,
            Cmd::Do(Action::ScanEverything(vec![m.folders[0].path.clone()]))
        );
        assert_eq!(
            scan_everything(None).cmd,
            Cmd::Do(Action::ScanEverything(Vec::new()))
        );
        assert!(!overview(&m, Folds::default()).scanning);
    }

    #[test]
    fn a_folder_page_leads_to_its_programs_and_their_servers() {
        let mut m = crate::model::demo();
        let running = |pid: u32, cpu: f32, exe: &str| Program {
            key: format!("{pid}@1"),
            pid,
            name: "syncthing".into(),
            exe: Some(exe.into()),
            memory_kb: 2048,
            cpu,
            ..Default::default()
        };
        // Three processes of one program, the quietest of which talks, and
        // a folder whose name only starts the same.
        m.processes.programs = vec![
            running(9001, 40.0, "/home/demo/.local/bin/syncthing"),
            running(9002, 9.0, "/home/demo/.local/bin/syncthing"),
            running(1544, 0.0, "/home/demo/.local/bin/syncthing"),
            running(9003, 0.0, "/home/demo/.local/binary/syncthing"),
        ];
        let page = |m: &Model, t: Target| detail(m, &t).unwrap();
        let folder = |p: &str| Target::Folder(p.into());
        let d = page(&m, folder("/home/demo/.local/bin"));
        let [programs, servers] = d.linked.as_slice() else {
            panic!("{:?}", d.linked)
        };
        assert_eq!(programs.rows.len(), 1);
        assert_eq!(programs.rows[0].label, "syncthing · 3 processes");
        assert!(programs.rows[0].sub.contains("49% CPU · 6 MB"));
        // The row opens the process that talks.
        assert_eq!(programs.rows[0].target, Target::Process("1544@1".into()));
        assert!(!servers.rows.is_empty());
        for r in &servers.rows {
            assert!(matches!(r.target, Target::Place(_)));
            assert!(r.sub.ends_with("syncthing"), "{}", r.sub);
        }
        // From the program on to its servers, its other processes, and back
        // to the folder.
        let p = page(&m, programs.rows[0].target.clone());
        let heads: Vec<&str> = p.linked.iter().map(|l| l.head.as_str()).collect();
        assert_eq!(
            heads,
            ["Places it talks to", "Its other processes", "Runs from"]
        );
        assert_eq!(p.linked[0].rows.len(), servers.rows.len());
        assert_eq!(p.linked[1].rows.len(), 2);
        assert_eq!(p.linked[2].rows[0].target, folder("/home/demo/.local/bin"));
        // Nothing runs from here: said, and no list of servers.
        let d = page(&m, folder("/home/demo/Documents"));
        assert_eq!(d.linked.len(), 1);
        assert!(d.linked[0].rows.is_empty());
        // Not read yet: nothing claimed.
        m.processes.time = 0;
        assert!(page(&m, folder("/home/demo/Documents")).linked.is_empty());
    }

    #[test]
    fn a_folder_lists_every_threat_with_its_path_signature_size_and_hash() {
        let m = super::super::demo::model("threats");
        let downloads = m.folders.iter().find(|f| f.label == "~/Downloads").unwrap();
        let d = detail(&m, &Target::Folder(downloads.path.clone())).unwrap();
        assert_eq!(d.sections.len(), 2);
        assert_eq!(d.sections[0].head, "invoice.pdf.exe");
        let s1 = &d.sections[1];
        assert_eq!(s1.head, "setup-crack.exe");
        assert_eq!(
            s1.facts.iter().map(|f| f.key.as_str()).collect::<Vec<_>>(),
            ["Path", "Signature", "Size"]
        );
        assert_eq!(s1.facts[2].value, "482 KB");
        assert_eq!(s1.facts[2].copy.as_deref(), Some("482304"));
        // Each has its own quarantine, which asks first.
        assert_eq!(
            s1.button,
            Some((
                "Quarantine…".into(),
                Cmd::Quarantine(format!("{}/installers/setup-crack.exe", downloads.path))
            ))
        );
        assert_eq!(d.actions[0].label, "Move invoice.pdf.exe to quarantine…");
        assert!(matches!(d.actions[0].cmd, Cmd::Quarantine(_)));
        assert!(
            !d.actions
                .iter()
                .any(|a| matches!(a.cmd, Cmd::Do(Action::Quarantine { .. })))
        );
        // One threat: its hash too, and no button of its own.
        let m = super::super::demo::model("threat");
        let o = overview(&m, Folds::default());
        let d = detail(&m, &o.rows[0].target).unwrap();
        assert!(facts(&d).iter().any(|f| f.0 == "SHA-256" && f.2.is_some()));
        assert_eq!(d.sections[0].button, None);
    }

    #[test]
    fn quarantine_asks_first_and_says_where_the_file_goes_and_that_it_comes_back() {
        let path = "/home/demo/Downloads/installers/invoice.pdf.exe";
        let asked = Asked {
            act: Ask::Quarantine {
                path: path.into(),
                stop: None,
            },
            confirm: Ok(quarantine_confirm(path, None, false)),
            busy: false,
        };
        let d = confirmation(&asked);
        assert_eq!(d.title, "Move invoice.pdf.exe to quarantine?");
        assert!(d.text.contains("quarantine folder"), "{}", d.text);
        assert!(d.text.contains("can be put back"), "{}", d.text);
        let cmds: Vec<&Cmd> = d.actions.iter().map(|a| &a.cmd).collect();
        assert_eq!(cmds, [&Cmd::Confirm, &Cmd::Cancel]);
        assert_eq!(d.actions[0].key, "y");
        // Quitting during a scan asks the same way.
        let d = confirmation(&Asked {
            act: Ask::Quit,
            confirm: Ok(quit_confirm()),
            busy: false,
        });
        assert_eq!(d.kind, "A scan is running");
        assert_eq!(d.actions[0].label, "Quit");
    }

    #[test]
    fn a_secondary_click_menu_copies_and_offers_the_page_actions() {
        let m = demo();
        let labels = |t: Target| -> Vec<String> { menu(&m, &t).into_iter().map(|x| x.0).collect() };
        let a = labels(Target::Address("203.0.113.9".into()));
        assert_eq!(a[0], "Copy address");
        assert!(a.contains(&"Copy remote ports".to_string()), "{a:?}");
        assert!(a.contains(&"Show details".to_string()));
        assert!(a.contains(&"Block this address…".to_string()));
        let p = labels(Target::Place("Dublin, IE".into()));
        assert_eq!(p[0], "Copy address");
        assert_eq!(
            menu(&m, &Target::Place("London, GB".into()))[0],
            (
                "Copy addresses".to_string(),
                Cmd::Copy("198.51.100.20\n198.51.100.35\n198.51.100.21".into())
            )
        );
        let f = labels(Target::Folder(m.folders[0].path.clone()));
        assert_eq!(f[0], "Copy path");
        assert!(f.contains(&"Open in file manager".to_string()));
        let port = labels(Target::Port("tcp/8384/syncthing".into()));
        assert_eq!(port[0], "Copy port");
        assert!(port.contains(&"Close this port…".to_string()));
        assert!(menu(&m, &Target::Address("192.0.2.1".into())).is_empty());
    }

    #[test]
    fn changes_foil_made_can_be_copied_as_the_firewall_names_them() {
        let mut m = demo();
        m.protection.changes = vec![
            crate::protect::changed(Block::address("203.0.113.7").unwrap(), false),
            crate::protect::changed(Block::port("7073/tcp").unwrap(), true),
        ];
        let o = overview(&m, Folds::default());
        assert_eq!(o.changes[0].copy.as_deref(), Some("203.0.113.7"));
        assert_eq!(o.changes[1].copy.as_deref(), Some("7073/tcp"));
    }

    #[test]
    fn a_moment_and_a_scan_are_found_by_their_time_after_the_timeline_slides() {
        use super::super::timeline::{bucket_at, bucket_time, scan_time};
        let mut m = demo();
        let at = bucket_time(&m.timeline, m.now, 212);
        let scan = scan_time(m.now, &m.timeline.scans[1]);
        let before = detail(&m, &Target::Bucket(at)).unwrap();
        // Six minutes on, a bucket further: same moment, same page.
        m.now += 360;
        m.timeline.connections.remove(0);
        m.timeline.connections.push(Some(3));
        m.timeline.by_program.remove(0);
        m.timeline.by_program.push(vec![3]);
        for s in &mut m.timeline.scans {
            s.ago_secs += 360;
        }
        assert_eq!(bucket_at(&m.timeline, m.now, at), Some(211));
        // (The clock times move with the real clock; the counts stay.)
        let counts = |d: Detail| -> Vec<Fact> {
            d.facts.into_iter().filter(|f| f.key != "Between").collect()
        };
        assert_eq!(
            counts(detail(&m, &Target::Bucket(at)).unwrap()),
            counts(before)
        );
        assert_eq!(scan_time(m.now, &m.timeline.scans[1]), scan);
        assert!(detail(&m, &Target::Scan(scan)).is_some());
        // Out of the last 24 hours: gone.
        assert!(detail(&m, &Target::Bucket(m.now - 25 * 3600)).is_none());
        assert!(detail(&m, &Target::Scan(scan + 1)).is_none());
    }

    #[test]
    fn a_pause_asks_with_a_yes_of_its_own() {
        for act in [
            Act_::PauseProcess {
                name: "tool".into(),
                pid: 4242,
                start: 9,
            },
            Act_::ResumeProcess {
                name: "tool".into(),
                pid: 4242,
                start: 9,
            },
        ] {
            let d = confirmation(&Asked {
                confirm: Ok(crate::protect::sample(&act)),
                act: Ask::Protect(act),
                busy: false,
            });
            assert_eq!(d.kind, "Before Foil changes anything");
            assert!(
                d.actions
                    .iter()
                    .any(|a| a.key == "y" && matches!(a.cmd, Cmd::Confirm)),
                "{:?}",
                d.actions.iter().map(|a| &a.label).collect::<Vec<_>>()
            );
            assert!(d.actions.iter().any(|a| a.key == "n"));
        }
    }

    #[test]
    fn a_running_program_is_stopped_with_its_file_unless_the_user_says_no() {
        let path = "/home/demo/.t3/t3";
        let running = crate::protect::FromFile {
            copies: 2,
            services: vec!["t3code.service".into()],
            others: vec!["cloudflared".into()],
            desktop: false,
        };
        let page = |running: &crate::protect::FromFile, stop: Option<bool>| {
            confirmation(&Asked {
                act: Ask::Quarantine {
                    path: path.into(),
                    stop,
                },
                confirm: Ok(quarantine_confirm(
                    path,
                    Some(running),
                    stop.unwrap_or(false),
                )),
                busy: false,
            })
        };
        let d = page(&running, Some(true));
        assert_eq!(d.actions[0].label, "Quarantine and stop it");
        assert!(d.text.contains("its service t3code.service"), "{}", d.text);
        assert!(d.text.contains("cloudflared") && d.text.contains("checks that it is gone"));
        assert_eq!(d.actions[1].label, "Let it run on");
        let d = page(&running, Some(false));
        assert_eq!(d.actions[0].label, "Move to quarantine");
        assert!(d.text.contains("keeps running until you stop it"));
        assert_eq!(d.actions[1].label, "Stop it too");
        // A part of the desktop is never stopped, and that is said.
        let shell = crate::protect::FromFile {
            desktop: true,
            ..Default::default()
        };
        let d = page(&shell, None);
        assert!(d.text.contains("Foil does not stop it"));
        assert_eq!(d.actions.len(), 2, "yes and no");
    }

    #[test]
    fn a_program_whose_file_foil_took_away_says_so_on_both_pages() {
        let mut m = super::super::demo::model("1");
        let q = m.quarantine[0].clone();
        let held = crate::quarantine::Held {
            id: q.id.clone(),
            original: Some(q.original.clone()),
            flagged: None,
            by_hand: true,
            moved: q.time,
            deleted: false,
            deleted_at: None,
        };
        let p = &mut m.processes.programs[0];
        p.signs = vec![crate::procs::Sign::Quarantined { held: held.clone() }];
        p.standing = crate::procs::standing(&p.signs);
        p.held = Some(held);
        p.service = Some(crate::unit::Service {
            name: "t3code.service".into(),
            user: true,
        });
        let p = p.clone();
        let d = program_page(&m, &p);
        assert!(d.text.contains("You moved its program file"), "{}", d.text);
        assert!(!d.text.contains("Malware often"), "{}", d.text);
        let value =
            |d: &Detail, k: &str| d.facts.iter().find(|f| f.key == k).map(|f| f.value.clone());
        assert_eq!(value(&d, "Service").unwrap(), "t3code.service");
        assert!(value(&d, "Quarantine").unwrap().contains("by you"));
        let gone = stopped_page(&m, &p);
        assert!(gone.text.contains("no longer runs") && !gone.text.contains("until you stop it"));
        assert_eq!(gone.note, None);
        // Its file is not there to move or scan again.
        assert!(
            !d.actions
                .iter()
                .any(|a| matches!(a.cmd, Cmd::Quarantine(_)))
        );
        let d = quarantine_page(&m, &q.id).unwrap();
        assert!(d.text.contains("still runs"), "{}", d.text);
        assert_eq!(d.tone, Tone::Warn);
        assert!(value(&d, "Still running").unwrap().contains(&p.name));
        assert!(delete_confirm(&q, true).consequences[1].contains("does not stop"));
    }

    #[test]
    fn stopping_a_program_is_marked_as_not_undoable() {
        let act = Act_::StopProgram {
            name: "lerd".into(),
        };
        let asked = Asked {
            confirm: Ok(crate::protect::sample(&act)),
            act: Ask::Protect(act),
            busy: false,
        };
        let d = confirmation(&asked);
        assert_eq!((d.kind.as_str(), d.tone), ("Cannot be undone", Tone::Bad));
        assert_eq!(d.actions[0].tone, Tone::Bad);
    }
}

#[cfg(test)]
mod asker_tests {
    use super::*;

    #[test]
    fn the_question_is_named_after_the_agent_in_use() {
        let mut m = super::super::demo::model("");
        let a = Asker::of(&m);
        assert_eq!(a.ask(), "Ask Claude Code");
        assert_eq!(a.again(), "Ask Claude Code again");
        assert_eq!(a.head(), "Second opinion from Claude Code");
        // None set up: neutral, in the same words.
        for x in &mut m.agents {
            x.in_use = false;
        }
        let a = Asker::of(&m);
        assert_eq!(a.ask(), "Ask for a second opinion");
        assert_eq!(a.again(), "Ask again");
        assert_eq!(a.head(), "Second opinion");
        assert!(!a.off);
        m.settings.agent = AgentChoice::Off;
        assert!(Asker::of(&m).off);
    }

    #[test]
    fn no_page_names_an_agent_on_its_own() {
        let m = super::super::demo::model("threat");
        let o = overview(
            &m,
            Folds {
                expected: true,
                folders: true,
                places: true,
                quarantine: true,
            },
        );
        let words = format!("{o:?}");
        assert!(!words.contains("Claude"), "{words}");
    }

    /// A model with the given troubles, its verdict built the live way.
    fn troubled(
        scanner: Option<&str>,
        signatures: Option<u64>,
        firewall: Firewall,
        scanned: bool,
        ports: bool,
        threat: bool,
    ) -> Model {
        let mut m = super::super::demo::model(if threat { "threat" } else { "1" });
        m.scanner = scanner.map(String::from);
        m.signature_age_secs = signatures;
        m.protection.firewall = firewall;
        if !scanned {
            m.scan = ScanState::Never;
        }
        if !ports {
            for p in &mut m.open_ports {
                p.expected = true;
            }
        }
        m.verdict = crate::model::verdict_of(&m);
        m
    }

    #[test]
    fn nothing_needs_you_is_never_said_while_the_verdict_is_not_green() {
        let mut red = 0;
        for scanner in [None, Some("clamd"), Some("clamscan")] {
            for signatures in [None, Some(60), Some(9 * 86_400)] {
                for firewall in [
                    Firewall::On,
                    Firewall::Off,
                    Firewall::Missing,
                    Firewall::Unreadable,
                    Firewall::Other(crate::firewall::Other::Firewalld),
                ] {
                    for (scanned, ports, threat) in [
                        (false, false, false),
                        (true, false, false),
                        (true, true, false),
                        (true, false, true),
                        (false, true, true),
                    ] {
                        let m = troubled(scanner, signatures, firewall, scanned, ports, threat);
                        let o = overview(&m, Folds::default());
                        let items = attention::items(&m);
                        let words = &m.verdict.text;
                        if m.verdict.level == Level::Ok {
                            assert!(items.is_empty(), "{words}");
                            assert_eq!(o.title, "Nothing needs you");
                            continue;
                        }
                        red += 1;
                        assert_ne!(o.title, "Nothing needs you", "{words}");
                        assert!(!items.is_empty(), "{words}");
                        // Every check that turns the verdict has a row.
                        for c in m.verdict.checks.iter().filter(|c| c.needs_attention()) {
                            let shown = o.rows.iter().any(|r| match &r.target {
                                Target::Check(k) => *k == c.kind,
                                Target::Port(_) => c.kind == Kind::OpenPorts,
                                Target::Folder(_) => c.kind == Kind::Threats,
                                _ => false,
                            });
                            assert!(shown, "{c:?} in {words}");
                        }
                        // And each such row its one fix.
                        for r in &o.rows {
                            if let Target::Check(_) = r.target {
                                assert!(r.button.is_some(), "{r:?}");
                            }
                        }
                        // The sentence's pieces say what the sentence says.
                        assert_eq!(
                            attention::plain(&attention::verdict(&m)).split(": ").next(),
                            words.split(": ").next()
                        );
                    }
                }
            }
        }
        assert!(red > 100, "{red}");
    }

    #[test]
    fn each_check_row_says_one_sentence_and_offers_one_fix() {
        let row = |m: &Model, k: Kind| {
            let o = overview(m, Folds::default());
            o.rows
                .into_iter()
                .chain(o.setup)
                .find(|r| r.target == Target::Check(k))
                .unwrap_or_else(|| panic!("{k:?}: {}", m.verdict.text))
        };
        let m = troubled(None, None, Firewall::On, true, false, false);
        let r = row(&m, Kind::ScannerMissing);
        assert_eq!(r.label, "No virus scanner");
        assert!(matches!(
            r.button,
            Some((ref l, Cmd::Ask(Act_::Software(Software::SetUpScanner)))) if l == "Install…"
        ));
        let m = troubled(Some("clamd"), None, Firewall::On, true, false, false);
        assert!(matches!(
            row(&m, Kind::NoSignatures).button,
            Some((ref l, Cmd::Ask(Act_::Software(Software::SetUpScanner)))) if l == "Download…"
        ));
        let m = troubled(
            Some("clamd"),
            Some(9 * 86_400),
            Firewall::On,
            true,
            false,
            false,
        );
        assert!(matches!(
            row(&m, Kind::OldSignatures).button,
            Some((_, Cmd::Ask(Act_::Software(Software::UpdateSignatures))))
        ));
        let m = troubled(Some("clamd"), Some(60), Firewall::On, false, false, false);
        assert!(matches!(
            row(&m, Kind::NoScan).button,
            Some((ref l, Cmd::Do(Action::Scan(_)))) if l == "Scan now"
        ));
        // No scan is possible without a scanner: setting it up comes first.
        let m = troubled(None, None, Firewall::On, false, false, false);
        assert!(matches!(
            row(&m, Kind::NoScan).button,
            Some((_, Cmd::Ask(Act_::Software(Software::SetUpScanner))))
        ));
        // The fast scanner is offered quietly, under "Set up".
        let m = troubled(Some("clamscan"), Some(60), Firewall::On, true, false, false);
        assert_eq!(m.verdict.level, Level::Ok);
        let o = overview(&m, Folds::default());
        assert!(o.rows.is_empty());
        assert_eq!(o.setup.len(), 1);
        assert_eq!(o.setup[0].tone, Tone::Muted);
        assert_eq!(o.title, "Nothing needs you");
        // No row tells the person to type a command.
        for m in [
            troubled(None, None, Firewall::Missing, false, true, true),
            troubled(
                Some("clamd"),
                Some(9 * 86_400),
                Firewall::Unreadable,
                true,
                true,
                false,
            ),
        ] {
            let o = overview(&m, Folds::default());
            for r in o.rows.iter().chain(&o.setup) {
                for t in [&r.label, &r.sub] {
                    assert!(
                        !t.contains("sudo") && !t.contains("run ") && !t.contains('`'),
                        "{t}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_failed_scan_says_why_and_offers_to_scan_again() {
        let mut m = troubled(Some("clamd"), Some(60), Firewall::On, true, false, false);
        let failed = Check {
            kind: Kind::ScanFailed,
            level: Level::Warn,
            text: "Last scan failed".into(),
            about: vec!["The disk ran out of space.".into()],
        };
        m.verdict.checks.retain(|c| c.kind != Kind::Scan);
        m.verdict.checks.push(failed.clone());
        m.verdict.level = Level::Warn;
        let r = check_row(&m, &failed);
        assert_eq!(r.sub, "The disk ran out of space.");
        assert!(matches!(
            r.button,
            Some((ref l, Cmd::Do(Action::Scan(_)))) if l == "Scan again"
        ));
        let d = detail(&m, &Target::Check(Kind::ScanFailed)).unwrap();
        assert!(
            d.facts
                .iter()
                .any(|f| f.value == "The disk ran out of space.")
        );
    }

    #[test]
    fn the_map_is_offered_as_one_click_and_shows_its_download_in_place() {
        let mut m = super::super::demo::model("no-map");
        let o = overview(&m, Folds::default());
        assert!(
            o.rows
                .iter()
                .all(|r| r.target != Target::Check(Kind::MapMissing)),
            "never under \"Needs your attention\""
        );
        let r = &o.setup[0];
        assert_eq!(r.target, Target::Check(Kind::MapMissing));
        assert_eq!(r.sub, "free city database · 60 MB");
        assert!(matches!(
            r.button,
            Some((_, Cmd::Do(Action::SetUp(SetupJob::Map))))
        ));
        // On a place that is not on the map too.
        let label = m.places[0].label.clone();
        let d = detail(&m, &Target::Place(label.clone())).unwrap();
        assert!(d.actions.iter().any(|a| {
            a.label.starts_with("Show places on the map")
                && a.cmd == Cmd::Do(Action::SetUp(SetupJob::Map))
        }));
        // While it downloads: how far, and Stop; no second download offered.
        m.setup.set(
            SetupJob::Map,
            Task::map_progress(crate::geo::DownloadProgress {
                received: 62_500_000,
                total: Some(125_000_000),
            }),
        );
        let o = overview(&m, Folds::default());
        assert_eq!(o.setup[0].sub, "Downloading… 63 of 125 MB");
        assert!(matches!(
            o.setup[0].button,
            Some((ref l, Cmd::Do(Action::StopSetUp(SetupJob::Map)))) if l == "Stop"
        ));
        assert_eq!(o.running, [(Target::Check(Kind::MapMissing), Some(0.5))]);
        assert!(map_offer(&m).is_none());
        let d = detail(&m, &Target::Place(label)).unwrap();
        assert!(d.facts.iter().any(|f| f.value.starts_with("Downloading")));
        // It failed: the reason, and the button again.
        m.setup.set(
            SetupJob::Map,
            Task::Failed("No connection to db-ip.com.".into()),
        );
        let o = overview(&m, Folds::default());
        assert_eq!(o.setup[0].sub, "No connection to db-ip.com.");
        assert!(o.setup[0].button.is_some());
        assert!(o.running.is_empty());
    }

    #[test]
    fn a_helper_step_shows_on_its_row_without_a_second_button() {
        let m = super::super::demo::model("helper-step");
        let o = overview(&m, Folds::default());
        let r = o
            .rows
            .iter()
            .find(|r| r.target == Target::Check(Kind::ScannerMissing))
            .unwrap();
        assert_eq!(r.sub, "Downloading virus signatures…");
        assert!(r.button.is_none(), "the helper's steps run to the end");
        assert!(
            o.running
                .contains(&(Target::Check(Kind::ScannerMissing), None))
        );
    }

    #[test]
    fn a_folder_outside_the_list_says_why_it_is_shown_and_what_was_scanned() {
        // A file in ~/Music, scanned from the file manager: the folder was
        // never in the list and never scanned itself.
        let mut m = crate::model::demo();
        let music = |quarantined| crate::model::Folder {
            label: "~/Music".into(),
            path: "/home/demo/Music".into(),
            files: 0,
            counted: false,
            default: false,
            outside: true,
            threats: vec![crate::model::Threat {
                path: "/home/demo/Music/song.mp3.exe".into(),
                signature: "Win.Test.EICAR_HDB-1".into(),
                quarantined,
                size: None,
                sha256: None,
            }],
            children: Vec::new(),
        };
        m.folders.push(music(false));
        let page = |m: &Model| detail(m, &Target::Folder("/home/demo/Music".into())).unwrap();
        let d = page(&m);
        assert_eq!(d.kind, "Threat found");
        let fact = |d: &Detail, key: &str| {
            d.facts
                .iter()
                .find(|f| f.key == key)
                .map(|f| f.value.clone())
        };
        assert_eq!(fact(&d, "In the list").as_deref(), Some("no"));
        assert_eq!(fact(&d, "Other files").as_deref(), Some("not scanned"));
        // Nothing is counting it, and no scan of the list covered it.
        assert_eq!(fact(&d, "Files"), None);
        assert_eq!(fact(&d, "Last scan"), None);
        let note = d.note.clone().unwrap();
        assert!(
            note.starts_with("This folder is not in Foil's list"),
            "{note}"
        );
        let labels: Vec<&str> = d.actions.iter().map(|a| a.label.as_str()).collect();
        assert!(
            labels.contains(&"Scan this folder from now on"),
            "{labels:?}"
        );
        assert!(!labels.contains(&"Stop scanning this folder"), "{labels:?}");
        // In quarantine: the folder is still shown, and says so.
        m.folders.pop();
        m.folders.push(music(true));
        let d = page(&m);
        assert_eq!(d.kind, "Not in your list");
        assert_eq!(
            d.text,
            "What Foil found here is in quarantine. It has not checked the rest of this folder."
        );
    }

    #[test]
    fn a_system_that_never_updated_gets_its_update_offered_on_the_page_that_asks() {
        // The helper refuses before anything is asked or changed.
        let asked = |job| Asked {
            act: Ask::Protect(Act_::Software(job)),
            confirm: Err(crate::firewall::software::BEHIND.into()),
            busy: false,
        };
        for job in [Software::SetUpScanner, Software::InstallFirewall] {
            let d = confirmation(&asked(job));
            assert_eq!(d.text, crate::firewall::software::BEHIND);
            assert_eq!(
                d.actions[0].cmd,
                Cmd::Do(Action::UpdateSystem(SetupJob::Helper(job)))
            );
            assert_eq!(d.actions[1].cmd, Cmd::Cancel);
        }
        // Any other refusal offers nothing but the way back.
        let mut other = asked(Software::SetUpScanner);
        other.confirm = Err("No.".into());
        assert_eq!(confirmation(&other).actions.len(), 1);
    }

    #[test]
    fn a_system_that_is_behind_gets_its_update_offered_before_the_install() {
        // A fresh Omarchy: today's ClamAV does not fit beside what the
        // installer put there, so installing failed and changed nothing.
        let mut m = super::super::demo::model("system-behind");
        let row = |m: &Model| {
            overview(m, Folds::default())
                .rows
                .into_iter()
                .find(|r| r.target == Target::Check(Kind::ScannerMissing))
                .unwrap()
        };
        let r = row(&m);
        assert_eq!(r.sub, "needs a system update");
        let (label, cmd) = r.button.clone().unwrap();
        assert_eq!(label, "Update…");
        let job = SetupJob::Helper(Software::SetUpScanner);
        assert!(matches!(cmd, Cmd::Do(Action::UpdateSystem(j)) if j == job));
        // Its page: why, the update first, and trying again below it.
        let d = detail(&m, &Target::Check(Kind::ScannerMissing)).unwrap();
        assert_eq!(d.told[0].head, "The last try did not work");
        assert_eq!(d.told[0].items[0].text, crate::firewall::software::BEHIND);
        let labels: Vec<&str> = d.actions.iter().map(|a| a.label.as_str()).collect();
        assert_eq!(labels, ["Update system…", "Try again: install…"]);
        assert!(matches!(
            d.actions[1].cmd,
            Cmd::Ask(Act_::Software(Software::SetUpScanner))
        ));
        // Once the update is open the row offers the install again.
        super::super::demo::apply(&mut m, &Action::UpdateSystem(job)).unwrap();
        assert_eq!(row(&m).button.unwrap().0, "Install…");
        // Where Omarchy's update is not there to start, the sentence says
        // what to do and the button stays what it was.
        let mut other = super::super::demo::model("system-behind");
        other.updater = false;
        assert_eq!(row(&other).button.unwrap().0, "Install…");
        assert_eq!(row(&other).sub, crate::firewall::software::BEHIND);
        // Any other failure keeps the install on offer.
        m.setup.set(
            job,
            Task::Failed(
                "This computer could not reach the internet. Check the connection and try again."
                    .into(),
            ),
        );
        assert_eq!(row(&m).button.unwrap().0, "Install…");
    }

    #[test]
    fn the_review_walks_through_checks_too() {
        let m = troubled(None, None, Firewall::Off, true, true, false);
        let items = attention::items(&m);
        let d = triage(&m, &Triage::new(items.clone()));
        assert_eq!(d.step, Some(format!("1 of {}", items.len())));
        assert_eq!(d.title, "No virus scanner is installed");
        assert_eq!(d.actions[0].key, "Enter");
        assert!(matches!(d.actions.last().unwrap().cmd, Cmd::Skip));
    }

    #[test]
    fn a_confirmation_names_software_steps_as_steps() {
        assert_eq!(
            code_head(&["/usr/bin/freshclam".into()]),
            "The exact steps, run as administrator"
        );
        assert_eq!(
            code_head(&["ufw prepend deny out to 203.0.113.7".into()]),
            "The exact change to the firewall"
        );
        assert_eq!(
            code_head(&[crate::unit::stop_command("t3code.service")]),
            "The exact command, run as you"
        );
        let c = uninstall_confirm("firefox");
        assert_eq!(
            code_head(&c.commands),
            "The exact command, in your terminal"
        );
        assert_eq!(
            c.commands,
            ["/usr/bin/sudo /usr/bin/pacman -Rns -- firefox"]
        );
        assert!(!c.irreversible && !c.password);
    }
}

#[cfg(test)]
mod quarantine_tests {
    use super::*;

    fn demo() -> Model {
        super::super::demo::model("1")
    }

    #[test]
    fn the_overview_folds_the_quarantine_and_hides_it_when_empty() {
        let m = demo();
        let o = overview(&m, Folds::default());
        assert_eq!(o.quarantine.len(), 2);
        assert!(!o.quarantine_open);
        assert_eq!(o.quarantine[0].label, "old-invoice.pdf.exe");
        assert_eq!(o.quarantine[0].sub, "Eicar-Test · moved 3 days ago");
        assert_eq!(
            o.quarantine[0].target,
            Target::Quarantined(m.quarantine[0].id.clone())
        );
        let open = Folds {
            quarantine: true,
            ..Default::default()
        };
        assert!(overview(&m, open).quarantine_open);
        let first = super::super::demo::model("first");
        assert!(overview(&first, open).quarantine.is_empty());
    }

    #[test]
    fn a_quarantined_file_shows_where_it_was_when_what_and_its_hash_all_copyable() {
        let m = demo();
        let q = &m.quarantine[0];
        let d = detail(&m, &Target::Quarantined(q.id.clone())).unwrap();
        assert_eq!(d.kind, "In quarantine");
        assert_eq!(d.title, "old-invoice.pdf.exe");
        assert!(d.text.contains("flagged it as Eicar-Test"), "{}", d.text);
        let keys: Vec<&str> = d.facts.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "File name",
                "Was in",
                "Moved",
                "Signature",
                "Size",
                "SHA-256"
            ]
        );
        assert!(d.facts.iter().all(|f| f.copy.is_some()), "{:?}", d.facts);
        assert_eq!(d.facts[1].copy.as_deref(), Some("/home/demo/Downloads"));
        assert!(d.facts[2].value.starts_with("3 days ago · "));
        assert_eq!(d.facts[4].copy.as_deref(), Some("68"));
        assert_eq!(d.main_copy().as_deref(), Some("old-invoice.pdf.exe"));
        let cmds: Vec<&Cmd> = d.actions.iter().map(|a| &a.cmd).collect();
        assert_eq!(
            cmds,
            [
                &Cmd::PutBack(q.id.clone()),
                &Cmd::DeleteForGood(q.id.clone()),
                &Cmd::Do(Action::Explain(Subject::Quarantined { id: q.id.clone() })),
            ]
        );
        assert_eq!(
            subject_of(&d),
            Some(Subject::Quarantined { id: q.id.clone() })
        );
        // Nothing runs from the page itself: both ask first.
        assert!(d.actions[0].label.ends_with('…') && d.actions[1].label.ends_with('…'));
        assert!(detail(&m, &Target::Quarantined("nope".into())).is_none());
    }

    #[test]
    fn putting_back_says_where_it_goes_and_that_it_will_be_flagged_again() {
        let m = demo();
        let q = &m.quarantine[0];
        let d = confirmation(&Asked {
            act: Ask::Restore { id: q.id.clone() },
            confirm: restore_confirm(q),
            busy: false,
        });
        assert_eq!(d.title, "Put old-invoice.pdf.exe back?");
        assert!(
            d.text.contains("back to /home/demo/Downloads"),
            "{}",
            d.text
        );
        assert!(d.text.contains("flagged it as Eicar-Test"), "{}", d.text);
        assert!(d.text.contains("threat again"), "{}", d.text);
        assert_eq!(d.kind, "Before Foil changes anything");
        let cmds: Vec<&Cmd> = d.actions.iter().map(|a| &a.cmd).collect();
        assert_eq!(cmds, [&Cmd::Confirm, &Cmd::Cancel]);
        assert_eq!(d.actions[0].label, "Put it back");
    }

    #[test]
    fn a_file_in_the_way_is_refused_in_a_plain_sentence() {
        let m = demo();
        let q = m.quarantine.iter().find(|q| q.blocked.is_some()).unwrap();
        let d = detail(&m, &Target::Quarantined(q.id.clone())).unwrap();
        assert!(
            d.note
                .as_deref()
                .unwrap()
                .starts_with("There is already a file")
        );
        let d = confirmation(&Asked {
            act: Ask::Restore { id: q.id.clone() },
            confirm: restore_confirm(q),
            busy: false,
        });
        assert_eq!(d.title, "Foil will not do this");
        assert!(
            d.text.starts_with("There is already a file at"),
            "{}",
            d.text
        );
        assert!(
            d.text
                .ends_with("Move or rename that file first if you want this one back.")
        );
        assert_eq!(
            d.actions.iter().map(|a| &a.cmd).collect::<Vec<_>>(),
            [&Cmd::Cancel]
        );
    }

    #[test]
    fn deleting_for_good_is_marked_as_not_undoable_like_stopping_a_program() {
        let m = demo();
        let d = confirmation(&Asked {
            act: Ask::Delete {
                id: m.quarantine[0].id.clone(),
            },
            confirm: Ok(delete_confirm(&m.quarantine[0], false)),
            busy: false,
        });
        assert_eq!((d.kind.as_str(), d.tone), ("Cannot be undone", Tone::Bad));
        assert_eq!(d.title, "Delete old-invoice.pdf.exe for good?");
        assert_eq!(
            (d.actions[0].label.as_str(), d.actions[0].tone),
            ("Delete for good", Tone::Bad)
        );
        let d = confirmation(&Asked {
            act: Ask::DeleteAll,
            confirm: Ok(delete_all_confirm(2)),
            busy: false,
        });
        assert_eq!(d.title, "Delete all 2 files in quarantine for good?");
        assert_eq!(d.kind, "Cannot be undone");
        assert_eq!(
            delete_all_confirm(1).question,
            "Delete the file in quarantine for good?"
        );
    }

    #[test]
    fn a_file_from_an_older_foil_is_named_by_its_quarantine_name() {
        let q = Quarantined {
            id: "1700000000-3-setup.exe".into(),
            original: String::new(),
            signature: String::new(),
            sha256: None,
            size: 1,
            time: 1_700_000_000,
            blocked: Some("Foil does not know where this file came from.".into()),
        };
        assert_eq!(q.name(), "setup.exe");
        let q = Quarantined {
            id: "1700000000-my-file.exe".into(),
            ..q
        };
        assert_eq!(q.name(), "my-file.exe");
        let mut m = demo();
        m.quarantine = vec![q.clone()];
        let d = detail(&m, &Target::Quarantined(q.id.clone())).unwrap();
        assert!(d.facts.contains(&fact("Was in", "not known")));
        assert!(!d.facts.iter().any(|f| f.key == "Signature"));
    }
}
