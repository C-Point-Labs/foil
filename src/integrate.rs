//! Foil's place in the desktop, put there by Foil itself: "Scan With Foil"
//! in the file manager, the mark in Omarchy's bar, and the background
//! watch. `foil --integrate` sets up all three (what `bin/install` runs),
//! `foil --integrate remove` takes them away again; each can be left out.
//!
//! Everything goes into the user's own folders, nothing needs a password,
//! and every file written is listed in the README. The files are part of
//! this program (`integrations/`), so what is installed always matches the
//! Foil that installed it, and each runs this Foil by its full path, so it
//! works whatever `PATH` the file manager or the bar was started with.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The id of Foil's plugin in Folio, and its folder's name.
const FOLIO_ID: &str = "foil";
/// The id of Foil's widget in Omarchy's bar, and its folder's name.
pub const BAR_ID: &str = "com.cpointlabs.foil";

const FOLIO_I18N: [(&str, &str); 2] = [
    (
        "en.json",
        include_str!("../integrations/folio/i18n/en.json"),
    ),
    (
        "nl.json",
        include_str!("../integrations/folio/i18n/nl.json"),
    ),
];

/// What installing says about the watch it started. It says what the watch
/// does on this computer now: without a virus scanner it checks nothing.
fn watch_line(can_scan: bool) -> &'static str {
    if can_scan {
        "Background watch: running, and starting with every login. It checks files as they arrive, games Steam installs or updates, and your folders once a day."
    } else {
        "Background watch: running, and starting with every login. This computer has no virus scanner yet, so it checks nothing for now. Open Foil to set the scanner up; from then on it checks files as they arrive, games Steam installs or updates, and your folders once a day."
    }
}

/// The widget's files, as they are in this program. `Paths.qml` is not
/// among them: it is written with this computer's paths (`bar_paths`).
const BAR_FILES: [(&str, &str); 9] = [
    (
        "manifest.json",
        include_str!("../integrations/omarchy/com.cpointlabs.foil/manifest.json"),
    ),
    // For whoever opens the folder: what it is, what it does, how it goes.
    (
        "README.md",
        include_str!("../integrations/omarchy/com.cpointlabs.foil/README.md"),
    ),
    (
        "BarWidget.qml",
        include_str!("../integrations/omarchy/com.cpointlabs.foil/BarWidget.qml"),
    ),
    (
        "Menu.qml",
        include_str!("../integrations/omarchy/com.cpointlabs.foil/Menu.qml"),
    ),
    (
        "Mark.qml",
        include_str!("../integrations/omarchy/com.cpointlabs.foil/Mark.qml"),
    ),
    (
        "StatusFile.qml",
        include_str!("../integrations/omarchy/com.cpointlabs.foil/StatusFile.qml"),
    ),
    (
        "omakit/Run.qml",
        include_str!("../integrations/omarchy/com.cpointlabs.foil/omakit/Run.qml"),
    ),
    (
        "omakit/run-supervisor.py",
        include_str!("../integrations/omarchy/com.cpointlabs.foil/omakit/run-supervisor.py"),
    ),
    (
        "omakit/NOTICE",
        include_str!("../integrations/omarchy/com.cpointlabs.foil/omakit/NOTICE"),
    ),
];

/// The first line of the two files Foil adds to Files (Nautilus). Their
/// names could be anyone's, so Foil only writes over, and only removes, a
/// file that carries it.
const NAUTILUS_MARK: &str =
    "# Written by Foil (foil --integrate); foil --integrate remove takes it away.";

const NAUTILUS_EXTENSION: &str = include_str!("../integrations/nautilus/foil.py");

/// What gives Files (Nautilus) its Python extensions.
const NAUTILUS_PYTHON: &str = "/usr/lib/nautilus/extensions-4/libnautilus-python.so";

fn data_home() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::headless::home().join(".local/share"))
}

fn config_home() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::headless::home().join(".config"))
}

fn on_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}

/// Write `text` to `path`, for everyone to read and only the user to
/// change (Folio skips a plugin anyone else could write to); `run` makes
/// it a program. Folders that are not there yet are made the same way.
fn put(path: &Path, text: &str, run: bool) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)?;
    }
    if std::fs::read_to_string(path).ok().as_deref() != Some(text) {
        std::fs::write(path, text)?;
    }
    let mode = if run { 0o755 } else { 0o644 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// A path as text, for the files that name it. Foil's own path and its
/// folders are text on any computer this was ever tried on; one that is
/// not cannot be written into them.
fn text_of(path: &Path) -> std::io::Result<&str> {
    path.to_str().ok_or_else(|| {
        std::io::Error::other(format!(
            "{} has characters that cannot be written down",
            path.display()
        ))
    })
}

// ------------------------------------------------------------------ folio

pub fn folio_dir() -> PathBuf {
    data_home().join("folio/plugins").join(FOLIO_ID)
}

/// Folio is on this computer.
fn has_folio() -> bool {
    on_path("folio") || Path::new("/usr/share/folio").is_dir()
}

/// The plugin's manifest.
pub fn folio_manifest(foil: &str) -> Value {
    json!({
        "folio": 1,
        "poll": { "command": [foil, "--folio", "places"], "every": 60 },
        "actions": [{
            "id": "scan",
            "label": "Scan With Foil",
            "command": [foil, "--folio", "scan"],
            "busy": "Foil is scanning %1…",
        }],
        "details": { "command": [foil, "--folio", "details"] },
    })
}

fn install_folio(exe: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = folio_dir();
    let manifest = serde_json::to_string_pretty(&folio_manifest(text_of(exe)?))? + "\n";
    put(&dir.join("manifest.json"), &manifest, false)?;
    for (name, text) in FOLIO_I18N {
        put(&dir.join("i18n").join(name), text, false)?;
    }
    // Folders that were there already, however they were made.
    for d in [dir.join("i18n"), dir] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

// ------------------------------------------------------- keeping it there

/// The file managers Foil has added its entry to, one name on a line,
/// written by `foil --integrate`. While it is there the person wants the
/// entry, so a file manager that arrives later gets it too (an Omarchy
/// update replaces Files with Folio). A file manager named in it is left
/// alone from then on: whoever took its entry away meant to.
fn menus_path() -> PathBuf {
    crate::scan::state_dir().join("menus")
}

fn noted_menus(path: &Path) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect(),
    )
}

fn note_menus(path: &Path, names: &[String]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(
        path,
        names.iter().map(|n| format!("{n}\n")).collect::<String>(),
    )
}

/// The file managers that are here now and never had the entry.
pub fn new_menus(noted: &[String], folio: bool, files: bool) -> Vec<&'static str> {
    [("Folio", folio), ("Files", files)]
        .into_iter()
        .filter(|(name, here)| *here && !noted.iter().any(|n| n == name))
        .map(|(name, _)| name)
        .collect()
}

/// Add "Scan With Foil" to a file manager that came to this computer after
/// Foil was installed. Returns the ones it was added to. Called when the
/// background watch starts and when the window opens; does nothing unless
/// `foil --integrate` set the menu up before.
pub fn keep_up() -> Vec<&'static str> {
    let path = menus_path();
    let Some(mut noted) = noted_menus(&path) else {
        return Vec::new();
    };
    let Some(exe) = std::env::current_exe().ok().filter(|p| p.is_file()) else {
        return Vec::new();
    };
    let mut added = Vec::new();
    for name in new_menus(&noted, has_folio(), has_nautilus()) {
        let done = match name {
            "Folio" => install_folio(&exe).is_ok(),
            _ => matches!(
                install_nautilus(&exe, Path::new(NAUTILUS_PYTHON).exists()),
                Ok(InFiles::Menu | InFiles::Scripts)
            ),
        };
        if done {
            noted.push(name.to_string());
            added.push(name);
        }
    }
    if !added.is_empty() {
        let _ = note_menus(&path, &noted);
    }
    added
}

// --------------------------------------------------------------- nautilus

/// Files (Nautilus) is on this computer.
fn has_nautilus() -> bool {
    on_path("nautilus")
}

/// Where Files reads Python extensions from: one adds an entry to the
/// right-click menu itself.
pub fn nautilus_extension_path() -> PathBuf {
    data_home().join("nautilus-python/extensions/foil.py")
}

/// Where Files reads scripts from: each is an entry under "Scripts" in the
/// right-click menu, named as the file is. For a Files without Python
/// extensions.
pub fn nautilus_script_path() -> PathBuf {
    data_home().join("nautilus/scripts/Scan With Foil")
}

/// The extension, running this Foil. A JSON string reads the same in
/// Python.
pub fn nautilus_extension(foil: &str) -> String {
    let quoted = serde_json::to_string(foil).unwrap_or_default();
    NAUTILUS_EXTENSION.replace("\"@FOIL@\"", &quoted)
}

/// The script, running this Foil on what Files hands it.
pub fn nautilus_script(foil: &str) -> String {
    format!(
        "#!/bin/sh\n\
         {NAUTILUS_MARK}\n\
         #\n\
         # \"Scan With Foil\", under Scripts in the right-click menu of Files\n\
         # (Nautilus): Foil scans what is selected and tells how it went in a\n\
         # desktop notification.\n\
         exec '{}' --menu \"$@\"\n",
        foil.replace('\'', "'\\''")
    )
}

/// Foil's own file is at `path`, or nothing is.
fn ours_or_free(path: &Path) -> bool {
    match std::fs::read_to_string(path) {
        Ok(text) => text.lines().take(2).any(|l| l == NAUTILUS_MARK),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Remove one of the two files, when it is Foil's.
fn remove_ours(path: &Path) -> std::io::Result<()> {
    if path.is_file() && ours_or_free(path) {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

/// How "Scan With Foil" got into Files.
#[derive(Debug, PartialEq)]
enum InFiles {
    /// In the right-click menu itself.
    Menu,
    /// Under "Scripts" in the right-click menu.
    Scripts,
    /// A file of that name is there that Foil did not write.
    Taken(PathBuf),
}

fn install_nautilus(exe: &Path, python: bool) -> std::io::Result<InFiles> {
    let foil = text_of(exe)?;
    let (path, text, other, how) = if python {
        (
            nautilus_extension_path(),
            nautilus_extension(foil),
            nautilus_script_path(),
            InFiles::Menu,
        )
    } else {
        (
            nautilus_script_path(),
            nautilus_script(foil),
            nautilus_extension_path(),
            InFiles::Scripts,
        )
    };
    if !ours_or_free(&path) {
        return Ok(InFiles::Taken(path));
    }
    put(&path, &text, !python)?;
    // One entry, not two: the other way's file goes when it was Foil's.
    remove_ours(&other)?;
    Ok(how)
}

// -------------------------------------------------------------------- bar

pub fn bar_dir() -> PathBuf {
    config_home().join("omarchy/plugins").join(BAR_ID)
}

/// Remembers that the mark was put on the bar once, so a later install
/// leaves it where the person moved it, or off the bar when they took it
/// away.
fn bar_placed() -> PathBuf {
    crate::scan::state_dir().join("bar-placed")
}

fn runs(program: &str, args: &[&str]) -> bool {
    std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The one file of the widget that differs per computer: where this Foil
/// is, and the file it keeps its status in. A JSON string reads the same
/// in QML.
pub fn bar_paths(foil: &str, status: &str) -> String {
    let quoted = |s: &str| serde_json::to_string(s).unwrap_or_default();
    format!(
        "import QtQuick\n\
         \n\
         // Written by `foil --integrate`: where this computer's Foil is, and the\n\
         // file it keeps its status in.\n\
         QtObject {{\n\
         \x20 readonly property string foil: {}\n\
         \x20 readonly property string status: {}\n\
         }}\n",
        quoted(foil),
        quoted(status)
    )
}

/// Put the mark on the bar, at the right. The shell is first told to
/// read its plugins again, and gets a moment to do so: it does not know a
/// widget that was written an instant ago.
fn put_on_bar() -> bool {
    let _ = runs("omarchy-shell", &["shell", "rescanPlugins"]);
    for attempt in 0..6 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        if runs("omarchy", &["bar", "put", BAR_ID, "--section", "right"]) {
            return true;
        }
    }
    false
}

/// Write the widget; true when it was not there before.
fn install_bar(exe: &Path) -> std::io::Result<bool> {
    let dir = bar_dir();
    let fresh = !dir.join("manifest.json").exists();
    let status = crate::beacon::path();
    let paths = bar_paths(text_of(exe)?, text_of(&status)?);
    // The file the widget reads, there before it looks.
    crate::beacon::refresh();
    put(&dir.join("Paths.qml"), &paths, false)?;
    for (name, text) in BAR_FILES {
        put(&dir.join(name), text, false)?;
    }
    Ok(fresh)
}

// -------------------------------------------------------------------- all

/// `foil --integrate [remove] [--no-menu] [--no-bar] [--no-watch]`.
pub fn cli(args: &[String]) -> ExitCode {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    if let Some(unknown) = args.iter().find(|a| {
        !matches!(
            a.as_str(),
            "remove" | "--no-menu" | "--no-bar" | "--no-watch"
        )
    }) {
        crate::err!(
            "foil: --integrate takes remove, --no-menu, --no-bar and --no-watch, not {unknown}"
        );
        return ExitCode::from(3);
    }
    if has("remove") {
        return remove();
    }
    let Some(exe) = std::env::current_exe().ok().filter(|p| p.is_file()) else {
        crate::err!("foil: could not find its own program to point the desktop at");
        return ExitCode::from(2);
    };
    let failed = std::cell::Cell::new(false);
    let fail = |what: &str, e: std::io::Error| {
        failed.set(true);
        crate::err!("foil: could not add Foil to {what}: {e}");
    };

    if has("--no-menu") {
        // Nor is it added later to a file manager that is new here.
        let _ = std::fs::remove_file(menus_path());
        crate::out!("File manager: left alone.");
    } else {
        let (folio, nautilus) = (has_folio(), has_nautilus());
        // The file managers that were dealt with, for `keep_up`.
        let mut noted = Vec::new();
        if folio {
            match install_folio(&exe) {
                Ok(()) => {
                    noted.push("Folio".to_string());
                    crate::out!(
                        "File manager: \"Scan With Foil\" is in Folio's right-click menu. A Folio window that is open shows it after F5."
                    )
                }
                Err(e) => fail("Folio", e),
            }
        }
        if nautilus {
            match install_nautilus(&exe, Path::new(NAUTILUS_PYTHON).exists()) {
                Ok(how) => {
                    noted.push("Files".to_string());
                    match how {
                        InFiles::Menu => crate::out!(
                            "File manager: \"Scan With Foil\" is in the right-click menu of Files, in windows opened from now on."
                        ),
                        InFiles::Scripts => crate::out!(
                            "File manager: \"Scan With Foil\" is under Scripts in the right-click menu of Files."
                        ),
                        InFiles::Taken(path) => crate::out!(
                            "File manager: {} is not Foil's, so it was left as it is and Files has no \"Scan With Foil\".",
                            path.display()
                        ),
                    }
                }
                Err(e) => fail("Files", e),
            }
        }
        let _ = note_menus(&menus_path(), &noted);
        if !folio && !nautilus {
            crate::out!(
                "File manager: neither Folio nor Files (Nautilus) is here. Any file manager that can run a program on what is selected can run: {} --menu",
                exe.display()
            );
        }
    }

    // The watch first: the mark then starts out with it running.
    if has("--no-watch") {
        crate::out!("Background watch: left as it is.");
    } else if !crate::settings::current().watch {
        crate::out!("Background watch: switched off in Foil's settings, so not started.");
    } else {
        match crate::watch::enable() {
            Ok(()) => crate::out!("{}", watch_line(crate::scan::can_scan())),
            Err(e) => {
                failed.set(true);
                crate::err!("foil: {e}");
            }
        }
    }

    if has("--no-bar") {
        crate::out!("Bar: left alone.");
    } else if !on_path("omarchy") {
        crate::out!("Bar: this is not Omarchy's shell, so there is no bar to add to.");
    } else {
        match install_bar(&exe) {
            Ok(fresh) => {
                // Placed once: where the person moves it afterwards, or
                // whether they take it off the bar, is theirs to decide.
                let placed = bar_placed();
                if !fresh && placed.exists() {
                    crate::out!("Bar: Foil's mark is up to date.");
                } else if put_on_bar() {
                    let _ = std::fs::create_dir_all(crate::scan::state_dir())
                        .and_then(|()| std::fs::write(&placed, ""));
                    crate::out!(
                        "Bar: Foil's mark is on the bar. It shows which of Foil's three sheets needs you; a click opens Foil."
                    );
                } else {
                    crate::out!(
                        "Bar: Foil's mark is installed, but the bar did not answer, so it is not on it yet. The next install puts it there."
                    );
                }
            }
            Err(e) => fail("the bar", e),
        }
    }
    if failed.get() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn remove() -> ExitCode {
    let mut failed = false;
    if let Err(e) = crate::watch::disable() {
        failed = true;
        crate::err!("foil: {e}");
    }
    let bar = bar_dir();
    if bar.exists() {
        // Off the bar first, so the shell is not left with a hole.
        let _ = runs("omarchy", &["plugin", "disable", BAR_ID]);
    }
    for dir in [&bar, &folio_dir()] {
        match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                failed = true;
                crate::err!("foil: could not remove {}: {e}", dir.display());
            }
            _ => {}
        }
    }
    // The shell forgets the plugin whose folder is gone.
    let _ = runs("omarchy-shell", &["shell", "rescanPlugins"]);
    let _ = std::fs::remove_file(bar_placed());
    let _ = std::fs::remove_file(menus_path());
    for file in [nautilus_extension_path(), nautilus_script_path()] {
        if let Err(e) = remove_ours(&file) {
            failed = true;
            crate::err!("foil: could not remove {}: {e}", file.display());
        }
    }
    crate::out!(
        "Removed Foil from the file manager's menu and the bar, and stopped its background watch."
    );
    if failed {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

/// The file managers that have "Scan With Foil" in their right-click menu,
/// by the name they go by.
pub fn menus() -> Vec<&'static str> {
    let mut names = Vec::new();
    if folio_dir().join("manifest.json").is_file() && has_folio() {
        names.push("Folio");
    }
    if (nautilus_extension_path().is_file() || nautilus_script_path().is_file()) && has_nautilus() {
        names.push("Files");
    }
    names
}

/// What is set up, for `foil --self-check`.
pub fn facts() -> Vec<String> {
    let there = |p: PathBuf| p.join("manifest.json").is_file();
    let mut files = Vec::new();
    if there(folio_dir()) {
        files.push("\"Scan With Foil\" is in Folio's right-click menu");
    }
    if nautilus_extension_path().is_file() {
        files.push("\"Scan With Foil\" is in the right-click menu of Files");
    } else if nautilus_script_path().is_file() {
        files.push("\"Scan With Foil\" is under Scripts in the right-click menu of Files");
    }
    vec![
        format!(
            "files:    {}",
            if files.is_empty() {
                match (has_folio(), has_nautilus()) {
                    (false, false) => "neither Folio nor Files (Nautilus) is here".into(),
                    _ => "not in the file manager's menu (foil --integrate adds it)".into(),
                }
            } else {
                files.join("; ")
            }
        ),
        format!(
            "bar:      {}",
            match (there(bar_dir()), on_path("omarchy")) {
                (true, _) => "Foil's mark is installed in Omarchy's shell",
                (false, true) => "not in Omarchy's bar (foil --integrate adds it)",
                (false, false) => "no Omarchy shell here",
            }
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_manager_that_arrives_later_gets_the_entry_once() {
        let noted = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        // Installed on an Omarchy with Files; an update brings Folio.
        assert_eq!(new_menus(&noted(&["Files"]), true, false), ["Folio"]);
        // Dealt with before: left alone, also when its entry is gone
        // (whoever took it away meant to).
        assert!(new_menus(&noted(&["Folio", "Files"]), true, true).is_empty());
        // Neither was here when Foil was installed.
        assert_eq!(new_menus(&[], true, true), ["Folio", "Files"]);
        assert!(new_menus(&[], false, false).is_empty());
        // What was noted is read back as it was written; no note at all
        // means the menu was not wanted.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state/menus");
        assert_eq!(noted_menus(&path), None);
        note_menus(&path, &noted(&["Files"])).unwrap();
        assert_eq!(noted_menus(&path), Some(noted(&["Files"])));
        note_menus(&path, &[]).unwrap();
        assert_eq!(noted_menus(&path), Some(Vec::new()));
    }

    #[test]
    fn folios_plugin_runs_this_foil_whatever_its_path_holds() {
        let foil = "/home/it's \"me\"/.local/bin/foil";
        let m = folio_manifest(foil);
        assert_eq!(m["folio"], 1);
        let text = serde_json::to_string(&m).unwrap();
        let back: Value = serde_json::from_str(&text).unwrap();
        for command in [
            &back["poll"]["command"],
            &back["actions"][0]["command"],
            &back["details"]["command"],
        ] {
            assert_eq!(command[0], foil);
            assert_eq!(command[1], "--folio");
        }
        assert_eq!(back["actions"][0]["label"], "Scan With Foil");
        // No "files", "single", "under" or "types": files and folders,
        // one or many, anywhere.
        let action = back["actions"][0].as_object().unwrap();
        for key in ["files", "single", "under", "types"] {
            assert!(!action.contains_key(key), "{key}");
        }
        // Every text the manifest shows has its translation.
        for (name, text) in FOLIO_I18N {
            let catalog: serde_json::Map<String, Value> = serde_json::from_str(text).unwrap();
            for key in ["Scan With Foil", "Foil is scanning %1…"] {
                assert!(catalog.contains_key(key), "{name}: {key}");
            }
        }
    }

    #[test]
    fn every_language_of_folios_plugin_has_every_text() {
        let catalog =
            |text: &str| -> serde_json::Map<String, Value> { serde_json::from_str(text).unwrap() };
        let english = catalog(FOLIO_I18N[0].1);
        // English lists each text as itself.
        for (k, v) in &english {
            assert_eq!(v.as_str(), Some(k.as_str()));
        }
        for (name, text) in &FOLIO_I18N[1..] {
            let other = catalog(text);
            assert_eq!(
                other.keys().collect::<Vec<_>>(),
                english.keys().collect::<Vec<_>>(),
                "{name}"
            );
            // Every placeholder of a text is in its translation.
            for (k, v) in &other {
                for n in ["%1", "%2", "%3"] {
                    assert_eq!(
                        k.contains(n),
                        v.as_str().unwrap().contains(n),
                        "{name}: {k}"
                    );
                }
            }
        }
        // The catalog holds the texts Foil prints for Folio, and no others:
        // every text of the catalog is in the program as it is written
        // there, and every template the program hands Folio is in the
        // catalog.
        let source = include_str!("files.rs");
        let program = &source[..source.find("#[cfg(test)]").unwrap()];
        for text in english.keys() {
            assert!(
                program.contains(&format!("\"{text}\""))
                    || ["Scan With Foil", "Foil is scanning %1…"].contains(&text.as_str()),
                "not printed: {text}"
            );
        }
        for line in program.lines() {
            let line = line.trim();
            // A template: a quoted text with a %1, turned into a String.
            if let Some(rest) = line.strip_prefix('"')
                && let Some(end) = rest.find("\".into()")
                && rest[..end].contains("%1")
            {
                assert!(english.contains_key(&rest[..end]), "no translation: {line}");
            }
        }
    }

    #[test]
    fn installing_does_not_promise_checks_without_a_scanner() {
        assert!(watch_line(true).contains("It checks files as they arrive"));
        let without = watch_line(false);
        assert!(without.contains("checks nothing for now"), "{without}");
        assert!(without.contains("Open Foil to set the scanner up"));
    }

    #[test]
    fn the_bars_widget_is_whole_and_runs_this_foil() {
        let get = |name: &str| BAR_FILES.iter().find(|(n, _)| *n == name).unwrap().1;
        let manifest: Value = serde_json::from_str(get("manifest.json")).unwrap();
        assert_eq!(manifest["id"], BAR_ID);
        assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(manifest["entryPoints"]["barWidget"], "BarWidget.qml");
        let qml = get("BarWidget.qml");
        // Every component the widget uses that is not the shell's comes
        // with it.
        for (component, file) in [
            ("StatusFile {", "StatusFile.qml"),
            ("Mark {", "Mark.qml"),
            ("Menu {", "Menu.qml"),
            ("Run {", "omakit/Run.qml"),
        ] {
            assert!(qml.contains(component), "{component}");
            assert!(BAR_FILES.iter().any(|(n, _)| *n == file), "{file}");
        }
        assert!(qml.contains("Paths {"));
        // Text that comes from a file is never read as markup, and the
        // widget starts nothing by itself: no timer, no program but the
        // one a click starts.
        assert!(!qml.contains("Text.StyledText") && !qml.contains("Text.RichText"));
        // The tooltip is the bar's own, so nothing that could open a tag
        // reaches it: every line of it goes through `line`.
        assert!(qml.contains(r#".replace(/</g, "‹")"#));
        assert!(!qml.contains("Timer"));
        assert!(!qml.contains("Process {") && !qml.contains("execDetached"));
        // Nor does its menu, which only says what was chosen.
        let menu = get("Menu.qml");
        for never in ["Timer", "Process {", "execDetached", "Run {", "StyledText"] {
            assert!(!menu.contains(never), "{never}");
        }

        let paths = bar_paths(
            "/home/it's \"me\"/my apps/foil",
            "/home/u/.local/state/foil/status.json",
        );
        assert!(
            paths.contains(
                "  readonly property string foil: \"/home/it's \\\"me\\\"/my apps/foil\"\n"
            ),
            "{paths}"
        );
        assert!(paths.contains(
            "  readonly property string status: \"/home/u/.local/state/foil/status.json\"\n"
        ));
        // The same two names as the file that comes with the widget, which
        // names the usual places.
        let usual = include_str!("../integrations/omarchy/com.cpointlabs.foil/Paths.qml");
        for name in [
            "readonly property string foil:",
            "readonly property string status:",
        ] {
            assert!(usual.contains(name) && paths.contains(name), "{name}");
        }
    }

    #[test]
    fn files_gets_one_entry_that_runs_this_foil() {
        let foil = "/home/it's \"me\"/.local/bin/foil";
        let extension = nautilus_extension(foil);
        assert!(extension.starts_with(NAUTILUS_MARK), "{extension}");
        assert!(
            extension.contains("FOIL = \"/home/it's \\\"me\\\"/.local/bin/foil\"\n"),
            "{extension}"
        );
        assert!(!extension.contains("@FOIL@"));
        assert!(extension.contains("label=\"Scan With Foil\""));
        assert!(extension.contains("[FOIL, \"--menu\"]"));

        let script = nautilus_script(foil);
        assert!(script.starts_with("#!/bin/sh\n"));
        assert_eq!(script.lines().nth(1), Some(NAUTILUS_MARK));
        assert!(
            script.ends_with("exec '/home/it'\\''s \"me\"/.local/bin/foil' --menu \"$@\"\n"),
            "{script}"
        );
    }

    #[test]
    fn a_file_of_the_same_name_that_is_not_foils_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let free = tmp.path().join("free");
        assert!(ours_or_free(&free));
        let ours = tmp.path().join("ours");
        std::fs::write(&ours, nautilus_script("/usr/bin/foil")).unwrap();
        assert!(ours_or_free(&ours));
        let theirs = tmp.path().join("theirs");
        std::fs::write(&theirs, "#!/bin/sh\necho mine\n").unwrap();
        assert!(!ours_or_free(&theirs));
        remove_ours(&theirs).unwrap();
        assert!(theirs.exists());
        remove_ours(&ours).unwrap();
        assert!(!ours.exists());
        remove_ours(&free).unwrap();
    }

    #[test]
    fn what_is_written_is_for_all_to_read_and_the_owner_to_change() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a/b/manifest.json");
        put(&file, "{}\n", false).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o644);
        assert_eq!(mode(file.parent().unwrap()) & 0o022, 0);
        let script = tmp.path().join("a/Scan With Foil");
        put(&script, "#!/bin/sh\n", true).unwrap();
        assert_eq!(mode(&script), 0o755);
        // Written again with the same text: still there, still the same.
        put(&file, "{}\n", false).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{}\n");
    }
}
