//! Foil as it is run from a terminal or a script, without a window.

use std::process::{Command, Output, Stdio};

/// `foil ARGS`, with nothing of the person who runs the tests in reach.
fn foil(home: &tempfile::TempDir, args: &[&str]) -> Command {
    let at = |p: &str| home.path().join(p);
    let mut c = Command::new(env!("CARGO_BIN_EXE_foil"));
    c.args(args)
        .env("HOME", home.path())
        .env("XDG_STATE_HOME", at("state"))
        .env("XDG_CONFIG_HOME", at("config"))
        .env("XDG_DATA_HOME", at("data"))
        .env("FOIL_STATE_DIR", at("state/foil"))
        .env("FOIL_CONFIG_DIR", at("config/foil"))
        .env("FOIL_QUARANTINE_DIR", at("quarantine"))
        .stdin(Stdio::null());
    c
}

fn home() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// `| head`, `| grep -q`: a reader that went away is no failure of Foil's,
/// and the exit code still says what it always says.
#[test]
fn a_closed_pipe_changes_nothing() {
    let all = [
        &["--self-check"][..],
        &["--processes", "--all", "--json"],
        &["--processes", "--all"],
        &["--status"],
        &["--status", "--json"],
        &["--activity"],
        &["--firewall"],
        &["--watch", "status"],
        &["--scan", "/nowhere/at/all"],
        &["--version"],
        &["--help"],
        &["--folio", "places"],
    ];
    // Side by side: each looks at the whole computer, some twice.
    std::thread::scope(|s| {
        for args in all {
            s.spawn(move || {
                let home = home();
                let whole = foil(&home, args).output().unwrap();
                let (reader, writer) = std::io::pipe().unwrap();
                drop(reader);
                let cut = foil(&home, args).stdout(writer).output().unwrap();
                assert!(
                    !stderr(&cut).contains("panicked"),
                    "{args:?}: {}",
                    stderr(&cut)
                );
                assert!(
                    matches!(cut.status.code(), Some(0..=2)),
                    "{args:?}: {cut:?}"
                );
                // What runs meanwhile decides that of --processes.
                if args[0] != "--processes" {
                    assert_eq!(cut.status.code(), whole.status.code(), "{args:?}");
                }
            });
        }
    });
}
