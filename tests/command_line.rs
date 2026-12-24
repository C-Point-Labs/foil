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

/// One exit code for a command line that is wrong, and nothing is done.
/// `--update` and `--uninstall` are tested beside `misuse` itself: were
/// they to fail here, they would run.
#[test]
fn a_wrong_command_line_is_refused_with_one_exit_code() {
    for args in [
        &["--bogus"][..],
        &["--status", "--bogus"],
        &["--processes", "--bogus"],
        &["--activity", "3", "extra"],
        &["--activity", "none"],
        &["--version", "extra"],
        &["--scan", "--bogus"],
        &["--scan-list", "x"],
        &["--menu"],
        &["--watch", "bogus"],
        &["--integrate", "--bogus"],
        &["--firewall", "x"],
        &["--block"],
        &["--block", "--keep"],
        &["--block", "nonsense"],
        &["--unblock"],
    ] {
        let o = foil(&home(), args).output().unwrap();
        assert_eq!(o.status.code(), Some(3), "{args:?}: {o:?}");
        assert!(o.stdout.is_empty(), "{args:?}: {o:?}");
        assert!(stderr(&o).starts_with("foil: "), "{args:?}: {o:?}");
    }
}

#[test]
fn a_name_that_is_not_valid_text_can_be_scanned() {
    use std::os::unix::ffi::OsStrExt;
    let home = home();
    let file = home.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
    std::fs::write(&file, "x").unwrap();
    let o = foil(&home, &["--scan"]).arg(&file).output().unwrap();
    // With or without a scanner here, it is the file that is looked for.
    assert!(matches!(o.status.code(), Some(0 | 2)), "{o:?}");
    assert!(!stderr(&o).contains("no longer exists"), "{o:?}");
}
