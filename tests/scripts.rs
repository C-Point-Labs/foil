//! `bin/get` and `bin/install` as they run for a stranger, in a home folder
//! of their own: with stand-ins for sudo, pacman and the desktop's tools, so
//! nothing on this computer is touched and no password is ever asked.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The programs the scripts may find; anything else is "not installed".
const TOOLS: [&str; 28] = [
    "bash", "sh", "git", "rm", "rmdir", "mkdir", "mktemp", "dirname", "cat", "cut", "find", "grep",
    "ls", "mv", "cp", "touch", "test", "true", "chmod", "setsid", "script", "sed", "env", "uname",
    "sort", "head", "sleep", "tee",
];

struct Home {
    tmp: tempfile::TempDir,
}

struct Ran {
    ok: bool,
    code: Option<i32>,
    said: String,
}

impl Home {
    fn new() -> Home {
        let h = Home {
            tmp: tempfile::tempdir().unwrap(),
        };
        for d in ["home", "tools", "root", "sync"] {
            fs::create_dir(h.at(d)).unwrap();
        }
        fs::write(h.at("sync/extra.db"), "").unwrap();
        for tool in TOOLS {
            let found = ["/usr/bin", "/bin"]
                .iter()
                .map(|d| Path::new(d).join(tool))
                .find(|p| p.exists())
                .unwrap_or_else(|| panic!("{tool} is needed for this test"));
            symlink(found, h.at("tools").join(tool)).unwrap();
        }
        // sudo runs the command as it is and notes it; no password.
        h.tool(
            "sudo",
            "echo \"$*\" >>\"$HOME/sudo.log\"\n[ \"$1\" = -v ] && exit 0\nexec \"$@\"",
        );
        h
    }

    fn at(&self, p: &str) -> PathBuf {
        self.tmp.path().join(p)
    }

    fn source(&self) -> PathBuf {
        self.at("home/.local/src/foil")
    }

    fn tool(&self, name: &str, script: &str) {
        program(&self.at("tools").join(name), script);
    }

    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(self.at("tools").join(program));
        c.env_clear()
            .env("HOME", self.at("home"))
            .env("PATH", self.at("tools"))
            .env("LC_ALL", "C")
            .env("FOIL_PACMAN_SYNC", self.at("sync"))
            .env("SHELL", self.at("tools/bash"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "a")
            .env("GIT_AUTHOR_EMAIL", "a@example.com")
            .env("GIT_COMMITTER_NAME", "a")
            .env("GIT_COMMITTER_EMAIL", "a@example.com")
            .current_dir(self.at("home"));
        c
    }

    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let out = self
            .command("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", said(&out).said);
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    fn commit(&self, dir: &Path, file: &str) {
        fs::write(dir.join(file), file).unwrap();
        self.git(dir, &["add", "-A"]);
        self.git(dir, &["commit", "-q", "-m", file]);
    }

    /// A repository that stands for the one on GitHub. Its `bin/install`
    /// only says that it ran.
    fn upstream(&self) -> PathBuf {
        let up = self.at("upstream");
        program(&up.join("bin/install"), "echo installing");
        fs::create_dir(up.join("data")).unwrap();
        fs::create_dir(up.join("helper")).unwrap();
        fs::write(up.join("helper/Cargo.toml"), "").unwrap();
        fs::write(up.join("data/com.cpointlabs.Foil.desktop"), "").unwrap();
        fs::write(up.join(".gitignore"), "/target\n/helper/target\n*.log\n").unwrap();
        self.git(&up, &["init", "-q", "-b", "main"]);
        self.commit(&up, "one");
        up
    }

    /// Everything building needs is there.
    fn can_build(&self) {
        for t in ["cargo", "cc", "pkg-config"] {
            self.tool(t, "exit 0");
        }
        self.tool("rustc", "echo 'rustc 1.90.0 (test)'");
    }

    /// `curl … | bash`, without a terminal. A test that gets as far as the
    /// source names its repository: without one, a first install asks the
    /// real one on GitHub which release is the newest, and the test would
    /// hang on what is published there.
    fn get(&self, repo: Option<&Path>) -> Ran {
        let mut c = self.command("setsid");
        c.args(["--wait", "bash"]);
        if let Some(repo) = repo {
            c.env("FOIL_REPO", format!("file://{}", repo.display()));
        }
        said(&piped(c, include_bytes!("../bin/get")))
    }

    /// `bin/install`, with the helper's place inside this home's root.
    fn install(&self, args: &[&str], env: &[(&str, &Path)]) -> Ran {
        let script = include_str!("../bin/install");
        let real = "helper_installed=/usr/local/lib/foil/foil-helper\n";
        assert_eq!(script.matches(real).count(), 1);
        assert_eq!(script.matches("/usr/local").count(), 1);
        let script = script.replace(
            real,
            &format!("helper_installed='{}'\n", self.helper().display()),
        );
        // The desktop's password prompt, as a stand-in too.
        let prompt = "window_asks=/usr/bin/pkexec\n";
        assert_eq!(script.matches(prompt).count(), 1);
        assert_eq!(script.matches("/usr/bin/pkexec").count(), 1);
        let script = script.replace(prompt, "window_asks=pkexec\n");
        let run = self.at("run/bin/install");
        fs::create_dir_all(run.parent().unwrap()).unwrap();
        fs::write(&run, script).unwrap();
        let mut c = self.command("bash");
        c.arg(run).args(args).envs(env.iter().copied());
        said(&c.stdin(Stdio::null()).output().unwrap())
    }

    fn helper(&self) -> PathBuf {
        self.at("root/lib/foil/foil-helper")
    }
}

fn program(path: &Path, script: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/usr/bin/env bash\n{script}\n")).unwrap();
    mode(path, 0o755);
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn piped(mut c: Command, input: &[u8]) -> Output {
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A script that ended early has not read all of it.
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

fn said(out: &Output) -> Ran {
    Ran {
        ok: out.status.success(),
        code: out.status.code(),
        said: format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    }
}

#[test]
fn pacman_asks_on_the_terminal_and_not_on_the_script() {
    let h = Home::new();
    // pacman's own question: the end of the input is a no.
    h.tool(
        "pacman",
        "[ -t 0 ] || { echo 'no terminal'; exit 1; }\necho \"asked for: $*\"\nexit 1",
    );
    fs::write(h.at("get"), include_bytes!("../bin/get")).unwrap();
    // `script` gives it a terminal, and the script still comes from a pipe.
    let mut c = h.command("script");
    c.args(["-qec", "cat ../get | bash", "/dev/null"]);
    let r = said(&piped(c, b""));
    assert!(
        r.said
            .contains("asked for: -S --needed rust gcc pkgconf gtk4 libadwaita"),
        "{}",
        r.said
    );
    // One that did not install is not the end without a word.
    assert!(!r.ok);
    assert!(r.said.contains("Foil was not installed"), "{}", r.said);
    assert!(!h.source().exists());
}

#[test]
fn pacmans_question_is_on_the_screen_before_the_answer() {
    let h = Home::new();
    // As pacman does: the list where output goes, the question where errors
    // go. The pause is the person reading it: a wait, not a read, which
    // ends at once where the terminal has nobody at it.
    h.tool(
        "pacman",
        "echo 'the list'\nprintf 'Proceed? [Y/n] ' >&2\nsleep 0.5\necho answered\nexit 1",
    );
    fs::write(h.at("get"), include_bytes!("../bin/get")).unwrap();
    let mut c = h.command("script");
    c.args(["-qec", "cat ../get | bash", "/dev/null"]);
    let r = said(&piped(c, b""));
    let at = |what: &str| r.said.find(what).unwrap_or_else(|| panic!("{}", r.said));
    assert!(at("the list") < at("Proceed?"), "{}", r.said);
    assert!(at("Proceed?") < at("answered"), "{}", r.said);
    // What it says there also tells a system that is behind from a no.
    h.tool(
        "pacman",
        "echo \"installing openssl breaks dependency 'x' required by curl\" >&2\nexit 1",
    );
    let mut c = h.command("script");
    c.args(["-qec", "cat ../get | bash", "/dev/null"]);
    let r = said(&piped(c, b""));
    assert!(r.said.contains("has to be updated first"), "{}", r.said);
}

#[test]
fn without_a_terminal_the_missing_packages_are_named() {
    let h = Home::new();
    h.tool("pacman", "exit 1");
    let r = h.get(None);
    assert!(!r.ok);
    // The window shows the last line, so all of it is in there.
    let last = r.said.lines().last().unwrap();
    assert!(
        last.contains("needs rust gcc pkgconf gtk4 libadwaita") && last.contains("terminal"),
        "{}",
        r.said
    );
    assert!(!h.at("home/sudo.log").exists(), "sudo was not even tried");
}

#[test]
fn blocks_are_said_to_be_gone_only_when_ufw_could_take_them_out() {
    let h = Home::new();
    program(&h.helper(), "exit 0");
    let r = h.install(&["--remove-helper"], &[]);
    assert!(r.ok && r.said.contains("until the computer restarts"));
    assert!(!r.said.contains("every block"), "{}", r.said);
    h.tool("ufw", "exit 0");
    let r = h.install(&["--remove-helper"], &[]);
    assert!(r.ok && r.said.contains("every block"), "{}", r.said);
}

#[test]
fn an_update_never_goes_back_to_an_older_main() {
    let h = Home::new();
    h.can_build();
    let up = h.upstream();
    let src = h.source();
    h.git(&up, &["checkout", "-q", "-b", "ahead"]);
    h.commit(&up, "two");
    let ahead = h.git(&up, &["rev-parse", "HEAD"]);
    h.git(&up, &["checkout", "-q", "main"]);
    // As the first install gets it: the newest commit and nothing before it.
    let from = format!("file://{}", up.display());
    let to = src.display().to_string();
    let clone = ["clone", "-q", "--depth", "1", "--branch", "ahead"];
    h.git(&up, &[&clone[..], &[&from, &to]].concat());
    h.git(&src, &["update-ref", "refs/foil/fetched", "HEAD"]);
    let r = h.get(Some(&up));
    assert!(r.ok, "{}", r.said);
    assert!(!r.said.contains("takes its place"), "{}", r.said);
    assert_eq!(h.git(&src, &["rev-parse", "HEAD"]), ahead);
}

#[test]
fn an_update_follows_a_history_written_anew_but_never_your_own_work() {
    let h = Home::new();
    h.can_build();
    let up = h.upstream();
    let src = h.source();
    let head = |dir: &Path| h.git(dir, &["rev-parse", "HEAD"]);
    let r = h.get(Some(&up));
    assert!(r.ok && r.said.contains("installing"), "{}", r.said);
    // Forward, as always.
    h.commit(&up, "two");
    let r = h.get(Some(&up));
    assert!(r.ok, "{}", r.said);
    assert_eq!(head(&src), head(&up));
    // The branch on GitHub is written anew: nothing here is anyone's own.
    // A source from before Foil noted what it fetched does as well.
    for (n, noted) in [("three", true), ("four", false)] {
        h.git(&up, &["commit", "-q", "--amend", "-m", n]);
        if !noted {
            h.git(&src, &["update-ref", "-d", "refs/foil/fetched"]);
            h.git(&src, &["fetch", "-q", "origin", "main"]);
            h.git(&src, &["reset", "-q", "--hard", "origin/main"]);
            h.git(&up, &["commit", "-q", "--amend", "-m", "again"]);
        }
        let r = h.get(Some(&up));
        assert!(r.ok && !r.said.contains("changes of its own"), "{}", r.said);
        assert_eq!(head(&src), head(&up));
    }
    // A file you changed that the new history changes too: it stops, and
    // goes on once the change is gone.
    h.commit(&up, "one-more");
    fs::write(up.join("one"), "new").unwrap();
    h.git(&up, &["commit", "-qa", "--amend", "-m", "five"]);
    h.git(&up, &["reset", "-q", "--soft", "HEAD~1"]);
    h.git(&up, &["commit", "-qa", "--amend", "-m", "six"]);
    fs::write(src.join("one"), "mine").unwrap();
    for _ in 0..2 {
        let r = h.get(Some(&up));
        assert!(!r.ok && r.said.contains("changes of its own"), "{}", r.said);
        assert_eq!(fs::read_to_string(src.join("one")).unwrap(), "mine");
    }
    h.git(&src, &["checkout", "-q", "one"]);
    let r = h.get(Some(&up));
    assert!(r.ok, "{}", r.said);
    assert_eq!(head(&src), head(&up));
    // A commit of your own, and history written anew: yours stays.
    h.commit(&src, "mine");
    let mine = head(&src);
    h.git(&up, &["commit", "-q", "--amend", "-m", "seven"]);
    let r = h.get(Some(&up));
    assert!(!r.ok && r.said.contains("changes of its own"), "{}", r.said);
    assert_eq!(head(&src), mine);
}

#[test]
fn another_repository_is_used_for_a_source_that_is_already_here() {
    let h = Home::new();
    h.can_build();
    let up = h.upstream();
    assert!(h.get(Some(&up)).ok);
    let fork = h.at("fork");
    h.git(
        &h.at("home"),
        &["clone", "-q", up.to_str().unwrap(), fork.to_str().unwrap()],
    );
    h.commit(&fork, "theirs");
    let r = h.get(Some(&fork));
    assert!(r.ok, "{}", r.said);
    assert!(h.source().join("theirs").exists());
}

#[test]
fn only_a_source_with_nothing_of_your_own_is_removed() {
    // What is done in the source, and whether the source may still go.
    type Change = fn(&Home, &Path);
    let cases: [(&str, bool, Change); 9] = [
        ("nothing", true, |_, _| {}),
        ("built", true, |_, s| {
            fs::create_dir_all(s.join("target/release")).unwrap();
            fs::write(s.join("target/release/foil"), "").unwrap();
            fs::create_dir_all(s.join("helper/target")).unwrap();
            fs::write(s.join("helper/target/x"), "").unwrap();
        }),
        ("a new file", false, |_, s| {
            fs::write(s.join("notes"), "").unwrap();
        }),
        ("an ignored file", false, |_, s| {
            fs::write(s.join("my.log"), "").unwrap();
        }),
        ("a commit", false, |h, s| h.commit(s, "mine")),
        ("a commit on another branch", false, |h, s| {
            h.git(s, &["checkout", "-q", "-b", "idea"]);
            h.commit(s, "mine");
            h.git(s, &["checkout", "-q", "main"]);
        }),
        ("a stash", false, |h, s| {
            fs::write(s.join("one"), "mine").unwrap();
            h.git(s, &["stash", "-q"]);
        }),
        ("a worktree", false, |h, s| {
            let w = h.at("elsewhere");
            h.git(s, &["worktree", "add", "-q", w.to_str().unwrap()]);
        }),
        ("a git that cannot tell", false, |_, s| {
            fs::write(s.join(".git/HEAD"), "broken").unwrap();
        }),
    ];
    for (what, goes, change) in cases {
        let h = Home::new();
        h.can_build();
        let up = h.upstream();
        assert!(h.get(Some(&up)).ok);
        let src = h.source();
        change(&h, &src);
        let r = h.install(&["--uninstall", "--keep-data"], &[]);
        assert!(r.ok, "{what}: {}", r.said);
        assert_eq!(!src.exists(), goes, "{what}: {}", r.said);
        assert_eq!(r.said.contains("Kept Foil's source"), !goes, "{what}");
    }
}

#[test]
fn a_helper_behind_a_closed_folder_is_never_taken_for_gone() {
    // This sudo opens root's folder the way root can, and closes it again.
    let as_root = "dir=$HOME/../root/lib/foil\nchmod 755 \"$dir\"\n\"$@\"; r=$?\n[ ! -d \"$dir\" ] || chmod 000 \"$dir\"\nexit $r";
    let closed = |h: &Home, helper: &str| {
        program(&h.helper(), helper);
        mode(h.helper().parent().unwrap(), 0o000);
    };
    let open = |h: &Home| mode(h.helper().parent().unwrap(), 0o755);
    let foil = |h: &Home| h.at("home/.local/bin/foil");
    let gone = "[ \"$1\" = uninstall ] && rm \"$0\" && rmdir \"${0%/*}\"";

    // Removed: both go, and it says so.
    let h = Home::new();
    h.tool("sudo", as_root);
    program(&foil(&h), "exit 0");
    closed(&h, gone);
    let r = h.install(&["--uninstall", "--keep-data"], &[]);
    assert!(r.ok && r.said.contains("Foil is removed."), "{}", r.said);
    assert!(!h.helper().parent().unwrap().exists() && !foil(&h).exists());

    // No password: nothing goes, and it does not claim otherwise.
    let h = Home::new();
    h.tool("sudo", "exit 1");
    program(&foil(&h), "exit 0");
    closed(&h, gone);
    let r = h.install(&["--uninstall", "--keep-data"], &[]);
    assert!(!r.ok && !r.said.contains("Foil is removed."), "{}", r.said);
    assert!(foil(&h).exists(), "Foil stays, to try again with");
    let r = h.install(&["--remove-helper"], &[]);
    assert!(!r.ok && !r.said.contains("not installed"), "{}", r.said);
    open(&h);

    // The folder is closed and empty: it goes, and the rest with it.
    let h = Home::new();
    h.tool("sudo", as_root);
    closed(&h, gone);
    open(&h);
    fs::remove_file(h.helper()).unwrap();
    mode(h.helper().parent().unwrap(), 0o000);
    let r = h.install(&["--uninstall", "--keep-data"], &[]);
    assert!(r.ok && r.said.contains("Foil is removed."), "{}", r.said);

    // Not there at all: no password is asked.
    let h = Home::new();
    let r = h.install(&["--uninstall", "--keep-data"], &[]);
    assert!(r.ok, "{}", r.said);
    assert!(!h.at("home/sudo.log").exists());
}

#[test]
fn the_window_removes_foil_without_a_terminal() {
    let home = || {
        let h = Home::new();
        h.tool("sudo", "echo sudo >>\"$HOME/sudo.log\"; exit 1");
        program(&h.at("home/.local/bin/foil"), "exit 0");
        program(
            &h.helper(),
            "[ \"$1\" = uninstall ] && rm \"$0\" && rmdir \"${0%/*}\"",
        );
        for f in [
            ".config/foil/settings.json",
            ".local/state/foil/history.jsonl",
            ".local/share/foil/quarantine/index.json",
            ".local/share/foil/dbip-city-lite.mmdb",
        ] {
            let f = h.at("home").join(f);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, "x").unwrap();
        }
        h
    };
    let there = |h: &Home| {
        [
            ".config/foil",
            ".local/state/foil",
            ".local/share/foil/quarantine",
            ".local/share/foil/dbip-city-lite.mmdb",
        ]
        .map(|p| h.at("home").join(p).exists())
    };

    // Only what is named goes, and the desktop's prompt asks, not sudo.
    let h = home();
    h.tool("pkexec", "exec \"$@\"");
    let r = h.install(&["--uninstall", "--window", "--delete=history,map"], &[]);
    assert!(r.ok && r.said.contains("Foil is removed."), "{}", r.said);
    assert_eq!(there(&h), [true, false, true, false], "{}", r.said);
    assert!(!h.helper().exists() && !h.at("home/.local/bin/foil").exists());
    assert!(!h.at("home/sudo.log").exists());

    // Put away, or not to be shown: nothing goes, and the two are told apart.
    for code in [126, 127] {
        let h = home();
        h.tool("pkexec", &format!("exit {code}"));
        let r = h.install(&["--uninstall", "--window", "--delete=history,map"], &[]);
        assert_eq!(r.code, Some(code), "{}", r.said);
        assert_eq!(there(&h), [true; 4]);
        assert!(h.helper().exists() && h.at("home/.local/bin/foil").exists());
    }

    // Something stays behind: the window shows the last line on its own, so
    // that line names it.
    let h = home();
    h.tool("pkexec", "exec \"$@\"");
    program(&h.helper(), "exit 0");
    let r = h.install(&["--uninstall", "--window", "--keep-data"], &[]);
    assert_eq!(r.code, Some(1), "{}", r.said);
    assert!(
        r.said
            .contains("Foil is not fully removed. Still there: the firewall helper."),
        "{}",
        r.said
    );

    // A name it does not know deletes nothing at all.
    let h = home();
    for odd in [
        "--delete=",
        "--delete=home",
        "--delete=map,",
        "--delete=map history",
    ] {
        let r = h.install(&["--uninstall", odd], &[]);
        assert_eq!(r.code, Some(2), "{odd}: {}", r.said);
        assert_eq!(there(&h), [true; 4], "{odd}");
        assert!(h.helper().exists());
    }
}

#[test]
fn a_quarantine_you_put_elsewhere_goes_only_when_it_is_all_foils() {
    let h = Home::new();
    let q = h.at("home/held");
    let fill = || {
        fs::create_dir_all(&q).unwrap();
        for f in ["index.json", ".index.json.lock", "1798122949-bad.exe"] {
            fs::write(q.join(f), "").unwrap();
        }
    };
    let purge = |q: &Path| h.install(&["--uninstall", "--purge"], &[("FOIL_QUARANTINE_DIR", q)]);
    fill();
    let r = purge(&q);
    assert!(r.ok && !q.exists(), "{}", r.said);
    // Named from where you are, not from where the script goes.
    fill();
    let r = purge(Path::new("held"));
    assert!(r.ok && !q.exists(), "{}", r.said);
    // With anything else in it, it stays whole.
    for other in ["2024-report.pdf", "thesis.odt"] {
        fill();
        fs::write(q.join(other), "").unwrap();
        let r = purge(&q);
        assert!(r.ok && r.said.contains("other files too"), "{}", r.said);
        assert_eq!(fs::read_dir(&q).unwrap().count(), 4);
        fs::remove_file(q.join(other)).unwrap();
    }
}

#[test]
fn what_was_left_out_stays_out_at_the_next_install() {
    let h = Home::new();
    let choices = h.at("home/.config/foil/install-options");
    // Outside Foil's source nothing is installed, but the choice is kept.
    h.install(&["--no-build", "--no-map", "--no-bar"], &[]);
    assert_eq!(
        fs::read_to_string(&choices).unwrap(),
        "--no-map\n--no-bar\n"
    );
    // An update runs it with no options at all.
    let r = h.install(&["--no-build"], &[]);
    assert!(
        r.said
            .contains("Left out, as you chose before: --no-map --no-bar"),
        "{}",
        r.said
    );
    assert!(choices.exists());
    // Asking for the map forgets that one choice, and only that one.
    let r = h.install(&["--no-build", "--geoip"], &[]);
    assert!(
        r.said.contains("Left out, as you chose before: --no-bar"),
        "{}",
        r.said
    );
    assert_eq!(fs::read_to_string(&choices).unwrap(), "--no-bar\n");
    h.install(&["--no-build", "--defaults"], &[]);
    assert!(!choices.exists());
}

#[test]
fn a_computer_never_updated_is_told_to_update_first() {
    let h = Home::new();
    fs::remove_file(h.at("sync/extra.db")).unwrap();
    h.tool("pacman", "echo \"asked for: $*\"");
    fs::write(h.at("get"), include_bytes!("../bin/get")).unwrap();
    let mut c = h.command("script");
    c.args(["-qec", "cat ../get | bash", "/dev/null"]);
    let r = said(&piped(c, b""));
    assert!(!r.ok);
    assert!(r.said.contains("has to be updated first"), "{}", r.said);
    // Not half an update: pacman is not asked for anything.
    assert!(!r.said.contains("asked for"), "{}", r.said);
    assert!(!h.at("home/sudo.log").exists());
}
