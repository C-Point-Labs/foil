//! Putting the helper in place, and taking it away again.
//!
//! `foil-helper install` (as root) copies this very program to a root-owned
//! place, writes the polkit policy that words the password prompts, and
//! enables the start-up unit that ends "until restart" blocks. Everything it
//! writes is compiled into the program; nothing comes from outside.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

pub const BIN: &str = "/usr/local/lib/foil/foil-helper";
const POLICY: &str = "/usr/share/polkit-1/actions/com.cpointlabs.Foil.helper.policy";
const UNIT: &str = "/etc/systemd/system/foil-expire.service";
const UNIT_NAME: &str = "foil-expire.service";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

const POLICY_TEXT: &str = include_str!("../data/com.cpointlabs.Foil.helper.policy");
const UNIT_TEXT: &str = include_str!("../data/foil-expire.service");

/// The files `install` writes, for the dry run.
pub fn files() -> [&'static str; 3] {
    [BIN, POLICY, UNIT]
}

pub fn install() -> Result<(), String> {
    let me = std::env::current_exe().map_err(|e| format!("Cannot find this program: {e}."))?;
    let program = fs::read(&me).map_err(|e| format!("Cannot read this program: {e}."))?;
    let bin = Path::new(BIN);
    if let Some(dir) = bin.parent() {
        own_folder(dir)?;
    }
    put(bin, &program, 0o755)?;
    put(Path::new(POLICY), POLICY_TEXT.as_bytes(), 0o644)?;
    put(Path::new(UNIT), UNIT_TEXT.as_bytes(), 0o644)?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", UNIT_NAME])
}

pub fn uninstall() -> Result<(), String> {
    let _ = systemctl(&["disable", UNIT_NAME]);
    for file in files() {
        match fs::remove_file(file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Could not remove {file}: {e}.")),
        }
    }
    let _ = fs::remove_dir("/usr/local/lib/foil");
    systemctl(&["daemon-reload"])
}

/// Foil's own folder, which everyone may look into: Foil runs as the user
/// and has to find the helper there. The umask of whoever runs this must
/// not decide that, and a folder an older helper made too closed is opened.
fn own_folder(dir: &Path) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("Could not set up {}: {e}.", dir.display());
    let missing: Vec<&Path> = dir.ancestors().take_while(|d| !d.exists()).collect();
    fs::create_dir_all(dir).map_err(fail)?;
    // The folders above it only when they were made here just now.
    for made in missing.into_iter().chain([dir]) {
        fs::set_permissions(made, fs::Permissions::from_mode(0o755)).map_err(fail)?;
    }
    Ok(())
}

/// Write a file whole or not at all: a new file beside it, then a rename.
/// The new file is created fresh (never through a link someone left there).
fn put(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("Could not write {}: {e}.", path.display());
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no folder.", path.display()))?;
    fs::create_dir_all(dir).map_err(fail)?;
    let tmp = path.with_extension("foil-new");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(fail)?;
    f.write_all(bytes).map_err(fail)?;
    // The mode above is cut by the umask; set it exactly.
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(fail)?;
    f.sync_all().map_err(fail)?;
    fs::rename(&tmp, path).map_err(fail)
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let ok = Command::new(SYSTEMCTL)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if ok {
        Ok(())
    } else {
        Err(format!("systemctl {} did not work.", args.join(" ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_names_every_request_and_only_the_installed_helper() {
        for verb in [
            "block-address",
            "block-port",
            "remove",
            "remove-all",
            "firewall-on",
            "set-up-scanner",
            "update-signatures",
            "install-firewall",
            "uninstall",
        ] {
            assert!(
                POLICY_TEXT.contains(&format!("exec.argv1\">{verb}</annotate>")),
                "{verb}"
            );
        }
        assert_eq!(POLICY_TEXT.matches("exec.path\">").count(), 9);
        assert_eq!(
            POLICY_TEXT
                .matches(&format!("exec.path\">{BIN}</annotate>"))
                .count(),
            9
        );
        // The password is asked every time, at this computer's own screen.
        assert_eq!(
            POLICY_TEXT
                .matches("<allow_active>auth_admin</allow_active>")
                .count(),
            9
        );
        // Every software request is a policy action of its own.
        for job in crate::software::Job::ALL {
            assert!(
                POLICY_TEXT.contains(&format!("com.cpointlabs.Foil.{}\"", job.verb())),
                "{job:?}"
            );
        }
        assert!(!POLICY_TEXT.contains("auth_admin_keep") && !POLICY_TEXT.contains(">yes<"));
        assert!(UNIT_TEXT.contains(&format!("ExecStart={BIN} expire\n")));
    }

    #[test]
    fn a_file_is_replaced_whole_with_the_exact_mode() {
        let dir = tempfile_dir();
        let path = dir.join("sub/helper");
        put(&path, b"one", 0o755).unwrap();
        put(&path, b"two", 0o755).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!path.with_extension("foil-new").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn everyone_can_look_into_the_helpers_folder_whatever_the_umask() {
        let root = std::env::temp_dir().join(format!("foil-helper-folder-{}", std::process::id()));
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let set = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        fs::create_dir_all(&root).unwrap();
        set(&root, 0o700);
        let dir = root.join("lib/foil");
        own_folder(&dir).unwrap();
        assert_eq!(mode(&dir), 0o755);
        assert_eq!(mode(&root.join("lib")), 0o755);
        assert_eq!(mode(&root), 0o700, "a folder that was there stays as it is");
        // What an older helper left behind under umask 077 is repaired, and
        // so is one that others could write to.
        for wrong in [0o700, 0o777] {
            set(&dir, wrong);
            own_folder(&dir).unwrap();
            assert_eq!(mode(&dir), 0o755);
        }
        fs::remove_dir_all(root).unwrap();
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("foil-helper-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
