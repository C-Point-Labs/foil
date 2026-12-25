//! Open ports the user marked as expected, and what well-known ones are.
//!
//! Stored in `$XDG_CONFIG_HOME/foil/expected.json` (directory 0700, file
//! 0600). A missing file means nothing is marked; an unreadable one is kept
//! as `expected.json.bak` (like `settings.json` and `folders.json`) and
//! nothing is marked.

use crate::net::Socket;
use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub fn config_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("FOIL_CONFIG_DIR") {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or(home.join(".config"))
        .join("foil")
}

pub fn path() -> PathBuf {
    config_dir().join("expected.json")
}

/// Stable identity of an open port: "tcp/5432/postgres". Sockets of other
/// users, whose program Foil cannot see, use "system".
pub fn key(s: &Socket) -> String {
    format!(
        "{}/{}/{}",
        s.proto.label().to_lowercase(),
        s.local_port,
        program(s)
    )
}

pub fn program(s: &Socket) -> String {
    s.process.clone().unwrap_or_else(|| "system".into())
}

pub fn load() -> BTreeSet<String> {
    load_from(&path())
}

pub fn load_from(path: &Path) -> BTreeSet<String> {
    load_checked(path).0
}

/// The marked ports and, when the file could not be read, a sentence that
/// says so. The unreadable file is kept as `expected.json.bak` instead of
/// being overwritten by the next change.
pub fn load_checked(path: &Path) -> (BTreeSet<String>, Option<String>) {
    #[derive(serde::Deserialize)]
    struct File {
        expected: BTreeSet<String>,
    }
    let Ok(bytes) = std::fs::read(path) else {
        return (BTreeSet::new(), None);
    };
    match serde_json::from_slice::<File>(&bytes) {
        Ok(f) => (f.expected, None),
        Err(_) => {
            let bak = path.with_extension("json.bak");
            let _ = std::fs::rename(path, &bak);
            (
                BTreeSet::new(),
                Some(format!(
                    "Your expected ports could not be read, so none are marked. The old file is kept as {}.",
                    bak.display()
                )),
            )
        }
    }
}

/// Mark or unmark `key`, and write the file atomically with private permissions.
pub fn set(path: &Path, key: &str, expected: bool) -> std::io::Result<BTreeSet<String>> {
    let mut set = load_from(path);
    if expected {
        set.insert(key.to_string());
    } else {
        set.remove(key);
    }
    write_private(
        path,
        &serde_json::to_vec_pretty(&serde_json::json!({ "expected": set }))?,
    )?;
    Ok(set)
}

/// Forget every port marked as expected.
pub fn clear(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Foil is being removed: this process writes nothing any more.
static CLOSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Stop writing (true) while Foil removes itself, so the window that shows
/// it does not put back a file or folder that just went; or go on (false),
/// when nothing was removed after all.
pub fn close(on: bool) {
    CLOSED.store(on, std::sync::atomic::Ordering::SeqCst);
}

/// An error once Foil is being removed: asked before anything is written.
pub fn open_to_write() -> std::io::Result<()> {
    if CLOSED.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(std::io::Error::other("Foil is being removed"));
    }
    Ok(())
}

/// Write `bytes` to `path` via a 0600 temporary file and rename, creating the
/// parent directory as 0700. The temporary name is unique per process and
/// call, so two threads writing the same file never share one.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    open_to_write()?;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let tmp = dir.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Hold an exclusive lock on `.<name>.lock` (0600, beside `path`) while `f`
/// runs, so read-modify-write steps from several threads or Foil processes
/// do not overwrite each other. Released when `f` returns. Not re-entrant:
/// `f` must not take the same lock again.
pub fn with_lock<R>(path: &Path, f: impl FnOnce() -> std::io::Result<R>) -> std::io::Result<R> {
    open_to_write()?;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(".lock");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join(name))?;
    lock.lock()?;
    let out = f();
    let _ = lock.unlock();
    out
}

/// One plain sentence about a well-known program or port; `None` when Foil
/// does not know it. A port alone is only used when the program is hidden
/// (another user's service), and the sentence says so.
pub fn hint(program: &str, port: u16) -> Option<String> {
    let by_program = match program {
        "sshd" | "sshd-session" => "sshd lets you log in to this machine from another one.",
        "cupsd" => "The printing service. It usually only needs to be reachable from this machine.",
        "avahi-daemon" => {
            "Avahi announces this machine on the local network so printers and shares can find it."
        }
        "systemd-resolve" | "systemd-resolved" => "The system's name resolver.",
        "dnsmasq" => "A small DNS and DHCP server, often started by libvirt or a hotspot.",
        "postgres" | "postmaster" => {
            "A database. Other devices on your network can reach its login."
        }
        "mysqld" | "mariadbd" => {
            "A MySQL/MariaDB database. Other devices on your network can reach its login."
        }
        "redis-server" => {
            "A Redis database. It often has no password, so it should not be open to the network."
        }
        "mongod" => "A MongoDB database. Other devices on your network can reach it.",
        "node" | "bun" | "deno" => {
            "A JavaScript program, often a development server. It is usually meant for this machine only."
        }
        "python" | "python3" => {
            "A Python program, often a development server. It is usually meant for this machine only."
        }
        "ruby" | "puma" | "rails" => {
            "A Ruby program, often a development server. It is usually meant for this machine only."
        }
        "php" | "php-fpm" => "A PHP program, often a development server.",
        "nginx" | "httpd" | "caddy" | "apache2" => "A web server.",
        "docker-proxy" => "Docker forwards this port to a container.",
        "syncthing" => "Syncthing, which keeps folders in sync between your devices.",
        "transmission-daemon"
        | "transmission-da"
        | "transmission-gtk"
        | "transmission-qt"
        | "qbittorrent"
        | "qbittorrent-nox"
        | "deluged" => "Used for torrents. It is open on purpose while it runs.",
        "kdeconnectd" | "gsconnect" => "KDE Connect, which pairs this machine with your phone.",
        "spotify" => "Spotify looks for other Spotify devices on your network.",
        "steam" => "Steam, for in-home streaming and downloads from other computers.",
        "ollama" => "Ollama, which runs language models. Anyone who can reach it can use them.",
        "rpcbind" => "rpcbind, used by NFS file sharing.",
        "smbd" | "nmbd" => "Samba, Windows file sharing.",
        "chronyd" => "chrony keeps the clock right.",
        "tailscaled" => "Tailscale, a private network between your own devices.",
        _ => "",
    };
    if !by_program.is_empty() {
        return Some(by_program.into());
    }
    if program != "system" {
        return None;
    }
    let usual = match port {
        22 => "sshd, remote login",
        53 => "a DNS server",
        67 | 68 => "DHCP",
        111 => "rpcbind, for NFS file sharing",
        123 => "time synchronisation",
        137..=139 | 445 => "Samba, Windows file sharing",
        631 => "printing (CUPS)",
        5353 => "Avahi/mDNS, local network discovery",
        5355 => "LLMNR, local name lookup",
        _ => return None,
    };
    Some(format!(
        "A system service; this port is normally {usual}. Foil cannot see which program holds it without root."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn persists_with_private_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("foil/expected.json");
        assert!(load_from(&p).is_empty(), "missing file is empty");
        set(&p, "tcp/22/sshd", true).unwrap();
        set(&p, "udp/51413/transmission", true).unwrap();
        let got = set(&p, "udp/51413/transmission", false).unwrap();
        assert_eq!(got.into_iter().collect::<Vec<_>>(), ["tcp/22/sshd"]);
        assert!(load_from(&p).contains("tcp/22/sshd"));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&p), 0o600);
        assert_eq!(mode(p.parent().unwrap()), 0o700);
    }

    #[test]
    fn corrupt_file_is_kept_as_bak_and_recoverable() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("expected.json");
        std::fs::write(&p, "{not json").unwrap();
        let (set_now, problem) = load_checked(&p);
        assert!(set_now.is_empty());
        assert!(problem.unwrap().contains("expected.json.bak"));
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("expected.json.bak")).unwrap(),
            "{not json",
            "the old file is kept, not overwritten"
        );
        set(&p, "tcp/3000/node", true).unwrap();
        assert_eq!(load_from(&p).len(), 1);
        assert_eq!(load_checked(&p).1, None);
    }

    #[test]
    fn threads_writing_one_file_never_clobber_each_others_temp_file() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("same.json");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let p = p.clone();
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        write_private(&p, format!("{i}").as_bytes()).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let left: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(
            left,
            vec![std::ffi::OsString::from("same.json")],
            "no temp files left"
        );
    }

    #[test]
    fn lock_serialises_read_modify_write() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("counter");
        std::fs::write(&p, "0").unwrap();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || {
                    for _ in 0..20 {
                        with_lock(&p, || {
                            let n: u32 = std::fs::read_to_string(&p)?.parse().unwrap();
                            write_private(&p, (n + 1).to_string().as_bytes())
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "160");
    }

    #[test]
    fn hints_never_guess() {
        assert!(hint("sshd", 2222).is_some());
        assert!(hint("mystery-daemon", 22).is_none(), "known program only");
        assert!(hint("system", 22).unwrap().contains("cannot see"));
        assert!(hint("system", 4444).is_none());
    }
}
