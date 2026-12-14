//! Virus scanning with ClamAV.
//!
//! Foil runs as the logged-in user and never needs root: it uses the clamd
//! daemon (`clamdscan --fdpass`) when it is running, and falls back to the
//! standalone `clamscan` otherwise.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub path: String,
    pub signature: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub quarantined: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Clean,
    Infected,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Unix seconds.
    pub time: u64,
    pub paths: Vec<String>,
    pub engine: String,
    pub outcome: Outcome,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// The clamd daemon, via `clamdscan --fdpass`. Fast: signatures stay loaded.
    Daemon,
    /// Standalone `clamscan`. Slower: loads signatures every run.
    Standalone,
}

impl Engine {
    pub fn label(self) -> &'static str {
        match self {
            Engine::Daemon => "clamd",
            Engine::Standalone => "clamscan",
        }
    }
}

/// Which engine is usable right now, if any.
pub fn detect_engine() -> Option<Engine> {
    if which("clamdscan").is_some() && clamd_socket().is_some_and(|s| s.exists()) {
        Some(Engine::Daemon)
    } else if which("clamscan").is_some() {
        Some(Engine::Standalone)
    } else {
        None
    }
}

/// The clamd socket from `clamd.conf`.
pub fn clamd_socket() -> Option<PathBuf> {
    let conf = std::env::var("FOIL_CLAMD_CONF").unwrap_or_else(|_| "/etc/clamav/clamd.conf".into());
    let text = std::fs::read_to_string(conf).ok()?;
    parse_local_socket(&text)
}

pub fn parse_local_socket(conf: &str) -> Option<PathBuf> {
    conf.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| {
            l.strip_prefix("LocalSocket")
                .filter(|r| r.starts_with(char::is_whitespace))
        })
        .map(|r| PathBuf::from(r.trim()))
}

pub fn which(program: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")?
        .to_str()?
        .split(':')
        .map(|d| Path::new(d).join(program))
        .find(|p| p.is_file())
}

/// Folders scanned by "Scan now": where downloads and autostarted code live.
pub fn default_targets(home: &Path) -> Vec<PathBuf> {
    [
        "Downloads",
        "Documents",
        "Desktop",
        ".local/bin",
        ".config/autostart",
        ".local/share/applications",
    ]
    .iter()
    .map(|p| home.join(p))
    .filter(|p| p.exists())
    .collect()
}

/// The command line for a scan. Arguments are passed directly, never via a shell.
pub fn command_for(engine: Engine, targets: &[PathBuf]) -> Command {
    let mut cmd = match engine {
        Engine::Daemon => {
            let mut c = Command::new("clamdscan");
            c.args(["--fdpass", "--multiscan", "--infected", "--no-summary"]);
            c
        }
        Engine::Standalone => {
            let mut c = Command::new("clamscan");
            c.args([
                "--recursive",
                "--infected",
                "--no-summary",
                "--max-filesize=100M",
                "--max-scansize=400M",
            ]);
            c
        }
    };
    cmd.arg("--");
    cmd.args(targets);
    cmd
}

/// Parse clamscan/clamdscan output into findings and error lines.
pub fn parse_output(stdout: &str, stderr: &str) -> (Vec<Finding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut errors = Vec::new();
    for line in stdout.lines().chain(stderr.lines()) {
        let line = line.trim();
        if let Some(rest) = line.strip_suffix(" FOUND")
            && let Some((path, sig)) = rest.rsplit_once(": ")
        {
            if !findings
                .iter()
                .any(|f: &Finding| f.path == path && f.signature == sig)
            {
                findings.push(Finding {
                    path: path.to_string(),
                    signature: sig.to_string(),
                    sha256: None,
                    size: None,
                    quarantined: false,
                });
            }
            continue;
        }
        if line.ends_with(" ERROR") || line.starts_with("ERROR") || line.starts_with("WARNING") {
            errors.push(line.to_string());
        }
    }
    (findings, errors)
}

/// Run a scan synchronously (call from a worker thread).
pub fn run(targets: &[PathBuf]) -> ScanReport {
    let started = std::time::Instant::now();
    let paths = targets.iter().map(|p| p.display().to_string()).collect();
    let Some(engine) = detect_engine() else {
        return ScanReport {
            time: now(),
            paths,
            engine: "none".into(),
            outcome: Outcome::Failed,
            findings: vec![],
            errors: vec!["ClamAV is not installed (pacman -S clamav)".into()],
            duration_ms: 0,
        };
    };
    let output = command_for(engine, targets).output();
    let duration_ms = started.elapsed().as_millis() as u64;
    let (mut findings, mut errors, code) = match output {
        Ok(o) => {
            let (f, e) = parse_output(
                &String::from_utf8_lossy(&o.stdout),
                &String::from_utf8_lossy(&o.stderr),
            );
            (f, e, o.status.code())
        }
        Err(e) => (vec![], vec![format!("{}: {e}", engine.label())], None),
    };
    for f in &mut findings {
        if let Ok(meta) = std::fs::metadata(&f.path) {
            f.size = Some(meta.len());
        }
        f.sha256 = sha256_file(Path::new(&f.path));
    }
    let outcome = if !findings.is_empty() {
        Outcome::Infected
    } else if code == Some(0) {
        Outcome::Clean
    } else if code == Some(2) && errors.is_empty() {
        errors.push(format!("{} exited with an error", engine.label()));
        Outcome::Failed
    } else if code == Some(2) || code.is_none() {
        Outcome::Failed
    } else {
        Outcome::Clean
    };
    ScanReport {
        time: now(),
        paths,
        engine: engine.label().into(),
        outcome,
        findings,
        errors,
        duration_ms,
    }
}

/// SHA-256 via coreutils, so Foil needs no crypto dependency.
pub fn sha256_file(path: &Path) -> Option<String> {
    let out = Command::new("sha256sum")
        .arg("--")
        .arg(path)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let hash = text.split_whitespace().next()?;
    (out.status.success() && hash.len() == 64).then(|| hash.to_string())
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Age of the newest signature database, or None if there are none.
pub fn signature_age() -> Option<Duration> {
    let dir = std::env::var("FOIL_CLAMAV_DB").unwrap_or_else(|_| "/var/lib/clamav".into());
    ["daily.cld", "daily.cvd", "main.cld", "main.cvd"]
        .iter()
        .filter_map(|f| {
            std::fs::metadata(Path::new(&dir).join(f))
                .ok()?
                .modified()
                .ok()
        })
        .max()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
}

// ---------------------------------------------------------------- state

fn state_dir() -> PathBuf {
    if let Ok(d) = std::env::var("FOIL_STATE_DIR") {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or(home.join(".local/state"))
        .join("foil")
}

pub fn save_report(report: &ScanReport) -> std::io::Result<()> {
    let dir = state_dir();
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join("last-scan.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(report)?)?;
    std::fs::rename(tmp, dir.join("last-scan.json"))
}

pub fn load_report() -> Option<ScanReport> {
    serde_json::from_slice(&std::fs::read(state_dir().join("last-scan.json")).ok()?).ok()
}

/// Move a detected file into Foil's quarantine (owned by the user, mode 0400,
/// in a 0700 directory). Returns the new location.
pub fn quarantine(path: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::other(
            "only regular files can be quarantined",
        ));
    }
    let dir = std::env::var_os("FOIL_QUARANTINE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_default();
            home.join(".local/share/foil/quarantine")
        });
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".into());
    let dest = dir.join(format!("{}-{}", now(), name));
    // Strip execute and write bits before moving, so it is never runnable.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))?;
    if std::fs::rename(path, &dest).is_err() {
        // Different filesystem: copy then remove.
        std::fs::copy(path, &dest)?;
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o400))?;
        std::fs::remove_file(path)?;
    }
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_findings_and_errors() {
        let out = "/home/me/Downloads/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n\
                   /home/me/Downloads/odd: name.txt: Eicar-Signature FOUND\n\
                   /home/me/Downloads/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n";
        let err = "/root/x: Permission denied. ERROR\nWARNING: something\n";
        let (f, e) = parse_output(out, err);
        assert_eq!(f.len(), 2, "duplicates are merged");
        assert_eq!(f[0].path, "/home/me/Downloads/eicar.com");
        assert_eq!(f[0].signature, "Win.Test.EICAR_HDB-1");
        assert_eq!(
            f[1].path, "/home/me/Downloads/odd: name.txt",
            "colons in names survive"
        );
        assert_eq!(e.len(), 2);
    }

    #[test]
    fn clean_output_has_no_findings() {
        let (f, e) = parse_output("", "");
        assert!(f.is_empty() && e.is_empty());
    }

    #[test]
    fn reads_local_socket() {
        let conf =
            "# LocalSocket /nope\nLocalSocketGroup clamav\nLocalSocket /run/clamav/clamd.ctl\n";
        assert_eq!(
            parse_local_socket(conf),
            Some(PathBuf::from("/run/clamav/clamd.ctl"))
        );
        assert_eq!(parse_local_socket("#LocalSocket /x\n"), None);
    }

    #[test]
    fn command_never_uses_a_shell_and_ends_options() {
        let cmd = command_for(
            Engine::Daemon,
            &[PathBuf::from("-rf"), PathBuf::from("/tmp/a b")],
        );
        assert_eq!(cmd.get_program(), "clamdscan");
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(args.contains(&"--fdpass".to_string()));
        let dashdash = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(&args[dashdash + 1..], ["-rf", "/tmp/a b"]);
    }

    #[test]
    fn default_targets_only_existing() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join("Downloads")).unwrap();
        assert_eq!(
            default_targets(home.path()),
            vec![home.path().join("Downloads")]
        );
    }

    #[test]
    fn quarantine_moves_and_locks_file() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let q = tmp.path().join("q");
        let f = tmp.path().join("bad.sh");
        std::fs::write(&f, "echo hi").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        unsafe { std::env::set_var("FOIL_QUARANTINE_DIR", &q) };
        let dest = quarantine(&f).unwrap();
        unsafe { std::env::remove_var("FOIL_QUARANTINE_DIR") };
        assert!(!f.exists());
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(
            std::fs::metadata(&q).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn quarantine_refuses_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
        assert!(quarantine(&link).is_err());
    }

    #[test]
    fn report_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("FOIL_STATE_DIR", tmp.path()) };
        let r = ScanReport {
            time: 1,
            paths: vec!["/x".into()],
            engine: "clamd".into(),
            outcome: Outcome::Clean,
            findings: vec![],
            errors: vec![],
            duration_ms: 5,
        };
        save_report(&r).unwrap();
        let back = load_report();
        unsafe { std::env::remove_var("FOIL_STATE_DIR") };
        assert_eq!(back, Some(r));
    }
}
