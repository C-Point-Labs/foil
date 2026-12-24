//! A pause of the background watch's checks: for a game, or anything else
//! that wants the whole computer.
//!
//! A switch: paused until the user resumes, also after a restart. It is one
//! small file, `$XDG_STATE_HOME/foil/pause.json` (0600), that says since
//! when. The watch follows it: it stops the check under way, starts none
//! while the file is there, and then checks what came in meanwhile, so
//! nothing slips past. The look at the network and the running programs,
//! once a minute, goes on: it costs next to nothing.

use crate::scan;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Pause {
    /// Seconds since 1970.
    since: u64,
}

pub fn path() -> PathBuf {
    scan::state_dir().join("pause.json")
}

/// A file that makes no sense is no pause: Foil then checks.
fn read(path: &Path) -> Option<u64> {
    let p: Pause = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    Some(p.since)
}

/// Since when the checks are paused; `None` when they are not.
pub fn since() -> Option<u64> {
    read(&path())
}

/// Pause from now on. True when it was not paused yet.
pub fn begin() -> Result<bool, String> {
    if since().is_some() {
        return Ok(false);
    }
    let bytes = serde_json::to_vec(&Pause { since: scan::now() }).map_err(|e| e.to_string())?;
    crate::expected::write_private(&path(), &bytes)
        .map_err(|e| format!("Could not pause the background watch: {e}"))?;
    Ok(true)
}

/// End the pause. True when there was one.
pub fn end() -> Result<bool, String> {
    let was = since().is_some();
    match std::fs::remove_file(path()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("Could not end the pause: {e}"))
        }
        _ => Ok(was),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pause_lasts_until_its_file_goes_and_a_strange_file_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("pause.json");
        assert_eq!(read(&p), None);
        std::fs::write(&p, serde_json::to_vec(&Pause { since: 1000 }).unwrap()).unwrap();
        assert_eq!(read(&p), Some(1000));
        std::fs::write(&p, "for ever").unwrap();
        assert_eq!(read(&p), None);
        std::fs::remove_file(&p).unwrap();
        assert_eq!(read(&p), None);
    }
}
