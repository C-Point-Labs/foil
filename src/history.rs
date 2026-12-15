//! The last 24 hours, as Foil saw them while it ran.
//!
//! An append-only JSON-lines file, `$XDG_STATE_HOME/foil/history.jsonl`
//! (directory 0700, file 0600). Each line is one record; unreadable lines
//! are dropped. Records older than the kept window are pruned when writing.

use crate::model::{ScanEvent, Timeline};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const WINDOW_SECS: u64 = 24 * 3600;
pub const BUCKET_SECS: u64 = 360;
/// At most one connection sample per this many seconds.
const SAMPLE_EVERY: u64 = 60;
/// An open port is re-recorded this often, so a run of sightings with gaps
/// no longer than `PORT_GAP` counts as "open the whole time".
const PORT_REFRESH: u64 = 3600;
const PORT_GAP: u64 = 2 * PORT_REFRESH;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "lowercase")]
pub enum Record {
    /// Established connections to the internet at time `t`.
    Conn { t: u64, n: u32 },
    /// An open port was seen at time `t`.
    Port { t: u64, key: String },
    /// A scan finished at time `t`.
    Scan {
        t: u64,
        files: u64,
        ms: u64,
        threats: usize,
    },
    /// Foil noticed signatures dated `at` (modification time), at time `t`.
    Sig { t: u64, at: u64 },
}

impl Record {
    fn t(&self) -> u64 {
        match self {
            Record::Conn { t, .. }
            | Record::Port { t, .. }
            | Record::Scan { t, .. }
            | Record::Sig { t, .. } => *t,
        }
    }
}

pub struct History {
    path: PathBuf,
    records: Vec<Record>,
}

pub fn default_path() -> PathBuf {
    if let Ok(d) = std::env::var("FOIL_STATE_DIR") {
        return PathBuf::from(d).join("history.jsonl");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or(home.join(".local/state"))
        .join("foil/history.jsonl")
}

impl History {
    pub fn open_default() -> History {
        History::open(default_path())
    }

    pub fn open(path: PathBuf) -> History {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut records: Vec<Record> = text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        records.sort_by_key(Record::t);
        let h = History { path, records };
        // A torn or foreign line would corrupt the next append: rewrite clean.
        if text.lines().count() != h.records.len() || (!text.is_empty() && !text.ends_with('\n')) {
            let _ = h.rewrite();
        }
        h
    }

    #[cfg(test)]
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    fn append(&mut self, r: Record, now: u64) -> std::io::Result<()> {
        let mut line = serde_json::to_string(&r)?;
        line.push('\n');
        self.records.push(r);
        let cutoff = now.saturating_sub(WINDOW_SECS);
        if self.records.first().is_some_and(|r| r.t() < cutoff) {
            self.records.retain(|r| r.t() >= cutoff);
            return self.rewrite();
        }
        create_dir(&self.path)?;
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)?
            .write_all(line.as_bytes())
    }

    fn rewrite(&self) -> std::io::Result<()> {
        let mut text = String::new();
        for r in &self.records {
            text.push_str(&serde_json::to_string(r)?);
            text.push('\n');
        }
        crate::expected::write_private(&self.path, text.as_bytes())
    }

    /// Record the connection count, at most once a minute.
    pub fn record_connections(&mut self, now: u64, n: usize) -> std::io::Result<()> {
        let last = self.records.iter().rev().find_map(|r| match r {
            Record::Conn { t, .. } => Some(*t),
            _ => None,
        });
        if last.is_some_and(|t| now < t + SAMPLE_EVERY) {
            return Ok(());
        }
        self.append(
            Record::Conn {
                t: now,
                n: n.min(u32::MAX as usize) as u32,
            },
            now,
        )
    }

    /// Record the open ports seen now (re-recorded hourly).
    pub fn record_ports(&mut self, now: u64, keys: &[String]) -> std::io::Result<()> {
        for key in keys {
            let last = self.port_sightings(key).last().copied();
            if last.is_none_or(|t| now >= t + PORT_REFRESH) {
                self.append(
                    Record::Port {
                        t: now,
                        key: key.clone(),
                    },
                    now,
                )?;
            }
        }
        Ok(())
    }

    fn port_sightings(&self, key: &str) -> Vec<u64> {
        self.records
            .iter()
            .filter_map(|r| match r {
                Record::Port { t, key: k } if k == key => Some(*t),
                _ => None,
            })
            .collect()
    }

    /// Seconds since Foil first saw `key` open, within the kept history:
    /// the start of the latest run of sightings without long gaps.
    pub fn open_for(&self, key: &str, now: u64) -> u64 {
        let seen = self.port_sightings(key);
        let Some(&last) = seen.last() else {
            return 0;
        };
        let mut first = last;
        for &t in seen.iter().rev().skip(1) {
            if first - t > PORT_GAP {
                break;
            }
            first = t;
        }
        now.saturating_sub(first).min(WINDOW_SECS)
    }

    pub fn record_scan(
        &mut self,
        now: u64,
        files: u64,
        ms: u64,
        threats: usize,
    ) -> std::io::Result<()> {
        self.append(
            Record::Scan {
                t: now,
                files,
                ms,
                threats,
            },
            now,
        )
    }

    /// Note the signatures' modification time when it changed.
    pub fn record_signatures(&mut self, now: u64, at: u64) -> std::io::Result<()> {
        let known = self
            .records
            .iter()
            .any(|r| matches!(r, Record::Sig { at: a, .. } if *a == at));
        if known {
            return Ok(());
        }
        self.append(Record::Sig { t: now, at }, now)
    }

    /// The last 24 hours in `BUCKET_SECS` buckets ending at `now`.
    pub fn timeline(&self, now: u64) -> Timeline {
        let n = (WINDOW_SECS / BUCKET_SECS) as usize;
        let start = now.saturating_sub(WINDOW_SECS);
        let mut connections: Vec<Option<u32>> = vec![None; n];
        let mut scans = Vec::new();
        let mut signature_updates = Vec::new();
        for r in &self.records {
            match r {
                Record::Conn { t, n: c } if *t > start && *t <= now => {
                    let i = (((*t - start - 1) / BUCKET_SECS) as usize).min(n - 1);
                    connections[i] = Some(connections[i].map_or(*c, |v| v.max(*c)));
                }
                Record::Scan {
                    t,
                    files,
                    ms,
                    threats,
                } if *t >= start && *t <= now => scans.push(ScanEvent {
                    ago_secs: now - t,
                    files: *files,
                    took_ms: *ms,
                    threats: *threats,
                }),
                Record::Sig { at, .. } if *at >= start && *at <= now => {
                    signature_updates.push(now - at)
                }
                _ => {}
            }
        }
        Timeline {
            bucket_secs: BUCKET_SECS,
            connections,
            scans,
            signature_updates,
        }
    }
}

fn create_dir(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(dir) => std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const NOW: u64 = 1_800_000_000;

    fn fresh() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("state/history.jsonl");
        (tmp, p)
    }

    #[test]
    fn gaps_are_none_and_buckets_keep_the_peak() {
        let (_t, p) = fresh();
        let mut h = History::open(p.clone());
        h.record_connections(NOW - 3000, 10).unwrap();
        h.record_connections(NOW - 2990, 99).unwrap(); // throttled
        h.record_connections(NOW - 2900, 30).unwrap();
        h.record_connections(NOW - 10, 7).unwrap();
        let tl = History::open(p).timeline(NOW);
        assert_eq!(tl.connections.len(), 240);
        assert_eq!(tl.connections[239], Some(7));
        let older = 240 - 1 - (3000 / BUCKET_SECS) as usize;
        assert_eq!(tl.connections[older], Some(30));
        assert_eq!(tl.connections.iter().flatten().count(), 2);
        assert_eq!(tl.connections[0], None);
    }

    #[test]
    fn prunes_old_records_on_write() {
        let (_t, p) = fresh();
        let mut h = History::open(p.clone());
        h.record_scan(NOW - WINDOW_SECS - 100, 5, 1, 0).unwrap();
        h.record_signatures(NOW - WINDOW_SECS - 50, NOW - WINDOW_SECS - 60)
            .unwrap();
        h.record_scan(NOW, 7, 2, 1).unwrap();
        let back = History::open(p.clone());
        assert_eq!(back.records().len(), 1);
        let tl = back.timeline(NOW);
        assert_eq!(tl.scans.len(), 1);
        assert_eq!(tl.scans[0].files, 7);
        assert!(tl.signature_updates.is_empty());
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(p.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn survives_corruption() {
        let (_t, p) = fresh();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(
            &p,
            format!(
                "garbage\n{{\"k\":\"conn\",\"t\":{},\"n\":4}}\n{{\"k\":\"sc",
                NOW - 5
            ),
        )
        .unwrap();
        let mut h = History::open(p.clone());
        assert_eq!(h.records().len(), 1);
        h.record_signatures(NOW, NOW - 600).unwrap();
        h.record_signatures(NOW + 1, NOW - 600).unwrap(); // same update, once
        let back = History::open(p);
        assert_eq!(back.records().len(), 2);
        assert_eq!(back.timeline(NOW).signature_updates, vec![600]);
    }

    #[test]
    fn ports_first_seen_across_refreshes() {
        let (_t, p) = fresh();
        let mut h = History::open(p);
        let k = vec!["tcp/22/sshd".to_string()];
        let mut t = NOW - 30 * 3600;
        while t <= NOW {
            h.record_ports(t, &k).unwrap();
            t += 600;
        }
        assert_eq!(
            h.open_for("tcp/22/sshd", NOW),
            WINDOW_SECS,
            "capped at the window"
        );
        assert_eq!(h.open_for("tcp/80/nginx", NOW), 0);
        // Closed for a long while, then seen again: counts from the return.
        h.record_ports(NOW + 5 * 3600, &k).unwrap();
        assert_eq!(h.open_for("tcp/22/sshd", NOW + 5 * 3600 + 60), 60);
    }
}
