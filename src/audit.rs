//! The daemon's record of what was unlocked, read and written (section 11.2
//! of the spec). It never contains values.

use std::fs::{self, DirBuilder, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

const FILE_NAME: &str = "audit.jsonl";
const MAX_BYTES: u64 = 10 << 20;
/// How many files to keep, including the current one.
const FILES: usize = 5;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// An entry is at most this old when its file is rotated, and stays at most
/// `KEEP` longer: 90 days in all.
const ROTATE: Duration = Duration::from_secs(30 * DAY.as_secs());
const KEEP: Duration = Duration::from_secs(60 * DAY.as_secs());

/// What an entry is about.
#[derive(Debug, Default, Serialize)]
pub struct Subject {
    pub uri: Option<String>,
    /// The manifest that was approved, or whose grant was given or used.
    pub manifest: Option<String>,
}

#[derive(Debug, Serialize)]
struct Entry<'a> {
    ts: &'a str,
    event: &'a str,
    #[serde(flatten)]
    subject: &'a Subject,
    /// `ok`, or an error code.
    result: &'a str,
    latency_ms: Option<u64>,
    client_pid: Option<i32>,
}

/// Adds an entry for each subject. The result is that of the last one, and
/// those before it succeeded. Returns a warning if the log can't be written.
pub fn record(
    event: &str,
    subjects: &[Subject],
    result: &str,
    latency: Option<Duration>,
    client_pid: Option<i32>,
) -> Option<String> {
    let ts = timestamp(SystemTime::now());
    let entries = subjects.iter().enumerate().map(|(i, subject)| Entry {
        ts: &ts,
        event,
        subject,
        result: if i + 1 == subjects.len() {
            result
        } else {
            "ok"
        },
        latency_ms: latency.map(|t| t.as_millis() as u64),
        client_pid,
    });
    let entries: Vec<Entry> = entries.collect();
    let e = dir().and_then(|dir| append_to(&dir, &entries)).err()?;
    Some(format!("this could not be added to the audit log: {e}"))
}

/// Fails if an entry could not be added.
pub fn check() -> io::Result<()> {
    open(&dir()?).map(drop)
}

/// Rotates and removes old files. Called when the daemon starts.
pub fn tidy() -> io::Result<()> {
    tidy_in(&dir()?, SystemTime::now())
}

fn dir() -> io::Result<PathBuf> {
    crate::config::state_dir().map_err(io::Error::other)
}

fn open(dir: &Path) -> io::Result<File> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let mut options = File::options();
    options.create(true).append(true).mode(0o600);
    options.open(dir.join(FILE_NAME))
}

fn append_to(dir: &Path, entries: &[Entry]) -> io::Result<()> {
    let mut lines = Vec::new();
    for entry in entries {
        serde_json::to_writer(&mut lines, entry)?;
        lines.push(b'\n');
    }
    let mut file = open(dir)?;
    if file.metadata()?.len() + lines.len() as u64 > MAX_BYTES {
        rotate(dir)?;
        file = open(dir)?;
    }
    file.write_all(&lines)
}

fn numbered(dir: &Path, n: usize) -> PathBuf {
    match n {
        0 => dir.join(FILE_NAME),
        n => dir.join(format!("{FILE_NAME}.{n}")),
    }
}

/// Moves each file up by one. The last is replaced.
fn rotate(dir: &Path) -> io::Result<()> {
    for n in (1..FILES).rev() {
        ignore_missing(fs::rename(numbered(dir, n - 1), numbered(dir, n)))?;
    }
    Ok(())
}

fn tidy_in(dir: &Path, now: SystemTime) -> io::Result<()> {
    for n in 1..FILES {
        let path = numbered(dir, n);
        let Ok(changed) = path.metadata().and_then(|m| m.modified()) else {
            continue;
        };
        if now.duration_since(changed).is_ok_and(|age| age > KEEP) {
            ignore_missing(fs::remove_file(path))?;
        }
    }
    let file = match File::open(numbered(dir, 0)) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        file => file?,
    };
    let mut first = String::new();
    BufReader::new(file).read_line(&mut first)?;
    let first: serde_json::Value = serde_json::from_str(&first).unwrap_or_default();
    // Times in this format sort as text.
    let is_old = |ts: &str| ts < timestamp(now - ROTATE).as_str();
    if first["ts"].as_str().is_some_and(is_old) {
        rotate(dir)?;
    }
    Ok(())
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// UTC, to the second, such as `2026-12-30T18:24:01Z`.
fn timestamp(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (days, second) = (seconds / DAY.as_secs(), seconds % DAY.as_secs());
    // Count from 1 March of year 0, so that leap days end each cycle. This is
    // the usual conversion from days to a Gregorian date.
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = era * 400 + year + u64::from(month <= 2);
    let (hour, minute, second) = (second / 3600, second / 60 % 60, second % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn add(dir: &Path, time: SystemTime) {
        let entry = Entry {
            ts: &timestamp(time),
            event: "get",
            subject: &Subject::default(),
            result: "ok",
            latency_ms: Some(1),
            client_pid: Some(2),
        };
        append_to(dir, &[entry]).unwrap();
    }

    fn names(dir: &Path) -> Vec<String> {
        let files = fs::read_dir(dir).unwrap();
        let mut names: Vec<String> = files
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn times_are_utc() {
        for (seconds, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_799, "2000-02-29T23:59:59Z"),
            (1_798_655_041, "2026-12-30T18:24:01Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(timestamp(at(seconds)), expected);
        }
    }

    #[test]
    fn full_files_are_rotated_and_only_five_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        for _ in 0..7 {
            add(dir.path(), at(0));
            let file = File::options()
                .write(true)
                .open(numbered(dir.path(), 0))
                .unwrap();
            file.set_len(MAX_BYTES).unwrap();
        }
        let expected = ["", ".1", ".2", ".3", ".4"].map(|n| format!("{FILE_NAME}{n}"));
        assert_eq!(names(dir.path()), expected);
    }

    #[test]
    fn old_entries_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        add(dir.path(), now - 29 * DAY);
        tidy_in(dir.path(), now).unwrap();
        assert_eq!(names(dir.path()), [FILE_NAME]);
        tidy_in(dir.path(), now + 2 * DAY).unwrap();
        assert_eq!(names(dir.path()), [format!("{FILE_NAME}.1")]);
        tidy_in(dir.path(), now + 59 * DAY).unwrap();
        assert_eq!(names(dir.path()).len(), 1);
        tidy_in(dir.path(), now + 61 * DAY).unwrap();
        assert!(names(dir.path()).is_empty());
    }
}
