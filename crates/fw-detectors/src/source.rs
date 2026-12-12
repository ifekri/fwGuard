//! Safe, bounded log ingestion sources (`journald`, allowlisted file tailer, fixtures).
//!
//! Security properties (`docs/08-DETECTION.md`):
//! - Allowlisted file paths (`/var/log/auth.log`, `/var/log/secure`) with
//!   explicit symlink rejection (`symlink_metadata`).
//! - Durable `(inode, byte_offset)` or `journald` cursor tracking so restarts
//!   never replay historic logs and logrotate/truncation is handled cleanly.
//! - Bounded line length (`MAX_LOG_LINE_BYTES = 4096`) and bounded batch size.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use fw_core::error::{ErrorCode, FwError};
use fw_platform::runner::CommandRunner;
use serde::{Deserialize, Serialize};

/// Allowlisted system authentication log paths for production file tailing.
pub const ALLOWED_LOG_PATHS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];
/// Pinned absolute paths for `journalctl`.
pub const JOURNALCTL_PATHS: &[&str] = &["/usr/bin/journalctl", "/bin/journalctl"];
/// Maximum bytes read for a single log line.
pub const MAX_LOG_LINE_BYTES: usize = 4096;
/// Maximum lines returned in a single poll batch to bound CPU and memory.
pub const MAX_BATCH_LINES: usize = 512;

/// Durable position marker persisted across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LogCursor {
    /// Journald opaque cursor string.
    Journald { cursor: String },
    /// Regular file identity + byte offset (inode is 0 on platforms without inodes).
    File { inode: u64, offset: u64 },
}

/// One raw log line tagged with its provenance source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLogRecord {
    /// Provenance label (e.g. `"journald"`, `"file:/var/log/auth.log"`, `"fixture"`).
    pub origin_source: String,
    /// Raw single line (bounded to [`MAX_LOG_LINE_BYTES`]).
    pub line: String,
}

/// Output of one bounded poll cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogBatch {
    /// Newly read log lines.
    pub records: Vec<RawLogRecord>,
    /// Updated durable cursor, if advanced.
    pub next_cursor: Option<LogCursor>,
    /// True if log rotation/truncation or journal gap occurred.
    pub gap_detected: bool,
}

/// Injectable read-only log source boundary.
pub trait LogSource: Send {
    /// Poll up to `max_lines` (capped at [`MAX_BATCH_LINES`]) new lines.
    fn poll(&mut self, max_lines: usize) -> Result<LogBatch, FwError>;
}

/// Safe file tailer with symlink rejection, rotation/truncation detection and line caps.
#[derive(Debug)]
pub struct FileTailSource {
    path: PathBuf,
    origin_source: String,
    inode: u64,
    offset: u64,
}

impl FileTailSource {
    /// Open a production allowlisted auth log path (`/var/log/auth.log` or `/var/log/secure`).
    pub fn open_allowlisted(path: &Path, cursor: Option<&LogCursor>) -> Result<Self, FwError> {
        let path_str = path
            .to_str()
            .ok_or_else(|| FwError::invalid("log_path", "log path must be valid UTF-8"))?;
        if !ALLOWED_LOG_PATHS.contains(&path_str) {
            return Err(FwError::invalid(
                "log_path",
                "log path is not in the allowlisted authentication log paths",
            ));
        }
        Self::open_verified_regular(path, cursor)
    }

    /// Open a regular non-symlink file inside an explicit root (used for tests
    /// and explicitly configured roots without bypassing symlink safety).
    pub fn open_in_root(
        allowed_root: &Path,
        filename: &str,
        cursor: Option<&LogCursor>,
    ) -> Result<Self, FwError> {
        if filename.is_empty()
            || filename.contains('/')
            || filename.contains('\\')
            || filename == "."
            || filename == ".."
        {
            return Err(FwError::invalid(
                "filename",
                "log filename must be a single segment",
            ));
        }
        let path = allowed_root.join(filename);
        Self::open_verified_regular(&path, cursor)
    }

    fn open_verified_regular(path: &Path, cursor: Option<&LogCursor>) -> Result<Self, FwError> {
        let meta = fs::symlink_metadata(path).map_err(|_| {
            FwError::new(ErrorCode::NotFound, "log file is unavailable")
                .with_detail("path", path.display().to_string())
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "refusing to read non-regular file or symlink as log source",
            ));
        }
        let current_inode = file_inode(&meta);
        let (inode, offset) = match cursor {
            Some(LogCursor::File { inode, offset }) if *inode == current_inode => {
                (*inode, (*offset).min(meta.len()))
            }
            // Start at EOF on first run without cursor so historic logs are not re-banned!
            _ => (current_inode, meta.len()),
        };
        Ok(Self {
            origin_source: format!("file:{}", path.display()),
            path: path.to_path_buf(),
            inode,
            offset,
        })
    }

    /// Explicitly seek to byte 0 (for testing or opt-in replay).
    pub fn reset_to_start(&mut self) {
        self.offset = 0;
    }
}

impl LogSource for FileTailSource {
    fn poll(&mut self, max_lines: usize) -> Result<LogBatch, FwError> {
        let cap = max_lines.clamp(1, MAX_BATCH_LINES);
        let meta = fs::symlink_metadata(&self.path)
            .map_err(|_| FwError::new(ErrorCode::NotFound, "log file is unavailable"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "log file became a symlink or non-regular file",
            ));
        }
        let current_inode = file_inode(&meta);
        let mut gap_detected = false;
        if current_inode != self.inode || meta.len() < self.offset {
            // Log rotated or truncated: reopen cleanly from byte 0 and flag gap.
            self.inode = current_inode;
            self.offset = 0;
            gap_detected = true;
        }
        if meta.len() == self.offset {
            return Ok(LogBatch {
                records: Vec::new(),
                next_cursor: Some(LogCursor::File {
                    inode: self.inode,
                    offset: self.offset,
                }),
                gap_detected,
            });
        }

        let mut file = File::open(&self.path)
            .map_err(|_| FwError::new(ErrorCode::StorageUnavailable, "could not open log file"))?;
        file.seek(SeekFrom::Start(self.offset))
            .map_err(|_| FwError::new(ErrorCode::StorageUnavailable, "could not seek log file"))?;

        let mut reader = BufReader::new(file);
        let mut records = Vec::new();
        let mut buf = Vec::new();
        while records.len() < cap {
            buf.clear();
            let read = reader.read_until(b'\n', &mut buf).map_err(|_| {
                FwError::new(ErrorCode::StorageUnavailable, "failed reading log line")
            })?;
            if read == 0 {
                break;
            }
            // Only advance over complete newline-terminated lines to avoid partial reads.
            if !buf.ends_with(b"\n") {
                break;
            }
            self.offset = self.offset.saturating_add(read as u64);
            let slice = if buf.len() > MAX_LOG_LINE_BYTES {
                &buf[..MAX_LOG_LINE_BYTES]
            } else {
                &buf[..]
            };
            let line = String::from_utf8_lossy(slice)
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            if !line.is_empty() {
                records.push(RawLogRecord {
                    origin_source: self.origin_source.clone(),
                    line,
                });
            }
        }

        Ok(LogBatch {
            records,
            next_cursor: Some(LogCursor::File {
                inode: self.inode,
                offset: self.offset,
            }),
            gap_detected,
        })
    }
}

#[cfg(unix)]
fn file_inode(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn file_inode(_meta: &fs::Metadata) -> u64 {
    0
}

/// Read-only `journalctl` OpenSSH source using an injectable [`CommandRunner`].
pub struct JournaldSource<'a> {
    runner: &'a dyn CommandRunner,
    cursor: Option<String>,
}

impl<'a> JournaldSource<'a> {
    /// Build a `journald` source resuming from an optional durable cursor.
    pub fn new(runner: &'a dyn CommandRunner, cursor: Option<String>) -> Self {
        Self { runner, cursor }
    }

    /// Current durable journald cursor, if observed.
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }
}

impl LogSource for JournaldSource<'_> {
    fn poll(&mut self, max_lines: usize) -> Result<LogBatch, FwError> {
        let cap = max_lines.clamp(1, MAX_BATCH_LINES).to_string();
        let mut args: Vec<String> = vec![
            "--no-pager".to_owned(),
            "-o".to_owned(),
            "short-iso".to_owned(),
            "--show-cursor".to_owned(),
            "-u".to_owned(),
            "ssh".to_owned(),
            "-u".to_owned(),
            "sshd".to_owned(),
            "-n".to_owned(),
            cap,
        ];
        if let Some(cursor) = self.cursor.as_deref() {
            if cursor.len() <= 512 && !cursor.chars().any(char::is_control) {
                args.push("--after-cursor".to_owned());
                args.push(cursor.to_owned());
            }
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut last_missing = None;
        for program in JOURNALCTL_PATHS {
            match self.runner.run(Path::new(program), &arg_refs) {
                Ok(out) if out.success() => {
                    let mut records = Vec::new();
                    let mut next_cursor = self.cursor.clone();
                    for raw_line in out.stdout.lines() {
                        if let Some(cur) = raw_line.strip_prefix("-- cursor: ") {
                            let cur = cur.trim();
                            if !cur.is_empty() && cur.len() <= 512 {
                                next_cursor = Some(cur.to_owned());
                            }
                            continue;
                        }
                        if raw_line.starts_with("-- ") {
                            continue;
                        }
                        let trimmed = raw_line.trim();
                        if !trimmed.is_empty() {
                            let bounded: String =
                                trimmed.chars().take(MAX_LOG_LINE_BYTES).collect();
                            records.push(RawLogRecord {
                                origin_source: "journald".to_owned(),
                                line: bounded,
                            });
                        }
                    }
                    self.cursor = next_cursor.clone();
                    return Ok(LogBatch {
                        records,
                        next_cursor: next_cursor.map(|cursor| LogCursor::Journald { cursor }),
                        gap_detected: false,
                    });
                }
                Ok(_) => {
                    return Err(FwError::new(
                        ErrorCode::StorageUnavailable,
                        "journalctl exited non-zero while polling ssh logs",
                    ));
                }
                Err(err) if err.code() == ErrorCode::UnsupportedCapability => {
                    last_missing = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_missing.unwrap_or_else(|| {
            FwError::new(
                ErrorCode::UnsupportedCapability,
                "journalctl binary is unavailable",
            )
        }))
    }
}

/// Deterministic in-memory log source for offline tests.
#[derive(Debug, Default)]
pub struct FixtureLogSource {
    lines: Vec<String>,
    cursor: usize,
}

impl FixtureLogSource {
    /// Create a fixture source from preloaded log lines.
    pub fn new(lines: Vec<String>) -> Self {
        Self { lines, cursor: 0 }
    }
}

impl LogSource for FixtureLogSource {
    fn poll(&mut self, max_lines: usize) -> Result<LogBatch, FwError> {
        let cap = max_lines.clamp(1, MAX_BATCH_LINES);
        let end = (self.cursor + cap).min(self.lines.len());
        let records = self.lines[self.cursor..end]
            .iter()
            .map(|line| RawLogRecord {
                origin_source: "fixture".to_owned(),
                line: line.clone(),
            })
            .collect();
        self.cursor = end;
        Ok(LogBatch {
            records,
            next_cursor: Some(LogCursor::File {
                inode: 0,
                offset: self.cursor as u64,
            }),
            gap_detected: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_platform::testing::{FakeCommandRunner, FakeResponse};
    use std::io::Write;

    #[test]
    fn non_allowlisted_production_path_is_rejected() {
        let err = FileTailSource::open_allowlisted(Path::new("/etc/shadow"), None)
            .expect_err("must reject");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn file_tail_source_tracks_offset_and_detects_truncation() {
        let dir = std::env::temp_dir().join(format!("fwguard-tail-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("auth.log");
        fs::write(&file_path, "historic line\n").unwrap();

        // First open starts at EOF so historic lines are skipped.
        let mut tail = FileTailSource::open_in_root(&dir, "auth.log", None).unwrap();
        assert!(tail.poll(10).unwrap().records.is_empty());

        // Append two new lines.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&file_path)
            .unwrap();
        writeln!(f, "line one").unwrap();
        writeln!(f, "line two").unwrap();
        drop(f);

        let batch = tail.poll(10).unwrap();
        assert_eq!(batch.records.len(), 2);
        assert!(!batch.gap_detected);

        // Simulate truncation / rotation.
        fs::write(&file_path, "rotated\n").unwrap();
        let batch2 = tail.poll(10).unwrap();
        assert!(batch2.gap_detected);
        assert_eq!(batch2.records.len(), 1);
        assert_eq!(batch2.records[0].line, "rotated");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn journald_source_advances_cursor_and_reads_records() {
        let runner = FakeCommandRunner::new();
        runner.on(
            "/usr/bin/journalctl --no-pager -o short-iso --show-cursor -u ssh -u sshd -n 10",
            FakeResponse::ok(
                "2026-12-11T12:00:00+00:00 srv sshd[1]: Failed password for root from 203.0.113.5 port 50000 ssh2\n-- cursor: s=abc123\n",
            ),
        );
        let mut src = JournaldSource::new(&runner, None);
        let batch = src.poll(10).expect("poll");
        assert_eq!(batch.records.len(), 1);
        assert_eq!(src.cursor(), Some("s=abc123"));
        assert_eq!(
            batch.next_cursor,
            Some(LogCursor::Journald {
                cursor: "s=abc123".to_owned()
            })
        );
    }
}
