//! Deterministic test doubles for the platform boundary.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fw_core::error::{ErrorCode, FwError};

use crate::probe::ProbeSource;
use crate::runner::{CommandOutput, CommandRunner};

/// A canned command response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeResponse {
    /// Exit status.
    pub status: i32,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

impl FakeResponse {
    /// Successful response with stdout.
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Failed response.
    pub fn fail(status: i32, stderr: impl Into<String>) -> Self {
        Self {
            status,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

/// Command runner that returns recorded responses and records calls.
#[derive(Debug, Default)]
pub struct FakeCommandRunner {
    responses: Mutex<HashMap<String, FakeResponse>>,
    program_defaults: Mutex<HashMap<String, FakeResponse>>,
    calls: Mutex<Vec<String>>,
}

impl FakeCommandRunner {
    /// Create an empty fake runner.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a response for an exact `program args...` key.
    pub fn on(&self, key: impl Into<String>, response: FakeResponse) {
        if let Ok(mut map) = self.responses.lock() {
            map.insert(key.into(), response);
        }
    }

    /// Register a fallback response for any invocation of a program.
    pub fn on_program(&self, program: impl Into<String>, response: FakeResponse) {
        if let Ok(mut map) = self.program_defaults.lock() {
            map.insert(program.into(), response);
        }
    }

    /// Recorded invocations in order.
    pub fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl CommandRunner for FakeCommandRunner {
    fn run(&self, program: &Path, args: &[&str]) -> Result<CommandOutput, FwError> {
        let program_text = program.display().to_string();
        let key = if args.is_empty() {
            program_text.clone()
        } else {
            format!("{program_text} {}", args.join(" "))
        };
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(key.clone());
        }
        let response = self
            .responses
            .lock()
            .ok()
            .and_then(|map| map.get(&key).cloned())
            .or_else(|| {
                self.program_defaults
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&program_text).cloned())
            });
        match response {
            Some(response) => Ok(CommandOutput {
                status: Some(response.status),
                stdout: response.stdout,
                stderr: response.stderr,
            }),
            None => Err(FwError::new(
                ErrorCode::UnsupportedCapability,
                "fake command has no recorded response",
            )
            .with_detail("command", key)),
        }
    }
}

/// In-memory probe source for focused unit tests.
#[derive(Debug, Default, Clone)]
pub struct FakeProbeSource {
    files: HashMap<PathBuf, String>,
    dirs: HashMap<PathBuf, Vec<String>>,
}

impl FakeProbeSource {
    /// Create an empty source.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a file.
    pub fn with_file(mut self, path: impl Into<PathBuf>, contents: impl Into<String>) -> Self {
        self.files.insert(path.into(), contents.into());
        self
    }

    /// Add a directory listing.
    pub fn with_dir(mut self, path: impl Into<PathBuf>, names: Vec<String>) -> Self {
        self.dirs.insert(path.into(), names);
        self
    }
}

impl ProbeSource for FakeProbeSource {
    fn read_file(&self, path: &Path) -> Result<String, FwError> {
        self.files.get(path).cloned().ok_or_else(|| {
            FwError::new(ErrorCode::NotFound, "fake file is unavailable")
                .with_detail("path", path.display().to_string())
        })
    }

    fn exists(&self, path: &Path) -> bool {
        self.files.contains_key(path) || self.dirs.contains_key(path)
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, FwError> {
        self.dirs.get(path).cloned().ok_or_else(|| {
            FwError::new(ErrorCode::NotFound, "fake directory is unavailable")
                .with_detail("path", path.display().to_string())
        })
    }
}
