//! Read-only host file access boundary.

use std::io::Read;
use std::path::{Path, PathBuf};

use fw_core::error::{ErrorCode, FwError};

/// Maximum bytes read from one probe file.
pub const MAX_PROBE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Injectable read-only host file source.
pub trait ProbeSource: Send + Sync {
    /// Read a UTF-8 file.
    fn read_file(&self, path: &Path) -> Result<String, FwError>;
    /// Whether a path exists.
    fn exists(&self, path: &Path) -> bool;
    /// List entry names of a directory.
    fn list_dir(&self, path: &Path) -> Result<Vec<String>, FwError>;
}

/// Real filesystem probe source.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealProbeSource;

impl ProbeSource for RealProbeSource {
    fn read_file(&self, path: &Path) -> Result<String, FwError> {
        let file = std::fs::File::open(path).map_err(|_| {
            FwError::new(ErrorCode::NotFound, "host file is unavailable")
                .with_detail("path", path.display().to_string())
        })?;
        let mut bytes = Vec::new();
        file.take(MAX_PROBE_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| {
                FwError::new(ErrorCode::NotFound, "host file could not be read")
                    .with_detail("path", path.display().to_string())
            })?;
        if bytes.len() as u64 > MAX_PROBE_FILE_BYTES {
            return Err(FwError::new(
                ErrorCode::MessageTooLarge,
                "host file exceeded the probe size limit",
            ));
        }
        String::from_utf8(bytes).map_err(|_| {
            FwError::new(ErrorCode::InvalidArgument, "host file is not valid UTF-8")
                .with_detail("path", path.display().to_string())
        })
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, FwError> {
        let mut names = Vec::new();
        let entries = std::fs::read_dir(path).map_err(|_| {
            FwError::new(ErrorCode::NotFound, "host directory is unavailable")
                .with_detail("path", path.display().to_string())
        })?;
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }
}

/// Fixture-backed probe source used by deterministic tests.
///
/// Absolute host paths are mapped under the fixture root, so the production
/// discovery code can be exercised without reading the real host.
#[derive(Debug, Clone)]
pub struct FixtureProbeSource {
    root: PathBuf,
}

impl FixtureProbeSource {
    /// Create a fixture source rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn resolve(&self, path: &Path) -> PathBuf {
        let relative = path.strip_prefix("/").unwrap_or(path);
        self.root.join(relative)
    }
}

impl ProbeSource for FixtureProbeSource {
    fn read_file(&self, path: &Path) -> Result<String, FwError> {
        std::fs::read_to_string(self.resolve(path)).map_err(|_| {
            FwError::new(ErrorCode::NotFound, "fixture file is unavailable")
                .with_detail("path", path.display().to_string())
        })
    }

    fn exists(&self, path: &Path) -> bool {
        self.resolve(path).exists()
    }

    fn list_dir(&self, path: &Path) -> Result<Vec<String>, FwError> {
        let mut names = Vec::new();
        let entries = std::fs::read_dir(self.resolve(path)).map_err(|_| {
            FwError::new(ErrorCode::NotFound, "fixture directory is unavailable")
                .with_detail("path", path.display().to_string())
        })?;
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }
}
