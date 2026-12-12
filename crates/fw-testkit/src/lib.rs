//! Test support shared by FWGuard crates.
//!
//! Everything here is deterministic: fixture directories, a fake command
//! runner, and a fixed clock. No test helper opens a socket, spawns a process,
//! or reads a host path outside the repository fixtures.

pub use fw_core::FixedClock;
pub use fw_platform::testing::{FakeCommandRunner, FakeResponse};

use std::path::{Path, PathBuf};

/// Absolute path to the repository `fixtures/` directory.
pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
}

/// Read a UTF-8 fixture relative to `fixtures/`.
pub fn read_fixture(relative: &str) -> String {
    let path = fixtures_dir().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read fixture {}: {error}", path.display()))
}

/// Whether a fixture exists.
pub fn fixture_exists(relative: &str) -> bool {
    fixtures_dir().join(relative).is_file()
}
