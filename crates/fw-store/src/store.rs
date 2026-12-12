//! Durable SQLite store: schema lifecycle, policy revisions, audit and settings.
//!
//! Every statement is parameterized. The store never renders operator text into
//! SQL, never logs a raw database error, and exposes no update or delete path for
//! the audit log.

use std::fs;
use std::path::Path;

use fw_core::error::{ErrorCode, FwError};
use rusqlite::Connection;

use crate::migrations::{migrate, schema_version, storage_error, MigrationReport};

/// Maximum audit rows returned by one query.
pub const MAX_AUDIT_PAGE: usize = 500;

/// Open and migrated durable store.
#[derive(Debug)]
pub struct Store {
    connection: Connection,
}

impl Store {
    /// Open a database file, creating it if necessary, and migrate it.
    pub fn open(path: &Path) -> Result<Self, FwError> {
        Self::open_hardened(path)
    }

    /// Hardened database open (`FR-021`): rejects symlink components and
    /// non-regular files, creates parent directories `0700` and database files
    /// `0600` on Unix, applies strict PRAGMAs and runs migrations atomically.
    pub fn open_hardened(path: &Path) -> Result<Self, FwError> {
        verify_no_symlink_components(path)?;
        ensure_target_is_regular_or_absent(path)?;
        if let Some(parent) = path.parent() {
            prepare_parent_dir(parent)?;
        }
        let mut connection = Connection::open(path).map_err(storage_error)?;
        enforce_unix_file_mode(path)?;
        Self::configure(&connection)?;
        migrate(&mut connection)?;
        Ok(Self { connection })
    }

    /// Open an in-memory database and migrate it.
    pub fn open_in_memory() -> Result<Self, FwError> {
        let mut connection = Connection::open_in_memory().map_err(storage_error)?;
        Self::configure(&connection)?;
        migrate(&mut connection)?;
        Ok(Self { connection })
    }

    fn configure(connection: &Connection) -> Result<(), FwError> {
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 PRAGMA busy_timeout = 5000;
                 PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 PRAGMA trusted_schema = OFF;",
            )
            .map_err(storage_error)?;
        Ok(())
    }

    /// Re-run migrations, returning what changed.
    pub fn migrate(&mut self) -> Result<MigrationReport, FwError> {
        migrate(&mut self.connection)
    }

    /// Current schema version.
    pub fn schema_version(&self) -> Result<u32, FwError> {
        schema_version(&self.connection)
    }

    /// Borrow the connection for a repository that needs it.
    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    }
}

fn verify_no_symlink_components(path: &Path) -> Result<(), FwError> {
    let mut prefix = std::path::PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        if let Ok(meta) = fs::symlink_metadata(&prefix) {
            if meta.file_type().is_symlink() {
                return Err(FwError::new(
                    ErrorCode::VerificationFailed,
                    "refusing to open database through a symlink component",
                ));
            }
        }
    }
    Ok(())
}

/// Ensure an existing target path is a regular file (reject directories, symlinks, and special files).
fn ensure_target_is_regular_or_absent(path: &Path) -> Result<(), FwError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(FwError::new(
                    ErrorCode::VerificationFailed,
                    "database path must be a regular file, not a symlink or special file",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(FwError::new(
            ErrorCode::StorageUnavailable,
            "could not inspect database file",
        )),
    }
}

/// Verify or create the parent directory for a hardened database path.
fn prepare_parent_dir(parent: &Path) -> Result<(), FwError> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let created = match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(FwError::new(
                    ErrorCode::VerificationFailed,
                    "storage parent path must be a real directory, not a symlink",
                ));
            }
            false
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent).map_err(|_| {
                FwError::new(
                    ErrorCode::StorageUnavailable,
                    "could not create storage parent directory",
                )
            })?;
            true
        }
        Err(_) => {
            return Err(FwError::new(
                ErrorCode::StorageUnavailable,
                "could not inspect storage parent directory",
            ));
        }
    };
    enforce_unix_parent_mode(parent, created)
}

#[cfg(unix)]
fn enforce_unix_parent_mode(parent: &Path, created: bool) -> Result<(), FwError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(parent).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not inspect storage parent directory",
        )
    })?;
    let mode = meta.permissions().mode();
    // Enforce 0700 on created directories and dedicated non-sticky storage parents,
    // without touching shared sticky directories such as `/tmp`.
    if created || ((mode & 0o1000) == 0 && (mode & 0o777) != 0o700) {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not enforce 0700 permissions on storage directory",
            )
        })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_unix_parent_mode(_parent: &Path, _created: bool) -> Result<(), FwError> {
    Ok(())
}

#[cfg(unix)]
fn enforce_unix_file_mode(path: &Path) -> Result<(), FwError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not enforce 0600 permissions on database file",
        )
    })
}

#[cfg(not(unix))]
fn enforce_unix_file_mode(_path: &Path) -> Result<(), FwError> {
    Ok(())
}

/// Validate a caller-supplied RFC 3339 UTC timestamp.
pub(crate) fn validate_timestamp(field: &str, value: &str) -> Result<(), FwError> {
    if value.is_empty() || value.len() > 64 {
        return Err(FwError::invalid(field, "timestamp is empty or too long"));
    }
    chrono::DateTime::parse_from_rfc3339(value)
        .map_err(|_| FwError::invalid(field, "timestamp must be RFC 3339"))?;
    Ok(())
}

/// Validate a caller-supplied stable text field.
pub(crate) fn validate_text(field: &str, value: &str, max: usize) -> Result<(), FwError> {
    if value.is_empty() {
        return Err(FwError::invalid(field, "value must not be empty"));
    }
    if value.len() > max {
        return Err(FwError::invalid(
            field,
            format!("value must be at most {max} bytes"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(FwError::invalid(
            field,
            "value must not contain control characters",
        ));
    }
    Ok(())
}

/// Reject a value that is not lowercase hexadecimal of the expected length.
pub(crate) fn validate_hex(field: &str, value: &str, length: usize) -> Result<(), FwError> {
    if value.len() != length
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(FwError::invalid(
            field,
            format!("value must be {length} lowercase hexadecimal characters"),
        ));
    }
    Ok(())
}

/// Clamp an audit page size into the supported range.
pub(crate) fn clamp_limit(limit: usize) -> usize {
    limit.clamp(1, MAX_AUDIT_PAGE)
}

/// Convert a stored integer into a stable error rather than panicking.
pub(crate) fn expect_u64(value: i64) -> Result<u64, FwError> {
    u64::try_from(value).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "stored value is outside the supported range",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_store_is_migrated() {
        let store = Store::open_in_memory().expect("store");
        assert_eq!(store.schema_version().expect("version"), 2);
    }

    #[test]
    fn hardened_open_rejects_directory_as_database_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = Store::open_hardened(dir.path()).expect_err("directory must be rejected");
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
    }

    #[test]
    fn hardened_open_creates_and_migrates_file_database() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("state.db");
        let store = Store::open_hardened(&db).expect("open");
        assert_eq!(store.schema_version().expect("version"), 2);
    }

    #[test]
    fn hardened_open_creates_nested_parent_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("nested").join("state");
        let db = nested.join("state.db");
        let store = Store::open_hardened(&db).expect("open");
        assert_eq!(store.schema_version().expect("version"), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&nested)
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::metadata(&db).expect("file meta").permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn hardened_open_rejects_broken_symlink_and_preserves_sticky_parent() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("broken-link.db");
        symlink(dir.path().join("missing-target.db"), &link).expect("symlink");
        let err = Store::open_hardened(&link).expect_err("symlink must be rejected");
        assert_eq!(err.code(), ErrorCode::VerificationFailed);

        let shared = dir.path().join("shared-sticky");
        fs::create_dir(&shared).expect("mkdir");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).expect("sticky chmod");
        let db = shared.join("state.db");
        let store = Store::open_hardened(&db).expect("open inside sticky dir");
        assert_eq!(store.schema_version().expect("version"), 2);
        assert_eq!(
            fs::metadata(&shared)
                .expect("shared meta")
                .permissions()
                .mode()
                & 0o1777,
            0o1777
        );
        assert_eq!(
            fs::metadata(&db).expect("db meta").permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn re_migration_is_a_no_op() {
        let mut store = Store::open_in_memory().expect("store");
        let report = store.migrate().expect("migrate");
        assert!(!report.changed());
    }

    #[test]
    fn timestamps_are_validated() {
        assert!(validate_timestamp("at", "2026-12-01T00:00:00Z").is_ok());
        assert!(validate_timestamp("at", "yesterday").is_err());
        assert!(validate_timestamp("at", "").is_err());
    }

    #[test]
    fn hex_validation_requires_lowercase() {
        let digest = "a".repeat(64);
        assert!(validate_hex("hash", &digest, 64).is_ok());
        assert!(validate_hex("hash", &"A".repeat(64), 64).is_err());
        assert!(validate_hex("hash", &"a".repeat(63), 64).is_err());
    }

    #[test]
    fn limit_is_clamped() {
        assert_eq!(clamp_limit(0), 1);
        assert_eq!(clamp_limit(10_000), MAX_AUDIT_PAGE);
        assert_eq!(clamp_limit(20), 20);
    }
}
