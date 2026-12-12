//! Versioned schema migrations written in Rust.
//!
//! Each migration is a numbered, immutable SQL script. The runner records the
//! applied version in `schema_migration` and refuses to run when the database is
//! newer than this build understands, so an older binary can never silently
//! operate on a schema it does not know.

use fw_core::error::{ErrorCode, FwError};
use rusqlite::Connection;

/// One immutable migration step.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Monotonic schema version, starting at 1.
    pub version: u32,
    /// Short human-readable name.
    pub name: &'static str,
    /// SQL applied in one transaction.
    pub sql: &'static str,
}

/// Current schema version expected by this build.
pub const SCHEMA_VERSION: u32 = 2;

/// Ordered migration list.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial",
        sql: include_str!("../migrations/0001_initial.sql"),
    },
    Migration {
        version: 2,
        name: "detector_state",
        sql: include_str!("../migrations/0002_detector_state.sql"),
    },
];

/// Result of a migration run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Versions applied during this run, in order.
    pub applied: Vec<u32>,
    /// Schema version after the run.
    pub schema_version: u32,
}

impl MigrationReport {
    /// Whether this run changed the schema.
    pub fn changed(&self) -> bool {
        !self.applied.is_empty()
    }
}

/// Apply every migration this build knows about.
pub fn migrate(connection: &mut Connection) -> Result<MigrationReport, FwError> {
    connection
        .execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS schema_migration (
                 version INTEGER PRIMARY KEY,
                 name TEXT NOT NULL,
                 applied_at_utc TEXT NOT NULL
             );",
        )
        .map_err(storage_error)?;

    let current = schema_version(connection)?;
    if current > SCHEMA_VERSION {
        return Err(FwError::new(
            ErrorCode::StorageUnavailable,
            "the database schema is newer than this build supports",
        )
        .with_detail("database_version", current.to_string())
        .with_detail("supported_version", SCHEMA_VERSION.to_string()));
    }

    let mut applied = Vec::new();
    for migration in MIGRATIONS {
        if migration.version <= current {
            continue;
        }
        if migration.version != current + applied.len() as u32 + 1 {
            return Err(
                FwError::new(ErrorCode::InternalError, "migration list has a gap")
                    .with_detail("version", migration.version.to_string()),
            );
        }
        let transaction = connection.transaction().map_err(storage_error)?;
        transaction
            .execute_batch(migration.sql)
            .map_err(storage_error)?;
        transaction
            .execute(
                "INSERT INTO schema_migration (version, name, applied_at_utc) VALUES (?1, ?2, ?3)",
                rusqlite::params![migration.version, migration.name, now_utc()],
            )
            .map_err(storage_error)?;
        transaction.commit().map_err(storage_error)?;
        applied.push(migration.version);
    }

    Ok(MigrationReport {
        applied,
        schema_version: schema_version(connection)?,
    })
}

/// Read the current schema version, or zero for an empty database.
pub fn schema_version(connection: &Connection) -> Result<u32, FwError> {
    let version: Option<u32> = connection
        .query_row("SELECT MAX(version) FROM schema_migration", [], |row| {
            row.get(0)
        })
        .map_err(storage_error)?;
    Ok(version.unwrap_or(0))
}

fn now_utc() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Map a rusqlite failure onto a stable, non-leaking error.
pub fn storage_error(_error: rusqlite::Error) -> FwError {
    FwError::new(
        ErrorCode::StorageUnavailable,
        "durable storage rejected the operation",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_database_migrates_to_current_version() {
        let mut connection = Connection::open_in_memory().expect("open");
        let report = migrate(&mut connection).expect("migrate");
        assert!(report.changed());
        assert_eq!(report.applied, vec![1, 2]);
        assert_eq!(report.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn migration_is_idempotent() {
        let mut connection = Connection::open_in_memory().expect("open");
        migrate(&mut connection).expect("first");
        let second = migrate(&mut connection).expect("second");
        assert!(!second.changed());
        assert!(second.applied.is_empty());
    }

    #[test]
    fn newer_schema_is_refused() {
        let mut connection = Connection::open_in_memory().expect("open");
        migrate(&mut connection).expect("migrate");
        connection
            .execute(
                "INSERT INTO schema_migration (version, name, applied_at_utc) VALUES (?1, ?2, ?3)",
                rusqlite::params![SCHEMA_VERSION + 1, "future", "2026-12-01T00:00:00Z"],
            )
            .expect("insert");
        let error = migrate(&mut connection).expect_err("must refuse");
        assert_eq!(error.code(), ErrorCode::StorageUnavailable);
    }

    #[test]
    fn expected_tables_exist() {
        let mut connection = Connection::open_in_memory().expect("open");
        migrate(&mut connection).expect("migrate");
        for table in [
            "policy_revision",
            "policy_head",
            "audit_event",
            "setting",
            "detector_cursor",
            "security_event",
            "active_ban",
        ] {
            let count: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    rusqlite::params![table],
                    |row| row.get(0),
                )
                .expect("query");
            assert_eq!(count, 1, "missing table {table}");
        }
    }
}
