//! Policy revision repository.
//!
//! A revision is immutable once written except for its lifecycle status, which
//! moves through the transitions allowed by `docs/26-DATA-CONTRACTS.md`. The
//! accepted head is a separate single-row table so that "which revision is
//! current" is one lookup and cannot drift.

use fw_core::domain::{ActorId, PolicyMode, RevisionStatus};
use fw_core::error::{ErrorCode, FwError};
use fw_core::ids::{PolicyRevisionId, TransactionId};
use rusqlite::{params, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

use crate::store::{expect_u64, validate_hex, validate_text, validate_timestamp, Store};

/// One durable policy revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionRecord {
    /// Monotonic revision number.
    pub revision: PolicyRevisionId,
    /// Parent revision, when this revision was derived from another.
    pub parent: Option<PolicyRevisionId>,
    /// Policy schema version.
    pub schema_version: u32,
    /// Revision mode.
    pub mode: PolicyMode,
    /// Lifecycle status.
    pub status: RevisionStatus,
    /// SHA-256 of the canonical policy.
    pub content_hash: String,
    /// Canonical policy JSON.
    pub document_json: String,
    /// Creation time.
    pub created_at_utc: String,
    /// Author of the revision.
    pub created_by: ActorId,
    /// Confirmation time, set when the revision is accepted.
    pub confirmed_at_utc: Option<String>,
    /// Transaction that applied the revision, when applicable.
    pub apply_transaction_id: Option<TransactionId>,
}

impl RevisionRecord {
    /// Validate every field before it reaches SQLite.
    pub fn validate(&self) -> Result<(), FwError> {
        if self.revision.get() == 0 {
            return Err(FwError::invalid("revision", "revision must be at least 1"));
        }
        if self.schema_version == 0 {
            return Err(FwError::invalid(
                "schema_version",
                "schema version must be at least 1",
            ));
        }
        if self.mode == PolicyMode::Maintenance {
            return Err(FwError::invalid(
                "mode",
                "a stored revision is observe or enforcing, not maintenance",
            ));
        }
        validate_hex("content_hash", &self.content_hash, 64)?;
        validate_text("document_json", &self.document_json, 8 * 1024 * 1024)?;
        validate_timestamp("created_at_utc", &self.created_at_utc)?;
        validate_text("created_by", self.created_by.as_str(), 128)?;
        if let Some(confirmed) = self.confirmed_at_utc.as_deref() {
            validate_timestamp("confirmed_at_utc", confirmed)?;
        }
        Ok(())
    }
}

/// Status of the accepted head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    /// Accepted revision.
    pub revision: PolicyRevisionId,
    /// When the head advanced.
    pub updated_at_utc: String,
}

impl Store {
    /// Insert a new revision. Revision numbers must increase by at least one and
    /// a declared parent must already exist.
    pub fn insert_revision(&mut self, record: &RevisionRecord) -> Result<(), FwError> {
        record.validate()?;
        if let Some(parent) = record.parent {
            if parent.get() >= record.revision.get() {
                return Err(FwError::invalid(
                    "parent_revision",
                    "parent revision must be lower than the new revision",
                ));
            }
            let exists: Option<i64> = self
                .connection()
                .query_row(
                    "SELECT revision FROM policy_revision WHERE revision = ?1",
                    params![to_i64(parent.get())?],
                    |row| row.get(0),
                )
                .optional()
                .map_err(crate::migrations::storage_error)?;
            if exists.is_none() {
                return Err(FwError::invalid(
                    "parent_revision",
                    "parent revision does not exist",
                ));
            }
        }
        let current: Option<i64> = self
            .connection()
            .query_row("SELECT MAX(revision) FROM policy_revision", [], |row| {
                row.get(0)
            })
            .map_err(crate::migrations::storage_error)?;
        if let Some(current) = current {
            let current = expect_u64(current)?;
            if record.revision.get() <= current {
                return Err(FwError::new(
                    ErrorCode::StaleRevision,
                    "revision number is not greater than the stored head",
                )
                .with_detail("stored", current.to_string())
                .with_detail("requested", record.revision.get().to_string()));
            }
        }
        self.connection()
            .execute(
                "INSERT INTO policy_revision (
                    revision, parent_revision, schema_version, mode, status,
                    canonical_policy_hash, document_json, created_at_utc, created_by,
                    confirmed_at_utc, apply_transaction_id
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    to_i64(record.revision.get())?,
                    record
                        .parent
                        .map(|parent| parent.get())
                        .map(to_i64)
                        .transpose()?,
                    record.schema_version,
                    mode_token(record.mode),
                    status_token(record.status),
                    record.content_hash,
                    record.document_json,
                    record.created_at_utc,
                    record.created_by.as_str(),
                    record.confirmed_at_utc,
                    record.apply_transaction_id.map(|id| id.to_string()),
                ],
            )
            .map_err(map_constraint_error)?;
        Ok(())
    }

    /// Fetch one revision.
    pub fn get_revision(
        &self,
        revision: PolicyRevisionId,
    ) -> Result<Option<RevisionRecord>, FwError> {
        self.connection()
            .query_row(
                "SELECT revision, parent_revision, schema_version, mode, status,
                        canonical_policy_hash, document_json, created_at_utc, created_by,
                        confirmed_at_utc, apply_transaction_id
                 FROM policy_revision WHERE revision = ?1",
                params![to_i64(revision.get())?],
                row_to_revision,
            )
            .optional()
            .map_err(crate::migrations::storage_error)
    }

    /// Fetch the highest revision number stored, regardless of status.
    pub fn latest_revision(&self) -> Result<Option<RevisionRecord>, FwError> {
        self.connection()
            .query_row(
                "SELECT revision, parent_revision, schema_version, mode, status,
                        canonical_policy_hash, document_json, created_at_utc, created_by,
                        confirmed_at_utc, apply_transaction_id
                 FROM policy_revision ORDER BY revision DESC LIMIT 1",
                [],
                row_to_revision,
            )
            .optional()
            .map_err(crate::migrations::storage_error)
    }

    /// Current accepted head.
    pub fn head(&self) -> Result<Option<Head>, FwError> {
        self.connection()
            .query_row(
                "SELECT revision, updated_at_utc FROM policy_head WHERE singleton = 1",
                [],
                |row| {
                    Ok(Head {
                        revision: PolicyRevisionId::new(u64_column(row, 0)?),
                        updated_at_utc: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(crate::migrations::storage_error)
    }

    /// Move a revision to a new lifecycle status.
    pub fn transition(
        &mut self,
        revision: PolicyRevisionId,
        to: RevisionStatus,
        confirmed_at_utc: Option<&str>,
    ) -> Result<(), FwError> {
        let record = self
            .get_revision(revision)?
            .ok_or_else(|| FwError::new(ErrorCode::NotFound, "revision does not exist"))?;
        if !allowed_transition(record.status, to) {
            return Err(FwError::new(
                ErrorCode::InvalidArgument,
                "revision status transition is not allowed",
            )
            .with_detail("from", status_token(record.status))
            .with_detail("to", status_token(to)));
        }
        if let Some(confirmed) = confirmed_at_utc {
            validate_timestamp("confirmed_at_utc", confirmed)?;
        }
        self.connection()
            .execute(
                "UPDATE policy_revision SET status = ?1, confirmed_at_utc = ?2 WHERE revision = ?3",
                params![status_token(to), confirmed_at_utc, to_i64(revision.get())?],
            )
            .map_err(map_constraint_error)?;
        Ok(())
    }

    /// Advance the accepted head. The target revision must already be accepted.
    pub fn advance_head(
        &mut self,
        revision: PolicyRevisionId,
        updated_at_utc: &str,
    ) -> Result<(), FwError> {
        validate_timestamp("updated_at_utc", updated_at_utc)?;
        let record = self
            .get_revision(revision)?
            .ok_or_else(|| FwError::new(ErrorCode::NotFound, "revision does not exist"))?;
        if record.status != RevisionStatus::Accepted {
            return Err(FwError::new(
                ErrorCode::InvalidArgument,
                "only an accepted revision can become the head",
            ));
        }
        self.connection()
            .execute(
                "INSERT INTO policy_head (singleton, revision, updated_at_utc)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(singleton) DO UPDATE SET
                     revision = excluded.revision,
                     updated_at_utc = excluded.updated_at_utc",
                params![to_i64(revision.get())?, updated_at_utc],
            )
            .map_err(crate::migrations::storage_error)?;
        Ok(())
    }
}

fn to_i64(value: u64) -> Result<i64, FwError> {
    i64::try_from(value)
        .map_err(|_| FwError::invalid("revision", "revision number is outside the supported range"))
}

fn u64_column(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    Ok(value.max(0) as u64)
}

fn row_to_revision(row: &Row<'_>) -> rusqlite::Result<RevisionRecord> {
    let revision = u64_column(row, 0)?;
    let parent: Option<i64> = row.get(1)?;
    let schema_version: i64 = row.get(2)?;
    let mode: String = row.get(3)?;
    let status: String = row.get(4)?;
    let transaction: Option<String> = row.get(10)?;
    Ok(RevisionRecord {
        revision: PolicyRevisionId::new(revision),
        parent: parent.map(|value| PolicyRevisionId::new(value.max(0) as u64)),
        schema_version: schema_version.max(0) as u32,
        mode: parse_mode(&mode).unwrap_or(PolicyMode::Observe),
        status: parse_status(&status).unwrap_or(RevisionStatus::Rejected),
        content_hash: row.get(5)?,
        document_json: row.get(6)?,
        created_at_utc: row.get(7)?,
        created_by: ActorId::new(row.get::<_, String>(8)?).unwrap_or_default(),
        confirmed_at_utc: row.get(9)?,
        apply_transaction_id: transaction.and_then(|text| text.parse().ok()),
    })
}

fn map_constraint_error(error: rusqlite::Error) -> FwError {
    let message = error.to_string();
    if message.contains("UNIQUE constraint failed") {
        if message.contains("policy_revision.revision") {
            return FwError::new(ErrorCode::StaleRevision, "revision already exists");
        }
        if message.contains("policy_revision.status")
            || message.contains("policy_revision_single_pending")
        {
            return FwError::new(
                ErrorCode::InvalidArgument,
                "another revision is already pending confirmation",
            );
        }
    }
    crate::migrations::storage_error(error)
}

fn mode_token(mode: PolicyMode) -> &'static str {
    match mode {
        PolicyMode::Observe => "observe",
        PolicyMode::Enforcing => "enforcing",
        PolicyMode::Maintenance => "maintenance",
    }
}

fn parse_mode(value: &str) -> Option<PolicyMode> {
    match value {
        "observe" => Some(PolicyMode::Observe),
        "enforcing" => Some(PolicyMode::Enforcing),
        "maintenance" => Some(PolicyMode::Maintenance),
        _ => None,
    }
}

fn status_token(status: RevisionStatus) -> &'static str {
    match status {
        RevisionStatus::Draft => "draft",
        RevisionStatus::Validated => "validated",
        RevisionStatus::Pending => "pending",
        RevisionStatus::Accepted => "accepted",
        RevisionStatus::Rejected => "rejected",
        RevisionStatus::Restored => "restored",
    }
}

fn parse_status(value: &str) -> Option<RevisionStatus> {
    match value {
        "draft" => Some(RevisionStatus::Draft),
        "validated" => Some(RevisionStatus::Validated),
        "pending" => Some(RevisionStatus::Pending),
        "accepted" => Some(RevisionStatus::Accepted),
        "rejected" => Some(RevisionStatus::Rejected),
        "restored" => Some(RevisionStatus::Restored),
        _ => None,
    }
}

/// Lifecycle transitions allowed by the data contract.
pub fn allowed_transition(from: RevisionStatus, to: RevisionStatus) -> bool {
    use RevisionStatus::{Accepted, Draft, Pending, Rejected, Restored, Validated};
    matches!(
        (from, to),
        (Draft, Validated)
            | (Draft, Rejected)
            | (Validated, Pending)
            | (Validated, Rejected)
            | (Pending, Accepted)
            | (Pending, Restored)
            | (Pending, Rejected)
            | (Accepted, Restored)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(revision: u64, parent: Option<u64>, status: RevisionStatus) -> RevisionRecord {
        RevisionRecord {
            revision: PolicyRevisionId::new(revision),
            parent: parent.map(PolicyRevisionId::new),
            schema_version: 1,
            mode: PolicyMode::Enforcing,
            status,
            content_hash: "a".repeat(64),
            document_json: "{\"schema_version\":1}".to_owned(),
            created_at_utc: "2026-12-01T00:00:00Z".to_owned(),
            created_by: ActorId::new("operator").expect("actor"),
            confirmed_at_utc: None,
            apply_transaction_id: None,
        }
    }

    #[test]
    fn insert_and_read_round_trip() {
        let mut store = Store::open_in_memory().expect("store");
        let first = record(1, None, RevisionStatus::Draft);
        store.insert_revision(&first).expect("insert");
        let loaded = store
            .get_revision(PolicyRevisionId::new(1))
            .expect("get")
            .expect("present");
        assert_eq!(loaded, first);
    }

    #[test]
    fn revision_numbers_must_increase() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .insert_revision(&record(1, None, RevisionStatus::Draft))
            .expect("insert");
        let error = store
            .insert_revision(&record(1, None, RevisionStatus::Draft))
            .expect_err("duplicate");
        assert_eq!(error.code(), ErrorCode::StaleRevision);
    }

    #[test]
    fn missing_parent_is_rejected() {
        let mut store = Store::open_in_memory().expect("store");
        let error = store
            .insert_revision(&record(2, Some(1), RevisionStatus::Draft))
            .expect_err("missing parent");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn invalid_hash_is_rejected_before_sql() {
        let mut store = Store::open_in_memory().expect("store");
        let mut bad = record(1, None, RevisionStatus::Draft);
        bad.content_hash = "not-a-hash".to_owned();
        let error = store.insert_revision(&bad).expect_err("invalid");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn maintenance_mode_is_not_storable() {
        let mut store = Store::open_in_memory().expect("store");
        let mut bad = record(1, None, RevisionStatus::Draft);
        bad.mode = PolicyMode::Maintenance;
        assert!(store.insert_revision(&bad).is_err());
    }

    #[test]
    fn lifecycle_transitions_are_enforced() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .insert_revision(&record(1, None, RevisionStatus::Draft))
            .expect("insert");
        let id = PolicyRevisionId::new(1);
        assert!(store
            .transition(id, RevisionStatus::Accepted, None)
            .is_err());
        store
            .transition(id, RevisionStatus::Validated, None)
            .expect("validated");
        store
            .transition(id, RevisionStatus::Pending, None)
            .expect("pending");
        store
            .transition(id, RevisionStatus::Accepted, Some("2026-12-01T00:01:00Z"))
            .expect("accepted");
        let loaded = store.get_revision(id).expect("get").expect("present");
        assert_eq!(loaded.status, RevisionStatus::Accepted);
        assert_eq!(
            loaded.confirmed_at_utc.as_deref(),
            Some("2026-12-01T00:01:00Z")
        );
    }

    #[test]
    fn only_one_pending_revision_is_allowed() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .insert_revision(&record(1, None, RevisionStatus::Pending))
            .expect("first");
        let error = store
            .insert_revision(&record(2, Some(1), RevisionStatus::Pending))
            .expect_err("second pending");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn head_requires_accepted_revision() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .insert_revision(&record(1, None, RevisionStatus::Draft))
            .expect("insert");
        let id = PolicyRevisionId::new(1);
        assert!(store.advance_head(id, "2026-12-01T00:00:00Z").is_err());
        store
            .transition(id, RevisionStatus::Validated, None)
            .expect("validated");
        store
            .transition(id, RevisionStatus::Pending, None)
            .expect("pending");
        store
            .transition(id, RevisionStatus::Accepted, None)
            .expect("accepted");
        store
            .advance_head(id, "2026-12-01T00:00:00Z")
            .expect("head");
        let head = store.head().expect("head").expect("present");
        assert_eq!(head.revision, id);
    }

    #[test]
    fn latest_revision_is_the_highest_number() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .insert_revision(&record(1, None, RevisionStatus::Draft))
            .expect("one");
        store
            .insert_revision(&record(2, Some(1), RevisionStatus::Draft))
            .expect("two");
        let latest = store.latest_revision().expect("latest").expect("present");
        assert_eq!(latest.revision, PolicyRevisionId::new(2));
    }

    #[test]
    fn transition_table_matches_contract() {
        assert!(allowed_transition(
            RevisionStatus::Draft,
            RevisionStatus::Validated
        ));
        assert!(allowed_transition(
            RevisionStatus::Pending,
            RevisionStatus::Restored
        ));
        assert!(!allowed_transition(
            RevisionStatus::Accepted,
            RevisionStatus::Draft
        ));
        assert!(!allowed_transition(
            RevisionStatus::Restored,
            RevisionStatus::Accepted
        ));
    }
}
