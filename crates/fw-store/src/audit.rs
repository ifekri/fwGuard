//! Append-only audit log.
//!
//! The store exposes insert and read only. There is deliberately no update or
//! delete path in Rust, so an application bug cannot rewrite history through
//! this API.

use fw_core::domain::ActorId;
use fw_core::error::{ErrorCode, FwError};
use fw_core::ids::PolicyRevisionId;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::store::{clamp_limit, expect_u64, validate_text, validate_timestamp, Store};

/// Outcome of an audited operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The operation completed.
    Success,
    /// The operation was refused before any mutation.
    Refused,
    /// The operation started and failed.
    Failed,
}

impl Outcome {
    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

/// One audit entry to append.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// UTC timestamp of the event.
    pub at_utc: String,
    /// Authenticated actor.
    pub actor: ActorId,
    /// Caller request identifier, when available.
    pub request_id: Option<String>,
    /// Method or command name.
    pub method: String,
    /// Revision before the operation.
    pub prior_revision: Option<PolicyRevisionId>,
    /// Revision after the operation.
    pub new_revision: Option<PolicyRevisionId>,
    /// Affected object identifiers.
    pub object_ids: Vec<String>,
    /// Outcome.
    pub outcome: Outcome,
    /// Stable failure code, when the outcome is not success.
    pub failure_code: Option<String>,
    /// Bounded non-secret detail.
    pub detail: Option<String>,
}

impl AuditEvent {
    /// Validate every field before it reaches SQLite.
    pub fn validate(&self) -> Result<(), FwError> {
        validate_timestamp("at_utc", &self.at_utc)?;
        validate_text("actor", self.actor.as_str(), 128)?;
        validate_text("method", &self.method, 128)?;
        if let Some(request_id) = self.request_id.as_deref() {
            validate_text("request_id", request_id, 128)?;
        }
        if self.object_ids.len() > 256 {
            return Err(FwError::invalid(
                "object_ids",
                "at most 256 object identifiers are recorded per event",
            ));
        }
        for id in &self.object_ids {
            validate_text("object_ids", id, 128)?;
        }
        if let Some(code) = self.failure_code.as_deref() {
            validate_text("failure_code", code, 64)?;
        }
        if let Some(detail) = self.detail.as_deref() {
            validate_text("detail", detail, 4096)?;
        }
        if self.outcome == Outcome::Success && self.failure_code.is_some() {
            return Err(FwError::invalid(
                "failure_code",
                "a successful event must not carry a failure code",
            ));
        }
        Ok(())
    }
}

/// One stored audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Monotonic row identifier.
    pub id: u64,
    /// Appended event.
    pub event: AuditEvent,
}

impl Store {
    /// Append one audit entry and return its row identifier.
    pub fn append_audit(&mut self, event: &AuditEvent) -> Result<u64, FwError> {
        event.validate()?;
        let object_ids = if event.object_ids.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&event.object_ids)
                    .map_err(|_| FwError::new(ErrorCode::InternalError, "audit encoding failed"))?,
            )
        };
        let prior_revision = event
            .prior_revision
            .map(|id| {
                i64::try_from(id.get()).map_err(|_| {
                    FwError::invalid(
                        "prior_revision",
                        "revision number is outside supported range",
                    )
                })
            })
            .transpose()?;
        let new_revision = event
            .new_revision
            .map(|id| {
                i64::try_from(id.get()).map_err(|_| {
                    FwError::invalid("new_revision", "revision number is outside supported range")
                })
            })
            .transpose()?;
        self.connection()
            .execute(
                "INSERT INTO audit_event (
                    at_utc, actor, request_id, method, prior_revision, new_revision,
                    object_ids, outcome, failure_code, detail_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    event.at_utc,
                    event.actor.as_str(),
                    event.request_id,
                    event.method,
                    prior_revision,
                    new_revision,
                    object_ids,
                    event.outcome.as_str(),
                    event.failure_code,
                    event.detail,
                ],
            )
            .map_err(crate::migrations::storage_error)?;
        expect_u64(self.connection().last_insert_rowid())
    }

    /// Read the newest audit entries, newest first.
    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, FwError> {
        let limit = clamp_limit(limit);
        let mut statement = self
            .connection()
            .prepare(
                "SELECT id, at_utc, actor, request_id, method, prior_revision,
                        new_revision, object_ids, outcome, failure_code, detail_json
                 FROM audit_event ORDER BY id DESC LIMIT ?1",
            )
            .map_err(crate::migrations::storage_error)?;
        let rows = statement
            .query_map(params![limit as i64], |row| {
                let id: i64 = row.get(0)?;
                let object_ids: Option<String> = row.get(7)?;
                Ok(AuditRecord {
                    id: id.max(0) as u64,
                    event: AuditEvent {
                        at_utc: row.get(1)?,
                        actor: ActorId::new(row.get::<_, String>(2)?).unwrap_or_default(),
                        request_id: row.get(3)?,
                        method: row.get(4)?,
                        prior_revision: row
                            .get::<_, Option<i64>>(5)?
                            .map(|value| PolicyRevisionId::new(value.max(0) as u64)),
                        new_revision: row
                            .get::<_, Option<i64>>(6)?
                            .map(|value| PolicyRevisionId::new(value.max(0) as u64)),
                        object_ids: object_ids
                            .and_then(|text| serde_json::from_str(&text).ok())
                            .unwrap_or_default(),
                        outcome: parse_outcome(&row.get::<_, String>(8)?),
                        failure_code: row.get(9)?,
                        detail: row.get(10)?,
                    },
                })
            })
            .map_err(crate::migrations::storage_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(crate::migrations::storage_error)?);
        }
        Ok(out)
    }

    /// Number of audit entries.
    pub fn audit_count(&self) -> Result<u64, FwError> {
        let count: i64 = self
            .connection()
            .query_row("SELECT COUNT(*) FROM audit_event", [], |row| row.get(0))
            .map_err(crate::migrations::storage_error)?;
        expect_u64(count)
    }
}

fn parse_outcome(value: &str) -> Outcome {
    match value {
        "success" => Outcome::Success,
        "refused" => Outcome::Refused,
        _ => Outcome::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(method: &str) -> AuditEvent {
        AuditEvent {
            at_utc: "2026-12-01T00:00:00Z".to_owned(),
            actor: ActorId::new("operator").expect("actor"),
            request_id: Some("req-1".to_owned()),
            method: method.to_owned(),
            prior_revision: None,
            new_revision: None,
            object_ids: vec![],
            outcome: Outcome::Success,
            failure_code: None,
            detail: None,
        }
    }

    #[test]
    fn append_and_read_round_trip() {
        let mut store = Store::open_in_memory().expect("store");
        let id = store
            .append_audit(&event("policy.validate"))
            .expect("append");
        assert_eq!(id, 1);
        let records = store.recent_audit(10).expect("read");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].event.method, "policy.validate");
        assert_eq!(records[0].event.outcome, Outcome::Success);
    }

    #[test]
    fn newest_entries_come_first() {
        let mut store = Store::open_in_memory().expect("store");
        store.append_audit(&event("first")).expect("first");
        store.append_audit(&event("second")).expect("second");
        let records = store.recent_audit(10).expect("read");
        assert_eq!(records[0].event.method, "second");
        assert_eq!(records[1].event.method, "first");
    }

    #[test]
    fn page_size_is_clamped() {
        let mut store = Store::open_in_memory().expect("store");
        for index in 0..3 {
            store
                .append_audit(&event(&format!("method-{index}")))
                .expect("append");
        }
        assert_eq!(store.recent_audit(0).expect("read").len(), 1);
        assert_eq!(store.audit_count().expect("count"), 3);
    }

    #[test]
    fn success_with_failure_code_is_rejected() {
        let mut store = Store::open_in_memory().expect("store");
        let mut bad = event("x");
        bad.failure_code = Some("APPLY_FAILED".to_owned());
        assert!(store.append_audit(&bad).is_err());
    }

    #[test]
    fn control_characters_are_rejected() {
        let mut store = Store::open_in_memory().expect("store");
        let mut bad = event("x");
        bad.method = "bad\nmethod".to_owned();
        assert!(store.append_audit(&bad).is_err());
    }

    #[test]
    fn object_ids_round_trip_as_json() {
        let mut store = Store::open_in_memory().expect("store");
        let mut with_ids = event("policy.apply");
        with_ids.object_ids = vec!["rule-1".to_owned(), "entry-2".to_owned()];
        store.append_audit(&with_ids).expect("append");
        let records = store.recent_audit(1).expect("read");
        assert_eq!(records[0].event.object_ids, vec!["rule-1", "entry-2"]);
    }
}
