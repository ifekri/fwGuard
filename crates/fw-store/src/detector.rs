//! Durable detector cursors, bounded security event log and active bans.
//!
//! All values are validated and bound via parameterized SQL. Every stored
//! outcome, reason and status is a language-agnostic machine token.

use fw_core::error::FwError;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::store::{clamp_limit, expect_u64, validate_text, validate_timestamp, Store};

/// One stored redacted security event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSecurityEvent {
    /// Monotonic row identifier.
    pub id: u64,
    /// Stable event UUID.
    pub event_id: String,
    /// UTC timestamp when the event occurred.
    pub occurred_at_utc: String,
    /// Service name (e.g. `"sshd"`).
    pub service: String,
    /// Parser identifier (e.g. `"openssh"`).
    pub parser_id: String,
    /// Normalized source IP.
    pub source_ip: String,
    /// Optional remote TCP port.
    pub remote_port: Option<u16>,
    /// Bounded, redacted account hint.
    pub account_hint: Option<String>,
    /// Machine-readable outcome code.
    pub outcome: String,
    /// Confidence (`"low"`, `"medium"`, `"high"`).
    pub confidence: String,
    /// Machine-readable decision code (`"counted"`, `"proposed_ban"`, `"exempted"`, ...).
    pub decision: String,
}

/// One stored temporary ban record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBan {
    /// Monotonic row identifier.
    pub id: u64,
    /// Proposal UUID.
    pub proposal_id: String,
    /// Normalized source IP.
    pub source_ip: String,
    /// Language-agnostic reason code (`"ssh_brute_force"`, ...).
    pub reason_code: String,
    /// Failures counted inside the window.
    pub failure_count: u32,
    /// Escalation tier (`1`, `2`, ...).
    pub offense_level: u32,
    /// Ban duration in seconds.
    pub ban_seconds: u64,
    /// Creation timestamp (UTC).
    pub created_at_utc: String,
    /// Expiry timestamp (UTC).
    pub expires_at_utc: String,
    /// Status (`"active"`, `"expired"`, `"revoked"`).
    pub status: String,
}

impl Store {
    /// Persist or update a detector source cursor.
    pub fn put_detector_cursor(
        &mut self,
        source_id: &str,
        cursor_json: &str,
        updated_at_utc: &str,
    ) -> Result<(), FwError> {
        validate_text("source_id", source_id, 128)?;
        validate_text("cursor_json", cursor_json, 4096)?;
        validate_timestamp("updated_at_utc", updated_at_utc)?;
        serde_json::from_str::<serde_json::Value>(cursor_json)
            .map_err(|_| FwError::invalid("cursor_json", "cursor must be valid JSON"))?;
        self.connection()
            .execute(
                "INSERT INTO detector_cursor (source_id, cursor_json, updated_at_utc)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(source_id) DO UPDATE SET
                     cursor_json = excluded.cursor_json,
                     updated_at_utc = excluded.updated_at_utc",
                params![source_id, cursor_json, updated_at_utc],
            )
            .map_err(crate::migrations::storage_error)?;
        Ok(())
    }

    /// Fetch a persisted detector source cursor.
    pub fn get_detector_cursor(&self, source_id: &str) -> Result<Option<String>, FwError> {
        validate_text("source_id", source_id, 128)?;
        self.connection()
            .query_row(
                "SELECT cursor_json FROM detector_cursor WHERE source_id = ?1",
                params![source_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(crate::migrations::storage_error)
    }

    /// Record one security event.
    pub fn insert_security_event(&mut self, event: &StoredSecurityEvent) -> Result<u64, FwError> {
        validate_text("event_id", &event.event_id, 36)?;
        validate_timestamp("occurred_at_utc", &event.occurred_at_utc)?;
        validate_text("service", &event.service, 64)?;
        validate_text("parser_id", &event.parser_id, 64)?;
        validate_text("source_ip", &event.source_ip, 64)?;
        validate_text("outcome", &event.outcome, 64)?;
        validate_text("decision", &event.decision, 64)?;
        if !matches!(event.confidence.as_str(), "low" | "medium" | "high") {
            return Err(FwError::invalid(
                "confidence",
                "expected low, medium or high",
            ));
        }
        if let Some(hint) = event.account_hint.as_deref() {
            validate_text("account_hint", hint, 64)?;
        }
        self.connection()
            .execute(
                "INSERT INTO security_event (
                    event_id, occurred_at_utc, service, parser_id, source_ip,
                    remote_port, account_hint, outcome, confidence, decision
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    event.event_id,
                    event.occurred_at_utc,
                    event.service,
                    event.parser_id,
                    event.source_ip,
                    event.remote_port.map(i64::from),
                    event.account_hint,
                    event.outcome,
                    event.confidence,
                    event.decision,
                ],
            )
            .map_err(crate::migrations::storage_error)?;
        expect_u64(self.connection().last_insert_rowid())
    }

    /// Query newest security events, bounded by [`crate::store::MAX_AUDIT_PAGE`].
    pub fn recent_security_events(
        &self,
        limit: usize,
    ) -> Result<Vec<StoredSecurityEvent>, FwError> {
        let limit = clamp_limit(limit);
        let mut stmt = self
            .connection()
            .prepare(
                "SELECT id, event_id, occurred_at_utc, service, parser_id, source_ip,
                        remote_port, account_hint, outcome, confidence, decision
                 FROM security_event ORDER BY id DESC LIMIT ?1",
            )
            .map_err(crate::migrations::storage_error)?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                let id: i64 = row.get(0)?;
                let port: Option<i64> = row.get(6)?;
                Ok(StoredSecurityEvent {
                    id: id.max(0) as u64,
                    event_id: row.get(1)?,
                    occurred_at_utc: row.get(2)?,
                    service: row.get(3)?,
                    parser_id: row.get(4)?,
                    source_ip: row.get(5)?,
                    remote_port: port.and_then(|p| u16::try_from(p).ok()),
                    account_hint: row.get(7)?,
                    outcome: row.get(8)?,
                    confidence: row.get(9)?,
                    decision: row.get(10)?,
                })
            })
            .map_err(crate::migrations::storage_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(crate::migrations::storage_error)?);
        }
        Ok(out)
    }

    /// Record an active temporary ban.
    pub fn insert_ban(&mut self, ban: &StoredBan) -> Result<u64, FwError> {
        validate_text("proposal_id", &ban.proposal_id, 36)?;
        validate_text("source_ip", &ban.source_ip, 64)?;
        validate_text("reason_code", &ban.reason_code, 64)?;
        validate_timestamp("created_at_utc", &ban.created_at_utc)?;
        validate_timestamp("expires_at_utc", &ban.expires_at_utc)?;
        if !matches!(ban.status.as_str(), "active" | "expired" | "revoked") {
            return Err(FwError::invalid(
                "status",
                "expected active, expired or revoked",
            ));
        }
        self.connection()
            .execute(
                "INSERT INTO active_ban (
                    proposal_id, source_ip, reason_code, failure_count, offense_level,
                    ban_seconds, created_at_utc, expires_at_utc, status
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    ban.proposal_id,
                    ban.source_ip,
                    ban.reason_code,
                    i64::from(ban.failure_count),
                    i64::from(ban.offense_level),
                    i64::try_from(ban.ban_seconds)
                        .map_err(|_| FwError::invalid("ban_seconds", "ban_seconds out of range"))?,
                    ban.created_at_utc,
                    ban.expires_at_utc,
                    ban.status,
                ],
            )
            .map_err(crate::migrations::storage_error)?;
        expect_u64(self.connection().last_insert_rowid())
    }

    /// List currently active bans (not expired and not revoked).
    pub fn list_active_bans(&self, limit: usize) -> Result<Vec<StoredBan>, FwError> {
        let limit = clamp_limit(limit);
        let mut stmt = self
            .connection()
            .prepare(
                "SELECT id, proposal_id, source_ip, reason_code, failure_count, offense_level,
                        ban_seconds, created_at_utc, expires_at_utc, status
                 FROM active_ban WHERE status = 'active' ORDER BY id DESC LIMIT ?1",
            )
            .map_err(crate::migrations::storage_error)?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                let id: i64 = row.get(0)?;
                let fc: i64 = row.get(4)?;
                let ol: i64 = row.get(5)?;
                let bs: i64 = row.get(6)?;
                Ok(StoredBan {
                    id: id.max(0) as u64,
                    proposal_id: row.get(1)?,
                    source_ip: row.get(2)?,
                    reason_code: row.get(3)?,
                    failure_count: fc.max(0) as u32,
                    offense_level: ol.max(0) as u32,
                    ban_seconds: bs.max(0) as u64,
                    created_at_utc: row.get(7)?,
                    expires_at_utc: row.get(8)?,
                    status: row.get(9)?,
                })
            })
            .map_err(crate::migrations::storage_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(crate::migrations::storage_error)?);
        }
        Ok(out)
    }

    /// Revoke all active bans for `source_ip`, returning how many rows changed.
    pub fn revoke_bans_for_ip(&mut self, source_ip: &str) -> Result<usize, FwError> {
        validate_text("source_ip", source_ip, 64)?;
        let changed = self
            .connection()
            .execute(
                "UPDATE active_ban SET status = 'revoked' WHERE source_ip = ?1 AND status = 'active'",
                params![source_ip],
            )
            .map_err(crate::migrations::storage_error)?;
        Ok(changed)
    }

    /// Expire active bans whose `expires_at_utc <= now_utc`.
    pub fn expire_bans_before(&mut self, now_utc: &str) -> Result<usize, FwError> {
        validate_timestamp("now_utc", now_utc)?;
        let changed = self
            .connection()
            .execute(
                "UPDATE active_ban SET status = 'expired' WHERE status = 'active' AND expires_at_utc <= ?1",
                params![now_utc],
            )
            .map_err(crate::migrations::storage_error)?;
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_event_and_ban_round_trip() {
        let mut store = Store::open_in_memory().expect("store");
        store
            .put_detector_cursor(
                "journald",
                r#"{"kind":"journald","cursor":"s=1"}"#,
                "2026-12-11T12:00:00Z",
            )
            .expect("put");
        assert!(store
            .get_detector_cursor("journald")
            .expect("get")
            .unwrap()
            .contains("s=1"));

        store
            .insert_security_event(&StoredSecurityEvent {
                id: 0,
                event_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                occurred_at_utc: "2026-12-11T12:01:00Z".to_owned(),
                service: "sshd".to_owned(),
                parser_id: "openssh".to_owned(),
                source_ip: "203.0.113.10".to_owned(),
                remote_port: Some(50001),
                account_hint: Some("root".to_owned()),
                outcome: "failed_password".to_owned(),
                confidence: "high".to_owned(),
                decision: "proposed_ban".to_owned(),
            })
            .expect("event");
        assert_eq!(store.recent_security_events(10).expect("events").len(), 1);

        store
            .insert_ban(&StoredBan {
                id: 0,
                proposal_id: "22222222-2222-4222-8222-222222222222".to_owned(),
                source_ip: "203.0.113.10".to_owned(),
                reason_code: "ssh_brute_force".to_owned(),
                failure_count: 5,
                offense_level: 1,
                ban_seconds: 900,
                created_at_utc: "2026-12-11T12:01:00Z".to_owned(),
                expires_at_utc: "2026-12-11T12:16:00Z".to_owned(),
                status: "active".to_owned(),
            })
            .expect("ban");
        assert_eq!(store.list_active_bans(10).expect("active").len(), 1);
        assert_eq!(store.revoke_bans_for_ip("203.0.113.10").expect("revoke"), 1);
        assert!(store.list_active_bans(10).expect("empty").is_empty());
    }
}
