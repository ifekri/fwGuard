//! Durable, integrity-checked recovery manifest with atomic writes.
//!
//! Implements `docs/07-RECOVERY.md` and `docs/30-IMPLEMENTATION-MAP.md` (C-02,
//! C-04). Artifact paths are strictly bounded to single-segment filenames inside
//! the recovery directory; symlinks and path traversal are rejected before read
//! or write.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use fw_core::error::{ErrorCode, FwError};
use fw_core::hash::sha256_hex;
use fw_core::ids::{PolicyRevisionId, TransactionId};
use serde::{Deserialize, Serialize};

/// Current manifest schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Manifest filename inside the recovery directory.
pub const MANIFEST_FILENAME: &str = "recovery-manifest.json";
/// Minimum allowed confirmation window in seconds (C-02).
pub const MIN_CONFIRM_WINDOW_SECS: u64 = 60;
/// Maximum allowed confirmation window in seconds (C-02).
pub const MAX_CONFIRM_WINDOW_SECS: u64 = 300;
/// Default confirmation window in seconds (C-02).
pub const DEFAULT_CONFIRM_WINDOW_SECS: u64 = 90;
/// Maximum permitted backward clock skew before conservatively triggering rollback.
pub const MAX_BACKWARD_CLOCK_SKEW_SECS: i64 = 60;
/// Maximum artifact size accepted for verification and restore.
pub const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;

/// Canonical Phase 2 transaction state machine (C-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionState {
    /// Candidate validated via `nft -c`, not yet armed.
    Validated,
    /// Independent recovery manifest and timer armed, prior to kernel mutation.
    Armed,
    /// Candidate applied atomically and awaiting explicit operator confirmation.
    AppliedPending,
    /// Operator confirmed remote access; new revision accepted.
    Confirmed,
    /// Rollback is currently executing.
    Restoring,
    /// Prior accepted state has been restored cleanly.
    Restored,
    /// Transaction or recovery failed and requires operator console inspection.
    Failed,
}

impl TransactionState {
    /// Whether this state blocks starting a new concurrent transaction.
    pub const fn is_active_lock(self) -> bool {
        matches!(self, Self::Armed | Self::AppliedPending | Self::Restoring)
    }

    /// Whether a rollback may run from this state.
    pub const fn is_rollback_eligible(self) -> bool {
        matches!(self, Self::Armed | Self::AppliedPending | Self::Restoring)
    }

    /// Whether transitioning `self -> next` is valid under C-04.
    pub const fn can_transition_to(self, next: Self) -> bool {
        use TransactionState::*;
        matches!(
            (self, next),
            (Validated, Armed)
                | (Validated, Failed)
                | (Armed, AppliedPending)
                | (Armed, Restoring)
                | (Armed, Failed)
                | (AppliedPending, Confirmed)
                | (AppliedPending, Restoring)
                | (AppliedPending, Failed)
                | (Restoring, Restored)
                | (Restoring, Failed)
        )
    }
}

/// How to restore the previous managed firewall state if rollback fires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreviousTableState {
    /// First-install state: `table inet fwguard_filter` did not exist before
    /// this transaction, so rollback removes ONLY that managed table.
    Absent,
    /// Previously accepted managed ruleset stored as a SHA-256 verified file.
    Snapshot {
        /// Single-segment filename inside the recovery directory.
        artifact_file: String,
        /// Lowercase hex SHA-256 of the artifact bytes.
        sha256: String,
    },
}

/// Durable recovery manifest persisted atomically inside the recovery directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryManifest {
    /// Schema version.
    pub schema_version: u32,
    /// Unique transaction identifier.
    pub transaction_id: TransactionId,
    /// Revision number being applied.
    pub expected_policy_revision: PolicyRevisionId,
    /// How to restore the prior managed state.
    pub previous_state: PreviousTableState,
    /// Single-segment filename of the compiled candidate batch.
    pub candidate_artifact_file: String,
    /// Lowercase hex SHA-256 of the compiled candidate batch.
    pub candidate_artifact_sha256: String,
    /// UTC creation timestamp (RFC 3339).
    pub created_at_utc: String,
    /// UTC confirmation deadline (RFC 3339).
    pub deadline_utc: String,
    /// Linux `/proc/sys/kernel/random/boot_id` when armed.
    pub source_boot_id: String,
    /// Monotonic generation counter to defeat stale replay.
    pub generation: u64,
    /// Optional non-secret hint describing the operator's active SSH session.
    pub operator_session_hint: Option<String>,
    /// Current lifecycle state.
    pub state: TransactionState,
}

impl RecoveryManifest {
    /// Validate every invariant of the manifest before trusting it.
    pub fn validate(&self) -> Result<(), FwError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "unsupported recovery manifest schema version",
            ));
        }
        if self.generation == 0 {
            return Err(FwError::invalid("generation", "generation must be >= 1"));
        }
        validate_single_filename("candidate_artifact_file", &self.candidate_artifact_file)?;
        validate_sha256("candidate_artifact_sha256", &self.candidate_artifact_sha256)?;
        if let PreviousTableState::Snapshot {
            artifact_file,
            sha256,
        } = &self.previous_state
        {
            validate_single_filename("previous_state.artifact_file", artifact_file)?;
            validate_sha256("previous_state.sha256", sha256)?;
        }
        let created = parse_utc("created_at_utc", &self.created_at_utc)?;
        let deadline = parse_utc("deadline_utc", &self.deadline_utc)?;
        let window = (deadline - created).num_seconds();
        if window < MIN_CONFIRM_WINDOW_SECS as i64 || window > MAX_CONFIRM_WINDOW_SECS as i64 {
            return Err(FwError::invalid(
                "deadline_utc",
                format!(
                    "confirmation window must be between {MIN_CONFIRM_WINDOW_SECS} and {MAX_CONFIRM_WINDOW_SECS} seconds"
                ),
            ));
        }
        if self.source_boot_id.is_empty()
            || self.source_boot_id.len() > 128
            || self.source_boot_id.chars().any(char::is_control)
        {
            return Err(FwError::invalid(
                "source_boot_id",
                "source_boot_id is invalid",
            ));
        }
        if let Some(hint) = self.operator_session_hint.as_deref() {
            if hint.len() > 256 || hint.chars().any(char::is_control) {
                return Err(FwError::invalid(
                    "operator_session_hint",
                    "operator_session_hint is invalid",
                ));
            }
        }
        Ok(())
    }

    /// Determine whether automatic rollback is due given the current UTC clock
    /// and host boot ID.
    pub fn rollback_reason(
        &self,
        now_utc: DateTime<Utc>,
        current_boot_id: &str,
    ) -> Result<Option<&'static str>, FwError> {
        if !self.state.is_rollback_eligible() {
            return Ok(None);
        }
        if current_boot_id != self.source_boot_id {
            return Ok(Some("boot_id_changed_with_unconfirmed_transaction"));
        }
        let created = parse_utc("created_at_utc", &self.created_at_utc)?;
        let deadline = parse_utc("deadline_utc", &self.deadline_utc)?;
        if now_utc >= deadline {
            return Ok(Some("confirmation_deadline_expired"));
        }
        if now_utc < created - Duration::seconds(MAX_BACKWARD_CLOCK_SKEW_SECS) {
            return Ok(Some("host_clock_jumped_backward_during_pending_window"));
        }
        Ok(None)
    }

    /// Move to the next state if the transition is permitted.
    pub fn transition(&mut self, next: TransactionState) -> Result<(), FwError> {
        if !self.state.can_transition_to(next) {
            return Err(FwError::new(
                ErrorCode::InvalidArgument,
                "invalid recovery manifest state transition",
            ));
        }
        self.state = next;
        Ok(())
    }
}

/// Validate that a confirmation window falls inside `60..=300` seconds.
pub fn validate_confirm_window(seconds: u64) -> Result<u64, FwError> {
    if !(MIN_CONFIRM_WINDOW_SECS..=MAX_CONFIRM_WINDOW_SECS).contains(&seconds) {
        return Err(FwError::invalid(
            "confirm_window_secs",
            format!(
                "confirmation window must be between {MIN_CONFIRM_WINDOW_SECS} and {MAX_CONFIRM_WINDOW_SECS} seconds"
            ),
        ));
    }
    Ok(seconds)
}

/// Ensure the recovery directory exists, is not a symlink, and has mode `0700` on Unix.
pub fn ensure_secure_dir(dir: &Path) -> Result<(), FwError> {
    if dir.exists() {
        let meta = fs::symlink_metadata(dir).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not inspect recovery directory",
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "recovery path must be a real directory, not a symlink or file",
            ));
        }
    } else {
        fs::create_dir_all(dir).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not create recovery directory",
            )
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not enforce 0700 permissions on recovery directory",
            )
        })?;
    }
    Ok(())
}

/// Write a file atomically (`tmp -> fsync -> rename`) inside `dir` without following symlinks.
pub fn write_atomic_file(dir: &Path, filename: &str, bytes: &[u8]) -> Result<PathBuf, FwError> {
    validate_single_filename("filename", filename)?;
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(FwError::new(
            ErrorCode::MessageTooLarge,
            "recovery artifact exceeds safety size limit",
        ));
    }
    ensure_secure_dir(dir)?;
    let target = dir.join(filename);
    reject_symlink_if_exists(&target)?;

    let tmp_name = format!(".{filename}.tmp.{}", uuid::Uuid::new_v4());
    let tmp_path = dir.join(tmp_name);
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not create temporary recovery file",
            )
        })?;
        file.write_all(bytes).map_err(|_| {
            let _ = fs::remove_file(&tmp_path);
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not write temporary recovery file",
            )
        })?;
        file.sync_all().map_err(|_| {
            let _ = fs::remove_file(&tmp_path);
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not fsync temporary recovery file",
            )
        })?;
    }

    fs::rename(&tmp_path, &target).map_err(|_| {
        let _ = fs::remove_file(&tmp_path);
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not atomically rename recovery file",
        )
    })?;

    #[cfg(unix)]
    {
        if let Ok(dir_handle) = fs::File::open(dir) {
            let _ = dir_handle.sync_all();
        }
    }

    Ok(target)
}

/// Read an artifact inside `dir`, refusing symlinks and verifying its SHA-256 digest.
pub fn read_verified_artifact(
    dir: &Path,
    filename: &str,
    expected_sha256: &str,
) -> Result<(PathBuf, Vec<u8>), FwError> {
    validate_single_filename("filename", filename)?;
    validate_sha256("expected_sha256", expected_sha256)?;
    let path = dir.join(filename);
    let meta = fs::symlink_metadata(&path).map_err(|_| {
        FwError::new(
            ErrorCode::VerificationFailed,
            "required recovery artifact is missing",
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(FwError::new(
            ErrorCode::VerificationFailed,
            "recovery artifact must be a regular file, not a symlink",
        ));
    }
    if meta.len() as usize > MAX_ARTIFACT_BYTES {
        return Err(FwError::new(
            ErrorCode::MessageTooLarge,
            "recovery artifact exceeds safety size limit",
        ));
    }
    let bytes = fs::read(&path).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not read recovery artifact",
        )
    })?;
    let actual = sha256_hex(&bytes);
    if actual != expected_sha256 {
        return Err(FwError::new(
            ErrorCode::VerificationFailed,
            "recovery artifact SHA-256 checksum mismatch; refusing to execute unverified file",
        ));
    }
    Ok((path, bytes))
}

/// Save a validated manifest atomically to `<dir>/recovery-manifest.json`.
pub fn save_manifest(dir: &Path, manifest: &RecoveryManifest) -> Result<PathBuf, FwError> {
    manifest.validate()?;
    let bytes = serde_json::to_vec_pretty(manifest).map_err(|_| {
        FwError::new(
            ErrorCode::InternalError,
            "could not serialize recovery manifest",
        )
    })?;
    write_atomic_file(dir, MANIFEST_FILENAME, &bytes)
}

/// Load and validate `<dir>/recovery-manifest.json`, returning `Ok(None)` if absent.
pub fn load_manifest(dir: &Path) -> Result<Option<RecoveryManifest>, FwError> {
    let path = dir.join(MANIFEST_FILENAME);
    if !path.exists() {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(&path).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not inspect recovery manifest",
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(FwError::new(
            ErrorCode::VerificationFailed,
            "recovery manifest must be a regular file, not a symlink",
        ));
    }
    let bytes = fs::read(&path).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not read recovery manifest",
        )
    })?;
    let manifest: RecoveryManifest = serde_json::from_slice(&bytes).map_err(|_| {
        FwError::new(
            ErrorCode::VerificationFailed,
            "recovery manifest JSON is corrupt",
        )
    })?;
    manifest.validate()?;
    Ok(Some(manifest))
}

/// Format a UTC timestamp consistently for manifests.
pub fn format_utc(instant: DateTime<Utc>) -> String {
    instant.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn reject_symlink_if_exists(path: &Path) -> Result<(), FwError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "refusing to write through a symlink in the recovery directory",
            ));
        }
    }
    Ok(())
}

fn validate_single_filename(field: &str, name: &str) -> Result<(), FwError> {
    if name.is_empty() || name.len() > 128 {
        return Err(FwError::invalid(field, "filename must be 1..128 bytes"));
    }
    if name.contains('/') || name.contains('\\') || name.chars().any(char::is_control) {
        return Err(FwError::invalid(
            field,
            "filename must be a single safe segment",
        ));
    }
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(FwError::invalid(
            field,
            "filename must not contain path traversal segments",
        )),
    }
}

fn validate_sha256(field: &str, value: &str) -> Result<(), FwError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(FwError::invalid(
            field,
            "digest must be 64 lowercase hexadecimal characters",
        ));
    }
    Ok(())
}

fn parse_utc(field: &str, text: &str) -> Result<DateTime<Utc>, FwError> {
    DateTime::parse_from_rfc3339(text)
        .map(|dt| dt.to_utc())
        .map_err(|_| FwError::invalid(field, "timestamp must be valid RFC 3339 UTC"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fwguard-rec-{tag}-{}", uuid::Uuid::new_v4()))
    }

    fn sample_manifest() -> RecoveryManifest {
        let now = Utc
            .with_ymd_and_hms(2026, 12, 11, 12, 0, 0)
            .single()
            .unwrap();
        RecoveryManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            transaction_id: TransactionId::new(),
            expected_policy_revision: PolicyRevisionId::new(1),
            previous_state: PreviousTableState::Absent,
            candidate_artifact_file: "candidate.nft".to_owned(),
            candidate_artifact_sha256: sha256_hex(b"table inet fwguard_filter {}"),
            created_at_utc: format_utc(now),
            deadline_utc: format_utc(now + Duration::seconds(90)),
            source_boot_id: "boot-abc-123".to_owned(),
            generation: 1,
            operator_session_hint: Some("213.134.12.26 -> :9631".to_owned()),
            state: TransactionState::AppliedPending,
        }
    }

    #[test]
    fn manifest_round_trip_and_checksum_verification() {
        let dir = temp_dir("roundtrip");
        let manifest = sample_manifest();
        write_atomic_file(&dir, "candidate.nft", b"table inet fwguard_filter {}").expect("write");
        save_manifest(&dir, &manifest).expect("save");
        let loaded = load_manifest(&dir).expect("load").expect("present");
        assert_eq!(loaded, manifest);

        let (_, bytes) =
            read_verified_artifact(&dir, "candidate.nft", &manifest.candidate_artifact_sha256)
                .expect("verified");
        assert_eq!(bytes, b"table inet fwguard_filter {}");

        // Tampering with the artifact must fail verification.
        fs::write(dir.join("candidate.nft"), b"flush ruleset\n").expect("tamper");
        let err =
            read_verified_artifact(&dir, "candidate.nft", &manifest.candidate_artifact_sha256)
                .expect_err("must reject tampered artifact");
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_traversal_in_manifest_is_rejected() {
        let mut manifest = sample_manifest();
        manifest.candidate_artifact_file = "../evil.nft".to_owned();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn clock_jump_and_boot_id_change_trigger_rollback() {
        let manifest = sample_manifest();
        let created = Utc
            .with_ymd_and_hms(2026, 12, 11, 12, 0, 0)
            .single()
            .unwrap();
        assert_eq!(
            manifest
                .rollback_reason(created + Duration::seconds(30), "boot-abc-123")
                .unwrap(),
            None
        );
        assert_eq!(
            manifest
                .rollback_reason(created + Duration::seconds(90), "boot-abc-123")
                .unwrap(),
            Some("confirmation_deadline_expired")
        );
        assert_eq!(
            manifest
                .rollback_reason(created + Duration::seconds(10), "boot-NEW-999")
                .unwrap(),
            Some("boot_id_changed_with_unconfirmed_transaction")
        );
        assert_eq!(
            manifest
                .rollback_reason(created - Duration::seconds(120), "boot-abc-123")
                .unwrap(),
            Some("host_clock_jumped_backward_during_pending_window")
        );
    }

    #[test]
    fn confirm_window_bounds_are_enforced() {
        assert!(validate_confirm_window(59).is_err());
        assert!(validate_confirm_window(60).is_ok());
        assert!(validate_confirm_window(300).is_ok());
        assert!(validate_confirm_window(301).is_err());
    }
}
