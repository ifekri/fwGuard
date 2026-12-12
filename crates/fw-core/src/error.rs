//! Stable error taxonomy and process exit-code mapping.
//!
//! The string codes follow `docs/13-API.md`; the exit codes follow
//! `docs/11-CLI-TUI.md`. Every error code maps to exactly one exit code so a
//! caller never has to guess. See `docs/30-IMPLEMENTATION-MAP.md` conflict C-08.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable machine-readable error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// Caller input failed validation.
    InvalidArgument,
    /// Authentication is required before the method may run.
    AuthRequired,
    /// The authenticated identity is not permitted to run the method.
    Forbidden,
    /// The host operating system is not a supported target.
    UnsupportedOs,
    /// A required host capability is missing.
    UnsupportedCapability,
    /// Another firewall manager owns filtering hooks.
    ExternalFirewallOwnerActive,
    /// Two policy statements cannot both be satisfied.
    PolicyConflict,
    /// The caller's expected revision is no longer current.
    StaleRevision,
    /// Independent recovery is not armed, so mutation must not begin.
    RecoveryNotArmed,
    /// A kernel apply operation failed.
    ApplyFailed,
    /// A kernel readback did not match the expected candidate.
    VerificationFailed,
    /// The transaction deadline has passed.
    TransactionExpired,
    /// An operation exceeded its deadline.
    Timeout,
    /// A caller exceeded an allowed rate.
    RateLimited,
    /// Durable storage is unavailable or unhealthy.
    StorageUnavailable,
    /// The feature is not available in this release or on this platform.
    FeatureNotAvailable,
    /// An internal invariant was breached.
    InternalError,
    /// A requested object does not exist.
    NotFound,
    /// A repeated request identifier carried a different payload.
    IdempotencyConflict,
    /// A framed message exceeded the allowed size.
    MessageTooLarge,
    /// The peer requested an API version this build cannot serve.
    UnsupportedApiVersion,
}

impl ErrorCode {
    /// Stable string representation used in JSON and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::AuthRequired => "AUTH_REQUIRED",
            Self::Forbidden => "FORBIDDEN",
            Self::UnsupportedOs => "UNSUPPORTED_OS",
            Self::UnsupportedCapability => "UNSUPPORTED_CAPABILITY",
            Self::ExternalFirewallOwnerActive => "EXTERNAL_FIREWALL_OWNER_ACTIVE",
            Self::PolicyConflict => "POLICY_CONFLICT",
            Self::StaleRevision => "STALE_REVISION",
            Self::RecoveryNotArmed => "RECOVERY_NOT_ARMED",
            Self::ApplyFailed => "APPLY_FAILED",
            Self::VerificationFailed => "VERIFICATION_FAILED",
            Self::TransactionExpired => "TRANSACTION_EXPIRED",
            Self::Timeout => "TIMEOUT",
            Self::RateLimited => "RATE_LIMITED",
            Self::StorageUnavailable => "STORAGE_UNAVAILABLE",
            Self::FeatureNotAvailable => "FEATURE_NOT_AVAILABLE",
            Self::InternalError => "INTERNAL_ERROR",
            Self::NotFound => "NOT_FOUND",
            Self::IdempotencyConflict => "IDEMPOTENCY_CONFLICT",
            Self::MessageTooLarge => "MESSAGE_TOO_LARGE",
            Self::UnsupportedApiVersion => "UNSUPPORTED_API_VERSION",
        }
    }

    /// Process exit code defined by `docs/11-CLI-TUI.md`.
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::InvalidArgument
            | Self::PolicyConflict
            | Self::NotFound
            | Self::MessageTooLarge => 2,
            Self::AuthRequired | Self::Forbidden => 3,
            Self::UnsupportedOs
            | Self::UnsupportedCapability
            | Self::ExternalFirewallOwnerActive => 4,
            Self::ApplyFailed
            | Self::VerificationFailed
            | Self::Timeout
            | Self::RateLimited
            | Self::StorageUnavailable => 5,
            Self::StaleRevision | Self::TransactionExpired | Self::IdempotencyConflict => 6,
            Self::RecoveryNotArmed => 7,
            Self::FeatureNotAvailable | Self::UnsupportedApiVersion => 8,
            Self::InternalError => 9,
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured FWGuard error with a stable code, safe message and bounded details.
#[derive(Debug, Error)]
#[error("{code}: {message}")]
pub struct FwError {
    code: ErrorCode,
    message: String,
    details: BTreeMap<String, String>,
}

impl FwError {
    /// Build an error from a code and a message that is safe to show an operator.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: BTreeMap::new(),
        }
    }

    /// Convenience constructor for validation failures with a field path.
    pub fn invalid(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message).with_detail("field", field)
    }

    /// Attach a bounded, non-secret detail value.
    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        if key.len() <= 64 && self.details.len() < 16 {
            self.details.insert(key, value.into());
        }
        self
    }

    /// Stable error code.
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Safe human-readable message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Bounded detail map.
    pub fn details(&self) -> &BTreeMap<String, String> {
        &self.details
    }

    /// Process exit code for the CLI.
    pub const fn exit_code(&self) -> u8 {
        self.code.exit_code()
    }
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, FwError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_documented_contract() {
        assert_eq!(ErrorCode::InvalidArgument.exit_code(), 2);
        assert_eq!(ErrorCode::Forbidden.exit_code(), 3);
        assert_eq!(ErrorCode::UnsupportedOs.exit_code(), 4);
        assert_eq!(ErrorCode::ExternalFirewallOwnerActive.exit_code(), 4);
        assert_eq!(ErrorCode::ApplyFailed.exit_code(), 5);
        assert_eq!(ErrorCode::StaleRevision.exit_code(), 6);
        assert_eq!(ErrorCode::RecoveryNotArmed.exit_code(), 7);
        assert_eq!(ErrorCode::FeatureNotAvailable.exit_code(), 8);
        assert_eq!(ErrorCode::InternalError.exit_code(), 9);
    }

    #[test]
    fn every_code_has_a_stable_string_and_nonzero_exit_except_success_absence() {
        let codes = [
            ErrorCode::InvalidArgument,
            ErrorCode::AuthRequired,
            ErrorCode::Forbidden,
            ErrorCode::UnsupportedOs,
            ErrorCode::UnsupportedCapability,
            ErrorCode::ExternalFirewallOwnerActive,
            ErrorCode::PolicyConflict,
            ErrorCode::StaleRevision,
            ErrorCode::RecoveryNotArmed,
            ErrorCode::ApplyFailed,
            ErrorCode::VerificationFailed,
            ErrorCode::TransactionExpired,
            ErrorCode::Timeout,
            ErrorCode::RateLimited,
            ErrorCode::StorageUnavailable,
            ErrorCode::FeatureNotAvailable,
            ErrorCode::InternalError,
            ErrorCode::NotFound,
            ErrorCode::IdempotencyConflict,
            ErrorCode::MessageTooLarge,
            ErrorCode::UnsupportedApiVersion,
        ];
        for code in codes {
            assert!(!code.as_str().is_empty());
            assert!(code.exit_code() >= 2 && code.exit_code() <= 9);
        }
    }

    #[test]
    fn validation_error_carries_field_path() {
        let err = FwError::invalid("detectors.ssh.max_failures", "must be at least 2");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.details().get("field").map(String::as_str),
            Some("detectors.ssh.max_failures")
        );
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn detail_map_is_bounded() {
        let mut err = FwError::new(ErrorCode::InvalidArgument, "bad");
        for index in 0..100 {
            err = err.with_detail(format!("k{index}"), "v");
        }
        assert!(err.details().len() <= 16);
    }
}
