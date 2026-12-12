//! Versioned request and response envelopes.
//!
//! The wire shape follows `docs/13-API.md`. Peer identity is deliberately absent
//! from the envelope: it comes from the kernel socket credentials, never from
//! client JSON.

use std::collections::BTreeMap;

use fw_core::error::{ErrorCode, FwError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::method::Method;

/// The only API version this build serves.
pub const API_VERSION: u16 = 1;

/// Maximum accepted method name length.
pub const MAX_METHOD_BYTES: usize = 128;

/// A request envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Protocol version.
    pub api_version: u16,
    /// Caller-generated idempotency identifier.
    pub request_id: Uuid,
    /// Method name.
    pub method: String,
    /// Revision the caller expects to mutate.
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// Method parameters.
    #[serde(default)]
    pub params: serde_json::Value,
}

impl RequestEnvelope {
    /// Build a request for a known method.
    pub fn new(method: Method, params: serde_json::Value) -> Self {
        Self {
            api_version: API_VERSION,
            request_id: Uuid::new_v4(),
            method: method.as_str().to_owned(),
            expected_revision: None,
            params,
        }
    }

    /// Validate version, method name and parameter shape.
    pub fn validate(&self) -> Result<Method, FwError> {
        if self.api_version != API_VERSION {
            return Err(FwError::new(
                ErrorCode::UnsupportedApiVersion,
                "the peer requested an API version this build does not serve",
            )
            .with_detail("requested", self.api_version.to_string())
            .with_detail("supported", API_VERSION.to_string()));
        }
        if self.method.is_empty() || self.method.len() > MAX_METHOD_BYTES {
            return Err(FwError::invalid(
                "method",
                format!("method must be 1..{MAX_METHOD_BYTES} bytes"),
            ));
        }
        if self.method.chars().any(char::is_control) {
            return Err(FwError::invalid(
                "method",
                "method must not contain control characters",
            ));
        }
        if !self.params.is_object() && !self.params.is_null() {
            return Err(FwError::invalid(
                "params",
                "params must be a JSON object or null",
            ));
        }
        Method::parse(&self.method)
    }
}

/// A response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    /// Protocol version.
    pub api_version: u16,
    /// Echo of the request identifier.
    pub request_id: Uuid,
    /// Whether the call succeeded.
    pub ok: bool,
    /// Result payload on success.
    pub result: Option<serde_json::Value>,
    /// Error body on failure.
    pub error: Option<ErrorBody>,
}

impl ResponseEnvelope {
    /// Build a success response.
    pub fn success(request_id: Uuid, result: serde_json::Value) -> Self {
        Self {
            api_version: API_VERSION,
            request_id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    /// Build a failure response from a structured error.
    pub fn failure(request_id: Uuid, error: &FwError) -> Self {
        Self {
            api_version: API_VERSION,
            request_id,
            ok: false,
            result: None,
            error: Some(ErrorBody::from(error)),
        }
    }

    /// Validate the response envelope shape.
    pub fn validate(&self) -> Result<(), FwError> {
        if self.api_version != API_VERSION {
            return Err(FwError::new(
                ErrorCode::UnsupportedApiVersion,
                "the response carries an unsupported API version",
            ));
        }
        match (self.ok, self.error.is_some()) {
            (true, true) => Err(FwError::new(
                ErrorCode::InternalError,
                "a successful response must not carry an error",
            )),
            (false, false) => Err(FwError::new(
                ErrorCode::InternalError,
                "a failed response must carry an error",
            )),
            _ => Ok(()),
        }
    }
}

/// Wire form of a structured error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Stable error code.
    pub code: String,
    /// Safe human-readable message.
    pub message: String,
    /// Bounded safe details.
    #[serde(default)]
    pub details: BTreeMap<String, String>,
}

impl From<&FwError> for ErrorBody {
    fn from(error: &FwError) -> Self {
        Self {
            code: error.code().as_str().to_owned(),
            message: error.message().to_owned(),
            details: error.details().clone(),
        }
    }
}

impl ErrorBody {
    /// Rebuild a structured error from the wire form.
    pub fn to_error(&self) -> FwError {
        let code = match self.code.as_str() {
            "INVALID_ARGUMENT" => ErrorCode::InvalidArgument,
            "AUTH_REQUIRED" => ErrorCode::AuthRequired,
            "FORBIDDEN" => ErrorCode::Forbidden,
            "UNSUPPORTED_OS" => ErrorCode::UnsupportedOs,
            "UNSUPPORTED_CAPABILITY" => ErrorCode::UnsupportedCapability,
            "EXTERNAL_FIREWALL_OWNER_ACTIVE" => ErrorCode::ExternalFirewallOwnerActive,
            "POLICY_CONFLICT" => ErrorCode::PolicyConflict,
            "STALE_REVISION" => ErrorCode::StaleRevision,
            "RECOVERY_NOT_ARMED" => ErrorCode::RecoveryNotArmed,
            "APPLY_FAILED" => ErrorCode::ApplyFailed,
            "VERIFICATION_FAILED" => ErrorCode::VerificationFailed,
            "TRANSACTION_EXPIRED" => ErrorCode::TransactionExpired,
            "TIMEOUT" => ErrorCode::Timeout,
            "RATE_LIMITED" => ErrorCode::RateLimited,
            "STORAGE_UNAVAILABLE" => ErrorCode::StorageUnavailable,
            "FEATURE_NOT_AVAILABLE" => ErrorCode::FeatureNotAvailable,
            "NOT_FOUND" => ErrorCode::NotFound,
            "IDEMPOTENCY_CONFLICT" => ErrorCode::IdempotencyConflict,
            "MESSAGE_TOO_LARGE" => ErrorCode::MessageTooLarge,
            "UNSUPPORTED_API_VERSION" => ErrorCode::UnsupportedApiVersion,
            _ => ErrorCode::InternalError,
        };
        let mut error = FwError::new(code, self.message.clone());
        for (key, value) in &self.details {
            error = error.with_detail(key.clone(), value.clone());
        }
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip() {
        let request = RequestEnvelope::new(Method::SystemStatus, serde_json::json!({}));
        let text = serde_json::to_string(&request).expect("serialize");
        let parsed: RequestEnvelope = serde_json::from_str(&text).expect("parse");
        assert_eq!(parsed, request);
        assert_eq!(parsed.validate().expect("valid"), Method::SystemStatus);
    }

    #[test]
    fn wrong_api_version_is_rejected() {
        let mut request = RequestEnvelope::new(Method::SystemStatus, serde_json::json!({}));
        request.api_version = 99;
        let error = request.validate().expect_err("must reject");
        assert_eq!(error.code(), ErrorCode::UnsupportedApiVersion);
    }

    #[test]
    fn unknown_method_is_rejected() {
        let mut request = RequestEnvelope::new(Method::SystemStatus, serde_json::json!({}));
        request.method = "root.shell".to_owned();
        let error = request.validate().expect_err("must reject");
        assert_eq!(error.code(), ErrorCode::NotFound);
    }

    #[test]
    fn non_object_params_are_rejected() {
        let mut request = RequestEnvelope::new(Method::SystemStatus, serde_json::json!({}));
        request.params = serde_json::json!([1, 2, 3]);
        assert!(request.validate().is_err());
    }

    #[test]
    fn error_body_round_trip() {
        let error = FwError::new(ErrorCode::StaleRevision, "stale").with_detail("stored", "12");
        let body = ErrorBody::from(&error);
        let rebuilt = body.to_error();
        assert_eq!(rebuilt.code(), ErrorCode::StaleRevision);
        assert_eq!(
            rebuilt.details().get("stored").map(String::as_str),
            Some("12")
        );
    }

    #[test]
    fn success_and_failure_shapes_are_validated() {
        let request_id = Uuid::new_v4();
        let success = ResponseEnvelope::success(request_id, serde_json::json!({"ok": true}));
        assert!(success.validate().is_ok());
        let failure =
            ResponseEnvelope::failure(request_id, &FwError::new(ErrorCode::Forbidden, "no"));
        assert!(failure.validate().is_ok());
        let broken = ResponseEnvelope {
            api_version: API_VERSION,
            request_id,
            ok: true,
            result: None,
            error: Some(ErrorBody {
                code: "FORBIDDEN".to_owned(),
                message: "no".to_owned(),
                details: BTreeMap::new(),
            }),
        };
        assert!(broken.validate().is_err());
    }
}
