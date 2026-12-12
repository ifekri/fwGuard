//! Language-agnostic normalized security events, proposals and metrics.
//!
//! Every enum serializes to a stable snake_case machine token so `fwguardd`,
//! SQLite audit records, CLI `--json` and `fw-web` i18n bundles share one
//! contract without embedding UI prose inside the detector.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use fw_core::redact::RedactedString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Parsed authentication/connection outcome for a service log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthOutcome {
    /// Rejected password authentication attempt.
    FailedPassword,
    /// Rejected publickey authentication attempt.
    FailedPublicKey,
    /// Attempted login for a non-existent user account.
    InvalidUser,
    /// Exceeded `MaxAuthTries` on one connection.
    MaxAuthAttempts,
    /// Client disconnected during pre-authentication handshake as an authenticating/invalid user.
    PreAuthDisconnect,
    /// Successful authentication (informational; never triggers an automatic ban).
    Accepted,
}

impl AuthOutcome {
    /// Whether this outcome counts toward brute-force failure thresholds.
    pub const fn is_failure(self) -> bool {
        !matches!(self, Self::Accepted)
    }

    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailedPassword => "failed_password",
            Self::FailedPublicKey => "failed_public_key",
            Self::InvalidUser => "invalid_user",
            Self::MaxAuthAttempts => "max_auth_attempts",
            Self::PreAuthDisconnect => "pre_auth_disconnect",
            Self::Accepted => "accepted",
        }
    }
}

/// Confidence level of a parsed event or ban proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Weak signal; alert/observe only.
    Low,
    /// Moderate signal; counts toward threshold.
    Medium,
    /// Authoritative daemon failure event with verified remote peer address.
    High,
}

/// Machine-readable reason code attached to a [`BlockProposal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockReasonCode {
    /// Repeated SSH authentication failures within the configured window.
    SshBruteForce,
    /// Repeated invalid-user SSH probing within the configured window.
    SshInvalidUserFlood,
    /// Repeat offense within the escalation window, receiving an extended ban.
    SshRepeatOffender,
}

impl BlockReasonCode {
    /// Stable machine token (mapped to localized copy in `fw-web`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SshBruteForce => "ssh_brute_force",
            Self::SshInvalidUserFlood => "ssh_invalid_user_flood",
            Self::SshRepeatOffender => "ssh_repeat_offender",
        }
    }
}

/// Why a source IP was exempted from automatic banning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExemptionReasonCode {
    /// Loopback address (`127.0.0.0/8` or `::1`).
    Loopback,
    /// Active SSH management peer or configured emergency admin source.
    ProtectedManagementPeer,
    /// Explicit policy `ignore` entry.
    PolicyIgnoreEntry,
}

impl ExemptionReasonCode {
    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::ProtectedManagementPeer => "protected_management_peer",
            Self::PolicyIgnoreEntry => "policy_ignore_entry",
        }
    }
}

/// One normalized, redacted security event emitted by a parser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Unique event identifier.
    pub event_id: Uuid,
    /// Service name (`"sshd"`).
    pub service: String,
    /// Parser identifier (`"openssh"`).
    pub parser_id: String,
    /// Provenance source (`"journald"`, `"file:/var/log/auth.log"`, `"fixture"`).
    pub origin_source: String,
    /// Event timestamp parsed from the log (or ingestion time if absent).
    pub occurred_at_utc: DateTime<Utc>,
    /// Time the detector ingested the line.
    pub ingested_at_utc: DateTime<Utc>,
    /// Normalized remote peer IP (IPv4-mapped IPv6 already converted to IPv4).
    pub source_ip: IpAddr,
    /// Remote ephemeral TCP port, when reported by `sshd`.
    pub remote_port: Option<u16>,
    /// Bounded, control-char-safe username hint (never passwords/tokens).
    pub account_hint: Option<RedactedString>,
    /// Structured outcome.
    pub outcome: AuthOutcome,
    /// Parser confidence.
    pub confidence: Confidence,
    /// Deduplication fingerprint (`<service>:<ip>:<port>:<second_bucket>`).
    pub fingerprint: String,
}

/// Typed, bounded temporary-ban proposal submitted to the policy authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockProposal {
    /// Unique proposal identifier.
    pub proposal_id: Uuid,
    /// Detector/service origin (`"openssh"`).
    pub parser_id: String,
    /// Normalized IP address to temporarily block.
    pub source_ip: IpAddr,
    /// Structured reason code (language-agnostic).
    pub reason_code: BlockReasonCode,
    /// Number of distinct failures observed inside the sliding window.
    pub failure_count: u32,
    /// Sliding window width in seconds.
    pub window_seconds: u64,
    /// Proposed temporary ban duration in seconds.
    pub ban_seconds: u64,
    /// Repeat-offense tier (`1` = first offense, `2` = second, ...).
    pub offense_level: u32,
    /// Confidence of the underlying events.
    pub confidence: Confidence,
    /// UTC timestamp when the proposal was emitted.
    pub proposed_at_utc: DateTime<Utc>,
    /// UTC timestamp when the temporary ban expires.
    pub expires_at_utc: DateTime<Utc>,
}

/// Outcome of processing one normalized [`SecurityEvent`] through the threshold engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DetectorDecision {
    /// Informational event (such as `Accepted`) or below-confidence signal.
    Informational,
    /// Duplicate of a recently counted attempt (e.g. PAM + sshd double log).
    Duplicate,
    /// Source IP is exempted from automatic blocking.
    Exempted {
        source_ip: IpAddr,
        reason: ExemptionReasonCode,
    },
    /// Failure recorded inside the sliding window; threshold not yet reached.
    Counted {
        source_ip: IpAddr,
        failures_in_window: u32,
        threshold: u32,
    },
    /// Threshold reached; emitted a typed temporary-ban proposal.
    ProposedBan(BlockProposal),
    /// Source IP is currently in post-proposal cooldown so duplicate proposals are suppressed.
    Cooldown {
        source_ip: IpAddr,
        cooldown_until_utc: DateTime<Utc>,
    },
}

/// Health and explainability counters per detector (`docs/08-DETECTION.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorMetrics {
    /// Total raw log lines scanned.
    pub lines_scanned: u64,
    /// Lines matched as structured security events.
    pub events_matched: u64,
    /// Lines skipped as benign/unrelated.
    pub lines_ignored: u64,
    /// Malformed lines rejected defensively without panicking.
    pub parse_errors: u64,
    /// Duplicate events dropped by fingerprinting.
    pub duplicates_dropped: u64,
    /// Failures exempted due to loopback, protected peer, or ignore entry.
    pub exempted_events: u64,
    /// Total temporary-ban proposals emitted.
    pub proposals_emitted: u64,
    /// Current number of tracked source IPs in the bounded sliding window.
    pub tracked_ips: usize,
}
