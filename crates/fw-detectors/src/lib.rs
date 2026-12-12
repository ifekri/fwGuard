//! Intrusion-detection pipeline for FWGuard (`docs/08-DETECTION.md`).
//!
//! Design invariants:
//! - **Zero shell execution:** detectors never invoke `nft` or shell commands;
//!   they emit typed [`BlockProposal`] objects consumed by the single policy
//!   authority.
//! - **Zero ReDoS surface:** parsers use linear-time string/token matching
//!   without backtracking regular expressions.
//! - **Language-agnostic contracts:** all outcomes, block reasons and exemption
//!   reasons are stable machine codes so CLI, audit logs and multilingual Web
//!   UIs map them cleanly to any locale.
//! - **Protected management safety:** loopback, active SSH management peers and
//!   policy `Ignore` entries can never be auto-banned.

pub mod event;
pub mod source;
pub mod ssh;
pub mod window;

pub use event::{
    AuthOutcome, BlockProposal, BlockReasonCode, Confidence, DetectorDecision, DetectorMetrics,
    ExemptionReasonCode, SecurityEvent,
};
pub use source::{
    FileTailSource, FixtureLogSource, JournaldSource, LogBatch, LogCursor, LogSource, RawLogRecord,
    ALLOWED_LOG_PATHS, MAX_LOG_LINE_BYTES,
};
pub use ssh::{parse_openssh_line, OPENSSH_PARSER_ID};
pub use window::{
    proposal_to_ip_entry, DetectorConfig, ExemptionSet, SensitivityProfile, SshDetector,
    MAX_TRACKED_IPS,
};
