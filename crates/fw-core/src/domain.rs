//! Shared domain enums and bounded identifiers.
//!
//! `PriorityTier` encodes the *decision* order resolved in ADR 0002. Display
//! code may render a different numeric legend, but evaluation follows this
//! order so an explicit administrator deny wins over an ordinary allow.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::FwError;

/// Traffic direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Traffic destined for the host.
    Input,
    /// Traffic originating from the host.
    Output,
    /// Traffic forwarded through the host.
    Forward,
}

impl Direction {
    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
            Self::Forward => "forward",
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Address-family selection for a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressSelection {
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
    /// Both families, compiled as family-correct rules.
    Both,
}

/// Transport or control protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP for IPv4.
    Icmp,
    /// ICMPv6 for IPv6.
    Icmpv6,
    /// Any protocol.
    Any,
}

impl Protocol {
    /// Whether this protocol carries TCP/UDP port selectors.
    pub const fn supports_ports(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }

    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Icmpv6 => "icmpv6",
            Self::Any => "any",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verdict of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Permit the traffic inside the owned chain.
    Accept,
    /// Silently discard the traffic.
    Drop,
    /// Reject with a protocol-appropriate response.
    Reject,
    /// Log at a bounded rate and then drop.
    LogThenDrop,
}

impl Action {
    /// Whether this action denies traffic.
    pub const fn is_deny(self) -> bool {
        matches!(self, Self::Drop | Self::Reject | Self::LogThenDrop)
    }

    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Drop => "drop",
            Self::Reject => "reject",
            Self::LogThenDrop => "log_then_drop",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Decision order inside the owned input chain (ADR 0002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityTier {
    /// Loopback, established/related, required ICMPv6.
    KernelEssential = 0,
    /// Narrow management exception for the active SSH path.
    ProtectedManagement = 1,
    /// Explicit administrator deny (wins over ordinary allow).
    AdminDeny = 2,
    /// High-trust administrator allow.
    HighTrustAllow = 3,
    /// Temporary manual or detector ban.
    TemporaryBan = 4,
    /// Intelligence-derived rule.
    Intelligence = 5,
    /// Service or port allow.
    ServiceAllow = 6,
    /// Chain default policy.
    Default = 7,
}

impl PriorityTier {
    /// Numeric decision rank.
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KernelEssential => "kernel_essential",
            Self::ProtectedManagement => "protected_management",
            Self::AdminDeny => "admin_deny",
            Self::HighTrustAllow => "high_trust_allow",
            Self::TemporaryBan => "temporary_ban",
            Self::Intelligence => "intelligence",
            Self::ServiceAllow => "service_allow",
            Self::Default => "default",
        }
    }
}

impl fmt::Display for PriorityTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Runtime mode of the installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    /// Inspect and plan only; no enforcement.
    Observe,
    /// Enforce the accepted policy.
    Enforcing,
    /// Temporarily pause non-essential work without changing kernel policy.
    Maintenance,
}

/// Lifecycle state of a policy revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevisionStatus {
    /// Being edited.
    Draft,
    /// Passed validation.
    Validated,
    /// Applied and awaiting confirmation.
    Pending,
    /// Current accepted head.
    Accepted,
    /// Refused by validation or an operator.
    Rejected,
    /// A previously accepted revision restored by recovery.
    Restored,
}

/// Action of an IP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpEntryAction {
    /// Permit inside the owned chain.
    Allow,
    /// Deny inside the owned chain.
    Block,
    /// Exempt from detectors; not a packet-filter ACCEPT.
    Ignore,
}

/// Origin of a dynamic entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntrySource {
    /// Created by an operator.
    Manual,
    /// Created by a detector.
    Detector,
    /// Imported from a feed.
    Feed,
    /// Delivered by cluster coordination.
    Cluster,
    /// Created by the recovery subsystem.
    Recovery,
}

/// Bounded actor identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ActorId(String);

/// Maximum actor identifier length in bytes.
pub const MAX_ACTOR_ID_BYTES: usize = 128;

impl ActorId {
    /// Validate and construct an actor identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, FwError> {
        let value = value.into();
        if value.is_empty() {
            return Err(FwError::invalid("actor", "actor must not be empty"));
        }
        if value.len() > MAX_ACTOR_ID_BYTES {
            return Err(FwError::invalid(
                "actor",
                format!("actor must be at most {MAX_ACTOR_ID_BYTES} bytes"),
            ));
        }
        if value.chars().any(char::is_control) {
            return Err(FwError::invalid(
                "actor",
                "actor must not contain control characters",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ActorId {
    type Err = FwError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl Default for ActorId {
    fn default() -> Self {
        Self("system".to_owned())
    }
}

/// Validate an interface name used as a selector.
///
/// Linux interface names are at most 15 bytes and may not contain `/`, `\`,
/// whitespace or control characters. This keeps a name from becoming syntax.
pub fn validate_interface_name(value: &str) -> Result<(), FwError> {
    if value.is_empty() {
        return Err(FwError::invalid(
            "interface",
            "interface name must not be empty",
        ));
    }
    if value.len() > 15 {
        return Err(FwError::invalid(
            "interface",
            "interface name must be at most 15 bytes",
        ));
    }
    if value
        .chars()
        .any(|ch| !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':' | '@')))
    {
        return Err(FwError::invalid(
            "interface",
            "interface name must use only ASCII letters, digits, '.', '_', '-', ':' or '@'",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn decision_rank_puts_deny_before_ordinary_allow() {
        assert!(PriorityTier::ProtectedManagement < PriorityTier::AdminDeny);
        assert!(PriorityTier::AdminDeny < PriorityTier::HighTrustAllow);
        assert!(PriorityTier::HighTrustAllow < PriorityTier::TemporaryBan);
    }

    #[test]
    fn protocols_report_port_support() {
        assert!(Protocol::Tcp.supports_ports());
        assert!(Protocol::Udp.supports_ports());
        assert!(!Protocol::Icmp.supports_ports());
        assert!(!Protocol::Any.supports_ports());
    }

    #[test]
    fn deny_actions_are_classified() {
        assert!(Action::Drop.is_deny());
        assert!(Action::Reject.is_deny());
        assert!(Action::LogThenDrop.is_deny());
        assert!(!Action::Accept.is_deny());
    }

    #[test]
    fn actor_id_rejects_empty_long_and_control() {
        assert!(ActorId::new("root").is_ok());
        assert!(ActorId::new("").is_err());
        assert!(ActorId::new("x".repeat(MAX_ACTOR_ID_BYTES + 1)).is_err());
        assert!(ActorId::new("bad\nactor").is_err());
    }

    #[test]
    fn interface_validation_blocks_syntax_characters() {
        assert!(validate_interface_name("eth0").is_ok());
        assert!(validate_interface_name("br-0123456789ab").is_ok());
        assert!(validate_interface_name("").is_err());
        assert!(validate_interface_name("eth 0").is_err());
        assert!(validate_interface_name("eth0;rm").is_err());
        assert!(validate_interface_name("a/b").is_err());
        assert!(validate_interface_name(&"x".repeat(16)).is_err());
    }

    #[test]
    fn enums_serialize_to_stable_tokens() {
        assert_eq!(
            serde_json::to_string(&Direction::Input).expect("json"),
            "\"input\""
        );
        assert_eq!(
            serde_json::to_string(&PriorityTier::AdminDeny).expect("json"),
            "\"admin_deny\""
        );
        assert_eq!(Action::LogThenDrop.as_str(), "log_then_drop");
    }

    #[test]
    fn error_code_is_not_confused_with_actor() {
        let err = ActorId::new("bad\u{0}actor").expect_err("control char");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }
}
