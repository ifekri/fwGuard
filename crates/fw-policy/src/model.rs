//! Typed policy model and validation from human-authored TOML drafts.
//!
//! The typed model is the only input the compiler accepts. Raw strings are
//! parsed once, at this boundary, and never flow further.

use chrono::{DateTime, SecondsFormat};
use fw_core::addr::{parse_address_value, AddressFamily, IpNetValue};
use fw_core::domain::{
    validate_interface_name, Action, ActorId, AddressSelection, Direction, EntrySource,
    IpEntryAction, PolicyMode, PriorityTier, Protocol,
};
use fw_core::error::{ErrorCode, FwError};
use fw_core::ids::{EntryId, RuleId};
use fw_core::ports::{require_ports_supported, PortSet};
use fw_core::redact::RedactedString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Supported policy schema version.
pub const POLICY_SCHEMA_VERSION: u32 = 1;

/// Default input behavior when no managed rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultInput {
    /// No managed enforcement chain is installed.
    PreserveExisting,
    /// Managed chain accepts unmatched traffic.
    Accept,
    /// Managed chain drops unmatched traffic.
    Drop,
}

/// Scope of an IP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryScope {
    /// Inbound.
    Input,
    /// Outbound.
    Output,
    /// Both directions.
    Both,
}

/// A validated policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Stable rule identifier.
    pub id: RuleId,
    /// Whether the rule participates in evaluation.
    pub enabled: bool,
    /// Direction.
    pub direction: Direction,
    /// Address-family selection.
    pub family: AddressSelection,
    /// Optional interface selector.
    pub interface: Option<String>,
    /// Source networks. Empty means any.
    pub src: Vec<IpNetValue>,
    /// Destination networks. Empty means any.
    pub dst: Vec<IpNetValue>,
    /// Protocol.
    pub protocol: Protocol,
    /// Destination port set. Empty means any port.
    pub dst_ports: PortSet,
    /// Source port set. Empty means any port.
    pub src_ports: PortSet,
    /// Verdict.
    pub action: Action,
    /// Decision tier.
    pub priority: PriorityTier,
    /// Bounded, control-character-safe comment.
    pub comment: RedactedString,
    /// Whether this is a protected management exception.
    pub protected: bool,
}

/// A validated IP entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpEntry {
    /// Stable entry identifier.
    pub id: EntryId,
    /// Normalized network.
    pub network: IpNetValue,
    /// Entry action.
    pub action: IpEntryAction,
    /// Direction scope.
    pub scope: EntryScope,
    /// Origin.
    pub source: EntrySource,
    /// Optional source reference such as a feed or detector ID.
    pub source_reference: Option<String>,
    /// Bounded reason text.
    pub reason: RedactedString,
    /// Optional RFC 3339 expiry.
    pub expires_at_utc: Option<String>,
    /// Whether the entry is a protected management exception.
    pub protected: bool,
}

/// A validated policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDocument {
    /// Schema version.
    pub schema_version: u32,
    /// Revision mode. Only `observe` and `enforcing` are valid in a revision.
    pub mode: PolicyMode,
    /// Default input behavior.
    pub default_input: DefaultInput,
    /// Rules.
    pub rules: Vec<PolicyRule>,
    /// IP entries.
    pub ip_entries: Vec<IpEntry>,
}

/// Raw TOML rule, validated into [`PolicyRule`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRule {
    /// Optional stable identifier; a deterministic ID is derived when absent.
    #[serde(default)]
    pub id: Option<Uuid>,
    /// Enabled flag, true by default.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Direction token.
    pub direction: String,
    /// Family token.
    #[serde(default)]
    pub family: Option<String>,
    /// Interface selector.
    #[serde(default)]
    pub interface: Option<String>,
    /// Source address, CIDR or range.
    #[serde(default)]
    pub src: Option<String>,
    /// Destination address, CIDR or range.
    #[serde(default)]
    pub dst: Option<String>,
    /// Protocol token.
    pub protocol: String,
    /// Destination ports.
    #[serde(default)]
    pub dst_ports: Option<String>,
    /// Source ports.
    #[serde(default)]
    pub src_ports: Option<String>,
    /// Action token.
    pub action: String,
    /// Priority tier token.
    #[serde(default)]
    pub priority: Option<String>,
    /// Comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// Protected management exception.
    #[serde(default)]
    pub protected: bool,
}

/// Raw TOML IP entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawIpEntry {
    /// Optional stable identifier.
    #[serde(default)]
    pub id: Option<Uuid>,
    /// Address, CIDR or range.
    pub address: String,
    /// Action token.
    pub action: String,
    /// Scope token.
    #[serde(default)]
    pub scope: Option<String>,
    /// Source token.
    #[serde(default)]
    pub source: Option<String>,
    /// Optional source reference.
    #[serde(default)]
    pub source_reference: Option<String>,
    /// Reason.
    #[serde(default)]
    pub reason: Option<String>,
    /// RFC 3339 expiry.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Protected management exception.
    #[serde(default)]
    pub protected: bool,
}

/// Raw policy document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPolicyDocument {
    /// Schema version.
    pub schema_version: u32,
    /// Mode token.
    #[serde(default)]
    pub mode: Option<String>,
    /// Default input token.
    #[serde(default)]
    pub default_input: Option<String>,
    /// Rules.
    #[serde(default)]
    pub rules: Vec<RawRule>,
    /// IP entries.
    #[serde(default)]
    pub ip_entries: Vec<RawIpEntry>,
}

fn default_true() -> bool {
    true
}

impl PolicyDocument {
    /// Parse and validate a TOML policy draft.
    pub fn from_toml(text: &str) -> Result<Self, FwError> {
        let raw: RawPolicyDocument = toml::from_str(text).map_err(|error| {
            FwError::new(ErrorCode::InvalidArgument, "policy TOML is malformed")
                .with_detail("toml", error.message().to_owned())
        })?;
        Self::from_raw(raw)
    }

    /// Validate a raw document.
    pub fn from_raw(raw: RawPolicyDocument) -> Result<Self, FwError> {
        if raw.schema_version != POLICY_SCHEMA_VERSION {
            return Err(FwError::invalid(
                "schema_version",
                format!("only schema version {POLICY_SCHEMA_VERSION} is supported"),
            ));
        }
        let mode = match raw.mode.as_deref() {
            None => PolicyMode::Observe,
            Some(value) => parse_mode(value)?,
        };
        if mode == PolicyMode::Maintenance {
            return Err(FwError::invalid(
                "mode",
                "a policy revision may be observe or enforcing, not maintenance",
            ));
        }
        let default_input = match raw.default_input.as_deref() {
            None => DefaultInput::PreserveExisting,
            Some(value) => parse_default_input(value)?,
        };
        let mut rules = Vec::with_capacity(raw.rules.len());
        for (index, raw_rule) in raw.rules.iter().enumerate() {
            rules.push(validate_rule(raw_rule, index)?);
        }
        ensure_unique_rule_ids(&rules)?;
        let mut ip_entries = Vec::with_capacity(raw.ip_entries.len());
        for (index, raw_entry) in raw.ip_entries.iter().enumerate() {
            ip_entries.push(validate_entry(raw_entry, index)?);
        }
        ensure_unique_entry_ids(&ip_entries)?;
        Ok(Self {
            schema_version: raw.schema_version,
            mode,
            default_input,
            rules,
            ip_entries,
        })
    }

    /// Reject rules that the Phase 1 input-only compiler cannot honor.
    pub fn validate_phase1(&self) -> Result<(), FwError> {
        if self
            .rules
            .iter()
            .any(|rule| rule.direction == Direction::Forward)
        {
            return Err(FwError::new(
                ErrorCode::FeatureNotAvailable,
                "forward policy is not available in Phase 1",
            ));
        }
        if self
            .rules
            .iter()
            .any(|rule| rule.direction == Direction::Output)
        {
            return Err(FwError::new(
                ErrorCode::FeatureNotAvailable,
                "outbound filtering is not available in Phase 1; outbound visibility remains read-only",
            ));
        }
        if self
            .ip_entries
            .iter()
            .any(|entry| entry.scope == EntryScope::Output)
        {
            return Err(FwError::new(
                ErrorCode::FeatureNotAvailable,
                "outbound IP entries are not available in Phase 1",
            ));
        }
        Ok(())
    }
}

fn validate_rule(raw: &RawRule, index: usize) -> Result<PolicyRule, FwError> {
    let prefix = format!("rules[{index}]");
    let direction = parse_direction(&raw.direction, &format!("{prefix}.direction"))?;
    let family = match raw.family.as_deref() {
        None => AddressSelection::Both,
        Some(value) => parse_family(value, &format!("{prefix}.family"))?,
    };
    if let Some(interface) = raw.interface.as_deref() {
        validate_interface_name(interface)
            .map_err(|error| error.with_detail("field", format!("{prefix}.interface")))?;
    }
    let src = parse_networks(raw.src.as_deref(), &format!("{prefix}.src"))?;
    let dst = parse_networks(raw.dst.as_deref(), &format!("{prefix}.dst"))?;
    check_family(family, &src, &format!("{prefix}.src"))?;
    check_family(family, &dst, &format!("{prefix}.dst"))?;

    let protocol = parse_protocol(&raw.protocol, &format!("{prefix}.protocol"))?;
    check_protocol_family(protocol, family, &format!("{prefix}.protocol"))?;

    let dst_ports = match raw.dst_ports.as_deref() {
        None => PortSet::default(),
        Some(value) => PortSet::parse_list(value)
            .map_err(|error| error.with_detail("field", format!("{prefix}.dst_ports")))?,
    };
    let src_ports = match raw.src_ports.as_deref() {
        None => PortSet::default(),
        Some(value) => PortSet::parse_list(value)
            .map_err(|error| error.with_detail("field", format!("{prefix}.src_ports")))?,
    };
    require_ports_supported(protocol.supports_ports(), &dst_ports)
        .map_err(|error| error.with_detail("field", format!("{prefix}.dst_ports")))?;
    require_ports_supported(protocol.supports_ports(), &src_ports)
        .map_err(|error| error.with_detail("field", format!("{prefix}.src_ports")))?;

    let action = parse_action(&raw.action, &format!("{prefix}.action"))?;
    let priority = match raw.priority.as_deref() {
        Some(value) => parse_tier(value, &format!("{prefix}.priority"))?,
        None if raw.protected => PriorityTier::ProtectedManagement,
        None if action.is_deny() => PriorityTier::AdminDeny,
        None => PriorityTier::ServiceAllow,
    };
    if raw.protected && priority != PriorityTier::ProtectedManagement {
        return Err(FwError::invalid(
            format!("{prefix}.priority"),
            "a protected rule must use the protected_management tier",
        ));
    }
    let id = match raw.id {
        Some(id) => RuleId::from_uuid(id),
        None => RuleId::from_uuid(deterministic_id(raw)?),
    };
    Ok(PolicyRule {
        id,
        enabled: raw.enabled,
        direction,
        family,
        interface: raw.interface.clone(),
        src,
        dst,
        protocol,
        dst_ports,
        src_ports,
        action,
        priority,
        comment: RedactedString::comment(raw.comment.as_deref().unwrap_or("")),
        protected: raw.protected,
    })
}

fn validate_entry(raw: &RawIpEntry, index: usize) -> Result<IpEntry, FwError> {
    let prefix = format!("ip_entries[{index}]");
    let networks = parse_networks(Some(&raw.address), &format!("{prefix}.address"))?;
    if networks.len() != 1 {
        return Err(FwError::invalid(
            format!("{prefix}.address"),
            "an IP entry must describe exactly one network after normalization",
        ));
    }
    let action = parse_entry_action(&raw.action, &format!("{prefix}.action"))?;
    let scope = match raw.scope.as_deref() {
        None => EntryScope::Input,
        Some(value) => parse_scope(value, &format!("{prefix}.scope"))?,
    };
    let source = match raw.source.as_deref() {
        None => EntrySource::Manual,
        Some(value) => parse_entry_source(value, &format!("{prefix}.source"))?,
    };
    let expires_at_utc = match raw.expires_at.as_deref() {
        None => None,
        Some(value) => {
            let parsed = DateTime::parse_from_rfc3339(value).map_err(|_| {
                FwError::invalid(format!("{prefix}.expires_at"), "expiry must be RFC 3339")
            })?;
            Some(parsed.to_utc().to_rfc3339_opts(SecondsFormat::Secs, true))
        }
    };
    let source_reference = match raw.source_reference.as_deref() {
        None => None,
        Some(value) => {
            if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
                return Err(FwError::invalid(
                    format!("{prefix}.source_reference"),
                    "source_reference must be 1..128 bytes without control characters",
                ));
            }
            Some(value.to_owned())
        }
    };
    let id = match raw.id {
        Some(id) => EntryId::from_uuid(id),
        None => EntryId::from_uuid(deterministic_entry_id(raw)?),
    };
    Ok(IpEntry {
        id,
        network: networks[0],
        action,
        scope,
        source,
        source_reference,
        reason: RedactedString::comment(raw.reason.as_deref().unwrap_or("")),
        expires_at_utc,
        protected: raw.protected,
    })
}

fn parse_networks(value: Option<&str>, field: &str) -> Result<Vec<IpNetValue>, FwError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    parse_address_value(value).map_err(|error| error.with_detail("field", field))
}

fn check_family(
    selection: AddressSelection,
    networks: &[IpNetValue],
    field: &str,
) -> Result<(), FwError> {
    for network in networks {
        let mismatch = match selection {
            AddressSelection::V4 => network.family() == AddressFamily::V6,
            AddressSelection::V6 => network.family() == AddressFamily::V4,
            AddressSelection::Both => false,
        };
        if mismatch {
            return Err(FwError::invalid(
                field,
                "address family does not match the rule family selection",
            ));
        }
    }
    Ok(())
}

fn check_protocol_family(
    protocol: Protocol,
    family: AddressSelection,
    field: &str,
) -> Result<(), FwError> {
    let invalid = match protocol {
        Protocol::Icmp => matches!(family, AddressSelection::V6 | AddressSelection::Both),
        Protocol::Icmpv6 => matches!(family, AddressSelection::V4 | AddressSelection::Both),
        _ => false,
    };
    if invalid {
        return Err(FwError::invalid(
            field,
            "protocol family does not match the rule family selection",
        ));
    }
    Ok(())
}

fn ensure_unique_rule_ids(rules: &[PolicyRule]) -> Result<(), FwError> {
    for (index, rule) in rules.iter().enumerate() {
        if rules[..index].iter().any(|earlier| earlier.id == rule.id) {
            return Err(FwError::invalid(
                format!("rules[{index}].id"),
                "duplicate rule identifier",
            ));
        }
    }
    Ok(())
}

fn ensure_unique_entry_ids(entries: &[IpEntry]) -> Result<(), FwError> {
    for (index, entry) in entries.iter().enumerate() {
        if entries[..index]
            .iter()
            .any(|earlier| earlier.id == entry.id)
        {
            return Err(FwError::invalid(
                format!("ip_entries[{index}].id"),
                "duplicate entry identifier",
            ));
        }
    }
    Ok(())
}

fn deterministic_id(raw: &RawRule) -> Result<Uuid, FwError> {
    let key = serde_json::to_vec(raw).map_err(|_| {
        FwError::new(
            ErrorCode::InternalError,
            "could not canonicalize rule identity",
        )
    })?;
    Ok(Uuid::new_v5(&Uuid::NAMESPACE_OID, &key))
}

fn deterministic_entry_id(raw: &RawIpEntry) -> Result<Uuid, FwError> {
    let key = serde_json::to_vec(raw).map_err(|_| {
        FwError::new(
            ErrorCode::InternalError,
            "could not canonicalize entry identity",
        )
    })?;
    Ok(Uuid::new_v5(&Uuid::NAMESPACE_OID, &key))
}

fn parse_mode(value: &str) -> Result<PolicyMode, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "observe" => Ok(PolicyMode::Observe),
        "enforcing" => Ok(PolicyMode::Enforcing),
        "maintenance" => Ok(PolicyMode::Maintenance),
        _ => Err(FwError::invalid(
            "mode",
            "expected observe, enforcing or maintenance",
        )),
    }
}

fn parse_default_input(value: &str) -> Result<DefaultInput, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "preserve_existing" => Ok(DefaultInput::PreserveExisting),
        "accept" => Ok(DefaultInput::Accept),
        "drop" => Ok(DefaultInput::Drop),
        _ => Err(FwError::invalid(
            "default_input",
            "expected preserve_existing, accept or drop",
        )),
    }
}

fn parse_direction(value: &str, field: &str) -> Result<Direction, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "in" | "input" => Ok(Direction::Input),
        "out" | "output" => Ok(Direction::Output),
        "forward" => Ok(Direction::Forward),
        _ => Err(FwError::invalid(field, "expected in, out or forward")),
    }
}

fn parse_family(value: &str, field: &str) -> Result<AddressSelection, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "v4" | "ipv4" | "4" => Ok(AddressSelection::V4),
        "v6" | "ipv6" | "6" => Ok(AddressSelection::V6),
        "both" | "any" => Ok(AddressSelection::Both),
        _ => Err(FwError::invalid(field, "expected v4, v6 or both")),
    }
}

fn parse_protocol(value: &str, field: &str) -> Result<Protocol, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "icmp" => Ok(Protocol::Icmp),
        "icmpv6" => Ok(Protocol::Icmpv6),
        "any" => Ok(Protocol::Any),
        _ => Err(FwError::invalid(
            field,
            "expected tcp, udp, icmp, icmpv6 or any",
        )),
    }
}

fn parse_action(value: &str, field: &str) -> Result<Action, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "allow" | "accept" => Ok(Action::Accept),
        "deny" | "drop" => Ok(Action::Drop),
        "reject" => Ok(Action::Reject),
        "log_then_drop" | "log-drop" => Ok(Action::LogThenDrop),
        _ => Err(FwError::invalid(
            field,
            "expected allow, deny, reject or log_then_drop",
        )),
    }
}

fn parse_tier(value: &str, field: &str) -> Result<PriorityTier, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "kernel_essential" => Ok(PriorityTier::KernelEssential),
        "protected_management" => Ok(PriorityTier::ProtectedManagement),
        "admin_deny" => Ok(PriorityTier::AdminDeny),
        "high_trust_allow" => Ok(PriorityTier::HighTrustAllow),
        "temporary_ban" => Ok(PriorityTier::TemporaryBan),
        "intelligence" => Ok(PriorityTier::Intelligence),
        "service_allow" => Ok(PriorityTier::ServiceAllow),
        "default" => Ok(PriorityTier::Default),
        _ => Err(FwError::invalid(field, "unknown priority tier")),
    }
}

fn parse_entry_action(value: &str, field: &str) -> Result<IpEntryAction, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(IpEntryAction::Allow),
        "block" | "deny" => Ok(IpEntryAction::Block),
        "ignore" => Ok(IpEntryAction::Ignore),
        _ => Err(FwError::invalid(field, "expected allow, block or ignore")),
    }
}

fn parse_scope(value: &str, field: &str) -> Result<EntryScope, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "input" | "in" => Ok(EntryScope::Input),
        "output" | "out" => Ok(EntryScope::Output),
        "both" => Ok(EntryScope::Both),
        _ => Err(FwError::invalid(field, "expected input, output or both")),
    }
}

fn parse_entry_source(value: &str, field: &str) -> Result<EntrySource, FwError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "manual" => Ok(EntrySource::Manual),
        "detector" => Ok(EntrySource::Detector),
        "feed" => Ok(EntrySource::Feed),
        "cluster" => Ok(EntrySource::Cluster),
        "recovery" => Ok(EntrySource::Recovery),
        _ => Err(FwError::invalid(field, "unknown entry source")),
    }
}

/// Helper used by callers that need a stable actor for a draft.
pub fn system_actor() -> ActorId {
    ActorId::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
schema_version = 1
mode = "enforcing"
default_input = "accept"

[[rules]]
id = "8a7c3f6e-1c2d-4f5a-9b8c-7d6e5f4a3b2c"
direction = "in"
family = "both"
interface = "eth0"
protocol = "tcp"
dst_ports = "22,443"
action = "allow"
priority = "high_trust_allow"
comment = "management and web"

[[rules]]
id = "1b2c3d4e-5f60-4718-9a2b-3c4d5e6f7081"
direction = "in"
family = "v4"
src = "203.0.113.0/24"
protocol = "tcp"
dst_ports = "22"
action = "deny"
priority = "admin_deny"
comment = "blocked office range"

[[ip_entries]]
id = "2c3d4e5f-6071-4829-8a3b-4c5d6e7f8091"
address = "198.51.100.0/24"
action = "block"
reason = "repeated failures"
expires_at = "2026-12-01T12:00:00Z"
"#;

    #[test]
    fn parses_valid_dual_stack_document() {
        let document = PolicyDocument::from_toml(VALID).expect("valid");
        assert_eq!(document.rules.len(), 2);
        assert_eq!(document.ip_entries.len(), 1);
        assert_eq!(document.default_input, DefaultInput::Accept);
        assert!(document.validate_phase1().is_ok());
    }

    #[test]
    fn rejects_invalid_port() {
        let text = r#"
schema_version = 1
[[rules]]
direction = "in"
protocol = "tcp"
dst_ports = "0"
action = "allow"
"#;
        let error = PolicyDocument::from_toml(text).expect_err("must fail");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            error.details().get("field").map(String::as_str),
            Some("rules[0].dst_ports")
        );
    }

    #[test]
    fn rejects_family_mismatch() {
        let text = r#"
schema_version = 1
[[rules]]
direction = "in"
family = "v4"
src = "2001:db8::/32"
protocol = "tcp"
action = "allow"
"#;
        assert!(PolicyDocument::from_toml(text).is_err());
    }

    #[test]
    fn rejects_ports_on_icmp() {
        let text = r#"
schema_version = 1
[[rules]]
direction = "in"
family = "v4"
protocol = "icmp"
dst_ports = "80"
action = "allow"
"#;
        assert!(PolicyDocument::from_toml(text).is_err());
    }

    #[test]
    fn rejects_duplicate_ids() {
        let text = r#"
schema_version = 1
[[rules]]
id = "8a7c3f6e-1c2d-4f5a-9b8c-7d6e5f4a3b2c"
direction = "in"
protocol = "tcp"
action = "allow"
[[rules]]
id = "8a7c3f6e-1c2d-4f5a-9b8c-7d6e5f4a3b2c"
direction = "in"
protocol = "udp"
action = "allow"
"#;
        assert!(PolicyDocument::from_toml(text).is_err());
    }

    #[test]
    fn missing_ids_are_deterministic() {
        let text = r#"
schema_version = 1
[[rules]]
direction = "in"
protocol = "tcp"
dst_ports = "22"
action = "allow"
"#;
        let first = PolicyDocument::from_toml(text).expect("first");
        let second = PolicyDocument::from_toml(text).expect("second");
        assert_eq!(first.rules[0].id, second.rules[0].id);
    }

    #[test]
    fn protected_rule_requires_protected_tier() {
        let text = r#"
schema_version = 1
[[rules]]
direction = "in"
protocol = "tcp"
dst_ports = "22"
action = "allow"
priority = "service_allow"
protected = true
"#;
        assert!(PolicyDocument::from_toml(text).is_err());
    }

    #[test]
    fn forward_rules_are_typed_but_not_phase1_available() {
        let text = r#"
schema_version = 1
[[rules]]
direction = "forward"
protocol = "any"
action = "accept"
"#;
        let document = PolicyDocument::from_toml(text).expect("typed");
        let error = document.validate_phase1().expect_err("not available");
        assert_eq!(error.code(), ErrorCode::FeatureNotAvailable);
    }

    #[test]
    fn invalid_expiry_is_rejected() {
        let text = r#"
schema_version = 1
[[ip_entries]]
address = "192.0.2.1"
action = "block"
expires_at = "tomorrow"
"#;
        assert!(PolicyDocument::from_toml(text).is_err());
    }

    #[test]
    fn unsupported_schema_is_rejected() {
        let text = "schema_version = 99\n";
        assert!(PolicyDocument::from_toml(text).is_err());
    }

    #[test]
    fn unknown_toml_fields_fail_closed() {
        let typo_rule = r#"
schema_version = 1
[[rules]]
direction = "in"
protocol = "tcp"
dst_port = "22"
action = "allow"
"#;
        assert!(PolicyDocument::from_toml(typo_rule).is_err());

        let typo_top = "schema_version = 1\ndefault_in = \"drop\"\n";
        assert!(PolicyDocument::from_toml(typo_top).is_err());
    }

    #[test]
    fn invalid_source_reference_is_rejected_not_dropped() {
        let text = r#"
schema_version = 1
[[ip_entries]]
address = "192.0.2.1"
action = "block"
source_reference = "bad\nref"
"#;
        let error = PolicyDocument::from_toml(text).expect_err("must reject");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn outbound_ip_entry_is_refused_in_phase1() {
        let text = r#"
schema_version = 1
[[ip_entries]]
address = "192.0.2.1"
action = "block"
scope = "output"
"#;
        let doc = PolicyDocument::from_toml(text).expect("typed");
        let error = doc.validate_phase1().expect_err("not available");
        assert_eq!(error.code(), ErrorCode::FeatureNotAvailable);
    }
}
