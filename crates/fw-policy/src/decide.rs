//! Model-based evaluation of the managed input policy.
//!
//! This is a model explanation, not a packet-path test. It answers "what would
//! this revision decide for this flow inside the managed chain", and it records
//! a trace for every rule it considered. The evaluation order is the one fixed
//! by ADR 0002: protected management, explicit administrator deny, high-trust
//! allow, temporary ban, intelligence, service allow, then the default.

use std::net::IpAddr;

use fw_core::addr::AddressFamily;
use fw_core::domain::{Action, Direction, IpEntryAction, PriorityTier, Protocol};
use fw_core::error::FwError;
use fw_core::ids::RuleId;
use serde::{Deserialize, Serialize};

use crate::model::{DefaultInput, EntryScope, PolicyDocument, PolicyRule};

/// One flow to evaluate against the managed policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketQuery {
    /// Direction of the flow.
    pub direction: Direction,
    /// Address family of both endpoints.
    pub family: AddressFamily,
    /// Ingress or egress interface, when the caller knows it.
    pub interface: Option<String>,
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// Transport or control protocol.
    pub protocol: Protocol,
    /// Destination port, when the protocol carries ports.
    pub dst_port: Option<u16>,
    /// Source port, when the caller knows it.
    pub src_port: Option<u16>,
}

/// Why a rule was or was not selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceReason {
    /// The rule matched and produced the verdict.
    Matched,
    /// The rule is disabled.
    Disabled,
    /// The rule is for a different direction.
    DirectionMismatch,
    /// The rule selects a different address family.
    FamilyMismatch,
    /// The rule requires a different interface.
    InterfaceMismatch,
    /// The source address is outside the rule's source set.
    SourceMismatch,
    /// The destination address is outside the rule's destination set.
    DestinationMismatch,
    /// The rule selects a different protocol.
    ProtocolMismatch,
    /// The destination port is outside the rule's port set.
    DestinationPortMismatch,
    /// The source port is outside the rule's port set.
    SourcePortMismatch,
}

impl TraceReason {
    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Disabled => "disabled",
            Self::DirectionMismatch => "direction_mismatch",
            Self::FamilyMismatch => "family_mismatch",
            Self::InterfaceMismatch => "interface_mismatch",
            Self::SourceMismatch => "source_mismatch",
            Self::DestinationMismatch => "destination_mismatch",
            Self::ProtocolMismatch => "protocol_mismatch",
            Self::DestinationPortMismatch => "destination_port_mismatch",
            Self::SourcePortMismatch => "source_port_mismatch",
        }
    }
}

/// One considered rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEntry {
    /// Rule identifier.
    pub rule_id: RuleId,
    /// Rule tier.
    pub priority: PriorityTier,
    /// Rule verdict.
    pub action: Action,
    /// Why the rule was selected or skipped.
    pub reason: TraceReason,
}

/// Whether an IP entry covers the queried source address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMatch {
    /// Entry identifier.
    pub entry_id: fw_core::EntryId,
    /// Entry action.
    pub action: IpEntryAction,
    /// Entry scope.
    pub scope: EntryScope,
    /// Entry provenance.
    pub source: fw_core::EntrySource,
}

/// Full explanation of one flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explanation {
    /// Verdict inside the managed chain. `None` means the managed policy has no
    /// opinion and the existing kernel behavior is preserved.
    pub decision: Option<Action>,
    /// Tier of the deciding rule or IP entry.
    pub tier: Option<PriorityTier>,
    /// Identifier of the deciding rule, when a rule decided the flow.
    pub matched_rule: Option<RuleId>,
    /// Identifier of the deciding IP entry, when an IP set decided the flow.
    pub matched_entry: Option<fw_core::EntryId>,
    /// Default behavior used when no rule or IP entry matched.
    pub default_input: DefaultInput,
    /// Every rule considered, in evaluation order.
    pub trace: Vec<TraceEntry>,
    /// IP entries covering the queried source address.
    pub source_entries: Vec<EntryMatch>,
}

impl Explanation {
    /// Human-readable one-line verdict token.
    pub fn verdict_token(&self) -> &'static str {
        match self.decision {
            Some(Action::Accept) => "accept",
            Some(Action::Drop) => "drop",
            Some(Action::Reject) => "reject",
            Some(Action::LogThenDrop) => "log_then_drop",
            None => "no_managed_match",
        }
    }

    /// Whether the managed policy would deny the flow.
    pub fn is_denied(&self) -> bool {
        self.decision.map(Action::is_deny).unwrap_or(false)
    }
}

impl PolicyDocument {
    /// Evaluate one flow and return the decision with a full trace.
    pub fn explain(&self, query: &PacketQuery) -> Result<Explanation, FwError> {
        if AddressFamily::of(query.src) != query.family {
            return Err(FwError::invalid(
                "src",
                "source address family does not match the query family",
            ));
        }
        if AddressFamily::of(query.dst) != query.family {
            return Err(FwError::invalid(
                "dst",
                "destination address family does not match the query family",
            ));
        }
        if !query.protocol.supports_ports()
            && (query.dst_port.is_some() || query.src_port.is_some())
        {
            return Err(FwError::invalid(
                "protocol",
                "the selected protocol does not carry ports",
            ));
        }

        let canonical = self.canonicalized();
        let source_entries = canonical
            .ip_entries
            .iter()
            .filter(|entry| entry.network.contains(query.src))
            .filter(|entry| match entry.scope {
                EntryScope::Both => true,
                EntryScope::Input => query.direction == Direction::Input,
                EntryScope::Output => query.direction == Direction::Output,
            })
            .map(|entry| EntryMatch {
                entry_id: entry.id,
                action: entry.action,
                scope: entry.scope,
                source: entry.source,
            })
            .collect::<Vec<_>>();

        let protected_allow_entry = canonical
            .ip_entries
            .iter()
            .find(|entry| {
                entry.protected
                    && entry.action == IpEntryAction::Allow
                    && entry_matches_query(entry, query)
            })
            .map(|entry| entry.id);
        let block_entry = canonical
            .ip_entries
            .iter()
            .find(|entry| entry.action == IpEntryAction::Block && entry_matches_query(entry, query))
            .map(|entry| entry.id);
        let allow_entry = canonical
            .ip_entries
            .iter()
            .find(|entry| {
                !entry.protected
                    && entry.action == IpEntryAction::Allow
                    && entry_matches_query(entry, query)
            })
            .map(|entry| entry.id);

        let tiers = [
            PriorityTier::KernelEssential,
            PriorityTier::ProtectedManagement,
            PriorityTier::AdminDeny,
            PriorityTier::HighTrustAllow,
            PriorityTier::TemporaryBan,
            PriorityTier::Intelligence,
            PriorityTier::ServiceAllow,
            PriorityTier::Default,
        ];

        let mut trace = Vec::new();
        let mut decision: Option<Action> = None;
        let mut tier: Option<PriorityTier> = None;
        let mut matched_rule: Option<RuleId> = None;
        let mut matched_entry: Option<fw_core::EntryId> = None;

        let ordered_rules = canonical.decision_order();
        'eval: for current_tier in tiers {
            // IP sets precede rules within their respective tiers, matching
            // the compiled nftables chain order.
            if current_tier == PriorityTier::ProtectedManagement {
                if let Some(entry_id) = protected_allow_entry {
                    decision = Some(Action::Accept);
                    tier = Some(PriorityTier::ProtectedManagement);
                    matched_entry = Some(entry_id);
                    break 'eval;
                }
            }
            if current_tier == PriorityTier::AdminDeny {
                if let Some(entry_id) = block_entry {
                    decision = Some(Action::Drop);
                    tier = Some(PriorityTier::AdminDeny);
                    matched_entry = Some(entry_id);
                    break 'eval;
                }
            }
            if current_tier == PriorityTier::HighTrustAllow {
                if let Some(entry_id) = allow_entry {
                    decision = Some(Action::Accept);
                    tier = Some(PriorityTier::HighTrustAllow);
                    matched_entry = Some(entry_id);
                    break 'eval;
                }
            }
            for rule in ordered_rules
                .iter()
                .copied()
                .filter(|rule| rule.priority == current_tier)
            {
                let reason = match_rule(rule, query);
                trace.push(TraceEntry {
                    rule_id: rule.id,
                    priority: rule.priority,
                    action: rule.action,
                    reason,
                });
                if reason == TraceReason::Matched {
                    decision = Some(rule.action);
                    tier = Some(rule.priority);
                    matched_rule = Some(rule.id);
                    break 'eval;
                }
            }
        }

        if decision.is_none() {
            decision = self.default_action();
        }

        Ok(Explanation {
            decision,
            tier,
            matched_rule,
            matched_entry,
            default_input: self.default_input,
            trace,
            source_entries,
        })
    }

    fn default_action(&self) -> Option<Action> {
        match self.default_input {
            DefaultInput::PreserveExisting => None,
            DefaultInput::Accept => Some(Action::Accept),
            DefaultInput::Drop => Some(Action::Drop),
        }
    }
}

fn entry_matches_query(entry: &crate::model::IpEntry, query: &PacketQuery) -> bool {
    if !entry.network.contains(query.src) {
        return false;
    }
    match entry.scope {
        EntryScope::Both => true,
        EntryScope::Input => query.direction == Direction::Input,
        EntryScope::Output => query.direction == Direction::Output,
    }
}

fn match_rule(rule: &PolicyRule, query: &PacketQuery) -> TraceReason {
    if !rule.enabled {
        return TraceReason::Disabled;
    }
    if rule.direction != query.direction {
        return TraceReason::DirectionMismatch;
    }
    let family_ok = match rule.family {
        fw_core::AddressSelection::Both => true,
        fw_core::AddressSelection::V4 => query.family == AddressFamily::V4,
        fw_core::AddressSelection::V6 => query.family == AddressFamily::V6,
    };
    if !family_ok {
        return TraceReason::FamilyMismatch;
    }
    if let Some(interface) = rule.interface.as_deref() {
        if query.interface.as_deref() != Some(interface) {
            return TraceReason::InterfaceMismatch;
        }
    }
    if !rule.src.is_empty() && !rule.src.iter().any(|network| network.contains(query.src)) {
        return TraceReason::SourceMismatch;
    }
    if !rule.dst.is_empty() && !rule.dst.iter().any(|network| network.contains(query.dst)) {
        return TraceReason::DestinationMismatch;
    }
    if rule.protocol != Protocol::Any && rule.protocol != query.protocol {
        return TraceReason::ProtocolMismatch;
    }
    if !rule.dst_ports.is_empty() {
        match query.dst_port {
            Some(port) if rule.dst_ports.contains(port) => {}
            _ => return TraceReason::DestinationPortMismatch,
        }
    }
    if !rule.src_ports.is_empty() {
        match query.src_port {
            Some(port) if rule.src_ports.contains(port) => {}
            _ => return TraceReason::SourcePortMismatch,
        }
    }
    TraceReason::Matched
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_core::addr::parse_ip;

    const DOC: &str = r#"
schema_version = 1
default_input = "drop"

[[rules]]
id = "11111111-1111-4111-8111-111111111111"
direction = "in"
family = "v4"
protocol = "tcp"
dst_ports = "22"
action = "allow"
priority = "protected_management"
protected = true

[[rules]]
id = "22222222-2222-4222-8222-222222222222"
direction = "in"
family = "v4"
src = "203.0.113.0/24"
protocol = "tcp"
dst_ports = "22"
action = "deny"
priority = "admin_deny"

[[rules]]
id = "33333333-3333-4333-8333-333333333333"
direction = "in"
family = "v4"
protocol = "tcp"
dst_ports = "22,443"
action = "allow"
priority = "service_allow"

[[ip_entries]]
id = "44444444-4444-4444-8444-444444444444"
address = "198.51.100.0/24"
action = "block"
reason = "feed"
"#;

    fn query(src: &str, port: u16) -> PacketQuery {
        PacketQuery {
            direction: Direction::Input,
            family: AddressFamily::V4,
            interface: Some("eth0".to_owned()),
            src: parse_ip(src).expect("src"),
            dst: parse_ip("192.0.2.10").expect("dst"),
            protocol: Protocol::Tcp,
            dst_port: Some(port),
            src_port: Some(51000),
        }
    }

    #[test]
    fn protected_management_beats_admin_deny() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let explanation = document
            .explain(&query("203.0.113.42", 22))
            .expect("explain");
        assert_eq!(explanation.decision, Some(Action::Accept));
        assert_eq!(explanation.tier, Some(PriorityTier::ProtectedManagement));
    }

    #[test]
    fn admin_deny_beats_service_allow_for_non_ssh_port() {
        let text = DOC.replace(
            "dst_ports = \"22\"\naction = \"deny\"",
            "dst_ports = \"443\"\naction = \"deny\"",
        );
        let document = PolicyDocument::from_toml(&text).expect("valid");
        let explanation = document
            .explain(&query("203.0.113.42", 443))
            .expect("explain");
        assert_eq!(explanation.decision, Some(Action::Drop));
        assert_eq!(explanation.tier, Some(PriorityTier::AdminDeny));
    }

    #[test]
    fn service_allow_matches_when_no_deny_applies() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let explanation = document
            .explain(&query("192.0.2.99", 443))
            .expect("explain");
        assert_eq!(explanation.decision, Some(Action::Accept));
        assert_eq!(explanation.tier, Some(PriorityTier::ServiceAllow));
        assert!(explanation.matched_rule.is_some());
        assert!(explanation.matched_entry.is_none());
    }

    #[test]
    fn blocked_ip_entry_beats_service_allow() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let explanation = document
            .explain(&query("198.51.100.9", 443))
            .expect("explain");
        assert_eq!(explanation.decision, Some(Action::Drop));
        assert_eq!(explanation.tier, Some(PriorityTier::AdminDeny));
        assert!(explanation.matched_rule.is_none());
        assert!(explanation.matched_entry.is_some());
    }

    #[test]
    fn protected_management_rule_beats_blocked_ip_entry() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let explanation = document
            .explain(&query("198.51.100.9", 22))
            .expect("explain");
        assert_eq!(explanation.decision, Some(Action::Accept));
        assert_eq!(explanation.tier, Some(PriorityTier::ProtectedManagement));
    }

    #[test]
    fn protected_ip_entry_allow_beats_blocked_ip_entry() {
        let text = format!(
            "{DOC}\n[[ip_entries]]\naddress = \"198.51.100.9\"\naction = \"allow\"\nprotected = true\n"
        );
        let document = PolicyDocument::from_toml(&text).expect("valid");
        let explanation = document
            .explain(&query("198.51.100.9", 443))
            .expect("explain");
        assert_eq!(explanation.decision, Some(Action::Accept));
        assert_eq!(explanation.tier, Some(PriorityTier::ProtectedManagement));
        assert!(explanation.matched_entry.is_some());
    }

    #[test]
    fn ignore_ip_entry_is_not_a_packet_verdict() {
        let text = format!(
            "{DOC}\n[[ip_entries]]\naddress = \"192.0.2.200\"\naction = \"ignore\"\n"
        );
        let document = PolicyDocument::from_toml(&text).expect("valid");
        let explanation = document
            .explain(&query("192.0.2.200", 8080))
            .expect("explain");
        assert_eq!(explanation.decision, Some(Action::Drop));
        assert!(explanation.matched_entry.is_none());
        assert_eq!(explanation.source_entries.len(), 1);
        assert_eq!(explanation.source_entries[0].action, IpEntryAction::Ignore);
    }

    #[test]
    fn default_drop_applies_when_nothing_matches() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let explanation = document
            .explain(&query("192.0.2.200", 8080))
            .expect("explain");
        assert_eq!(explanation.decision, Some(Action::Drop));
        assert!(explanation.matched_rule.is_none());
        assert_eq!(explanation.tier, None);
    }

    #[test]
    fn preserve_existing_has_no_managed_verdict() {
        let text = DOC.replace(
            "default_input = \"drop\"",
            "default_input = \"preserve_existing\"",
        );
        let document = PolicyDocument::from_toml(&text).expect("valid");
        let explanation = document
            .explain(&query("192.0.2.200", 8080))
            .expect("explain");
        assert_eq!(explanation.decision, None);
        assert_eq!(explanation.verdict_token(), "no_managed_match");
    }

    #[test]
    fn trace_records_why_each_rule_was_skipped() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let explanation = document
            .explain(&query("192.0.2.99", 443))
            .expect("explain");
        assert!(explanation
            .trace
            .iter()
            .any(|entry| entry.reason == TraceReason::SourceMismatch));
        assert_eq!(
            explanation.trace.last().map(|entry| entry.reason),
            Some(TraceReason::Matched)
        );
    }

    #[test]
    fn source_entries_are_reported_for_blocked_range() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let explanation = document
            .explain(&query("198.51.100.9", 443))
            .expect("explain");
        assert_eq!(explanation.source_entries.len(), 1);
        assert_eq!(explanation.source_entries[0].action, IpEntryAction::Block);
    }

    #[test]
    fn disabled_rule_is_skipped() {
        let text = format!("{DOC}\n[[rules]]\ndirection = \"in\"\nprotocol = \"udp\"\ndst_ports = \"53\"\naction = \"allow\"\nenabled = false\n");
        let document = PolicyDocument::from_toml(&text).expect("valid");
        let mut udp = query("192.0.2.200", 53);
        udp.protocol = Protocol::Udp;
        let explanation = document.explain(&udp).expect("explain");
        assert!(explanation
            .trace
            .iter()
            .any(|entry| entry.reason == TraceReason::Disabled));
    }

    #[test]
    fn mixed_family_query_is_rejected() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let mut bad = query("192.0.2.1", 22);
        bad.dst = parse_ip("2001:db8::1").expect("v6");
        assert!(document.explain(&bad).is_err());
    }

    #[test]
    fn ports_on_portless_protocol_are_rejected() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let mut bad = query("192.0.2.1", 22);
        bad.protocol = Protocol::Icmp;
        assert!(document.explain(&bad).is_err());
    }
}
