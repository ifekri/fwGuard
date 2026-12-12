//! Deterministic nftables compiler for the managed input policy.
//!
//! The compiler consumes a canonical typed policy and produces one batch file.
//! It reads no clock, no environment and no host state beyond the caller-supplied
//! table state, so the same inputs always produce the same bytes.
//!
//! What it emits is deliberately narrow: one managed table, one input chain, four
//! interval sets and rules built from a closed grammar. Every kernel object name
//! is a constant from [`crate::names`].

use chrono::{DateTime, Utc};
use fw_core::addr::{coalesce_cidrs, AddressFamily, IpNetValue};
use fw_core::domain::{Action, AddressSelection, Direction, IpEntryAction, PriorityTier, Protocol};
use fw_core::error::ErrorCode;
use fw_core::error::FwError;
use serde::{Deserialize, Serialize};

use crate::escape::{escape_and_bound, escape_nft_string, MAX_NFT_COMMENT_BYTES};
use crate::names::{
    CHAIN_INPUT, INPUT_PRIORITY, LOG_PREFIX, SET_ALLOW4, SET_ALLOW6, SET_DENY4, SET_DENY6,
    SET_TEMP4, SET_TEMP6, TABLE, TABLE_FAMILY,
};
use fw_policy::model::{DefaultInput, EntryScope, PolicyDocument, PolicyRule};

/// Whether the managed table already exists in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableState {
    /// No managed table exists; the batch creates it.
    Absent,
    /// The managed table exists; the batch replaces only that table.
    Present,
}

impl TableState {
    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Present => "present",
        }
    }
}

/// Stable compiler warning code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WarningCode {
    /// The policy contains no rules.
    EmptyPolicy,
    /// The managed chain is compiled but not hooked, so nothing is enforced.
    ManagedChainNotHooked,
    /// A policy-wide accept may shadow base chains that run later.
    ManagedAcceptMayShadowLaterChains,
    /// An entry carries an expiry that Phase 1 does not enforce in the kernel.
    EntryExpiryNotEnforced,
    /// A rule's source and destination families can never meet.
    UnmatchableRule,
    /// A protected management rule has no source restriction.
    ProtectedRuleWithoutSource,
    /// A non-input rule was skipped because Phase 1 compiles input only.
    NonInputRuleSkipped,
    /// A rule declares the reserved default tier.
    DefaultTierRulePresent,
}

impl WarningCode {
    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyPolicy => "EMPTY_POLICY",
            Self::ManagedChainNotHooked => "MANAGED_CHAIN_NOT_HOOKED",
            Self::ManagedAcceptMayShadowLaterChains => "MANAGED_ACCEPT_MAY_SHADOW_LATER_CHAINS",
            Self::EntryExpiryNotEnforced => "ENTRY_EXPIRY_NOT_ENFORCED",
            Self::UnmatchableRule => "UNMATCHABLE_RULE",
            Self::ProtectedRuleWithoutSource => "PROTECTED_RULE_WITHOUT_SOURCE",
            Self::NonInputRuleSkipped => "NON_INPUT_RULE_SKIPPED",
            Self::DefaultTierRulePresent => "DEFAULT_TIER_RULE_PRESENT",
        }
    }
}

/// One compile-time observation for the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileWarning {
    /// Stable code.
    pub code: WarningCode,
    /// Plain-language message.
    pub message: String,
}

/// Inputs to one compile.
#[derive(Debug, Clone, Copy)]
pub struct CompileInput<'a> {
    /// Typed policy revision.
    pub policy: &'a PolicyDocument,
    /// Whether the managed table already exists.
    pub table_state: TableState,
}

/// Optional explicit UTC clock for compiling time-bounded temporary bans into
/// kernel set timeouts without reading system time inside the compiler.
#[derive(Debug, Clone, Copy)]
pub struct TimedCompileInput<'a> {
    /// Typed policy revision.
    pub policy: &'a PolicyDocument,
    /// Whether the managed table already exists.
    pub table_state: TableState,
    /// Reference UTC timestamp for computing remaining timeout seconds.
    pub now_utc: DateTime<Utc>,
}

/// Result of one compile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPolicy {
    /// Complete nft batch file contents.
    pub text: String,
    /// SHA-256 of the canonical policy that produced this file.
    pub policy_hash: String,
    /// Table state this file was generated for.
    pub table_state: TableState,
    /// Number of emitted chain rules.
    pub rule_count: usize,
    /// Compile-time observations.
    pub warnings: Vec<CompileWarning>,
}

impl CompiledPolicy {
    /// Warnings as stable codes.
    pub fn warning_codes(&self) -> Vec<&'static str> {
        self.warnings
            .iter()
            .map(|warning| warning.code.as_str())
            .collect()
    }
}

/// Fixed tier evaluation order. This is the ADR 0002 order, and it is the order
/// in which rules appear in the chain.
const TIER_ORDER: [PriorityTier; 8] = [
    PriorityTier::KernelEssential,
    PriorityTier::ProtectedManagement,
    PriorityTier::AdminDeny,
    PriorityTier::HighTrustAllow,
    PriorityTier::TemporaryBan,
    PriorityTier::Intelligence,
    PriorityTier::ServiceAllow,
    PriorityTier::Default,
];

/// Compile a typed policy into an nft batch file without reading a system clock.
pub fn compile(input: CompileInput<'_>) -> Result<CompiledPolicy, FwError> {
    compile_inner(input.policy, input.table_state, None)
}

/// Compile a typed policy with an explicit caller-supplied UTC timestamp so
/// expiring block entries become kernel-enforced `fwg_temp4`/`fwg_temp6`
/// timeout elements while keeping compilation 100% deterministic.
pub fn compile_timed(input: TimedCompileInput<'_>) -> Result<CompiledPolicy, FwError> {
    compile_inner(input.policy, input.table_state, Some(input.now_utc))
}

fn compile_inner(
    raw_policy: &PolicyDocument,
    table_state: TableState,
    now_utc: Option<DateTime<Utc>>,
) -> Result<CompiledPolicy, FwError> {
    raw_policy.validate_phase1()?;
    let policy = raw_policy.canonicalized();
    let policy_hash = policy.content_hash()?;
    let mut warnings = Vec::new();

    if policy.rules.is_empty() {
        warnings.push(warning(
            WarningCode::EmptyPolicy,
            "the policy contains no rules; only the chain policy decides traffic",
        ));
    }

    let hooked = match policy.default_input {
        DefaultInput::PreserveExisting => {
            warnings.push(warning(
                WarningCode::ManagedChainNotHooked,
                "default_input is preserve_existing, so the managed chain is compiled but not hooked; nothing is enforced",
            ));
            false
        }
        DefaultInput::Accept => {
            warnings.push(warning(
                WarningCode::ManagedAcceptMayShadowLaterChains,
                "the managed chain accepts unmatched traffic before later base chains; verify coexistence with any other firewall owner",
            ));
            true
        }
        DefaultInput::Drop => true,
    };

    let mut out = String::new();
    write_header(&mut out, &policy_hash, table_state);

    if table_state == TableState::Present {
        out.push_str(&format!("delete table {TABLE_FAMILY} {TABLE}\n\n"));
    }

    out.push_str(&format!("table {TABLE_FAMILY} {TABLE} {{\n"));

    let protected_allow4 = collect_entries(
        &policy,
        IpEntryAction::Allow,
        AddressFamily::V4,
        true,
        now_utc,
    );
    let protected_allow6 = collect_entries(
        &policy,
        IpEntryAction::Allow,
        AddressFamily::V6,
        true,
        now_utc,
    );
    let allow4 = collect_entries(
        &policy,
        IpEntryAction::Allow,
        AddressFamily::V4,
        false,
        now_utc,
    );
    let allow6 = collect_entries(
        &policy,
        IpEntryAction::Allow,
        AddressFamily::V6,
        false,
        now_utc,
    );
    let deny4 = collect_entries(
        &policy,
        IpEntryAction::Block,
        AddressFamily::V4,
        false,
        now_utc,
    );
    let deny6 = collect_entries(
        &policy,
        IpEntryAction::Block,
        AddressFamily::V6,
        false,
        now_utc,
    );
    let temp4 = collect_temp_entries(&policy, AddressFamily::V4, now_utc);
    let temp6 = collect_temp_entries(&policy, AddressFamily::V6, now_utc);

    if now_utc.is_none() {
        let expiring = policy
            .ip_entries
            .iter()
            .filter(|entry| entry.expires_at_utc.is_some())
            .count();
        if expiring > 0 {
            warnings.push(warning(
                WarningCode::EntryExpiryNotEnforced,
                format!(
                    "{expiring} entries carry an expiry; offline compile persists expiry without installing kernel set timeouts"
                ),
            ));
        }
    }

    write_set(&mut out, SET_ALLOW4, "ipv4_addr", false, &allow4);
    write_set(&mut out, SET_ALLOW6, "ipv6_addr", false, &allow6);
    write_set(&mut out, SET_DENY4, "ipv4_addr", false, &deny4);
    write_set(&mut out, SET_DENY6, "ipv6_addr", false, &deny6);
    write_set(&mut out, SET_TEMP4, "ipv4_addr", true, &temp4);
    write_set(&mut out, SET_TEMP6, "ipv6_addr", true, &temp6);

    write_chain_header(&mut out, &policy, hooked);

    let mut emitted = 0usize;
    if hooked {
        emitted += write_kernel_essentials(&mut out);
    }

    for tier in TIER_ORDER {
        if tier == PriorityTier::ProtectedManagement {
            emitted += write_inline_allow_rule(&mut out, "ip", &protected_allow4);
            emitted += write_inline_allow_rule(&mut out, "ip6", &protected_allow6);
        }
        if tier == PriorityTier::AdminDeny {
            emitted += write_set_rule(&mut out, "ip", SET_DENY4, &deny4, "drop");
            emitted += write_set_rule(&mut out, "ip6", SET_DENY6, &deny6, "drop");
        }
        if tier == PriorityTier::HighTrustAllow {
            emitted += write_set_rule(&mut out, "ip", SET_ALLOW4, &allow4, "accept");
            emitted += write_set_rule(&mut out, "ip6", SET_ALLOW6, &allow6, "accept");
        }
        if tier == PriorityTier::TemporaryBan {
            emitted += write_set_rule(&mut out, "ip", SET_TEMP4, &temp4, "drop");
            emitted += write_set_rule(&mut out, "ip6", SET_TEMP6, &temp6, "drop");
        }
        for rule in policy
            .decision_order()
            .into_iter()
            .filter(|rule| rule.priority == tier)
        {
            if rule.direction != Direction::Input {
                warnings.push(warning(
                    WarningCode::NonInputRuleSkipped,
                    format!(
                        "rule {} has direction {} and is not compiled by the Phase 1 input compiler",
                        rule.id, rule.direction
                    ),
                ));
                continue;
            }
            if rule.protected && rule.src.is_empty() {
                warnings.push(warning(
                    WarningCode::ProtectedRuleWithoutSource,
                    format!(
                        "protected rule {} has no source restriction and permits every source",
                        rule.id
                    ),
                ));
            }
            if rule.priority == PriorityTier::Default {
                warnings.push(warning(
                    WarningCode::DefaultTierRulePresent,
                    format!(
                        "rule {} declares the default tier and shadows the chain policy for matching traffic",
                        rule.id
                    ),
                ));
            }
            emitted += write_rule(&mut out, rule, &mut warnings);
        }
    }

    out.push_str("    }\n}\n");

    Ok(CompiledPolicy {
        text: out,
        policy_hash,
        table_state,
        rule_count: emitted,
        warnings,
    })
}

fn warning(code: WarningCode, message: impl Into<String>) -> CompileWarning {
    CompileWarning {
        code,
        message: message.into(),
    }
}

fn write_header(out: &mut String, policy_hash: &str, table_state: TableState) {
    out.push_str("# FWGuard managed ruleset\n");
    out.push_str("# generator: fw-nft\n");
    out.push_str(&format!("# policy_hash: {policy_hash}\n"));
    out.push_str("# schema_version: 1\n");
    out.push_str(&format!("# table_state: {}\n", table_state.as_str()));
    out.push_str("# this file is generated; do not edit\n\n");
}

fn write_set(
    out: &mut String,
    name: &str,
    element_type: &str,
    with_timeout: bool,
    elements: &[String],
) {
    out.push_str(&format!("    set {name} {{\n"));
    out.push_str(&format!("        type {element_type}\n"));
    if with_timeout {
        out.push_str("        flags interval, timeout\n");
    } else {
        out.push_str("        flags interval\n");
    }
    out.push_str("        auto-merge\n");
    if !elements.is_empty() {
        out.push_str(&format!(
            "        elements = {{ {} }}\n",
            elements.join(", ")
        ));
    }
    out.push_str("    }\n");
}

fn write_kernel_essentials(out: &mut String) -> usize {
    out.push_str("        iifname \"lo\" counter accept comment \"kernel_essential loopback\"\n");
    out.push_str(
        "        ct state established,related counter accept comment \"kernel_essential conntrack established\"\n",
    );
    out.push_str(
        "        ct state invalid counter drop comment \"kernel_essential drop invalid\"\n",
    );
    out.push_str(
        "        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } counter accept comment \"kernel_essential icmpv6 ndp\"\n",
    );
    4
}

fn write_chain_header(out: &mut String, policy: &PolicyDocument, hooked: bool) {
    out.push_str(&format!("    chain {CHAIN_INPUT} {{\n"));
    if hooked {
        let policy_token = match policy.default_input {
            DefaultInput::Drop => "drop",
            _ => "accept",
        };
        out.push_str(&format!(
            "        type filter hook input priority {INPUT_PRIORITY}; policy {policy_token};\n"
        ));
    }
}

fn write_set_rule(
    out: &mut String,
    prefix: &str,
    set: &str,
    elements: &[String],
    verdict: &str,
) -> usize {
    if elements.is_empty() {
        return 0;
    }
    out.push_str(&format!(
        "        {prefix} saddr @{set} counter {verdict} comment \"set {set}\"\n"
    ));
    1
}

fn write_inline_allow_rule(out: &mut String, prefix: &str, elements: &[String]) -> usize {
    if elements.is_empty() {
        return 0;
    }
    out.push_str(&format!(
        "        {prefix} saddr {{ {} }} counter accept comment \"protected ip entries\"\n",
        elements.join(", ")
    ));
    1
}

fn collect_entries(
    policy: &PolicyDocument,
    action: IpEntryAction,
    family: AddressFamily,
    protected_only: bool,
    now_utc: Option<DateTime<Utc>>,
) -> Vec<String> {
    let raw = policy
        .ip_entries
        .iter()
        .filter(|entry| {
            if entry.scope == EntryScope::Output
                || entry.action != action
                || entry.network.family() != family
            {
                return false;
            }
            if action == IpEntryAction::Allow && entry.protected != protected_only {
                return false;
            }
            // When compiling with a clock, expiring Block entries go to fwg_temp4/6 instead of fwg_deny4/6.
            if now_utc.is_some() && action == IpEntryAction::Block && entry.expires_at_utc.is_some()
            {
                return false;
            }
            // Skip already-expired entries when a clock is provided.
            if let (Some(now), Some(exp)) = (now_utc, entry.expires_at_utc.as_deref()) {
                if let Ok(parsed) = DateTime::parse_from_rfc3339(exp) {
                    if parsed.to_utc() <= now {
                        return false;
                    }
                }
            }
            true
        })
        .map(|entry| entry.network)
        .collect::<Vec<_>>();
    let coalesced = coalesce_cidrs(&raw);
    let mut values = coalesced
        .into_iter()
        .map(|network| network.to_string())
        .collect::<Vec<_>>();
    values.sort();
    values.dedup();
    values
}

fn collect_temp_entries(
    policy: &PolicyDocument,
    family: AddressFamily,
    now_utc: Option<DateTime<Utc>>,
) -> Vec<String> {
    let Some(now) = now_utc else {
        return Vec::new();
    };
    let mut best: std::collections::BTreeMap<IpNetValue, i64> = std::collections::BTreeMap::new();
    for entry in &policy.ip_entries {
        if entry.scope == EntryScope::Output
            || entry.action != IpEntryAction::Block
            || entry.network.family() != family
        {
            continue;
        }
        let Some(exp) = entry.expires_at_utc.as_deref() else {
            continue;
        };
        let Ok(parsed) = DateTime::parse_from_rfc3339(exp) else {
            continue;
        };
        let remaining = (parsed.to_utc() - now).num_seconds();
        if remaining <= 0 {
            continue;
        }
        // Cap timeout to 30 days to stay safely inside nftables u32 millisecond limits.
        let clamped = remaining.min(30 * 24 * 3600);
        best.entry(entry.network)
            .and_modify(|secs| *secs = (*secs).max(clamped))
            .or_insert(clamped);
    }
    best.into_iter()
        .map(|(net, secs)| format!("{net} timeout {secs}s"))
        .collect()
}

/// Emit one typed rule as one or two family-correct chain rules.
fn write_rule(out: &mut String, rule: &PolicyRule, warnings: &mut Vec<CompileWarning>) -> usize {
    // A family-agnostic rule with no address selector is one rule in an `inet`
    // table: `tcp dport { 22 }` already matches both families, and duplicating
    // it would add an identical line for no effect.
    let mut targets: Vec<Option<AddressFamily>> = match rule.family {
        AddressSelection::V4 => vec![Some(AddressFamily::V4)],
        AddressSelection::V6 => vec![Some(AddressFamily::V6)],
        AddressSelection::Both => {
            if rule.src.is_empty() && rule.dst.is_empty() {
                vec![None]
            } else {
                let src_families = families_of(&rule.src);
                let dst_families = families_of(&rule.dst);
                let mut both = Vec::new();
                for family in [AddressFamily::V4, AddressFamily::V6] {
                    let src_ok = src_families
                        .as_ref()
                        .map(|set| set.contains(&family))
                        .unwrap_or(true);
                    let dst_ok = dst_families
                        .as_ref()
                        .map(|set| set.contains(&family))
                        .unwrap_or(true);
                    if src_ok && dst_ok {
                        both.push(Some(family));
                    }
                }
                if both.is_empty() {
                    warnings.push(warning(
                        WarningCode::UnmatchableRule,
                        format!(
                            "rule {} restricts source and destination to different address families and can never match",
                            rule.id
                        ),
                    ));
                    return 0;
                }
                both
            }
        }
    };
    targets.sort_by_key(|family| family.map(|value| value as u8));

    let mut count = 0;
    for family in targets {
        let line = render_rule(rule, family);
        out.push_str(&line);
        out.push('\n');
        count += 1;
    }
    count
}

fn families_of(networks: &[IpNetValue]) -> Option<Vec<AddressFamily>> {
    if networks.is_empty() {
        return None;
    }
    let mut families = Vec::new();
    for network in networks {
        if !families.contains(&network.family()) {
            families.push(network.family());
        }
    }
    Some(families)
}

fn render_rule(rule: &PolicyRule, family: Option<AddressFamily>) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(interface) = rule.interface.as_deref() {
        parts.push(format!("iifname \"{}\"", escape_nft_string(interface)));
    }

    let mut has_family_match = false;
    if let Some(family) = family {
        let prefix = match family {
            AddressFamily::V4 => "ip",
            AddressFamily::V6 => "ip6",
        };
        let src = select_family(&rule.src, family);
        if !src.is_empty() {
            parts.push(format!("{prefix} saddr {{ {} }}", src.join(", ")));
            has_family_match = true;
        }
        let dst = select_family(&rule.dst, family);
        if !dst.is_empty() {
            parts.push(format!("{prefix} daddr {{ {} }}", dst.join(", ")));
            has_family_match = true;
        }
        let protocol_implies_family = matches!(rule.protocol, Protocol::Icmp | Protocol::Icmpv6);
        if !has_family_match && !protocol_implies_family {
            let nfproto = match family {
                AddressFamily::V4 => "ipv4",
                AddressFamily::V6 => "ipv6",
            };
            parts.push(format!("meta nfproto {nfproto}"));
        }
    }

    match rule.protocol {
        Protocol::Tcp => {
            if rule.src_ports.is_empty() && rule.dst_ports.is_empty() {
                parts.push("meta l4proto tcp".to_owned());
            } else {
                push_ports(&mut parts, "tcp", &rule.src_ports, &rule.dst_ports);
            }
        }
        Protocol::Udp => {
            if rule.src_ports.is_empty() && rule.dst_ports.is_empty() {
                parts.push("meta l4proto udp".to_owned());
            } else {
                push_ports(&mut parts, "udp", &rule.src_ports, &rule.dst_ports);
            }
        }
        Protocol::Icmp => parts.push("meta l4proto icmp".to_owned()),
        Protocol::Icmpv6 => parts.push("meta l4proto ipv6-icmp".to_owned()),
        Protocol::Any => {}
    }

    parts.push("counter".to_owned());

    match rule.action {
        Action::Accept => parts.push("accept".to_owned()),
        Action::Drop => parts.push("drop".to_owned()),
        Action::Reject => parts.push("reject".to_owned()),
        Action::LogThenDrop => {
            parts.push(format!(
                "limit rate 5/second burst 10 packets log prefix \"{LOG_PREFIX}\""
            ));
            parts.push("drop".to_owned());
        }
    }

    // nftables expects `comment` after the verdict; placing it before the
    // verdict makes `nft -c` reject the rule with "unexpected accept".
    parts.push(format!("comment \"{}\"", rule_comment(rule)));

    format!("        {}", parts.join(" "))
}

fn push_ports(
    parts: &mut Vec<String>,
    protocol: &str,
    src_ports: &fw_core::ports::PortSet,
    dst_ports: &fw_core::ports::PortSet,
) {
    if !src_ports.is_empty() {
        parts.push(format!("{protocol} sport {{ {} }}", ports_text(src_ports)));
    }
    if !dst_ports.is_empty() {
        parts.push(format!("{protocol} dport {{ {} }}", ports_text(dst_ports)));
    }
}

fn ports_text(set: &fw_core::ports::PortSet) -> String {
    set.ranges()
        .iter()
        .map(|range| {
            if range.is_single() {
                range.start().to_string()
            } else {
                format!("{}-{}", range.start(), range.end())
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn rule_comment(rule: &PolicyRule) -> String {
    let mut text = format!("rule {} {}", rule.id, rule.priority);
    if !rule.comment.is_empty() {
        text.push(' ');
        text.push_str(rule.comment.as_str());
    }
    escape_and_bound(&text, MAX_NFT_COMMENT_BYTES)
}

fn select_family(networks: &[IpNetValue], family: AddressFamily) -> Vec<String> {
    let matching = networks
        .iter()
        .copied()
        .filter(|network| network.family() == family)
        .collect::<Vec<_>>();
    coalesce_cidrs(&matching)
        .into_iter()
        .map(|network| network.to_string())
        .collect()
}

/// Compile and reject a policy that cannot be represented safely.
pub fn compile_checked(input: CompileInput<'_>) -> Result<CompiledPolicy, FwError> {
    let compiled = compile(input)?;
    if compiled.text.len() > 1024 * 1024 {
        return Err(FwError::new(
            ErrorCode::InvalidArgument,
            "compiled policy exceeded the one megabyte batch limit",
        ));
    }
    Ok(compiled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_policy::model::PolicyDocument;

    const POLICY: &str = r#"
schema_version = 1
mode = "enforcing"
default_input = "drop"

[[rules]]
id = "11111111-1111-4111-8111-111111111111"
direction = "in"
family = "both"
protocol = "tcp"
dst_ports = "22"
action = "allow"
priority = "protected_management"
protected = true
comment = "ssh path"

[[rules]]
id = "22222222-2222-4222-8222-222222222222"
direction = "in"
family = "both"
protocol = "tcp"
dst_ports = "443,8000-8080"
action = "allow"
priority = "service_allow"

[[rules]]
id = "33333333-3333-4333-8333-333333333333"
direction = "in"
family = "v4"
src = "203.0.113.0/24"
protocol = "tcp"
action = "deny"
priority = "admin_deny"

[[rules]]
id = "44444444-4444-4444-8444-444444444444"
direction = "in"
family = "v4"
protocol = "icmp"
action = "log_then_drop"
priority = "intelligence"

[[ip_entries]]
id = "55555555-5555-4555-8555-555555555555"
address = "198.51.100.0/24"
action = "block"

[[ip_entries]]
id = "66666666-6666-4666-8666-666666666666"
address = "2001:db8:bad::/48"
action = "block"

[[ip_entries]]
id = "77777777-7777-4777-8777-777777777777"
address = "192.0.2.44"
action = "allow"
"#;

    fn compile_policy(text: &str, state: TableState) -> CompiledPolicy {
        let policy = PolicyDocument::from_toml(text).expect("valid policy");
        compile(CompileInput {
            policy: &policy,
            table_state: state,
        })
        .expect("compile")
    }

    #[test]
    fn compile_is_deterministic() {
        let first = compile_policy(POLICY, TableState::Absent);
        let second = compile_policy(POLICY, TableState::Absent);
        assert_eq!(first.text, second.text);
        assert_eq!(first.policy_hash, second.policy_hash);
    }

    #[test]
    fn absent_table_does_not_delete() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        assert!(!compiled.text.contains("delete table"));
        assert!(compiled.text.contains("table inet fwguard_filter {"));
    }

    #[test]
    fn present_table_replaces_only_the_managed_table() {
        let compiled = compile_policy(POLICY, TableState::Present);
        assert!(compiled.text.contains("delete table inet fwguard_filter"));
        assert!(!compiled.text.contains("delete table inet filter"));
    }

    #[test]
    fn chain_hook_and_policy_are_emitted_for_drop_default() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        assert!(compiled
            .text
            .contains("type filter hook input priority -10; policy drop;"));
    }

    #[test]
    fn preserve_existing_is_not_hooked() {
        let text = POLICY.replace(
            "default_input = \"drop\"",
            "default_input = \"preserve_existing\"",
        );
        let compiled = compile_policy(&text, TableState::Absent);
        assert!(!compiled.text.contains("hook input"));
        assert!(compiled
            .warning_codes()
            .contains(&"MANAGED_CHAIN_NOT_HOOKED"));
    }

    #[test]
    fn rules_appear_in_decision_order() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        let protected = compiled
            .text
            .find("11111111-1111-4111-8111-111111111111")
            .expect("protected");
        let deny = compiled
            .text
            .find("33333333-3333-4333-8333-333333333333")
            .expect("deny");
        let service = compiled
            .text
            .find("22222222-2222-4222-8222-222222222222")
            .expect("service");
        assert!(protected < deny);
        assert!(deny < service);
    }

    #[test]
    fn deny_set_rule_precedes_allow_set_rule() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        let deny = compiled
            .text
            .find("ip saddr @fwg_deny4")
            .expect("deny set rule");
        let allow = compiled
            .text
            .find("ip saddr @fwg_allow4")
            .expect("allow set rule");
        assert!(deny < allow);
    }

    #[test]
    fn dual_stack_entries_land_in_family_specific_sets() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        assert!(compiled.text.contains("set fwg_deny4 {"));
        assert!(compiled.text.contains("198.51.100.0/24"));
        assert!(compiled.text.contains("set fwg_deny6 {"));
        assert!(compiled.text.contains("2001:db8:bad::/48"));
        assert!(compiled.text.contains("set fwg_allow4 {"));
        assert!(compiled.text.contains("192.0.2.44"));
    }

    #[test]
    fn ports_are_rendered_as_a_sorted_set() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        assert!(compiled.text.contains("tcp dport { 443, 8000-8080 }"));
    }

    #[test]
    fn icmp_is_rendered_with_a_protocol_match() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        assert!(compiled.text.contains("meta l4proto icmp"));
    }

    #[test]
    fn log_then_drop_is_rate_limited() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        assert!(compiled
            .text
            .contains("limit rate 5/second burst 10 packets"));
        assert!(compiled.text.contains("log prefix \"fwguard: \""));
    }

    #[test]
    fn comment_quotes_are_neutralized() {
        let text = POLICY.replace("comment = \"ssh path\"", "comment = \"ssh \\\"path\\\"\"");
        let compiled = compile_policy(&text, TableState::Absent);
        assert!(compiled.text.contains(
            r#"comment "rule 11111111-1111-4111-8111-111111111111 protected_management ssh 'path'""#
        ));
    }

    #[test]
    fn portless_tcp_and_udp_use_meta_l4proto() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        assert!(compiled
            .text
            .contains("ip saddr { 203.0.113.0/24 } meta l4proto tcp counter drop"));
    }

    #[test]
    fn family_only_rule_without_addresses_emits_meta_nfproto() {
        let text = r#"
schema_version = 1
default_input = "drop"
[[rules]]
direction = "in"
family = "v4"
protocol = "tcp"
dst_ports = "80"
action = "allow"
"#;
        let compiled = compile_policy(text, TableState::Absent);
        assert!(compiled
            .text
            .contains("meta nfproto ipv4 tcp dport { 80 } counter accept"));
    }

    #[test]
    fn overlapping_ip_entries_are_coalesced() {
        let text = r#"
schema_version = 1
[[ip_entries]]
address = "198.51.100.0/24"
action = "block"
[[ip_entries]]
address = "198.51.100.10"
action = "block"
"#;
        let compiled = compile_policy(text, TableState::Absent);
        assert!(compiled.text.contains("auto-merge"));
        assert!(compiled.text.contains("elements = { 198.51.100.0/24 }"));
        assert!(!compiled.text.contains("198.51.100.10"));
    }

    #[test]
    fn protected_ip_entry_precedes_deny_set() {
        let text = r#"
schema_version = 1
[[ip_entries]]
address = "198.51.100.0/24"
action = "block"
[[ip_entries]]
address = "198.51.100.9"
action = "allow"
protected = true
"#;
        let compiled = compile_policy(text, TableState::Absent);
        let protected = compiled
            .text
            .find("ip saddr { 198.51.100.9 } counter accept")
            .expect("protected allow");
        let deny = compiled.text.find("ip saddr @fwg_deny4").expect("deny");
        assert!(protected < deny);
    }

    #[test]
    fn no_operator_string_becomes_an_identifier() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        for line in compiled.text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("set ")
                || trimmed.starts_with("chain ")
                || trimmed.starts_with("table ")
            {
                assert!(
                    trimmed
                        .split_whitespace()
                        .all(|token| !token.contains('/') || token.starts_with("type")),
                    "unexpected token in object declaration: {trimmed}"
                );
            }
        }
    }

    #[test]
    fn forward_rules_are_refused_by_phase1() {
        let text = r#"
schema_version = 1
[[rules]]
direction = "forward"
protocol = "any"
action = "accept"
"#;
        let policy = PolicyDocument::from_toml(text).expect("typed");
        let error = compile(CompileInput {
            policy: &policy,
            table_state: TableState::Absent,
        })
        .expect_err("must refuse");
        assert_eq!(error.code(), ErrorCode::FeatureNotAvailable);
    }

    #[test]
    fn cross_family_rule_is_reported_as_unmatchable() {
        let text = r#"
schema_version = 1
[[rules]]
direction = "in"
family = "both"
src = "192.0.2.0/24"
dst = "2001:db8::/32"
protocol = "tcp"
action = "allow"
"#;
        let compiled = compile_policy(text, TableState::Absent);
        assert!(compiled.warning_codes().contains(&"UNMATCHABLE_RULE"));
        assert_eq!(compiled.rule_count, 0);
    }

    #[test]
    fn expiring_entries_are_reported() {
        let text = format!("{POLICY}\n[[ip_entries]]\naddress = \"203.0.113.0/24\"\naction = \"block\"\nexpires_at = \"2026-12-01T00:00:00Z\"\n");
        let compiled = compile_policy(&text, TableState::Absent);
        assert!(compiled
            .warning_codes()
            .contains(&"ENTRY_EXPIRY_NOT_ENFORCED"));
    }

    #[test]
    fn empty_policy_is_reported() {
        let compiled = compile_policy("schema_version = 1\n", TableState::Absent);
        assert!(compiled.warning_codes().contains(&"EMPTY_POLICY"));
    }

    #[test]
    fn hooked_chain_emits_kernel_essentials() {
        let compiled = compile_policy(POLICY, TableState::Absent);
        assert!(compiled.text.contains("iifname \"lo\" counter accept"));
        assert!(compiled
            .text
            .contains("ct state established,related counter accept"));
        assert!(compiled.text.contains("ct state invalid counter drop"));
        assert!(compiled.text.contains("nd-neighbor-solicit"));
    }

    #[test]
    fn timed_compile_places_active_expiring_blocks_in_temp_sets() {
        let text = format!(
            "{POLICY}\n[[ip_entries]]\naddress = \"203.0.113.55\"\naction = \"block\"\nexpires_at = \"2026-12-01T12:15:00Z\"\n[[ip_entries]]\naddress = \"203.0.113.56\"\naction = \"block\"\nexpires_at = \"2026-12-01T11:55:00Z\"\n"
        );
        let policy = PolicyDocument::from_toml(&text).expect("valid");
        let now = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 1, 12, 0, 0)
            .single()
            .expect("time");
        let compiled = compile_timed(TimedCompileInput {
            policy: &policy,
            table_state: TableState::Absent,
            now_utc: now,
        })
        .expect("timed compile");
        assert!(compiled.text.contains("set fwg_temp4 {"));
        assert!(compiled.text.contains("203.0.113.55 timeout 900s"));
        assert!(!compiled.text.contains("203.0.113.56"));
        assert!(compiled.text.contains("ip saddr @fwg_temp4 counter drop"));
        assert!(!compiled
            .warning_codes()
            .contains(&"ENTRY_EXPIRY_NOT_ENFORCED"));
    }
}
