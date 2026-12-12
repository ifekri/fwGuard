//! Canonical ordering and content hashing of a policy document.
//!
//! Canonicalization is what makes two independently authored documents with the
//! same meaning produce the same bytes. The compiler, the semantic diff and the
//! explanation engine all consume the canonical form.

use fw_core::domain::{Action, Direction};
use fw_core::error::FwError;
use fw_core::hash::{sha256_hex, sha256_json};

use crate::model::{IpEntry, PolicyDocument, PolicyRule};

/// Stable rank of a direction inside the canonical order.
pub const fn direction_rank(direction: Direction) -> u8 {
    match direction {
        Direction::Input => 0,
        Direction::Output => 1,
        Direction::Forward => 2,
    }
}

/// Stable rank of an action inside the canonical order.
///
/// Denying actions sort before permitting actions so that, inside one priority
/// tier, an explicit deny is considered first. This is the ADR 0002 deny-wins
/// rule applied one level deeper than the tier list.
pub const fn action_rank(action: Action) -> u8 {
    match action {
        Action::Drop => 0,
        Action::Reject => 1,
        Action::LogThenDrop => 2,
        Action::Accept => 3,
    }
}

/// Total canonical order of rules.
///
/// The key is `(tier, direction, action, protocol, interface, source, dest,
/// ports, id)`. Two rules with the same key are byte-identical after
/// normalization, so the order is total and the result is stable.
fn rule_key(rule: &PolicyRule) -> (u8, u8, u8, u8, String, String, String, String, String) {
    (
        rule.priority.rank(),
        direction_rank(rule.direction),
        action_rank(rule.action),
        rule.family as u8,
        rule.interface.clone().unwrap_or_default(),
        rule.src
            .iter()
            .map(|network| network.canonical())
            .collect::<Vec<_>>()
            .join(","),
        rule.dst
            .iter()
            .map(|network| network.canonical())
            .collect::<Vec<_>>()
            .join(","),
        format!("{}|{}|{}", rule.protocol, rule.src_ports, rule.dst_ports),
        rule.id.to_string(),
    )
}

fn entry_key(entry: &IpEntry) -> (u8, String, u8, String) {
    (
        entry.network.family() as u8,
        entry.network.canonical(),
        entry.action as u8,
        entry.id.to_string(),
    )
}

impl PolicyDocument {
    /// Return a canonical copy with rules and entries in decision order.
    #[must_use]
    pub fn canonicalized(&self) -> Self {
        let mut clone = self.clone();
        clone.canonicalize();
        clone
    }

    /// Sort rules and entries in place into canonical order.
    pub fn canonicalize(&mut self) {
        self.rules.sort_by_key(rule_key);
        self.ip_entries.sort_by_key(entry_key);
    }

    /// Canonical serialized bytes.
    pub fn canonical_json(&self) -> Result<String, FwError> {
        serde_json::to_string(&self.canonicalized())
            .map_err(|_| FwError::new(fw_core::ErrorCode::InternalError, "canonical JSON failed"))
    }

    /// SHA-256 over the canonical serialization.
    pub fn content_hash(&self) -> Result<String, FwError> {
        sha256_json(&self.canonicalized())
    }

    /// Rules in decision order, ready for the compiler.
    pub fn decision_order(&self) -> Vec<&PolicyRule> {
        let mut rules = self.rules.iter().collect::<Vec<_>>();
        rules.sort_by_key(|rule| rule_key(rule));
        rules
    }
}

/// Hash an arbitrary canonical byte sequence.
#[must_use]
pub fn hash_bytes(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

#[cfg(test)]
mod tests {
    use crate::model::PolicyDocument;

    const DOC: &str = r#"
schema_version = 1
default_input = "drop"

[[rules]]
id = "11111111-1111-4111-8111-111111111111"
direction = "in"
protocol = "tcp"
dst_ports = "22"
action = "allow"
priority = "high_trust_allow"

[[rules]]
id = "22222222-2222-4222-8222-222222222222"
direction = "in"
protocol = "tcp"
dst_ports = "22"
action = "deny"
priority = "admin_deny"

[[rules]]
id = "33333333-3333-4333-8333-333333333333"
direction = "in"
protocol = "tcp"
dst_ports = "22"
action = "allow"
priority = "protected_management"
protected = true
"#;

    #[test]
    fn admin_deny_sorts_before_high_trust_allow() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let order = document.decision_order();
        assert_eq!(
            order[0].priority,
            fw_core::PriorityTier::ProtectedManagement
        );
        assert_eq!(order[1].priority, fw_core::PriorityTier::AdminDeny);
        assert_eq!(order[2].priority, fw_core::PriorityTier::HighTrustAllow);
    }

    #[test]
    fn canonical_order_is_independent_of_input_order() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let mut reversed = document.clone();
        reversed.rules.reverse();
        assert_eq!(
            document.content_hash().expect("hash"),
            reversed.content_hash().expect("hash")
        );
    }

    #[test]
    fn canonical_hash_is_64_hex_chars() {
        let document = PolicyDocument::from_toml(DOC).expect("valid");
        let hash = document.content_hash().expect("hash");
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|ch| ch.is_ascii_hexdigit()));
    }

    #[test]
    fn different_documents_hash_differently() {
        let first = PolicyDocument::from_toml(DOC).expect("valid");
        let second =
            PolicyDocument::from_toml(&DOC.replace("\"drop\"", "\"accept\"")).expect("valid");
        assert_ne!(
            first.content_hash().expect("hash"),
            second.content_hash().expect("hash")
        );
    }
}
