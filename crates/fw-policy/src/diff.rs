//! Semantic diff between two policy revisions.
//!
//! The diff is structural: it compares normalized rules and entries by identity
//! and reports additions, removals and field-level changes. It never renders a
//! textual diff of the source TOML, because a reordered file with identical
//! meaning must produce an empty diff.

use fw_core::ids::{EntryId, RuleId};
use serde::{Deserialize, Serialize};

use crate::model::{DefaultInput, IpEntry, PolicyDocument, PolicyRule};

/// One changed field of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldChange {
    /// Field path inside the rule.
    pub field: String,
    /// Previous value rendered canonically.
    pub before: String,
    /// New value rendered canonically.
    pub after: String,
}

/// A rule whose identity survived but whose content changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleChange {
    /// Rule identifier.
    pub id: RuleId,
    /// Changed fields.
    pub changes: Vec<FieldChange>,
}

/// An entry whose identity survived but whose content changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryChange {
    /// Entry identifier.
    pub id: EntryId,
    /// Changed fields.
    pub changes: Vec<FieldChange>,
}

/// Semantic difference between two revisions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiff {
    /// Rules present only in the new revision.
    pub added_rules: Vec<RuleId>,
    /// Rules present only in the old revision.
    pub removed_rules: Vec<RuleId>,
    /// Rules present in both with changed content.
    pub changed_rules: Vec<RuleChange>,
    /// Entries present only in the new revision.
    pub added_entries: Vec<EntryId>,
    /// Entries present only in the old revision.
    pub removed_entries: Vec<EntryId>,
    /// Entries present in both with changed content.
    pub changed_entries: Vec<EntryChange>,
    /// Default input change as `(before, after)`.
    pub default_input_changed: Option<(DefaultInput, DefaultInput)>,
    /// Mode change as `(before, after)` tokens.
    pub mode_changed: Option<(String, String)>,
}

impl PolicyDiff {
    /// Whether the two revisions are semantically identical.
    pub fn is_empty(&self) -> bool {
        self.added_rules.is_empty()
            && self.removed_rules.is_empty()
            && self.changed_rules.is_empty()
            && self.added_entries.is_empty()
            && self.removed_entries.is_empty()
            && self.changed_entries.is_empty()
            && self.default_input_changed.is_none()
            && self.mode_changed.is_none()
    }

    /// Total number of reported changes.
    pub fn change_count(&self) -> usize {
        self.added_rules.len()
            + self.removed_rules.len()
            + self.changed_rules.len()
            + self.added_entries.len()
            + self.removed_entries.len()
            + self.changed_entries.len()
            + usize::from(self.default_input_changed.is_some())
            + usize::from(self.mode_changed.is_some())
    }
}

impl PolicyDocument {
    /// Compare this document (old) with `next` (new).
    pub fn diff(&self, next: &PolicyDocument) -> PolicyDiff {
        let mut diff = PolicyDiff::default();

        let old_rules = self.canonicalized().rules;
        let new_rules = next.canonicalized().rules;

        for rule in &new_rules {
            if !old_rules.iter().any(|old| old.id == rule.id) {
                diff.added_rules.push(rule.id);
            }
        }
        for rule in &old_rules {
            match new_rules.iter().find(|new| new.id == rule.id) {
                None => diff.removed_rules.push(rule.id),
                Some(new) => {
                    let changes = rule_changes(rule, new);
                    if !changes.is_empty() {
                        diff.changed_rules.push(RuleChange {
                            id: rule.id,
                            changes,
                        });
                    }
                }
            }
        }

        let old_entries = self.canonicalized().ip_entries;
        let new_entries = next.canonicalized().ip_entries;
        for entry in &new_entries {
            if !old_entries.iter().any(|old| old.id == entry.id) {
                diff.added_entries.push(entry.id);
            }
        }
        for entry in &old_entries {
            match new_entries.iter().find(|new| new.id == entry.id) {
                None => diff.removed_entries.push(entry.id),
                Some(new) => {
                    let changes = entry_changes(entry, new);
                    if !changes.is_empty() {
                        diff.changed_entries.push(EntryChange {
                            id: entry.id,
                            changes,
                        });
                    }
                }
            }
        }

        if self.default_input != next.default_input {
            diff.default_input_changed = Some((self.default_input, next.default_input));
        }
        if self.mode != next.mode {
            diff.mode_changed = Some((
                format!("{:?}", self.mode).to_lowercase(),
                format!("{:?}", next.mode).to_lowercase(),
            ));
        }

        diff.added_rules.sort();
        diff.removed_rules.sort();
        diff.changed_rules.sort_by_key(|change| change.id);
        diff.added_entries.sort();
        diff.removed_entries.sort();
        diff.changed_entries.sort_by_key(|change| change.id);
        diff
    }
}

fn push_change(changes: &mut Vec<FieldChange>, field: &str, before: String, after: String) {
    if before != after {
        changes.push(FieldChange {
            field: field.to_owned(),
            before,
            after,
        });
    }
}

fn networks_text(networks: &[fw_core::IpNetValue]) -> String {
    networks
        .iter()
        .map(|network| network.canonical())
        .collect::<Vec<_>>()
        .join(",")
}

fn rule_changes(old: &PolicyRule, new: &PolicyRule) -> Vec<FieldChange> {
    let mut changes = Vec::new();
    push_change(
        &mut changes,
        "enabled",
        old.enabled.to_string(),
        new.enabled.to_string(),
    );
    push_change(
        &mut changes,
        "direction",
        old.direction.to_string(),
        new.direction.to_string(),
    );
    push_change(
        &mut changes,
        "family",
        format!("{:?}", old.family).to_lowercase(),
        format!("{:?}", new.family).to_lowercase(),
    );
    push_change(
        &mut changes,
        "interface",
        old.interface.clone().unwrap_or_default(),
        new.interface.clone().unwrap_or_default(),
    );
    push_change(
        &mut changes,
        "src",
        networks_text(&old.src),
        networks_text(&new.src),
    );
    push_change(
        &mut changes,
        "dst",
        networks_text(&old.dst),
        networks_text(&new.dst),
    );
    push_change(
        &mut changes,
        "protocol",
        old.protocol.to_string(),
        new.protocol.to_string(),
    );
    push_change(
        &mut changes,
        "dst_ports",
        old.dst_ports.canonical(),
        new.dst_ports.canonical(),
    );
    push_change(
        &mut changes,
        "src_ports",
        old.src_ports.canonical(),
        new.src_ports.canonical(),
    );
    push_change(
        &mut changes,
        "action",
        old.action.to_string(),
        new.action.to_string(),
    );
    push_change(
        &mut changes,
        "priority",
        old.priority.to_string(),
        new.priority.to_string(),
    );
    push_change(
        &mut changes,
        "protected",
        old.protected.to_string(),
        new.protected.to_string(),
    );
    push_change(
        &mut changes,
        "comment",
        old.comment.to_string(),
        new.comment.to_string(),
    );
    changes
}

fn entry_changes(old: &IpEntry, new: &IpEntry) -> Vec<FieldChange> {
    let mut changes = Vec::new();
    push_change(
        &mut changes,
        "network",
        old.network.canonical(),
        new.network.canonical(),
    );
    push_change(
        &mut changes,
        "action",
        format!("{:?}", old.action).to_lowercase(),
        format!("{:?}", new.action).to_lowercase(),
    );
    push_change(
        &mut changes,
        "scope",
        format!("{:?}", old.scope).to_lowercase(),
        format!("{:?}", new.scope).to_lowercase(),
    );
    push_change(
        &mut changes,
        "source",
        format!("{:?}", old.source).to_lowercase(),
        format!("{:?}", new.source).to_lowercase(),
    );
    push_change(
        &mut changes,
        "source_reference",
        old.source_reference.clone().unwrap_or_default(),
        new.source_reference.clone().unwrap_or_default(),
    );
    push_change(
        &mut changes,
        "reason",
        old.reason.to_string(),
        new.reason.to_string(),
    );
    push_change(
        &mut changes,
        "expires_at",
        old.expires_at_utc.clone().unwrap_or_default(),
        new.expires_at_utc.clone().unwrap_or_default(),
    );
    push_change(
        &mut changes,
        "protected",
        old.protected.to_string(),
        new.protected.to_string(),
    );
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
schema_version = 1
default_input = "drop"

[[rules]]
id = "11111111-1111-4111-8111-111111111111"
direction = "in"
protocol = "tcp"
dst_ports = "22"
action = "allow"
priority = "service_allow"
"#;

    #[test]
    fn identical_documents_have_empty_diff() {
        let first = PolicyDocument::from_toml(BASE).expect("valid");
        let second = PolicyDocument::from_toml(BASE).expect("valid");
        let diff = first.diff(&second);
        assert!(diff.is_empty());
        assert_eq!(diff.change_count(), 0);
    }

    #[test]
    fn reordering_is_not_a_change() {
        let extra = r#"
[[rules]]
id = "22222222-2222-4222-8222-222222222222"
direction = "in"
protocol = "tcp"
dst_ports = "443"
action = "allow"
priority = "service_allow"
"#;
        let forward = PolicyDocument::from_toml(&format!("{BASE}{extra}")).expect("valid");
        let reversed = PolicyDocument::from_toml(&format!("{BASE}{extra}")).expect("valid");
        let mut reversed_rules = reversed.rules.clone();
        reversed_rules.reverse();
        let mut reordered = reversed.clone();
        reordered.rules = reversed_rules;
        assert!(forward.diff(&reordered).is_empty());
    }

    #[test]
    fn action_change_is_reported_with_field_path() {
        let old = PolicyDocument::from_toml(BASE).expect("valid");
        let new = PolicyDocument::from_toml(&BASE.replace("\"allow\"", "\"deny\"")).expect("valid");
        let diff = old.diff(&new);
        assert_eq!(diff.changed_rules.len(), 1);
        assert!(diff.changed_rules[0]
            .changes
            .iter()
            .any(|change| change.field == "action"));
    }

    #[test]
    fn added_and_removed_rules_are_reported() {
        let old = PolicyDocument::from_toml(BASE).expect("valid");
        let new = PolicyDocument::from_toml(&BASE.replace(
            "id = \"11111111-1111-4111-8111-111111111111\"",
            "id = \"99999999-9999-4999-8999-999999999999\"",
        ))
        .expect("valid");
        let diff = old.diff(&new);
        assert_eq!(diff.added_rules.len(), 1);
        assert_eq!(diff.removed_rules.len(), 1);
    }

    #[test]
    fn default_input_change_is_reported() {
        let old = PolicyDocument::from_toml(BASE).expect("valid");
        let new =
            PolicyDocument::from_toml(&BASE.replace("\"drop\"", "\"accept\"")).expect("valid");
        let diff = old.diff(&new);
        assert_eq!(
            diff.default_input_changed,
            Some((DefaultInput::Drop, DefaultInput::Accept))
        );
    }

    #[test]
    fn added_entry_is_reported() {
        let old = PolicyDocument::from_toml(BASE).expect("valid");
        let new = PolicyDocument::from_toml(&format!(
            "{BASE}\n[[ip_entries]]\naddress = \"198.51.100.0/24\"\naction = \"block\"\n"
        ))
        .expect("valid");
        let diff = old.diff(&new);
        assert_eq!(diff.added_entries.len(), 1);
    }
}
