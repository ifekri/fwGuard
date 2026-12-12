//! Typed FWGuard policy: parsing, canonicalization, precedence, diff and
//! model-based explanation.
//!
//! Everything in this crate is pure. It has no host access, no subprocess and
//! no clock dependence, so every decision can be reproduced exactly.

pub mod canonical;
pub mod decide;
pub mod diff;
pub mod model;
pub mod presets;

pub use canonical::{action_rank, direction_rank, hash_bytes};
pub use decide::{EntryMatch, Explanation, PacketQuery, TraceEntry, TraceReason};
pub use diff::{EntryChange, FieldChange, PolicyDiff, RuleChange};
pub use model::{
    system_actor, DefaultInput, EntryScope, IpEntry, PolicyDocument, PolicyRule, RawIpEntry,
    RawPolicyDocument, RawRule, POLICY_SCHEMA_VERSION,
};
pub use presets::{build_preset, PresetContext, PresetId, PresetMetadata};
