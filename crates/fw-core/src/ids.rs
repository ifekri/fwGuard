//! Stable identifiers for policy objects.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ErrorCode, FwError};

macro_rules! uuid_id {
    ($name:ident) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generate a new random identifier.
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            /// Borrow the underlying UUID.
            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }

            /// Construct from an existing UUID.
            pub const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = FwError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(value)
                    .map(Self)
                    .map_err(|_| FwError::new(ErrorCode::InvalidArgument, "invalid UUID"))
            }
        }
    };
}

uuid_id!(RuleId);
uuid_id!(EntryId);
uuid_id!(TransactionId);

/// Monotonic policy revision identifier.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(transparent)]
pub struct PolicyRevisionId(u64);

impl PolicyRevisionId {
    /// Construct a revision identifier.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Return the numeric value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Return the next revision.
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for PolicyRevisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_round_trip() {
        let id = RuleId::new();
        let text = id.to_string();
        assert_eq!(text.parse::<RuleId>().expect("parse"), id);
    }

    #[test]
    fn invalid_uuid_is_rejected() {
        let err = "not-a-uuid".parse::<RuleId>().expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn revision_advances_monotonically() {
        let first = PolicyRevisionId::new(1);
        assert_eq!(first.next(), PolicyRevisionId::new(2));
        assert!(PolicyRevisionId::new(2) > first);
    }
}
