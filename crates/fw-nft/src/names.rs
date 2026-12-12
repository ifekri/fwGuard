//! Fixed managed object names.
//!
//! Kernel object names are compile-time constants. No operator-supplied string
//! ever becomes an nft identifier, so a policy cannot create, rename or shadow a
//! kernel object. Operator text reaches the kernel only as an escaped comment.

/// Address family of the managed table.
pub const TABLE_FAMILY: &str = "inet";

/// Managed table name.
pub const TABLE: &str = "fwguard_filter";

/// Input base chain name.
pub const CHAIN_INPUT: &str = "fwg_input";

/// IPv4 allow set.
pub const SET_ALLOW4: &str = "fwg_allow4";
/// IPv6 allow set.
pub const SET_ALLOW6: &str = "fwg_allow6";
/// IPv4 deny set.
pub const SET_DENY4: &str = "fwg_deny4";
/// IPv6 deny set.
pub const SET_DENY6: &str = "fwg_deny6";
/// IPv4 temporary-ban set with kernel timeouts.
pub const SET_TEMP4: &str = "fwg_temp4";
/// IPv6 temporary-ban set with kernel timeouts.
pub const SET_TEMP6: &str = "fwg_temp6";

/// Hook priority of the managed input chain.
///
/// A negative priority runs before the distribution filter chain at priority 0,
/// so a managed `drop` cannot be bypassed by a later accept.
pub const INPUT_PRIORITY: i32 = -10;

/// Prefix used by rate-limited log statements.
pub const LOG_PREFIX: &str = "fwguard: ";

/// All managed set names, for ownership assertions.
pub const MANAGED_SETS: &[&str] = &[
    SET_ALLOW4, SET_ALLOW6, SET_DENY4, SET_DENY6, SET_TEMP4, SET_TEMP6,
];

/// Whether a name is one of the fixed managed object names.
pub fn is_managed_name(name: &str) -> bool {
    name == TABLE || name == CHAIN_INPUT || MANAGED_SETS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_names_are_recognized() {
        assert!(is_managed_name(TABLE));
        assert!(is_managed_name(CHAIN_INPUT));
        assert!(is_managed_name(SET_DENY4));
        assert!(!is_managed_name("filter"));
        assert!(!is_managed_name("INPUT"));
    }

    #[test]
    fn managed_names_stay_within_nft_limits() {
        for name in std::iter::once(TABLE)
            .chain(std::iter::once(CHAIN_INPUT))
            .chain(MANAGED_SETS.iter().copied())
        {
            assert!(!name.is_empty());
            assert!(name.len() <= 255);
            assert!(name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_'));
        }
    }
}
