//! Deterministic nftables compilation for the FWGuard managed input policy.
//!
//! The crate is intentionally one-way: it compiles a typed policy into a batch
//! file and can validate that file with `nft -c`. It contains no apply path, no
//! shell invocation and no user-controlled kernel object name.

pub mod compile;
pub mod escape;
pub mod names;
pub mod validate;

pub use compile::{
    compile, compile_checked, CompileInput, CompileWarning, CompiledPolicy, TableState, WarningCode,
};
pub use escape::{escape_and_bound, escape_nft_string, MAX_NFT_COMMENT_BYTES};
pub use names::{
    is_managed_name, CHAIN_INPUT, INPUT_PRIORITY, LOG_PREFIX, MANAGED_SETS, SET_ALLOW4, SET_ALLOW6,
    SET_DENY4, SET_DENY6, TABLE, TABLE_FAMILY,
};
pub use validate::{check_only_plan, validate_check_only, ValidationPlan};
