//! `fwguard` command line interface.
//!
//! The CLI is read-only in this build. It exposes host discovery, policy
//! validation, deterministic compilation, model-based explanation and semantic
//! diff. No subcommand writes to a firewall.

pub mod commands;

pub use commands::{
    doctor, load_policy, policy_compile, policy_diff, policy_explain, policy_validate,
    setup_preview, status, CommandOutput, MAX_POLICY_FILE_BYTES,
};
