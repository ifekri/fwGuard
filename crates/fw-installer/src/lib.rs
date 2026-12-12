//! Pure-Rust installer, checksum verifier, and uninstaller for FWGuard.
//!
//! Enforces `docs/18-INSTALL-UPDATE.md` and `docs/17-SECURITY.md`:
//! - Zero shell-script installer logic; all checks, atomic file writes,
//!   permission hardening, and systemd provisioning run in Rust.
//! - Verifies SHA-256 release manifests before staging binaries when supplied.
//! - Starts `fwguardd` strictly in `observe` mode and leaves `fwguard-web`
//!   disabled by default (`--no-restrictive-rules-on-install`).
//! - Never executes `nft flush ruleset`; uninstall only removes `table inet
//!   fwguard_filter` when explicitly requested and refuses removal while a
//!   pending recovery transaction is active.

pub mod checksum;
pub mod install;
pub mod paths;
pub mod uninstall;

pub use install::{execute_install, plan_install, InstallContext, InstallOptions, InstallReport};
pub use paths::InstallPaths;
pub use uninstall::{
    execute_uninstall, plan_uninstall, UninstallOptions, UninstallPolicyAction, UninstallReport,
};
