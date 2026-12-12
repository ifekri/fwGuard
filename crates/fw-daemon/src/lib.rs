//! Privileged single-writer daemon (`fwguardd`) for FWGuard.
//!
//! Responsibilities (`docs/03-ARCHITECTURE.md` & `docs/13-API.md`):
//! - Sole writer of SQLite policy revisions, durable audit logs and managed
//!   `nftables` objects.
//! - Authenticates every IPC request strictly from OS peer credentials
//!   (`SO_PEERCRED` on Linux), never from request JSON fields.
//! - Routes every kernel mutation through [`fw_recovery::RecoveryEngine`] so
//!   independent rollback is armed before any `nft -f` execution.
//! - Emits strictly language-agnostic machine codes and structured payloads.

pub mod server;
pub mod state;
pub mod traffic;

pub use server::{DEFAULT_SOCKET_PATH, IPC_IO_TIMEOUT_SECS};
pub use state::{DaemonConfig, DaemonContext, DaemonState};
pub use traffic::TrafficEntry;
