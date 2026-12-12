//! Independent lockout-prevention and rollback engine for FWGuard.
//!
//! This crate intentionally has **zero** dependency on SQLite (`fw-store`), the
//! daemon (`fw-daemon`), networking or the Web UI. Even if the main daemon
//! crashes, deadlocks or the database is corrupted, the standalone
//! `fwguard-recovery` binary can verify its durable manifest and restore the
//! last accepted managed firewall state cleanly without touching foreign tables.

pub mod engine;
pub mod manifest;

pub use engine::{
    ApplyRequest, ApplyResult, RecoveryEngine, RollbackOutcome, SystemdTimerController,
    TimerController,
};
pub use manifest::{
    PreviousTableState, RecoveryManifest, TransactionState, DEFAULT_CONFIRM_WINDOW_SECS,
    MANIFEST_FILENAME, MANIFEST_SCHEMA_VERSION, MAX_CONFIRM_WINDOW_SECS, MIN_CONFIRM_WINDOW_SECS,
};
